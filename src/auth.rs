use crate::body::ProxyBody;
use crate::config::{AuthPolicyConfig, HmacSignatureConfig, JwtMode};
use crate::jwt::{CompiledJwtVerifier, JwtError, JwtVerified};
use crate::redis_cache::{CompiledRedisAuth, RedisLookupResult};
use crate::upstream::{UpstreamCluster, UpstreamRegistry};
use crate::util::{
    u64_to_header_value, IdentityBuildHasher, ShardedCounter, X_AUTH_CACHE, X_OXIDE_DEADLINE_MS,
    X_OXIDE_LOAD,
};
use anyhow::{anyhow, Result};
use bytes::Bytes;
use hmac::{Hmac, KeyInit, Mac};
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use hyper::body::Body as _;
use moka::future::Cache;
use moka::Expiry;
use parking_lot::RwLock;
use serde::Serialize;
use sha2::Sha256;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tracing::{debug, warn};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug)]
pub struct VerifiedAuthContext {
    pub inject_headers: Vec<(HeaderName, HeaderValue)>,
    pub expose_headers: Vec<(HeaderName, HeaderValue)>,
    pub ttl: Duration,
    /// Pre-baked outcome for Tier 1 Moka RAM hits (zero `Vec` allocations when HMAC is off)
    pub prebaked_cached: Option<Arc<AuthOutcome>>,
    /// Per-second cached HMAC-signed outcome (reuses identical signature within the same Unix second)
    hmac_cached: RwLock<Option<(u64, Arc<AuthOutcome>)>>,
}

#[derive(Debug, Clone)]
pub struct AuthOutcome {
    pub inject_headers: Vec<(HeaderName, HeaderValue)>,
    pub expose_headers: Vec<(HeaderName, HeaderValue)>,
    /// Anti-spoofing headers that are NOT overwritten by `inject_headers` and still must be removed
    pub remaining_strip_headers: Vec<HeaderName>,
    pub from_gateway_cache: bool,
}

#[derive(Debug, Clone)]
pub struct AuthDenied {
    pub status: StatusCode,
    pub content_type: Option<HeaderValue>,
    pub body: Bytes,
}

#[derive(Debug)]
pub enum AuthDecision {
    Allow(Arc<AuthOutcome>),
    Deny(AuthDenied),
    UpstreamError(String),
}

#[derive(Debug, Serialize)]
pub struct AuthPolicyStats {
    pub total_checks: u64,
    pub cache_hits: u64,
    pub coalesced_hits: u64,
    pub cache_skipped_cache_control: u64,
    pub jwt_local_hits: u64,
    pub jwt_rejected: u64,
    pub redis_hits: u64,
    pub redis_misses: u64,
    pub redis_errors: u64,
    pub pubsub_invalidations: u64,
    pub upstream_calls: u64,
    pub denied: u64,
    pub errors: u64,
    pub cached_entries: u64,
}

struct AuthEntryExpiry;

impl Expiry<[u8; 32], Arc<VerifiedAuthContext>> for AuthEntryExpiry {
    fn expire_after_create(
        &self,
        _key: &[u8; 32],
        value: &Arc<VerifiedAuthContext>,
        _created_at: Instant,
    ) -> Option<Duration> {
        Some(value.ttl)
    }
}

enum AuthFetchError {
    Uncacheable(VerifiedAuthContext),
    Denied(AuthDenied),
    Upstream(String),
}

struct CompiledHmac {
    header: HeaderName,
    timestamp_header: HeaderName,
    secret: Vec<u8>,
    signed_headers: Vec<HeaderName>,
}

pub struct CompiledAuthPolicy {
    pub name: String,
    pub upstream_name: Option<String>,
    pub path: Option<String>,
    pub method: Method,
    pub timeout: Duration,
    pub forward_headers: Vec<HeaderName>,
    pub original_uri_header: Option<HeaderName>,
    pub cache_key_headers: Vec<HeaderName>,
    pub cache_ttl: Duration,
    pub respect_cache_control: bool,
    pub gateway_cache_hit_value: HeaderValue,
    pub copy_response_headers: Vec<(HeaderName, HeaderName)>,
    pub expose_response_headers: Vec<(HeaderName, HeaderName)>,
    pub static_inject_headers: Vec<(HeaderName, HeaderValue)>,
    pub strip_request_headers: Vec<HeaderName>,
    hmac: Option<CompiledHmac>,
    pub jwt: Option<Arc<CompiledJwtVerifier>>,
    pub redis: Option<Arc<CompiledRedisAuth>>,
    pub passthrough_error_body: bool,
    cache: Option<Cache<[u8; 32], Arc<VerifiedAuthContext>, IdentityBuildHasher>>,
    total_checks: ShardedCounter,
    cache_hits: ShardedCounter,
    coalesced_hits: AtomicU64,
    cache_skipped_cache_control: AtomicU64,
    warned_cache_control_skip: AtomicBool,
    jwt_local_hits: AtomicU64,
    jwt_rejected: AtomicU64,
    upstream_calls: AtomicU64,
    denied: AtomicU64,
    errors: AtomicU64,
}

impl CompiledAuthPolicy {
    pub fn compile(name: String, cfg: &AuthPolicyConfig) -> Result<Self> {
        let method = Method::from_str(&cfg.method)?;
        let forward_headers = cfg
            .forward_headers
            .iter()
            .map(|h| HeaderName::from_str(h))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let original_uri_header = cfg
            .original_uri_header
            .as_deref()
            .map(HeaderName::from_str)
            .transpose()?;

        let jwt = cfg
            .jwt
            .as_ref()
            .map(CompiledJwtVerifier::compile)
            .transpose()?;
        let redis = cfg
            .redis
            .as_ref()
            .map(CompiledRedisAuth::compile)
            .transpose()?;

        let cache_key_headers = if !cfg.cache_key_headers.is_empty() {
            cfg.cache_key_headers
                .iter()
                .map(|h| HeaderName::from_str(h))
                .collect::<std::result::Result<Vec<_>, _>>()?
        } else if !forward_headers.is_empty() {
            forward_headers.clone()
        } else if let Some(j) = &jwt {
            vec![j.header.clone()]
        } else if let Some(r) = &redis {
            vec![r.token_header.clone()]
        } else {
            Vec::new()
        };

        let copy_response_headers = cfg
            .copy_response_headers
            .iter()
            .map(|(src, dst)| Ok((HeaderName::from_str(src)?, HeaderName::from_str(dst)?)))
            .collect::<Result<Vec<_>>>()?;

        let expose_response_headers = cfg
            .expose_response_headers
            .iter()
            .map(|(src, dst)| Ok((HeaderName::from_str(src)?, HeaderName::from_str(dst)?)))
            .collect::<Result<Vec<_>>>()?;

        let static_inject_headers = cfg
            .static_inject_headers
            .iter()
            .map(|(k, v)| Ok((HeaderName::from_str(k)?, HeaderValue::from_str(v)?)))
            .collect::<Result<Vec<_>>>()?;

        let hmac = cfg.hmac_signature.as_ref().map(compile_hmac).transpose()?;

        // Always strip any header the gateway itself injects (anti-spoofing by default)
        let mut strip_set: HashSet<HeaderName> = HashSet::new();
        for h in &cfg.strip_request_headers {
            strip_set.insert(HeaderName::from_str(h)?);
        }
        for (_, dst) in &copy_response_headers {
            strip_set.insert(dst.clone());
        }
        for (k, _) in &static_inject_headers {
            strip_set.insert(k.clone());
        }
        if let Some(j) = &jwt {
            for (_, dst) in &j.claim_headers {
                strip_set.insert(dst.clone());
            }
        }
        if let Some(r) = &redis {
            for (_, dst) in &r.json_headers {
                strip_set.insert(dst.clone());
            }
        }
        if let Some(h) = &hmac {
            strip_set.insert(h.header.clone());
            strip_set.insert(h.timestamp_header.clone());
        }
        let strip_request_headers: Vec<HeaderName> = strip_set.into_iter().collect();

        let cache = if cfg.cache_ttl_secs > 0 && !cache_key_headers.is_empty() {
            Some(
                Cache::builder()
                    .max_capacity(cfg.cache_max_entries.max(100))
                    .expire_after(AuthEntryExpiry)
                    .build_with_hasher(IdentityBuildHasher),
            )
        } else {
            None
        };

        Ok(Self {
            name,
            upstream_name: cfg.upstream.clone(),
            path: cfg.path.clone(),
            method,
            timeout: Duration::from_millis(cfg.timeout_ms.max(50)),
            forward_headers,
            original_uri_header,
            cache_key_headers,
            cache_ttl: Duration::from_secs(cfg.cache_ttl_secs),
            respect_cache_control: cfg.respect_cache_control,
            gateway_cache_hit_value: HeaderValue::from_str(&cfg.gateway_cache_hit_value)?,
            copy_response_headers,
            expose_response_headers,
            static_inject_headers,
            strip_request_headers,
            hmac,
            jwt,
            redis,
            passthrough_error_body: cfg.passthrough_error_body,
            cache,
            total_checks: ShardedCounter::new(),
            cache_hits: ShardedCounter::new(),
            coalesced_hits: AtomicU64::new(0),
            cache_skipped_cache_control: AtomicU64::new(0),
            warned_cache_control_skip: AtomicBool::new(false),
            jwt_local_hits: AtomicU64::new(0),
            jwt_rejected: AtomicU64::new(0),
            upstream_calls: AtomicU64::new(0),
            denied: AtomicU64::new(0),
            errors: AtomicU64::new(0),
        })
    }

    pub fn purge_cache(&self) {
        if let Some(cache) = &self.cache {
            cache.invalidate_all();
        }
    }

    pub fn spawn_background_tasks(self: &Arc<Self>, shutdown_rx: watch::Receiver<bool>) {
        if let Some(redis) = &self.redis {
            let policy_weak = Arc::downgrade(self);
            redis.spawn_invalidation_listener(self.name.clone(), shutdown_rx, move |payload| {
                let Some(policy) = policy_weak.upgrade() else {
                    return;
                };
                let Some(cache) = &policy.cache else {
                    return;
                };
                if let Some(key_bytes) = decode_hex_32(payload) {
                    // Surgical single-entry eviction when a 64-hex BLAKE3 cache key is published
                    let cache_clone = cache.clone();
                    tokio::spawn(async move {
                        cache_clone.invalidate(&key_bytes).await;
                    });
                } else {
                    // Broadcast purge (e.g. "*" or "purge")
                    cache.invalidate_all();
                }
            });
        }
    }

    pub fn stats(&self) -> AuthPolicyStats {
        let (redis_hits, redis_misses, redis_errors, pubsub_invalidations) =
            if let Some(r) = &self.redis {
                (
                    r.hits.load(Ordering::Relaxed),
                    r.misses.load(Ordering::Relaxed),
                    r.errors.load(Ordering::Relaxed),
                    r.invalidations.load(Ordering::Relaxed),
                )
            } else {
                (0, 0, 0, 0)
            };

        AuthPolicyStats {
            total_checks: self.total_checks.load(),
            cache_hits: self.cache_hits.load(),
            coalesced_hits: self.coalesced_hits.load(Ordering::Relaxed),
            cache_skipped_cache_control: self.cache_skipped_cache_control.load(Ordering::Relaxed),
            jwt_local_hits: self.jwt_local_hits.load(Ordering::Relaxed),
            jwt_rejected: self.jwt_rejected.load(Ordering::Relaxed),
            redis_hits,
            redis_misses,
            redis_errors,
            pubsub_invalidations,
            upstream_calls: self.upstream_calls.load(Ordering::Relaxed),
            denied: self.denied.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            cached_entries: self.cache.as_ref().map(|c| c.entry_count()).unwrap_or(0),
        }
    }

    /// Computes a BLAKE3 hash of the policy name and normalized cache key headers.
    /// Uses a stack buffer + single-chunk `blake3::hash` fast path (avoiding the 1.9 KiB
    /// `blake3::Hasher` state init on the common path). Raw tokens are never stored.
    fn compute_cache_key(&self, req_headers: &HeaderMap) -> [u8; 32] {
        let mut stack = [0u8; 1024];
        let mut pos = 0usize;
        let mut overflow = false;

        let mut push_slice = |s: &[u8]| {
            if !overflow && pos + s.len() <= stack.len() {
                stack[pos..pos + s.len()].copy_from_slice(s);
                pos += s.len();
            } else {
                overflow = true;
            }
        };

        push_slice(self.name.as_bytes());
        push_slice(&[0u8]);
        for h in &self.cache_key_headers {
            push_slice(h.as_str().as_bytes());
            push_slice(b":");
            if let Some(val) = req_headers.get(h) {
                push_slice(val.as_bytes());
            }
            push_slice(&[0u8]);
        }

        if !overflow {
            return *blake3::hash(&stack[..pos]).as_bytes();
        }

        let mut hasher = blake3::Hasher::new();
        hasher.update(self.name.as_bytes());
        hasher.update(&[0u8]);
        for h in &self.cache_key_headers {
            hasher.update(h.as_str().as_bytes());
            hasher.update(b":");
            if let Some(val) = req_headers.get(h) {
                hasher.update(val.as_bytes());
            }
            hasher.update(&[0u8]);
        }
        *hasher.finalize().as_bytes()
    }

    pub async fn verify(
        &self,
        req_headers: &HeaderMap,
        original_uri: &str,
        request_id: &HeaderValue,
        request_id_header: &HeaderName,
        upstreams: &UpstreamRegistry,
    ) -> AuthDecision {
        self.total_checks.inc();

        if let Some(cache) = &self.cache {
            let key = self.compute_cache_key(req_headers);

            // Tier 1 Fast Path: warm in-memory Moka hit (< 50µs, zero external I/O)
            if let Some(cached) = cache.get(&key).await {
                self.cache_hits.inc();
                return AuthDecision::Allow(self.build_cached_outcome(&cached));
            }

            // Box cold miss path so the hot verify() future stays compact on RAM hits
            Box::pin(self.verify_cache_miss(
                cache,
                key,
                req_headers,
                original_uri,
                request_id,
                request_id_header,
                upstreams,
            ))
            .await
        } else {
            Box::pin(self.verify_uncached(
                req_headers,
                original_uri,
                request_id,
                request_id_header,
                upstreams,
            ))
            .await
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn verify_cache_miss(
        &self,
        cache: &Cache<[u8; 32], Arc<VerifiedAuthContext>, IdentityBuildHasher>,
        key: [u8; 32],
        req_headers: &HeaderMap,
        original_uri: &str,
        request_id: &HeaderValue,
        request_id_header: &HeaderName,
        upstreams: &UpstreamRegistry,
    ) -> AuthDecision {
        // Singleflight coalescing: concurrent misses with identical key share 1 resolution
        let did_fetch = AtomicBool::new(false);
        let res = cache
            .try_get_with(key, async {
                did_fetch.store(true, Ordering::Relaxed);
                match self
                    .resolve_tiered(
                        req_headers,
                        original_uri,
                        request_id,
                        request_id_header,
                        upstreams,
                    )
                    .await
                {
                    Ok((mut ctx, cacheable)) => {
                        if cacheable && !ctx.ttl.is_zero() {
                            if self.hmac.is_none() {
                                ctx.prebaked_cached = Some(self.build_cached_outcome(&ctx));
                            }
                            Ok(Arc::new(ctx))
                        } else {
                            Err(AuthFetchError::Uncacheable(ctx))
                        }
                    }
                    Err(e) => Err(e),
                }
            })
            .await;

        match res {
            Ok(entry) => {
                if did_fetch.load(Ordering::Relaxed) {
                    AuthDecision::Allow(self.build_fresh_outcome(&entry))
                } else {
                    self.coalesced_hits.fetch_add(1, Ordering::Relaxed);
                    AuthDecision::Allow(self.build_cached_outcome(&entry))
                }
            }
            Err(arc_err) => match arc_err.as_ref() {
                AuthFetchError::Uncacheable(ctx) => {
                    AuthDecision::Allow(self.build_fresh_outcome(ctx))
                }
                AuthFetchError::Denied(denied) => {
                    self.denied.fetch_add(1, Ordering::Relaxed);
                    AuthDecision::Deny(denied.clone())
                }
                AuthFetchError::Upstream(msg) => {
                    self.errors.fetch_add(1, Ordering::Relaxed);
                    AuthDecision::UpstreamError(msg.clone())
                }
            },
        }
    }

    async fn verify_uncached(
        &self,
        req_headers: &HeaderMap,
        original_uri: &str,
        request_id: &HeaderValue,
        request_id_header: &HeaderName,
        upstreams: &UpstreamRegistry,
    ) -> AuthDecision {
        match self
            .resolve_tiered(
                req_headers,
                original_uri,
                request_id,
                request_id_header,
                upstreams,
            )
            .await
        {
            Ok((ctx, _)) => AuthDecision::Allow(self.build_fresh_outcome(&ctx)),
            Err(AuthFetchError::Uncacheable(ctx)) => {
                AuthDecision::Allow(self.build_fresh_outcome(&ctx))
            }
            Err(AuthFetchError::Denied(denied)) => {
                self.denied.fetch_add(1, Ordering::Relaxed);
                AuthDecision::Deny(denied)
            }
            Err(AuthFetchError::Upstream(msg)) => {
                self.errors.fetch_add(1, Ordering::Relaxed);
                AuthDecision::UpstreamError(msg)
            }
        }
    }

    /// 3-Tier auth resolution pipeline:
    /// Tier 2a: Local JWT/JWKS verification (standalone or fail-fast prefilter)
    /// Tier 2b: Direct Redis auth-context lookup (zero-PHP hit)
    /// Tier 3:  Upstream HTTP subrequest fallback (e.g., auth-service `/api/internal/verify`)
    async fn resolve_tiered(
        &self,
        req_headers: &HeaderMap,
        original_uri: &str,
        request_id: &HeaderValue,
        request_id_header: &HeaderName,
        upstreams: &UpstreamRegistry,
    ) -> std::result::Result<(VerifiedAuthContext, bool), AuthFetchError> {
        // --- Tier 2a: Local JWT / JWKS verification ---
        let mut jwt_verified: Option<JwtVerified> = None;
        if let Some(jwt) = &self.jwt {
            match jwt.verify(req_headers).await {
                Ok(v) => {
                    if jwt.mode == JwtMode::Standalone {
                        self.jwt_local_hits.fetch_add(1, Ordering::Relaxed);
                        let ttl = clamp_ttl(self.cache_ttl, v.remaining_ttl);
                        let expose_headers = vec![(X_AUTH_CACHE, jwt.cache_header_value.clone())];
                        return Ok((
                            VerifiedAuthContext {
                                inject_headers: v.headers,
                                expose_headers,
                                ttl,
                                prebaked_cached: None,
                                hmac_cached: RwLock::new(None),
                            },
                            !ttl.is_zero(),
                        ));
                    }
                    jwt_verified = Some(v);
                }
                Err(JwtError::MissingToken) => {
                    self.jwt_rejected.fetch_add(1, Ordering::Relaxed);
                    return Err(AuthFetchError::Denied(AuthDenied {
                        status: StatusCode::UNAUTHORIZED,
                        content_type: Some(HeaderValue::from_static("application/json")),
                        body: Bytes::from_static(
                            br#"{"error":"unauthorized","message":"Missing bearer token"}"#,
                        ),
                    }));
                }
                Err(JwtError::InvalidToken(reason)) => {
                    self.jwt_rejected.fetch_add(1, Ordering::Relaxed);
                    debug!(policy = %self.name, reason = %reason, "Local JWT verification rejected token");
                    return Err(AuthFetchError::Denied(AuthDenied {
                        status: StatusCode::UNAUTHORIZED,
                        content_type: Some(HeaderValue::from_static("application/json")),
                        body: Bytes::from_static(
                            br#"{"error":"invalid_token","message":"Invalid or expired token"}"#,
                        ),
                    }));
                }
                Err(JwtError::JwksUnavailable(msg)) => {
                    return Err(AuthFetchError::Upstream(msg));
                }
            }
        }

        let jwt_claims = jwt_verified.as_ref().map(|v| &v.claims);
        let jwt_rem_ttl = jwt_verified.as_ref().and_then(|v| v.remaining_ttl);

        // --- Tier 2b: Direct Redis auth-cache read ---
        if let Some(redis) = &self.redis {
            match redis.lookup(req_headers, jwt_claims).await {
                RedisLookupResult::Hit(hit) => {
                    let mut inject = jwt_verified
                        .as_ref()
                        .map(|v| v.headers.clone())
                        .unwrap_or_default();
                    merge_headers(&mut inject, hit.inject_headers);
                    let ttl = clamp_ttl(self.cache_ttl, jwt_rem_ttl);
                    let expose_headers = vec![(X_AUTH_CACHE, redis.cache_header_value.clone())];
                    return Ok((
                        VerifiedAuthContext {
                            inject_headers: inject,
                            expose_headers,
                            ttl,
                            prebaked_cached: None,
                            hmac_cached: RwLock::new(None),
                        },
                        !ttl.is_zero(),
                    ));
                }
                RedisLookupResult::Miss => {
                    if self.upstream_name.is_none() {
                        return Err(AuthFetchError::Denied(AuthDenied {
                            status: StatusCode::UNAUTHORIZED,
                            content_type: Some(HeaderValue::from_static("application/json")),
                            body: Bytes::from_static(br#"{"error":"unauthorized"}"#),
                        }));
                    }
                }
                RedisLookupResult::Error(e) => {
                    warn!(policy = %self.name, error = %e, "Direct Redis auth lookup failed; falling back");
                    if self.upstream_name.is_none() {
                        return Err(AuthFetchError::Upstream(e));
                    }
                }
            }
        }

        // --- Tier 3: Upstream HTTP subrequest fallback ---
        let Some(upstream_name) = &self.upstream_name else {
            return Err(AuthFetchError::Upstream(
                "No fallback auth upstream configured".into(),
            ));
        };
        let Some(path) = &self.path else {
            return Err(AuthFetchError::Upstream(
                "No fallback auth path configured".into(),
            ));
        };
        let Some(cluster) = upstreams.get(upstream_name) else {
            return Err(AuthFetchError::Upstream(format!(
                "Auth upstream '{upstream_name}' not found"
            )));
        };

        let (mut ctx, cacheable) = self
            .call_auth_upstream(
                cluster,
                upstream_name,
                path,
                req_headers,
                original_uri,
                request_id,
                request_id_header,
            )
            .await?;

        if let Some(jv) = &jwt_verified {
            let mut merged = jv.headers.clone();
            merge_headers(&mut merged, ctx.inject_headers);
            ctx.inject_headers = merged;
            ctx.ttl = clamp_ttl(ctx.ttl, jwt_rem_ttl);
        }

        // Optional async write-through to Redis so all gateway replicas share the warm context
        if cacheable {
            if let Some(redis) = &self.redis {
                if redis.write_through {
                    let redis_clone = Arc::clone(redis);
                    let headers_clone = req_headers.clone();
                    let claims_clone = jwt_claims.cloned();
                    let inject_clone = ctx.inject_headers.clone();
                    let ttl_clone = ctx.ttl;
                    tokio::spawn(async move {
                        redis_clone
                            .write_back(
                                &headers_clone,
                                claims_clone.as_ref(),
                                &inject_clone,
                                ttl_clone,
                            )
                            .await;
                    });
                }
            }
        }

        Ok((ctx, cacheable))
    }

    fn compute_remaining_strip(&self, inject: &[(HeaderName, HeaderValue)]) -> Vec<HeaderName> {
        self.strip_request_headers
            .iter()
            .filter(|h| !inject.iter().any(|(k, _)| k == *h))
            .cloned()
            .collect()
    }

    fn build_fresh_outcome(&self, ctx: &VerifiedAuthContext) -> Arc<AuthOutcome> {
        let mut inject = ctx.inject_headers.clone();
        self.append_static_and_hmac(&mut inject, None);
        let remaining_strip_headers = self.compute_remaining_strip(&inject);
        Arc::new(AuthOutcome {
            inject_headers: inject,
            expose_headers: ctx.expose_headers.clone(),
            remaining_strip_headers,
            from_gateway_cache: false,
        })
    }

    fn build_cached_outcome(&self, ctx: &VerifiedAuthContext) -> Arc<AuthOutcome> {
        if let Some(prebaked) = &ctx.prebaked_cached {
            return Arc::clone(prebaked);
        }
        if self.hmac.is_some() {
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            if let Some((cached_sec, outcome)) = ctx.hmac_cached.read().as_ref() {
                if *cached_sec == now_secs {
                    return Arc::clone(outcome);
                }
            }
            let mut inject = ctx.inject_headers.clone();
            self.append_static_and_hmac(&mut inject, Some(now_secs));
            let remaining_strip_headers = self.compute_remaining_strip(&inject);
            let expose = ctx
                .expose_headers
                .iter()
                .map(|(k, v)| {
                    if *k == X_AUTH_CACHE {
                        (k.clone(), self.gateway_cache_hit_value.clone())
                    } else {
                        (k.clone(), v.clone())
                    }
                })
                .collect();
            let outcome = Arc::new(AuthOutcome {
                inject_headers: inject,
                expose_headers: expose,
                remaining_strip_headers,
                from_gateway_cache: true,
            });
            *ctx.hmac_cached.write() = Some((now_secs, Arc::clone(&outcome)));
            return outcome;
        }
        let mut inject = ctx.inject_headers.clone();
        self.append_static_and_hmac(&mut inject, None);
        let remaining_strip_headers = self.compute_remaining_strip(&inject);
        let expose = ctx
            .expose_headers
            .iter()
            .map(|(k, v)| {
                if *k == X_AUTH_CACHE {
                    (k.clone(), self.gateway_cache_hit_value.clone())
                } else {
                    (k.clone(), v.clone())
                }
            })
            .collect();
        Arc::new(AuthOutcome {
            inject_headers: inject,
            expose_headers: expose,
            remaining_strip_headers,
            from_gateway_cache: true,
        })
    }

    fn append_static_and_hmac(
        &self,
        inject: &mut Vec<(HeaderName, HeaderValue)>,
        now_secs_override: Option<u64>,
    ) {
        for (k, v) in &self.static_inject_headers {
            inject.push((k.clone(), v.clone()));
        }
        if let Some(hmac_cfg) = &self.hmac {
            let now_secs = now_secs_override.unwrap_or_else(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs()
            });
            let ts_val = u64_to_header_value(now_secs);
            let mut mac =
                HmacSha256::new_from_slice(&hmac_cfg.secret).expect("HMAC accepts any key size");
            mac.update(ts_val.as_bytes());
            for name in &hmac_cfg.signed_headers {
                mac.update(b"\n");
                mac.update(name.as_str().as_bytes());
                mac.update(b":");
                if let Some((_, val)) = inject.iter().find(|(k, _)| k == name) {
                    mac.update(val.as_bytes());
                }
            }
            let sig_bytes = mac.finalize().into_bytes();
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let mut sig_hex = [0u8; 64];
            for (i, &b) in sig_bytes.iter().enumerate() {
                sig_hex[i * 2] = HEX[(b >> 4) as usize];
                sig_hex[i * 2 + 1] = HEX[(b & 0x0f) as usize];
            }
            inject.push((hmac_cfg.timestamp_header.clone(), ts_val));
            if let Ok(sig_val) = HeaderValue::from_bytes(&sig_hex) {
                inject.push((hmac_cfg.header.clone(), sig_val));
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn call_auth_upstream(
        &self,
        cluster: &UpstreamCluster,
        upstream_name: &str,
        path: &str,
        req_headers: &HeaderMap,
        original_uri: &str,
        request_id: &HeaderValue,
        request_id_header: &HeaderName,
    ) -> std::result::Result<(VerifiedAuthContext, bool), AuthFetchError> {
        self.upstream_calls.fetch_add(1, Ordering::Relaxed);

        let mut excluded: Option<usize> = None;
        let max_attempts = (cluster.retries + 1).min(cluster.node_count().max(1));

        for attempt in 0..max_attempts {
            let Some((node_idx, node)) = cluster.pick_node(excluded) else {
                return Err(AuthFetchError::Upstream(format!(
                    "No healthy nodes available for auth upstream '{upstream_name}'"
                )));
            };

            let _guard = node.enter_request();
            let started = Instant::now();

            let uri = format!("http://{}{}", node.authority, path);
            let mut builder = Request::builder()
                .method(self.method.clone())
                .uri(&uri)
                .header(request_id_header, request_id)
                .header(
                    &X_OXIDE_DEADLINE_MS,
                    u64_to_header_value((self.timeout.as_millis() as u64).max(1)),
                )
                .header(header::CONTENT_LENGTH, "0");

            for h in &self.forward_headers {
                if let Some(val) = req_headers.get(h) {
                    builder = builder.header(h, val);
                }
            }
            if let Some(orig_hdr) = &self.original_uri_header {
                if let Ok(val) = HeaderValue::from_str(original_uri) {
                    builder = builder.header(orig_hdr, val);
                }
            }

            let req = builder.body(ProxyBody::empty()).map_err(|e| {
                AuthFetchError::Upstream(format!("Failed to build auth request: {e}"))
            })?;

            let resp =
                match tokio::time::timeout(self.timeout, cluster.send_request(&node, req)).await {
                    Ok(Ok(resp)) => resp,
                    Ok(Err(e)) => {
                        node.record_error(&cluster.circuit_breaker);
                        warn!(
                            policy = %self.name,
                            upstream = %node.url,
                            attempt,
                            error = %e,
                            "Auth subrequest transport error"
                        );
                        excluded = Some(node_idx);
                        if attempt + 1 < max_attempts {
                            continue;
                        }
                        return Err(AuthFetchError::Upstream(format!(
                            "Auth upstream request failed: {e}"
                        )));
                    }
                    Err(_) => {
                        node.record_error(&cluster.circuit_breaker);
                        warn!(
                            policy = %self.name,
                            upstream = %node.url,
                            timeout_ms = self.timeout.as_millis() as u64,
                            "Auth subrequest timed out"
                        );
                        excluded = Some(node_idx);
                        if attempt + 1 < max_attempts {
                            continue;
                        }
                        return Err(AuthFetchError::Upstream("Auth upstream timed out".into()));
                    }
                };

            if let Some(load) = resp
                .headers()
                .get(&X_OXIDE_LOAD)
                .and_then(|v| v.to_str().ok())
            {
                node.apply_inband_load_header(load);
            }
            let status = resp.status();
            let resp_headers = resp.headers().clone();

            if status == StatusCode::SERVICE_UNAVAILABLE && attempt + 1 < max_attempts {
                node.mark_draining();
                excluded = Some(node_idx);
                continue;
            }

            if status.is_success() {
                node.record_success(started.elapsed());
                let (cacheable, ttl) = self.compute_ttl(&resp_headers);

                // Drain remaining body frames so Hyper reuses the keep-alive / h2c stream
                if !resp.body().is_end_stream() {
                    let mut body = resp.into_body();
                    let _ = tokio::time::timeout(Duration::from_millis(100), async {
                        while let Some(Ok(_)) = body.frame().await {}
                    })
                    .await;
                }

                let mut inject_headers = Vec::with_capacity(self.copy_response_headers.len());
                for (src, dst) in &self.copy_response_headers {
                    if let Some(val) = resp_headers.get(src) {
                        inject_headers.push((dst.clone(), val.clone()));
                    }
                }

                let mut expose_headers = Vec::with_capacity(self.expose_response_headers.len());
                for (src, dst) in &self.expose_response_headers {
                    if let Some(val) = resp_headers.get(src) {
                        expose_headers.push((dst.clone(), val.clone()));
                    }
                }

                debug!(
                    policy = %self.name,
                    cacheable,
                    ttl_secs = ttl.as_secs(),
                    "Auth subrequest succeeded"
                );
                return Ok((
                    VerifiedAuthContext {
                        inject_headers,
                        expose_headers,
                        ttl,
                        prebaked_cached: None,
                        hmac_cached: RwLock::new(None),
                    },
                    cacheable,
                ));
            }

            if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
                node.record_success(started.elapsed());
                let content_type = resp_headers.get(header::CONTENT_TYPE).cloned();
                let body = if self.passthrough_error_body {
                    match tokio::time::timeout(
                        Duration::from_millis(500),
                        resp.into_body().collect(),
                    )
                    .await
                    {
                        Ok(Ok(collected)) => collected.to_bytes(),
                        _ => default_auth_error_body(status),
                    }
                } else {
                    default_auth_error_body(status)
                };
                return Err(AuthFetchError::Denied(AuthDenied {
                    status,
                    content_type,
                    body,
                }));
            }

            node.record_error(&cluster.circuit_breaker);
            return Err(AuthFetchError::Upstream(format!(
                "Auth upstream returned unexpected status {}",
                status.as_u16()
            )));
        }

        Err(AuthFetchError::Upstream(
            "Exhausted auth upstream retries".into(),
        ))
    }

    fn compute_ttl(&self, resp_headers: &HeaderMap) -> (bool, Duration) {
        if self.cache_ttl.is_zero() {
            return (false, Duration::ZERO);
        }
        if !self.respect_cache_control {
            return (true, self.cache_ttl);
        }

        let Some(cc) = resp_headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
        else {
            return (true, self.cache_ttl);
        };

        let mut max_age: Option<u64> = None;
        for directive in cc.split(',').map(|s| s.trim()) {
            if directive.eq_ignore_ascii_case("no-store")
                || directive.eq_ignore_ascii_case("no-cache")
            {
                self.record_cache_control_skip(cc);
                return (false, Duration::ZERO);
            }
            if let Some(rest) = directive
                .strip_prefix("max-age=")
                .or_else(|| directive.strip_prefix("MAX-AGE="))
            {
                if let Ok(secs) = rest.trim_matches('"').parse::<u64>() {
                    max_age = Some(secs);
                }
            }
        }

        match max_age {
            Some(0) => {
                self.record_cache_control_skip(cc);
                (false, Duration::ZERO)
            }
            Some(secs) => (true, Duration::from_secs(secs).min(self.cache_ttl)),
            None => (true, self.cache_ttl),
        }
    }

    fn record_cache_control_skip(&self, cache_control: &str) {
        self.cache_skipped_cache_control
            .fetch_add(1, Ordering::Relaxed);
        if !self.warned_cache_control_skip.swap(true, Ordering::Relaxed) {
            warn!(
                policy = %self.name,
                cache_control = %cache_control,
                "Auth upstream returned non-cacheable Cache-Control; skipping gateway Moka cache. \
                 Note: Laravel/Symfony sends 'no-cache, private' by default — set \
                 `respect_cache_control = false` in [auth.{}] or return `Cache-Control: private, max-age=N` to enable caching.",
                self.name
            );
        }
    }
}

fn clamp_ttl(configured: Duration, jwt_remaining: Option<Duration>) -> Duration {
    match jwt_remaining {
        Some(rem) => configured.min(rem),
        None => configured,
    }
}

fn merge_headers(
    base: &mut Vec<(HeaderName, HeaderValue)>,
    overrides: Vec<(HeaderName, HeaderValue)>,
) {
    for (k, v) in overrides {
        if let Some(existing) = base.iter_mut().find(|(ek, _)| *ek == k) {
            existing.1 = v;
        } else {
            base.push((k, v));
        }
    }
}

fn compile_hmac(cfg: &HmacSignatureConfig) -> Result<CompiledHmac> {
    if cfg.secret.is_empty() {
        return Err(anyhow!("HMAC secret cannot be empty"));
    }
    let header = HeaderName::from_str(&cfg.header)?;
    let timestamp_header = HeaderName::from_str(&cfg.timestamp_header)?;
    let signed_headers = cfg
        .signed_headers
        .iter()
        .map(|h| HeaderName::from_str(h))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(CompiledHmac {
        header,
        timestamp_header,
        secret: cfg.secret.as_bytes().to_vec(),
        signed_headers,
    })
}

fn default_auth_error_body(status: StatusCode) -> Bytes {
    if status == StatusCode::UNAUTHORIZED {
        Bytes::from_static(br#"{"error":"unauthorized"}"#)
    } else {
        Bytes::from_static(br#"{"error":"forbidden"}"#)
    }
}

fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = s.as_bytes();
    for i in 0..32 {
        let hi = (bytes[i * 2] as char).to_digit(16)?;
        let lo = (bytes[i * 2 + 1] as char).to_digit(16)?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

pub struct AuthRegistry {
    policies: HashMap<String, Arc<CompiledAuthPolicy>>,
}

impl AuthRegistry {
    pub fn build(configs: &BTreeMap<String, AuthPolicyConfig>) -> Result<Self> {
        let mut policies = HashMap::with_capacity(configs.len());
        for (name, cfg) in configs {
            policies.insert(
                name.clone(),
                Arc::new(CompiledAuthPolicy::compile(name.clone(), cfg)?),
            );
        }
        Ok(Self { policies })
    }

    pub fn spawn_background_tasks(&self, shutdown_rx: watch::Receiver<bool>) {
        for policy in self.policies.values() {
            policy.spawn_background_tasks(shutdown_rx.clone());
        }
    }

    #[inline]
    pub fn get(&self, name: &str) -> Option<&Arc<CompiledAuthPolicy>> {
        self.policies.get(name)
    }

    pub fn purge_all(&self) {
        for policy in self.policies.values() {
            policy.purge_cache();
        }
    }

    pub fn stats(&self) -> BTreeMap<String, AuthPolicyStats> {
        self.policies
            .iter()
            .map(|(k, v)| (k.clone(), v.stats()))
            .collect()
    }
}
