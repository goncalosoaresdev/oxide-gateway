use crate::config::RedisAuthConfig;
use crate::jwt::{json_value_to_header_string, lookup_json_path};
use anyhow::{Context, Result};
use futures_util::StreamExt;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use redis::aio::ConnectionManager;
use redis::AsyncCommands;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, OnceCell};
use tracing::{debug, info, warn};

#[derive(Debug, Clone)]
pub struct RedisAuthHit {
    pub inject_headers: Vec<(HeaderName, HeaderValue)>,
}

#[derive(Debug)]
pub enum RedisLookupResult {
    Hit(RedisAuthHit),
    Miss,
    Error(String),
}

enum KeySegment {
    Literal(String),
    TokenSha256,
    TokenBlake3,
    Header(HeaderName),
    JwtClaim(String),
}

pub struct CompiledRedisAuth {
    pub url: String,
    pub key_template: String,
    key_segments: Vec<KeySegment>,
    pub timeout: Duration,
    pub json_headers: Vec<(String, HeaderName)>,
    pub cache_header_value: HeaderValue,
    pub write_through: bool,
    pub write_ttl_secs: u64,
    pub invalidation_channel: Option<String>,
    pub token_header: HeaderName,
    client: redis::Client,
    conn: OnceCell<ConnectionManager>,
    pub hits: AtomicU64,
    pub misses: AtomicU64,
    pub errors: AtomicU64,
    pub invalidations: AtomicU64,
}

impl CompiledRedisAuth {
    pub fn compile(cfg: &RedisAuthConfig) -> Result<Arc<Self>> {
        let client = redis::Client::open(cfg.url.as_str())
            .with_context(|| format!("Invalid Redis URL '{}'", cfg.url))?;
        let json_headers = cfg
            .json_headers
            .iter()
            .map(|(field, hdr)| Ok((field.clone(), HeaderName::from_str(hdr)?)))
            .collect::<Result<Vec<_>>>()?;
        let cache_header_value = HeaderValue::from_str(&cfg.cache_header_value)?;
        let token_header = HeaderName::from_str(&cfg.token_header)?;
        let key_segments = compile_key_template(&cfg.key_template);

        Ok(Arc::new(Self {
            url: cfg.url.clone(),
            key_template: cfg.key_template.clone(),
            key_segments,
            timeout: Duration::from_millis(cfg.timeout_ms.max(10)),
            json_headers,
            cache_header_value,
            write_through: cfg.write_through,
            write_ttl_secs: cfg.write_ttl_secs.max(1),
            invalidation_channel: cfg.invalidation_channel.clone(),
            token_header,
            client,
            conn: OnceCell::new(),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            invalidations: AtomicU64::new(0),
        }))
    }

    async fn get_conn(&self) -> std::result::Result<ConnectionManager, String> {
        let res = self
            .conn
            .get_or_try_init(|| async {
                tokio::time::timeout(self.timeout, ConnectionManager::new(self.client.clone()))
                    .await
                    .map_err(|_| "Redis connect timed out".to_string())?
                    .map_err(|e| format!("Redis connect failed: {e}"))
            })
            .await?;
        Ok(res.clone())
    }

    /// Renders pre-compiled `key_template` using request headers and optional verified JWT claims.
    /// Supported placeholders: `{token_sha256}`, `{token_blake3}`, `{header:<name>}`, `{jwt:<claim>}`.
    pub fn render_key(
        &self,
        req_headers: &HeaderMap,
        jwt_claims: Option<&Value>,
    ) -> Option<String> {
        let mut out = String::with_capacity(self.key_template.len() + 64);
        for seg in &self.key_segments {
            match seg {
                KeySegment::Literal(lit) => out.push_str(lit),
                KeySegment::TokenSha256 => {
                    let token = extract_bearer_or_raw(req_headers, &self.token_header)?;
                    let digest = Sha256::digest(token.as_bytes());
                    push_hex_lower(&mut out, &digest);
                }
                KeySegment::TokenBlake3 => {
                    let token = extract_bearer_or_raw(req_headers, &self.token_header)?;
                    let digest = blake3::hash(token.as_bytes());
                    out.push_str(digest.to_hex().as_str());
                }
                KeySegment::Header(hn) => {
                    if let Some(val) = req_headers.get(hn).and_then(|v| v.to_str().ok()) {
                        out.push_str(val.trim());
                    }
                }
                KeySegment::JwtClaim(claim) => {
                    let val = jwt_claims.and_then(|c| lookup_json_path(c, claim))?;
                    let s = json_value_to_header_string(val)?;
                    out.push_str(&s);
                }
            }
        }
        Some(out)
    }

    pub async fn lookup(
        &self,
        req_headers: &HeaderMap,
        jwt_claims: Option<&Value>,
    ) -> RedisLookupResult {
        let Some(key) = self.render_key(req_headers, jwt_claims) else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return RedisLookupResult::Miss;
        };

        let mut conn = match self.get_conn().await {
            Ok(c) => c,
            Err(e) => {
                self.errors.fetch_add(1, Ordering::Relaxed);
                return RedisLookupResult::Error(e);
            }
        };

        let raw: Option<String> =
            match tokio::time::timeout(self.timeout, conn.get::<_, Option<String>>(&key)).await {
                Ok(Ok(val)) => val,
                Ok(Err(e)) => {
                    self.errors.fetch_add(1, Ordering::Relaxed);
                    return RedisLookupResult::Error(format!("Redis GET error: {e}"));
                }
                Err(_) => {
                    self.errors.fetch_add(1, Ordering::Relaxed);
                    return RedisLookupResult::Error("Redis GET timed out".into());
                }
            };

        let Some(payload_str) = raw else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return RedisLookupResult::Miss;
        };

        let parsed: Value = match serde_json::from_str(&payload_str) {
            Ok(v) => v,
            Err(e) => {
                self.errors.fetch_add(1, Ordering::Relaxed);
                warn!(key = %key, error = %e, "Invalid JSON in Redis auth cache entry");
                return RedisLookupResult::Miss;
            }
        };

        let mut inject_headers = Vec::with_capacity(self.json_headers.len());
        for (field, dst_header) in &self.json_headers {
            if let Some(val) = lookup_json_path(&parsed, field) {
                if let Some(s) = json_value_to_header_string(val) {
                    if let Ok(hv) = HeaderValue::from_str(&s) {
                        inject_headers.push((dst_header.clone(), hv));
                    }
                }
            }
        }

        self.hits.fetch_add(1, Ordering::Relaxed);
        debug!(key = %key, headers = inject_headers.len(), "Redis auth cache HIT");
        RedisLookupResult::Hit(RedisAuthHit { inject_headers })
    }

    /// Best-effort write-through to Redis after an `auth-service` fallback hit so all
    /// gateway replicas immediately share the verified context.
    pub async fn write_back(
        &self,
        req_headers: &HeaderMap,
        jwt_claims: Option<&Value>,
        inject_headers: &[(HeaderName, HeaderValue)],
        ttl: Duration,
    ) {
        if !self.write_through {
            return;
        }
        let Some(key) = self.render_key(req_headers, jwt_claims) else {
            return;
        };

        let mut obj = serde_json::Map::new();
        for (field, dst_header) in &self.json_headers {
            if let Some((_, val)) = inject_headers.iter().find(|(k, _)| k == dst_header) {
                if let Ok(s) = val.to_str() {
                    obj.insert(field.clone(), Value::String(s.to_string()));
                }
            }
        }
        if obj.is_empty() {
            return;
        }

        let Ok(payload) = serde_json::to_string(&Value::Object(obj)) else {
            return;
        };
        let ttl_secs = if ttl.as_secs() > 0 {
            ttl.as_secs().min(self.write_ttl_secs)
        } else {
            self.write_ttl_secs
        };

        let Ok(mut conn) = self.get_conn().await else {
            return;
        };
        let _ = tokio::time::timeout(
            self.timeout,
            conn.set_ex::<_, _, ()>(&key, payload, ttl_secs),
        )
        .await;
    }

    /// Spawns a resilient background Redis Pub/Sub subscriber for real-time local Moka cache
    /// invalidation across all gateway replicas.
    pub fn spawn_invalidation_listener<F>(
        self: &Arc<Self>,
        policy_name: String,
        mut shutdown_rx: watch::Receiver<bool>,
        on_invalidate: F,
    ) where
        F: Fn(&str) + Send + Sync + 'static,
    {
        let Some(channel) = self.invalidation_channel.clone() else {
            return;
        };
        let this = Arc::clone(self);

        tokio::spawn(async move {
            let mut backoff = Duration::from_millis(250);
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }

                let pubsub_res = this.client.get_async_pubsub().await;
                let mut pubsub = match pubsub_res {
                    Ok(ps) => {
                        backoff = Duration::from_millis(250);
                        ps
                    }
                    Err(e) => {
                        warn!(
                            policy = %policy_name,
                            channel = %channel,
                            error = %e,
                            "Redis Pub/Sub connect failed; retrying"
                        );
                        tokio::select! {
                            _ = shutdown_rx.changed() => break,
                            _ = tokio::time::sleep(backoff) => {}
                        }
                        backoff = (backoff * 2).min(Duration::from_secs(10));
                        continue;
                    }
                };

                if let Err(e) = pubsub.subscribe(&channel).await {
                    warn!(policy = %policy_name, channel = %channel, error = %e, "Redis SUBSCRIBE failed");
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        _ = tokio::time::sleep(backoff) => {}
                    }
                    continue;
                }

                info!(
                    policy = %policy_name,
                    channel = %channel,
                    "Subscribed to Redis auth cache invalidation channel"
                );

                let mut stream = pubsub.on_message();
                loop {
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                return;
                            }
                        }
                        msg = stream.next() => {
                            match msg {
                                Some(m) => {
                                    if let Ok(payload) = m.get_payload::<String>() {
                                        this.invalidations.fetch_add(1, Ordering::Relaxed);
                                        debug!(
                                            policy = %policy_name,
                                            payload = %payload,
                                            "Received Redis cache invalidation event"
                                        );
                                        on_invalidate(payload.trim());
                                    }
                                }
                                None => {
                                    warn!(
                                        policy = %policy_name,
                                        channel = %channel,
                                        "Redis Pub/Sub stream ended; reconnecting"
                                    );
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        });
    }
}

fn extract_bearer_or_raw<'a>(headers: &'a HeaderMap, header_name: &HeaderName) -> Option<&'a str> {
    let raw = headers.get(header_name)?.to_str().ok()?.trim();
    if raw.is_empty() {
        return None;
    }
    if raw.len() > 7 && raw[..7].eq_ignore_ascii_case("bearer ") {
        let tok = raw[7..].trim();
        if tok.is_empty() {
            None
        } else {
            Some(tok)
        }
    } else {
        Some(raw)
    }
}

fn compile_key_template(template: &str) -> Vec<KeySegment> {
    let mut segments = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        if start > 0 {
            segments.push(KeySegment::Literal(rest[..start].to_string()));
        }
        let after = &rest[start + 1..];
        let Some(end) = after.find('}') else {
            segments.push(KeySegment::Literal(rest[start..].to_string()));
            return segments;
        };
        let expr = &after[..end];
        match expr {
            "token_sha256" => segments.push(KeySegment::TokenSha256),
            "token_blake3" => segments.push(KeySegment::TokenBlake3),
            _ if expr.starts_with("header:") => {
                let hname = &expr["header:".len()..];
                if let Ok(hn) = HeaderName::from_str(hname) {
                    segments.push(KeySegment::Header(hn));
                }
            }
            _ if expr.starts_with("jwt:") => {
                let claim = &expr["jwt:".len()..];
                segments.push(KeySegment::JwtClaim(claim.to_string()));
            }
            _ => segments.push(KeySegment::Literal(format!("{{{expr}}}"))),
        }
        rest = &after[end + 1..];
    }
    if !rest.is_empty() {
        segments.push(KeySegment::Literal(rest.to_string()));
    }
    segments
}

fn push_hex_lower(out: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
}
