use crate::body::ProxyBody;
use crate::config::{RouteCacheConfig, RouteConfig};
use crate::util::{
    u64_to_header_value, FxBuildHasher, IdentityBuildHasher, ShardedCounter, X_GATEWAY_CACHE,
};
use bytes::Bytes;
use flate2::write::GzEncoder;
use flate2::Compression;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Response, StatusCode};
use moka::future::Cache;
use moka::Expiry;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::future::Future;
use std::io::Write;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::OnceCell;
use xxhash_rust::xxh3::{xxh3_128, Xxh3};

pub const COMPRESS_MIN_BYTES: usize = 256;
const OFFLOAD_COMPRESS_MIN_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientEncoding {
    Identity,
    Gzip,
    Zstd,
}

#[derive(Debug, Clone, Copy)]
pub struct CacheTtlPolicy {
    pub fresh_ttl: Duration,
    pub swr_ttl: Duration,
    pub sie_ttl: Duration,
}

pub enum EdgeCacheLookup {
    /// Entry is still fresh (`now <= fresh_until`) — serve immediately (`HIT`).
    Fresh(Arc<CachedResponse>),
    /// Entry is within its `stale-while-revalidate` window — serve immediately (`STALE`),
    /// and if `trigger_refresh` is true, spawn 1 background singleflight refresh task.
    StaleRevalidate {
        entry: Arc<CachedResponse>,
        trigger_refresh: bool,
    },
    /// Entry is past SWR but within its `stale-if-error` window — attempt foreground fetch,
    /// falling back to this entry on 5xx / timeout / transport error (`STALE-IF-ERROR`).
    StaleErrorFallback(Arc<CachedResponse>),
    /// Entry not in cache.
    Miss,
}

pub enum EdgeCacheOutcome {
    Hit(Arc<CachedResponse>),
    Coalesced(Arc<CachedResponse>),
    MissCached(Arc<CachedResponse>),
}

type CompressedVariant = Option<(Bytes, HeaderValue)>;

pub struct CachedResponse {
    pub status: StatusCode,
    /// Pre-built response `HeaderMap` (already contains ETag and Vary if compressible,
    /// without Content-Length) so cache HITs copy a pre-hashed map in one `clone()`.
    pub base_headers: HeaderMap,
    pub body: Bytes,
    pub identity_len: HeaderValue,
    pub etag: Option<HeaderValue>,
    pub fresh_until: Instant,
    pub swr_until: Instant,
    pub sie_until: Instant,
    pub moka_ttl: Duration,
    pub compressible: bool,
    revalidating: AtomicBool,
    zstd_body: OnceCell<CompressedVariant>,
    gzip_body: OnceCell<CompressedVariant>,
}

impl CachedResponse {
    pub fn new(
        status: StatusCode,
        headers: Vec<(HeaderName, HeaderValue)>,
        body: Bytes,
        policy: CacheTtlPolicy,
        allow_compress: bool,
    ) -> Self {
        let now = Instant::now();
        let fresh_until = now + policy.fresh_ttl;
        let swr_until = fresh_until + policy.swr_ttl;
        let sie_until = fresh_until + policy.sie_ttl;
        let moka_ttl = policy.fresh_ttl + policy.swr_ttl.max(policy.sie_ttl);

        let already_encoded = headers.iter().any(|(k, _)| k == header::CONTENT_ENCODING);
        let content_type = headers
            .iter()
            .find(|(k, _)| k == header::CONTENT_TYPE)
            .and_then(|(_, v)| v.to_str().ok())
            .unwrap_or("");
        let compressible = allow_compress
            && !already_encoded
            && body.len() >= COMPRESS_MIN_BYTES
            && is_compressible_content_type(content_type);

        let existing_etag = headers
            .iter()
            .find(|(k, _)| k == header::ETAG)
            .map(|(_, v)| v.clone());
        let etag = existing_etag.or_else(|| {
            let hash = xxh3_128(&body);
            let mut hex_buf = [0u8; 20];
            hex_buf[0] = b'W';
            hex_buf[1] = b'/';
            hex_buf[2] = b'"';
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let hbytes = hash.to_be_bytes();
            for i in 0..8 {
                hex_buf[3 + i * 2] = HEX[(hbytes[i] >> 4) as usize];
                hex_buf[3 + i * 2 + 1] = HEX[(hbytes[i] & 0x0f) as usize];
            }
            hex_buf[19] = b'"';
            HeaderValue::from_bytes(&hex_buf).ok()
        });

        let mut base_headers = HeaderMap::with_capacity(headers.len() + 6);
        for (k, v) in headers {
            if k == header::CONTENT_LENGTH {
                continue;
            }
            base_headers.append(k, v);
        }
        if compressible && !base_headers.contains_key(header::VARY) {
            base_headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
        }
        if let Some(et) = &etag {
            if !base_headers.contains_key(header::ETAG) {
                base_headers.insert(header::ETAG, et.clone());
            }
        }

        let identity_len = u64_to_header_value(body.len() as u64);

        Self {
            status,
            base_headers,
            body,
            identity_len,
            etag,
            fresh_until,
            swr_until,
            sie_until,
            moka_ttl,
            compressible,
            revalidating: AtomicBool::new(false),
            zstd_body: OnceCell::new(),
            gzip_body: OnceCell::new(),
        }
    }

    /// Resets the singleflight revalidation flag if a background refresh failed so a later
    /// request can retry revalidation.
    #[inline]
    pub fn clear_revalidating(&self) {
        self.revalidating.store(false, Ordering::Release);
    }

    #[inline]
    async fn zstd_variant(&self) -> Option<&(Bytes, HeaderValue)> {
        if !self.compressible {
            return None;
        }
        if let Some(cached) = self.zstd_body.get() {
            return cached.as_ref();
        }
        self.zstd_body
            .get_or_init(|| async {
                let raw = self.body.clone();
                let compressed = if raw.len() >= OFFLOAD_COMPRESS_MIN_BYTES {
                    tokio::task::spawn_blocking(move || compress_zstd(&raw))
                        .await
                        .ok()
                        .flatten()
                } else {
                    compress_zstd(&raw)
                };
                compressed.map(|b| {
                    let len = u64_to_header_value(b.len() as u64);
                    (b, len)
                })
            })
            .await
            .as_ref()
    }

    #[inline]
    async fn gzip_variant(&self) -> Option<&(Bytes, HeaderValue)> {
        if !self.compressible {
            return None;
        }
        if let Some(cached) = self.gzip_body.get() {
            return cached.as_ref();
        }
        self.gzip_body
            .get_or_init(|| async {
                let raw = self.body.clone();
                let compressed = if raw.len() >= OFFLOAD_COMPRESS_MIN_BYTES {
                    tokio::task::spawn_blocking(move || compress_gzip(&raw))
                        .await
                        .ok()
                        .flatten()
                } else {
                    compress_gzip(&raw)
                };
                compressed.map(|b| {
                    let len = u64_to_header_value(b.len() as u64);
                    (b, len)
                })
            })
            .await
            .as_ref()
    }
}

struct EdgeCacheExpiry;

impl Expiry<u128, Arc<CachedResponse>> for EdgeCacheExpiry {
    fn expire_after_create(
        &self,
        _key: &u128,
        value: &Arc<CachedResponse>,
        _created_at: Instant,
    ) -> Option<Duration> {
        Some(value.moka_ttl)
    }
}

pub struct RouteEdgeCache {
    pub default_ttl: Duration,
    pub default_swr: Duration,
    pub default_sie: Duration,
    pub max_body_bytes: usize,
    pub cache_authenticated: bool,
    pub vary_headers: Vec<HeaderName>,
    pub compress: bool,
    cache: Cache<u128, Arc<CachedResponse>, IdentityBuildHasher>,
    /// Inverted surrogate-key index (`tag -> cache keys`) for O(1) surgical `X-Oxide-Purge-Tags` eviction.
    tag_index: RwLock<HashMap<Box<str>, Vec<u128>, FxBuildHasher>>,
    pub hits: ShardedCounter,
    pub stale_hits: ShardedCounter,
    pub coalesced_hits: AtomicU64,
    pub misses: AtomicU64,
    pub tag_purges: AtomicU64,
}

impl RouteEdgeCache {
    pub fn new(cfg: &RouteCacheConfig) -> Self {
        let vary_headers = cfg
            .vary_headers
            .iter()
            .filter_map(|h| HeaderName::from_str(h).ok())
            .collect();
        let cache = Cache::builder()
            .max_capacity(cfg.max_entries.max(100))
            .expire_after(EdgeCacheExpiry)
            .build_with_hasher(IdentityBuildHasher);
        Self {
            default_ttl: Duration::from_secs(cfg.ttl_secs.max(1)),
            default_swr: Duration::from_secs(cfg.stale_while_revalidate_secs),
            default_sie: Duration::from_secs(cfg.stale_if_error_secs),
            max_body_bytes: cfg.max_body_bytes,
            cache_authenticated: cfg.cache_authenticated,
            vary_headers,
            compress: cfg.compress,
            cache,
            tag_index: RwLock::new(HashMap::with_hasher(FxBuildHasher)),
            hits: ShardedCounter::new(),
            stale_hits: ShardedCounter::new(),
            coalesced_hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            tag_purges: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn is_request_eligible(&self, method: &Method, headers: &HeaderMap) -> bool {
        if method != Method::GET && method != Method::HEAD {
            return false;
        }
        if !self.cache_authenticated
            && (headers.contains_key(header::AUTHORIZATION) || headers.contains_key(header::COOKIE))
        {
            return false;
        }
        if let Some(cc) = headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
        {
            if cc.split(',').any(|d| {
                let t = d.trim();
                t.eq_ignore_ascii_case("no-store") || t.eq_ignore_ascii_case("no-cache")
            }) {
                return false;
            }
        }
        true
    }

    /// Computes a fast 128-bit XXH3 cache key without requiring prior mutation of `headers`.
    pub fn compute_key(
        &self,
        host: Option<&HeaderValue>,
        path_and_query: &str,
        headers: &HeaderMap,
        auth_inject: Option<&[(HeaderName, HeaderValue)]>,
        route_add: Option<&[(HeaderName, HeaderValue)]>,
    ) -> u128 {
        let mut stack = [0u8; 512];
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

        if let Some(h) = host {
            push_slice(h.as_bytes());
        }
        push_slice(&[0u8]);
        push_slice(path_and_query.as_bytes());
        push_slice(&[0u8]);

        for name in &self.vary_headers {
            push_slice(name.as_str().as_bytes());
            push_slice(b":");
            let val = route_add
                .and_then(|list| list.iter().rev().find(|(k, _)| k == name).map(|(_, v)| v))
                .or_else(|| {
                    auth_inject
                        .and_then(|list| list.iter().rev().find(|(k, _)| k == name).map(|(_, v)| v))
                })
                .or_else(|| headers.get(name));
            if let Some(v) = val {
                push_slice(v.as_bytes());
            }
            push_slice(&[0u8]);
        }

        if !overflow {
            return xxh3_128(&stack[..pos]);
        }

        let mut hasher = Xxh3::new();
        if let Some(h) = host {
            hasher.update(h.as_bytes());
        }
        hasher.update(&[0u8]);
        hasher.update(path_and_query.as_bytes());
        hasher.update(&[0u8]);
        for name in &self.vary_headers {
            hasher.update(name.as_str().as_bytes());
            hasher.update(b":");
            let val = route_add
                .and_then(|list| list.iter().rev().find(|(k, _)| k == name).map(|(_, v)| v))
                .or_else(|| {
                    auth_inject
                        .and_then(|list| list.iter().rev().find(|(k, _)| k == name).map(|(_, v)| v))
                })
                .or_else(|| headers.get(name));
            if let Some(v) = val {
                hasher.update(v.as_bytes());
            }
            hasher.update(&[0u8]);
        }
        hasher.digest128()
    }

    /// Fast-path warm RAM lookup executed before request header sanitization/mutation,
    /// supporting Fresh HIT, Stale-While-Revalidate (`STALE`), and Stale-If-Error fallback.
    #[inline]
    pub async fn lookup_fast(&self, key: u128, now: Instant) -> EdgeCacheLookup {
        let Some(entry) = self.cache.get(&key).await else {
            return EdgeCacheLookup::Miss;
        };
        if now <= entry.fresh_until {
            self.hits.inc();
            return EdgeCacheLookup::Fresh(entry);
        }
        if now <= entry.swr_until {
            self.stale_hits.inc();
            let trigger_refresh = !entry.revalidating.swap(true, Ordering::AcqRel);
            return EdgeCacheLookup::StaleRevalidate {
                entry,
                trigger_refresh,
            };
        }
        if now <= entry.sie_until {
            return EdgeCacheLookup::StaleErrorFallback(entry);
        }
        EdgeCacheLookup::Miss
    }

    /// Replaces a cache entry after a background SWR refresh or foreground revalidation.
    pub async fn insert_entry(&self, key: u128, entry: Arc<CachedResponse>) {
        self.cache.insert(key, entry).await;
    }

    #[inline]
    pub fn record_stale_error_serve(&self) {
        self.stale_hits.inc();
    }

    /// Singleflight cache lookup: returns warm RAM HIT immediately, or coalesces concurrent
    /// misses for the exact same cache key into a single upstream OxidePHP call.
    pub async fn get_or_fetch<F, Fut>(
        &self,
        key: u128,
        now: Instant,
        fetch_fn: F,
    ) -> std::result::Result<EdgeCacheOutcome, Arc<std::sync::Mutex<Option<Response<ProxyBody>>>>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<
            Output = std::result::Result<
                Arc<CachedResponse>,
                std::sync::Mutex<Option<Response<ProxyBody>>>,
            >,
        >,
    {
        if let Some(entry) = self.cache.get(&key).await {
            if now <= entry.fresh_until {
                self.hits.inc();
                return Ok(EdgeCacheOutcome::Hit(entry));
            }
            // Expired past fresh_until (e.g., stale-if-error window): invalidate so
            // `try_get_with` runs a singleflight foreground refresh instead of returning stale.
            self.cache.invalidate(&key).await;
        }

        let did_fetch = AtomicBool::new(false);
        let res = self
            .cache
            .try_get_with(key, async {
                did_fetch.store(true, Ordering::Relaxed);
                fetch_fn().await
            })
            .await;

        match res {
            Ok(entry) => {
                if did_fetch.load(Ordering::Relaxed) {
                    self.misses.fetch_add(1, Ordering::Relaxed);
                    Ok(EdgeCacheOutcome::MissCached(entry))
                } else {
                    self.coalesced_hits.fetch_add(1, Ordering::Relaxed);
                    Ok(EdgeCacheOutcome::Coalesced(entry))
                }
            }
            Err(arc_bypass) => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                Err(arc_bypass)
            }
        }
    }

    /// Registers comma-separated surrogate keys from `X-Oxide-Cache-Tags` against `key`.
    pub fn register_tags(&self, key: u128, raw_tags: &str) {
        let mut idx = self.tag_index.write();
        for tag in raw_tags
            .split(',')
            .map(|t| t.trim())
            .filter(|t| !t.is_empty() && t.len() <= 128)
            .take(64)
        {
            if let Some(keys) = idx.get_mut(tag) {
                if !keys.contains(&key) {
                    keys.push(key);
                }
            } else {
                idx.insert(Box::from(tag), vec![key]);
            }
        }
    }

    /// Surgically evicts all entries tagged with any tag in `tags` (or full purge on `"*"`).
    pub async fn purge_tags(&self, tags: &[&str]) -> u64 {
        if tags.contains(&"*") {
            let count = self.cache.entry_count().max(1);
            self.purge();
            self.tag_purges.fetch_add(count, Ordering::Relaxed);
            return count;
        }

        let mut keys_to_evict: Vec<u128> = Vec::new();
        {
            let mut idx = self.tag_index.write();
            for &tag in tags {
                if let Some(keys) = idx.remove(tag) {
                    keys_to_evict.extend(keys);
                }
            }
        }

        if keys_to_evict.is_empty() {
            return 0;
        }
        keys_to_evict.sort_unstable();
        keys_to_evict.dedup();
        let evicted = keys_to_evict.len() as u64;
        for key in keys_to_evict {
            self.cache.invalidate(&key).await;
        }
        self.tag_purges.fetch_add(evicted, Ordering::Relaxed);
        evicted
    }

    pub fn purge(&self) {
        self.cache.invalidate_all();
        self.tag_index.write().clear();
    }

    /// Evaluates whether an upstream response may be stored in the edge cache and computes
    /// its fresh TTL, `stale-while-revalidate` window, and `stale-if-error` window.
    pub fn response_ttl_policy(
        &self,
        status: StatusCode,
        headers: &HeaderMap,
    ) -> Option<CacheTtlPolicy> {
        if status != StatusCode::OK {
            return None;
        }
        if headers.contains_key(header::SET_COOKIE) {
            return None;
        }
        if let Some(ct) = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
        {
            if ct.len() >= 17 && ct[..17].eq_ignore_ascii_case("text/event-stream") {
                return None;
            }
        }

        let mut max_age: Option<u64> = None;
        let mut swr_secs: Option<u64> = None;
        let mut sie_secs: Option<u64> = None;

        if let Some(cc) = headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
        {
            for directive in cc.split(',').map(|s| s.trim()) {
                if directive.eq_ignore_ascii_case("no-store")
                    || directive.eq_ignore_ascii_case("no-cache")
                    || (!self.cache_authenticated && directive.eq_ignore_ascii_case("private"))
                {
                    return None;
                }
                if let Some(secs) = parse_cc_u64(directive, "s-maxage=")
                    .or_else(|| parse_cc_u64(directive, "max-age="))
                {
                    max_age = Some(secs);
                } else if let Some(secs) = parse_cc_u64(directive, "stale-while-revalidate=") {
                    swr_secs = Some(secs);
                } else if let Some(secs) = parse_cc_u64(directive, "stale-if-error=") {
                    sie_secs = Some(secs);
                }
            }
            if let Some(0) = max_age {
                return None;
            }
        }

        let fresh_ttl = match max_age {
            Some(secs) => Duration::from_secs(secs).min(self.default_ttl),
            None => self.default_ttl,
        };
        let swr_ttl = match swr_secs {
            Some(secs) => Duration::from_secs(secs),
            None => self.default_swr,
        };
        let sie_ttl = match sie_secs {
            Some(secs) => Duration::from_secs(secs),
            None => self.default_sie,
        };

        Some(CacheTtlPolicy {
            fresh_ttl,
            swr_ttl,
            sie_ttl,
        })
    }
}

#[inline]
fn parse_cc_u64(directive: &str, prefix: &str) -> Option<u64> {
    if directive.len() > prefix.len() && directive[..prefix.len()].eq_ignore_ascii_case(prefix) {
        directive[prefix.len()..]
            .trim()
            .trim_matches('"')
            .parse::<u64>()
            .ok()
    } else {
        None
    }
}

pub fn negotiate_encoding(accept_encoding: Option<&HeaderValue>) -> ClientEncoding {
    let Some(val) = accept_encoding.and_then(|v| v.to_str().ok()) else {
        return ClientEncoding::Identity;
    };
    let mut accepts_zstd = false;
    let mut accepts_gzip = false;
    for part in val.split(',') {
        let mut iter = part.split(';');
        let enc = iter.next().unwrap_or("").trim();
        let zero_q = iter.any(|p| {
            let p = p.trim();
            p == "q=0" || p == "q=0.0" || p == "q=0.00" || p == "q=0.000"
        });
        if zero_q {
            continue;
        }
        if enc.eq_ignore_ascii_case("zstd") {
            accepts_zstd = true;
        } else if enc.eq_ignore_ascii_case("gzip") {
            accepts_gzip = true;
        }
    }
    if accepts_zstd {
        ClientEncoding::Zstd
    } else if accepts_gzip {
        ClientEncoding::Gzip
    } else {
        ClientEncoding::Identity
    }
}

/// Compresses an ad-hoc buffered proxied response payload according to negotiated encoding,
/// offloading bodies >= 4 KiB to Tokio's blocking pool so data-plane workers never stall.
pub async fn compress_buffered_body(
    body: &Bytes,
    encoding: ClientEncoding,
) -> Option<(Bytes, &'static str)> {
    if body.len() < COMPRESS_MIN_BYTES || encoding == ClientEncoding::Identity {
        return None;
    }
    let raw = body.clone();
    match encoding {
        ClientEncoding::Zstd => {
            let encoded = if raw.len() >= OFFLOAD_COMPRESS_MIN_BYTES {
                tokio::task::spawn_blocking(move || compress_zstd(&raw))
                    .await
                    .ok()
                    .flatten()
            } else {
                compress_zstd(&raw)
            }?;
            Some((encoded, "zstd"))
        }
        ClientEncoding::Gzip => {
            let encoded = if raw.len() >= OFFLOAD_COMPRESS_MIN_BYTES {
                tokio::task::spawn_blocking(move || compress_gzip(&raw))
                    .await
                    .ok()
                    .flatten()
            } else {
                compress_gzip(&raw)
            }?;
            Some((encoded, "gzip"))
        }
        ClientEncoding::Identity => None,
    }
}

pub async fn build_cached_http_response(
    entry: &CachedResponse,
    encoding: ClientEncoding,
    if_none_match: Option<&str>,
    head_only: bool,
    request_id_header: &HeaderName,
    request_id: &HeaderValue,
    cache_status: &'static str,
) -> Response<ProxyBody> {
    if let (Some(inm), Some(etag)) = (if_none_match, entry.etag.as_ref()) {
        if let Ok(etag_str) = etag.to_str() {
            if etag_matches(inm, etag_str) {
                let mut builder = Response::builder()
                    .status(StatusCode::NOT_MODIFIED)
                    .header(header::ETAG, etag)
                    .header(request_id_header, request_id)
                    .header(&X_GATEWAY_CACHE, HeaderValue::from_static(cache_status));
                if entry.compressible {
                    builder = builder.header(header::VARY, "Accept-Encoding");
                }
                return builder
                    .body(ProxyBody::empty())
                    .expect("valid 304 response");
            }
        }
    }

    let (chosen_body, content_len_hdr, content_encoding): (
        Bytes,
        HeaderValue,
        Option<HeaderValue>,
    ) = match encoding {
        ClientEncoding::Zstd => match entry.zstd_variant().await {
            Some((z, len)) => (
                z.clone(),
                len.clone(),
                Some(HeaderValue::from_static("zstd")),
            ),
            None => (entry.body.clone(), entry.identity_len.clone(), None),
        },
        ClientEncoding::Gzip => match entry.gzip_variant().await {
            Some((g, len)) => (
                g.clone(),
                len.clone(),
                Some(HeaderValue::from_static("gzip")),
            ),
            None => (entry.body.clone(), entry.identity_len.clone(), None),
        },
        ClientEncoding::Identity => (entry.body.clone(), entry.identity_len.clone(), None),
    };

    let mut resp = Response::new(if head_only {
        ProxyBody::empty()
    } else {
        ProxyBody::full(chosen_body)
    });
    *resp.status_mut() = entry.status;
    let mut headers = entry.base_headers.clone();
    if let Some(enc) = content_encoding {
        headers.insert(header::CONTENT_ENCODING, enc);
    }
    headers.insert(header::CONTENT_LENGTH, content_len_hdr);
    headers.insert(request_id_header.clone(), request_id.clone());
    headers.insert(X_GATEWAY_CACHE, HeaderValue::from_static(cache_status));
    *resp.headers_mut() = headers;
    resp
}

pub struct EdgeCacheRegistry {
    caches: HashMap<usize, Arc<RouteEdgeCache>>,
}

impl EdgeCacheRegistry {
    pub fn build(routes: &[RouteConfig]) -> Self {
        let mut caches = HashMap::new();
        for (idx, route) in routes.iter().enumerate() {
            if let Some(cfg) = &route.cache {
                caches.insert(idx, Arc::new(RouteEdgeCache::new(cfg)));
            }
        }
        Self { caches }
    }

    #[inline]
    pub fn get(&self, route_index: usize) -> Option<&Arc<RouteEdgeCache>> {
        self.caches.get(&route_index)
    }

    pub fn purge_all(&self) {
        for c in self.caches.values() {
            c.purge();
        }
    }

    /// Evicts entries matching any surrogate key tag across all route edge caches.
    pub async fn purge_tags(&self, tags: &[&str]) -> u64 {
        if tags.is_empty() || self.caches.is_empty() {
            return 0;
        }
        let mut total = 0u64;
        for c in self.caches.values() {
            total = total.saturating_add(c.purge_tags(tags).await);
        }
        total
    }

    pub fn totals(&self) -> (u64, u64, u64, u64, u64) {
        let mut hits = 0u64;
        let mut stale_hits = 0u64;
        let mut coalesced = 0u64;
        let mut misses = 0u64;
        let mut tag_purges = 0u64;
        for c in self.caches.values() {
            hits += c.hits.load();
            stale_hits += c.stale_hits.load();
            coalesced += c.coalesced_hits.load(Ordering::Relaxed);
            misses += c.misses.load(Ordering::Relaxed);
            tag_purges += c.tag_purges.load(Ordering::Relaxed);
        }
        (hits, stale_hits, coalesced, misses, tag_purges)
    }
}

pub fn is_compressible_content_type(ct: &str) -> bool {
    let mime = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    mime.starts_with("text/")
        || mime == "application/json"
        || mime == "application/javascript"
        || mime == "application/xml"
        || mime == "image/svg+xml"
        || mime.ends_with("+json")
        || mime.ends_with("+xml")
}

fn etag_matches(if_none_match: &str, etag: &str) -> bool {
    let target = etag.trim().strip_prefix("W/").unwrap_or(etag.trim());
    if_none_match.split(',').any(|cand| {
        let c = cand.trim();
        c == "*" || c.strip_prefix("W/").unwrap_or(c) == target
    })
}

fn compress_zstd(input: &[u8]) -> Option<Bytes> {
    let encoded = zstd::bulk::compress(input, 3).ok()?;
    if encoded.len() + 16 < input.len() {
        Some(Bytes::from(encoded))
    } else {
        None
    }
}

fn compress_gzip(input: &[u8]) -> Option<Bytes> {
    let mut encoder = GzEncoder::new(Vec::with_capacity(input.len() / 2), Compression::fast());
    encoder.write_all(input).ok()?;
    let encoded = encoder.finish().ok()?;
    if encoded.len() + 16 < input.len() {
        Some(Bytes::from(encoded))
    } else {
        None
    }
}
