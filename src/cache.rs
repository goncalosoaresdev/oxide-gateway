use crate::body::ProxyBody;
use crate::config::{RouteCacheConfig, RouteConfig};
use crate::util::u64_to_header_value;
use bytes::Bytes;
use flate2::write::GzEncoder;
use flate2::Compression;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Response, StatusCode};
use moka::future::Cache;
use moka::Expiry;
use std::collections::HashMap;
use std::future::Future;
use std::io::Write;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

const COMPRESS_MIN_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientEncoding {
    Identity,
    Gzip,
    Zstd,
}

pub enum EdgeCacheOutcome {
    Hit(Arc<CachedResponse>),
    Coalesced(Arc<CachedResponse>),
    MissCached(Arc<CachedResponse>),
}

pub struct CachedResponse {
    pub status: StatusCode,
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub body: Bytes,
    pub etag: Option<HeaderValue>,
    pub ttl: Duration,
    pub compressible: bool,
    zstd_body: OnceLock<Option<Bytes>>,
    gzip_body: OnceLock<Option<Bytes>>,
}

impl CachedResponse {
    pub fn new(
        status: StatusCode,
        headers: Vec<(HeaderName, HeaderValue)>,
        body: Bytes,
        ttl: Duration,
        allow_compress: bool,
    ) -> Self {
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
            let hash = blake3::hash(&body);
            let short = &hash.to_hex()[..16];
            HeaderValue::from_str(&format!("W/\"{short}\"")).ok()
        });

        Self {
            status,
            headers,
            body,
            etag,
            ttl,
            compressible,
            zstd_body: OnceLock::new(),
            gzip_body: OnceLock::new(),
        }
    }

    #[inline]
    fn zstd_body(&self) -> Option<&Bytes> {
        if !self.compressible {
            return None;
        }
        self.zstd_body
            .get_or_init(|| compress_zstd(&self.body))
            .as_ref()
    }

    #[inline]
    fn gzip_body(&self) -> Option<&Bytes> {
        if !self.compressible {
            return None;
        }
        self.gzip_body
            .get_or_init(|| compress_gzip(&self.body))
            .as_ref()
    }
}

struct EdgeCacheExpiry;

impl Expiry<[u8; 32], Arc<CachedResponse>> for EdgeCacheExpiry {
    fn expire_after_create(
        &self,
        _key: &[u8; 32],
        value: &Arc<CachedResponse>,
        _created_at: Instant,
    ) -> Option<Duration> {
        Some(value.ttl)
    }
}

pub struct RouteEdgeCache {
    pub default_ttl: Duration,
    pub max_body_bytes: usize,
    pub cache_authenticated: bool,
    pub vary_headers: Vec<HeaderName>,
    pub compress: bool,
    cache: Cache<[u8; 32], Arc<CachedResponse>>,
    pub hits: AtomicU64,
    pub coalesced_hits: AtomicU64,
    pub misses: AtomicU64,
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
            .build();
        Self {
            default_ttl: Duration::from_secs(cfg.ttl_secs.max(1)),
            max_body_bytes: cfg.max_body_bytes,
            cache_authenticated: cfg.cache_authenticated,
            vary_headers,
            compress: cfg.compress,
            cache,
            hits: AtomicU64::new(0),
            coalesced_hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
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

    pub fn compute_key(
        &self,
        host: Option<&HeaderValue>,
        path_and_query: &str,
        headers: &HeaderMap,
    ) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        if let Some(h) = host {
            hasher.update(h.as_bytes());
        }
        hasher.update(&[0u8]);
        hasher.update(path_and_query.as_bytes());
        hasher.update(&[0u8]);
        for name in &self.vary_headers {
            hasher.update(name.as_str().as_bytes());
            hasher.update(b":");
            if let Some(v) = headers.get(name) {
                hasher.update(v.as_bytes());
            }
            hasher.update(&[0u8]);
        }
        *hasher.finalize().as_bytes()
    }

    /// Singleflight cache lookup: returns warm RAM HIT immediately, or coalesces concurrent
    /// misses for the exact same cache key into a single upstream OxidePHP call.
    pub async fn get_or_fetch<F, Fut>(
        &self,
        key: [u8; 32],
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
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Ok(EdgeCacheOutcome::Hit(entry));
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

    pub fn purge(&self) {
        self.cache.invalidate_all();
    }

    /// Evaluates whether an upstream response may be stored in the edge cache and computes its TTL.
    pub fn response_ttl(&self, status: StatusCode, headers: &HeaderMap) -> Option<Duration> {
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
            if ct.to_ascii_lowercase().starts_with("text/event-stream") {
                return None;
            }
        }
        if let Some(cc) = headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
        {
            let mut max_age: Option<u64> = None;
            for directive in cc.split(',').map(|s| s.trim()) {
                if directive.eq_ignore_ascii_case("no-store")
                    || directive.eq_ignore_ascii_case("no-cache")
                    || (!self.cache_authenticated && directive.eq_ignore_ascii_case("private"))
                {
                    return None;
                }
                if let Some(rest) = directive
                    .strip_prefix("s-maxage=")
                    .or_else(|| directive.strip_prefix("max-age="))
                {
                    if let Ok(secs) = rest.trim_matches('"').parse::<u64>() {
                        max_age = Some(secs);
                    }
                }
            }
            if let Some(0) = max_age {
                return None;
            }
            if let Some(secs) = max_age {
                return Some(Duration::from_secs(secs).min(self.default_ttl));
            }
        }
        Some(self.default_ttl)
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

pub fn build_cached_http_response(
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
                    .header("x-gateway-cache", cache_status);
                if entry.compressible {
                    builder = builder.header(header::VARY, "Accept-Encoding");
                }
                return builder
                    .body(ProxyBody::empty())
                    .expect("valid 304 response");
            }
        }
    }

    let (chosen_body, content_encoding): (Bytes, Option<&'static str>) = match encoding {
        ClientEncoding::Zstd => match entry.zstd_body() {
            Some(z) => (z.clone(), Some("zstd")),
            None => (entry.body.clone(), None),
        },
        ClientEncoding::Gzip => match entry.gzip_body() {
            Some(g) => (g.clone(), Some("gzip")),
            None => (entry.body.clone(), None),
        },
        ClientEncoding::Identity => (entry.body.clone(), None),
    };

    let content_len = chosen_body.len();
    let mut resp = Response::new(if head_only {
        ProxyBody::empty()
    } else {
        ProxyBody::full(chosen_body)
    });
    *resp.status_mut() = entry.status;
    let headers = resp.headers_mut();
    for (k, v) in &entry.headers {
        if k == header::CONTENT_LENGTH {
            continue;
        }
        headers.append(k.clone(), v.clone());
    }
    if let Some(enc) = content_encoding {
        headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static(enc));
    }
    if entry.compressible && !headers.contains_key(header::VARY) {
        headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    }
    if let Some(etag) = &entry.etag {
        if !headers.contains_key(header::ETAG) {
            headers.insert(header::ETAG, etag.clone());
        }
    }
    headers.insert(
        header::CONTENT_LENGTH,
        u64_to_header_value(content_len as u64),
    );
    headers.insert(request_id_header.clone(), request_id.clone());
    headers.insert("x-gateway-cache", HeaderValue::from_static(cache_status));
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

    pub fn totals(&self) -> (u64, u64, u64) {
        let mut hits = 0u64;
        let mut coalesced = 0u64;
        let mut misses = 0u64;
        for c in self.caches.values() {
            hits += c.hits.load(Ordering::Relaxed);
            coalesced += c.coalesced_hits.load(Ordering::Relaxed);
            misses += c.misses.load(Ordering::Relaxed);
        }
        (hits, coalesced, misses)
    }
}

fn is_compressible_content_type(ct: &str) -> bool {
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
