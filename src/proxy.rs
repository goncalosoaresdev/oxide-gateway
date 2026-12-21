use crate::auth::{AuthDecision, AuthOutcome, AuthRegistry};
use crate::body::ProxyBody;
use crate::cache::{
    build_cached_http_response, negotiate_encoding, CachedResponse, EdgeCacheRegistry,
    RouteEdgeCache,
};
use crate::config::GatewayConfig;
use crate::ratelimit::RateLimiterRegistry;
use crate::router::{CompiledRoute, Router};
use crate::upstream::{PickOutcome, UpstreamRegistry};
use anyhow::Result;
use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::uri::{Authority, PathAndQuery, Scheme, Uri};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, LengthLimitError, Limited};
use hyper::body::Incoming;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::watch;
use tracing::{debug, warn};

/// Compiled immutable routing & upstream snapshot swapped atomically on live reload.
pub struct RuntimeSnapshot {
    pub config: GatewayConfig,
    pub router: Router,
    pub upstreams: UpstreamRegistry,
    pub auth: AuthRegistry,
    pub rate_limiters: RateLimiterRegistry,
    pub edge_caches: EdgeCacheRegistry,
    pub request_id_header: HeaderName,
    health_shutdown_tx: watch::Sender<bool>,
}

impl RuntimeSnapshot {
    pub fn compile(config: GatewayConfig) -> Result<Self> {
        let router = Router::compile(&config.routes)?;
        let upstreams = UpstreamRegistry::build(&config.upstreams)?;
        let auth = AuthRegistry::build(&config.auth)?;
        let rate_limiters = RateLimiterRegistry::build(&config.routes);
        let edge_caches = EdgeCacheRegistry::build(&config.routes);
        let request_id_header = HeaderName::from_str(&config.server.request_id_header)?;

        let (health_shutdown_tx, health_shutdown_rx) = watch::channel(false);
        upstreams.spawn_background_tasks(health_shutdown_rx.clone());
        auth.spawn_background_tasks(health_shutdown_rx);

        Ok(Self {
            config,
            router,
            upstreams,
            auth,
            rate_limiters,
            edge_caches,
            request_id_header,
            health_shutdown_tx,
        })
    }

    pub fn stop_background_tasks(&self) {
        let _ = self.health_shutdown_tx.send(true);
    }
}

impl Drop for RuntimeSnapshot {
    fn drop(&mut self) {
        let _ = self.health_shutdown_tx.send(true);
    }
}

#[derive(Default)]
pub struct GatewayCounters {
    pub total_requests: AtomicU64,
    pub proxied_requests: AtomicU64,
    pub healthz_hits: AtomicU64,
    pub route_not_found: AtomicU64,
    pub rate_limited: AtomicU64,
    pub overload_sheds: AtomicU64,
    pub body_too_large: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub upstream_timeouts: AtomicU64,
    pub retries_performed: AtomicU64,
}

#[inline]
pub fn full_body(bytes: Bytes) -> ProxyBody {
    ProxyBody::full(bytes)
}

pub fn json_error(
    status: StatusCode,
    code: &str,
    message: &str,
    request_id_header: &HeaderName,
    request_id: &HeaderValue,
) -> Response<ProxyBody> {
    let payload = serde_json::json!({
        "error": code,
        "message": message,
    });
    let bytes = Bytes::from(serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec()));
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(request_id_header, request_id)
        .body(ProxyBody::full(bytes))
        .expect("valid error response")
}

/// Generates or validates incoming `X-Request-Id` with zero-copy fast path on clean headers.
pub fn resolve_request_id(headers: &HeaderMap, header_name: &HeaderName) -> HeaderValue {
    if let Some(val) = headers.get(header_name) {
        let bytes = val.as_bytes();
        if !bytes.is_empty()
            && bytes.len() <= 128
            && !bytes[0].is_ascii_whitespace()
            && !bytes[bytes.len() - 1].is_ascii_whitespace()
            && bytes.iter().all(|&b| b >= 0x20 && b != 0x7f)
        {
            return val.clone();
        }
        if let Ok(s) = val.to_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() && trimmed.len() <= 128 {
                if let Ok(hv) = HeaderValue::from_str(trimmed) {
                    return hv;
                }
            }
        }
    }
    let mut buf = [0u8; 16];
    rand::fill(&mut buf);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hex = [0u8; 32];
    for (i, &b) in buf.iter().enumerate() {
        hex[i * 2] = HEX[(b >> 4) as usize];
        hex[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    HeaderValue::from_bytes(&hex).expect("hex bytes are valid ASCII header")
}

/// Core zero-allocation streaming reverse-proxy pipeline for a matched route.
pub async fn proxy_request(
    snapshot: &RuntimeSnapshot,
    counters: &GatewayCounters,
    req: Request<Incoming>,
    remote_ip: &str,
    request_id: HeaderValue,
) -> Response<ProxyBody> {
    let req_id_hdr = &snapshot.request_id_header;
    let method = req.method().clone();

    let Some(route) = snapshot.router.match_request(&method, req.uri().path()) else {
        counters.route_not_found.fetch_add(1, Ordering::Relaxed);
        return json_error(
            StatusCode::NOT_FOUND,
            "route_not_found",
            "No gateway route matches the requested path",
            req_id_hdr,
            &request_id,
        );
    };

    // Fast-reject oversized Content-Length before touching auth or upstreams
    let max_body = snapshot.config.server.max_body_bytes;
    if let Some(cl) = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        if cl > max_body {
            counters.body_too_large.fetch_add(1, Ordering::Relaxed);
            return json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "Request body exceeds gateway limit",
                req_id_hdr,
                &request_id,
            );
        }
    }

    // 1. Auth policy verification (3-tier: Moka RAM -> Local JWT / Direct Redis -> Upstream)
    let mut auth_outcome: Option<Arc<AuthOutcome>> = None;
    let mut strip_headers: &[HeaderName] = &[];

    if let Some(auth_name) = &route.auth {
        let Some(policy) = snapshot.auth.get(auth_name) else {
            counters.upstream_errors.fetch_add(1, Ordering::Relaxed);
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "auth_policy_missing",
                "Configured auth policy not loaded",
                req_id_hdr,
                &request_id,
            );
        };
        strip_headers = &policy.strip_request_headers;

        let orig_uri = req
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or_else(|| req.uri().path());

        match policy
            .verify(
                req.headers(),
                orig_uri,
                &request_id,
                req_id_hdr,
                &snapshot.upstreams,
            )
            .await
        {
            AuthDecision::Allow(outcome) => {
                auth_outcome = Some(outcome);
            }
            AuthDecision::Deny(denied) => {
                let mut builder = Response::builder()
                    .status(denied.status)
                    .header(req_id_hdr, &request_id);
                if let Some(ct) = denied.content_type {
                    builder = builder.header(header::CONTENT_TYPE, ct);
                } else {
                    builder = builder.header(header::CONTENT_TYPE, "application/json");
                }
                return builder
                    .body(ProxyBody::full(denied.body))
                    .expect("valid auth deny response");
            }
            AuthDecision::UpstreamError(msg) => {
                counters.upstream_errors.fetch_add(1, Ordering::Relaxed);
                warn!(route = %route.name, error = %msg, "Auth verification failed");
                return json_error(
                    StatusCode::BAD_GATEWAY,
                    "auth_upstream_error",
                    "Authentication service unavailable",
                    req_id_hdr,
                    &request_id,
                );
            }
        }
    }

    // 2. Sanitize & enrich incoming headers IN-PLACE (zero HeaderMap copy / HashSet allocation)
    let (mut parts, incoming_body) = req.into_parts();
    let is_idempotent_empty = matches!(method, Method::GET | Method::HEAD | Method::OPTIONS)
        && parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0)
            == 0
        && !parts.headers.contains_key(header::TRANSFER_ENCODING);

    let client_encoding = negotiate_encoding(parts.headers.get(header::ACCEPT_ENCODING));
    let if_none_match = parts
        .headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    sanitize_and_forward_headers_in_place(
        &mut parts.headers,
        remote_ip,
        &request_id,
        req_id_hdr,
        snapshot.config.server.trust_forwarded_headers,
        strip_headers,
    );

    if let Some(outcome) = &auth_outcome {
        for (k, v) in &outcome.inject_headers {
            parts.headers.insert(k.clone(), v.clone());
        }
    }
    for (k, v) in &route.add_request_headers {
        parts.headers.insert(k.clone(), v.clone());
    }

    // 3. Optional lock-free GCRA rate limiter (runs after auth so verified headers can be keyed)
    let mut rl_remaining: Option<u32> = None;
    if let Some(limiter) = snapshot.rate_limiters.get(route.index) {
        let decision = limiter.check(remote_ip, &parts.headers);
        if !decision.allowed {
            counters.rate_limited.fetch_add(1, Ordering::Relaxed);
            let mut resp = json_error(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limit_exceeded",
                "Too many requests",
                req_id_hdr,
                &request_id,
            );
            if let Ok(val) = HeaderValue::from_str(&decision.retry_after_secs.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, val);
            }
            resp.headers_mut()
                .insert("x-ratelimit-remaining", HeaderValue::from_static("0"));
            return resp;
        }
        rl_remaining = Some(decision.remaining);
    }

    // 4. Optional zero-PHP Edge GET Response Cache (Moka + zstd/gzip + ETag 304)
    let edge_cache_ctx: Option<(&Arc<RouteEdgeCache>, [u8; 32])> =
        if let Some(ec) = snapshot.edge_caches.get(route.index) {
            if ec.is_request_eligible(&method, &parts.headers) {
                let pq = parts
                    .uri
                    .path_and_query()
                    .map(|p| p.as_str())
                    .unwrap_or_else(|| parts.uri.path());
                let key = ec.compute_key(parts.headers.get(header::HOST), pq, &parts.headers);
                if let Some(cached) = ec.get(&key).await {
                    let mut resp = build_cached_http_response(
                        &cached,
                        client_encoding,
                        if_none_match.as_deref(),
                        method == Method::HEAD,
                        req_id_hdr,
                        &request_id,
                        "HIT",
                    );
                    apply_post_headers(&mut resp, auth_outcome.as_deref(), route, rl_remaining);
                    return resp;
                }
                Some((ec, key))
            } else {
                None
            }
        } else {
            None
        };

    // 5. Compute target PathAndQuery without re-parsing `http://host...` strings
    let target_pq = match compute_target_path_and_query(&parts.uri, route.strip_prefix.as_deref()) {
        Ok(pq) => pq,
        Err(e) => {
            counters.upstream_errors.fetch_add(1, Ordering::Relaxed);
            return json_error(
                StatusCode::BAD_GATEWAY,
                "invalid_upstream_uri",
                &format!("Failed to compute upstream path: {e}"),
                req_id_hdr,
                &request_id,
            );
        }
    };

    let Some(cluster) = snapshot.upstreams.get(&route.upstream) else {
        counters.upstream_errors.fetch_add(1, Ordering::Relaxed);
        return json_error(
            StatusCode::BAD_GATEWAY,
            "upstream_missing",
            "Configured upstream cluster not found",
            req_id_hdr,
            &request_id,
        );
    };

    let timeout = route.timeout.unwrap_or(cluster.request_timeout);
    let max_attempts = if is_idempotent_empty {
        (cluster.retries + 1).min(cluster.node_count().max(1))
    } else {
        1
    };

    let mut body_slot: Option<Incoming> = Some(incoming_body);
    let mut excluded_idx: Option<usize> = None;
    let mut out_headers = parts.headers;

    for attempt in 0..max_attempts {
        if attempt > 0 {
            counters.retries_performed.fetch_add(1, Ordering::Relaxed);
        }

        let (node_idx, node) = match cluster.pick_node_with_backpressure(excluded_idx) {
            PickOutcome::Selected(idx, node) => (idx, node),
            PickOutcome::Overloaded => {
                counters.overload_sheds.fetch_add(1, Ordering::Relaxed);
                let mut resp = json_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "upstream_overloaded",
                    "Upstream PHP worker pool is currently saturated; retry shortly",
                    req_id_hdr,
                    &request_id,
                );
                resp.headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
                return resp;
            }
            PickOutcome::Unavailable => {
                counters.upstream_errors.fetch_add(1, Ordering::Relaxed);
                return json_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "no_healthy_upstream",
                    "All upstream instances are currently draining or unhealthy",
                    req_id_hdr,
                    &request_id,
                );
            }
        };

        let _node_guard = node.enter_request();
        let started = Instant::now();

        let uri = match build_upstream_uri(&node.authority, &target_pq) {
            Ok(u) => u,
            Err(e) => {
                counters.upstream_errors.fetch_add(1, Ordering::Relaxed);
                return json_error(
                    StatusCode::BAD_GATEWAY,
                    "invalid_upstream_uri",
                    &format!("Failed to build upstream URI: {e}"),
                    req_id_hdr,
                    &request_id,
                );
            }
        };

        let req_body = if is_idempotent_empty {
            ProxyBody::empty()
        } else if let Some(inc) = body_slot.take() {
            ProxyBody::limited(inc, max_body)
        } else {
            ProxyBody::empty()
        };

        let mut up_req = Request::new(req_body);
        *up_req.method_mut() = method.clone();
        *up_req.uri_mut() = uri;

        // Avoid HeaderMap::clone() on the final (or only) attempt!
        if attempt + 1 == max_attempts {
            *up_req.headers_mut() = std::mem::take(&mut out_headers);
        } else {
            *up_req.headers_mut() = out_headers.clone();
        }

        match tokio::time::timeout(timeout, cluster.pick_client().request(up_req)).await {
            Ok(Ok(up_resp)) => {
                let status = up_resp.status();

                if status == StatusCode::SERVICE_UNAVAILABLE && attempt + 1 < max_attempts {
                    if up_resp.headers().contains_key("x-oxide-draining") {
                        node.mark_draining();
                    }
                    excluded_idx = Some(node_idx);
                    continue;
                }

                if status.is_server_error() && status != StatusCode::SERVICE_UNAVAILABLE {
                    debug!(
                        route = %route.name,
                        upstream = %node.url,
                        status = status.as_u16(),
                        "Upstream returned 5xx"
                    );
                }
                node.record_success(started.elapsed());
                counters.proxied_requests.fetch_add(1, Ordering::Relaxed);

                // If route has edge caching enabled and response is cacheable, buffer up to
                // `max_body_bytes` and populate Moka cache (serving zstd/gzip + ETag 304!)
                if let Some((ec, cache_key)) = edge_cache_ctx {
                    if let Some(ttl) = ec.response_ttl(status, up_resp.headers()) {
                        let content_len_ok = up_resp
                            .headers()
                            .get(header::CONTENT_LENGTH)
                            .and_then(|v| v.to_str().ok())
                            .and_then(|s| s.trim().parse::<usize>().ok())
                            .is_none_or(|n| n <= ec.max_body_bytes);

                        if content_len_ok {
                            let (mut resp_parts, body) = up_resp.into_parts();
                            strip_hop_by_hop_in_place(&mut resp_parts.headers);
                            let limited = Limited::new(body, ec.max_body_bytes);
                            if let Ok(collected) = limited.collect().await {
                                let body_bytes = collected.to_bytes();
                                let stored_headers: Vec<(HeaderName, HeaderValue)> = resp_parts
                                    .headers
                                    .iter()
                                    .map(|(k, v)| (k.clone(), v.clone()))
                                    .collect();
                                let entry = Arc::new(CachedResponse::new(
                                    resp_parts.status,
                                    stored_headers,
                                    body_bytes,
                                    ttl,
                                    ec.compress,
                                ));
                                ec.insert(cache_key, Arc::clone(&entry)).await;
                                let mut resp = build_cached_http_response(
                                    &entry,
                                    client_encoding,
                                    if_none_match.as_deref(),
                                    method == Method::HEAD,
                                    req_id_hdr,
                                    &request_id,
                                    "MISS",
                                );
                                apply_post_headers(
                                    &mut resp,
                                    auth_outcome.as_deref(),
                                    route,
                                    rl_remaining,
                                );
                                return resp;
                            }
                            return json_error(
                                StatusCode::BAD_GATEWAY,
                                "upstream_body_read_error",
                                "Failed to read cacheable upstream response",
                                req_id_hdr,
                                &request_id,
                            );
                        }
                    }
                }

                return build_client_response(
                    up_resp,
                    req_id_hdr,
                    &request_id,
                    auth_outcome.as_deref(),
                    route,
                    rl_remaining,
                );
            }
            Ok(Err(err)) => {
                if is_body_limit_error(&err) {
                    counters.body_too_large.fetch_add(1, Ordering::Relaxed);
                    return json_error(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "payload_too_large",
                        "Streaming request body exceeded gateway limit",
                        req_id_hdr,
                        &request_id,
                    );
                }

                node.record_error(&cluster.circuit_breaker);
                warn!(
                    route = %route.name,
                    upstream = %node.url,
                    attempt,
                    error = %err,
                    "Upstream request failed"
                );
                excluded_idx = Some(node_idx);
                if attempt + 1 < max_attempts {
                    continue;
                }
                counters.upstream_errors.fetch_add(1, Ordering::Relaxed);
                return json_error(
                    StatusCode::BAD_GATEWAY,
                    "upstream_error",
                    "Upstream service unavailable",
                    req_id_hdr,
                    &request_id,
                );
            }
            Err(_) => {
                node.record_error(&cluster.circuit_breaker);
                counters.upstream_timeouts.fetch_add(1, Ordering::Relaxed);
                warn!(
                    route = %route.name,
                    upstream = %node.url,
                    timeout_ms = timeout.as_millis() as u64,
                    "Upstream request timed out"
                );
                return json_error(
                    StatusCode::GATEWAY_TIMEOUT,
                    "upstream_timeout",
                    "Upstream service timed out",
                    req_id_hdr,
                    &request_id,
                );
            }
        }
    }

    counters.upstream_errors.fetch_add(1, Ordering::Relaxed);
    json_error(
        StatusCode::BAD_GATEWAY,
        "upstream_exhausted",
        "All upstream attempts failed",
        req_id_hdr,
        &request_id,
    )
}

fn build_client_response(
    up_resp: Response<Incoming>,
    req_id_hdr: &HeaderName,
    request_id: &HeaderValue,
    auth_outcome: Option<&AuthOutcome>,
    route: &CompiledRoute,
    rl_remaining: Option<u32>,
) -> Response<ProxyBody> {
    let (mut parts, body) = up_resp.into_parts();
    strip_hop_by_hop_in_place(&mut parts.headers);
    parts.headers.insert(req_id_hdr.clone(), request_id.clone());

    let mut resp = Response::new(ProxyBody::incoming(body));
    *resp.status_mut() = parts.status;
    *resp.headers_mut() = parts.headers;
    apply_post_headers(&mut resp, auth_outcome, route, rl_remaining);
    resp
}

fn apply_post_headers(
    resp: &mut Response<ProxyBody>,
    auth_outcome: Option<&AuthOutcome>,
    route: &CompiledRoute,
    rl_remaining: Option<u32>,
) {
    let headers = resp.headers_mut();
    if let Some(outcome) = auth_outcome {
        for (k, v) in &outcome.expose_headers {
            headers.insert(k.clone(), v.clone());
        }
    }
    for (k, v) in &route.add_response_headers {
        headers.insert(k.clone(), v.clone());
    }
    if let Some(rem) = rl_remaining {
        if let Ok(val) = HeaderValue::from_str(&rem.to_string()) {
            headers.insert("x-ratelimit-remaining", val);
        }
    }
}

/// Zero-copy in-place request header sanitization & forwarding enrichment.
fn sanitize_and_forward_headers_in_place(
    headers: &mut HeaderMap,
    remote_ip: &str,
    request_id: &HeaderValue,
    request_id_header: &HeaderName,
    trust_forwarded: bool,
    strip_headers: &[HeaderName],
) {
    strip_hop_by_hop_in_place(headers);

    for h in strip_headers {
        headers.remove(h);
    }

    if !trust_forwarded || !headers.contains_key("x-real-ip") {
        if let Ok(ip_val) = HeaderValue::from_str(remote_ip) {
            headers.insert("x-real-ip", ip_val);
        }
    }

    let xff_val = if trust_forwarded {
        match headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
        {
            Some(prev) => HeaderValue::from_str(&format!("{prev}, {remote_ip}")).ok(),
            None => HeaderValue::from_str(remote_ip).ok(),
        }
    } else {
        HeaderValue::from_str(remote_ip).ok()
    };
    if let Some(v) = xff_val {
        headers.insert("x-forwarded-for", v);
    }

    if !trust_forwarded || !headers.contains_key("x-forwarded-proto") {
        headers.insert("x-forwarded-proto", HeaderValue::from_static("http"));
    }

    headers.insert(request_id_header.clone(), request_id.clone());
}

/// Removes RFC 9110 hop-by-hop headers in-place with zero `HashSet` or `HeaderMap` allocation
/// on the common path.
fn strip_hop_by_hop_in_place(headers: &mut HeaderMap) {
    // Only parse custom `Connection: foo, bar` tokens if the Connection header is present
    if headers.contains_key(header::CONNECTION) {
        let mut custom_tokens: Vec<HeaderName> = Vec::new();
        for val in headers.get_all(header::CONNECTION) {
            if let Ok(s) = val.to_str() {
                for token in s.split(',') {
                    let t = token.trim();
                    if !t.is_empty()
                        && !t.eq_ignore_ascii_case("keep-alive")
                        && !t.eq_ignore_ascii_case("close")
                    {
                        if let Ok(hn) = HeaderName::from_bytes(t.as_bytes()) {
                            custom_tokens.push(hn);
                        }
                    }
                }
            }
        }
        headers.remove(header::CONNECTION);
        for hn in custom_tokens {
            headers.remove(hn);
        }
    }

    const HOP_BY_HOP: [HeaderName; 7] = [
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-authenticate"),
        HeaderName::from_static("proxy-authorization"),
        HeaderName::from_static("te"),
        HeaderName::from_static("trailers"),
        HeaderName::from_static("transfer-encoding"),
        HeaderName::from_static("upgrade"),
    ];
    for h in HOP_BY_HOP {
        headers.remove(h);
    }
}

fn compute_target_path_and_query(
    orig_uri: &Uri,
    strip_prefix: Option<&str>,
) -> std::result::Result<PathAndQuery, http::uri::InvalidUri> {
    let Some(prefix) = strip_prefix else {
        if let Some(pq) = orig_uri.path_and_query() {
            return Ok(pq.clone());
        }
        return PathAndQuery::from_str("/");
    };

    let path = orig_uri.path();
    let stripped = path.strip_prefix(prefix).unwrap_or(path);
    let query = orig_uri.query();

    if stripped.is_empty() {
        return match query {
            Some(q) => PathAndQuery::from_str(&format!("/?{q}")),
            None => PathAndQuery::from_str("/"),
        };
    }

    if stripped.starts_with('/') {
        match query {
            Some(q) => PathAndQuery::from_str(&format!("{stripped}?{q}")),
            None => PathAndQuery::from_str(stripped),
        }
    } else {
        match query {
            Some(q) => PathAndQuery::from_str(&format!("/{stripped}?{q}")),
            None => PathAndQuery::from_str(&format!("/{stripped}")),
        }
    }
}

#[inline]
fn build_upstream_uri(
    authority: &Authority,
    pq: &PathAndQuery,
) -> std::result::Result<Uri, http::uri::InvalidUriParts> {
    let mut parts = http::uri::Parts::default();
    parts.scheme = Some(Scheme::HTTP);
    parts.authority = Some(authority.clone());
    parts.path_and_query = Some(pq.clone());
    Uri::from_parts(parts)
}

fn is_body_limit_error(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if e.downcast_ref::<LengthLimitError>().is_some() {
            return true;
        }
        cur = e.source();
    }
    false
}
