use crate::auth::{AuthDecision, AuthOutcome, AuthRegistry};
use crate::config::GatewayConfig;
use crate::ratelimit::RateLimiterRegistry;
use crate::router::{CompiledRoute, Router};
use crate::upstream::{BoxError, ProxyBody, UpstreamRegistry};
use anyhow::Result;
use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use std::collections::HashSet;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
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
    pub request_id_header: HeaderName,
    health_shutdown_tx: watch::Sender<bool>,
}

impl RuntimeSnapshot {
    pub fn compile(config: GatewayConfig) -> Result<Self> {
        let router = Router::compile(&config.routes)?;
        let upstreams = UpstreamRegistry::build(&config.upstreams)?;
        let auth = AuthRegistry::build(&config.auth)?;
        let rate_limiters = RateLimiterRegistry::build(&config.routes);
        let request_id_header = HeaderName::from_str(&config.server.request_id_header)?;

        let (health_shutdown_tx, health_shutdown_rx) = watch::channel(false);
        upstreams.spawn_health_checks(health_shutdown_rx.clone());
        auth.spawn_background_tasks(health_shutdown_rx);

        Ok(Self {
            config,
            router,
            upstreams,
            auth,
            rate_limiters,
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

pub struct GatewayCounters {
    pub total_requests: AtomicU64,
    pub proxied_requests: AtomicU64,
    pub healthz_hits: AtomicU64,
    pub route_not_found: AtomicU64,
    pub rate_limited: AtomicU64,
    pub body_too_large: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub upstream_timeouts: AtomicU64,
    pub retries_performed: AtomicU64,
}

impl Default for GatewayCounters {
    fn default() -> Self {
        Self {
            total_requests: AtomicU64::new(0),
            proxied_requests: AtomicU64::new(0),
            healthz_hits: AtomicU64::new(0),
            route_not_found: AtomicU64::new(0),
            rate_limited: AtomicU64::new(0),
            body_too_large: AtomicU64::new(0),
            upstream_errors: AtomicU64::new(0),
            upstream_timeouts: AtomicU64::new(0),
            retries_performed: AtomicU64::new(0),
        }
    }
}

#[inline]
pub fn full_body(bytes: Bytes) -> ProxyBody {
    Full::new(bytes).map_err(|never| match never {}).boxed()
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
        .body(full_body(bytes))
        .expect("valid error response")
}

/// Generates or validates incoming `X-Request-Id` (mirrors Nginx `$request_id` propagation).
pub fn resolve_request_id(headers: &HeaderMap, header_name: &HeaderName) -> HeaderValue {
    if let Some(val) = headers.get(header_name) {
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

/// Core streaming reverse-proxy pipeline for a matched route.
pub async fn proxy_request(
    snapshot: &RuntimeSnapshot,
    counters: &GatewayCounters,
    req: Request<Incoming>,
    remote_ip: &str,
    request_id: HeaderValue,
) -> Response<ProxyBody> {
    let req_id_hdr = &snapshot.request_id_header;
    let method = req.method().clone();
    let orig_path = req.uri().path().to_string();
    let orig_path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| orig_path.clone());

    let Some(route) = snapshot.router.match_request(&method, &orig_path) else {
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

    // 1. Auth policy verification (with in-memory Moka cache + singleflight)
    let mut auth_outcome: Option<AuthOutcome> = None;
    let mut strip_headers: Vec<HeaderName> = Vec::new();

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
        strip_headers = policy.strip_request_headers.clone();

        match policy
            .verify(
                req.headers(),
                &orig_path_and_query,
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
                    .body(full_body(denied.body))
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

    // 2. Build sanitized outgoing request headers (needed before rate limit so rate limiter
    //    can key on verified X-Partner-Id / X-User-Id injected by auth!).
    let (parts, incoming_body) = req.into_parts();
    let mut out_headers = build_forwarded_headers(
        &parts.headers,
        remote_ip,
        &request_id,
        req_id_hdr,
        snapshot.config.server.trust_forwarded_headers,
        &strip_headers,
    );

    if let Some(outcome) = &auth_outcome {
        for (k, v) in &outcome.inject_headers {
            out_headers.insert(k.clone(), v.clone());
        }
    }
    for (k, v) in &route.add_request_headers {
        out_headers.insert(k.clone(), v.clone());
    }

    // 3. Optional token-bucket rate limiter (supports IP, X-Partner-Id, X-User-Id, etc.)
    let mut rl_remaining: Option<u32> = None;
    if let Some(limiter) = snapshot.rate_limiters.get(route.index) {
        let decision = limiter.check(remote_ip, &out_headers);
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

    // 4. Compute upstream path (supports optional strip_prefix)
    let target_path_and_query =
        apply_strip_prefix(&orig_path_and_query, route.strip_prefix.as_deref());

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
    let is_idempotent_empty = matches!(method, Method::GET | Method::HEAD | Method::OPTIONS)
        && parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0)
            == 0
        && !parts.headers.contains_key(header::TRANSFER_ENCODING);

    let max_attempts = if is_idempotent_empty {
        (cluster.retries + 1).min(cluster.nodes.len().max(1))
    } else {
        1
    };

    // Only move `incoming_body` into the first request (for streaming uploads/POSTs).
    let mut body_slot: Option<Incoming> = Some(incoming_body);
    let mut excluded_idx: Option<usize> = None;

    for attempt in 0..max_attempts {
        if attempt > 0 {
            counters.retries_performed.fetch_add(1, Ordering::Relaxed);
        }

        let Some((node_idx, node)) = cluster.pick_node(excluded_idx) else {
            counters.upstream_errors.fetch_add(1, Ordering::Relaxed);
            return json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "no_healthy_upstream",
                "All upstream instances are currently draining or unhealthy",
                req_id_hdr,
                &request_id,
            );
        };

        let _node_guard = node.enter_request();
        let started = Instant::now();

        let uri = format!("http://{}{}", node.authority, target_path_and_query);
        let req_body: ProxyBody = if is_idempotent_empty {
            Empty::<Bytes>::new()
                .map_err(|never| match never {})
                .boxed()
        } else if let Some(inc) = body_slot.take() {
            Limited::new(inc, max_body)
                .map_err(|e| -> BoxError { e })
                .boxed()
        } else {
            Empty::<Bytes>::new()
                .map_err(|never| match never {})
                .boxed()
        };

        let mut up_req = match Request::builder()
            .method(method.clone())
            .uri(&uri)
            .body(req_body)
        {
            Ok(r) => r,
            Err(e) => {
                counters.upstream_errors.fetch_add(1, Ordering::Relaxed);
                return json_error(
                    StatusCode::BAD_GATEWAY,
                    "invalid_upstream_uri",
                    &format!("Failed to build upstream request: {e}"),
                    req_id_hdr,
                    &request_id,
                );
            }
        };
        *up_req.headers_mut() = out_headers.clone();

        // For HTTP/2 (h2c), avoid sending a duplicate HTTP/1.1 `Host` header if Hyper sets `:authority`
        // (preserving Host when present is valid in RFC 9113, and Laravel/OxidePHP uses Host).
        match tokio::time::timeout(timeout, cluster.client.request(up_req)).await {
            Ok(Ok(up_resp)) => {
                let status = up_resp.status();

                // OxidePHP returns 503 with draining indicator on SIGTERM; transparently failover on retries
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

                return build_client_response(
                    up_resp,
                    req_id_hdr,
                    &request_id,
                    auth_outcome.as_ref(),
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
    let (parts, body) = up_resp.into_parts();
    let mut headers = strip_hop_by_hop_headers(&parts.headers);

    headers.insert(req_id_hdr.clone(), request_id.clone());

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

    let boxed_body: ProxyBody = body.map_err(|e| -> BoxError { Box::new(e) }).boxed();
    let mut resp = Response::new(boxed_body);
    *resp.status_mut() = parts.status;
    *resp.headers_mut() = headers;
    resp
}

fn build_forwarded_headers(
    incoming: &HeaderMap,
    remote_ip: &str,
    request_id: &HeaderValue,
    request_id_header: &HeaderName,
    trust_forwarded: bool,
    strip_headers: &[HeaderName],
) -> HeaderMap {
    let mut out = strip_hop_by_hop_headers(incoming);

    for h in strip_headers {
        out.remove(h);
    }

    // X-Real-IP
    if let Ok(ip_val) = HeaderValue::from_str(remote_ip) {
        if !trust_forwarded || !out.contains_key("x-real-ip") {
            out.insert("x-real-ip", ip_val);
        }
    }

    // X-Forwarded-For
    let xff = if trust_forwarded {
        match incoming
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
        {
            Some(prev) => format!("{prev}, {remote_ip}"),
            None => remote_ip.to_string(),
        }
    } else {
        remote_ip.to_string()
    };
    if let Ok(xff_val) = HeaderValue::from_str(&xff) {
        out.insert("x-forwarded-for", xff_val);
    }

    // X-Forwarded-Proto
    if !trust_forwarded || !out.contains_key("x-forwarded-proto") {
        out.insert("x-forwarded-proto", HeaderValue::from_static("http"));
    }

    // X-Request-Id
    out.insert(request_id_header.clone(), request_id.clone());
    out
}

fn strip_hop_by_hop_headers(src: &HeaderMap) -> HeaderMap {
    let mut connection_tokens: HashSet<String> = HashSet::new();
    for val in src.get_all(header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let t = token.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    connection_tokens.insert(t);
                }
            }
        }
    }

    let mut dst = HeaderMap::with_capacity(src.len());
    for (name, value) in src {
        if is_hop_by_hop(name) || connection_tokens.contains(name.as_str()) {
            continue;
        }
        dst.append(name.clone(), value.clone());
    }
    dst
}

#[inline]
fn is_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn apply_strip_prefix(path_and_query: &str, strip_prefix: Option<&str>) -> String {
    let Some(prefix) = strip_prefix else {
        return path_and_query.to_string();
    };
    let (path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path_and_query, None),
    };
    let stripped = path.strip_prefix(prefix).unwrap_or(path);
    let normalized = if stripped.is_empty() {
        "/"
    } else if stripped.starts_with('/') {
        stripped
    } else {
        // Ensure leading slash
        return match query {
            Some(q) => format!("/{stripped}?{q}"),
            None => format!("/{stripped}"),
        };
    };
    match query {
        Some(q) => format!("{normalized}?{q}"),
        None => normalized.to_string(),
    }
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
