use crate::auth::{AuthDecision, AuthOutcome, AuthRegistry};
use crate::body::ProxyBody;
use crate::cache::{
    build_cached_http_response, compress_buffered_body, is_compressible_content_type,
    negotiate_encoding, CachedResponse, ClientEncoding, EdgeCacheLookup, EdgeCacheOutcome,
    EdgeCacheRegistry, RouteEdgeCache, COMPRESS_MIN_BYTES,
};
use crate::config::{GatewayConfig, UpstreamProtocol};
use crate::cors::CompiledCors;
use crate::ratelimit::RateLimiterRegistry;
use crate::router::{CompiledRoute, Router};
use crate::upstream::{PickOutcome, UpstreamRegistry};
use crate::util::{
    fast_request_id, u64_to_header_value, ShardedCounter, KEEP_ALIVE, TRAILERS, X_FORWARDED_FOR,
    X_FORWARDED_PROTO, X_OXIDE_CACHE_TAGS, X_OXIDE_DEADLINE_MS, X_OXIDE_DRAINING, X_OXIDE_LOAD,
    X_OXIDE_PURGE_TAGS, X_RATELIMIT_REMAINING, X_REAL_IP,
};
use anyhow::Result;
use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::uri::{Authority, PathAndQuery, Scheme, Uri};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, LengthLimitError, Limited};
use hyper::body::{Body as _, Incoming};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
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
    pub global_cors: Option<Arc<CompiledCors>>,
    pub request_id_header: HeaderName,
    pub healthz_ok_body: Bytes,
    pub healthz_ok_len: HeaderValue,
    pub healthz_draining_body: Bytes,
    pub healthz_draining_len: HeaderValue,
    health_shutdown_tx: watch::Sender<bool>,
}

impl RuntimeSnapshot {
    pub fn compile(config: GatewayConfig) -> Result<Self> {
        let upstreams = UpstreamRegistry::build(&config.upstreams)?;
        let auth = AuthRegistry::build(&config.auth)?;
        let rate_limiters = RateLimiterRegistry::build(&config.routes);
        let edge_caches = EdgeCacheRegistry::build(&config.routes);
        let global_cors = config
            .cors
            .as_ref()
            .map(CompiledCors::compile)
            .transpose()?;
        let router = Router::compile(
            &config.routes,
            &upstreams,
            &auth,
            &rate_limiters,
            &edge_caches,
            global_cors.as_ref(),
        )?;
        let request_id_header = HeaderName::from_str(&config.server.request_id_header)?;

        let ok_bytes = Bytes::from(
            serde_json::to_vec(&serde_json::json!({
                "service": config.server.service_name,
                "status": "ok",
            }))
            .unwrap_or_default(),
        );
        let draining_bytes = Bytes::from(
            serde_json::to_vec(&serde_json::json!({
                "service": config.server.service_name,
                "status": "draining",
            }))
            .unwrap_or_default(),
        );
        let healthz_ok_len = u64_to_header_value(ok_bytes.len() as u64);
        let healthz_draining_len = u64_to_header_value(draining_bytes.len() as u64);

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
            global_cors,
            request_id_header,
            healthz_ok_body: ok_bytes,
            healthz_ok_len,
            healthz_draining_body: draining_bytes,
            healthz_draining_len,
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

/// Sharded cache-line-padded atomic counters to eliminate cross-core contention.
#[derive(Default)]
pub struct GatewayCounters {
    pub total_requests: ShardedCounter,
    pub proxied_requests: ShardedCounter,
    pub healthz_hits: ShardedCounter,
    pub route_not_found: AtomicU64,
    pub rate_limited: AtomicU64,
    pub overload_sheds: AtomicU64,
    pub body_too_large: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub upstream_timeouts: AtomicU64,
    pub retries_performed: AtomicU64,
    pub hedged_requests: AtomicU64,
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
    fast_request_id()
}

/// Core zero-allocation streaming reverse-proxy pipeline for a matched route.
pub async fn proxy_request(
    snapshot: &RuntimeSnapshot,
    counters: &GatewayCounters,
    req: Request<Incoming>,
    remote_ip: &str,
    remote_ip_header: &HeaderValue,
    request_id: HeaderValue,
    is_tls: bool,
) -> Response<ProxyBody> {
    let req_started = Instant::now();
    let req_id_hdr = &snapshot.request_id_header;
    let method = req.method().clone();

    let Some(route) = snapshot.router.match_request(&method, req.uri().path()) else {
        // Answer CORS preflight even if route is method-restricted when global CORS is enabled
        if let Some(cors) = &snapshot.global_cors {
            if let Some(preflight) =
                cors.try_handle_preflight(&method, req.headers(), req_id_hdr, &request_id)
            {
                return preflight;
            }
        }
        counters.route_not_found.fetch_add(1, Ordering::Relaxed);
        let mut resp = json_error(
            StatusCode::NOT_FOUND,
            "route_not_found",
            "No gateway route matches the requested path",
            req_id_hdr,
            &request_id,
        );
        if let Some(cors) = &snapshot.global_cors {
            cors.apply_response_headers(req.headers().get(header::ORIGIN), resp.headers_mut());
        }
        return resp;
    };

    // Edge CORS preflight fast-path (`OPTIONS` -> 204 No Content, zero auth/PHP hops)
    let req_origin = route
        .cors
        .as_ref()
        .and_then(|_| req.headers().get(header::ORIGIN).cloned());
    if let Some(cors) = &route.cors {
        if let Some(preflight) =
            cors.try_handle_preflight(&method, req.headers(), req_id_hdr, &request_id)
        {
            route
                .latency
                .observe(preflight.status(), req_started.elapsed());
            return preflight;
        }
    }

    let (mut resp, finished_at) = execute_matched_route(
        snapshot,
        counters,
        route,
        method,
        req,
        remote_ip,
        remote_ip_header,
        request_id,
        is_tls,
        req_started,
    )
    .await;

    if let Some(cors) = &route.cors {
        cors.apply_response_headers(req_origin.as_ref(), resp.headers_mut());
    }
    let elapsed = match finished_at {
        Some(fin) => fin.saturating_duration_since(req_started),
        None => req_started.elapsed(),
    };
    route.latency.observe(resp.status(), elapsed);
    resp
}

struct PendingEdgeCache {
    cache_key: u128,
    client_encoding: ClientEncoding,
    if_none_match: Option<HeaderValue>,
    stale_fallback: Option<Arc<CachedResponse>>,
}

#[allow(clippy::too_many_arguments)]
async fn execute_matched_route(
    snapshot: &RuntimeSnapshot,
    counters: &GatewayCounters,
    route: &CompiledRoute,
    method: Method,
    req: Request<Incoming>,
    remote_ip: &str,
    remote_ip_header: &HeaderValue,
    request_id: HeaderValue,
    is_tls: bool,
    req_started: Instant,
) -> (Response<ProxyBody>, Option<Instant>) {
    let req_id_hdr = &snapshot.request_id_header;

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
            return (
                json_error(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "payload_too_large",
                    "Request body exceeds gateway limit",
                    req_id_hdr,
                    &request_id,
                ),
                None,
            );
        }
    }

    // 1. Auth policy verification (direct pre-linked Arc — zero HashMap lookup!)
    let mut auth_outcome: Option<Arc<AuthOutcome>> = None;
    let mut auth_was_cached = true;

    if let Some(policy) = &route.auth {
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
                auth_was_cached = outcome.from_gateway_cache;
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
                return (
                    builder
                        .body(ProxyBody::full(denied.body))
                        .expect("valid auth deny response"),
                    None,
                );
            }
            AuthDecision::UpstreamError(msg) => {
                counters.upstream_errors.fetch_add(1, Ordering::Relaxed);
                warn!(route = %route.name, error = %msg, "Auth verification failed");
                return (
                    json_error(
                        StatusCode::BAD_GATEWAY,
                        "auth_upstream_error",
                        "Authentication service unavailable",
                        req_id_hdr,
                        &request_id,
                    ),
                    None,
                );
            }
        }
    }

    let auth_inject = auth_outcome.as_ref().map(|o| o.inject_headers.as_slice());
    let route_add =
        (!route.add_request_headers.is_empty()).then_some(route.add_request_headers.as_slice());

    // 2. Optional lock-free GCRA rate limiter (reuses req_started — zero extra clock syscall,
    //    and runs BEFORE request HeaderMap mutation!)
    let mut rl_remaining: Option<u32> = None;
    if let Some(limiter) = &route.rate_limiter {
        let decision = limiter.check_with_context(
            remote_ip,
            req.headers(),
            auth_inject,
            route_add,
            req_started,
        );
        if !decision.allowed {
            counters.rate_limited.fetch_add(1, Ordering::Relaxed);
            let mut resp = json_error(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limit_exceeded",
                "Too many requests",
                req_id_hdr,
                &request_id,
            );
            resp.headers_mut().insert(
                header::RETRY_AFTER,
                u64_to_header_value(decision.retry_after_secs),
            );
            resp.headers_mut()
                .insert(X_RATELIMIT_REMAINING, HeaderValue::from_static("0"));
            return (resp, None);
        }
        rl_remaining = Some(decision.remaining);
    }

    let client_accept_encoding = if route.edge_cache.is_some() || route.compress {
        negotiate_encoding(req.headers().get(header::ACCEPT_ENCODING))
    } else {
        ClientEncoding::Identity
    };

    // 3. Edge Cache HIT / SWR fast-path BEFORE mutating request headers or computing PathAndQuery!
    let mut pending_edge_cache: Option<PendingEdgeCache> = None;
    if let Some(ec) = &route.edge_cache {
        if ec.is_request_eligible(&method, req.headers()) {
            let pq_str = req
                .uri()
                .path_and_query()
                .map(|p| p.as_str())
                .unwrap_or_else(|| req.uri().path());
            let cache_key = ec.compute_key(
                req.headers().get(header::HOST),
                pq_str,
                req.headers(),
                auth_inject,
                route_add,
            );
            match ec.lookup_fast(cache_key, req_started).await {
                EdgeCacheLookup::Fresh(entry) => {
                    let inm_str = req
                        .headers()
                        .get(header::IF_NONE_MATCH)
                        .and_then(|v| v.to_str().ok());
                    let mut resp = build_cached_http_response(
                        &entry,
                        client_accept_encoding,
                        inm_str,
                        method == Method::HEAD,
                        req_id_hdr,
                        &request_id,
                        "HIT",
                    )
                    .await;
                    apply_post_headers(&mut resp, auth_outcome.as_deref(), route, rl_remaining);
                    return (resp, None);
                }
                EdgeCacheLookup::StaleRevalidate {
                    entry,
                    trigger_refresh,
                } => {
                    let inm_str = req
                        .headers()
                        .get(header::IF_NONE_MATCH)
                        .and_then(|v| v.to_str().ok());
                    let mut resp = build_cached_http_response(
                        &entry,
                        client_accept_encoding,
                        inm_str,
                        method == Method::HEAD,
                        req_id_hdr,
                        &request_id,
                        "STALE",
                    )
                    .await;
                    apply_post_headers(&mut resp, auth_outcome.as_deref(), route, rl_remaining);

                    if trigger_refresh {
                        if let Ok(target_pq) =
                            compute_target_path_and_query(req.uri(), route.strip_prefix.as_deref())
                        {
                            let (mut bg_parts, _) = req.into_parts();
                            let strip_headers: &[HeaderName] = match &auth_outcome {
                                Some(o) => &o.remaining_strip_headers,
                                None => &[],
                            };
                            sanitize_and_forward_headers_in_place(
                                &mut bg_parts.headers,
                                remote_ip,
                                remote_ip_header,
                                &request_id,
                                req_id_hdr,
                                snapshot.config.server.trust_forwarded_headers,
                                is_tls,
                                strip_headers,
                            );
                            if let Some(outcome) = &auth_outcome {
                                for (k, v) in &outcome.inject_headers {
                                    bg_parts.headers.insert(k.clone(), v.clone());
                                }
                            }
                            for (k, v) in &route.add_request_headers {
                                bg_parts.headers.insert(k.clone(), v.clone());
                            }
                            spawn_swr_refresh(
                                Arc::clone(ec),
                                Arc::clone(&route.upstream),
                                route.timeout.unwrap_or(route.upstream.request_timeout),
                                snapshot.config.server.propagate_deadline,
                                cache_key,
                                method,
                                target_pq,
                                bg_parts.headers,
                                entry,
                            );
                        } else {
                            entry.clear_revalidating();
                        }
                    }

                    return (resp, None);
                }
                EdgeCacheLookup::StaleErrorFallback(stale_entry) => {
                    pending_edge_cache = Some(PendingEdgeCache {
                        cache_key,
                        client_encoding: client_accept_encoding,
                        if_none_match: req.headers().get(header::IF_NONE_MATCH).cloned(),
                        stale_fallback: Some(stale_entry),
                    });
                }
                EdgeCacheLookup::Miss => {
                    pending_edge_cache = Some(PendingEdgeCache {
                        cache_key,
                        client_encoding: client_accept_encoding,
                        if_none_match: req.headers().get(header::IF_NONE_MATCH).cloned(),
                        stale_fallback: None,
                    });
                }
            }
        }
    }

    // 4. Sanitize & enrich incoming headers IN-PLACE (only reached on proxy or edge-cache miss)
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

    let strip_headers: &[HeaderName] = match &auth_outcome {
        Some(outcome) => &outcome.remaining_strip_headers,
        None => &[],
    };

    sanitize_and_forward_headers_in_place(
        &mut parts.headers,
        remote_ip,
        remote_ip_header,
        &request_id,
        req_id_hdr,
        snapshot.config.server.trust_forwarded_headers,
        is_tls,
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

    // 5. Compute target PathAndQuery without re-parsing `http://host...` strings
    let target_pq = match compute_target_path_and_query(&parts.uri, route.strip_prefix.as_deref()) {
        Ok(pq) => pq,
        Err(e) => {
            counters.upstream_errors.fetch_add(1, Ordering::Relaxed);
            return (
                json_error(
                    StatusCode::BAD_GATEWAY,
                    "invalid_upstream_uri",
                    &format!("Failed to compute upstream path: {e}"),
                    req_id_hdr,
                    &request_id,
                ),
                None,
            );
        }
    };

    // 6. Edge Cache MISS / singleflight coalescing (boxed so cold path stays off hot stack)
    if let (Some(ec), Some(pending)) = (&route.edge_cache, pending_edge_cache) {
        return Box::pin(handle_edge_cache_miss(
            snapshot,
            ec,
            pending.cache_key,
            pending.client_encoding,
            pending.if_none_match,
            pending.stale_fallback,
            route,
            counters,
            method,
            target_pq,
            parts.headers,
            max_body,
            req_id_hdr,
            request_id,
            auth_outcome,
            rl_remaining,
            req_started,
            auth_was_cached,
        ))
        .await;
    }

    // 7. Standard zero-copy streaming upstream proxy (with optional buffering shield & compression)
    let mut out_headers = parts.headers;
    match dispatch_upstream(
        route,
        counters,
        &method,
        &target_pq,
        &mut out_headers,
        Some(incoming_body),
        is_idempotent_empty,
        max_body,
        req_id_hdr,
        &request_id,
        req_started,
        auth_was_cached,
        snapshot.config.server.propagate_deadline,
    )
    .await
    {
        Ok((up_resp, finished_at)) => {
            // Surrogate-key invalidation: await purge BEFORE returning to client for strict
            // read-your-own-writes consistency across all edge caches!
            apply_inband_cache_purge(snapshot, up_resp.headers()).await;

            let resp = if route.buffer_response_bytes.is_some() || route.compress {
                finalize_buffered_or_compressed_response(
                    up_resp,
                    &method,
                    client_accept_encoding,
                    req_id_hdr,
                    &request_id,
                    auth_outcome.as_deref(),
                    route,
                    rl_remaining,
                )
                .await
            } else {
                build_client_response(
                    up_resp,
                    req_id_hdr,
                    &request_id,
                    auth_outcome.as_deref(),
                    route,
                    rl_remaining,
                )
            };
            (resp, Some(finished_at))
        }
        Err(err_resp) => (err_resp, None),
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_swr_refresh(
    ec: Arc<RouteEdgeCache>,
    cluster: Arc<crate::upstream::UpstreamCluster>,
    timeout: Duration,
    propagate_deadline: bool,
    cache_key: u128,
    method: Method,
    target_pq: PathAndQuery,
    mut headers: HeaderMap,
    stale_entry: Arc<CachedResponse>,
) {
    tokio::spawn(async move {
        let Some((_, node)) = cluster.pick_node(None) else {
            stale_entry.clear_revalidating();
            return;
        };
        let Ok(uri) = build_upstream_uri(&node.authority, &target_pq) else {
            stale_entry.clear_revalidating();
            return;
        };
        if propagate_deadline {
            let ms = (timeout.as_millis() as u64).max(1);
            headers.insert(X_OXIDE_DEADLINE_MS, u64_to_header_value(ms));
        }
        let mut up_req = Request::new(ProxyBody::empty());
        *up_req.method_mut() = method;
        *up_req.uri_mut() = uri;
        *up_req.headers_mut() = headers;

        let _guard = node.enter_request();
        let started = Instant::now();
        match tokio::time::timeout(timeout, cluster.send_request(&node, up_req)).await {
            Ok(Ok(up_resp)) => {
                if let Some(load) = up_resp
                    .headers()
                    .get(&X_OXIDE_LOAD)
                    .and_then(|v| v.to_str().ok())
                {
                    node.apply_inband_load_header(load);
                }
                let status = up_resp.status();
                node.record_success(started.elapsed());
                if let Some(policy) = ec.response_ttl_policy(status, up_resp.headers()) {
                    let content_len_ok = up_resp
                        .headers()
                        .get(header::CONTENT_LENGTH)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.trim().parse::<usize>().ok())
                        .is_none_or(|n| n <= ec.max_body_bytes);
                    if content_len_ok {
                        let (mut resp_parts, body) = up_resp.into_parts();
                        if let Some(raw_tags) = resp_parts
                            .headers
                            .get(&X_OXIDE_CACHE_TAGS)
                            .and_then(|v| v.to_str().ok())
                        {
                            ec.register_tags(cache_key, raw_tags);
                        }
                        if cluster.protocol != UpstreamProtocol::H2c {
                            strip_hop_by_hop_in_place(&mut resp_parts.headers);
                        }
                        strip_internal_oxide_headers(&mut resp_parts.headers);
                        if let Ok(collected) = Limited::new(body, ec.max_body_bytes).collect().await
                        {
                            let stored_headers: Vec<(HeaderName, HeaderValue)> = resp_parts
                                .headers
                                .iter()
                                .map(|(k, v)| (k.clone(), v.clone()))
                                .collect();
                            let fresh = Arc::new(CachedResponse::new(
                                resp_parts.status,
                                stored_headers,
                                collected.to_bytes(),
                                policy,
                                ec.compress,
                            ));
                            ec.insert_entry(cache_key, fresh).await;
                            return;
                        }
                    }
                }
                stale_entry.clear_revalidating();
            }
            _ => {
                node.record_error(&cluster.circuit_breaker);
                stale_entry.clear_revalidating();
            }
        }
    });
}

#[allow(clippy::too_many_arguments)]
async fn handle_edge_cache_miss(
    snapshot: &RuntimeSnapshot,
    ec: &RouteEdgeCache,
    cache_key: u128,
    client_encoding: ClientEncoding,
    if_none_match_val: Option<HeaderValue>,
    stale_fallback: Option<Arc<CachedResponse>>,
    route: &CompiledRoute,
    counters: &GatewayCounters,
    method: Method,
    target_pq: PathAndQuery,
    mut out_headers: HeaderMap,
    max_body: usize,
    req_id_hdr: &HeaderName,
    request_id: HeaderValue,
    auth_outcome: Option<Arc<AuthOutcome>>,
    rl_remaining: Option<u32>,
    req_started: Instant,
    auth_was_cached: bool,
) -> (Response<ProxyBody>, Option<Instant>) {
    let inm_str = if_none_match_val.as_ref().and_then(|v| v.to_str().ok());
    let head_only = method == Method::HEAD;
    let propagate_deadline = snapshot.config.server.propagate_deadline;

    let outcome = ec
        .get_or_fetch(cache_key, req_started, || async {
            let (up_resp, _) = match dispatch_upstream(
                route,
                counters,
                &method,
                &target_pq,
                &mut out_headers,
                None,
                true,
                max_body,
                req_id_hdr,
                &request_id,
                req_started,
                auth_was_cached,
                propagate_deadline,
            )
            .await
            {
                Ok(r) => r,
                Err(err_resp) => {
                    return Err(std::sync::Mutex::new(Some(err_resp)));
                }
            };

            apply_inband_cache_purge(snapshot, up_resp.headers()).await;

            let status = up_resp.status();
            if let Some(policy) = ec.response_ttl_policy(status, up_resp.headers()) {
                let content_len_ok = up_resp
                    .headers()
                    .get(header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<usize>().ok())
                    .is_none_or(|n| n <= ec.max_body_bytes);

                if content_len_ok {
                    let (mut resp_parts, body) = up_resp.into_parts();
                    if let Some(raw_tags) = resp_parts
                        .headers
                        .get(&X_OXIDE_CACHE_TAGS)
                        .and_then(|v| v.to_str().ok())
                    {
                        ec.register_tags(cache_key, raw_tags);
                    }
                    if route.upstream.protocol != UpstreamProtocol::H2c {
                        strip_hop_by_hop_in_place(&mut resp_parts.headers);
                    }
                    strip_internal_oxide_headers(&mut resp_parts.headers);
                    let limited = Limited::new(body, ec.max_body_bytes);
                    if let Ok(collected) = limited.collect().await {
                        let body_bytes = collected.to_bytes();
                        let stored_headers: Vec<(HeaderName, HeaderValue)> = resp_parts
                            .headers
                            .iter()
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect();
                        return Ok(Arc::new(CachedResponse::new(
                            resp_parts.status,
                            stored_headers,
                            body_bytes,
                            policy,
                            ec.compress,
                        )));
                    }
                    return Err(std::sync::Mutex::new(Some(json_error(
                        StatusCode::BAD_GATEWAY,
                        "upstream_body_read_error",
                        "Failed to read cacheable upstream response",
                        req_id_hdr,
                        &request_id,
                    ))));
                }
            }

            // Uncacheable response: pass through directly without storing in Moka
            let client_resp = build_client_response(
                up_resp,
                req_id_hdr,
                &request_id,
                auth_outcome.as_deref(),
                route,
                rl_remaining,
            );
            Err(std::sync::Mutex::new(Some(client_resp)))
        })
        .await;

    let resp = match outcome {
        Ok(EdgeCacheOutcome::Hit(entry)) => {
            let mut resp = build_cached_http_response(
                &entry,
                client_encoding,
                inm_str,
                head_only,
                req_id_hdr,
                &request_id,
                "HIT",
            )
            .await;
            apply_post_headers(&mut resp, auth_outcome.as_deref(), route, rl_remaining);
            resp
        }
        Ok(EdgeCacheOutcome::Coalesced(entry)) => {
            let mut resp = build_cached_http_response(
                &entry,
                client_encoding,
                inm_str,
                head_only,
                req_id_hdr,
                &request_id,
                "COALESCED",
            )
            .await;
            apply_post_headers(&mut resp, auth_outcome.as_deref(), route, rl_remaining);
            resp
        }
        Ok(EdgeCacheOutcome::MissCached(entry)) => {
            let mut resp = build_cached_http_response(
                &entry,
                client_encoding,
                inm_str,
                head_only,
                req_id_hdr,
                &request_id,
                "MISS",
            )
            .await;
            apply_post_headers(&mut resp, auth_outcome.as_deref(), route, rl_remaining);
            resp
        }
        Err(arc_bypass) => {
            let bypass_resp = arc_bypass.lock().ok().and_then(|mut g| g.take());
            let is_5xx = bypass_resp
                .as_ref()
                .is_none_or(|r| r.status().is_server_error());

            // Stale-If-Error: serve stale cached entry on 5xx / timeout / upstream failure
            if is_5xx {
                if let Some(stale) = stale_fallback {
                    ec.record_stale_error_serve();
                    // Re-insert so subsequent requests during outage continue hitting SIE window
                    ec.insert_entry(cache_key, Arc::clone(&stale)).await;
                    let mut resp = build_cached_http_response(
                        &stale,
                        client_encoding,
                        inm_str,
                        head_only,
                        req_id_hdr,
                        &request_id,
                        "STALE-IF-ERROR",
                    )
                    .await;
                    apply_post_headers(&mut resp, auth_outcome.as_deref(), route, rl_remaining);
                    return (resp, None);
                }
            }

            if let Some(resp) = bypass_resp {
                resp
            } else {
                let mut fresh_headers = out_headers;
                match dispatch_upstream(
                    route,
                    counters,
                    &method,
                    &target_pq,
                    &mut fresh_headers,
                    None,
                    true,
                    max_body,
                    req_id_hdr,
                    &request_id,
                    req_started,
                    auth_was_cached,
                    propagate_deadline,
                )
                .await
                {
                    Ok((up_resp, _)) => {
                        apply_inband_cache_purge(snapshot, up_resp.headers()).await;
                        build_client_response(
                            up_resp,
                            req_id_hdr,
                            &request_id,
                            auth_outcome.as_deref(),
                            route,
                            rl_remaining,
                        )
                    }
                    Err(err_resp) => err_resp,
                }
            }
        }
    };
    (resp, None)
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_upstream(
    route: &CompiledRoute,
    counters: &GatewayCounters,
    method: &Method,
    target_pq: &PathAndQuery,
    out_headers: &mut HeaderMap,
    mut body_slot: Option<Incoming>,
    is_idempotent_empty: bool,
    max_body: usize,
    req_id_hdr: &HeaderName,
    request_id: &HeaderValue,
    req_started: Instant,
    auth_was_cached: bool,
    propagate_deadline: bool,
) -> std::result::Result<(Response<Incoming>, Instant), Response<ProxyBody>> {
    let cluster = &route.upstream;
    let timeout = route.timeout.unwrap_or(cluster.request_timeout);

    // Speculative request hedging for safe idempotent requests across multi-node clusters
    if is_idempotent_empty {
        if let Some(hedge_delay) = route.hedge_after {
            if cluster.node_count() >= 2 {
                return Box::pin(dispatch_hedged_upstream(
                    route,
                    counters,
                    method,
                    target_pq,
                    out_headers,
                    timeout,
                    hedge_delay,
                    req_id_hdr,
                    request_id,
                    req_started,
                    auth_was_cached,
                    propagate_deadline,
                ))
                .await;
            }
        }
    }

    let max_attempts = if is_idempotent_empty {
        (cluster.retries + 1).min(cluster.node_count().max(1))
    } else {
        1
    };

    let mut excluded_idx: Option<usize> = None;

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
                    request_id,
                );
                resp.headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
                return Err(resp);
            }
            PickOutcome::Unavailable => {
                counters.upstream_errors.fetch_add(1, Ordering::Relaxed);
                return Err(json_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "no_healthy_upstream",
                    "All upstream instances are currently draining or unhealthy",
                    req_id_hdr,
                    request_id,
                ));
            }
        };

        let _node_guard = node.enter_request();
        let started = if attempt == 0 && auth_was_cached {
            req_started
        } else {
            Instant::now()
        };

        let uri = match build_upstream_uri(&node.authority, target_pq) {
            Ok(u) => u,
            Err(e) => {
                counters.upstream_errors.fetch_add(1, Ordering::Relaxed);
                return Err(json_error(
                    StatusCode::BAD_GATEWAY,
                    "invalid_upstream_uri",
                    &format!("Failed to build upstream URI: {e}"),
                    req_id_hdr,
                    request_id,
                ));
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

        if propagate_deadline {
            let rem_ms = if attempt == 0 && auth_was_cached {
                (timeout.as_millis() as u64).max(1)
            } else {
                (timeout.saturating_sub(req_started.elapsed()).as_millis() as u64).max(1)
            };
            out_headers.insert(X_OXIDE_DEADLINE_MS, u64_to_header_value(rem_ms));
        }

        if attempt + 1 == max_attempts {
            *up_req.headers_mut() = std::mem::take(out_headers);
        } else {
            *up_req.headers_mut() = out_headers.clone();
        }

        match tokio::time::timeout(timeout, cluster.send_request(&node, up_req)).await {
            Ok(Ok(up_resp)) => {
                if let Some(load) = up_resp
                    .headers()
                    .get(&X_OXIDE_LOAD)
                    .and_then(|v| v.to_str().ok())
                {
                    node.apply_inband_load_header(load);
                }
                let status = up_resp.status();

                if status == StatusCode::SERVICE_UNAVAILABLE && attempt + 1 < max_attempts {
                    if up_resp.headers().contains_key(&X_OXIDE_DRAINING) {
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
                let finished_at = Instant::now();
                node.record_success(finished_at.saturating_duration_since(started));
                counters.proxied_requests.inc();
                return Ok((up_resp, finished_at));
            }
            Ok(Err(err)) => {
                if is_body_limit_error(&err) {
                    counters.body_too_large.fetch_add(1, Ordering::Relaxed);
                    return Err(json_error(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "payload_too_large",
                        "Streaming request body exceeded gateway limit",
                        req_id_hdr,
                        request_id,
                    ));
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
                return Err(json_error(
                    StatusCode::BAD_GATEWAY,
                    "upstream_error",
                    "Upstream service unavailable",
                    req_id_hdr,
                    request_id,
                ));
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
                return Err(json_error(
                    StatusCode::GATEWAY_TIMEOUT,
                    "upstream_timeout",
                    "Upstream service timed out",
                    req_id_hdr,
                    request_id,
                ));
            }
        }
    }

    counters.upstream_errors.fetch_add(1, Ordering::Relaxed);
    Err(json_error(
        StatusCode::BAD_GATEWAY,
        "upstream_exhausted",
        "All upstream attempts failed",
        req_id_hdr,
        request_id,
    ))
}

/// Fires a primary request and, if headers have not arrived within `hedge_delay`, fires a
/// speculative hedged request to a second healthy node; whichever finishes first wins and
/// dropping the loser automatically cancels its `h2c` stream (`RST_STREAM`).
#[allow(clippy::too_many_arguments)]
async fn dispatch_hedged_upstream(
    route: &CompiledRoute,
    counters: &GatewayCounters,
    method: &Method,
    target_pq: &PathAndQuery,
    out_headers: &mut HeaderMap,
    timeout: Duration,
    hedge_delay: Duration,
    req_id_hdr: &HeaderName,
    request_id: &HeaderValue,
    req_started: Instant,
    auth_was_cached: bool,
    propagate_deadline: bool,
) -> std::result::Result<(Response<Incoming>, Instant), Response<ProxyBody>> {
    let cluster = &route.upstream;
    let (primary_idx, primary_node) = match cluster.pick_node_with_backpressure(None) {
        PickOutcome::Selected(idx, node) => (idx, node),
        PickOutcome::Overloaded => {
            counters.overload_sheds.fetch_add(1, Ordering::Relaxed);
            let mut resp = json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "upstream_overloaded",
                "Upstream PHP worker pool is currently saturated; retry shortly",
                req_id_hdr,
                request_id,
            );
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
            return Err(resp);
        }
        PickOutcome::Unavailable => {
            counters.upstream_errors.fetch_add(1, Ordering::Relaxed);
            return Err(json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "no_healthy_upstream",
                "All upstream instances are currently draining or unhealthy",
                req_id_hdr,
                request_id,
            ));
        }
    };

    let primary_uri = build_upstream_uri(&primary_node.authority, target_pq).map_err(|e| {
        counters.upstream_errors.fetch_add(1, Ordering::Relaxed);
        json_error(
            StatusCode::BAD_GATEWAY,
            "invalid_upstream_uri",
            &format!("Failed to build upstream URI: {e}"),
            req_id_hdr,
            request_id,
        )
    })?;

    if propagate_deadline {
        let rem_ms = if auth_was_cached {
            (timeout.as_millis() as u64).max(1)
        } else {
            (timeout.saturating_sub(req_started.elapsed()).as_millis() as u64).max(1)
        };
        out_headers.insert(X_OXIDE_DEADLINE_MS, u64_to_header_value(rem_ms));
    }

    let mut primary_req = Request::new(ProxyBody::empty());
    *primary_req.method_mut() = method.clone();
    *primary_req.uri_mut() = primary_uri;
    *primary_req.headers_mut() = out_headers.clone();

    let _primary_guard = primary_node.enter_request();
    let primary_started = if auth_was_cached {
        req_started
    } else {
        Instant::now()
    };
    let deadline = tokio::time::Instant::now() + timeout;
    let mut primary_fut = Box::pin(cluster.send_request(&primary_node, primary_req));

    // Phase 1: Wait up to `hedge_delay` (bounded by overall `deadline`) for primary
    let hedge_deadline = (tokio::time::Instant::now() + hedge_delay).min(deadline);
    let primary_early = tokio::select! {
        res = &mut primary_fut => Some(res),
        _ = tokio::time::sleep_until(hedge_deadline) => None,
    };

    if let Some(Ok(resp)) = primary_early {
        if let Some(load) = resp
            .headers()
            .get(&X_OXIDE_LOAD)
            .and_then(|v| v.to_str().ok())
        {
            primary_node.apply_inband_load_header(load);
        }
        if resp.status() != StatusCode::SERVICE_UNAVAILABLE {
            let finished = Instant::now();
            primary_node.record_success(finished.saturating_duration_since(primary_started));
            counters.proxied_requests.inc();
            return Ok((resp, finished));
        }
        if resp.headers().contains_key(&X_OXIDE_DRAINING) {
            primary_node.mark_draining();
        }
        // Primary returned 503 early: immediately fail over to secondary node below
        if let PickOutcome::Selected(_, sec_node) =
            cluster.pick_node_with_backpressure(Some(primary_idx))
        {
            return send_single_hedged_fallback(
                cluster,
                sec_node,
                method,
                target_pq,
                std::mem::take(out_headers),
                deadline,
                counters,
                req_id_hdr,
                request_id,
            )
            .await;
        }
        let finished = Instant::now();
        counters.proxied_requests.inc();
        return Ok((resp, finished));
    } else if let Some(Err(e)) = primary_early {
        primary_node.record_error(&cluster.circuit_breaker);
        warn!(route = %route.name, upstream = %primary_node.url, error = %e, "Primary hedged request failed; failing over");
        if let PickOutcome::Selected(_, sec_node) =
            cluster.pick_node_with_backpressure(Some(primary_idx))
        {
            return send_single_hedged_fallback(
                cluster,
                sec_node,
                method,
                target_pq,
                std::mem::take(out_headers),
                deadline,
                counters,
                req_id_hdr,
                request_id,
            )
            .await;
        }
        counters.upstream_errors.fetch_add(1, Ordering::Relaxed);
        return Err(json_error(
            StatusCode::BAD_GATEWAY,
            "upstream_error",
            "Upstream service unavailable",
            req_id_hdr,
            request_id,
        ));
    }

    // Phase 2: Primary exceeded `hedge_delay` — fire speculative secondary request and race both!
    let secondary = match cluster.pick_node_with_backpressure(Some(primary_idx)) {
        PickOutcome::Selected(_, node) => Some(node),
        _ => None,
    };

    let Some(sec_node) = secondary else {
        // No secondary node available; finish awaiting primary up to deadline
        return match tokio::time::timeout_at(deadline, primary_fut).await {
            Ok(Ok(resp)) => {
                let finished = Instant::now();
                primary_node.record_success(finished.saturating_duration_since(primary_started));
                counters.proxied_requests.inc();
                Ok((resp, finished))
            }
            Ok(Err(_)) => {
                primary_node.record_error(&cluster.circuit_breaker);
                counters.upstream_errors.fetch_add(1, Ordering::Relaxed);
                Err(json_error(
                    StatusCode::BAD_GATEWAY,
                    "upstream_error",
                    "Upstream service unavailable",
                    req_id_hdr,
                    request_id,
                ))
            }
            Err(_) => {
                primary_node.record_error(&cluster.circuit_breaker);
                counters.upstream_timeouts.fetch_add(1, Ordering::Relaxed);
                Err(json_error(
                    StatusCode::GATEWAY_TIMEOUT,
                    "upstream_timeout",
                    "Upstream service timed out",
                    req_id_hdr,
                    request_id,
                ))
            }
        };
    };

    let Ok(sec_uri) = build_upstream_uri(&sec_node.authority, target_pq) else {
        return match tokio::time::timeout_at(deadline, primary_fut).await {
            Ok(Ok(resp)) => {
                let finished = Instant::now();
                primary_node.record_success(finished.saturating_duration_since(primary_started));
                counters.proxied_requests.inc();
                Ok((resp, finished))
            }
            _ => {
                counters.upstream_errors.fetch_add(1, Ordering::Relaxed);
                Err(json_error(
                    StatusCode::BAD_GATEWAY,
                    "upstream_error",
                    "Upstream service unavailable",
                    req_id_hdr,
                    request_id,
                ))
            }
        };
    };

    if propagate_deadline {
        let rem_ms = (deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .as_millis() as u64)
            .max(1);
        out_headers.insert(X_OXIDE_DEADLINE_MS, u64_to_header_value(rem_ms));
    }

    counters.hedged_requests.fetch_add(1, Ordering::Relaxed);
    let mut sec_req = Request::new(ProxyBody::empty());
    *sec_req.method_mut() = method.clone();
    *sec_req.uri_mut() = sec_uri;
    *sec_req.headers_mut() = std::mem::take(out_headers);

    let _sec_guard = sec_node.enter_request();
    let sec_started = Instant::now();
    let mut sec_fut = Box::pin(cluster.send_request(&sec_node, sec_req));

    // Race primary vs hedged secondary up to overall deadline
    tokio::select! {
        res = &mut primary_fut => {
            if let Ok(resp) = res {
                if resp.status() != StatusCode::SERVICE_UNAVAILABLE {
                    let finished = Instant::now();
                    primary_node.record_success(finished.saturating_duration_since(primary_started));
                    counters.proxied_requests.inc();
                    return Ok((resp, finished));
                }
            } else {
                primary_node.record_error(&cluster.circuit_breaker);
            }
            // Primary failed or returned 503 — wait for hedged secondary
            match tokio::time::timeout_at(deadline, sec_fut).await {
                Ok(Ok(resp)) => {
                    let finished = Instant::now();
                    sec_node.record_success(finished.saturating_duration_since(sec_started));
                    counters.proxied_requests.inc();
                    Ok((resp, finished))
                }
                Ok(Err(_)) => {
                    sec_node.record_error(&cluster.circuit_breaker);
                    counters.upstream_errors.fetch_add(1, Ordering::Relaxed);
                    Err(json_error(StatusCode::BAD_GATEWAY, "upstream_error", "Upstream service unavailable", req_id_hdr, request_id))
                }
                Err(_) => {
                    sec_node.record_error(&cluster.circuit_breaker);
                    counters.upstream_timeouts.fetch_add(1, Ordering::Relaxed);
                    Err(json_error(StatusCode::GATEWAY_TIMEOUT, "upstream_timeout", "Upstream service timed out", req_id_hdr, request_id))
                }
            }
        }
        res = &mut sec_fut => {
            if let Ok(resp) = res {
                if let Some(load) = resp
                    .headers()
                    .get(&X_OXIDE_LOAD)
                    .and_then(|v| v.to_str().ok())
                {
                    sec_node.apply_inband_load_header(load);
                }
                if resp.status() != StatusCode::SERVICE_UNAVAILABLE {
                    let finished = Instant::now();
                    sec_node.record_success(finished.saturating_duration_since(sec_started));
                    counters.proxied_requests.inc();
                    return Ok((resp, finished));
                }
            } else {
                sec_node.record_error(&cluster.circuit_breaker);
            }
            // Secondary failed or returned 503 — wait for primary
            match tokio::time::timeout_at(deadline, primary_fut).await {
                Ok(Ok(resp)) => {
                    let finished = Instant::now();
                    primary_node.record_success(finished.saturating_duration_since(primary_started));
                    counters.proxied_requests.inc();
                    Ok((resp, finished))
                }
                Ok(Err(_)) => {
                    primary_node.record_error(&cluster.circuit_breaker);
                    counters.upstream_errors.fetch_add(1, Ordering::Relaxed);
                    Err(json_error(StatusCode::BAD_GATEWAY, "upstream_error", "Upstream service unavailable", req_id_hdr, request_id))
                }
                Err(_) => {
                    primary_node.record_error(&cluster.circuit_breaker);
                    counters.upstream_timeouts.fetch_add(1, Ordering::Relaxed);
                    Err(json_error(StatusCode::GATEWAY_TIMEOUT, "upstream_timeout", "Upstream service timed out", req_id_hdr, request_id))
                }
            }
        }
        _ = tokio::time::sleep_until(deadline) => {
            primary_node.record_error(&cluster.circuit_breaker);
            sec_node.record_error(&cluster.circuit_breaker);
            counters.upstream_timeouts.fetch_add(1, Ordering::Relaxed);
            Err(json_error(StatusCode::GATEWAY_TIMEOUT, "upstream_timeout", "Upstream service timed out", req_id_hdr, request_id))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_single_hedged_fallback(
    cluster: &crate::upstream::UpstreamCluster,
    node: Arc<crate::upstream::UpstreamNode>,
    method: &Method,
    target_pq: &PathAndQuery,
    headers: HeaderMap,
    deadline: tokio::time::Instant,
    counters: &GatewayCounters,
    req_id_hdr: &HeaderName,
    request_id: &HeaderValue,
) -> std::result::Result<(Response<Incoming>, Instant), Response<ProxyBody>> {
    counters.retries_performed.fetch_add(1, Ordering::Relaxed);
    let uri = build_upstream_uri(&node.authority, target_pq).map_err(|e| {
        counters.upstream_errors.fetch_add(1, Ordering::Relaxed);
        json_error(
            StatusCode::BAD_GATEWAY,
            "invalid_upstream_uri",
            &format!("Failed to build upstream URI: {e}"),
            req_id_hdr,
            request_id,
        )
    })?;
    let mut req = Request::new(ProxyBody::empty());
    *req.method_mut() = method.clone();
    *req.uri_mut() = uri;
    *req.headers_mut() = headers;
    let _guard = node.enter_request();
    let started = Instant::now();
    match tokio::time::timeout_at(deadline, cluster.send_request(&node, req)).await {
        Ok(Ok(resp)) => {
            let finished = Instant::now();
            node.record_success(finished.saturating_duration_since(started));
            counters.proxied_requests.inc();
            Ok((resp, finished))
        }
        Ok(Err(_)) => {
            node.record_error(&cluster.circuit_breaker);
            counters.upstream_errors.fetch_add(1, Ordering::Relaxed);
            Err(json_error(
                StatusCode::BAD_GATEWAY,
                "upstream_error",
                "Upstream service unavailable",
                req_id_hdr,
                request_id,
            ))
        }
        Err(_) => {
            node.record_error(&cluster.circuit_breaker);
            counters.upstream_timeouts.fetch_add(1, Ordering::Relaxed);
            Err(json_error(
                StatusCode::GATEWAY_TIMEOUT,
                "upstream_timeout",
                "Upstream service timed out",
                req_id_hdr,
                request_id,
            ))
        }
    }
}

/// Slow-client response buffering shield & optional non-cached edge compression (`zstd`/`gzip`).
/// Drains eligible responses from OxidePHP at LAN/UDS speed so PHP workers are freed immediately,
/// and seamlessly falls back to streaming for SSE or large chunked streams.
#[allow(clippy::too_many_arguments)]
async fn finalize_buffered_or_compressed_response(
    up_resp: Response<Incoming>,
    method: &Method,
    client_encoding: ClientEncoding,
    req_id_hdr: &HeaderName,
    request_id: &HeaderValue,
    auth_outcome: Option<&AuthOutcome>,
    route: &CompiledRoute,
    rl_remaining: Option<u32>,
) -> Response<ProxyBody> {
    let status = up_resp.status();
    if *method == Method::HEAD
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
        || status.is_informational()
    {
        return build_client_response(
            up_resp,
            req_id_hdr,
            request_id,
            auth_outcome,
            route,
            rl_remaining,
        );
    }

    let content_type = up_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if content_type.len() >= 17 && content_type[..17].eq_ignore_ascii_case("text/event-stream") {
        return build_client_response(
            up_resp,
            req_id_hdr,
            request_id,
            auth_outcome,
            route,
            rl_remaining,
        );
    }

    let buf_limit = route.buffer_response_bytes.unwrap_or(1024 * 1024);
    let known_len = up_resp
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok());
    if known_len.is_some_and(|n| n > buf_limit) {
        return build_client_response(
            up_resp,
            req_id_hdr,
            request_id,
            auth_outcome,
            route,
            rl_remaining,
        );
    }

    let already_encoded = up_resp.headers().contains_key(header::CONTENT_ENCODING);
    let can_compress = route.compress
        && !already_encoded
        && client_encoding != ClientEncoding::Identity
        && is_compressible_content_type(content_type);

    let (mut parts, mut body) = up_resp.into_parts();
    if route.upstream.protocol != UpstreamProtocol::H2c {
        strip_hop_by_hop_in_place(&mut parts.headers);
    }
    strip_internal_oxide_headers(&mut parts.headers);

    // Drain into `Bytes` if Content-Length is known <= buf_limit, or probe frame 1 for chunked
    let buffered_bytes: Option<Bytes> = if known_len.is_some() {
        Limited::new(body, buf_limit)
            .collect()
            .await
            .ok()
            .map(|c| c.to_bytes())
    } else {
        match body.frame().await {
            None => Some(Bytes::new()),
            Some(Ok(frame1)) => {
                if body.is_end_stream() {
                    if let Ok(data) = frame1.into_data() {
                        Some(data)
                    } else {
                        Some(Bytes::new())
                    }
                } else {
                    // Multi-frame unknown-length stream: seamlessly fall back to zero-copy streaming
                    parts.headers.insert(req_id_hdr.clone(), request_id.clone());
                    let mut resp = Response::new(ProxyBody::prefixed(frame1, body));
                    *resp.status_mut() = parts.status;
                    *resp.headers_mut() = parts.headers;
                    apply_post_headers(&mut resp, auth_outcome, route, rl_remaining);
                    return resp;
                }
            }
            Some(Err(_)) => None,
        }
    };

    let Some(mut bytes) = buffered_bytes else {
        return json_error(
            StatusCode::BAD_GATEWAY,
            "upstream_body_read_error",
            "Failed to buffer upstream response body",
            req_id_hdr,
            request_id,
        );
    };

    if can_compress && bytes.len() >= COMPRESS_MIN_BYTES {
        if let Some((compressed, enc_name)) = compress_buffered_body(&bytes, client_encoding).await
        {
            bytes = compressed;
            parts
                .headers
                .insert(header::CONTENT_ENCODING, HeaderValue::from_static(enc_name));
            parts.headers.remove(header::ETAG);
            if !parts.headers.contains_key(header::VARY) {
                parts
                    .headers
                    .insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
            }
        }
    }

    parts.headers.insert(
        header::CONTENT_LENGTH,
        u64_to_header_value(bytes.len() as u64),
    );
    parts.headers.insert(req_id_hdr.clone(), request_id.clone());

    let mut resp = Response::new(ProxyBody::full(bytes));
    *resp.status_mut() = parts.status;
    *resp.headers_mut() = parts.headers;
    apply_post_headers(&mut resp, auth_outcome, route, rl_remaining);
    resp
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
    // RFC 9113 forbids hop-by-hop headers on HTTP/2 responses; skip 8 HeaderMap::remove probes on h2c
    if route.upstream.protocol != UpstreamProtocol::H2c {
        strip_hop_by_hop_in_place(&mut parts.headers);
    }
    strip_internal_oxide_headers(&mut parts.headers);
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
        headers.insert(X_RATELIMIT_REMAINING, u64_to_header_value(rem as u64));
    }
}

/// Zero-copy in-place request header sanitization & forwarding enrichment.
#[allow(clippy::too_many_arguments)]
fn sanitize_and_forward_headers_in_place(
    headers: &mut HeaderMap,
    remote_ip: &str,
    remote_ip_header: &HeaderValue,
    request_id: &HeaderValue,
    request_id_header: &HeaderName,
    trust_forwarded: bool,
    is_tls: bool,
    strip_headers: &[HeaderName],
) {
    strip_hop_by_hop_in_place(headers);
    // Strip untrusted client-supplied internal deadline header before gateway injects real budget
    headers.remove(&X_OXIDE_DEADLINE_MS);

    for h in strip_headers {
        headers.remove(h);
    }

    if !trust_forwarded || !headers.contains_key(&X_REAL_IP) {
        headers.insert(X_REAL_IP, remote_ip_header.clone());
    }

    if trust_forwarded {
        let prev_bytes = headers
            .get(&X_FORWARDED_FOR)
            .map(|v| v.as_bytes())
            .filter(|b| !b.is_empty());
        match prev_bytes {
            Some(prev) => {
                let ip_b = remote_ip.as_bytes();
                let total = prev.len() + 2 + ip_b.len();
                let mut stack = [0u8; 256];
                let new_val = if total <= stack.len() {
                    stack[..prev.len()].copy_from_slice(prev);
                    stack[prev.len()] = b',';
                    stack[prev.len() + 1] = b' ';
                    stack[prev.len() + 2..total].copy_from_slice(ip_b);
                    HeaderValue::from_bytes(&stack[..total]).ok()
                } else {
                    let mut buf = Vec::with_capacity(total);
                    buf.extend_from_slice(prev);
                    buf.extend_from_slice(b", ");
                    buf.extend_from_slice(ip_b);
                    HeaderValue::from_bytes(&buf).ok()
                };
                if let Some(v) = new_val {
                    headers.insert(X_FORWARDED_FOR, v);
                }
            }
            None => {
                headers.insert(X_FORWARDED_FOR, remote_ip_header.clone());
            }
        }
    } else {
        headers.insert(X_FORWARDED_FOR, remote_ip_header.clone());
    }

    if !trust_forwarded || !headers.contains_key(&X_FORWARDED_PROTO) {
        let proto = if is_tls {
            HeaderValue::from_static("https")
        } else {
            HeaderValue::from_static("http")
        };
        headers.insert(X_FORWARDED_PROTO, proto);
    }

    headers.insert(request_id_header.clone(), request_id.clone());
}

/// Removes RFC 9110 hop-by-hop headers in-place using `StandardHeader` constants
/// (integer discriminant probes, zero `HeaderName` string hashing).
fn strip_hop_by_hop_in_place(headers: &mut HeaderMap) {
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

    headers.remove(&KEEP_ALIVE);
    headers.remove(header::PROXY_AUTHENTICATE);
    headers.remove(header::PROXY_AUTHORIZATION);
    headers.remove(header::TE);
    headers.remove(header::TRAILER);
    headers.remove(&TRAILERS);
    headers.remove(header::TRANSFER_ENCODING);
    headers.remove(header::UPGRADE);
}

/// Strips internal OxidePHP gateway↔runtime contract headers so pod load telemetry,
/// draining flags, and surrogate cache tags never leak to external clients.
#[inline]
fn strip_internal_oxide_headers(headers: &mut HeaderMap) {
    headers.remove(&X_OXIDE_LOAD);
    headers.remove(&X_OXIDE_DRAINING);
    headers.remove(&X_OXIDE_CACHE_TAGS);
    headers.remove(&X_OXIDE_PURGE_TAGS);
}

/// Evaluates `X-Oxide-Purge-Tags` emitted by an OxidePHP upstream response and evicts matching
/// surrogate-key entries across all route edge caches before returning to the client.
async fn apply_inband_cache_purge(snapshot: &RuntimeSnapshot, resp_headers: &HeaderMap) {
    let Some(raw) = resp_headers
        .get(&X_OXIDE_PURGE_TAGS)
        .and_then(|v| v.to_str().ok())
    else {
        return;
    };
    let tags: Vec<&str> = raw
        .split(',')
        .map(|t| t.trim())
        .filter(|t| !t.is_empty())
        .collect();
    if !tags.is_empty() {
        let evicted = snapshot.edge_caches.purge_tags(&tags).await;
        debug!(tags = %raw, evicted, "Processed in-band X-Oxide-Purge-Tags invalidation");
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
