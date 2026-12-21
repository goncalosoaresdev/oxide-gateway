use crate::auth::AuthPolicyStats;
use crate::body::ProxyBody;
use crate::config::GatewayConfig;
use crate::proxy::{
    full_body, proxy_request, resolve_request_id, GatewayCounters, RuntimeSnapshot,
};
use crate::tls::build_tls_acceptor;
use crate::upstream::UpstreamStats;
use crate::util::CachePadded;
use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use hyper_util::server::graceful::GracefulShutdown;
use serde::Serialize;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::{watch, Semaphore};
use tracing::{info, warn};

pub struct GatewayState {
    pub snapshot: ArcSwap<RuntimeSnapshot>,
    pub config_path: Option<PathBuf>,
    pub counters: GatewayCounters,
    pub draining: AtomicBool,
    pub in_flight: CachePadded<AtomicUsize>,
    pub active_connections: CachePadded<AtomicUsize>,
}

impl GatewayState {
    pub fn new(config: GatewayConfig, config_path: Option<PathBuf>) -> Result<Arc<Self>> {
        let snapshot = RuntimeSnapshot::compile(config)?;
        Ok(Arc::new(Self {
            snapshot: ArcSwap::from_pointee(snapshot),
            config_path,
            counters: GatewayCounters::default(),
            draining: AtomicBool::new(false),
            in_flight: CachePadded::new(AtomicUsize::new(0)),
            active_connections: CachePadded::new(AtomicUsize::new(0)),
        }))
    }

    pub fn reload_from_disk(&self) -> Result<()> {
        let Some(path) = &self.config_path else {
            anyhow::bail!("No config file path configured for reload");
        };
        let new_cfg = GatewayConfig::from_file(path)?;
        let new_snapshot = Arc::new(RuntimeSnapshot::compile(new_cfg)?);
        let old = self.snapshot.swap(new_snapshot);
        old.stop_background_tasks();
        info!(config = %path.display(), "Reloaded gateway configuration live");
        Ok(())
    }

    pub fn reload_config(&self, new_cfg: GatewayConfig) -> Result<()> {
        let new_snapshot = Arc::new(RuntimeSnapshot::compile(new_cfg)?);
        let old = self.snapshot.swap(new_snapshot);
        old.stop_background_tasks();
        Ok(())
    }
}

struct AtomicGuard<'a>(&'a AtomicUsize);

impl<'a> AtomicGuard<'a> {
    #[inline]
    fn enter(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}

impl Drop for AtomicGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Serialize)]
struct GatewayStatsResponse {
    service: String,
    status: &'static str,
    version: &'static str,
    total_requests: u64,
    proxied_requests: u64,
    healthz_hits: u64,
    route_not_found: u64,
    rate_limited: u64,
    overload_sheds: u64,
    edge_cache_hits: u64,
    edge_cache_coalesced: u64,
    edge_cache_misses: u64,
    body_too_large: u64,
    upstream_errors: u64,
    upstream_timeouts: u64,
    retries_performed: u64,
    in_flight: usize,
    active_connections: usize,
    auth: BTreeMap<String, AuthPolicyStats>,
    upstreams: BTreeMap<String, UpstreamStats>,
}

pub fn bind_listener(addr: SocketAddr, backlog: u32) -> Result<TcpListener> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.set_reuseaddr(true)?;
    #[cfg(unix)]
    {
        let _ = socket.set_reuseport(true);
    }
    socket.bind(addr)?;
    Ok(socket.listen(backlog)?)
}

pub async fn serve(config: GatewayConfig, config_path: Option<PathBuf>) -> Result<()> {
    let listen_addr = config.server.listen;
    let admin_addr = config.parse_admin_listen()?;

    let listener = bind_listener(listen_addr, 4096)
        .with_context(|| format!("Failed to bind gateway HTTP listener on {listen_addr}"))?;
    let admin_listener = match admin_addr {
        Some(addr) => Some(
            bind_listener(addr, 128)
                .with_context(|| format!("Failed to bind gateway admin listener on {addr}"))?,
        ),
        None => None,
    };

    let state = GatewayState::new(config, config_path)?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Handle SIGINT / SIGTERM for graceful drain and SIGHUP for live reload
    let signal_state = Arc::clone(&state);
    tokio::spawn(async move {
        wait_for_os_signals(signal_state, shutdown_tx).await;
    });

    serve_with_listeners(state, listener, admin_listener, shutdown_rx).await
}

pub async fn serve_with_listeners(
    state: Arc<GatewayState>,
    listener: TcpListener,
    admin_listener: Option<TcpListener>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let local_addr = listener.local_addr()?;
    let snap = state.snapshot.load();
    let server_cfg = snap.config.server.clone();

    let (admin_shutdown_tx, admin_shutdown_rx) = watch::channel(false);
    let admin_handle = if let Some(al) = admin_listener {
        let admin_local = al.local_addr()?;
        info!(
            admin_listen = %admin_local,
            "Admin listener ready (/_oxide/stats, /metrics, /_oxide/cache/purge, /_oxide/reload, /healthz)"
        );
        let admin_state = Arc::clone(&state);
        Some(tokio::spawn(async move {
            serve_admin_listener(al, admin_state, admin_shutdown_rx).await;
        }))
    } else {
        None
    };

    let tls_acceptor = server_cfg
        .tls
        .as_ref()
        .map(build_tls_acceptor)
        .transpose()
        .context("Failed to initialize TLS acceptor")?;

    info!(
        service = %server_cfg.service_name,
        listen = %local_addr,
        tls = tls_acceptor.is_some(),
        max_connections = server_cfg.max_connections,
        max_body_bytes = server_cfg.max_body_bytes,
        upstreams = snap.config.upstreams.len(),
        auth_policies = snap.config.auth.len(),
        routes = snap.config.routes.len(),
        "Oxide Gateway listening"
    );

    let mut builder = AutoBuilder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(
            server_cfg.header_read_timeout_secs.max(1),
        ))
        .max_buf_size(64 * 1024)
        .pipeline_flush(true)
        .keep_alive(true);
    builder
        .http2()
        .timer(TokioTimer::new())
        .adaptive_window(true)
        .initial_stream_window_size(1024 * 1024)
        .initial_connection_window_size(4 * 1024 * 1024)
        .max_concurrent_streams(Some(512))
        .max_header_list_size(64 * 1024)
        .keep_alive_interval(Some(Duration::from_secs(30)))
        .keep_alive_timeout(Duration::from_secs(10));
    let builder = Arc::new(builder);

    let graceful = GracefulShutdown::new();
    let conn_limiter = Arc::new(Semaphore::new(server_cfg.max_connections.max(1)));

    loop {
        if *shutdown_rx.borrow() {
            state.draining.store(true, Ordering::SeqCst);
            break;
        }

        let permit = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    info!("Shutdown signal received; flipping /healthz to 503 and draining connections");
                    state.draining.store(true, Ordering::SeqCst);
                    break;
                }
                continue;
            }
            permit = Arc::clone(&conn_limiter).acquire_owned() => match permit {
                Ok(p) => p,
                Err(_) => break,
            }
        };

        let accepted = tokio::select! {
            _ = shutdown_rx.changed() => {
                drop(permit);
                if *shutdown_rx.borrow() {
                    info!("Shutdown signal received; flipping /healthz to 503 and draining connections");
                    state.draining.store(true, Ordering::SeqCst);
                    break;
                }
                continue;
            }
            res = listener.accept() => res,
        };

        let (stream, remote_addr) = match accepted {
            Ok(pair) => pair,
            Err(e) => {
                drop(permit);
                warn!(error = %e, "Failed to accept TCP connection");
                continue;
            }
        };

        let _ = stream.set_nodelay(true);
        let state_clone = Arc::clone(&state);
        let builder_clone = Arc::clone(&builder);
        let watcher = graceful.watcher();
        let tls_clone = tls_acceptor.clone();
        let remote_ip_str = remote_addr.ip().to_string();
        let remote_ip_header = HeaderValue::from_str(&remote_ip_str)
            .unwrap_or_else(|_| HeaderValue::from_static("0.0.0.0"));
        let remote_ip: Arc<str> = Arc::from(remote_ip_str);

        tokio::spawn(async move {
            let _permit = permit;
            let _conn_guard = AtomicGuard::enter(&state_clone.active_connections);
            let svc_state = Arc::clone(&state_clone);
            let is_tls = tls_clone.is_some();
            let svc = service_fn(move |req: Request<Incoming>| {
                let st = Arc::clone(&svc_state);
                let ip = Arc::clone(&remote_ip);
                let ip_hdr = remote_ip_header.clone();
                async move {
                    Ok::<_, Infallible>(handle_public_request(&st, req, &ip, &ip_hdr, is_tls).await)
                }
            });

            if let Some(acceptor) = tls_clone {
                match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream)).await {
                    Ok(Ok(tls_stream)) => {
                        let io = TokioIo::new(tls_stream);
                        let conn = builder_clone.serve_connection(io, svc);
                        if let Err(err) = watcher.watch(conn).await {
                            let msg = err.to_string();
                            if !msg.contains("connection closed") && !msg.contains("reset by peer")
                            {
                                warn!(error = %err, "HTTPS connection error");
                            }
                        }
                    }
                    Ok(Err(err)) => {
                        warn!(error = %err, "TLS handshake failed");
                    }
                    Err(_) => {
                        warn!("TLS handshake timed out");
                    }
                }
            } else {
                let io = TokioIo::new(stream);
                let conn = builder_clone.serve_connection(io, svc);
                if let Err(err) = watcher.watch(conn).await {
                    let msg = err.to_string();
                    if !msg.contains("connection closed") && !msg.contains("reset by peer") {
                        warn!(error = %err, "HTTP connection error");
                    }
                }
            }
        });
    }

    let _ = admin_shutdown_tx.send(true);
    state.snapshot.load().stop_background_tasks();

    let drain_timeout = Duration::from_secs(server_cfg.drain_timeout_secs);
    if tokio::time::timeout(drain_timeout, graceful.shutdown())
        .await
        .is_err()
    {
        warn!(
            in_flight = state.in_flight.load(Ordering::SeqCst),
            active_connections = state.active_connections.load(Ordering::SeqCst),
            "Graceful drain timeout exceeded; forcing shutdown"
        );
    } else {
        info!("All gateway HTTP connections drained cleanly");
    }

    if let Some(handle) = admin_handle {
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }

    Ok(())
}

async fn handle_public_request(
    state: &GatewayState,
    req: Request<Incoming>,
    remote_ip: &str,
    remote_ip_header: &HeaderValue,
    is_tls: bool,
) -> Response<ProxyBody> {
    state
        .counters
        .total_requests
        .fetch_add(1, Ordering::Relaxed);
    let _in_flight = AtomicGuard::enter(&state.in_flight);

    let snap = state.snapshot.load();
    let request_id = resolve_request_id(req.headers(), &snap.request_id_header);

    let method = req.method();
    let path = req.uri().path();

    if snap.config.server.expose_healthz
        && (method == Method::GET || method == Method::HEAD)
        && (path == "/healthz" || path == "/up")
    {
        state.counters.healthz_hits.fetch_add(1, Ordering::Relaxed);
        return build_healthz_response(
            state,
            &snap,
            method == Method::HEAD,
            &snap.request_id_header,
            &request_id,
        );
    }

    if snap.config.server.expose_stats_on_main && method == Method::GET && path == "/_oxide/stats" {
        return build_stats_response(state, &snap);
    }

    proxy_request(
        &snap,
        &state.counters,
        req,
        remote_ip,
        remote_ip_header,
        request_id,
        is_tls,
    )
    .await
}

async fn serve_admin_listener(
    listener: TcpListener,
    state: Arc<GatewayState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut builder = AutoBuilder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(5));
    let builder = Arc::new(builder);
    let graceful = GracefulShutdown::new();
    let limiter = Arc::new(Semaphore::new(64));

    loop {
        let permit = tokio::select! {
            _ = shutdown_rx.changed() => break,
            permit = Arc::clone(&limiter).acquire_owned() => match permit {
                Ok(p) => p,
                Err(_) => break,
            }
        };

        let accepted = tokio::select! {
            _ = shutdown_rx.changed() => {
                drop(permit);
                break;
            }
            res = listener.accept() => res,
        };

        let (stream, _) = match accepted {
            Ok(pair) => pair,
            Err(_) => {
                drop(permit);
                continue;
            }
        };

        let _ = stream.set_nodelay(true);
        let io = TokioIo::new(stream);
        let st = Arc::clone(&state);
        let builder_clone = Arc::clone(&builder);
        let watcher = graceful.watcher();

        tokio::spawn(async move {
            let _permit = permit;
            let svc = service_fn(move |req: Request<Incoming>| {
                let st_inner = Arc::clone(&st);
                async move { Ok::<_, Infallible>(handle_admin_request(&st_inner, req)) }
            });
            let conn = builder_clone.serve_connection(io, svc);
            let _ = watcher.watch(conn).await;
        });
    }

    let _ = tokio::time::timeout(Duration::from_secs(2), graceful.shutdown()).await;
}

fn handle_admin_request(state: &GatewayState, req: Request<Incoming>) -> Response<ProxyBody> {
    let snap = state.snapshot.load();
    let request_id = resolve_request_id(req.headers(), &snap.request_id_header);
    let method = req.method();
    let path = req.uri().path();

    if (method == Method::GET || method == Method::HEAD) && (path == "/healthz" || path == "/up") {
        return build_healthz_response(
            state,
            &snap,
            method == Method::HEAD,
            &snap.request_id_header,
            &request_id,
        );
    }

    if method == Method::GET && path == "/_oxide/stats" {
        return build_stats_response(state, &snap);
    }

    if method == Method::GET && path == "/metrics" {
        return build_prometheus_metrics(state, &snap);
    }

    if method == Method::POST && path == "/_oxide/cache/purge" {
        snap.auth.purge_all();
        snap.edge_caches.purge_all();
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(full_body(Bytes::from_static(br#"{"status":"purged"}"#)))
            .unwrap();
    }

    if method == Method::POST && path == "/_oxide/reload" {
        return match state.reload_from_disk() {
            Ok(()) => Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .body(full_body(Bytes::from_static(br#"{"status":"reloaded"}"#)))
                .unwrap(),
            Err(e) => {
                let payload = serde_json::json!({
                    "error": "reload_failed",
                    "message": e.to_string(),
                });
                let body = Bytes::from(serde_json::to_vec(&payload).unwrap_or_default());
                Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(full_body(body))
                    .unwrap()
            }
        };
    }

    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header(header::CONTENT_TYPE, "application/json")
        .body(full_body(Bytes::from_static(br#"{"error":"not_found"}"#)))
        .unwrap()
}

/// Zero-allocation `/healthz` fast-path using pre-serialized JSON & Content-Length.
fn build_healthz_response(
    state: &GatewayState,
    snap: &RuntimeSnapshot,
    head_only: bool,
    request_id_header: &http::header::HeaderName,
    request_id: &HeaderValue,
) -> Response<ProxyBody> {
    let draining = state.draining.load(Ordering::Relaxed);
    let (status, body_bytes, len_hdr) = if draining {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            &snap.healthz_draining_body,
            &snap.healthz_draining_len,
        )
    } else {
        (StatusCode::OK, &snap.healthz_ok_body, &snap.healthz_ok_len)
    };
    let body = if head_only {
        ProxyBody::empty()
    } else {
        ProxyBody::full(body_bytes.clone())
    };

    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, len_hdr)
        .header(request_id_header, request_id)
        .header("x-powered-by", "oxide-gateway")
        .body(body)
        .unwrap()
}

fn build_stats_response(state: &GatewayState, snap: &RuntimeSnapshot) -> Response<ProxyBody> {
    let status = if state.draining.load(Ordering::Relaxed) {
        "draining"
    } else {
        "ok"
    };
    let (edge_cache_hits, edge_cache_coalesced, edge_cache_misses) = snap.edge_caches.totals();
    let payload = GatewayStatsResponse {
        service: snap.config.server.service_name.clone(),
        status,
        version: env!("CARGO_PKG_VERSION"),
        total_requests: state.counters.total_requests.load(Ordering::Relaxed),
        proxied_requests: state.counters.proxied_requests.load(Ordering::Relaxed),
        healthz_hits: state.counters.healthz_hits.load(Ordering::Relaxed),
        route_not_found: state.counters.route_not_found.load(Ordering::Relaxed),
        rate_limited: state.counters.rate_limited.load(Ordering::Relaxed),
        overload_sheds: state.counters.overload_sheds.load(Ordering::Relaxed),
        edge_cache_hits,
        edge_cache_coalesced,
        edge_cache_misses,
        body_too_large: state.counters.body_too_large.load(Ordering::Relaxed),
        upstream_errors: state.counters.upstream_errors.load(Ordering::Relaxed),
        upstream_timeouts: state.counters.upstream_timeouts.load(Ordering::Relaxed),
        retries_performed: state.counters.retries_performed.load(Ordering::Relaxed),
        in_flight: state.in_flight.load(Ordering::Relaxed),
        active_connections: state.active_connections.load(Ordering::Relaxed),
        auth: snap.auth.stats(),
        upstreams: snap.upstreams.stats(),
    };
    let bytes = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(full_body(Bytes::from(bytes)))
        .unwrap()
}

fn build_prometheus_metrics(state: &GatewayState, snap: &RuntimeSnapshot) -> Response<ProxyBody> {
    let mut out = String::with_capacity(2048);
    let _ = writeln!(
        out,
        "# TYPE oxide_gateway_requests_total counter\noxide_gateway_requests_total {}",
        state.counters.total_requests.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "# TYPE oxide_gateway_proxied_requests_total counter\noxide_gateway_proxied_requests_total {}",
        state.counters.proxied_requests.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "# TYPE oxide_gateway_rate_limited_total counter\noxide_gateway_rate_limited_total {}",
        state.counters.rate_limited.load(Ordering::Relaxed)
    );
    let (edge_cache_hits, edge_cache_coalesced, edge_cache_misses) = snap.edge_caches.totals();
    let _ = writeln!(
        out,
        "# TYPE oxide_gateway_overload_sheds_total counter\noxide_gateway_overload_sheds_total {}",
        state.counters.overload_sheds.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "# TYPE oxide_gateway_edge_cache_hits_total counter\noxide_gateway_edge_cache_hits_total {edge_cache_hits}"
    );
    let _ = writeln!(
        out,
        "# TYPE oxide_gateway_edge_cache_coalesced_total counter\noxide_gateway_edge_cache_coalesced_total {edge_cache_coalesced}"
    );
    let _ = writeln!(
        out,
        "# TYPE oxide_gateway_edge_cache_misses_total counter\noxide_gateway_edge_cache_misses_total {edge_cache_misses}"
    );
    let _ = writeln!(
        out,
        "# TYPE oxide_gateway_upstream_errors_total counter\noxide_gateway_upstream_errors_total {}",
        state.counters.upstream_errors.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "# TYPE oxide_gateway_in_flight gauge\noxide_gateway_in_flight {}",
        state.in_flight.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "# TYPE oxide_gateway_active_connections gauge\noxide_gateway_active_connections {}",
        state.active_connections.load(Ordering::Relaxed)
    );

    for (policy, st) in snap.auth.stats() {
        let _ = writeln!(
            out,
            "oxide_gateway_auth_checks_total{{policy=\"{policy}\"}} {}",
            st.total_checks
        );
        let _ = writeln!(
            out,
            "oxide_gateway_auth_cache_hits_total{{policy=\"{policy}\"}} {}",
            st.cache_hits
        );
        let _ = writeln!(
            out,
            "oxide_gateway_auth_coalesced_hits_total{{policy=\"{policy}\"}} {}",
            st.coalesced_hits
        );
        let _ = writeln!(
            out,
            "oxide_gateway_auth_cache_skipped_cache_control_total{{policy=\"{policy}\"}} {}",
            st.cache_skipped_cache_control
        );
        let _ = writeln!(
            out,
            "oxide_gateway_auth_jwt_local_hits_total{{policy=\"{policy}\"}} {}",
            st.jwt_local_hits
        );
        let _ = writeln!(
            out,
            "oxide_gateway_auth_jwt_rejected_total{{policy=\"{policy}\"}} {}",
            st.jwt_rejected
        );
        let _ = writeln!(
            out,
            "oxide_gateway_auth_redis_hits_total{{policy=\"{policy}\"}} {}",
            st.redis_hits
        );
        let _ = writeln!(
            out,
            "oxide_gateway_auth_redis_misses_total{{policy=\"{policy}\"}} {}",
            st.redis_misses
        );
        let _ = writeln!(
            out,
            "oxide_gateway_auth_pubsub_invalidations_total{{policy=\"{policy}\"}} {}",
            st.pubsub_invalidations
        );
        let _ = writeln!(
            out,
            "oxide_gateway_auth_upstream_calls_total{{policy=\"{policy}\"}} {}",
            st.upstream_calls
        );
        let _ = writeln!(
            out,
            "oxide_gateway_auth_denied_total{{policy=\"{policy}\"}} {}",
            st.denied
        );
    }

    for (cluster, ust) in snap.upstreams.stats() {
        for node in ust.nodes {
            let url = &node.url;
            let _ = writeln!(
                out,
                "oxide_gateway_upstream_node_healthy{{upstream=\"{cluster}\",node=\"{url}\"}} {}",
                if node.healthy { 1 } else { 0 }
            );
            let _ = writeln!(
                out,
                "oxide_gateway_upstream_node_draining{{upstream=\"{cluster}\",node=\"{url}\"}} {}",
                if node.draining { 1 } else { 0 }
            );
            let _ = writeln!(
                out,
                "oxide_gateway_upstream_node_ewma_latency_ms{{upstream=\"{cluster}\",node=\"{url}\"}} {:.3}",
                node.ewma_latency_ms
            );
            if let Some(workers) = node.oxide_active_workers {
                let _ = writeln!(
                    out,
                    "oxide_gateway_upstream_oxide_active_workers{{upstream=\"{cluster}\",node=\"{url}\"}} {workers}"
                );
            }
            if let Some(ox_in_flight) = node.oxide_in_flight {
                let _ = writeln!(
                    out,
                    "oxide_gateway_upstream_oxide_in_flight{{upstream=\"{cluster}\",node=\"{url}\"}} {ox_in_flight}"
                );
            }
            if let Some(mem_mb) = node.oxide_peak_memory_mb {
                let _ = writeln!(
                    out,
                    "oxide_gateway_upstream_oxide_peak_memory_mb{{upstream=\"{cluster}\",node=\"{url}\"}} {mem_mb:.1}"
                );
            }
        }
    }

    let _ = writeln!(
        out,
        "# HELP oxide_gateway_request_duration_seconds End-to-end gateway request latency in seconds\n# TYPE oxide_gateway_request_duration_seconds histogram"
    );
    for (route_name, latency) in snap.router.route_latencies() {
        latency.write_prometheus(&mut out, route_name);
    }

    Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )
        .body(full_body(Bytes::from(out)))
        .unwrap()
}

async fn wait_for_os_signals(state: Arc<GatewayState>, shutdown_tx: watch::Sender<bool>) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigint = signal(SignalKind::interrupt()).expect("install SIGINT handler");
        let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        let mut sighup = signal(SignalKind::hangup()).expect("install SIGHUP handler");

        loop {
            tokio::select! {
                _ = sigint.recv() => {
                    let _ = shutdown_tx.send(true);
                    break;
                }
                _ = sigterm.recv() => {
                    let _ = shutdown_tx.send(true);
                    break;
                }
                _ = sighup.recv() => {
                    if let Err(e) = state.reload_from_disk() {
                        warn!(error = %e, "SIGHUP live config reload failed; keeping previous config");
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = state;
        let _ = tokio::signal::ctrl_c().await;
        let _ = shutdown_tx.send(true);
    }
}
