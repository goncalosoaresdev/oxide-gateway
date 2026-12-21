use crate::body::ProxyBody;
use crate::config::{CircuitBreakerConfig, HealthCheckConfig, UpstreamConfig, UpstreamProtocol};
use crate::util::{
    tpc_worker_slot, worker_stripe_id, CachePadded, ShardedCounter, X_OXIDE_DRAINING,
};
use anyhow::{anyhow, Result};
use arc_swap::ArcSwap;
use http::header::{HeaderValue, HOST};
use http::uri::Authority;
use http::{Request, Response};
use http_body_util::BodyExt;
use hyper::body::{Body as _, Incoming};
#[cfg(unix)]
use hyper::client::conn::http1 as hyper_h1;
use hyper::client::conn::http2 as hyper_h2;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::sync::watch;
use tracing::{debug, info, warn};

pub type HyperClient = Client<HttpConnector, ProxyBody>;

pub const MAX_TPC_WORKERS: usize = 64;

/// Unified upstream transport error preserving the underlying error chain for `LengthLimitError` detection.
#[derive(Debug)]
pub enum UpstreamSendError {
    Legacy(hyper_util::client::legacy::Error),
    Hyper(hyper::Error),
    Connect(std::io::Error),
    ConnectTimeout,
}

impl std::fmt::Display for UpstreamSendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Legacy(e) => write!(f, "{e}"),
            Self::Hyper(e) => write!(f, "{e}"),
            Self::Connect(e) => write!(f, "upstream connect failed: {e}"),
            Self::ConnectTimeout => write!(f, "upstream connect timed out"),
        }
    }
}

impl std::error::Error for UpstreamSendError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Legacy(e) => Some(e),
            Self::Hyper(e) => Some(e),
            Self::Connect(e) => Some(e),
            Self::ConnectTimeout => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ClientSettings {
    connect_timeout_ms: u64,
    pool_idle_timeout_secs: u64,
    pool_max_idle_per_host: usize,
    h2c_stream_window_kb: u32,
    h2c_conn_window_kb: u32,
}

impl ClientSettings {
    fn from_cfg(cfg: &UpstreamConfig) -> Self {
        Self {
            connect_timeout_ms: cfg.connect_timeout_ms,
            pool_idle_timeout_secs: cfg.pool_idle_timeout_secs,
            pool_max_idle_per_host: cfg.pool_max_idle_per_host,
            h2c_stream_window_kb: cfg.h2c_stream_window_kb,
            h2c_conn_window_kb: cfg.h2c_conn_window_kb,
        }
    }
}

/// Dedicated per-worker HTTP/2 (`h2c`) `SendRequest` slot bound to that worker's
/// `current_thread` Tokio runtime (zero cross-thread mutex contention, zero legacy pool HashMap).
struct H2WorkerSlot {
    sender: RwLock<Option<hyper_h2::SendRequest<ProxyBody>>>,
    connect_lock: tokio::sync::Mutex<()>,
}

impl H2WorkerSlot {
    fn new() -> Self {
        Self {
            sender: RwLock::new(None),
            connect_lock: tokio::sync::Mutex::new(()),
        }
    }

    async fn connect(
        &self,
        node: &UpstreamNode,
        cfg: &ClientSettings,
    ) -> std::result::Result<hyper_h2::SendRequest<ProxyBody>, UpstreamSendError> {
        let _guard = self.connect_lock.lock().await;

        let existing = { self.sender.read().clone() };
        if let Some(sr) = existing {
            if !sr.is_closed() {
                return Ok(sr);
            }
        }

        let connect_timeout = Duration::from_millis(cfg.connect_timeout_ms.max(1));
        let stream_win = cfg.h2c_stream_window_kb.max(64).saturating_mul(1024);
        let conn_win = cfg
            .h2c_conn_window_kb
            .max(128)
            .saturating_mul(1024)
            .max(stream_win);

        let mut builder = hyper_h2::Builder::new(TokioExecutor::new());
        builder
            .timer(TokioTimer::new())
            .adaptive_window(true)
            .initial_stream_window_size(stream_win)
            .initial_connection_window_size(conn_win)
            .max_frame_size(Some(64 * 1024))
            .keep_alive_interval(Some(Duration::from_secs(20)))
            .keep_alive_timeout(Duration::from_secs(10))
            .keep_alive_while_idle(true);

        let url_for_log = node.url.clone();
        let sr = if let Some(uds_path) = &node.unix_path {
            #[cfg(unix)]
            {
                let stream = tokio::time::timeout(connect_timeout, UnixStream::connect(uds_path))
                    .await
                    .map_err(|_| UpstreamSendError::ConnectTimeout)?
                    .map_err(UpstreamSendError::Connect)?;
                let (sr, conn) = builder
                    .handshake(TokioIo::new(stream))
                    .await
                    .map_err(UpstreamSendError::Hyper)?;
                tokio::spawn(async move {
                    if let Err(err) = conn.await {
                        debug!(upstream = %url_for_log, error = %err, "Worker-local UDS h2c connection closed");
                    }
                });
                sr
            }
            #[cfg(not(unix))]
            {
                let _ = uds_path;
                return Err(UpstreamSendError::Connect(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "Unix sockets are only supported on Unix",
                )));
            }
        } else {
            let stream = tokio::time::timeout(
                connect_timeout,
                TcpStream::connect((node.host.as_str(), node.port)),
            )
            .await
            .map_err(|_| UpstreamSendError::ConnectTimeout)?
            .map_err(UpstreamSendError::Connect)?;
            let _ = stream.set_nodelay(true);
            let (sr, conn) = builder
                .handshake(TokioIo::new(stream))
                .await
                .map_err(UpstreamSendError::Hyper)?;
            tokio::spawn(async move {
                if let Err(err) = conn.await {
                    debug!(upstream = %url_for_log, error = %err, "Worker-local h2c connection closed");
                }
            });
            sr
        };

        *self.sender.write() = Some(sr.clone());
        Ok(sr)
    }

    async fn prewarm(&self, node: &UpstreamNode, cfg: &ClientSettings) {
        let _ = self.connect(node, cfg).await;
    }

    async fn send(
        &self,
        node: &UpstreamNode,
        cfg: &ClientSettings,
        mut req: Request<ProxyBody>,
    ) -> std::result::Result<Response<Incoming>, UpstreamSendError> {
        // Fast path: reuse warm worker-local h2c SendRequest
        let cached = { self.sender.read().clone() };
        if let Some(mut sr) = cached {
            if sr.ready().await.is_ok() {
                match sr.try_send_request(req).await {
                    Ok(resp) => return Ok(resp),
                    Err(mut try_err) => {
                        if sr.is_closed() {
                            *self.sender.write() = None;
                        }
                        if let Some(unsent_req) = try_err.take_message() {
                            // Connection closed before writing request bytes; reconnect transparently
                            req = unsent_req;
                        } else {
                            return Err(UpstreamSendError::Hyper(try_err.into_error()));
                        }
                    }
                }
            } else {
                *self.sender.write() = None;
            }
        }

        let mut sr = self.connect(node, cfg).await?;
        sr.ready().await.map_err(UpstreamSendError::Hyper)?;
        sr.send_request(req).await.map_err(UpstreamSendError::Hyper)
    }
}

/// Lightweight keep-alive HTTP/1.1 connection pool over Unix Domain Sockets (`unix://`).
#[cfg(unix)]
struct UdsH1Pool {
    idle: Mutex<Vec<hyper_h1::SendRequest<ProxyBody>>>,
}

#[cfg(unix)]
impl UdsH1Pool {
    fn new() -> Self {
        Self {
            idle: Mutex::new(Vec::new()),
        }
    }

    async fn send(
        &self,
        node: &UpstreamNode,
        cfg: &ClientSettings,
        mut req: Request<ProxyBody>,
    ) -> std::result::Result<Response<Incoming>, UpstreamSendError> {
        let Some(uds_path) = &node.unix_path else {
            return Err(UpstreamSendError::Connect(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "missing unix socket path",
            )));
        };

        // HTTP/1.1 direct SendRequest expects origin-form URI and a Host header
        if let Some(pq) = req.uri().path_and_query().cloned() {
            let mut parts = http::uri::Parts::default();
            parts.path_and_query = Some(pq);
            if let Ok(origin_uri) = http::Uri::from_parts(parts) {
                *req.uri_mut() = origin_uri;
            }
        }
        req.headers_mut()
            .entry(HOST)
            .or_insert_with(|| HeaderValue::from_static("localhost"));

        // Try reusing a warm idle UDS HTTP/1.1 connection first
        loop {
            let popped = self.idle.lock().pop();
            let Some(mut sr) = popped else {
                break;
            };
            if sr.is_closed() {
                continue;
            }
            if sr.ready().await.is_ok() {
                match sr.try_send_request(req).await {
                    Ok(resp) => {
                        if !sr.is_closed() {
                            let mut guard = self.idle.lock();
                            if guard.len() < cfg.pool_max_idle_per_host.min(32) {
                                guard.push(sr);
                            }
                        }
                        return Ok(resp);
                    }
                    Err(mut try_err) => {
                        if let Some(unsent) = try_err.take_message() {
                            req = unsent;
                            continue;
                        }
                        return Err(UpstreamSendError::Hyper(try_err.into_error()));
                    }
                }
            }
        }

        // Open a fresh UDS HTTP/1.1 connection
        let connect_timeout = Duration::from_millis(cfg.connect_timeout_ms.max(1));
        let stream = tokio::time::timeout(connect_timeout, UnixStream::connect(uds_path))
            .await
            .map_err(|_| UpstreamSendError::ConnectTimeout)?
            .map_err(UpstreamSendError::Connect)?;
        let (mut sr, conn) = hyper_h1::Builder::new()
            .handshake(TokioIo::new(stream))
            .await
            .map_err(UpstreamSendError::Hyper)?;
        let url_for_log = node.url.clone();
        tokio::spawn(async move {
            if let Err(err) = conn.await {
                debug!(upstream = %url_for_log, error = %err, "UDS HTTP/1.1 connection closed");
            }
        });
        sr.ready().await.map_err(UpstreamSendError::Hyper)?;
        let resp = sr
            .send_request(req)
            .await
            .map_err(UpstreamSendError::Hyper)?;
        if !sr.is_closed() {
            let mut guard = self.idle.lock();
            if guard.len() < cfg.pool_max_idle_per_host.min(32) {
                guard.push(sr);
            }
        }
        Ok(resp)
    }
}

static PROCESS_START: OnceLock<Instant> = OnceLock::new();

#[inline]
pub fn monotonic_ms() -> u64 {
    PROCESS_START
        .get_or_init(Instant::now)
        .elapsed()
        .as_millis() as u64
}

#[derive(Debug, Serialize)]
pub struct NodeStats {
    pub url: String,
    pub healthy: bool,
    pub draining: bool,
    pub circuit_open: bool,
    pub in_flight: usize,
    pub ewma_latency_ms: f64,
    pub total_requests: u64,
    pub total_errors: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oxide_active_workers: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oxide_in_flight: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oxide_peak_memory_mb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oxide_worker_recycles: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct UpstreamStats {
    pub protocol: &'static str,
    pub h2c_connections: usize,
    pub nodes: Vec<NodeStats>,
}

/// Subset of OxidePHP's `/_oxide/stats` JSON payload used for saturation-aware LB.
#[derive(Debug, Deserialize)]
struct OxideRuntimeStats {
    #[serde(default)]
    status: String,
    #[serde(default)]
    active_workers: usize,
    #[serde(default)]
    in_flight: usize,
    #[serde(default)]
    peak_php_memory_mb: f64,
    #[serde(default)]
    worker_recycles: u64,
}

#[derive(Debug, Clone)]
struct SeedTarget {
    host: String,
    port: u16,
    is_literal_ip: bool,
    unix_path: Option<PathBuf>,
}

pub enum PickOutcome {
    Selected(usize, Arc<UpstreamNode>),
    Overloaded,
    Unavailable,
}

pub struct UpstreamNode {
    pub url: String,
    pub authority: Authority,
    pub host: String,
    pub port: u16,
    pub unix_path: Option<PathBuf>,
    // Read-mostly health & OxidePHP telemetry (isolated from write-hot request counters)
    healthy: AtomicBool,
    draining: AtomicBool,
    consecutive_successes: AtomicU32,
    oxide_telemetry_seen: AtomicBool,
    oxide_active_workers: AtomicUsize,
    oxide_in_flight: AtomicUsize,
    oxide_peak_memory_mb_x10: AtomicU64,
    oxide_worker_recycles: AtomicU64,
    // Write-hot request tracking isolated onto dedicated cache lines
    in_flight: CachePadded<AtomicUsize>,
    ewma_latency_us: CachePadded<AtomicU64>,
    consecutive_failures: AtomicU32,
    circuit_open_until_ms: AtomicU64,
    total_requests: ShardedCounter,
    total_errors: AtomicU64,
    // Direct worker-local h2c slots used in Thread-Per-Core mode (and UDS h2c)
    h2_slots: Box<[H2WorkerSlot]>,
    #[cfg(unix)]
    uds_h1_pools: Box<[UdsH1Pool]>,
}

impl UpstreamNode {
    fn new(
        url: String,
        authority: Authority,
        host: String,
        port: u16,
        unix_path: Option<PathBuf>,
    ) -> Self {
        let h2_slots = (0..MAX_TPC_WORKERS)
            .map(|_| H2WorkerSlot::new())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        #[cfg(unix)]
        let uds_h1_pools = (0..MAX_TPC_WORKERS)
            .map(|_| UdsH1Pool::new())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            url,
            authority,
            host,
            port,
            unix_path,
            healthy: AtomicBool::new(true),
            draining: AtomicBool::new(false),
            consecutive_successes: AtomicU32::new(0),
            oxide_telemetry_seen: AtomicBool::new(false),
            oxide_active_workers: AtomicUsize::new(0),
            oxide_in_flight: AtomicUsize::new(0),
            oxide_peak_memory_mb_x10: AtomicU64::new(0),
            oxide_worker_recycles: AtomicU64::new(0),
            in_flight: CachePadded::new(AtomicUsize::new(0)),
            ewma_latency_us: CachePadded::new(AtomicU64::new(1000)), // 1ms initial estimate
            consecutive_failures: AtomicU32::new(0),
            circuit_open_until_ms: AtomicU64::new(0),
            total_requests: ShardedCounter::new(),
            total_errors: AtomicU64::new(0),
            h2_slots,
            #[cfg(unix)]
            uds_h1_pools,
        }
    }

    #[inline]
    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_circuit_open(&self) -> bool {
        let open_until = self.circuit_open_until_ms.load(Ordering::Acquire);
        open_until > 0 && monotonic_ms() < open_until
    }

    #[inline]
    pub fn is_eligible(&self) -> bool {
        self.is_healthy() && !self.is_draining() && !self.is_circuit_open()
    }

    #[inline]
    pub fn is_overloaded(&self, max_in_flight_per_worker: f64) -> bool {
        if !self.oxide_telemetry_seen.load(Ordering::Acquire) {
            return false;
        }
        let workers = self.oxide_active_workers.load(Ordering::Relaxed);
        if workers == 0 {
            return true;
        }
        let effective = self
            .in_flight
            .load(Ordering::Relaxed)
            .max(self.oxide_in_flight.load(Ordering::Relaxed));
        (effective as f64) / (workers as f64) >= max_in_flight_per_worker
    }

    /// Peak-EWMA + OxidePHP worker-saturation score (lower is better).
    #[inline]
    fn score(&self) -> u64 {
        let gw_inflight = self.in_flight.load(Ordering::Relaxed) as u64;
        let lat = self.ewma_latency_us.load(Ordering::Relaxed).max(100);

        if self.oxide_telemetry_seen.load(Ordering::Acquire) {
            let workers = self.oxide_active_workers.load(Ordering::Relaxed).max(1) as u64;
            let ox_inflight = self.oxide_in_flight.load(Ordering::Relaxed) as u64;
            let effective_inflight = gw_inflight.max(ox_inflight);
            // Pressure normalized by live PHP worker capacity
            let pressure = ((effective_inflight + 1) * 100) / workers;
            pressure.saturating_mul(lat)
        } else {
            (gw_inflight + 1).saturating_mul(lat)
        }
    }

    #[inline]
    pub fn enter_request(&self) -> NodeInFlightGuard<'_> {
        self.in_flight.fetch_add(1, Ordering::Relaxed);
        self.total_requests.inc();
        NodeInFlightGuard(self)
    }

    pub fn record_success(&self, latency: Duration) {
        if self.consecutive_failures.load(Ordering::Relaxed) != 0 {
            self.consecutive_failures.store(0, Ordering::Relaxed);
        }
        if self.circuit_open_until_ms.load(Ordering::Relaxed) != 0 {
            self.circuit_open_until_ms.store(0, Ordering::Release);
        }

        let sample_us = latency.as_micros().clamp(1, u64::MAX as u128) as u64;
        let prev = self.ewma_latency_us.load(Ordering::Relaxed);
        let next = ((prev * 3 + sample_us) / 4).max(1);
        if next != prev {
            self.ewma_latency_us.store(next, Ordering::Relaxed);
        }
    }

    pub fn record_error(&self, cb: &CircuitBreakerConfig) {
        self.total_errors.fetch_add(1, Ordering::Relaxed);
        let fails = self.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
        if cb.enabled && fails >= cb.failure_threshold.max(1) {
            let until = monotonic_ms().saturating_add(cb.open_duration_secs.saturating_mul(1000));
            self.circuit_open_until_ms.store(until, Ordering::Release);
            warn!(
                upstream = %self.url,
                consecutive_failures = fails,
                open_duration_secs = cb.open_duration_secs,
                "Circuit breaker opened for upstream node"
            );
        }
    }

    pub fn mark_draining(&self) {
        let was_draining = self.draining.swap(true, Ordering::AcqRel);
        self.healthy.store(false, Ordering::Release);
        if !was_draining {
            info!(upstream = %self.url, "Upstream node reported draining; ejected from rotation");
        }
    }

    fn apply_health_probe(&self, ok: bool, draining: bool, hc: &HealthCheckConfig) {
        if draining {
            self.consecutive_successes.store(0, Ordering::Relaxed);
            self.mark_draining();
            return;
        }
        if ok {
            self.consecutive_failures.store(0, Ordering::Relaxed);
            self.draining.store(false, Ordering::Release);
            let succ = self.consecutive_successes.fetch_add(1, Ordering::Relaxed) + 1;
            if succ >= hc.healthy_threshold.max(1) {
                let was_healthy = self.healthy.swap(true, Ordering::AcqRel);
                if !was_healthy {
                    info!(upstream = %self.url, "Upstream node recovered and rejoined rotation");
                }
            }
        } else {
            self.consecutive_successes.store(0, Ordering::Relaxed);
            let fails = self.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
            if fails >= hc.unhealthy_threshold.max(1) {
                let was_healthy = self.healthy.swap(false, Ordering::AcqRel);
                if was_healthy {
                    warn!(
                        upstream = %self.url,
                        consecutive_failures = fails,
                        "Upstream node failed health check; marked unhealthy"
                    );
                }
            }
        }
    }

    fn apply_oxide_telemetry(&self, stats: &OxideRuntimeStats) {
        self.oxide_active_workers
            .store(stats.active_workers, Ordering::Relaxed);
        self.oxide_in_flight
            .store(stats.in_flight, Ordering::Relaxed);
        let mem_x10 = (stats.peak_php_memory_mb.max(0.0) * 10.0).round() as u64;
        self.oxide_peak_memory_mb_x10
            .store(mem_x10, Ordering::Relaxed);
        self.oxide_worker_recycles
            .store(stats.worker_recycles, Ordering::Relaxed);
        self.oxide_telemetry_seen.store(true, Ordering::Release);

        if stats.status.eq_ignore_ascii_case("draining") {
            self.mark_draining();
        } else if stats.status.eq_ignore_ascii_case("unhealthy") || stats.active_workers == 0 {
            self.healthy.store(false, Ordering::Release);
        }
    }

    /// Zero-allocation in-band parser for OxidePHP's piggybacked `X-Oxide-Load` response header.
    /// Supports structured `in_flight=12;workers=16;queued=2;mem_mb=184.5;draining=0` (semicolon
    /// or comma separated) as well as compact `<in_flight>/<workers>` shorthand.
    #[inline]
    pub fn apply_inband_load_header(&self, raw: &str) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }

        // Compact shorthand: "12/16"
        if let Some((a, b)) = trimmed.split_once('/') {
            if !a.contains('=') && !b.contains('=') {
                if let (Ok(in_flight), Ok(workers)) =
                    (a.trim().parse::<usize>(), b.trim().parse::<usize>())
                {
                    self.oxide_in_flight.store(in_flight, Ordering::Relaxed);
                    self.oxide_active_workers.store(workers, Ordering::Relaxed);
                    self.oxide_telemetry_seen.store(true, Ordering::Release);
                    if workers == 0 {
                        self.healthy.store(false, Ordering::Release);
                    }
                    return;
                }
            }
        }

        let mut in_flight: Option<usize> = None;
        let mut queued: usize = 0;
        let mut workers: Option<usize> = None;
        let mut mem_mb: Option<f64> = None;
        let mut draining = false;
        let mut saw_any = false;

        for token in trimmed.split([';', ',']) {
            let Some((k, v)) = token.split_once('=') else {
                continue;
            };
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("in_flight") || k.eq_ignore_ascii_case("inflight") {
                if let Ok(n) = v.parse::<usize>() {
                    in_flight = Some(n);
                    saw_any = true;
                }
            } else if k.eq_ignore_ascii_case("queued") || k.eq_ignore_ascii_case("queue") {
                if let Ok(n) = v.parse::<usize>() {
                    queued = n;
                    saw_any = true;
                }
            } else if k.eq_ignore_ascii_case("workers") || k.eq_ignore_ascii_case("active_workers")
            {
                if let Ok(n) = v.parse::<usize>() {
                    workers = Some(n);
                    saw_any = true;
                }
            } else if k.eq_ignore_ascii_case("mem_mb") || k.eq_ignore_ascii_case("peak_memory_mb") {
                if let Ok(f) = v.parse::<f64>() {
                    mem_mb = Some(f);
                    saw_any = true;
                }
            } else if k.eq_ignore_ascii_case("draining")
                && (v == "1" || v.eq_ignore_ascii_case("true"))
            {
                draining = true;
                saw_any = true;
            }
        }

        if !saw_any {
            return;
        }
        if let Some(w) = workers {
            self.oxide_active_workers.store(w, Ordering::Relaxed);
            if w == 0 {
                self.healthy.store(false, Ordering::Release);
            }
        }
        if in_flight.is_some() || queued > 0 {
            let effective = in_flight.unwrap_or(0).saturating_add(queued);
            self.oxide_in_flight.store(effective, Ordering::Relaxed);
        }
        if let Some(mem) = mem_mb {
            let mem_x10 = (mem.max(0.0) * 10.0).round() as u64;
            self.oxide_peak_memory_mb_x10
                .store(mem_x10, Ordering::Relaxed);
        }
        self.oxide_telemetry_seen.store(true, Ordering::Release);
        if draining {
            self.mark_draining();
        }
    }

    pub fn stats(&self) -> NodeStats {
        let has_oxide = self.oxide_telemetry_seen.load(Ordering::Acquire);
        NodeStats {
            url: self.url.clone(),
            healthy: self.is_healthy(),
            draining: self.is_draining(),
            circuit_open: self.is_circuit_open(),
            in_flight: self.in_flight.load(Ordering::Relaxed),
            ewma_latency_ms: (self.ewma_latency_us.load(Ordering::Relaxed) as f64) / 1000.0,
            total_requests: self.total_requests.load(),
            total_errors: self.total_errors.load(Ordering::Relaxed),
            oxide_active_workers: has_oxide
                .then(|| self.oxide_active_workers.load(Ordering::Relaxed)),
            oxide_in_flight: has_oxide.then(|| self.oxide_in_flight.load(Ordering::Relaxed)),
            oxide_peak_memory_mb: has_oxide
                .then(|| (self.oxide_peak_memory_mb_x10.load(Ordering::Relaxed) as f64) / 10.0),
            oxide_worker_recycles: has_oxide
                .then(|| self.oxide_worker_recycles.load(Ordering::Relaxed)),
        }
    }
}

pub struct NodeInFlightGuard<'a>(&'a UpstreamNode);

impl Drop for NodeInFlightGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

pub struct UpstreamCluster {
    pub name: String,
    pub protocol: UpstreamProtocol,
    client_settings: ClientSettings,
    clients: Vec<HyperClient>,
    worker_h1_clients: Box<[OnceLock<HyperClient>]>,
    admin_probe_client: HyperClient,
    nodes: ArcSwap<Vec<Arc<UpstreamNode>>>,
    seed_targets: Vec<SeedTarget>,
    pub dns_refresh_secs: u64,
    pub overload_in_flight_per_worker: Option<f64>,
    pub request_timeout: Duration,
    pub retries: usize,
    pub hedge_after: Option<Duration>,
    pub prewarm_h2c: bool,
    pub circuit_breaker: CircuitBreakerConfig,
    pub health_check: Option<HealthCheckConfig>,
    rr_cursor: CachePadded<AtomicUsize>,
}

impl UpstreamCluster {
    pub fn from_config(name: String, cfg: &UpstreamConfig) -> Result<Self> {
        let client_settings = ClientSettings::from_cfg(cfg);
        let client_count = match cfg.protocol {
            // Shard HTTP/1.1 pools across workers to eliminate single-pool Mutex contention
            UpstreamProtocol::Http1 => std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
                .clamp(2, 8),
            UpstreamProtocol::H2c => cfg.h2c_connections.clamp(1, 16),
        };

        let mut clients = Vec::with_capacity(client_count);
        for _ in 0..client_count {
            clients.push(build_client(&client_settings, cfg.protocol));
        }
        let worker_h1_clients = (0..MAX_TPC_WORKERS)
            .map(|_| OnceLock::new())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        // Always keep a lightweight HTTP/1.1 client for scraping OxidePHP's isolated admin port
        let admin_probe_client = build_client(&client_settings, UpstreamProtocol::Http1);

        let mut nodes = Vec::with_capacity(cfg.servers.len());
        let mut seed_targets = Vec::with_capacity(cfg.servers.len());
        for raw_url in &cfg.servers {
            if let Some(uds_path_str) = raw_url.strip_prefix("unix://") {
                let path = PathBuf::from(uds_path_str);
                let authority = Authority::from_static("localhost");
                seed_targets.push(SeedTarget {
                    host: "localhost".to_string(),
                    port: 0,
                    is_literal_ip: true,
                    unix_path: Some(path.clone()),
                });
                nodes.push(Arc::new(UpstreamNode::new(
                    raw_url.clone(),
                    authority,
                    "localhost".to_string(),
                    0,
                    Some(path),
                )));
                continue;
            }

            let uri: http::Uri = raw_url.parse()?;
            let authority = uri
                .authority()
                .ok_or_else(|| anyhow!("Upstream '{name}' missing authority in '{raw_url}'"))?
                .clone();
            let host = authority.host().to_string();
            let port = authority.port_u16().unwrap_or(80);
            let is_literal_ip = host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok();
            seed_targets.push(SeedTarget {
                host: host.clone(),
                port,
                is_literal_ip,
                unix_path: None,
            });
            nodes.push(Arc::new(UpstreamNode::new(
                raw_url.clone(),
                authority,
                host,
                port,
                None,
            )));
        }

        Ok(Self {
            name,
            protocol: cfg.protocol,
            client_settings,
            clients,
            worker_h1_clients,
            admin_probe_client,
            nodes: ArcSwap::from_pointee(nodes),
            seed_targets,
            dns_refresh_secs: cfg.dns_refresh_secs,
            overload_in_flight_per_worker: cfg.overload_in_flight_per_worker,
            request_timeout: Duration::from_millis(cfg.request_timeout_ms.max(1)),
            retries: cfg.retries,
            hedge_after: cfg
                .hedge_after_ms
                .filter(|&ms| ms > 0)
                .map(Duration::from_millis),
            prewarm_h2c: cfg.prewarm_h2c,
            circuit_breaker: cfg.circuit_breaker.clone(),
            health_check: cfg.health_check.clone(),
            rr_cursor: CachePadded::new(AtomicUsize::new(0)),
        })
    }

    /// Sends an HTTP request to `node`, supporting Unix Domain Sockets (`unix://`) and
    /// automatically using zero-contention worker-local `h2c` (`SendRequest`) or worker-local
    /// `http1` pools when executing inside a Thread-Per-Core worker runtime.
    #[inline]
    pub async fn send_request(
        &self,
        node: &UpstreamNode,
        req: Request<ProxyBody>,
    ) -> std::result::Result<Response<Incoming>, UpstreamSendError> {
        // Unix Domain Socket upstreams bypass TCP/IP completely via direct UDS h2c/http1 slots
        if node.unix_path.is_some() {
            let idx = worker_stripe_id() % MAX_TPC_WORKERS;
            return match self.protocol {
                UpstreamProtocol::H2c => {
                    node.h2_slots[idx]
                        .send(node, &self.client_settings, req)
                        .await
                }
                UpstreamProtocol::Http1 => {
                    #[cfg(unix)]
                    {
                        node.uds_h1_pools[idx]
                            .send(node, &self.client_settings, req)
                            .await
                    }
                    #[cfg(not(unix))]
                    {
                        Err(UpstreamSendError::Connect(std::io::Error::new(
                            std::io::ErrorKind::Unsupported,
                            "Unix sockets are only supported on Unix",
                        )))
                    }
                }
            };
        }

        if let Some(slot) = tpc_worker_slot() {
            let idx = slot % MAX_TPC_WORKERS;
            return match self.protocol {
                UpstreamProtocol::H2c => {
                    node.h2_slots[idx]
                        .send(node, &self.client_settings, req)
                        .await
                }
                UpstreamProtocol::Http1 => {
                    let client = self.worker_h1_clients[idx].get_or_init(|| {
                        build_client(&self.client_settings, UpstreamProtocol::Http1)
                    });
                    client.request(req).await.map_err(UpstreamSendError::Legacy)
                }
            };
        }
        self.pick_client()
            .request(req)
            .await
            .map_err(UpstreamSendError::Legacy)
    }

    /// Pre-warms this worker's dedicated `h2c` sockets to all nodes in the cluster in the background.
    pub fn spawn_worker_prewarm(self: &Arc<Self>, worker_slot: usize) {
        if self.protocol != UpstreamProtocol::H2c || !self.prewarm_h2c {
            return;
        }
        let cluster = Arc::clone(self);
        let idx = worker_slot % MAX_TPC_WORKERS;
        tokio::spawn(async move {
            let nodes_snap = cluster.nodes.load();
            for node in nodes_snap.iter() {
                if node.is_eligible() {
                    node.h2_slots[idx]
                        .prewarm(node, &cluster.client_settings)
                        .await;
                }
            }
        });
    }

    /// Returns a worker-pinned Hyper client channel (zero global cursor atomic RMW;
    /// keeps HTTP/1.1 pools uncontended and reduces cross-thread `h2` Streams Mutex contention).
    #[inline]
    pub fn pick_client(&self) -> &HyperClient {
        if self.clients.len() == 1 {
            &self.clients[0]
        } else {
            &self.clients[worker_stripe_id() % self.clients.len()]
        }
    }

    #[inline]
    pub fn node_count(&self) -> usize {
        self.nodes.load().len()
    }

    /// Selects the healthiest, lowest-saturation node (compatibility helper returning `Option`).
    pub fn pick_node(&self, exclude_idx: Option<usize>) -> Option<(usize, Arc<UpstreamNode>)> {
        match self.pick_node_with_backpressure(exclude_idx) {
            PickOutcome::Selected(i, n) => Some((i, n)),
            PickOutcome::Overloaded | PickOutcome::Unavailable => None,
        }
    }

    /// Selects the healthiest, least-saturated node using Peak-EWMA + OxidePHP worker pressure,
    /// returning `PickOutcome::Overloaded` when all healthy nodes exceed `overload_in_flight_per_worker`.
    pub fn pick_node_with_backpressure(&self, exclude_idx: Option<usize>) -> PickOutcome {
        let snapshot = self.nodes.load();
        let n = snapshot.len();
        if n == 0 {
            return PickOutcome::Unavailable;
        }

        if n == 1 {
            if exclude_idx == Some(0) {
                return PickOutcome::Unavailable;
            }
            let node = &snapshot[0];
            if node.is_draining() || node.is_circuit_open() {
                return PickOutcome::Unavailable;
            }
            if let Some(limit) = self.overload_in_flight_per_worker {
                if node.is_overloaded(limit) {
                    return PickOutcome::Overloaded;
                }
            }
            return PickOutcome::Selected(0, Arc::clone(node));
        }

        let start = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % n;
        let mut best: Option<(usize, u64)> = None;
        let mut saw_overloaded = false;

        for offset in 0..n {
            let idx = (start + offset) % n;
            if exclude_idx == Some(idx) {
                continue;
            }
            let node = &snapshot[idx];
            if !node.is_eligible() {
                continue;
            }
            if let Some(limit) = self.overload_in_flight_per_worker {
                if node.is_overloaded(limit) {
                    saw_overloaded = true;
                    continue;
                }
            }
            let score = node.score();
            if best.is_none_or(|(_, best_score)| score < best_score) {
                best = Some((idx, score));
            }
        }

        if let Some((idx, _)) = best {
            return PickOutcome::Selected(idx, Arc::clone(&snapshot[idx]));
        }

        if saw_overloaded {
            return PickOutcome::Overloaded;
        }

        // Fallback: if all nodes failed transient probes, allow a non-draining, non-circuit-open node
        for offset in 0..n {
            let idx = (start + offset) % n;
            if exclude_idx == Some(idx) {
                continue;
            }
            let node = &snapshot[idx];
            if !node.is_draining() && !node.is_circuit_open() {
                return PickOutcome::Selected(idx, Arc::clone(node));
            }
        }

        PickOutcome::Unavailable
    }

    async fn refresh_dns(&self) {
        let current = self.nodes.load();
        let existing_by_url: HashMap<&str, Arc<UpstreamNode>> = current
            .iter()
            .map(|n| (n.url.as_str(), Arc::clone(n)))
            .collect();

        let mut resolved_nodes: Vec<Arc<UpstreamNode>> = Vec::new();
        let mut seen_urls = std::collections::HashSet::new();

        for target in &self.seed_targets {
            if let Some(uds_path) = &target.unix_path {
                let url = format!("unix://{}", uds_path.display());
                if seen_urls.insert(url.clone()) {
                    if let Some(existing) = existing_by_url.get(url.as_str()) {
                        resolved_nodes.push(Arc::clone(existing));
                    } else {
                        resolved_nodes.push(Arc::new(UpstreamNode::new(
                            url,
                            Authority::from_static("localhost"),
                            "localhost".to_string(),
                            0,
                            Some(uds_path.clone()),
                        )));
                    }
                }
                continue;
            }
            if target.is_literal_ip {
                let url = format_http_url(&target.host, target.port);
                if seen_urls.insert(url.clone()) {
                    if let Some(existing) = existing_by_url.get(url.as_str()) {
                        resolved_nodes.push(Arc::clone(existing));
                    } else if let Ok(auth) =
                        Authority::from_str(&format_authority(&target.host, target.port))
                    {
                        resolved_nodes.push(Arc::new(UpstreamNode::new(
                            url,
                            auth,
                            target.host.clone(),
                            target.port,
                            None,
                        )));
                    }
                }
                continue;
            }

            match tokio::net::lookup_host((target.host.as_str(), target.port)).await {
                Ok(addrs) => {
                    for sock in addrs {
                        let (url, auth_str, ip_host) = format_sock_target(sock);
                        if seen_urls.insert(url.clone()) {
                            if let Some(existing) = existing_by_url.get(url.as_str()) {
                                resolved_nodes.push(Arc::clone(existing));
                            } else if let Ok(auth) = Authority::from_str(&auth_str) {
                                resolved_nodes.push(Arc::new(UpstreamNode::new(
                                    url,
                                    auth,
                                    ip_host,
                                    sock.port(),
                                    None,
                                )));
                            }
                        }
                    }
                }
                Err(e) => {
                    warn!(
                        cluster = %self.name,
                        host = %target.host,
                        error = %e,
                        "Dynamic DNS lookup failed; retaining previous upstream snapshot"
                    );
                    return;
                }
            }
        }

        if !resolved_nodes.is_empty() {
            debug!(
                cluster = %self.name,
                nodes = resolved_nodes.len(),
                "Refreshed dynamic DNS upstream nodes"
            );
            self.nodes.store(Arc::new(resolved_nodes));
        }
    }

    pub fn stats(&self) -> UpstreamStats {
        let snap = self.nodes.load();
        UpstreamStats {
            protocol: match self.protocol {
                UpstreamProtocol::Http1 => "http1",
                UpstreamProtocol::H2c => "h2c",
            },
            h2c_connections: if self.protocol == UpstreamProtocol::H2c {
                self.clients.len()
            } else {
                0
            },
            nodes: snap.iter().map(|n| n.stats()).collect(),
        }
    }
}

fn build_client(cfg: &ClientSettings, protocol: UpstreamProtocol) -> HyperClient {
    let mut connector = HttpConnector::new();
    connector.enforce_http(true);
    connector.set_nodelay(true);
    connector.set_connect_timeout(Some(Duration::from_millis(cfg.connect_timeout_ms.max(1))));
    connector.set_keepalive(Some(Duration::from_secs(60)));

    let mut builder = Client::builder(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(Duration::from_secs(cfg.pool_idle_timeout_secs))
        .pool_max_idle_per_host(cfg.pool_max_idle_per_host);

    if protocol == UpstreamProtocol::H2c {
        let stream_win = cfg.h2c_stream_window_kb.max(64).saturating_mul(1024);
        let conn_win = cfg
            .h2c_conn_window_kb
            .max(128)
            .saturating_mul(1024)
            .max(stream_win);
        builder
            .http2_only(true)
            .http2_adaptive_window(true)
            .http2_initial_stream_window_size(stream_win)
            .http2_initial_connection_window_size(conn_win)
            .http2_max_frame_size(Some(64 * 1024))
            .http2_keep_alive_interval(Some(Duration::from_secs(20)))
            .http2_keep_alive_timeout(Duration::from_secs(10))
            .http2_keep_alive_while_idle(true);
    }

    builder.build(connector)
}

fn format_authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn format_http_url(host: &str, port: u16) -> String {
    format!("http://{}", format_authority(host, port))
}

fn format_sock_target(sock: SocketAddr) -> (String, String, String) {
    let ip_str = sock.ip().to_string();
    let auth = match sock {
        SocketAddr::V4(_) => format!("{}:{}", sock.ip(), sock.port()),
        SocketAddr::V6(_) => format!("[{}]:{}", sock.ip(), sock.port()),
    };
    (format!("http://{auth}"), auth, ip_str)
}

pub struct UpstreamRegistry {
    clusters: HashMap<String, Arc<UpstreamCluster>>,
}

impl UpstreamRegistry {
    pub fn build(configs: &BTreeMap<String, UpstreamConfig>) -> Result<Self> {
        let mut clusters = HashMap::with_capacity(configs.len());
        for (name, cfg) in configs {
            let cluster = Arc::new(UpstreamCluster::from_config(name.clone(), cfg)?);
            clusters.insert(name.clone(), cluster);
        }
        Ok(Self { clusters })
    }

    #[inline]
    pub fn get(&self, name: &str) -> Option<&Arc<UpstreamCluster>> {
        self.clusters.get(name)
    }

    pub fn prewarm_for_worker(&self, worker_slot: usize) {
        for cluster in self.clusters.values() {
            cluster.spawn_worker_prewarm(worker_slot);
        }
    }

    pub fn stats(&self) -> BTreeMap<String, UpstreamStats> {
        self.clusters
            .iter()
            .map(|(k, v)| (k.clone(), v.stats()))
            .collect()
    }

    /// Spawns background active health probes, OxidePHP `/_oxide/stats` telemetry scrapers,
    /// and optional dynamic DNS discovery tasks.
    pub fn spawn_background_tasks(&self, shutdown_rx: watch::Receiver<bool>) {
        for cluster in self.clusters.values() {
            // 1. Dynamic DNS discovery task
            if cluster.dns_refresh_secs > 0 {
                let c = Arc::clone(cluster);
                let mut rx = shutdown_rx.clone();
                tokio::spawn(async move {
                    let mut ticker =
                        tokio::time::interval(Duration::from_secs(c.dns_refresh_secs.max(1)));
                    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    loop {
                        tokio::select! {
                            _ = rx.changed() => {
                                if *rx.borrow() {
                                    break;
                                }
                            }
                            _ = ticker.tick() => {
                                c.refresh_dns().await;
                            }
                        }
                    }
                });
            }

            // 2. Active `/healthz` + OxidePHP `/_oxide/stats` telemetry probe task
            let Some(hc) = cluster.health_check.clone() else {
                continue;
            };
            let cluster = Arc::clone(cluster);
            let mut rx = shutdown_rx.clone();

            tokio::spawn(async move {
                let interval = Duration::from_secs(hc.interval_secs.max(1));
                let probe_timeout = Duration::from_millis(hc.timeout_ms.max(100));
                let mut ticker = tokio::time::interval(interval);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

                loop {
                    tokio::select! {
                        _ = rx.changed() => {
                            if *rx.borrow() {
                                break;
                            }
                        }
                        _ = ticker.tick() => {
                            let nodes_snap = cluster.nodes.load();
                            for node in nodes_snap.iter() {
                                let (ok, draining) = probe_node(
                                    &cluster,
                                    node,
                                    &hc.path,
                                    probe_timeout,
                                )
                                .await;
                                debug!(
                                    cluster = %cluster.name,
                                    node = %node.url,
                                    ok,
                                    draining,
                                    "Health probe completed"
                                );
                                node.apply_health_probe(ok, draining, &hc);

                                if let Some(stats_path) = &hc.oxide_stats_path {
                                    let (probe_client, stats_auth) =
                                        if let Some(admin_port) = hc.oxide_admin_port {
                                            (
                                                &cluster.admin_probe_client,
                                                format_authority(&node.host, admin_port),
                                            )
                                        } else {
                                            (cluster.pick_client(), node.authority.to_string())
                                        };
                                    if let Some(stats) = scrape_oxide_stats(
                                        probe_client,
                                        &stats_auth,
                                        stats_path,
                                        probe_timeout,
                                    )
                                    .await
                                    {
                                        node.apply_oxide_telemetry(&stats);
                                    }
                                }
                            }
                        }
                    }
                }
            });
        }
    }
}

async fn probe_node(
    cluster: &UpstreamCluster,
    node: &UpstreamNode,
    path: &str,
    timeout: Duration,
) -> (bool, bool) {
    let uri_str = format!("http://{}{}", node.authority.as_str(), path);
    let Ok(req) = Request::builder()
        .method(http::Method::GET)
        .uri(&uri_str)
        .header(http::header::USER_AGENT, "oxide-gateway-healthcheck/0.1")
        .body(ProxyBody::empty())
    else {
        return (false, false);
    };

    let Ok(Ok(resp)) = tokio::time::timeout(timeout, cluster.send_request(node, req)).await else {
        return (false, false);
    };

    let status = resp.status();
    if status.is_success() {
        // Drain small `/healthz` body so HTTP/1.1 keep-alive connections are reused cleanly
        if !resp.body().is_end_stream() {
            let mut body = resp.into_body();
            let _ = tokio::time::timeout(Duration::from_millis(100), async {
                while let Some(Ok(_)) = body.frame().await {}
            })
            .await;
        }
        return (true, false);
    }

    // OxidePHP flips `/healthz` to 503 with `{"status":"draining"}` on SIGTERM.
    if status == http::StatusCode::SERVICE_UNAVAILABLE {
        let is_draining = if resp.headers().contains_key(&X_OXIDE_DRAINING) {
            true
        } else if let Ok(Ok(collected)) =
            tokio::time::timeout(Duration::from_millis(250), resp.into_body().collect()).await
        {
            let body = collected.to_bytes();
            let text = std::str::from_utf8(&body).unwrap_or("");
            text.contains("\"draining\"")
        } else {
            false
        };
        return (false, is_draining);
    }

    (false, false)
}

async fn scrape_oxide_stats(
    client: &HyperClient,
    authority: &str,
    path: &str,
    timeout: Duration,
) -> Option<OxideRuntimeStats> {
    let uri_str = format!("http://{authority}{path}");
    let req = Request::builder()
        .method(http::Method::GET)
        .uri(&uri_str)
        .header(http::header::USER_AGENT, "oxide-gateway-telemetry/0.1")
        .body(ProxyBody::empty())
        .ok()?;

    let resp = tokio::time::timeout(timeout, client.request(req))
        .await
        .ok()?
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }

    let body = tokio::time::timeout(Duration::from_millis(250), resp.into_body().collect())
        .await
        .ok()?
        .ok()?
        .to_bytes();

    serde_json::from_slice::<OxideRuntimeStats>(&body).ok()
}
