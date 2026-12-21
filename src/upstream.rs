use crate::config::{CircuitBreakerConfig, HealthCheckConfig, UpstreamConfig, UpstreamProtocol};
use anyhow::{anyhow, Result};
use bytes::Bytes;
use http::Request;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use serde::Serialize;
use std::collections::HashMap;
use std::error::Error as StdError;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tracing::{debug, info, warn};

pub type BoxError = Box<dyn StdError + Send + Sync + 'static>;
pub type ProxyBody = BoxBody<Bytes, BoxError>;
pub type HyperClient = Client<HttpConnector, ProxyBody>;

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
}

#[derive(Debug, Serialize)]
pub struct UpstreamStats {
    pub protocol: &'static str,
    pub nodes: Vec<NodeStats>,
}

pub struct UpstreamNode {
    pub url: String,
    pub authority: String,
    healthy: AtomicBool,
    draining: AtomicBool,
    in_flight: AtomicUsize,
    ewma_latency_us: AtomicU64,
    consecutive_failures: AtomicU32,
    consecutive_successes: AtomicU32,
    circuit_open_until_ms: AtomicU64,
    total_requests: AtomicU64,
    total_errors: AtomicU64,
}

impl UpstreamNode {
    fn new(url: String, authority: String) -> Self {
        Self {
            url,
            authority,
            healthy: AtomicBool::new(true),
            draining: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
            ewma_latency_us: AtomicU64::new(1000), // 1ms initial estimate
            consecutive_failures: AtomicU32::new(0),
            consecutive_successes: AtomicU32::new(0),
            circuit_open_until_ms: AtomicU64::new(0),
            total_requests: AtomicU64::new(0),
            total_errors: AtomicU64::new(0),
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
    fn score(&self) -> u64 {
        let inflight = (self.in_flight.load(Ordering::Relaxed) as u64) + 1;
        let lat = self.ewma_latency_us.load(Ordering::Relaxed).max(100);
        inflight.saturating_mul(lat)
    }

    #[inline]
    pub fn enter_request(&self) -> NodeInFlightGuard<'_> {
        self.in_flight.fetch_add(1, Ordering::Relaxed);
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        NodeInFlightGuard(self)
    }

    pub fn record_success(&self, latency: Duration) {
        self.consecutive_failures.store(0, Ordering::Relaxed);
        self.circuit_open_until_ms.store(0, Ordering::Release);

        let sample_us = latency.as_micros().clamp(1, u64::MAX as u128) as u64;
        // Exponentially weighted moving average (alpha = 0.25)
        let prev = self.ewma_latency_us.load(Ordering::Relaxed);
        let next = (prev * 3 + sample_us) / 4;
        self.ewma_latency_us.store(next.max(1), Ordering::Relaxed);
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

    pub fn stats(&self) -> NodeStats {
        NodeStats {
            url: self.url.clone(),
            healthy: self.is_healthy(),
            draining: self.is_draining(),
            circuit_open: self.is_circuit_open(),
            in_flight: self.in_flight.load(Ordering::Relaxed),
            ewma_latency_ms: (self.ewma_latency_us.load(Ordering::Relaxed) as f64) / 1000.0,
            total_requests: self.total_requests.load(Ordering::Relaxed),
            total_errors: self.total_errors.load(Ordering::Relaxed),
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
    pub client: HyperClient,
    pub nodes: Vec<Arc<UpstreamNode>>,
    pub request_timeout: Duration,
    pub retries: usize,
    pub circuit_breaker: CircuitBreakerConfig,
    pub health_check: Option<HealthCheckConfig>,
    rr_cursor: AtomicUsize,
}

impl UpstreamCluster {
    pub fn from_config(name: String, cfg: &UpstreamConfig) -> Result<Self> {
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

        if cfg.protocol == UpstreamProtocol::H2c {
            builder
                .http2_only(true)
                .http2_adaptive_window(true)
                .http2_keep_alive_interval(Some(Duration::from_secs(20)))
                .http2_keep_alive_timeout(Duration::from_secs(10))
                .http2_keep_alive_while_idle(true);
        }

        let client = builder.build(connector);

        let mut nodes = Vec::with_capacity(cfg.servers.len());
        for raw_url in &cfg.servers {
            let uri: http::Uri = raw_url.parse()?;
            let authority = uri
                .authority()
                .ok_or_else(|| anyhow!("Upstream '{name}' missing authority in '{raw_url}'"))?
                .to_string();
            nodes.push(Arc::new(UpstreamNode::new(raw_url.clone(), authority)));
        }

        Ok(Self {
            name,
            protocol: cfg.protocol,
            client,
            nodes,
            request_timeout: Duration::from_millis(cfg.request_timeout_ms.max(1)),
            retries: cfg.retries,
            circuit_breaker: cfg.circuit_breaker.clone(),
            health_check: cfg.health_check.clone(),
            rr_cursor: AtomicUsize::new(0),
        })
    }

    /// Selects the healthiest, lowest-load node using Peak-EWMA + least-in-flight scoring.
    pub fn pick_node(&self, exclude_idx: Option<usize>) -> Option<(usize, Arc<UpstreamNode>)> {
        let n = self.nodes.len();
        if n == 0 {
            return None;
        }
        if n == 1 {
            if exclude_idx == Some(0) {
                return None;
            }
            let node = &self.nodes[0];
            if node.is_draining() || node.is_circuit_open() {
                return None;
            }
            return Some((0, Arc::clone(node)));
        }

        let start = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % n;
        let mut best: Option<(usize, u64)> = None;

        for offset in 0..n {
            let idx = (start + offset) % n;
            if exclude_idx == Some(idx) {
                continue;
            }
            let node = &self.nodes[idx];
            if !node.is_eligible() {
                continue;
            }
            let score = node.score();
            if best.is_none_or(|(_, best_score)| score < best_score) {
                best = Some((idx, score));
            }
        }

        if let Some((idx, _)) = best {
            return Some((idx, Arc::clone(&self.nodes[idx])));
        }

        // Fallback: if all nodes failed passive/active health checks, allow a non-draining,
        // non-circuit-open node so traffic doesn't blackhole during transient probes.
        for offset in 0..n {
            let idx = (start + offset) % n;
            if exclude_idx == Some(idx) {
                continue;
            }
            let node = &self.nodes[idx];
            if !node.is_draining() && !node.is_circuit_open() {
                return Some((idx, Arc::clone(node)));
            }
        }

        None
    }

    pub fn stats(&self) -> UpstreamStats {
        UpstreamStats {
            protocol: match self.protocol {
                UpstreamProtocol::Http1 => "http1",
                UpstreamProtocol::H2c => "h2c",
            },
            nodes: self.nodes.iter().map(|n| n.stats()).collect(),
        }
    }
}

pub struct UpstreamRegistry {
    clusters: HashMap<String, Arc<UpstreamCluster>>,
}

impl UpstreamRegistry {
    pub fn build(configs: &std::collections::BTreeMap<String, UpstreamConfig>) -> Result<Self> {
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

    pub fn stats(&self) -> std::collections::BTreeMap<String, UpstreamStats> {
        self.clusters
            .iter()
            .map(|(k, v)| (k.clone(), v.stats()))
            .collect()
    }

    /// Spawns background active health probes for all upstreams with `health_check` configured.
    /// Automatically detects OxidePHP's `503 {"status":"draining"}` response on SIGTERM.
    pub fn spawn_health_checks(&self, shutdown_rx: watch::Receiver<bool>) {
        for cluster in self.clusters.values() {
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
                            for node in &cluster.nodes {
                                let (ok, draining) = probe_node(
                                    &cluster.client,
                                    &node.authority,
                                    &hc.path,
                                    probe_timeout,
                                ).await;
                                debug!(
                                    cluster = %cluster.name,
                                    node = %node.url,
                                    ok,
                                    draining,
                                    "Health probe completed"
                                );
                                node.apply_health_probe(ok, draining, &hc);
                            }
                        }
                    }
                }
            });
        }
    }
}

async fn probe_node(
    client: &HyperClient,
    authority: &str,
    path: &str,
    timeout: Duration,
) -> (bool, bool) {
    let uri_str = format!("http://{authority}{path}");
    let Ok(req) = Request::builder()
        .method(http::Method::GET)
        .uri(&uri_str)
        .header(http::header::USER_AGENT, "oxide-gateway-healthcheck/0.1")
        .body(
            Empty::<Bytes>::new()
                .map_err(|never| match never {})
                .boxed(),
        )
    else {
        return (false, false);
    };

    let Ok(Ok(resp)) = tokio::time::timeout(timeout, client.request(req)).await else {
        return (false, false);
    };

    let status = resp.status();
    if status.is_success() {
        return (true, false);
    }

    // OxidePHP flips `/healthz` to 503 with `{"status":"draining"}` on SIGTERM.
    if status == http::StatusCode::SERVICE_UNAVAILABLE {
        let is_draining = if resp.headers().contains_key("x-oxide-draining") {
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
