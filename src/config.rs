use anyhow::{anyhow, bail, Context, Result};
use http::header::{HeaderName, HeaderValue};
use http::Method;
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::path::Path;
use std::str::FromStr;

#[derive(Debug, Clone, Deserialize)]
pub struct GatewayConfig {
    #[serde(default)]
    pub server: ServerConfig,
    /// Optional global CORS policy applied to all routes unless overridden per-route
    #[serde(default)]
    pub cors: Option<CorsConfig>,
    #[serde(default)]
    pub upstreams: BTreeMap<String, UpstreamConfig>,
    #[serde(default)]
    pub auth: BTreeMap<String, AuthPolicyConfig>,
    #[serde(default)]
    pub routes: Vec<RouteConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TlsConfig {
    pub cert_file: String,
    pub key_file: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CorsConfig {
    pub allow_origins: Vec<String>,
    #[serde(default = "default_cors_allow_methods")]
    pub allow_methods: Vec<String>,
    #[serde(default = "default_cors_allow_headers")]
    pub allow_headers: Vec<String>,
    #[serde(default = "default_cors_expose_headers")]
    pub expose_headers: Vec<String>,
    #[serde(default)]
    pub allow_credentials: bool,
    #[serde(default = "default_cors_max_age_secs")]
    pub max_age_secs: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    #[serde(default = "default_admin_listen")]
    pub admin_listen: String,
    #[serde(default = "default_service_name")]
    pub service_name: String,
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    #[serde(default = "default_header_read_timeout_secs")]
    pub header_read_timeout_secs: u64,
    #[serde(default = "default_request_timeout_secs")]
    pub request_timeout_secs: u64,
    #[serde(default = "default_drain_timeout_secs")]
    pub drain_timeout_secs: u64,
    #[serde(default = "default_request_id_header")]
    pub request_id_header: String,
    #[serde(default = "default_true")]
    pub trust_forwarded_headers: bool,
    #[serde(default = "default_true")]
    pub expose_healthz: bool,
    #[serde(default)]
    pub expose_stats_on_main: bool,
    /// Optional pure-Rust Rustls TLS termination (supports ALPN `h2` & `http/1.1`)
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    /// Run shared-nothing Thread-Per-Core (`current_thread` Tokio per vCPU + worker-local
    /// upstream `h2c`/`http1` pools + Linux multi-listener `SO_REUSEPORT`). Set `false`
    /// to use work-stealing `multi_thread` Tokio (e.g., if only 1–2 inbound TCP connections exist).
    #[serde(default = "default_thread_per_core")]
    pub thread_per_core: bool,
    /// Inject remaining route timeout budget as `X-Oxide-Deadline-Ms` on upstream requests
    /// (and strip untrusted client-supplied values) so OxidePHP can cap DB/PHP execution budgets.
    #[serde(default = "default_true")]
    pub propagate_deadline: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            admin_listen: default_admin_listen(),
            service_name: default_service_name(),
            max_connections: default_max_connections(),
            max_body_bytes: default_max_body_bytes(),
            header_read_timeout_secs: default_header_read_timeout_secs(),
            request_timeout_secs: default_request_timeout_secs(),
            drain_timeout_secs: default_drain_timeout_secs(),
            request_id_header: default_request_id_header(),
            trust_forwarded_headers: true,
            expose_healthz: true,
            expose_stats_on_main: false,
            tls: None,
            thread_per_core: default_thread_per_core(),
            propagate_deadline: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamProtocol {
    #[default]
    Http1,
    H2c,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpstreamConfig {
    pub servers: Vec<String>,
    #[serde(default)]
    pub protocol: UpstreamProtocol,
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    #[serde(default = "default_upstream_request_timeout_ms")]
    pub request_timeout_ms: u64,
    #[serde(default = "default_pool_idle_timeout_secs")]
    pub pool_idle_timeout_secs: u64,
    #[serde(default = "default_pool_max_idle_per_host")]
    pub pool_max_idle_per_host: usize,
    /// Number of striped HTTP/2 (`h2c`) client channels per upstream cluster (1..=16)
    #[serde(default = "default_h2c_connections")]
    pub h2c_connections: usize,
    /// HTTP/2 initial per-stream flow-control window in KiB (default 1024 KiB = 1 MiB)
    #[serde(default = "default_h2c_stream_window_kb")]
    pub h2c_stream_window_kb: u32,
    /// HTTP/2 initial connection flow-control window in KiB (default 4096 KiB = 4 MiB)
    #[serde(default = "default_h2c_conn_window_kb")]
    pub h2c_conn_window_kb: u32,
    /// Periodic async DNS discovery & IP expansion interval in seconds (0 = disabled)
    #[serde(default)]
    pub dns_refresh_secs: u64,
    /// Proactive OxidePHP overload shedding threshold (in-flight requests per active PHP worker)
    #[serde(default)]
    pub overload_in_flight_per_worker: Option<f64>,
    #[serde(default)]
    pub retries: usize,
    /// Optional speculative request hedging delay in ms for idempotent GET/HEAD/OPTIONS
    /// requests across multi-node clusters (fires secondary request and cancels slower stream).
    #[serde(default)]
    pub hedge_after_ms: Option<u64>,
    /// Pre-warm h2c TCP/UDS + HTTP/2 handshakes on worker startup (eliminates cold-start latency).
    #[serde(default = "default_true")]
    pub prewarm_h2c: bool,
    #[serde(default)]
    pub health_check: Option<HealthCheckConfig>,
    #[serde(default)]
    pub circuit_breaker: CircuitBreakerConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HealthCheckConfig {
    #[serde(default = "default_healthz_path")]
    pub path: String,
    #[serde(default = "default_health_interval_secs")]
    pub interval_secs: u64,
    #[serde(default = "default_health_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_unhealthy_threshold")]
    pub unhealthy_threshold: u32,
    #[serde(default = "default_healthy_threshold")]
    pub healthy_threshold: u32,
    /// Optional OxidePHP stats endpoint (e.g., `/_oxide/stats`) for worker-saturation-aware LB
    #[serde(default)]
    pub oxide_stats_path: Option<String>,
    /// Optional OxidePHP admin port (e.g., `9090`) if `/_oxide/stats` is served on the admin port
    #[serde(default)]
    pub oxide_admin_port: Option<u16>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CircuitBreakerConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_cb_failure_threshold")]
    pub failure_threshold: u32,
    #[serde(default = "default_cb_open_duration_secs")]
    pub open_duration_secs: u64,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            failure_threshold: default_cb_failure_threshold(),
            open_duration_secs: default_cb_open_duration_secs(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuthPolicyConfig {
    #[serde(default)]
    pub upstream: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "default_auth_method")]
    pub method: String,
    #[serde(default = "default_auth_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub forward_headers: Vec<String>,
    #[serde(default = "default_original_uri_header")]
    pub original_uri_header: Option<String>,
    #[serde(default)]
    pub cache_key_headers: Vec<String>,
    #[serde(default)]
    pub cache_ttl_secs: u64,
    #[serde(default = "default_true")]
    pub respect_cache_control: bool,
    #[serde(default = "default_auth_cache_max_entries")]
    pub cache_max_entries: u64,
    #[serde(default = "default_gateway_cache_hit_value")]
    pub gateway_cache_hit_value: String,
    #[serde(default)]
    pub copy_response_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub expose_response_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub static_inject_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub strip_request_headers: Vec<String>,
    #[serde(default)]
    pub hmac_signature: Option<HmacSignatureConfig>,
    #[serde(default = "default_true")]
    pub passthrough_error_body: bool,
    /// Optional Tier-2a local JWT/JWKS verifier in Rust (standalone or prefilter mode)
    #[serde(default)]
    pub jwt: Option<JwtAuthConfig>,
    /// Optional Tier-2b direct Redis auth-cache reader (+ optional write-through & Pub/Sub invalidation)
    #[serde(default)]
    pub redis: Option<RedisAuthConfig>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum JwtMode {
    /// Validate JWT locally and allow immediately without hitting Redis or auth-service
    #[default]
    Standalone,
    /// Validate JWT signature/exp at the edge (fail-fast 401), then enrich from Redis / auth-service
    Prefilter,
}

#[derive(Debug, Clone, Deserialize)]
pub struct JwtAuthConfig {
    #[serde(default)]
    pub mode: JwtMode,
    #[serde(default = "default_jwt_algorithm")]
    pub algorithm: String,
    /// Shared HMAC secret (for HS256 / HS384 / HS512)
    #[serde(default)]
    pub secret: Option<String>,
    /// PEM-encoded public key (for RS256/384/512, ES256/384, EdDSA)
    #[serde(default)]
    pub public_key_pem: Option<String>,
    /// Path to PEM public key file on disk
    #[serde(default)]
    pub public_key_file: Option<String>,
    /// HTTP JWKS endpoint URL (e.g., http://auth-service:8000/.well-known/jwks.json)
    #[serde(default)]
    pub jwks_url: Option<String>,
    #[serde(default = "default_jwks_refresh_secs")]
    pub jwks_refresh_secs: u64,
    #[serde(default = "default_jwt_header")]
    pub header: String,
    #[serde(default = "default_jwt_scheme")]
    pub scheme: String,
    #[serde(default)]
    pub issuers: Vec<String>,
    #[serde(default)]
    pub audiences: Vec<String>,
    #[serde(default = "default_jwt_leeway_secs")]
    pub leeway_secs: u64,
    #[serde(default = "default_jwt_cache_value")]
    pub cache_header_value: String,
    /// Map of JWT claim name (supports dot-paths like `user.id`) -> forwarded HTTP header name
    #[serde(default)]
    pub claim_headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RedisAuthConfig {
    /// Redis connection URL (e.g., redis://redis:6379/0)
    pub url: String,
    /// Key template supporting `{token_sha256}`, `{token_blake3}`, `{header:<name>}`, `{jwt:<claim>}`
    pub key_template: String,
    #[serde(default = "default_redis_timeout_ms")]
    pub timeout_ms: u64,
    /// Map of JSON field in Redis payload -> forwarded HTTP header name
    #[serde(default)]
    pub json_headers: BTreeMap<String, String>,
    /// Optional header name carrying cache source (defaults to `X-Auth-Cache`)
    #[serde(default = "default_redis_cache_value")]
    pub cache_header_value: String,
    /// When true, auth-service fallback hits are written back to Redis so all gateway replicas share them
    #[serde(default)]
    pub write_through: bool,
    #[serde(default = "default_redis_write_ttl_secs")]
    pub write_ttl_secs: u64,
    /// Optional Redis Pub/Sub channel for real-time local Moka cache invalidation across replicas
    #[serde(default)]
    pub invalidation_channel: Option<String>,
    /// Header containing the bearer token used for `{token_sha256}` / `{token_blake3}`
    #[serde(default = "default_jwt_header")]
    pub token_header: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HmacSignatureConfig {
    #[serde(default = "default_hmac_header")]
    pub header: String,
    #[serde(default = "default_hmac_timestamp_header")]
    pub timestamp_header: String,
    pub secret: String,
    #[serde(default)]
    pub signed_headers: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RouteConfig {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub exact: Option<String>,
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default)]
    pub methods: Vec<String>,
    pub upstream: String,
    #[serde(default)]
    pub auth: Option<String>,
    #[serde(default)]
    pub strip_prefix: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Optional per-route override for speculative request hedging delay in milliseconds
    #[serde(default)]
    pub hedge_after_ms: Option<u64>,
    /// Slow-client response buffering shield: drain non-streaming upstream responses up to this
    /// many bytes at LAN/UDS speed so PHP workers are freed immediately before dripping to clients.
    #[serde(default)]
    pub buffer_response_bytes: Option<usize>,
    /// Compress eligible non-cached proxied responses at the Rust edge (`zstd` / `gzip`),
    /// offloading compression CPU from OxidePHP workers.
    #[serde(default)]
    pub compress: bool,
    #[serde(default)]
    pub rate_limit: Option<RateLimitConfig>,
    #[serde(default)]
    pub cache: Option<RouteCacheConfig>,
    /// Optional per-route CORS policy (overrides global `[cors]` if set)
    #[serde(default)]
    pub cors: Option<CorsConfig>,
    #[serde(default)]
    pub add_request_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub add_response_headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RouteCacheConfig {
    #[serde(default = "default_edge_cache_ttl_secs")]
    pub ttl_secs: u64,
    #[serde(default = "default_edge_cache_max_entries")]
    pub max_entries: u64,
    #[serde(default = "default_edge_cache_max_body_bytes")]
    pub max_body_bytes: usize,
    /// Allow caching authenticated responses (partitioned via `vary_headers`, e.g. `["X-Tenant-Id"]`)
    #[serde(default)]
    pub cache_authenticated: bool,
    /// Request headers partitioned into the cache key (e.g. `["X-Tenant-Id", "Accept-Language"]`)
    #[serde(default)]
    pub vary_headers: Vec<String>,
    /// Lazily compress cached responses with zstd/gzip based on `Accept-Encoding`
    #[serde(default = "default_true")]
    pub compress: bool,
    /// Stale-While-Revalidate grace window in seconds: serve expired entry instantly while
    /// refreshing asynchronously in the background (0 = honor upstream directive only).
    #[serde(default)]
    pub stale_while_revalidate_secs: u64,
    /// Stale-If-Error grace window in seconds: serve stale cached entry if upstream returns
    /// 5xx or times out (0 = honor upstream directive only).
    #[serde(default)]
    pub stale_if_error_secs: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RateLimitConfig {
    pub requests_per_sec: f64,
    pub burst: u32,
    #[serde(default = "default_rate_limit_key")]
    pub key: String,
    #[serde(default = "default_rate_limit_max_keys")]
    pub max_keys: u64,
}

fn default_listen() -> SocketAddr {
    "0.0.0.0:8080".parse().unwrap()
}
fn default_admin_listen() -> String {
    "127.0.0.1:9090".to_string()
}
fn default_service_name() -> String {
    "oxide-gateway".to_string()
}
fn default_max_connections() -> usize {
    8192
}
fn default_max_body_bytes() -> usize {
    10 * 1024 * 1024
}
fn default_header_read_timeout_secs() -> u64 {
    10
}
fn default_request_timeout_secs() -> u64 {
    30
}
fn default_drain_timeout_secs() -> u64 {
    25
}
fn default_request_id_header() -> String {
    "x-request-id".to_string()
}
fn default_true() -> bool {
    true
}
fn default_thread_per_core() -> bool {
    cfg!(unix)
}
fn default_connect_timeout_ms() -> u64 {
    2000
}
fn default_upstream_request_timeout_ms() -> u64 {
    30_000
}
fn default_pool_idle_timeout_secs() -> u64 {
    60
}
fn default_pool_max_idle_per_host() -> usize {
    64
}
fn default_healthz_path() -> String {
    "/healthz".to_string()
}
fn default_health_interval_secs() -> u64 {
    5
}
fn default_health_timeout_ms() -> u64 {
    1000
}
fn default_unhealthy_threshold() -> u32 {
    2
}
fn default_healthy_threshold() -> u32 {
    1
}
fn default_cb_failure_threshold() -> u32 {
    5
}
fn default_cb_open_duration_secs() -> u64 {
    15
}
fn default_auth_method() -> String {
    "GET".to_string()
}
fn default_auth_timeout_ms() -> u64 {
    2000
}
fn default_original_uri_header() -> Option<String> {
    Some("x-original-uri".to_string())
}
fn default_auth_cache_max_entries() -> u64 {
    50_000
}
fn default_gateway_cache_hit_value() -> String {
    "GATEWAY-HIT".to_string()
}
fn default_hmac_header() -> String {
    "x-gateway-signature".to_string()
}
fn default_hmac_timestamp_header() -> String {
    "x-gateway-timestamp".to_string()
}
fn default_rate_limit_key() -> String {
    "ip".to_string()
}
fn default_rate_limit_max_keys() -> u64 {
    100_000
}
fn default_jwt_algorithm() -> String {
    "HS256".to_string()
}
fn default_jwks_refresh_secs() -> u64 {
    300
}
fn default_jwt_header() -> String {
    "authorization".to_string()
}
fn default_jwt_scheme() -> String {
    "Bearer".to_string()
}
fn default_jwt_leeway_secs() -> u64 {
    30
}
fn default_jwt_cache_value() -> String {
    "JWT-LOCAL".to_string()
}
fn default_redis_timeout_ms() -> u64 {
    150
}
fn default_redis_cache_value() -> String {
    "REDIS-HIT".to_string()
}
fn default_redis_write_ttl_secs() -> u64 {
    60
}
fn default_h2c_connections() -> usize {
    2
}
fn default_h2c_stream_window_kb() -> u32 {
    1024
}
fn default_h2c_conn_window_kb() -> u32 {
    4096
}
fn default_edge_cache_ttl_secs() -> u64 {
    15
}
fn default_edge_cache_max_entries() -> u64 {
    10_000
}
fn default_edge_cache_max_body_bytes() -> usize {
    1024 * 1024
}
fn default_cors_allow_methods() -> Vec<String> {
    vec![
        "GET".into(),
        "POST".into(),
        "PUT".into(),
        "PATCH".into(),
        "DELETE".into(),
        "OPTIONS".into(),
    ]
}
fn default_cors_allow_headers() -> Vec<String> {
    vec![
        "Authorization".into(),
        "Content-Type".into(),
        "X-Request-Id".into(),
        "X-Tenant-Id".into(),
        "X-Workspace-Id".into(),
    ]
}
fn default_cors_expose_headers() -> Vec<String> {
    vec![
        "X-Request-Id".into(),
        "X-Auth-Cache".into(),
        "X-Gateway-Cache".into(),
    ]
}
fn default_cors_max_age_secs() -> u64 {
    86400
}

impl GatewayConfig {
    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read gateway config '{}'", path.display()))?;
        Self::from_toml_str(&raw)
    }

    pub fn from_toml_str(raw: &str) -> Result<Self> {
        let mut value: toml::Value =
            toml::from_str(raw).context("Failed to parse gateway TOML configuration")?;
        expand_env_in_value(&mut value)?;
        let cfg: GatewayConfig = value
            .try_into()
            .context("Failed to deserialize gateway configuration")?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn parse_admin_listen(&self) -> Result<Option<SocketAddr>> {
        let trimmed = self.server.admin_listen.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("off")
            || trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("disabled")
        {
            return Ok(None);
        }
        let addr = trimmed
            .parse::<SocketAddr>()
            .map_err(|e| anyhow!("Invalid server.admin_listen '{trimmed}': {e}"))?;
        Ok(Some(addr))
    }

    pub fn validate(&self) -> Result<()> {
        let _ = self.parse_admin_listen()?;
        HeaderName::from_str(&self.server.request_id_header).with_context(|| {
            format!(
                "Invalid server.request_id_header '{}'",
                self.server.request_id_header
            )
        })?;

        if let Some(tls) = &self.server.tls {
            if tls.cert_file.trim().is_empty() || tls.key_file.trim().is_empty() {
                bail!("server.tls requires both non-empty cert_file and key_file");
            }
        }
        if let Some(cors) = &self.cors {
            validate_cors("global [cors]", cors)?;
        }

        if self.upstreams.is_empty() {
            bail!("Configuration must define at least one upstream under [upstreams.<name>]");
        }

        for (name, upstream) in &self.upstreams {
            if upstream.servers.is_empty() {
                bail!("Upstream '{name}' must specify at least one server URL");
            }
            for server in &upstream.servers {
                if let Some(uds_path) = server.strip_prefix("unix://") {
                    #[cfg(unix)]
                    {
                        if uds_path.is_empty() {
                            bail!("Upstream '{name}' unix:// server path cannot be empty");
                        }
                        continue;
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = uds_path;
                        bail!("Upstream '{name}' unix:// sockets are only supported on Unix");
                    }
                }
                let uri: http::Uri = server
                    .parse()
                    .with_context(|| format!("Upstream '{name}' has invalid URL '{server}'"))?;
                if uri.scheme_str() != Some("http") {
                    bail!(
                        "Upstream '{name}' server '{server}' must use http:// or unix:// scheme (got {:?})",
                        uri.scheme_str()
                    );
                }
                if uri.authority().is_none() {
                    bail!("Upstream '{name}' server '{server}' is missing host[:port]");
                }
            }
            if let Some(hc) = &upstream.health_check {
                if !hc.path.starts_with('/') {
                    bail!(
                        "Upstream '{name}' health_check.path '{}' must start with '/'",
                        hc.path
                    );
                }
                if hc.interval_secs == 0 {
                    bail!("Upstream '{name}' health_check.interval_secs must be >= 1");
                }
                if let Some(sp) = &hc.oxide_stats_path {
                    if !sp.starts_with('/') {
                        bail!(
                            "Upstream '{name}' health_check.oxide_stats_path '{sp}' must start with '/'"
                        );
                    }
                }
            }
            if let Some(ratio) = upstream.overload_in_flight_per_worker {
                if ratio <= 0.0 {
                    bail!("Upstream '{name}' overload_in_flight_per_worker must be > 0.0");
                }
            }
        }

        for (name, policy) in &self.auth {
            let has_upstream = match (&policy.upstream, &policy.path) {
                (Some(upstream), Some(path)) => {
                    if !self.upstreams.contains_key(upstream) {
                        bail!("Auth policy '{name}' references unknown upstream '{upstream}'");
                    }
                    if !path.starts_with('/') {
                        bail!("Auth policy '{name}' path '{path}' must start with '/'");
                    }
                    true
                }
                (Some(_), None) | (None, Some(_)) => {
                    bail!("Auth policy '{name}' must specify both 'upstream' and 'path' (or neither when using standalone JWT)");
                }
                (None, None) => false,
            };

            let has_standalone_jwt = policy
                .jwt
                .as_ref()
                .is_some_and(|j| j.mode == JwtMode::Standalone);
            let has_redis = policy.redis.is_some();

            if !has_upstream && !has_standalone_jwt && !has_redis {
                bail!(
                    "Auth policy '{name}' must configure an upstream+path, standalone JWT, or Redis auth source"
                );
            }

            Method::from_str(&policy.method).with_context(|| {
                format!(
                    "Auth policy '{name}' has invalid method '{}'",
                    policy.method
                )
            })?;

            if let Some(jwt) = &policy.jwt {
                let key_sources = usize::from(jwt.secret.is_some())
                    + usize::from(jwt.public_key_pem.is_some())
                    + usize::from(jwt.public_key_file.is_some())
                    + usize::from(jwt.jwks_url.is_some());
                if key_sources != 1 {
                    bail!(
                        "Auth policy '{name}' jwt config must specify exactly one of: secret, public_key_pem, public_key_file, or jwks_url"
                    );
                }
                if let Some(jwks) = &jwt.jwks_url {
                    let uri: http::Uri = jwks.parse().with_context(|| {
                        format!("Auth policy '{name}' invalid jwks_url '{jwks}'")
                    })?;
                    if uri.scheme_str() != Some("http") || uri.authority().is_none() {
                        bail!(
                            "Auth policy '{name}' jwks_url '{jwks}' must be a valid http://host[:port]/path URL"
                        );
                    }
                }
                HeaderName::from_str(&jwt.header).with_context(|| {
                    format!("Auth policy '{name}' invalid jwt.header '{}'", jwt.header)
                })?;
                HeaderValue::from_str(&jwt.cache_header_value).with_context(|| {
                    format!("Auth policy '{name}' invalid jwt.cache_header_value")
                })?;
                for (claim, dst) in &jwt.claim_headers {
                    if claim.trim().is_empty() {
                        bail!("Auth policy '{name}' jwt.claim_headers cannot have an empty claim name");
                    }
                    HeaderName::from_str(dst).with_context(|| {
                        format!("Auth policy '{name}' invalid jwt.claim_headers target '{dst}'")
                    })?;
                }
            }

            if let Some(rc) = &policy.redis {
                if rc.url.trim().is_empty() {
                    bail!("Auth policy '{name}' redis.url cannot be empty");
                }
                if rc.key_template.trim().is_empty() {
                    bail!("Auth policy '{name}' redis.key_template cannot be empty");
                }
                HeaderName::from_str(&rc.token_header).with_context(|| {
                    format!(
                        "Auth policy '{name}' invalid redis.token_header '{}'",
                        rc.token_header
                    )
                })?;
                HeaderValue::from_str(&rc.cache_header_value).with_context(|| {
                    format!("Auth policy '{name}' invalid redis.cache_header_value")
                })?;
                for (field, dst) in &rc.json_headers {
                    if field.trim().is_empty() {
                        bail!("Auth policy '{name}' redis.json_headers cannot have an empty field name");
                    }
                    HeaderName::from_str(dst).with_context(|| {
                        format!("Auth policy '{name}' invalid redis.json_headers target '{dst}'")
                    })?;
                }
            }

            for h in &policy.forward_headers {
                HeaderName::from_str(h).with_context(|| {
                    format!("Auth policy '{name}' invalid forward_header '{h}'")
                })?;
            }
            for h in &policy.cache_key_headers {
                HeaderName::from_str(h).with_context(|| {
                    format!("Auth policy '{name}' invalid cache_key_header '{h}'")
                })?;
            }
            if let Some(h) = &policy.original_uri_header {
                HeaderName::from_str(h).with_context(|| {
                    format!("Auth policy '{name}' invalid original_uri_header '{h}'")
                })?;
            }
            for (src, dst) in &policy.copy_response_headers {
                HeaderName::from_str(src).with_context(|| {
                    format!("Auth policy '{name}' invalid copy_response_headers key '{src}'")
                })?;
                HeaderName::from_str(dst).with_context(|| {
                    format!("Auth policy '{name}' invalid copy_response_headers value '{dst}'")
                })?;
            }
            for (src, dst) in &policy.expose_response_headers {
                HeaderName::from_str(src).with_context(|| {
                    format!("Auth policy '{name}' invalid expose_response_headers key '{src}'")
                })?;
                HeaderName::from_str(dst).with_context(|| {
                    format!("Auth policy '{name}' invalid expose_response_headers value '{dst}'")
                })?;
            }
            for (k, v) in &policy.static_inject_headers {
                HeaderName::from_str(k).with_context(|| {
                    format!("Auth policy '{name}' invalid static_inject_headers key '{k}'")
                })?;
                HeaderValue::from_str(v).with_context(|| {
                    format!("Auth policy '{name}' invalid static_inject_headers value for '{k}'")
                })?;
            }
            for h in &policy.strip_request_headers {
                HeaderName::from_str(h).with_context(|| {
                    format!("Auth policy '{name}' invalid strip_request_headers '{h}'")
                })?;
            }
            if let Some(hmac) = &policy.hmac_signature {
                if hmac.secret.is_empty() {
                    bail!("Auth policy '{name}' hmac_signature.secret cannot be empty");
                }
                HeaderName::from_str(&hmac.header).with_context(|| {
                    format!(
                        "Auth policy '{name}' invalid hmac_signature.header '{}'",
                        hmac.header
                    )
                })?;
                HeaderName::from_str(&hmac.timestamp_header).with_context(|| {
                    format!(
                        "Auth policy '{name}' invalid hmac_signature.timestamp_header '{}'",
                        hmac.timestamp_header
                    )
                })?;
                for h in &hmac.signed_headers {
                    HeaderName::from_str(h).with_context(|| {
                        format!("Auth policy '{name}' invalid hmac_signature.signed_headers '{h}'")
                    })?;
                }
            }
        }

        if self.routes.is_empty() {
            bail!("Configuration must define at least one route under [[routes]]");
        }

        let mut seen_exact: HashSet<(String, Vec<String>)> = HashSet::new();
        for (idx, route) in self.routes.iter().enumerate() {
            match (&route.exact, &route.prefix) {
                (Some(ex), None) => {
                    if !ex.starts_with('/') {
                        bail!("Route #{idx} exact path '{ex}' must start with '/'");
                    }
                    let mut methods = route.methods.clone();
                    methods.sort();
                    if !seen_exact.insert((ex.clone(), methods)) {
                        bail!("Duplicate exact route for path '{ex}'");
                    }
                }
                (None, Some(pf)) => {
                    if !pf.starts_with('/') {
                        bail!("Route #{idx} prefix path '{pf}' must start with '/'");
                    }
                }
                (Some(_), Some(_)) => {
                    bail!("Route #{idx} cannot specify both 'exact' and 'prefix'");
                }
                (None, None) => {
                    bail!("Route #{idx} must specify either 'exact' or 'prefix'");
                }
            }

            if !self.upstreams.contains_key(&route.upstream) {
                bail!(
                    "Route #{idx} references unknown upstream '{}'",
                    route.upstream
                );
            }
            if let Some(auth_name) = &route.auth {
                if !self.auth.contains_key(auth_name) {
                    bail!("Route #{idx} references unknown auth policy '{auth_name}'");
                }
            }
            for m in &route.methods {
                Method::from_str(m)
                    .with_context(|| format!("Route #{idx} has invalid HTTP method '{m}'"))?;
            }
            for (k, v) in &route.add_request_headers {
                HeaderName::from_str(k)
                    .with_context(|| format!("Route #{idx} invalid add_request_headers '{k}'"))?;
                HeaderValue::from_str(v).with_context(|| {
                    format!("Route #{idx} invalid add_request_headers value for '{k}'")
                })?;
            }
            for (k, v) in &route.add_response_headers {
                HeaderName::from_str(k)
                    .with_context(|| format!("Route #{idx} invalid add_response_headers '{k}'"))?;
                HeaderValue::from_str(v).with_context(|| {
                    format!("Route #{idx} invalid add_response_headers value for '{k}'")
                })?;
            }
            if let Some(rl) = &route.rate_limit {
                if rl.requests_per_sec <= 0.0 || rl.burst == 0 {
                    bail!("Route #{idx} rate_limit requires requests_per_sec > 0 and burst > 0");
                }
                if rl.key != "ip" && !rl.key.starts_with("header:") {
                    bail!(
                        "Route #{idx} rate_limit.key '{}' must be 'ip' or 'header:<name>'",
                        rl.key
                    );
                }
                if let Some(h) = rl.key.strip_prefix("header:") {
                    HeaderName::from_str(h)
                        .with_context(|| format!("Route #{idx} invalid rate_limit header '{h}'"))?;
                }
            }
            if let Some(rc) = &route.cache {
                if rc.ttl_secs == 0 {
                    bail!("Route #{idx} cache.ttl_secs must be >= 1");
                }
                if rc.max_body_bytes == 0 {
                    bail!("Route #{idx} cache.max_body_bytes must be > 0");
                }
                for h in &rc.vary_headers {
                    HeaderName::from_str(h).with_context(|| {
                        format!("Route #{idx} invalid cache.vary_headers '{h}'")
                    })?;
                }
            }
            if let Some(cors) = &route.cors {
                validate_cors(&format!("Route #{idx} [routes.cors]"), cors)?;
            }
        }

        Ok(())
    }
}

fn validate_cors(scope: &str, cors: &CorsConfig) -> Result<()> {
    if cors.allow_origins.is_empty() {
        bail!("{scope}: allow_origins cannot be empty");
    }
    let has_wildcard = cors.allow_origins.iter().any(|o| o.trim() == "*");
    if has_wildcard && cors.allow_credentials {
        bail!("{scope}: allow_origins = [\"*\"] cannot be combined with allow_credentials = true");
    }
    for m in &cors.allow_methods {
        Method::from_str(m).with_context(|| format!("{scope}: invalid allow_methods '{m}'"))?;
    }
    Ok(())
}

fn expand_env_in_value(val: &mut toml::Value) -> Result<()> {
    match val {
        toml::Value::String(s) => {
            if s.contains("${") {
                *s = expand_env_str(s)?;
            }
            Ok(())
        }
        toml::Value::Array(arr) => {
            for item in arr {
                expand_env_in_value(item)?;
            }
            Ok(())
        }
        toml::Value::Table(table) => {
            for (_, v) in table.iter_mut() {
                expand_env_in_value(v)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Expands `${VAR}` and `${VAR:-default}` placeholders in configuration strings.
pub fn expand_env_str(input: &str) -> Result<String> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            bail!("Unclosed environment variable placeholder in '{input}'");
        };
        let expr = &after[..end];
        if let Some((var, default_val)) = expr.split_once(":-") {
            match std::env::var(var) {
                Ok(v) if !v.is_empty() => out.push_str(&v),
                _ => out.push_str(default_val),
            }
        } else {
            let v = std::env::var(expr)
                .with_context(|| format!("Required environment variable '{expr}' is not set"))?;
            out.push_str(&v);
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_env_with_defaults() {
        std::env::set_var("OXIDE_TEST_SECRET", "s3cr3t");
        assert_eq!(
            expand_env_str("prefix-${OXIDE_TEST_SECRET}-${OXIDE_MISSING_VAR:-fallback}").unwrap(),
            "prefix-s3cr3t-fallback"
        );
        assert!(expand_env_str("${OXIDE_DEFINITELY_MISSING_VAR_XYZ}").is_err());
    }

    #[test]
    fn parses_minimal_valid_config() {
        let toml = r#"
            [server]
            service_name = "oxide-gateway"

            [upstreams.auth]
            servers = ["http://127.0.0.1:8001"]
            protocol = "h2c"

            [[routes]]
            prefix = "/api/v1/auth/"
            upstream = "auth"
        "#;
        let cfg = GatewayConfig::from_toml_str(toml).unwrap();
        assert_eq!(cfg.server.service_name, "oxide-gateway");
        assert_eq!(cfg.upstreams["auth"].protocol, UpstreamProtocol::H2c);
        assert_eq!(cfg.routes.len(), 1);
    }
}
