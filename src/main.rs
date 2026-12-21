use anyhow::Result;
use clap::Parser;
use oxide_gateway::config::GatewayConfig;
use oxide_gateway::server;
use std::net::SocketAddr;
use std::path::PathBuf;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Parser, Debug)]
#[command(
    name = "oxide-gateway",
    version,
    about = "High-performance Rust API Gateway for OxidePHP microservices"
)]
struct Cli {
    /// Path to gateway TOML configuration file
    #[arg(
        short,
        long,
        env = "OXIDE_GATEWAY_CONFIG",
        default_value = "/etc/oxide-gateway/gateway.toml"
    )]
    config: PathBuf,

    /// Optional override for public HTTP listen address
    #[arg(long, env = "OXIDE_GATEWAY_LISTEN")]
    listen: Option<SocketAddr>,

    /// Optional override for admin HTTP listen address (or "off")
    #[arg(long, env = "OXIDE_GATEWAY_ADMIN_LISTEN")]
    admin_listen: Option<String>,

    /// Number of Tokio worker threads (defaults to cgroup v1/v2 container vCPU count)
    #[arg(long, env = "OXIDE_GATEWAY_THREADS")]
    threads: Option<usize>,

    /// Enable or disable shared-nothing Thread-Per-Core mode (overrides server.thread_per_core)
    #[arg(long, env = "OXIDE_GATEWAY_THREAD_PER_CORE")]
    thread_per_core: Option<bool>,

    /// Validate configuration file and exit without starting the server
    #[arg(long, default_value_t = false)]
    check_config: bool,

    /// Run built-in PGO training workload against an ephemeral mock upstream and exit
    #[arg(long, default_value_t = false, hide = true)]
    pgo_train: bool,

    /// Log format: pretty or json
    #[arg(long, env = "OXIDE_LOG_FORMAT", default_value = "pretty")]
    log_format: String,
}

/// Detects effective container CPU quota (cgroup v2 `cpu.max` or cgroup v1 `cpu.cfs_quota_us`)
/// to prevent Tokio thread oversubscription and Linux CFS throttling in ECS / Kubernetes.
fn detect_container_cpus() -> usize {
    let host_cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);

    if let Ok(content) = std::fs::read_to_string("/sys/fs/cgroup/cpu.max") {
        let mut parts = content.split_whitespace();
        if let (Some(quota_str), Some(period_str)) = (parts.next(), parts.next()) {
            if quota_str != "max" {
                if let (Ok(quota), Ok(period)) =
                    (quota_str.parse::<u64>(), period_str.parse::<u64>())
                {
                    if quota > 0 && period > 0 {
                        let cpus = quota.div_ceil(period) as usize;
                        return cpus.clamp(1, host_cpus);
                    }
                }
            }
        }
    }

    if let (Ok(q), Ok(p)) = (
        std::fs::read_to_string("/sys/fs/cgroup/cpu/cpu.cfs_quota_us"),
        std::fs::read_to_string("/sys/fs/cgroup/cpu/cpu.cfs_period_us"),
    ) {
        if let (Ok(quota), Ok(period)) = (q.trim().parse::<i64>(), p.trim().parse::<i64>()) {
            if quota > 0 && period > 0 {
                let cpus = ((quota + period - 1) / period) as usize;
                return cpus.clamp(1, host_cpus);
            }
        }
    }

    host_cpus.max(1)
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    init_tracing(&cli.log_format);

    if cli.pgo_train {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("oxide-pgo")
            .enable_all()
            .build()?;
        return rt.block_on(oxide_gateway::pgo::run_pgo_training());
    }

    let mut cfg = GatewayConfig::from_file(&cli.config)?;
    if let Some(listen) = cli.listen {
        cfg.server.listen = listen;
    }
    if let Some(admin_listen) = cli.admin_listen {
        cfg.server.admin_listen = admin_listen;
    }
    if let Some(tpc) = cli.thread_per_core {
        cfg.server.thread_per_core = tpc;
    }

    if cli.check_config {
        println!(
            "Configuration '{}' is valid ({} upstreams, {} auth policies, {} routes).",
            cli.config.display(),
            cfg.upstreams.len(),
            cfg.auth.len(),
            cfg.routes.len()
        );
        return Ok(());
    }

    let container_cpus = detect_container_cpus();
    let worker_threads = cli.threads.unwrap_or(container_cpus).max(1);
    info!(
        container_cpus,
        worker_threads,
        thread_per_core = cfg.server.thread_per_core,
        "Configured cgroup-aware Tokio worker topology"
    );

    if cfg.server.thread_per_core {
        return server::serve_thread_per_core(cfg, Some(cli.config), worker_threads);
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .thread_name("oxide-gw")
        .enable_all()
        .build()?;

    rt.block_on(server::serve(cfg, Some(cli.config)))
}

fn init_tracing(format: &str) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,oxide_gateway=info"));

    if format.eq_ignore_ascii_case("json") {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .with_current_span(false)
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
}
