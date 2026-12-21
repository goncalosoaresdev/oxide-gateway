use anyhow::Result;
use clap::Parser;
use oxide_gateway::config::GatewayConfig;
use oxide_gateway::server;
use std::net::SocketAddr;
use std::path::PathBuf;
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

    /// Number of Tokio worker threads (defaults to available container CPUs)
    #[arg(long, env = "OXIDE_GATEWAY_THREADS")]
    threads: Option<usize>,

    /// Validate configuration file and exit without starting the server
    #[arg(long, default_value_t = false)]
    check_config: bool,

    /// Log format: pretty or json
    #[arg(long, env = "OXIDE_LOG_FORMAT", default_value = "pretty")]
    log_format: String,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    init_tracing(&cli.log_format);

    let mut cfg = GatewayConfig::from_file(&cli.config)?;
    if let Some(listen) = cli.listen {
        cfg.server.listen = listen;
    }
    if let Some(admin_listen) = cli.admin_listen {
        cfg.server.admin_listen = admin_listen;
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

    let mut rt_builder = tokio::runtime::Builder::new_multi_thread();
    rt_builder.thread_name("oxide-gw").enable_all();
    if let Some(threads) = cli.threads {
        rt_builder.worker_threads(threads.max(1));
    }
    let rt = rt_builder.build()?;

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
