//! Command-line entrypoint for `aos-build-broker`.
//!
//! Binds a per-sandbox attenuated Unix domain socket (Nix worker wire protocol
//! v1.35 and/or REAPI v2 execution broker) or runs the built-in latency
//! benchmark suite (`--bench`).

#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use aos_build_broker::bench::run_benchmarks_async;
use aos_build_broker::nix_wire::{NixWorkerState, RejectingBuildExecutor, serve_nix_worker_socket};
use aos_build_broker::reapi_exec::ClosureManifest;
use aos_build_broker::scope::{BuildScope, SessionStoreEntry};
use aos_build_broker::{BrokerConfig, BrokerError, BrokerMode, DEFAULT_EPHEMERAL_BASE};
use clap::{Parser, ValueEnum};
use tokio::net::UnixListener;
use tokio::sync::watch;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliMode {
    Nix,
    Reapi,
    Both,
}

impl From<CliMode> for BrokerMode {
    fn from(mode: CliMode) -> Self {
        match mode {
            CliMode::Nix => Self::Nix,
            CliMode::Reapi => Self::Reapi,
            CliMode::Both => Self::Both,
        }
    }
}

#[derive(Debug, Parser)]
#[command(name = "aos-build-broker", version)]
struct Cli {
    /// Listening Unix domain socket path.
    #[arg(long, default_value = "/run/aos-build-broker/broker.sock")]
    socket: PathBuf,

    /// Protocol mode to serve (nix, reapi, or both).
    #[arg(long, value_enum, default_value_t = CliMode::Both)]
    mode: CliMode,

    /// Immutable Terrane disclosure domain bound to this broker socket.
    #[arg(long, default_value = "public")]
    domain: String,

    /// Optional parent sandbox numeric identifier.
    #[arg(long)]
    sandbox_id: Option<u64>,

    /// Optional JSON closure manifest seeding the initial store scope.
    #[arg(long)]
    closure_manifest: Option<PathBuf>,

    /// Optional Unix domain socket path for the local Terrane REAPI v2 sidecar.
    #[arg(long)]
    reapi_socket: Option<PathBuf>,

    /// Run the built-in latency benchmark suite and exit.
    #[arg(long, default_value_t = false)]
    bench: bool,

    /// Number of iterations per benchmark when `--bench` is enabled.
    #[arg(long, default_value_t = 100)]
    iterations: usize,
}

fn load_scope_from_config(cfg: &BrokerConfig) -> Result<BuildScope, BrokerError> {
    let mut scope = BuildScope::new(
        cfg.parent_sandbox_id,
        cfg.domain.clone(),
        cfg.selector_tier.clone(),
    )?;
    scope.allow_fod_network = cfg.allow_fod_network;
    scope.allow_on_demand_substitute = cfg.allow_on_demand_substitute;
    scope.max_active_builds = cfg.max_active_builds;
    scope.max_add_to_store_bytes = cfg.max_add_to_store_bytes;

    if let Some(manifest_path) = &cfg.closure_manifest {
        let raw = std::fs::read(manifest_path)?;
        let manifest: ClosureManifest = serde_json::from_slice(&raw).map_err(|err| {
            BrokerError::Config(format!(
                "parse closure manifest {}: {err}",
                manifest_path.display()
            ))
        })?;
        for entry in manifest.entries {
            let nar_hash =
                aos_build_broker::promote::parse_expected_digest("sha256", &entry.nar_hash)?;
            scope.insert_closure_entry(SessionStoreEntry {
                store_path: entry.path,
                nar_hash_sha256: nar_hash,
                nar_size: 0,
                references: Vec::new(),
                deriver: None,
                domain: cfg.domain.clone(),
                content_digest: [0u8; 32],
                ca: None,
            })?;
        }
    }

    Ok(scope)
}

async fn run(cli: Cli) -> Result<(), BrokerError> {
    if cli.bench {
        let report = run_benchmarks_async(cli.iterations).await?;
        let json = serde_json::to_string_pretty(&report)
            .map_err(|err| BrokerError::Config(err.to_string()))?;
        println!("{json}");
        return Ok(());
    }

    let cfg = BrokerConfig {
        socket_path: cli.socket,
        mode: cli.mode.into(),
        domain: cli.domain,
        parent_sandbox_id: cli.sandbox_id,
        base_image: DEFAULT_EPHEMERAL_BASE.to_string(),
        closure_manifest: cli.closure_manifest,
        reapi_socket: cli.reapi_socket,
        ..BrokerConfig::default()
    };

    let scope = load_scope_from_config(&cfg)?;

    if let Some(parent) = cfg.socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    if cfg.socket_path.exists() {
        std::fs::remove_file(&cfg.socket_path)?;
    }

    let listener = UnixListener::bind(&cfg.socket_path)?;
    let state = Arc::new(NixWorkerState::new(
        scope,
        cfg.base_image.clone(),
        Arc::new(RejectingBuildExecutor),
    ));

    tracing::info!(
        socket = %cfg.socket_path.display(),
        mode = cfg.mode.as_str(),
        domain = %cfg.domain,
        parent_sandbox_id = ?cfg.parent_sandbox_id,
        "aos-build-broker listening"
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let signal_task = tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = shutdown_tx.send(true);
    });

    let result = serve_nix_worker_socket(listener, state, shutdown_rx).await;
    signal_task.abort();
    let _ = std::fs::remove_file(&cfg.socket_path);
    result?;
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let _ = tracing_subscriber::fmt().try_init();
    let cli = Cli::parse();

    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("aos-build-broker: {err}");
            ExitCode::FAILURE
        }
    }
}
