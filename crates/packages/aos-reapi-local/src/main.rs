//! Command-line entry point for the local REAPI v2 Unix-socket daemon.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;

use aos_reapi_local::{ServerConfig, serve_until};

#[derive(Debug, Parser)]
#[command(name = "aos-reapi-local", about = "Local REAPI v2 Unix-domain-socket cache and execution daemon")]
struct Cli {
    /// Unix domain socket path to listen on.
    #[arg(long, env = "AOS_REAPI_SOCKET")]
    socket: PathBuf,

    /// Directory root for CAS blobs and ActionCache entries.
    #[arg(long, env = "AOS_REAPI_CACHE_DIR")]
    cache_dir: PathBuf,

    /// Enable isolated local execution (`Execution/Execute`).
    #[arg(long)]
    enable_execution: bool,

    /// Maximum concurrent local execution actions (defaults to available CPUs).
    #[arg(long)]
    jobs: Option<usize>,

    /// Optional soft cache size cap in GiB.
    #[arg(long)]
    max_size_gib: Option<u64>,

    /// Octal permissions applied to the bound Unix socket (default: 0666).
    #[arg(long, default_value = "0666")]
    socket_mode: String,
}

fn parse_octal_mode(raw: &str) -> Result<u32, String> {
    let trimmed = raw.strip_prefix("0o").unwrap_or(raw);
    u32::from_str_radix(trimmed, 8).map_err(|_| format!("invalid octal socket mode: {raw:?}"))
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let socket_mode = match parse_octal_mode(&cli.socket_mode) {
        Ok(mode) => mode,
        Err(err) => {
            eprintln!("aos-reapi-local: {err}");
            return ExitCode::FAILURE;
        }
    };
    let max_size_bytes = cli
        .max_size_gib
        .map(|gib| gib.saturating_mul(1024 * 1024 * 1024));

    let default_jobs = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);
    let jobs = match cli.jobs {
        Some(0) | None => default_jobs,
        Some(count) => count,
    };

    let config = ServerConfig {
        socket_path: cli.socket,
        cache_dir: cli.cache_dir,
        enable_execution: cli.enable_execution,
        jobs,
        max_size_bytes,
        socket_mode,
    };

    let shutdown = async {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut stream) = sigterm {
                    stream.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    };

    match serve_until(config, shutdown).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("aos-reapi-local: {err}");
            ExitCode::FAILURE
        }
    }
}
