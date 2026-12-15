//! `aos-net-proxy` host daemon entry point.
//!
//! Startup sequence (fail-closed):
//! 1. Parse CLI arguments and optional JSON configuration file.
//! 2. Load TLS root certificates and initialize [`DiskFetchBlobStore`].
//! 3. Bind `admin.sock`, `fetch.sock`, and optional TCP `CONNECT` listener.
//! 4. Install the `aos-linux-seccomp` [`net_proxy_profile`](aos_linux_seccomp::net_proxy_profile)
//!    with `SECCOMP_FILTER_FLAG_TSYNC` (omitting `bind`/`listen` so no additional
//!    sockets can ever be opened after startup).
//! 5. Serve until `SIGINT` / `SIGTERM`.

#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

use std::net::SocketAddr;
use std::path::PathBuf;

use aos_net_proxy::{NetProxyDaemonConfig, NetProxyServer};
use clap::Parser;
use tokio::net::TcpListener;
use tokio::sync::watch;

#[derive(Debug, Parser)]
#[command(
    name = "aos-net-proxy",
    about = "Shared multi-tenant SO_MARK CONNECT and content-addressed fetch proxy for AOS sandboxes"
)]
struct Cli {
    /// Optional JSON configuration file path.
    #[arg(long)]
    config: Option<PathBuf>,

    /// Optional TCP address for credential-free SO_MARK HTTP CONNECT / plain HTTP proxy.
    #[arg(long)]
    listen_tcp: Option<SocketAddr>,

    /// Host-only Unix socket path serving SCM_RIGHTS content-addressed fetches.
    #[arg(long)]
    fetch_socket: Option<PathBuf>,

    /// Host-only Unix socket path receiving live sandbox policy updates.
    #[arg(long)]
    admin_socket: Option<PathBuf>,

    /// On-disk cache directory for verified content-addressed blobs and staging.
    #[arg(long)]
    cache_dir: Option<PathBuf>,

    /// Host UID allowed to connect to fetch.sock and admin.sock (repeatable).
    #[arg(long = "allowed-peer-uid")]
    allowed_peer_uids: Vec<u32>,

    /// Optional extra PEM CA bundle path loaded before seccomp activation.
    #[arg(long)]
    extra_ca_bundle: Option<PathBuf>,

    /// Optional Unix socket path for `terraned` REAPI v2 CAS backing `TerraneFetchBlobStore`.
    #[arg(long)]
    terrane_reapi_socket: Option<PathBuf>,

    /// Skip installing the post-bind seccomp-bpf filter (test harness debugging only).
    #[arg(long)]
    no_seccomp: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt().with_target(false).init();

    let cli = Cli::parse();

    let mut cfg = match &cli.config {
        Some(path) => {
            let raw = std::fs::read(path)?;
            serde_json::from_slice::<NetProxyDaemonConfig>(&raw)?
        }
        None => NetProxyDaemonConfig::default(),
    };

    if let Some(addr) = cli.listen_tcp {
        cfg.listen_tcp = Some(addr);
    }
    if let Some(sock) = cli.fetch_socket {
        cfg.fetch_socket = sock;
    }
    if let Some(sock) = cli.admin_socket {
        cfg.admin_socket = sock;
    }
    if let Some(dir) = cli.cache_dir {
        cfg.cache_dir = dir;
    }
    if !cli.allowed_peer_uids.is_empty() {
        cfg.allowed_peer_uids = cli.allowed_peer_uids;
    }
    if let Some(ca) = cli.extra_ca_bundle {
        cfg.extra_ca_bundle = Some(ca);
    }
    if let Some(reapi_sock) = cli.terrane_reapi_socket {
        cfg.terrane_reapi_socket = Some(reapi_sock);
    }

    // Build server (loads CA roots + initializes cache directories) BEFORE binding/seccomp.
    let server = NetProxyServer::from_config(&cfg)?;

    let admin_listener = NetProxyServer::bind_unix_socket(&cfg.admin_socket, 0o600)?;
    let fetch_listener = NetProxyServer::bind_unix_socket(&cfg.fetch_socket, 0o660)?;
    let tcp_listener = match cfg.listen_tcp {
        Some(addr) => Some(TcpListener::bind(addr).await?),
        None => None,
    };

    // Install seccomp-bpf AFTER all listening sockets are bound and CA bundles are loaded.
    if !cli.no_seccomp {
        let program = aos_linux_seccomp::net_proxy_profile().compile()?;
        program.install()?;
    }

    tracing::info!(
        admin_socket = %cfg.admin_socket.display(),
        fetch_socket = %cfg.fetch_socket.display(),
        listen_tcp = ?cfg.listen_tcp,
        "aos-net-proxy listening"
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = wait_shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });

    server
        .run(admin_listener, fetch_listener, tcp_listener, shutdown_rx)
        .await?;
    Ok(())
}

async fn wait_shutdown_signal() -> std::io::Result<()> {
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        res = tokio::signal::ctrl_c() => res,
        _ = sigterm.recv() => Ok(()),
    }
}
