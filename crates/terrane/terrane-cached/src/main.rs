//! Command-line entrypoint for the `terrane-cached` host cache daemon.
//!
//! Supports two modes:
//!
//! - Root pre-start initialization (`--setup-root`): binds an ext4 project
//!   quota on `--root`, creates all 256 `chunks/` and `sealed/` fan-out
//!   buckets, and enforces `terrane-seal:terrane-cache` ownership with setgid
//!   `staging/` (`0o2700`) and `sealed/` (`0o2750`).
//! - Daemon mode: constructs a verified [`TieredUpstreamFetcher`] backed by
//!   `FsStore` (`file://...`) or `S3Store` (`s3://...`) and any configured
//!   local [`FsBlobTier`] caches, connects to `terrane-seal` with startup
//!   backoff, runs coordinated startup recovery, binds the reader Unix-domain
//!   socket (`0o660`), installs the default-deny `terrane_cached_profile`
//!   seccomp allowlist, and serves local reader IPC asynchronously until
//!   `SIGTERM` / `SIGINT`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

use std::fs;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use aos_linux_seccomp::terrane_cached_profile;
use async_trait::async_trait;
use bytes::Bytes;
use clap::Parser;
use rustix::fs::{CWD, Mode, OFlags, openat};
use terrane_cached::{
    BoottimeClock, CacheDaemonError, CacheDirOwnership, DomainCacheSetupConfig, HostCacheConfig,
    HostCacheDaemon, HostClock, SealerClient, TieredUpstreamFetcher, UpstreamFetcher,
    serve_listener_for_uids, setup_domain_cache_root,
};
use terrane_core::base::{Digest, Kind};
use terrane_format::domain::Domain;
use terrane_host_model::system::DEFAULT_BLOCK_SIZE;
use terrane_store::{FsStore, OpenMode, OsNonceSource, S3Config, S3Store, TypedStore};
use terrane_tiers::{BlobTier, FsBlobTier, PackHomeStore, TieredReader};
use tokio::net::UnixListener;

const READER_SOCKET_MODE: u32 = 0o660;

#[derive(Debug, Parser)]
#[command(
    name = "terrane-cached",
    about = "Terrane host content cache daemon for verified chunks, leases, and sealed files"
)]
struct Cli {
    /// Domain host-cache root directory.
    #[arg(long)]
    root: PathBuf,

    /// Run privileged pre-start project-quota binding and directory layout setup, then exit.
    #[arg(long, default_value_t = false)]
    setup_root: bool,

    /// Nonzero ext4 project ID for --setup-root.
    #[arg(long)]
    project_id: Option<u32>,

    /// Hard inode limit (dqb_ihardlimit) for --setup-root.
    #[arg(long, default_value_t = 1_000_000)]
    max_inodes: u64,

    /// Optional UID of terrane-seal applied to staging/, sealed/, and pending/ during --setup-root.
    #[arg(long)]
    seal_uid: Option<u32>,

    /// Optional UID of terrane-cached applied to chunks/, quarantine/, and state/ during --setup-root.
    #[arg(long)]
    cache_uid: Option<u32>,

    /// Optional GID of terrane-cache applied to setgid staging/ (0o2700) and sealed/ (0o2750) during --setup-root.
    #[arg(long)]
    cache_gid: Option<u32>,

    /// Path to the terrane-seal Unix-domain socket (required in daemon mode).
    #[arg(long)]
    sealer_socket: Option<PathBuf>,

    /// Optional expected UID of terrane-seal verified via SO_PEERCRED.
    #[arg(long)]
    sealer_uid: Option<u32>,

    /// Maximum seconds to retry connecting to terrane-seal during startup.
    #[arg(long, default_value_t = 15)]
    sealer_connect_timeout_secs: u64,

    /// Path to bind the reader-facing Unix-domain socket (required in daemon mode).
    #[arg(long)]
    socket: Option<PathBuf>,

    /// Optional allowed UIDs of local readers verified via SO_PEERCRED (repeatable).
    #[arg(long = "reader-uid")]
    reader_uids: Vec<u32>,

    /// Cache quota byte limit (must match project quota cacheLimit).
    #[arg(long)]
    limit_bytes: u64,

    /// Post-release lease grace period in seconds.
    #[arg(long, default_value_t = 30)]
    grace_secs: u64,

    /// Upstream object store URL (`file:///path/to/store` or `s3://bucket[/prefix]`).
    #[arg(long)]
    store: Option<String>,

    /// Disclosure domain (`public` or `private/<name>`).
    #[arg(long, default_value = "public")]
    domain: String,

    /// Optional local read-only cache tier directories consulted before --store (repeatable).
    #[arg(long = "tier")]
    tiers: Vec<PathBuf>,

    /// S3 region when --store uses `s3://`.
    #[arg(long, default_value = "us-east-1")]
    s3_region: String,

    /// Optional custom S3 endpoint URL (e.g. MinIO or Cloudflare R2).
    #[arg(long)]
    s3_endpoint: Option<String>,

    /// Force path-style S3 addressing.
    #[arg(long, default_value_t = false)]
    s3_path_style: bool,

    /// Request full content-measuring audit on startup recovery.
    #[arg(long, default_value_t = false)]
    verify_full: bool,
}

/// Offline upstream fetcher used only when no `--store` is configured.
struct OfflineUpstream;

#[async_trait]
impl UpstreamFetcher for OfflineUpstream {
    async fn fetch_blob(
        &self,
        _kind: Kind,
        _id: &Digest,
    ) -> Result<Option<Bytes>, CacheDaemonError> {
        Ok(None)
    }
}

fn parse_domain(raw: &str) -> Result<Domain, String> {
    let domain = if raw == "public" {
        Domain::Public
    } else if let Some(rest) = raw.strip_prefix("private/") {
        Domain::Private(rest.as_bytes().to_vec())
    } else {
        return Err(format!(
            "invalid --domain `{raw}` (expected `public` or `private/<name>`)"
        ));
    };
    if !domain.is_valid() {
        return Err(format!("invalid --domain `{raw}`"));
    }
    Ok(domain)
}

fn parse_s3_url(url: &str) -> Result<(String, String), String> {
    let rest = url
        .strip_prefix("s3://")
        .ok_or_else(|| format!("expected s3:// URL, got `{url}`"))?;
    let (bucket, prefix) = match rest.split_once('/') {
        Some((b, p)) => (b, p.trim_start_matches('/')),
        None => (rest, ""),
    };
    if bucket.is_empty() {
        return Err(format!("empty S3 bucket in `{url}`"));
    }
    Ok((bucket.to_owned(), prefix.to_owned()))
}

async fn build_upstream(cli: &Cli) -> Result<Arc<dyn UpstreamFetcher>, String> {
    let domain = parse_domain(&cli.domain)?;
    let mut cache_tiers: Vec<Arc<dyn BlobTier>> = Vec::with_capacity(cli.tiers.len());
    for tier_dir in &cli.tiers {
        let tier = FsBlobTier::open(tier_dir, true, false)
            .map_err(|err| format!("open local tier {}: {err}", tier_dir.display()))?;
        cache_tiers.push(Arc::new(tier));
    }

    let Some(store_url) = cli.store.as_deref() else {
        tracing::warn!("no --store configured; running terrane-cached with offline upstream");
        return Ok(Arc::new(OfflineUpstream));
    };

    if let Some(fs_path) = store_url.strip_prefix("file://") {
        let fs_store = FsStore::open(Path::new(fs_path))
            .map_err(|err| format!("open FsStore at `{fs_path}`: {err}"))?;
        let typed = Arc::new(TypedStore::from_parts(fs_store, OpenMode::ReadOnly));
        let home = Arc::new(PackHomeStore::new(
            typed,
            domain,
            Arc::new(OsNonceSource::new()),
        ));
        let reader = TieredReader::new(cache_tiers, home);
        return Ok(Arc::new(TieredUpstreamFetcher::new(reader)));
    }

    if store_url.starts_with("s3://") {
        let (bucket, prefix) = parse_s3_url(store_url)?;
        let s3_store = S3Store::from_config(S3Config {
            bucket,
            prefix,
            region: cli.s3_region.clone(),
            endpoint_url: cli.s3_endpoint.clone(),
            force_path_style: cli.s3_path_style,
            credentials: None,
        })
        .await;
        let typed = Arc::new(TypedStore::from_parts(s3_store, OpenMode::ReadOnly));
        let home = Arc::new(PackHomeStore::new(
            typed,
            domain,
            Arc::new(OsNonceSource::new()),
        ));
        let reader = TieredReader::new(cache_tiers, home);
        return Ok(Arc::new(TieredUpstreamFetcher::new(reader)));
    }

    Err(format!(
        "unsupported --store URL `{store_url}` (expected `file:///path` or `s3://bucket[/prefix]`)"
    ))
}

fn remove_stale_socket_if_socket(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(format!(
                    "refusing to remove non-socket path {}",
                    path.display()
                ));
            }
            fs::remove_file(path)
                .map_err(|err| format!("remove stale socket {}: {err}", path.display()))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("lstat socket path {}: {err}", path.display())),
    }
}

fn run_setup_root(cli: &Cli) -> Result<(), String> {
    let project_id = cli
        .project_id
        .ok_or_else(|| "--project-id is required when --setup-root is set".to_owned())?;
    let ownership = match (cli.seal_uid, cli.cache_uid, cli.cache_gid) {
        (Some(seal_uid), Some(cache_uid), Some(cache_gid)) => Some(CacheDirOwnership {
            seal_uid,
            cache_uid,
            cache_gid,
        }),
        (None, None, None) => None,
        _ => {
            return Err(
                "--seal-uid, --cache-uid, and --cache-gid must either all be specified or all omitted"
                    .to_owned(),
            );
        }
    };

    fs::create_dir_all(&cli.root)
        .map_err(|err| format!("create root {}: {err}", cli.root.display()))?;
    let fs_fd: OwnedFd = openat(
        CWD,
        &cli.root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| {
        format!(
            "open root {} for project quota: {errno}",
            cli.root.display()
        )
    })?;

    let cfg = DomainCacheSetupConfig {
        root: cli.root.clone(),
        project_id,
        size_bytes: cli.limit_bytes,
        max_inodes: cli.max_inodes,
        block_size: DEFAULT_BLOCK_SIZE,
        ownership,
    };
    let _binding = setup_domain_cache_root(fs_fd, &cfg)
        .map_err(|err| format!("setup_domain_cache_root failed: {err}"))?;
    tracing::info!(
        root = %cli.root.display(),
        project_id,
        aligned_limit = cfg.aligned_cache_limit(),
        "terrane-cached root setup complete"
    );
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            let _ = sigterm.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

async fn execute(cli: Cli) -> Result<(), String> {
    if cli.setup_root {
        return run_setup_root(&cli);
    }

    let sealer_socket = cli
        .sealer_socket
        .as_ref()
        .ok_or_else(|| "--sealer-socket is required in daemon mode".to_owned())?;
    let reader_socket = cli
        .socket
        .as_ref()
        .ok_or_else(|| "--socket is required in daemon mode".to_owned())?;

    let upstream = build_upstream(&cli).await?;
    let sealer = SealerClient::connect_with_retry(
        sealer_socket,
        cli.sealer_uid,
        Duration::from_secs(cli.sealer_connect_timeout_secs),
    )
    .await
    .map_err(|err| format!("connect to terrane-seal: {err}"))?;

    let config = HostCacheConfig::new(cli.root, cli.limit_bytes, cli.grace_secs);
    let daemon = Arc::new(
        HostCacheDaemon::open(
            config,
            sealer,
            upstream,
            Arc::new(BoottimeClock::new()) as Arc<dyn HostClock>,
        )
        .map_err(|err| format!("open host cache daemon: {err}"))?,
    );

    daemon
        .startup_recover(cli.verify_full)
        .await
        .map_err(|err| format!("startup recovery failed: {err}"))?;

    remove_stale_socket_if_socket(reader_socket)?;
    let listener = UnixListener::bind(reader_socket)
        .map_err(|err| format!("bind reader socket {}: {err}", reader_socket.display()))?;
    fs::set_permissions(
        reader_socket,
        fs::Permissions::from_mode(READER_SOCKET_MODE),
    )
    .map_err(|err| {
        format!(
            "chmod reader socket {} to 0o660: {err}",
            reader_socket.display()
        )
    })?;

    // Install default-deny seccomp allowlist (TSYNC across all Tokio worker
    // threads) BEFORE accepting any reader IPC.
    let filter = terrane_cached_profile()
        .compile()
        .map_err(|err| format!("compile terrane-cached seccomp profile: {err}"))?;
    filter
        .install()
        .map_err(|err| format!("install terrane-cached seccomp profile: {err}"))?;

    tracing::info!(
        socket = %reader_socket.display(),
        "terrane-cached listening"
    );

    let res = tokio::select! {
        r = serve_listener_for_uids(listener, cli.reader_uids, daemon) => {
            r.map_err(|err| format!("reader accept loop failed: {err}"))
        }
        () = shutdown_signal() => {
            tracing::info!("terrane-cached received shutdown signal");
            Ok(())
        }
    };

    if let Err(err) = remove_stale_socket_if_socket(reader_socket) {
        tracing::warn!(
            socket = %reader_socket.display(),
            error = %err,
            "failed to remove reader socket on shutdown"
        );
    }
    res
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match execute(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("terrane-cached: {msg}");
            ExitCode::FAILURE
        }
    }
}
