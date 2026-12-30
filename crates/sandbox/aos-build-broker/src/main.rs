//! Command-line entrypoint for `aos-build-broker`.
//!
//! Binds a per-sandbox attenuated Unix domain socket (Nix worker wire protocol
//! v1.35 and/or REAPI v2 execution broker) or runs the built-in latency
//! benchmark suite (`--bench`).

#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

use std::ffi::CString;
use std::os::unix::fs::{PermissionsExt as _, chown};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use aos_build_broker::bench::run_benchmarks_async;
use aos_build_broker::drv::{
    DEFAULT_BUILD_CPU_PERCENT, DEFAULT_BUILD_DISK_BYTES, DEFAULT_BUILD_MEMORY_BYTES,
    DEFAULT_BUILD_TASKS, WorkerLimits,
};
use aos_build_broker::nix_wire::{
    BuildExecutor, DEFAULT_MAX_CONCURRENT_FETCHES, FileBinaryCacheSubstituter, NixWorkerState,
    RejectingBuildExecutor, SubstituterClient, parse_trusted_public_key, serve_nix_worker_socket,
};
use aos_build_broker::promote::DEFAULT_MAX_PROMOTE_BYTES;
use aos_build_broker::reapi_exec::ClosureManifest;
use aos_build_broker::sandbox_exec::{
    HostBrokerStorePublisher, NoopCatalogPublisher, SandboxDaemonBuildExecutor,
    TerraneCatalogPublisher, TerraneWalCatalogPublisher, default_broker_store_dir,
};
use aos_build_broker::scope::{BuildScope, SessionStoreEntry, UidRange};
use aos_build_broker::{
    BrokerConfig, BrokerError, BrokerMode, DEFAULT_EPHEMERAL_BASE, DEFAULT_MAX_ACTIVE_BUILDS,
    DEFAULT_MAX_ADD_TO_STORE_BYTES, validate_nix_upload_url,
};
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

    /// Optional Unix domain socket path for the local Terrane REAPI v2 sidecar
    /// (upstream CAS / ActionCache).
    #[arg(long)]
    reapi_socket: Option<PathBuf>,

    /// Listening Unix domain socket path where this broker serves REAPI v2 +
    /// ByteStream + RemoteAsset HTTP/2 gRPC (`--mode reapi|both`).
    #[arg(long)]
    reapi_listen_socket: Option<PathBuf>,

    /// Optional `aos-sandboxd` Unix socket path enabling real ephemeral child
    /// sandbox execution on derivation misses.
    #[arg(long)]
    daemon_socket: Option<PathBuf>,

    /// Approved base root tree store path or Terrane ref for ephemeral worker
    /// sandboxes.
    #[arg(long, default_value = DEFAULT_EPHEMERAL_BASE)]
    base_image: String,

    /// Host directory holding read-only broker-promoted outputs.
    #[arg(long)]
    broker_store: Option<PathBuf>,

    /// Optional parent sandbox `MS_SHARED` `/nix/store` staging directory for
    /// atomic read-only propagation of newly built store paths.
    #[arg(long)]
    parent_store_stage: Option<PathBuf>,

    /// Optional Unix socket path for `aos-net-proxy`'s `fetch.sock`.
    #[arg(long)]
    fetch_proxy_socket: Option<PathBuf>,

    /// Optional `0o600` JSON file containing the parent sandbox's live `Network`
    /// policy (updated by `aos-sandboxd` on `allow`/`deny`).
    #[arg(long)]
    network_policy: Option<PathBuf>,

    /// Optional host Terrane `FsStore` directory receiving signed `ns = "nix"`
    /// WAL segments and `TRNPACK` delta packs for promoted outputs.
    #[arg(long)]
    wal_dir: Option<PathBuf>,

    /// Terrane provenance selector tier label recorded on promoted outputs.
    #[arg(long, default_value = "dev")]
    selector_tier: String,

    /// Permit fixed-output derivations to request attenuated upstream network access.
    #[arg(long, default_value_t = false)]
    allow_fod_network: bool,

    /// Permit `private/*` sandboxes to use explicit non-Internet CIDR rules for FODs.
    #[arg(long, default_value_t = false)]
    allow_tainted_explicit_cidr: bool,

    /// Optional host UID range `<first>:<span` enforced via `SO_PEERCRED` on
    /// incoming `build.sock` and `reapi.sock` connections.
    #[arg(long, value_parser = UidRange::parse)]
    allowed_uid_range: Option<UidRange>,

    /// Permit direct guest `ActionCache/UpdateActionResult` writes under a
    /// guest-namespaced key (disabled by default; use `Execution/Execute`).
    #[arg(long, default_value_t = false)]
    allow_guest_action_cache_write: bool,

    /// Ephemeral build worker memory limit in bytes.
    #[arg(long, default_value_t = DEFAULT_BUILD_MEMORY_BYTES)]
    worker_memory_bytes: u64,

    /// Ephemeral build worker XFS disk quota in bytes.
    #[arg(long, default_value_t = DEFAULT_BUILD_DISK_BYTES)]
    worker_disk_bytes: u64,

    /// Ephemeral build worker CPU quota percentage (100 = 1 vCPU).
    #[arg(long, default_value_t = DEFAULT_BUILD_CPU_PERCENT)]
    worker_cpu_percent: u64,

    /// Ephemeral build worker maximum task/thread count.
    #[arg(long, default_value_t = DEFAULT_BUILD_TASKS)]
    worker_tasks: u64,

    /// Maximum concurrent ephemeral child builds on this broker socket.
    #[arg(long, default_value_t = DEFAULT_MAX_ACTIVE_BUILDS)]
    max_active_builds: u32,

    /// Maximum output bytes scanned/streamed per promoted derivation output.
    #[arg(long, default_value_t = DEFAULT_MAX_PROMOTE_BYTES)]
    max_promote_bytes: u64,

    /// Maximum byte size accepted by a single `AddToStore` / upload RPC.
    #[arg(long, default_value_t = DEFAULT_MAX_ADD_TO_STORE_BYTES)]
    max_add_to_store_bytes: u64,

    /// Permit on-demand substitution queries against configured `--substituter-url` caches.
    #[arg(long, default_value_t = false)]
    allow_on_demand_substitute: bool,

    /// Remote or local binary-cache substituter URL (repeatable, e.g. `file:///var/cache/nix`).
    #[arg(long = "substituter-url")]
    substituter_urls: Vec<String>,

    /// Treat upstream REAPI CAS / remote store as read-only (skip upstream CAS uploads without failing builds).
    #[arg(long, default_value_t = false)]
    read_only_upstream: bool,

    /// Optional HTTP(S) Nix binary-cache base URL receiving canonical `.nar` and `.narinfo` uploads.
    #[arg(long)]
    nix_upload_url: Option<String>,

    /// Trusted Nix binary-cache Ed25519 public key (`<name>:<base64-pub>`, repeatable).
    #[arg(long = "trusted-public-key")]
    trusted_public_keys: Vec<String>,

    /// Optional host group name or numeric GID assigned to listening Unix sockets.
    #[arg(long)]
    socket_group: Option<String>,

    /// Optional octal permission mode (e.g. `0660`) applied to listening Unix sockets.
    #[arg(long)]
    socket_mode: Option<String>,

    /// Run the built-in latency benchmark suite and exit.
    #[arg(long, default_value_t = false)]
    bench: bool,

    /// Number of iterations per benchmark when `--bench` is enabled.
    #[arg(long, default_value_t = 100)]
    iterations: usize,
}

fn resolve_group_gid(group: &str) -> Result<u32, BrokerError> {
    if let Ok(gid) = group.parse::<u32>() {
        return Ok(gid);
    }
    let c_name = CString::new(group)
        .map_err(|_| BrokerError::Config(format!("invalid group name `{group}`")))?;
    let mut buf = vec![0u8; 4096];
    let mut grp = libc::group {
        gr_name: std::ptr::null_mut(),
        gr_passwd: std::ptr::null_mut(),
        gr_gid: 0,
        gr_mem: std::ptr::null_mut(),
    };
    let mut result: *mut libc::group = std::ptr::null_mut();
    // SAFETY: `c_name` is NUL-terminated, `grp` and `buf` are valid writable buffers
    // passed to thread-safe `getgrnam_r`, and `result` is only dereferenced on success
    // when non-null.
    let rc = unsafe {
        libc::getgrnam_r(
            c_name.as_ptr(),
            &raw mut grp,
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
            &raw mut result,
        )
    };
    if rc != 0 || result.is_null() {
        return Err(BrokerError::Config(format!(
            "unknown socket group `{group}`"
        )));
    }
    Ok(grp.gr_gid)
}

fn apply_socket_acl(
    path: &Path,
    socket_group: Option<&str>,
    socket_mode: Option<&str>,
) -> Result<(), BrokerError> {
    if let Some(group) = socket_group
        && !group.is_empty()
    {
        let gid = resolve_group_gid(group)?;
        chown(path, None, Some(gid)).map_err(|err| {
            BrokerError::Config(format!(
                "chown socket {} to group `{group}` (gid {gid}): {err}",
                path.display()
            ))
        })?;
    }
    if let Some(mode_raw) = socket_mode
        && !mode_raw.is_empty()
    {
        let trimmed = mode_raw
            .trim()
            .strip_prefix("0o")
            .or_else(|| mode_raw.trim().strip_prefix("0O"))
            .unwrap_or(mode_raw.trim());
        let mode = u32::from_str_radix(trimmed, 8).map_err(|err| {
            BrokerError::Config(format!("invalid octal --socket-mode `{mode_raw}`: {err}"))
        })?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode & 0o777))?;
    }
    Ok(())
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

    let worker_limits = WorkerLimits {
        memory_bytes: cli.worker_memory_bytes,
        disk_bytes: cli.worker_disk_bytes,
        cpu_percent: cli.worker_cpu_percent,
        tasks: cli.worker_tasks,
    };
    let socket_group = cli.socket_group.clone();
    let socket_mode = cli.socket_mode.clone();

    let nix_upload_url = cli
        .nix_upload_url
        .as_deref()
        .map(validate_nix_upload_url)
        .transpose()?;
    let parsed_trusted_keys: Vec<(String, [u8; 32])> = cli
        .trusted_public_keys
        .iter()
        .map(|raw| parse_trusted_public_key(raw).map_err(BrokerError::Config))
        .collect::<Result<_, _>>()?;

    let cfg = BrokerConfig {
        socket_path: cli.socket,
        mode: cli.mode.into(),
        domain: cli.domain,
        parent_sandbox_id: cli.sandbox_id,
        base_image: cli.base_image,
        selector_tier: cli.selector_tier,
        allow_fod_network: cli.allow_fod_network,
        allow_on_demand_substitute: cli.allow_on_demand_substitute,
        max_active_builds: cli.max_active_builds,
        max_add_to_store_bytes: cli.max_add_to_store_bytes,
        closure_manifest: cli.closure_manifest,
        reapi_socket: cli.reapi_socket,
        daemon_socket: cli.daemon_socket,
        broker_store_dir: cli.broker_store,
        parent_store_stage: cli.parent_store_stage,
        fetch_proxy_socket: cli.fetch_proxy_socket,
        network_policy_path: cli.network_policy,
        wal_dir: cli.wal_dir,
        allowed_uid_range: cli.allowed_uid_range,
        allow_guest_action_cache_write: cli.allow_guest_action_cache_write,
        worker_limits,
        max_promote_bytes: cli.max_promote_bytes,
        substituter_urls: cli.substituter_urls,
        read_only_upstream: cli.read_only_upstream,
        nix_upload_url,
        trusted_public_keys: cli.trusted_public_keys,
    };

    let scope = load_scope_from_config(&cfg)?;
    let max_builds = usize::try_from(scope.max_active_builds.max(1)).unwrap_or(1);
    let shared_build_semaphore = Arc::new(tokio::sync::Semaphore::new(max_builds));
    let shared_fetch_semaphore =
        Arc::new(tokio::sync::Semaphore::new(DEFAULT_MAX_CONCURRENT_FETCHES));
    let shared_scope = Arc::new(tokio::sync::RwLock::new(scope));

    let effective_broker_store = cfg
        .broker_store_dir
        .clone()
        .unwrap_or_else(default_broker_store_dir);
    let publisher = Arc::new(HostBrokerStorePublisher::new(
        effective_broker_store.clone(),
        cfg.parent_store_stage.clone(),
    ));
    let reapi_upstream: Option<Arc<dyn aos_build_broker::reapi_grpc::ReapiUpstreamClient>> =
        cfg.reapi_socket.as_ref().map(|sock| {
            Arc::new(aos_build_broker::reapi_grpc::H2UnixReapiClient::new(
                sock.clone(),
            )) as Arc<dyn aos_build_broker::reapi_grpc::ReapiUpstreamClient>
        });
    let catalog_publisher: Arc<dyn TerraneCatalogPublisher> =
        if cfg.wal_dir.is_some() || reapi_upstream.is_some() || cfg.nix_upload_url.is_some() {
            Arc::new(
                TerraneWalCatalogPublisher::new(cfg.wal_dir.clone(), reapi_upstream.clone())
                    .with_read_only_upstream(cfg.read_only_upstream)
                    .with_nix_upload_url(cfg.nix_upload_url.clone())
                    .map_err(BrokerError::Config)?,
            )
        } else {
            Arc::new(NoopCatalogPublisher)
        };
    let transport: Option<Arc<dyn aos_build_broker::sandbox_exec::SandboxDaemonTransport>> =
        cfg.daemon_socket.as_ref().map(|sock| {
            Arc::new(aos_build_broker::sandbox_exec::UnixSandboxDaemonTransport::new(sock.clone()))
                as Arc<dyn aos_build_broker::sandbox_exec::SandboxDaemonTransport>
        });
    let executor: Arc<dyn BuildExecutor> = match &transport {
        Some(t) => Arc::new(
            SandboxDaemonBuildExecutor::with_transport(Arc::clone(t), Arc::clone(&publisher))
                .with_catalog_publisher(catalog_publisher)
                .with_worker_limits(cfg.worker_limits)
                .with_max_promote_bytes(cfg.max_promote_bytes),
        ),
        None => Arc::new(RejectingBuildExecutor),
    };
    let substituter: Option<Arc<dyn SubstituterClient>> = if !cfg.substituter_urls.is_empty() {
        Some(Arc::new(
            FileBinaryCacheSubstituter::from_urls(&cfg.substituter_urls)
                .with_trusted_public_keys(parsed_trusted_keys),
        ))
    } else {
        None
    };
    let fetch_proxy: Option<Arc<dyn aos_net_proxy::FetchProxyClient>> =
        cfg.fetch_proxy_socket.as_ref().map(|fetch_sock| {
            Arc::new(aos_net_proxy::UnixFetchProxyClient::new(fetch_sock.clone()))
                as Arc<dyn aos_net_proxy::FetchProxyClient>
        });

    let serve_nix = matches!(cfg.mode, BrokerMode::Nix | BrokerMode::Both);
    let serve_reapi = matches!(cfg.mode, BrokerMode::Reapi | BrokerMode::Both)
        && (cli.reapi_listen_socket.is_some() || cfg.mode == BrokerMode::Reapi);
    let reapi_listen_path = cli
        .reapi_listen_socket
        .unwrap_or_else(|| cfg.socket_path.clone());

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let signal_task = tokio::spawn(async move {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        match sigterm.as_mut() {
            Some(s) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = s.recv() => {}
                }
            }
            None => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
        let _ = shutdown_tx.send(true);
    });

    let mut nix_task = None;
    if serve_nix {
        if let Some(parent) = cfg.socket_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        if cfg.socket_path.exists() {
            std::fs::remove_file(&cfg.socket_path)?;
        }
        let listener = UnixListener::bind(&cfg.socket_path)?;
        apply_socket_acl(
            &cfg.socket_path,
            socket_group.as_deref(),
            socket_mode.as_deref(),
        )?;
        let mut worker_state = NixWorkerState::new_shared(
            Arc::clone(&shared_scope),
            max_builds,
            cfg.base_image.clone(),
            executor,
        )
        .with_build_semaphore(Arc::clone(&shared_build_semaphore))
        .with_fetch_semaphore(Arc::clone(&shared_fetch_semaphore))
        .with_worker_limits(cfg.worker_limits)
        .with_broker_store_dir(effective_broker_store)
        .with_parent_network(
            aos_sandbox_core::net_proxy::offline_network(),
            cfg.network_policy_path.clone(),
            cli.allow_tainted_explicit_cidr,
        )
        .with_allowed_uid_range(cfg.allowed_uid_range);
        if let Some(fp) = &fetch_proxy {
            worker_state = worker_state.with_fetch_proxy(Arc::clone(fp));
        }
        if let Some(sub) = &substituter {
            worker_state = worker_state.with_substituter(Arc::clone(sub));
        }
        if cfg.daemon_socket.is_some() || cfg.parent_store_stage.is_some() {
            worker_state = worker_state.with_publisher(publisher);
        }
        let state = Arc::new(worker_state);
        let rx = shutdown_rx.clone();
        nix_task = Some(tokio::spawn(async move {
            serve_nix_worker_socket(listener, state, rx).await
        }));
    }

    let mut reapi_task = None;
    if serve_reapi {
        if let Some(parent) = reapi_listen_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        if reapi_listen_path.exists() {
            std::fs::remove_file(&reapi_listen_path)?;
        }
        let reapi_listener = UnixListener::bind(&reapi_listen_path)?;
        apply_socket_acl(
            &reapi_listen_path,
            socket_group.as_deref(),
            socket_mode.as_deref(),
        )?;
        let upstream: Arc<dyn aos_build_broker::reapi_grpc::ReapiUpstreamClient> =
            match reapi_upstream {
                Some(client) => client,
                None => Arc::new(aos_build_broker::reapi_grpc::MemoryReapiUpstream::new()),
            };
        let runner: Arc<dyn aos_build_broker::reapi_exec::ActionRunner> = match transport {
            Some(t) => Arc::new(aos_build_broker::reapi_grpc::SandboxDaemonActionRunner::new(t)),
            None => Arc::new(RejectingActionRunner),
        };
        let mut reapi_state =
            aos_build_broker::reapi_grpc::ReapiGrpcState::with_shared_build_semaphore(
                Arc::clone(&shared_scope),
                cfg.base_image.clone(),
                runner,
                upstream,
                Arc::clone(&shared_build_semaphore),
            )
            .with_fetch_semaphore(Arc::clone(&shared_fetch_semaphore))
            .with_parent_network(
                aos_sandbox_core::net_proxy::offline_network(),
                cfg.network_policy_path.clone(),
            )
            .with_allowed_uid_range(cfg.allowed_uid_range)
            .with_allow_guest_action_cache_write(cfg.allow_guest_action_cache_write);
        if let Some(fp) = &fetch_proxy {
            reapi_state = reapi_state.with_fetch_proxy(Arc::clone(fp));
        }
        let st = Arc::new(reapi_state);
        let rx = shutdown_rx.clone();
        reapi_task = Some(tokio::spawn(async move {
            aos_build_broker::reapi_grpc::serve_reapi_grpc_socket(reapi_listener, st, rx).await
        }));
    }

    tracing::info!(
        socket = %cfg.socket_path.display(),
        reapi_listen = %reapi_listen_path.display(),
        mode = cfg.mode.as_str(),
        domain = %cfg.domain,
        parent_sandbox_id = ?cfg.parent_sandbox_id,
        "aos-build-broker listening"
    );

    if let Some(t) = nix_task {
        t.await
            .map_err(|e| BrokerError::Config(format!("nix worker task panicked: {e}")))??;
        let _ = std::fs::remove_file(&cfg.socket_path);
    }
    if let Some(t) = reapi_task {
        t.await
            .map_err(|e| BrokerError::Config(format!("reapi grpc task panicked: {e}")))??;
        let _ = std::fs::remove_file(&reapi_listen_path);
    }
    signal_task.abort();
    Ok(())
}

struct RejectingActionRunner;

impl aos_build_broker::reapi_exec::ActionRunner for RejectingActionRunner {
    fn run<'a>(
        &'a self,
        req: aos_build_broker::reapi_exec::ActionExecutionRequest,
    ) -> aos_build_broker::reapi_exec::ActionRunFuture<'a> {
        Box::pin(async move {
            Err(aos_build_broker::reapi_exec::ReapiExecError::Runner(
                format!(
                    "no --daemon-socket configured for REAPI action {}",
                    req.action.action_digest.hash()
                ),
            ))
        })
    }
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
