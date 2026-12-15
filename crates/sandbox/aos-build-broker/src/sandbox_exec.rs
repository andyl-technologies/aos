//! Host-side ephemeral sandbox execution and broker store publication.
//!
//! Connects to `aos-sandboxd` over `/run/aos-sandbox/daemon.sock` to realize
//! Nix derivations inside flat ephemeral direct-PID-1 child sandboxes
//! ([`InitMode::Ephemeral`](aos_sandbox_core::spec::InitMode::Ephemeral)),
//! scans worker outputs strictly under `openat2(RESOLVE_BENEATH |
//! RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` via [`crate::promote`], and
//! publishes verified outputs read-only into `/var/lib/aos-sandbox/.broker-store`
//! and the parent sandbox's `MS_SHARED` read-only `/nix/store` staging mount
//! without mutating host `/nix/store` or running any `nix-daemon`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CString, OsStr};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::future::Future;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, chown};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use aos_sandbox_core::init_proto::{DEFAULT_LIMIT, Reply, exit_status};
use aos_sandbox_core::layout::{Item, STATE_ROOT, sandbox_dir};
use aos_sandbox_core::spec::valid_store_path;
use aos_sandbox_core::wire::MAX_FRAME;
use bytes::Bytes;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use terrane_nar::Lit;

use crate::drv::{extract_store_path_root, valid_output_name};
use crate::nix_wire::{
    BuildExecuteFuture, BuildExecutionOutcome, BuildExecutionRequest, BuildExecutor, BuildStatus,
    NixWireError, StorePublisher,
};
use crate::promote::{
    DEFAULT_MAX_PROMOTE_BYTES, PromoteError, PromoteRequest, PromotedOutput,
    promote_output_under_anchor, scan_output_tree_under_anchor, serialize_canonical_nar,
};
use crate::reapi_grpc::upstream::{ReapiUpstreamClient, sha256_proto_digest};
use crate::scope::{SessionStoreEntry, domain_store_slug};

static WORKER_SEQ: AtomicU64 = AtomicU64::new(1);
static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Maximum bytes retained per worker stdout/stderr pipe (`8 MiB`) to prevent
/// swapless-host OOM when a malicious builder emits unbounded log output.
pub const MAX_WORKER_LOG_BYTES: u64 = 8 * 1024 * 1024;

/// Publishes verified broker-built outputs and uploaded text/NAR store items
/// into the host's isolated broker store directory (`.broker-store/`) and
/// propagates them read-only into a parent sandbox's `MS_SHARED` `/nix/store`
/// staging directory.
#[derive(Debug, Clone)]
pub struct HostBrokerStorePublisher {
    /// Host directory holding read-only broker-promoted store entries
    /// (typically `/var/lib/aos-sandbox/.broker-store`).
    pub broker_store_dir: PathBuf,
    /// Optional parent sandbox `MS_SHARED` `/nix/store` staging mount
    /// (`/run/aos-sandbox/<parent_id>/store`).
    pub parent_store_stage: Option<PathBuf>,
}

impl HostBrokerStorePublisher {
    /// Creates a new publisher backed by `broker_store_dir` and optional
    /// `parent_store_stage`.
    #[must_use]
    pub fn new(broker_store_dir: PathBuf, parent_store_stage: Option<PathBuf>) -> Self {
        Self {
            broker_store_dir,
            parent_store_stage,
        }
    }

    fn prepare_domain_dir(&self, domain: &str) -> Result<PathBuf, String> {
        let slug = domain_store_slug(domain).map_err(|e| e.to_string())?;
        fs::create_dir_all(&self.broker_store_dir)
            .map_err(|e| format!("mkdir {}: {e}", self.broker_store_dir.display()))?;
        let _ = fs::set_permissions(&self.broker_store_dir, fs::Permissions::from_mode(0o700));
        let domain_dir = self.broker_store_dir.join(slug);
        fs::create_dir_all(&domain_dir)
            .map_err(|e| format!("mkdir {}: {e}", domain_dir.display()))?;
        let _ = fs::set_permissions(&domain_dir, fs::Permissions::from_mode(0o700));
        Ok(domain_dir)
    }

    /// Writes raw file bytes (such as a `.drv` or source file uploaded via
    /// `AddTextToStore`) into `.broker-store/<domain-slug>/<name>` read-only
    /// and propagates it into the parent sandbox's `/nix/store` stage.
    ///
    /// If `<name>` already exists in the domain store, its canonical NAR digest
    /// is verified against `bytes`; any mismatch fails closed. Existing
    /// `.<name>.refs` sidecars are never overwritten.
    ///
    /// # Errors
    /// Returns an error string if the store path or domain is invalid, an
    /// existing entry has conflicting content, or filesystem publication fails.
    pub fn publish_file_bytes(
        &self,
        domain: &str,
        store_path: &str,
        bytes: &[u8],
        refs: &[String],
    ) -> Result<(), String> {
        let tree = Lit::File {
            executable: false,
            contents: bytes.to_vec(),
        };
        let nar = serialize_canonical_nar(&tree).map_err(|e| e.to_string())?;
        let expected_nar_sha256: [u8; 32] = Sha256::digest(&nar).into();
        self.publish_verified_output(domain, store_path, &tree, expected_nar_sha256, refs)
    }

    /// Materializes a verified in-memory [`Lit`] output tree directly into
    /// `.broker-store/<domain-slug>/<name>` with read-only permissions
    /// (`0o444`/`0o555`) using unique atomic staging paths and propagates it
    /// into the parent sandbox's `/nix/store` stage.
    ///
    /// Never re-reads guest-writable `/work` from disk, fails closed if an
    /// existing entry at `<name>` has a disagreeing canonical NAR SHA-256, and
    /// never overwrites an existing `.<name>.refs` sidecar.
    ///
    /// # Errors
    /// Returns an error string if validation, materialization, hash
    /// verification, or bind-mounting fails.
    pub fn publish_verified_output(
        &self,
        domain: &str,
        store_path: &str,
        tree: &Lit,
        expected_nar_sha256: [u8; 32],
        refs: &[String],
    ) -> Result<(), String> {
        if !valid_store_path(store_path) {
            return Err(format!("invalid store path `{store_path}`"));
        }
        let name = store_basename(store_path)?;
        let domain_dir = self.prepare_domain_dir(domain)?;
        let final_path = domain_dir.join(name);

        if fs::symlink_metadata(&final_path).is_ok() {
            verify_existing_entry_nar_hash(&domain_dir, name, store_path, expected_nar_sha256)?;
        } else {
            let tmp_path = unique_temp_path(&domain_dir, &format!("stage-{name}"));
            if let Err(err) = materialize_lit_readonly(tree, &tmp_path) {
                let _ = remove_path_any(&tmp_path);
                return Err(err);
            }
            if let Err(err) = fs::rename(&tmp_path, &final_path) {
                let _ = remove_path_any(&tmp_path);
                if fs::symlink_metadata(&final_path).is_ok() {
                    verify_existing_entry_nar_hash(
                        &domain_dir,
                        name,
                        store_path,
                        expected_nar_sha256,
                    )?;
                } else {
                    return Err(format!("rename {}: {err}", final_path.display()));
                }
            }
        }

        self.write_refs_sidecar_if_absent(&domain_dir, name, refs)?;
        self.propagate_to_parent_stage(name, &final_path)?;
        Ok(())
    }

    fn write_refs_sidecar_if_absent(
        &self,
        domain_dir: &Path,
        name: &str,
        refs: &[String],
    ) -> Result<(), String> {
        let sidecar = domain_dir.join(format!(".{name}.refs"));
        if fs::symlink_metadata(&sidecar).is_ok() {
            return Ok(());
        }
        let mut unique: Vec<&str> = refs.iter().map(String::as_str).collect();
        unique.sort_unstable();
        unique.dedup();
        let mut body = String::new();
        for r in unique {
            body.push_str(r);
            body.push('\n');
        }
        let (tmp_path, mut tmp_file) = create_unique_temp_file(domain_dir, "refs", 0o644)
            .map_err(|e| format!("create temp refs sidecar in {}: {e}", domain_dir.display()))?;
        let write_res = tmp_file.write_all(body.as_bytes());
        drop(tmp_file);
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("write {}: {err}", tmp_path.display()));
        }
        // Atomic create-only link: never overwrites an existing `.refs` sidecar.
        let link_res = fs::hard_link(&tmp_path, &sidecar);
        let _ = fs::remove_file(&tmp_path);
        match link_res {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            Err(err) => Err(format!("link {}: {err}", sidecar.display())),
        }
    }

    fn propagate_to_parent_stage(&self, name: &str, src: &Path) -> Result<(), String> {
        let Some(stage) = &self.parent_store_stage else {
            return Ok(());
        };
        if !stage.is_dir() {
            return Ok(());
        }
        let dst = stage.join(name);
        if fs::symlink_metadata(&dst).is_ok() {
            return Ok(());
        }
        let meta = fs::symlink_metadata(src)
            .map_err(|e| format!("stat broker store entry {}: {e}", src.display()))?;
        if meta.is_dir() {
            fs::create_dir_all(&dst)
                .map_err(|e| format!("mkdir stage mountpoint {}: {e}", dst.display()))?;
        } else if !dst.exists() {
            File::create(&dst)
                .map_err(|e| format!("create stage mountpoint {}: {e}", dst.display()))?;
        }
        bind_mount_readonly(src, &dst)?;
        Ok(())
    }
}

impl StorePublisher for HostBrokerStorePublisher {
    fn publish_file(
        &self,
        domain: &str,
        store_path: &str,
        bytes: &[u8],
        refs: &[String],
    ) -> Result<(), String> {
        self.publish_file_bytes(domain, store_path, bytes, refs)
    }
}

/// Captured execution result from an ephemeral build worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerExecOutput {
    /// Process exit code (`0` = success).
    pub exit_code: u8,
    /// Captured standard output bytes.
    pub stdout: Vec<u8>,
    /// Captured standard error bytes.
    pub stderr: Vec<u8>,
}

/// Pluggable transport between `aos-build-broker` and `aos-sandboxd`.
///
/// Enables deterministic in-memory mocking of ephemeral child sandbox
/// create/start/exec/stop/remove workflows without requiring root or real
/// systemd-nspawn units in unit tests.
pub trait SandboxDaemonTransport: Send + Sync {
    /// Sends one JSON control RPC (`create`, `start`, `stop`, `remove`, etc.).
    ///
    /// # Errors
    /// Returns an error string if transport or framing fails.
    fn rpc(&self, request: &Value) -> Result<Value, String>;

    /// Executes `argv` inside running ephemeral worker `child_id` with `env_pairs`.
    ///
    /// # Errors
    /// Returns an error string if execution handoff fails.
    fn exec_worker(
        &self,
        child_id: u64,
        argv: &[String],
        env_pairs: &BTreeMap<String, String>,
    ) -> Result<WorkerExecOutput, String>;

    /// Returns the host-side `/work` directory path for `child_id`.
    fn work_dir(&self, child_id: u64) -> PathBuf {
        PathBuf::from(Item::Work.path(child_id))
    }

    /// Returns the root-owned host sandbox anchor directory
    /// (`/var/lib/aos-sandbox/sandboxes/<child_id>`) containing `work/`.
    fn sandbox_anchor_dir(&self, child_id: u64) -> PathBuf {
        self.work_dir(child_id)
            .parent()
            .map_or_else(|| PathBuf::from(sandbox_dir(child_id)), Path::to_path_buf)
    }
}

/// Production [`SandboxDaemonTransport`] talking to `aos-sandboxd` over its
/// Unix domain control socket (`/run/aos-sandbox/daemon.sock`).
#[derive(Debug, Clone)]
pub struct UnixSandboxDaemonTransport {
    /// Path to `aos-sandboxd`'s Unix control socket.
    pub daemon_socket: PathBuf,
}

impl UnixSandboxDaemonTransport {
    /// Creates a new Unix socket transport targeting `daemon_socket`.
    #[must_use]
    pub fn new(daemon_socket: PathBuf) -> Self {
        Self { daemon_socket }
    }
}

impl SandboxDaemonTransport for UnixSandboxDaemonTransport {
    fn rpc(&self, request: &Value) -> Result<Value, String> {
        daemon_rpc(&self.daemon_socket, request)
    }

    fn exec_worker(
        &self,
        child_id: u64,
        argv: &[String],
        env_pairs: &BTreeMap<String, String>,
    ) -> Result<WorkerExecOutput, String> {
        daemon_exec_worker(&self.daemon_socket, child_id, argv, env_pairs)
    }
}

/// Boxed `Send` future returned by [`TerraneCatalogPublisher`].
pub type CatalogPublishFuture<'a> = Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

/// Pluggable, mockable host-side Terrane provenance publisher for verified
/// [`PromotedOutput`]s emitted by [`SandboxDaemonBuildExecutor`].
///
/// Implementations persist canonical [`terrane_catalog::wal::WalEntry`] records
/// and verified NAR blobs into Terrane's domain-partitioned WAL / REAPI CAS
/// without requiring any guest credentials or host `nix-daemon`.
pub trait TerraneCatalogPublisher: Send + Sync {
    /// Publishes a host-verified [`PromotedOutput`] into its disclosure domain.
    fn publish_promoted<'a>(&'a self, promoted: &'a PromotedOutput) -> CatalogPublishFuture<'a>;
}

/// No-op [`TerraneCatalogPublisher`] used when neither a Terrane WAL directory
/// nor a `terraned` REAPI CAS upstream is configured.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopCatalogPublisher;

impl TerraneCatalogPublisher for NoopCatalogPublisher {
    fn publish_promoted<'a>(&'a self, _promoted: &'a PromotedOutput) -> CatalogPublishFuture<'a> {
        Box::pin(async { Ok(()) })
    }
}

/// Production [`TerraneCatalogPublisher`] that atomically writes canonical
/// domain-partitioned CBOR [`terrane_catalog::wal::WalEntry`] provenance
/// records and canonical NAR blobs to disk and/or uploads the verified NAR
/// payload and Nix binding index to `terraned`'s domain-partitioned REAPI v2
/// CAS + ActionCache.
#[derive(Clone)]
pub struct TerraneWalCatalogPublisher {
    /// Optional host directory receiving domain-partitioned `.wal.cbor` + `.nar` files.
    pub wal_dir: Option<PathBuf>,
    /// Optional upstream `terraned` REAPI v2 client receiving verified NAR blobs.
    pub reapi: Option<Arc<dyn ReapiUpstreamClient>>,
}

impl TerraneWalCatalogPublisher {
    /// Creates a new publisher with optional local WAL directory and optional
    /// `terraned` REAPI v2 upstream.
    #[must_use]
    pub fn new(wal_dir: Option<PathBuf>, reapi: Option<Arc<dyn ReapiUpstreamClient>>) -> Self {
        Self { wal_dir, reapi }
    }

    fn domain_slug(domain: &str) -> String {
        if domain == "public" {
            "public".to_string()
        } else {
            domain.replace(['/', ':'], "-")
        }
    }
}

impl TerraneCatalogPublisher for TerraneWalCatalogPublisher {
    fn publish_promoted<'a>(&'a self, promoted: &'a PromotedOutput) -> CatalogPublishFuture<'a> {
        Box::pin(async move {
            let wal_bytes = terrane_cbor::encode(&promoted.wal_entry.to_cbor())
                .map_err(|e| format!("encode Terrane WalEntry CBOR: {e}"))?;

            if let Some(root) = &self.wal_dir {
                let dom_dir = root.join(Self::domain_slug(&promoted.domain));
                fs::create_dir_all(&dom_dir)
                    .map_err(|e| format!("mkdir WAL dir {}: {e}", dom_dir.display()))?;
                let _ = fs::set_permissions(&dom_dir, fs::Permissions::from_mode(0o750));

                let store_hash = String::from_utf8_lossy(&promoted.nix_binding.store_path.hash);
                let variant_hex = hex::encode(promoted.nix_binding.variant.variant_id.as_bytes());

                let nar_path = dom_dir.join(format!("{store_hash}.nar"));
                if fs::symlink_metadata(&nar_path).is_err() {
                    let (tmp_nar, mut f) =
                        create_unique_temp_file(&dom_dir, &format!("{store_hash}.nar"), 0o444)
                            .map_err(|e| {
                                format!("create temp NAR in {}: {e}", dom_dir.display())
                            })?;
                    let write_res = f.write_all(&promoted.nar_bytes);
                    drop(f);
                    if let Err(err) = write_res {
                        let _ = fs::remove_file(&tmp_nar);
                        return Err(format!("write {}: {err}", tmp_nar.display()));
                    }
                    if let Err(err) = fs::rename(&tmp_nar, &nar_path) {
                        let _ = fs::remove_file(&tmp_nar);
                        if fs::symlink_metadata(&nar_path).is_err() {
                            return Err(format!("rename {}: {err}", nar_path.display()));
                        }
                    }
                }

                let wal_path =
                    dom_dir.join(format!("{store_hash}-{}.wal.cbor", &variant_hex[..16]));
                let (tmp_wal, mut f) = create_unique_temp_file(
                    &dom_dir,
                    &format!("{store_hash}-{}.wal", &variant_hex[..16]),
                    0o444,
                )
                .map_err(|e| format!("create temp WAL in {}: {e}", dom_dir.display()))?;
                let write_res = f.write_all(&wal_bytes);
                drop(f);
                if let Err(err) = write_res {
                    let _ = fs::remove_file(&tmp_wal);
                    return Err(format!("write {}: {err}", tmp_wal.display()));
                }
                if let Err(err) = fs::rename(&tmp_wal, &wal_path) {
                    let _ = fs::remove_file(&tmp_wal);
                    return Err(format!("rename {}: {err}", wal_path.display()));
                }
            }

            if let Some(reapi) = &self.reapi {
                let nar_digest = sha256_proto_digest(&promoted.nar_bytes);
                reapi
                    .put_blob(
                        &promoted.domain,
                        nar_digest.clone(),
                        Bytes::from(promoted.nar_bytes.clone()),
                    )
                    .await
                    .map_err(|e| format!("publish NAR to Terrane REAPI CAS: {e}"))?;

                let wal_digest = sha256_proto_digest(&wal_bytes);
                reapi
                    .put_blob(&promoted.domain, wal_digest.clone(), Bytes::from(wal_bytes))
                    .await
                    .map_err(|e| format!("publish WalEntry to Terrane REAPI CAS: {e}"))?;

                let key_input = format!("aos-nix-binding:v1:{}", promoted.store_path);
                let action_digest = crate::reapi_grpc::proto::ProtoDigest {
                    hash: hex::encode(Sha256::digest(key_input.as_bytes())),
                    size_bytes: i64::try_from(key_input.len()).unwrap_or(0),
                };
                let summary_json = serde_json::to_vec(&json!({
                    "storePath": promoted.store_path,
                    "domain": promoted.domain,
                    "narSha256": nar_digest.hash,
                    "narSize": promoted.nar_size,
                    "walSha256": wal_digest.hash,
                    "references": promoted.references,
                    "attestedAt": promoted.wal_entry.attested_at,
                }))
                .map_err(|e| format!("encode nix binding summary: {e}"))?;
                let raw_ar =
                    prost::Message::encode_to_vec(&terrane_surfaces::reapi_proto::ActionResult {
                        output_files: Vec::new(),
                        output_directories: Vec::new(),
                        exit_code: 0,
                        stdout_raw: summary_json,
                        stdout_digest: None,
                        stderr_raw: Vec::new(),
                        stderr_digest: None,
                    });
                let _ = reapi
                    .update_action_result_raw(&promoted.domain, action_digest, raw_ar)
                    .await
                    .map_err(|e| format!("publish nix binding ActionResult: {e}"))?;
            }

            Ok(())
        })
    }
}

/// Real [`BuildExecutor`] that realizes Nix derivations by creating, starting,
/// executing, promoting, and tearing down flat ephemeral direct-PID-1 child
/// sandboxes through `aos-sandboxd`.
#[derive(Clone)]
pub struct SandboxDaemonBuildExecutor {
    /// Pluggable transport to `aos-sandboxd`.
    pub transport: Arc<dyn SandboxDaemonTransport>,
    /// Host broker store publisher for verified outputs.
    pub publisher: Arc<HostBrokerStorePublisher>,
    /// Pluggable Terrane catalog WAL / REAPI CAS publisher.
    pub catalog_publisher: Arc<dyn TerraneCatalogPublisher>,
}

impl SandboxDaemonBuildExecutor {
    /// Creates a new executor targeting `daemon_socket` and `publisher`.
    #[must_use]
    pub fn new(daemon_socket: PathBuf, publisher: Arc<HostBrokerStorePublisher>) -> Self {
        Self::with_transport(
            Arc::new(UnixSandboxDaemonTransport::new(daemon_socket)),
            publisher,
        )
    }

    /// Creates a new executor using an explicit [`SandboxDaemonTransport`].
    #[must_use]
    pub fn with_transport(
        transport: Arc<dyn SandboxDaemonTransport>,
        publisher: Arc<HostBrokerStorePublisher>,
    ) -> Self {
        Self {
            transport,
            publisher,
            catalog_publisher: Arc::new(NoopCatalogPublisher),
        }
    }

    /// Attaches a [`TerraneCatalogPublisher`] so every promoted output is also
    /// emitted into Terrane's domain-partitioned WAL and/or REAPI CAS.
    #[must_use]
    pub fn with_catalog_publisher(
        mut self,
        catalog_publisher: Arc<dyn TerraneCatalogPublisher>,
    ) -> Self {
        self.catalog_publisher = catalog_publisher;
        self
    }

    async fn execute_inner(
        &self,
        req: BuildExecutionRequest,
    ) -> Result<BuildExecutionOutcome, NixWireError> {
        let seq = WORKER_SEQ.fetch_add(1, Ordering::Relaxed);
        let worker_name = format!("wrk-{}-{seq}", std::process::id());

        let mut spec = req.planned_spec.clone();
        spec.name = worker_name.clone();
        spec.limits.memory = spec.limits.memory.max(512 * 1024 * 1024);
        spec.limits.disk = spec.limits.disk.max(256 * 1024 * 1024);
        spec.limits.cpu = spec.limits.cpu.max(200);
        spec.limits.tasks = spec.limits.tasks.max(256);
        spec.user = 0;
        spec.group = 0;
        spec.workdir = "/work".to_string();

        // Ensure builder's own store path is rooted inside the ephemeral worker.
        let mut root_set: BTreeSet<String> = spec.roots.iter().cloned().collect();
        if let Some(builder_root) = extract_store_path_root(&req.drv.builder) {
            root_set.insert(builder_root);
        }
        // Filter out `.drv` paths from mount roots (the worker only needs runtime
        // inputs, not derivation text files).
        spec.roots = root_set
            .into_iter()
            .filter(|p| !p.ends_with(".drv") && valid_store_path(p))
            .collect();

        let create_reply = self
            .transport
            .rpc(&json!({
                "version": 1,
                "do": "create",
                "spec": spec.to_json(),
                "grants": [],
                "seed": false,
            }))
            .map_err(NixWireError::Build)?;

        if create_reply.get("result").and_then(Value::as_str) != Some("ok") {
            return Ok(BuildExecutionOutcome {
                status: BuildStatus::PermanentFailure,
                error_msg: format!("aos-sandboxd create worker failed: {create_reply}"),
                built_outputs: BTreeMap::new(),
            });
        }
        let child_id = create_reply
            .get("sandbox")
            .and_then(Value::as_u64)
            .ok_or_else(|| NixWireError::Build("missing child id from create reply".to_string()))?;

        let mut worker_stopped = false;
        let result = self
            .run_worker_and_promote(child_id, &req, &mut worker_stopped)
            .await;

        // Always stop (if not already stopped before promotion) and remove the
        // ephemeral build worker regardless of outcome.
        if !worker_stopped {
            let _ = self.transport.rpc(&json!({
                "version": 1,
                "do": "stop",
                "sandbox": child_id,
            }));
        }
        let _ = self.transport.rpc(&json!({
            "version": 1,
            "do": "remove",
            "sandbox": child_id,
        }));

        result
    }

    async fn run_worker_and_promote(
        &self,
        child_id: u64,
        req: &BuildExecutionRequest,
        worker_stopped: &mut bool,
    ) -> Result<BuildExecutionOutcome, NixWireError> {
        for out_name in req.drv.outputs.keys() {
            if !valid_output_name(out_name) {
                return Ok(BuildExecutionOutcome {
                    status: BuildStatus::InputRejected,
                    error_msg: format!("invalid derivation output name `{out_name}`"),
                    built_outputs: BTreeMap::new(),
                });
            }
        }

        let start_reply = self
            .transport
            .rpc(&json!({
                "version": 1,
                "do": "start",
                "sandbox": child_id,
            }))
            .map_err(NixWireError::Build)?;
        if start_reply.get("result").and_then(Value::as_str) != Some("ok") {
            return Ok(BuildExecutionOutcome {
                status: BuildStatus::PermanentFailure,
                error_msg: format!("aos-sandboxd start worker {child_id} failed: {start_reply}"),
                built_outputs: BTreeMap::new(),
            });
        }

        // Prepare output staging directory inside the worker's `/work` matching its
        // shifted UID/GID ownership (`--private-users-ownership=off`) so guest UID 0
        // can create `$out` inside `/work/.aos-out`.
        let host_work = self.transport.work_dir(child_id);
        let anchor_dir = self.transport.sandbox_anchor_dir(child_id);
        let work_name = host_work
            .file_name()
            .and_then(OsStr::to_str)
            .ok_or_else(|| NixWireError::Build("invalid worker work directory name".to_string()))?
            .to_string();
        let work_meta = fs::symlink_metadata(&host_work)
            .map_err(|e| NixWireError::Build(format!("stat {}: {e}", host_work.display())))?;
        if !work_meta.is_dir() {
            return Err(NixWireError::Build(format!(
                "worker work dir {} is not a directory",
                host_work.display()
            )));
        }
        let host_out_dir = host_work.join(".aos-out");
        fs::create_dir_all(&host_out_dir)
            .map_err(|e| NixWireError::Build(format!("mkdir {}: {e}", host_out_dir.display())))?;
        let _ = chown(&host_out_dir, Some(work_meta.uid()), Some(work_meta.gid()));
        let _ = fs::set_permissions(&host_out_dir, fs::Permissions::from_mode(0o755));

        // If Stage 1 (`builtin:fetchurl` unpack=`1` / `r:*`) fetched a raw archive
        // via `aos-net-proxy`, materialize it inside `/work/.aos-fetch-input` for
        // the strictly offline Stage 2 unpack worker.
        let is_raw_unpack = req.raw_unpack_fd.is_some();
        if let Some(raw_fd) = req.raw_unpack_fd.as_ref() {
            let dup = raw_fd
                .try_clone()
                .map_err(|e| NixWireError::Build(format!("dup raw unpack fd: {e}")))?;
            let mut src_file = File::from(dup);
            let input_path = host_work.join(".aos-fetch-input");
            let mut dst_file = File::create(&input_path).map_err(|e| {
                NixWireError::Build(format!("create {}: {e}", input_path.display()))
            })?;
            io::copy(&mut src_file, &mut dst_file)
                .map_err(|e| NixWireError::Build(format!("stage raw unpack archive: {e}")))?;
            let _ = chown(&input_path, Some(work_meta.uid()), Some(work_meta.gid()));
            let _ = fs::set_permissions(&input_path, fs::Permissions::from_mode(0o444));
        }

        // Stage 2 unpack uses a strictly minimal hardcoded environment so guest
        // `drv.env` variables (e.g. `LD_PRELOAD`, `TAR_OPTIONS`) cannot alter tar.
        let env_pairs: BTreeMap<String, String> = if is_raw_unpack {
            BTreeMap::from([
                ("PATH".to_string(), "/bin:/usr/bin".to_string()),
                ("HOME".to_string(), "/work".to_string()),
                ("TMPDIR".to_string(), "/work".to_string()),
            ])
        } else {
            let mut env = req.drv.env.clone();
            env.entry("PATH".to_string())
                .or_insert_with(|| "/path-not-set".to_string());
            env.insert("NIX_BUILD_TOP".to_string(), "/tmp".to_string());
            env.insert("TMPDIR".to_string(), "/tmp".to_string());
            env.insert("TEMPDIR".to_string(), "/tmp".to_string());
            env.insert("TMP".to_string(), "/tmp".to_string());
            env.insert("TEMP".to_string(), "/tmp".to_string());
            env.insert("HOME".to_string(), "/homeless-shelter".to_string());
            for out_name in req.drv.outputs.keys() {
                env.insert(out_name.clone(), format!("/work/.aos-out/{out_name}"));
            }
            env
        };

        let argv = if is_raw_unpack {
            vec![
                "/bin/sh".to_string(),
                "-e".to_string(),
                "-c".to_string(),
                "rm -rf /work/.aos-out/out && mkdir -p /work/.aos-out/out && (tar --no-same-owner --no-same-permissions -xf /work/.aos-fetch-input -C /work/.aos-out/out --strip-components=1 2>/dev/null || (rm -rf /work/.aos-out/out && mkdir -p /work/.aos-out/out && tar --no-same-owner --no-same-permissions -xf /work/.aos-fetch-input -C /work/.aos-out/out))".to_string(),
            ]
        } else {
            let mut v = Vec::with_capacity(1 + req.drv.args.len());
            v.push(req.drv.builder.clone());
            v.extend(req.drv.args.iter().cloned());
            v
        };

        let transport = Arc::clone(&self.transport);
        let exec_res =
            tokio::task::spawn_blocking(move || transport.exec_worker(child_id, &argv, &env_pairs))
                .await
                .map_err(|e| NixWireError::Build(format!("join worker exec task: {e}")))?
                .map_err(NixWireError::Build)?;

        // Stop the ephemeral worker (tearing down its cgroup so zero background
        // grandchildren remain alive) BEFORE promoting any outputs from `/work`.
        let stop_reply = self
            .transport
            .rpc(&json!({
                "version": 1,
                "do": "stop",
                "sandbox": child_id,
            }))
            .map_err(NixWireError::Build)?;
        if stop_reply.get("result").and_then(Value::as_str) != Some("ok") {
            return Ok(BuildExecutionOutcome {
                status: BuildStatus::PermanentFailure,
                error_msg: format!(
                    "aos-sandboxd stop worker {child_id} failed before promotion: {stop_reply}"
                ),
                built_outputs: BTreeMap::new(),
            });
        }
        *worker_stopped = true;

        if exec_res.exit_code != 0 {
            let stderr = String::from_utf8_lossy(&exec_res.stderr);
            let stdout = String::from_utf8_lossy(&exec_res.stdout);
            return Ok(BuildExecutionOutcome {
                status: BuildStatus::PermanentFailure,
                error_msg: format!(
                    "builder `{}` failed (exit code {}): stderr=`{}` stdout=`{}`",
                    req.drv.builder,
                    exec_res.exit_code,
                    stderr.trim(),
                    stdout.trim()
                ),
                built_outputs: BTreeMap::new(),
            });
        }

        // Host-side output promotion anchored at root-owned `sandboxes/<child_id>`
        // traversing `work -> .aos-out -> <out_name>` exclusively under
        // `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`.
        let mut allowed_refs: BTreeSet<String> = req.planned_spec.roots.iter().cloned().collect();
        if let Some(builder_root) = extract_store_path_root(&req.drv.builder) {
            allowed_refs.insert(builder_root);
        }
        for out in req.drv.outputs.values() {
            if !out.path.is_empty() {
                allowed_refs.insert(out.path.clone());
            }
        }

        let mut built_outputs = BTreeMap::new();
        for (out_name, out_def) in &req.drv.outputs {
            let out_host_path = host_out_dir.join(out_name);
            let attested_at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let selector_tier = if req.selector_tier.is_empty() {
                "dev"
            } else {
                req.selector_tier.as_str()
            };
            let fod_hash = (!out_def.hash_algo.is_empty() && !out_def.hash.is_empty())
                .then_some((out_def.hash_algo.as_str(), out_def.hash.as_str()));
            let promoted = match promote_output_under_anchor(
                &anchor_dir,
                &[work_name.as_str(), ".aos-out", out_name.as_str()],
                PromoteRequest {
                    output_dir: &out_host_path,
                    store_path: &out_def.path,
                    output_domain: &req.output_domain,
                    target_domain: &req.output_domain,
                    selector_tier,
                    allowed_refs: &allowed_refs,
                    ref_nar_hashes: &req.ref_nar_hashes,
                    fod_hash,
                    attested_at,
                    max_bytes: DEFAULT_MAX_PROMOTE_BYTES,
                },
            ) {
                Ok(p) => p,
                Err(PromoteError::Io { source, .. })
                    if source.kind() == io::ErrorKind::NotFound =>
                {
                    return Ok(BuildExecutionOutcome {
                        status: BuildStatus::PermanentFailure,
                        error_msg: format!(
                            "builder failed to produce output `{out_name}` at {}",
                            out_host_path.display()
                        ),
                        built_outputs: BTreeMap::new(),
                    });
                }
                Err(e) => {
                    return Err(NixWireError::Build(format!(
                        "promote output `{out_name}`: {e}"
                    )));
                }
            };

            self.catalog_publisher
                .publish_promoted(&promoted)
                .await
                .map_err(NixWireError::Build)?;

            let entry = SessionStoreEntry {
                store_path: out_def.path.clone(),
                nar_hash_sha256: promoted.nar_hash_sha256,
                nar_size: promoted.nar_size,
                references: promoted.references.clone(),
                deriver: Some(req.drv_path.clone()),
                domain: req.output_domain.clone(),
                content_digest: promoted.content_digest,
                ca: (!out_def.hash_algo.is_empty() && !out_def.hash.is_empty())
                    .then(|| format!("fixed:{}:{}", out_def.hash_algo, out_def.hash)),
            };

            self.publisher
                .publish_verified_output(
                    &req.output_domain,
                    &out_def.path,
                    &promoted.tree,
                    promoted.nar_hash_sha256,
                    &promoted.references,
                )
                .map_err(NixWireError::Build)?;

            built_outputs.insert(out_name.clone(), entry);
        }

        Ok(BuildExecutionOutcome {
            status: BuildStatus::Built,
            error_msg: String::new(),
            built_outputs,
        })
    }
}

impl BuildExecutor for SandboxDaemonBuildExecutor {
    fn execute<'a>(&'a self, req: BuildExecutionRequest) -> BuildExecuteFuture<'a> {
        Box::pin(async move { self.execute_inner(req).await })
    }
}

fn daemon_exec_worker(
    socket_path: &Path,
    child_id: u64,
    argv: &[String],
    env_pairs: &BTreeMap<String, String>,
) -> Result<WorkerExecOutput, String> {
    let env_json: Vec<Value> = env_pairs
        .iter()
        .map(|(k, v)| json!({"name": k, "value": v}))
        .collect();
    let req = json!({
        "version": 1,
        "do": "exec",
        "sandbox": child_id,
        "argv": argv,
        "env": env_json,
        "user": 0,
        "group": 0,
        "workdir": "/work",
        "tty": false,
        "detach": false,
        "limit": DEFAULT_LIMIT,
    });

    let mut stream = UnixStream::connect(socket_path)
        .map_err(|e| format!("connect {}: {e}", socket_path.display()))?;
    write_json_frame(&mut stream, &req)
        .map_err(|e| format!("write exec rpc to {}: {e}", socket_path.display()))?;
    let reply = read_json_frame(&mut stream)
        .map_err(|e| format!("read exec reply from {}: {e}", socket_path.display()))?;
    if reply.get("result").and_then(Value::as_str) != Some("ok") {
        return Err(format!(
            "aos-sandboxd exec worker {child_id} failed: {reply}"
        ));
    }

    let mut marker = [0u8; 8];
    let (n, fds) = recv_msg_with_fds(stream.as_fd(), &mut marker, 4)
        .map_err(|e| format!("receive worker exec descriptors: {e}"))?;
    if n == 0 || marker[0] != b'P' {
        return Err(format!("unexpected worker exec handoff marker ({n} bytes)"));
    }

    let mut iter = fds.into_iter();
    let (Some(ctrl_sock), Some(in_w), Some(out_r), Some(err_r)) =
        (iter.next(), iter.next(), iter.next(), iter.next())
    else {
        return Err("incomplete worker exec descriptor set".to_string());
    };
    drop(in_w);

    let out_handle = thread::spawn(move || read_bounded_stream(File::from(out_r)));
    let err_handle = thread::spawn(move || read_bounded_stream(File::from(err_r)));

    let mut reply_buf = [0u8; 16];
    let last_reply = match recv_msg_with_fds(ctrl_sock.as_fd(), &mut reply_buf, 0) {
        Ok((m, _)) if m > 0 => Reply::decode(&reply_buf[..m]),
        _ => None,
    };

    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    Ok(WorkerExecOutput {
        exit_code: exit_status(last_reply),
        stdout,
        stderr,
    })
}

fn read_bounded_stream(mut reader: impl Read) -> Vec<u8> {
    let mut buf = Vec::new();
    let _ = (&mut reader)
        .take(MAX_WORKER_LOG_BYTES)
        .read_to_end(&mut buf);
    // Drain excess output into sink without allocating so a verbose worker
    // never stalls on a full pipe buffer before exiting.
    let _ = io::copy(&mut reader, &mut io::sink());
    buf
}

fn daemon_rpc(socket_path: &Path, request: &Value) -> Result<Value, String> {
    let mut stream = UnixStream::connect(socket_path)
        .map_err(|e| format!("connect {}: {e}", socket_path.display()))?;
    write_json_frame(&mut stream, request)
        .map_err(|e| format!("write rpc to {}: {e}", socket_path.display()))?;
    read_json_frame(&mut stream)
        .map_err(|e| format!("read rpc from {}: {e}", socket_path.display()))
}

fn write_json_frame(stream: &mut UnixStream, value: &Value) -> Result<(), String> {
    let payload = serde_json::to_vec(value).map_err(|e| format!("encode rpc: {e}"))?;
    if payload.len() > MAX_FRAME {
        return Err(format!("rpc frame exceeds MAX_FRAME ({})", payload.len()));
    }
    let len = u32::try_from(payload.len()).map_err(|_| "rpc length overflow".to_string())?;
    stream
        .write_all(&len.to_be_bytes())
        .and_then(|()| stream.write_all(&payload))
        .and_then(|()| stream.flush())
        .map_err(|e| e.to_string())
}

fn read_json_frame(stream: &mut UnixStream) -> Result<Value, String> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).map_err(|e| e.to_string())?;
    let resp_len = u32::from_be_bytes(hdr) as usize;
    if resp_len > MAX_FRAME {
        return Err(format!("rpc reply exceeds MAX_FRAME ({resp_len})"));
    }
    let mut buf = vec![0u8; resp_len];
    stream.read_exact(&mut buf).map_err(|e| e.to_string())?;
    serde_json::from_slice(&buf).map_err(|e| format!("decode rpc reply: {e}"))
}

fn recv_msg_with_fds(
    sock: BorrowedFd<'_>,
    buf: &mut [u8],
    max_fds: usize,
) -> io::Result<(usize, Vec<OwnedFd>)> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };

    let mut cmsg_buf = if max_fds == 0 {
        Vec::new()
    } else {
        let fds_bytes = max_fds * std::mem::size_of::<RawFd>();
        // SAFETY: `CMSG_SPACE` is pure arithmetic on the byte length of `max_fds`.
        let space = unsafe { libc::CMSG_SPACE(fds_bytes as u32) } as usize;
        vec![0u8; space]
    };

    // SAFETY: Zero-initialized `msghdr` with valid pointers into stack/heap buffers.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    if !cmsg_buf.is_empty() {
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_buf.len();
    }

    let n = loop {
        // SAFETY: Buffers remain valid for `recvmsg`; `MSG_CMSG_CLOEXEC` sets CLOEXEC on received FDs.
        let rc = unsafe { libc::recvmsg(sock.as_raw_fd(), &raw mut msg, libc::MSG_CMSG_CLOEXEC) };
        if rc >= 0 {
            break usize::try_from(rc).unwrap_or(0);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    };

    let mut fds = Vec::new();
    if !cmsg_buf.is_empty() {
        // SAFETY: Iterating kernel-populated control messages within `cmsg_buf`.
        let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
        while !cmsg.is_null() {
            // SAFETY: `cmsg` is valid inside `cmsg_buf`.
            let (level, ty, len) =
                unsafe { ((*cmsg).cmsg_level, (*cmsg).cmsg_type, (*cmsg).cmsg_len) };
            if level == libc::SOL_SOCKET && ty == libc::SCM_RIGHTS {
                // SAFETY: `CMSG_LEN` is pure arithmetic.
                let header_len = unsafe { libc::CMSG_LEN(0) } as usize;
                if len >= header_len {
                    let count = (len - header_len) / std::mem::size_of::<RawFd>();
                    // SAFETY: `CMSG_DATA` points to `count` kernel-returned `RawFd` values.
                    let data_ptr = unsafe { libc::CMSG_DATA(cmsg) };
                    for idx in 0..count {
                        let mut raw_fd: RawFd = -1;
                        // SAFETY: Reading aligned `RawFd` via unaligned copy and taking ownership.
                        unsafe {
                            std::ptr::copy_nonoverlapping(
                                data_ptr.add(idx * std::mem::size_of::<RawFd>()),
                                (&raw mut raw_fd).cast::<u8>(),
                                std::mem::size_of::<RawFd>(),
                            );
                            if raw_fd >= 0 {
                                fds.push(OwnedFd::from_raw_fd(raw_fd));
                            }
                        }
                    }
                }
            }
            // SAFETY: Advancing to next control message header inside `cmsg_buf`.
            cmsg = unsafe { libc::CMSG_NXTHDR(&raw const msg, cmsg) };
        }
    }

    Ok((n, fds))
}

fn store_basename(store_path: &str) -> Result<&str, String> {
    Path::new(store_path)
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("invalid store path `{store_path}`"))
}

fn unique_temp_path(dir: &Path, prefix: &str) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    dir.join(format!(".tmp-{prefix}-{}-{seq}", std::process::id()))
}

fn create_unique_temp_file(dir: &Path, prefix: &str, mode: u32) -> io::Result<(PathBuf, File)> {
    for _ in 0..16 {
        let path = unique_temp_path(dir, prefix);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&path)
        {
            Ok(file) => return Ok((path, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to allocate unique temp filename after 16 attempts",
    ))
}

fn remove_path_any(path: &Path) -> std::io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.is_dir() {
        make_writable_recursive(path);
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

fn make_writable_recursive(dir: &Path) {
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o755));
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() && !p.is_symlink() {
                make_writable_recursive(&p);
            }
        }
    }
}

/// Verifies that an already-present `.broker-store/<domain-slug>/<name>` entry
/// matches `expected_nar_sha256` fail-closed (preventing same-domain path
/// aliasing or silent reuse of conflicting content).
fn verify_existing_entry_nar_hash(
    domain_dir: &Path,
    name: &str,
    store_path: &str,
    expected_nar_sha256: [u8; 32],
) -> Result<(), String> {
    // Allow any store path referenced in symlinks within an already-published
    // host-owned `.broker-store` entry by collecting refs from its sidecar.
    let mut allowed = BTreeSet::new();
    let sidecar = domain_dir.join(format!(".{name}.refs"));
    if let Ok(raw) = fs::read_to_string(&sidecar) {
        for line in raw.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() && valid_store_path(trimmed) {
                allowed.insert(trimmed.to_string());
            }
        }
    }
    let existing_tree = scan_output_tree_under_anchor(
        domain_dir,
        &[name],
        &allowed,
        store_path,
        DEFAULT_MAX_PROMOTE_BYTES,
    )
    .map_err(|e| format!("verify existing broker-store entry `{name}`: {e}"))?;
    let existing_nar = serialize_canonical_nar(&existing_tree)
        .map_err(|e| format!("serialize existing broker-store entry `{name}`: {e}"))?;
    let actual_sha: [u8; 32] = Sha256::digest(&existing_nar).into();
    if actual_sha != expected_nar_sha256 {
        return Err(format!(
            "broker-store content conflict for `{store_path}`: existing NAR hash {} != expected {}",
            hex::encode(actual_sha),
            hex::encode(expected_nar_sha256),
        ));
    }
    Ok(())
}

/// Materializes an already-verified in-memory [`Lit`] tree directly to `dst`
/// with strict create-new (`O_EXCL`) files (`0o444`/`0o555`), validated
/// symlinks, and read-only directories (`0o555`) without ever re-reading
/// guest-writable `/work` from disk.
fn materialize_lit_readonly(tree: &Lit, dst: &Path) -> Result<(), String> {
    match tree {
        Lit::File {
            executable,
            contents,
        } => {
            let mode = if *executable { 0o555 } else { 0o444 };
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(dst)
                .map_err(|e| format!("create {}: {e}", dst.display()))?;
            file.write_all(contents)
                .map_err(|e| format!("write {}: {e}", dst.display()))?;
            drop(file);
            fs::set_permissions(dst, fs::Permissions::from_mode(mode))
                .map_err(|e| format!("chmod {}: {e}", dst.display()))?;
            Ok(())
        }
        Lit::Symlink(target) => {
            if target.is_empty() || target.contains(&0) {
                return Err(format!("invalid symlink target at {}", dst.display()));
            }
            std::os::unix::fs::symlink(OsStr::from_bytes(target), dst)
                .map_err(|e| format!("symlink {}: {e}", dst.display()))?;
            Ok(())
        }
        Lit::Dir(entries) => {
            DirBuilder::new()
                .mode(0o700)
                .create(dst)
                .map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
            for (name_bytes, child) in entries {
                if name_bytes.is_empty()
                    || name_bytes == b"."
                    || name_bytes == b".."
                    || name_bytes.contains(&b'/')
                    || name_bytes.contains(&0)
                {
                    return Err(format!(
                        "invalid directory entry name under {}",
                        dst.display()
                    ));
                }
                let child_path = dst.join(OsStr::from_bytes(name_bytes));
                materialize_lit_readonly(child, &child_path)?;
            }
            fs::set_permissions(dst, fs::Permissions::from_mode(0o555))
                .map_err(|e| format!("chmod dir {}: {e}", dst.display()))?;
            Ok(())
        }
    }
}

fn bind_mount_readonly(src: &Path, dst: &Path) -> Result<(), String> {
    let c_src = CString::new(src.as_os_str().as_bytes())
        .map_err(|_| format!("NUL byte in mount source {}", src.display()))?;
    let c_dst = CString::new(dst.as_os_str().as_bytes())
        .map_err(|_| format!("NUL byte in mount target {}", dst.display()))?;
    // SAFETY: Standard Linux bind + read-only remount on host-owned paths.
    unsafe {
        if libc::mount(
            c_src.as_ptr(),
            c_dst.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        ) != 0
        {
            return Err(format!(
                "mount --bind {} -> {}: {}",
                src.display(),
                dst.display(),
                std::io::Error::last_os_error()
            ));
        }
        let ro_flags =
            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV;
        if libc::mount(
            std::ptr::null(),
            c_dst.as_ptr(),
            std::ptr::null(),
            ro_flags,
            std::ptr::null(),
        ) != 0
        {
            let _ = libc::umount2(c_dst.as_ptr(), libc::MNT_DETACH);
            return Err(format!(
                "remount ro {}: {}",
                dst.display(),
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

/// Default host directory storing broker-promoted read-only outputs.
#[must_use]
pub fn default_broker_store_dir() -> PathBuf {
    PathBuf::from(STATE_ROOT).join(".broker-store")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::drv::{Derivation, DrvOutput, plan_ephemeral_build_spec};
    use crate::promote::promote_output;
    use crate::reapi_grpc::upstream::MemoryReapiUpstream;
    use terrane_catalog::wal::WalEntry;

    #[tokio::test]
    async fn terrane_wal_catalog_publisher_writes_valid_cbor_and_domain_partitioned_reapi() {
        let dir = tempfile::tempdir().unwrap();
        let out_dir = dir.path().join("out");
        fs::create_dir_all(&out_dir).unwrap();
        let dep_path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-glibc-2.40";
        let out_path = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-hello-1.0";
        fs::write(out_dir.join("hello"), format!("ref={dep_path}\n")).unwrap();

        let mut allowed_refs = BTreeSet::new();
        allowed_refs.insert(dep_path.to_string());
        let mut ref_nar_hashes = BTreeMap::new();
        let dep_digest = terrane_core::base::Digest::new([0x42; 32]);
        ref_nar_hashes.insert(dep_path.to_string(), dep_digest);

        let promoted = promote_output(PromoteRequest {
            output_dir: &out_dir,
            store_path: out_path,
            output_domain: "private/acme",
            target_domain: "private/acme",
            selector_tier: "ci-main",
            allowed_refs: &allowed_refs,
            ref_nar_hashes: &ref_nar_hashes,
            fod_hash: None,
            attested_at: 1_750_000_000,
            max_bytes: DEFAULT_MAX_PROMOTE_BYTES,
        })
        .unwrap();

        assert_eq!(promoted.wal_entry.attested_at, 1_750_000_000);
        assert_eq!(promoted.nix_binding.refs.len(), 1);
        assert_eq!(promoted.nix_binding.refs[0].1, dep_digest);

        let wal_dir = dir.path().join("wal");
        let reapi = Arc::new(MemoryReapiUpstream::new());
        let publisher = TerraneWalCatalogPublisher::new(
            Some(wal_dir.clone()),
            Some(Arc::clone(&reapi) as Arc<dyn ReapiUpstreamClient>),
        );
        publisher.publish_promoted(&promoted).await.unwrap();

        // 1. Verify on-disk domain-partitioned CBOR WAL record decodes cleanly.
        let dom_dir = wal_dir.join("private-acme");
        let wal_files: Vec<PathBuf> = fs::read_dir(&dom_dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.to_string_lossy().ends_with(".wal.cbor"))
            .collect();
        assert_eq!(wal_files.len(), 1);
        let decoded_cbor = terrane_cbor::decode(&fs::read(&wal_files[0]).unwrap()).unwrap();
        let decoded_wal = WalEntry::from_cbor(&decoded_cbor).unwrap();
        assert_eq!(decoded_wal.attested_at, 1_750_000_000);
        assert_eq!(decoded_wal.ns, b"nix");

        // 2. Verify NAR blob is stored strictly in "private/acme" REAPI CAS (not "public").
        let nar_digest = sha256_proto_digest(&promoted.nar_bytes);
        let got_private = reapi
            .get_blob("private/acme", nar_digest.clone())
            .await
            .unwrap()
            .expect("NAR must be present in private/acme CAS");
        assert_eq!(got_private.as_ref(), promoted.nar_bytes.as_slice());
        assert!(
            reapi
                .get_blob("public", nar_digest)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn broker_store_partitions_domains_verifies_nar_and_preserves_existing_refs() {
        let dir = tempfile::tempdir().unwrap();
        let store_root = dir.path().join("broker-store");
        let publisher = HostBrokerStorePublisher::new(store_root.clone(), None);

        let path_a = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-demo-1.0";
        let dep_1 = "/nix/store/11111111111111111111111111111111-dep-1".to_string();
        let dep_2 = "/nix/store/22222222222222222222222222222222-dep-2".to_string();

        let tree = Lit::Dir(vec![
            (
                b"bin".to_vec(),
                Lit::Dir(vec![
                    (
                        b"run".to_vec(),
                        Lit::File {
                            executable: true,
                            contents: b"#!/bin/sh\necho ok\n".to_vec(),
                        },
                    ),
                    (b"run-link".to_vec(), Lit::Symlink(b"run".to_vec())),
                ]),
            ),
            (
                b"data.txt".to_vec(),
                Lit::File {
                    executable: false,
                    contents: b"hello".to_vec(),
                },
            ),
        ]);
        let nar = serialize_canonical_nar(&tree).unwrap();
        let nar_sha: [u8; 32] = Sha256::digest(&nar).into();

        // Publish into private/acme.
        publisher
            .publish_verified_output(
                "private/acme",
                path_a,
                &tree,
                nar_sha,
                std::slice::from_ref(&dep_1),
            )
            .unwrap();

        let acme_slug = domain_store_slug("private/acme").unwrap();
        let acme_dir = store_root.join(&acme_slug);
        assert_eq!(fs::metadata(&acme_dir).unwrap().mode() & 0o777, 0o700);
        let entry_name = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-demo-1.0";
        let entry = acme_dir.join(entry_name);
        assert!(entry.is_dir());
        assert_eq!(
            fs::metadata(entry.join("bin/run")).unwrap().mode() & 0o777,
            0o555
        );
        assert_eq!(
            fs::metadata(entry.join("data.txt")).unwrap().mode() & 0o777,
            0o444
        );
        assert_eq!(
            fs::read_link(entry.join("bin/run-link")).unwrap(),
            PathBuf::from("run")
        );
        // Not visible in public partition.
        assert!(!store_root.join("public").join(entry_name).exists());

        // Re-publishing identical content succeeds and NEVER overwrites existing `.refs` sidecar.
        publisher
            .publish_verified_output("private/acme", path_a, &tree, nar_sha, &[dep_2])
            .unwrap();
        let refs_content =
            fs::read_to_string(acme_dir.join(format!(".{entry_name}.refs"))).unwrap();
        assert_eq!(refs_content.trim(), dep_1);

        // Publishing DIFFERENT content under the same store path in the same domain MUST fail closed!
        let evil_tree = Lit::File {
            executable: false,
            contents: b"poisoned".to_vec(),
        };
        let evil_nar = serialize_canonical_nar(&evil_tree).unwrap();
        let evil_sha: [u8; 32] = Sha256::digest(&evil_nar).into();
        let err = publisher
            .publish_verified_output("private/acme", path_a, &evil_tree, evil_sha, &[])
            .unwrap_err();
        assert!(err.contains("content conflict"), "unexpected error: {err}");

        // Cleanup read-only dirs before TempDir drop.
        let _ = remove_path_any(&store_root);
    }

    struct RecordingTransport {
        base_dir: PathBuf,
        events: Arc<Mutex<Vec<String>>>,
        last_argv: Mutex<Vec<String>>,
        last_env: Mutex<BTreeMap<String, String>>,
        create_symlink_escape: bool,
    }

    impl SandboxDaemonTransport for RecordingTransport {
        fn rpc(&self, request: &Value) -> Result<Value, String> {
            let op = request
                .get("do")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            self.events.lock().unwrap().push(op.to_string());
            match op {
                "create" => {
                    fs::create_dir_all(self.work_dir(77)).unwrap();
                    Ok(json!({"result": "ok", "sandbox": 77}))
                }
                "start" | "stop" | "remove" => Ok(json!({"result": "ok"})),
                other => Err(format!("unexpected rpc {other}")),
            }
        }

        fn exec_worker(
            &self,
            child_id: u64,
            argv: &[String],
            env_pairs: &BTreeMap<String, String>,
        ) -> Result<WorkerExecOutput, String> {
            self.events.lock().unwrap().push("exec".to_string());
            *self.last_argv.lock().unwrap() = argv.to_vec();
            *self.last_env.lock().unwrap() = env_pairs.clone();
            let work = self.work_dir(child_id);
            if self.create_symlink_escape {
                let _ = fs::remove_dir_all(work.join(".aos-out"));
                let outside = self.base_dir.join("outside-host");
                fs::create_dir_all(&outside).unwrap();
                fs::write(outside.join("out"), b"host-secret").unwrap();
                std::os::unix::fs::symlink(&outside, work.join(".aos-out")).unwrap();
            } else {
                fs::write(work.join(".aos-out/out"), b"worker-built-bytes").unwrap();
            }
            Ok(WorkerExecOutput {
                exit_code: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
            })
        }

        fn work_dir(&self, child_id: u64) -> PathBuf {
            self.base_dir.join(format!("sandboxes/{child_id}/work"))
        }
    }

    struct RecordingCatalog {
        events: Arc<Mutex<Vec<String>>>,
    }

    impl TerraneCatalogPublisher for RecordingCatalog {
        fn publish_promoted<'a>(
            &'a self,
            _promoted: &'a PromotedOutput,
        ) -> CatalogPublishFuture<'a> {
            Box::pin(async move {
                self.events.lock().unwrap().push("promote".to_string());
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn executor_stops_worker_before_promoting_and_cleans_stage2_unpack_env() {
        let dir = tempfile::tempdir().unwrap();
        let store_root = dir.path().join("broker-store");
        let shared_events = Arc::new(Mutex::new(Vec::new()));
        let transport = Arc::new(RecordingTransport {
            base_dir: dir.path().to_path_buf(),
            events: Arc::clone(&shared_events),
            last_argv: Mutex::new(Vec::new()),
            last_env: Mutex::new(BTreeMap::new()),
            create_symlink_escape: false,
        });
        let publisher = Arc::new(HostBrokerStorePublisher::new(store_root.clone(), None));
        let executor = SandboxDaemonBuildExecutor::with_transport(
            Arc::clone(&transport) as Arc<dyn SandboxDaemonTransport>,
            publisher,
        )
        .with_catalog_publisher(Arc::new(RecordingCatalog {
            events: Arc::clone(&shared_events),
        }));

        let out_path = "/nix/store/cccccccccccccccccccccccccccccccc-demo-1.0";
        let drv = Derivation {
            outputs: BTreeMap::from([(
                "out".to_string(),
                DrvOutput {
                    path: out_path.to_string(),
                    hash_algo: String::new(),
                    hash: String::new(),
                },
            )]),
            input_drvs: BTreeMap::new(),
            input_srcs: Vec::new(),
            platform: "x86_64-linux".to_string(),
            builder: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "true".to_string()],
            env: BTreeMap::from([
                ("LD_PRELOAD".to_string(), "/evil.so".to_string()),
                ("TAR_OPTIONS".to_string(), "--to-command=evil".to_string()),
            ]),
        };
        let planned_spec = plan_ephemeral_build_spec(
            Some(1),
            &drv,
            Vec::new(),
            crate::DEFAULT_EPHEMERAL_BASE,
            "public",
            false,
        );

        let mut raw_tmp = tempfile::tempfile().unwrap();
        raw_tmp.write_all(b"archive-bytes").unwrap();
        std::io::Seek::seek(&mut raw_tmp, io::SeekFrom::Start(0)).unwrap();

        let outcome = executor
            .execute(BuildExecutionRequest {
                drv_path: "/nix/store/dddddddddddddddddddddddddddddddd-demo.drv".to_string(),
                drv,
                planned_spec,
                output_domain: "public".to_string(),
                selector_tier: "dev".to_string(),
                ref_nar_hashes: BTreeMap::new(),
                raw_unpack_fd: Some(OwnedFd::from(raw_tmp)),
            })
            .await
            .unwrap();
        assert_eq!(outcome.status, BuildStatus::Built);

        // Verify strict lifecycle ordering: create -> start -> exec -> stop -> promote -> remove.
        let events = shared_events.lock().unwrap().clone();
        assert_eq!(
            events,
            vec!["create", "start", "exec", "stop", "promote", "remove"]
        );

        // Verify Stage 2 unpack used clean minimal hardcoded env and safe tar flags (M9).
        let env = transport.last_env.lock().unwrap().clone();
        assert!(!env.contains_key("LD_PRELOAD"));
        assert!(!env.contains_key("TAR_OPTIONS"));
        assert_eq!(env.get("PATH").map(String::as_str), Some("/bin:/usr/bin"));
        assert_eq!(env.get("HOME").map(String::as_str), Some("/work"));
        assert_eq!(env.get("TMPDIR").map(String::as_str), Some("/work"));

        let argv = transport.last_argv.lock().unwrap().clone();
        let script = argv.last().unwrap();
        assert!(script.contains("--no-same-owner"));
        assert!(script.contains("--no-same-permissions"));
        assert!(script.contains("rm -rf /work/.aos-out/out"));

        let _ = remove_path_any(&store_root);
    }

    #[tokio::test]
    async fn executor_rejects_aos_out_symlink_replacement_under_root_anchor() {
        let dir = tempfile::tempdir().unwrap();
        let store_root = dir.path().join("broker-store");
        let transport = Arc::new(RecordingTransport {
            base_dir: dir.path().to_path_buf(),
            events: Arc::new(Mutex::new(Vec::new())),
            last_argv: Mutex::new(Vec::new()),
            last_env: Mutex::new(BTreeMap::new()),
            create_symlink_escape: true,
        });
        let publisher = Arc::new(HostBrokerStorePublisher::new(store_root.clone(), None));
        let executor = SandboxDaemonBuildExecutor::with_transport(
            Arc::clone(&transport) as Arc<dyn SandboxDaemonTransport>,
            publisher,
        );

        let drv = Derivation {
            outputs: BTreeMap::from([(
                "out".to_string(),
                DrvOutput {
                    path: "/nix/store/11111111111111111111111111111111-escape-1.0".to_string(),
                    hash_algo: String::new(),
                    hash: String::new(),
                },
            )]),
            input_drvs: BTreeMap::new(),
            input_srcs: Vec::new(),
            platform: "x86_64-linux".to_string(),
            builder: "/bin/sh".to_string(),
            args: Vec::new(),
            env: BTreeMap::new(),
        };
        let planned_spec = plan_ephemeral_build_spec(
            Some(1),
            &drv,
            Vec::new(),
            crate::DEFAULT_EPHEMERAL_BASE,
            "public",
            false,
        );

        let err = executor
            .execute(BuildExecutionRequest {
                drv_path: "/nix/store/22222222222222222222222222222222-escape.drv".to_string(),
                drv,
                planned_spec,
                output_domain: "public".to_string(),
                selector_tier: "dev".to_string(),
                ref_nar_hashes: BTreeMap::new(),
                raw_unpack_fd: None,
            })
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("symlink escape"),
            "expected symlink escape error, got: {err}"
        );
        // Cleanup still stopped and removed the worker.
        let events = transport.events.lock().unwrap().clone();
        assert_eq!(events, vec!["create", "start", "exec", "stop", "remove"]);
    }
}
