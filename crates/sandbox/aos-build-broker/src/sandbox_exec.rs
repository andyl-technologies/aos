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
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use terrane_authz::{Grant, Pattern, RootBlock, Verb, WRITER_ID_CLAIM_KEY, issue_token_ed25519};
use terrane_catalog::multimap::{Manifest, resolve_latest_manifest_keyed};
use terrane_catalog::wal::{
    EntryKind, GENESIS_HASH, SegmentHeader, WalEntry, WalSegment, Watermark, merkle_root,
    segment_hash, segment_preimage,
};
use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::ident::object_id;
use terrane_format::commit::{Ed25519StrictScheme, SignatureScheme as _};
use terrane_format::domain::Domain;
use terrane_format::keys::{CatalogKey, NONCE_BYTES, StoreKey};
use terrane_format::manifest::store_file;
use terrane_format::records::StoreRecord;
use terrane_format::wal_keys::WalKey;
use terrane_nar::Lit;
use terrane_pack::{HardenedZstdCodec, PackBody, PackVerifier, SEAL_AT, close_pack, encode_index};
use terrane_store::{CreateOutcome, FsStore, ObjectStore as _};
use terrane_surfaces::nix::{
    NIX_NAMESPACE, NixBindingPayload, NixBindingWalMeta, nix_binding_metadata_digest,
};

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

/// Default maximum total bytes retained under `.broker-store/` across all
/// domain subdirectories (`4 GiB`).
pub const DEFAULT_BROKER_STORE_MAX_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Default maximum store entries retained under `.broker-store/` across all
/// domain subdirectories.
pub const DEFAULT_BROKER_STORE_MAX_ENTRIES: usize = 8_192;

/// Publishes verified broker-built outputs and uploaded text/NAR store items
/// into the host's isolated broker store directory (`.broker-store/`) and
/// propagates them read-only into a parent sandbox's `MS_SHARED` `/nix/store`
/// staging directory, enforcing configurable byte and entry quotas with
/// bounded oldest-first eviction.
#[derive(Debug, Clone)]
pub struct HostBrokerStorePublisher {
    /// Host directory holding read-only broker-promoted store entries
    /// (typically `/var/lib/aos-sandbox/.broker-store`).
    pub broker_store_dir: PathBuf,
    /// Optional parent sandbox `MS_SHARED` `/nix/store` staging mount
    /// (`/run/aos-sandbox/<parent_id>/store`).
    pub parent_store_stage: Option<PathBuf>,
    /// Maximum cumulative bytes retained across `.broker-store/`.
    pub max_store_bytes: u64,
    /// Maximum store entries retained across `.broker-store/`.
    pub max_store_entries: usize,
    quota_lock: Arc<std::sync::Mutex<()>>,
}

impl HostBrokerStorePublisher {
    /// Creates a new publisher backed by `broker_store_dir` and optional
    /// `parent_store_stage` with default byte and entry quotas.
    #[must_use]
    pub fn new(broker_store_dir: PathBuf, parent_store_stage: Option<PathBuf>) -> Self {
        Self {
            broker_store_dir,
            parent_store_stage,
            max_store_bytes: DEFAULT_BROKER_STORE_MAX_BYTES,
            max_store_entries: DEFAULT_BROKER_STORE_MAX_ENTRIES,
            quota_lock: Arc::new(std::sync::Mutex::new(())),
        }
    }

    /// Configures maximum total bytes and maximum entry count retained under
    /// `.broker-store/`.
    #[must_use]
    pub const fn with_quotas(mut self, max_store_bytes: u64, max_store_entries: usize) -> Self {
        self.max_store_bytes = max_store_bytes;
        self.max_store_entries = max_store_entries;
        self
    }

    fn enforce_store_quota(
        &self,
        incoming_bytes: u64,
        protected_path: &Path,
    ) -> Result<(), String> {
        if self.max_store_entries == 0 {
            return Err("broker store entry quota is 0; cannot publish entry".to_string());
        }
        if incoming_bytes > self.max_store_bytes {
            return Err(format!(
                "output size {incoming_bytes} exceeds broker store byte quota {}",
                self.max_store_bytes
            ));
        }
        let Ok(domain_dirs) = fs::read_dir(&self.broker_store_dir) else {
            return Ok(());
        };

        let mut existing: Vec<(SystemTime, u64, PathBuf, PathBuf)> = Vec::new();
        let mut total_bytes = 0u64;
        for dom_entry in domain_dirs.flatten() {
            let dom_path = dom_entry.path();
            let Ok(dom_meta) = fs::symlink_metadata(&dom_path) else {
                continue;
            };
            if !dom_meta.is_dir() {
                continue;
            }
            let Ok(entries) = fs::read_dir(&dom_path) else {
                continue;
            };
            for item in entries.flatten() {
                let name_os = item.file_name();
                let Some(name_str) = name_os.to_str() else {
                    continue;
                };
                if name_str.starts_with('.') {
                    continue;
                }
                let item_path = item.path();
                if item_path == protected_path {
                    continue;
                }
                let Ok(meta) = fs::symlink_metadata(&item_path) else {
                    continue;
                };
                let size = tree_disk_bytes(&item_path, &meta);
                let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
                let refs_sidecar = dom_path.join(format!(".{name_str}.refs"));
                total_bytes = total_bytes.saturating_add(size);
                existing.push((mtime, size, item_path, refs_sidecar));
            }
        }

        let mut total_entries = existing.len();
        if total_entries < self.max_store_entries
            && total_bytes.saturating_add(incoming_bytes) <= self.max_store_bytes
        {
            return Ok(());
        }

        // Evict oldest entries first until incoming entry fits within both quotas.
        existing.sort_by_key(|(mtime, _, _, _)| *mtime);
        for (_, size, entry_path, refs_sidecar) in existing {
            if total_entries < self.max_store_entries
                && total_bytes.saturating_add(incoming_bytes) <= self.max_store_bytes
            {
                break;
            }
            if remove_path_any(&entry_path).is_ok() {
                let _ = fs::remove_file(&refs_sidecar);
                total_entries = total_entries.saturating_sub(1);
                total_bytes = total_bytes.saturating_sub(size);
            }
        }

        if total_entries >= self.max_store_entries
            || total_bytes.saturating_add(incoming_bytes) > self.max_store_bytes
        {
            return Err(format!(
                "broker store quota exceeded (entries={total_entries}/{}, bytes={total_bytes}/{})",
                self.max_store_entries, self.max_store_bytes
            ));
        }
        Ok(())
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
            let _quota_guard = self
                .quota_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let incoming_bytes = lit_payload_bytes(tree);
            self.enforce_store_quota(incoming_bytes, &final_path)?;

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

    /// Streams a verified regular file directly from `src_file` in `256 KiB`
    /// chunks into `.broker-store/<domain-slug>/<name>` without buffering the
    /// whole file in RAM, enforcing store byte/entry quotas and hash
    /// consistency on existing entries.
    ///
    /// # Errors
    /// Returns an error string if validation, quota checks, streaming I/O, or
    /// propagation fails.
    #[allow(clippy::too_many_arguments)]
    pub fn publish_streamed_file(
        &self,
        domain: &str,
        store_path: &str,
        src_file: &mut File,
        size: u64,
        executable: bool,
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
            let _quota_guard = self
                .quota_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.enforce_store_quota(size, &final_path)?;

            let mode = if executable { 0o555 } else { 0o444 };
            let (tmp_path, mut dst) =
                create_unique_temp_file(&domain_dir, &format!("stage-{name}"), 0o600)
                    .map_err(|e| format!("create temp file in {}: {e}", domain_dir.display()))?;
            let mut buf = vec![0u8; 256 * 1024];
            let mut written = 0u64;
            let copy_res = (|| -> io::Result<()> {
                loop {
                    let n = src_file.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    written = written.saturating_add(n as u64);
                    if written > size {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("streamed file exceeded expected size {size}"),
                        ));
                    }
                    dst.write_all(&buf[..n])?;
                }
                if written != size {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("streamed file truncated: expected {size}, wrote {written}"),
                    ));
                }
                dst.flush()?;
                Ok(())
            })();
            drop(dst);
            if let Err(err) = copy_res {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("stream {}: {err}", final_path.display()));
            }
            if let Err(err) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode)) {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("chmod {}: {err}", tmp_path.display()));
            }
            if let Err(err) = fs::rename(&tmp_path, &final_path) {
                let _ = fs::remove_file(&tmp_path);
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

fn lit_payload_bytes(tree: &Lit) -> u64 {
    match tree {
        Lit::File { contents, .. } => contents.len() as u64,
        Lit::Symlink(target) => target.len() as u64,
        Lit::Dir(entries) => entries.iter().fold(0u64, |acc, (_, child)| {
            acc.saturating_add(lit_payload_bytes(child))
        }),
    }
}

fn tree_disk_bytes(path: &Path, meta: &fs::Metadata) -> u64 {
    if meta.file_type().is_file() || meta.file_type().is_symlink() {
        return meta.len();
    }
    if !meta.file_type().is_dir() {
        return 0;
    }
    let mut sum = 0u64;
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(m) = fs::symlink_metadata(&p) {
            sum = sum.saturating_add(tree_disk_bytes(&p, &m));
        }
    }
    sum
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

    fn publish_file_from_fd(
        &self,
        domain: &str,
        store_path: &str,
        file: &mut File,
        size: u64,
        executable: bool,
        expected_nar_sha256: [u8; 32],
        refs: &[String],
    ) -> Result<(), String> {
        self.publish_streamed_file(
            domain,
            store_path,
            file,
            size,
            executable,
            expected_nar_sha256,
            refs,
        )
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

/// Writer identifier used by `aos-build-broker` when emitting native L0 WAL
/// segments and `TRNPACK` delta packs.
pub const BROKER_WAL_WRITER: &[u8] = b"aos-build-broker";

/// Persistent Ed25519 signing-key filename stored inside a broker WAL root
/// (`0600`).
const BROKER_SIGNER_KEY_FILE: &str = ".broker-signer.key";

/// Maximum retry attempts when appending a WAL segment races with another
/// concurrent broker writing to the same `(domain, writer, seq)` slot.
const MAX_WAL_APPEND_RETRIES: usize = 8;

/// Production [`TerraneCatalogPublisher`] that emits canonical signed
/// `ns = "nix"` [`WalSegment`]s and `TRNPACK` delta packs into a local Terrane
/// [`FsStore`] (`wal_dir`) and/or uploads the verified NAR payload to
/// `terraned`'s domain-partitioned REAPI v2 CAS for L2 cache hits.
#[derive(Clone)]
pub struct TerraneWalCatalogPublisher {
    /// Optional host Terrane [`FsStore`] root receiving signed `ns = "nix"` WAL
    /// segments (`<domain>/wal/aos-build-broker/<seq20>.wal`) and `TRNPACK`
    /// delta packs (`<domain>/wal/aos-build-broker/packs/...`).
    pub wal_dir: Option<PathBuf>,
    /// Optional upstream `terraned` REAPI v2 client receiving verified NAR blobs.
    pub reapi: Option<Arc<dyn ReapiUpstreamClient>>,
}

impl TerraneWalCatalogPublisher {
    /// Creates a new publisher with optional local Terrane WAL store directory
    /// and optional `terraned` REAPI v2 upstream.
    #[must_use]
    pub fn new(wal_dir: Option<PathBuf>, reapi: Option<Arc<dyn ReapiUpstreamClient>>) -> Self {
        Self { wal_dir, reapi }
    }

    async fn publish_to_wal_store(root: &Path, promoted: &PromotedOutput) -> Result<(), String> {
        let domain = parse_terrane_domain(&promoted.domain)?;
        let signing_key = load_or_create_broker_signing_key(root)?;
        let signer_pub = signing_key.verifying_key().to_bytes().to_vec();

        let store = FsStore::open(root)
            .map_err(|e| format!("open Terrane WAL FsStore {}: {e}", root.display()))?;
        let catalog_id = ensure_store_catalog_id(&store).await?;

        // Chunk the verified NAR and canonical `NixBindingPayload` into raw
        // `TRNPACK` data (`Kind::Chunk`) and metadata (`Kind::Manifest`) bodies.
        let mut seen_objects = BTreeSet::new();
        let mut chunk_bodies = Vec::new();
        let mut meta_bodies = Vec::new();

        let nar_ref = store_blob_into_bodies(
            &promoted.nar_bytes,
            &mut seen_objects,
            &mut chunk_bodies,
            &mut meta_bodies,
        )?;
        let payload = NixBindingPayload {
            store_path: promoted.nix_binding.store_path.clone(),
            narinfo: promoted.nix_binding.narinfo.clone(),
            refs: promoted.nix_binding.refs.clone(),
            nar_content_ref: nar_ref,
        };
        let payload_bytes = payload
            .encode()
            .map_err(|e| format!("encode NixBindingPayload CBOR: {e}"))?;
        let payload_ref = store_blob_into_bodies(
            &payload_bytes,
            &mut seen_objects,
            &mut chunk_bodies,
            &mut meta_bodies,
        )?;

        // Crash-safe publication order: write immutable delta packs + sibling
        // `.idx` files first, then commit the signed `WalSegment`.
        let codec = HardenedZstdCodec::default();
        let mut delta_packs = Vec::new();
        write_wal_delta_packs_async(
            &store,
            &domain,
            BROKER_WAL_WRITER,
            chunk_bodies,
            &codec,
            &mut delta_packs,
        )
        .await?;
        write_wal_delta_packs_async(
            &store,
            &domain,
            BROKER_WAL_WRITER,
            meta_bodies,
            &codec,
            &mut delta_packs,
        )
        .await?;

        let meta_digest = nix_binding_metadata_digest(
            &promoted.nix_binding.store_path,
            &promoted.nix_binding.narinfo,
            &promoted.nix_binding.refs,
        );
        let wal_meta = NixBindingWalMeta {
            payload_content_ref: payload_ref,
            nar_content_ref: nar_ref,
            metadata_digest: meta_digest,
        }
        .encode()
        .map_err(|e| format!("encode NixBindingWalMeta CBOR: {e}"))?;

        let entries = vec![WalEntry {
            ns: NIX_NAMESPACE.to_vec(),
            key: promoted.nix_binding.store_path.hash.clone(),
            content_id: promoted.wal_entry.content_id,
            metadata: wal_meta,
            attested_at: promoted.wal_entry.attested_at,
            kind: EntryKind::Live,
        }];
        let entries_root =
            merkle_root(&entries).map_err(|e| format!("compute WAL entries merkle root: {e}"))?;

        let all_pat = Pattern::parse(b"**").ok_or_else(|| "parse wildcard pattern".to_string())?;
        #[allow(clippy::disallowed_methods)]
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let token = issue_token_ed25519(
            &signing_key,
            RootBlock {
                subject: BROKER_WAL_WRITER.to_vec(),
                grants: vec![Grant {
                    domain: domain.clone(),
                    pattern: all_pat,
                    verbs: vec![Verb::Read, Verb::Fork, Verb::Commit, Verb::Tag, Verb::Admin],
                }],
                expiry: now_secs
                    .max(promoted.wal_entry.attested_at)
                    .saturating_add(3600),
                holder: signer_pub.clone(),
                claims: vec![(WRITER_ID_CLAIM_KEY.to_vec(), BROKER_WAL_WRITER.to_vec())],
            },
        )
        .map_err(|e| format!("issue broker WAL token: {e}"))?;

        for _ in 0..MAX_WAL_APPEND_RETRIES {
            let (next_seq, prev_hash, base_l1_epoch) =
                read_wal_head_async(&store, &domain, &catalog_id, BROKER_WAL_WRITER).await?;

            let mut seg = WalSegment {
                header: SegmentHeader {
                    catalog_id: catalog_id.clone(),
                    domain: domain.clone(),
                    writer_id: BROKER_WAL_WRITER.to_vec(),
                    seq: next_seq,
                    prev_wal_hash: prev_hash,
                    base_l1_epoch,
                    delta_packs: delta_packs.clone(),
                    token: token.clone(),
                    segment_merkle_root: entries_root,
                    filter_summary: Vec::new(),
                    signer: signer_pub.clone(),
                    signature: Vec::new(),
                },
                entries: entries.clone(),
            };
            let seg_pre = segment_preimage(&seg.header)
                .map_err(|e| format!("build WAL header preimage: {e}"))?;
            seg.header.signature = Ed25519StrictScheme
                .sign(&signing_key.to_bytes(), &seg_pre)
                .map_err(|e| format!("sign WAL segment: {e}"))?;
            let seg_bytes = seg
                .encode()
                .map_err(|e| format!("encode WAL segment: {e}"))?;

            let wal_key = WalKey::Segment {
                domain: domain.clone(),
                writer: BROKER_WAL_WRITER.to_vec(),
                seq: next_seq,
            }
            .render()
            .map_err(|e| format!("render WAL segment key: {e}"))?;

            match store
                .create(&wal_key, Bytes::from(seg_bytes))
                .await
                .map_err(|e| format!("create WAL segment `{wal_key}`: {e}"))?
            {
                CreateOutcome::Created { .. } => return Ok(()),
                CreateOutcome::Taken => continue,
            }
        }

        Err(format!(
            "exceeded {MAX_WAL_APPEND_RETRIES} WAL append retries for domain `{}`",
            promoted.domain
        ))
    }
}

impl TerraneCatalogPublisher for TerraneWalCatalogPublisher {
    fn publish_promoted<'a>(&'a self, promoted: &'a PromotedOutput) -> CatalogPublishFuture<'a> {
        Box::pin(async move {
            if let Some(root) = &self.wal_dir {
                Self::publish_to_wal_store(root, promoted).await?;
            }

            if let Some(reapi) = &self.reapi {
                let nar_digest = sha256_proto_digest(&promoted.nar_bytes);
                reapi
                    .put_blob(
                        &promoted.domain,
                        nar_digest,
                        Bytes::from(promoted.nar_bytes.clone()),
                    )
                    .await
                    .map_err(|e| format!("publish NAR to Terrane REAPI CAS: {e}"))?;
            }

            Ok(())
        })
    }
}

fn parse_terrane_domain(domain: &str) -> Result<Domain, String> {
    if domain == "public" {
        return Ok(Domain::Public);
    }
    if let Some(rest) = domain.strip_prefix("private/") {
        return Domain::private_from_str(rest).map_err(|e| format!("invalid private domain: {e}"));
    }
    Err(format!(
        "invalid Terrane disclosure domain `{domain}` (expected `public` or `private/<name>`)"
    ))
}

fn fill_os_random(buf: &mut [u8]) -> Result<(), String> {
    let mut urandom = File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom: {e}"))?;
    urandom
        .read_exact(buf)
        .map_err(|e| format!("read /dev/urandom: {e}"))
}

fn random_nonce() -> Result<[u8; NONCE_BYTES], String> {
    let mut nonce = [0u8; NONCE_BYTES];
    fill_os_random(&mut nonce)?;
    Ok(nonce)
}

fn load_or_create_broker_signing_key(wal_dir: &Path) -> Result<SigningKey, String> {
    fs::create_dir_all(wal_dir)
        .map_err(|e| format!("mkdir WAL store {}: {e}", wal_dir.display()))?;
    let key_path = wal_dir.join(BROKER_SIGNER_KEY_FILE);
    match fs::read(&key_path) {
        Ok(raw) => {
            let seed: [u8; 32] = raw.as_slice().try_into().map_err(|_| {
                format!(
                    "corrupt broker WAL signer key {} (expected 32 bytes, got {})",
                    key_path.display(),
                    raw.len()
                )
            })?;
            return Ok(SigningKey::from_bytes(&seed));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "read broker WAL signer key {}: {err}",
                key_path.display()
            ));
        }
    }

    let mut seed = [0u8; 32];
    fill_os_random(&mut seed)?;
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&key_path)
    {
        Ok(mut file) => {
            let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
            file.write_all(&seed)
                .map_err(|e| format!("write broker WAL signer key {}: {e}", key_path.display()))?;
            file.sync_all()
                .map_err(|e| format!("sync broker WAL signer key {}: {e}", key_path.display()))?;
            Ok(SigningKey::from_bytes(&seed))
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let raw = fs::read(&key_path).map_err(|e| {
                format!("re-read broker WAL signer key {}: {e}", key_path.display())
            })?;
            let existing: [u8; 32] = raw.as_slice().try_into().map_err(|_| {
                format!(
                    "corrupt broker WAL signer key {} (expected 32 bytes, got {})",
                    key_path.display(),
                    raw.len()
                )
            })?;
            Ok(SigningKey::from_bytes(&existing))
        }
        Err(err) => Err(format!(
            "create broker WAL signer key {}: {err}",
            key_path.display()
        )),
    }
}

async fn ensure_store_catalog_id(store: &FsStore) -> Result<Vec<u8>, String> {
    let store_key = StoreKey::Store
        .render()
        .map_err(|e| format!("render STORE key: {e}"))?;
    if let Some(got) = store
        .get(&store_key)
        .await
        .map_err(|e| format!("read STORE record: {e}"))?
    {
        let rec =
            StoreRecord::decode(&got.value).map_err(|e| format!("decode STORE record: {e}"))?;
        return Ok(rec.catalog_id().to_vec());
    }

    let fresh = StoreRecord::new(random_nonce()?);
    let encoded = fresh
        .encode()
        .map_err(|e| format!("encode STORE record: {e}"))?;
    match store
        .create(&store_key, Bytes::from(encoded))
        .await
        .map_err(|e| format!("create STORE record: {e}"))?
    {
        CreateOutcome::Created { .. } => Ok(fresh.catalog_id().to_vec()),
        CreateOutcome::Taken => {
            let got = store
                .get(&store_key)
                .await
                .map_err(|e| format!("re-read STORE record after race: {e}"))?
                .ok_or_else(|| "STORE record missing after CreateOutcome::Taken".to_string())?;
            let rec =
                StoreRecord::decode(&got.value).map_err(|e| format!("decode STORE record: {e}"))?;
            Ok(rec.catalog_id().to_vec())
        }
    }
}

async fn load_latest_manifest_async(
    store: &FsStore,
    domain: &Domain,
    catalog_id: &[u8],
) -> Result<Option<Manifest>, String> {
    let dom_str = domain.render().map_err(|e| format!("render domain: {e}"))?;
    let snap_prefix = format!("{dom_str}/provenance/snapshots/");
    let snap_entries = store
        .list_prefix(&snap_prefix)
        .await
        .map_err(|e| format!("list snapshots `{snap_prefix}`: {e}"))?;
    let mut snapshot_slots: BTreeSet<(u64, u64)> = BTreeSet::new();
    for entry in snap_entries {
        if let Ok(CatalogKey::Snapshot {
            domain: snap_dom,
            epoch,
            seq,
        }) = CatalogKey::parse(&entry.key)
            && &snap_dom == domain
        {
            snapshot_slots.insert((epoch, seq));
        }
    }

    let manifest_prefix = format!("{dom_str}/manifests/");
    let manifest_entries = store
        .list_prefix(&manifest_prefix)
        .await
        .map_err(|e| format!("list manifests `{manifest_prefix}`: {e}"))?;
    let mut keyed: Vec<(Vec<u8>, Manifest)> = Vec::new();
    for entry in manifest_entries {
        if matches!(
            CatalogKey::parse(&entry.key),
            Ok(CatalogKey::Manifest { .. })
        ) && let Some(got) = store
            .get(&entry.key)
            .await
            .map_err(|e| format!("read manifest `{}`: {e}", entry.key))?
            && let Ok(m) = Manifest::decode(&got.value)
        {
            keyed.push((entry.key.into_bytes(), m));
        }
    }
    Ok(resolve_latest_manifest_keyed(
        catalog_id,
        domain,
        |m| snapshot_slots.contains(&(m.compactor_epoch, m.seq)),
        None,
        &keyed,
    ))
}

async fn read_wal_head_async(
    store: &FsStore,
    domain: &Domain,
    catalog_id: &[u8],
    writer_id: &[u8],
) -> Result<(u64, Digest, u64), String> {
    let dom_str = domain.render().map_err(|e| format!("render domain: {e}"))?;
    let writer_str =
        std::str::from_utf8(writer_id).map_err(|e| format!("invalid writer UTF-8: {e}"))?;
    let prefix = format!("{dom_str}/wal/{writer_str}/");
    let entries = store
        .list_prefix(&prefix)
        .await
        .map_err(|e| format!("list WAL `{prefix}`: {e}"))?;
    let mut highest: Option<(u64, String)> = None;
    for entry in entries {
        if let Ok(WalKey::Segment { writer, seq, .. }) = WalKey::parse(&entry.key)
            && writer.as_slice() == writer_id
            && highest.as_ref().is_none_or(|(best, _)| seq > *best)
        {
            highest = Some((seq, entry.key));
        }
    }

    let latest_manifest = load_latest_manifest_async(store, domain, catalog_id).await?;
    let base_l1_epoch = latest_manifest.as_ref().map_or(0, |m| m.seq);
    let wm = latest_manifest
        .as_ref()
        .map_or(Watermark::EMPTY, |m| m.watermark_of(writer_id));

    if let Some((seq, key)) = highest
        && seq >= wm.seq
    {
        let Some(got) = store
            .get(&key)
            .await
            .map_err(|e| format!("read WAL segment `{key}`: {e}"))?
        else {
            return Err(format!("WAL segment `{key}` disappeared"));
        };
        let seg = WalSegment::decode(&got.value)
            .map_err(|e| format!("decode WAL segment `{key}`: {e}"))?;
        let prev_hash = segment_hash(&seg).map_err(|e| format!("hash WAL segment `{key}`: {e}"))?;
        return Ok((seq.saturating_add(1), prev_hash, base_l1_epoch));
    }
    if wm.seq > 0 {
        return Ok((wm.seq.saturating_add(1), wm.wal_hash, base_l1_epoch));
    }
    Ok((1, GENESIS_HASH, base_l1_epoch))
}

fn store_blob_into_bodies(
    raw: &[u8],
    seen_objects: &mut BTreeSet<Digest>,
    chunk_bodies: &mut Vec<PackBody>,
    meta_bodies: &mut Vec<PackBody>,
) -> Result<ContentRef, String> {
    let (cref, objects) = store_file(raw).map_err(|e| format!("chunk Terrane payload: {e}"))?;
    for obj in objects {
        if !seen_objects.insert(obj.id) {
            continue;
        }
        match obj.kind {
            Kind::Chunk => chunk_bodies.push(PackBody::store_raw(Kind::Chunk, obj.body)),
            Kind::Manifest => meta_bodies.push(PackBody::store_raw(Kind::Manifest, obj.body)),
            other => {
                return Err(format!("unexpected content object kind {other:?}"));
            }
        }
    }
    Ok(cref)
}

async fn write_wal_delta_packs_async(
    store: &FsStore,
    domain: &Domain,
    writer: &[u8],
    bodies: Vec<PackBody>,
    codec: &HardenedZstdCodec,
    delta_packs_out: &mut Vec<(Digest, Vec<u8>)>,
) -> Result<(), String> {
    if bodies.is_empty() {
        return Ok(());
    }

    let mut batch: Vec<PackBody> = Vec::new();
    let mut batch_bytes: u64 = 0;

    for body in bodies {
        let len = body.stored.len() as u64;
        if !batch.is_empty() && batch_bytes.saturating_add(len) >= SEAL_AT {
            let sealed = std::mem::take(&mut batch);
            batch_bytes = 0;
            write_single_wal_delta_pack_async(
                store,
                domain,
                writer,
                sealed,
                codec,
                delta_packs_out,
            )
            .await?;
        }
        batch_bytes = batch_bytes.saturating_add(len);
        batch.push(body);
    }

    if !batch.is_empty() {
        write_single_wal_delta_pack_async(store, domain, writer, batch, codec, delta_packs_out)
            .await?;
    }
    Ok(())
}

async fn write_single_wal_delta_pack_async(
    store: &FsStore,
    domain: &Domain,
    writer: &[u8],
    bodies: Vec<PackBody>,
    codec: &HardenedZstdCodec,
    delta_packs_out: &mut Vec<(Digest, Vec<u8>)>,
) -> Result<(), String> {
    let pack_bytes =
        close_pack(bodies).ok_or_else(|| "failed to close WAL delta pack".to_string())?;
    let pack_id = object_id(Kind::Pack, &pack_bytes);
    let pack_index = PackVerifier::verify(pack_id, &pack_bytes, codec)
        .map_err(|e| format!("self-verify WAL delta pack: {e:?}"))?;
    let idx_bytes =
        encode_index(&pack_index).map_err(|e| format!("encode WAL delta pack index: {e:?}"))?;
    let nonce = random_nonce()?;

    let pack_key = WalKey::DeltaPack {
        domain: domain.clone(),
        writer: writer.to_vec(),
        id: pack_id,
        nonce,
    }
    .render()
    .map_err(|e| format!("render WAL delta pack key: {e}"))?;
    let idx_key = WalKey::DeltaIndex {
        domain: domain.clone(),
        writer: writer.to_vec(),
        id: pack_id,
        nonce,
    }
    .render()
    .map_err(|e| format!("render WAL delta index key: {e}"))?;

    match store
        .create(&pack_key, Bytes::from(pack_bytes))
        .await
        .map_err(|e| format!("create WAL delta pack `{pack_key}`: {e}"))?
    {
        CreateOutcome::Created { .. } | CreateOutcome::Taken => {}
    }
    match store
        .create(&idx_key, Bytes::from(idx_bytes))
        .await
        .map_err(|e| format!("create WAL delta index `{idx_key}`: {e}"))?
    {
        CreateOutcome::Created { .. } | CreateOutcome::Taken => {}
    }

    delta_packs_out.push((pack_id, nonce.to_vec()));
    Ok(())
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
    use crate::reapi_grpc::proto::ProtoDigest;
    use crate::reapi_grpc::upstream::MemoryReapiUpstream;
    use terrane_format::manifest::read_file;
    use terrane_pack::{PackScanner, decode_index};

    async fn load_objects_from_delta_packs(
        store: &FsStore,
        domain: &Domain,
        writer: &[u8],
        delta_packs: &[(Digest, Vec<u8>)],
    ) -> BTreeMap<Digest, Vec<u8>> {
        let codec = HardenedZstdCodec::default();
        let mut objects = BTreeMap::new();
        for (pack_id, nonce_vec) in delta_packs {
            let nonce: [u8; NONCE_BYTES] = nonce_vec.as_slice().try_into().unwrap();
            let pack_key = WalKey::DeltaPack {
                domain: domain.clone(),
                writer: writer.to_vec(),
                id: *pack_id,
                nonce,
            }
            .render()
            .unwrap();
            let idx_key = WalKey::DeltaIndex {
                domain: domain.clone(),
                writer: writer.to_vec(),
                id: *pack_id,
                nonce,
            }
            .render()
            .unwrap();

            let pack_got = store
                .get(&pack_key)
                .await
                .unwrap()
                .expect("delta pack must exist in FsStore");
            let idx_got = store
                .get(&idx_key)
                .await
                .unwrap()
                .expect("delta pack .idx must exist in FsStore");

            let verified_idx = PackVerifier::verify(*pack_id, &pack_got.value, &codec).unwrap();
            let decoded_idx = decode_index(&idx_got.value).unwrap();
            assert_eq!(verified_idx, decoded_idx);

            for body in PackScanner::scan(&pack_got.value).unwrap() {
                assert_eq!(object_id(body.kind, &body.stored), body.id);
                objects.insert(body.id, body.stored);
            }
        }
        objects
    }

    #[tokio::test]
    async fn terrane_wal_catalog_publisher_emits_signed_nix_wal_segments_and_delta_packs() {
        let dir = tempfile::tempdir().unwrap();
        let out_dir = dir.path().join("out");
        fs::create_dir_all(&out_dir).unwrap();
        let dep_path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-glibc-2.40";
        let out_path = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-hello-1.0";
        fs::write(out_dir.join("hello"), format!("ref={dep_path}\n")).unwrap();

        let mut allowed_refs = BTreeSet::new();
        allowed_refs.insert(dep_path.to_string());
        let mut ref_nar_hashes = BTreeMap::new();
        let dep_digest = Digest::new([0x42; 32]);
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

        // 1. Verify persistent `0600` Ed25519 signer key and `STORE` record.
        let key_path = wal_dir.join(BROKER_SIGNER_KEY_FILE);
        assert_eq!(fs::metadata(&key_path).unwrap().mode() & 0o777, 0o600);
        let raw_seed = fs::read(&key_path).unwrap();
        assert_eq!(raw_seed.len(), 32);
        let expected_signer = SigningKey::from_bytes(raw_seed.as_slice().try_into().unwrap())
            .verifying_key()
            .to_bytes()
            .to_vec();

        let store = FsStore::open(&wal_dir).unwrap();
        let store_rec_bytes = store
            .get(&StoreKey::Store.render().unwrap())
            .await
            .unwrap()
            .expect("STORE record must exist");
        let store_rec = StoreRecord::decode(&store_rec_bytes.value).unwrap();

        // 2. Verify signed `WalSegment` #1 under `private/acme/wal/aos-build-broker/`.
        let domain = Domain::private_from_str("acme").unwrap();
        let seg1_key = WalKey::Segment {
            domain: domain.clone(),
            writer: BROKER_WAL_WRITER.to_vec(),
            seq: 1,
        }
        .render()
        .unwrap();
        let seg1_got = store
            .get(&seg1_key)
            .await
            .unwrap()
            .expect("WAL segment 1 must exist");
        let seg1 = WalSegment::decode(&seg1_got.value).unwrap();
        assert_eq!(seg1.header.catalog_id, store_rec.catalog_id());
        assert_eq!(seg1.header.domain, domain);
        assert_eq!(seg1.header.writer_id, BROKER_WAL_WRITER);
        assert_eq!(seg1.header.seq, 1);
        assert_eq!(seg1.header.prev_wal_hash, GENESIS_HASH);
        assert_eq!(seg1.header.signer, expected_signer);
        assert_eq!(
            merkle_root(&seg1.entries).unwrap(),
            seg1.header.segment_merkle_root
        );
        let pre1 = segment_preimage(&seg1.header).unwrap();
        assert!(Ed25519StrictScheme.verify(&seg1.header.signer, &pre1, &seg1.header.signature));
        assert_eq!(seg1.entries.len(), 1);
        let entry1 = &seg1.entries[0];
        assert_eq!(entry1.ns, NIX_NAMESPACE);
        assert_eq!(entry1.key, promoted.nix_binding.store_path.hash);
        assert_eq!(entry1.kind, EntryKind::Live);
        assert_eq!(entry1.attested_at, 1_750_000_000);
        assert_eq!(entry1.content_id, promoted.wal_entry.content_id);

        // 3. Verify delta pack + `.idx` decode back to exact `NixBindingPayload` and NAR bytes.
        assert!(!seg1.header.delta_packs.is_empty());
        let objects1 = load_objects_from_delta_packs(
            &store,
            &domain,
            BROKER_WAL_WRITER,
            &seg1.header.delta_packs,
        )
        .await;
        let wal_meta1 = NixBindingWalMeta::decode(&entry1.metadata).unwrap();
        let payload_bytes1 = read_file(
            |id| objects1.get(id).cloned(),
            &wal_meta1.payload_content_ref,
        )
        .unwrap();
        let payload1 = NixBindingPayload::decode(&payload_bytes1).unwrap();
        assert_eq!(payload1.store_path, promoted.nix_binding.store_path);
        assert_eq!(payload1.narinfo, promoted.nix_binding.narinfo);
        assert_eq!(payload1.refs, promoted.nix_binding.refs);
        assert_eq!(payload1.nar_content_ref, wal_meta1.nar_content_ref);
        let decoded_nar1 =
            read_file(|id| objects1.get(id).cloned(), &payload1.nar_content_ref).unwrap();
        assert_eq!(decoded_nar1, promoted.nar_bytes);

        // 4. Publish a second, multi-chunk (>300 KiB) output to verify WAL chaining
        //    (`seq = 2`, `prev_wal_hash == segment_hash(seg1)`), key reuse, and
        //    data + metadata manifest delta packs.
        let out_dir2 = dir.path().join("out2");
        fs::create_dir_all(&out_dir2).unwrap();
        let large_bytes: Vec<u8> = (0..(320 * 1024))
            .map(|i| u8::try_from((i * 31 + (i >> 8)) & 0xff).unwrap())
            .collect();
        fs::write(out_dir2.join("big.bin"), &large_bytes).unwrap();
        let out_path2 = "/nix/store/cccccccccccccccccccccccccccccccc-big-1.0";
        let promoted2 = promote_output(PromoteRequest {
            output_dir: &out_dir2,
            store_path: out_path2,
            output_domain: "private/acme",
            target_domain: "private/acme",
            selector_tier: "ci-main",
            allowed_refs: &BTreeSet::new(),
            ref_nar_hashes: &BTreeMap::new(),
            fod_hash: None,
            attested_at: 1_750_000_005,
            max_bytes: DEFAULT_MAX_PROMOTE_BYTES,
        })
        .unwrap();
        publisher.publish_promoted(&promoted2).await.unwrap();

        let seg2_key = WalKey::Segment {
            domain: domain.clone(),
            writer: BROKER_WAL_WRITER.to_vec(),
            seq: 2,
        }
        .render()
        .unwrap();
        let seg2 = WalSegment::decode(&store.get(&seg2_key).await.unwrap().unwrap().value).unwrap();
        assert_eq!(seg2.header.seq, 2);
        assert_eq!(seg2.header.prev_wal_hash, segment_hash(&seg1).unwrap());
        assert_eq!(seg2.header.signer, expected_signer);
        assert_eq!(
            merkle_root(&seg2.entries).unwrap(),
            seg2.header.segment_merkle_root
        );
        let pre2 = segment_preimage(&seg2.header).unwrap();
        assert!(Ed25519StrictScheme.verify(&seg2.header.signer, &pre2, &seg2.header.signature));
        // Multi-chunk NAR requires both a data delta pack (`Kind::Chunk`) and a
        // metadata delta pack (`Kind::Manifest`).
        assert_eq!(seg2.header.delta_packs.len(), 2);
        let objects2 = load_objects_from_delta_packs(
            &store,
            &domain,
            BROKER_WAL_WRITER,
            &seg2.header.delta_packs,
        )
        .await;
        let wal_meta2 = NixBindingWalMeta::decode(&seg2.entries[0].metadata).unwrap();
        assert!(matches!(wal_meta2.nar_content_ref, ContentRef::Chunked(_)));
        let payload_bytes2 = read_file(
            |id| objects2.get(id).cloned(),
            &wal_meta2.payload_content_ref,
        )
        .unwrap();
        let payload2 = NixBindingPayload::decode(&payload_bytes2).unwrap();
        let decoded_nar2 =
            read_file(|id| objects2.get(id).cloned(), &payload2.nar_content_ref).unwrap();
        assert_eq!(decoded_nar2, promoted2.nar_bytes);

        // 5. Verify NAR blob is stored strictly in "private/acme" REAPI CAS (not "public"),
        //    and the retired `aos-nix-binding:v1:*` ActionCache shim is NOT written.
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
        let legacy_key = format!("aos-nix-binding:v1:{}", promoted.store_path);
        let legacy_digest = ProtoDigest {
            hash: hex::encode(Sha256::digest(legacy_key.as_bytes())),
            size_bytes: i64::try_from(legacy_key.len()).unwrap(),
        };
        assert!(
            reapi
                .get_action_result_raw("private/acme", legacy_digest)
                .await
                .unwrap()
                .is_none(),
            "retired aos-nix-binding:v1:* ActionCache entry must not be written"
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

    #[test]
    fn broker_store_publisher_enforces_byte_and_entry_quotas() {
        let dir = tempfile::tempdir().unwrap();
        let store_root = dir.path().join("broker-store");
        let publisher = HostBrokerStorePublisher::new(store_root.clone(), None).with_quotas(256, 2);

        let p1 = "/nix/store/11111111111111111111111111111111-quota-a";
        let p2 = "/nix/store/22222222222222222222222222222222-quota-b";
        let p3 = "/nix/store/33333333333333333333333333333333-quota-c";
        let huge = "/nix/store/44444444444444444444444444444444-quota-huge";

        // Single entry exceeding `max_store_bytes` is rejected fail-closed.
        let err = publisher
            .publish_file("public", huge, &vec![b'z'; 300], &[])
            .unwrap_err();
        assert!(
            err.contains("byte quota"),
            "expected quota rejection, got: {err}"
        );

        // Publishing 3 entries with `max_store_entries = 2` evicts the oldest entry.
        publisher
            .publish_file("public", p1, &[b'a'; 80], &[])
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(15));
        publisher
            .publish_file("public", p2, &[b'b'; 80], &[])
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(15));
        publisher
            .publish_file("public", p3, &[b'c'; 80], &[])
            .unwrap();

        let pub_dir = store_root.join("public");
        assert!(
            !pub_dir
                .join("11111111111111111111111111111111-quota-a")
                .exists(),
            "oldest entry must be evicted when entry cap is exceeded"
        );
        assert!(
            pub_dir
                .join("22222222222222222222222222222222-quota-b")
                .exists()
        );
        assert!(
            pub_dir
                .join("33333333333333333333333333333333-quota-c")
                .exists()
        );

        // Also test byte cap eviction when a 200-byte entry forces eviction of p2 & p3.
        let p4 = "/nix/store/55555555555555555555555555555555-quota-d";
        publisher
            .publish_file("public", p4, &[b'd'; 200], &[])
            .unwrap();
        assert!(
            pub_dir
                .join("55555555555555555555555555555555-quota-d")
                .exists()
        );
        assert!(
            !pub_dir
                .join("22222222222222222222222222222222-quota-b")
                .exists(),
            "older entries must be evicted to stay within max_store_bytes"
        );

        // Also verify `publish_file_from_fd` streams cleanly without full buffering.
        let streamed_payload = b"streamed-file-contents";
        let streamed_nar = terrane_nar::encode(&terrane_nar::Lit::File {
            executable: true,
            contents: streamed_payload.to_vec(),
        });
        let streamed_nar_sha256: [u8; 32] = Sha256::digest(&streamed_nar).into();
        let mut tmp_file = tempfile::tempfile().unwrap();
        tmp_file.write_all(streamed_payload).unwrap();
        std::io::Seek::seek(&mut tmp_file, io::SeekFrom::Start(0)).unwrap();
        let p5 = "/nix/store/66666666666666666666666666666666-streamed";
        publisher
            .publish_file_from_fd(
                "public",
                p5,
                &mut tmp_file,
                streamed_payload.len() as u64,
                true,
                streamed_nar_sha256,
                &[],
            )
            .unwrap();
        let staged = pub_dir.join("66666666666666666666666666666666-streamed");
        assert_eq!(std::fs::read(&staged).unwrap(), streamed_payload);
    }
}
