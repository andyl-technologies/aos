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
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, chown};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aos_sandbox_core::init_proto::{DEFAULT_LIMIT, Reply, exit_status};
use aos_sandbox_core::layout::{Item, STATE_ROOT, sandbox_dir};
use aos_sandbox_core::spec::valid_store_path;
use aos_sandbox_core::wire::MAX_FRAME;
use bytes::Bytes;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use terrane_sdk::surfaces::nix::{
    DEFAULT_NIX_STORE_DIR, NarNode, NixBindingSpec, NixStorePath, encode_nix_base32,
};
use terrane_sdk::{
    ClientBuilder, Credentials, DirectStoreSpec, Domain, FreshnessPolicy, SigningKeyFile,
    SnapshotTrust, TrustPolicy, WriteCapability, WriterId,
};

use crate::drv::{Derivation, WorkerLimits, extract_store_path_root, valid_output_name};
use crate::nix_wire::{
    BuildExecuteFuture, BuildExecutionOutcome, BuildExecutionRequest, BuildExecutor, BuildStatus,
    NixWireError, StorePublisher,
};
use crate::promote::{
    DEFAULT_MAX_PROMOTE_BYTES, PromoteError, PromoteRequest, PromotedOutput,
    StreamedPromotedOutput, build_catalog_binding_from_nar, enforce_output_reference_checks,
    parse_output_reference_checks, promote_output_streaming, scan_output_tree_under_anchor,
    serialize_canonical_nar,
};
use crate::reapi_grpc::proto::ProtoDigest;
use crate::reapi_grpc::upstream::{ReapiUpstreamClient, ReapiUpstreamError, sha256_proto_digest};
use crate::scope::{ScopedPathInfo, SessionStoreEntry, domain_store_slug};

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

/// Cross-process exclusive `flock(2)` guard on `<domain_dir>/.quota.lock`
/// serializing quota accounting, eviction, and atomic renames across multiple
/// concurrent `aos-build-broker` processes sharing `.broker-store/`.
struct DomainStoreLock {
    _file: File,
}

impl DomainStoreLock {
    fn lock_exclusive(domain_dir: &Path) -> Result<Self, String> {
        let lock_path = domain_dir.join(".quota.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|e| format!("open {}: {e}", lock_path.display()))?;
        loop {
            // SAFETY: `file` is a valid open file descriptor held for the lifetime of `Self`.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc == 0 {
                return Ok(Self { _file: file });
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(format!("flock {}: {err}", lock_path.display()));
            }
        }
    }
}

/// Staged output produced during Phase 1 of [`SandboxDaemonBuildExecutor`]
/// promotion before policy checks (Phase 2) and atomic commit (Phase 3).
///
/// Dropping an uncommitted [`StagedStreamedOutput`] automatically removes its
/// temporary staging path so failed multi-output builds leave zero residue.
pub struct StagedStreamedOutput {
    /// Verified metadata and digests produced by [`promote_output_streaming`].
    pub streamed: StreamedPromotedOutput,
    domain_dir: PathBuf,
    name: String,
    final_path: PathBuf,
    tmp_path: Option<PathBuf>,
    committed: bool,
}

impl StagedStreamedOutput {
    /// Returns the verified on-disk path for this output (the committed final
    /// path once published, or the staged temporary path before commit).
    #[must_use]
    pub fn disk_path(&self) -> &Path {
        if !self.committed
            && let Some(ref tmp) = self.tmp_path
        {
            return tmp.as_path();
        }
        self.final_path.as_path()
    }
}

impl Drop for StagedStreamedOutput {
    fn drop(&mut self) {
        if !self.committed
            && let Some(tmp) = self.tmp_path.take()
        {
            let _ = remove_path_any(&tmp);
        }
    }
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

    /// Configures maximum total bytes and maximum entry count retained per
    /// disclosure domain subdirectory under `.broker-store/`.
    #[must_use]
    pub const fn with_quotas(mut self, max_store_bytes: u64, max_store_entries: usize) -> Self {
        self.max_store_bytes = max_store_bytes;
        self.max_store_entries = max_store_entries;
        self
    }

    fn enforce_domain_store_quota(
        &self,
        domain_dir: &Path,
        incoming_bytes: u64,
        incoming_entries: usize,
        protected_paths: &[&Path],
    ) -> Result<(), String> {
        if self.max_store_entries == 0 || incoming_entries > self.max_store_entries {
            return Err(format!(
                "incoming entry count {incoming_entries} exceeds per-domain broker store entry quota {}",
                self.max_store_entries
            ));
        }
        if incoming_bytes > self.max_store_bytes {
            return Err(format!(
                "output size {incoming_bytes} exceeds broker store byte quota {}",
                self.max_store_bytes
            ));
        }
        let Ok(entries) = fs::read_dir(domain_dir) else {
            return Ok(());
        };

        let mut existing: Vec<(SystemTime, u64, PathBuf, PathBuf)> = Vec::new();
        let mut total_bytes = 0u64;
        for item in entries.flatten() {
            let name_os = item.file_name();
            let Some(name_str) = name_os.to_str() else {
                continue;
            };
            if name_str.starts_with('.') {
                continue;
            }
            let item_path = item.path();
            if protected_paths.contains(&item_path.as_path()) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&item_path) else {
                continue;
            };
            let size = tree_disk_bytes(&item_path, &meta);
            let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
            let refs_sidecar = domain_dir.join(format!(".{name_str}.refs"));
            total_bytes = total_bytes.saturating_add(size);
            existing.push((mtime, size, item_path, refs_sidecar));
        }

        let mut total_entries = existing.len();
        if total_entries.saturating_add(incoming_entries) <= self.max_store_entries
            && total_bytes.saturating_add(incoming_bytes) <= self.max_store_bytes
        {
            return Ok(());
        }

        // Evict oldest entries strictly within this disclosure domain until
        // incoming entries fit within both per-domain quotas.
        existing.sort_by_key(|(mtime, _, _, _)| *mtime);
        for (_, size, entry_path, refs_sidecar) in existing {
            if total_entries.saturating_add(incoming_entries) <= self.max_store_entries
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

        if total_entries.saturating_add(incoming_entries) > self.max_store_entries
            || total_bytes.saturating_add(incoming_bytes) > self.max_store_bytes
        {
            return Err(format!(
                "broker store quota exceeded (entries={total_entries}+{incoming_entries}/{}, bytes={total_bytes}+{incoming_bytes}/{})",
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
        let tree = NarNode::File {
            executable: false,
            contents: bytes.to_vec(),
        };
        let nar = serialize_canonical_nar(&tree).map_err(|e| e.to_string())?;
        let expected_nar_sha256: [u8; 32] = Sha256::digest(&nar).into();
        self.publish_verified_output(domain, store_path, &tree, expected_nar_sha256, refs)
    }

    /// Materializes a verified in-memory [`NarNode`] output tree directly into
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
        tree: &NarNode,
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
            let _flock = DomainStoreLock::lock_exclusive(&domain_dir)?;
            if fs::symlink_metadata(&final_path).is_ok() {
                verify_existing_entry_nar_hash(&domain_dir, name, store_path, expected_nar_sha256)?;
            } else {
                let incoming_bytes = lit_payload_bytes(tree);
                self.enforce_domain_store_quota(&domain_dir, incoming_bytes, 1, &[&final_path])?;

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
            let _flock = DomainStoreLock::lock_exclusive(&domain_dir)?;
            if fs::symlink_metadata(&final_path).is_ok() {
                verify_existing_entry_nar_hash(&domain_dir, name, store_path, expected_nar_sha256)?;
            } else {
                self.enforce_domain_store_quota(&domain_dir, size, 1, &[&final_path])?;

                let mode = if executable { 0o555 } else { 0o444 };
                let (tmp_path, mut dst) =
                    create_unique_temp_file(&domain_dir, &format!("stage-{name}"), 0o600).map_err(
                        |e| format!("create temp file in {}: {e}", domain_dir.display()),
                    )?;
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
        }

        self.write_refs_sidecar_if_absent(&domain_dir, name, refs)?;
        self.propagate_to_parent_stage(name, &final_path)?;
        Ok(())
    }

    /// Phase 1 helper: scans and streams a verified build output from
    /// `<anchor_dir>/<rel_components>` via [`promote_output_streaming`] into a
    /// private temporary staging path inside `.broker-store/<domain-slug>/`
    /// without making it visible in `.broker-store` or `parent_store_stage` yet.
    ///
    /// Call [`Self::commit_staged_outputs`] after all multi-output reference
    /// checks pass to atomically publish the full batch under cross-process
    /// `flock` and per-domain quota enforcement.
    ///
    /// # Errors
    /// Returns [`PromoteError`] on confinement, symlink, limit, FOD hash, or I/O failures.
    pub fn stage_streamed_output_under_anchor(
        &self,
        anchor_dir: &Path,
        rel_components: &[&str],
        req: PromoteRequest<'_>,
    ) -> Result<StagedStreamedOutput, PromoteError> {
        if !valid_store_path(req.store_path) {
            return Err(PromoteError::InvalidStorePath {
                path: req.store_path.to_string(),
            });
        }
        let name = store_basename(req.store_path)
            .map_err(PromoteError::Catalog)?
            .to_string();
        let domain_dir = self
            .prepare_domain_dir(req.output_domain)
            .map_err(PromoteError::Catalog)?;
        let final_path = domain_dir.join(&name);

        let tmp_path = unique_temp_path(&domain_dir, &format!("stream-{name}"));
        let has_tmp = fs::symlink_metadata(&final_path).is_err();
        let streamed = {
            let stage_target = if has_tmp {
                Some(tmp_path.as_path())
            } else {
                None
            };
            match promote_output_streaming(anchor_dir, rel_components, req, stage_target) {
                Ok(s) => s,
                Err(err) => {
                    let _ = remove_path_any(&tmp_path);
                    return Err(err);
                }
            }
        };

        Ok(StagedStreamedOutput {
            streamed,
            domain_dir,
            name,
            final_path,
            tmp_path: has_tmp.then_some(tmp_path),
            committed: false,
        })
    }

    /// Phase 3 helper: acquires the in-process mutex and cross-process
    /// `flock(LOCK_EX)` on `<domain_dir>/.quota.lock`, enforces per-domain byte
    /// and entry quotas across the whole batch BEFORE committing any entry,
    /// atomically renames every staged output into `.broker-store/<domain-slug>/`,
    /// writes `.<name>.refs`, and propagates read-only into `parent_store_stage`.
    ///
    /// # Errors
    /// Returns [`PromoteError`] if quota checks, hash consistency verification,
    /// atomic rename, or propagation fails.
    pub fn commit_staged_outputs(
        &self,
        staged: &mut [StagedStreamedOutput],
    ) -> Result<(), PromoteError> {
        if staged.is_empty() {
            return Ok(());
        }
        let domain_dir = staged[0].domain_dir.clone();
        let _quota_guard = self
            .quota_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _flock = DomainStoreLock::lock_exclusive(&domain_dir).map_err(PromoteError::Catalog)?;

        // Check existing-entry NAR consistency and sum quota needs for all new
        // entries BEFORE mutating `.broker-store`.
        let mut incoming_bytes = 0u64;
        let mut incoming_entries = 0usize;
        let mut protected: Vec<PathBuf> = Vec::with_capacity(staged.len());
        for item in staged.iter() {
            protected.push(item.final_path.clone());
            if fs::symlink_metadata(&item.final_path).is_ok() {
                verify_existing_entry_nar_hash(
                    &item.domain_dir,
                    &item.name,
                    &item.streamed.store_path,
                    item.streamed.nar_hash_sha256,
                )
                .map_err(PromoteError::Catalog)?;
            } else {
                incoming_bytes = incoming_bytes.saturating_add(item.streamed.payload_bytes);
                incoming_entries = incoming_entries.saturating_add(1);
            }
        }

        if incoming_entries > 0 {
            let protected_refs: Vec<&Path> = protected.iter().map(PathBuf::as_path).collect();
            self.enforce_domain_store_quota(
                &domain_dir,
                incoming_bytes,
                incoming_entries,
                &protected_refs,
            )
            .map_err(|reason| PromoteError::LimitExceeded { reason })?;
        }

        for item in staged.iter_mut() {
            if let Some(tmp_path) = item.tmp_path.take() {
                if fs::symlink_metadata(&item.final_path).is_ok() {
                    let _ = remove_path_any(&tmp_path);
                    verify_existing_entry_nar_hash(
                        &item.domain_dir,
                        &item.name,
                        &item.streamed.store_path,
                        item.streamed.nar_hash_sha256,
                    )
                    .map_err(PromoteError::Catalog)?;
                } else if let Err(err) = fs::rename(&tmp_path, &item.final_path) {
                    let _ = remove_path_any(&tmp_path);
                    return Err(PromoteError::Io {
                        path: item.final_path.display().to_string(),
                        source: err,
                    });
                }
            }
            item.committed = true;
            self.write_refs_sidecar_if_absent(
                &item.domain_dir,
                &item.name,
                &item.streamed.references,
            )
            .map_err(PromoteError::Catalog)?;
            self.propagate_to_parent_stage(&item.name, &item.final_path)
                .map_err(PromoteError::Catalog)?;
        }

        Ok(())
    }

    /// Streams a verified build output directly from `<anchor_dir>/<rel_components>`
    /// via [`promote_output_streaming`] into `.broker-store/<domain-slug>/<name>`
    /// in bounded `256 KiB` chunks without buffering file payloads or the full
    /// NAR in RAM, then propagates it read-only into `parent_store_stage`.
    ///
    /// # Errors
    /// Returns [`PromoteError`] if streaming promotion, quota checks, atomic
    /// rename, or stage propagation fails.
    pub fn publish_streamed_output_under_anchor(
        &self,
        anchor_dir: &Path,
        rel_components: &[&str],
        req: PromoteRequest<'_>,
    ) -> Result<StreamedPromotedOutput, PromoteError> {
        let mut staged =
            vec![self.stage_streamed_output_under_anchor(anchor_dir, rel_components, req)?];
        self.commit_staged_outputs(&mut staged)?;
        Ok(staged.remove(0).streamed.clone())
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
        if meta.file_type().is_symlink() {
            let target = fs::read_link(src)
                .map_err(|e| format!("readlink broker store entry {}: {e}", src.display()))?;
            std::os::unix::fs::symlink(&target, &dst)
                .map_err(|e| format!("symlink stage entry {}: {e}", dst.display()))?;
            return Ok(());
        }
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

fn lit_payload_bytes(tree: &NarNode) -> u64 {
    match tree {
        NarNode::File { contents, .. } => contents.len() as u64,
        NarNode::Symlink { target } => target.len() as u64,
        NarNode::Dir { entries } => entries.iter().fold(0u64, |acc, (_, child)| {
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

    fn publish_tree(
        &self,
        domain: &str,
        store_path: &str,
        tree: &NarNode,
        expected_nar_sha256: [u8; 32],
        refs: &[String],
    ) -> Result<(), String> {
        self.publish_verified_output(domain, store_path, tree, expected_nar_sha256, refs)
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
/// Implementations persist canonical `ns = "nix"` WAL records and verified NAR
/// blobs into Terrane's domain-partitioned WAL / REAPI CAS without requiring
/// any guest credentials or host `nix-daemon`.
pub trait TerraneCatalogPublisher: Send + Sync {
    /// Publishes a host-verified [`PromotedOutput`] into its disclosure domain.
    fn publish_promoted<'a>(&'a self, promoted: &'a PromotedOutput) -> CatalogPublishFuture<'a>;

    /// Publishes a streaming-verified [`StreamedPromotedOutput`] whose verified
    /// read-only output resides on disk at `staged_path`.
    ///
    /// The default implementation reconstructs a [`PromotedOutput`] from
    /// `staged_path` (verifying its canonical NAR digest against
    /// `streamed.nar_hash_sha256`) and delegates to [`Self::publish_promoted`].
    fn publish_streamed<'a>(
        &'a self,
        streamed: &'a StreamedPromotedOutput,
        staged_path: &'a Path,
    ) -> CatalogPublishFuture<'a> {
        Box::pin(async move {
            let promoted = load_promoted_from_streamed(streamed, staged_path)?;
            self.publish_promoted(&promoted).await
        })
    }
}

/// No-op [`TerraneCatalogPublisher`] used when neither a Terrane WAL directory
/// nor a `terraned` REAPI CAS upstream is configured.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopCatalogPublisher;

impl TerraneCatalogPublisher for NoopCatalogPublisher {
    fn publish_promoted<'a>(&'a self, _promoted: &'a PromotedOutput) -> CatalogPublishFuture<'a> {
        Box::pin(async { Ok(()) })
    }

    fn publish_streamed<'a>(
        &'a self,
        _streamed: &'a StreamedPromotedOutput,
        _staged_path: &'a Path,
    ) -> CatalogPublishFuture<'a> {
        Box::pin(async { Ok(()) })
    }
}

/// Writer identifier used by `aos-build-broker` when emitting native L0 WAL
/// segments and `TRNPACK` delta packs.
pub const BROKER_WAL_WRITER: &str = "aos-build-broker";

/// Persistent Ed25519 signing-key filename stored inside a broker WAL root
/// (`0600`).
const BROKER_SIGNER_KEY_FILE: &str = ".broker-signer.key";

/// Production [`TerraneCatalogPublisher`] that emits canonical signed
/// `ns = "nix"` WAL segments and `TRNPACK` delta packs into a local Terrane
/// store (`wal_dir`) via [`terrane_sdk`] and/or uploads the verified NAR
/// payload to `terraned`'s domain-partitioned REAPI v2 CAS for L2 cache hits.
#[derive(Clone)]
pub struct TerraneWalCatalogPublisher {
    /// Optional host Terrane store root receiving signed `ns = "nix"` WAL
    /// segments (`<domain>/wal/aos-build-broker/<seq20>.wal`) and `TRNPACK`
    /// delta packs (`<domain>/wal/aos-build-broker/packs/...`).
    pub wal_dir: Option<PathBuf>,
    /// Optional upstream `terraned` REAPI v2 client receiving verified NAR blobs.
    pub reapi: Option<Arc<dyn ReapiUpstreamClient>>,
    /// When `true`, skip uploading blobs to `reapi` or `nix_upload_url` (read-only upstream cache).
    pub read_only_upstream: bool,
    /// Optional HTTP(S) Nix binary-cache base URL receiving canonical `.nar`
    /// and `.narinfo` uploads (normalized without trailing `/`).
    pub nix_upload_url: Option<String>,
    http_client: Option<reqwest::Client>,
}

/// Source of canonical NAR bytes streamed during HTTP binary-cache upload.
enum HttpNarBody {
    Bytes(Bytes),
    File(File),
}

impl TerraneWalCatalogPublisher {
    /// Creates a new publisher with optional local Terrane WAL store directory
    /// and optional `terraned` REAPI v2 upstream.
    #[must_use]
    pub fn new(wal_dir: Option<PathBuf>, reapi: Option<Arc<dyn ReapiUpstreamClient>>) -> Self {
        Self {
            wal_dir,
            reapi,
            read_only_upstream: false,
            nix_upload_url: None,
            http_client: None,
        }
    }

    /// Configures whether the upstream REAPI / HTTP Nix cache is read-only.
    #[must_use]
    pub const fn with_read_only_upstream(mut self, read_only: bool) -> Self {
        self.read_only_upstream = read_only;
        self
    }

    /// Configures an optional HTTP(S) Nix binary-cache base URL receiving
    /// canonical `.nar` and `.narinfo` uploads on build promotion.
    ///
    /// Uses a streaming [`reqwest::Client`] so large promoted NARs are streamed
    /// from disk without buffering multi-hundred-MiB payloads in RAM.
    ///
    /// # Errors
    ///
    /// Returns an error string if `url` is not a valid `http://` or `https://`
    /// base URL without query or fragment, or if the HTTP client fails to build.
    pub fn with_nix_upload_url(mut self, url: Option<String>) -> Result<Self, String> {
        match url {
            Some(raw) => {
                let normalized = crate::validate_nix_upload_url(&raw).map_err(|e| e.to_string())?;
                let client = reqwest::Client::builder()
                    .no_proxy()
                    .connect_timeout(Duration::from_secs(10))
                    .build()
                    .map_err(|e| format!("build Nix HTTP upload client: {e}"))?;
                self.nix_upload_url = Some(normalized);
                self.http_client = Some(client);
                Ok(self)
            }
            None => {
                self.nix_upload_url = None;
                self.http_client = None;
                Ok(self)
            }
        }
    }

    async fn publish_to_http_cache(
        &self,
        store_path: &str,
        nar_hash_sha256: [u8; 32],
        nar_size: u64,
        references: &[String],
        nar_body: HttpNarBody,
    ) -> Result<(), String> {
        if self.read_only_upstream {
            return Ok(());
        }
        let (Some(base_url), Some(client)) = (&self.nix_upload_url, &self.http_client) else {
            return Ok(());
        };

        let store_hash = extract_store_path_hash(store_path)?;
        let nar_hash_b32 = encode_nix_base32(&nar_hash_sha256);
        let narinfo_url = format!("{base_url}/{store_hash}.narinfo");
        let nar_url = format!("{base_url}/nar/{nar_hash_b32}.nar");

        // 1. Idempotent deduplication check: `HEAD <base>/<store_hash>.narinfo`.
        let head_resp = match client.head(&narinfo_url).send().await {
            Ok(resp) => resp,
            Err(err) if is_tolerated_nix_upload_error(&err) => {
                log_tolerated_nix_upload(store_path, "HEAD", &narinfo_url, &err.to_string());
                return Ok(());
            }
            Err(err) => return Err(format!("HEAD `{narinfo_url}`: {err}")),
        };
        if head_resp.status() == reqwest::StatusCode::OK {
            return Ok(());
        }
        if head_resp.status() != reqwest::StatusCode::NOT_FOUND {
            if is_tolerated_nix_upload_status(head_resp.status()) {
                log_tolerated_nix_upload(
                    store_path,
                    "HEAD",
                    &narinfo_url,
                    &format!("HTTP {}", head_resp.status()),
                );
                return Ok(());
            }
            return Err(format!(
                "HEAD `{narinfo_url}` returned unexpected status {}",
                head_resp.status()
            ));
        }

        // 2. Upload canonical NAR via streaming `PUT <base>/nar/<nar_hash_b32>.nar`.
        let req_body = match nar_body {
            HttpNarBody::Bytes(bytes) => reqwest::Body::from(bytes),
            HttpNarBody::File(mut file) => {
                file.seek(SeekFrom::Start(0))
                    .map_err(|e| format!("rewind streamed NAR temp file for HTTP upload: {e}"))?;
                let async_file = tokio::fs::File::from_std(file);
                let stream = tokio_util::io::ReaderStream::with_capacity(async_file, 256 * 1024);
                reqwest::Body::wrap_stream(stream)
            }
        };
        let put_nar_resp = match client
            .put(&nar_url)
            .header(reqwest::header::CONTENT_TYPE, "application/x-nix-archive")
            .header(reqwest::header::CONTENT_LENGTH, nar_size)
            .body(req_body)
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(err) if is_tolerated_nix_upload_error(&err) => {
                log_tolerated_nix_upload(store_path, "PUT", &nar_url, &err.to_string());
                return Ok(());
            }
            Err(err) => return Err(format!("PUT `{nar_url}`: {err}")),
        };
        if !put_nar_resp.status().is_success() {
            if is_tolerated_nix_upload_status(put_nar_resp.status()) {
                log_tolerated_nix_upload(
                    store_path,
                    "PUT",
                    &nar_url,
                    &format!("HTTP {}", put_nar_resp.status()),
                );
                return Ok(());
            }
            return Err(format!(
                "PUT `{nar_url}` returned unexpected status {}",
                put_nar_resp.status()
            ));
        }

        // 3. Upload canonical `.narinfo` via `PUT <base>/<store_hash>.narinfo`.
        let narinfo_text =
            format_canonical_narinfo(store_path, &nar_hash_b32, nar_size, references)?;
        let narinfo_bytes = narinfo_text.into_bytes();
        let narinfo_len = u64::try_from(narinfo_bytes.len()).unwrap_or(u64::MAX);
        let put_info_resp = match client
            .put(&narinfo_url)
            .header(reqwest::header::CONTENT_TYPE, "text/x-nix-narinfo")
            .header(reqwest::header::CONTENT_LENGTH, narinfo_len)
            .body(narinfo_bytes)
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(err) if is_tolerated_nix_upload_error(&err) => {
                log_tolerated_nix_upload(store_path, "PUT", &narinfo_url, &err.to_string());
                return Ok(());
            }
            Err(err) => return Err(format!("PUT `{narinfo_url}`: {err}")),
        };
        if !put_info_resp.status().is_success() {
            if is_tolerated_nix_upload_status(put_info_resp.status()) {
                log_tolerated_nix_upload(
                    store_path,
                    "PUT",
                    &narinfo_url,
                    &format!("HTTP {}", put_info_resp.status()),
                );
                return Ok(());
            }
            return Err(format!(
                "PUT `{narinfo_url}` returned unexpected status {}",
                put_info_resp.status()
            ));
        }

        Ok(())
    }

    async fn publish_to_wal_store(root: &Path, promoted: &PromotedOutput) -> Result<(), String> {
        Self::publish_to_wal_store_parts(
            root,
            &promoted.domain,
            &promoted.nix_binding,
            promoted.attested_at,
            &promoted.nar_bytes,
        )
        .await
    }

    async fn publish_to_wal_store_parts(
        root: &Path,
        domain_str: &str,
        nix_binding: &NixBindingSpec,
        attested_at: u64,
        nar_bytes: &[u8],
    ) -> Result<(), String> {
        fs::create_dir_all(root).map_err(|e| format!("mkdir WAL store {}: {e}", root.display()))?;
        let domain = Domain::parse(domain_str).map_err(|e| e.to_string())?;
        let signing_key = SigningKeyFile::load_or_create(root.join(BROKER_SIGNER_KEY_FILE))
            .map_err(|e| format!("load/create broker WAL signer key: {e}"))?;
        let writer_id = WriterId::parse(BROKER_WAL_WRITER)
            .map_err(|e| format!("parse broker WAL writer ID: {e}"))?;
        let creds = Credentials::self_signed_for_direct(signing_key.clone(), &domain, &writer_id)
            .map_err(|e| format!("issue broker WAL token: {e}"))?;
        let write_cap = WriteCapability::token_bound(creds, writer_id)
            .map_err(|e| format!("construct broker write capability: {e}"))?;
        let pk = signing_key.public_key();
        let trust = TrustPolicy::builder(
            vec![pk],
            SnapshotTrust::DaemonlessMonotonic {
                snapshot_keys: vec![pk],
            },
            FreshnessPolicy::monotonic(0),
        )
        .build()
        .map_err(|e| format!("construct broker WAL trust policy: {e}"))?;

        let spec = DirectStoreSpec::fs(root.to_path_buf());
        let _ = spec
            .init_store()
            .await
            .map_err(|e| format!("initialize Terrane WAL store {}: {e}", root.display()))?;
        let client = ClientBuilder::direct(spec, trust)
            .write_capability(write_cap)
            .connect()
            .await
            .map_err(|e| format!("connect Terrane WAL store {}: {e}", root.display()))?;

        let _ = client
            .domain(domain)
            .nix()
            .put_binding_with_attested_at(
                &nix_binding.store_path,
                nar_bytes,
                &nix_binding.narinfo,
                &nix_binding.refs,
                Some(attested_at),
            )
            .await
            .map_err(|e| format!("publish Nix WAL binding to Terrane: {e}"))?;
        Ok(())
    }
}

/// Returns `true` when `err` is a numeric gRPC status indicating a read-only
/// upstream REAPI store (`PERMISSION_DENIED = 7`, `FAILED_PRECONDITION = 9`,
/// or `UNIMPLEMENTED = 12`).
const fn is_read_only_reapi_rejection(err: &ReapiUpstreamError) -> bool {
    matches!(
        err,
        ReapiUpstreamError::Grpc {
            code: 7 | 9 | 12,
            ..
        }
    )
}

/// Returns `true` when `status` indicates a read-only, conflicting, or
/// temporarily unavailable HTTP Nix binary-cache upstream (`401`, `403`,
/// `405`, `409`, `502`, or `503`).
const fn is_tolerated_nix_upload_status(status: reqwest::StatusCode) -> bool {
    matches!(status.as_u16(), 401 | 403 | 405 | 409 | 502 | 503)
}

/// Returns `true` when `err` is a transient network, connection, timeout, or
/// I/O transport error talking to the remote Nix binary cache.
fn is_tolerated_nix_upload_error(err: &reqwest::Error) -> bool {
    err.is_connect() || err.is_timeout() || err.is_request() || err.is_body()
}

fn log_tolerated_nix_upload(store_path: &str, method: &str, url: &str, reason: &str) {
    tracing::warn!(
        store_path,
        method,
        url,
        reason,
        "upstream Nix binary cache rejected or failed write (tolerating upstream unavailability)"
    );
    eprintln!(
        "aos-build-broker: upstream Nix binary cache {method} `{url}` failed for `{store_path}` \
         (tolerating read-only/unavailable upstream): {reason}"
    );
}

fn extract_store_path_hash(store_path: &str) -> Result<&str, String> {
    if !valid_store_path(store_path) {
        return Err(format!("invalid Nix store path `{store_path}`"));
    }
    let rest = store_path
        .strip_prefix("/nix/store/")
        .ok_or_else(|| format!("store path `{store_path}` missing `/nix/store/` prefix"))?;
    let (hash_part, _) = rest
        .split_once('-')
        .ok_or_else(|| format!("store path `{store_path}` missing `-<name>` separator"))?;
    if hash_part.len() != 32 {
        return Err(format!(
            "store path `{store_path}` hash part length {} != 32",
            hash_part.len()
        ));
    }
    Ok(hash_part)
}

fn format_canonical_narinfo(
    store_path: &str,
    nar_hash_b32: &str,
    nar_size: u64,
    references: &[String],
) -> Result<String, String> {
    let _ = NixStorePath::parse_full(store_path, DEFAULT_NIX_STORE_DIR)
        .map_err(|_| format!("invalid Nix store path `{store_path}`"))?;
    let mut ref_bases: Vec<String> = Vec::with_capacity(references.len());
    for ref_path in references {
        let sp = NixStorePath::parse_full(ref_path, DEFAULT_NIX_STORE_DIR)
            .map_err(|_| format!("invalid reference store path `{ref_path}`"))?;
        ref_bases.push(sp.base_name());
    }
    ref_bases.sort_unstable();
    ref_bases.dedup();
    let refs_line = if ref_bases.is_empty() {
        "References:\n".to_string()
    } else {
        format!("References: {}\n", ref_bases.join(" "))
    };
    Ok(format!(
        "StorePath: {store_path}\n\
         URL: nar/{nar_hash_b32}.nar\n\
         Compression: none\n\
         FileHash: sha256:{nar_hash_b32}\n\
         FileSize: {nar_size}\n\
         NarHash: sha256:{nar_hash_b32}\n\
         NarSize: {nar_size}\n\
         {refs_line}"
    ))
}

impl TerraneCatalogPublisher for TerraneWalCatalogPublisher {
    fn publish_promoted<'a>(&'a self, promoted: &'a PromotedOutput) -> CatalogPublishFuture<'a> {
        Box::pin(async move {
            if let Some(root) = &self.wal_dir {
                Self::publish_to_wal_store(root, promoted).await?;
            }

            if !self.read_only_upstream
                && let Some(reapi) = &self.reapi
            {
                let nar_digest = sha256_proto_digest(&promoted.nar_bytes);
                if let Err(err) = reapi
                    .put_blob(
                        &promoted.domain,
                        nar_digest,
                        Bytes::from(promoted.nar_bytes.clone()),
                    )
                    .await
                {
                    if is_read_only_reapi_rejection(&err) {
                        eprintln!(
                            "aos-build-broker: upstream REAPI store rejected write for `{}` \
                             (tolerating read-only upstream): {err}",
                            promoted.store_path
                        );
                    } else {
                        return Err(format!("publish NAR to Terrane REAPI CAS: {err}"));
                    }
                }
            }

            if !self.read_only_upstream && self.nix_upload_url.is_some() {
                self.publish_to_http_cache(
                    &promoted.store_path,
                    promoted.nar_hash_sha256,
                    promoted.nar_size,
                    &promoted.references,
                    HttpNarBody::Bytes(Bytes::from(promoted.nar_bytes.clone())),
                )
                .await?;
            }

            Ok(())
        })
    }

    fn publish_streamed<'a>(
        &'a self,
        streamed: &'a StreamedPromotedOutput,
        staged_path: &'a Path,
    ) -> CatalogPublishFuture<'a> {
        Box::pin(async move {
            let need_wal = self.wal_dir.is_some();
            let need_reapi = !self.read_only_upstream && self.reapi.is_some();
            let need_http = !self.read_only_upstream && self.nix_upload_url.is_some();
            if !need_wal && !need_reapi && !need_http {
                return Ok(());
            }

            let staged_owned = staged_path.to_path_buf();
            let expected_sha = streamed.nar_hash_sha256;
            let expected_size = streamed.nar_size;
            let nar_file = tokio::task::spawn_blocking(move || {
                stream_verified_nar_to_temp_file(&staged_owned, expected_sha, expected_size)
            })
            .await
            .map_err(|e| format!("join canonical NAR stream task: {e}"))??;

            if let Some(root) = &self.wal_dir {
                let wal_file = nar_file
                    .try_clone()
                    .map_err(|e| format!("dup streamed NAR temp fd: {e}"))?;
                let nar_bytes = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, String> {
                    let mut reader = wal_file;
                    reader
                        .seek(SeekFrom::Start(0))
                        .map_err(|e| format!("rewind streamed NAR temp file: {e}"))?;
                    let mut buf = Vec::new();
                    reader
                        .read_to_end(&mut buf)
                        .map_err(|e| format!("read streamed NAR temp file: {e}"))?;
                    Ok(buf)
                })
                .await
                .map_err(|e| format!("join WAL NAR read task: {e}"))??;

                let nix_binding =
                    build_catalog_binding_from_nar(streamed, &nar_bytes).map_err(|e| {
                        format!(
                            "build Terrane WAL binding for `{}`: {e}",
                            streamed.store_path
                        )
                    })?;

                Self::publish_to_wal_store_parts(
                    root,
                    &streamed.domain,
                    &nix_binding,
                    streamed.attested_at,
                    &nar_bytes,
                )
                .await?;
            }

            if need_reapi && let Some(reapi) = &self.reapi {
                let mut reapi_file = nar_file
                    .try_clone()
                    .map_err(|e| format!("dup streamed NAR temp fd for REAPI: {e}"))?;
                reapi_file
                    .seek(SeekFrom::Start(0))
                    .map_err(|e| format!("rewind streamed NAR temp file for REAPI: {e}"))?;
                let nar_digest = ProtoDigest {
                    hash: hex::encode(streamed.nar_hash_sha256),
                    size_bytes: i64::try_from(streamed.nar_size).unwrap_or(i64::MAX),
                };
                if let Err(err) = reapi
                    .put_blob_from_fd(&streamed.domain, nar_digest, reapi_file)
                    .await
                {
                    if is_read_only_reapi_rejection(&err) {
                        eprintln!(
                            "aos-build-broker: upstream REAPI store rejected write for `{}` \
                             (tolerating read-only upstream): {err}",
                            streamed.store_path
                        );
                    } else {
                        return Err(format!("publish NAR to Terrane REAPI CAS: {err}"));
                    }
                }
            }

            if need_http {
                let http_file = nar_file
                    .try_clone()
                    .map_err(|e| format!("dup streamed NAR temp fd for HTTP upload: {e}"))?;
                self.publish_to_http_cache(
                    &streamed.store_path,
                    streamed.nar_hash_sha256,
                    streamed.nar_size,
                    &streamed.references,
                    HttpNarBody::File(http_file),
                )
                .await?;
            }

            Ok(())
        })
    }
}

fn load_promoted_from_streamed(
    streamed: &StreamedPromotedOutput,
    staged_path: &Path,
) -> Result<PromotedOutput, String> {
    let parent = staged_path
        .parent()
        .ok_or_else(|| format!("staged output {} has no parent", staged_path.display()))?;
    let name = staged_path
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or_else(|| format!("invalid staged output filename {}", staged_path.display()))?;
    let mut allowed_refs: BTreeSet<String> = streamed.references.iter().cloned().collect();
    allowed_refs.insert(streamed.store_path.clone());
    let scan_limit = streamed.payload_bytes.max(DEFAULT_MAX_PROMOTE_BYTES);
    let tree = scan_output_tree_under_anchor(
        parent,
        &[name],
        &allowed_refs,
        &streamed.store_path,
        scan_limit,
    )
    .map_err(|e| format!("reload staged output {}: {e}", staged_path.display()))?;
    let nar_bytes = serialize_canonical_nar(&tree)
        .map_err(|e| format!("serialize canonical NAR for `{}`: {e}", streamed.store_path))?;
    let actual_sha: [u8; 32] = Sha256::digest(&nar_bytes).into();
    if actual_sha != streamed.nar_hash_sha256 || nar_bytes.len() as u64 != streamed.nar_size {
        return Err(format!(
            "staged output NAR digest drift for `{}`",
            streamed.store_path
        ));
    }
    let nix_binding = build_catalog_binding_from_nar(streamed, &nar_bytes)
        .map_err(|e| format!("build Terrane binding for `{}`: {e}", streamed.store_path))?;

    Ok(PromotedOutput {
        store_path: streamed.store_path.clone(),
        domain: streamed.domain.clone(),
        tree,
        nar_bytes,
        nar_hash_sha256: streamed.nar_hash_sha256,
        content_digest: streamed.content_digest,
        nar_size: streamed.nar_size,
        references: streamed.references.clone(),
        nix_binding,
        attested_at: streamed.attested_at,
    })
}

struct HashingNarWriter<W> {
    inner: W,
    sha256: Sha256,
    written: u64,
}

impl<W: Write> HashingNarWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            sha256: Sha256::new(),
            written: 0,
        }
    }

    fn write_all_hashed(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.inner.write_all(bytes)?;
        self.sha256.update(bytes);
        self.written = self
            .written
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        Ok(())
    }

    fn write_nar_str(&mut self, s: &[u8]) -> io::Result<()> {
        let len = u64::try_from(s.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NAR string overflow"))?;
        self.write_all_hashed(&len.to_le_bytes())?;
        self.write_all_hashed(s)?;
        let pad = (8 - (s.len() % 8)) % 8;
        if pad > 0 {
            let zeros = [0u8; 8];
            self.write_all_hashed(&zeros[..pad])?;
        }
        Ok(())
    }

    fn write_node(&mut self, path: &Path, buf: &mut [u8]) -> io::Result<()> {
        let meta = fs::symlink_metadata(path)?;
        let ftype = meta.file_type();
        if ftype.is_symlink() {
            let target = fs::read_link(path)?;
            self.write_nar_str(b"(")?;
            self.write_nar_str(b"type")?;
            self.write_nar_str(b"symlink")?;
            self.write_nar_str(b"target")?;
            self.write_nar_str(target.as_os_str().as_bytes())?;
            self.write_nar_str(b")")?;
            return Ok(());
        }
        if ftype.is_file() {
            let size = meta.len();
            let executable = (meta.mode() & 0o111) != 0;
            self.write_nar_str(b"(")?;
            self.write_nar_str(b"type")?;
            self.write_nar_str(b"regular")?;
            if executable {
                self.write_nar_str(b"executable")?;
                self.write_nar_str(b"")?;
            }
            self.write_nar_str(b"contents")?;
            self.write_all_hashed(&size.to_le_bytes())?;
            let mut f = File::open(path)?;
            let mut copied = 0u64;
            loop {
                let n = f.read(buf)?;
                if n == 0 {
                    break;
                }
                self.write_all_hashed(&buf[..n])?;
                copied = copied.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
            }
            if copied != size {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("file size drifted while streaming NAR: {copied} != {size}"),
                ));
            }
            let pad = usize::try_from((8 - (size % 8)) % 8).unwrap_or(0);
            if pad > 0 {
                let zeros = [0u8; 8];
                self.write_all_hashed(&zeros[..pad])?;
            }
            self.write_nar_str(b")")?;
            return Ok(());
        }
        if ftype.is_dir() {
            let mut entries: Vec<(Vec<u8>, PathBuf)> = Vec::new();
            for item in fs::read_dir(path)? {
                let item = item?;
                entries.push((item.file_name().as_bytes().to_vec(), item.path()));
            }
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            self.write_nar_str(b"(")?;
            self.write_nar_str(b"type")?;
            self.write_nar_str(b"directory")?;
            for (name_bytes, child_path) in entries {
                self.write_nar_str(b"entry")?;
                self.write_nar_str(b"(")?;
                self.write_nar_str(b"name")?;
                self.write_nar_str(&name_bytes)?;
                self.write_nar_str(b"node")?;
                self.write_node(&child_path, buf)?;
                self.write_nar_str(b")")?;
            }
            self.write_nar_str(b")")?;
            return Ok(());
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unsupported file type in verified output {}",
                path.display()
            ),
        ))
    }

    fn finish(mut self) -> io::Result<(W, [u8; 32], u64)> {
        self.inner.flush()?;
        Ok((self.inner, self.sha256.finalize().into(), self.written))
    }
}

fn create_unlinked_rw_tempfile(prefix: &str) -> io::Result<File> {
    let dir = std::env::temp_dir();
    for _ in 0..16 {
        let path = unique_temp_path(&dir, prefix);
        match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(file) => {
                let _ = fs::remove_file(&path);
                return Ok(file);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to allocate unlinked temp file after 16 attempts",
    ))
}

fn stream_verified_nar_to_temp_file(
    staged_path: &Path,
    expected_sha256: [u8; 32],
    expected_size: u64,
) -> Result<File, String> {
    let tmp =
        create_unlinked_rw_tempfile("aos-nar").map_err(|e| format!("create temp NAR file: {e}"))?;
    let mut writer = HashingNarWriter::new(io::BufWriter::new(tmp));
    let mut buf = vec![0u8; 64 * 1024];
    writer
        .write_nar_str(b"nix-archive-1")
        .and_then(|()| writer.write_node(staged_path, &mut buf))
        .map_err(|e| format!("stream canonical NAR from {}: {e}", staged_path.display()))?;
    let (buf_writer, actual_sha, actual_size) = writer
        .finish()
        .map_err(|e| format!("flush canonical NAR temp file: {e}"))?;
    let mut file = buf_writer
        .into_inner()
        .map_err(|e| format!("extract canonical NAR temp file: {e}"))?;
    if actual_sha != expected_sha256 || actual_size != expected_size {
        return Err(format!(
            "canonical NAR digest mismatch for {}: got {} ({actual_size} bytes), expected {} ({expected_size} bytes)",
            staged_path.display(),
            hex::encode(actual_sha),
            hex::encode(expected_sha256),
        ));
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("rewind canonical NAR temp file: {e}"))?;
    Ok(file)
}

/// Planned writable `/nix/store/<hash>-<name>` output location backed by
/// `<worker>/work/.aos-store/<hash>-<name>` inside an ephemeral build worker.
///
/// The ephemeral worker mounts `<worker>/work/.aos-store` writable at
/// `/nix/store` with every declared input store path bind-mounted read-only on
/// top, so declared output paths do not exist before the builder creates them
/// as regular files, symlinks, or directories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputBindMount {
    /// Derivation output name (for example `"out"`, `"dev"`, `"lib"`).
    pub name: String,
    /// Relative host path beneath `<worker>/work` (`.aos-store/<hash>-<name>`).
    pub host_rel_dir: String,
    /// Target real Nix store path inside the worker mount namespace.
    pub store_path: String,
}

/// Plans deterministic writable `/nix/store/<hash>-<name>` output locations
/// for every declared output of `drv`.
///
/// # Errors
/// Returns [`NixWireError::Build`] if any output name or non-empty output store
/// path is invalid or duplicated.
pub fn plan_output_bind_mounts(drv: &Derivation) -> Result<Vec<OutputBindMount>, NixWireError> {
    let mut seen_paths = BTreeSet::new();
    let mut mounts = Vec::with_capacity(drv.outputs.len());
    for (out_name, out_def) in &drv.outputs {
        if !valid_output_name(out_name) {
            return Err(NixWireError::Build(format!(
                "invalid derivation output name `{out_name}`"
            )));
        }
        if out_def.path.is_empty() {
            continue;
        }
        if !valid_store_path(&out_def.path) {
            return Err(NixWireError::Build(format!(
                "invalid derivation output store path `{}` for output `{out_name}`",
                out_def.path
            )));
        }
        if !seen_paths.insert(out_def.path.as_str()) {
            return Err(NixWireError::Build(format!(
                "duplicate derivation output store path `{}`",
                out_def.path
            )));
        }
        let base_name = out_def.path.strip_prefix("/nix/store/").ok_or_else(|| {
            NixWireError::Build(format!(
                "invalid derivation output store path `{}` for output `{out_name}`",
                out_def.path
            ))
        })?;
        mounts.push(OutputBindMount {
            name: out_name.clone(),
            host_rel_dir: format!(".aos-store/{base_name}"),
            store_path: out_def.path.clone(),
        });
    }
    Ok(mounts)
}

fn compute_reference_closure(
    roots: &[String],
    scope_path_info: &BTreeMap<String, ScopedPathInfo>,
) -> Vec<ScopedPathInfo> {
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: std::collections::VecDeque<String> = std::collections::VecDeque::new();
    for root in roots {
        if visited.insert(root.clone()) {
            queue.push_back(root.clone());
        }
    }
    while let Some(cur) = queue.pop_front() {
        if let Some(info) = scope_path_info.get(&cur) {
            for r in &info.references {
                if visited.insert(r.clone()) {
                    queue.push_back(r.clone());
                }
            }
        }
    }

    visited
        .into_iter()
        .map(|path| {
            scope_path_info
                .get(&path)
                .cloned()
                .unwrap_or_else(|| ScopedPathInfo {
                    store_path: path,
                    nar_hash_sha256: [0u8; 32],
                    nar_size: 0,
                    references: Vec::new(),
                    deriver: None,
                    domain: String::new(),
                    content_digest: [0u8; 32],
                    ca: None,
                })
        })
        .collect()
}

fn shell_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn valid_bash_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn json_scalar_to_bash(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => Some(shell_quote(s)),
        Value::Number(n) => Some(shell_quote(&n.to_string())),
        Value::Bool(true) => Some(shell_quote("1")),
        Value::Bool(false) | Value::Null => Some(shell_quote("")),
        _ => None,
    }
}

fn render_structured_attrs_sh(obj: &serde_json::Map<String, Value>) -> String {
    let mut out = String::new();
    for (key, val) in obj {
        if !valid_bash_ident(key) {
            continue;
        }
        match val {
            Value::Null => {}
            Value::Bool(true) => {
                out.push_str(&format!("declare {key}=1\n"));
            }
            Value::Bool(false) => {
                out.push_str(&format!("declare {key}=\n"));
            }
            Value::Number(n) => {
                out.push_str(&format!("declare {key}={}\n", shell_quote(&n.to_string())));
            }
            Value::String(s) => {
                out.push_str(&format!("declare {key}={}\n", shell_quote(s)));
            }
            Value::Array(items) => {
                if items.iter().all(|v| json_scalar_to_bash(v).is_some()) {
                    let rendered: Vec<String> =
                        items.iter().filter_map(json_scalar_to_bash).collect();
                    out.push_str(&format!("declare -a {key}=({})\n", rendered.join(" ")));
                }
            }
            Value::Object(map) => {
                if map.values().all(|v| json_scalar_to_bash(v).is_some()) {
                    let mut pairs = Vec::with_capacity(map.len());
                    for (k, v) in map {
                        if let Some(rendered_v) = json_scalar_to_bash(v) {
                            pairs.push(format!("[{}]={rendered_v}", shell_quote(k)));
                        }
                    }
                    out.push_str(&format!("declare -A {key}=({})\n", pairs.join(" ")));
                }
            }
        }
    }
    out
}

/// Prepares the Nix builder environment and stages `__structuredAttrs`
/// (`.attrs.json` and `.attrs.sh`), `passAsFile` (`.attr-<hash>`), and
/// `exportReferencesGraph` closure files inside `build_dir` (which is mounted
/// at `/build` inside the ephemeral worker).
///
/// Sets every declared derivation output environment variable (`$out`, `$dev`,
/// `$lib`, etc.) to its real `/nix/store/<hash>-<name>` store path and sets
/// standard Nix builder defaults (`NIX_BUILD_CORES`, `NIX_STORE=/nix/store`,
/// `NIX_BUILD_TOP=/build`, `TMPDIR=/build`, `TZ=UTC`, `NIX_LOG_FD=2`).
///
/// # Errors
/// Returns [`NixWireError::Build`] if structured attributes JSON,
/// `exportReferencesGraph` pairs, or staging file writes fail.
pub fn prepare_nix_builder_env_and_files(
    drv: &Derivation,
    build_dir: &Path,
    build_cores: usize,
    scope_path_info: &BTreeMap<String, ScopedPathInfo>,
    chown_ids: Option<(u32, u32)>,
) -> Result<BTreeMap<String, String>, NixWireError> {
    let write_build_file = |rel: &str, bytes: &[u8]| -> Result<(), NixWireError> {
        let p = build_dir.join(rel);
        fs::write(&p, bytes)
            .map_err(|e| NixWireError::Build(format!("write {}: {e}", p.display())))?;
        if let Some((uid, gid)) = chown_ids {
            let _ = chown(&p, Some(uid), Some(gid));
        }
        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o644));
        Ok(())
    };

    let mut env = drv.env.clone();
    env.entry("PATH".to_string())
        .or_insert_with(|| "/path-not-set".to_string());
    env.insert("NIX_STORE".to_string(), "/nix/store".to_string());
    env.insert("NIX_BUILD_TOP".to_string(), "/build".to_string());
    env.insert("TMPDIR".to_string(), "/build".to_string());
    env.insert("TEMPDIR".to_string(), "/build".to_string());
    env.insert("TMP".to_string(), "/build".to_string());
    env.insert("TEMP".to_string(), "/build".to_string());
    env.insert("HOME".to_string(), "/homeless-shelter".to_string());
    env.insert("TZ".to_string(), "UTC".to_string());
    env.insert("NIX_LOG_FD".to_string(), "2".to_string());
    env.insert(
        "NIX_BUILD_CORES".to_string(),
        build_cores.max(1).to_string(),
    );

    for (out_name, out_def) in &drv.outputs {
        let target = if out_def.path.is_empty() {
            format!("/work/.aos-out/{out_name}")
        } else {
            out_def.path.clone()
        };
        env.insert(out_name.clone(), target);
    }

    if let Some(raw_json) = env.remove("__json") {
        let mut parsed: Value = serde_json::from_str(&raw_json)
            .map_err(|e| NixWireError::Build(format!("parse __structuredAttrs __json: {e}")))?;
        let obj = parsed.as_object_mut().ok_or_else(|| {
            NixWireError::Build("__structuredAttrs __json must be a JSON object".to_string())
        })?;

        let mut outputs_map = serde_json::Map::new();
        for (out_name, out_def) in &drv.outputs {
            let target = if out_def.path.is_empty() {
                format!("/work/.aos-out/{out_name}")
            } else {
                out_def.path.clone()
            };
            outputs_map.insert(out_name.clone(), Value::String(target));
        }
        obj.insert("outputs".to_string(), Value::Object(outputs_map));

        // Expand structured `exportReferencesGraph`: `{ "key": ["/nix/store/..."] }`
        // into top-level `"<key>": [{path, narHash, narSize, references}, ...]`.
        if let Some(erg_val) = obj.get("exportReferencesGraph").cloned()
            && let Some(erg_obj) = erg_val.as_object()
        {
            for (graph_key, roots_val) in erg_obj {
                let mut roots = Vec::new();
                if let Some(arr) = roots_val.as_array() {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            roots.push(s.to_string());
                        }
                    }
                } else if let Some(s) = roots_val.as_str() {
                    roots.push(s.to_string());
                }
                let closure = compute_reference_closure(&roots, scope_path_info);
                let closure_json: Vec<Value> = closure
                    .into_iter()
                    .map(|info| {
                        let nar_hash = format!(
                            "sha256:{}",
                            terrane_sdk::surfaces::nix::encode_nix_base32(&info.nar_hash_sha256)
                        );
                        json!({
                            "path": info.store_path,
                            "narHash": nar_hash,
                            "narSize": info.nar_size,
                            "references": info.references,
                        })
                    })
                    .collect();
                obj.insert(graph_key.clone(), Value::Array(closure_json));
            }
        }

        let attrs_sh = render_structured_attrs_sh(obj);
        let attrs_json = serde_json::to_vec_pretty(&parsed)
            .map_err(|e| NixWireError::Build(format!("encode .attrs.json: {e}")))?;
        write_build_file(".attrs.json", &attrs_json)?;
        write_build_file(".attrs.sh", attrs_sh.as_bytes())?;

        env.insert(
            "NIX_ATTRS_JSON_FILE".to_string(),
            "/build/.attrs.json".to_string(),
        );
        env.insert(
            "NIX_ATTRS_SH_FILE".to_string(),
            "/build/.attrs.sh".to_string(),
        );
    } else {
        // Traditional `passAsFile` (space-separated attribute names).
        if let Some(pass_list) = drv.env.get("passAsFile") {
            for attr_name in pass_list.split_whitespace() {
                if attr_name.is_empty() {
                    continue;
                }
                if let Some(attr_val) = env.remove(attr_name) {
                    let digest = Sha256::digest(attr_name.as_bytes());
                    let hash_slug = terrane_sdk::surfaces::nix::encode_nix_base32(&digest);
                    let short = &hash_slug[..hash_slug.len().min(32)];
                    let rel_name = format!(".attr-{short}");
                    write_build_file(&rel_name, attr_val.as_bytes())?;
                    env.insert(format!("{attr_name}Path"), format!("/build/{rel_name}"));
                }
            }
        }

        // Traditional `exportReferencesGraph` (`fileName storePath ...` pairs).
        if let Some(erg_raw) = drv.env.get("exportReferencesGraph") {
            let tokens: Vec<&str> = erg_raw.split_whitespace().collect();
            if !tokens.len().is_multiple_of(2) {
                return Err(NixWireError::Build(
                    "exportReferencesGraph must contain an even number of (name, path) tokens"
                        .to_string(),
                ));
            }
            for [file_name, root_path] in tokens.as_chunks::<2>().0 {
                let file_name = *file_name;
                let root_path = *root_path;
                if file_name.is_empty()
                    || file_name == "."
                    || file_name == ".."
                    || file_name.contains('/')
                    || file_name.contains('\0')
                {
                    return Err(NixWireError::Build(format!(
                        "invalid exportReferencesGraph file name `{file_name}`"
                    )));
                }
                let closure = compute_reference_closure(&[root_path.to_string()], scope_path_info);
                let mut body = String::new();
                for info in closure {
                    body.push_str(&info.store_path);
                    body.push('\n');
                    if let Some(ref deriver) = info.deriver {
                        body.push_str(deriver);
                    }
                    body.push('\n');
                    body.push_str(&info.references.len().to_string());
                    body.push('\n');
                    for r in &info.references {
                        body.push_str(r);
                        body.push('\n');
                    }
                }
                write_build_file(file_name, body.as_bytes())?;
            }
        }
    }

    Ok(env)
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
    /// Configurable resource limits applied to ephemeral build workers.
    pub worker_limits: WorkerLimits,
    /// Maximum output bytes scanned/streamed per promoted derivation output.
    pub max_promote_bytes: u64,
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
            worker_limits: WorkerLimits::default(),
            max_promote_bytes: DEFAULT_MAX_PROMOTE_BYTES,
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

    /// Configures resource limits applied to ephemeral build worker sandboxes.
    #[must_use]
    pub const fn with_worker_limits(mut self, limits: WorkerLimits) -> Self {
        self.worker_limits = limits;
        self
    }

    /// Configures maximum output bytes scanned/streamed per promoted output.
    #[must_use]
    pub const fn with_max_promote_bytes(mut self, max_promote_bytes: u64) -> Self {
        self.max_promote_bytes = max_promote_bytes;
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
        spec.limits = self.worker_limits.to_spec_limits();
        spec.user = 0;
        spec.group = 0;
        spec.workdir = if req.raw_unpack_fd.is_some() {
            "/work".to_string()
        } else {
            "/build".to_string()
        };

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
        let output_binds = match plan_output_bind_mounts(&req.drv) {
            Ok(b) => b,
            Err(err) => {
                return Ok(BuildExecutionOutcome {
                    status: BuildStatus::InputRejected,
                    error_msg: err.to_string(),
                    built_outputs: BTreeMap::new(),
                });
            }
        };

        let output_binds_json: Vec<Value> = output_binds
            .iter()
            .map(|b| json!({"name": b.name, "store_path": b.store_path}))
            .collect();

        let start_reply = self
            .transport
            .rpc(&json!({
                "version": 1,
                "do": "start",
                "sandbox": child_id,
                "output_binds": output_binds_json,
            }))
            .map_err(NixWireError::Build)?;
        if start_reply.get("result").and_then(Value::as_str) != Some("ok") {
            return Ok(BuildExecutionOutcome {
                status: BuildStatus::PermanentFailure,
                error_msg: format!("aos-sandboxd start worker {child_id} failed: {start_reply}"),
                built_outputs: BTreeMap::new(),
            });
        }

        // Prepare output staging and `/build` directories inside the worker's
        // `/work` matching its shifted UID/GID ownership (`--private-users-ownership=off`).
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
        let host_store_dir = host_work.join(".aos-store");
        let host_out_dir = host_work.join(".aos-out");
        let host_build_dir = host_work.join(".aos-build");
        let need_fallback_out_dir = req.drv.outputs.values().any(|o| o.path.is_empty());
        // Preserve the shifted `(guest_root_uid, guest_root_uid)` ownership set
        // by `aos-sandboxd`'s `prepare_ephemeral_output_binds` when `.aos-store`
        // and `.aos-build` already exist (they are bind-mounted unmapped so
        // `systemd-nspawn` can create read-only input mountpoint stubs as host
        // UID 0 without hitting `-EOVERFLOW`). Fall back to `work_meta` when
        // running under mock transports that do not pre-create them.
        for dir in [&host_store_dir, &host_build_dir] {
            if fs::symlink_metadata(dir).is_err() {
                fs::create_dir_all(dir)
                    .map_err(|e| NixWireError::Build(format!("mkdir {}: {e}", dir.display())))?;
                let _ = chown(dir, Some(work_meta.uid()), Some(work_meta.gid()));
                let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o755));
            }
        }
        let build_owner = fs::symlink_metadata(&host_build_dir)
            .map_or((work_meta.uid(), work_meta.gid()), |m| (m.uid(), m.gid()));
        if need_fallback_out_dir {
            fs::create_dir_all(&host_out_dir).map_err(|e| {
                NixWireError::Build(format!("mkdir {}: {e}", host_out_dir.display()))
            })?;
            let _ = chown(&host_out_dir, Some(work_meta.uid()), Some(work_meta.gid()));
            let _ = fs::set_permissions(&host_out_dir, fs::Permissions::from_mode(0o755));
        }

        // If Stage 1 (`builtin:fetchurl` unpack=`1` / `r:*`) fetched a raw archive
        // via `aos-net-proxy`, materialize it inside `/work/.aos-fetch-input` on
        // a blocking thread so the Tokio executor never stalls on disk I/O.
        let is_raw_unpack = req.raw_unpack_fd.is_some();
        if let Some(raw_fd) = req.raw_unpack_fd.as_ref() {
            let dup = raw_fd
                .try_clone()
                .map_err(|e| NixWireError::Build(format!("dup raw unpack fd: {e}")))?;
            let input_path = host_work.join(".aos-fetch-input");
            let uid = work_meta.uid();
            let gid = work_meta.gid();
            tokio::task::spawn_blocking(move || -> Result<(), String> {
                let mut src_file = File::from(dup);
                let mut dst_file = File::create(&input_path)
                    .map_err(|e| format!("create {}: {e}", input_path.display()))?;
                io::copy(&mut src_file, &mut dst_file)
                    .map_err(|e| format!("stage raw unpack archive: {e}"))?;
                let _ = chown(&input_path, Some(uid), Some(gid));
                let _ = fs::set_permissions(&input_path, fs::Permissions::from_mode(0o444));
                Ok(())
            })
            .await
            .map_err(|e| NixWireError::Build(format!("join raw unpack stage task: {e}")))?
            .map_err(NixWireError::Build)?;
        }

        let build_cores =
            usize::try_from((self.worker_limits.cpu_percent / 100).max(1)).unwrap_or(1);

        // Stage 2 unpack uses a strictly minimal hardcoded environment so guest
        // `drv.env` variables (e.g. `LD_PRELOAD`, `TAR_OPTIONS`) cannot alter tar.
        // `$out` targets the real `/nix/store/<hash>-<name>` path inside the
        // writable `/nix/store` work directory (so `rm -rf "$out"` never hits EBUSY).
        let env_pairs: BTreeMap<String, String> = if is_raw_unpack {
            let raw_out_target = req
                .drv
                .outputs
                .get("out")
                .filter(|o| !o.path.is_empty())
                .map_or_else(|| "/work/.aos-out/out".to_string(), |o| o.path.clone());
            BTreeMap::from([
                ("PATH".to_string(), "/bin:/usr/bin".to_string()),
                ("HOME".to_string(), "/work".to_string()),
                ("TMPDIR".to_string(), "/work".to_string()),
                ("out".to_string(), raw_out_target),
            ])
        } else {
            prepare_nix_builder_env_and_files(
                &req.drv,
                &host_build_dir,
                build_cores,
                &req.scope_path_info,
                Some(build_owner),
            )?
        };

        let argv = if is_raw_unpack {
            vec![
                "/bin/sh".to_string(),
                "-e".to_string(),
                "-c".to_string(),
                "rm -rf \"$out\" && mkdir -p \"$out\" && (tar --no-same-owner --no-same-permissions -xf /work/.aos-fetch-input -C \"$out\" --strip-components=1 2>/dev/null || (rm -rf \"$out\" && mkdir -p \"$out\" && tar --no-same-owner --no-same-permissions -xf /work/.aos-fetch-input -C \"$out\"))".to_string(),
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

        // Parse Nix output reference/requisite checks (`allowedReferences`,
        // `disallowedReferences`, `allowedRequisites`, `disallowedRequisites`,
        // and structured `outputChecks.<out>.*`).
        let ref_checks = parse_output_reference_checks(&req.drv.env, &req.drv.outputs)
            .map_err(|e| NixWireError::Build(e.to_string()))?;

        // Host-side output promotion anchored at root-owned `sandboxes/<child_id>`
        // traversing `work -> .aos-store -> <base_name>` exclusively under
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

        // Phase 1: Stream-scan and stage ALL declared outputs into temporary
        // staging inside `.broker-store/<domain>/` and collect the complete
        // `built_refs_by_path` map before checking or publishing any output.
        #[allow(clippy::disallowed_methods)]
        let attested_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let selector_tier = if req.selector_tier.is_empty() {
            "dev"
        } else {
            req.selector_tier.as_str()
        };
        let mut staged_meta: Vec<(String, String, Option<String>)> =
            Vec::with_capacity(req.drv.outputs.len());
        let mut staged_items: Vec<StagedStreamedOutput> = Vec::with_capacity(req.drv.outputs.len());
        let mut built_refs_by_path: BTreeMap<String, Vec<String>> = BTreeMap::new();

        for (out_name, out_def) in &req.drv.outputs {
            let (rel_parent, rel_leaf, out_host_path) =
                if let Some(base_name) = out_def.path.strip_prefix("/nix/store/") {
                    (".aos-store", base_name, host_store_dir.join(base_name))
                } else {
                    (".aos-out", out_name.as_str(), host_out_dir.join(out_name))
                };
            let fod_hash = (!out_def.hash_algo.is_empty() && !out_def.hash.is_empty())
                .then_some((out_def.hash_algo.as_str(), out_def.hash.as_str()));

            let promote_req = PromoteRequest {
                output_dir: &out_host_path,
                store_path: &out_def.path,
                output_domain: &req.output_domain,
                target_domain: &req.output_domain,
                selector_tier,
                allowed_refs: &allowed_refs,
                ref_nar_hashes: &req.ref_nar_hashes,
                fod_hash,
                attested_at,
                max_bytes: self.max_promote_bytes,
            };

            let staged = match self.publisher.stage_streamed_output_under_anchor(
                &anchor_dir,
                &[work_name.as_str(), rel_parent, rel_leaf],
                promote_req,
            ) {
                Ok(s) => s,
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

            built_refs_by_path.insert(out_def.path.clone(), staged.streamed.references.clone());
            let ca = (!out_def.hash_algo.is_empty() && !out_def.hash.is_empty())
                .then(|| format!("fixed:{}:{}", out_def.hash_algo, out_def.hash));
            staged_meta.push((out_name.clone(), out_def.path.clone(), ca));
            staged_items.push(staged);
        }

        // Phase 2: Enforce output reference/requisite checks across ALL outputs
        // using the complete `built_refs_by_path` map so alphabetical ordering
        // between sibling outputs cannot bypass transitive `disallowedRequisites`,
        // and any failure drops all uncommitted temporary staging paths cleanly.
        for ((out_name, out_path, _), staged) in staged_meta.iter().zip(staged_items.iter()) {
            if let Some(check) = ref_checks.get(out_name)
                && let Err(err) = enforce_output_reference_checks(
                    out_name,
                    out_path,
                    &staged.streamed.references,
                    check,
                    |p| {
                        built_refs_by_path
                            .get(p)
                            .cloned()
                            .or_else(|| req.scope_path_info.get(p).map(|i| i.references.clone()))
                            .unwrap_or_default()
                    },
                )
            {
                return Ok(BuildExecutionOutcome {
                    status: BuildStatus::PermanentFailure,
                    error_msg: err.to_string(),
                    built_outputs: BTreeMap::new(),
                });
            }
        }

        // Phase 3: Acquire cross-process per-domain `flock`, enforce per-domain
        // `.broker-store` quota before committing, atomically publish all staged
        // outputs into `.broker-store` + `parent_store_stage`, and publish every
        // output to the Terrane catalog WAL / REAPI CAS.
        self.publisher
            .commit_staged_outputs(&mut staged_items)
            .map_err(|e| NixWireError::Build(e.to_string()))?;

        let mut built_outputs: BTreeMap<String, SessionStoreEntry> = BTreeMap::new();
        for ((out_name, out_path, ca), staged) in staged_meta.into_iter().zip(staged_items) {
            self.catalog_publisher
                .publish_streamed(&staged.streamed, staged.disk_path())
                .await
                .map_err(NixWireError::Build)?;

            let entry = SessionStoreEntry {
                store_path: out_path,
                nar_hash_sha256: staged.streamed.nar_hash_sha256,
                nar_size: staged.streamed.nar_size,
                references: staged.streamed.references.clone(),
                deriver: Some(req.drv_path.clone()),
                domain: req.output_domain.clone(),
                content_digest: staged.streamed.content_digest,
                ca,
            };
            built_outputs.insert(out_name, entry);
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
    let workdir = env_pairs
        .get("NIX_BUILD_TOP")
        .map_or("/work", String::as_str);
    let req = json!({
        "version": 1,
        "do": "exec",
        "sandbox": child_id,
        "argv": argv,
        "env": env_json,
        "user": 0,
        "group": 0,
        "workdir": workdir,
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

/// Materializes an already-verified in-memory [`NarNode`] tree directly to `dst`
/// with strict create-new (`O_EXCL`) files (`0o444`/`0o555`), validated
/// symlinks, and read-only directories (`0o555`) without ever re-reading
/// guest-writable `/work` from disk.
fn materialize_lit_readonly(tree: &NarNode, dst: &Path) -> Result<(), String> {
    match tree {
        NarNode::File {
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
        NarNode::Symlink { target } => {
            if target.is_empty() || target.contains(&0) {
                return Err(format!("invalid symlink target at {}", dst.display()));
            }
            std::os::unix::fs::symlink(OsStr::from_bytes(target), dst)
                .map_err(|e| format!("symlink {}: {e}", dst.display()))?;
            Ok(())
        }
        NarNode::Dir { entries } => {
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

    use terrane_sdk::ObjectDigest;

    use super::*;
    use crate::drv::{Derivation, DrvOutput, plan_ephemeral_build_spec};
    use crate::promote::promote_output;
    use crate::reapi_grpc::proto::ProtoDigest;
    use crate::reapi_grpc::upstream::MemoryReapiUpstream;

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
        let dep_digest = ObjectDigest::from_bytes([0x42; 32]);
        ref_nar_hashes.insert(dep_path.to_string(), dep_digest);

        #[allow(clippy::disallowed_methods)]
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let promoted = promote_output(PromoteRequest {
            output_dir: &out_dir,
            store_path: out_path,
            output_domain: "private/acme",
            target_domain: "private/acme",
            selector_tier: "ci-main",
            allowed_refs: &allowed_refs,
            ref_nar_hashes: &ref_nar_hashes,
            fod_hash: None,
            attested_at: now_secs,
            max_bytes: DEFAULT_MAX_PROMOTE_BYTES,
        })
        .unwrap();

        assert_eq!(promoted.attested_at, now_secs);
        assert_eq!(promoted.nix_binding.refs.len(), 1);
        assert_eq!(promoted.nix_binding.refs[0].1, dep_digest);

        let wal_dir = dir.path().join("wal");
        let reapi = Arc::new(MemoryReapiUpstream::new());
        let publisher = TerraneWalCatalogPublisher::new(
            Some(wal_dir.clone()),
            Some(Arc::clone(&reapi) as Arc<dyn ReapiUpstreamClient>),
        );
        publisher.publish_promoted(&promoted).await.unwrap();

        // 1. Verify persistent `0600` Ed25519 signer key and `STORE` descriptor via `terrane-sdk`.
        let key_path = wal_dir.join(BROKER_SIGNER_KEY_FILE);
        assert_eq!(fs::metadata(&key_path).unwrap().mode() & 0o777, 0o600);
        let loaded_key = SigningKeyFile::load(&key_path).unwrap();
        let pk = loaded_key.public_key();
        let trust = TrustPolicy::builder(
            vec![pk],
            SnapshotTrust::DaemonlessMonotonic {
                snapshot_keys: vec![pk],
            },
            FreshnessPolicy::monotonic(0),
        )
        .build()
        .unwrap();

        let reader = ClientBuilder::direct(DirectStoreSpec::fs(wal_dir.clone()), trust.clone())
            .connect_read_only()
            .await
            .unwrap();
        let _store_info = reader.store_info().await.unwrap();

        // 2. Verify signed WAL segment #1 and `ns = "nix"` realization under `private/acme`.
        let domain = Domain::private("acme").unwrap();
        let writer_id = WriterId::parse(BROKER_WAL_WRITER).unwrap();
        let dom_client = reader.domain(domain.clone());
        assert!(dom_client.read_wal(&writer_id, 1).await.unwrap().is_some());

        let rec1 = dom_client
            .nix()
            .get_binding(promoted.nix_binding.store_path.hash(), None)
            .await
            .unwrap()
            .expect("nix binding 1 must resolve via verified catalog");
        let spec1 = rec1.load_spec().await.unwrap();
        assert_eq!(spec1.store_path, promoted.nix_binding.store_path);
        assert_eq!(spec1.narinfo, promoted.nix_binding.narinfo);
        assert_eq!(spec1.refs, promoted.nix_binding.refs);
        let nar1_reader = rec1.open_nar().await.unwrap();
        let decoded_nar1 = nar1_reader.read_bytes(1024 * 1024).await.unwrap();
        assert_eq!(decoded_nar1, promoted.nar_bytes);

        // 3. Publish a second, multi-chunk (>300 KiB) output to verify WAL chaining
        //    (`seq = 2`), key reuse, and multi-chunk NAR streaming round-trip.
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
            attested_at: now_secs.saturating_add(5),
            max_bytes: DEFAULT_MAX_PROMOTE_BYTES,
        })
        .unwrap();
        publisher.publish_promoted(&promoted2).await.unwrap();

        let reader2 = ClientBuilder::direct(DirectStoreSpec::fs(wal_dir), trust)
            .connect_read_only()
            .await
            .unwrap();
        let dom_client2 = reader2.domain(domain);
        assert!(dom_client2.read_wal(&writer_id, 2).await.unwrap().is_some());
        let rec2 = dom_client2
            .nix()
            .get_binding(promoted2.nix_binding.store_path.hash(), None)
            .await
            .unwrap()
            .expect("nix binding 2 must resolve via verified catalog");
        assert!(rec2.nar_blob_id().is_chunked());
        let nar2_reader = rec2.open_nar().await.unwrap();
        let decoded_nar2 = nar2_reader.read_bytes(1024 * 1024).await.unwrap();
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

        let tree = NarNode::Dir {
            entries: vec![
                (
                    b"bin".to_vec(),
                    NarNode::Dir {
                        entries: vec![
                            (
                                b"run".to_vec(),
                                NarNode::File {
                                    executable: true,
                                    contents: b"#!/bin/sh\necho ok\n".to_vec(),
                                },
                            ),
                            (
                                b"run-link".to_vec(),
                                NarNode::Symlink {
                                    target: b"run".to_vec(),
                                },
                            ),
                        ],
                    },
                ),
                (
                    b"data.txt".to_vec(),
                    NarNode::File {
                        executable: false,
                        contents: b"hello".to_vec(),
                    },
                ),
            ],
        };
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
        let evil_tree = NarNode::File {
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
            let out_base = env_pairs
                .get("out")
                .and_then(|p| p.strip_prefix("/nix/store/"))
                .unwrap_or("out");
            if self.create_symlink_escape {
                let _ = fs::remove_dir_all(work.join(".aos-store"));
                let outside = self.base_dir.join("outside-host");
                fs::create_dir_all(&outside).unwrap();
                fs::write(outside.join(out_base), b"host-secret").unwrap();
                std::os::unix::fs::symlink(&outside, work.join(".aos-store")).unwrap();
            } else {
                fs::write(
                    work.join(".aos-store").join(out_base),
                    b"worker-built-bytes",
                )
                .unwrap();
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
                scope_path_info: BTreeMap::new(),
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

        // Verify Stage 2 unpack used clean minimal hardcoded env and safe tar flags.
        let env = transport.last_env.lock().unwrap().clone();
        assert!(!env.contains_key("LD_PRELOAD"));
        assert!(!env.contains_key("TAR_OPTIONS"));
        assert_eq!(env.get("PATH").map(String::as_str), Some("/bin:/usr/bin"));
        assert_eq!(env.get("HOME").map(String::as_str), Some("/work"));
        assert_eq!(env.get("TMPDIR").map(String::as_str), Some("/work"));
        assert_eq!(env.get("out").map(String::as_str), Some(out_path));

        let argv = transport.last_argv.lock().unwrap().clone();
        let script = argv.last().unwrap();
        assert!(script.contains("--no-same-owner"));
        assert!(script.contains("--no-same-permissions"));
        assert!(script.contains("rm -rf \"$out\""));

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
                scope_path_info: BTreeMap::new(),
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
        let streamed_nar = NarNode::File {
            executable: true,
            contents: streamed_payload.to_vec(),
        }
        .encode()
        .unwrap();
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

    #[test]
    fn real_nix_store_out_env_vars_and_output_bind_mount_planning() {
        let dir = tempfile::tempdir().unwrap();
        let host_work = dir.path().join("work");
        fs::create_dir_all(&host_work).unwrap();

        let out_path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-pkg-1.0";
        let dev_path = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-pkg-1.0-dev";
        let drv = Derivation {
            outputs: BTreeMap::from([
                (
                    "out".to_string(),
                    DrvOutput {
                        path: out_path.to_string(),
                        hash_algo: String::new(),
                        hash: String::new(),
                    },
                ),
                (
                    "dev".to_string(),
                    DrvOutput {
                        path: dev_path.to_string(),
                        hash_algo: String::new(),
                        hash: String::new(),
                    },
                ),
            ]),
            input_drvs: BTreeMap::new(),
            input_srcs: Vec::new(),
            platform: "x86_64-linux".to_string(),
            builder: "/bin/sh".to_string(),
            args: Vec::new(),
            env: BTreeMap::from([
                ("name".to_string(), "pkg-1.0".to_string()),
                ("out".to_string(), out_path.to_string()),
                ("dev".to_string(), dev_path.to_string()),
            ]),
        };

        let binds = plan_output_bind_mounts(&drv).unwrap();
        assert_eq!(binds.len(), 2);
        assert_eq!(binds[0].name, "dev");
        assert_eq!(binds[0].store_path, dev_path);
        assert_eq!(
            binds[0].host_rel_dir,
            ".aos-store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-pkg-1.0-dev"
        );
        assert_eq!(binds[1].name, "out");
        assert_eq!(binds[1].store_path, out_path);
        assert_eq!(
            binds[1].host_rel_dir,
            ".aos-store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-pkg-1.0"
        );

        let build_dir = host_work.join(".aos-build");
        fs::create_dir_all(&build_dir).unwrap();
        let env =
            prepare_nix_builder_env_and_files(&drv, &build_dir, 2, &BTreeMap::new(), None).unwrap();
        // Output env vars MUST point to their real `/nix/store/<hash>-<name>` paths.
        assert_eq!(env.get("out").map(String::as_str), Some(out_path));
        assert_eq!(env.get("dev").map(String::as_str), Some(dev_path));
        assert_eq!(env.get("NIX_STORE").map(String::as_str), Some("/nix/store"));
        assert_eq!(env.get("NIX_BUILD_TOP").map(String::as_str), Some("/build"));
        assert_eq!(env.get("NIX_BUILD_CORES").map(String::as_str), Some("2"));
        assert_eq!(env.get("TZ").map(String::as_str), Some("UTC"));
        assert!(env.contains_key("NIX_LOG_FD"));
    }

    #[test]
    fn structured_attrs_pass_as_file_and_export_references_graph() {
        let dir = tempfile::tempdir().unwrap();
        let build_dir1 = dir.path().join("work/.aos-build");
        fs::create_dir_all(&build_dir1).unwrap();

        let dep_a = "/nix/store/11111111111111111111111111111111-dep-a";
        let dep_b = "/nix/store/22222222222222222222222222222222-dep-b";
        let out_path = "/nix/store/33333333333333333333333333333333-app-1.0";

        let scope_info = BTreeMap::from([
            (
                dep_a.to_string(),
                crate::scope::ScopedPathInfo {
                    store_path: dep_a.to_string(),
                    nar_hash_sha256: [0x11; 32],
                    nar_size: 400,
                    references: vec![dep_b.to_string()],
                    deriver: None,
                    domain: "public".to_string(),
                    content_digest: [0x11; 32],
                    ca: None,
                },
            ),
            (
                dep_b.to_string(),
                crate::scope::ScopedPathInfo {
                    store_path: dep_b.to_string(),
                    nar_hash_sha256: [0x22; 32],
                    nar_size: 200,
                    references: Vec::new(),
                    deriver: None,
                    domain: "public".to_string(),
                    content_digest: [0x22; 32],
                    ca: None,
                },
            ),
        ]);

        // 1. Test `__structuredAttrs` with structured `exportReferencesGraph`.
        let drv_structured = Derivation {
            outputs: BTreeMap::from([(
                "out".to_string(),
                DrvOutput {
                    path: out_path.to_string(),
                    hash_algo: String::new(),
                    hash: String::new(),
                },
            )]),
            input_drvs: BTreeMap::new(),
            input_srcs: vec![dep_a.to_string()],
            platform: "x86_64-linux".to_string(),
            builder: "/bin/sh".to_string(),
            args: Vec::new(),
            env: BTreeMap::from([
                ("__structuredAttrs".to_string(), "1".to_string()),
                (
                    "__json".to_string(),
                    json!({
                        "name": "app-1.0",
                        "flags": ["--release", "--locked"],
                        "meta": {"tier": "core"},
                        "exportReferencesGraph": {
                            "closureA": [dep_a]
                        }
                    })
                    .to_string(),
                ),
            ]),
        };

        let env_s =
            prepare_nix_builder_env_and_files(&drv_structured, &build_dir1, 4, &scope_info, None)
                .unwrap();
        assert_eq!(
            env_s.get("NIX_ATTRS_JSON_FILE").map(String::as_str),
            Some("/build/.attrs.json")
        );
        assert_eq!(
            env_s.get("NIX_ATTRS_SH_FILE").map(String::as_str),
            Some("/build/.attrs.sh")
        );
        let attrs_json: Value =
            serde_json::from_slice(&fs::read(build_dir1.join(".attrs.json")).unwrap()).unwrap();
        assert_eq!(attrs_json["outputs"]["out"], json!(out_path));
        let closure_entries = attrs_json["closureA"].as_array().unwrap();
        assert_eq!(closure_entries.len(), 2);
        let attrs_sh = fs::read_to_string(build_dir1.join(".attrs.sh")).unwrap();
        assert!(attrs_sh.contains("declare -a flags="));
        assert!(attrs_sh.contains("declare -A meta="));

        // 2. Test `passAsFile` + traditional `exportReferencesGraph`.
        let build_dir2 = dir.path().join("work2/.aos-build");
        fs::create_dir_all(&build_dir2).unwrap();
        let drv_trad = Derivation {
            outputs: BTreeMap::from([(
                "out".to_string(),
                DrvOutput {
                    path: out_path.to_string(),
                    hash_algo: String::new(),
                    hash: String::new(),
                },
            )]),
            input_drvs: BTreeMap::new(),
            input_srcs: vec![dep_a.to_string()],
            platform: "x86_64-linux".to_string(),
            builder: "/bin/sh".to_string(),
            args: Vec::new(),
            env: BTreeMap::from([
                ("passAsFile".to_string(), "buildCommand".to_string()),
                ("buildCommand".to_string(), "echo hello > $out".to_string()),
                (
                    "exportReferencesGraph".to_string(),
                    format!("graphA {dep_a}"),
                ),
            ]),
        };

        let env_t = prepare_nix_builder_env_and_files(&drv_trad, &build_dir2, 2, &scope_info, None)
            .unwrap();
        assert!(!env_t.contains_key("buildCommand"));
        let cmd_path = env_t.get("buildCommandPath").unwrap();
        assert!(cmd_path.starts_with("/build/.attr-"));
        let attr_fname = Path::new(cmd_path).file_name().unwrap();
        assert_eq!(
            fs::read_to_string(build_dir2.join(attr_fname)).unwrap(),
            "echo hello > $out"
        );
        let graph_txt = fs::read_to_string(build_dir2.join("graphA")).unwrap();
        assert!(graph_txt.contains(dep_a));
        assert!(graph_txt.contains(dep_b));
    }

    struct RejectingReapiUpstream {
        err: crate::reapi_grpc::upstream::ReapiUpstreamError,
    }

    impl ReapiUpstreamClient for RejectingReapiUpstream {
        fn get_capabilities<'a>(
            &'a self,
            _instance_name: &'a str,
        ) -> crate::reapi_grpc::upstream::UpstreamFuture<
            'a,
            Result<
                crate::reapi_grpc::proto::ServerCapabilities,
                crate::reapi_grpc::upstream::ReapiUpstreamError,
            >,
        > {
            Box::pin(async move { Ok(crate::reapi_grpc::proto::ServerCapabilities::default()) })
        }

        fn find_missing_blobs<'a>(
            &'a self,
            _domain: &'a str,
            digests: Vec<ProtoDigest>,
        ) -> crate::reapi_grpc::upstream::UpstreamFuture<
            'a,
            Result<Vec<ProtoDigest>, crate::reapi_grpc::upstream::ReapiUpstreamError>,
        > {
            Box::pin(async move { Ok(digests) })
        }

        fn get_blob<'a>(
            &'a self,
            _domain: &'a str,
            _digest: ProtoDigest,
        ) -> crate::reapi_grpc::upstream::UpstreamFuture<
            'a,
            Result<Option<Bytes>, crate::reapi_grpc::upstream::ReapiUpstreamError>,
        > {
            Box::pin(async move { Ok(None) })
        }

        fn put_blob<'a>(
            &'a self,
            _domain: &'a str,
            _digest: ProtoDigest,
            _data: Bytes,
        ) -> crate::reapi_grpc::upstream::UpstreamFuture<
            'a,
            Result<(), crate::reapi_grpc::upstream::ReapiUpstreamError>,
        > {
            let err = self.err.clone();
            Box::pin(async move { Err(err) })
        }

        fn get_action_result_raw<'a>(
            &'a self,
            _domain: &'a str,
            _action_digest: ProtoDigest,
        ) -> crate::reapi_grpc::upstream::UpstreamFuture<
            'a,
            Result<Option<Vec<u8>>, crate::reapi_grpc::upstream::ReapiUpstreamError>,
        > {
            Box::pin(async move { Ok(None) })
        }

        fn update_action_result_raw<'a>(
            &'a self,
            _domain: &'a str,
            _action_digest: ProtoDigest,
            result_bytes: Vec<u8>,
        ) -> crate::reapi_grpc::upstream::UpstreamFuture<
            'a,
            Result<Vec<u8>, crate::reapi_grpc::upstream::ReapiUpstreamError>,
        > {
            Box::pin(async move { Ok(result_bytes) })
        }
    }

    #[tokio::test]
    async fn terrane_wal_catalog_publisher_tolerates_read_only_upstream() {
        let dir = tempfile::tempdir().unwrap();
        let out_dir = dir.path().join("out");
        fs::create_dir_all(&out_dir).unwrap();
        fs::write(out_dir.join("hello"), b"ok\n").unwrap();

        let promoted = promote_output(PromoteRequest {
            output_dir: &out_dir,
            store_path: "/nix/store/dddddddddddddddddddddddddddddddd-ro-test-1.0",
            output_domain: "public",
            target_domain: "public",
            selector_tier: "dev",
            allowed_refs: &BTreeSet::new(),
            ref_nar_hashes: &BTreeMap::new(),
            fod_hash: None,
            attested_at: 1_750_000_010,
            max_bytes: DEFAULT_MAX_PROMOTE_BYTES,
        })
        .unwrap();

        // 1. Explicit `--read-only-upstream` skips upstream writes even when upstream would error.
        let hard_fail_upstream: Arc<dyn ReapiUpstreamClient> = Arc::new(RejectingReapiUpstream {
            err: crate::reapi_grpc::upstream::ReapiUpstreamError::Transport(
                "connection reset".to_string(),
            ),
        });
        let pub_ro = TerraneWalCatalogPublisher::new(
            Some(dir.path().join("wal-ro")),
            Some(Arc::clone(&hard_fail_upstream)),
        )
        .with_read_only_upstream(true);
        pub_ro.publish_promoted(&promoted).await.unwrap();

        // 2. Without `--read-only-upstream`, numeric gRPC codes 7 (PERMISSION_DENIED),
        //    9 (FAILED_PRECONDITION), and 12 (UNIMPLEMENTED) are tolerated gracefully.
        for code in [7, 9, 12] {
            let ro_reject_upstream: Arc<dyn ReapiUpstreamClient> =
                Arc::new(RejectingReapiUpstream {
                    err: crate::reapi_grpc::upstream::ReapiUpstreamError::Grpc {
                        code,
                        message: "upstream rejected write".to_string(),
                    },
                });
            let pub_tolerate = TerraneWalCatalogPublisher::new(
                Some(dir.path().join(format!("wal-tolerate-{code}"))),
                Some(ro_reject_upstream),
            );
            pub_tolerate.publish_promoted(&promoted).await.unwrap();
        }

        // 3. Non-read-only numeric gRPC codes (e.g. 14 = UNAVAILABLE) fail even if
        //    the diagnostic string mentions "read-only", and transport errors fail.
        let unavailable_upstream: Arc<dyn ReapiUpstreamClient> = Arc::new(RejectingReapiUpstream {
            err: crate::reapi_grpc::upstream::ReapiUpstreamError::Grpc {
                code: 14,
                message: "read-only replica temporarily unavailable".to_string(),
            },
        });
        let pub_unavail = TerraneWalCatalogPublisher::new(None, Some(unavailable_upstream));
        assert!(pub_unavail.publish_promoted(&promoted).await.is_err());

        let pub_fail = TerraneWalCatalogPublisher::new(None, Some(hard_fail_upstream));
        assert!(pub_fail.publish_promoted(&promoted).await.is_err());
    }

    struct CallbackTransport {
        base_dir: PathBuf,
        on_exec: Box<dyn Fn(&Path, &BTreeMap<String, String>) + Send + Sync>,
    }

    impl SandboxDaemonTransport for CallbackTransport {
        fn rpc(&self, request: &Value) -> Result<Value, String> {
            let op = request.get("do").and_then(Value::as_str).unwrap_or("");
            match op {
                "create" => {
                    fs::create_dir_all(self.work_dir(88)).unwrap();
                    Ok(json!({"result": "ok", "sandbox": 88}))
                }
                "start" | "stop" | "remove" => Ok(json!({"result": "ok"})),
                other => Err(format!("unexpected rpc {other}")),
            }
        }

        fn exec_worker(
            &self,
            child_id: u64,
            _argv: &[String],
            env_pairs: &BTreeMap<String, String>,
        ) -> Result<WorkerExecOutput, String> {
            (self.on_exec)(&self.work_dir(child_id), env_pairs);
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

    #[tokio::test]
    async fn executor_promotes_file_symlink_and_dir_outputs_with_wal_and_reapi() {
        let dir = tempfile::tempdir().unwrap();
        let store_root = dir.path().join("broker-store");
        let wal_dir = dir.path().join("wal");
        let reapi = Arc::new(MemoryReapiUpstream::new());
        let catalog = Arc::new(TerraneWalCatalogPublisher::new(
            Some(wal_dir.clone()),
            Some(Arc::clone(&reapi) as Arc<dyn ReapiUpstreamClient>),
        ));
        let publisher = Arc::new(HostBrokerStorePublisher::new(store_root.clone(), None));

        let dep_path = "/nix/store/11111111111111111111111111111111-dep-1.0".to_string();
        let file_out = "/nix/store/22222222222222222222222222222222-file-out".to_string();
        let link_out = "/nix/store/33333333333333333333333333333333-link-out".to_string();
        let dir_out = "/nix/store/44444444444444444444444444444444-dir-out".to_string();

        let dep_for_cb = dep_path.clone();
        let transport = Arc::new(CallbackTransport {
            base_dir: dir.path().to_path_buf(),
            on_exec: Box::new(move |work, env| {
                let store = work.join(".aos-store");
                // Confirm declared outputs do NOT pre-exist before the builder creates them.
                let f_base = env["file"].strip_prefix("/nix/store/").unwrap();
                let l_base = env["link"].strip_prefix("/nix/store/").unwrap();
                let d_base = env["dir"].strip_prefix("/nix/store/").unwrap();
                assert!(!store.join(f_base).exists());
                assert!(!store.join(l_base).exists());
                assert!(!store.join(d_base).exists());

                // 1. Regular file output (e.g. writeText/fetchurl).
                fs::write(store.join(f_base), format!("uses {dep_for_cb}\n")).unwrap();
                // 2. Root symlink output targeting an allowed dependency store path.
                std::os::unix::fs::symlink(format!("{dep_for_cb}/bin/tool"), store.join(l_base))
                    .unwrap();
                // 3. Directory output.
                fs::create_dir_all(store.join(d_base).join("share")).unwrap();
                fs::write(store.join(d_base).join("share/info.txt"), b"hello dir").unwrap();
            }),
        });

        let executor = SandboxDaemonBuildExecutor::with_transport(
            transport as Arc<dyn SandboxDaemonTransport>,
            publisher,
        )
        .with_catalog_publisher(catalog);

        let drv = Derivation {
            outputs: BTreeMap::from([
                (
                    "file".to_string(),
                    DrvOutput {
                        path: file_out.clone(),
                        hash_algo: String::new(),
                        hash: String::new(),
                    },
                ),
                (
                    "link".to_string(),
                    DrvOutput {
                        path: link_out.clone(),
                        hash_algo: String::new(),
                        hash: String::new(),
                    },
                ),
                (
                    "dir".to_string(),
                    DrvOutput {
                        path: dir_out.clone(),
                        hash_algo: String::new(),
                        hash: String::new(),
                    },
                ),
            ]),
            input_drvs: BTreeMap::new(),
            input_srcs: vec![dep_path.clone()],
            platform: "x86_64-linux".to_string(),
            builder: "/bin/sh".to_string(),
            args: Vec::new(),
            env: BTreeMap::new(),
        };
        let planned_spec = plan_ephemeral_build_spec(
            Some(1),
            &drv,
            vec![dep_path.clone()],
            crate::DEFAULT_EPHEMERAL_BASE,
            "public",
            false,
        );

        let outcome = executor
            .execute(BuildExecutionRequest {
                drv_path: "/nix/store/55555555555555555555555555555555-multi.drv".to_string(),
                drv,
                planned_spec,
                output_domain: "public".to_string(),
                selector_tier: "dev".to_string(),
                ref_nar_hashes: BTreeMap::new(),
                scope_path_info: BTreeMap::new(),
                raw_unpack_fd: None,
            })
            .await
            .unwrap();
        assert_eq!(outcome.status, BuildStatus::Built);
        assert_eq!(outcome.built_outputs.len(), 3);

        // Verify all three shapes were published into `.broker-store/public` AND REAPI CAS + WAL.
        let pub_dir = store_root.join("public");
        assert!(
            fs::symlink_metadata(pub_dir.join("22222222222222222222222222222222-file-out"))
                .unwrap()
                .is_file()
        );
        assert!(
            fs::symlink_metadata(pub_dir.join("33333333333333333333333333333333-link-out"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(
            fs::symlink_metadata(pub_dir.join("44444444444444444444444444444444-dir-out"))
                .unwrap()
                .is_dir()
        );

        // Streaming promotion must upload every output to REAPI CAS and WAL.
        for entry in outcome.built_outputs.values() {
            let digest = ProtoDigest {
                hash: hex::encode(entry.nar_hash_sha256),
                size_bytes: i64::try_from(entry.nar_size).unwrap(),
            };
            assert!(
                reapi.get_blob("public", digest).await.unwrap().is_some(),
                "streamed output {} missing from REAPI CAS",
                entry.store_path
            );
        }
        let loaded_key = SigningKeyFile::load(wal_dir.join(BROKER_SIGNER_KEY_FILE)).unwrap();
        let pk = loaded_key.public_key();
        let trust = TrustPolicy::builder(
            vec![pk],
            SnapshotTrust::DaemonlessMonotonic {
                snapshot_keys: vec![pk],
            },
            FreshnessPolicy::monotonic(0),
        )
        .build()
        .unwrap();
        let reader = ClientBuilder::direct(DirectStoreSpec::fs(wal_dir.clone()), trust)
            .connect_read_only()
            .await
            .unwrap();
        let writer_id = WriterId::parse(BROKER_WAL_WRITER).unwrap();
        assert!(
            reader
                .domain(Domain::public())
                .read_wal(&writer_id, 3)
                .await
                .unwrap()
                .is_some(),
            "streaming promotion must emit signed WAL segments for all 3 outputs"
        );

        let _ = remove_path_any(&store_root);
    }

    #[tokio::test]
    async fn executor_two_phase_blocks_transitive_disallowed_requisites_without_partial_publish() {
        let dir = tempfile::tempdir().unwrap();
        let store_root = dir.path().join("broker-store");
        let events = Arc::new(Mutex::new(Vec::new()));
        let publisher = Arc::new(HostBrokerStorePublisher::new(store_root.clone(), None));

        // Output `a` sorts BEFORE `z` alphabetically. `a` references `z`, and `z`
        // references `forbidden_dep` which is listed in `a`'s `disallowedRequisites`.
        let forbidden_dep = "/nix/store/11111111111111111111111111111111-forbidden-1.0".to_string();
        let a_path = "/nix/store/22222222222222222222222222222222-out-a".to_string();
        let z_path = "/nix/store/33333333333333333333333333333333-out-z".to_string();

        let forbidden_cb = forbidden_dep.clone();
        let z_cb = z_path.clone();
        let transport = Arc::new(CallbackTransport {
            base_dir: dir.path().to_path_buf(),
            on_exec: Box::new(move |work, env| {
                let store = work.join(".aos-store");
                let a_base = env["a"].strip_prefix("/nix/store/").unwrap();
                let z_base = env["z"].strip_prefix("/nix/store/").unwrap();
                fs::write(store.join(a_base), format!("points-to {z_cb}\n")).unwrap();
                fs::write(store.join(z_base), format!("leaks {forbidden_cb}\n")).unwrap();
            }),
        });

        let executor = SandboxDaemonBuildExecutor::with_transport(
            transport as Arc<dyn SandboxDaemonTransport>,
            publisher,
        )
        .with_catalog_publisher(Arc::new(RecordingCatalog {
            events: Arc::clone(&events),
        }));

        let drv = Derivation {
            outputs: BTreeMap::from([
                (
                    "a".to_string(),
                    DrvOutput {
                        path: a_path.clone(),
                        hash_algo: String::new(),
                        hash: String::new(),
                    },
                ),
                (
                    "z".to_string(),
                    DrvOutput {
                        path: z_path.clone(),
                        hash_algo: String::new(),
                        hash: String::new(),
                    },
                ),
            ]),
            input_drvs: BTreeMap::new(),
            input_srcs: vec![forbidden_dep.clone()],
            platform: "x86_64-linux".to_string(),
            builder: "/bin/sh".to_string(),
            args: Vec::new(),
            env: BTreeMap::from([("disallowedRequisites".to_string(), forbidden_dep.clone())]),
        };
        let planned_spec = plan_ephemeral_build_spec(
            Some(1),
            &drv,
            vec![forbidden_dep],
            crate::DEFAULT_EPHEMERAL_BASE,
            "public",
            false,
        );

        let outcome = executor
            .execute(BuildExecutionRequest {
                drv_path: "/nix/store/44444444444444444444444444444444-two-phase.drv".to_string(),
                drv,
                planned_spec,
                output_domain: "public".to_string(),
                selector_tier: "dev".to_string(),
                ref_nar_hashes: BTreeMap::new(),
                scope_path_info: BTreeMap::new(),
                raw_unpack_fd: None,
            })
            .await
            .unwrap();

        assert_eq!(outcome.status, BuildStatus::PermanentFailure);
        assert!(
            outcome.error_msg.contains("disallowed"),
            "expected disallowedRequisites rejection, got: {}",
            outcome.error_msg
        );
        // Zero catalog publications and zero outputs committed or left behind in `.broker-store`.
        assert!(events.lock().unwrap().is_empty());
        let pub_dir = store_root.join("public");
        assert!(
            !pub_dir
                .join("22222222222222222222222222222222-out-a")
                .exists()
        );
        assert!(
            !pub_dir
                .join("33333333333333333333333333333333-out-z")
                .exists()
        );
        for entry in fs::read_dir(&pub_dir).unwrap().flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            assert!(
                !s.starts_with(".tmp-"),
                "uncommitted temp staging file leaked: {s}"
            );
        }
    }

    #[test]
    fn broker_store_isolates_quotas_per_domain_and_creates_flock_file() {
        let dir = tempfile::tempdir().unwrap();
        let store_root = dir.path().join("broker-store");
        let publisher = HostBrokerStorePublisher::new(store_root.clone(), None).with_quotas(200, 1);

        let pub_entry = "/nix/store/11111111111111111111111111111111-pub-item";
        let team_a_1 = "/nix/store/22222222222222222222222222222222-teama-1";
        let team_a_2 = "/nix/store/33333333333333333333333333333333-teama-2";

        publisher
            .publish_file("public", pub_entry, &[b'p'; 120], &[])
            .unwrap();
        publisher
            .publish_file("private/team-a", team_a_1, &[b'a'; 120], &[])
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(15));
        publisher
            .publish_file("private/team-a", team_a_2, &[b'b'; 120], &[])
            .unwrap();

        let pub_dir = store_root.join(domain_store_slug("public").unwrap());
        let team_a_dir = store_root.join(domain_store_slug("private/team-a").unwrap());
        assert!(pub_dir.join(".quota.lock").exists());
        assert!(team_a_dir.join(".quota.lock").exists());
        assert!(
            pub_dir
                .join("11111111111111111111111111111111-pub-item")
                .exists(),
            "eviction in private/team-a must NEVER evict entries in public"
        );
        assert!(
            !team_a_dir
                .join("22222222222222222222222222222222-teama-1")
                .exists(),
            "oldest entry within private/team-a must be evicted by its own quota"
        );
        assert!(
            team_a_dir
                .join("33333333333333333333333333333333-teama-2")
                .exists()
        );
    }

    #[tokio::test]
    async fn http_nix_cache_upload_handles_promoted_streamed_dedup_readonly_and_errors() {
        use axum::Router;
        use axum::extract::{Path as AxumPath, State};
        use axum::http::{Method, StatusCode};
        use axum::routing::any;
        use std::sync::Mutex;

        #[derive(Default)]
        struct MockCacheState {
            requests: Vec<(String, String)>,
            nars: BTreeMap<String, Vec<u8>>,
            narinfos: BTreeMap<String, String>,
            forced_status: Option<StatusCode>,
        }

        async fn handle_req(
            State(state): State<Arc<Mutex<MockCacheState>>>,
            method: Method,
            AxumPath(tail): AxumPath<String>,
            body: Bytes,
        ) -> StatusCode {
            let mut st = state.lock().unwrap();
            let path = format!("/{tail}");
            st.requests.push((method.to_string(), path.clone()));
            if let Some(code) = st.forced_status {
                return code;
            }
            match method {
                Method::HEAD => {
                    if st.narinfos.contains_key(&path) {
                        StatusCode::OK
                    } else {
                        StatusCode::NOT_FOUND
                    }
                }
                Method::PUT => {
                    if path.starts_with("/nar/") {
                        st.nars.insert(path, body.to_vec());
                        StatusCode::OK
                    } else if path.ends_with(".narinfo") {
                        let text = String::from_utf8(body.to_vec()).unwrap();
                        st.narinfos.insert(path, text);
                        StatusCode::OK
                    } else {
                        StatusCode::NOT_FOUND
                    }
                }
                _ => StatusCode::METHOD_NOT_ALLOWED,
            }
        }

        let state = Arc::new(Mutex::new(MockCacheState::default()));
        let app = Router::new()
            .route("/{*tail}", any(handle_req))
            .with_state(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let base_url = format!("http://{addr}");

        let dir = tempfile::tempdir().unwrap();
        let out1 = dir.path().join("out1");
        fs::create_dir_all(&out1).unwrap();
        let dep_ref = "/nix/store/11111111111111111111111111111111-dep-lib".to_string();
        fs::write(out1.join("hello.txt"), format!("uses {dep_ref}\n")).unwrap();

        let store_hash_1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let store_path_1 = format!("/nix/store/{store_hash_1}-promoted-pkg");
        let promoted = crate::promote::promote_output(PromoteRequest {
            output_dir: &out1,
            store_path: &store_path_1,
            output_domain: "public",
            target_domain: "public",
            selector_tier: "dev",
            allowed_refs: &BTreeSet::from([dep_ref.clone()]),
            ref_nar_hashes: &BTreeMap::new(),
            fod_hash: None,
            attested_at: 1_750_000_020,
            max_bytes: DEFAULT_MAX_PROMOTE_BYTES,
        })
        .unwrap();
        let nar_hash_1 = encode_nix_base32(&promoted.nar_hash_sha256);

        let publisher = TerraneWalCatalogPublisher::new(None, None)
            .with_nix_upload_url(Some(base_url.clone()))
            .unwrap();

        // 1. `publish_promoted`: HEAD miss -> PUT /nar/<hash>.nar -> PUT /<hash>.narinfo.
        publisher.publish_promoted(&promoted).await.unwrap();
        {
            let st = state.lock().unwrap();
            assert_eq!(
                st.requests,
                vec![
                    ("HEAD".to_string(), format!("/{store_hash_1}.narinfo")),
                    ("PUT".to_string(), format!("/nar/{nar_hash_1}.nar")),
                    ("PUT".to_string(), format!("/{store_hash_1}.narinfo")),
                ]
            );
            assert_eq!(
                st.nars.get(&format!("/nar/{nar_hash_1}.nar")),
                Some(&promoted.nar_bytes)
            );
            let uploaded_info = st
                .narinfos
                .get(&format!("/{store_hash_1}.narinfo"))
                .unwrap();
            assert!(uploaded_info.contains(&format!("StorePath: {store_path_1}\n")));
            assert!(uploaded_info.contains(&format!("URL: nar/{nar_hash_1}.nar\n")));
            assert!(uploaded_info.contains("Compression: none\n"));
            assert!(uploaded_info.contains(&format!("FileHash: sha256:{nar_hash_1}\n")));
            assert!(uploaded_info.contains(&format!("FileSize: {}\n", promoted.nar_size)));
            assert!(uploaded_info.contains(&format!("NarHash: sha256:{nar_hash_1}\n")));
            assert!(uploaded_info.contains(&format!("NarSize: {}\n", promoted.nar_size)));
            assert!(
                uploaded_info.contains("References: 11111111111111111111111111111111-dep-lib\n")
            );
        }

        // 2. Second `publish_promoted` sees HEAD 200 OK and skips both PUTs.
        state.lock().unwrap().requests.clear();
        publisher.publish_promoted(&promoted).await.unwrap();
        {
            let st = state.lock().unwrap();
            assert_eq!(
                st.requests,
                vec![("HEAD".to_string(), format!("/{store_hash_1}.narinfo"))]
            );
        }

        // 3. `publish_streamed`: streams canonical NAR from temp file via HEAD -> PUT NAR -> PUT narinfo.
        let out2_parent = dir.path().join("anchor");
        let out2 = out2_parent.join("out2");
        fs::create_dir_all(&out2).unwrap();
        fs::write(out2.join("streamed.bin"), vec![0x5Au8; 300_000]).unwrap();
        let store_hash_2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let store_path_2 = format!("/nix/store/{store_hash_2}-streamed-pkg");
        let broker_store = HostBrokerStorePublisher::new(dir.path().join("broker-store"), None);
        let staged = broker_store
            .stage_streamed_output_under_anchor(
                &out2_parent,
                &["out2"],
                PromoteRequest {
                    output_dir: &out2,
                    store_path: &store_path_2,
                    output_domain: "public",
                    target_domain: "public",
                    selector_tier: "dev",
                    allowed_refs: &BTreeSet::new(),
                    ref_nar_hashes: &BTreeMap::new(),
                    fod_hash: None,
                    attested_at: 1_750_000_021,
                    max_bytes: DEFAULT_MAX_PROMOTE_BYTES,
                },
            )
            .unwrap();
        let nar_hash_2 = encode_nix_base32(&staged.streamed.nar_hash_sha256);

        state.lock().unwrap().requests.clear();
        publisher
            .publish_streamed(&staged.streamed, staged.disk_path())
            .await
            .unwrap();
        {
            let st = state.lock().unwrap();
            assert_eq!(
                st.requests,
                vec![
                    ("HEAD".to_string(), format!("/{store_hash_2}.narinfo")),
                    ("PUT".to_string(), format!("/nar/{nar_hash_2}.nar")),
                    ("PUT".to_string(), format!("/{store_hash_2}.narinfo")),
                ]
            );
            let uploaded_nar = st.nars.get(&format!("/nar/{nar_hash_2}.nar")).unwrap();
            assert_eq!(uploaded_nar.len() as u64, staged.streamed.nar_size);
            let actual_sha: [u8; 32] = Sha256::digest(uploaded_nar).into();
            assert_eq!(actual_sha, staged.streamed.nar_hash_sha256);
        }

        // 4. `read_only_upstream = true` skips all HTTP requests.
        state.lock().unwrap().requests.clear();
        let ro_publisher = TerraneWalCatalogPublisher::new(None, None)
            .with_nix_upload_url(Some(base_url.clone()))
            .unwrap()
            .with_read_only_upstream(true);
        ro_publisher.publish_promoted(&promoted).await.unwrap();
        ro_publisher
            .publish_streamed(&staged.streamed, staged.disk_path())
            .await
            .unwrap();
        assert!(state.lock().unwrap().requests.is_empty());

        // 5. Tolerate 403 / 503 rejections and connection errors without failing builds.
        for code in [StatusCode::FORBIDDEN, StatusCode::SERVICE_UNAVAILABLE] {
            state.lock().unwrap().forced_status = Some(code);
            publisher.publish_promoted(&promoted).await.unwrap();
            publisher
                .publish_streamed(&staged.streamed, staged.disk_path())
                .await
                .unwrap();
        }
        server_task.abort();

        // Closed / unreachable port is tolerated without aborting the build.
        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);
        let dead_publisher = TerraneWalCatalogPublisher::new(None, None)
            .with_nix_upload_url(Some(format!("http://{dead_addr}")))
            .unwrap();
        dead_publisher.publish_promoted(&promoted).await.unwrap();
    }
}
