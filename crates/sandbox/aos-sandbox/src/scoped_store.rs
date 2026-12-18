//! Synthesized per-sandbox `.trnindex` `/nix/store` mounts over host-side
//! `terrane-fuse` (`FOPEN_PASSTHROUGH`) and per-domain `terrane-cached` routing.
//!
//! Never mounts `/run/terrane/cache.sock` inside any sandbox. Instead, the host
//! compiles a synthetic `.trnindex` containing **only** the verified,
//! reference-closed Nix store closure for a sandbox, acquires a delegated
//! paginated lease on that sandbox's disclosure-domain cache socket
//! (`<ipc_dir>/domains/<domain>/cache.sock`), and serves `/nix/store` read-only
//! via `terrane-fuse --passthrough --uid <slot> --gid <slot>`.
//!
//! Because `Lookup`/`Getattr`/`Readdir` execute 100% in memory against the
//! compiled `.trnindex`, probing any store path outside the sandbox's closure
//! returns `ENOENT` with zero cache IPC (zero existence oracle).

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use aos_sandbox_core::layout::run_dir;
use aos_sandbox_core::store_plan::{StoreGraph, is_closed};
use serde::{Deserialize, Serialize};
use terrane_sdk::host_cache::{
    HostCacheClient, HostCacheError, HostCacheOps, domain_cache_ipc_dir as sdk_domain_cache_ipc_dir,
};
use terrane_sdk::index::{IndexBuilder, LoadedIndex, write_atomic_index_bytes};
use terrane_sdk::mount::{FuseMountSpec, ReaderMode, is_mountpoint, spawn_fuse_detached};
use terrane_sdk::surfaces::nix::{
    DEFAULT_NIX_STORE_DIR, NixBindingSpec, build_virtual_store_tree as sdk_build_virtual_store_tree,
};
use terrane_sdk::{BlobId, Domain, FileId, ObjectDigest, TreeNode};

use crate::sys::{
    is_verified_process_alive, make_mount_shared, mount_idmapped_bind, send_verified_signal,
};
use crate::terrane_bridge::release_cache_lease;

/// Default system UID for the unprivileged `terrane-fuse` daemon on AOS.
pub const DEFAULT_TERRANE_FUSE_UID: u32 = 424;

/// Default lease TTL (seconds) for a mounted sandbox `/nix/store` FUSE view.
pub const SCOPED_STORE_LEASE_TTL_SECS: u64 = 86_400;

/// Resolves the isolated per-domain `terrane-cached` IPC directory for `domain`.
///
/// - `"public"` prefers `<ipc_dir>/domains/public` when present and falls back
///   to `<ipc_dir>` for single-domain hosts.
/// - `"private/<name>"` and `"private:<name>"` map strictly to a collision-free
///   `<ipc_dir>/domains/private-<encoded>` slug (`-` escaped as `--`, `.`
///   escaped as `-d`) and **never** fall back to the public `cache.sock`.
///
/// # Errors
///
/// Returns an error string if `domain` is empty, malformed, or contains path
/// traversal characters.
pub fn domain_cache_ipc_dir(ipc_dir: &Path, domain: &str) -> Result<PathBuf, String> {
    let parsed = Domain::parse_sandbox(domain).map_err(|err| err.to_string())?;
    Ok(sdk_domain_cache_ipc_dir(ipc_dir, &parsed))
}

/// Projects a canonicalized Nix closure into a canonical virtual `/nix/store`
/// [`TreeNode::Dir`] whose entries are sorted strictly ascending by
/// `<hash>-<name>`, directly consumable by [`IndexBuilder::compile`].
///
/// # Errors
///
/// Returns an error string if any store path is invalid, duplicate base names
/// collide, or any provided subtree is not canonical.
pub fn build_virtual_store_tree(
    closure: &BTreeMap<String, NixBindingSpec>,
    subtrees: &BTreeMap<String, TreeNode>,
) -> Result<TreeNode, String> {
    sdk_build_virtual_store_tree(closure, subtrees).map_err(|err| err.to_string())
}

/// Output of compiling a verified, reference-closed per-sandbox `/nix/store`
/// structural index (`.trnindex`) and its required cache lease keys.
#[derive(Debug, Clone)]
pub struct CompiledScopedStore {
    /// Validated compiled structural index ready to write for `terrane-fuse`.
    pub index: LoadedIndex,
    /// Deduplicated `(sealed_id, content_ref)` digests to pin in `terrane-cached`.
    pub lease_keys: Vec<ObjectDigest>,
    /// Sorted full `/nix/store/<hash>-<name>` paths included in this view.
    pub closure_paths: Vec<String>,
}

/// Verifies that `closure` is reference-closed (`store_plan::is_closed`),
/// projects it into a canonical virtual `/nix/store` directory tree, compiles
/// and validates a binary `.trnindex`, and collects all content and
/// sealed-file lease digests.
///
/// # Errors
///
/// Returns an error string if `closure` is not reference-closed, contains
/// invalid store paths or non-canonical subtrees, or fails `.trnindex`
/// compilation/validation.
pub fn compile_scoped_store_index<F>(
    closure: &BTreeMap<String, NixBindingSpec>,
    subtrees: &BTreeMap<String, TreeNode>,
    sealing_fn: F,
) -> Result<CompiledScopedStore, String>
where
    F: Fn(BlobId) -> FileId,
{
    let mut graph_entries: Vec<(String, Vec<String>)> = Vec::with_capacity(closure.len());
    let mut member_paths: Vec<String> = Vec::with_capacity(closure.len());
    for binding in closure.values() {
        let full_path = binding.store_path.full_path(DEFAULT_NIX_STORE_DIR);
        let refs: Vec<String> = binding
            .refs
            .iter()
            .map(|(ref_path, _)| ref_path.full_path(DEFAULT_NIX_STORE_DIR))
            .collect();
        graph_entries.push((full_path.clone(), refs));
        member_paths.push(full_path);
    }
    let graph = StoreGraph::from_entries(graph_entries);
    member_paths.sort();
    member_paths.dedup();

    if !is_closed(&graph, &member_paths) {
        return Err("scoped /nix/store closure is not reference-closed".to_owned());
    }

    let root_node = build_virtual_store_tree(closure, subtrees)
        .map_err(|err| format!("build virtual /nix/store tree: {err}"))?;

    let index = IndexBuilder::compile(&root_node, sealing_fn)
        .map_err(|err| format!("compile scoped store .trnindex: {err}"))?;
    let lease_keys = index.collect_lease_keys();

    Ok(CompiledScopedStore {
        index,
        lease_keys,
        closure_paths: member_paths,
    })
}

/// Atomically writes compiled `.trnindex` bytes to `index_path` (mode `0644`)
/// via sibling tempfile + `sync_all` + `rename` so a following-mode
/// `terrane-fuse` process can reload cleanly on `SIGHUP`.
///
/// # Errors
///
/// Returns an error string if directory creation, writing, fsyncing, or
/// renaming fails.
pub fn write_atomic_scoped_index(index_path: &Path, index_bytes: &[u8]) -> Result<(), String> {
    write_atomic_index_bytes(index_path, index_bytes).map_err(|err| err.to_string())
}

/// Returns the host runtime state file path (`/run/aos-sandbox/<id>/scoped-store.json`)
/// recording an active scoped `terrane-fuse` mount and its delegated lease ID.
#[must_use]
pub fn scoped_store_state_path(id: u64) -> PathBuf {
    PathBuf::from(run_dir(id)).join("scoped-store.json")
}

/// Returns the `MS_SHARED` parent staging directory (`/run/aos-sandbox/<id>/nix`)
/// whose child `store/` mountpoint hosts `terrane-fuse`.
///
/// Binding this `MS_SHARED` parent directory into the sandbox at `/nix` ensures
/// that `terrane-fuse`'s `MOVE_MOUNT_BENEATH` + `umount2(MNT_DETACH)` reloads on
/// `<parent>/store` propagate atomically into the running container's `/nix/store`.
#[must_use]
pub fn scoped_nix_parent_dir(id: u64) -> PathBuf {
    PathBuf::from(run_dir(id)).join("nix")
}

/// Persisted runtime state for an active per-sandbox scoped `terrane-fuse`
/// `/nix/store` mount.
///
/// ```json
/// {
///   "fusePid": 1234,
///   "leaseId": 7,
///   "domain": "public",
///   "cacheIpcDir": "/run/terrane/domains/public",
///   "indexPath": "/run/aos-sandbox/1/store.trnindex",
///   "mountpoint": "/run/aos-sandbox/1/nix/store",
///   "closurePaths": ["/nix/store/..."]
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopedStoreState {
    /// PID of the running `terrane-fuse --mode following` daemon.
    pub fuse_pid: u32,
    /// `/proc/<fuse_pid>/stat` field 22 (`starttime`) captured when `fuse_pid`
    /// was spawned so subsequent `SIGHUP`/`SIGTERM` signals are verified via
    /// `pidfd_open` against PID reuse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proc_starttime: Option<u64>,
    /// Delegated `terrane-cached` lease ID used by `terrane-fuse` (`--lease`).
    pub lease_id: Option<u64>,
    /// Immutable disclosure domain (`"public"` or `"private/<name>"`).
    pub domain: String,
    /// Domain-scoped `terrane-cached` IPC directory.
    pub cache_ipc_dir: PathBuf,
    /// Path to the active `.trnindex` structural index file.
    pub index_path: PathBuf,
    /// Host FUSE mountpoint (`<nix_parent>/store`).
    pub mountpoint: PathBuf,
    /// Sorted `/nix/store/...` paths currently included in `index_path`.
    pub closure_paths: Vec<String>,
}

/// Atomically persists [`ScopedStoreState`] to `path` (mode `0600`).
///
/// # Errors
/// Returns an error string if serialization or atomic file replacement fails.
pub fn save_scoped_store_state(path: &Path, state: &ScopedStoreState) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create scoped store state dir {}: {e}", parent.display()))?;
    }
    let body = serde_json::to_vec_pretty(state)
        .map_err(|e| format!("serialize scoped store state: {e}"))?;
    let tmp = path.with_extension(format!("json.{}.tmp", std::process::id()));
    fs::write(&tmp, &body)
        .map_err(|e| format!("write temp scoped store state {}: {e}", tmp.display()))?;
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename {} -> {}: {e}", tmp.display(), path.display())
    })?;
    Ok(())
}

/// Loads persisted [`ScopedStoreState`] from `path`, returning `Ok(None)` if
/// the file does not exist.
///
/// # Errors
/// Returns an error string if reading or decoding fails.
pub fn load_scoped_store_state(path: &Path) -> Result<Option<ScopedStoreState>, String> {
    if !path.is_file() {
        return Ok(None);
    }
    let raw =
        fs::read(path).map_err(|e| format!("read scoped store state {}: {e}", path.display()))?;
    let state: ScopedStoreState = serde_json::from_slice(&raw)
        .map_err(|e| format!("parse scoped store state {}: {e}", path.display()))?;
    Ok(Some(state))
}

/// Prepares an `MS_SHARED` parent staging mount at `nix_parent` (e.g.
/// `/run/aos-sandbox/<id>/nix`) and creates its child `store/` and `var/`
/// mountpoints so `MOVE_MOUNT_BENEATH` reloads on `<nix_parent>/store`
/// propagate atomically into a container bound with `--bind-ro=<nix_parent>:/nix`
/// while systemd-mode sandboxes can bind writable `/nix/var` on top of `var/`.
///
/// # Errors
/// Returns an error string if directory creation or bind/propagation setup fails.
pub fn prepare_shared_nix_parent(nix_parent: &Path) -> Result<PathBuf, String> {
    fs::create_dir_all(nix_parent)
        .map_err(|e| format!("mkdir shared nix parent {}: {e}", nix_parent.display()))?;
    let _ = fs::set_permissions(nix_parent, fs::Permissions::from_mode(0o755));

    if !is_mountpoint(nix_parent) {
        mount_idmapped_bind(nix_parent, nix_parent, None, false, false, false, false)
            .map_err(|e| format!("bind-mount shared nix parent {}: {e}", nix_parent.display()))?;
        make_mount_shared(nix_parent).map_err(|e| {
            format!(
                "mark shared nix parent {} MS_SHARED: {e}",
                nix_parent.display()
            )
        })?;
    }

    let store_mp = nix_parent.join("store");
    fs::create_dir_all(&store_mp)
        .map_err(|e| format!("mkdir scoped store mountpoint {}: {e}", store_mp.display()))?;
    let _ = fs::set_permissions(&store_mp, fs::Permissions::from_mode(0o755));

    let var_mp = nix_parent.join("var");
    fs::create_dir_all(&var_mp)
        .map_err(|e| format!("mkdir scoped nix/var mountpoint {}: {e}", var_mp.display()))?;
    let _ = fs::set_permissions(&var_mp, fs::Permissions::from_mode(0o755));

    Ok(store_mp)
}

/// Stops an active scoped `terrane-fuse` daemon (verified via `pidfd_open` +
/// `/proc/<pid>/stat` starttime), detaches its FUSE mountpoint, and releases
/// its delegated `terrane-cached` lease cleanly.
pub fn teardown_scoped_store(state: &ScopedStoreState) {
    let _ = send_verified_signal(state.fuse_pid, state.proc_starttime, libc::SIGTERM);
    detach_mountpoint_best_effort(&state.mountpoint);
    if let Some(lid) = state.lease_id {
        release_cache_lease(&state.cache_ipc_dir, lid);
    }
}

/// Parameters for mounting or atomically reloading a per-sandbox read-only
/// `terrane-fuse` `/nix/store` view.
#[derive(Debug, Clone)]
pub struct ScopedStoreMountSpec<'a> {
    /// Disclosure domain (`"public"` or `"private/<name>"`).
    pub domain: &'a str,
    /// Root Terrane IPC directory (contains `domains/<slug>/cache.sock`).
    pub terrane_ipc_dir: &'a Path,
    /// Path to write the compiled `.trnindex` file.
    pub index_path: &'a Path,
    /// Target read-only `/nix/store` mountpoint for the sandbox.
    pub mountpoint: &'a Path,
    /// Host UID corresponding to guest UID 0 for this sandbox slot.
    pub slot_uid: u32,
    /// Host GID corresponding to guest GID 0 for this sandbox slot.
    pub slot_gid: u32,
    /// Host UID of the `terrane-fuse` process receiving the lease (note:
    /// `terrane-fuse --mode following` runs as root for `MOVE_MOUNT_BENEATH`
    /// `CAP_SYS_ADMIN` and `0o700` runtime directory traversal).
    pub fuse_uid: u32,
    /// Optional PID of an already-running `terrane-fuse --mode following` daemon
    /// to reload via `SIGHUP` (`MOVE_MOUNT_BENEATH`) instead of spawning a new one.
    pub existing_fuse_pid: Option<u32>,
    /// Recorded `/proc/<existing_fuse_pid>/stat` field 22 (`starttime`) used to
    /// verify process identity via `pidfd_open` before signaling `SIGHUP`/`SIGTERM`.
    pub existing_proc_starttime: Option<u64>,
    /// Existing `terrane-cached` lease ID held by `existing_fuse_pid`.
    ///
    /// On live reload, [`mount_or_reload_scoped_store`] renews this lease via
    /// `RenewLease` (`replace_keys = true`, renewing the 24h TTL) BEFORE
    /// atomically swapping `.trnindex` and sending verified `SIGHUP`. If the
    /// lease expired (`HostCacheError::is_lease_expired_or_missing()`), it
    /// falls back to tearing down the old `terrane-fuse` and cold-starting with
    /// a fresh lease.
    pub existing_lease_id: Option<u64>,
}

/// Result of mounting or reloading a scoped `/nix/store` FUSE view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveScopedStore {
    /// PID of the `terrane-fuse` daemon serving the mount.
    pub fuse_pid: u32,
    /// Recorded `/proc/<fuse_pid>/stat` field 22 (`starttime`) for PID-reuse-safe signaling.
    pub proc_starttime: Option<u64>,
    /// `terrane-cached` lease ID pinning the closure keys, if acquired.
    pub lease_id: Option<u64>,
    /// Domain-scoped `terrane-cached` IPC directory used for this mount.
    pub cache_ipc_dir: PathBuf,
}

fn detach_mountpoint_best_effort(mountpoint: &Path) {
    if is_mountpoint(mountpoint)
        && let Ok(c_mp) = CString::new(mountpoint.as_os_str().as_bytes())
    {
        // SAFETY: Lazy-detaching a superseded or timed-out scoped FUSE mountpoint.
        unsafe {
            let _ = libc::umount2(c_mp.as_ptr(), libc::MNT_DETACH);
        }
    }
}

fn is_socket_unavailable(err: &HostCacheError) -> bool {
    use std::error::Error as _;
    err.code().is_none()
        && err
            .source()
            .and_then(|s| s.downcast_ref::<std::io::Error>())
            .is_some_and(|io_err| {
                matches!(
                    io_err.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                )
            })
}

/// Persists `compiled` to `spec.index_path`, pins its keys on the
/// domain-isolated `terrane-cached` socket, and either reloads an active
/// `terrane-fuse --mode following` process or spawns a fresh `terrane-fuse`
/// server with `--passthrough --uid <slot_uid> --gid <slot_gid>`.
///
/// # Reload & cold-start ordering invariants
///
/// When reloading an active `terrane-fuse` process (`existing_fuse_pid` verified
/// alive via `pidfd_open` + `/proc/<pid>/stat` starttime):
/// 1. Renew `existing_lease_id` (`ttl_secs = 24h`, `replace_keys = true`)
///    BEFORE swapping `.trnindex`. If `terrane-cached` rejects the renewal as
///    expired/missing ([`HostCacheError::is_lease_expired_or_missing`]),
///    terminate the old `terrane-fuse` and fall through cleanly to cold start.
/// 2. Atomically replace `spec.index_path` (temp + `sync_all` + `rename`).
/// 3. Deliver verified `SIGHUP` via `pidfd_send_signal` so `terrane-fuse` swaps
///    the mount via `MOVE_MOUNT_BENEATH`.
///
/// On cold start, a fresh lease is acquired BEFORE writing `.trnindex`, and
/// readiness is supervised via [`spawn_fuse_detached`], rolling back (killing
/// child, detaching partial mount, releasing lease) on any failure.
///
/// # Errors
///
/// Returns an error string if the domain is invalid, renewing/acquiring the
/// lease fails, writing the index fails, spawning/reloading `terrane-fuse`
/// fails, or `terrane-fuse` does not mount before the readiness deadline.
pub fn mount_or_reload_scoped_store(
    spec: &ScopedStoreMountSpec<'_>,
    compiled: &CompiledScopedStore,
) -> Result<ActiveScopedStore, String> {
    let cache_ipc_dir = domain_cache_ipc_dir(spec.terrane_ipc_dir, spec.domain)?;
    let cache_sock = cache_ipc_dir.join("cache.sock");
    let cache = HostCacheClient::new(cache_sock.clone());
    let has_socket = cache_sock.exists();
    mount_or_reload_scoped_store_with(
        spec,
        compiled,
        &cache_ipc_dir,
        &cache_sock,
        has_socket,
        &cache,
    )
}

fn acquire_paginated_lease_with<C: HostCacheOps>(
    cache: &C,
    keys: &[ObjectDigest],
    ttl_secs: u64,
    delegate_uid: Option<u32>,
) -> Result<Option<u64>, String> {
    if keys.is_empty() {
        return Ok(None);
    }
    let batch_size = terrane_sdk::host_cache::LEASE_BATCH_KEYS;
    let first = &keys[..keys.len().min(batch_size)];
    let acquired = match cache.acquire_lease_raw(first, ttl_secs, delegate_uid) {
        Ok(acq) => acq,
        Err(err) if is_socket_unavailable(&err) => return Ok(None),
        Err(err) => return Err(format!("acquire terrane-cached lease: {err}")),
    };
    for chunk in keys[first.len()..].chunks(batch_size) {
        if let Err(err) = cache.extend_lease(acquired.lease_id, chunk) {
            let _ = cache.release_lease(acquired.lease_id);
            return Err(format!(
                "extend terrane-cached lease {}: {err}",
                acquired.lease_id
            ));
        }
    }
    Ok(Some(acquired.lease_id))
}

fn mount_or_reload_scoped_store_with<C: HostCacheOps>(
    spec: &ScopedStoreMountSpec<'_>,
    compiled: &CompiledScopedStore,
    cache_ipc_dir: &Path,
    cache_sock: &Path,
    has_socket: bool,
    cache: &C,
) -> Result<ActiveScopedStore, String> {
    if let Some(pid) = spec.existing_fuse_pid
        && is_verified_process_alive(pid, spec.existing_proc_starttime)
    {
        let mut fallback_cold_start = false;
        if let Some(lid) = spec.existing_lease_id {
            match cache.renew_lease(
                lid,
                &compiled.lease_keys,
                Some(SCOPED_STORE_LEASE_TTL_SECS),
                true,
            ) {
                Ok(_) => {}
                Err(err) if err.is_lease_expired_or_missing() => {
                    // Lease expired (>24h, wired as `PermissionDenied` for `LeaseRequired`)
                    // or was revoked: tear down the old `terrane-fuse` server and recover
                    // cleanly via cold start.
                    let _ = send_verified_signal(pid, spec.existing_proc_starttime, libc::SIGTERM);
                    detach_mountpoint_best_effort(spec.mountpoint);
                    fallback_cold_start = true;
                }
                Err(err) => {
                    return Err(format!("renew terrane-cached lease {lid}: {err}"));
                }
            }
        }

        if !fallback_cold_start {
            // 2. Atomically swap `.trnindex`.
            write_atomic_scoped_index(spec.index_path, compiled.index.as_bytes())?;
            // 3. Deliver verified `SIGHUP` via `pidfd_send_signal` to trigger `MOVE_MOUNT_BENEATH`.
            if send_verified_signal(pid, spec.existing_proc_starttime, libc::SIGHUP).is_ok() {
                return Ok(ActiveScopedStore {
                    fuse_pid: pid,
                    proc_starttime: spec.existing_proc_starttime,
                    lease_id: spec.existing_lease_id,
                    cache_ipc_dir: cache_ipc_dir.to_path_buf(),
                });
            }
            // Process exited between liveness probe and SIGHUP; clean up and cold-start.
            detach_mountpoint_best_effort(spec.mountpoint);
            if let Some(lid) = spec.existing_lease_id {
                let _ = cache.release_lease(lid);
            }
        }
    }

    // Cold-start ordering invariant: acquire the cache lease BEFORE writing `.trnindex`.
    // Keep lease ownership bound to the spawning UID (`None`) because `terrane-fuse`
    // runs under the same UID (root in production for `MOVE_MOUNT_BENEATH` `CAP_SYS_ADMIN`
    // and traversal of `0o700` `/run/aos-sandbox/<id>`).
    let lease_id = if has_socket {
        acquire_paginated_lease_with(
            cache,
            &compiled.lease_keys,
            SCOPED_STORE_LEASE_TTL_SECS,
            None,
        )?
    } else {
        None
    };

    if let Err(err) = write_atomic_scoped_index(spec.index_path, compiled.index.as_bytes()) {
        if let Some(lid) = lease_id {
            let _ = cache.release_lease(lid);
        }
        return Err(err);
    }

    let mut fuse_spec = FuseMountSpec::new(spec.index_path, spec.mountpoint, cache_sock)
        .with_mode(ReaderMode::Following)
        .with_passthrough(true)
        .with_owner(spec.slot_uid, spec.slot_gid);
    if let Some(lid) = lease_id {
        fuse_spec = fuse_spec.with_lease_id(lid);
    }

    match spawn_fuse_detached(&fuse_spec) {
        Ok(mounted) => Ok(ActiveScopedStore {
            fuse_pid: mounted.pid(),
            proc_starttime: mounted.proc_starttime(),
            lease_id,
            cache_ipc_dir: cache_ipc_dir.to_path_buf(),
        }),
        Err(err) => {
            if let Some(lid) = lease_id {
                let _ = cache.release_lease(lid);
            }
            Err(format!("spawn terrane-fuse for scoped /nix/store: {err}"))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeSet;
    use std::process::{Command, Stdio};
    use std::sync::Mutex;

    use terrane_sdk::host_cache::{HostCacheErrorCode, LeaseAcquired, LeaseRenewal, OpenedSealed};
    use terrane_sdk::index::IndexView;
    use terrane_sdk::surfaces::nix::NixStorePath;

    use crate::sys::read_proc_starttime;

    use super::*;

    fn sample_binding(
        hash: &str,
        name: &str,
        refs: Vec<(NixStorePath, ObjectDigest)>,
    ) -> NixBindingSpec {
        let sp = NixStorePath::new(hash, name).unwrap();
        let digest = ObjectDigest::from_bytes([0x11; 32]);
        NixBindingSpec::new(sp, digest, 128, BlobId::inline(digest), refs, Vec::new())
    }

    struct MockHostCache {
        index_path: PathBuf,
        expire_renew: bool,
        events: Mutex<Vec<String>>,
    }

    impl HostCacheOps for MockHostCache {
        fn acquire_lease_raw(
            &self,
            keys: &[ObjectDigest],
            ttl_secs: u64,
            _delegate_uid: Option<u32>,
        ) -> Result<LeaseAcquired, HostCacheError> {
            assert!(
                !self.index_path.exists(),
                "AcquireLease must happen BEFORE .trnindex is written"
            );
            assert_eq!(ttl_secs, SCOPED_STORE_LEASE_TTL_SECS);
            assert!(!keys.is_empty());
            self.events.lock().unwrap().push("acquire:88".to_string());
            Ok(LeaseAcquired::new(88, 999_999))
        }

        fn extend_lease(
            &self,
            _lease_id: u64,
            keys: &[ObjectDigest],
        ) -> Result<u64, HostCacheError> {
            Ok(keys.len() as u64)
        }

        fn renew_lease(
            &self,
            lease_id: u64,
            keys: &[ObjectDigest],
            ttl_secs: Option<u64>,
            replace_keys: bool,
        ) -> Result<LeaseRenewal, HostCacheError> {
            assert!(
                !self.index_path.exists(),
                "RenewLease must happen BEFORE .trnindex is written"
            );
            assert_eq!(ttl_secs, Some(SCOPED_STORE_LEASE_TTL_SECS));
            assert!(replace_keys);
            if self.expire_renew {
                self.events
                    .lock()
                    .unwrap()
                    .push(format!("renew-expired:{lease_id}"));
                return Err(HostCacheError::remote(
                    "RenewLease",
                    HostCacheErrorCode::PermissionDenied,
                    "live lease required",
                ));
            }
            self.events
                .lock()
                .unwrap()
                .push(format!("renew:{lease_id}:{}", keys.len()));
            Ok(LeaseRenewal::new(keys.len() as u64, 999_999))
        }

        fn release_lease(&self, lease_id: u64) -> Result<(), HostCacheError> {
            self.events
                .lock()
                .unwrap()
                .push(format!("release:{lease_id}"));
            Ok(())
        }

        fn open_sealed_raw(
            &self,
            _lease_id: u64,
            _file_id: FileId,
            _content_ref: Option<(BlobId, u64)>,
        ) -> Result<OpenedSealed, HostCacheError> {
            Err(HostCacheError::remote(
                "OpenSealed",
                HostCacheErrorCode::Internal,
                "unused in mock",
            ))
        }

        fn close_handle(&self, _handle_id: u64) -> Result<(), HostCacheError> {
            Ok(())
        }

        fn read_range(
            &self,
            _lease_id: u64,
            _blob_id: BlobId,
            _offset: u64,
            _len: u64,
        ) -> Result<Vec<u8>, HostCacheError> {
            Ok(Vec::new())
        }

        fn measure_verity(
            &self,
            _lease_id: u64,
            _file_id: FileId,
        ) -> Result<[u8; 32], HostCacheError> {
            Ok([0u8; 32])
        }

        fn probe(&self) -> Result<(), HostCacheError> {
            Ok(())
        }
    }

    #[test]
    fn domain_cache_ipc_dir_isolates_private_domains_from_public_socket() {
        let base = Path::new("/run/terrane");
        assert_eq!(
            domain_cache_ipc_dir(base, "public").unwrap_or_else(|e| panic!("{e}")),
            PathBuf::from("/run/terrane")
        );
        assert_eq!(
            domain_cache_ipc_dir(base, "private/team-a").unwrap_or_else(|e| panic!("{e}")),
            PathBuf::from("/run/terrane/domains/private-team--a")
        );
        assert_eq!(
            domain_cache_ipc_dir(base, "private:ops.prod").unwrap_or_else(|e| panic!("{e}")),
            PathBuf::from("/run/terrane/domains/private-ops-dprod")
        );
        // Distinct private domains with `-` vs `.` must never collide!
        let dot_dir = domain_cache_ipc_dir(base, "private/a.b").unwrap_or_else(|e| panic!("{e}"));
        let dash_dir = domain_cache_ipc_dir(base, "private/a-b").unwrap_or_else(|e| panic!("{e}"));
        let lit_d_dir =
            domain_cache_ipc_dir(base, "private/a-db").unwrap_or_else(|e| panic!("{e}"));
        let dash_dot = domain_cache_ipc_dir(base, "private/a-.b").unwrap_or_else(|e| panic!("{e}"));
        let double_dash_d =
            domain_cache_ipc_dir(base, "private/a--db").unwrap_or_else(|e| panic!("{e}"));
        let unique: BTreeSet<PathBuf> = [dot_dir, dash_dir, lit_d_dir, dash_dot, double_dash_d]
            .into_iter()
            .collect();
        assert_eq!(unique.len(), 5, "distinct private domains must not collide");
        assert!(domain_cache_ipc_dir(base, "private/..").is_err());
        assert!(domain_cache_ipc_dir(base, "private/public").is_err());
        assert!(domain_cache_ipc_dir(base, "tenant:foo").is_err());
    }

    #[test]
    fn compile_scoped_store_index_enforces_closure_and_validates_trnindex() {
        let h_dep = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let h_app = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let dep_path = NixStorePath::new(h_dep, "glibc-2.40").unwrap();

        // Missing dependency must fail closed!
        let mut unclosed = BTreeMap::new();
        unclosed.insert(
            h_app.to_string(),
            sample_binding(
                h_app,
                "hello-1.0",
                vec![(dep_path, ObjectDigest::from_bytes([0x11; 32]))],
            ),
        );
        assert!(
            compile_scoped_store_index(&unclosed, &BTreeMap::new(), |_| FileId::from_bytes(
                [0x99; 32]
            ))
            .is_err()
        );

        // Complete reference-closed set compiles and validates cleanly.
        let mut closed = unclosed;
        closed.insert(
            h_dep.to_string(),
            sample_binding(h_dep, "glibc-2.40", Vec::new()),
        );
        let compiled = compile_scoped_store_index(&closed, &BTreeMap::new(), |blob_id| {
            FileId::from_bytes(blob_id.digest().into_bytes())
        })
        .unwrap_or_else(|e| panic!("compile closed store: {e}"));

        assert_eq!(
            compiled.closure_paths,
            vec![
                format!("/nix/store/{h_dep}-glibc-2.40"),
                format!("/nix/store/{h_app}-hello-1.0"),
            ]
        );
        assert!(!compiled.lease_keys.is_empty());

        // Validate lookup against compiled `.trnindex`: included paths exist,
        // unincluded paths return None with zero cache IPC.
        let view = IndexView::validate_mount(compiled.index.as_bytes())
            .unwrap_or_else(|e| panic!("validate view: {e}"));
        assert!(
            view.lookup_child(0, format!("{h_app}-hello-1.0").as_bytes())
                .is_some()
        );
        assert!(
            view.lookup_child(0, b"cccccccccccccccccccccccccccccccc-secret-pkg")
                .is_none()
        );
    }

    #[test]
    fn scoped_store_state_persists_and_reload_renews_existing_lease_before_sighup() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("scoped-store.json");
        let saved = ScopedStoreState {
            fuse_pid: 4242,
            proc_starttime: Some(123_456),
            lease_id: Some(77),
            domain: "public".to_string(),
            cache_ipc_dir: dir.path().to_path_buf(),
            index_path: dir.path().join("store.trnindex"),
            mountpoint: dir.path().join("nix/store"),
            closure_paths: vec![
                "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-glibc-2.40".to_string(),
            ],
        };
        save_scoped_store_state(&state_path, &saved).unwrap();
        let loaded = load_scoped_store_state(&state_path).unwrap().unwrap();
        assert_eq!(loaded, saved);

        let index_path = dir.path().join("store.trnindex");
        let sock_path = dir.path().join("cache.sock");
        let mock = MockHostCache {
            index_path: index_path.clone(),
            expire_renew: false,
            events: Mutex::new(Vec::new()),
        };

        // Spawn a benign dummy child process (`sleep`) so reload sends verified SIGHUP to a live PID.
        let mut child = Command::new("sleep")
            .arg("5")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let starttime = read_proc_starttime(child.id()).unwrap();

        let h_dep = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let mut closed = BTreeMap::new();
        closed.insert(
            h_dep.to_string(),
            sample_binding(h_dep, "glibc-2.40", Vec::new()),
        );
        let compiled = compile_scoped_store_index(&closed, &BTreeMap::new(), |blob_id| {
            FileId::from_bytes(blob_id.digest().into_bytes())
        })
        .unwrap();

        let active = mount_or_reload_scoped_store_with(
            &ScopedStoreMountSpec {
                domain: "public",
                terrane_ipc_dir: dir.path(),
                index_path: &index_path,
                mountpoint: &dir.path().join("nix/store"),
                slot_uid: 1_048_576,
                slot_gid: 1_048_576,
                fuse_uid: DEFAULT_TERRANE_FUSE_UID,
                existing_fuse_pid: Some(child.id()),
                existing_proc_starttime: Some(starttime),
                existing_lease_id: Some(77),
            },
            &compiled,
            dir.path(),
            &sock_path,
            true,
            &mock,
        )
        .unwrap();

        let events = mock.events.lock().unwrap().clone();
        assert_eq!(
            events,
            vec![format!("renew:77:{}", compiled.lease_keys.len())]
        );
        assert_eq!(active.fuse_pid, child.id());
        assert_eq!(active.proc_starttime, Some(starttime));
        assert_eq!(active.lease_id, Some(77));
        assert!(index_path.is_file());

        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn reload_recovers_from_expired_lease_by_acquiring_fresh_lease_before_index() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("cache.sock");
        let index_path = dir.path().join("store.trnindex");
        let mock = MockHostCache {
            index_path: index_path.clone(),
            expire_renew: true,
            events: Mutex::new(Vec::new()),
        };

        let mut child = Command::new("sleep")
            .arg("10")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let starttime = read_proc_starttime(child.id()).unwrap();

        let h_dep = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let mut closed = BTreeMap::new();
        closed.insert(
            h_dep.to_string(),
            sample_binding(h_dep, "glibc-2.40", Vec::new()),
        );
        let compiled = compile_scoped_store_index(&closed, &BTreeMap::new(), |blob_id| {
            FileId::from_bytes(blob_id.digest().into_bytes())
        })
        .unwrap();

        // Expect `terrane-fuse` spawn/mount failure in unit test sandbox after acquiring + releasing lease 88.
        let res = mount_or_reload_scoped_store_with(
            &ScopedStoreMountSpec {
                domain: "public",
                terrane_ipc_dir: dir.path(),
                index_path: &index_path,
                mountpoint: &dir.path().join("nix/store"),
                slot_uid: 1_048_576,
                slot_gid: 1_048_576,
                fuse_uid: DEFAULT_TERRANE_FUSE_UID,
                existing_fuse_pid: Some(child.id()),
                existing_proc_starttime: Some(starttime),
                existing_lease_id: Some(77),
            },
            &compiled,
            dir.path(),
            &sock_path,
            true,
            &mock,
        );
        assert!(res.is_err());

        let events = mock.events.lock().unwrap().clone();
        assert_eq!(events, vec!["renew-expired:77", "acquire:88", "release:88"]);

        // Old `sleep` child was terminated by verified SIGTERM during LeaseRequired fallback.
        let status = child.wait().unwrap();
        assert!(!status.success());
    }
}
