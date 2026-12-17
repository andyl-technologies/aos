//! Synthesized per-sandbox `.trnindex` `/nix/store` mounts over host-side
//! `terrane-fuse` (`FOPEN_PASSTHROUGH`) and per-domain `terrane-cached` routing.
//!
//! Never mounts `/run/terrane/cache.sock` inside any sandbox. Instead, the host
//! compiles a synthetic `.trnindex` containing **only** the verified,
//! reference-closed Nix store closure for a sandbox, acquires a root-delegated
//! paginated lease on that sandbox's disclosure-domain cache socket
//! (`<ipc_dir>/domains/<domain>/cache.sock`), and serves `/nix/store` read-only
//! via `terrane-fuse --passthrough --uid <slot> --gid <slot>`.
//!
//! Because `Lookup`/`Getattr`/`Readdir` execute 100% in memory against the
//! compiled `.trnindex`, probing any store path outside the sandbox's closure
//! returns `ENOENT` with zero cache IPC (zero existence oracle).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::Write as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use aos_sandbox_core::layout::run_dir;
use aos_sandbox_core::store_plan::{StoreGraph, is_closed};
use serde::{Deserialize, Serialize};
use terrane_core::base::{ContentRef, Digest};
use terrane_core::tree::Node;
use terrane_host_ipc::{IpcError, IpcErrorCode, renew_cache_lease_at_socket};
use terrane_index::{IndexBuilder, IndexView};
use terrane_surfaces::nix::catalog::{NixBinding, NixBindingWalMeta};

use crate::rootfs::is_mountpoint;
use crate::sys::{
    is_verified_process_alive, make_mount_shared, mount_idmapped_bind, read_proc_starttime,
    send_verified_signal,
};
use crate::terrane_bridge::{release_cache_lease, try_acquire_cache_lease_delegated};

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
    if domain == "public" {
        let dedicated = ipc_dir.join("domains").join("public");
        if dedicated.join("cache.sock").exists() {
            return Ok(dedicated);
        }
        return Ok(ipc_dir.to_path_buf());
    }

    let raw_name = domain
        .strip_prefix("private/")
        .or_else(|| domain.strip_prefix("private:"))
        .ok_or_else(|| {
            format!(
                "unsupported disclosure domain `{domain}` (expected `public` or `private/<name>`)"
            )
        })?;

    if raw_name.is_empty()
        || raw_name.len() > 63
        || raw_name == "."
        || raw_name == ".."
        || raw_name == "public"
        || !raw_name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return Err(format!("invalid private disclosure domain `{domain}`"));
    }

    // Prefix-free injective encoding over `[a-z0-9-.]` into `[a-z0-9-]`:
    //   '-' -> "--"
    //   '.' -> "-d"
    // Every distinct private domain name maps to a distinct slug, so
    // `private/a.b`, `private/a-b`, and `private/a-db` can never collide.
    let mut encoded = String::with_capacity("private-".len() + raw_name.len());
    encoded.push_str("private-");
    for ch in raw_name.chars() {
        match ch {
            '-' => encoded.push_str("--"),
            '.' => encoded.push_str("-d"),
            other => encoded.push(other),
        }
    }
    Ok(ipc_dir.join("domains").join(encoded))
}

fn binding_content_ref(binding: &NixBinding) -> ContentRef {
    NixBindingWalMeta::decode(&binding.variant.metadata)
        .map_or(ContentRef::Inline(binding.nar_hash), |wm| {
            wm.nar_content_ref
        })
}

/// Projects a canonicalized Nix closure into a canonical virtual `/nix/store`
/// [`Node::Dir`] whose entries are sorted strictly ascending by `<hash>-<name>`
/// (`StorePath::base()`), directly consumable by [`IndexBuilder::compile`].
///
/// For each binding in `closure`, if `subtrees` contains an unpacked canonical
/// [`Node`] keyed by `store_path.hash`, that subtree is mounted at
/// `<hash>-<name>`; otherwise a regular [`Node::File`] referencing the
/// binding's `TRNPACK` NAR [`ContentRef`] (decoded from [`NixBindingWalMeta`]
/// in `variant.metadata`, falling back to `ContentRef::Inline(binding.nar_hash)`)
/// with size `binding.nar_size` is emitted.
///
/// # Errors
///
/// Returns an error string if any store path is invalid, duplicate base names
/// collide, or any provided subtree is not canonical.
pub fn build_virtual_store_tree(
    closure: &BTreeMap<Vec<u8>, NixBinding>,
    subtrees: &BTreeMap<Vec<u8>, Node>,
) -> Result<Node, String> {
    let mut sorted_entries: BTreeMap<Vec<u8>, Node> = BTreeMap::new();

    for (store_hash, binding) in closure {
        if !binding.store_path.is_valid() {
            return Err(format!(
                "invalid virtual store path for {}",
                String::from_utf8_lossy(store_hash)
            ));
        }

        let base_name = binding.store_path.base();
        let child = match subtrees.get(store_hash) {
            Some(node) => {
                if !node.is_canonical() {
                    return Err(format!(
                        "non-canonical virtual store subtree for {}",
                        String::from_utf8_lossy(store_hash)
                    ));
                }
                node.clone()
            }
            None => Node::File {
                executable: false,
                size: binding.nar_size,
                content: binding_content_ref(binding),
            },
        };

        if sorted_entries.insert(base_name, child).is_some() {
            return Err(format!(
                "duplicate virtual store entry for {}",
                String::from_utf8_lossy(store_hash)
            ));
        }
    }

    let root = Node::Dir(sorted_entries.into_iter().collect());
    if !root.is_canonical() {
        return Err("virtual /nix/store root tree is not canonical".to_owned());
    }

    Ok(root)
}

/// Output of compiling a verified, reference-closed per-sandbox `/nix/store`
/// structural index (`.trnindex`) and its required cache lease keys.
#[derive(Debug, Clone)]
pub struct CompiledScopedStore {
    /// Validated binary `.trnindex` bytes ready to pass to `terrane-fuse`.
    pub index_bytes: Vec<u8>,
    /// Deduplicated `(sealed_id, content_ref)` digests to pin in `terrane-cached`.
    pub lease_keys: Vec<Digest>,
    /// Sorted full `/nix/store/<hash>-<name>` paths included in this view.
    pub closure_paths: Vec<String>,
}

/// Verifies that `closure` is reference-closed (`store_plan::is_closed`),
/// projects it into a canonical virtual `/nix/store` directory tree, compiles
/// a binary `.trnindex`, validates it via [`IndexView::validate_mount`], and
/// collects all content and sealed-file lease digests.
///
/// # Errors
///
/// Returns an error string if `closure` is not reference-closed, contains
/// invalid store paths or non-canonical subtrees, or fails `.trnindex`
/// compilation/validation.
pub fn compile_scoped_store_index<F>(
    closure: &BTreeMap<Vec<u8>, NixBinding>,
    subtrees: &BTreeMap<Vec<u8>, Node>,
    sealing_fn: F,
) -> Result<CompiledScopedStore, String>
where
    F: Fn(&ContentRef) -> Digest,
{
    // Verify reference closure against `aos_sandbox_core::store_plan::is_closed`
    // before projecting any entries into `.trnindex`.
    let mut graph_entries: Vec<(String, Vec<String>)> = Vec::with_capacity(closure.len());
    let mut member_paths: Vec<String> = Vec::with_capacity(closure.len());
    for binding in closure.values() {
        let full_path = String::from_utf8(binding.store_path.full(terrane_nar::DEFAULT_STORE_DIR))
            .map_err(|_| "non-UTF-8 store path in closure".to_owned())?;
        let mut refs = Vec::with_capacity(binding.refs.len());
        for (ref_path, _ref_hash) in &binding.refs {
            let rendered = String::from_utf8(ref_path.full(terrane_nar::DEFAULT_STORE_DIR))
                .map_err(|_| "non-UTF-8 reference store path in closure".to_owned())?;
            refs.push(rendered);
        }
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

    let mut lease_key_set: BTreeSet<Digest> = BTreeSet::new();
    collect_node_lease_keys(&root_node, &sealing_fn, &mut lease_key_set);

    let index_bytes = IndexBuilder::compile(&root_node, |cref| sealing_fn(cref))
        .map_err(|err| format!("compile scoped store .trnindex: {err}"))?;
    let _view = IndexView::validate_mount(&index_bytes)
        .map_err(|err| format!("validate compiled scoped store .trnindex: {err}"))?;

    Ok(CompiledScopedStore {
        index_bytes,
        lease_keys: lease_key_set.into_iter().collect(),
        closure_paths: member_paths,
    })
}

fn collect_node_lease_keys<F>(node: &Node, sealing_fn: &F, out: &mut BTreeSet<Digest>)
where
    F: Fn(&ContentRef) -> Digest,
{
    match node {
        Node::File { content, .. } => {
            let ref_digest = match content {
                ContentRef::Inline(d) | ContentRef::Chunked(d) => *d,
            };
            out.insert(ref_digest);
            out.insert(sealing_fn(content));
        }
        Node::Dir(entries) => {
            for (_name, child) in entries {
                collect_node_lease_keys(child, sealing_fn, out);
            }
        }
        Node::Symlink(_) => {}
    }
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
    if let Some(parent) = index_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create index parent dir {}: {e}", parent.display()))?;
    }
    let tmp_name = format!(
        ".{}.{}.tmp",
        index_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("store.trnindex"),
        std::process::id()
    );
    let tmp_path = index_path.with_file_name(tmp_name);
    let mut file = File::create(&tmp_path)
        .map_err(|e| format!("create temp index {}: {e}", tmp_path.display()))?;
    file.write_all(index_bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("write/sync temp index {}: {e}", tmp_path.display()))?;
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o644))
        .map_err(|e| format!("chmod temp index {}: {e}", tmp_path.display()))?;
    fs::rename(&tmp_path, index_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "atomic rename {} -> {}: {e}",
            tmp_path.display(),
            index_path.display()
        )
    })?;
    Ok(())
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
    if is_mountpoint(&state.mountpoint)
        && let Ok(c_mp) = CString::new(state.mountpoint.as_os_str().as_bytes())
    {
        // SAFETY: Lazy-detaching the scoped FUSE mountpoint during sandbox teardown.
        unsafe {
            let _ = libc::umount2(c_mp.as_ptr(), libc::MNT_DETACH);
        }
    }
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
    /// `CacheRequest::RenewLease` (`replace_keys = true`, renewing the 24h TTL)
    /// BEFORE atomically swapping `.trnindex` and sending verified `SIGHUP`. If
    /// the lease expired (`IpcErrorCode::PermissionDenied` / `NotFound`), it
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

/// Persists `compiled` to `spec.index_path`, pins its keys on the
/// domain-isolated `terrane-cached` socket, and either reloads an active
/// `terrane-fuse --mode following` process or spawns a fresh `terrane-fuse`
/// server with `--passthrough --uid <slot_uid> --gid <slot_gid>`.
///
/// # Reload & cold-start ordering invariants
///
/// When reloading an active `terrane-fuse` process (`existing_fuse_pid` verified
/// alive via `pidfd_open` + `/proc/<pid>/stat` starttime):
/// 1. Renew `existing_lease_id` via `CacheRequest::RenewLease` (`ttl_secs = 24h`,
///    `replace_keys = true`) BEFORE swapping `.trnindex`. If `terrane-cached`
///    rejects the renewal as expired/missing (`IpcErrorCode::PermissionDenied`
///    for `LeaseRequired` or `IpcErrorCode::NotFound`), terminate the old
///    `terrane-fuse` and fall through cleanly to cold start.
/// 2. Atomically replace `spec.index_path` (temp + `sync_all` + `rename`).
/// 3. Deliver verified `SIGHUP` via `pidfd_send_signal` so `terrane-fuse` swaps
///    the mount via `MOVE_MOUNT_BENEATH`.
///
/// On cold start, a fresh lease is acquired BEFORE writing `.trnindex`, and
/// readiness waits up to 3 seconds for `is_mountpoint(spec.mountpoint)`, failing
/// closed (killing/reaping the child and releasing the lease) on timeout.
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

    if let Some(pid) = spec.existing_fuse_pid
        && is_verified_process_alive(pid, spec.existing_proc_starttime)
    {
        let mut fallback_cold_start = false;
        if let Some(lid) = spec.existing_lease_id {
            match renew_cache_lease_at_socket(
                &cache_sock,
                lid,
                &compiled.lease_keys,
                Some(SCOPED_STORE_LEASE_TTL_SECS),
                true,
            ) {
                Ok(_) => {}
                Err(IpcError::Remote {
                    code: IpcErrorCode::PermissionDenied | IpcErrorCode::NotFound,
                    ..
                }) => {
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
            write_atomic_scoped_index(spec.index_path, &compiled.index_bytes)?;
            // 3. Deliver verified `SIGHUP` via `pidfd_send_signal` to trigger `MOVE_MOUNT_BENEATH`.
            if send_verified_signal(pid, spec.existing_proc_starttime, libc::SIGHUP).is_ok() {
                return Ok(ActiveScopedStore {
                    fuse_pid: pid,
                    proc_starttime: spec.existing_proc_starttime,
                    lease_id: spec.existing_lease_id,
                    cache_ipc_dir,
                });
            }
            // Process exited between liveness probe and SIGHUP; clean up and cold-start.
            detach_mountpoint_best_effort(spec.mountpoint);
            if let Some(lid) = spec.existing_lease_id {
                release_cache_lease(&cache_ipc_dir, lid);
            }
        }
    }

    // Cold-start ordering invariant: acquire the cache lease BEFORE writing `.trnindex`.
    // Keep lease ownership bound to the spawning UID (`None`) because `terrane-fuse`
    // runs under the same UID (root in production for `MOVE_MOUNT_BENEATH` `CAP_SYS_ADMIN`
    // and traversal of `0o700` `/run/aos-sandbox/<id>`).
    let lease_id = try_acquire_cache_lease_delegated(
        &cache_ipc_dir,
        &compiled.lease_keys,
        SCOPED_STORE_LEASE_TTL_SECS,
        None,
    )?;

    if let Err(err) = write_atomic_scoped_index(spec.index_path, &compiled.index_bytes) {
        if let Some(lid) = lease_id {
            release_cache_lease(&cache_ipc_dir, lid);
        }
        return Err(err);
    }

    if let Err(err) = fs::create_dir_all(spec.mountpoint) {
        if let Some(lid) = lease_id {
            release_cache_lease(&cache_ipc_dir, lid);
        }
        return Err(format!(
            "create scoped store mountpoint {}: {err}",
            spec.mountpoint.display()
        ));
    }

    let mut cmd = Command::new("terrane-fuse");
    cmd.arg("--index")
        .arg(spec.index_path)
        .arg("--mountpoint")
        .arg(spec.mountpoint)
        .arg("--cache-socket")
        .arg(&cache_sock)
        .arg("--mode")
        .arg("following")
        .arg("--passthrough")
        .arg("--uid")
        .arg(spec.slot_uid.to_string())
        .arg("--gid")
        .arg(spec.slot_gid.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(lid) = lease_id {
        cmd.arg("--lease").arg(lid.to_string());
    }
    // SAFETY: Detaching `terrane-fuse` into its own session after fork.
    unsafe {
        cmd.pre_exec(|| {
            let _ = libc::setsid();
            Ok(())
        });
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            if let Some(lid) = lease_id {
                release_cache_lease(&cache_ipc_dir, lid);
            }
            return Err(format!("spawn terrane-fuse for scoped /nix/store: {err}"));
        }
    };

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if is_mountpoint(spec.mountpoint) {
            let pid = child.id();
            let proc_starttime = read_proc_starttime(pid).ok();
            // Reap `terrane-fuse` asynchronously when it eventually exits on SIGTERM
            // so long-lived callers (e.g. `aos-sandboxd`) never accumulate zombies.
            let _ = thread::Builder::new()
                .name(format!("terrane-fuse-reap-{pid}"))
                .spawn(move || {
                    let _ = child.wait();
                });
            return Ok(ActiveScopedStore {
                fuse_pid: pid,
                proc_starttime,
                lease_id,
                cache_ipc_dir,
            });
        }
        if let Ok(Some(status)) = child.try_wait() {
            if let Some(lid) = lease_id {
                release_cache_lease(&cache_ipc_dir, lid);
            }
            return Err(format!(
                "terrane-fuse exited prematurely with status {status} before mounting {}",
                spec.mountpoint.display()
            ));
        }
        thread::sleep(Duration::from_millis(15));
    }

    let _ = child.kill();
    let _ = child.wait();
    detach_mountpoint_best_effort(spec.mountpoint);
    if let Some(lid) = lease_id {
        release_cache_lease(&cache_ipc_dir, lid);
    }
    Err(format!(
        "timed out waiting for terrane-fuse to mount {}",
        spec.mountpoint.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use terrane_catalog::provenance::Variant;
    use terrane_catalog::wal::EntryKind;
    use terrane_nar::StorePath;

    fn sample_binding(hash: &str, name: &str, refs: Vec<(StorePath, Digest)>) -> NixBinding {
        NixBinding {
            store_path: StorePath {
                hash: hash.as_bytes().to_vec(),
                name: name.as_bytes().to_vec(),
            },
            nar_hash: Digest::new([0x11; 32]),
            nar_size: 128,
            refs,
            narinfo: Vec::new(),
            variant: Variant {
                ns: b"nix".to_vec(),
                key: hash.as_bytes().to_vec(),
                variant_id: Digest::new([0x33; 32]),
                content_id: Digest::new([0x11; 32]),
                unsigned_payload_hash: Digest::new([0x44; 32]),
                writer_token_id: Digest::new([0x55; 32]),
                metadata: Vec::new(),
                labels: Vec::new(),
                raw_signature: Vec::new(),
                attested_at: 1,
                kind: EntryKind::Live,
            },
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
        let dep_path = StorePath {
            hash: h_dep.as_bytes().to_vec(),
            name: b"glibc-2.40".to_vec(),
        };

        // Missing dependency must fail closed!
        let mut unclosed = BTreeMap::new();
        unclosed.insert(
            h_app.as_bytes().to_vec(),
            sample_binding(
                h_app,
                "hello-1.0",
                vec![(dep_path.clone(), Digest::new([0x11; 32]))],
            ),
        );
        assert!(
            compile_scoped_store_index(&unclosed, &BTreeMap::new(), |_| Digest::new([0x99; 32]))
                .is_err()
        );

        // Complete reference-closed set compiles and validates cleanly.
        let mut closed = unclosed;
        closed.insert(
            h_dep.as_bytes().to_vec(),
            sample_binding(h_dep, "glibc-2.40", Vec::new()),
        );
        let compiled = compile_scoped_store_index(&closed, &BTreeMap::new(), |cref| match cref {
            ContentRef::Inline(d) | ContentRef::Chunked(d) => *d,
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
        let view = IndexView::validate_mount(&compiled.index_bytes)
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
        use std::os::fd::AsFd as _;
        use std::os::unix::net::UnixListener;
        use terrane_host_ipc::{
            CacheRequest, CacheResponse, recv_cache_request, send_cache_response,
        };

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

        // Spin up a mock `cache.sock` recording the `RenewLease` RPC during a live reload.
        let sock_path = dir.path().join("cache.sock");
        let index_path = dir.path().join("store.trnindex");
        let index_path_for_mock = index_path.clone();
        let listener = UnixListener::bind(&sock_path).unwrap();
        let mock_handle = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let req = recv_cache_request(stream.as_fd()).unwrap();
            match req {
                CacheRequest::RenewLease {
                    lease_id,
                    keys,
                    ttl_secs,
                    replace_keys,
                } => {
                    // Reload ordering invariant: lease renewal happens BEFORE `.trnindex` is written.
                    assert!(!index_path_for_mock.exists());
                    assert_eq!(ttl_secs, Some(SCOPED_STORE_LEASE_TTL_SECS));
                    assert!(replace_keys);
                    let count = keys.len() as u64;
                    send_cache_response(
                        stream.as_fd(),
                        &CacheResponse::LeaseRenewed {
                            lease_id,
                            key_count: count,
                            expiry: 999_999,
                        },
                        None,
                    )
                    .unwrap();
                    (lease_id, count)
                }
                other => panic!("expected RenewLease on reload, got {other:?}"),
            }
        });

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
            h_dep.as_bytes().to_vec(),
            sample_binding(h_dep, "glibc-2.40", Vec::new()),
        );
        let compiled = compile_scoped_store_index(&closed, &BTreeMap::new(), |cref| match cref {
            ContentRef::Inline(d) | ContentRef::Chunked(d) => *d,
        })
        .unwrap();

        let active = mount_or_reload_scoped_store(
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
        )
        .unwrap();

        let (renewed_id, renewed_count) = mock_handle.join().unwrap();
        assert_eq!(renewed_id, 77);
        assert!(renewed_count >= 1);
        assert_eq!(active.fuse_pid, child.id());
        assert_eq!(active.proc_starttime, Some(starttime));
        assert_eq!(active.lease_id, Some(77));
        assert!(index_path.is_file());

        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn reload_recovers_from_expired_lease_by_acquiring_fresh_lease_before_index() {
        use std::os::fd::AsFd as _;
        use std::os::unix::net::UnixListener;
        use terrane_host_ipc::{
            CacheRequest, CacheResponse, recv_cache_request, send_cache_response,
        };

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("cache.sock");
        let index_path = dir.path().join("store.trnindex");
        let index_path_for_mock = index_path.clone();
        let listener = UnixListener::bind(&sock_path).unwrap();

        let mock_handle = thread::spawn(move || {
            // 1. First connection: RenewLease fails with LeaseRequired (wire code PermissionDenied).
            let (s1, _) = listener.accept().unwrap();
            let req1 = recv_cache_request(s1.as_fd()).unwrap();
            assert!(matches!(
                req1,
                CacheRequest::RenewLease {
                    lease_id: 77,
                    replace_keys: true,
                    ..
                }
            ));
            send_cache_response(
                s1.as_fd(),
                &CacheResponse::Error {
                    code: IpcErrorCode::PermissionDenied,
                    message: "live lease required".to_string(),
                },
                None,
            )
            .unwrap();

            // 2. Cold-start fallback: AcquireLease MUST happen BEFORE `.trnindex` is written.
            let (s2, _) = listener.accept().unwrap();
            let req2 = recv_cache_request(s2.as_fd()).unwrap();
            assert!(!index_path_for_mock.exists());
            assert!(matches!(req2, CacheRequest::AcquireLease { .. }));
            send_cache_response(
                s2.as_fd(),
                &CacheResponse::LeaseAcquired {
                    lease_id: 88,
                    expiry: 999_999,
                },
                None,
            )
            .unwrap();

            // 3. When spawning `terrane-fuse` fails (not in test PATH), the fresh lease is released.
            let (s3, _) = listener.accept().unwrap();
            let req3 = recv_cache_request(s3.as_fd()).unwrap();
            assert!(matches!(req3, CacheRequest::ReleaseLease { lease_id: 88 }));
            send_cache_response(s3.as_fd(), &CacheResponse::LeaseReleased, None).unwrap();
        });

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
            h_dep.as_bytes().to_vec(),
            sample_binding(h_dep, "glibc-2.40", Vec::new()),
        );
        let compiled = compile_scoped_store_index(&closed, &BTreeMap::new(), |cref| match cref {
            ContentRef::Inline(d) | ContentRef::Chunked(d) => *d,
        })
        .unwrap();

        // Expect `terrane-fuse` spawn/mount failure in unit test sandbox after acquiring + releasing lease 88.
        let res = mount_or_reload_scoped_store(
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
        );
        assert!(res.is_err());

        // Old `sleep` child was terminated by verified SIGTERM during LeaseRequired fallback.
        let status = child.wait().unwrap();
        assert!(!status.success());
        mock_handle.join().unwrap();
    }
}
