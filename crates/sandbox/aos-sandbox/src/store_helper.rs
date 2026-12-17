//! Dependency-ordered Nix store closure and GC-root helper (`aos-sbx-store`).
//!
//! Stateless and idempotent: every verb takes `--id=ID` and reads its JSON job
//! from standard input. Implements the GC-safe procedure proved in
//! `Sandbox.Store`:
//!
//! 1. Register new GC roots atomically (`nix-store --add-root ... --indirect -r`);
//! 2. Compute the transitive reference closure and plan mounts dependency-first
//!    and unmounts referrer-first via [`aos_sandbox_core::store_plan::procedure`],
//!    failing closed on any reference cycle between distinct paths;
//! 3. Execute atomic read-only bind mounts/unmounts under `/run/aos-sandbox/<ID>/store`;
//! 4. Drop obsolete GC root symlinks only after their bind mounts are gone.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::Read;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use aos_sandbox_core::alloc::host_uid;
use aos_sandbox_core::layout::{Item, Runtime, STATE_ROOT, run_dir, sandbox_dir};
use aos_sandbox_core::nesting::{domain_allowed, effective_disclosure_domain};
use aos_sandbox_core::spec::{
    InitMode, valid_store_path, valid_terrane_base, valid_terrane_domain,
};
use aos_sandbox_core::store_plan::{StoreAction, StoreGraph, closure, procedure};
use serde_json::Value;

use crate::rootfs::{is_mountpoint, parse_helper_args, read_stdin_json, with_idmap_fsuid};
use crate::state::load_sandbox;
use crate::sys::{
    ensure_dir_beneath_no_symlinks, ensure_file_beneath_no_symlinks, make_mount_shared,
    mount_idmapped_bind, mount_idmapped_bind_to_fd, open_dir_anchor, openat2_beneath_no_symlinks,
    unlink_entry_beneath_no_symlinks, write_file_beneath_no_symlinks,
};

/// Store staging strategy used by `aos-sbx-store`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StoreMode {
    /// Read-only `/nix/store` served via host `terrane-fuse --passthrough`
    /// over a compiled `.trnindex` closure view (`scoped_store`), with clean
    /// fallback to [`Self::Broker`] bind-mount staging if `terrane-fuse` or the
    /// domain `terrane-cached` socket is unavailable.
    ScopedFuse,
    /// Read-only `/nix/store` backed by the host `aos-build-broker`
    /// (`/run/host/build.sock`), with zero writable `nix-store-upper/` and
    /// zero `nix-store --dump-db | --load-db` SQLite seeding.
    Broker,
    /// Legacy local writable `nix-store-upper/` staging directory.
    #[default]
    Local,
}

/// Parsed job payload for `aos-sbx-store sync`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreSyncJob {
    /// Desired root store paths from `spec.roots`.
    pub desired: Vec<String>,
    /// Optional PID 1 store path whose mountpoint placeholder is preserved.
    pub init: Option<String>,
    /// Optional base root tree store path kept rooted alongside `desired`.
    pub base: Option<String>,
    /// Optional sandbox slot index (used for idmapped local store mounts).
    pub slot: Option<u64>,
    /// Optional host policy `uidBase` (used for idmapped local store mounts).
    pub uid_base: Option<u64>,
    /// Store mount mode (`ScopedFuse` for `terrane-fuse` with bind-mount
    /// fallback, `Broker` for read-only `/nix/store` + build broker, `Local`
    /// for legacy writable staging).
    pub store_mode: StoreMode,
    /// When `true` (`InitMode::Ephemeral`), skips mounting guest systemd base
    /// roots (`/etc/aos-sandbox-roots`) so ephemeral build workers mount only
    /// their derivation's minimal input closure.
    pub ephemeral: bool,
    /// Optional explicit Terrane disclosure domain (`"public"` or
    /// `"private/<name>"`) used to partition `.broker-store` lookups. When
    /// omitted, `cmd_sync` loads the sandbox's authoritative domain from
    /// root-owned state on disk and defaults fail-closed to `"public"`.
    pub domain: Option<String>,
    /// Optional root Terrane IPC directory (default `/run/terrane`) used when
    /// `store_mode == StoreMode::ScopedFuse`.
    pub terrane_ipc_dir: Option<String>,
    /// Optional precompiled `.trnindex` file path for `StoreMode::ScopedFuse`.
    pub scoped_index: Option<String>,
}

/// Runs the `aos-sbx-store` CLI helper.
///
/// # Errors
/// Returns `(exit_code, message)` where exit code `2` indicates a malformed
/// invocation or JSON job and `1` indicates a store/mount failure.
pub fn run_store_helper(args: &[String]) -> Result<(), (i32, String)> {
    let parsed = parse_helper_args(args)?;
    let job = read_stdin_json()?;

    match parsed.verb.as_str() {
        "sync" => {
            let sync = parse_store_sync_job(&job)?;
            cmd_sync(parsed.id, &sync)
        }
        "down" => cmd_down(parsed.id),
        unknown => Err((2, format!("unknown verb `{unknown}`"))),
    }
}

/// Parses and validates a JSON job for `aos-sbx-store sync`.
///
/// # Errors
/// Returns `(2, message)` if required fields are missing or contain invalid store paths.
pub fn parse_store_sync_job(job: &Value) -> Result<StoreSyncJob, (i32, String)> {
    let desired_arr = job
        .get("desired")
        .and_then(Value::as_array)
        .ok_or_else(|| (2, "missing job.desired".to_string()))?;
    let mut desired = Vec::with_capacity(desired_arr.len());
    for entry in desired_arr {
        let path = entry
            .as_str()
            .ok_or_else(|| (2, "job.desired entries must be strings".to_string()))?;
        if !valid_store_path(path) {
            return Err((2, format!("invalid store path `{path}` in job.desired")));
        }
        if !desired.iter().any(|existing| existing == path) {
            desired.push(path.to_string());
        }
    }

    let init = parse_optional_store_path(job, "init")?;
    let base = parse_optional_base_store_path(job)?;
    let slot = job.get("slot").and_then(Value::as_u64);
    let uid_base = job.get("uidBase").and_then(Value::as_u64);
    let store_mode = match job.get("storeMode").and_then(Value::as_str) {
        Some("scoped-fuse") => StoreMode::ScopedFuse,
        Some("broker") => StoreMode::Broker,
        None | Some("local") => StoreMode::Local,
        Some(other) => {
            return Err((2, format!("invalid job.storeMode `{other}`")));
        }
    };

    let ephemeral = job
        .get("ephemeral")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let domain = match job.get("domain") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) => {
            if !is_canonical_disclosure_domain(raw) {
                return Err((
                    2,
                    format!("invalid disclosure domain `{raw}` in job.domain"),
                ));
            }
            Some(raw.clone())
        }
        Some(_) => return Err((2, "job.domain must be a string".to_string())),
    };

    let terrane_ipc_dir = match job.get("terraneIpcDir") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) if !raw.is_empty() => Some(raw.clone()),
        Some(Value::String(_)) => None,
        Some(_) => return Err((2, "job.terraneIpcDir must be a string".to_string())),
    };

    let scoped_index = match job.get("scopedIndex") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) if !raw.is_empty() => Some(raw.clone()),
        Some(Value::String(_)) => None,
        Some(_) => return Err((2, "job.scopedIndex must be a string".to_string())),
    };

    Ok(StoreSyncJob {
        desired,
        init,
        base,
        slot,
        uid_base,
        store_mode,
        ephemeral,
        domain,
        terrane_ipc_dir,
        scoped_index,
    })
}

fn is_canonical_disclosure_domain(domain: &str) -> bool {
    if domain == "public" {
        return true;
    }
    valid_terrane_domain(domain)
        && domain
            .strip_prefix("private/")
            .is_some_and(|rest| rest != "public")
}

/// Returns the deterministic, collision-free directory slug beneath
/// `/var/lib/aos-sandbox/.broker-store/` for `domain`.
///
/// Mirrors `aos_build_broker::scope::domain_store_slug` identically:
/// - `"public"` -> `"public"`
/// - `"private/<name>"` -> `"private-<64-hex-blake3>"`
///
/// # Errors
/// Returns an error string if `domain` is not a valid disclosure domain.
pub fn domain_store_slug(domain: &str) -> Result<String, String> {
    if !is_canonical_disclosure_domain(domain) {
        return Err(format!("invalid disclosure domain `{domain}`"));
    }
    if domain == "public" {
        return Ok("public".to_string());
    }
    let digest = blake3::hash(domain.as_bytes());
    Ok(format!("private-{}", hex::encode(digest.as_bytes())))
}

fn resolve_sandbox_domain(id: u64, explicit: Option<&str>) -> Result<String, (i32, String)> {
    if let Some(dom) = explicit {
        if !is_canonical_disclosure_domain(dom) {
            return Err((2, format!("invalid disclosure domain `{dom}`")));
        }
        return Ok(dom.to_string());
    }
    let Ok(Some(sbx)) = load_sandbox(id) else {
        // Callers without an explicit domain or on-disk sandbox record fail closed to `"public"`.
        return Ok("public".to_string());
    };
    let mut dom = effective_disclosure_domain(&sbx.spec, sbx.meta.disclosure_taint.as_deref())
        .map_err(|e| (1, format!("sandbox {id} disclosure domain: {e}")))?;

    // Ephemeral build workers spawned by `aos-build-broker` for a `private/*`
    // parent carry `TERRANE_DOMAIN=<domain>` in `spec.env`. Only honor it when
    // strictly bounded by the root-owned parent sandbox's own disclosure domain.
    if dom == "public"
        && sbx.spec.init_mode == InitMode::Ephemeral
        && let Some(env_dom) = sbx
            .spec
            .env
            .iter()
            .find(|(k, _)| k == "TERRANE_DOMAIN")
            .map(|(_, v)| v.as_str())
        && env_dom != "public"
        && is_canonical_disclosure_domain(env_dom)
    {
        let mut cursor = sbx.spec.nesting.parent;
        for _ in 0..16 {
            let Some(pid) = cursor else {
                break;
            };
            let Ok(Some(parent)) = load_sandbox(pid) else {
                break;
            };
            if let Ok(parent_dom) =
                effective_disclosure_domain(&parent.spec, parent.meta.disclosure_taint.as_deref())
                && domain_allowed(&parent_dom, env_dom)
            {
                dom = env_dom.to_string();
                break;
            }
            cursor = parent.spec.nesting.parent;
        }
    }

    if !is_canonical_disclosure_domain(&dom) {
        return Ok("public".to_string());
    }
    Ok(dom)
}

/// Derives the deterministic GC-root symlink filename for a `/nix/store/<name>` path.
///
/// # Errors
/// Returns an error if `store_path` lacks a valid file name component.
pub fn root_link_name(store_path: &str) -> Result<String, (i32, String)> {
    let name = Path::new(store_path)
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| (2, format!("invalid store path `{store_path}`")))?;
    Ok(format!("r-{name}"))
}

/// Parses `/proc/self/mountinfo` text and returns mounted `/nix/store/<name>` paths
/// directly beneath `store_dir`, excluding `init_name` if provided.
#[must_use]
pub fn parse_mounted_store_paths(
    mountinfo: &str,
    store_dir: &Path,
    init_name: Option<&str>,
) -> Vec<String> {
    let prefix = format!("{}/", store_dir.to_string_lossy().trim_end_matches('/'));
    let mut seen = BTreeSet::new();
    for line in mountinfo.lines() {
        let mut fields = line.split(' ');
        let Some(mp) = fields.nth(4) else {
            continue;
        };
        let Some(rel) = mp.strip_prefix(&prefix) else {
            continue;
        };
        // Only direct children of `store_dir` correspond to `/nix/store/<entry>`.
        if rel.is_empty() || rel.contains('/') {
            continue;
        }
        if init_name == Some(rel) {
            continue;
        }
        seen.insert(format!("/nix/store/{rel}"));
    }
    seen.into_iter().collect()
}

fn parse_optional_store_path(job: &Value, field: &str) -> Result<Option<String>, (i32, String)> {
    match job.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(raw)) => {
            if !valid_store_path(raw) {
                return Err((2, format!("invalid store path `{raw}` in job.{field}")));
            }
            Ok(Some(raw.clone()))
        }
        Some(_) => Err((2, format!("job.{field} must be a string"))),
    }
}

fn parse_optional_base_store_path(job: &Value) -> Result<Option<String>, (i32, String)> {
    match job.get("base") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(raw)) if raw.starts_with("terrane:") => {
            if !valid_terrane_base(raw) {
                return Err((2, format!("invalid Terrane base `{raw}` in job.base")));
            }
            // Terrane bases are not `/nix/store` GC roots.
            Ok(None)
        }
        Some(Value::String(raw)) => {
            if !valid_store_path(raw) {
                return Err((2, format!("invalid store path `{raw}` in job.base")));
            }
            Ok(Some(raw.clone()))
        }
        Some(_) => Err((2, "job.base must be a string".to_string())),
    }
}

const MAX_BASE_ROOTS_MANIFEST_BYTES: u64 = 1024 * 1024;

/// Reads optional base-required store roots from `<lower_dir>/etc/aos-sandbox-roots`.
///
/// Always opens the manifest strictly from the host-verified read-only `lower`
/// base tree using `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
/// RESOLVE_NO_MAGICLINKS)` — never from the merged overlayfs root — so a
/// sandbox guest cannot tamper with `/etc/aos-sandbox-roots` in its writable
/// upper layer to mount arbitrary host `/nix/store` paths.
#[must_use]
pub fn read_base_roots(lower_dir: &Path) -> Vec<String> {
    let Ok(fd) =
        openat2_beneath_no_symlinks(lower_dir, "etc/aos-sandbox-roots", libc::O_RDONLY as u64)
    else {
        return Vec::new();
    };
    let file = File::from(fd);
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    if !meta.is_file() || meta.len() > MAX_BASE_ROOTS_MANIFEST_BYTES {
        return Vec::new();
    }

    let mut raw = String::new();
    if file
        .take(MAX_BASE_ROOTS_MANIFEST_BYTES + 1)
        .read_to_string(&mut raw)
        .is_err()
        || (raw.len() as u64) > MAX_BASE_ROOTS_MANIFEST_BYTES
    {
        return Vec::new();
    }

    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if valid_store_path(trimmed) && !out.iter().any(|existing| existing == trimmed) {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn try_sync_scoped_fuse_store(
    id: u64,
    job: &StoreSyncJob,
    domain: &str,
    root_dir: &Path,
    target: &[String],
) -> Result<Option<crate::scoped_store::ScopedStoreState>, (i32, String)> {
    let ipc_root = job
        .terrane_ipc_dir
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/terrane"));
    let Ok(cache_ipc_dir) = crate::scoped_store::domain_cache_ipc_dir(&ipc_root, domain) else {
        return Ok(None);
    };
    if !cache_ipc_dir.join("cache.sock").exists() {
        return Ok(None);
    }

    let compiled = if let Some(raw_idx) = &job.scoped_index {
        let idx_path = Path::new(raw_idx);
        if !idx_path.is_file() {
            return Ok(None);
        }
        let Ok(index_bytes) = fs::read(idx_path) else {
            return Ok(None);
        };
        let Ok(view) = terrane_index::IndexView::validate_mount(&index_bytes) else {
            return Ok(None);
        };
        // Verify every required closure entry exists at the root of the precompiled index.
        let mut closure_paths = Vec::with_capacity(target.len());
        for path in target {
            let Some(base) = Path::new(path).file_name().and_then(|s| s.to_str()) else {
                return Ok(None);
            };
            if view.lookup_child(0, base.as_bytes()).is_none() {
                return Ok(None);
            }
            closure_paths.push(path.clone());
        }
        closure_paths.sort();
        closure_paths.dedup();
        crate::scoped_store::CompiledScopedStore {
            index_bytes,
            lease_keys: Vec::new(),
            closure_paths,
        }
    } else if target.is_empty() {
        let Ok(compiled) = crate::scoped_store::compile_scoped_store_index(
            &BTreeMap::new(),
            &BTreeMap::new(),
            |cref| match cref {
                terrane_core::base::ContentRef::Inline(d)
                | terrane_core::base::ContentRef::Chunked(d) => *d,
            },
        ) else {
            return Ok(None);
        };
        compiled
    } else {
        // Without a precompiled scoped index or Terrane Nix catalog covering `target`,
        // fall back cleanly to read-only bind-mount staging (`StoreMode::Broker`).
        return Ok(None);
    };

    let nix_parent = crate::scoped_store::scoped_nix_parent_dir(id);
    let store_mp = crate::scoped_store::prepare_shared_nix_parent(&nix_parent)
        .map_err(|e| (1, format!("prepare scoped nix parent: {e}")))?;
    let state_path = crate::scoped_store::scoped_store_state_path(id);
    let existing = crate::scoped_store::load_scoped_store_state(&state_path).unwrap_or(None);
    let index_path = PathBuf::from(run_dir(id)).join("store.trnindex");
    let slot_uid = job
        .slot
        .zip(job.uid_base)
        .and_then(|(slot, base)| u32::try_from(host_uid(base, slot, 0)).ok())
        .unwrap_or(0);

    let active = crate::scoped_store::mount_or_reload_scoped_store(
        &crate::scoped_store::ScopedStoreMountSpec {
            domain,
            terrane_ipc_dir: &ipc_root,
            index_path: &index_path,
            mountpoint: &store_mp,
            slot_uid,
            slot_gid: slot_uid,
            fuse_uid: crate::scoped_store::DEFAULT_TERRANE_FUSE_UID,
            existing_fuse_pid: existing.as_ref().map(|s| s.fuse_pid),
            existing_proc_starttime: existing.as_ref().and_then(|s| s.proc_starttime),
            existing_lease_id: existing.as_ref().and_then(|s| s.lease_id),
        },
        &compiled,
    )
    .map_err(|e| (1, format!("mount scoped terrane-fuse store: {e}")))?;

    let state = crate::scoped_store::ScopedStoreState {
        fuse_pid: active.fuse_pid,
        proc_starttime: active.proc_starttime,
        lease_id: active.lease_id,
        domain: domain.to_string(),
        cache_ipc_dir: active.cache_ipc_dir,
        index_path,
        mountpoint: store_mp,
        closure_paths: compiled.closure_paths,
    };
    crate::scoped_store::save_scoped_store_state(&state_path, &state)
        .map_err(|e| (1, format!("persist scoped store state: {e}")))?;

    if root_dir.is_dir() && !job.ephemeral {
        let nix_var = PathBuf::from(sandbox_dir(id)).join("nix-var");
        for sub in [
            nix_var.join("nix/db"),
            nix_var.join("nix/gcroots/per-user"),
            nix_var.join("nix/profiles/per-user"),
            nix_var.join("nix/temproots"),
            nix_var.join("nix/userpool"),
        ] {
            let _ = fs::create_dir_all(&sub);
        }
    }

    Ok(Some(state))
}

fn cmd_sync(id: u64, job: &StoreSyncJob) -> Result<(), (i32, String)> {
    let domain = resolve_sandbox_domain(id, job.domain.as_deref())?;
    let roots_dir = PathBuf::from(Item::GcRoots.path(id));
    fs::create_dir_all(&roots_dir).map_err(|e| (1, format!("mkdir roots dir: {e}")))?;
    let _ = fs::set_permissions(&roots_dir, fs::Permissions::from_mode(0o700));

    // Keep the base root tree registered as a GC root whenever the host Nix DB is present.
    if let Some(base) = &job.base {
        let base_link = roots_dir.join("base");
        let already_ok = fs::read_link(&base_link)
            .ok()
            .is_some_and(|target| target == Path::new(base));
        if !already_ok {
            let _ = register_gc_root(&base_link, base, &domain, false);
        }
    }

    let root_dir = PathBuf::from(Runtime::Root.path(id));
    let init_name = job
        .init
        .as_deref()
        .and_then(|p| Path::new(p).file_name().and_then(|s| s.to_str()));

    // Merge user-requested roots with any runtime closures declared by the
    // read-only lower base root tree (`/etc/aos-sandbox-roots`, e.g. guest
    // `systemd` and `nix`). Ephemeral direct-PID-1 workers skip base systemd
    // roots and mount only their minimal derivation closure.
    let lower_dir = PathBuf::from(run_dir(id)).join("lower");
    let mut effective_desired = job.desired.clone();
    if !job.ephemeral {
        for base_root in read_base_roots(&lower_dir) {
            if !effective_desired
                .iter()
                .any(|existing| existing == &base_root)
            {
                effective_desired.push(base_root);
            }
        }
    }

    let current_roots = discover_roots(&roots_dir)?;

    // Step 1: realize and register any newly desired roots atomically BEFORE
    // querying references, so every desired root is valid and GC-protected.
    let mut newly_added = BTreeSet::new();
    for root in &effective_desired {
        if !current_roots.iter().any(|existing| existing == root) {
            let link = roots_dir.join(root_link_name(root)?);
            register_gc_root(&link, root, &domain, true)?;
            newly_added.insert(root.clone());
        }
    }

    // Attempt `StoreMode::ScopedFuse` (`terrane-fuse` over `.trnindex`) before
    // preparing bind-mount staging; fall back cleanly to `StoreMode::Broker`
    // read-only bind-mounts whenever `terrane-fuse`, `cache.sock`, or a
    // compiled closure index is unavailable.
    if job.store_mode == StoreMode::ScopedFuse {
        let graph = build_store_graph(&effective_desired, &[], &domain)?;
        let target = if effective_desired.is_empty() {
            Vec::new()
        } else {
            let fuel = graph.default_fuel(&effective_desired);
            closure(&graph, &effective_desired, fuel)
                .ok_or_else(|| (1, "failed to compute closed store closure".to_string()))?
        };
        match try_sync_scoped_fuse_store(id, job, &domain, &root_dir, &target) {
            Ok(Some(_state)) => {
                if !job.ephemeral {
                    seed_local_nix_db(id, &target);
                }
                let host_profile = PathBuf::from(Runtime::HostProfile.path(id));
                if host_profile.is_dir() {
                    sync_host_profile_dir(&host_profile, &job.desired);
                }
                return Ok(());
            }
            Ok(None) => {}
            Err((_, err)) => {
                eprintln!(
                    "aos-sbx-store: scoped terrane-fuse unavailable for sandbox {id} ({err}); falling back to read-only bind-mount staging"
                );
            }
        }
    }

    let store_dir = match job.store_mode {
        StoreMode::ScopedFuse | StoreMode::Broker => {
            prepare_broker_readonly_store_mount(id, job, &root_dir)?
        }
        StoreMode::Local => prepare_local_store_mounts(id, job, &root_dir)?,
    };
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let mounted = parse_mounted_store_paths(&mountinfo, &store_dir, init_name);

    // Step 2: build the reference graph over all desired + currently mounted paths.
    let graph = build_store_graph(&effective_desired, &mounted, &domain)?;

    let target = if effective_desired.is_empty() {
        Vec::new()
    } else {
        let fuel = graph.default_fuel(&effective_desired);
        closure(&graph, &effective_desired, fuel)
            .ok_or_else(|| (1, "failed to compute closed store closure".to_string()))?
    };

    // Step 3: plan the GC-safe procedure using the formally verified planner.
    let actions = procedure(
        &graph,
        &current_roots,
        &mounted,
        &effective_desired,
        &target,
    )
    .ok_or_else(|| {
        (
            1,
            "store reference cycle prevents closed mount transition".to_string(),
        )
    })?;

    // Step 4: execute mounts (dependency-first), unmounts (referrer-first),
    // and finally drop obsolete GC roots.
    let local_uid_first = match job.store_mode {
        StoreMode::ScopedFuse | StoreMode::Broker => None,
        StoreMode::Local => job
            .slot
            .zip(job.uid_base)
            .map(|(slot, uid_base)| host_uid(uid_base, slot, 0)),
    };

    for action in actions {
        match action {
            StoreAction::AddRoot(path) => {
                if !newly_added.contains(&path) {
                    let link = roots_dir.join(root_link_name(&path)?);
                    register_gc_root(&link, &path, &domain, true)?;
                }
            }
            StoreAction::Mount(path) => {
                if let Some(uid_first) = local_uid_first {
                    mount_local_store_entry(&store_dir, &path, &domain, uid_first)?;
                } else {
                    mount_store_entry(&store_dir, &path, &domain)?;
                }
            }
            StoreAction::Unmount(path) => {
                unmount_store_entry(&store_dir, &path);
            }
            StoreAction::DropRoot(path) => {
                let link = roots_dir.join(root_link_name(&path)?);
                let _ = fs::remove_file(&link);
            }
        }
    }

    if !job.ephemeral {
        seed_local_nix_db(id, &target);
    }

    // Step 5: maintain the read-only host profile (`/run/host/profile/{bin,sbin}`)
    // for installed store roots via atomic symlink replacement without mutating
    // the sandbox overlay upper layer (`/usr/local/bin`).
    let host_profile = PathBuf::from(Runtime::HostProfile.path(id));
    if host_profile.is_dir() {
        sync_host_profile_dir(&host_profile, &job.desired);
    }

    Ok(())
}

/// Synchronizes `profile_dir/{bin,sbin}` symlinks to reflect `desired_roots`.
///
/// Updates every symlink atomically via a sibling temporary link + `rename(2)`
/// and prunes stale `/nix/store/...` links that are no longer backed by
/// `desired_roots`. Never touches the sandbox overlay upper layer.
pub fn sync_host_profile_dir(profile_dir: &Path, desired_roots: &[String]) {
    let pid = std::process::id();
    for sub in ["bin", "sbin"] {
        let target_dir = profile_dir.join(sub);
        if fs::create_dir_all(&target_dir).is_err() {
            continue;
        }
        let _ = fs::set_permissions(&target_dir, fs::Permissions::from_mode(0o755));

        let mut desired_links: BTreeMap<String, PathBuf> = BTreeMap::new();
        for root in desired_roots {
            let pkg_sub = Path::new(root).join(sub);
            let Ok(entries) = fs::read_dir(&pkg_sub) else {
                continue;
            };
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str()
                    && !name.starts_with('.')
                {
                    desired_links.insert(name.to_string(), pkg_sub.join(name));
                }
            }
        }

        // Remove stale `/nix/store/...` symlinks and leftover temp links.
        if let Ok(existing) = fs::read_dir(&target_dir) {
            for entry in existing.flatten() {
                let path = entry.path();
                let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                if name.starts_with(".tmp.") {
                    let _ = fs::remove_file(&path);
                    continue;
                }
                if let Ok(target) = fs::read_link(&path)
                    && target.starts_with("/nix/store/")
                    && desired_links.get(&name) != Some(&target)
                {
                    let _ = fs::remove_file(&path);
                }
            }
        }

        for (name, target) in desired_links {
            let link = target_dir.join(&name);
            if fs::read_link(&link).ok().as_ref() == Some(&target) {
                continue;
            }
            let tmp_link = target_dir.join(format!(".tmp.{name}.{pid}"));
            let _ = fs::remove_file(&tmp_link);
            if std::os::unix::fs::symlink(&target, &tmp_link).is_ok()
                && fs::rename(&tmp_link, &link).is_err()
            {
                let _ = fs::remove_file(&tmp_link);
            }
        }
    }
}

fn cmd_down(id: u64) -> Result<(), (i32, String)> {
    let scoped_state_path = crate::scoped_store::scoped_store_state_path(id);
    if let Ok(Some(state)) = crate::scoped_store::load_scoped_store_state(&scoped_state_path) {
        crate::scoped_store::teardown_scoped_store(&state);
        let _ = fs::remove_file(&scoped_state_path);
    }
    let nix_parent = crate::scoped_store::scoped_nix_parent_dir(id);
    if is_mountpoint(&nix_parent)
        && let Ok(c_dst) = CString::new(nix_parent.as_os_str().as_bytes())
    {
        // SAFETY: Detaching dedicated `MS_SHARED` `/nix` parent staging mount on teardown.
        unsafe {
            let _ = libc::umount2(c_dst.as_ptr(), libc::MNT_DETACH | libc::UMOUNT_NOFOLLOW);
        }
    }

    let root_dir = PathBuf::from(Runtime::Root.path(id));
    let local_store = PathBuf::from(Runtime::Store.path(id));
    let host_profile = PathBuf::from(Runtime::HostProfile.path(id));
    let local_var = root_dir.join("nix/var");
    if is_mountpoint(&local_store) {
        let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        for path in parse_mounted_store_paths(&mountinfo, &local_store, None) {
            unmount_store_entry(&local_store, &path);
        }
        if let Ok(c_dst) = CString::new(local_store.as_os_str().as_bytes()) {
            // SAFETY: Detaching local store mount on teardown.
            unsafe {
                let _ = libc::umount2(c_dst.as_ptr(), libc::MNT_DETACH | libc::UMOUNT_NOFOLLOW);
            }
        }
    }
    if is_mountpoint(&host_profile)
        && let Ok(c_dst) = CString::new(host_profile.as_os_str().as_bytes())
    {
        // SAFETY: Detaching host-profile staging mount on teardown.
        unsafe {
            let _ = libc::umount2(c_dst.as_ptr(), libc::MNT_DETACH | libc::UMOUNT_NOFOLLOW);
        }
    }
    if is_mountpoint(&local_var)
        && let Ok(c_dst) = CString::new(local_var.as_os_str().as_bytes())
    {
        // SAFETY: Detaching local `/nix/var` mount on teardown.
        unsafe {
            let _ = libc::umount2(c_dst.as_ptr(), libc::MNT_DETACH | libc::UMOUNT_NOFOLLOW);
        }
    }
    Ok(())
}

fn discover_roots(roots_dir: &Path) -> Result<Vec<String>, (i32, String)> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(roots_dir) else {
        return Ok(out);
    };
    for entry in entries {
        let entry = entry.map_err(|e| (1, format!("read roots dir: {e}")))?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with("r-") {
            continue;
        }
        if let Ok(target) = fs::read_link(entry.path())
            && let Some(target_str) = target.to_str()
            && valid_store_path(target_str)
        {
            out.push(target_str.to_string());
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn broker_store_candidate_dirs(broker_root: &Path, domain: &str) -> Vec<PathBuf> {
    if !is_canonical_disclosure_domain(domain) {
        return Vec::new();
    }
    if domain == "public" {
        return vec![broker_root.join("public")];
    }
    match domain_store_slug(domain) {
        Ok(slug) => vec![broker_root.join(slug), broker_root.join("public")],
        Err(_) => Vec::new(),
    }
}

fn broker_store_entry_in(broker_root: &Path, domain: &str, store_path: &str) -> Option<PathBuf> {
    let name = Path::new(store_path).file_name()?;
    for dir in broker_store_candidate_dirs(broker_root, domain) {
        let candidate = dir.join(name);
        if fs::symlink_metadata(&candidate).is_ok() {
            return Some(candidate);
        }
    }
    None
}

fn broker_store_entry(domain: &str, store_path: &str) -> Option<PathBuf> {
    let broker_root = PathBuf::from(STATE_ROOT).join(".broker-store");
    broker_store_entry_in(&broker_root, domain, store_path)
}

fn resolve_store_source(domain: &str, store_path: &str) -> PathBuf {
    let host_path = PathBuf::from(store_path);
    if fs::symlink_metadata(&host_path).is_ok() {
        return host_path;
    }
    broker_store_entry(domain, store_path).unwrap_or(host_path)
}

fn read_broker_refs_in(broker_root: &Path, domain: &str, store_path: &str) -> Vec<String> {
    let Some(name) = Path::new(store_path).file_name().and_then(|s| s.to_str()) else {
        return Vec::new();
    };
    let Some(entry_path) = broker_store_entry_in(broker_root, domain, store_path) else {
        return Vec::new();
    };
    let Some(parent) = entry_path.parent() else {
        return Vec::new();
    };
    let refs_path = parent.join(format!(".{name}.refs"));
    let Ok(raw) = fs::read_to_string(refs_path) else {
        return Vec::new();
    };
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && valid_store_path(l))
        .map(str::to_string)
        .collect()
}

fn read_broker_refs(domain: &str, store_path: &str) -> Vec<String> {
    let broker_root = PathBuf::from(STATE_ROOT).join(".broker-store");
    read_broker_refs_in(&broker_root, domain, store_path)
}

fn register_gc_root(
    link: &Path,
    store_path: &str,
    domain: &str,
    required: bool,
) -> Result<(), (i32, String)> {
    // Broker-promoted store outputs live under `/var/lib/aos-sandbox/.broker-store/<domain-slug>/`
    // and never touch the host Nix DB or host `nix-daemon`.
    if fs::symlink_metadata(store_path).is_err()
        && let Some(broker_src) = broker_store_entry(domain, store_path)
    {
        let _ = fs::remove_file(link);
        let _ = std::os::unix::fs::symlink(broker_src, link);
        return Ok(());
    }

    let output = Command::new("nix-store")
        .args([
            "--add-root",
            &link.to_string_lossy(),
            "--indirect",
            "-r",
            store_path,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output();

    match output {
        Ok(out) if out.status.success() => Ok(()),
        Ok(out) => {
            if fs::symlink_metadata(store_path).is_ok() {
                // On zero-nix-daemon hosts with read-only Nix DB, preserve a
                // direct symlink when the store path is already present on disk.
                let _ = fs::remove_file(link);
                let _ = std::os::unix::fs::symlink(store_path, link);
                return Ok(());
            }
            let stderr = String::from_utf8_lossy(&out.stderr);
            Err((
                1,
                format!("nix-store --add-root {store_path}: {}", stderr.trim()),
            ))
        }
        Err(err)
            if (!required || fs::symlink_metadata(store_path).is_ok())
                && err.kind() == std::io::ErrorKind::NotFound
                && Path::new(store_path).exists() =>
        {
            let _ = fs::remove_file(link);
            let _ = std::os::unix::fs::symlink(store_path, link);
            Ok(())
        }
        Err(err) => Err((1, format!("spawn nix-store: {err}"))),
    }
}

fn build_store_graph(
    desired: &[String],
    mounted: &[String],
    domain: &str,
) -> Result<StoreGraph, (i32, String)> {
    let mut seeds = BTreeSet::new();
    for p in desired.iter().chain(mounted.iter()) {
        seeds.insert(p.clone());
    }
    if seeds.is_empty() {
        return Ok(StoreGraph::default());
    }

    // Collect every reachable store path via `--query --requisites` (or `.broker-store` refs).
    let mut all_paths = BTreeSet::new();
    let mut worklist: Vec<String> = seeds.iter().cloned().collect();
    while let Some(seed) = worklist.pop() {
        if !all_paths.insert(seed.clone()) {
            continue;
        }
        for req in query_nix_paths("--requisites", &seed, domain)? {
            if !all_paths.contains(&req) {
                worklist.push(req);
            }
        }
    }

    // Query direct references for every node in the subgraph.
    let mut entries: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for path in &all_paths {
        let refs = query_nix_paths("--references", path, domain)?;
        entries.insert(path.clone(), refs);
    }

    Ok(StoreGraph::from_entries(entries))
}

fn query_nix_paths(
    query_flag: &str,
    store_path: &str,
    domain: &str,
) -> Result<Vec<String>, (i32, String)> {
    if fs::symlink_metadata(store_path).is_err() && broker_store_entry(domain, store_path).is_some()
    {
        return Ok(read_broker_refs(domain, store_path));
    }

    let output = Command::new("nix-store")
        .args(["--query", query_flag, store_path])
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| (1, format!("spawn nix-store --query {query_flag}: {e}")))?;

    if !output.status.success() {
        if broker_store_entry(domain, store_path).is_some() {
            return Ok(read_broker_refs(domain, store_path));
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err((
            1,
            format!(
                "nix-store --query {query_flag} {store_path}: {}",
                stderr.trim()
            ),
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut out = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && valid_store_path(trimmed) {
            out.push(trimmed.to_string());
        }
    }
    Ok(out)
}

fn store_entry_name(store_path: &str) -> Result<&str, (i32, String)> {
    let name = Path::new(store_path)
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| (2, format!("invalid store path `{store_path}`")))?;
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err((2, format!("invalid store path `{store_path}`")));
    }
    Ok(name)
}

fn prepare_store_entry_mountpoint(
    store_anchor: BorrowedFd<'_>,
    name: &str,
    is_dir: bool,
) -> std::io::Result<OwnedFd> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid store entry name `{name}`"),
        ));
    }
    if is_dir {
        ensure_dir_beneath_no_symlinks(store_anchor, name, 0o755)
    } else {
        ensure_file_beneath_no_symlinks(store_anchor, name, 0o644)
    }
}

fn prepare_broker_root_dirs(
    root_anchor: BorrowedFd<'_>,
    ephemeral: bool,
) -> std::io::Result<Option<OwnedFd>> {
    let _ = ensure_dir_beneath_no_symlinks(root_anchor, "nix/store", 0o755)?;
    if !ephemeral {
        let local_var_fd = ensure_dir_beneath_no_symlinks(root_anchor, "nix/var", 0o755)?;
        Ok(Some(local_var_fd))
    } else {
        write_file_beneath_no_symlinks(
            root_anchor,
            "etc/nix/nix.conf",
            b"experimental-features = nix-command flakes\nstore = unix:///run/host/build.sock\n",
            0o644,
            true,
        )?;
        Ok(None)
    }
}

fn prepare_local_root_dirs(root_anchor: BorrowedFd<'_>) -> std::io::Result<OwnedFd> {
    let _ = ensure_dir_beneath_no_symlinks(root_anchor, "nix/store", 0o755)?;
    ensure_dir_beneath_no_symlinks(root_anchor, "nix/var", 0o755)
}

fn mount_store_entry(
    store_dir: &Path,
    store_path: &str,
    domain: &str,
) -> Result<(), (i32, String)> {
    let src = resolve_store_source(domain, store_path);
    let meta = fs::symlink_metadata(&src)
        .map_err(|e| (1, format!("stat store path `{store_path}`: {e}")))?;
    let name = store_entry_name(store_path)?;

    fs::create_dir_all(store_dir).map_err(|e| (1, format!("mkdir store staging dir: {e}")))?;
    let store_anchor = open_dir_anchor(store_dir)
        .map_err(|e| (1, format!("open store dir {}: {e}", store_dir.display())))?;
    let target_fd = prepare_store_entry_mountpoint(store_anchor.as_fd(), name, meta.is_dir())
        .map_err(|e| (1, format!("prepare store mountpoint `{name}`: {e}")))?;

    mount_idmapped_bind_to_fd(&src, target_fd.as_fd(), None, true, true, false, false)
        .map_err(|e| (1, format!("bind-mount store path `{store_path}`: {e}")))?;
    Ok(())
}

fn unmount_store_entry(store_dir: &Path, store_path: &str) {
    let Ok(name) = store_entry_name(store_path) else {
        return;
    };
    let dst = store_dir.join(name);
    if let Ok(c_dst) = CString::new(dst.as_os_str().as_bytes()) {
        // SAFETY: Lazy-unmounting a staging bind mount under `store_dir` with `UMOUNT_NOFOLLOW`
        // so a guest-planted symlink can never redirect `umount2`.
        unsafe {
            let _ = libc::umount2(c_dst.as_ptr(), libc::MNT_DETACH | libc::UMOUNT_NOFOLLOW);
        }
    }
    if let Ok(store_anchor) = open_dir_anchor(store_dir) {
        let _ = unlink_entry_beneath_no_symlinks(store_anchor.as_fd(), name);
    }
}

/// Prepares a strictly read-only `/nix/store` staging mount at
/// `/run/aos-sandbox/<id>/store` for broker-backed sandboxes (`StoreMode::Broker`).
///
/// Creates zero writable `nix-store-upper/` directory, performs zero `nixbld`
/// ownership changes, skips `nix-store --dump-db | --load-db`, and configures
/// guest `/etc/nix/nix.conf` to speak to the host `aos-build-broker` at
/// `unix:///run/host/build.sock`.
fn prepare_broker_readonly_store_mount(
    id: u64,
    job: &StoreSyncJob,
    root_dir: &Path,
) -> Result<PathBuf, (i32, String)> {
    let store_stage = PathBuf::from(Runtime::Store.path(id));
    fs::create_dir_all(&store_stage).map_err(|e| {
        (
            1,
            format!("mkdir broker store stage {}: {e}", store_stage.display()),
        )
    })?;
    let _ = fs::set_permissions(&store_stage, fs::Permissions::from_mode(0o755));

    if !is_mountpoint(&store_stage) {
        mount_idmapped_bind(&store_stage, &store_stage, None, false, false, false, false)
            .map_err(|e| (1, format!("bind-mount broker /nix/store stage: {e}")))?;
        make_mount_shared(&store_stage)
            .map_err(|e| (1, format!("mark broker /nix/store stage MS_SHARED: {e}")))?;
    }

    let store_anchor = open_dir_anchor(&store_stage).map_err(|e| {
        (
            1,
            format!("open broker store stage {}: {e}", store_stage.display()),
        )
    })?;

    if let Some(init_path) = &job.init
        && let Ok(init_name) = store_entry_name(init_path)
    {
        let _ = ensure_file_beneath_no_symlinks(store_anchor.as_fd(), init_name, 0o644).map_err(
            |e| {
                (
                    1,
                    format!("prepare broker init mountpoint `{init_name}`: {e}"),
                )
            },
        )?;
    }

    // Pre-create `.links` inside the read-only `/nix/store` stage so offline
    // `LocalStore` verification (`nix-store --serve --write` in
    // `aos-package-runtime container-startup`) sees `.links` already present
    // instead of failing with `EROFS` on `mkdir("/nix/store/.links")`.
    let _ = ensure_dir_beneath_no_symlinks(store_anchor.as_fd(), ".links", 0o755)
        .map_err(|e| (1, format!("prepare broker store .links dir: {e}")))?;

    if root_dir.is_dir() {
        let uid_first = job
            .slot
            .zip(job.uid_base)
            .map(|(slot, base)| host_uid(base, slot, 0));
        let root_anchor = open_dir_anchor(root_dir)
            .map_err(|e| (1, format!("open root anchor {}: {e}", root_dir.display())))?;
        let local_var_dst = root_dir.join("nix/var");
        let local_var_fd = if let Some(uf) = uid_first {
            with_idmap_fsuid(uf, || {
                prepare_broker_root_dirs(root_anchor.as_fd(), job.ephemeral)
            })
        } else {
            prepare_broker_root_dirs(root_anchor.as_fd(), job.ephemeral)
        }
        .map_err(|e| (1, format!("prepare broker root dirs: {e}")))?;

        // Systemd-mode broker sandboxes still run offline `aos-package-runtime`
        // store verification against a seeded local `/nix/var/nix/db/db.sqlite`
        // while `/nix/store` remains strictly read-only (`--bind-ro`). Mount the
        // host `nix-var` tree through the slot's ID-mapped `rw` view so guest
        // UID 0 owns `/nix/var/nix` cleanly without double-idmapping.
        if let Some(local_var_fd) = local_var_fd {
            let nix_var = PathBuf::from(sandbox_dir(id)).join("nix-var");
            for sub in [
                nix_var.join("nix/db"),
                nix_var.join("nix/gcroots/per-user"),
                nix_var.join("nix/profiles/per-user"),
                nix_var.join("nix/temproots"),
                nix_var.join("nix/userpool"),
            ] {
                fs::create_dir_all(&sub).map_err(|e| {
                    (
                        1,
                        format!("mkdir broker nix-var dir {}: {e}", sub.display()),
                    )
                })?;
            }
            let rw_mapped = PathBuf::from(run_dir(id)).join("rw");
            let var_src = if rw_mapped.join("nix-var").is_dir() {
                rw_mapped.join("nix-var")
            } else {
                nix_var
            };
            if !is_mountpoint(&local_var_dst) {
                mount_idmapped_bind_to_fd(
                    &var_src,
                    local_var_fd.as_fd(),
                    None,
                    false,
                    false,
                    false,
                    false,
                )
                .map_err(|e| (1, format!("bind-mount broker /nix/var: {e}")))?;
            }
        }
    }

    Ok(store_stage)
}

/// Prepares a writable, XFS-quota-charged `/nix/store` staging mount at
/// `/run/aos-sandbox/<id>/store` (slave-bound into the container via
/// `systemd-nspawn --bind=...:/nix/store` so live `store add`/`remove` mounts
/// propagate atomically) plus writable `/nix/var` inside `root_dir`.
fn prepare_local_store_mounts(
    id: u64,
    job: &StoreSyncJob,
    root_dir: &Path,
) -> Result<PathBuf, (i32, String)> {
    let sbx_dir = PathBuf::from(sandbox_dir(id));
    let store_upper = sbx_dir.join("nix-store-upper");
    let nix_var = sbx_dir.join("nix-var");
    for sub in [
        store_upper.clone(),
        nix_var.join("nix/builds"),
        nix_var.join("nix/daemon-socket"),
        nix_var.join("nix/db"),
        nix_var.join("nix/gcroots"),
        nix_var.join("nix/profiles"),
        nix_var.join("nix/temproots"),
        nix_var.join("nix/userpool"),
    ] {
        fs::create_dir_all(&sub)
            .map_err(|e| (1, format!("mkdir local nix dir {}: {e}", sub.display())))?;
    }
    // Own `/nix/store` as container `root:nixbld` (`0:30000`, mode `1775`) so
    // in-sandbox `nix-daemon` with `build-users-group = nixbld` passes Nix's
    // store ownership check cleanly through the slot's ID-mapped mount.
    if let Ok(c_upper) = CString::new(store_upper.as_os_str().as_bytes()) {
        // SAFETY: Valid NUL-terminated path owned by the sandbox daemon.
        unsafe {
            let _ = libc::lchown(c_upper.as_ptr(), 0, 30_000);
        }
    }
    let _ = fs::set_permissions(&store_upper, fs::Permissions::from_mode(0o1775));

    let store_stage = PathBuf::from(Runtime::Store.path(id));
    fs::create_dir_all(&store_stage).map_err(|e| {
        (
            1,
            format!("mkdir store stage {}: {e}", store_stage.display()),
        )
    })?;
    let local_var_dst = root_dir.join("nix/var");
    let rw_mapped = PathBuf::from(run_dir(id)).join("rw");

    let uid_first = job
        .slot
        .zip(job.uid_base)
        .map(|(slot, base)| host_uid(base, slot, 0));

    let store_src = if rw_mapped.join("nix-store-upper").is_dir() {
        rw_mapped.join("nix-store-upper")
    } else {
        store_upper
    };
    if !is_mountpoint(&store_stage) {
        mount_idmapped_bind(&store_src, &store_stage, None, false, false, false, false)
            .map_err(|e| (1, format!("bind-mount local /nix/store stage: {e}")))?;

        // Give `/run/aos-sandbox/<id>/store` its own dedicated shared peer group
        // before `systemd-nspawn --bind=...:/nix/store` binds it into the
        // container, so live `store add`/`store remove` propagates atomically.
        make_mount_shared(&store_stage)
            .map_err(|e| (1, format!("mark local /nix/store stage MS_SHARED: {e}")))?;
    }

    let store_anchor = open_dir_anchor(&store_stage).map_err(|e| {
        (
            1,
            format!("open local store stage {}: {e}", store_stage.display()),
        )
    })?;

    // Pre-create mountpoint placeholder for `policy.init` inside the writable store stage.
    if let Some(init_path) = &job.init
        && let Ok(init_name) = store_entry_name(init_path)
    {
        let init_res = if let Some(uf) = uid_first {
            with_idmap_fsuid(uf, || {
                ensure_file_beneath_no_symlinks(store_anchor.as_fd(), init_name, 0o644)
            })
        } else {
            ensure_file_beneath_no_symlinks(store_anchor.as_fd(), init_name, 0o644)
        };
        let _ = init_res.map_err(|e| {
            (
                1,
                format!("prepare local init mountpoint `{init_name}`: {e}"),
            )
        })?;
    }

    if root_dir.is_dir() {
        let root_anchor = open_dir_anchor(root_dir)
            .map_err(|e| (1, format!("open root anchor {}: {e}", root_dir.display())))?;
        let local_var_fd = if let Some(uf) = uid_first {
            with_idmap_fsuid(uf, || prepare_local_root_dirs(root_anchor.as_fd()))
        } else {
            prepare_local_root_dirs(root_anchor.as_fd())
        }
        .map_err(|e| (1, format!("prepare local root nix dirs: {e}")))?;

        let var_src = if rw_mapped.join("nix-var").is_dir() {
            rw_mapped.join("nix-var")
        } else {
            nix_var
        };
        if !is_mountpoint(&local_var_dst) {
            mount_idmapped_bind_to_fd(
                &var_src,
                local_var_fd.as_fd(),
                None,
                false,
                false,
                false,
                false,
            )
            .map_err(|e| (1, format!("bind-mount local /nix/var: {e}")))?;
        }
    }

    Ok(store_stage)
}

fn mount_local_store_entry(
    store_dir: &Path,
    store_path: &str,
    domain: &str,
    uid_first: u64,
) -> Result<(), (i32, String)> {
    let src = resolve_store_source(domain, store_path);
    let meta = fs::symlink_metadata(&src)
        .map_err(|e| (1, format!("stat store path `{store_path}`: {e}")))?;
    let name = store_entry_name(store_path)?;
    let store_anchor = open_dir_anchor(store_dir).map_err(|e| {
        (
            1,
            format!("open local store dir {}: {e}", store_dir.display()),
        )
    })?;

    let target_fd = with_idmap_fsuid(uid_first, || {
        prepare_store_entry_mountpoint(store_anchor.as_fd(), name, meta.is_dir())
    })
    .map_err(|e| (1, format!("prepare local store mountpoint `{name}`: {e}")))?;

    // Host `/nix/store` paths are already world-readable/executable (`0444`/`0555`)
    // and often reside on EROFS/overlayfs which does not support `MOUNT_ATTR_IDMAP`.
    mount_idmapped_bind_to_fd(&src, target_fd.as_fd(), None, true, true, false, false).map_err(
        |e| {
            (
                1,
                format!("bind-mount local store path `{store_path}`: {e}"),
            )
        },
    )?;
    Ok(())
}

/// Seeds the sandbox's local `/nix/var/nix/db/db.sqlite` from the mounted lower
/// closure paths so guest startup verification (`aos-package-runtime`) and
/// local queries recognize every mounted store path without talking to a host
/// `nix-daemon`.
fn seed_local_nix_db(id: u64, closure_paths: &[String]) {
    let host_paths: Vec<&String> = closure_paths
        .iter()
        .filter(|p| Path::new(p.as_str()).exists())
        .collect();
    if host_paths.is_empty() {
        return;
    }
    let state_dir = PathBuf::from(sandbox_dir(id)).join("nix-var/nix");
    let _ = fs::create_dir_all(&state_dir);
    let Ok(dump) = Command::new("nix-store")
        .arg("--dump-db")
        .args(&host_paths)
        .env("NIX_REMOTE", "local")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return;
    };
    if !dump.status.success() || dump.stdout.is_empty() {
        return;
    }
    if let Ok(mut child) = Command::new("nix-store")
        .arg("--load-db")
        .env("NIX_REMOTE", "local")
        .env("NIX_STATE_DIR", &state_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write as _;
            let _ = stdin.write_all(&dump.stdout);
        }
        let _ = child.wait();
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use serde_json::json;

    use super::{
        StoreMode, broker_store_entry_in, domain_store_slug, parse_store_sync_job, read_base_roots,
        read_broker_refs_in,
    };

    #[test]
    fn parse_store_sync_job_recognizes_broker_and_rejects_unknown_mode() {
        let broker = parse_store_sync_job(&json!({
            "desired": ["/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-tool"],
            "storeMode": "broker"
        }))
        .expect("broker mode job");
        assert_eq!(broker.store_mode, StoreMode::Broker);

        let default_job = parse_store_sync_job(&json!({
            "desired": []
        }))
        .expect("default mode job");
        assert_eq!(default_job.store_mode, StoreMode::Local);

        assert!(
            parse_store_sync_job(&json!({
                "desired": [],
                "storeMode": "invalid"
            }))
            .is_err()
        );
    }

    #[test]
    fn read_base_roots_parses_regular_manifest_and_rejects_symlinks() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let lower = tmp.path().join("lower");
        let upper = tmp.path().join("upper");
        fs::create_dir_all(lower.join("etc")).expect("mkdir lower/etc");
        fs::create_dir_all(upper.join("etc")).expect("mkdir upper/etc");

        let legitimate = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-systemd";
        let injected = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-secret";
        fs::write(
            lower.join("etc/aos-sandbox-roots"),
            format!("# comment\n{legitimate}\n{legitimate}\nnot-a-store-path\n"),
        )
        .expect("write lower manifest");
        // Tampering with an upper layer manifest must have no effect on `read_base_roots(&lower)`.
        fs::write(upper.join("etc/aos-sandbox-roots"), format!("{injected}\n"))
            .expect("write upper manifest");

        assert_eq!(read_base_roots(&lower), vec![legitimate.to_string()]);

        // Symlink at `etc/aos-sandbox-roots` must be rejected by `RESOLVE_NO_SYMLINKS`.
        let symlink_lower = tmp.path().join("symlink-lower");
        fs::create_dir_all(symlink_lower.join("etc")).expect("mkdir symlink-lower/etc");
        symlink(
            upper.join("etc/aos-sandbox-roots"),
            symlink_lower.join("etc/aos-sandbox-roots"),
        )
        .expect("create manifest symlink");
        assert!(read_base_roots(&symlink_lower).is_empty());

        // Symlinked `etc` directory must also be rejected.
        let symlink_etc = tmp.path().join("symlink-etc");
        fs::create_dir_all(&symlink_etc).expect("mkdir symlink-etc");
        symlink(upper.join("etc"), symlink_etc.join("etc")).expect("create etc symlink");
        assert!(read_base_roots(&symlink_etc).is_empty());
    }

    #[test]
    fn broker_store_lookup_enforces_domain_partitioning_and_slug_isolation() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();

        let slug_a = domain_store_slug("private/team-a").expect("slug a");
        let slug_b = domain_store_slug("private/team-b").expect("slug b");
        let slug_dash = domain_store_slug("private/a-b").expect("slug a-b");
        let slug_under = domain_store_slug("private/a_b").expect("slug a_b");
        assert_ne!(slug_dash, slug_under);
        assert!(domain_store_slug("private/public").is_err());

        let pub_dir = root.join("public");
        let priv_a_dir = root.join(&slug_a);
        let priv_b_dir = root.join(&slug_b);
        fs::create_dir_all(&pub_dir).expect("mkdir public");
        fs::create_dir_all(&priv_a_dir).expect("mkdir priv a");
        fs::create_dir_all(&priv_b_dir).expect("mkdir priv b");

        let pub_pkg = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-pub-pkg";
        let priv_a_pkg = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-priv-a";
        let priv_b_pkg = "/nix/store/cccccccccccccccccccccccccccccccc-priv-b";
        let dep = "/nix/store/dddddddddddddddddddddddddddddddd-dep";

        fs::write(
            pub_dir.join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-pub-pkg"),
            b"pub",
        )
        .unwrap();
        fs::write(
            priv_a_dir.join("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-priv-a"),
            b"a",
        )
        .unwrap();
        fs::write(
            priv_a_dir.join(".bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-priv-a.refs"),
            format!("{dep}\n"),
        )
        .unwrap();
        fs::write(
            priv_b_dir.join("cccccccccccccccccccccccccccccccc-priv-b"),
            b"b",
        )
        .unwrap();

        // Public sandbox sees ONLY public/.
        assert!(broker_store_entry_in(root, "public", pub_pkg).is_some());
        assert!(broker_store_entry_in(root, "public", priv_a_pkg).is_none());
        assert!(broker_store_entry_in(root, "public", priv_b_pkg).is_none());
        assert!(read_broker_refs_in(root, "public", priv_a_pkg).is_empty());

        // private/team-a sees private/team-a AND public, NEVER private/team-b.
        assert!(broker_store_entry_in(root, "private/team-a", pub_pkg).is_some());
        assert!(broker_store_entry_in(root, "private/team-a", priv_a_pkg).is_some());
        assert!(broker_store_entry_in(root, "private/team-a", priv_b_pkg).is_none());
        assert_eq!(
            read_broker_refs_in(root, "private/team-a", priv_a_pkg),
            vec![dep.to_string()]
        );

        // Malformed domains fail closed.
        assert!(broker_store_entry_in(root, "private/public", pub_pkg).is_none());
        assert!(
            parse_store_sync_job(&json!({
                "desired": [],
                "domain": "private/public"
            }))
            .is_err()
        );
        let valid_dom = parse_store_sync_job(&json!({
            "desired": [],
            "domain": "private/team-a"
        }))
        .expect("valid domain");
        assert_eq!(valid_dom.domain.as_deref(), Some("private/team-a"));
    }

    #[test]
    fn store_helper_anchor_preparation_rejects_symlinks_in_upper_and_store_upper() {
        use std::os::fd::AsFd;

        use crate::sys::open_dir_anchor;

        use super::{
            prepare_broker_root_dirs, prepare_local_root_dirs, prepare_store_entry_mountpoint,
        };

        let tmp = tempfile::tempdir().expect("tempdir");
        let host_dir = tmp.path().join("host-sensitive");
        fs::create_dir_all(&host_dir).expect("mkdir host-sensitive");
        let host_file = host_dir.join("nix.conf");
        fs::write(&host_file, b"host-original").expect("write host file");

        // 1. Symlinked `etc` in `upper/` must be rejected by `prepare_broker_root_dirs(ephemeral=true)`
        //    before creating `host-sensitive/nix` or modifying `host-sensitive/nix.conf`.
        let upper_etc = tmp.path().join("upper-etc");
        fs::create_dir_all(&upper_etc).expect("mkdir upper-etc");
        symlink(&host_dir, upper_etc.join("etc")).expect("symlink etc");
        let anchor = open_dir_anchor(&upper_etc).expect("open anchor");
        assert!(prepare_broker_root_dirs(anchor.as_fd(), true).is_err());
        assert!(!host_dir.join("nix").exists());

        // 2. Symlinked `etc/nix/nix.conf` in `upper/` must be rejected without touching host file.
        let upper_conf = tmp.path().join("upper-conf");
        fs::create_dir_all(upper_conf.join("etc/nix")).expect("mkdir upper-conf/etc/nix");
        symlink(&host_file, upper_conf.join("etc/nix/nix.conf")).expect("symlink nix.conf");
        let anchor = open_dir_anchor(&upper_conf).expect("open anchor");
        assert!(prepare_broker_root_dirs(anchor.as_fd(), true).is_err());
        assert_eq!(
            fs::read(&host_file).expect("read host file"),
            b"host-original"
        );

        // 3. Symlinked `nix/var` in `upper/` must be rejected by both broker and local preparation.
        let upper_var = tmp.path().join("upper-var");
        fs::create_dir_all(upper_var.join("nix")).expect("mkdir upper-var/nix");
        symlink(&host_dir, upper_var.join("nix/var")).expect("symlink nix/var");
        let anchor = open_dir_anchor(&upper_var).expect("open anchor");
        assert!(prepare_broker_root_dirs(anchor.as_fd(), false).is_err());
        assert!(prepare_local_root_dirs(anchor.as_fd()).is_err());

        // 4. Symlinks planted inside `nix-store-upper` for a store entry mountpoint must be rejected
        //    for both directory and file store entries.
        let store_upper = tmp.path().join("nix-store-upper");
        fs::create_dir_all(&store_upper).expect("mkdir nix-store-upper");
        let dir_entry = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-dir-pkg";
        let file_entry = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-file-pkg";
        symlink(&host_dir, store_upper.join(dir_entry)).expect("symlink dir entry");
        symlink(&host_file, store_upper.join(file_entry)).expect("symlink file entry");

        let store_anchor = open_dir_anchor(&store_upper).expect("open store anchor");
        assert!(prepare_store_entry_mountpoint(store_anchor.as_fd(), dir_entry, true).is_err());
        assert!(prepare_store_entry_mountpoint(store_anchor.as_fd(), file_entry, false).is_err());
        assert_eq!(
            fs::read(&host_file).expect("read host file"),
            b"host-original"
        );

        // 5. Clean entries succeed and return pinned descriptors.
        let clean_dir = "cccccccccccccccccccccccccccccccc-clean-dir";
        let clean_file = "dddddddddddddddddddddddddddddddd-clean-file";
        let _dir_fd =
            prepare_store_entry_mountpoint(store_anchor.as_fd(), clean_dir, true).expect("dir fd");
        let _file_fd = prepare_store_entry_mountpoint(store_anchor.as_fd(), clean_file, false)
            .expect("file fd");
        assert!(store_upper.join(clean_dir).is_dir());
        assert!(store_upper.join(clean_file).is_file());
    }

    #[test]
    fn parse_scoped_fuse_store_mode_and_fallback_when_cache_socket_absent() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let job_json = serde_json::json!({
            "desired": ["/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-hello-1.0"],
            "storeMode": "scoped-fuse",
            "ephemeral": true,
            "terraneIpcDir": tmp.path().to_string_lossy(),
            "scopedIndex": tmp.path().join("store.trnindex").to_string_lossy(),
        });
        let job = parse_store_sync_job(&job_json).expect("parse scoped-fuse job");
        assert_eq!(job.store_mode, StoreMode::ScopedFuse);
        assert_eq!(
            job.terrane_ipc_dir.as_deref(),
            Some(tmp.path().to_string_lossy().as_ref())
        );
        assert!(job.scoped_index.is_some());

        // When `cache.sock` is absent under `terrane_ipc_dir`, scoped FUSE returns
        // `Ok(None)` so `cmd_sync` cleanly falls back to bind-mount staging.
        let fallback =
            super::try_sync_scoped_fuse_store(99, &job, "public", tmp.path(), &job.desired)
                .expect("graceful fallback");
        assert!(fallback.is_none());
    }
}
