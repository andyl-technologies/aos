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
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use aos_sandbox_core::layout::{Item, Runtime};
use aos_sandbox_core::spec::{StoreMode, valid_store_path};
use aos_sandbox_core::store_plan::{StoreAction, StoreGraph, closure, procedure};
use serde_json::Value;

use crate::rootfs::{parse_helper_args, read_stdin_json};
use crate::sys::mount_idmapped_bind;

/// Parsed job payload for `aos-sbx-store sync`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreSyncJob {
    /// Store visibility mode (`closure` or `open`).
    pub mode: StoreMode,
    /// Desired root store paths from `spec.roots`.
    pub desired: Vec<String>,
    /// Optional PID 1 store path whose mountpoint placeholder is preserved.
    pub init: Option<String>,
    /// Optional base image store path kept rooted alongside `desired`.
    pub base: Option<String>,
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
    let mode_raw = job
        .get("mode")
        .and_then(Value::as_str)
        .ok_or_else(|| (2, "missing job.mode".to_string()))?;
    let mode = match mode_raw {
        "closure" => StoreMode::Closure,
        "open" => StoreMode::Open,
        other => return Err((2, format!("invalid store mode `{other}`"))),
    };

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
    let base = parse_optional_store_path(job, "base")?;

    Ok(StoreSyncJob {
        mode,
        desired,
        init,
        base,
    })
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

fn cmd_sync(id: u64, job: &StoreSyncJob) -> Result<(), (i32, String)> {
    let roots_dir = PathBuf::from(Item::GcRoots.path(id));
    fs::create_dir_all(&roots_dir).map_err(|e| (1, format!("mkdir roots dir: {e}")))?;
    let _ = fs::set_permissions(&roots_dir, fs::Permissions::from_mode(0o700));

    // Keep the base image registered as a GC root whenever the host Nix DB is present.
    if let Some(base) = &job.base {
        let base_link = roots_dir.join("base");
        let already_ok = fs::read_link(&base_link)
            .ok()
            .is_some_and(|target| target == Path::new(base));
        if !already_ok {
            let _ = register_gc_root(&base_link, base, false);
        }
    }

    let store_dir = PathBuf::from(Runtime::Store.path(id));
    let init_name = job
        .init
        .as_deref()
        .and_then(|p| Path::new(p).file_name().and_then(|s| s.to_str()));

    let current_roots = discover_roots(&roots_dir)?;
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let mounted = parse_mounted_store_paths(&mountinfo, &store_dir, init_name);

    // Step 1: realize and register any newly desired roots atomically BEFORE
    // querying references, so every desired root is valid and GC-protected.
    let mut newly_added = BTreeSet::new();
    for root in &job.desired {
        if !current_roots.iter().any(|existing| existing == root) {
            let link = roots_dir.join(root_link_name(root)?);
            register_gc_root(&link, root, true)?;
            newly_added.insert(root.clone());
        }
    }

    // Step 2: build the reference graph over all desired + currently mounted paths.
    let graph = build_store_graph(&job.desired, &mounted)?;

    let target = match job.mode {
        StoreMode::Closure => {
            if job.desired.is_empty() {
                Vec::new()
            } else {
                let fuel = graph.default_fuel(&job.desired);
                closure(&graph, &job.desired, fuel)
                    .ok_or_else(|| (1, "failed to compute closed store closure".to_string()))?
            }
        }
        StoreMode::Open => Vec::new(),
        StoreMode::Local => {
            return Err((1, "local store mode is not yet enabled".to_string()));
        }
    };

    // Step 3: plan the GC-safe procedure using the formally verified planner.
    let actions =
        procedure(&graph, &current_roots, &mounted, &job.desired, &target).ok_or_else(|| {
            (
                1,
                "store reference cycle prevents closed mount transition".to_string(),
            )
        })?;

    // Step 4: execute mounts (dependency-first), unmounts (referrer-first),
    // and finally drop obsolete GC roots.
    for action in actions {
        match action {
            StoreAction::AddRoot(path) => {
                if !newly_added.contains(&path) {
                    let link = roots_dir.join(root_link_name(&path)?);
                    register_gc_root(&link, &path, true)?;
                }
            }
            StoreAction::Mount(path) => {
                mount_store_entry(&store_dir, &path)?;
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

    // Step 5: maintain the `/usr/local/bin` PATH facade for installed store roots
    // when the sandbox rootfs is mounted, removing stale symlinks from removed roots.
    sync_profile_bin_facade(id, &job.desired);

    Ok(())
}

fn sync_profile_bin_facade(id: u64, desired_roots: &[String]) {
    let root_dir = PathBuf::from(Runtime::Root.path(id));
    if !root_dir.is_dir() {
        return;
    }
    let bin_dir = root_dir.join("usr/local/bin");
    if fs::create_dir_all(&bin_dir).is_err() {
        return;
    }

    let mut desired_links: std::collections::BTreeMap<String, PathBuf> =
        std::collections::BTreeMap::new();
    for root in desired_roots {
        let pkg_bin = Path::new(root).join("bin");
        let Ok(entries) = fs::read_dir(&pkg_bin) else {
            continue;
        };
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str()
                && !name.starts_with('.')
            {
                desired_links.insert(name.to_string(), pkg_bin.join(name));
            }
        }
    }

    // Remove stale `/nix/store/...` symlinks no longer backed by `desired_roots`.
    if let Ok(existing) = fs::read_dir(&bin_dir) {
        for entry in existing.flatten() {
            let path = entry.path();
            if let Ok(target) = fs::read_link(&path)
                && target.starts_with("/nix/store/")
                && let Some(name) = entry.file_name().to_str()
                && desired_links.get(name) != Some(&target)
            {
                let _ = fs::remove_file(&path);
            }
        }
    }

    for (name, target) in desired_links {
        let link = bin_dir.join(name);
        if fs::read_link(&link).ok().as_ref() != Some(&target) {
            let _ = fs::remove_file(&link);
            let _ = std::os::unix::fs::symlink(&target, &link);
        }
    }
}

fn cmd_down(id: u64) -> Result<(), (i32, String)> {
    let store_dir = PathBuf::from(Runtime::Store.path(id));
    if !store_dir.exists() {
        return Ok(());
    }

    let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let mounted = parse_mounted_store_paths(&mountinfo, &store_dir, None);
    for path in mounted {
        unmount_store_entry(&store_dir, &path);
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

fn register_gc_root(link: &Path, store_path: &str, required: bool) -> Result<(), (i32, String)> {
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
            let stderr = String::from_utf8_lossy(&out.stderr);
            Err((
                1,
                format!("nix-store --add-root {store_path}: {}", stderr.trim()),
            ))
        }
        Err(err)
            if !required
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

fn build_store_graph(desired: &[String], mounted: &[String]) -> Result<StoreGraph, (i32, String)> {
    let mut seeds = BTreeSet::new();
    for p in desired.iter().chain(mounted.iter()) {
        seeds.insert(p.clone());
    }
    if seeds.is_empty() {
        return Ok(StoreGraph::default());
    }

    // Collect every reachable store path first via `--query --requisites`.
    let mut all_paths = BTreeSet::new();
    for seed in &seeds {
        all_paths.insert(seed.clone());
        for req in query_nix_paths("--requisites", seed)? {
            all_paths.insert(req);
        }
    }

    // Query direct references for every node in the subgraph.
    let mut entries: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for path in &all_paths {
        let refs = query_nix_paths("--references", path)?;
        entries.insert(path.clone(), refs);
    }

    Ok(StoreGraph::from_entries(entries))
}

fn query_nix_paths(query_flag: &str, store_path: &str) -> Result<Vec<String>, (i32, String)> {
    let output = Command::new("nix-store")
        .args(["--query", query_flag, store_path])
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| (1, format!("spawn nix-store --query {query_flag}: {e}")))?;

    if !output.status.success() {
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

fn mount_store_entry(store_dir: &Path, store_path: &str) -> Result<(), (i32, String)> {
    let src = Path::new(store_path);
    let meta = fs::symlink_metadata(src)
        .map_err(|e| (1, format!("stat store path `{store_path}`: {e}")))?;
    let name = src
        .file_name()
        .ok_or_else(|| (2, format!("invalid store path `{store_path}`")))?;
    let dst = store_dir.join(name);

    fs::create_dir_all(store_dir).map_err(|e| (1, format!("mkdir store staging dir: {e}")))?;
    if meta.is_dir() {
        fs::create_dir_all(&dst)
            .map_err(|e| (1, format!("mkdir store mountpoint {}: {e}", dst.display())))?;
    } else if !dst.exists() {
        File::create(&dst)
            .map_err(|e| (1, format!("create store mountpoint {}: {e}", dst.display())))?;
    }

    mount_idmapped_bind(src, &dst, None, true, true, false, false)
        .map_err(|e| (1, format!("bind-mount store path `{store_path}`: {e}")))?;
    Ok(())
}

fn unmount_store_entry(store_dir: &Path, store_path: &str) {
    let Some(name) = Path::new(store_path).file_name() else {
        return;
    };
    let dst = store_dir.join(name);
    if let Ok(c_dst) = CString::new(dst.as_os_str().as_bytes()) {
        // SAFETY: Lazy-unmounting a staging bind mount under `store_dir`.
        unsafe {
            let _ = libc::umount2(c_dst.as_ptr(), libc::MNT_DETACH);
        }
    }
    if dst.is_dir() {
        let _ = fs::remove_dir(&dst);
    } else {
        let _ = fs::remove_file(&dst);
    }
}
