//! Root filesystem, XFS project quota, snapshot, restore, fork, and cache helper (`aos-sbx-rootfs`).
//!
//! Stateless and idempotent: every verb takes `--id=ID` (plus `--name=NAME` or
//! `--other=ID`) and reads its JSON job from standard input.

use std::ffi::CString;
use std::fs;
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use aos_sandbox_core::alloc::{UID_SPAN, host_uid};
use aos_sandbox_core::layout::{Item, Runtime, STATE_ROOT, run_dir, sandbox_dir};
use aos_sandbox_core::spec::parse_terrane_base;
use serde_json::{Value, json};

use crate::sys::{
    atomic_write_file, create_detached_overlay_mount, create_detached_overlay_mount_with_fds,
    create_idmap_userns, ensure_dir_beneath_no_symlinks, lchown_path, mount_idmapped_bind,
    mount_idmapped_bind_fd, mount_idmapped_bind_to_fd, mount_idmapped_bind_with_beneath,
    move_mount_fd_to_fd, open_dir_anchor, read_proc_starttime, reflink_copy_tree,
    send_verified_signal, write_file_beneath_no_symlinks,
};
use crate::terrane_bridge::{
    ResolvedTree, SANDBOX_CACHE_LEASE_TTL_SECS, materialize_terrane_tree, release_cache_lease,
    resolve_terrane_tree_verified, try_acquire_cache_lease,
};
use crate::xfs::{set_project_inherit, set_project_quota};

/// Parsed CLI arguments for a privileged sandbox helper invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperArgs {
    /// Subcommand verb (e.g., `"create"`, `"up"`, `"down"`).
    pub verb: String,
    /// Target sandbox identifier (`--id`).
    pub id: u64,
    /// Optional resource name (`--name`, e.g., snapshot or export name).
    pub name: Option<String>,
    /// Optional secondary sandbox identifier (`--other`, e.g., fork target).
    pub other: Option<u64>,
}

/// Runs the `aos-sbx-rootfs` CLI helper.
///
/// # Errors
/// Returns `(exit_code, message)` where exit code `2` indicates a malformed job
/// and `1` indicates a runtime failure.
pub fn run_rootfs_helper(args: &[String]) -> Result<(), (i32, String)> {
    let parsed = parse_helper_args(args)?;
    let job = read_stdin_json()?;

    match parsed.verb.as_str() {
        "create" => cmd_create(parsed.id, &job),
        "destroy" => cmd_destroy(parsed.id, &job),
        "up" => cmd_up(parsed.id, &job),
        "down" => cmd_down(parsed.id),
        "snapshot" => {
            let snap = parsed
                .name
                .ok_or_else(|| (2, "missing --name".to_string()))?;
            cmd_snapshot(parsed.id, &snap, &job)
        }
        "restore" => {
            let snap = parsed
                .name
                .ok_or_else(|| (2, "missing --name".to_string()))?;
            cmd_restore(parsed.id, &snap)
        }
        "snapshot-delete" => {
            let snap = parsed
                .name
                .ok_or_else(|| (2, "missing --name".to_string()))?;
            cmd_snapshot_delete(parsed.id, &snap)
        }
        "fork" => {
            let child = parsed
                .other
                .ok_or_else(|| (2, "missing --other".to_string()))?;
            cmd_fork(parsed.id, child, &job)
        }
        "cache-clear" => cmd_cache_clear(parsed.id),
        "config-sync" => cmd_config_sync(parsed.id, &job),
        unknown => Err((2, format!("unknown verb `{unknown}`"))),
    }
}

fn cmd_create(id: u64, job: &Value) -> Result<(), (i32, String)> {
    let project = job
        .get("project")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| (2, "missing job.project".to_string()))?;
    let quota = job
        .get("quota")
        .and_then(Value::as_u64)
        .ok_or_else(|| (2, "missing job.quota".to_string()))?;

    let sbx_dir = PathBuf::from(sandbox_dir(id));
    fs::create_dir_all(&sbx_dir).map_err(|e| (1, format!("create sandbox dir: {e}")))?;
    fs::set_permissions(&sbx_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| (1, format!("chmod sandbox dir: {e}")))?;

    // Set XFS project ID + inherit BEFORE creating subdirectories so every
    // child directory inherits the project ID automatically.
    set_project_inherit(&sbx_dir, project)
        .map_err(|e| (1, format!("set XFS project ID {project}: {e}")))?;
    set_project_quota(Path::new(STATE_ROOT), project, quota)
        .map_err(|e| (1, format!("set XFS project quota {quota}: {e}")))?;

    for item in [Item::Upper, Item::OverlayWork, Item::Work, Item::GcRoots] {
        fs::create_dir_all(item.path(id)).map_err(|e| (1, format!("create dir: {e}")))?;
    }
    fs::create_dir_all(sbx_dir.join("snapshots"))
        .map_err(|e| (1, format!("create snapshots: {e}")))?;
    fs::create_dir_all(sbx_dir.join("exports")).map_err(|e| (1, format!("create exports: {e}")))?;
    fs::create_dir_all(sbx_dir.join("caches")).map_err(|e| (1, format!("create caches: {e}")))?;

    Ok(())
}

fn cmd_destroy(id: u64, job: &Value) -> Result<(), (i32, String)> {
    let sbx_dir = PathBuf::from(sandbox_dir(id));
    if sbx_dir.exists() {
        // Exports are chmod 0555/0444; make owner-writable before removal.
        make_tree_removable(&sbx_dir);
        fs::remove_dir_all(&sbx_dir).map_err(|e| (1, format!("remove sandbox dir: {e}")))?;
    }

    if let Some(project) = job
        .get("project")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
    {
        let _ = set_project_quota(Path::new(STATE_ROOT), project, 0);
    }

    Ok(())
}

fn cmd_up(id: u64, job: &Value) -> Result<(), (i32, String)> {
    let slot = job
        .get("slot")
        .and_then(Value::as_u64)
        .ok_or_else(|| (2, "missing job.slot".to_string()))?;
    let uid_base = job
        .get("uidBase")
        .and_then(Value::as_u64)
        .ok_or_else(|| (2, "missing job.uidBase".to_string()))?;
    let base = job
        .get("base")
        .and_then(Value::as_str)
        .ok_or_else(|| (2, "missing job.base".to_string()))?;
    let user = job.get("user").and_then(Value::as_u64).unwrap_or(0) as u32;
    let group = job.get("group").and_then(Value::as_u64).unwrap_or(0) as u32;

    let rdir = PathBuf::from(run_dir(id));
    let root_dir = PathBuf::from(Runtime::Root.path(id));
    let store_dir = PathBuf::from(Runtime::Store.path(id));
    let mnt_dir = PathBuf::from(Runtime::Mnt.path(id));
    let config_dir = PathBuf::from(Runtime::Config.path(id));
    let config_modules_dir = config_dir.join("modules");
    let host_profile_dir = PathBuf::from(Runtime::HostProfile.path(id));
    if is_mountpoint(&root_dir) {
        // Only treat `up` as already complete when `/work`, `/mnt`,
        // `/run/host/config`, and `/run/host/profile` staging mounts are all
        // active; otherwise clean up partial crash residue first.
        if is_mountpoint(&root_dir.join("work"))
            && is_mountpoint(&mnt_dir)
            && is_mountpoint(&config_dir)
            && is_mountpoint(&config_modules_dir)
            && is_mountpoint(&host_profile_dir)
        {
            return Ok(());
        }
        unmount_all_under(&rdir);
        teardown_terrane_base_fuse(&rdir);
    }

    let lower_raw = rdir.join("lower-raw");
    let lower_mapped = rdir.join("lower");
    let rw_mapped = rdir.join("rw");

    // Create `/run/aos-sandbox/<id>` strictly `0700` (`root:root`) before any
    // child directory or socket is created inside it so non-root host users can
    // never traverse into per-sandbox runtime sockets (`child.sock`, `build.sock`,
    // `sockets/*`, `exec.sock`).
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&rdir)
        .map_err(|e| (1, format!("mkdir {}: {e}", rdir.display())))?;
    fs::set_permissions(&rdir, fs::Permissions::from_mode(0o700))
        .map_err(|e| (1, format!("chmod {}: {e}", rdir.display())))?;

    for dir in [
        &lower_raw,
        &lower_mapped,
        &rw_mapped,
        &root_dir,
        &store_dir,
        &mnt_dir,
        &config_dir,
        &host_profile_dir,
    ] {
        fs::create_dir_all(dir).map_err(|e| (1, format!("mkdir {}: {e}", dir.display())))?;
    }
    let _ = fs::set_permissions(&store_dir, fs::Permissions::from_mode(0o755));
    let _ = fs::set_permissions(&mnt_dir, fs::Permissions::from_mode(0o755));
    let _ = fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o755));
    let _ = fs::set_permissions(&host_profile_dir, fs::Permissions::from_mode(0o755));

    // Create the slot's userns FD for ID-mapped mounts (`0..65536 -> uid_first`).
    let uid_first = host_uid(uid_base, slot, 0);
    let userns_fd = create_idmap_userns(uid_first, UID_SPAN)
        .map_err(|e| (1, format!("create idmap userns: {e}")))?;

    // 1. Mount read-only base root tree onto `lower_mapped` mapped to the sandbox's
    //    slot UID range. Terrane bases (`terrane:[<domain>:]<ref>`) are verified
    //    against trusted policy issuers and served via `terrane-fuse` (public
    //    domain fast path) or materialized once on XFS; Nix store bases are
    //    ID-mapped directly (or staged once on XFS when host `/nix/store` lacks
    //    `MOUNT_ATTR_IDMAP`).
    if base.starts_with("terrane:") {
        mount_terrane_base(
            &rdir,
            &lower_raw,
            &lower_mapped,
            base,
            job,
            uid_first,
            userns_fd.as_fd(),
        )?;
    } else {
        let base_path = Path::new(base);
        if !base_path.is_dir() {
            return Err((
                1,
                format!("base root directory `{base}` not found or not a directory"),
            ));
        }
        run_mount_cmd(&["--bind", base, &lower_raw.to_string_lossy()])?;
        run_mount_cmd(&["-o", "remount,ro,bind", &lower_raw.to_string_lossy()])?;

        if let Err(err) = mount_idmapped_bind(
            &lower_raw,
            &lower_mapped,
            Some(userns_fd.as_fd()),
            true,
            false,
            false,
            false,
        ) {
            if matches!(
                err.raw_os_error(),
                Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS)
            ) {
                unmount_all_under(&lower_raw);
                let staged = ensure_xfs_base_dir(base_path)
                    .map_err(|e| (1, format!("stage XFS base root `{base}`: {e}")))?;
                run_mount_cmd(&[
                    "--bind",
                    &staged.to_string_lossy(),
                    &lower_raw.to_string_lossy(),
                ])?;
                run_mount_cmd(&["-o", "remount,ro,bind", &lower_raw.to_string_lossy()])?;
                mount_idmapped_bind(
                    &lower_raw,
                    &lower_mapped,
                    Some(userns_fd.as_fd()),
                    true,
                    false,
                    false,
                    false,
                )
                .map_err(|e| (1, format!("idmap staged lower: {e}")))?;
            } else {
                return Err((1, format!("idmap lower: {err}")));
            }
        }
    }

    // 2. ID-map sandbox persistent dir onto `rw_mapped` so upper/work/caches share one mount.
    let sbx_dir = PathBuf::from(sandbox_dir(id));
    fs::create_dir_all(Item::Upper.path(id)).map_err(|e| (1, format!("mkdir upper: {e}")))?;
    fs::create_dir_all(Item::OverlayWork.path(id))
        .map_err(|e| (1, format!("mkdir overlay-work: {e}")))?;
    fs::create_dir_all(Item::Work.path(id)).map_err(|e| (1, format!("mkdir work: {e}")))?;
    let _ = lchown_path(Path::new(&Item::Work.path(id)), user, group);

    mount_idmapped_bind(
        &sbx_dir,
        &rw_mapped,
        Some(userns_fd.as_fd()),
        false,
        false,
        false,
        false,
    )
    .map_err(|e| (1, format!("idmap rw layer: {e}")))?;

    // 3. Mount overlayfs root at `runDir/root` with `fsuid/fsgid = uid_first`
    //    so overlayfs's `creator_cred` and workdir creation map cleanly through
    //    the slot's ID-mapped upper/work layer (`uid_first -> on-disk 0`).
    let overlay_opts = format!(
        "lowerdir={},upperdir={},workdir={},index=off,metacopy=off,redirect_dir=off",
        lower_mapped.display(),
        rw_mapped.join("upper").display(),
        rw_mapped.join("overlay-work").display(),
    );
    {
        let root_mount_fd = open_dir_anchor(&root_dir).map_err(|e| {
            (
                1,
                format!("open root mountpoint {}: {e}", root_dir.display()),
            )
        })?;
        mount_overlay_idmapped_fd(
            uid_first,
            &overlay_opts,
            root_mount_fd.as_fd(),
            0,
            &root_dir,
        )?;
    }

    // Re-open `root_dir` AFTER mounting overlayfs so every subsequent path
    // walk and mount target is anchored inside the mounted overlay root via
    // `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`.
    let root_anchor = open_dir_anchor(&root_dir).map_err(|e| {
        (
            1,
            format!("open mounted root anchor {}: {e}", root_dir.display()),
        )
    })?;

    // Ensure standard mountpoints exist inside the container root (owned by container 0:0).
    let work_target_fd =
        with_idmap_fsuid(uid_first, || prepare_root_mountpoints(root_anchor.as_fd()))
            .map_err(|e| (1, e.to_string()))?;

    // 4. Mount workspace at `/work` through the same ID-mapping directly onto
    //    the verified `work` directory descriptor (`MOVE_MOUNT_T_EMPTY_PATH`).
    mount_idmapped_bind_to_fd(
        Path::new(&Item::Work.path(id)),
        work_target_fd.as_fd(),
        Some(userns_fd.as_fd()),
        false,
        true,
        false,
        false,
    )
    .map_err(|e| (1, format!("mount workspace: {e}")))?;

    // 5. Mount private build caches onto verified directory FDs beneath `root_anchor`.
    if let Some(caches) = job.get("caches").and_then(Value::as_array) {
        for (index, cache) in caches.iter().enumerate() {
            let rel_path = cache
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| (2, format!("cache {index} missing path")))?;
            let rel = rel_path.trim_start_matches('/');
            if rel.is_empty() {
                return Err((2, format!("cache {index} has empty target path")));
            }
            let cache_base = PathBuf::from(Item::Cache(index).path(id));
            let cache_data = cache_base.join("data");
            let cache_work = cache_base.join("overlay-work");
            fs::create_dir_all(&cache_data).map_err(|e| (1, format!("mkdir cache data: {e}")))?;
            fs::create_dir_all(&cache_work).map_err(|e| (1, format!("mkdir cache work: {e}")))?;
            let _ = lchown_path(&cache_data, user, group);

            let target_fd = with_idmap_fsuid(uid_first, || {
                ensure_dir_beneath_no_symlinks(root_anchor.as_fd(), rel, 0o755)
            })
            .map_err(|e| (1, format!("mkdir cache target `{rel}`: {e}")))?;

            if let Some(seed_fd_num) = cache
                .get("seedFd")
                .and_then(Value::as_u64)
                .and_then(|v| RawFd::try_from(v).ok())
            {
                let seed_mapped = rdir.join(format!("cache-seed-{index}"));
                fs::create_dir_all(&seed_mapped)
                    .map_err(|e| (1, format!("mkdir cache seed mount: {e}")))?;
                // SAFETY: `aos-sandboxd` opened the seed directory as the sandbox owner
                // using `openat2(RESOLVE_BENEATH)` and inherited it onto `seed_fd_num`.
                let seed_fd = unsafe { BorrowedFd::borrow_raw(seed_fd_num) };
                mount_idmapped_bind_fd(
                    seed_fd,
                    &seed_mapped,
                    Some(userns_fd.as_fd()),
                    true,
                    true,
                    false,
                    false,
                )
                .map_err(|e| (1, format!("idmap cache seed fd: {e}")))?;

                let opts = format!(
                    "lowerdir={},upperdir={},workdir={},index=off,metacopy=off,redirect_dir=off",
                    seed_mapped.display(),
                    rw_mapped.join(format!("caches/{index}/data")).display(),
                    rw_mapped
                        .join(format!("caches/{index}/overlay-work"))
                        .display(),
                );
                mount_overlay_idmapped_fd(
                    uid_first,
                    &opts,
                    target_fd.as_fd(),
                    libc::MS_NODEV | libc::MS_NOSUID,
                    Path::new(rel),
                )?;
            } else if let Some(seed_path) = cache.get("seed").and_then(Value::as_str) {
                let seed_mapped = rdir.join(format!("cache-seed-{index}"));
                fs::create_dir_all(&seed_mapped)
                    .map_err(|e| (1, format!("mkdir cache seed mount: {e}")))?;
                mount_idmapped_bind(
                    Path::new(seed_path),
                    &seed_mapped,
                    Some(userns_fd.as_fd()),
                    true,
                    true,
                    false,
                    false,
                )
                .map_err(|e| (1, format!("idmap cache seed: {e}")))?;

                let opts = format!(
                    "lowerdir={},upperdir={},workdir={},index=off,metacopy=off,redirect_dir=off",
                    seed_mapped.display(),
                    rw_mapped.join(format!("caches/{index}/data")).display(),
                    rw_mapped
                        .join(format!("caches/{index}/overlay-work"))
                        .display(),
                );
                mount_overlay_idmapped_fd(
                    uid_first,
                    &opts,
                    target_fd.as_fd(),
                    libc::MS_NODEV | libc::MS_NOSUID,
                    Path::new(rel),
                )?;
            } else {
                mount_idmapped_bind_to_fd(
                    &cache_data,
                    target_fd.as_fd(),
                    Some(userns_fd.as_fd()),
                    false,
                    true,
                    false,
                    false,
                )
                .map_err(|e| (1, format!("mount cache {index}: {e}")))?;
            }
        }
    }

    // 6. Make the `mnt` staging directory a shared mount in its own dedicated
    //    peer group (`--make-private` detaches from `/run`'s shared group before
    //    `--make-shared` creates a fresh group for this sandbox alone).
    let m = mnt_dir.to_string_lossy();
    run_mount_cmd(&["--bind", &m, &m])?;
    run_mount_cmd(&["--make-private", &m])?;
    run_mount_cmd(&["--make-shared", &m])?;

    // 7. Make the `config` staging directory a shared mount in its own peer
    //    group and mount `Item::Config` read-only onto its `modules/` child.
    //    Linux only propagates mount events on child mountpoints into a slave
    //    bind-mount (`--bind-ro=<Runtime::Config>:/run/host/config`), so live
    //    `config-sync` swaps `config/modules` atomically with zero restart.
    let cfg = config_dir.to_string_lossy();
    run_mount_cmd(&["--bind", &cfg, &cfg])?;
    run_mount_cmd(&["--make-private", &cfg])?;
    run_mount_cmd(&["--make-shared", &cfg])?;

    let persistent_config = PathBuf::from(Item::Config.path(id));
    fs::create_dir_all(&persistent_config)
        .map_err(|e| (1, format!("mkdir persistent config: {e}")))?;
    let _ = fs::set_permissions(&persistent_config, fs::Permissions::from_mode(0o755));

    fs::create_dir_all(&config_modules_dir)
        .map_err(|e| (1, format!("mkdir config/modules: {e}")))?;
    let _ = fs::set_permissions(&config_modules_dir, fs::Permissions::from_mode(0o755));

    mount_idmapped_bind(
        &persistent_config,
        &config_modules_dir,
        Some(userns_fd.as_fd()),
        true,
        true,
        true,
        false,
    )
    .map_err(|e| (1, format!("mount host config modules: {e}")))?;

    // 8. Make the `host-profile` staging directory a shared mount in its own
    //    peer group so live `aos-sbx-store sync` symlink updates under `bin/`
    //    and `sbin/` propagate into `/run/host/profile` without mutating the
    //    overlay upper layer.
    let hp = host_profile_dir.to_string_lossy();
    run_mount_cmd(&["--bind", &hp, &hp])?;
    run_mount_cmd(&["--make-private", &hp])?;
    run_mount_cmd(&["--make-shared", &hp])?;
    for sub in ["bin", "sbin"] {
        let dir = host_profile_dir.join(sub);
        fs::create_dir_all(&dir).map_err(|e| (1, format!("mkdir host-profile/{sub}: {e}")))?;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o755));
    }

    Ok(())
}

fn cmd_config_sync(id: u64, job: &Value) -> Result<(), (i32, String)> {
    let persistent_config = PathBuf::from(Item::Config.path(id));
    fs::create_dir_all(&persistent_config)
        .map_err(|e| (1, format!("mkdir persistent config: {e}")))?;
    let _ = fs::set_permissions(&persistent_config, fs::Permissions::from_mode(0o755));

    let config_dir = PathBuf::from(Runtime::Config.path(id));
    if !config_dir.is_dir() {
        return Err((
            1,
            format!("config staging dir {} not mounted", config_dir.display()),
        ));
    }

    let modules_dir = config_dir.join("modules");
    let already_mounted = is_mountpoint(&modules_dir);
    if !already_mounted {
        fs::create_dir_all(&modules_dir).map_err(|e| (1, format!("mkdir config/modules: {e}")))?;
        let _ = fs::set_permissions(&modules_dir, fs::Permissions::from_mode(0o755));
    }

    let userns_fd = match (
        job.get("slot").and_then(Value::as_u64),
        job.get("uidBase").and_then(Value::as_u64),
    ) {
        (Some(slot), Some(uid_base)) => {
            let uid_first = host_uid(uid_base, slot, 0);
            Some(
                create_idmap_userns(uid_first, UID_SPAN)
                    .map_err(|e| (1, format!("create idmap userns: {e}")))?,
            )
        }
        _ => None,
    };

    mount_idmapped_bind_with_beneath(
        &persistent_config,
        &modules_dir,
        userns_fd.as_ref().map(AsFd::as_fd),
        true,
        true,
        true,
        false,
        already_mounted,
    )
    .map_err(|e| (1, format!("sync host config mount: {e}")))?;

    if already_mounted {
        let c_mp = CString::new(modules_dir.to_string_lossy().as_bytes())
            .map_err(|_| (1, "NUL in config/modules path".to_string()))?;
        // SAFETY: Detaching the previous top mount after `MOVE_MOUNT_BENEATH`
        // placed the replacement mount directly underneath it.
        let rc = unsafe { libc::umount2(c_mp.as_ptr(), libc::MNT_DETACH | libc::UMOUNT_NOFOLLOW) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            return Err((1, format!("detach old host config mount: {err}")));
        }
    }

    Ok(())
}

fn cmd_down(id: u64) -> Result<(), (i32, String)> {
    let rdir = PathBuf::from(run_dir(id));
    if !rdir.exists() {
        return Ok(());
    }

    unmount_all_under(&rdir);
    teardown_terrane_base_fuse(&rdir);
    let _ = fs::remove_dir_all(&rdir);
    Ok(())
}

fn cmd_snapshot(id: u64, name: &str, job: &Value) -> Result<(), (i32, String)> {
    let snaps_dir = PathBuf::from(sandbox_dir(id)).join("snapshots");
    fs::create_dir_all(&snaps_dir).map_err(|e| (1, format!("mkdir snapshots: {e}")))?;
    cleanup_dot_tmp(&snaps_dir);

    let final_dir = snaps_dir.join(name);
    if final_dir.exists() {
        return Err((1, format!("snapshot `{name}` already exists")));
    }

    let tmp_dir = snaps_dir.join(format!(".{name}.tmp"));
    fs::create_dir_all(&tmp_dir).map_err(|e| (1, format!("mkdir tmp snapshot: {e}")))?;

    reflink_copy_tree(Path::new(&Item::Upper.path(id)), &tmp_dir.join("upper"))
        .map_err(|e| (1, format!("reflink upper: {e}")))?;
    reflink_copy_tree(Path::new(&Item::Work.path(id)), &tmp_dir.join("work"))
        .map_err(|e| (1, format!("reflink work: {e}")))?;

    let roots: Vec<String> = job
        .get("roots")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    let roots_bytes =
        serde_json::to_vec_pretty(&roots).map_err(|e| (1, format!("encode roots.json: {e}")))?;
    atomic_write_file(&tmp_dir.join("roots.json"), &roots_bytes, 0o600)
        .map_err(|e| (1, format!("write roots.json: {e}")))?;

    let gcroots_dir = tmp_dir.join("gcroots");
    fs::create_dir_all(&gcroots_dir).map_err(|e| (1, format!("mkdir snapshot gcroots: {e}")))?;
    for (idx, root) in roots.iter().enumerate() {
        let link_path = gcroots_dir.join(format!("root-{idx}"));
        match Command::new("nix-store")
            .args([
                "--add-root",
                &link_path.to_string_lossy(),
                "--indirect",
                "-r",
                root,
            ])
            .status()
        {
            Ok(status) if status.success() => {}
            Ok(status) => {
                return Err((
                    1,
                    format!("nix-store --add-root failed for `{root}` with status {status}"),
                ));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                std::os::unix::fs::symlink(root, &link_path)
                    .map_err(|e| (1, format!("symlink snapshot gcroot: {e}")))?;
            }
            Err(err) => {
                return Err((1, format!("run nix-store --add-root: {err}")));
            }
        }
    }

    fs::rename(&tmp_dir, &final_dir).map_err(|e| (1, format!("commit snapshot: {e}")))?;
    Ok(())
}

fn cmd_restore(id: u64, name: &str) -> Result<(), (i32, String)> {
    let snap_dir = PathBuf::from(Item::Snapshot(name).path(id));
    if !snap_dir.is_dir() {
        return Err((1, format!("snapshot `{name}` not found")));
    }

    let sbx_dir = PathBuf::from(sandbox_dir(id));
    let upper_tmp = sbx_dir.join(".upper.restore.tmp");
    let work_tmp = sbx_dir.join(".work.restore.tmp");
    let _ = fs::remove_dir_all(&upper_tmp);
    let _ = fs::remove_dir_all(&work_tmp);

    reflink_copy_tree(&snap_dir.join("upper"), &upper_tmp)
        .map_err(|e| (1, format!("restore upper: {e}")))?;
    reflink_copy_tree(&snap_dir.join("work"), &work_tmp)
        .map_err(|e| (1, format!("restore work: {e}")))?;

    let upper_old = sbx_dir.join(".upper.old");
    let work_old = sbx_dir.join(".work.old");
    let _ = fs::remove_dir_all(&upper_old);
    let _ = fs::remove_dir_all(&work_old);

    let upper_path = PathBuf::from(Item::Upper.path(id));
    let work_path = PathBuf::from(Item::Work.path(id));
    if upper_path.exists() {
        fs::rename(&upper_path, &upper_old).map_err(|e| (1, format!("rotate upper: {e}")))?;
    }
    fs::rename(&upper_tmp, &upper_path).map_err(|e| (1, format!("swap upper: {e}")))?;
    let _ = fs::remove_dir_all(&upper_old);

    if work_path.exists() {
        fs::rename(&work_path, &work_old).map_err(|e| (1, format!("rotate work: {e}")))?;
    }
    fs::rename(&work_tmp, &work_path).map_err(|e| (1, format!("swap work: {e}")))?;
    let _ = fs::remove_dir_all(&work_old);

    // Clear overlay-work and private cache data on restore.
    let ow = PathBuf::from(Item::OverlayWork.path(id));
    let _ = fs::remove_dir_all(&ow);
    let _ = fs::create_dir_all(&ow);
    cmd_cache_clear(id)?;
    Ok(())
}

fn cmd_snapshot_delete(id: u64, name: &str) -> Result<(), (i32, String)> {
    let snap_dir = PathBuf::from(Item::Snapshot(name).path(id));
    if snap_dir.exists() {
        fs::remove_dir_all(&snap_dir).map_err(|e| (1, format!("delete snapshot: {e}")))?;
    }
    Ok(())
}

fn cmd_fork(parent: u64, child: u64, job: &Value) -> Result<(), (i32, String)> {
    cmd_create(child, job)?;
    let (src_upper, src_work) = if let Some(snap) = job.get("fromSnapshot").and_then(Value::as_str)
    {
        let snap_dir = PathBuf::from(Item::Snapshot(snap).path(parent));
        if !snap_dir.is_dir() {
            return Err((
                1,
                format!("snapshot `{snap}` not found on sandbox {parent}"),
            ));
        }
        (snap_dir.join("upper"), snap_dir.join("work"))
    } else {
        (
            PathBuf::from(Item::Upper.path(parent)),
            PathBuf::from(Item::Work.path(parent)),
        )
    };
    reflink_copy_tree(&src_upper, Path::new(&Item::Upper.path(child)))
        .map_err(|e| (1, format!("fork upper: {e}")))?;
    reflink_copy_tree(&src_work, Path::new(&Item::Work.path(child)))
        .map_err(|e| (1, format!("fork work: {e}")))?;
    Ok(())
}

fn cmd_cache_clear(id: u64) -> Result<(), (i32, String)> {
    let caches_dir = PathBuf::from(sandbox_dir(id)).join("caches");
    if !caches_dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(&caches_dir).map_err(|e| (1, format!("read caches: {e}")))? {
        let entry = entry.map_err(|e| (1, format!("cache entry: {e}")))?;
        let data = entry.path().join("data");
        if data.exists() {
            let _ = fs::remove_dir_all(&data);
            let _ = fs::create_dir_all(&data);
        }
        let ow = entry.path().join("overlay-work");
        if ow.exists() {
            let _ = fs::remove_dir_all(&ow);
            let _ = fs::create_dir_all(&ow);
        }
    }
    Ok(())
}

fn unmount_all_under(root: &Path) {
    let prefix = root.to_string_lossy().into_owned();
    let Ok(mountinfo) = fs::read_to_string("/proc/self/mountinfo") else {
        return;
    };
    let mut targets: Vec<String> = mountinfo
        .lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.split(' ').collect();
            let mp = *parts.get(4)?;
            if mp == prefix || mp.starts_with(&format!("{prefix}/")) {
                Some(mp.to_string())
            } else {
                None
            }
        })
        .collect();
    // Unmount deepest paths first.
    targets.sort_by_key(|t| std::cmp::Reverse(t.len()));
    for mp in targets {
        if let Ok(c_mp) = CString::new(mp.as_bytes()) {
            // SAFETY: Unmounting target under sandbox runtime directory with
            // `UMOUNT_NOFOLLOW` so a guest-planted symlink cannot redirect `umount2`.
            let rc =
                unsafe { libc::umount2(c_mp.as_ptr(), libc::MNT_DETACH | libc::UMOUNT_NOFOLLOW) };
            if rc != 0 {
                let _ = Command::new("umount").args(["-l", &mp]).status();
            }
        }
    }
}

pub(crate) fn is_mountpoint(path: &Path) -> bool {
    let target = path.to_string_lossy();
    let Ok(mountinfo) = fs::read_to_string("/proc/self/mountinfo") else {
        return false;
    };
    mountinfo.lines().any(|line| {
        line.split(' ')
            .nth(4)
            .is_some_and(|mp| mp == target.as_ref())
    })
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapUserHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
const CAP_DAC_OVERRIDE_MASK: u32 = 1u32 << 1;
const CAP_DAC_READ_SEARCH_MASK: u32 = 1u32 << 2;

fn idmap_effective_caps(orig_caps: [CapUserData; 2]) -> [CapUserData; 2] {
    let mut caps = orig_caps;
    for entry in &mut caps {
        entry.effective = entry.permitted;
    }
    // Never re-raise `CAP_DAC_OVERRIDE` or `CAP_DAC_READ_SEARCH` while
    // operating on guest-writable trees: container-owned directories are
    // already owned by `uid_first` on the ID-mapped overlayfs, and dropping
    // both DAC bypass capabilities prevents bypassing DAC permissions on any
    // host inode.
    caps[0].effective &= !(CAP_DAC_OVERRIDE_MASK | CAP_DAC_READ_SEARCH_MASK);
    caps
}

/// Capability mask used exclusively when creating an ID-mapped overlayfs mount.
///
/// Linux `overlayfs` captures `creator_cred` during `ovl_fill_super`, creates
/// `workdir/work` with mode `0000` (`S_IFDIR | 0`), and immediately invokes
/// `ovl_check_rename_whiteout` (`ovl_create_temp` -> `vfs_create` ->
/// `may_create_dentry` -> `inode_permission(MAY_WRITE | MAY_EXEC)`) as well as
/// subsequent runtime copy-ups under `creator_cred`. `generic_permission` rejects
/// `MAY_WRITE` on a mode-`0000` directory with `-EACCES` unless `CAP_DAC_OVERRIDE`
/// is present in `creator_cred`. Layer directories are pre-opened with `O_NOFOLLOW`
/// and passed via `FSCONFIG_SET_FD` so overlay mount creation never traverses
/// guest-controlled symlinks, while `with_idmap_fsuid` continues to drop both
/// `CAP_DAC_OVERRIDE` and `CAP_DAC_READ_SEARCH` for all host-side operations on
/// guest-writable trees.
fn idmap_overlay_effective_caps(orig_caps: [CapUserData; 2]) -> [CapUserData; 2] {
    let mut caps = orig_caps;
    for entry in &mut caps {
        entry.effective = entry.permitted;
    }
    caps
}

/// Ensures the standard container mountpoints and `etc/resolv.conf` exist
/// strictly beneath `root_anchor` without following any symlink, returning a
/// pinned directory descriptor for `work`.
pub(crate) fn prepare_root_mountpoints(root_anchor: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    let work_fd = ensure_dir_beneath_no_symlinks(root_anchor, "work", 0o755)
        .map_err(|e| io::Error::other(format!("mkdir root/work: {e}")))?;

    for sub in [
        "build",
        "mnt",
        "nix/store",
        "nix/var/nix/daemon-socket",
        "run/host/config",
        "run/host/profile",
        "run/host/registry",
        "run/host/sockets",
        "etc",
    ] {
        let _ = ensure_dir_beneath_no_symlinks(root_anchor, sub, 0o755)
            .map_err(|e| io::Error::other(format!("mkdir root/{sub}: {e}")))?;
    }

    write_file_beneath_no_symlinks(root_anchor, "etc/resolv.conf", b"", 0o644, false)
        .map_err(|e| io::Error::other(format!("prepare root/etc/resolv.conf: {e}")))?;

    Ok(work_fd)
}

/// Runs `f` with `fsuid/fsgid = uid_first` while preserving permitted
/// capabilities except `CAP_DAC_OVERRIDE` and `CAP_DAC_READ_SEARCH`.
///
/// Transitioning `fsuid` from 0 clears filesystem capabilities from the effective
/// set, so we re-enable `permitted -> effective` (filtered through `cap_mask`)
/// via `capset(2)` before invoking `f`, then restore `0:0` and the original
/// effective capabilities before returning.
pub(crate) fn with_idmap_fsuid<T>(
    uid_first: u64,
    f: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    with_idmap_fsuid_caps(uid_first, idmap_effective_caps, f)
}

fn with_idmap_fsuid_for_overlay<T>(
    uid_first: u64,
    f: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    with_idmap_fsuid_caps(uid_first, idmap_overlay_effective_caps, f)
}

fn with_idmap_fsuid_caps<T>(
    uid_first: u64,
    cap_mask: fn([CapUserData; 2]) -> [CapUserData; 2],
    f: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    let uid = u32::try_from(uid_first)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "uid_first out of u32 range"))?;
    let mut hdr = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut orig_caps = [CapUserData::default(); 2];
    // SAFETY: Standard Linux `capget(2)` with version 3 and 2-element data array.
    if unsafe { libc::syscall(libc::SYS_capget, &raw mut hdr, orig_caps.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let scoped_caps = cap_mask(orig_caps);

    // SAFETY: Setting process fsuid/fsgid and re-raising the scoped effective capabilities.
    unsafe {
        libc::setfsgid(uid);
        libc::setfsuid(uid);
        let _ = libc::syscall(libc::SYS_capset, &raw mut hdr, scoped_caps.as_ptr());
    }

    let res = f();

    // SAFETY: Restoring root fsuid/fsgid and original capability masks.
    unsafe {
        libc::setfsuid(0);
        libc::setfsgid(0);
        let _ = libc::syscall(libc::SYS_capset, &raw mut hdr, orig_caps.as_ptr());
    }
    res
}

fn overlay_mount_flags_to_attrs(flags: libc::c_ulong) -> u64 {
    let mut attrs = 0u64;
    if (flags & libc::MS_RDONLY) != 0 {
        attrs |= 0x0000_0001; // MOUNT_ATTR_RDONLY
    }
    if (flags & libc::MS_NOSUID) != 0 {
        attrs |= 0x0000_0002; // MOUNT_ATTR_NOSUID
    }
    if (flags & libc::MS_NODEV) != 0 {
        attrs |= 0x0000_0004; // MOUNT_ATTR_NODEV
    }
    if (flags & libc::MS_NOEXEC) != 0 {
        attrs |= 0x0000_0008; // MOUNT_ATTR_NOEXEC
    }
    attrs
}

pub(crate) fn mount_overlay_idmapped_fd(
    uid_first: u64,
    opts: &str,
    target_fd: BorrowedFd<'_>,
    flags: libc::c_ulong,
    label: &Path,
) -> Result<(), (i32, String)> {
    let attrs = overlay_mount_flags_to_attrs(flags);

    // Pre-open `lowerdir`, `upperdir`, and `workdir` as root with `O_NOFOLLOW`
    // before passing them via `FSCONFIG_SET_FD` so overlayfs creation never
    // follows symlinks in `0700 root:root` runtime directories.
    let mut lower_fds = Vec::new();
    let mut upper_fd = None;
    let mut work_fd = None;
    let mut extra_opts = Vec::new();
    for opt in opts.split(',').filter(|s| !s.is_empty()) {
        if let Some(val) = opt.strip_prefix("lowerdir=") {
            for layer in val.split(':').filter(|s| !s.is_empty()) {
                let fd = open_dir_anchor(Path::new(layer))
                    .map_err(|e| (1, format!("open overlay lowerdir `{layer}`: {e}")))?;
                lower_fds.push(fd);
            }
        } else if let Some(val) = opt.strip_prefix("upperdir=") {
            upper_fd = Some(
                open_dir_anchor(Path::new(val))
                    .map_err(|e| (1, format!("open overlay upperdir `{val}`: {e}")))?,
            );
        } else if let Some(val) = opt.strip_prefix("workdir=") {
            work_fd = Some(
                open_dir_anchor(Path::new(val))
                    .map_err(|e| (1, format!("open overlay workdir `{val}`: {e}")))?,
            );
        } else {
            extra_opts.push(opt);
        }
    }
    let lower_borrowed: Vec<BorrowedFd<'_>> = lower_fds.iter().map(AsFd::as_fd).collect();
    let extra_str = extra_opts.join(",");

    let detached = with_idmap_fsuid_for_overlay(uid_first, || {
        match create_detached_overlay_mount_with_fds(
            &lower_borrowed,
            upper_fd.as_ref().map(AsFd::as_fd),
            work_fd.as_ref().map(AsFd::as_fd),
            &extra_str,
            attrs,
        ) {
            Ok(fd) => Ok(fd),
            Err(err) if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP)) => {
                create_detached_overlay_mount(opts, attrs)
            }
            Err(err) => Err(err),
        }
    });

    match detached {
        Ok(mnt_fd) => move_mount_fd_to_fd(mnt_fd.as_fd(), target_fd, false)
            .map_err(|e| (1, format!("move overlay onto {}: {e}", label.display()))),
        Err(err) if err.raw_os_error() == Some(libc::ENOSYS) => {
            let proc_target = format!("/proc/self/fd/{}", target_fd.as_raw_fd());
            with_idmap_fsuid_for_overlay(uid_first, || {
                let c_src =
                    CString::new("overlay").map_err(|_| io::Error::other("bad overlay src"))?;
                let c_fstype =
                    CString::new("overlay").map_err(|_| io::Error::other("bad overlay fstype"))?;
                let c_tgt = CString::new(proc_target.as_bytes())
                    .map_err(|_| io::Error::other("bad overlay target"))?;
                let c_opts =
                    CString::new(opts).map_err(|_| io::Error::other("bad overlay opts"))?;
                // SAFETY: Valid NUL-terminated C strings passed to `mount(2)` targeting pinned `/proc/self/fd/<fd>`.
                let rc = unsafe {
                    libc::mount(
                        c_src.as_ptr(),
                        c_tgt.as_ptr(),
                        c_fstype.as_ptr(),
                        flags,
                        c_opts.as_ptr().cast(),
                    )
                };
                if rc != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            })
            .map_err(|e| (1, format!("mount overlay on {}: {e}", label.display())))
        }
        Err(err) => Err((1, format!("mount overlay on {}: {err}", label.display()))),
    }
}

fn run_mount_cmd(args: &[&str]) -> Result<(), (i32, String)> {
    let output = Command::new("mount")
        .args(args)
        .output()
        .map_err(|e| (1, format!("exec mount: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err((1, format!("mount {} failed: {stderr}", args.join(" "))));
    }
    Ok(())
}

fn ensure_xfs_base_dir(base_path: &Path) -> io::Result<PathBuf> {
    let store_name = base_path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "base path has no file name"))?;
    let bases_dir = Path::new(STATE_ROOT).join(".bases");
    let target = bases_dir.join(store_name);
    if target.is_dir() {
        let _ = fs::set_permissions(&bases_dir, fs::Permissions::from_mode(0o700));
        return Ok(target);
    }

    fs::create_dir_all(&bases_dir)?;
    fs::set_permissions(&bases_dir, fs::Permissions::from_mode(0o700))?;
    let tmp = bases_dir.join(format!(
        ".{}.tmp.{}",
        store_name.to_string_lossy(),
        std::process::id()
    ));
    if tmp.exists() {
        make_tree_removable(&tmp);
        let _ = fs::remove_dir_all(&tmp);
    }

    if let Err(err) = copy_base_tree(base_path, &tmp) {
        make_tree_removable(&tmp);
        let _ = fs::remove_dir_all(&tmp);
        return Err(err);
    }

    match fs::rename(&tmp, &target) {
        Ok(()) => Ok(target),
        Err(_) if target.is_dir() => {
            make_tree_removable(&tmp);
            let _ = fs::remove_dir_all(&tmp);
            Ok(target)
        }
        Err(err) => {
            make_tree_removable(&tmp);
            let _ = fs::remove_dir_all(&tmp);
            Err(err)
        }
    }
}

fn mount_terrane_base(
    rdir: &Path,
    lower_raw: &Path,
    lower_mapped: &Path,
    base: &str,
    job: &Value,
    uid_first: u64,
    userns_fd: BorrowedFd<'_>,
) -> Result<(), (i32, String)> {
    let (domain, reference) =
        parse_terrane_base(base).ok_or_else(|| (2, format!("invalid Terrane base `{base}`")))?;

    let terrane_obj = job
        .get("terrane")
        .and_then(Value::as_object)
        .ok_or_else(|| (2, "missing job.terrane for Terrane base".to_string()))?;
    let store = terrane_obj
        .get("store")
        .and_then(Value::as_str)
        .unwrap_or("");
    if store.is_empty() {
        return Err((1, "Terrane bases require policy.terrane.store".to_string()));
    }
    let ipc_dir = terrane_obj
        .get("ipcDir")
        .and_then(Value::as_str)
        .unwrap_or("/run/terrane");
    let issuers: Vec<String> = terrane_obj
        .get("issuers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    if issuers.is_empty() {
        return Err((
            1,
            "Terrane bases require at least one trusted issuer in policy.terrane.issuers"
                .to_string(),
        ));
    }
    let domains: Vec<String> = terrane_obj
        .get("domains")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    if !domains.is_empty() && !domains.iter().any(|d| d == &domain) {
        return Err((
            1,
            format!("Terrane base domain `{domain}` not allowed by host policy"),
        ));
    }

    // Strictly `allow_local_daemon_signer = false`: base root trees MUST be
    // signed by a trusted policy issuer (`policy.terrane.issuers`), never
    // implicitly by the local sandbox daemon key.
    let resolved = resolve_terrane_tree_verified(store, &domain, &reference, "", &issuers, false)
        .map_err(|e| (1, format!("verify Terrane base `{base}`: {e}")))?;

    // Public-domain fast path: resolve the domain-scoped cache IPC directory
    // (`domains/<domain>/cache.sock`) and mount `terrane-fuse` directly on
    // `lower_mapped` with `--uid <uid_first> --gid <uid_first>` so FUSE tree
    // inodes stack directly under overlayfs without `MOUNT_ATTR_IDMAP`.
    if domain == "public"
        && let Ok(slot_uid) = u32::try_from(uid_first)
        && let Ok(dom_ipc) = crate::scoped_store::domain_cache_ipc_dir(Path::new(ipc_dir), &domain)
        && try_start_terrane_base_fuse(rdir, lower_mapped, &resolved, &dom_ipc, slot_uid)
    {
        return Ok(());
    }

    // Fallback (private domains or when `terrane-fuse` / `cache.sock` is
    // unavailable): materialize the verified tree once on XFS and ID-map
    // bind-mount it exactly like a store base root tree.
    let digest_hex = resolved
        .commit_hex
        .strip_prefix("blake3:")
        .unwrap_or(&resolved.commit_hex);
    let staged = ensure_xfs_terrane_base_dir(&domain, &resolved, digest_hex)
        .map_err(|e| (1, format!("stage XFS Terrane base `{base}`: {e}")))?;
    run_mount_cmd(&[
        "--bind",
        &staged.to_string_lossy(),
        &lower_raw.to_string_lossy(),
    ])?;
    run_mount_cmd(&["-o", "remount,ro,bind", &lower_raw.to_string_lossy()])?;
    mount_idmapped_bind(
        lower_raw,
        lower_mapped,
        Some(userns_fd),
        true,
        false,
        false,
        false,
    )
    .map_err(|e| (1, format!("idmap Terrane lower: {e}")))?;
    Ok(())
}

fn try_start_terrane_base_fuse(
    rdir: &Path,
    lower_mapped: &Path,
    resolved: &ResolvedTree,
    ipc_dir: &Path,
    slot_uid: u32,
) -> bool {
    if !Path::new("/dev/fuse").exists() || ipc_dir.as_os_str().is_empty() {
        return false;
    }
    let cache_sock = ipc_dir.join("cache.sock");
    if !cache_sock.exists() {
        return false;
    }

    let index_path = rdir.join("base.trnindex");
    if fs::write(&index_path, &resolved.structural_index).is_err() {
        return false;
    }
    let _ = fs::set_permissions(&index_path, fs::Permissions::from_mode(0o644));

    let lease_id = try_acquire_cache_lease(
        ipc_dir,
        &resolved.sealed_file_ids,
        SANDBOX_CACHE_LEASE_TTL_SECS,
    )
    .ok()
    .flatten();

    let uid_str = slot_uid.to_string();
    let mut cmd = Command::new("terrane-fuse");
    cmd.arg("--index")
        .arg(&index_path)
        .arg("--cache-socket")
        .arg(&cache_sock)
        .arg("--mountpoint")
        .arg(lower_mapped)
        .arg("--uid")
        .arg(&uid_str)
        .arg("--gid")
        .arg(&uid_str)
        .arg("--workers")
        .arg("2")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(lid) = lease_id {
        cmd.arg("--lease").arg(lid.to_string());
    }

    // SAFETY: Calling `setsid()` in the child after fork detaches the FUSE
    // server from `aos-sbx-rootfs`'s session so it remains alive serving reads.
    unsafe {
        cmd.pre_exec(|| {
            let _ = libc::setsid();
            Ok(())
        });
    }

    let Ok(mut child) = cmd.spawn() else {
        if let Some(lid) = lease_id {
            release_cache_lease(ipc_dir, lid);
        }
        return false;
    };
    let pid = child.id();
    #[allow(clippy::disallowed_methods)]
    let deadline = Instant::now() + Duration::from_secs(2);
    #[allow(clippy::disallowed_methods)]
    while Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            unmount_all_under(lower_mapped);
            if let Some(lid) = lease_id {
                release_cache_lease(ipc_dir, lid);
            }
            return false;
        }
        if is_mountpoint(lower_mapped) && fs::read_dir(lower_mapped).is_ok() {
            let rec = json!({
                "pid": pid,
                "procStarttime": read_proc_starttime(pid).ok(),
            });
            let _ = atomic_write_file(
                &rdir.join("base-fuse.json"),
                rec.to_string().as_bytes(),
                0o600,
            );
            if let Some(lid) = lease_id {
                let payload = json!({
                    "ipcDir": ipc_dir.to_string_lossy(),
                    "leaseId": lid,
                });
                let _ = atomic_write_file(
                    &rdir.join("base-fuse-lease.json"),
                    payload.to_string().as_bytes(),
                    0o600,
                );
            }
            return true;
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    let _ = child.kill();
    let _ = child.wait();
    unmount_all_under(lower_mapped);
    if let Some(lid) = lease_id {
        release_cache_lease(ipc_dir, lid);
    }
    false
}

fn teardown_terrane_base_fuse(rdir: &Path) {
    let rec_path = rdir.join("base-fuse.json");
    if let Ok(raw) = fs::read_to_string(&rec_path)
        && let Ok(val) = serde_json::from_str::<Value>(&raw)
        && let Some(pid) = val
            .get("pid")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
    {
        let starttime = val.get("procStarttime").and_then(Value::as_u64);
        let _ = send_verified_signal(pid, starttime, libc::SIGTERM);
    }
    let _ = fs::remove_file(&rec_path);
    let _ = fs::remove_file(rdir.join("base-fuse.pid"));

    let lease_path = rdir.join("base-fuse-lease.json");
    if let Ok(raw) = fs::read_to_string(&lease_path)
        && let Ok(val) = serde_json::from_str::<Value>(&raw)
        && let Some(ipc_dir) = val.get("ipcDir").and_then(Value::as_str)
        && let Some(lease_id) = val.get("leaseId").and_then(Value::as_u64)
        && !ipc_dir.is_empty()
    {
        release_cache_lease(Path::new(ipc_dir), lease_id);
    }
    let _ = fs::remove_file(&lease_path);
}

/// Computes a deterministic, injective directory name under `<STATE_ROOT>/.bases`
/// keyed by both Terrane disclosure `domain` and commit `digest_hex` so distinct
/// private domains never share a materialized base directory.
///
/// # Errors
/// Returns an error if `domain` is not a valid Terrane disclosure domain or
/// `digest_hex` is not a non-empty hexadecimal string.
pub fn terrane_xfs_base_dir_name(domain: &str, digest_hex: &str) -> Result<String, String> {
    if digest_hex.is_empty() || !digest_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid Terrane commit digest `{digest_hex}`"));
    }
    if domain == "public" {
        return Ok(format!("terrane-public-{digest_hex}"));
    }
    if let Some(name) = domain.strip_prefix("private/")
        && !name.is_empty()
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Ok(format!("terrane-private-{name}-{digest_hex}"));
    }
    Err(format!("invalid Terrane disclosure domain `{domain}`"))
}

fn ensure_xfs_terrane_base_dir(
    domain: &str,
    resolved: &ResolvedTree,
    digest_hex: &str,
) -> Result<PathBuf, String> {
    let dir_name = terrane_xfs_base_dir_name(domain, digest_hex)?;
    let bases_dir = Path::new(STATE_ROOT).join(".bases");
    let target = bases_dir.join(&dir_name);
    if target.is_dir() {
        let _ = fs::set_permissions(&bases_dir, fs::Permissions::from_mode(0o700));
        return Ok(target);
    }

    fs::create_dir_all(&bases_dir).map_err(|e| format!("mkdir {}: {e}", bases_dir.display()))?;
    fs::set_permissions(&bases_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod {}: {e}", bases_dir.display()))?;
    let tmp = bases_dir.join(format!(".{dir_name}.tmp.{}", std::process::id()));
    if tmp.exists() {
        make_tree_removable(&tmp);
        let _ = fs::remove_dir_all(&tmp);
    }

    if let Err(err) = materialize_terrane_tree(resolved, &tmp, None) {
        make_tree_removable(&tmp);
        let _ = fs::remove_dir_all(&tmp);
        return Err(err);
    }

    match fs::rename(&tmp, &target) {
        Ok(()) => Ok(target),
        Err(_) if target.is_dir() => {
            make_tree_removable(&tmp);
            let _ = fs::remove_dir_all(&tmp);
            Ok(target)
        }
        Err(err) => {
            make_tree_removable(&tmp);
            let _ = fs::remove_dir_all(&tmp);
            Err(format!("commit Terrane base dir: {err}"))
        }
    }
}

fn copy_base_tree(src: &Path, dst: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(src)?;
    let ft = meta.file_type();
    if ft.is_dir() {
        fs::create_dir_all(dst)?;
        fs::set_permissions(dst, fs::Permissions::from_mode(0o755))?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            copy_base_tree(&entry.path(), &dst.join(entry.file_name()))?;
        }
        fs::set_permissions(dst, meta.permissions())?;
    } else if ft.is_symlink() {
        let link_target = fs::read_link(src)?;
        std::os::unix::fs::symlink(link_target, dst)?;
    } else if ft.is_file() {
        fs::copy(src, dst)?;
        fs::set_permissions(dst, meta.permissions())?;
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unsupported entry type in base root tree: {}",
                src.display()
            ),
        ));
    }
    Ok(())
}

fn cleanup_dot_tmp(dir: &Path) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.starts_with('.'))
            {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }
}

fn make_tree_removable(dir: &Path) {
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&p)
            && meta.file_type().is_dir()
        {
            make_tree_removable(&p);
        }
    }
}

/// Parses standard helper CLI arguments: `VERB --id=ID [--name=NAME] [--other=ID]`.
///
/// # Errors
/// Returns `(2, message)` if required arguments are missing or invalid.
pub fn parse_helper_args(args: &[String]) -> Result<HelperArgs, (i32, String)> {
    let Some(verb) = args.first() else {
        return Err((2, "missing helper verb".to_string()));
    };
    let mut id: Option<u64> = None;
    let mut name: Option<String> = None;
    let mut other: Option<u64> = None;

    for arg in &args[1..] {
        if let Some(val) = arg.strip_prefix("--id=") {
            id = Some(
                val.parse::<u64>()
                    .map_err(|_| (2, format!("invalid --id={val}")))?,
            );
        } else if let Some(val) = arg.strip_prefix("--name=") {
            name = Some(val.to_string());
        } else if let Some(val) = arg.strip_prefix("--other=") {
            other = Some(
                val.parse::<u64>()
                    .map_err(|_| (2, format!("invalid --other={val}")))?,
            );
        } else {
            return Err((2, format!("unknown helper flag `{arg}`")));
        }
    }

    let id = id.ok_or_else(|| (2, "missing --id".to_string()))?;
    Ok(HelperArgs {
        verb: verb.clone(),
        id,
        name,
        other,
    })
}

/// Reads and parses a JSON job object from stdin (empty stdin yields `{}`).
///
/// # Errors
/// Returns `(2, message)` on invalid JSON.
pub fn read_stdin_json() -> Result<Value, (i32, String)> {
    let mut raw = String::new();
    io::stdin()
        .read_to_string(&mut raw)
        .map_err(|e| (2, format!("read stdin job: {e}")))?;
    if raw.trim().is_empty() {
        return Ok(Value::Object(serde_json::Map::new()));
    }
    serde_json::from_str(&raw).map_err(|e| (2, format!("parse stdin job: {e}")))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::fs;
    use std::os::fd::AsFd;
    use std::os::unix::fs::symlink;

    use crate::sys::{ensure_dir_beneath_no_symlinks, open_dir_anchor};

    use super::{
        CAP_DAC_OVERRIDE_MASK, CAP_DAC_READ_SEARCH_MASK, CapUserData, idmap_effective_caps,
        idmap_overlay_effective_caps, prepare_root_mountpoints, terrane_xfs_base_dir_name,
    };

    #[test]
    fn idmap_effective_caps_never_raises_cap_dac_override_or_read_search() {
        let cap_sys_admin = 1u32 << 21;
        let orig = [
            CapUserData {
                effective: 0,
                permitted: CAP_DAC_OVERRIDE_MASK | CAP_DAC_READ_SEARCH_MASK | cap_sys_admin,
                inheritable: 0,
            },
            CapUserData {
                effective: 0,
                permitted: 0x0f,
                inheritable: 0,
            },
        ];

        let scoped = idmap_effective_caps(orig);
        assert_eq!(scoped[0].effective & CAP_DAC_OVERRIDE_MASK, 0);
        assert_eq!(scoped[0].effective & CAP_DAC_READ_SEARCH_MASK, 0);
        assert_eq!(scoped[0].effective & cap_sys_admin, cap_sys_admin);
        assert_eq!(scoped[1].effective, 0x0f);

        let overlay = idmap_overlay_effective_caps(orig);
        assert_eq!(
            overlay[0].effective
                & (CAP_DAC_OVERRIDE_MASK | CAP_DAC_READ_SEARCH_MASK | cap_sys_admin),
            CAP_DAC_OVERRIDE_MASK | CAP_DAC_READ_SEARCH_MASK | cap_sys_admin
        );
        assert_eq!(overlay[1].effective, 0x0f);
    }

    #[test]
    fn prepare_root_mountpoints_rejects_symlinks_in_upper_before_touching_host() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let host_dir = tmp.path().join("host-etc");
        fs::create_dir_all(&host_dir).expect("mkdir host-etc");
        let host_resolv = host_dir.join("resolv.conf");
        fs::write(&host_resolv, b"nameserver 1.1.1.1\n").expect("write host resolv");

        // 1. Symlinked `etc` in guest-writable upper rejects before creating/writing anything in `host-etc`.
        let upper_etc_link = tmp.path().join("upper-etc-link");
        fs::create_dir_all(&upper_etc_link).expect("mkdir upper");
        symlink(&host_dir, upper_etc_link.join("etc")).expect("symlink etc");
        let anchor = open_dir_anchor(&upper_etc_link).expect("open anchor");
        assert!(prepare_root_mountpoints(anchor.as_fd()).is_err());
        assert_eq!(
            fs::read(&host_resolv).expect("read host resolv"),
            b"nameserver 1.1.1.1\n"
        );

        // 2. Symlinked `etc/resolv.conf` rejects without modifying host file.
        let upper_resolv_link = tmp.path().join("upper-resolv-link");
        fs::create_dir_all(upper_resolv_link.join("etc")).expect("mkdir upper/etc");
        symlink(&host_resolv, upper_resolv_link.join("etc/resolv.conf")).expect("symlink resolv");
        let anchor = open_dir_anchor(&upper_resolv_link).expect("open anchor");
        assert!(prepare_root_mountpoints(anchor.as_fd()).is_err());
        assert_eq!(
            fs::read(&host_resolv).expect("read host resolv"),
            b"nameserver 1.1.1.1\n"
        );

        // 3. Symlinked `work` or cache target rejects before mountpoint preparation.
        let upper_work_link = tmp.path().join("upper-work-link");
        fs::create_dir_all(&upper_work_link).expect("mkdir upper");
        symlink(&host_dir, upper_work_link.join("work")).expect("symlink work");
        let anchor = open_dir_anchor(&upper_work_link).expect("open anchor");
        assert!(prepare_root_mountpoints(anchor.as_fd()).is_err());
        assert!(ensure_dir_beneath_no_symlinks(anchor.as_fd(), "work/cache", 0o755).is_err());
        assert!(!host_dir.join("cache").exists());

        // 4. Clean upper directory succeeds and creates all expected mountpoints.
        let clean_upper = tmp.path().join("upper-clean");
        fs::create_dir_all(&clean_upper).expect("mkdir clean upper");
        let anchor = open_dir_anchor(&clean_upper).expect("open anchor");
        let _work_fd = prepare_root_mountpoints(anchor.as_fd()).expect("clean mountpoints");
        assert!(clean_upper.join("work").is_dir());
        assert!(clean_upper.join("nix/store").is_dir());
        assert!(clean_upper.join("etc/resolv.conf").is_file());
    }

    #[test]
    fn terrane_xfs_base_dir_name_isolates_domains_and_validates_inputs() {
        let digest = "a".repeat(64);
        let pub_dir = terrane_xfs_base_dir_name("public", &digest).expect("public dir");
        let team_a = terrane_xfs_base_dir_name("private/team-a", &digest).expect("team-a dir");
        let team_b = terrane_xfs_base_dir_name("private/team-b", &digest).expect("team-b dir");

        assert_eq!(pub_dir, format!("terrane-public-{digest}"));
        assert_eq!(team_a, format!("terrane-private-team-a-{digest}"));
        assert_eq!(team_b, format!("terrane-private-team-b-{digest}"));
        assert_ne!(pub_dir, team_a);
        assert_ne!(team_a, team_b);

        for (bad_domain, bad_digest) in [
            ("private/..", digest.as_str()),
            ("private/a/b", digest.as_str()),
            ("other", digest.as_str()),
            ("public", ""),
            ("public", "not-hex!"),
        ] {
            assert!(
                terrane_xfs_base_dir_name(bad_domain, bad_digest).is_err(),
                "expected ({bad_domain}, {bad_digest}) to be rejected"
            );
        }
    }
}
