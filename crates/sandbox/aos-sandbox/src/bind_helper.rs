//! Attachment mounting, owner-credential opening, and atomic replacement (`aos-sbx-bind`).
//!
//! Stateless and idempotent: every verb takes `--id=ID` and reads its JSON job
//! from standard input. Implements the mount-stack invariants proved in
//! `Sandbox.Attach`:
//!
//! - Every host attachment is opened inside a short-lived child that drops
//!   credentials to the sandbox owner (`setgroups`, `setgid`, `setuid`) and
//!   uses `openat2(RESOLVE_BENEATH)` rooted at an allowed `attachRoot`, then
//!   passes the opened FD back to root via `SCM_RIGHTS`.
//! - Every attachment is mounted with `MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV |
//!   MOUNT_ATTR_IDMAP` (plus `MOUNT_ATTR_RDONLY` unless explicitly writable,
//!   and always read-only for exports).
//! - Replacing an existing attachment uses `MOVE_MOUNT_BENEATH` followed by
//!   detaching the old top mount (`AttachStep::Beneath`, `AttachStep::Pop`),
//!   so a running sandbox never observes an empty mountpoint.

use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use aos_sandbox_core::alloc::{UID_SPAN, host_uid};
use aos_sandbox_core::attach::{Access, AttachStep, Mounted, reconcile};
use aos_sandbox_core::layout::{Item, Runtime, run_dir, sandbox_dir};
use aos_sandbox_core::spec::{AttachSource, Attachment};
use serde_json::{Value, json};

use crate::rootfs::{parse_helper_args, read_stdin_json};
use crate::sys::{
    create_idmap_userns, create_pipe, read_proc_starttime, recv_msg_with_fds, send_msg_with_fds,
    send_verified_signal,
};
use crate::terrane_bridge::{
    SANDBOX_CACHE_LEASE_TTL_SECS, materialize_terrane_tree, release_cache_lease,
    resolve_terrane_tree_verified, try_acquire_cache_lease,
};

const RESOLVE_BENEATH: u64 = 0x08;
const MOUNT_ATTR_RDONLY: u64 = 0x0000_0001;
const MOUNT_ATTR_NOSUID: u64 = 0x0000_0002;
const MOUNT_ATTR_NODEV: u64 = 0x0000_0004;
const MOUNT_ATTR_IDMAP: u64 = 0x0010_0000;
const MOVE_MOUNT_F_EMPTY_PATH: libc::c_uint = 0x0000_0004;
const MOVE_MOUNT_BENEATH: libc::c_uint = 0x0000_0200;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

#[repr(C)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

/// Host credentials of the sandbox owner used to open host attachments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerCreds {
    /// Owner UID.
    pub uid: u32,
    /// Owner primary GID.
    pub gid: u32,
    /// Owner supplementary GIDs.
    pub groups: Vec<u32>,
}

/// Parsed job payload for `aos-sbx-bind sync`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindSyncJob {
    /// Owner host credentials.
    pub owner: OwnerCreds,
    /// Container default user UID (`spec.user`).
    pub user: u32,
    /// Container default group GID (`spec.group`).
    pub group: u32,
    /// Sandbox slot index.
    pub slot: u64,
    /// Host policy `uidBase`.
    pub uid_base: u64,
    /// Expanded allowed host attachment roots.
    pub attach_roots: Vec<String>,
    /// Configured Terrane store URL (empty when Terrane is disabled).
    pub terrane_store: String,
    /// Configured Terrane IPC directory (`/run/terrane`).
    pub terrane_ipc_dir: String,
    /// Trusted 64-hex Ed25519 issuer public keys for commit verification.
    pub terrane_issuers: Vec<String>,
    /// Desired attachment specifications.
    pub attachments: Vec<Attachment>,
}

/// Runs the `aos-sbx-bind` CLI helper.
///
/// # Errors
/// Returns `(exit_code, message)` where exit code `2` indicates a malformed
/// invocation or job and `1` indicates a permission or mount failure.
pub fn run_bind_helper(args: &[String]) -> Result<(), (i32, String)> {
    let parsed = parse_helper_args(args)?;
    let job = read_stdin_json()?;

    match parsed.verb.as_str() {
        "sync" => {
            let sync = parse_bind_sync_job(&job)?;
            cmd_sync(parsed.id, &sync)
        }
        "down" => cmd_down(parsed.id),
        unknown => Err((2, format!("unknown verb `{unknown}`"))),
    }
}

/// Parses and validates a JSON job for `aos-sbx-bind sync`.
///
/// # Errors
/// Returns `(2, message)` if required fields are missing or malformed.
pub fn parse_bind_sync_job(job: &Value) -> Result<BindSyncJob, (i32, String)> {
    let owner_obj = job
        .get("owner")
        .and_then(Value::as_object)
        .ok_or_else(|| (2, "missing job.owner".to_string()))?;
    let uid = owner_obj
        .get("uid")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| (2, "missing job.owner.uid".to_string()))?;
    let gid = owner_obj
        .get("gid")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| (2, "missing job.owner.gid".to_string()))?;
    let groups: Vec<u32> = owner_obj
        .get("groups")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_u64().and_then(|g| u32::try_from(g).ok()))
        .collect();

    let user = job.get("user").and_then(Value::as_u64).unwrap_or(0) as u32;
    let group = job.get("group").and_then(Value::as_u64).unwrap_or(0) as u32;
    let slot = job
        .get("slot")
        .and_then(Value::as_u64)
        .ok_or_else(|| (2, "missing job.slot".to_string()))?;
    let uid_base = job
        .get("uidBase")
        .and_then(Value::as_u64)
        .ok_or_else(|| (2, "missing job.uidBase".to_string()))?;

    let attach_roots: Vec<String> = job
        .get("attachRoots")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();

    let att_arr = job
        .get("attachments")
        .and_then(Value::as_array)
        .ok_or_else(|| (2, "missing job.attachments".to_string()))?;
    let mut attachments = Vec::with_capacity(att_arr.len());
    for item in att_arr {
        let att = Attachment::from_json(item)
            .map_err(|_| (2, "invalid attachment entry in job.attachments".to_string()))?;
        attachments.push(att);
    }

    let terrane_store = job
        .get("terraneStore")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let terrane_ipc_dir = job
        .get("terraneIpcDir")
        .and_then(Value::as_str)
        .unwrap_or("/run/terrane")
        .to_string();
    let terrane_issuers: Vec<String> = job
        .get("terraneIssuers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();

    Ok(BindSyncJob {
        owner: OwnerCreds { uid, gid, groups },
        user,
        group,
        slot,
        uid_base,
        attach_roots,
        terrane_store,
        terrane_ipc_dir,
        terrane_issuers,
        attachments,
    })
}

/// Parses `/proc/self/mountinfo` and returns the direct child attachment names
/// currently mounted under `mnt_dir`.
#[must_use]
pub fn parse_mounted_attachment_names(mountinfo: &str, mnt_dir: &Path) -> Vec<String> {
    let prefix = format!("{}/", mnt_dir.to_string_lossy().trim_end_matches('/'));
    let mut seen = BTreeSet::new();
    for line in mountinfo.lines() {
        let Some(mp) = line.split(' ').nth(4) else {
            continue;
        };
        let Some(rel) = mp.strip_prefix(&prefix) else {
            continue;
        };
        if !rel.is_empty() && !rel.contains('/') {
            seen.insert(rel.to_string());
        }
    }
    seen.into_iter().collect()
}

/// Finds the longest allowed root directory containing `abs_path` and returns
/// `(root, relative_subpath)`.
#[must_use]
pub fn split_under_allowed_root<'a>(
    abs_path: &'a str,
    roots: &'a [String],
) -> Option<(&'a str, &'a str)> {
    let mut best: Option<(&'a str, &'a str)> = None;
    for root in roots {
        let trimmed = root.trim_end_matches('/');
        let root_norm = if trimmed.is_empty() { "/" } else { trimmed };
        let rel = if root_norm == "/" {
            abs_path.strip_prefix('/')
        } else if abs_path == root_norm {
            Some("")
        } else {
            abs_path
                .strip_prefix(root_norm)
                .and_then(|rest| rest.strip_prefix('/'))
        };
        if let Some(rel_path) = rel
            && best.is_none_or(|(prev_root, _)| root_norm.len() > prev_root.len())
        {
            best = Some((root_norm, rel_path));
        }
    }
    best
}

/// Parses `/proc/self/mountinfo` and returns the stack depth and read-only flag
/// of each mounted direct child beneath `mnt_dir`.
#[must_use]
pub fn parse_mounted_attachment_stacks(
    mountinfo: &str,
    mnt_dir: &Path,
) -> std::collections::BTreeMap<String, Vec<bool>> {
    let mnt_norm = mnt_dir.to_string_lossy().trim_end_matches('/').to_string();
    let prefix = format!("{mnt_norm}/");
    // Locate the top mount ID of `mnt_dir` itself (if present) so shadowed mounts
    // belonging to a parent mount beneath `mnt_dir` are never miscounted.
    let mnt_mount_id = mountinfo.lines().rev().find_map(|line| {
        let mut it = line.split(' ');
        let id = it.next()?;
        let _parent = it.next()?;
        let _dev = it.next()?;
        let _root = it.next()?;
        let mp = it.next()?;
        (mp == mnt_norm).then_some(id)
    });

    let mut valid_parents: Option<BTreeSet<&str>> = mnt_mount_id.map(|id| {
        let mut set = BTreeSet::new();
        set.insert(id);
        set
    });

    let mut stacks: std::collections::BTreeMap<String, Vec<bool>> =
        std::collections::BTreeMap::new();
    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        if fields.len() < 6 {
            continue;
        }
        let mp = fields[4];
        let Some(rest) = mp.strip_prefix(&prefix) else {
            continue;
        };
        if rest.is_empty() || rest.contains('/') {
            continue;
        }
        if let Some(parents) = valid_parents.as_mut() {
            if !parents.contains(fields[1]) {
                continue;
            }
            parents.insert(fields[0]);
        }
        let ro = fields[5].split(',').any(|opt| opt == "ro");
        stacks.entry(rest.to_string()).or_default().push(ro);
    }
    stacks
}

fn cmd_sync(id: u64, job: &BindSyncJob) -> Result<(), (i32, String)> {
    let mnt_dir = PathBuf::from(Runtime::Mnt.path(id));
    fs::create_dir_all(&mnt_dir).map_err(|e| (1, format!("mkdir mnt staging dir: {e}")))?;

    let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let mounted_stacks = parse_mounted_attachment_stacks(&mountinfo, &mnt_dir);

    let uid_first = host_uid(job.uid_base, job.slot, 0);
    let mut desired_names = BTreeSet::new();

    for att in &job.attachments {
        desired_names.insert(att.name.clone());
        let stack_ro = mounted_stacks
            .get(&att.name)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        sync_one_attachment(id, &mnt_dir, job, uid_first, att, stack_ro)?;
    }

    // Remove mounts that are no longer present in `spec.attachments` (popping any crash-stacked layers).
    for (stale, layers) in &mounted_stacks {
        if !desired_names.contains(stale) {
            for _ in 0..layers.len().max(1) {
                unmount_attachment(&mnt_dir, stale);
            }
            release_terrane_lease_record(id, stale);
            prune_terrane_staged_dirs(id, stale, None);
        }
    }

    Ok(())
}

fn cmd_down(id: u64) -> Result<(), (i32, String)> {
    let mnt_dir = PathBuf::from(Runtime::Mnt.path(id));
    if mnt_dir.exists() {
        let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        for (name, layers) in parse_mounted_attachment_stacks(&mountinfo, &mnt_dir) {
            for _ in 0..layers.len().max(1) {
                unmount_attachment(&mnt_dir, &name);
            }
        }
    }
    release_all_terrane_leases(id);
    let xfs_trees = PathBuf::from(sandbox_dir(id)).join("terrane-trees");
    if xfs_trees.exists() {
        make_tree_writable_for_remove(&xfs_trees);
        let _ = fs::remove_dir_all(&xfs_trees);
    }
    Ok(())
}

fn sync_one_attachment(
    id: u64,
    mnt_dir: &Path,
    job: &BindSyncJob,
    uid_first: u64,
    att: &Attachment,
    stack_ro: &[bool],
) -> Result<(), (i32, String)> {
    let mut active_terrane_dir: Option<String> = None;
    let mut pending_terrane_record: Option<TerraneMountRecord> = None;
    let (src_fd, is_dir, read_only, userns_fd) = match &att.source {
        AttachSource::Host(abs_path) => {
            let (root_dir, rel_path) = split_under_allowed_root(abs_path, &job.attach_roots)
                .ok_or_else(|| {
                    (
                        1,
                        format!(
                            "attachment `{}` path `{abs_path}` outside attachRoots",
                            att.name
                        ),
                    )
                })?;
            let (fd, is_dir) =
                open_host_path_as_owner(&job.owner, root_dir, rel_path, att.write)
                    .map_err(|e| (1, format!("open attachment `{}` as owner: {e}", att.name)))?;
            let mapped_uid = uid_first + u64::from(job.user);
            let mapped_gid = uid_first + u64::from(job.group);
            let ns =
                create_single_idmap_userns(job.owner.uid, mapped_uid, job.owner.gid, mapped_gid)
                    .map_err(|e| (1, format!("create attachment idmap userns: {e}")))?;
            (fd, is_dir, !att.write, Some(ns))
        }
        AttachSource::Export { exporter, name } => {
            let export_path = PathBuf::from(Item::Exported(name).path(*exporter));
            let fd = open_dir_readonly(&export_path).map_err(|e| {
                (
                    1,
                    format!("open export {exporter}/{name} for `{}`: {e}", att.name),
                )
            })?;
            let ns = create_idmap_userns(uid_first, UID_SPAN)
                .map_err(|e| (1, format!("create export idmap userns: {e}")))?;
            (fd, true, true, Some(ns))
        }
        AttachSource::Terrane {
            reference,
            domain,
            subpath,
            ..
        } => {
            if job.terrane_store.is_empty() {
                return Err((
                    1,
                    format!(
                        "Terrane attachment `{}` requires policy.terrane.store",
                        att.name
                    ),
                ));
            }
            if job.terrane_issuers.is_empty() {
                return Err((
                    1,
                    format!(
                        "Terrane attachment `{}` requires non-empty policy.terrane.issuers",
                        att.name
                    ),
                ));
            }
            let resolved = resolve_terrane_tree_verified(
                &job.terrane_store,
                domain,
                reference,
                subpath,
                &job.terrane_issuers,
                true,
            )
            .map_err(|e| (1, format!("resolve Terrane attachment `{}`: {e}", att.name)))?;
            let hex_part = resolved
                .commit_hex
                .strip_prefix("blake3:")
                .unwrap_or(&resolved.commit_hex);
            let short = &hex_part[..16.min(hex_part.len())];

            // Prepare XFS staging root (never `/run` tmpfs RAM) and persist the compiled
            // binary structural index (`.trnindex`) for both FUSE and XFS modes.
            let trees_root = PathBuf::from(sandbox_dir(id)).join("terrane-trees");
            fs::create_dir_all(&trees_root)
                .map_err(|e| (1, format!("mkdir terrane-trees dir: {e}")))?;
            let current_dir_name = format!("{}-{short}", att.name);
            active_terrane_dir = Some(current_dir_name.clone());
            let index_path = trees_root.join(format!("{current_dir_name}.trnindex"));
            if !index_path.exists() {
                fs::write(&index_path, &resolved.structural_index).map_err(|e| {
                    (
                        1,
                        format!(
                            "write Terrane structural index {}: {e}",
                            index_path.display()
                        ),
                    )
                })?;
                let _ = fs::set_permissions(&index_path, fs::Permissions::from_mode(0o644));
            }

            // Acquire a durable `terrane-cached` lease on the domain-isolated
            // cache socket (`domains/public` or `domains/private-<name>`) so
            // S3-FIFO eviction cannot drop entries while mounted, without ever
            // probing `public`'s socket for private attachments.
            let dom_ipc = if !job.terrane_ipc_dir.is_empty() {
                crate::scoped_store::domain_cache_ipc_dir(Path::new(&job.terrane_ipc_dir), domain)
                    .ok()
            } else {
                None
            };
            let acquired_lease = dom_ipc.as_ref().and_then(|ipc| {
                try_acquire_cache_lease(
                    ipc,
                    &resolved.sealed_file_ids,
                    SANDBOX_CACHE_LEASE_TTL_SECS,
                )
                .ok()
                .flatten()
            });

            // Fast path: when serving the `public` domain with a live `terrane-cached`
            // lease and `/dev/fuse` + `terrane-fuse` available, mount the tree lazily
            // through `terrane-fuse` (zero-copy fs-verity page-cache sharing).
            let existing_fuse_mp = terrane_fuse_dir(id).join(&current_dir_name);
            if domain == "public"
                && is_fuse_mountpoint(&existing_fuse_mp)
                && fs::read_dir(&existing_fuse_mp).is_ok()
            {
                if let (Some(ipc), Some(dup_lease)) = (dom_ipc.as_ref(), acquired_lease) {
                    release_cache_lease(ipc, dup_lease);
                }
                let fd = open_dir_readonly(&existing_fuse_mp)
                    .map_err(|e| (1, format!("open Terrane FUSE mount `{}`: {e}", att.name)))?;
                (fd, true, true, None)
            } else if domain == "public"
                && let Some(ipc) = dom_ipc.as_ref()
                && let Some(lease_id) = acquired_lease
                && let Ok(slot_uid) = u32::try_from(uid_first)
                && let Some((fuse_pid, fuse_mount)) = try_start_terrane_fuse(
                    id,
                    &current_dir_name,
                    &index_path,
                    ipc,
                    lease_id,
                    slot_uid,
                )
            {
                let fd = open_dir_readonly(&fuse_mount)
                    .map_err(|e| (1, format!("open Terrane FUSE mount `{}`: {e}", att.name)))?;
                pending_terrane_record = Some(TerraneMountRecord {
                    ipc_dir: ipc.to_string_lossy().into_owned(),
                    lease_id: Some(lease_id),
                    fuse_pid: Some(fuse_pid),
                    proc_starttime: read_proc_starttime(fuse_pid).ok(),
                    fuse_mount: Some(fuse_mount.to_string_lossy().into_owned()),
                });
                (fd, true, true, None)
            } else {
                // Fallback path: stage verified tree on the sandbox's XFS directory
                // so large trees are charged to XFS project quota rather than host RAM.
                if let (Some(ipc), Some(lease_id)) = (dom_ipc.as_ref(), acquired_lease) {
                    pending_terrane_record = Some(TerraneMountRecord {
                        ipc_dir: ipc.to_string_lossy().into_owned(),
                        lease_id: Some(lease_id),
                        fuse_pid: None,
                        proc_starttime: None,
                        fuse_mount: None,
                    });
                }
                let staged_dir = trees_root.join(&current_dir_name);
                if !staged_dir.exists() {
                    let tmp_dir = trees_root.join(format!("{current_dir_name}.tmp"));
                    let _ = fs::remove_dir_all(&tmp_dir);
                    materialize_terrane_tree(&resolved, &tmp_dir, None).map_err(|e| {
                        let _ = fs::remove_dir_all(&tmp_dir);
                        (
                            1,
                            format!("materialize Terrane attachment `{}`: {e}", att.name),
                        )
                    })?;
                    normalize_terrane_readonly_modes(&tmp_dir);
                    fs::rename(&tmp_dir, &staged_dir).map_err(|e| {
                        let _ = fs::remove_dir_all(&tmp_dir);
                        (1, format!("commit Terrane staged tree `{}`: {e}", att.name))
                    })?;
                }
                let fd = open_dir_readonly(&staged_dir)
                    .map_err(|e| (1, format!("open Terrane attachment `{}`: {e}", att.name)))?;
                let ns = create_idmap_userns(uid_first, UID_SPAN)
                    .map_err(|e| (1, format!("create Terrane idmap userns: {e}")))?;
                (fd, true, true, Some(ns))
            }
        }
    };

    let dst = mnt_dir.join(&att.name);
    let already_mounted = !stack_ro.is_empty();
    let access = if read_only {
        Access::Read
    } else {
        Access::Write
    };

    // Compute real `(st_dev, st_ino)` identity for `src_fd` and the existing mountpoint
    // so unchanged single-layer mounts reconcile to a no-op and crash-stacked layers pop cleanly.
    let src_id = fstat_object_id(src_fd.as_raw_fd());
    let dst_id = if already_mounted {
        stat_path_object_id(&dst)
    } else {
        0
    };
    let want = Mounted {
        object: src_id,
        access,
    };
    let mut stack: Vec<Mounted> = Vec::with_capacity(stack_ro.len());
    for (idx, &layer_ro) in stack_ro.iter().rev().enumerate() {
        let layer_obj = if idx == 0 && dst_id != 0 {
            dst_id
        } else {
            // Stale lower layer beneath an interrupted replacement; distinct from `src_id`.
            src_id.wrapping_add(1 + idx as u64)
        };
        stack.push(Mounted {
            object: layer_obj,
            access: if layer_ro {
                Access::Read
            } else {
                Access::Write
            },
        });
    }

    let steps = reconcile(Some(want), &stack);
    if steps.is_empty() {
        if let Some(new_rec) = pending_terrane_record {
            // Attachment already points at this commit; avoid leaking duplicate lease/FUSE.
            teardown_terrane_record(&new_rec);
        }
        return Ok(());
    }

    let tree_fd = clone_and_configure_mount(
        src_fd.as_fd(),
        userns_fd.as_ref().map(AsFd::as_fd),
        read_only,
        att.noexec,
    )
    .map_err(|e| (1, format!("prepare attachment `{}` mount: {e}", att.name)))?;

    if !already_mounted {
        if dst.exists() {
            let _ = if dst.is_dir() {
                fs::remove_dir(&dst)
            } else {
                fs::remove_file(&dst)
            };
        }
        if is_dir {
            fs::create_dir_all(&dst)
                .map_err(|e| (1, format!("mkdir mountpoint {}: {e}", dst.display())))?;
        } else {
            File::create(&dst)
                .map_err(|e| (1, format!("create file mountpoint {}: {e}", dst.display())))?;
        }
    }

    for step in steps {
        match step {
            AttachStep::Mount(_) => {
                move_mount_onto(tree_fd.as_fd(), &dst, false)
                    .map_err(|e| (1, format!("mount attachment `{}`: {e}", att.name)))?;
            }
            AttachStep::Beneath(_) => {
                move_mount_onto(tree_fd.as_fd(), &dst, true)
                    .map_err(|e| (1, format!("replace attachment `{}` beneath: {e}", att.name)))?;
            }
            AttachStep::Pop => {
                detach_mount(&dst);
            }
        }
    }

    if let Some(new_rec) = pending_terrane_record {
        // Release the previous lease and stop the previous `terrane-fuse` server only
        // AFTER `MOVE_MOUNT_BENEATH` has atomically swapped in the new mount.
        release_terrane_lease_record(id, &att.name);
        record_terrane_mount(id, &att.name, &new_rec);
    }

    if let Some(keep_name) = active_terrane_dir.as_deref() {
        prune_terrane_staged_dirs(id, &att.name, Some(keep_name));
    }

    Ok(())
}

fn fstat_object_id(fd: RawFd) -> u64 {
    // SAFETY: `fstat` on a valid open descriptor.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &raw mut st) } != 0 {
        return 1;
    }
    let dev = st.st_dev;
    let ino = st.st_ino;
    (dev.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ ino).max(1)
}

fn stat_path_object_id(path: &Path) -> u64 {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return 0;
    };
    // SAFETY: `stat` on a valid NUL-terminated path.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::stat(c_path.as_ptr(), &raw mut st) } != 0 {
        return 0;
    }
    let dev = st.st_dev;
    let ino = st.st_ino;
    (dev.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ ino).max(1)
}

fn open_host_path_as_owner(
    owner: &OwnerCreds,
    root_dir: &str,
    rel_path: &str,
    write: bool,
) -> io::Result<(OwnedFd, bool)> {
    let (parent_sock, child_sock) = UnixStream::pair()?;

    // SAFETY: Forking short-lived helper child that permanently drops credentials
    // to `owner` before opening `rel_path` beneath `root_dir` via `openat2`.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        drop(parent_sock);
        let code = child_open_as_owner(owner, root_dir, rel_path, write, child_sock.as_fd());
        // SAFETY: Child exits directly via `_exit`.
        unsafe { libc::_exit(code) };
    }

    drop(child_sock);
    let mut tag = [0u8; 4];
    let recv_res = recv_msg_with_fds(parent_sock.as_fd(), &mut tag, 1);

    let mut status = 0;
    // SAFETY: Reaping short-lived credential-drop child.
    unsafe {
        let _ = libc::waitpid(pid, &raw mut status, 0);
    }

    if !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "owner uid {} cannot access `{root_dir}/{rel_path}`",
                owner.uid
            ),
        ));
    }

    let (n, mut fds) = recv_res?;
    if n < 1 || fds.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "owner helper did not return file descriptor",
        ));
    }
    let fd = fds.remove(0);
    let is_dir = tag[0] == b'D';
    Ok((fd, is_dir))
}

fn child_open_as_owner(
    owner: &OwnerCreds,
    root_dir: &str,
    rel_path: &str,
    write: bool,
    sock: BorrowedFd<'_>,
) -> i32 {
    // SAFETY: Permanently dropping supplementary groups, GID, and UID to owner; fail closed on any error.
    unsafe {
        let groups_ptr = if owner.groups.is_empty() {
            std::ptr::null()
        } else {
            owner.groups.as_ptr()
        };
        if libc::setgroups(owner.groups.len(), groups_ptr) != 0
            || libc::setgid(owner.gid) != 0
            || libc::setuid(owner.uid) != 0
        {
            return 1;
        }
    }

    let Ok(c_root) = CString::new(root_dir) else {
        return 1;
    };
    // SAFETY: Opening allowed root directory as owner.
    let root_fd = unsafe {
        libc::open(
            c_root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return 1;
    }
    // SAFETY: Valid newly opened root directory FD.
    let root_owned = unsafe { OwnedFd::from_raw_fd(root_fd) };

    // First probe with `openat2(O_PATH | RESOLVE_BENEATH)` to determine file type
    // without escaping `root_dir`.
    let target_rel = if rel_path.is_empty() { "." } else { rel_path };
    let Ok(c_rel) = CString::new(target_rel) else {
        return 1;
    };
    let Ok(probe_fd) = openat2_beneath(root_owned.as_fd(), &c_rel, libc::O_PATH | libc::O_CLOEXEC)
    else {
        return 1;
    };

    // SAFETY: Calling `fstat` on our open `O_PATH` FD.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(probe_fd.as_raw_fd(), &raw mut st) } != 0 {
        return 1;
    }
    let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
    let is_reg = (st.st_mode & libc::S_IFMT) == libc::S_IFREG;
    if !is_dir && !is_reg {
        return 1;
    }

    // Re-open with kernel permission checks (`O_RDONLY` / `O_RDWR`) strictly beneath `root_dir`.
    let open_flags = if is_dir {
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC
    } else if write {
        libc::O_RDWR | libc::O_CLOEXEC
    } else {
        libc::O_RDONLY | libc::O_CLOEXEC
    };
    let Ok(real_fd) = openat2_beneath(root_owned.as_fd(), &c_rel, open_flags) else {
        return 1;
    };

    // For directory attachments, verify `R_OK | X_OK` (and `W_OK` when writable) on the opened dir FD.
    if is_dir {
        let dot = c".";
        let mode = if write {
            libc::R_OK | libc::W_OK | libc::X_OK
        } else {
            libc::R_OK | libc::X_OK
        };
        // SAFETY: Valid open directory FD and NUL-terminated `"."`.
        if unsafe { libc::faccessat(real_fd.as_raw_fd(), dot.as_ptr(), mode, 0) } != 0 {
            return 1;
        }
    }

    let tag: &[u8] = if is_dir { b"D" } else { b"F" };
    if send_msg_with_fds(sock, tag, &[real_fd.as_raw_fd()]).is_err() {
        return 1;
    }
    0
}

fn openat2_beneath(
    dir_fd: BorrowedFd<'_>,
    c_rel: &CString,
    flags: libc::c_int,
) -> io::Result<OwnedFd> {
    let how = OpenHow {
        flags: u64::from(flags as u32),
        mode: 0,
        resolve: RESOLVE_BENEATH,
    };
    // SAFETY: Raw Linux `openat2(2)` syscall with valid `OpenHow` struct and size.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir_fd.as_raw_fd(),
            c_rel.as_ptr(),
            &raw const how,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `openat2` returned a valid newly opened FD.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

fn open_dir_readonly(path: &Path) -> io::Result<OwnedFd> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
    // SAFETY: Opening existing directory read-only with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Valid newly opened directory FD.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn clone_and_configure_mount(
    src_fd: BorrowedFd<'_>,
    userns_fd: Option<BorrowedFd<'_>>,
    read_only: bool,
    noexec: bool,
) -> io::Result<OwnedFd> {
    const MOUNT_ATTR_NOEXEC: u64 = 0x0000_0008;
    let empty = c"";
    let flags = (libc::OPEN_TREE_CLONE | libc::OPEN_TREE_CLOEXEC) as libc::c_uint
        | libc::AT_EMPTY_PATH as libc::c_uint;
    // SAFETY: Cloning detached mount tree directly from our opened `src_fd`.
    let tree_fd = unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            src_fd.as_raw_fd(),
            empty.as_ptr(),
            flags,
        )
    };
    if tree_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Valid newly opened detached mount tree FD.
    let tree = unsafe { OwnedFd::from_raw_fd(tree_fd as RawFd) };

    let mut attr_set = MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV;
    let ns_raw = if let Some(ns) = userns_fd {
        attr_set |= MOUNT_ATTR_IDMAP;
        u64::try_from(ns.as_raw_fd()).unwrap_or(0)
    } else {
        0
    };
    if read_only {
        attr_set |= MOUNT_ATTR_RDONLY;
    }
    if noexec {
        attr_set |= MOUNT_ATTR_NOEXEC;
    }
    // Leave `propagation: 0`: `open_tree(OPEN_TREE_CLONE)` already returns a detached
    // private mount, and keeping `propagation` unset allows `MOVE_MOUNT_BENEATH`
    // replacement beneath mounts propagated through the shared staging `/mnt`.
    let attr = MountAttr {
        attr_set,
        attr_clr: 0,
        propagation: 0,
        userns_fd: ns_raw,
    };
    // SAFETY: Applying `mount_setattr` on detached mount FD `tree`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            tree.as_raw_fd(),
            empty.as_ptr(),
            libc::AT_EMPTY_PATH as libc::c_uint,
            &raw const attr,
            std::mem::size_of::<MountAttr>(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(tree)
}

fn move_mount_onto(tree_fd: BorrowedFd<'_>, dst: &Path, beneath: bool) -> io::Result<()> {
    let empty = c"";
    let c_dst = CString::new(dst.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in target path"))?;
    let mut flags = MOVE_MOUNT_F_EMPTY_PATH;
    if beneath {
        flags |= MOVE_MOUNT_BENEATH;
    }
    // SAFETY: Attaching detached mount tree onto `dst` (or beneath existing mount on `dst`).
    let rc = unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            tree_fd.as_raw_fd(),
            empty.as_ptr(),
            libc::AT_FDCWD,
            c_dst.as_ptr(),
            flags,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn detach_mount(path: &Path) {
    if let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) {
        // SAFETY: Lazy-unmounting the top mount at `path`.
        unsafe {
            let _ = libc::umount2(c_path.as_ptr(), libc::MNT_DETACH);
        }
    }
}

fn unmount_attachment(mnt_dir: &Path, name: &str) {
    let dst = mnt_dir.join(name);
    detach_mount(&dst);
    if dst.is_dir() {
        let _ = fs::remove_dir(&dst);
    } else {
        let _ = fs::remove_file(&dst);
    }
}

fn create_single_idmap_userns(
    on_disk_uid: u32,
    host_mapped_uid: u64,
    on_disk_gid: u32,
    host_mapped_gid: u64,
) -> io::Result<OwnedFd> {
    let (p_read, p_write) = create_pipe()?;
    let (c_read, c_write) = create_pipe()?;

    // SAFETY: Forking short-lived helper child to hold a fresh user namespace
    // while parent writes its single-identity `uid_map`/`gid_map` and opens `/proc/<pid>/ns/user`.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        drop(p_read);
        drop(c_write);
        // SAFETY: Entering fresh user namespace in child.
        let status: u8 = if unsafe { libc::unshare(libc::CLONE_NEWUSER) } == 0 {
            0
        } else {
            1
        };
        // SAFETY: Signaling parent.
        let _ = unsafe { libc::write(p_write.as_raw_fd(), (&raw const status).cast(), 1) };
        let mut ack = 0u8;
        // SAFETY: Waiting for parent to finish opening `/proc/<pid>/ns/user`.
        let _ = unsafe { libc::read(c_read.as_raw_fd(), (&raw mut ack).cast(), 1) };
        // SAFETY: Exiting child directly.
        unsafe { libc::_exit(i32::from(status)) };
    }

    drop(p_write);
    drop(c_read);
    let mut status = 1u8;
    // SAFETY: Reading child readiness byte.
    let n = unsafe { libc::read(p_read.as_raw_fd(), (&raw mut status).cast(), 1) };
    if n != 1 || status != 0 {
        drop(c_write);
        let mut st = 0;
        // SAFETY: Reaping child.
        unsafe {
            let _ = libc::waitpid(pid, &raw mut st, 0);
        }
        return Err(io::Error::other("unshare(CLONE_NEWUSER) failed"));
    }

    let uid_line = format!("{on_disk_uid} {host_mapped_uid} 1\n");
    let gid_line = format!("{on_disk_gid} {host_mapped_gid} 1\n");
    let uid_res = fs::write(format!("/proc/{pid}/uid_map"), &uid_line);
    let gid_res = fs::write(format!("/proc/{pid}/gid_map"), &gid_line);
    let ns_res = OpenOptions::new()
        .read(true)
        .open(format!("/proc/{pid}/ns/user"));

    drop(c_write);
    let mut st = 0;
    // SAFETY: Reaping userns helper child.
    unsafe {
        let _ = libc::waitpid(pid, &raw mut st, 0);
    }

    uid_res?;
    gid_res?;
    Ok(OwnedFd::from(ns_res?))
}

/// Normalizes permissions of a materialized read-only Terrane tree to match
/// `Terrane.Mount.attr` (`0555` for directories and executable files, `0444`
/// for non-executable files, leaving symlinks untouched).
fn normalize_terrane_readonly_modes(root: &Path) {
    use std::os::unix::fs::PermissionsExt;

    let mut dirs = vec![root.to_path_buf()];
    let mut visited_dirs = Vec::new();
    while let Some(dir) = dirs.pop() {
        visited_dirs.push(dir.clone());
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                dirs.push(path);
            } else if ft.is_file() {
                let exec = (meta.permissions().mode() & 0o111) != 0;
                let mode = if exec { 0o555 } else { 0o444 };
                let _ = fs::set_permissions(&path, fs::Permissions::from_mode(mode));
            }
        }
    }
    // Set directory modes bottom-up so child permissions can be updated first.
    for dir in visited_dirs.into_iter().rev() {
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o555));
    }
}

#[derive(Debug, Clone)]
struct TerraneMountRecord {
    ipc_dir: String,
    lease_id: Option<u64>,
    fuse_pid: Option<u32>,
    proc_starttime: Option<u64>,
    fuse_mount: Option<String>,
}

fn terrane_leases_dir(id: u64) -> PathBuf {
    PathBuf::from(run_dir(id)).join("terrane-leases")
}

fn terrane_fuse_dir(id: u64) -> PathBuf {
    PathBuf::from(run_dir(id)).join("terrane-fuse")
}

fn is_fuse_mountpoint(path: &Path) -> bool {
    let target = path.to_string_lossy();
    let Ok(mountinfo) = fs::read_to_string("/proc/self/mountinfo") else {
        return false;
    };
    mountinfo.lines().any(|line| {
        let mut parts = line.split(' ');
        parts.nth(4) == Some(target.as_ref())
    })
}

/// Attempts to launch a detached `terrane-fuse` FUSE 7.40 server serving the
/// validated structural index lazily from `terrane-cached` over `cache.sock`.
///
/// Returns `Some((pid, mountpoint))` once the FUSE mount is active and
/// readable, or `None` if `/dev/fuse` or `terrane-fuse` is unavailable so the
/// caller falls back cleanly to XFS-backed tree staging.
fn try_start_terrane_fuse(
    id: u64,
    dir_name: &str,
    index_path: &Path,
    ipc_dir: &Path,
    lease_id: u64,
    slot_uid: u32,
) -> Option<(u32, PathBuf)> {
    if !Path::new("/dev/fuse").exists() {
        return None;
    }
    let cache_sock = ipc_dir.join("cache.sock");
    if !cache_sock.exists() {
        return None;
    }

    let fuse_root = terrane_fuse_dir(id);
    fs::create_dir_all(&fuse_root).ok()?;
    let mp = fuse_root.join(dir_name);
    fs::create_dir_all(&mp).ok()?;
    let _ = fs::set_permissions(&mp, fs::Permissions::from_mode(0o755));

    // If a FUSE mount for this exact commit is already live (e.g. idempotent sync),
    // reuse it directly without spawning a duplicate server.
    if is_fuse_mountpoint(&mp) && fs::read_dir(&mp).is_ok() {
        return None;
    }

    let uid_str = slot_uid.to_string();
    let mut cmd = Command::new("terrane-fuse");
    cmd.arg("--index")
        .arg(index_path)
        .arg("--mountpoint")
        .arg(&mp)
        .arg("--cache-socket")
        .arg(&cache_sock)
        .arg("--lease")
        .arg(lease_id.to_string())
        .arg("--uid")
        .arg(&uid_str)
        .arg("--gid")
        .arg(&uid_str)
        .arg("--workers")
        .arg("2")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    // SAFETY: Calling `setsid()` in the child after fork detaches the FUSE
    // daemon from `aos-sbx-bind`'s session so it remains alive serving reads.
    unsafe {
        cmd.pre_exec(|| {
            let _ = libc::setsid();
            Ok(())
        });
    }

    let mut child = cmd.spawn().ok()?;
    let pid = child.id();
    #[allow(clippy::disallowed_methods)]
    let deadline = Instant::now() + Duration::from_secs(2);
    #[allow(clippy::disallowed_methods)]
    while Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            detach_mount(&mp);
            let _ = fs::remove_dir(&mp);
            return None;
        }
        if is_fuse_mountpoint(&mp) && fs::read_dir(&mp).is_ok() {
            return Some((pid, mp));
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    let _ = child.kill();
    let _ = child.wait();
    detach_mount(&mp);
    let _ = fs::remove_dir(&mp);
    None
}

fn record_terrane_mount(id: u64, att_name: &str, rec: &TerraneMountRecord) {
    let dir = terrane_leases_dir(id);
    if fs::create_dir_all(&dir).is_ok() {
        let payload = json!({
            "ipcDir": rec.ipc_dir,
            "leaseId": rec.lease_id,
            "fusePid": rec.fuse_pid,
            "procStarttime": rec.proc_starttime,
            "fuseMount": rec.fuse_mount,
        });
        let _ = fs::write(dir.join(format!("{att_name}.json")), payload.to_string());
    }
}

fn teardown_terrane_record(rec: &TerraneMountRecord) {
    if let Some(mp) = &rec.fuse_mount {
        let mp_path = Path::new(mp);
        detach_mount(mp_path);
        let _ = fs::remove_dir(mp_path);
    }
    if let Some(pid) = rec.fuse_pid {
        let _ = send_verified_signal(pid, rec.proc_starttime, libc::SIGTERM);
    }
    if let Some(lease_id) = rec.lease_id
        && !rec.ipc_dir.is_empty()
    {
        release_cache_lease(Path::new(&rec.ipc_dir), lease_id);
    }
}

fn parse_terrane_record_json(val: &Value) -> TerraneMountRecord {
    TerraneMountRecord {
        ipc_dir: val
            .get("ipcDir")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        lease_id: val.get("leaseId").and_then(Value::as_u64),
        fuse_pid: val
            .get("fusePid")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok()),
        proc_starttime: val.get("procStarttime").and_then(Value::as_u64),
        fuse_mount: val
            .get("fuseMount")
            .and_then(Value::as_str)
            .map(str::to_string),
    }
}

fn release_terrane_lease_record(id: u64, att_name: &str) {
    let path = terrane_leases_dir(id).join(format!("{att_name}.json"));
    if let Ok(raw) = fs::read_to_string(&path)
        && let Ok(val) = serde_json::from_str::<Value>(&raw)
    {
        teardown_terrane_record(&parse_terrane_record_json(&val));
    }
    let _ = fs::remove_file(&path);
}

fn release_all_terrane_leases(id: u64) {
    let dir = terrane_leases_dir(id);
    if let Ok(entries) = fs::read_dir(&dir) {
        for entry in entries.flatten() {
            if let Ok(raw) = fs::read_to_string(entry.path())
                && let Ok(val) = serde_json::from_str::<Value>(&raw)
            {
                teardown_terrane_record(&parse_terrane_record_json(&val));
            }
        }
    }
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(terrane_fuse_dir(id));
}

fn make_tree_writable_for_remove(root: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(meta) = fs::symlink_metadata(&p)
                && meta.file_type().is_dir()
            {
                stack.push(p);
            }
        }
    }
}

fn prune_terrane_staged_dirs(id: u64, att_name: &str, keep_name: Option<&str>) {
    let trees_root = PathBuf::from(sandbox_dir(id)).join("terrane-trees");
    let prefix = format!("{att_name}-");
    let Ok(entries) = fs::read_dir(&trees_root) else {
        return;
    };
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        if !name_str.starts_with(&prefix) {
            continue;
        }
        if let Some(keep) = keep_name
            && (name_str == keep || name_str == format!("{keep}.trnindex"))
        {
            continue;
        }
        let path = entry.path();
        if path.is_dir() {
            make_tree_writable_for_remove(&path);
            let _ = fs::remove_dir_all(&path);
        } else {
            let _ = fs::remove_file(&path);
        }
    }
}
