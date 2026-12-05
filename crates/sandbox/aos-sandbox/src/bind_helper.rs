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
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use aos_sandbox_core::alloc::{UID_SPAN, host_uid};
use aos_sandbox_core::attach::{Access, AttachStep, Mounted, reconcile};
use aos_sandbox_core::layout::{Item, Runtime};
use aos_sandbox_core::spec::{AttachSource, Attachment};
use serde_json::Value;

use crate::rootfs::{parse_helper_args, read_stdin_json};
use crate::sys::{create_idmap_userns, create_pipe, recv_msg_with_fds, send_msg_with_fds};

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

    Ok(BindSyncJob {
        owner: OwnerCreds { uid, gid, groups },
        user,
        group,
        slot,
        uid_base,
        attach_roots,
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
        let stack_ro = mounted_stacks.get(&att.name).map(Vec::as_slice).unwrap_or(&[]);
        sync_one_attachment(&mnt_dir, job, uid_first, att, stack_ro)?;
    }

    // Remove mounts that are no longer present in `spec.attachments` (popping any crash-stacked layers).
    for (stale, layers) in &mounted_stacks {
        if !desired_names.contains(stale) {
            for _ in 0..layers.len().max(1) {
                unmount_attachment(&mnt_dir, stale);
            }
        }
    }

    Ok(())
}

fn cmd_down(id: u64) -> Result<(), (i32, String)> {
    let mnt_dir = PathBuf::from(Runtime::Mnt.path(id));
    if !mnt_dir.exists() {
        return Ok(());
    }
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    for (name, layers) in parse_mounted_attachment_stacks(&mountinfo, &mnt_dir) {
        for _ in 0..layers.len().max(1) {
            unmount_attachment(&mnt_dir, &name);
        }
    }
    Ok(())
}

fn sync_one_attachment(
    mnt_dir: &Path,
    job: &BindSyncJob,
    uid_first: u64,
    att: &Attachment,
    stack_ro: &[bool],
) -> Result<(), (i32, String)> {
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
            (fd, is_dir, !att.write, ns)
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
            (fd, true, true, ns)
        }
        AttachSource::Terrane { .. } => {
            return Err((
                1,
                "Terrane attachments are enabled by the Terrane runtime bridge".to_string(),
            ));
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
        return Ok(());
    }

    let tree_fd =
        clone_and_configure_mount(src_fd.as_fd(), userns_fd.as_fd(), read_only, att.noexec)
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
    // SAFETY: Permanently dropping supplementary groups, GID, and UID to owner.
    unsafe {
        let _ = libc::setgroups(owner.groups.len(), owner.groups.as_ptr());
        if libc::setgid(owner.gid) != 0 || libc::setuid(owner.uid) != 0 {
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
    userns_fd: BorrowedFd<'_>,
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

    let mut attr_set = MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_IDMAP;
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
        userns_fd: u64::try_from(userns_fd.as_raw_fd()).unwrap_or(0),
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
