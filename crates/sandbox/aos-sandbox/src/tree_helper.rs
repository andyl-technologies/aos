//! Sanitized workspace seeding, immutable exports, and host export views (`aos-sbx-tree`).
//!
//! Stateless and idempotent: every verb takes `--id=ID` (plus `--name=NAME` for
//! exports and views). Implements the node-sanitization rules proved in
//! `Sandbox.Tree`:
//!
//! - `seed`: unpacks a NAR stream from stdin (reading JSON job from `AOS_SBX_JOB`)
//!   into `work/` using `openat(O_CREAT | O_EXCL | O_NOFOLLOW)`, enforcing
//!   [`aos_sandbox_core::tree::valid_entry`] and [`aos_sandbox_core::tree::seed_mode`].
//! - `export`: walks `work/<subpath>` exclusively through directory FDs with
//!   `O_NOFOLLOW` so guest symlinks cannot escape `work/`, applies
//!   [`aos_sandbox_core::tree::export_node`] (dropping devices, FIFOs, and
//!   sockets, stripping setuid/write bits to `0555`/`0444`), reflink-copies
//!   regular files via `FICLONE`, and atomically commits `.NAME.tmp -> NAME`.
//! - `export-delete`: unmounts any active host views for `(id, name)`, restores
//!   write bits on `exports/NAME` directories, and deletes the export.
//! - `view`: bind-mounts `exports/NAME` read-only with `nosuid,nodev,noexec`
//!   inside a `0700` owner-only directory at [`aos_sandbox_core::layout::view`]
//!   and prints the mounted path on stdout.

use std::ffi::{CString, OsStr};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use aos_sandbox_core::alloc::{UID_SPAN, host_uid};
use aos_sandbox_core::layout::{Item, RUN_ROOT, sandbox_dir, view};
use aos_sandbox_core::text::valid_name;
use aos_sandbox_core::tree::{Copied, Node, export_node, seed_mode, valid_entry};
use serde_json::Value;

use crate::nar::{read_padding, read_str};
use crate::rootfs::{parse_helper_args, read_stdin_json};
use crate::sys::{create_idmap_userns, lookup_user, mount_idmapped_bind};

const MAX_NAR_TOKEN_BYTES: usize = 64 * 1024;
const MAX_TREE_DEPTH: usize = 128;
const FICLONE: libc::Ioctl = 0x4004_9409;

/// Runs the `aos-sbx-tree` CLI helper.
///
/// # Errors
/// Returns `(exit_code, message)` where exit code `2` indicates a malformed
/// invocation or job and `1` indicates a filesystem or NAR failure.
pub fn run_tree_helper(args: &[String]) -> Result<(), (i32, String)> {
    let parsed = parse_helper_args(args)?;

    match parsed.verb.as_str() {
        "seed" => {
            let job_raw = std::env::var("AOS_SBX_JOB")
                .map_err(|_| (2, "missing AOS_SBX_JOB env var".to_string()))?;
            let job: Value = serde_json::from_str(&job_raw)
                .map_err(|e| (2, format!("invalid AOS_SBX_JOB json: {e}")))?;
            let user = job.get("user").and_then(Value::as_u64).unwrap_or(0) as u32;
            let group = job.get("group").and_then(Value::as_u64).unwrap_or(0) as u32;
            let work_dir = PathBuf::from(Item::Work.path(parsed.id));
            let mut stdin = io::stdin().lock();
            unpack_nar_into_dir(&mut stdin, &work_dir, user, group)
                .map_err(|e| (1, format!("unpack seed NAR: {e}")))
        }
        "export" => {
            let name = parsed
                .name
                .ok_or_else(|| (2, "missing --name".to_string()))?;
            let job = read_stdin_json()?;
            let subpath = job.get("subpath").and_then(Value::as_str).unwrap_or("");
            cmd_export(parsed.id, &name, subpath)
        }
        "export-delete" => {
            let name = parsed
                .name
                .ok_or_else(|| (2, "missing --name".to_string()))?;
            let _ = read_stdin_json();
            cmd_export_delete(parsed.id, &name)
        }
        "view" => {
            let name = parsed
                .name
                .ok_or_else(|| (2, "missing --name".to_string()))?;
            let job = read_stdin_json()?;
            let owner = job
                .get("owner")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| (2, "missing job.owner".to_string()))?;
            let slot = job.get("slot").and_then(Value::as_u64);
            let uid_base = job.get("uidBase").and_then(Value::as_u64);
            let view_path = cmd_view(parsed.id, &name, owner, slot, uid_base)?;
            println!("{view_path}");
            Ok(())
        }
        unknown => Err((2, format!("unknown verb `{unknown}`"))),
    }
}

/// Unpacks a NAR archive stream into `dest_dir` with `openat(O_CREAT | O_EXCL | O_NOFOLLOW)`.
///
/// Sets ownership on every created file, symlink, and subdirectory to `(user, group)`
/// and file modes according to [`seed_mode`].
///
/// # Errors
/// Returns an I/O error on invalid NAR syntax, illegal entry names, path collisions,
/// or filesystem errors.
pub fn unpack_nar_into_dir(
    reader: &mut impl Read,
    dest_dir: &Path,
    user: u32,
    group: u32,
) -> io::Result<()> {
    fs::create_dir_all(dest_dir)?;
    let magic = read_str(reader, 32)?;
    if magic != b"nix-archive-1" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid NAR header magic",
        ));
    }

    let root_fd = open_dir_nofollow(dest_dir)?;
    expect_token(reader, b"(")?;
    expect_token(reader, b"type")?;
    let kind = read_str(reader, 32)?;

    match kind.as_slice() {
        b"directory" => unpack_directory_entries(reader, &root_fd, user, group, 0)?,
        b"regular" => unpack_regular_file(reader, &root_fd, "seed", user, group)?,
        b"symlink" => unpack_symlink(reader, &root_fd, "seed", user, group)?,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unknown top-level NAR node type",
            ));
        }
    }

    Ok(())
}

/// Exports `src_root/<subpath>` into a freshly built immutable sanitized directory `dst_dir`.
///
/// Uses directory-FD traversal with `O_NOFOLLOW` so symlinks inside `src_root`
/// cannot escape, drops devices/FIFOs/sockets via [`export_node`], strips
/// setuid/write bits to `0555`/`0444`, and uses `FICLONE` reflinks for files.
///
/// # Errors
/// Returns an I/O error if `subpath` escapes `src_root`, does not exist, or copying fails.
pub fn export_sanitized_tree(src_root: &Path, subpath: &str, dst_dir: &Path) -> io::Result<()> {
    let mut cur_fd = open_dir_nofollow(src_root)?;
    for comp in parse_relative_subpath(subpath)? {
        let next = openat_dir_nofollow(&cur_fd, &comp)?;
        cur_fd = next;
    }

    fs::create_dir_all(dst_dir)?;
    let dst_fd = open_dir_nofollow(dst_dir)?;
    copy_dir_sanitized(&cur_fd, &dst_fd, 0)?;

    // Seal root export directory read-only (`0555`) after all children are populated.
    // SAFETY: `dst_fd` is a valid open directory file descriptor.
    if unsafe { libc::fchmod(dst_fd.as_raw_fd(), 0o555) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Splits and validates a relative export subpath (no leading `/`, no `..`, no NUL).
///
/// # Errors
/// Returns `InvalidInput` if any path component is unsafe.
pub fn parse_relative_subpath(subpath: &str) -> io::Result<Vec<String>> {
    let trimmed = subpath.trim();
    if trimmed.is_empty() || trimmed == "." {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "export subpath must be relative",
        ));
    }
    let mut out = Vec::new();
    for part in trimmed.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if !valid_entry(part) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid subpath component `{part}`"),
            ));
        }
        out.push(part.to_string());
    }
    Ok(out)
}

fn cmd_export(id: u64, name: &str, subpath: &str) -> Result<(), (i32, String)> {
    if !valid_name(name) {
        return Err((2, format!("invalid export name `{name}`")));
    }

    let exports_dir = PathBuf::from(sandbox_dir(id)).join("exports");
    fs::create_dir_all(&exports_dir).map_err(|e| (1, format!("mkdir exports: {e}")))?;

    let final_dir = PathBuf::from(Item::Exported(name).path(id));
    if final_dir.exists() {
        return Err((1, format!("export `{name}` already exists")));
    }

    let tmp_dir = exports_dir.join(format!(".{name}.tmp"));
    if tmp_dir.exists() {
        make_tree_writable(&tmp_dir);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    let work_dir = PathBuf::from(Item::Work.path(id));
    if let Err(err) = export_sanitized_tree(&work_dir, subpath, &tmp_dir) {
        make_tree_writable(&tmp_dir);
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err((1, format!("export `{name}`: {err}")));
    }

    fs::rename(&tmp_dir, &final_dir).map_err(|e| {
        make_tree_writable(&tmp_dir);
        let _ = fs::remove_dir_all(&tmp_dir);
        (1, format!("commit export `{name}`: {e}"))
    })?;

    Ok(())
}

fn cmd_export_delete(id: u64, name: &str) -> Result<(), (i32, String)> {
    if !valid_name(name) {
        return Err((2, format!("invalid export name `{name}`")));
    }

    unmount_views_for_export(id, name);

    let export_dir = PathBuf::from(Item::Exported(name).path(id));
    if export_dir.exists() {
        make_tree_writable(&export_dir);
        fs::remove_dir_all(&export_dir).map_err(|e| (1, format!("delete export `{name}`: {e}")))?;
    }
    Ok(())
}

fn cmd_view(
    id: u64,
    name: &str,
    owner: u32,
    slot: Option<u64>,
    uid_base: Option<u64>,
) -> Result<String, (i32, String)> {
    if !valid_name(name) {
        return Err((2, format!("invalid export name `{name}`")));
    }

    let export_dir = PathBuf::from(Item::Exported(name).path(id));
    if !export_dir.is_dir() {
        return Err((1, format!("export `{name}` not found")));
    }

    let owner_gid = lookup_user(owner).map(|(_, g, _)| g).unwrap_or(0);
    let views_root = PathBuf::from(RUN_ROOT).join("views");
    let owner_dir = views_root.join(owner.to_string());
    let sbx_dir = owner_dir.join(id.to_string());
    let view_path = PathBuf::from(view(owner, id, name));

    fs::create_dir_all(&views_root).map_err(|e| (1, format!("mkdir views root: {e}")))?;
    let _ = fs::set_permissions(&views_root, fs::Permissions::from_mode(0o755));

    fs::create_dir_all(&owner_dir).map_err(|e| (1, format!("mkdir owner views dir: {e}")))?;
    chown_path(&owner_dir, owner, owner_gid).map_err(|e| (1, format!("chown owner dir: {e}")))?;
    fs::set_permissions(&owner_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| (1, format!("chmod owner dir: {e}")))?;

    fs::create_dir_all(&sbx_dir).map_err(|e| (1, format!("mkdir sandbox views dir: {e}")))?;
    chown_path(&sbx_dir, owner, owner_gid).map_err(|e| (1, format!("chown sbx dir: {e}")))?;
    fs::set_permissions(&sbx_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| (1, format!("chmod sbx dir: {e}")))?;

    fs::create_dir_all(&view_path).map_err(|e| (1, format!("mkdir view dir: {e}")))?;

    if !is_path_mounted(&view_path) {
        let userns = match (slot, uid_base) {
            (Some(s), Some(base)) => Some(
                create_idmap_userns(host_uid(base, s, 0), UID_SPAN)
                    .map_err(|e| (1, format!("create view idmap userns: {e}")))?,
            ),
            _ => None,
        };
        mount_idmapped_bind(
            &export_dir,
            &view_path,
            userns.as_ref().map(AsFd::as_fd),
            true,
            true,
            true,
            false,
        )
        .map_err(|e| (1, format!("mount noexec view: {e}")))?;
    }

    Ok(view_path.to_string_lossy().into_owned())
}

fn unmount_views_for_export(id: u64, name: &str) {
    let suffix = format!("/{id}/{name}");
    let prefix = format!("{RUN_ROOT}/views/");
    let Ok(mountinfo) = fs::read_to_string("/proc/self/mountinfo") else {
        return;
    };
    for line in mountinfo.lines() {
        let Some(mp) = line.split(' ').nth(4) else {
            continue;
        };
        if mp.starts_with(&prefix) && mp.ends_with(&suffix) {
            if let Ok(c_mp) = CString::new(mp) {
                // SAFETY: Lazy-unmounting a host export view before export deletion.
                unsafe {
                    let _ = libc::umount2(c_mp.as_ptr(), libc::MNT_DETACH);
                }
            }
            let _ = fs::remove_dir(mp);
        }
    }
}

fn is_path_mounted(path: &Path) -> bool {
    let target = path.to_string_lossy();
    let Ok(mountinfo) = fs::read_to_string("/proc/self/mountinfo") else {
        return false;
    };
    mountinfo
        .lines()
        .any(|line| line.split(' ').nth(4) == Some(target.as_ref()))
}

fn make_tree_writable(root: &Path) {
    let Ok(meta) = fs::symlink_metadata(root) else {
        return;
    };
    if !meta.file_type().is_dir() {
        return;
    }
    let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o700));
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(em) = fs::symlink_metadata(&p)
                && em.file_type().is_dir()
            {
                make_tree_writable(&p);
            }
        }
    }
}

fn unpack_directory_entries(
    reader: &mut impl Read,
    dir_fd: &OwnedFd,
    user: u32,
    group: u32,
    depth: usize,
) -> io::Result<()> {
    if depth >= MAX_TREE_DEPTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "NAR directory nesting exceeds limit",
        ));
    }

    let mut prev_name: Option<String> = None;
    loop {
        let tok = read_str(reader, 32)?;
        if tok == b")" {
            return Ok(());
        }
        if tok != b"entry" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected NAR `entry` or `)`",
            ));
        }

        expect_token(reader, b"(")?;
        expect_token(reader, b"name")?;
        let name_bytes = read_str(reader, 4096)?;
        let name = String::from_utf8(name_bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 NAR entry name"))?;
        if !valid_entry(&name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("illegal NAR entry name `{name}`"),
            ));
        }
        if let Some(prev) = &prev_name
            && name <= *prev
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("NAR entries out of order or duplicate at `{name}`"),
            ));
        }
        prev_name = Some(name.clone());

        expect_token(reader, b"node")?;
        expect_token(reader, b"(")?;
        expect_token(reader, b"type")?;
        let kind = read_str(reader, 32)?;
        match kind.as_slice() {
            b"directory" => {
                let c_name = CString::new(name.as_str()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "NUL in entry name")
                })?;
                // SAFETY: Creating a child directory strictly inside `dir_fd`.
                if unsafe { libc::mkdirat(dir_fd.as_raw_fd(), c_name.as_ptr(), 0o755) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                let child_fd = openat_dir_nofollow(dir_fd, &name)?;
                // SAFETY: Setting ownership on freshly created child directory FD.
                let _ = unsafe { libc::fchown(child_fd.as_raw_fd(), user, group) };
                unpack_directory_entries(reader, &child_fd, user, group, depth + 1)?;
            }
            b"regular" => unpack_regular_file(reader, dir_fd, &name, user, group)?,
            b"symlink" => unpack_symlink(reader, dir_fd, &name, user, group)?,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unknown NAR node type",
                ));
            }
        }
        expect_token(reader, b")")?;
    }
}

fn unpack_regular_file(
    reader: &mut impl Read,
    dir_fd: &OwnedFd,
    name: &str,
    user: u32,
    group: u32,
) -> io::Result<()> {
    let mut tok = read_str(reader, 32)?;
    let mut is_exec = false;
    if tok == b"executable" {
        let empty = read_str(reader, 16)?;
        if !empty.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "NAR executable marker must be empty string",
            ));
        }
        is_exec = true;
        tok = read_str(reader, 32)?;
    }
    if tok != b"contents" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected NAR `contents`",
        ));
    }

    let mut len_buf = [0u8; 8];
    reader.read_exact(&mut len_buf)?;
    let len = u64::from_le_bytes(len_buf);

    let mode = seed_mode(is_exec);
    let c_name = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in file name"))?;
    // SAFETY: Creating a new regular file strictly inside `dir_fd` with `O_CREAT | O_EXCL | O_NOFOLLOW`.
    let fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `openat` returned a valid newly opened file descriptor.
    let mut file = unsafe { File::from_raw_fd(fd) };

    let mut remaining = len;
    let mut buf = [0u8; 65_536];
    while remaining > 0 {
        let chunk = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        reader.read_exact(&mut buf[..chunk])?;
        file.write_all(&buf[..chunk])?;
        remaining -= chunk as u64;
    }
    read_padding(reader, len)?;

    // SAFETY: Applying `fchmod` and `fchown` directly to our open file descriptor.
    unsafe {
        if libc::fchmod(file.as_raw_fd(), mode) != 0 {
            return Err(io::Error::last_os_error());
        }
        let _ = libc::fchown(file.as_raw_fd(), user, group);
    }

    expect_token(reader, b")")
}

fn unpack_symlink(
    reader: &mut impl Read,
    dir_fd: &OwnedFd,
    name: &str,
    user: u32,
    group: u32,
) -> io::Result<()> {
    expect_token(reader, b"target")?;
    let target_bytes = read_str(reader, MAX_NAR_TOKEN_BYTES)?;
    let c_target = CString::new(target_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "NUL in symlink target"))?;
    let c_name = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in symlink name"))?;

    // SAFETY: Creating symlink strictly inside `dir_fd` and chowning without following.
    unsafe {
        if libc::symlinkat(c_target.as_ptr(), dir_fd.as_raw_fd(), c_name.as_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        let _ = libc::fchownat(
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            user,
            group,
            libc::AT_SYMLINK_NOFOLLOW,
        );
    }

    expect_token(reader, b")")
}

fn expect_token(reader: &mut impl Read, expected: &[u8]) -> io::Result<()> {
    let tok = read_str(reader, 32)?;
    if tok != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "expected NAR token `{}`, got `{}`",
                String::from_utf8_lossy(expected),
                String::from_utf8_lossy(&tok)
            ),
        ));
    }
    Ok(())
}

fn copy_dir_sanitized(src_fd: &OwnedFd, dst_fd: &OwnedFd, depth: usize) -> io::Result<()> {
    if depth >= MAX_TREE_DEPTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "export directory nesting exceeds limit",
        ));
    }

    let names = list_dir_fd_names(src_fd)?;
    for name in names {
        let Some(name_str) = OsStr::from_bytes(&name).to_str() else {
            continue;
        };
        if !valid_entry(name_str) {
            continue;
        }
        let c_name = CString::new(name.as_slice())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in name"))?;

        let st = fstatat_nofollow(src_fd, &c_name)?;
        let node = classify_stat_node(st.st_mode);
        let Some(copied) = export_node(node) else {
            // Devices, FIFOs, and sockets are silently dropped (`Sandbox.Tree.exportNode`).
            continue;
        };

        match copied {
            Copied::Directory(mode) => {
                // SAFETY: Creating writable child directory in `dst_fd` while populating.
                if unsafe { libc::mkdirat(dst_fd.as_raw_fd(), c_name.as_ptr(), 0o700) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                let src_child = openat_dir_nofollow(src_fd, name_str)?;
                let dst_child = openat_dir_nofollow(dst_fd, name_str)?;
                copy_dir_sanitized(&src_child, &dst_child, depth + 1)?;
                // Preserve owner IDs and mtime (`Sandbox.Tree` §Export) before sealing read-only.
                // SAFETY: `dst_child` is a valid open directory FD.
                let _ = unsafe { libc::fchown(dst_child.as_raw_fd(), st.st_uid, st.st_gid) };
                let times = [
                    libc::timespec {
                        tv_sec: st.st_atime,
                        tv_nsec: st.st_atime_nsec,
                    },
                    libc::timespec {
                        tv_sec: st.st_mtime,
                        tv_nsec: st.st_mtime_nsec,
                    },
                ];
                // SAFETY: `dst_child` is a valid open directory FD and `times` has 2 elements.
                let _ = unsafe { libc::futimens(dst_child.as_raw_fd(), times.as_ptr()) };
                // SAFETY: Sealing child directory read-only (`0555`) bottom-up.
                if unsafe { libc::fchmod(dst_child.as_raw_fd(), mode) } != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Copied::File(mode) => {
                copy_file_sanitized(src_fd, dst_fd, &c_name, &st, mode)?;
            }
            Copied::Symlink => {
                let target = readlinkat_bytes(src_fd, &c_name)?;
                let c_target = CString::new(target).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "NUL in symlink target")
                })?;
                // SAFETY: Creating verbatim symlink strictly inside `dst_fd`.
                if unsafe {
                    libc::symlinkat(c_target.as_ptr(), dst_fd.as_raw_fd(), c_name.as_ptr())
                } != 0
                {
                    return Err(io::Error::last_os_error());
                }
                // Preserve symlink owner IDs and timestamps without following the link.
                // SAFETY: `dst_fd` is a valid directory FD and `c_name` is NUL-terminated.
                let _ = unsafe {
                    libc::fchownat(
                        dst_fd.as_raw_fd(),
                        c_name.as_ptr(),
                        st.st_uid,
                        st.st_gid,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                };
                let times = [
                    libc::timespec {
                        tv_sec: st.st_atime,
                        tv_nsec: st.st_atime_nsec,
                    },
                    libc::timespec {
                        tv_sec: st.st_mtime,
                        tv_nsec: st.st_mtime_nsec,
                    },
                ];
                // SAFETY: `dst_fd` is a valid directory FD and `times` has 2 elements.
                let _ = unsafe {
                    libc::utimensat(
                        dst_fd.as_raw_fd(),
                        c_name.as_ptr(),
                        times.as_ptr(),
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                };
            }
        }
    }

    Ok(())
}

fn copy_file_sanitized(
    src_dir: &OwnedFd,
    dst_dir: &OwnedFd,
    c_name: &CString,
    st: &libc::stat,
    mode: u32,
) -> io::Result<()> {
    // SAFETY: Opening source regular file strictly relative to `src_dir` with `O_NOFOLLOW`.
    let sfd = unsafe {
        libc::openat(
            src_dir.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if sfd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Valid newly opened read-only FD.
    let mut src_file = unsafe { File::from_raw_fd(sfd) };

    // SAFETY: Creating destination file exclusively with writable mode before sealing.
    let dfd = unsafe {
        libc::openat(
            dst_dir.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if dfd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Valid newly opened write-only FD.
    let mut dst_file = unsafe { File::from_raw_fd(dfd) };

    // SAFETY: Attempting XFS `FICLONE` reflink copy; falling back to byte copy if unsupported.
    let rc = unsafe { libc::ioctl(dst_file.as_raw_fd(), FICLONE, src_file.as_raw_fd()) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::EOPNOTSUPP | libc::EXDEV | libc::EINVAL | libc::ENOTTY)
        ) {
            io::copy(&mut src_file, &mut dst_file)?;
        } else {
            return Err(err);
        }
    }

    // Preserve owner IDs and modification time (`Sandbox.Tree` §Export).
    // SAFETY: `dst_file` is a valid open file descriptor.
    let _ = unsafe { libc::fchown(dst_file.as_raw_fd(), st.st_uid, st.st_gid) };
    let times = [
        libc::timespec {
            tv_sec: st.st_atime,
            tv_nsec: st.st_atime_nsec,
        },
        libc::timespec {
            tv_sec: st.st_mtime,
            tv_nsec: st.st_mtime_nsec,
        },
    ];
    // SAFETY: `dst_file` is a valid open file descriptor and `times` has 2 elements.
    let _ = unsafe { libc::futimens(dst_file.as_raw_fd(), times.as_ptr()) };

    // SAFETY: Sealing destination file to sanitized mode (`0555` or `0444`).
    if unsafe { libc::fchmod(dst_file.as_raw_fd(), mode) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn classify_stat_node(st_mode: libc::mode_t) -> Node {
    match st_mode & libc::S_IFMT {
        libc::S_IFDIR => Node::Directory,
        libc::S_IFREG => Node::File(st_mode & 0o7777),
        libc::S_IFLNK => Node::Symlink,
        libc::S_IFBLK | libc::S_IFCHR => Node::Device,
        libc::S_IFIFO => Node::Fifo,
        libc::S_IFSOCK => Node::Socket,
        _ => Node::Device,
    }
}

fn open_dir_nofollow(path: &Path) -> io::Result<OwnedFd> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
    // SAFETY: Opening directory path with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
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

fn openat_dir_nofollow(dir_fd: &OwnedFd, name: &str) -> io::Result<OwnedFd> {
    let c_name = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in dir name"))?;
    // SAFETY: Opening child directory strictly under `dir_fd` without following symlinks.
    let fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Valid newly opened child directory FD.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn fstatat_nofollow(dir_fd: &OwnedFd, c_name: &CString) -> io::Result<libc::stat> {
    // SAFETY: Zero-initialized `libc::stat` populated by `fstatat(AT_SYMLINK_NOFOLLOW)`.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            &raw mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st)
}

fn readlinkat_bytes(dir_fd: &OwnedFd, c_name: &CString) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; 4096];
    loop {
        // SAFETY: Reading symlink target relative to `dir_fd` into valid `buf`.
        let n = unsafe {
            libc::readlinkat(
                dir_fd.as_raw_fd(),
                c_name.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let len = usize::try_from(n).unwrap_or(0);
        if len < buf.len() {
            buf.truncate(len);
            return Ok(buf);
        }
        if buf.len() >= MAX_NAR_TOKEN_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "symlink target exceeds limit",
            ));
        }
        buf.resize(buf.len() * 2, 0);
    }
}

fn list_dir_fd_names(dir_fd: &OwnedFd) -> io::Result<Vec<Vec<u8>>> {
    // Duplicate `dir_fd` because `fdopendir`/`closedir` takes ownership of its FD.
    // SAFETY: `fcntl(F_DUPFD_CLOEXEC)` returns a fresh duplicate FD.
    let dup = unsafe { libc::fcntl(dir_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Resetting offset to 0 before `fdopendir`.
    unsafe {
        let _ = libc::lseek(dup, 0, libc::SEEK_SET);
    }
    // SAFETY: `fdopendir` takes ownership of `dup`.
    let dirp = unsafe { libc::fdopendir(dup) };
    if dirp.is_null() {
        // SAFETY: Closing `dup` since `fdopendir` failed.
        unsafe { libc::close(dup) };
        return Err(io::Error::last_os_error());
    }

    let mut names = Vec::new();
    loop {
        // SAFETY: Standard POSIX `readdir` iteration on valid `DIR*`.
        let entry = unsafe { libc::readdir(dirp) };
        if entry.is_null() {
            break;
        }
        // SAFETY: `d_name` is a NUL-terminated entry name inside `entry`.
        let bytes = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()).to_bytes() };
        if bytes != b"." && bytes != b".." {
            names.push(bytes.to_vec());
        }
    }
    // SAFETY: Releasing `DIR*` and its owned duplicate FD.
    unsafe { libc::closedir(dirp) };
    names.sort();
    Ok(names)
}

fn chown_path(path: &Path, uid: u32, gid: u32) -> io::Result<()> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
    // SAFETY: Valid NUL-terminated path passed to `chown`.
    if unsafe { libc::chown(c_path.as_ptr(), uid, gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
