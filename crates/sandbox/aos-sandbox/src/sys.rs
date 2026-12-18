//! Narrow, audited Linux syscall wrappers for `aos-sandbox`.
//!
//! Every `unsafe` call is isolated here with explicit `// SAFETY:` invariants.

use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use aos_sandbox_core::init_proto::Descriptor;

/// Kernel `SO_PEERCRED` identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    /// Process ID.
    pub pid: u32,
    /// Effective user ID.
    pub uid: u32,
    /// Effective group ID.
    pub gid: u32,
}

/// Reads `SO_PEERCRED` from a connected Unix domain socket.
///
/// # Errors
/// Returns an I/O error if `getsockopt(SO_PEERCRED)` fails.
pub fn peer_cred(fd: BorrowedFd<'_>) -> io::Result<PeerCred> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` is a valid `libc::ucred` writable for `len` bytes.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(PeerCred {
        pid: u32::try_from(cred.pid).unwrap_or(0),
        uid: cred.uid,
        gid: cred.gid,
    })
}

/// Looks up a host user's home directory, primary GID, and supplementary groups.
///
/// # Errors
/// Returns an I/O error if the UID is not present in the host user database.
pub fn lookup_user(uid: u32) -> io::Result<(String, u32, Vec<u32>)> {
    let mut buf = vec![0 as libc::c_char; 16_384];
    let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut result: *mut libc::passwd = std::ptr::null_mut();

    // SAFETY: `pwd` and `buf` are valid buffers passed to POSIX `getpwuid_r`.
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            pwd.as_mut_ptr(),
            buf.as_mut_ptr(),
            buf.len(),
            &raw mut result,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc));
    }
    if result.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("uid {uid} not found"),
        ));
    }

    // SAFETY: `result` is non-null, so `pwd` was initialized by `getpwuid_r`
    // and its pointers point into `buf`.
    let pwd = unsafe { pwd.assume_init() };
    // SAFETY: `pw_name` and `pw_dir` are NUL-terminated strings in `buf`.
    let name_cstr = unsafe { CStr::from_ptr(pwd.pw_name) };
    // SAFETY: `pw_dir` is a NUL-terminated string in `buf`.
    let dir_cstr = unsafe { CStr::from_ptr(pwd.pw_dir) };
    let home = dir_cstr.to_string_lossy().into_owned();
    let primary_gid = pwd.pw_gid;

    let mut ngroups: libc::c_int = 64;
    let mut groups = vec![0 as libc::gid_t; 64];
    loop {
        // SAFETY: `name_cstr` is NUL-terminated and `groups` has capacity `ngroups`.
        let n = unsafe {
            libc::getgrouplist(
                name_cstr.as_ptr(),
                primary_gid,
                groups.as_mut_ptr(),
                &raw mut ngroups,
            )
        };
        if n >= 0 {
            let count = usize::try_from(ngroups).unwrap_or(0);
            groups.truncate(count);
            break;
        }
        let needed = usize::try_from(ngroups)
            .unwrap_or(128)
            .max(groups.len() * 2);
        groups.resize(needed, 0);
    }

    Ok((home, primary_gid, groups))
}

/// Resolves a username to its UID via `getpwnam_r`.
///
/// # Errors
/// Returns an I/O error if the user does not exist.
pub fn lookup_uid_by_name(name: &str) -> io::Result<u32> {
    let cname = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in username"))?;
    let mut buf = vec![0 as libc::c_char; 16_384];
    let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut result: *mut libc::passwd = std::ptr::null_mut();

    // SAFETY: Valid buffers passed to POSIX `getpwnam_r`.
    let rc = unsafe {
        libc::getpwnam_r(
            cname.as_ptr(),
            pwd.as_mut_ptr(),
            buf.as_mut_ptr(),
            buf.len(),
            &raw mut result,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc));
    }
    if result.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("user `{name}` not found"),
        ));
    }
    // SAFETY: `result` is non-null, so `pwd` is initialized.
    let pwd = unsafe { pwd.assume_init() };
    Ok(pwd.pw_uid)
}

/// Resolves a host UID to its login username via `getpwuid_r`.
#[must_use]
pub fn lookup_username(uid: u32) -> Option<String> {
    let mut buf = vec![0 as libc::c_char; 16_384];
    let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut result: *mut libc::passwd = std::ptr::null_mut();

    // SAFETY: Valid buffers passed to POSIX `getpwuid_r`.
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            pwd.as_mut_ptr(),
            buf.as_mut_ptr(),
            buf.len(),
            &raw mut result,
        )
    };
    if rc != 0 || result.is_null() {
        return None;
    }
    // SAFETY: `result` is non-null, so `pwd` is initialized and `pw_name` points into `buf`.
    let pwd = unsafe { pwd.assume_init() };
    // SAFETY: `pw_name` is a NUL-terminated string inside `buf`.
    let name = unsafe { CStr::from_ptr(pwd.pw_name) };
    Some(name.to_string_lossy().into_owned())
}

/// Resolves a host GID to its group name via `getgrgid_r`.
#[must_use]
pub fn lookup_groupname(gid: u32) -> Option<String> {
    let mut buf = vec![0 as libc::c_char; 16_384];
    let mut grp = std::mem::MaybeUninit::<libc::group>::uninit();
    let mut result: *mut libc::group = std::ptr::null_mut();

    // SAFETY: Valid buffers passed to POSIX `getgrgid_r`.
    let rc = unsafe {
        libc::getgrgid_r(
            gid,
            grp.as_mut_ptr(),
            buf.as_mut_ptr(),
            buf.len(),
            &raw mut result,
        )
    };
    if rc != 0 || result.is_null() {
        return None;
    }
    // SAFETY: `result` is non-null, so `grp` is initialized and `gr_name` points into `buf`.
    let grp = unsafe { grp.assume_init() };
    // SAFETY: `gr_name` is a NUL-terminated string inside `buf`.
    let name = unsafe { CStr::from_ptr(grp.gr_name) };
    Some(name.to_string_lossy().into_owned())
}

/// Resolves a group name to its GID via `getgrnam_r`.
///
/// # Errors
/// Returns an I/O error if the group does not exist.
pub fn lookup_gid_by_name(name: &str) -> io::Result<u32> {
    let cname = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in group name"))?;
    let mut buf = vec![0 as libc::c_char; 16_384];
    let mut grp = std::mem::MaybeUninit::<libc::group>::uninit();
    let mut result: *mut libc::group = std::ptr::null_mut();

    // SAFETY: Valid buffers passed to POSIX `getgrnam_r`.
    let rc = unsafe {
        libc::getgrnam_r(
            cname.as_ptr(),
            grp.as_mut_ptr(),
            buf.as_mut_ptr(),
            buf.len(),
            &raw mut result,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc));
    }
    if result.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("group `{name}` not found"),
        ));
    }
    // SAFETY: `result` is non-null, so `grp` is initialized.
    let grp = unsafe { grp.assume_init() };
    Ok(grp.gr_gid)
}

/// Guard holding an active `flock(2)` lock on an open file.
#[derive(Debug)]
pub struct FileLock {
    _file: File,
}

impl FileLock {
    /// Acquires an exclusive blocking `flock` on `path`, creating it if missing.
    ///
    /// # Errors
    /// Returns an I/O error if opening or locking `path` fails.
    pub fn lock_exclusive(path: &Path) -> io::Result<Self> {
        Self::lock_with(path, libc::LOCK_EX)
    }

    /// Acquires a shared blocking `flock` on `path`, creating it if missing.
    ///
    /// # Errors
    /// Returns an I/O error if opening or locking `path` fails.
    pub fn lock_shared(path: &Path) -> io::Result<Self> {
        Self::lock_with(path, libc::LOCK_SH)
    }

    /// Acquires an exclusive lock on `path` only if its parent directory already exists.
    ///
    /// Returns `Ok(None)` when the parent directory does not exist, avoiding
    /// directory creation for nonexistent sandbox IDs before authorization.
    ///
    /// # Errors
    /// Returns an I/O error if opening or locking an existing directory's lock file fails.
    pub fn lock_existing_dir_exclusive(path: &Path) -> io::Result<Option<Self>> {
        Self::lock_existing_with(path, libc::LOCK_EX)
    }

    /// Acquires a shared lock on `path` only if its parent directory already exists.
    ///
    /// # Errors
    /// Returns an I/O error if opening or locking an existing directory's lock file fails.
    pub fn lock_existing_dir_shared(path: &Path) -> io::Result<Option<Self>> {
        Self::lock_existing_with(path, libc::LOCK_SH)
    }

    /// Returns whether an exclusive lock on `path` is currently held by another process.
    #[must_use]
    pub fn is_busy(path: &Path) -> bool {
        let Ok(file) = OpenOptions::new().read(true).open(path) else {
            return false;
        };
        // SAFETY: `file` is a valid open file descriptor.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) };
        if rc == 0 {
            // SAFETY: Releases the probe lock immediately.
            let _ = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
            false
        } else {
            io::Error::last_os_error().raw_os_error() == Some(libc::EWOULDBLOCK)
        }
    }

    fn lock_existing_with(path: &Path, op: libc::c_int) -> io::Result<Option<Self>> {
        if !path.parent().is_some_and(Path::is_dir) {
            return Ok(None);
        }
        let file = match OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
        {
            Ok(f) => f,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        loop {
            // SAFETY: `file` is a valid open file descriptor.
            let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
            if rc == 0 {
                return Ok(Some(Self { _file: file }));
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }

    fn lock_with(path: &Path, op: libc::c_int) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        loop {
            // SAFETY: `file` is a valid open file descriptor.
            let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
            if rc == 0 {
                return Ok(Self { _file: file });
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }
}

/// Atomically replaces `path` via write + fsync + rename + parent-dir fsync.
///
/// # Errors
/// Returns an I/O error on failure at any stage.
pub fn atomic_write_file(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no parent"))?;
    fs::create_dir_all(parent)?;

    let file_name = path
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid file name"))?;
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", std::process::id()));

    let mut tmp = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp_path)?;
    tmp.set_permissions(fs::Permissions::from_mode(mode))?;
    tmp.write_all(data)?;
    tmp.sync_all()?;
    drop(tmp);

    fs::rename(&tmp_path, path)?;
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Sends a message payload along with zero or more file descriptors over a Unix socket (`SCM_RIGHTS`).
///
/// # Errors
/// Returns an I/O error if `sendmsg` fails.
pub fn send_msg_with_fds(sock: BorrowedFd<'_>, data: &[u8], fds: &[RawFd]) -> io::Result<usize> {
    let mut iov = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    };

    let fds_bytes = std::mem::size_of_val(fds);
    let mut cmsg_buf = if fds.is_empty() {
        Vec::new()
    } else {
        // SAFETY: `CMSG_SPACE` is pure size arithmetic.
        let space = unsafe { libc::CMSG_SPACE(fds_bytes as u32) } as usize;
        vec![0u8; space]
    };

    // SAFETY: Zero-initialized `msghdr` populated with valid `iov` and optional `cmsg_buf`.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;

    if !fds.is_empty() {
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_buf.len();

        // SAFETY: `msg_control` is properly sized with `CMSG_SPACE`.
        let cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
        if !cmsg.is_null() {
            // SAFETY: `cmsg` points inside `cmsg_buf` with enough room for `fds`.
            unsafe {
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(fds_bytes as u32) as usize;
                std::ptr::copy_nonoverlapping(
                    fds.as_ptr().cast::<u8>(),
                    libc::CMSG_DATA(cmsg),
                    fds_bytes,
                );
            }
        }
    }

    loop {
        // SAFETY: `msg` and its pointed buffers remain valid for the duration of `sendmsg`.
        let n = unsafe { libc::sendmsg(sock.as_raw_fd(), &raw const msg, libc::MSG_NOSIGNAL) };
        if n >= 0 {
            return Ok(usize::try_from(n).unwrap_or(0));
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// Receives a message and up to `max_fds` file descriptors (`SCM_RIGHTS`) from a Unix socket.
///
/// When `max_fds == 0`, no ancillary buffer is provided, so the kernel discards
/// any unexpected file descriptors sent by an untrusted peer.
///
/// # Errors
/// Returns an I/O error if `recvmsg` fails.
pub fn recv_msg_with_fds(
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
        // SAFETY: `CMSG_SPACE` is pure arithmetic.
        let space = unsafe { libc::CMSG_SPACE(fds_bytes as u32) } as usize;
        vec![0u8; space]
    };

    // SAFETY: Zero-initialized `msghdr` with valid pointers.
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
                // SAFETY: Compute payload byte length safely.
                let header_len = unsafe { libc::CMSG_LEN(0) } as usize;
                if len >= header_len {
                    let count = (len - header_len) / std::mem::size_of::<RawFd>();
                    // SAFETY: `CMSG_DATA` points to `count` kernel-returned `RawFd` values.
                    let data_ptr = unsafe { libc::CMSG_DATA(cmsg) };
                    for idx in 0..count {
                        let mut raw_fd: RawFd = -1;
                        // SAFETY: Reading aligned `RawFd` via unaligned copy.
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
            // SAFETY: Advancing to next control message header.
            cmsg = unsafe { libc::CMSG_NXTHDR(&raw const msg, cmsg) };
        }
    }

    Ok((n, fds))
}

/// Inspects a file descriptor via `fstat` and `fstatfs` for [`aos_sandbox_core::init_proto::accept_pty`].
///
/// # Errors
/// Returns an I/O error if `fstat` or `fstatfs` fails.
pub fn inspect_descriptor(fd: BorrowedFd<'_>) -> io::Result<Descriptor> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `st` is a valid out-pointer for `fstat`.
    if unsafe { libc::fstat(fd.as_raw_fd(), st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstat` succeeded, initializing `st`.
    let st = unsafe { st.assume_init() };

    let mut sfs = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `sfs` is a valid out-pointer for `fstatfs`.
    if unsafe { libc::fstatfs(fd.as_raw_fd(), sfs.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstatfs` succeeded, initializing `sfs`.
    let sfs = unsafe { sfs.assume_init() };

    let character = (st.st_mode & libc::S_IFMT) == libc::S_IFCHR;
    let major = libc::major(st.st_rdev);
    let minor = libc::minor(st.st_rdev);
    #[allow(clippy::unnecessary_cast)]
    let magic = sfs.f_type as u64;

    Ok(Descriptor {
        character,
        major,
        minor,
        magic,
    })
}

/// Creates a user namespace FD mapping container IDs `0..count` to `uid_first..uid_first+count`.
///
/// The FD can be passed to `mount_setattr(MOUNT_ATTR_IDMAP)` and keeps the
/// mapping alive for the lifetime of the mount.
///
/// # Errors
/// Returns an I/O error if creating the helper user namespace or writing its ID maps fails.
pub fn create_idmap_userns(uid_first: u64, count: u64) -> io::Result<OwnedFd> {
    let (p_read, p_write) = create_pipe()?;
    let (c_read, c_write) = create_pipe()?;

    // SAFETY: Forking a short-lived helper child that only calls `unshare(CLONE_NEWUSER)` and `_exit`.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }

    if pid == 0 {
        drop(p_read);
        drop(c_write);
        // SAFETY: Creating a private user namespace in the child process.
        let rc = unsafe { libc::unshare(libc::CLONE_NEWUSER) };
        let status: u8 = if rc == 0 { 0 } else { 1 };
        // SAFETY: Writing 1-byte status to parent pipe.
        let _ = unsafe { libc::write(p_write.as_raw_fd(), (&raw const status).cast(), 1) };
        let mut ack = 0u8;
        // SAFETY: Waiting for parent to finish writing uid_map/gid_map and opening `/proc/pid/ns/user`.
        let _ = unsafe { libc::read(c_read.as_raw_fd(), (&raw mut ack).cast(), 1) };
        // SAFETY: Exiting child without running Rust destructors.
        unsafe { libc::_exit(i32::from(status)) };
    }

    drop(p_write);
    drop(c_read);

    let mut child_status = 1u8;
    // SAFETY: Reading 1 byte from child sync pipe.
    let n = unsafe { libc::read(p_read.as_raw_fd(), (&raw mut child_status).cast(), 1) };
    if n != 1 || child_status != 0 {
        drop(c_write);
        let _ = waitpid_reap(pid);
        return Err(io::Error::other("child unshare(CLONE_NEWUSER) failed"));
    }

    let map_line = format!("0 {uid_first} {count}\n");
    let uid_res = fs::write(format!("/proc/{pid}/uid_map"), &map_line);
    let gid_res = fs::write(format!("/proc/{pid}/gid_map"), &map_line);
    let ns_res = OpenOptions::new()
        .read(true)
        .open(format!("/proc/{pid}/ns/user"));

    drop(c_write);
    let _ = waitpid_reap(pid);

    uid_res?;
    gid_res?;
    let ns_file = ns_res?;
    Ok(OwnedFd::from(ns_file))
}

/// Creates a `pipe2(O_CLOEXEC)` pair of `(read_end, write_end)`.
///
/// # Errors
/// Returns an I/O error if `pipe2` fails.
pub fn create_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1i32; 2];
    // SAFETY: `fds` is a valid 2-element array for `pipe2`.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `pipe2` succeeded and returned two newly opened descriptors.
    unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
}

fn waitpid_reap(pid: libc::pid_t) -> io::Result<i32> {
    let mut status: i32 = 0;
    loop {
        // SAFETY: Valid `status` pointer for `waitpid`.
        let rc = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        if rc >= 0 {
            return Ok(status);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// Clones a mount tree via `open_tree(OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC)` and
/// applies optional ID-mapping and mount attributes before moving it onto `target`.
///
/// # Errors
/// Returns an I/O error if `open_tree`, `mount_setattr`, or `move_mount` fails.
pub fn mount_idmapped_bind(
    source: &Path,
    target: &Path,
    userns_fd: Option<BorrowedFd<'_>>,
    read_only: bool,
    nosuid_nodev: bool,
    noexec: bool,
    recursive: bool,
) -> io::Result<()> {
    mount_idmapped_bind_with_beneath(
        source,
        target,
        userns_fd,
        read_only,
        nosuid_nodev,
        noexec,
        recursive,
        false,
    )
}

/// Clones a mount tree via `open_tree(OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC)`,
/// applies optional ID-mapping and mount attributes, and attaches it onto
/// `target` (optionally beneath an existing mount via `MOVE_MOUNT_BENEATH`).
///
/// # Errors
/// Returns an I/O error if `open_tree`, `mount_setattr`, or `move_mount` fails.
#[allow(clippy::too_many_arguments)]
pub fn mount_idmapped_bind_with_beneath(
    source: &Path,
    target: &Path,
    userns_fd: Option<BorrowedFd<'_>>,
    read_only: bool,
    nosuid_nodev: bool,
    noexec: bool,
    recursive: bool,
    beneath: bool,
) -> io::Result<()> {
    let mut flags = libc::OPEN_TREE_CLONE | libc::OPEN_TREE_CLOEXEC;
    if recursive {
        flags |= libc::AT_RECURSIVE as u32;
    }

    let c_src = CString::new(source.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in source path"))?;
    // SAFETY: Raw Linux `open_tree` syscall with valid CString path.
    let tree_fd = unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            libc::AT_FDCWD,
            c_src.as_ptr(),
            flags as libc::c_uint,
        )
    };
    if tree_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `open_tree` returned a new valid detached mount FD.
    let tree = unsafe { OwnedFd::from_raw_fd(tree_fd as RawFd) };
    mount_idmapped_tree_fd(
        tree,
        target,
        userns_fd,
        read_only,
        nosuid_nodev,
        noexec,
        recursive,
        beneath,
    )
}

/// Clones a mount tree from an already-opened directory/file descriptor via
/// `open_tree(fd, "", AT_EMPTY_PATH | OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC)`,
/// applies optional ID-mapping and mount attributes, and moves it onto `target`.
///
/// # Errors
/// Returns an I/O error if `open_tree`, `mount_setattr`, or `move_mount` fails.
pub fn mount_idmapped_bind_fd(
    source_fd: BorrowedFd<'_>,
    target: &Path,
    userns_fd: Option<BorrowedFd<'_>>,
    read_only: bool,
    nosuid_nodev: bool,
    noexec: bool,
    recursive: bool,
) -> io::Result<()> {
    let mut flags = libc::OPEN_TREE_CLONE | libc::OPEN_TREE_CLOEXEC | (libc::AT_EMPTY_PATH as u32);
    if recursive {
        flags |= libc::AT_RECURSIVE as u32;
    }
    let empty = c"";
    // SAFETY: Raw Linux `open_tree` syscall with `AT_EMPTY_PATH` on a valid open FD.
    let tree_fd = unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            source_fd.as_raw_fd(),
            empty.as_ptr(),
            flags as libc::c_uint,
        )
    };
    if tree_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `open_tree` returned a new valid detached mount FD.
    let tree = unsafe { OwnedFd::from_raw_fd(tree_fd as RawFd) };
    mount_idmapped_tree_fd(
        tree,
        target,
        userns_fd,
        read_only,
        nosuid_nodev,
        noexec,
        recursive,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn mount_idmapped_tree_fd(
    tree: OwnedFd,
    target: &Path,
    userns_fd: Option<BorrowedFd<'_>>,
    read_only: bool,
    nosuid_nodev: bool,
    noexec: bool,
    recursive: bool,
    beneath: bool,
) -> io::Result<()> {
    let mut attr_set: u64 = 0;
    if read_only {
        attr_set |= 0x0000_0001; // MOUNT_ATTR_RDONLY
    }
    if nosuid_nodev {
        attr_set |= 0x0000_0002 | 0x0000_0004; // MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV
    }
    if noexec {
        attr_set |= 0x0000_0008; // MOUNT_ATTR_NOEXEC
    }
    let mut ns_fd_val: u64 = 0;
    if let Some(ns) = userns_fd {
        attr_set |= 0x0010_0000; // MOUNT_ATTR_IDMAP
        ns_fd_val = u64::try_from(ns.as_raw_fd()).unwrap_or(0);
    }

    if attr_set != 0 {
        #[repr(C)]
        struct MountAttr {
            attr_set: u64,
            attr_clr: u64,
            propagation: u64,
            userns_fd: u64,
        }

        let attr = MountAttr {
            attr_set,
            attr_clr: 0,
            propagation: 0,
            userns_fd: ns_fd_val,
        };
        let empty = c"";
        let set_flags = libc::AT_EMPTY_PATH | if recursive { libc::AT_RECURSIVE } else { 0 };
        // SAFETY: Valid `MountAttr` struct matching Linux `struct mount_attr` UAPI.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_mount_setattr,
                tree.as_raw_fd(),
                empty.as_ptr(),
                set_flags as libc::c_uint,
                &raw const attr,
                std::mem::size_of::<MountAttr>(),
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }

    move_mount_fd(tree.as_fd(), target, beneath)
}

/// Clones a mount tree via `open_tree(OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC)`,
/// applies optional ID-mapping and mount attributes, and attaches it directly
/// onto an already-opened verified target descriptor via
/// `move_mount(MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH)`.
///
/// # Errors
/// Returns an I/O error if `open_tree`, `mount_setattr`, or `move_mount` fails.
#[allow(clippy::too_many_arguments)]
pub fn mount_idmapped_bind_to_fd(
    source: &Path,
    target_fd: BorrowedFd<'_>,
    userns_fd: Option<BorrowedFd<'_>>,
    read_only: bool,
    nosuid_nodev: bool,
    noexec: bool,
    recursive: bool,
) -> io::Result<()> {
    let mut flags = libc::OPEN_TREE_CLONE | libc::OPEN_TREE_CLOEXEC;
    if recursive {
        flags |= libc::AT_RECURSIVE as u32;
    }

    let c_src = CString::new(source.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in source path"))?;
    // SAFETY: Raw Linux `open_tree` syscall with valid CString path.
    let tree_fd = unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            libc::AT_FDCWD,
            c_src.as_ptr(),
            flags as libc::c_uint,
        )
    };
    if tree_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `open_tree` returned a new valid detached mount FD.
    let tree = unsafe { OwnedFd::from_raw_fd(tree_fd as RawFd) };
    apply_mount_attrs(
        tree.as_fd(),
        userns_fd,
        read_only,
        nosuid_nodev,
        noexec,
        recursive,
    )?;
    move_mount_fd_to_fd(tree.as_fd(), target_fd, false)
}

fn apply_mount_attrs(
    tree_fd: BorrowedFd<'_>,
    userns_fd: Option<BorrowedFd<'_>>,
    read_only: bool,
    nosuid_nodev: bool,
    noexec: bool,
    recursive: bool,
) -> io::Result<()> {
    let mut attr_set: u64 = 0;
    if read_only {
        attr_set |= 0x0000_0001; // MOUNT_ATTR_RDONLY
    }
    if nosuid_nodev {
        attr_set |= 0x0000_0002 | 0x0000_0004; // MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV
    }
    if noexec {
        attr_set |= 0x0000_0008; // MOUNT_ATTR_NOEXEC
    }
    let mut ns_fd_val: u64 = 0;
    if let Some(ns) = userns_fd {
        attr_set |= 0x0010_0000; // MOUNT_ATTR_IDMAP
        ns_fd_val = u64::try_from(ns.as_raw_fd()).unwrap_or(0);
    }

    if attr_set != 0 {
        #[repr(C)]
        struct MountAttr {
            attr_set: u64,
            attr_clr: u64,
            propagation: u64,
            userns_fd: u64,
        }

        let attr = MountAttr {
            attr_set,
            attr_clr: 0,
            propagation: 0,
            userns_fd: ns_fd_val,
        };
        let empty = c"";
        let set_flags = libc::AT_EMPTY_PATH | if recursive { libc::AT_RECURSIVE } else { 0 };
        // SAFETY: Valid `MountAttr` struct matching Linux `struct mount_attr` UAPI.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_mount_setattr,
                tree_fd.as_raw_fd(),
                empty.as_ptr(),
                set_flags as libc::c_uint,
                &raw const attr,
                std::mem::size_of::<MountAttr>(),
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Moves a detached mount FD directly onto an already-opened target descriptor
/// using `move_mount(MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH)` so
/// no host path lookup occurs on guest-writable trees.
///
/// # Errors
/// Returns an I/O error if `move_mount` fails.
pub fn move_mount_fd_to_fd(
    tree_fd: BorrowedFd<'_>,
    target_fd: BorrowedFd<'_>,
    beneath: bool,
) -> io::Result<()> {
    let empty = c"";
    const MOVE_MOUNT_F_EMPTY_PATH: u32 = 0x0000_0004;
    const MOVE_MOUNT_T_EMPTY_PATH: u32 = 0x0000_0040;
    const MOVE_MOUNT_BENEATH: u32 = 0x0000_0200;
    let mut flags = MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH;
    if beneath {
        flags |= MOVE_MOUNT_BENEATH;
    }

    // SAFETY: Raw Linux `move_mount` syscall with valid open source/target FDs and empty paths.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            tree_fd.as_raw_fd(),
            empty.as_ptr(),
            target_fd.as_raw_fd(),
            empty.as_ptr(),
            flags,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Moves a detached mount FD onto `target`, optionally beneath an existing mount (`MOVE_MOUNT_BENEATH`).
///
/// # Errors
/// Returns an I/O error if `move_mount` fails.
pub fn move_mount_fd(tree_fd: BorrowedFd<'_>, target: &Path, beneath: bool) -> io::Result<()> {
    let c_target = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in target path"))?;
    let empty = c"";
    const MOVE_MOUNT_F_EMPTY_PATH: u32 = 0x0000_0004;
    const MOVE_MOUNT_BENEATH: u32 = 0x0000_0200;
    let mut flags = MOVE_MOUNT_F_EMPTY_PATH;
    if beneath {
        flags |= MOVE_MOUNT_BENEATH;
    }

    // SAFETY: Raw Linux `move_mount` syscall with valid FD and CString path.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            tree_fd.as_raw_fd(),
            empty.as_ptr(),
            libc::AT_FDCWD,
            c_target.as_ptr(),
            flags,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Installs the 3-rule `aos-sbx-init` seccomp filter (`Confine.initRules`).
///
/// Rejects with `EPERM`:
/// 1. Any foreign syscall ABI (non-native arch, or x32 bit on x86-64);
/// 2. `socket(AF_NETLINK, _, NETLINK_NETFILTER)`;
/// 3. `ioctl(_, TIOCSTI, _)`.
///
/// # Errors
/// Returns an I/O error if `PR_SET_NO_NEW_PRIVS` or `seccomp(SECCOMP_SET_MODE_FILTER)` fails.
pub fn install_init_seccomp_filter() -> io::Result<()> {
    // SAFETY: Setting NO_NEW_PRIVS is always safe and idempotent.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_JSET: u16 = 0x40;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;

    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const DENY_EPERM: u32 = SECCOMP_RET_ERRNO | (libc::EPERM as u32);

    const OFF_NR: u32 = 0;
    const OFF_ARCH: u32 = 4;
    const OFF_ARG0_LO: u32 = 16;
    const OFF_ARG1_LO: u32 = 24;
    const OFF_ARG2_LO: u32 = 32;

    const AF_NETLINK: u32 = 16;
    const NETLINK_NETFILTER: u32 = 12;
    const TIOCSTI: u32 = 0x5412;

    #[cfg(target_arch = "x86_64")]
    let program: Vec<SockFilter> = {
        const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
        const X32_SYSCALL_BIT: u32 = 0x4000_0000;
        const SYS_IOCTL: u32 = 16;
        const SYS_SOCKET: u32 = 41;

        vec![
            // 0: load arch
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFF_ARCH,
            },
            // 1: if arch == x86_64 skip deny
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 1,
                jf: 0,
                k: AUDIT_ARCH_X86_64,
            },
            // 2: deny foreign arch
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: DENY_EPERM,
            },
            // 3: load nr
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFF_NR,
            },
            // 4: deny x32 ABI bit
            SockFilter {
                code: BPF_JMP | BPF_JSET | BPF_K,
                jt: 0,
                jf: 1,
                k: X32_SYSCALL_BIT,
            },
            // 5: deny
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: DENY_EPERM,
            },
            // 6: if nr == SYS_socket jump to socket check (7), else jump to ioctl check (12)
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 5,
                k: SYS_SOCKET,
            },
            // 7: load arg0 (domain)
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFF_ARG0_LO,
            },
            // 8: if domain == AF_NETLINK continue (9), else allow (15)
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 6,
                k: AF_NETLINK,
            },
            // 9: load arg2 (protocol)
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFF_ARG2_LO,
            },
            // 10: if proto == NETLINK_NETFILTER deny (11), else allow (15)
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 4,
                k: NETLINK_NETFILTER,
            },
            // 11: deny
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: DENY_EPERM,
            },
            // 12: if nr == SYS_ioctl check cmd (13), else allow (15)
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 2,
                k: SYS_IOCTL,
            },
            // 13: load arg1 (cmd)
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFF_ARG1_LO,
            },
            // 14: if cmd == TIOCSTI deny (16), else allow (15)
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 1,
                jf: 0,
                k: TIOCSTI,
            },
            // 15: allow
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            },
            // 16: deny
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: DENY_EPERM,
            },
        ]
    };

    #[cfg(target_arch = "aarch64")]
    let program: Vec<SockFilter> = {
        const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;
        const SYS_IOCTL: u32 = 29;
        const SYS_SOCKET: u32 = 198;

        vec![
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFF_ARCH,
            },
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 1,
                jf: 0,
                k: AUDIT_ARCH_AARCH64,
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: DENY_EPERM,
            },
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFF_NR,
            },
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 5,
                k: SYS_SOCKET,
            },
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFF_ARG0_LO,
            },
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 6,
                k: AF_NETLINK,
            },
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFF_ARG2_LO,
            },
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 4,
                k: NETLINK_NETFILTER,
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: DENY_EPERM,
            },
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 2,
                k: SYS_IOCTL,
            },
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFF_ARG1_LO,
            },
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 1,
                jf: 0,
                k: TIOCSTI,
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: DENY_EPERM,
            },
        ]
    };

    let fprog = SockFprog {
        len: u16::try_from(program.len()).map_err(|_| io::Error::other("BPF program too long"))?,
        filter: program.as_ptr(),
    };

    // SAFETY: `fprog` points to a valid, verified classic BPF program.
    if unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &raw const fprog,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Reflink-copies a directory tree from `src` to `dst` using `FICLONE` for regular files.
///
/// Preserves ownership (`uid`/`gid`), modes, symlinks, OverlayFS whiteout
/// `(0, 0)` char devices, extended attributes (including `trusted.overlay.*`),
/// and directory structure. Falls back to a byte copy if `FICLONE` returns
/// `EOPNOTSUPP` or `EXDEV`.
///
/// # Errors
/// Returns an I/O error if reading `src` or writing `dst` fails.
pub fn reflink_copy_tree(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    let src_meta = fs::symlink_metadata(src)?;
    lchown_path(dst, src_meta.uid(), src_meta.gid())?;
    fs::set_permissions(dst, fs::Permissions::from_mode(src_meta.mode() & 0o7777))?;
    copy_xattrs(src, dst)?;

    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&src_path)?;
        let file_type = meta.file_type();
        let raw_mode = meta.mode();

        if file_type.is_dir() {
            reflink_copy_tree(&src_path, &dst_path)?;
        } else if file_type.is_symlink() {
            let link_target = fs::read_link(&src_path)?;
            std::os::unix::fs::symlink(&link_target, &dst_path)?;
            lchown_path(&dst_path, meta.uid(), meta.gid())?;
            copy_xattrs(&src_path, &dst_path)?;
        } else if file_type.is_file() {
            reflink_copy_file(&src_path, &dst_path, &meta)?;
            copy_xattrs(&src_path, &dst_path)?;
        } else if (raw_mode & libc::S_IFMT) == libc::S_IFCHR && meta.rdev() == 0 {
            // Preserve OverlayFS whiteout `(0, 0)` character devices.
            let c_dst = CString::new(dst_path.as_os_str().as_bytes())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in whiteout path"))?;
            // SAFETY: Creating a `(0, 0)` OverlayFS whiteout char device node.
            if unsafe { libc::mknod(c_dst.as_ptr(), libc::S_IFCHR | (raw_mode & 0o7777), 0) } != 0 {
                return Err(io::Error::last_os_error());
            }
            lchown_path(&dst_path, meta.uid(), meta.gid())?;
            copy_xattrs(&src_path, &dst_path)?;
        }
    }

    Ok(())
}

/// Copies all extended attributes (including `trusted.overlay.*`) from `src` to `dst`
/// without following symlinks.
fn copy_xattrs(src: &Path, dst: &Path) -> io::Result<()> {
    let c_src = CString::new(src.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
    let c_dst = CString::new(dst.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;

    // SAFETY: Querying required buffer length for `llistxattr`.
    let list_len = unsafe { libc::llistxattr(c_src.as_ptr(), std::ptr::null_mut(), 0) };
    if list_len <= 0 {
        if list_len == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::EOPNOTSUPP | libc::ENODATA | libc::EPERM | libc::EACCES)
        ) {
            return Ok(());
        }
        return Err(err);
    }

    let mut names_buf = vec![0u8; usize::try_from(list_len).unwrap_or(0)];
    // SAFETY: Reading NUL-separated xattr names into `names_buf`.
    let got = unsafe {
        libc::llistxattr(
            c_src.as_ptr(),
            names_buf.as_mut_ptr().cast::<libc::c_char>(),
            names_buf.len(),
        )
    };
    if got <= 0 {
        return Ok(());
    }
    let got = usize::try_from(got).unwrap_or(0);

    for raw_name in names_buf[..got].split(|&b| b == 0) {
        if raw_name.is_empty() {
            continue;
        }
        let Ok(c_name) = CString::new(raw_name) else {
            continue;
        };
        // SAFETY: Querying xattr value length.
        let val_len =
            unsafe { libc::lgetxattr(c_src.as_ptr(), c_name.as_ptr(), std::ptr::null_mut(), 0) };
        if val_len < 0 {
            continue;
        }
        let mut val_buf = vec![0u8; usize::try_from(val_len).unwrap_or(0)];
        // SAFETY: Reading xattr value.
        let vgot = unsafe {
            libc::lgetxattr(
                c_src.as_ptr(),
                c_name.as_ptr(),
                val_buf.as_mut_ptr().cast::<libc::c_void>(),
                val_buf.len(),
            )
        };
        if vgot < 0 {
            continue;
        }
        let vgot = usize::try_from(vgot).unwrap_or(0);
        // SAFETY: Setting xattr on destination without following symlinks.
        let rc = unsafe {
            libc::lsetxattr(
                c_dst.as_ptr(),
                c_name.as_ptr(),
                val_buf.as_ptr().cast::<libc::c_void>(),
                vgot,
                0,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if !matches!(
                err.raw_os_error(),
                Some(libc::EOPNOTSUPP | libc::EPERM | libc::EACCES)
            ) {
                return Err(err);
            }
        }
    }
    Ok(())
}

/// Opens `path` as a pinned directory anchor descriptor using
/// `O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW`.
///
/// # Errors
/// Returns an I/O error if `path` contains a NUL byte, does not exist, is a
/// symlink, or is not a directory.
pub fn open_dir_anchor(path: &Path) -> io::Result<OwnedFd> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in directory path"))?;
    // SAFETY: Opening an existing directory anchor with `O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW`.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `open` succeeded and returned a fresh owned file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Opens `rel` strictly relative to an already-open directory anchor descriptor
/// using Linux `openat2(2)` with explicit `open_flags`, `mode`, and `resolve_flags`.
///
/// # Errors
/// Returns an I/O error if `rel` contains a NUL byte or `openat2` fails.
pub fn openat2_from_fd(
    anchor: BorrowedFd<'_>,
    rel: &str,
    open_flags: u64,
    mode: u64,
    resolve_flags: u64,
) -> io::Result<OwnedFd> {
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }

    let rel_str = if rel.is_empty() { "." } else { rel };
    let c_rel = CString::new(rel_str)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in relative path"))?;
    let how = OpenHow {
        flags: open_flags | (libc::O_CLOEXEC as u64),
        mode,
        resolve: resolve_flags,
    };
    // SAFETY: Raw Linux `openat2` syscall with valid `OpenHow` struct and open anchor FD.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            anchor.as_raw_fd(),
            c_rel.as_ptr(),
            &raw const how,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `openat2` returned a valid newly opened file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_BENEATH: u64 = 0x08;
const RESOLVE_STRICT_BENEATH: u64 = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;

fn split_strict_rel_components(rel: &str) -> io::Result<Vec<&str>> {
    if rel.starts_with('/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("expected relative path beneath anchor, got `{rel}`"),
        ));
    }
    let mut parts = Vec::new();
    for comp in rel.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("parent traversal `..` forbidden in `{rel}`"),
            ));
        }
        parts.push(comp);
    }
    Ok(parts)
}

/// Grants owner write+exec permission (`0o700`) on an already-opened directory
/// descriptor that lacks owner write permission (for example, a read-only mode
/// `0555` Nix store directory in an overlayfs lower layer owned by `uid_first`,
/// which cannot be modified while `CAP_DAC_OVERRIDE` is dropped). Because
/// `dir_fd` was opened with `O_DIRECTORY | O_NOFOLLOW` beneath the sandbox
/// overlay anchor, `fchmod` copies up only the directory metadata into the
/// sandbox upper layer without bypassing ownership checks.
fn try_make_dir_owner_writable(dir_fd: BorrowedFd<'_>) -> bool {
    // SAFETY: `libc::stat` is a plain C struct safe to zero-initialize.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fstat` on a valid open directory descriptor.
    if unsafe { libc::fstat(dir_fd.as_raw_fd(), &raw mut st) } != 0 {
        return false;
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR || (st.st_mode & 0o200) != 0 {
        return false;
    }
    let new_mode = (st.st_mode & 0o7777) | 0o700;
    // SAFETY: `fchmod` on a verified open directory descriptor owned by the current fsuid.
    unsafe { libc::fchmod(dir_fd.as_raw_fd(), new_mode) == 0 }
}

/// Walks and creates every directory component of `rel` strictly beneath
/// `anchor` using `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`
/// and `mkdirat(2)`, rejecting any symlink or non-directory component before
/// creating or traversing further.
///
/// Returns an `O_RDONLY | O_DIRECTORY | O_CLOEXEC` descriptor pinned to the
/// verified leaf directory.
///
/// # Errors
/// Returns an I/O error if `rel` escapes `anchor`, traverses a symlink or
/// non-directory, or if `mkdirat`/`openat2` fails.
pub fn ensure_dir_beneath_no_symlinks(
    anchor: BorrowedFd<'_>,
    rel: &str,
    mode: u32,
) -> io::Result<OwnedFd> {
    let parts = split_strict_rel_components(rel)?;
    let dir_flags = (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW) as u64;
    let mut cur = openat2_from_fd(anchor, ".", dir_flags, 0, RESOLVE_STRICT_BENEATH)?;

    for comp in parts {
        match openat2_from_fd(cur.as_fd(), comp, dir_flags, 0, RESOLVE_STRICT_BENEATH) {
            Ok(next) => {
                cur = next;
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let c_comp = CString::new(comp).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "NUL in path component")
                })?;
                // SAFETY: Creating a single verified child directory under open descriptor `cur`.
                let mut rc = unsafe { libc::mkdirat(cur.as_raw_fd(), c_comp.as_ptr(), mode) };
                if rc != 0 {
                    let mk_err = io::Error::last_os_error();
                    if mk_err.kind() == io::ErrorKind::PermissionDenied
                        && try_make_dir_owner_writable(cur.as_fd())
                    {
                        // SAFETY: Retrying `mkdirat` after making the owned directory writable.
                        rc = unsafe { libc::mkdirat(cur.as_raw_fd(), c_comp.as_ptr(), mode) };
                    }
                    if rc != 0 {
                        let retry_err = io::Error::last_os_error();
                        if retry_err.kind() != io::ErrorKind::AlreadyExists {
                            return Err(retry_err);
                        }
                    }
                }
                cur = openat2_from_fd(cur.as_fd(), comp, dir_flags, 0, RESOLVE_STRICT_BENEATH)?;
            }
            Err(err) => return Err(err),
        }
    }

    Ok(cur)
}

/// Ensures a regular file exists at `rel` strictly beneath `anchor` without
/// following any symlink component, returning a pinned read-only descriptor
/// verified as `S_IFREG` via `fstat(2)`.
///
/// # Errors
/// Returns an I/O error if `rel` is empty/escaping, traverses or terminates at
/// a symlink or non-regular file, or cannot be created/opened.
pub fn ensure_file_beneath_no_symlinks(
    anchor: BorrowedFd<'_>,
    rel: &str,
    mode: u32,
) -> io::Result<OwnedFd> {
    let parts = split_strict_rel_components(rel)?;
    let (leaf, parent_parts) = parts.split_last().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "file path beneath anchor must not be empty",
        )
    })?;

    let parent_rel = parent_parts.join("/");
    let parent_fd = ensure_dir_beneath_no_symlinks(anchor, &parent_rel, 0o755)?;
    let open_flags = (libc::O_RDONLY | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_NONBLOCK) as u64;
    let fd = match openat2_from_fd(
        parent_fd.as_fd(),
        leaf,
        open_flags,
        u64::from(mode),
        RESOLVE_STRICT_BENEATH,
    ) {
        Ok(fd) => fd,
        Err(err)
            if err.kind() == io::ErrorKind::PermissionDenied
                && try_make_dir_owner_writable(parent_fd.as_fd()) =>
        {
            openat2_from_fd(
                parent_fd.as_fd(),
                leaf,
                open_flags,
                u64::from(mode),
                RESOLVE_STRICT_BENEATH,
            )?
        }
        Err(err) => return Err(err),
    };

    // SAFETY: `fstat` on our newly opened file descriptor.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &raw mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("target `{rel}` beneath anchor is not a regular file"),
        ));
    }
    Ok(fd)
}

/// Writes `content` to a regular file at `rel` strictly beneath `anchor` using
/// `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`.
///
/// When `overwrite` is `false`, an existing regular file is left untouched,
/// while an existing symlink or non-regular file is still rejected fail-closed.
///
/// # Errors
/// Returns an I/O error if any parent or leaf component is a symlink, escapes
/// `anchor`, is not a regular file, or cannot be written.
pub fn write_file_beneath_no_symlinks(
    anchor: BorrowedFd<'_>,
    rel: &str,
    content: &[u8],
    mode: u32,
    overwrite: bool,
) -> io::Result<()> {
    use std::io::Write as _;

    let parts = split_strict_rel_components(rel)?;
    let (leaf, parent_parts) = parts.split_last().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "file path beneath anchor must not be empty",
        )
    })?;

    let parent_rel = parent_parts.join("/");
    let parent_fd = ensure_dir_beneath_no_symlinks(anchor, &parent_rel, 0o755)?;

    if !overwrite {
        let excl_flags = (libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW) as u64;
        let create_res = match openat2_from_fd(
            parent_fd.as_fd(),
            leaf,
            excl_flags,
            u64::from(mode),
            RESOLVE_STRICT_BENEATH,
        ) {
            Err(err)
                if err.kind() == io::ErrorKind::PermissionDenied
                    && try_make_dir_owner_writable(parent_fd.as_fd()) =>
            {
                openat2_from_fd(
                    parent_fd.as_fd(),
                    leaf,
                    excl_flags,
                    u64::from(mode),
                    RESOLVE_STRICT_BENEATH,
                )
            }
            other => other,
        };
        match create_res {
            Ok(fd) => {
                let mut file = File::from(fd);
                file.write_all(content)?;
                return Ok(());
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                let existing = openat2_from_fd(
                    parent_fd.as_fd(),
                    leaf,
                    (libc::O_PATH | libc::O_NOFOLLOW) as u64,
                    0,
                    RESOLVE_STRICT_BENEATH,
                )?;
                // SAFETY: `fstat` on our newly opened `O_PATH` descriptor.
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(existing.as_raw_fd(), &raw mut st) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("existing target `{rel}` beneath anchor is not a regular file"),
                    ));
                }
                return Ok(());
            }
            Err(err) => return Err(err),
        }
    }

    let trunc_flags =
        (libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            as u64;
    let fd = match openat2_from_fd(
        parent_fd.as_fd(),
        leaf,
        trunc_flags,
        u64::from(mode),
        RESOLVE_STRICT_BENEATH,
    ) {
        Ok(fd) => fd,
        Err(err)
            if err.kind() == io::ErrorKind::PermissionDenied
                && try_make_dir_owner_writable(parent_fd.as_fd()) =>
        {
            openat2_from_fd(
                parent_fd.as_fd(),
                leaf,
                trunc_flags,
                u64::from(mode),
                RESOLVE_STRICT_BENEATH,
            )?
        }
        Err(err) => return Err(err),
    };
    // SAFETY: `fstat` on our newly opened file descriptor.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &raw mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("target `{rel}` beneath anchor is not a regular file"),
        ));
    }
    let mut file = File::from(fd);
    file.write_all(content)?;
    Ok(())
}

/// Removes a single direct child entry `name` beneath `anchor` via `unlinkat(2)`,
/// never following symlinks or traversing subdirectories.
///
/// # Errors
/// Returns an I/O error if `name` is not a single path component or `unlinkat` fails.
pub fn unlink_entry_beneath_no_symlinks(anchor: BorrowedFd<'_>, name: &str) -> io::Result<()> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid single entry name `{name}`"),
        ));
    }
    let c_name = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in entry name"))?;
    // SAFETY: Removing a single direct child entry beneath open directory FD `anchor`.
    if unsafe { libc::unlinkat(anchor.as_raw_fd(), c_name.as_ptr(), 0) } == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EISDIR) {
        // SAFETY: Removing a single direct child directory beneath open directory FD `anchor`.
        if unsafe { libc::unlinkat(anchor.as_raw_fd(), c_name.as_ptr(), libc::AT_REMOVEDIR) } == 0 {
            return Ok(());
        }
        return Err(io::Error::last_os_error());
    }
    Err(err)
}

/// Creates a detached overlayfs mount via `fsopen`/`fsconfig`/`fsmount` using
/// comma-separated `key=value` options in `opts` and `mount_attrs`.
///
/// Intended to be invoked inside `with_idmap_fsuid` so the overlayfs superblock
/// records the slot's `creator_cred` without performing any path lookup on the
/// mount target; callers then attach the returned FD to a verified target
/// directory FD with [`move_mount_fd_to_fd`].
///
/// # Errors
/// Returns an I/O error if `fsopen`, `fsconfig`, or `fsmount` fails.
pub fn create_detached_overlay_mount(opts: &str, mount_attrs: u64) -> io::Result<OwnedFd> {
    const FSOPEN_CLOEXEC: u32 = 0x0000_0001;
    const FSCONFIG_SET_FLAG: u32 = 0;
    const FSCONFIG_SET_STRING: u32 = 1;
    const FSCONFIG_CMD_CREATE: u32 = 6;
    const FSMOUNT_CLOEXEC: u32 = 0x0000_0001;

    let c_fstype = c"overlay";
    // SAFETY: Raw Linux `fsopen("overlay", FSOPEN_CLOEXEC)` syscall.
    let fs_fd_raw = unsafe { libc::syscall(libc::SYS_fsopen, c_fstype.as_ptr(), FSOPEN_CLOEXEC) };
    if fs_fd_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fsopen` returned a valid newly opened filesystem context FD.
    let fs_fd = unsafe { OwnedFd::from_raw_fd(fs_fd_raw as RawFd) };

    for opt in opts.split(',').filter(|s| !s.is_empty()) {
        if let Some((key, val)) = opt.split_once('=') {
            let c_key = CString::new(key)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in overlay key"))?;
            let c_val = CString::new(val)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in overlay value"))?;
            // SAFETY: Valid NUL-terminated `key` and `val` passed to `fsconfig(FSCONFIG_SET_STRING)`.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_fsconfig,
                    fs_fd.as_raw_fd(),
                    FSCONFIG_SET_STRING,
                    c_key.as_ptr(),
                    c_val.as_ptr(),
                    0i32,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        } else {
            let c_key = CString::new(opt)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in overlay flag"))?;
            // SAFETY: Valid NUL-terminated flag key passed to `fsconfig(FSCONFIG_SET_FLAG)`.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_fsconfig,
                    fs_fd.as_raw_fd(),
                    FSCONFIG_SET_FLAG,
                    c_key.as_ptr(),
                    std::ptr::null::<libc::c_char>(),
                    0i32,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }

    // SAFETY: Finalizing the overlayfs superblock via `fsconfig(FSCONFIG_CMD_CREATE)`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_fsconfig,
            fs_fd.as_raw_fd(),
            FSCONFIG_CMD_CREATE,
            std::ptr::null::<libc::c_char>(),
            std::ptr::null::<libc::c_char>(),
            0i32,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: Creating a detached mount descriptor via `fsmount(FSMOUNT_CLOEXEC)`.
    let mnt_fd_raw = unsafe {
        libc::syscall(
            libc::SYS_fsmount,
            fs_fd.as_raw_fd(),
            FSMOUNT_CLOEXEC,
            mount_attrs,
        )
    };
    if mnt_fd_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fsmount` returned a valid newly opened detached mount FD.
    Ok(unsafe { OwnedFd::from_raw_fd(mnt_fd_raw as RawFd) })
}

/// Creates a detached `overlay` mount using pre-opened directory descriptors
/// via `FSCONFIG_SET_FD` (`lowerdir+`, `upperdir`, `workdir`).
///
/// Opening layer directories with `O_NOFOLLOW` before entering the overlay
/// mount helper avoids path re-lookup and symlink traversal during `fsconfig`.
///
/// # Errors
/// Returns an I/O error if `fsopen`, `fsconfig`, or `fsmount` fails.
pub fn create_detached_overlay_mount_with_fds(
    lower_fds: &[BorrowedFd<'_>],
    upper_fd: Option<BorrowedFd<'_>>,
    work_fd: Option<BorrowedFd<'_>>,
    extra_opts: &str,
    mount_attrs: u64,
) -> io::Result<OwnedFd> {
    const FSOPEN_CLOEXEC: u32 = 0x0000_0001;
    const FSCONFIG_SET_FLAG: u32 = 0;
    const FSCONFIG_SET_STRING: u32 = 1;
    const FSCONFIG_SET_FD: u32 = 5;
    const FSCONFIG_CMD_CREATE: u32 = 6;
    const FSMOUNT_CLOEXEC: u32 = 0x0000_0001;

    let c_fstype = c"overlay";
    // SAFETY: Raw Linux `fsopen("overlay", FSOPEN_CLOEXEC)` syscall.
    let fs_fd_raw = unsafe { libc::syscall(libc::SYS_fsopen, c_fstype.as_ptr(), FSOPEN_CLOEXEC) };
    if fs_fd_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fsopen` returned a valid newly opened filesystem context FD.
    let fs_fd = unsafe { OwnedFd::from_raw_fd(fs_fd_raw as RawFd) };

    for fd in lower_fds {
        // SAFETY: Passing a live borrowed directory FD to `fsconfig(FSCONFIG_SET_FD, "lowerdir+")`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_fsconfig,
                fs_fd.as_raw_fd(),
                FSCONFIG_SET_FD,
                c"lowerdir+".as_ptr(),
                std::ptr::null::<libc::c_char>(),
                fd.as_raw_fd(),
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }

    if let Some(fd) = upper_fd {
        // SAFETY: Passing a live borrowed directory FD to `fsconfig(FSCONFIG_SET_FD, "upperdir")`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_fsconfig,
                fs_fd.as_raw_fd(),
                FSCONFIG_SET_FD,
                c"upperdir".as_ptr(),
                std::ptr::null::<libc::c_char>(),
                fd.as_raw_fd(),
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }

    if let Some(fd) = work_fd {
        // SAFETY: Passing a live borrowed directory FD to `fsconfig(FSCONFIG_SET_FD, "workdir")`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_fsconfig,
                fs_fd.as_raw_fd(),
                FSCONFIG_SET_FD,
                c"workdir".as_ptr(),
                std::ptr::null::<libc::c_char>(),
                fd.as_raw_fd(),
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }

    for opt in extra_opts.split(',').filter(|s| !s.is_empty()) {
        if let Some((key, val)) = opt.split_once('=') {
            let c_key = CString::new(key)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in overlay key"))?;
            let c_val = CString::new(val)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in overlay value"))?;
            // SAFETY: Valid NUL-terminated `key` and `val` passed to `fsconfig(FSCONFIG_SET_STRING)`.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_fsconfig,
                    fs_fd.as_raw_fd(),
                    FSCONFIG_SET_STRING,
                    c_key.as_ptr(),
                    c_val.as_ptr(),
                    0i32,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        } else {
            let c_key = CString::new(opt)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in overlay flag"))?;
            // SAFETY: Valid NUL-terminated flag key passed to `fsconfig(FSCONFIG_SET_FLAG)`.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_fsconfig,
                    fs_fd.as_raw_fd(),
                    FSCONFIG_SET_FLAG,
                    c_key.as_ptr(),
                    std::ptr::null::<libc::c_char>(),
                    0i32,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }

    // SAFETY: Finalizing the overlayfs superblock via `fsconfig(FSCONFIG_CMD_CREATE)`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_fsconfig,
            fs_fd.as_raw_fd(),
            FSCONFIG_CMD_CREATE,
            std::ptr::null::<libc::c_char>(),
            std::ptr::null::<libc::c_char>(),
            0i32,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: Creating a detached mount descriptor via `fsmount(FSMOUNT_CLOEXEC)`.
    let mnt_fd_raw = unsafe {
        libc::syscall(
            libc::SYS_fsmount,
            fs_fd.as_raw_fd(),
            FSMOUNT_CLOEXEC,
            mount_attrs,
        )
    };
    if mnt_fd_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fsmount` returned a valid newly opened detached mount FD.
    Ok(unsafe { OwnedFd::from_raw_fd(mnt_fd_raw as RawFd) })
}

fn openat2_with_resolve(
    root_dir: &Path,
    rel: &str,
    open_flags: u64,
    resolve_flags: u64,
) -> io::Result<OwnedFd> {
    let c_root = CString::new(root_dir.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in root path"))?;
    // SAFETY: Opening anchor directory with `O_PATH | O_DIRECTORY | O_CLOEXEC`.
    let dir_fd = unsafe {
        libc::open(
            c_root.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if dir_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Valid newly opened directory descriptor.
    let dir_owned = unsafe { OwnedFd::from_raw_fd(dir_fd) };
    openat2_from_fd(dir_owned.as_fd(), rel, open_flags, 0, resolve_flags)
}

/// Opens `rel` beneath `root_dir` using Linux `openat2(RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS)`.
///
/// # Errors
/// Returns an I/O error if opening `root_dir` or resolving `rel` beneath it fails.
pub fn openat2_beneath(root_dir: &Path, rel: &str, open_flags: u64) -> io::Result<OwnedFd> {
    const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
    const RESOLVE_BENEATH: u64 = 0x08;
    openat2_with_resolve(
        root_dir,
        rel,
        open_flags,
        RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS,
    )
}

/// Opens `rel` beneath `root_dir` using Linux
/// `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`,
/// rejecting every symlink along the path.
///
/// # Errors
/// Returns an I/O error if opening `root_dir`, traversing symlinks, escaping
/// `root_dir`, or opening `rel` fails.
pub fn openat2_beneath_no_symlinks(
    root_dir: &Path,
    rel: &str,
    open_flags: u64,
) -> io::Result<OwnedFd> {
    const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_BENEATH: u64 = 0x08;
    openat2_with_resolve(
        root_dir,
        rel,
        open_flags,
        RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    )
}

/// Resolves each policy [`aos_sandbox_core::host_policy::Root`] against `home`
/// and finds the deepest matching allowed root and relative subpath for `target`.
#[must_use]
pub fn match_allowed_root(
    allowed_roots: &[aos_sandbox_core::host_policy::Root],
    home: &str,
    target: &str,
) -> Option<(PathBuf, String)> {
    let target_norm = target.trim_end_matches('/');
    let mut best: Option<(PathBuf, String)> = None;
    for root in allowed_roots {
        let expanded = root.resolve(home);
        let root_norm = expanded.trim_end_matches('/');
        if root_norm.is_empty() && expanded == "/" {
            let rel = target_norm.trim_start_matches('/').to_string();
            if best.is_none() {
                best = Some((PathBuf::from("/"), rel));
            }
            continue;
        }
        if target_norm == root_norm {
            best = Some((PathBuf::from(root_norm), ".".to_string()));
            break;
        }
        if let Some(rest) = target_norm.strip_prefix(root_norm)
            && let Some(rel) = rest.strip_prefix('/')
        {
            let replace = best
                .as_ref()
                .is_none_or(|(prev, _)| root_norm.len() > prev.as_os_str().len());
            if replace {
                best = Some((PathBuf::from(root_norm), rel.to_string()));
            }
        }
    }
    best
}

/// Forks a short-lived helper that drops to `(uid, gid, groups)`, opens `target`
/// anchored beneath one of `allowed_roots` using `openat2(RESOLVE_BENEATH)`, and
/// returns the opened file descriptor to the caller over `SCM_RIGHTS`.
///
/// # Errors
/// Returns an I/O error if `target` is outside `allowed_roots` or cannot be opened as `uid`.
pub fn open_under_allowed_roots_as_user(
    allowed_roots: &[aos_sandbox_core::host_policy::Root],
    home: &str,
    target: &str,
    uid: u32,
    gid: u32,
    groups: &[u32],
    require_dir: bool,
) -> io::Result<OwnedFd> {
    let (anchor, rel) = match_allowed_root(allowed_roots, home, target).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("path `{target}` is outside allowed roots"),
        )
    })?;

    let mut sv = [-1i32; 2];
    // SAFETY: Creating an `AF_UNIX` `SOCK_SEQPACKET` socketpair for SCM_RIGHTS handoff.
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `socketpair` returned two valid descriptors.
    let (parent_sock, child_sock) =
        unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) };

    // SAFETY: Forking short-lived privilege-dropping opener child.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        drop(parent_sock);
        // SAFETY: Dropping supplementary groups, GID, and UID in child; fail closed on any error.
        unsafe {
            let groups_ptr = if groups.is_empty() {
                std::ptr::null()
            } else {
                groups.as_ptr()
            };
            if libc::setgroups(groups.len(), groups_ptr) != 0
                || libc::setgid(gid) != 0
                || libc::setuid(uid) != 0
            {
                libc::_exit(1);
            }
        }
        let open_flags = if require_dir {
            (libc::O_RDONLY | libc::O_DIRECTORY) as u64
        } else {
            libc::O_RDONLY as u64
        };
        match openat2_beneath(&anchor, &rel, open_flags) {
            Ok(fd) => {
                // Verify traverse permission (`X_OK`) on directories.
                if require_dir {
                    // SAFETY: Checking `X_OK` on `"."` inside the opened directory FD.
                    let rc =
                        unsafe { libc::faccessat(fd.as_raw_fd(), c".".as_ptr(), libc::X_OK, 0) };
                    if rc != 0 {
                        // SAFETY: Exit child on missing search permission.
                        unsafe { libc::_exit(13) };
                    }
                }
                let ok = send_msg_with_fds(child_sock.as_fd(), b"O", &[fd.as_raw_fd()]).is_ok();
                // SAFETY: Exit child without running Rust destructors.
                unsafe { libc::_exit(if ok { 0 } else { 1 }) };
            }
            Err(err) => {
                let code = err.raw_os_error().unwrap_or(1).clamp(1, 125);
                // SAFETY: Exit child with errno status.
                unsafe { libc::_exit(code) };
            }
        }
    }

    drop(child_sock);
    let mut marker = [0u8; 4];
    let recv = recv_msg_with_fds(parent_sock.as_fd(), &mut marker, 1);
    let status = waitpid_reap(pid)?;
    if !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
        let code = if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else {
            libc::EACCES
        };
        return Err(io::Error::from_raw_os_error(code));
    }
    let (n, fds) = recv?;
    if n == 0 || marker[0] != b'O' {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "opener helper did not return descriptor",
        ));
    }
    fds.into_iter().next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "opener helper sent no descriptor",
        )
    })
}

/// Reflink-copies a single regular file using `FICLONE` (`0x4004_9409`), preserving metadata.
///
/// # Errors
/// Returns an I/O error on failure.
pub fn reflink_copy_file(src: &Path, dst: &Path, meta: &fs::Metadata) -> io::Result<()> {
    const FICLONE: libc::Ioctl = 0x4004_9409;
    let mut src_file = File::open(src)?;
    let mut dst_file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(dst)?;

    // SAFETY: `FICLONE` takes the source file descriptor as its argument.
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

    lchown_path(dst, meta.uid(), meta.gid())?;
    fs::set_permissions(dst, fs::Permissions::from_mode(meta.mode() & 0o7777))?;
    Ok(())
}

/// Changes ownership of `path` without following symlinks (`lchown`).
///
/// # Errors
/// Returns an I/O error if `lchown` fails.
pub fn lchown_path(path: &Path, uid: u32, gid: u32) -> io::Result<()> {
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
    // SAFETY: `cpath` is a valid NUL-terminated path.
    if unsafe { libc::lchown(cpath.as_ptr(), uid, gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Opens a Unix domain socket inode at `rel` beneath `anchor` using
/// `openat2(O_PATH | O_NOFOLLOW | RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`
/// and verifies via `fstat` that the opened inode is a socket (`S_IFSOCK`).
///
/// Rejects every symlink (intermediate or leaf), magiclink, path escape, or
/// non-socket file type.
///
/// # Errors
/// Returns an I/O error if `rel` traverses any symlink, escapes `anchor`,
/// does not exist, cannot be traversed, or is not a Unix domain socket.
pub fn verify_socket_beneath_anchor(anchor: &Path, rel: &str) -> io::Result<OwnedFd> {
    let fd = openat2_beneath_no_symlinks(anchor, rel, (libc::O_PATH | libc::O_NOFOLLOW) as u64)?;
    // SAFETY: `fstat` on our newly opened `O_PATH` descriptor.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &raw mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
        return Err(io::Error::from_raw_os_error(libc::ENOTSOCK));
    }
    Ok(fd)
}

/// Forks a short-lived helper that drops to `(uid, gid, groups)`, validates the
/// full `target` socket path beneath `allowed_roots` using
/// `openat2(O_PATH | O_NOFOLLOW | RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`,
/// verifies via `fstat` that the leaf inode is `S_IFSOCK`, and returns the
/// pinned `O_PATH` file descriptor over `SCM_RIGHTS`.
///
/// # Errors
/// Returns an I/O error if `target` is outside `allowed_roots`, contains any
/// symlink (including a leaf symlink), is not a socket, or is inaccessible as
/// `(uid, gid, groups)`.
pub fn verify_socket_under_allowed_roots_as_user(
    allowed_roots: &[aos_sandbox_core::host_policy::Root],
    home: &str,
    target: &str,
    uid: u32,
    gid: u32,
    groups: &[u32],
) -> io::Result<OwnedFd> {
    let (anchor, rel) = match_allowed_root(allowed_roots, home, target).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("socket path `{target}` is outside allowed roots"),
        )
    })?;

    let mut sv = [-1i32; 2];
    // SAFETY: Creating an `AF_UNIX` `SOCK_SEQPACKET` socketpair for SCM_RIGHTS handoff.
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `socketpair` returned two valid descriptors.
    let (parent_sock, child_sock) =
        unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) };

    // SAFETY: Forking short-lived privilege-dropping socket verifier child.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        drop(parent_sock);
        // SAFETY: Dropping supplementary groups, GID, and UID in child; fail closed on any error.
        unsafe {
            let groups_ptr = if groups.is_empty() {
                std::ptr::null()
            } else {
                groups.as_ptr()
            };
            if libc::setgroups(groups.len(), groups_ptr) != 0
                || libc::setgid(gid) != 0
                || libc::setuid(uid) != 0
            {
                libc::_exit(1);
            }
        }
        match verify_socket_beneath_anchor(&anchor, &rel) {
            Ok(fd) => {
                let ok = send_msg_with_fds(child_sock.as_fd(), b"S", &[fd.as_raw_fd()]).is_ok();
                // SAFETY: Exit child without running Rust destructors.
                unsafe { libc::_exit(if ok { 0 } else { 1 }) };
            }
            Err(err) => {
                let code = err.raw_os_error().unwrap_or(1).clamp(1, 125);
                // SAFETY: Exit child with errno status.
                unsafe { libc::_exit(code) };
            }
        }
    }

    drop(child_sock);
    let mut marker = [0u8; 4];
    let recv = recv_msg_with_fds(parent_sock.as_fd(), &mut marker, 1);
    let status = waitpid_reap(pid)?;
    if !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
        let code = if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else {
            libc::EACCES
        };
        return Err(io::Error::from_raw_os_error(code));
    }
    let (n, fds) = recv?;
    if n == 0 || marker[0] != b'S' {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket verifier helper did not return descriptor",
        ));
    }
    fds.into_iter().next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket verifier helper sent no descriptor",
        )
    })
}

/// Parses field 22 (`starttime` in clock ticks since boot) from a Linux
/// `/proc/<pid>/stat` line, safely skipping arbitrary characters (including
/// spaces and nested parentheses) inside field 2 (`(comm)`).
///
/// # Errors
/// Returns [`io::ErrorKind::InvalidData`] if the line is malformed or lacks
/// field 22.
pub fn parse_proc_stat_starttime(stat_line: &str) -> io::Result<u64> {
    let close_paren = stat_line.rfind(')').ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed /proc/<pid>/stat: missing ')'",
        )
    })?;
    let after_comm = &stat_line[close_paren + 1..];
    // Field 3 (`state`) is index 0 after `')'`, so field 22 (`starttime`) is index 19.
    let field = after_comm.split_ascii_whitespace().nth(19).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed /proc/<pid>/stat: missing field 22 (starttime)",
        )
    })?;
    field.parse::<u64>().map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid /proc/<pid>/stat starttime `{field}`: {e}"),
        )
    })
}

/// Reads `/proc/<pid>/stat` field 22 (`starttime`) for `pid`.
///
/// Rejects `pid <= 1` and values above `i32::MAX` so PID 0/1 or negative
/// cast-wrap process groups can never be targeted.
///
/// # Errors
/// Returns an I/O error if `pid` is out of range, `/proc/<pid>/stat` cannot be
/// read, or field 22 cannot be parsed.
pub fn read_proc_starttime(pid: u32) -> io::Result<u64> {
    if pid <= 1 || i32::try_from(pid).is_err() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing invalid target PID {pid}"),
        ));
    }
    let raw = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    parse_proc_stat_starttime(&raw)
}

/// Sends POSIX signal `sig` to `pid` only after verifying its process identity
/// via `pidfd_open(2)` + `/proc/<pid>/stat` field 22 (`starttime`) comparison,
/// delivering the signal via `pidfd_send_signal(2)` so PID reuse cannot direct
/// a root signal at an unrelated process.
///
/// Fails closed if `pid <= 1`, `pid > i32::MAX`, `expected_starttime` is
/// `None`, or the live starttime does not match `expected_starttime`. Falls
/// back to verified `kill(2)` only when `pidfd_open(2)` returns `ENOSYS`.
///
/// # Errors
/// Returns an I/O error if the PID is invalid, starttime is missing or
/// mismatched, the process has exited, or signal delivery fails.
pub fn send_verified_signal(
    pid: u32,
    expected_starttime: Option<u64>,
    sig: libc::c_int,
) -> io::Result<()> {
    if pid <= 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to signal invalid PID {pid}"),
        ));
    }
    let raw_pid = i32::try_from(pid).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("PID {pid} exceeds pid_t range"),
        )
    })?;
    let expected = expected_starttime.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("refusing to signal PID {pid} without recorded starttime"),
        )
    })?;

    // SAFETY: `pidfd_open(raw_pid, 0)` pins the kernel `struct pid` before we
    // re-check `/proc/<pid>/stat` starttime.
    let pidfd_raw = unsafe { libc::syscall(libc::SYS_pidfd_open, raw_pid, 0u32) };
    if pidfd_raw >= 0 {
        // SAFETY: `pidfd_open` succeeded and returned a fresh owned file descriptor.
        let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd_raw as RawFd) };
        let actual = read_proc_starttime(pid)?;
        if actual != expected {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("PID {pid} starttime mismatch (expected {expected}, got {actual})"),
            ));
        }
        // SAFETY: `pidfd` is a valid pidfd pinning the verified process; `siginfo = NULL`, `flags = 0`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd.as_raw_fd(),
                sig,
                std::ptr::null::<libc::siginfo_t>(),
                0u32,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        return Ok(());
    }

    let open_err = io::Error::last_os_error();
    if open_err.raw_os_error() == Some(libc::ENOSYS) {
        let actual = read_proc_starttime(pid)?;
        if actual != expected {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("PID {pid} starttime mismatch (expected {expected}, got {actual})"),
            ));
        }
        // SAFETY: `pidfd_open` is unavailable (`ENOSYS`) and `/proc/<pid>/stat` starttime matched.
        if unsafe { libc::kill(raw_pid, sig) } != 0 {
            return Err(io::Error::last_os_error());
        }
        return Ok(());
    }

    Err(open_err)
}

/// Returns `true` only when `pid` is currently alive and its `/proc/<pid>/stat`
/// starttime matches `expected_starttime` (verified via `pidfd_open` + signal 0).
#[must_use]
pub fn is_verified_process_alive(pid: u32, expected_starttime: Option<u64>) -> bool {
    send_verified_signal(pid, expected_starttime, 0).is_ok()
}

/// Detaches `path` into a private peer group (`MS_PRIVATE`) and then marks it
/// shared (`MS_SHARED`) so child mount events propagate into slave container
/// bind mounts.
///
/// # Errors
/// Returns an I/O error if `path` contains a NUL byte or either `mount(2)`
/// propagation syscall fails.
pub fn make_mount_shared(path: &Path) -> io::Result<()> {
    let c_dst = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in mount path"))?;
    // SAFETY: Valid NUL-terminated path for mount propagation flags (`MS_PRIVATE`, then `MS_SHARED`).
    unsafe {
        if libc::mount(
            std::ptr::null(),
            c_dst.as_ptr(),
            std::ptr::null(),
            libc::MS_PRIVATE,
            std::ptr::null(),
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
        if libc::mount(
            std::ptr::null(),
            c_dst.as_ptr(),
            std::ptr::null(),
            libc::MS_SHARED,
            std::ptr::null(),
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;

    #[test]
    fn parse_proc_stat_starttime_handles_spaces_and_parens_in_comm() {
        // 22 fields total: pid (comm) state(3) .. itrealvalue(21) starttime(22)
        let line = "4242 (weird (comm) name) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987654321 23 24";
        assert_eq!(parse_proc_stat_starttime(line).unwrap(), 987_654_321);
        assert!(parse_proc_stat_starttime("4242 no-paren").is_err());
        assert!(parse_proc_stat_starttime("4242 (short) S 1 2 3").is_err());
    }

    #[test]
    fn verified_signal_checks_pid_bounds_and_starttime() {
        let self_pid = std::process::id();
        let st = read_proc_starttime(self_pid).unwrap();
        assert!(is_verified_process_alive(self_pid, Some(st)));
        assert!(!is_verified_process_alive(
            self_pid,
            Some(st.wrapping_add(1))
        ));
        assert!(!is_verified_process_alive(self_pid, None));
        assert!(send_verified_signal(0, Some(st), 0).is_err());
        assert!(send_verified_signal(1, Some(st), 0).is_err());
        assert!(send_verified_signal(u32::MAX, Some(st), 0).is_err());
    }

    #[test]
    fn verify_socket_beneath_anchor_accepts_real_socket_and_rejects_symlinks_and_non_sockets() {
        let tmp = tempfile::tempdir().unwrap();
        let anchor = tmp.path().join("allowed");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(anchor.join("sub")).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let real_sock = anchor.join("sub/agent.sock");
        let _listener = UnixListener::bind(&real_sock).unwrap();
        assert!(verify_socket_beneath_anchor(&anchor, "sub/agent.sock").is_ok());

        // Leaf symlink to a real socket must be rejected (`RESOLVE_NO_SYMLINKS` / `O_NOFOLLOW`).
        let leaf_link = anchor.join("sub/leaf-link.sock");
        symlink(&real_sock, &leaf_link).unwrap();
        assert!(verify_socket_beneath_anchor(&anchor, "sub/leaf-link.sock").is_err());

        // Intermediate directory symlink must be rejected.
        let dir_link = anchor.join("dir-link");
        symlink(anchor.join("sub"), &dir_link).unwrap();
        assert!(verify_socket_beneath_anchor(&anchor, "dir-link/agent.sock").is_err());

        // Regular file and directory must be rejected with ENOTSOCK.
        fs::write(anchor.join("regular"), b"not-a-socket").unwrap();
        let reg_err = verify_socket_beneath_anchor(&anchor, "regular").unwrap_err();
        assert_eq!(reg_err.raw_os_error(), Some(libc::ENOTSOCK));
        let dir_err = verify_socket_beneath_anchor(&anchor, "sub").unwrap_err();
        assert_eq!(dir_err.raw_os_error(), Some(libc::ENOTSOCK));

        // Escape outside anchor must be rejected.
        let outside_sock = outside.join("escape.sock");
        let _outside_listener = UnixListener::bind(&outside_sock).unwrap();
        assert!(verify_socket_beneath_anchor(&anchor, "../outside/escape.sock").is_err());
    }

    #[test]
    fn anchor_fd_helpers_reject_planted_symlinks_without_touching_host() {
        let tmp = tempfile::tempdir().unwrap();
        let upper = tmp.path().join("upper");
        let host_secret = tmp.path().join("host-secret");
        fs::create_dir_all(&upper).unwrap();
        fs::create_dir_all(&host_secret).unwrap();
        let host_file = host_secret.join("victim");
        fs::write(&host_file, b"original").unwrap();

        let anchor = open_dir_anchor(&upper).unwrap();

        // Normal nested creation succeeds strictly beneath anchor.
        let nested_fd =
            ensure_dir_beneath_no_symlinks(anchor.as_fd(), "nix/var/nix/daemon-socket", 0o755)
                .unwrap();
        drop(nested_fd);
        assert!(upper.join("nix/var/nix/daemon-socket").is_dir());

        // Plant a symlinked `etc` pointing at `host-secret`.
        symlink(&host_secret, upper.join("etc")).unwrap();
        assert!(ensure_dir_beneath_no_symlinks(anchor.as_fd(), "etc/nix", 0o755).is_err());
        assert!(!host_secret.join("nix").exists());

        assert!(
            write_file_beneath_no_symlinks(anchor.as_fd(), "etc/victim", b"pwned", 0o644, true)
                .is_err()
        );
        assert_eq!(fs::read(&host_file).unwrap(), b"original");

        // Plant a leaf symlink `work -> host-secret` and `resolv -> host-secret/victim`.
        symlink(&host_secret, upper.join("work")).unwrap();
        assert!(ensure_dir_beneath_no_symlinks(anchor.as_fd(), "work", 0o755).is_err());

        fs::create_dir_all(upper.join("real-etc")).unwrap();
        symlink(&host_file, upper.join("real-etc/resolv.conf")).unwrap();
        assert!(
            write_file_beneath_no_symlinks(
                anchor.as_fd(),
                "real-etc/resolv.conf",
                b"pwned",
                0o644,
                false,
            )
            .is_err()
        );
        assert!(
            ensure_file_beneath_no_symlinks(anchor.as_fd(), "real-etc/resolv.conf", 0o644).is_err()
        );
        assert_eq!(fs::read(&host_file).unwrap(), b"original");

        // Parent traversal `..` is rejected up front.
        assert!(ensure_dir_beneath_no_symlinks(anchor.as_fd(), "../host-secret", 0o755).is_err());
        assert!(
            write_file_beneath_no_symlinks(
                anchor.as_fd(),
                "../host-secret/victim",
                b"pwned",
                0o644,
                true,
            )
            .is_err()
        );
        assert_eq!(fs::read(&host_file).unwrap(), b"original");
    }

    #[test]
    fn file_beneath_helpers_reject_guest_fifo_without_blocking() {
        let tmp = tempfile::tempdir().unwrap();
        let upper = tmp.path().join("upper");
        fs::create_dir_all(&upper).unwrap();
        let fifo_path = upper.join("trap.fifo");
        let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        // SAFETY: Creating a named FIFO inside our private temporary directory.
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

        let anchor = open_dir_anchor(&upper).unwrap();
        // Neither helper may block on a guest-created FIFO without a peer.
        assert!(ensure_file_beneath_no_symlinks(anchor.as_fd(), "trap.fifo", 0o644).is_err());
        assert!(
            write_file_beneath_no_symlinks(anchor.as_fd(), "trap.fifo", b"data", 0o644, true)
                .is_err()
        );
        assert!(
            write_file_beneath_no_symlinks(anchor.as_fd(), "trap.fifo", b"data", 0o644, false)
                .is_err()
        );
    }

    #[test]
    fn beneath_helpers_make_owned_readonly_base_dirs_writable() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        let ro_run = root.join("run");
        let ro_etc = root.join("etc");
        fs::create_dir_all(&ro_run).unwrap();
        fs::create_dir_all(&ro_etc).unwrap();
        fs::set_permissions(&ro_run, fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(&ro_etc, fs::Permissions::from_mode(0o555)).unwrap();

        let anchor = open_dir_anchor(&root).unwrap();
        let _host_cfg =
            ensure_dir_beneath_no_symlinks(anchor.as_fd(), "run/host/config", 0o755).unwrap();
        write_file_beneath_no_symlinks(anchor.as_fd(), "etc/resolv.conf", b"", 0o644, false)
            .unwrap();
        assert!(root.join("run/host/config").is_dir());
        assert!(root.join("etc/resolv.conf").is_file());
    }
}
