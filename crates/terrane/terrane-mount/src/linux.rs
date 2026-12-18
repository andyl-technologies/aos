//! Real Linux mount execution helpers, per-mountpoint `flock` serialization,
//! `O_NOFOLLOW` upper-directory commit walker, and `mkcomposefs` subprocess
//! runner.
//!
//! All `unsafe` blocks are confined to the narrow private `syscalls` submodule
//! wrapping Linux mount syscalls (`fsopen`, `fsconfig`, `fsmount`,
//! `move_mount`, `umount2`, `mount`) that `rustix` does not expose under the
//! workspace's feature set.

use std::ffi::{CString, OsStr};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use rustix::fs::{
    AtFlags, CWD, Dir, FileType, FlockOperation, Mode, OFlags, fgetxattr, flock, fstat, getxattr,
    major, minor, openat, readlinkat, statat,
};
use terrane_core::base::ContentRef;

use crate::error::MountError;
use crate::mount::{
    Config, DATA_LIMIT, Flag, MountCall, writable_call, writable_mount, writable_setup,
};
use crate::overlay::{Layer, Special, Upper};

/// `FSOPEN_CLOEXEC` flag for `fsopen(2)`.
pub const FSOPEN_CLOEXEC: u32 = 0x0000_0001;

/// `FSMOUNT_CLOEXEC` flag for `fsmount(2)`.
pub const FSMOUNT_CLOEXEC: u32 = 0x0000_0001;

/// `MOUNT_ATTR_RDONLY` mount attribute for `fsmount(2)` / `mount_setattr(2)`.
pub const MOUNT_ATTR_RDONLY: u64 = 0x0000_0001;

/// `MOUNT_ATTR_NOSUID` mount attribute for `fsmount(2)` / `mount_setattr(2)`.
pub const MOUNT_ATTR_NOSUID: u64 = 0x0000_0002;

/// `MOUNT_ATTR_NODEV` mount attribute for `fsmount(2)` / `mount_setattr(2)`.
pub const MOUNT_ATTR_NODEV: u64 = 0x0000_0004;

/// `MOUNT_ATTR_IDMAP` mount attribute for `mount_setattr(2)` (Linux 5.12+).
pub const MOUNT_ATTR_IDMAP: u64 = 0x0010_0000;

/// `AT_EMPTY_PATH` flag for `mount_setattr(2)`.
pub const AT_EMPTY_PATH: u32 = 0x0000_1000;

/// `AT_RECURSIVE` flag for `mount_setattr(2)`.
pub const AT_RECURSIVE: u32 = 0x0000_8000;

/// `MOVE_MOUNT_F_EMPTY_PATH` flag for `move_mount(2)`.
pub const MOVE_MOUNT_F_EMPTY_PATH: u32 = 0x0000_0004;

/// `MOVE_MOUNT_BENEATH` flag for `move_mount(2)` (Linux 6.5+).
pub const MOVE_MOUNT_BENEATH: u32 = 0x0000_0200;

/// `MNT_DETACH` flag for `umount2(2)`.
pub const MNT_DETACH: i32 = libc::MNT_DETACH;

const FSCONFIG_SET_FLAG: u32 = 0;
const FSCONFIG_SET_STRING: u32 = 1;
const FSCONFIG_SET_FD: u32 = 5;
const FSCONFIG_CMD_CREATE: u32 = 6;

/// Linux `SYS_mount_setattr` syscall number (`442` on x86_64 and aarch64).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const SYS_MOUNT_SETATTR: libc::c_long = 442;

/// Linux `<linux/loop.h>` ioctl numbers for loop-device EROFS fallback.
const LOOP_SET_FD: libc::Ioctl = 0x4C00;
const LOOP_CLR_FD: libc::Ioctl = 0x4C01;
const LOOP_SET_STATUS64: libc::Ioctl = 0x4C04;
const LOOP_CTL_GET_FREE: libc::Ioctl = 0x4C82;
const LO_FLAGS_READ_ONLY: u32 = 1;
const LO_FLAGS_AUTOCLEAR: u32 = 4;

const FORBIDDEN_OVERLAY_XATTRS: &[&str] = &[
    "user.overlay.redirect",
    "trusted.overlay.redirect",
    "user.overlay.metacopy",
    "trusted.overlay.metacopy",
];

const OPAQUE_XATTRS: &[&str] = &["user.overlay.opaque", "trusted.overlay.opaque"];
const WHITEOUT_XATTRS: &[&str] = &["user.overlay.whiteout", "trusted.overlay.whiteout"];

mod syscalls {
    use std::ffi::CStr;
    use std::io;
    use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

    use super::{FSCONFIG_CMD_CREATE, FSCONFIG_SET_FD, FSCONFIG_SET_FLAG, FSCONFIG_SET_STRING};

    pub(super) fn fsopen(fstype: &CStr, flags: u32) -> io::Result<OwnedFd> {
        // SAFETY: `fstype` is a valid NUL-terminated C string for the duration
        // of the syscall. `SYS_fsopen` returns a new file descriptor >= 0 or
        // -1 with errno set.
        let fd =
            unsafe { libc::syscall(libc::SYS_fsopen, fstype.as_ptr(), libc::c_uint::from(flags)) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let raw = i32::try_from(fd)
            .map_err(|_| io::Error::other("fsopen returned out-of-range descriptor"))?;
        // SAFETY: `raw` is a freshly created, valid, exclusively owned fd.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }

    pub(super) fn fsconfig_set_flag(fsfd: BorrowedFd<'_>, key: &CStr) -> io::Result<()> {
        // SAFETY: `key` is a valid NUL-terminated C string; value and aux are
        // null/0 as required by `FSCONFIG_SET_FLAG`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_fsconfig,
                fsfd.as_raw_fd(),
                libc::c_uint::from(FSCONFIG_SET_FLAG),
                key.as_ptr(),
                std::ptr::null::<libc::c_void>(),
                0 as libc::c_int,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub(super) fn fsconfig_set_string(
        fsfd: BorrowedFd<'_>,
        key: &CStr,
        value: &CStr,
    ) -> io::Result<()> {
        // SAFETY: `key` and `value` are valid NUL-terminated C strings; aux is
        // 0 as required by `FSCONFIG_SET_STRING`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_fsconfig,
                fsfd.as_raw_fd(),
                libc::c_uint::from(FSCONFIG_SET_STRING),
                key.as_ptr(),
                value.as_ptr(),
                0 as libc::c_int,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub(super) fn fsconfig_set_fd(
        fsfd: BorrowedFd<'_>,
        key: &CStr,
        fd: BorrowedFd<'_>,
    ) -> io::Result<()> {
        // SAFETY: `key` is a valid NUL-terminated C string; `fd` is a live open
        // descriptor passed in `aux` as required by `FSCONFIG_SET_FD`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_fsconfig,
                fsfd.as_raw_fd(),
                libc::c_uint::from(FSCONFIG_SET_FD),
                key.as_ptr(),
                std::ptr::null::<libc::c_void>(),
                fd.as_raw_fd(),
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub(super) fn fsconfig_cmd_create(fsfd: BorrowedFd<'_>) -> io::Result<()> {
        // SAFETY: `FSCONFIG_CMD_CREATE` takes null key/value and aux 0.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_fsconfig,
                fsfd.as_raw_fd(),
                libc::c_uint::from(FSCONFIG_CMD_CREATE),
                std::ptr::null::<libc::c_char>(),
                std::ptr::null::<libc::c_void>(),
                0 as libc::c_int,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub(super) fn fsmount(
        fsfd: BorrowedFd<'_>,
        flags: u32,
        attr_flags: u64,
    ) -> io::Result<OwnedFd> {
        // SAFETY: `fsfd` is a valid filesystem context descriptor. `SYS_fsmount`
        // returns a new detached mount fd >= 0 or -1 with errno set.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_fsmount,
                fsfd.as_raw_fd(),
                libc::c_uint::from(flags),
                attr_flags,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let raw = i32::try_from(fd)
            .map_err(|_| io::Error::other("fsmount returned out-of-range descriptor"))?;
        // SAFETY: `raw` is a freshly created, valid, exclusively owned fd.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }

    pub(super) fn move_mount(
        from_dfd: BorrowedFd<'_>,
        from_path: &CStr,
        to_dfd: i32,
        to_path: &CStr,
        flags: u32,
    ) -> io::Result<()> {
        // SAFETY: `from_path` and `to_path` are valid NUL-terminated C strings
        // and `from_dfd` is an open mount descriptor.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_move_mount,
                from_dfd.as_raw_fd(),
                from_path.as_ptr(),
                to_dfd,
                to_path.as_ptr(),
                libc::c_uint::from(flags),
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub(super) fn umount2(target: &CStr, flags: i32) -> io::Result<()> {
        // SAFETY: `target` is a valid NUL-terminated C string.
        let rc = unsafe { libc::umount2(target.as_ptr(), flags) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    #[repr(C)]
    pub(super) struct MountAttrArg {
        pub(super) attr_set: u64,
        pub(super) attr_clr: u64,
        pub(super) propagation: u64,
        pub(super) userns_fd: u64,
    }

    #[repr(C)]
    pub(super) struct LoopInfo64 {
        pub(super) lo_device: u64,
        pub(super) lo_inode: u64,
        pub(super) lo_rdevice: u64,
        pub(super) lo_offset: u64,
        pub(super) lo_sizelimit: u64,
        pub(super) lo_number: u32,
        pub(super) lo_encrypt_type: u32,
        pub(super) lo_encrypt_key_size: u32,
        pub(super) lo_flags: u32,
        pub(super) lo_file_name: [u8; 64],
        pub(super) lo_crypt_name: [u8; 64],
        pub(super) lo_encrypt_key: [u8; 32],
        pub(super) lo_init: [u64; 2],
    }

    pub(super) fn mount_setattr(
        dfd: BorrowedFd<'_>,
        path: &CStr,
        flags: u32,
        attr: &MountAttrArg,
    ) -> io::Result<()> {
        // SAFETY: `dfd` is an open directory/mount descriptor, `path` is a valid
        // NUL-terminated C string, and `attr` is a fully initialized
        // `MOUNT_ATTR_SIZE_VER0` (32-byte) `struct mount_attr`.
        let rc = unsafe {
            libc::syscall(
                super::SYS_MOUNT_SETATTR,
                dfd.as_raw_fd(),
                path.as_ptr(),
                libc::c_uint::from(flags),
                std::ptr::from_ref(attr),
                std::mem::size_of::<MountAttrArg>(),
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub(super) fn loop_ctl_get_free(ctl_fd: BorrowedFd<'_>) -> io::Result<i32> {
        // SAFETY: `ctl_fd` is an open `/dev/loop-control` descriptor;
        // `LOOP_CTL_GET_FREE` takes no pointer argument and returns the free
        // loop minor number >= 0 or -1 with errno set.
        let rc = unsafe { libc::ioctl(ctl_fd.as_raw_fd(), super::LOOP_CTL_GET_FREE) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc)
        }
    }

    pub(super) fn loop_set_fd(
        loop_fd: BorrowedFd<'_>,
        backing_fd: BorrowedFd<'_>,
    ) -> io::Result<()> {
        // SAFETY: Both `loop_fd` and `backing_fd` are valid open descriptors;
        // `LOOP_SET_FD` expects the backing fd passed by value.
        let rc = unsafe {
            libc::ioctl(
                loop_fd.as_raw_fd(),
                super::LOOP_SET_FD,
                backing_fd.as_raw_fd() as libc::c_ulong,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub(super) fn loop_set_status64(loop_fd: BorrowedFd<'_>, info: &LoopInfo64) -> io::Result<()> {
        // SAFETY: `loop_fd` is a bound loop device fd and `info` points to a
        // valid initialized `struct loop_info64`.
        let rc = unsafe {
            libc::ioctl(
                loop_fd.as_raw_fd(),
                super::LOOP_SET_STATUS64,
                std::ptr::from_ref(info),
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub(super) fn loop_clr_fd(loop_fd: BorrowedFd<'_>) -> io::Result<()> {
        // SAFETY: `loop_fd` is a valid open loop device descriptor.
        let rc = unsafe { libc::ioctl(loop_fd.as_raw_fd(), super::LOOP_CLR_FD) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub(super) fn legacy_mount(
        source: &CStr,
        target: &CStr,
        fstype: &CStr,
        flags: libc::c_ulong,
        data: &CStr,
    ) -> io::Result<()> {
        // SAFETY: `source`, `target`, `fstype`, and `data` are valid
        // NUL-terminated C strings for the duration of `mount(2)`.
        let rc = unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                fstype.as_ptr(),
                flags,
                data.as_ptr().cast::<libc::c_void>(),
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub(super) fn spawn_in_new_session(
        cmd: &mut std::process::Command,
    ) -> io::Result<std::process::Child> {
        use std::os::unix::process::CommandExt as _;

        // SAFETY: The `pre_exec` closure invokes only the async-signal-safe
        // POSIX `setsid(2)` syscall before `execve` and performs no allocations
        // or locking.
        unsafe {
            cmd.pre_exec(|| {
                let _ = libc::setsid();
                Ok(())
            });
        }
        cmd.spawn()
    }
}

/// Spawns `cmd` detached into its own Unix session (`setsid(2)`).
///
/// # Errors
///
/// Returns any underlying `fork`/`exec` I/O error from [`Command::spawn`].
pub fn spawn_in_new_session(cmd: &mut Command) -> io::Result<std::process::Child> {
    syscalls::spawn_in_new_session(cmd)
}

fn cstring_from_bytes(bytes: &[u8], label: &str) -> Result<CString, MountError> {
    CString::new(bytes).map_err(|_| MountError::InvalidParameter {
        detail: format!("{label} contains interior NUL byte"),
    })
}

/// Applies every [`Config`] entry to an open `fsopen` context descriptor and
/// executes `FSCONFIG_CMD_CREATE`.
///
/// For [`Config::Descriptor`], opens each layer directory with
/// `O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` and passes the descriptor via
/// `FSCONFIG_SET_FD` so no path bytes are parsed by the kernel and symlinked
/// mount layer roots cannot redirect overlayfs mounts.
///
/// # Errors
///
/// Returns [`MountError::InvalidParameter`] if any key/value contains a NUL
/// byte, or [`MountError::Io`] on any `openat` or `fsconfig` syscall failure.
pub fn apply_fsconfig(fsfd: BorrowedFd<'_>, configs: &[Config]) -> Result<(), MountError> {
    for item in configs {
        match item {
            Config::Descriptor { key, path } => {
                let c_key = cstring_from_bytes(key, "fsconfig key")?;
                let os_path = Path::new(OsStr::from_bytes(path));
                let dir_fd = openat(
                    CWD,
                    os_path,
                    OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|err| MountError::Io {
                    op: "openat(O_PATH|O_DIRECTORY|O_NOFOLLOW)",
                    source: io::Error::from(err),
                })?;
                syscalls::fsconfig_set_fd(fsfd, &c_key, dir_fd.as_fd()).map_err(|source| {
                    MountError::Io {
                        op: "fsconfig(FSCONFIG_SET_FD)",
                        source,
                    }
                })?;
            }
            Config::String { key, value } => {
                let c_key = cstring_from_bytes(key, "fsconfig key")?;
                let c_val = cstring_from_bytes(value, "fsconfig value")?;
                syscalls::fsconfig_set_string(fsfd, &c_key, &c_val).map_err(|source| {
                    MountError::Io {
                        op: "fsconfig(FSCONFIG_SET_STRING)",
                        source,
                    }
                })?;
            }
            Config::Flag { key } => {
                let c_key = cstring_from_bytes(key, "fsconfig key")?;
                syscalls::fsconfig_set_flag(fsfd, &c_key).map_err(|source| MountError::Io {
                    op: "fsconfig(FSCONFIG_SET_FLAG)",
                    source,
                })?;
            }
        }
    }

    syscalls::fsconfig_cmd_create(fsfd).map_err(|source| MountError::Io {
        op: "fsconfig(FSCONFIG_CMD_CREATE)",
        source,
    })
}

/// Creates a detached mount descriptor via `fsopen` + [`apply_fsconfig`] +
/// `fsmount`.
///
/// # Errors
///
/// Returns [`MountError`] if any parameter is invalid or any mount syscall fails.
pub fn create_detached_mount(
    fstype: &str,
    configs: &[Config],
    mount_attrs: u64,
) -> Result<OwnedFd, MountError> {
    let c_fstype = cstring_from_bytes(fstype.as_bytes(), "fstype")?;
    let fsfd = syscalls::fsopen(&c_fstype, FSOPEN_CLOEXEC).map_err(|source| MountError::Io {
        op: "fsopen",
        source,
    })?;
    apply_fsconfig(fsfd.as_fd(), configs)?;
    syscalls::fsmount(fsfd.as_fd(), FSMOUNT_CLOEXEC, mount_attrs).map_err(|source| MountError::Io {
        op: "fsmount",
        source,
    })
}

/// Executes a legacy `mount(2)` call for kernels older than 6.13.
///
/// # Errors
///
/// Returns [`MountError::DataTooLong`] if `call.data().len() > DATA_LIMIT`,
/// [`MountError::InvalidParameter`] on interior NUL bytes, or [`MountError::Io`]
/// if `mount(2)` fails.
pub fn exec_legacy_mount(target: &Path, call: &MountCall) -> Result<(), MountError> {
    let data = call.data();
    if data.len() > DATA_LIMIT {
        return Err(MountError::DataTooLong { len: data.len() });
    }

    let c_source = cstring_from_bytes(&call.source, "mount source")?;
    let c_target = cstring_from_bytes(target.as_os_str().as_bytes(), "mount target")?;
    let c_fstype = cstring_from_bytes(&call.fstype, "mount fstype")?;
    let c_data = cstring_from_bytes(&data, "mount data")?;

    let mut flags: libc::c_ulong = 0;
    for flag in &call.flags {
        match flag {
            Flag::ReadOnly => flags |= libc::MS_RDONLY,
            Flag::NoSuid => flags |= libc::MS_NOSUID,
            Flag::NoDev => flags |= libc::MS_NODEV,
        }
    }

    syscalls::legacy_mount(&c_source, &c_target, &c_fstype, flags, &c_data).map_err(|source| {
        MountError::Io {
            op: "mount",
            source,
        }
    })
}

/// Attaches a detached mount descriptor directly onto `mountpoint` (first
/// mount) or beneath the existing top mount (`beneath = true`,
/// `MOVE_MOUNT_BENEATH`).
///
/// # Errors
///
/// Returns [`MountError`] if `mountpoint` contains a NUL byte or `move_mount`
/// fails.
pub fn attach_detached_mount(
    detached_mount: BorrowedFd<'_>,
    mountpoint: &Path,
    beneath: bool,
) -> Result<(), MountError> {
    let empty = cstring_from_bytes(b"", "empty path")?;
    let c_target = cstring_from_bytes(mountpoint.as_os_str().as_bytes(), "mountpoint")?;
    let mut flags = MOVE_MOUNT_F_EMPTY_PATH;
    if beneath {
        flags |= MOVE_MOUNT_BENEATH;
    }
    syscalls::move_mount(detached_mount, &empty, libc::AT_FDCWD, &c_target, flags).map_err(
        |source| MountError::Io {
            op: "move_mount",
            source,
        },
    )
}

/// Detaches the top mount at `mountpoint` using `umount2(MNT_DETACH)`.
///
/// # Errors
///
/// Returns [`MountError`] if `mountpoint` contains a NUL byte or `umount2` fails.
pub fn detach_top_mount(mountpoint: &Path) -> Result<(), MountError> {
    let c_target = cstring_from_bytes(mountpoint.as_os_str().as_bytes(), "mountpoint")?;
    syscalls::umount2(&c_target, MNT_DETACH).map_err(|source| MountError::Io {
        op: "umount2(MNT_DETACH)",
        source,
    })
}

/// Detaches the specific mount identified by `mount_fd` (for example a mount
/// installed beneath an existing mount via `MOVE_MOUNT_BENEATH`) using
/// `umount2("/proc/self/fd/<fd>", MNT_DETACH)`.
///
/// Retries `EINTR` up to three times so rollback after a failed top-mount
/// detach cleans up the orphaned beneath-mount reliably.
///
/// # Errors
///
/// Returns [`MountError`] if `umount2` fails.
pub fn detach_mount_fd(mount_fd: BorrowedFd<'_>) -> Result<(), MountError> {
    let proc_path = format!("/proc/self/fd/{}", mount_fd.as_raw_fd());
    let c_target = cstring_from_bytes(proc_path.as_bytes(), "proc mount fd")?;
    let mut last_err = None;
    for _ in 0..3 {
        match syscalls::umount2(&c_target, MNT_DETACH) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                last_err = Some(err);
                continue;
            }
            Err(source) => {
                return Err(MountError::Io {
                    op: "umount2(MNT_DETACH mount_fd)",
                    source,
                });
            }
        }
    }
    Err(MountError::Io {
        op: "umount2(MNT_DETACH mount_fd)",
        source: last_err.unwrap_or_else(|| io::Error::from(io::ErrorKind::Interrupted)),
    })
}

/// Applies an ID-mapped user namespace (`MOUNT_ATTR_IDMAP`) to the mount
/// referenced by `dir_fd` via `SYS_mount_setattr` (`AT_EMPTY_PATH | AT_RECURSIVE`).
///
/// # Errors
///
/// Returns [`MountError::Io`] if `mount_setattr(2)` fails (for example
/// `EPERM`, `EINVAL`, or `EOPNOTSUPP`).
pub fn apply_mount_idmap(
    dir_fd: BorrowedFd<'_>,
    userns_fd: BorrowedFd<'_>,
) -> Result<(), MountError> {
    let empty = cstring_from_bytes(b"", "empty path")?;
    let userns_raw =
        u64::try_from(userns_fd.as_raw_fd()).map_err(|_| MountError::InvalidParameter {
            detail: "negative userns file descriptor".to_owned(),
        })?;
    let attr = syscalls::MountAttrArg {
        attr_set: MOUNT_ATTR_IDMAP,
        attr_clr: 0,
        propagation: 0,
        userns_fd: userns_raw,
    };
    syscalls::mount_setattr(dir_fd, &empty, AT_EMPTY_PATH | AT_RECURSIVE, &attr).map_err(|source| {
        MountError::Io {
            op: "mount_setattr(MOUNT_ATTR_IDMAP)",
            source,
        }
    })
}

/// Mounts a read-only EROFS composefs image at `mountpoint`.
///
/// Prefers Linux 6.12+ file-backed EROFS via `fsopen("erofs")` +
/// `fsconfig(FSCONFIG_SET_STRING, "source", image_path)` + `fsmount` +
/// `move_mount`, automatically falling back to a read-only auto-clearing loop
/// device (`/dev/loop-control` + `LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR`) on
/// kernels without file-backed EROFS support.
///
/// # Errors
///
/// Returns [`MountError`] if paths contain interior NUL bytes or both
/// file-backed and loop-backed mount paths fail.
pub fn mount_erofs_image(image_path: &Path, mountpoint: &Path) -> Result<(), MountError> {
    let source_bytes = image_path.as_os_str().as_bytes().to_vec();
    let configs = vec![
        Config::String {
            key: b"source".to_vec(),
            value: source_bytes,
        },
        Config::Flag {
            key: b"ro".to_vec(),
        },
    ];
    let mount_attrs = MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV;

    match create_detached_mount("erofs", &configs, mount_attrs) {
        Ok(detached) => attach_detached_mount(detached.as_fd(), mountpoint, false),
        Err(MountError::Io { source, .. })
            if matches!(
                source.raw_os_error(),
                Some(libc::ENOTBLK | libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP)
            ) =>
        {
            mount_erofs_via_loop(image_path, mountpoint)
        }
        Err(err) => Err(err),
    }
}

fn mount_erofs_via_loop(image_path: &Path, mountpoint: &Path) -> Result<(), MountError> {
    const MAX_LOOP_ACQUIRE_ATTEMPTS: usize = 16;

    let image_file = OpenOptions::new()
        .read(true)
        .open(image_path)
        .map_err(|source| MountError::Io {
            op: "open(erofs image)",
            source,
        })?;
    let ctl = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/loop-control")
        .map_err(|source| MountError::Io {
            op: "open(/dev/loop-control)",
            source,
        })?;

    let (loop_path, loop_file) = {
        let mut bound: Option<(PathBuf, File)> = None;
        let mut last_busy: Option<io::Error> = None;

        for _ in 0..MAX_LOOP_ACQUIRE_ATTEMPTS {
            let loop_num =
                syscalls::loop_ctl_get_free(ctl.as_fd()).map_err(|source| MountError::Io {
                    op: "ioctl(LOOP_CTL_GET_FREE)",
                    source,
                })?;
            let candidate_path = PathBuf::from(format!("/dev/loop{loop_num}"));
            let candidate_file = match OpenOptions::new()
                .read(true)
                .write(true)
                .open(&candidate_path)
            {
                Ok(file) => file,
                Err(source) if source.raw_os_error() == Some(libc::EBUSY) => {
                    last_busy = Some(source);
                    continue;
                }
                Err(source) => {
                    return Err(MountError::Io {
                        op: "open(/dev/loopN)",
                        source,
                    });
                }
            };

            match syscalls::loop_set_fd(candidate_file.as_fd(), image_file.as_fd()) {
                Ok(()) => {
                    bound = Some((candidate_path, candidate_file));
                    break;
                }
                Err(source) if source.raw_os_error() == Some(libc::EBUSY) => {
                    last_busy = Some(source);
                    continue;
                }
                Err(source) => {
                    return Err(MountError::Io {
                        op: "ioctl(LOOP_SET_FD)",
                        source,
                    });
                }
            }
        }

        match bound {
            Some(pair) => pair,
            None => {
                return Err(MountError::Io {
                    op: "ioctl(LOOP_SET_FD)",
                    source: last_busy.unwrap_or_else(|| io::Error::from_raw_os_error(libc::EBUSY)),
                });
            }
        }
    };

    let mut info = syscalls::LoopInfo64 {
        lo_device: 0,
        lo_inode: 0,
        lo_rdevice: 0,
        lo_offset: 0,
        lo_sizelimit: 0,
        lo_number: 0,
        lo_encrypt_type: 0,
        lo_encrypt_key_size: 0,
        lo_flags: LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR,
        lo_file_name: [0u8; 64],
        lo_crypt_name: [0u8; 64],
        lo_encrypt_key: [0u8; 32],
        lo_init: [0u64; 2],
    };
    let img_bytes = image_path.as_os_str().as_bytes();
    let copy_len = img_bytes.len().min(63);
    info.lo_file_name[..copy_len].copy_from_slice(&img_bytes[..copy_len]);

    if let Err(source) = syscalls::loop_set_status64(loop_file.as_fd(), &info) {
        let _ = syscalls::loop_clr_fd(loop_file.as_fd());
        return Err(MountError::Io {
            op: "ioctl(LOOP_SET_STATUS64)",
            source,
        });
    }

    let c_source = cstring_from_bytes(loop_path.as_os_str().as_bytes(), "loop device")?;
    let c_target = cstring_from_bytes(mountpoint.as_os_str().as_bytes(), "mountpoint")?;
    let c_fstype = cstring_from_bytes(b"erofs", "fstype")?;
    let c_data = cstring_from_bytes(b"", "erofs mount data")?;
    let flags = libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV;

    if let Err(source) = syscalls::legacy_mount(&c_source, &c_target, &c_fstype, flags, &c_data) {
        let _ = syscalls::loop_clr_fd(loop_file.as_fd());
        return Err(MountError::Io {
            op: "mount(erofs loop)",
            source,
        });
    }

    Ok(())
}

/// Unmounts a mounted EROFS composefs image at `mountpoint` via
/// `umount2(MNT_DETACH)`. Any fallback loop device configured with
/// `LO_FLAGS_AUTOCLEAR` is automatically detached by the kernel once the mount
/// finishes draining.
///
/// # Errors
///
/// Returns [`MountError`] if `mountpoint` contains a NUL byte or `umount2` fails.
pub fn unmount_erofs_image(mountpoint: &Path) -> Result<(), MountError> {
    detach_top_mount(mountpoint)
}

/// Creates a detached read-only FUSE mount (`ro,nosuid,nodev`) bound to
/// `fuse_fd` via Linux's new mount API (`fsopen("fuse")` + `fsconfig` +
/// `FSCONFIG_CMD_CREATE` + `fsmount`).
///
/// The returned detached mount descriptor can be attached initially onto a
/// mountpoint (`attach_detached_mount(..., false)`) or atomically installed
/// beneath a live mount (`attach_detached_mount(..., true)` +
/// `detach_top_mount`).
///
/// # Errors
///
/// Returns [`MountError`] if configuring or creating the FUSE mount fails.
pub fn mount_fuse_detached(
    fuse_fd: BorrowedFd<'_>,
    rootmode: u32,
    uid: u32,
    gid: u32,
) -> Result<OwnedFd, MountError> {
    let fd_str = fuse_fd.as_raw_fd().to_string();
    let rootmode_str = format!("{rootmode:o}");
    let uid_str = uid.to_string();
    let gid_str = gid.to_string();

    let configs = vec![
        Config::String {
            key: b"source".to_vec(),
            value: b"terrane-fuse".to_vec(),
        },
        Config::String {
            key: b"fd".to_vec(),
            value: fd_str.into_bytes(),
        },
        Config::String {
            key: b"rootmode".to_vec(),
            value: rootmode_str.into_bytes(),
        },
        Config::String {
            key: b"user_id".to_vec(),
            value: uid_str.into_bytes(),
        },
        Config::String {
            key: b"group_id".to_vec(),
            value: gid_str.into_bytes(),
        },
        Config::Flag {
            key: b"allow_other".to_vec(),
        },
        Config::Flag {
            key: b"default_permissions".to_vec(),
        },
        Config::Flag {
            key: b"ro".to_vec(),
        },
    ];
    let mount_attrs = MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV;

    create_detached_mount("fuse", &configs, mount_attrs)
}

/// Mounts an already-opened `/dev/fuse` descriptor onto `mountpoint` as a
/// read-only FUSE filesystem (`ro,nosuid,nodev`), preferring Linux's new mount
/// API ([`mount_fuse_detached`] + `move_mount`) with a legacy `mount(2)`
/// fallback.
///
/// # Errors
///
/// Returns [`MountError`] if `mountpoint` contains an interior NUL byte or
/// mounting fails.
pub fn mount_fuse_dev(
    fuse_fd: BorrowedFd<'_>,
    mountpoint: &Path,
    root_mode: u32,
    user_id: u32,
    group_id: u32,
) -> Result<(), MountError> {
    match mount_fuse_detached(fuse_fd, root_mode, user_id, group_id) {
        Ok(detached) => attach_detached_mount(detached.as_fd(), mountpoint, false),
        Err(MountError::Io { source, .. })
            if matches!(
                source.raw_os_error(),
                Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP)
            ) =>
        {
            let fd_str = fuse_fd.as_raw_fd().to_string();
            let rootmode_str = format!("{root_mode:o}");
            let uid_str = user_id.to_string();
            let gid_str = group_id.to_string();
            let data = format!(
                "fd={fd_str},rootmode={rootmode_str},user_id={uid_str},group_id={gid_str},allow_other,default_permissions"
            );
            let c_source = cstring_from_bytes(b"terrane-fuse", "fuse source")?;
            let c_target = cstring_from_bytes(mountpoint.as_os_str().as_bytes(), "mountpoint")?;
            let c_fstype = cstring_from_bytes(b"fuse", "fstype")?;
            let c_data = cstring_from_bytes(data.as_bytes(), "fuse mount data")?;
            let flags = libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV;
            syscalls::legacy_mount(&c_source, &c_target, &c_fstype, flags, &c_data).map_err(
                |source| MountError::Io {
                    op: "mount(fuse)",
                    source,
                },
            )
        }
        Err(err) => Err(err),
    }
}

fn absolutize_path(path: &Path) -> Result<PathBuf, MountError> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .map_err(|source| MountError::Io {
                op: "current_dir",
                source,
            })
    }
}

/// Stacks a writable Linux `overlayfs` mount (`nosuid,nodev,userxattr`,
/// `redirect_dir=nofollow`, `metacopy=off`, `index=off`) over `lower`, `upper`, and
/// `work` onto `mountpoint`.
///
/// Prefers Linux's new mount API (`fsopen("overlay")` + `FSCONFIG_SET_FD` via
/// [`writable_setup`] + `fsmount` + `move_mount`), falling back to legacy
/// `mount(2)` via [`writable_mount`] + [`exec_legacy_mount`] on kernels that
/// do not support descriptor-based overlayfs configuration.
///
/// # Errors
///
/// Returns [`MountError::InvalidParameter`] if any path contains an interior
/// NUL byte, [`MountError::DataTooLong`] if the legacy fallback option string
/// exceeds [`DATA_LIMIT`], or [`MountError::Io`] if mounting fails.
pub fn mount_overlay(
    lower: &Path,
    upper: &Path,
    work: &Path,
    mountpoint: &Path,
) -> Result<(), MountError> {
    let lower_abs = absolutize_path(lower)?;
    let upper_abs = absolutize_path(upper)?;
    let work_abs = absolutize_path(work)?;

    let lower_bytes = lower_abs.as_os_str().as_bytes();
    let upper_bytes = upper_abs.as_os_str().as_bytes();
    let work_bytes = work_abs.as_os_str().as_bytes();

    let configs = writable_setup(lower_bytes, upper_bytes, work_bytes).ok_or_else(|| {
        MountError::InvalidParameter {
            detail: "overlay layer path must be absolute without NUL bytes".to_owned(),
        }
    })?;
    let mount_attrs = MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV;

    match create_detached_mount("overlay", &configs, mount_attrs) {
        Ok(detached) => attach_detached_mount(detached.as_fd(), mountpoint, false),
        Err(MountError::Io { source, .. })
            if matches!(
                source.raw_os_error(),
                Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP)
            ) =>
        {
            let call = writable_mount(lower_bytes, upper_bytes, work_bytes).ok_or_else(|| {
                let raw_len = writable_call(lower_bytes, upper_bytes, work_bytes)
                    .data()
                    .len();
                if raw_len > DATA_LIMIT {
                    MountError::DataTooLong { len: raw_len }
                } else {
                    MountError::InvalidParameter {
                        detail: "invalid legacy overlay mount parameters".to_owned(),
                    }
                }
            })?;
            exec_legacy_mount(mountpoint, &call)
        }
        Err(err) => Err(err),
    }
}

/// Exclusive per-mountpoint advisory `flock` guard serializing concurrent
/// `MOVE_MOUNT_BENEATH` + `umount2(MNT_DETACH)` replacements
/// (`Terrane.Realize` per-mountpoint serialization requirement) and persisting
/// a monotonic mount generation sequence number.
#[derive(Debug)]
pub struct MountLock {
    file: File,
}

impl MountLock {
    /// Opens or creates `lock_path` with `O_NOFOLLOW` and acquires an exclusive
    /// `flock(LOCK_EX)` (retrying `EINTR`).
    ///
    /// The lock is released automatically when this guard is dropped.
    ///
    /// # Errors
    ///
    /// Returns [`MountError::Io`] if opening or locking `lock_path` fails.
    pub fn acquire(lock_path: &Path) -> Result<Self, MountError> {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .custom_flags(libc::O_NOFOLLOW)
            .open(lock_path)
            .map_err(|source| MountError::Io {
                op: "open(mount lock)",
                source,
            })?;

        loop {
            match flock(file.as_fd(), FlockOperation::LockExclusive) {
                Ok(()) => break,
                Err(rustix::io::Errno::INTR) => continue,
                Err(err) => {
                    return Err(MountError::Io {
                        op: "flock(LOCK_EX)",
                        source: io::Error::from(err),
                    });
                }
            }
        }

        Ok(Self { file })
    }

    /// Reads the monotonic mount replacement sequence number stored in this lock
    /// file (`0` when newly created or empty).
    ///
    /// # Errors
    ///
    /// Returns [`MountError::Io`] or [`MountError::InvalidParameter`] if the
    /// lock file cannot be read or contains malformed sequence bytes.
    pub fn read_seq(&mut self) -> Result<u64, MountError> {
        self.file
            .seek(SeekFrom::Start(0))
            .map_err(|source| MountError::Io {
                op: "seek(mount lock)",
                source,
            })?;
        let mut raw = String::new();
        self.file
            .read_to_string(&mut raw)
            .map_err(|source| MountError::Io {
                op: "read(mount lock)",
                source,
            })?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(0);
        }
        trimmed
            .parse::<u64>()
            .map_err(|_| MountError::InvalidParameter {
                detail: format!("corrupt mount sequence counter `{trimmed}`"),
            })
    }

    /// Persists a new monotonic mount sequence number in this lock file by
    /// overwriting a fixed-width 20-digit zero-padded ASCII line at offset 0
    /// without truncating the file to zero length, followed by `sync_data()`.
    ///
    /// # Errors
    ///
    /// Returns [`MountError::Io`] if seeking, writing, or syncing fails.
    pub fn write_seq(&mut self, seq: u64) -> Result<(), MountError> {
        let encoded = format!("{seq:020}\n");
        self.file
            .seek(SeekFrom::Start(0))
            .map_err(|source| MountError::Io {
                op: "seek(mount lock)",
                source,
            })?;
        self.file
            .write_all(encoded.as_bytes())
            .map_err(|source| MountError::Io {
                op: "write(mount lock)",
                source,
            })?;
        self.file.sync_data().map_err(|source| MountError::Io {
            op: "fdatasync(mount lock)",
            source,
        })
    }
}

fn replace_mount_locked(
    guard: &mut MountLock,
    mountpoint: &Path,
    detached_mount: BorrowedFd<'_>,
    is_first_mount: bool,
    seq: u64,
) -> Result<(), MountError> {
    let current_seq = guard.read_seq()?;
    if seq <= current_seq {
        return Err(MountError::InvalidParameter {
            detail: format!(
                "stale mount replacement sequence {seq} (current persisted sequence is {current_seq})"
            ),
        });
    }

    if is_first_mount {
        attach_detached_mount(detached_mount, mountpoint, false)?;
        if let Err(err) = guard.write_seq(seq) {
            let _ = detach_top_mount(mountpoint);
            return Err(err);
        }
        return Ok(());
    }

    attach_detached_mount(detached_mount, mountpoint, true)?;
    let mut detach_err = None;
    for _ in 0..3 {
        match detach_top_mount(mountpoint) {
            Ok(()) => {
                detach_err = None;
                break;
            }
            Err(MountError::Io { ref source, .. })
                if source.kind() == io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(err) => {
                detach_err = Some(err);
                break;
            }
        }
    }

    if let Some(err) = detach_err {
        // Detaching the superseded top mount failed after MOVE_MOUNT_BENEATH:
        // detach the newly inserted beneath-mount on rollback and do not
        // advance the monotonic sequence counter so a retry sees a clean stack.
        if let Err(rollback_err) = detach_mount_fd(detached_mount) {
            tracing::error!(
                mountpoint = %mountpoint.display(),
                seq,
                error = %rollback_err,
                "failed to detach beneath-mount during MOVE_MOUNT_BENEATH rollback"
            );
        }
        tracing::error!(
            mountpoint = %mountpoint.display(),
            seq,
            error = %err,
            "detach_top_mount failed after MOVE_MOUNT_BENEATH; rolled back beneath-mount and sequence update"
        );
        return Err(err);
    }

    guard.write_seq(seq)
}

/// Atomically installs or replaces the mount at `mountpoint` while holding an
/// exclusive per-mountpoint [`MountLock`] and enforcing a strictly monotonic
/// sequence number `seq > persisted_seq`.
///
/// If `detach_top_mount` fails after `MOVE_MOUNT_BENEATH`, retries `EINTR` and
/// rolls back by leaving the sequence counter unadvanced so stale callers never
/// corrupt the mount stack.
///
/// # Errors
///
/// Returns [`MountError::InvalidParameter`] if `seq` is stale (`seq <= current`),
/// or [`MountError`] if acquiring the lock or executing `move_mount` /
/// `umount2` fails.
pub fn replace_mount_guarded(
    lock_path: &Path,
    mountpoint: &Path,
    detached_mount: BorrowedFd<'_>,
    is_first_mount: bool,
    seq: u64,
) -> Result<(), MountError> {
    let mut guard = MountLock::acquire(lock_path)?;
    replace_mount_locked(&mut guard, mountpoint, detached_mount, is_first_mount, seq)
}

/// Atomically installs or replaces the mount at `mountpoint` while holding an
/// exclusive per-mountpoint [`MountLock`].
///
/// When `is_first_mount` is `true`, performs a single `move_mount` onto the
/// empty mountpoint. Otherwise installs `detached_mount` beneath the current
/// top mount with `MOVE_MOUNT_BENEATH` and immediately detaches the old top
/// mount with `umount2(MNT_DETACH)` before dropping the lock.
///
/// # Errors
///
/// Returns [`MountError`] if acquiring the lock or executing `move_mount` /
/// `umount2` fails.
pub fn replace_mount(
    lock_path: &Path,
    mountpoint: &Path,
    detached_mount: BorrowedFd<'_>,
    is_first_mount: bool,
) -> Result<(), MountError> {
    let mut guard = MountLock::acquire(lock_path)?;
    let next_seq = guard.read_seq()?.saturating_add(1);
    replace_mount_locked(
        &mut guard,
        mountpoint,
        detached_mount,
        is_first_mount,
        next_seq,
    )
}

fn is_xattr_absent(err: rustix::io::Errno) -> bool {
    err == rustix::io::Errno::NODATA
}

/// Reads an extended attribute from an open `O_NOFOLLOW` descriptor, returning
/// `Ok(None)` on `ENODATA` (or `EOPNOTSUPP` solely for `trusted.*` on
/// filesystems without trusted xattrs) and failing closed on every other error
/// — including `EOPNOTSUPP` on `user.overlay.*`, `EPERM`, `EACCES`, and `EIO`.
fn read_fd_xattr(
    fd: BorrowedFd<'_>,
    entry_path: &Path,
    xattr: &'static str,
) -> Result<Option<Vec<u8>>, MountError> {
    let mut buf = [0u8; 64];
    match fgetxattr(fd, xattr, &mut buf) {
        Ok(len) => Ok(Some(buf[..len].to_vec())),
        Err(err) if is_xattr_absent(err) => Ok(None),
        Err(rustix::io::Errno::OPNOTSUPP) if xattr.starts_with("trusted.") => Ok(None),
        Err(rustix::io::Errno::RANGE) => {
            // Query exact size and retry.
            let needed =
                fgetxattr(fd, xattr, &mut [0u8; 0]).map_err(|e| MountError::XattrUnreadable {
                    path: entry_path.to_path_buf(),
                    xattr,
                    source: io::Error::from(e),
                })?;
            let mut large = vec![0u8; needed];
            let len =
                fgetxattr(fd, xattr, &mut large).map_err(|e| MountError::XattrUnreadable {
                    path: entry_path.to_path_buf(),
                    xattr,
                    source: io::Error::from(e),
                })?;
            large.truncate(len);
            Ok(Some(large))
        }
        Err(err) => Err(MountError::XattrUnreadable {
            path: entry_path.to_path_buf(),
            xattr,
            source: io::Error::from(err),
        }),
    }
}

/// Reads an extended attribute from a pinned `O_PATH | O_NOFOLLOW` descriptor
/// via `/proc/self/fd/<fd>`, eliminating full-path `lgetxattr` TOCTOU races on
/// symlinks and FIFOs.
///
/// On Linux, `getxattr("/proc/self/fd/<N>", ...)` jumps to the pinned inode
/// referenced by `path_fd` without following symlink targets. `user.*` xattrs
/// are forbidden by Linux on symlinks and FIFOs (`EPERM` / `ENODATA`), while
/// `EOPNOTSUPP` on `user.*` fails closed with [`MountError::XattrUnreadable`].
fn read_path_fd_xattr(
    path_fd: BorrowedFd<'_>,
    entry_path: &Path,
    xattr: &'static str,
) -> Result<Option<Vec<u8>>, MountError> {
    let proc_path = format!("/proc/self/fd/{}", path_fd.as_raw_fd());
    let mut buf = [0u8; 64];
    match getxattr(&proc_path, xattr, &mut buf) {
        Ok(len) => Ok(Some(buf[..len].to_vec())),
        Err(err) if is_xattr_absent(err) => Ok(None),
        Err(rustix::io::Errno::PERM) if xattr.starts_with("user.") => Ok(None),
        Err(rustix::io::Errno::OPNOTSUPP) if xattr.starts_with("trusted.") => Ok(None),
        Err(rustix::io::Errno::RANGE) => {
            let needed = getxattr(&proc_path, xattr, &mut [0u8; 0]).map_err(|e| {
                MountError::XattrUnreadable {
                    path: entry_path.to_path_buf(),
                    xattr,
                    source: io::Error::from(e),
                }
            })?;
            let mut large = vec![0u8; needed];
            let len = getxattr(&proc_path, xattr, &mut large).map_err(|e| {
                MountError::XattrUnreadable {
                    path: entry_path.to_path_buf(),
                    xattr,
                    source: io::Error::from(e),
                }
            })?;
            large.truncate(len);
            Ok(Some(large))
        }
        Err(err) => Err(MountError::XattrUnreadable {
            path: entry_path.to_path_buf(),
            xattr,
            source: io::Error::from(err),
        }),
    }
}

/// Maximum number of open directory descriptors held simultaneously during
/// [`scan_upper_dir`].
///
/// Deep upper-layer directory hierarchies (even hundreds of levels deep) never
/// exhaust `RLIMIT_NOFILE`: ancestor directory descriptors beyond this cap are
/// closed and re-opened via `O_NOFOLLOW | O_DIRECTORY` with `(st_dev, st_ino)`
/// verification when backtracking.
pub const MAX_OPEN_DIR_FDS: usize = 64;

/// Safely walks an overlayfs upper directory into an [`Overlay`](crate::overlay)
/// [`Layer`], enforcing all invariants of `Terrane.Overlay`:
///
/// - traverses every directory via `openat(..., O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)`
///   while holding at most [`MAX_OPEN_DIR_FDS`] directory descriptors open at once;
/// - checks `upper_root` itself as well as every child directory, file,
///   symlink, and FIFO for forbidden overlayfs xattrs;
/// - verifies `fstat(file_fd)` after opening regular files to eliminate
///   `statat`/`openat` TOCTOU races;
/// - reads extended attributes ONLY via `fgetxattr` on `O_NOFOLLOW` fds (or
///   `/proc/self/fd/<fd>` on pinned `O_PATH | O_NOFOLLOW` fds for
///   symlinks/FIFOs), never raw full-path `getxattr`/`lgetxattr`;
/// - fails closed on `user.overlay.redirect`, `trusted.overlay.redirect`,
///   `user.overlay.metacopy`, `trusted.overlay.metacopy`, non-zero-byte files
///   carrying `*.overlay.whiteout`, unknown file types, and any unexpected
///   xattr read error.
///
/// `store_file` is invoked for each non-xwhiteout regular file with its opened
/// read-only `O_NOFOLLOW` descriptor and byte size, returning its [`ContentRef`].
///
/// # Errors
///
/// Returns [`MountError`] on I/O failure, forbidden overlayfs xattrs, unknown
/// file types, or unreadable xattr namespaces.
pub fn scan_upper_dir<F>(upper_root: &Path, mut store_file: F) -> Result<Layer, MountError>
where
    F: FnMut(BorrowedFd<'_>, u64) -> Result<ContentRef, MountError>,
{
    let (layer, _peak_fds) = scan_upper_dir_bounded(upper_root, MAX_OPEN_DIR_FDS, &mut store_file)?;
    Ok(layer)
}

fn scan_upper_dir_bounded<F>(
    upper_root: &Path,
    max_open_dir_fds: usize,
    store_file: &mut F,
) -> Result<(Layer, usize), MountError>
where
    F: FnMut(BorrowedFd<'_>, u64) -> Result<ContentRef, MountError>,
{
    let root_fd = openat(
        CWD,
        upper_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| MountError::Io {
        op: "openat(upper_root)",
        source: io::Error::from(err),
    })?;

    for &forbidden in FORBIDDEN_OVERLAY_XATTRS {
        if read_fd_xattr(root_fd.as_fd(), upper_root, forbidden)?.is_some() {
            return Err(MountError::UnexpectedOverlayXattr {
                path: upper_root.to_path_buf(),
                xattr: forbidden,
            });
        }
    }

    scan_dir_fd(&root_fd, upper_root, max_open_dir_fds, store_file)
}

fn scan_dir_fd<F>(
    root_fd: &OwnedFd,
    dir_path: &Path,
    max_open_dir_fds: usize,
    store_file: &mut F,
) -> Result<(Layer, usize), MountError>
where
    F: FnMut(BorrowedFd<'_>, u64) -> Result<ContentRef, MountError>,
{
    struct DirFrame {
        /// `None` for the root frame (which always borrows `root_fd`) or for an
        /// ancestor whose descriptor was evicted to stay within `MAX_OPEN_DIR_FDS`.
        dir_fd: Option<OwnedFd>,
        dev: u64,
        ino: u64,
        rel_components: Vec<Vec<u8>>,
        dir_path: PathBuf,
        pending_names: Vec<Vec<u8>>,
        cursor: usize,
        entries: Layer,
        replaces: bool,
        name_in_parent: Option<Vec<u8>>,
    }

    fn reopen_dir_from_ancestors(
        root_fd: BorrowedFd<'_>,
        stack: &[DirFrame],
        frame: &DirFrame,
    ) -> Result<OwnedFd, MountError> {
        // Start from the deepest open ancestor on `stack`, falling back to `root_fd`.
        let mut start_depth = 0usize;
        let mut anchor: BorrowedFd<'_> = root_fd;
        for ancestor in stack.iter().rev() {
            if let Some(ref fd) = ancestor.dir_fd {
                start_depth = ancestor.rel_components.len();
                anchor = fd.as_fd();
                break;
            }
        }

        let mut held: Option<OwnedFd> = None;
        for component in &frame.rel_components[start_depth..] {
            let parent = held.as_ref().map_or(anchor, OwnedFd::as_fd);
            let next = openat(
                parent,
                OsStr::from_bytes(component),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|err| MountError::Io {
                op: "openat(reopen upper dir)",
                source: io::Error::from(err),
            })?;
            held = Some(next);
        }

        let reopened = held.ok_or_else(|| MountError::InvalidParameter {
            detail: format!(
                "cannot reopen upper directory `{}` without path components",
                frame.dir_path.display()
            ),
        })?;
        let st = fstat(&reopened).map_err(|err| MountError::Io {
            op: "fstat(reopened upper dir)",
            source: io::Error::from(err),
        })?;
        if st.st_dev != frame.dev || st.st_ino != frame.ino {
            return Err(MountError::InvalidParameter {
                detail: format!(
                    "upper directory `{}` was replaced during traversal",
                    frame.dir_path.display()
                ),
            });
        }
        Ok(reopened)
    }

    // Reserve slots for `root_fd` (1) plus up to 1 transient fd during `openat`
    // or `list_dir_names` so total simultaneously open dir fds never exceed
    // `max_open_dir_fds` (minimum budget of 3 for root + active frame + transient).
    let max_cached_stack_fds = max_open_dir_fds.max(3) - 2;
    let mut open_stack_fds = 0usize;
    let mut peak_open_dir_fds = 2usize; // root_fd + list_dir_names dup

    let root_st = fstat(root_fd).map_err(|err| MountError::Io {
        op: "fstat(upper_root)",
        source: io::Error::from(err),
    })?;
    let initial_names = list_dir_names(root_fd.as_fd())?;
    let mut stack = vec![DirFrame {
        dir_fd: None,
        dev: root_st.st_dev,
        ino: root_st.st_ino,
        rel_components: Vec::new(),
        dir_path: dir_path.to_path_buf(),
        pending_names: initial_names,
        cursor: 0,
        entries: Vec::new(),
        replaces: false,
        name_in_parent: None,
    }];

    while let Some(mut frame) = stack.pop() {
        if frame.cursor >= frame.pending_names.len() {
            if frame.dir_fd.take().is_some() {
                open_stack_fds = open_stack_fds.saturating_sub(1);
            }
            let finished = frame.entries;
            if let Some(name) = frame.name_in_parent {
                if let Some(parent) = stack.last_mut() {
                    parent.entries.push((
                        name,
                        Upper::Dir {
                            replaces: frame.replaces,
                            entries: finished,
                        },
                    ));
                }
            } else {
                return Ok((finished, peak_open_dir_fds));
            }
            continue;
        }

        // Ensure this frame has a live directory descriptor (root always uses
        // `root_fd`; evicted non-root frames reopen safely from nearest ancestor).
        if !frame.rel_components.is_empty() && frame.dir_fd.is_none() {
            if open_stack_fds >= max_cached_stack_fds {
                for ancestor in &mut stack {
                    if ancestor.dir_fd.take().is_some() {
                        open_stack_fds = open_stack_fds.saturating_sub(1);
                        break;
                    }
                }
            }
            let reopened = reopen_dir_from_ancestors(root_fd.as_fd(), &stack, &frame)?;
            frame.dir_fd = Some(reopened);
            open_stack_fds += 1;
            peak_open_dir_fds = peak_open_dir_fds.max(1 + open_stack_fds);
        }

        let name = frame.pending_names[frame.cursor].clone();
        frame.cursor += 1;
        let entry_path = frame.dir_path.join(OsStr::from_bytes(&name));
        let cur_dir_fd = frame
            .dir_fd
            .as_ref()
            .map_or(root_fd.as_fd(), OwnedFd::as_fd);
        let st = statat(
            cur_dir_fd,
            OsStr::from_bytes(&name),
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|err| MountError::Io {
            op: "fstatat(AT_SYMLINK_NOFOLLOW)",
            source: io::Error::from(err),
        })?;

        let file_type = FileType::from_raw_mode(st.st_mode);
        match file_type {
            FileType::Directory => {
                // Evict the shallowest open ancestor descriptor before opening
                // a new child directory if we are at the cached-FD cap.
                if open_stack_fds >= max_cached_stack_fds {
                    let mut evicted = false;
                    for ancestor in &mut stack {
                        if ancestor.dir_fd.take().is_some() {
                            open_stack_fds = open_stack_fds.saturating_sub(1);
                            evicted = true;
                            break;
                        }
                    }
                    if !evicted && frame.dir_fd.is_some() {
                        // Cap is very small (e.g., 3): open child first while
                        // `frame.dir_fd` is live, then drop `frame.dir_fd`.
                    }
                }

                let cur_dir_fd = frame
                    .dir_fd
                    .as_ref()
                    .map_or(root_fd.as_fd(), OwnedFd::as_fd);
                let child_fd = openat(
                    cur_dir_fd,
                    OsStr::from_bytes(&name),
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|err| MountError::Io {
                    op: "openat(O_NOFOLLOW|O_DIRECTORY)",
                    source: io::Error::from(err),
                })?;

                if open_stack_fds >= max_cached_stack_fds && frame.dir_fd.take().is_some() {
                    open_stack_fds = open_stack_fds.saturating_sub(1);
                }
                open_stack_fds += 1;
                // Account for `root_fd` + `open_stack_fds` + 1 transient `openat(".")`
                // inside `list_dir_names`.
                peak_open_dir_fds = peak_open_dir_fds.max(1 + open_stack_fds + 1);

                let child_st = fstat(&child_fd).map_err(|err| MountError::Io {
                    op: "fstat(child upper dir)",
                    source: io::Error::from(err),
                })?;

                for &forbidden in FORBIDDEN_OVERLAY_XATTRS {
                    if read_fd_xattr(child_fd.as_fd(), &entry_path, forbidden)?.is_some() {
                        return Err(MountError::UnexpectedOverlayXattr {
                            path: entry_path,
                            xattr: forbidden,
                        });
                    }
                }

                let mut replaces = false;
                for &opaque_key in OPAQUE_XATTRS {
                    if let Some(val) = read_fd_xattr(child_fd.as_fd(), &entry_path, opaque_key)?
                        && val.as_slice() == b"y"
                    {
                        replaces = true;
                    }
                }

                let child_names = list_dir_names(child_fd.as_fd())?;
                let mut child_components = frame.rel_components.clone();
                child_components.push(name.clone());

                // If `frame` has no remaining entries to visit, drop its dir fd
                // eagerly so backtracking never holds stale descriptors.
                if frame.cursor >= frame.pending_names.len() && frame.dir_fd.take().is_some() {
                    open_stack_fds = open_stack_fds.saturating_sub(1);
                }

                stack.push(frame);
                stack.push(DirFrame {
                    dir_fd: Some(child_fd),
                    dev: child_st.st_dev,
                    ino: child_st.st_ino,
                    rel_components: child_components,
                    dir_path: entry_path,
                    pending_names: child_names,
                    cursor: 0,
                    entries: Vec::new(),
                    replaces,
                    name_in_parent: Some(name),
                });
            }
            FileType::RegularFile => {
                let file_fd = openat(
                    cur_dir_fd,
                    OsStr::from_bytes(&name),
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|err| MountError::Io {
                    op: "openat(O_RDONLY|O_NOFOLLOW|O_NONBLOCK)",
                    source: io::Error::from(err),
                })?;

                // Re-stat the opened fd to defeat statat->openat TOCTOU swaps
                // (for example swapping a regular file with a directory or
                // growing a 0-byte xwhiteout before reading xattrs/content).
                let opened_st = fstat(&file_fd).map_err(|err| MountError::Io {
                    op: "fstat(opened regular file)",
                    source: io::Error::from(err),
                })?;
                if FileType::from_raw_mode(opened_st.st_mode) != FileType::RegularFile {
                    return Err(MountError::InvalidParameter {
                        detail: format!(
                            "upper entry `{}` changed file type during open",
                            entry_path.display()
                        ),
                    });
                }

                for &forbidden in FORBIDDEN_OVERLAY_XATTRS {
                    if read_fd_xattr(file_fd.as_fd(), &entry_path, forbidden)?.is_some() {
                        return Err(MountError::UnexpectedOverlayXattr {
                            path: entry_path,
                            xattr: forbidden,
                        });
                    }
                }

                let size =
                    u64::try_from(opened_st.st_size).map_err(|_| MountError::InvalidParameter {
                        detail: format!(
                            "upper entry `{}` reported negative file size {}",
                            entry_path.display(),
                            opened_st.st_size
                        ),
                    })?;
                let mut is_xwhiteout = false;
                for &wo_key in WHITEOUT_XATTRS {
                    if read_fd_xattr(file_fd.as_fd(), &entry_path, wo_key)?.is_some() {
                        if size != 0 {
                            return Err(MountError::UnexpectedOverlayXattr {
                                path: entry_path,
                                xattr: wo_key,
                            });
                        }
                        is_xwhiteout = true;
                    }
                }

                if is_xwhiteout {
                    frame.entries.push((name, Upper::XWhiteout));
                } else {
                    let content = store_file(file_fd.as_fd(), size)?;
                    frame.entries.push((
                        name,
                        Upper::File {
                            mode: opened_st.st_mode & 0o7777,
                            size,
                            content,
                        },
                    ));
                }
                stack.push(frame);
            }
            FileType::Symlink => {
                let path_fd = openat(
                    cur_dir_fd,
                    OsStr::from_bytes(&name),
                    OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|err| MountError::Io {
                    op: "openat(O_PATH|O_NOFOLLOW)",
                    source: io::Error::from(err),
                })?;
                let opened_st = fstat(&path_fd).map_err(|err| MountError::Io {
                    op: "fstat(symlink)",
                    source: io::Error::from(err),
                })?;
                if FileType::from_raw_mode(opened_st.st_mode) != FileType::Symlink {
                    return Err(MountError::InvalidParameter {
                        detail: format!(
                            "upper entry `{}` changed file type during symlink open",
                            entry_path.display()
                        ),
                    });
                }

                for &forbidden in FORBIDDEN_OVERLAY_XATTRS {
                    if read_path_fd_xattr(path_fd.as_fd(), &entry_path, forbidden)?.is_some() {
                        return Err(MountError::UnexpectedOverlayXattr {
                            path: entry_path,
                            xattr: forbidden,
                        });
                    }
                }
                let target =
                    readlinkat(path_fd.as_fd(), "", Vec::new()).map_err(|err| MountError::Io {
                        op: "readlinkat",
                        source: io::Error::from(err),
                    })?;
                frame
                    .entries
                    .push((name, Upper::Symlink(target.into_bytes())));
                stack.push(frame);
            }
            FileType::CharacterDevice => {
                let maj = u64::from(major(st.st_rdev));
                let min = u64::from(minor(st.st_rdev));
                frame.entries.push((
                    name,
                    Upper::Special(Special::CharDevice {
                        major: maj,
                        minor: min,
                    }),
                ));
                stack.push(frame);
            }
            FileType::BlockDevice => {
                let maj = u64::from(major(st.st_rdev));
                let min = u64::from(minor(st.st_rdev));
                frame.entries.push((
                    name,
                    Upper::Special(Special::BlockDevice {
                        major: maj,
                        minor: min,
                    }),
                ));
                stack.push(frame);
            }
            FileType::Fifo => {
                let path_fd = openat(
                    cur_dir_fd,
                    OsStr::from_bytes(&name),
                    OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|err| MountError::Io {
                    op: "openat(O_PATH|O_NOFOLLOW)",
                    source: io::Error::from(err),
                })?;
                let opened_st = fstat(&path_fd).map_err(|err| MountError::Io {
                    op: "fstat(fifo)",
                    source: io::Error::from(err),
                })?;
                if FileType::from_raw_mode(opened_st.st_mode) != FileType::Fifo {
                    return Err(MountError::InvalidParameter {
                        detail: format!(
                            "upper entry `{}` changed file type during fifo open",
                            entry_path.display()
                        ),
                    });
                }

                for &forbidden in FORBIDDEN_OVERLAY_XATTRS {
                    if read_path_fd_xattr(path_fd.as_fd(), &entry_path, forbidden)?.is_some() {
                        return Err(MountError::UnexpectedOverlayXattr {
                            path: entry_path,
                            xattr: forbidden,
                        });
                    }
                }
                frame.entries.push((name, Upper::Special(Special::Fifo)));
                stack.push(frame);
            }
            FileType::Socket => {
                frame.entries.push((name, Upper::Special(Special::Socket)));
                stack.push(frame);
            }
            FileType::Unknown => {
                return Err(MountError::InvalidParameter {
                    detail: format!(
                        "upper entry `{}` has unsupported unknown file type",
                        entry_path.display()
                    ),
                });
            }
        }
    }

    Ok((Vec::new(), peak_open_dir_fds))
}

fn list_dir_names(dir_fd: BorrowedFd<'_>) -> Result<Vec<Vec<u8>>, MountError> {
    let dup_fd = openat(
        dir_fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| MountError::Io {
        op: "openat(.)",
        source: io::Error::from(err),
    })?;
    let dir = Dir::new(dup_fd).map_err(|err| MountError::Io {
        op: "fdopendir",
        source: io::Error::from(err),
    })?;

    let mut names = Vec::new();
    for entry_res in dir {
        let entry = entry_res.map_err(|err| MountError::Io {
            op: "readdir",
            source: io::Error::from(err),
        })?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        names.push(name.to_vec());
    }
    Ok(names)
}

/// Runs `mkcomposefs --from-file - <output_image>` feeding `dump` on stdin.
///
/// Drains `stderr` concurrently on a scoped thread while writing `stdin` so
/// large dumps and verbose stderr messages can never deadlock the pipes, and
/// always reaps the child process with `wait()` so `stderr` is surfaced even
/// when `mkcomposefs` exits early with `EPIPE`.
///
/// # Errors
///
/// Returns [`MountError::Io`] if spawning or writing stdin fails, or
/// [`MountError::MkcomposefsFailed`] if `mkcomposefs` exits with a non-zero
/// status.
pub fn run_mkcomposefs(
    mkcomposefs_bin: &Path,
    dump: &[u8],
    output_image: &Path,
) -> Result<(), MountError> {
    let safe_output = if output_image.as_os_str().as_bytes().starts_with(b"-") {
        Path::new(".").join(output_image)
    } else {
        output_image.to_path_buf()
    };

    let mut child = Command::new(mkcomposefs_bin)
        .arg("--from-file")
        .arg("-")
        .arg(&safe_output)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|source| MountError::Io {
            op: "spawn(mkcomposefs)",
            source,
        })?;

    let stdin_opt = child.stdin.take();
    let stderr_opt = child.stderr.take();

    let (write_res, stderr_bytes) = std::thread::scope(|scope| {
        let stderr_handle = scope.spawn(move || -> io::Result<Vec<u8>> {
            let mut buf = Vec::new();
            if let Some(mut stderr) = stderr_opt {
                stderr.read_to_end(&mut buf)?;
            }
            Ok(buf)
        });

        let write_res = if let Some(mut stdin) = stdin_opt {
            stdin.write_all(dump)
        } else {
            Ok(())
        };

        let stderr_bytes = match stderr_handle.join() {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(_)) | Err(_) => Vec::new(),
        };
        (write_res, stderr_bytes)
    });

    // Always reap the child process even if stdin write hit EPIPE.
    let status = child.wait().map_err(|source| MountError::Io {
        op: "wait(mkcomposefs)",
        source,
    })?;

    if !status.success() {
        return Err(MountError::MkcomposefsFailed {
            code: status.code(),
            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        });
    }

    if let Err(source) = write_res {
        return Err(MountError::Io {
            op: "write(mkcomposefs stdin)",
            source,
        });
    }

    tracing::debug!(
        image = %output_image.display(),
        dump_bytes = dump.len(),
        "built composefs image"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use terrane_core::base::Digest;

    #[test]
    fn mount_lock_acquires_and_releases() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let lock_path = tmp.path().join("mount.lock");
        let guard = MountLock::acquire(&lock_path)?;
        drop(guard);
        let _guard2 = MountLock::acquire(&lock_path)?;
        Ok(())
    }

    fn tempdir_supports_user_xattr(dir: &Path) -> bool {
        !matches!(
            rustix::fs::getxattr(dir, "user.terrane.probe", &mut [0u8; 8]),
            Err(rustix::io::Errno::OPNOTSUPP)
        )
    }

    #[test]
    fn scan_upper_dir_reads_files_dirs_and_symlinks() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        fs::write(tmp.path().join("hello.txt"), b"world")?;
        fs::create_dir(tmp.path().join("sub"))?;
        std::os::unix::fs::symlink("../hello.txt", tmp.path().join("sub/link"))?;

        let result = scan_upper_dir(tmp.path(), |_fd, size| {
            assert_eq!(size, 5);
            Ok(ContentRef::Inline(Digest::new([0x42; 32])))
        });

        if !tempdir_supports_user_xattr(tmp.path()) {
            assert!(matches!(result, Err(MountError::XattrUnreadable { .. })));
            return Ok(());
        }

        let layer = result?;
        assert_eq!(layer.len(), 2);
        Ok(())
    }

    #[test]
    fn mount_lock_persists_monotonic_seq_and_rejects_stale()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let lock_path = tmp.path().join("mount.lock");
        {
            let mut lock = MountLock::acquire(&lock_path)?;
            assert_eq!(lock.read_seq()?, 0);
            lock.write_seq(5)?;
            assert_eq!(lock.read_seq()?, 5);
        }

        let dummy_fd = File::open(tmp.path())?;
        let stale_err = replace_mount_guarded(&lock_path, tmp.path(), dummy_fd.as_fd(), true, 5);
        assert!(matches!(
            stale_err,
            Err(MountError::InvalidParameter { .. })
        ));

        assert_eq!(MOUNT_ATTR_IDMAP, 0x0010_0000);
        assert_eq!(std::mem::size_of::<syscalls::MountAttrArg>(), 32);
        Ok(())
    }

    #[test]
    fn mount_overlay_rejects_interior_nul_bytes() {
        let bad = Path::new(OsStr::from_bytes(b"/tmp/lower\0bad"));
        let err = mount_overlay(
            bad,
            Path::new("/tmp/u"),
            Path::new("/tmp/w"),
            Path::new("/tmp/m"),
        );
        assert!(matches!(err, Err(MountError::InvalidParameter { .. })));
    }

    #[test]
    fn mount_lock_rejects_symlink_and_writes_fixed_width_seq()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let real_path = tmp.path().join("real.lock");
        let link_path = tmp.path().join("link.lock");
        fs::write(&real_path, b"")?;
        std::os::unix::fs::symlink(&real_path, &link_path)?;

        let symlink_err = MountLock::acquire(&link_path);
        assert!(matches!(symlink_err, Err(MountError::Io { .. })));

        let mut lock = MountLock::acquire(&real_path)?;
        lock.write_seq(42)?;
        let raw = fs::read_to_string(&real_path)?;
        assert_eq!(raw, "00000000000000000042\n");
        assert_eq!(raw.len(), 21);
        assert_eq!(lock.read_seq()?, 42);

        // Overwriting with a larger then smaller value stays fixed-width 21 bytes.
        lock.write_seq(123_456_789)?;
        assert_eq!(lock.read_seq()?, 123_456_789);
        assert_eq!(fs::read_to_string(&real_path)?.len(), 21);
        Ok(())
    }

    #[test]
    fn scan_upper_dir_handles_dangling_symlink_and_fifo_without_blocking()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        std::os::unix::fs::symlink("/nonexistent/target", tmp.path().join("dangling"))?;
        let fifo_path = tmp.path().join("pipe");
        let c_fifo = CString::new(fifo_path.as_os_str().as_bytes())?;
        // SAFETY: `c_fifo` is a valid NUL-terminated path string in our tempdir.
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0);

        let result = scan_upper_dir(tmp.path(), |_fd, _size| {
            Ok(ContentRef::Inline(Digest::new([0x11; 32])))
        });
        if !tempdir_supports_user_xattr(tmp.path()) {
            assert!(matches!(result, Err(MountError::XattrUnreadable { .. })));
            return Ok(());
        }

        let layer = result?;
        assert_eq!(layer.len(), 2);
        assert!(layer.iter().any(|(name, upper)| {
            name == b"dangling" && *upper == Upper::Symlink(b"/nonexistent/target".to_vec())
        }));
        assert!(
            layer.iter().any(|(name, upper)| {
                name == b"pipe" && *upper == Upper::Special(Special::Fifo)
            })
        );
        Ok(())
    }

    #[test]
    fn apply_fsconfig_rejects_symlinked_descriptor_layer_root()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let real_dir = tmp.path().join("real-layer");
        let link_dir = tmp.path().join("link-layer");
        fs::create_dir(&real_dir)?;
        std::os::unix::fs::symlink(&real_dir, &link_dir)?;

        let dummy_fd = File::open(tmp.path())?;
        let configs = [Config::Descriptor {
            key: b"lowerdir+".to_vec(),
            path: link_dir.as_os_str().as_bytes().to_vec(),
        }];
        let err = apply_fsconfig(dummy_fd.as_fd(), &configs);
        match err {
            Err(MountError::Io { op, source }) => {
                assert_eq!(op, "openat(O_PATH|O_DIRECTORY|O_NOFOLLOW)");
                // Linux returns ENOTDIR for O_PATH|O_DIRECTORY|O_NOFOLLOW on a
                // symlink (or ELOOP without O_PATH); either confirms the
                // symlink was not followed.
                assert!(
                    matches!(source.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)),
                    "expected ELOOP or ENOTDIR from O_NOFOLLOW openat, got {source:?}"
                );
            }
            other => panic!("expected ELOOP/ENOTDIR from O_NOFOLLOW openat, got {other:?}"),
        }
        Ok(())
    }

    #[test]
    fn scan_upper_dir_bounds_open_dir_fds_on_deep_tree() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let mut cur = tmp.path().to_path_buf();
        let depth = 100usize;
        for level in 0..depth {
            // Put sibling files alongside subdirectories so backtracking must
            // re-open evicted ancestor descriptors to finish remaining entries.
            fs::write(cur.join("aaa_before.txt"), format!("b{level}"))?;
            fs::write(cur.join("zzz_after.txt"), format!("a{level}"))?;
            cur = cur.join(format!("d{level:03}"));
            fs::create_dir(&cur)?;
        }
        fs::write(cur.join("leaf.txt"), b"leaf")?;

        let mut file_count = 0usize;
        let res = scan_upper_dir_bounded(tmp.path(), MAX_OPEN_DIR_FDS, &mut |_fd, _size| {
            file_count += 1;
            Ok(ContentRef::Inline(Digest::new([0x33; 32])))
        });
        if !tempdir_supports_user_xattr(tmp.path()) {
            assert!(matches!(res, Err(MountError::XattrUnreadable { .. })));
            return Ok(());
        }

        let (layer, peak_fds) = res?;
        assert!(
            peak_fds <= MAX_OPEN_DIR_FDS,
            "peak open dir fds {peak_fds} exceeded cap {MAX_OPEN_DIR_FDS}"
        );
        assert_eq!(file_count, depth * 2 + 1);
        assert_eq!(layer.len(), 3);

        // Also exercise heavy eviction + reopen with an intentionally tight cap.
        let mut tight_files = 0usize;
        let (_tight_layer, tight_peak) =
            scan_upper_dir_bounded(tmp.path(), 8, &mut |_fd, _size| {
                tight_files += 1;
                Ok(ContentRef::Inline(Digest::new([0x33; 32])))
            })?;
        assert!(
            tight_peak <= 8,
            "tight peak open dir fds {tight_peak} exceeded cap 8"
        );
        assert_eq!(tight_files, depth * 2 + 1);
        Ok(())
    }
}
