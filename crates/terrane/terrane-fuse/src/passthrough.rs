//! Narrow Linux FUSE 7.40 passthrough ioctl wrappers
//! (`FUSE_DEV_IOC_BACKING_OPEN`, `FUSE_DEV_IOC_BACKING_CLOSE`).
//!
//! Matches `<linux/fuse.h>` (Linux 6.9+):
//!
//! ```text
//! struct fuse_backing_map { int32_t fd; uint32_t flags; uint64_t padding; };
//! FUSE_DEV_IOC_BACKING_OPEN  = _IOW(229, 1, struct fuse_backing_map)
//! FUSE_DEV_IOC_BACKING_CLOSE = _IOW(229, 2, uint32_t)
//! ```

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};

use rustix::ioctl::{Opcode, opcode};

use crate::error::FuseError;

/// Linux `<linux/fuse.h>` `FUSE_DEV_IOC_MAGIC` (229).
pub const FUSE_DEV_IOC_MAGIC: u8 = 229;

/// Linux `<linux/fuse.h>` `struct fuse_backing_map`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseBackingMap {
    /// Open descriptor of the backing file.
    pub fd: i32,
    /// Must be 0 on Linux 6.9+.
    pub flags: u32,
    /// Must be 0.
    pub padding: u64,
}

/// Encoded `FUSE_DEV_IOC_BACKING_OPEN` ioctl request number (`0x4010_E501`).
pub const FUSE_DEV_IOC_BACKING_OPEN: Opcode =
    opcode::write::<FuseBackingMap>(FUSE_DEV_IOC_MAGIC, 1);

/// Encoded `FUSE_DEV_IOC_BACKING_CLOSE` ioctl request number (`0x4004_E502`).
pub const FUSE_DEV_IOC_BACKING_CLOSE: Opcode = opcode::write::<u32>(FUSE_DEV_IOC_MAGIC, 2);

/// Registers `backing_fd` with the kernel on `/dev/fuse` descriptor `fuse_fd`
/// via `FUSE_DEV_IOC_BACKING_OPEN`, returning the positive kernel-assigned
/// `backing_id`.
///
/// Callers MUST invoke this only on the `0 -> 1` concurrent open transition per
/// inode, because Linux 6.9+ returns `-EBUSY` if a second backing file is
/// attached to an already-backed FUSE inode.
///
/// # Errors
///
/// Returns [`FuseError::Passthrough`] if the kernel rejects the ioctl (for
/// example `EPERM`, `ENOTTY`, `EBUSY`, or `ELOOP` on excessive stack depth).
pub fn backing_open(fuse_fd: BorrowedFd<'_>, backing_fd: BorrowedFd<'_>) -> Result<u32, FuseError> {
    let map = FuseBackingMap {
        fd: backing_fd.as_raw_fd(),
        flags: 0,
        padding: 0,
    };

    // SAFETY: `fuse_fd` is an open `/dev/fuse` descriptor and `&map` points to
    // a fully initialized `#[repr(C)]` `FuseBackingMap` matching the kernel
    // UAPI layout for `FUSE_DEV_IOC_BACKING_OPEN`.
    let rc = unsafe {
        libc::ioctl(
            fuse_fd.as_raw_fd(),
            FUSE_DEV_IOC_BACKING_OPEN as libc::Ioctl,
            &map as *const FuseBackingMap,
        )
    };
    if rc < 0 {
        return Err(FuseError::Passthrough {
            op: "FUSE_DEV_IOC_BACKING_OPEN",
            source: io::Error::last_os_error(),
        });
    }

    u32::try_from(rc).map_err(|_| FuseError::Passthrough {
        op: "FUSE_DEV_IOC_BACKING_OPEN",
        source: io::Error::other("negative backing id"),
    })
}

/// Closes a previously registered passthrough `backing_id` on `fuse_fd` via
/// `FUSE_DEV_IOC_BACKING_CLOSE`.
///
/// Callers MUST invoke this on the `1 -> 0` release transition for an inode or
/// when draining active backings on `FUSE_DESTROY`.
///
/// # Errors
///
/// Returns [`FuseError::Passthrough`] if the kernel rejects the ioctl.
pub fn backing_close(fuse_fd: BorrowedFd<'_>, backing_id: u32) -> Result<(), FuseError> {
    // SAFETY: `fuse_fd` is an open `/dev/fuse` descriptor and `&backing_id`
    // points to a valid `u32` matching `FUSE_DEV_IOC_BACKING_CLOSE`.
    let rc = unsafe {
        libc::ioctl(
            fuse_fd.as_raw_fd(),
            FUSE_DEV_IOC_BACKING_CLOSE as libc::Ioctl,
            &backing_id as *const u32,
        )
    };
    if rc < 0 {
        return Err(FuseError::Passthrough {
            op: "FUSE_DEV_IOC_BACKING_CLOSE",
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backing_map_layout_matches_linux_uapi() {
        assert_eq!(std::mem::size_of::<FuseBackingMap>(), 16);
        assert_eq!(std::mem::align_of::<FuseBackingMap>(), 8);
    }

    #[test]
    fn passthrough_ioctl_opcodes_match_linux_uapi_hex() {
        assert_eq!(FUSE_DEV_IOC_BACKING_OPEN, 0x4010_E501);
        assert_eq!(FUSE_DEV_IOC_BACKING_CLOSE, 0x4004_E502);
    }
}
