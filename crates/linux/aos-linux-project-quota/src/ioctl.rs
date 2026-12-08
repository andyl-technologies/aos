//! Raw Linux ext4 `FS_IOC_FS{GET,SET}XATTR` ioctls and `quotactl_fd` wrappers.
//!
//! Confines every `unsafe` kernel ABI structure and syscall to one small
//! module so higher-level reservation and verification code operates strictly
//! on safe Rust wrappers and typed errors.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;

use rustix::ioctl::{Getter, Setter, ioctl, opcode};

use crate::reservation::{LinuxProjectQuotaError, LinuxProjectQuotaLimits};

pub(crate) const EXT4_QUOTA_BLOCK_BYTES: u64 = 1 << 10;
const PROJECT_QUOTA_TYPE: u32 = 2;
const QUOTA_SUBCOMMAND_SHIFT: u32 = 8;
pub(crate) const FS_XFLAG_PROJINHERIT: u32 = 0x0000_0200;
pub(crate) const MAX_QUOTACTL_PROJECT_ID: u32 = 0x7fff_ffff;
pub(crate) const MAX_PROJECT_QUOTA_INODES: u64 = 1 << 20;

const FS_IOC_FSGETXATTR: rustix::ioctl::Opcode = opcode::read::<Fsxattr>(b'X', 31);
const FS_IOC_FSSETXATTR: rustix::ioctl::Opcode = opcode::write::<Fsxattr>(b'X', 32);

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Fsxattr {
    pub(crate) fsx_xflags: u32,
    pub(crate) fsx_extsize: u32,
    pub(crate) fsx_nextents: u32,
    pub(crate) fsx_projid: u32,
    pub(crate) fsx_cowextsize: u32,
    pub(crate) fsx_pad: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct IfDqblk {
    pub(crate) dqb_bhardlimit: u64,
    pub(crate) dqb_bsoftlimit: u64,
    pub(crate) dqb_curspace: u64,
    pub(crate) dqb_ihardlimit: u64,
    pub(crate) dqb_isoftlimit: u64,
    pub(crate) dqb_curinodes: u64,
    pub(crate) dqb_btime: u64,
    pub(crate) dqb_itime: u64,
    pub(crate) dqb_valid: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct IfDqinfo {
    pub(crate) dqi_bgrace: u64,
    pub(crate) dqi_igrace: u64,
    pub(crate) dqi_flags: u32,
    pub(crate) dqi_valid: u32,
}

pub(crate) fn get_project_attributes(
    directory: &OwnedFd,
    path: &Path,
) -> Result<Fsxattr, LinuxProjectQuotaError> {
    let getter = unsafe {
        // SAFETY: the opcode is Linux FS_IOC_FSGETXATTR and Fsxattr exactly
        // matches the stable UAPI structure written by the kernel.
        Getter::<FS_IOC_FSGETXATTR, Fsxattr>::new()
    };
    unsafe {
        // SAFETY: the pinned directory is live and the getter owns writable
        // storage for exactly one Fsxattr result.
        ioctl(directory, getter)
    }
    .map_err(|source| LinuxProjectQuotaError::Io {
        operation: "read project-quota directory attributes",
        path: path.to_owned(),
        source: source.into(),
    })
}

pub(crate) fn set_project_attributes(
    directory: &OwnedFd,
    path: &Path,
    attributes: Fsxattr,
) -> Result<(), LinuxProjectQuotaError> {
    let setter = unsafe {
        // SAFETY: the opcode is Linux FS_IOC_FSSETXATTR and Fsxattr exactly
        // matches the stable UAPI structure read by the kernel.
        Setter::<FS_IOC_FSSETXATTR, Fsxattr>::new(attributes)
    };
    unsafe {
        // SAFETY: the pinned directory is live and the setter points to one
        // initialized Fsxattr value for the duration of the call.
        ioctl(directory, setter)
    }
    .map_err(|source| LinuxProjectQuotaError::Io {
        operation: "write project-quota directory attributes",
        path: path.to_owned(),
        source: source.into(),
    })
}

pub(crate) fn project_quota_info(
    filesystem: &OwnedFd,
    path: &Path,
) -> Result<IfDqinfo, LinuxProjectQuotaError> {
    let mut info = IfDqinfo::default();
    quota_syscall(
        filesystem,
        quota_command(libc::Q_GETINFO),
        0,
        (&raw mut info).cast(),
        "authenticate enabled ext4 project quotas",
        path,
    )?;
    Ok(info)
}

pub(crate) fn get_project_quota(
    filesystem: &OwnedFd,
    path: &Path,
    project_id: u32,
) -> Result<IfDqblk, LinuxProjectQuotaError> {
    let mut quota = IfDqblk::default();
    quota_syscall(
        filesystem,
        quota_command(libc::Q_GETQUOTA),
        project_id,
        (&raw mut quota).cast(),
        "read ext4 project quota",
        path,
    )?;
    Ok(quota)
}

pub(crate) fn set_project_quota(
    filesystem: &OwnedFd,
    path: &Path,
    project_id: u32,
    limits: LinuxProjectQuotaLimits,
) -> Result<(), LinuxProjectQuotaError> {
    let mut quota = quota_limits(limits);
    quota_syscall(
        filesystem,
        quota_command(libc::Q_SETQUOTA),
        project_id,
        (&raw mut quota).cast(),
        "install ext4 project quota",
        path,
    )
}

pub(crate) fn clear_project_quota(
    filesystem: &OwnedFd,
    path: &Path,
    project_id: u32,
) -> Result<(), LinuxProjectQuotaError> {
    let mut quota = cleared_project_quota();
    quota_syscall(
        filesystem,
        quota_command(libc::Q_SETQUOTA),
        project_id,
        (&raw mut quota).cast(),
        "clear ext4 project quota",
        path,
    )
}

pub(crate) fn cleared_project_quota() -> IfDqblk {
    IfDqblk {
        // Reaching a soft limit can leave grace timers behind even after all
        // charged content is removed. Clear them with the limits so the exact
        // project ID becomes reusable under the allocator's zero-state rule.
        dqb_valid: libc::QIF_LIMITS | libc::QIF_TIMES,
        ..IfDqblk::default()
    }
}

pub(crate) fn sync_project_quota(
    filesystem: &OwnedFd,
    path: &Path,
) -> Result<(), LinuxProjectQuotaError> {
    quota_syscall(
        filesystem,
        quota_command(libc::Q_SYNC),
        0,
        std::ptr::null_mut(),
        "synchronize ext4 project quota",
        path,
    )
}

pub(crate) fn quota_limits(limits: LinuxProjectQuotaLimits) -> IfDqblk {
    IfDqblk {
        dqb_bhardlimit: limits.quota_blocks(),
        dqb_bsoftlimit: limits.quota_blocks(),
        dqb_ihardlimit: limits.maximum_inodes(),
        dqb_isoftlimit: limits.maximum_inodes(),
        dqb_valid: libc::QIF_LIMITS,
        ..IfDqblk::default()
    }
}

fn quota_command(command: libc::c_int) -> libc::c_int {
    let command = u32::from_ne_bytes(command.to_ne_bytes());
    let encoded = (command << QUOTA_SUBCOMMAND_SHIFT) | PROJECT_QUOTA_TYPE;
    libc::c_int::from_ne_bytes(encoded.to_ne_bytes())
}

fn quota_syscall(
    filesystem: &OwnedFd,
    command: libc::c_int,
    project_id: u32,
    address: *mut libc::c_void,
    operation: &'static str,
    path: &Path,
) -> Result<(), LinuxProjectQuotaError> {
    let result = unsafe {
        // SAFETY: SYS_quotactl_fd receives a live filesystem fd, a QCMD
        // project-quota operation, a 32-bit ID, and either null or a pointer to
        // the exact stable UAPI structure selected by that operation.
        libc::syscall(
            libc::SYS_quotactl_fd,
            filesystem.as_raw_fd(),
            command,
            project_id,
            address,
        )
    };
    if result != 0 {
        return Err(LinuxProjectQuotaError::Io {
            operation,
            path: path.to_owned(),
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::mem::{align_of, size_of};

    use super::*;

    #[test]
    fn kernel_abi_layout_and_project_commands_are_frozen() {
        assert_eq!(size_of::<Fsxattr>(), 28);
        assert_eq!(align_of::<Fsxattr>(), 4);
        assert_eq!(size_of::<IfDqblk>(), 72);
        assert_eq!(align_of::<IfDqblk>(), 8);
        assert_eq!(size_of::<IfDqinfo>(), 24);
        assert_eq!(align_of::<IfDqinfo>(), 8);
        assert_eq!(
            u32::from_ne_bytes(quota_command(libc::Q_GETINFO).to_ne_bytes()),
            0x8000_0502
        );
        assert_eq!(
            u32::from_ne_bytes(quota_command(libc::Q_GETQUOTA).to_ne_bytes()),
            0x8000_0702
        );
        assert_eq!(
            u32::from_ne_bytes(quota_command(libc::Q_SETQUOTA).to_ne_bytes()),
            0x8000_0802
        );
    }

    #[test]
    fn quota_record_sets_equal_hard_and_soft_bounds() {
        let limits = LinuxProjectQuotaLimits::new(64 * 1024 + 19, 32)
            .unwrap_or_else(|error| panic!("quota: {error}"));
        let quota = quota_limits(limits);
        assert_eq!(quota.dqb_bhardlimit, 64);
        assert_eq!(quota.dqb_bsoftlimit, 64);
        assert_eq!(quota.dqb_ihardlimit, 32);
        assert_eq!(quota.dqb_isoftlimit, 32);
        assert_eq!(quota.dqb_valid, libc::QIF_LIMITS);
    }

    #[test]
    fn quota_release_clears_limits_and_reuse_blocking_grace_timers() {
        let cleared = cleared_project_quota();
        assert_eq!(cleared.dqb_bhardlimit, 0);
        assert_eq!(cleared.dqb_bsoftlimit, 0);
        assert_eq!(cleared.dqb_ihardlimit, 0);
        assert_eq!(cleared.dqb_isoftlimit, 0);
        assert_eq!(cleared.dqb_btime, 0);
        assert_eq!(cleared.dqb_itime, 0);
        assert_eq!(cleared.dqb_valid, libc::QIF_LIMITS | libc::QIF_TIMES);
    }
}
