//! Read-back verification, root validation, and persistent binding for ext4 project quotas.

use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{FileType, Mode, OFlags, RawDir, fstat, fstatfs, open, openat};

use crate::ioctl::{
    FS_XFLAG_PROJINHERIT, Fsxattr, IfDqblk, MAX_QUOTACTL_PROJECT_ID, get_project_attributes,
    get_project_quota, project_quota_info, quota_limits,
};
use crate::reservation::{LinuxProjectQuotaError, LinuxProjectQuotaLimits};

const DIRECTORY_SCAN_BUFFER_BYTES: usize = 4096;

/// Validates an operator-owned root before it becomes an allocation namespace.
///
/// # Errors
///
/// Returns [`LinuxProjectQuotaError`] when `directory` is not an ext4
/// directory or project-quota state cannot be queried through it.
pub fn validate_project_quota_root(
    directory: &OwnedFd,
    path: &Path,
) -> Result<(), LinuxProjectQuotaError> {
    validate_ext4_filesystem(directory, directory, path)?;
    project_quota_info(directory, path)?;
    let attributes = get_project_attributes(directory, path)?;
    if attributes.fsx_projid != 0 || attributes.fsx_xflags & FS_XFLAG_PROJINHERIT != 0 {
        return Err(LinuxProjectQuotaError::DirectoryAlreadyAssigned {
            path: path.to_owned(),
        });
    }
    Ok(())
}

/// Pinned authority for one operator-installed ext4 project quota.
#[derive(Debug)]
pub struct LinuxProjectQuotaBinding {
    pub(crate) directory: OwnedFd,
    pub(crate) path: PathBuf,
    pub(crate) device: u64,
    pub(crate) inode: u64,
    pub(crate) project_id: u32,
    pub(crate) limits: LinuxProjectQuotaLimits,
}

impl LinuxProjectQuotaBinding {
    /// Pins and verifies one already configured project-quota directory.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxProjectQuotaError`] when the project identifier or
    /// limits are unsupported, the directory cannot be pinned, or its exact
    /// filesystem, assignment, limits, or current usage fail verification.
    pub fn bind_existing(
        root: &Path,
        project_id: u32,
        maximum_physical_bytes: u64,
        maximum_inodes: u64,
    ) -> Result<Self, LinuxProjectQuotaError> {
        if !project_id_is_supported(project_id) {
            return Err(LinuxProjectQuotaError::InvalidProjectId);
        }
        let limits = LinuxProjectQuotaLimits::new(maximum_physical_bytes, maximum_inodes)?;
        let directory = open(
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|source| LinuxProjectQuotaError::Io {
            operation: "open-physical-quota-root",
            path: root.to_owned(),
            source: source.into(),
        })?;
        validate_ext4_filesystem(&directory, &directory, root)?;
        project_quota_info(&directory, root)?;
        verify_assigned_project(&directory, root, project_id)?;
        verify_project_quota(&directory, root, project_id, limits)?;
        verify_project_usage_within_limit(&directory, root, project_id, limits)?;
        let identity = fstat(&directory).map_err(|source| LinuxProjectQuotaError::Io {
            operation: "identify-physical-quota-root",
            path: root.to_owned(),
            source: source.into(),
        })?;
        Ok(Self {
            directory,
            path: root.to_owned(),
            device: identity.st_dev,
            inode: identity.st_ino,
            project_id,
            limits,
        })
    }

    /// Reauthenticates the pinned directory and its installed quota.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxProjectQuotaError`] when the named directory no longer
    /// matches the pin or its assignment, limits, or usage changed.
    pub fn verify(&self) -> Result<(), LinuxProjectQuotaError> {
        let current = open(
            &self.path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|source| LinuxProjectQuotaError::Io {
            operation: "reopen-physical-quota-root",
            path: self.path.clone(),
            source: source.into(),
        })?;
        let current_identity = fstat(&current).map_err(|source| LinuxProjectQuotaError::Io {
            operation: "reauthenticate-physical-quota-root",
            path: self.path.clone(),
            source: source.into(),
        })?;
        if current_identity.st_dev != self.device || current_identity.st_ino != self.inode {
            return Err(LinuxProjectQuotaError::FilesystemIdentity {
                path: self.path.clone(),
            });
        }

        validate_ext4_filesystem(&self.directory, &self.directory, &self.path)?;
        verify_assigned_project(&self.directory, &self.path, self.project_id)?;
        verify_project_quota(&self.directory, &self.path, self.project_id, self.limits)?;
        verify_project_usage_within_limit(&self.directory, &self.path, self.project_id, self.limits)
    }
}

fn verify_assigned_project(
    directory: &OwnedFd,
    path: &Path,
    project_id: u32,
) -> Result<(), LinuxProjectQuotaError> {
    let attributes = get_project_attributes(directory, path)?;
    if attributes.fsx_projid != project_id || attributes.fsx_xflags & FS_XFLAG_PROJINHERIT == 0 {
        return Err(LinuxProjectQuotaError::QuotaMismatch {
            path: path.to_owned(),
            project_id,
        });
    }
    Ok(())
}

pub(crate) fn validate_ext4_filesystem(
    filesystem: &OwnedFd,
    directory: &OwnedFd,
    path: &Path,
) -> Result<(), LinuxProjectQuotaError> {
    let filesystem_stat = fstat(filesystem).map_err(|source| LinuxProjectQuotaError::Io {
        operation: "inspect project-quota filesystem",
        path: path.to_owned(),
        source: source.into(),
    })?;
    let directory_stat = fstat(directory).map_err(|source| LinuxProjectQuotaError::Io {
        operation: "inspect project-quota directory",
        path: path.to_owned(),
        source: source.into(),
    })?;
    if filesystem_stat.st_dev != directory_stat.st_dev
        || FileType::from_raw_mode(directory_stat.st_mode) != FileType::Directory
    {
        return Err(LinuxProjectQuotaError::FilesystemIdentity {
            path: path.to_owned(),
        });
    }
    let statfs = fstatfs(filesystem).map_err(|source| LinuxProjectQuotaError::Io {
        operation: "identify project-quota filesystem",
        path: path.to_owned(),
        source: source.into(),
    })?;
    if statfs.f_type != libc::EXT4_SUPER_MAGIC {
        return Err(LinuxProjectQuotaError::UnsupportedFilesystem {
            path: path.to_owned(),
        });
    }
    Ok(())
}

pub(crate) fn validate_empty_directory(
    directory: &OwnedFd,
    path: &Path,
) -> Result<(), LinuxProjectQuotaError> {
    // Reopen the pinned directory rather than duplicating its descriptor. A
    // duplicate shares the open-file-description offset, so one scan could
    // leave a later release check at EOF and falsely authenticate nonempty
    // state.
    let scan = openat(
        directory,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|source| LinuxProjectQuotaError::Io {
        operation: "open project-quota directory for bounded scan",
        path: path.to_owned(),
        source: source.into(),
    })?;
    let mut buffer = [MaybeUninit::uninit(); DIRECTORY_SCAN_BUFFER_BYTES];
    let mut entries = RawDir::new(scan, &mut buffer);
    while let Some(entry) = entries.next() {
        let entry = entry.map_err(|source| LinuxProjectQuotaError::Io {
            operation: "scan project-quota run directory",
            path: path.to_owned(),
            source: source.into(),
        })?;
        let name = entry.file_name();
        if name.to_bytes() != b"." && name.to_bytes() != b".." {
            return Err(LinuxProjectQuotaError::DirectoryNotEmpty {
                path: path.to_owned(),
            });
        }
    }
    Ok(())
}

pub(crate) fn verify_project_attributes(
    directory: &OwnedFd,
    path: &Path,
    expected: Fsxattr,
) -> Result<(), LinuxProjectQuotaError> {
    let actual = get_project_attributes(directory, path)?;
    if !project_attributes_match(actual, expected) {
        return Err(LinuxProjectQuotaError::AttributeMismatch {
            path: path.to_owned(),
        });
    }
    Ok(())
}

fn project_attributes_match(actual: Fsxattr, expected: Fsxattr) -> bool {
    // `fsx_nextents` is kernel-owned output and can change as directory data
    // is allocated. Authenticate only fields accepted by FSSETXATTR.
    actual.fsx_xflags == expected.fsx_xflags
        && actual.fsx_extsize == expected.fsx_extsize
        && actual.fsx_projid == expected.fsx_projid
        && actual.fsx_cowextsize == expected.fsx_cowextsize
}

pub(crate) fn project_quota_record_is_unused(quota: IfDqblk) -> bool {
    quota.dqb_bhardlimit == 0
        && quota.dqb_bsoftlimit == 0
        && quota.dqb_curspace == 0
        && quota.dqb_ihardlimit == 0
        && quota.dqb_isoftlimit == 0
        && quota.dqb_curinodes == 0
        && quota.dqb_btime == 0
        && quota.dqb_itime == 0
}

pub(crate) fn project_id_is_supported(project_id: u32) -> bool {
    project_id != 0 && project_id <= MAX_QUOTACTL_PROJECT_ID
}

pub(crate) fn verify_project_quota(
    filesystem: &OwnedFd,
    path: &Path,
    project_id: u32,
    limits: LinuxProjectQuotaLimits,
) -> Result<(), LinuxProjectQuotaError> {
    let actual = get_project_quota(filesystem, path, project_id)?;
    let expected = quota_limits(limits);
    if actual.dqb_valid & libc::QIF_LIMITS != libc::QIF_LIMITS
        || actual.dqb_bhardlimit != expected.dqb_bhardlimit
        || actual.dqb_bsoftlimit != expected.dqb_bsoftlimit
        || actual.dqb_ihardlimit != expected.dqb_ihardlimit
        || actual.dqb_isoftlimit != expected.dqb_isoftlimit
    {
        return Err(LinuxProjectQuotaError::QuotaMismatch {
            path: path.to_owned(),
            project_id,
        });
    }
    Ok(())
}

pub(crate) fn verify_project_usage_within_limit(
    filesystem: &OwnedFd,
    path: &Path,
    project_id: u32,
    limits: LinuxProjectQuotaLimits,
) -> Result<(), LinuxProjectQuotaError> {
    let actual = get_project_quota(filesystem, path, project_id)?;
    if actual.dqb_curspace > limits.enforced_bytes()
        || actual.dqb_curinodes > limits.maximum_inodes()
    {
        return Err(LinuxProjectQuotaError::QuotaMismatch {
            path: path.to_owned(),
            project_id,
        });
    }
    Ok(())
}

pub(crate) fn verify_project_quota_cleared(
    filesystem: &OwnedFd,
    path: &Path,
    project_id: u32,
) -> Result<(), LinuxProjectQuotaError> {
    let actual = get_project_quota(filesystem, path, project_id)?;
    if actual.dqb_bhardlimit != 0
        || actual.dqb_bsoftlimit != 0
        || actual.dqb_ihardlimit != 0
        || actual.dqb_isoftlimit != 0
        || actual.dqb_curspace != 0
        || actual.dqb_curinodes != 0
    {
        return Err(LinuxProjectQuotaError::QuotaMismatch {
            path: path.to_owned(),
            project_id,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_identifier_fits_the_signed_quotactl_argument() {
        assert!(!project_id_is_supported(0));
        assert!(project_id_is_supported(1));
        assert!(project_id_is_supported(MAX_QUOTACTL_PROJECT_ID));
        assert!(!project_id_is_supported(MAX_QUOTACTL_PROJECT_ID + 1));
    }

    #[test]
    fn project_identifier_reuse_requires_a_completely_empty_quota_record() {
        assert!(project_quota_record_is_unused(IfDqblk::default()));

        let configured = IfDqblk {
            dqb_bhardlimit: 1,
            ..IfDqblk::default()
        };
        assert!(!project_quota_record_is_unused(configured));

        let stale_grace = IfDqblk {
            dqb_btime: 1,
            ..IfDqblk::default()
        };
        assert!(!project_quota_record_is_unused(stale_grace));
    }

    #[test]
    fn attribute_readback_ignores_only_kernel_owned_extent_count() {
        let expected = Fsxattr {
            fsx_xflags: FS_XFLAG_PROJINHERIT,
            fsx_extsize: 4096,
            fsx_nextents: 1,
            fsx_projid: 42,
            fsx_cowextsize: 8192,
            fsx_pad: [0; 8],
        };
        let mut actual = expected;
        actual.fsx_nextents = 99;
        actual.fsx_pad = [0xff; 8];
        assert!(project_attributes_match(actual, expected));

        actual.fsx_projid = 43;
        assert!(!project_attributes_match(actual, expected));
    }
}
