//! Persistent project-quota limits and idempotent root binding.
//!
//! Persistent cache domains (such as Terrane per-domain caches) retain far more
//! files over their lifetime than an ephemeral single-attempt directory and
//! must be re-bound across daemon restarts without resetting existing files.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{fstat, fsync};

use crate::ioctl::{
    EXT4_QUOTA_BLOCK_BYTES, FS_XFLAG_PROJINHERIT, get_project_attributes, get_project_quota,
    project_quota_info, set_project_attributes, set_project_quota, sync_project_quota,
};
use crate::reservation::{LinuxProjectQuotaError, LinuxProjectQuotaLimits};
use crate::verify::{
    LinuxProjectQuotaBinding, project_id_is_supported, project_quota_record_is_unused,
    validate_empty_directory, validate_ext4_filesystem, verify_project_attributes,
    verify_project_quota, verify_project_usage_within_limit,
};

/// Upper inode limit accepted for persistent per-domain cache quotas (`2^28`).
pub const MAX_PERSISTENT_PROJECT_QUOTA_INODES: u64 = 1 << 28;

impl LinuxProjectQuotaLimits {
    /// Converts a byte ceiling and persistent inode ceiling to kernel quota
    /// limits for long-lived cache roots.
    ///
    /// Unlike [`Self::new`], which caps ephemeral attempt roots at `2^20`
    /// inodes, this constructor permits persistent cache inode ceilings up to
    /// [`MAX_PERSISTENT_PROJECT_QUOTA_INODES`] (`2^28`). Non-aligned byte
    /// requests are still rounded down to 1,024-byte VFS quota blocks so the
    /// kernel limit never exceeds `maximum_writable_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxProjectQuotaError::InvalidLimits`] when fewer than one
    /// quota block or inode is admitted, or `maximum_inodes` exceeds
    /// [`MAX_PERSISTENT_PROJECT_QUOTA_INODES`].
    pub fn new_persistent(
        maximum_writable_bytes: u64,
        maximum_inodes: u64,
    ) -> Result<Self, LinuxProjectQuotaError> {
        let quota_blocks = maximum_writable_bytes / EXT4_QUOTA_BLOCK_BYTES;
        if quota_blocks == 0
            || maximum_inodes == 0
            || maximum_inodes > MAX_PERSISTENT_PROJECT_QUOTA_INODES
        {
            return Err(LinuxProjectQuotaError::InvalidLimits);
        }
        Ok(Self {
            requested_bytes: maximum_writable_bytes,
            quota_blocks,
            maximum_inodes,
        })
    }
}

impl LinuxProjectQuotaBinding {
    /// Idempotently installs or re-binds a persistent ext4 project quota on a
    /// domain cache root.
    ///
    /// Validates that `filesystem` and `directory` refer to the same ext4
    /// filesystem with project quotas enabled. When `directory` is unassigned,
    /// verifies that it is empty (so pre-existing files cannot escape the
    /// quota) and that `project_id` has an unused quota record (so another
    /// domain's project ID cannot be clobbered). When `directory` is already
    /// bound to `project_id`, verifies current usage does not exceed `limits`
    /// before mutating kernel quota limits. Updates `Q_SETQUOTA` limits for
    /// `project_id`, assigns `project_id` and `FS_XFLAG_PROJINHERIT` if
    /// unassigned, synchronizes directory metadata, and authenticates the
    /// resulting binding through [`Self::verify`].
    ///
    /// # Errors
    ///
    /// Returns [`LinuxProjectQuotaError`] when `project_id` is unsupported, the
    /// descriptors do not name the same ext4 filesystem, an unassigned
    /// directory is non-empty, an unassigned `project_id` is already in use,
    /// current usage exceeds `limits`, the directory already belongs to a
    /// conflicting project assignment, quota or attribute syscalls fail, or
    /// final read-back verification fails.
    pub fn install_or_bind(
        filesystem: OwnedFd,
        directory: OwnedFd,
        path: PathBuf,
        project_id: u32,
        limits: LinuxProjectQuotaLimits,
    ) -> Result<Self, LinuxProjectQuotaError> {
        if !project_id_is_supported(project_id) {
            return Err(LinuxProjectQuotaError::InvalidProjectId);
        }

        validate_ext4_filesystem(&filesystem, &directory, &path)?;
        project_quota_info(&filesystem, &path)?;

        let attributes = get_project_attributes(&directory, &path)?;
        let unassigned =
            attributes.fsx_projid == 0 && (attributes.fsx_xflags & FS_XFLAG_PROJINHERIT) == 0;
        let matches_existing = attributes.fsx_projid == project_id
            && (attributes.fsx_xflags & FS_XFLAG_PROJINHERIT) != 0;

        if !unassigned && !matches_existing {
            return Err(LinuxProjectQuotaError::DirectoryAlreadyAssigned { path });
        }

        if unassigned {
            // An unassigned directory must be empty before receiving
            // `FS_XFLAG_PROJINHERIT`, otherwise pre-existing children would
            // retain project ID 0 and escape accounting.
            validate_empty_directory(&directory, &path)?;
            let prior = get_project_quota(&filesystem, &path, project_id)?;
            if !project_quota_record_is_unused(prior) {
                return Err(LinuxProjectQuotaError::ProjectInUse {
                    project_id,
                    bytes: prior.dqb_curspace,
                    inodes: prior.dqb_curinodes,
                });
            }
        } else {
            // Verify current usage fits within the requested limits before
            // mutating kernel state so shrinking below active usage fails
            // cleanly without partial quota updates.
            verify_project_usage_within_limit(&filesystem, &path, project_id, limits)?;
        }

        // Install and synchronize limits before exposing or tagging the directory.
        set_project_quota(&filesystem, &path, project_id, limits)?;
        sync_project_quota(&filesystem, &path)?;
        verify_project_quota(&filesystem, &path, project_id, limits)?;

        if unassigned {
            let mut assigned = attributes;
            assigned.fsx_projid = project_id;
            assigned.fsx_xflags |= FS_XFLAG_PROJINHERIT;
            set_project_attributes(&directory, &path, assigned)?;
            fsync(&directory).map_err(|source| LinuxProjectQuotaError::Io {
                operation: "synchronize persistent project-quota directory",
                path: path.clone(),
                source: source.into(),
            })?;
            verify_project_attributes(&directory, &path, assigned)?;
        } else {
            fsync(&directory).map_err(|source| LinuxProjectQuotaError::Io {
                operation: "synchronize persistent project-quota directory",
                path: path.clone(),
                source: source.into(),
            })?;
        }

        let identity = fstat(&directory).map_err(|source| LinuxProjectQuotaError::Io {
            operation: "identify persistent project-quota root",
            path: path.clone(),
            source: source.into(),
        })?;
        let binding = Self {
            directory,
            path,
            device: identity.st_dev,
            inode: identity.st_ino,
            project_id,
            limits,
        };
        binding.verify()?;
        Ok(binding)
    }

    /// Returns the bound project identifier.
    #[must_use]
    pub const fn project_id(&self) -> u32 {
        self.project_id
    }

    /// Returns the verified hard limits enforced for this binding.
    #[must_use]
    pub const fn limits(&self) -> LinuxProjectQuotaLimits {
        self.limits
    }

    /// Returns the pinned directory path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ioctl::MAX_PROJECT_QUOTA_INODES;

    #[test]
    fn persistent_limits_accept_higher_inode_ceiling_and_keep_ephemeral_bound() {
        let above_ephemeral = MAX_PROJECT_QUOTA_INODES + 1;
        assert!(LinuxProjectQuotaLimits::new(1024, above_ephemeral).is_err());

        let persistent = LinuxProjectQuotaLimits::new_persistent(4096 + 511, above_ephemeral)
            .unwrap_or_else(|error| panic!("persistent quota: {error}"));
        assert_eq!(persistent.requested_bytes(), 4096 + 511);
        assert_eq!(persistent.enforced_bytes(), 4096);
        assert_eq!(persistent.maximum_inodes(), above_ephemeral);

        let max_persistent =
            LinuxProjectQuotaLimits::new_persistent(1024, MAX_PERSISTENT_PROJECT_QUOTA_INODES)
                .unwrap_or_else(|error| panic!("max persistent quota: {error}"));
        assert_eq!(
            max_persistent.maximum_inodes(),
            MAX_PERSISTENT_PROJECT_QUOTA_INODES
        );
    }

    #[test]
    fn persistent_limits_reject_zero_and_over_ceiling_bounds() {
        assert!(LinuxProjectQuotaLimits::new_persistent(1023, 1).is_err());
        assert!(LinuxProjectQuotaLimits::new_persistent(1024, 0).is_err());
        assert!(
            LinuxProjectQuotaLimits::new_persistent(1024, MAX_PERSISTENT_PROJECT_QUOTA_INODES + 1)
                .is_err()
        );
    }
}
