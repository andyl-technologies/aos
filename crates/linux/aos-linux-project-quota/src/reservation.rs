//! Ephemeral ext4 project-quota reservations, limits, and fail-closed error types.
//!
//! [`LinuxProjectQuotaReservation`] accepts a freshly created, pinned directory
//! on an ext4 filesystem with project quotas already enabled, installs hard
//! block and inode limits for one unused project ID, and only then marks the
//! directory with that ID and `FS_XFLAG_PROJINHERIT`. Every setting is read
//! back and the quota metadata is synchronized before the authority is
//! returned. Dropping an unreleased reservation leaks its pinned descriptors
//! rather than clearing reusable quota state implicitly.

use std::io;
use std::os::fd::OwnedFd;
use std::path::PathBuf;

use rustix::fs::fsync;
use thiserror::Error;

use crate::ioctl::{
    EXT4_QUOTA_BLOCK_BYTES, FS_XFLAG_PROJINHERIT, Fsxattr, MAX_PROJECT_QUOTA_INODES,
    clear_project_quota, get_project_attributes, get_project_quota, project_quota_info,
    set_project_attributes, set_project_quota,
};
use crate::verify::{
    project_id_is_supported, project_quota_record_is_unused, validate_empty_directory,
    validate_ext4_filesystem, verify_project_attributes, verify_project_quota,
    verify_project_quota_cleared, verify_project_usage_within_limit,
};

/// Exact hard aggregate limits installed for one ext4 project.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxProjectQuotaLimits {
    pub(crate) requested_bytes: u64,
    pub(crate) quota_blocks: u64,
    pub(crate) maximum_inodes: u64,
}

impl LinuxProjectQuotaLimits {
    /// Converts a byte ceiling to the conservative ext4 quota-block boundary.
    ///
    /// The quota interface expresses hard space limits in 1,024-byte blocks.
    /// A non-aligned request is rounded down so the kernel-enforced maximum can
    /// never exceed the admitted byte ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxProjectQuotaError::InvalidLimits`] when fewer than one
    /// quota block or inode is admitted, or the inode ceiling exceeds the
    /// fixed cleanup-work bound.
    pub fn new(
        maximum_writable_bytes: u64,
        maximum_inodes: u64,
    ) -> Result<Self, LinuxProjectQuotaError> {
        let quota_blocks = maximum_writable_bytes / EXT4_QUOTA_BLOCK_BYTES;
        if quota_blocks == 0 || maximum_inodes == 0 || maximum_inodes > MAX_PROJECT_QUOTA_INODES {
            return Err(LinuxProjectQuotaError::InvalidLimits);
        }
        Ok(Self {
            requested_bytes: maximum_writable_bytes,
            quota_blocks,
            maximum_inodes,
        })
    }

    /// Returns the caller's admitted aggregate writable-byte ceiling.
    #[must_use]
    pub const fn requested_bytes(self) -> u64 {
        self.requested_bytes
    }

    /// Returns the conservative byte ceiling enforced by ext4.
    #[must_use]
    pub const fn enforced_bytes(self) -> u64 {
        self.quota_blocks * EXT4_QUOTA_BLOCK_BYTES
    }

    /// Returns the hard inode ceiling, including the run directory itself.
    #[must_use]
    pub const fn maximum_inodes(self) -> u64 {
        self.maximum_inodes
    }

    pub(crate) const fn quota_blocks(self) -> u64 {
        self.quota_blocks
    }
}

/// Installed project-quota and pinned-directory authority.
#[derive(Debug)]
#[must_use = "release the project quota after process reap or retain it in quarantine"]
pub struct LinuxProjectQuotaReservation {
    filesystem: Option<OwnedFd>,
    directory: Option<OwnedFd>,
    path: PathBuf,
    project_id: u32,
    limits: LinuxProjectQuotaLimits,
    original_attributes: Fsxattr,
    released: bool,
}

impl LinuxProjectQuotaReservation {
    /// Installs one hard project quota on a fresh pinned directory.
    ///
    /// `filesystem` and `directory` must refer to the same ext4 filesystem.
    /// The caller must hold exclusive allocation authority for the nonzero
    /// project ID, whose quota record must be completely unused. The directory
    /// must be empty and must not already carry a project ID or inheritance
    /// flag. Quotas must already be enabled by the operator.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxProjectQuotaInstallError`] before exposing the directory
    /// when filesystem validation, quota installation, attribute assignment,
    /// synchronization, or read-back authentication fails. Once a kernel limit
    /// may have changed, the error retains a cleanup authority.
    pub fn install(
        filesystem: OwnedFd,
        directory: OwnedFd,
        path: impl Into<PathBuf>,
        project_id: u32,
        limits: LinuxProjectQuotaLimits,
    ) -> Result<Self, LinuxProjectQuotaInstallError> {
        let path = path.into();
        if !project_id_is_supported(project_id) {
            return Err(LinuxProjectQuotaInstallError::without_cleanup(
                LinuxProjectQuotaError::InvalidProjectId,
            ));
        }
        validate_ext4_filesystem(&filesystem, &directory, &path)
            .map_err(LinuxProjectQuotaInstallError::without_cleanup)?;
        validate_empty_directory(&directory, &path)
            .map_err(LinuxProjectQuotaInstallError::without_cleanup)?;
        project_quota_info(&filesystem, &path)
            .map_err(LinuxProjectQuotaInstallError::without_cleanup)?;
        let original_attributes = get_project_attributes(&directory, &path)
            .map_err(LinuxProjectQuotaInstallError::without_cleanup)?;
        if original_attributes.fsx_projid != 0
            || original_attributes.fsx_xflags & FS_XFLAG_PROJINHERIT != 0
        {
            return Err(LinuxProjectQuotaInstallError::without_cleanup(
                LinuxProjectQuotaError::DirectoryAlreadyAssigned { path },
            ));
        }
        let prior = get_project_quota(&filesystem, &path, project_id)
            .map_err(LinuxProjectQuotaInstallError::without_cleanup)?;
        if !project_quota_record_is_unused(prior) {
            return Err(LinuxProjectQuotaInstallError::without_cleanup(
                LinuxProjectQuotaError::ProjectInUse {
                    project_id,
                    bytes: prior.dqb_curspace,
                    inodes: prior.dqb_curinodes,
                },
            ));
        }

        let mut reservation = Self {
            filesystem: Some(filesystem),
            directory: Some(directory),
            path,
            project_id,
            limits,
            original_attributes,
            released: false,
        };
        if let Err(source) = reservation.install_limits_and_attributes() {
            return Err(LinuxProjectQuotaInstallError::with_cleanup(
                source,
                reservation,
            ));
        }
        Ok(reservation)
    }

    /// Returns the assigned project identifier.
    #[must_use]
    pub const fn project_id(&self) -> u32 {
        self.project_id
    }

    /// Returns the exact admitted and kernel-rounded limits.
    #[must_use]
    pub const fn limits(&self) -> LinuxProjectQuotaLimits {
        self.limits
    }

    /// Returns the pinned directory descriptor.
    ///
    /// The descriptor is lent only for descriptor-relative preparation. It
    /// does not grant quota release or project-ID reuse.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxProjectQuotaError`] when release has already consumed
    /// the pinned directory authority.
    pub fn directory(&self) -> Result<&OwnedFd, LinuxProjectQuotaError> {
        self.directory
            .as_ref()
            .ok_or_else(|| LinuxProjectQuotaError::MissingAuthority {
                path: self.path.clone(),
            })
    }

    /// Reauthenticates current project usage against the installed hard limits.
    ///
    /// The attempt-storage owner uses this after changing the run directory's
    /// user and group ownership. Ownership changes may update quota accounting,
    /// so the directory is not exposed until the resulting usage is read back.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxProjectQuotaError`] when the quota record cannot be read
    /// or its current byte or inode usage exceeds the installed ceiling.
    pub fn verify_usage(&self) -> Result<(), LinuxProjectQuotaError> {
        verify_project_usage_within_limit(
            self.filesystem()?,
            &self.path,
            self.project_id,
            self.limits,
        )
    }

    /// Restores the directory attributes and clears the quota after reap.
    ///
    /// The caller must already own the exclusive run-directory namespace and
    /// attest that no process can create another entry. The directory must be
    /// empty; this low-level operation does not recursively delete artifacts.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxProjectQuotaReleaseError`] with this complete authority
    /// when emptiness, attribute restoration, usage reconciliation, quota
    /// clearing, synchronization, or read-back validation fails.
    pub fn release(mut self) -> Result<(), LinuxProjectQuotaReleaseError> {
        if let Err(source) = self.release_in_place() {
            return Err(LinuxProjectQuotaReleaseError {
                reservation: Box::new(self),
                source,
            });
        }
        Ok(())
    }

    fn install_limits_and_attributes(&mut self) -> Result<(), LinuxProjectQuotaError> {
        let filesystem = self.filesystem()?;
        // `Q_SETQUOTA` applies immediately to in-kernel quota enforcement and
        // is read back below; the directory `fsync` commits the ext4 journal
        // transaction without triggering an extra full-filesystem `Q_SYNC`.
        set_project_quota(filesystem, &self.path, self.project_id, self.limits)?;
        verify_project_quota(filesystem, &self.path, self.project_id, self.limits)?;

        let mut assigned = self.original_attributes;
        assigned.fsx_projid = self.project_id;
        assigned.fsx_xflags |= FS_XFLAG_PROJINHERIT;
        let directory = self.directory()?;
        set_project_attributes(directory, &self.path, assigned)?;
        fsync(directory).map_err(|source| LinuxProjectQuotaError::Io {
            operation: "synchronize project-quota directory",
            path: self.path.clone(),
            source: source.into(),
        })?;
        verify_project_attributes(directory, &self.path, assigned)?;
        verify_project_usage_within_limit(filesystem, &self.path, self.project_id, self.limits)
    }

    fn release_in_place(&mut self) -> Result<(), LinuxProjectQuotaError> {
        if self.released {
            return Ok(());
        }
        let directory = self.directory()?;
        validate_empty_directory(directory, &self.path)?;
        set_project_attributes(directory, &self.path, self.original_attributes)?;
        fsync(directory).map_err(|source| LinuxProjectQuotaError::Io {
            operation: "synchronize released project-quota directory",
            path: self.path.clone(),
            source: source.into(),
        })?;
        verify_project_attributes(directory, &self.path, self.original_attributes)?;

        let filesystem = self.filesystem()?;
        let mut usage = get_project_quota(filesystem, &self.path, self.project_id)?;
        if usage.dqb_curspace != 0 || usage.dqb_curinodes != 0 {
            // Unlinked files from a just-reaped child process can briefly
            // retain ext4 project-quota accounting while Linux's asynchronous
            // delayed_fput workqueue finishes evicting the inode. Poll briefly
            // after the directory is proven empty before failing closed.
            for _ in 0..40 {
                std::thread::sleep(std::time::Duration::from_millis(25));
                usage = get_project_quota(filesystem, &self.path, self.project_id)?;
                if usage.dqb_curspace == 0 && usage.dqb_curinodes == 0 {
                    break;
                }
            }
        }
        if usage.dqb_curspace != 0 || usage.dqb_curinodes != 0 {
            return Err(LinuxProjectQuotaError::ProjectInUse {
                project_id: self.project_id,
                bytes: usage.dqb_curspace,
                inodes: usage.dqb_curinodes,
            });
        }
        clear_project_quota(filesystem, &self.path, self.project_id)?;
        verify_project_quota_cleared(filesystem, &self.path, self.project_id)?;
        self.released = true;
        self.directory = None;
        self.filesystem = None;
        Ok(())
    }

    fn filesystem(&self) -> Result<&OwnedFd, LinuxProjectQuotaError> {
        self.filesystem
            .as_ref()
            .ok_or_else(|| LinuxProjectQuotaError::MissingAuthority {
                path: self.path.clone(),
            })
    }
}

impl Drop for LinuxProjectQuotaReservation {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        if let Some(directory) = self.directory.take() {
            std::mem::forget(directory);
        }
        if let Some(filesystem) = self.filesystem.take() {
            std::mem::forget(filesystem);
        }
    }
}

/// Failure installing a project quota with optional retained cleanup authority.
#[derive(Debug, Error)]
#[error("failed to install Linux project quota: {source}")]
#[must_use = "recover partial project-quota authority or leave it enforced fail-closed"]
pub struct LinuxProjectQuotaInstallError {
    source: LinuxProjectQuotaError,
    cleanup: Option<Box<LinuxProjectQuotaReservation>>,
}

impl LinuxProjectQuotaInstallError {
    fn without_cleanup(source: LinuxProjectQuotaError) -> Self {
        Self {
            source,
            cleanup: None,
        }
    }

    fn with_cleanup(source: LinuxProjectQuotaError, cleanup: LinuxProjectQuotaReservation) -> Self {
        Self {
            source,
            cleanup: Some(Box::new(cleanup)),
        }
    }

    /// Returns the installation diagnostic without consuming cleanup authority.
    #[must_use]
    pub const fn source_error(&self) -> &LinuxProjectQuotaError {
        &self.source
    }

    /// Recovers the partially installed kernel authority, when present.
    #[must_use = "retain partial project-quota authority for cleanup or quarantine"]
    pub fn into_cleanup(mut self) -> Option<LinuxProjectQuotaReservation> {
        self.cleanup.take().map(|cleanup| *cleanup)
    }

    /// Splits the failure into its diagnostic and optional cleanup authority.
    #[must_use = "retain partial project-quota authority for cleanup or quarantine"]
    pub fn into_parts(mut self) -> (LinuxProjectQuotaError, Option<LinuxProjectQuotaReservation>) {
        let cleanup = self.cleanup.take().map(|cleanup| *cleanup);
        (self.source, cleanup)
    }
}

/// Failed release that retains the installed project quota.
#[derive(Debug, Error)]
#[error("failed to release Linux project quota: {source}")]
#[must_use = "retry release or transfer the project quota to quarantine"]
pub struct LinuxProjectQuotaReleaseError {
    reservation: Box<LinuxProjectQuotaReservation>,
    source: LinuxProjectQuotaError,
}

impl LinuxProjectQuotaReleaseError {
    /// Returns the release diagnostic without consuming the reservation.
    #[must_use]
    pub const fn source_error(&self) -> &LinuxProjectQuotaError {
        &self.source
    }

    /// Recovers the complete installed reservation for retry or quarantine.
    #[must_use = "retry release or transfer the project-quota authority to quarantine"]
    pub fn into_reservation(self) -> LinuxProjectQuotaReservation {
        *self.reservation
    }

    /// Splits the failure into its diagnostic and retained reservation.
    #[must_use = "retry release or transfer the project-quota authority to quarantine"]
    pub fn into_parts(self) -> (LinuxProjectQuotaError, LinuxProjectQuotaReservation) {
        (self.source, *self.reservation)
    }
}

/// Stable project-quota validation or kernel-operation failure.
#[derive(Debug, Error)]
pub enum LinuxProjectQuotaError {
    /// Aggregate bytes or inode bounds cannot be enforced safely.
    #[error("project-quota limits are outside the supported range")]
    InvalidLimits,
    /// Project ID is zero or cannot fit the signed `quotactl_fd` argument.
    #[error("project-quota identifier must fit the positive signed 32-bit range")]
    InvalidProjectId,
    /// The pinned run directory is not on the supported filesystem.
    #[error("project-quota run directory is not on ext4: {path}")]
    UnsupportedFilesystem {
        /// Diagnostic path for the pinned directory.
        path: PathBuf,
    },
    /// Filesystem and run-directory descriptors do not name one filesystem.
    #[error("project-quota descriptors do not name one filesystem: {path}")]
    FilesystemIdentity {
        /// Diagnostic path for the pinned directory.
        path: PathBuf,
    },
    /// The run directory is not fresh and empty.
    #[error("project-quota run directory is not empty: {path}")]
    DirectoryNotEmpty {
        /// Diagnostic path for the pinned directory.
        path: PathBuf,
    },
    /// The run directory already belongs to another project namespace.
    #[error("project-quota run directory is already assigned: {path}")]
    DirectoryAlreadyAssigned {
        /// Diagnostic path for the pinned directory.
        path: PathBuf,
    },
    /// The selected project ID already accounts filesystem content.
    #[error(
        "project-quota identifier {project_id} retains quota state ({bytes} bytes, {inodes} inodes)"
    )]
    ProjectInUse {
        /// Conflicting project identifier.
        project_id: u32,
        /// Existing accounted bytes.
        bytes: u64,
        /// Existing accounted inode count.
        inodes: u64,
    },
    /// Kernel directory attributes did not match the requested transaction.
    #[error("project-quota directory attributes did not verify: {path}")]
    AttributeMismatch {
        /// Diagnostic path for the pinned directory.
        path: PathBuf,
    },
    /// Kernel quota limits did not match the requested transaction.
    #[error("project-quota limits did not verify for identifier {project_id}: {path}")]
    QuotaMismatch {
        /// Diagnostic path for the pinned directory.
        path: PathBuf,
        /// Project identifier whose limits differed.
        project_id: u32,
    },
    /// Required pinned descriptors were already released.
    #[error("project-quota authority is unavailable: {path}")]
    MissingAuthority {
        /// Diagnostic path for the pinned directory.
        path: PathBuf,
    },
    /// One raw filesystem operation failed.
    #[error("{operation} failed for {path}: {source}")]
    Io {
        /// Stable operation category.
        operation: &'static str,
        /// Diagnostic path for the pinned directory.
        path: PathBuf,
        /// Underlying operating-system failure.
        #[source]
        source: io::Error,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_limit_rounds_down_to_a_hard_kernel_ceiling() {
        let aligned = LinuxProjectQuotaLimits::new(8 * 1024, 17)
            .unwrap_or_else(|error| panic!("aligned quota: {error}"));
        assert_eq!(aligned.requested_bytes(), 8 * 1024);
        assert_eq!(aligned.enforced_bytes(), 8 * 1024);
        assert_eq!(aligned.maximum_inodes(), 17);

        let unaligned = LinuxProjectQuotaLimits::new(8 * 1024 + 1023, 17)
            .unwrap_or_else(|error| panic!("unaligned quota: {error}"));
        assert_eq!(unaligned.requested_bytes(), 8 * 1024 + 1023);
        assert_eq!(unaligned.enforced_bytes(), 8 * 1024);
        assert!(unaligned.enforced_bytes() <= unaligned.requested_bytes());
    }

    #[test]
    fn quota_limits_reject_unenforceable_or_unbounded_profiles() {
        assert!(LinuxProjectQuotaLimits::new(1023, 1).is_err());
        assert!(LinuxProjectQuotaLimits::new(1024, 0).is_err());
        assert!(LinuxProjectQuotaLimits::new(1024, MAX_PROJECT_QUOTA_INODES + 1).is_err());
    }
}
