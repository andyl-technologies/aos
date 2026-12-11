//! Process-local ownership for advisory file locks.
//!
//! Linux `flock` ownership follows the open file description. A fork or
//! descriptor duplication can therefore keep a lock alive after Rust drops the
//! original [`File`]. This guard explicitly unlocks before closing its file so
//! the logical owner's lifetime remains authoritative.

use std::fs::File;

use aos_fs::{FileLock, FsError};

/// Exclusive advisory lock whose Rust owner explicitly releases the lease.
#[derive(Debug)]
pub(crate) struct OwnedAdvisoryLock {
    _lock: FileLock,
    authority: Option<crate::anchored_fs::AnchoredFile>,
}

impl OwnedAdvisoryLock {
    /// Acquires a nonblocking exclusive lock over `file`.
    ///
    /// # Errors
    ///
    /// Returns the operating-system error when the lock is held or cannot be
    /// acquired.
    pub(crate) fn try_exclusive(file: File) -> Result<Self, rustix::io::Errno> {
        let _lock = FileLock::try_lock_exclusive(file).map_err(fs_error_to_errno)?;
        Ok(Self {
            _lock,
            authority: None,
        })
    }

    /// Acquires a blocking exclusive lock over `file`.
    ///
    /// # Errors
    ///
    /// Returns the operating-system error when the lock cannot be acquired.
    pub(crate) fn exclusive(file: File) -> Result<Self, rustix::io::Errno> {
        let _lock = FileLock::lock_exclusive(file).map_err(fs_error_to_errno)?;
        Ok(Self {
            _lock,
            authority: None,
        })
    }

    /// Acquires a nonblocking lock and retains the file's pathname authority.
    ///
    /// # Errors
    ///
    /// Returns an anchored filesystem failure when locking fails or the file
    /// name is replaced before the lease becomes authoritative.
    pub(crate) fn try_exclusive_bound(
        authority: crate::anchored_fs::AnchoredFile,
    ) -> Result<Self, crate::anchored_fs::AnchoredFsError> {
        let file = authority.try_clone()?;
        let _lock = FileLock::try_lock_exclusive(file).map_err(|error| {
            crate::anchored_fs::AnchoredFsError::Io {
                operation: "lock-file",
                path: authority.path().to_owned(),
                source: crate::anchored_fs::fs_error_to_io(error),
            }
        })?;
        authority.verify_path_binding()?;
        Ok(Self {
            _lock,
            authority: Some(authority),
        })
    }

    /// Verifies that a descriptor-bound lock still occupies its original name.
    ///
    /// Unbound locks created through the general constructors have no pathname
    /// authority and therefore always pass this check.
    ///
    /// # Errors
    ///
    /// Returns an anchored filesystem failure after lock-file replacement.
    pub(crate) fn verify_path_binding(&self) -> Result<(), crate::anchored_fs::AnchoredFsError> {
        self.authority.as_ref().map_or(
            Ok(()),
            crate::anchored_fs::AnchoredFile::verify_path_binding,
        )
    }

    /// Borrows the locked file for descriptor-lifetime regressions.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn file(&self) -> &File {
        self._lock.file()
    }
}

fn fs_error_to_errno(error: FsError) -> rustix::io::Errno {
    if let FsError::Io { source, .. } = &error
        && let Some(raw) = source.raw_os_error()
    {
        return rustix::io::Errno::from_raw_os_error(raw);
    }
    rustix::io::Errno::IO
}

#[cfg(test)]
// crucible-lint: allow panic-shortcut -- fixture failures use exact panic locations.
#[allow(clippy::expect_used)]
mod tests {
    use std::fs::{self, OpenOptions};

    use super::*;

    #[test]
    fn owner_drop_unlocks_a_retained_duplicate_file_description() {
        let directory = tempfile::tempdir().expect("lock directory");
        let path = directory.path().join("owner.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .expect("open first lock descriptor");
        let owner = OwnedAdvisoryLock::try_exclusive(file).expect("acquire first owner");
        let competing_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("open competing lock descriptor");
        assert_eq!(
            OwnedAdvisoryLock::try_exclusive(competing_file)
                .expect_err("live logical owner excludes an independent owner"),
            rustix::io::Errno::WOULDBLOCK
        );
        let retained_duplicate = owner.file().try_clone().expect("duplicate lock descriptor");

        drop(owner);

        let next = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("open next lock descriptor");
        let next_owner = OwnedAdvisoryLock::try_exclusive(next)
            .expect("logical owner drop releases retained description");
        drop(next_owner);
        drop(retained_duplicate);
    }

    #[test]
    fn bound_owner_detects_lock_name_replacement() {
        let directory = tempfile::tempdir().expect("lock directory");
        let path = directory.path().join("owner.lock");
        let authority = crate::anchored_fs::AnchoredDirectory::open(directory.path().to_owned())
            .expect("directory authority");
        let file = authority
            .open_or_create_regular(&path, "open-owner-lock")
            .expect("lock file");
        let owner = OwnedAdvisoryLock::try_exclusive_bound(file).expect("lock owner");

        fs::rename(&path, directory.path().join("detached.lock")).expect("detach lock");
        fs::write(&path, []).expect("replacement lock");

        assert!(owner.verify_path_binding().is_err());
    }
}
