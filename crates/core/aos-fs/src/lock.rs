//! RAII advisory file locking backed by `flock(2)`.
//!
//! [`FileLock`] pairs an open [`File`] with an advisory OS lock that is
//! explicitly released on [`Drop`]. Explicit unlocking matters because closing
//! a single file descriptor does not release a `flock(2)` lock if a
//! concurrently forked child still holds an inherited descriptor to the same
//! open file description before `exec`.

use std::fs::File;
use std::io;

use rustix::fs::{FlockOperation, flock};

use crate::FsError;

/// RAII guard owning an advisory `flock(2)` lock on an open [`File`].
///
/// The lock is explicitly released with `LOCK_UN` when the guard is dropped or
/// consumed via [`FileLock::unlock`].
#[derive(Debug)]
pub struct FileLock {
    file: Option<File>,
}

impl FileLock {
    /// Acquires a blocking exclusive (`LOCK_EX`) advisory lock on `file`.
    ///
    /// Retries automatically if interrupted by a signal (`EINTR`).
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Io`] if `flock(2)` fails.
    pub fn lock_exclusive(file: File) -> Result<Self, FsError> {
        acquire(file, FlockOperation::LockExclusive, "acquiring exclusive file lock")
    }

    /// Attempts to acquire a non-blocking exclusive (`LOCK_EX | LOCK_NB`)
    /// advisory lock on `file`.
    ///
    /// Retries automatically if interrupted by a signal (`EINTR`).
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Io`] (with [`io::ErrorKind::WouldBlock`] on
    /// contention) if the lock cannot be acquired immediately.
    pub fn try_lock_exclusive(file: File) -> Result<Self, FsError> {
        acquire(
            file,
            FlockOperation::NonBlockingLockExclusive,
            "acquiring non-blocking exclusive file lock",
        )
    }

    /// Acquires a blocking shared (`LOCK_SH`) advisory lock on `file`.
    ///
    /// Retries automatically if interrupted by a signal (`EINTR`).
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Io`] if `flock(2)` fails.
    pub fn lock_shared(file: File) -> Result<Self, FsError> {
        acquire(file, FlockOperation::LockShared, "acquiring shared file lock")
    }

    /// Attempts to acquire a non-blocking shared (`LOCK_SH | LOCK_NB`)
    /// advisory lock on `file`.
    ///
    /// Retries automatically if interrupted by a signal (`EINTR`).
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Io`] (with [`io::ErrorKind::WouldBlock`] on
    /// contention) if the lock cannot be acquired immediately.
    pub fn try_lock_shared(file: File) -> Result<Self, FsError> {
        acquire(
            file,
            FlockOperation::NonBlockingLockShared,
            "acquiring non-blocking shared file lock",
        )
    }

    /// Returns a shared reference to the underlying locked [`File`].
    #[must_use]
    pub fn file(&self) -> &File {
        // INVARIANT: `self.file` is always `Some` until consumed by `unlock` or
        // `Drop`.
        match self.file.as_ref() {
            Some(file) => file,
            None => unreachable!("FileLock holds a file until dropped or unlocked"),
        }
    }

    /// Returns a mutable reference to the underlying locked [`File`].
    #[must_use]
    pub fn file_mut(&mut self) -> &mut File {
        // INVARIANT: `self.file` is always `Some` until consumed by `unlock` or
        // `Drop`.
        match self.file.as_mut() {
            Some(file) => file,
            None => unreachable!("FileLock holds a file until dropped or unlocked"),
        }
    }

    /// Explicitly unlocks the file and returns the underlying [`File`] handle.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Io`] if `flock(LOCK_UN)` fails.
    pub fn unlock(mut self) -> Result<File, FsError> {
        let Some(file) = self.file.take() else {
            unreachable!("FileLock holds a file until dropped or unlocked");
        };
        unlock_file(&file)?;
        Ok(file)
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            // Explicit unlock ends ownership even if a concurrently forked
            // child still holds an open descriptor to the same file description
            // before its close-on-exec step.
            let _ = unlock_file(&file);
        }
    }
}

fn acquire(file: File, operation: FlockOperation, label: &'static str) -> Result<FileLock, FsError> {
    loop {
        match flock(&file, operation) {
            Ok(()) => return Ok(FileLock { file: Some(file) }),
            Err(rustix::io::Errno::INTR) => continue,
            Err(error) => {
                return Err(FsError::Io {
                    operation: label,
                    source: io::Error::from(error),
                });
            }
        }
    }
}

fn unlock_file(file: &File) -> Result<(), FsError> {
    loop {
        match flock(file, FlockOperation::Unlock) {
            Ok(()) => return Ok(()),
            Err(rustix::io::Errno::INTR) => continue,
            Err(error) => {
                return Err(FsError::Io {
                    operation: "releasing file lock",
                    source: io::Error::from(error),
                });
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::fs::OpenOptions;
    use std::io::ErrorKind;
    use std::path::Path;

    use tempfile::TempDir;

    use super::*;

    fn open_lock_file(path: &Path) -> File {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .unwrap()
    }

    #[test]
    fn exclusive_lock_blocks_other_exclusive_and_shared_until_dropped() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("state.lock");

        let guard = FileLock::try_lock_exclusive(open_lock_file(&path)).unwrap();

        let exclusive_err = FileLock::try_lock_exclusive(open_lock_file(&path)).unwrap_err();
        assert!(matches!(
            exclusive_err,
            FsError::Io { ref source, .. } if source.kind() == ErrorKind::WouldBlock
        ));

        let shared_err = FileLock::try_lock_shared(open_lock_file(&path)).unwrap_err();
        assert!(matches!(
            shared_err,
            FsError::Io { ref source, .. } if source.kind() == ErrorKind::WouldBlock
        ));

        drop(guard);

        let reacquired = FileLock::try_lock_exclusive(open_lock_file(&path)).unwrap();
        drop(reacquired);
    }

    #[test]
    fn shared_locks_coexist_and_block_exclusive_until_all_dropped() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("shared.lock");

        let first = FileLock::lock_shared(open_lock_file(&path)).unwrap();
        let second = FileLock::try_lock_shared(open_lock_file(&path)).unwrap();

        let exclusive_err = FileLock::try_lock_exclusive(open_lock_file(&path)).unwrap_err();
        assert!(matches!(
            exclusive_err,
            FsError::Io { ref source, .. } if source.kind() == ErrorKind::WouldBlock
        ));

        drop(first);
        assert!(FileLock::try_lock_exclusive(open_lock_file(&path)).is_err());

        drop(second);
        let exclusive = FileLock::lock_exclusive(open_lock_file(&path)).unwrap();
        drop(exclusive);
    }

    #[test]
    fn drop_explicitly_unlocks_even_with_cloned_descriptor() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("inherited.lock");

        let guard = FileLock::try_lock_exclusive(open_lock_file(&path)).unwrap();
        let inherited = guard.file().try_clone().unwrap();

        assert!(FileLock::try_lock_exclusive(open_lock_file(&path)).is_err());
        drop(guard);

        let next = FileLock::try_lock_exclusive(open_lock_file(&path)).unwrap();
        drop(inherited);
        drop(next);
    }

    #[test]
    fn unlock_releases_lock_and_returns_reusable_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("relock.lock");

        let guard = FileLock::try_lock_exclusive(open_lock_file(&path)).unwrap();
        let file = guard.unlock().unwrap();

        let other = FileLock::try_lock_exclusive(open_lock_file(&path)).unwrap();
        drop(other);

        let reacquired = FileLock::try_lock_exclusive(file).unwrap();
        drop(reacquired);
    }
}
