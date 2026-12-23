//! RAII advisory file locking backed by `flock(2)`.
//!
//! [`FileLock`] pairs an open [`File`] with an advisory OS lock that is
//! explicitly released on [`Drop`]. Explicit unlocking matters because closing
//! a single file descriptor does not release a `flock(2)` lock if a
//! concurrently forked child still holds an inherited descriptor to the same
//! open file description before `exec`.

use std::fs::File;
use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use rustix::fs::{CWD, FlockOperation, Mode, OFlags, flock, openat};

use crate::FsError;
use crate::atomic::io_err;

const INITIAL_TIMEOUT_BACKOFF: Duration = Duration::from_millis(1);
const MAX_TIMEOUT_BACKOFF: Duration = Duration::from_millis(10);

/// Acquisition policy for [`FileLock::open_private`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LockMode {
    /// Blocks until an exclusive lock (`LOCK_EX`) is granted.
    Exclusive,
    /// Attempts a non-blocking exclusive lock (`LOCK_EX | LOCK_NB`).
    TryExclusive,
    /// Retries non-blocking exclusive acquisition until the timeout elapses.
    ExclusiveTimeout(Duration),
    /// Blocks until a shared lock (`LOCK_SH`) is granted.
    Shared,
    /// Attempts a non-blocking shared lock (`LOCK_SH | LOCK_NB`).
    TryShared,
}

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
        acquire(
            file,
            FlockOperation::LockExclusive,
            "acquiring exclusive file lock",
        )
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

    /// Acquires an exclusive advisory lock on `file`, polling with bounded
    /// backoff until `timeout` elapses.
    ///
    /// Retries automatically on `EINTR` and explicitly unlocks with `LOCK_UN`
    /// when the returned guard is dropped.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Io`] (with [`io::ErrorKind::WouldBlock`] if the
    /// deadline expires while another holder retains the lock, or
    /// [`io::ErrorKind::InvalidInput`] if `timeout` overflows the monotonic
    /// clock).
    #[allow(clippy::disallowed_methods)] // Host-side filesystem lock timeout, outside deterministic state paths.
    pub fn lock_exclusive_timeout(file: File, timeout: Duration) -> Result<Self, FsError> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| FsError::Io {
                operation: "computing exclusive file lock deadline",
                source: io::Error::new(io::ErrorKind::InvalidInput, "lock timeout overflow"),
            })?;
        let mut backoff = INITIAL_TIMEOUT_BACKOFF;

        loop {
            match flock(&file, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => return Ok(Self { file: Some(file) }),
                Err(rustix::io::Errno::INTR) => continue,
                Err(rustix::io::Errno::WOULDBLOCK) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(FsError::Io {
                            operation: "timed out acquiring exclusive file lock",
                            source: io::Error::new(
                                io::ErrorKind::WouldBlock,
                                "timed out waiting for exclusive file lock",
                            ),
                        });
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    thread::sleep(backoff.min(remaining));
                    backoff = backoff.saturating_mul(2).min(MAX_TIMEOUT_BACKOFF);
                }
                Err(error) => {
                    return Err(io_err("acquiring exclusive file lock with timeout", error));
                }
            }
        }
    }

    /// Opens or creates a private lock file at `path` (`0o600`, `O_NOFOLLOW`,
    /// `O_CLOEXEC`), verifies its custody, and acquires a `flock(2)` lock
    /// according to `mode`.
    ///
    /// Verifies on the opened file descriptor that the lock file is a regular
    /// file, has exactly one hard link (`st_nlink == 1`), is owned by the
    /// current effective UID or UID `0`, and has exact mode `0o600`.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::NotRegularFile`], [`FsError::MultipleHardLinks`],
    /// [`FsError::UnsafeCustody`], or [`FsError::Io`] on failure or lock
    /// contention.
    pub fn open_private(path: &Path, mode: LockMode) -> Result<Self, FsError> {
        let fd = openat(
            CWD,
            path,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|error| io_err("opening private lock file", error))?;
        let file = File::from(fd);

        let metadata = file.metadata().map_err(|source| FsError::Io {
            operation: "statting private lock file",
            source,
        })?;
        if !metadata.is_file() {
            return Err(FsError::NotRegularFile);
        }
        if metadata.nlink() != 1 {
            return Err(FsError::MultipleHardLinks {
                links: metadata.nlink(),
            });
        }

        let euid = rustix::process::geteuid().as_raw();
        let uid = metadata.uid();
        if uid != euid && uid != 0 {
            return Err(FsError::UnsafeCustody {
                path: path.display().to_string(),
                reason: format!("lock file owned by untrusted uid {uid} (expected {euid} or 0)"),
            });
        }

        let actual_mode = metadata.mode() & 0o7777;
        if actual_mode != 0o600 {
            return Err(FsError::UnsafeCustody {
                path: path.display().to_string(),
                reason: format!("lock file mode {actual_mode:04o} differs from required 0600"),
            });
        }

        match mode {
            LockMode::Exclusive => Self::lock_exclusive(file),
            LockMode::TryExclusive => Self::try_lock_exclusive(file),
            LockMode::ExclusiveTimeout(timeout) => Self::lock_exclusive_timeout(file, timeout),
            LockMode::Shared => Self::lock_shared(file),
            LockMode::TryShared => Self::try_lock_shared(file),
        }
    }

    /// Acquires a blocking shared (`LOCK_SH`) advisory lock on `file`.
    ///
    /// Retries automatically if interrupted by a signal (`EINTR`).
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Io`] if `flock(2)` fails.
    pub fn lock_shared(file: File) -> Result<Self, FsError> {
        acquire(
            file,
            FlockOperation::LockShared,
            "acquiring shared file lock",
        )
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

fn acquire(
    file: File,
    operation: FlockOperation,
    label: &'static str,
) -> Result<FileLock, FsError> {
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

    #[test]
    fn lock_exclusive_timeout_fails_when_contended_and_succeeds_after_release() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("timed.lock");

        let held = FileLock::lock_exclusive(open_lock_file(&path)).unwrap();
        let err =
            FileLock::lock_exclusive_timeout(open_lock_file(&path), Duration::from_millis(25))
                .unwrap_err();
        assert!(matches!(
            err,
            FsError::Io { ref source, .. } if source.kind() == ErrorKind::WouldBlock
        ));

        let releaser = thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            drop(held);
        });

        let acquired =
            FileLock::lock_exclusive_timeout(open_lock_file(&path), Duration::from_secs(2))
                .unwrap();
        releaser.join().unwrap();
        drop(acquired);
    }

    #[test]
    fn open_private_enforces_mode_single_link_and_nofollow() {
        use std::fs;
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("private.lock");

        let guard = FileLock::open_private(&path, LockMode::Exclusive).unwrap();
        assert_eq!(
            fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o7777,
            0o600
        );
        assert!(FileLock::open_private(&path, LockMode::TryExclusive).is_err());
        drop(guard);

        // Symlink must be rejected.
        let link = dir.path().join("link.lock");
        symlink(&path, &link).unwrap();
        assert!(FileLock::open_private(&link, LockMode::TryExclusive).is_err());

        // Broad permissions must be rejected.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let mode_err = FileLock::open_private(&path, LockMode::TryExclusive).unwrap_err();
        assert!(matches!(mode_err, FsError::UnsafeCustody { .. }));

        // Hard-linked file must be rejected even with 0o600 permissions.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let hard = dir.path().join("hard.lock");
        fs::hard_link(&path, &hard).unwrap();
        let link_err = FileLock::open_private(&path, LockMode::TryExclusive).unwrap_err();
        assert!(matches!(link_err, FsError::MultipleHardLinks { links: 2 }));
    }
}
