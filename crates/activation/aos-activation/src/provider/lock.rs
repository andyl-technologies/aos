//! Private state-directory traversal and exclusive `flock` locking.
//!
//! Each step from `/` to the state directory opens with `O_NOFOLLOW | O_DIRECTORY`
//! so a symlink anywhere along the path is rejected without TOCTOU races. The
//! leaf state directory is restricted to mode `0o700`, and the lock file is
//! opened with `O_NOFOLLOW` and verified to be an unlinked-free regular file
//! before applying `flock`.

use std::fs::File;
use std::os::fd::OwnedFd;
use std::path::{Component, Path};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, ensure};
use rustix::fs::{FileType, FlockOperation, Mode, OFlags, fchmod, flock, fstat, mkdirat, openat};
use rustix::io::Errno;

const DEFAULT_LOCK_FILE: &str = ".lock";
const LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(5);

/// Selects how [`StateDirLock`] handles lock contention.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LockMode {
    /// Blocks until the exclusive lock is granted.
    Blocking,
    /// Fails immediately if another process holds the lock.
    NonBlocking,
    /// Retries non-blocking acquisition until the deadline elapses.
    Timeout(Duration),
}

/// Exclusive `flock` guard over a provider's private state directory.
///
/// The lock is released automatically when this guard is dropped.
pub struct StateDirLock {
    _file: File,
}

impl StateDirLock {
    /// Creates or validates `root` component-by-component without following
    /// symlinks, sets mode `0o700`, and acquires a blocking exclusive `flock`
    /// on `.lock`.
    ///
    /// # Errors
    ///
    /// Returns an error when `root` is relative or non-normalized, traverses a
    /// symlink or non-directory, cannot be chmodded to `0o700`, or when lock
    /// creation or locking fails.
    pub fn acquire_exclusive(root: &Path) -> Result<Self> {
        Self::acquire_with(root, DEFAULT_LOCK_FILE, LockMode::Blocking)
    }

    /// Acquires a non-blocking exclusive `flock` on `.lock` inside `root`.
    ///
    /// # Errors
    ///
    /// Returns an error for an unsafe state root, I/O error, or an already-held
    /// lock.
    pub fn try_acquire_exclusive(root: &Path) -> Result<Self> {
        Self::acquire_with(root, DEFAULT_LOCK_FILE, LockMode::NonBlocking)
    }

    /// Acquires an exclusive lock on a named lock file inside `root` with the
    /// requested contention policy.
    ///
    /// # Errors
    ///
    /// Returns an error when `root` is unsafe, `lock_name` is not a single
    /// normal filename, the lock file is a symlink or hard-linked, or lock
    /// acquisition fails or times out.
    #[allow(clippy::disallowed_methods)]
    pub fn acquire_with(root: &Path, lock_name: &str, mode: LockMode) -> Result<Self> {
        validate_lock_name(lock_name)?;
        let dir_fd = ensure_private_state_dir(root)?;
        let lock_fd = openat(
            &dir_fd,
            lock_name,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .with_context(|| format!("opening state lock {}", root.join(lock_name).display()))?;

        let stat = fstat(&lock_fd).context("inspecting state lock file")?;
        ensure!(
            FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile,
            "state lock is not a regular file"
        );
        ensure!(stat.st_nlink == 1, "state lock is hard-linked");

        let file = File::from(lock_fd);
        match mode {
            LockMode::Blocking => {
                flock(&file, FlockOperation::LockExclusive)
                    .with_context(|| format!("locking state directory {}", root.display()))?;
            }
            LockMode::NonBlocking => {
                flock(&file, FlockOperation::NonBlockingLockExclusive)
                    .with_context(|| format!("locking state directory {}", root.display()))?;
            }
            LockMode::Timeout(timeout) => {
                let deadline = Instant::now()
                    .checked_add(timeout)
                    .context("state lock deadline overflow")?;
                loop {
                    match flock(&file, FlockOperation::NonBlockingLockExclusive) {
                        Ok(()) => break,
                        Err(Errno::WOULDBLOCK) if Instant::now() < deadline => {
                            thread::sleep(LOCK_RETRY_INTERVAL);
                        }
                        Err(error) => {
                            return Err(error).with_context(|| {
                                format!("locking state directory {}", root.display())
                            });
                        }
                    }
                }
            }
        }

        Ok(Self { _file: file })
    }
}

/// Traverses `root` component-by-component with `O_NOFOLLOW | O_DIRECTORY`,
/// creating missing components and enforcing `0o700` on the leaf directory.
fn ensure_private_state_dir(root: &Path) -> Result<OwnedFd> {
    ensure!(root.is_absolute(), "state root must be an absolute path");
    let mut components = root.components();
    ensure!(
        matches!(components.next(), Some(Component::RootDir)),
        "state root must start at /"
    );

    let mut current = openat(
        rustix::fs::CWD,
        "/",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .context("opening filesystem root")?;

    let mut has_component = false;
    for component in components {
        let Component::Normal(segment) = component else {
            anyhow::bail!("state root path is not normalized: {}", root.display());
        };
        has_component = true;
        current = open_or_create_dir_nofollow(&current, segment)
            .with_context(|| format!("opening state root component {:?}", segment))?;
    }
    ensure!(has_component, "state root cannot be /");

    fchmod(&current, Mode::from_raw_mode(0o700))
        .with_context(|| format!("setting 0700 permissions on {}", root.display()))?;
    Ok(current)
}

fn open_or_create_dir_nofollow(parent: &OwnedFd, segment: &std::ffi::OsStr) -> Result<OwnedFd> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match openat(parent, segment, flags, Mode::empty()) {
        Ok(fd) => Ok(fd),
        Err(Errno::NOENT) => {
            match mkdirat(parent, segment, Mode::from_raw_mode(0o700)) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(error) => return Err(error.into()),
            }
            openat(parent, segment, flags, Mode::empty()).map_err(Into::into)
        }
        Err(error) => Err(error.into()),
    }
}

fn validate_lock_name(name: &str) -> Result<()> {
    let mut components = Path::new(name).components();
    ensure!(
        matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none(),
        "lock filename must be a single path component"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn creates_private_directory_and_enforces_exclusive_lock() {
        let root = tempdir().unwrap();
        let state = root.path().join("nested/state");

        let guard = StateDirLock::acquire_exclusive(&state).unwrap();
        let mode = fs::symlink_metadata(&state).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        assert!(StateDirLock::try_acquire_exclusive(&state).is_err());

        drop(guard);
        assert!(StateDirLock::try_acquire_exclusive(&state).is_ok());
    }

    #[test]
    fn rejects_symlinked_directory_component_and_symlinked_lock_file() {
        let root = tempdir().unwrap();
        let real = root.path().join("real");
        fs::create_dir(&real).unwrap();

        let linked_dir = root.path().join("alias");
        symlink(&real, &linked_dir).unwrap();
        assert!(StateDirLock::acquire_exclusive(&linked_dir.join("child")).is_err());

        let state = root.path().join("state");
        fs::create_dir(&state).unwrap();
        let decoy = root.path().join("decoy");
        fs::write(&decoy, b"").unwrap();
        symlink(&decoy, state.join(".lock")).unwrap();
        assert!(StateDirLock::acquire_exclusive(&state).is_err());
    }
}
