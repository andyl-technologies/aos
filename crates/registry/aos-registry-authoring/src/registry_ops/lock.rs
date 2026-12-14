//! Advisory repository locks (`.git/apr-*.lock`) for registry authoring operations.
//!
//! Each lock uses an OS-enforced `flock(2)` via [`aos_fs::FileLock::try_lock_exclusive`]
//! on a persistent diagnostic lock file under the repository's Git directory.
//! Because the kernel automatically releases `flock(2)` locks when a process
//! exits or is killed (`SIGKILL`), crashed publishers cannot permanently wedge
//! a registry clone.
//!
//! Nested operations within the same process (for example, `publish` calling
//! `commit_registry_paths` and `refresh_registry_object_store`) use
//! [`RegistryPublishLock::acquire_or_join_current_process`], backed by a
//! process-local canonical-path registry rather than PID text comparison so
//! PID reuse across processes can never falsely join a foreign lock.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, PoisonError};

use anyhow::{Context as _, Result, bail};

use crate::registry::objectstore;

const PUBLISH_LOCK_FILE: &str = "apr-publish.lock";
const RELEASE_LOCK_FILE: &str = "apr-release.lock";

/// Canonical lock-file paths currently owned by this process.
///
/// Guarded by a process-wide mutex for the duration of non-blocking lock
/// acquisition and release so same-process callers observe atomic ownership
/// transitions without relying on lock-file PID contents.
static HELD_LOCKS: LazyLock<Mutex<HashSet<PathBuf>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

/// Shared RAII repository lock backed by kernel `flock(2)` and process-local
/// reentrancy tracking.
pub(in crate::registry_ops) struct RepoLock {
    lock: Option<aos_fs::FileLock>,
    canonical_path: Option<PathBuf>,
}

impl RepoLock {
    /// Acquires an exclusive advisory lock at `<git-dir>/<lock_name>`.
    ///
    /// Fails immediately if this process or another process already holds the
    /// lock.
    pub(in crate::registry_ops) fn acquire(
        dir: &Path,
        lock_name: &str,
        kind: &str,
    ) -> Result<Self> {
        Self::acquire_inner(dir, lock_name, kind, false)
    }

    /// Acquires an exclusive advisory lock at `<git-dir>/<lock_name>`, or
    /// joins an outer lock already owned by the current process.
    ///
    /// A joined guard holds no OS lock of its own and leaves the outer owner's
    /// lock active when dropped.
    pub(in crate::registry_ops) fn acquire_or_join_current_process(
        dir: &Path,
        lock_name: &str,
        kind: &str,
    ) -> Result<Self> {
        Self::acquire_inner(dir, lock_name, kind, true)
    }

    fn acquire_inner(
        dir: &Path,
        lock_name: &str,
        kind: &str,
        join_current_process: bool,
    ) -> Result<Self> {
        let git_dir = objectstore::repo_git_dir(dir)?;
        let path = git_dir.join(lock_name);
        let canonical_path = fs::canonicalize(&git_dir)
            .unwrap_or_else(|_| git_dir.clone())
            .join(lock_name);

        let mut held = HELD_LOCKS.lock().unwrap_or_else(PoisonError::into_inner);
        if held.contains(&canonical_path) {
            if join_current_process {
                return Ok(Self {
                    lock: None,
                    canonical_path: None,
                });
            }
            bail!(
                "acquiring {kind} lock {}; another publisher may be running",
                path.display()
            );
        }

        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .with_context(|| {
                format!(
                    "acquiring {kind} lock {}; another publisher may be running",
                    path.display()
                )
            })?;
        let mut lock = aos_fs::FileLock::try_lock_exclusive(file).with_context(|| {
            format!(
                "acquiring {kind} lock {}; another publisher may be running",
                path.display()
            )
        })?;
        lock.file_mut()
            .set_len(0)
            .with_context(|| format!("truncating {}", path.display()))?;
        writeln!(lock.file_mut(), "pid={}", std::process::id())
            .with_context(|| format!("writing {}", path.display()))?;

        held.insert(canonical_path.clone());
        Ok(Self {
            lock: Some(lock),
            canonical_path: Some(canonical_path),
        })
    }
}

impl Drop for RepoLock {
    fn drop(&mut self) {
        if let Some(canonical_path) = self.canonical_path.take() {
            let mut held = HELD_LOCKS.lock().unwrap_or_else(PoisonError::into_inner);
            // Unlock the OS flock while still holding HELD_LOCKS so concurrent
            // callers in this process cannot observe a half-released state.
            drop(self.lock.take());
            held.remove(&canonical_path);
        } else {
            drop(self.lock.take());
        }
    }
}

/// Exclusive advisory lock (`.git/apr-publish.lock`) serializing publication
/// critical sections that update append-only registry state.
pub(in crate::registry_ops) struct RegistryPublishLock {
    _lock: RepoLock,
}

impl RegistryPublishLock {
    /// Acquires an exclusive publish lock, failing if already held.
    pub(in crate::registry_ops) fn acquire(dir: &Path) -> Result<Self> {
        Ok(Self {
            _lock: RepoLock::acquire(dir, PUBLISH_LOCK_FILE, "publish")?,
        })
    }

    /// Acquires the publish lock or joins an outer publish lock already held
    /// by this process.
    pub(in crate::registry_ops) fn acquire_or_join_current_process(dir: &Path) -> Result<Self> {
        Ok(Self {
            _lock: RepoLock::acquire_or_join_current_process(dir, PUBLISH_LOCK_FILE, "publish")?,
        })
    }
}

/// Exclusive advisory lock (`.git/apr-release.lock`) serializing release
/// publishers against one registry clone.
pub(in crate::registry_ops) struct ReleaseLock {
    _lock: RepoLock,
}

impl ReleaseLock {
    /// Acquires an exclusive release lock, failing if already held.
    pub(in crate::registry_ops) fn acquire(dir: &Path) -> Result<Self> {
        Ok(Self {
            _lock: RepoLock::acquire(dir, RELEASE_LOCK_FILE, "release")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    fn init_repo() -> (TempDir, PathBuf) {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir(&repo).unwrap();
        git2::Repository::init(&repo).unwrap();
        (tmp, repo)
    }

    #[test]
    fn exclusive_publish_and_release_locks_reject_contention_until_dropped() {
        let (_tmp, repo) = init_repo();

        let publish_guard = RegistryPublishLock::acquire(&repo).unwrap();
        let err = RegistryPublishLock::acquire(&repo).err().unwrap();
        assert!(format!("{err:#}").contains("another publisher may be running"));

        // Release lock uses a distinct lock file and remains independent.
        let release_guard = ReleaseLock::acquire(&repo).unwrap();
        let release_err = ReleaseLock::acquire(&repo).err().unwrap();
        assert!(format!("{release_err:#}").contains("another publisher may be running"));

        drop(publish_guard);
        let reacquired_publish = RegistryPublishLock::acquire(&repo).unwrap();
        drop(reacquired_publish);

        drop(release_guard);
        let reacquired_release = ReleaseLock::acquire(&repo).unwrap();
        drop(reacquired_release);
    }

    #[test]
    fn publish_lock_supports_same_process_reentrancy_and_retains_lock_until_outer_drops() {
        let (_tmp, repo) = init_repo();

        let outer = RegistryPublishLock::acquire(&repo).unwrap();
        let inner = RegistryPublishLock::acquire_or_join_current_process(&repo).unwrap();
        drop(inner);

        // Dropping the joined guard must not release the outer owner's lock.
        let err = RegistryPublishLock::acquire(&repo).err().unwrap();
        assert!(format!("{err:#}").contains("another publisher may be running"));

        drop(outer);

        // Once the outer guard drops, the lock is free again.
        let fresh = RegistryPublishLock::acquire(&repo).unwrap();
        drop(fresh);
    }

    #[test]
    fn acquire_or_join_current_process_acquires_when_unheld_and_releases_on_drop() {
        let (_tmp, repo) = init_repo();

        let guard = RegistryPublishLock::acquire_or_join_current_process(&repo).unwrap();
        assert!(RegistryPublishLock::acquire(&repo).is_err());

        let nested = RegistryPublishLock::acquire_or_join_current_process(&repo).unwrap();
        drop(nested);
        assert!(RegistryPublishLock::acquire(&repo).is_err());

        drop(guard);
        let reacquired = RegistryPublishLock::acquire(&repo).unwrap();
        drop(reacquired);
    }

    #[test]
    fn stale_lockfiles_without_os_flock_do_not_wedge_publish_or_release() {
        let (_tmp, repo) = init_repo();
        fs::write(repo.join(".git").join(PUBLISH_LOCK_FILE), "pid=999999\n").unwrap();
        fs::write(repo.join(".git").join(RELEASE_LOCK_FILE), "pid=999999\n").unwrap();

        let publish_guard = RegistryPublishLock::acquire(&repo).unwrap();
        let release_guard = ReleaseLock::acquire(&repo).unwrap();
        drop(publish_guard);
        drop(release_guard);
    }

    #[test]
    fn foreign_os_flock_blocks_acquire_and_join_even_when_pid_matches_current_process() {
        let (_tmp, repo) = init_repo();
        let lock_path = repo.join(".git").join(PUBLISH_LOCK_FILE);
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .unwrap();
        let mut foreign_lock = aos_fs::FileLock::try_lock_exclusive(file).unwrap();
        // Simulate PID reuse: a foreign process wrote our current PID before
        // we started, but our process-local registry does not own the lock.
        foreign_lock.file_mut().set_len(0).unwrap();
        writeln!(foreign_lock.file_mut(), "pid={}", std::process::id()).unwrap();

        let acquire_err = RegistryPublishLock::acquire(&repo).err().unwrap();
        assert!(format!("{acquire_err:#}").contains("another publisher may be running"));

        let join_err = RegistryPublishLock::acquire_or_join_current_process(&repo)
            .err()
            .unwrap();
        assert!(format!("{join_err:#}").contains("another publisher may be running"));

        drop(foreign_lock);
        let acquired = RegistryPublishLock::acquire_or_join_current_process(&repo).unwrap();
        drop(acquired);
    }

    #[test]
    fn symlinked_repo_path_joins_same_process_publish_lock() {
        let (tmp, repo) = init_repo();
        let alias = tmp.path().join("repo-alias");
        symlink(&repo, &alias).unwrap();

        let outer = RegistryPublishLock::acquire(&repo).unwrap();
        let joined = RegistryPublishLock::acquire_or_join_current_process(&alias).unwrap();
        assert!(RegistryPublishLock::acquire(&alias).is_err());

        drop(joined);
        drop(outer);
        let reacquired = RegistryPublishLock::acquire(&alias).unwrap();
        drop(reacquired);
    }
}
