//! Advisory exclusive lock preventing concurrent canonical release preparation.

use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::Path;

use anyhow::{Context as _, Result};
use git2::Repository;

pub(super) struct AuthoringLock {
    _lock: aos_fs::FileLock,
}

impl AuthoringLock {
    pub(super) fn acquire(source_registry: &Path) -> Result<Self> {
        let repository = Repository::open(source_registry)?;
        let path = repository.path().join("aos-release-authoring.lock");
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .with_context(|| {
                format!(
                    "acquiring {}; another canonical release author may be active",
                    path.display()
                )
            })?;
        let mut lock = aos_fs::FileLock::try_lock_exclusive(file)
            .context("another registry author holds the advisory lock")?;
        lock.file_mut().set_len(0)?;
        writeln!(lock.file_mut(), "pid={}", std::process::id())?;
        Ok(Self { _lock: lock })
    }
}
