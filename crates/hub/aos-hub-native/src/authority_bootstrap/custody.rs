//! Bounded private canonical documents, published without following or replacing links.

use std::fs::File;
use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::path::Path;

use anyhow::{ensure, Context, Result};
use rustix::fs::{FileType, Mode, OFlags, RenameFlags};

use super::MAX_DOCUMENT_BYTES;

fn inspect_private_directory(fd: &OwnedFd) -> Result<()> {
    let stat = rustix::fs::fstat(fd)?;
    let mode = stat.st_mode;
    let owner = stat.st_uid == 0 || stat.st_uid == rustix::process::geteuid().as_raw();
    ensure!(
        FileType::from_raw_mode(mode) == FileType::Directory && owner && mode & 0o077 == 0,
        "operator directory custody is invalid (owner {}, mode {:o})",
        stat.st_uid,
        mode & 0o7777,
    );
    Ok(())
}

fn parent(path: &Path) -> Result<(OwnedFd, &std::ffi::OsStr)> {
    aos_fs::open_private_parent(path, aos_fs::CustodyPolicy::system_or_user_private())
        .context("validating operator private parent directory")
}

fn write_file(directory: &OwnedFd, name: &str, bytes: &[u8]) -> Result<()> {
    ensure!(
        bytes.len() <= MAX_DOCUMENT_BYTES,
        "operator document exceeds bound"
    );
    let fd = rustix::fs::openat(
        directory,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?;
    let mut file = File::from(fd);
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

pub(super) fn publish_directory(path: &Path, documents: &[(&str, Vec<u8>)]) -> Result<()> {
    ensure!(
        !documents.is_empty() && documents.len() <= 2,
        "operator document set invalid"
    );
    for (name, bytes) in documents {
        ensure!(
            !name.contains('/') && bytes.len() <= MAX_DOCUMENT_BYTES,
            "operator document exceeds bound"
        );
    }
    let (parent, name) = parent(path)?;
    let temporary = format!(".operator-bootstrap-{}.partial", uuid::Uuid::new_v4());
    rustix::fs::mkdirat(&parent, &temporary, Mode::RUSR | Mode::WUSR | Mode::XUSR)?;
    let directory = rustix::fs::openat(
        &parent,
        &temporary,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    inspect_private_directory(&directory)?;
    for (filename, bytes) in documents {
        write_file(&directory, filename, bytes)?;
    }
    rustix::fs::fsync(&directory)?;
    // A failed attempt retains its private partial directory for inspection.
    // The final name is published only after every bounded document is durable.
    rustix::fs::renameat_with(&parent, &temporary, &parent, name, RenameFlags::NOREPLACE)?;
    rustix::fs::fsync(&parent)?;
    Ok(())
}

pub(super) fn read_file(path: &Path) -> Result<Vec<u8>> {
    let (parent, name) = parent(path)?;
    aos_fs::read_regular_at(
        &parent,
        name,
        aos_fs::RegularReadOptions::nofollow(MAX_DOCUMENT_BYTES)
            .require_private()
            .require_single_link()
            .require_unchanged(),
    )
    .map_err(|error| match error {
        aos_fs::FsError::ChangedDuringRead { .. } => {
            anyhow::anyhow!("operator input changed during bounded read")
        }
        aos_fs::FsError::NotRegularFile
        | aos_fs::FsError::MultipleHardLinks { .. }
        | aos_fs::FsError::UnsafeCustody { .. }
        | aos_fs::FsError::ExceedsLimit { .. } => {
            anyhow::anyhow!("operator input custody or size is invalid")
        }
        other => anyhow::Error::new(other),
    })
}
