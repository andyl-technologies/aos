//! Durable transfer-journal filesystem operations.

use std::fs;
use std::io;
use std::path::Path;

use aos_fs::{AtomicWriteOptions, Durability, FsError, OverwritePolicy, StagedFile};
use crucible_store::content_store::ContentId;

use crate::anchored_fs::{self, BoundedReadFileError, BoundedReadStage};

use super::{
    CampaignTransferJournalError, MAX_TRANSFER_RECORD_BYTES, MAX_TRANSFER_RECORDS,
    STAGING_DIRECTORY,
};

pub(super) fn encode_content_id(
    id: ContentId,
    bytes: &mut Vec<u8>,
) -> Result<(), CampaignTransferJournalError> {
    let encoded = id.encode();
    let length = u32::try_from(encoded.len()).map_err(|_| CampaignTransferJournalError::Corrupt)?;
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(encoded.as_bytes());
    Ok(())
}

pub(super) fn read_bounded_file(path: &Path) -> Result<Vec<u8>, CampaignTransferJournalError> {
    anchored_fs::read_bounded_file(path, MAX_TRANSFER_RECORD_BYTES).map_err(|error| match error {
        BoundedReadFileError::TooLarge => CampaignTransferJournalError::ObjectLimit,
        BoundedReadFileError::Io { stage, source } => {
            let operation = match stage {
                BoundedReadStage::Open => "open-transfer-record",
                BoundedReadStage::Stat => "stat-transfer-record",
                BoundedReadStage::Read => "read-transfer-record",
            };
            io_error(operation, path, source)
        }
    })
}

pub(super) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), CampaignTransferJournalError> {
    let root = path
        .parent()
        .and_then(Path::parent)
        .ok_or(CampaignTransferJournalError::Corrupt)?;
    let staging_dir = root.join(STAGING_DIRECTORY);
    let mut staged = StagedFile::new_in(&staging_dir, path, AtomicWriteOptions::new().mode(0o644))
        .map_err(|error| io_error("create-transfer-staging", path, fs_error_to_io(error)))?;
    staged
        .write_all(bytes)
        .map_err(|error| io_error("write-transfer-staging", path, fs_error_to_io(error)))?;
    staged
        .persist(OverwritePolicy::Replace, Durability::Full)
        .map_err(|error| io_error("rename-transfer-record", path, fs_error_to_io(error)))?;
    sync_directory(path.parent().ok_or(CampaignTransferJournalError::Corrupt)?)?;
    sync_directory(&staging_dir)
}

fn fs_error_to_io(error: FsError) -> io::Error {
    match error {
        FsError::Io { source, .. } => source,
        other => io::Error::other(other),
    }
}

pub(super) fn create_journal_directory(path: &Path) -> Result<(), CampaignTransferJournalError> {
    match fs::create_dir(path) {
        Ok(()) => {}
        Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {
            if !fs::metadata(path)
                .map_err(|source| io_error("stat-transfer-journal", path, source))?
                .is_dir()
            {
                return Err(CampaignTransferJournalError::UnexpectedEntry);
            }
        }
        Err(source) => return Err(io_error("create-transfer-journal", path, source)),
    }
    let parent = path.parent().ok_or(CampaignTransferJournalError::Corrupt)?;
    sync_directory(parent)
}

pub(super) fn create_child_directory(
    root: &Path,
    name: &str,
) -> Result<(), CampaignTransferJournalError> {
    let path = root.join(name);
    match fs::create_dir(&path) {
        Ok(()) => {}
        Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {
            if !fs::metadata(&path)
                .map_err(|source| io_error("stat-transfer-directory", &path, source))?
                .is_dir()
            {
                return Err(CampaignTransferJournalError::UnexpectedEntry);
            }
        }
        Err(source) => return Err(io_error("create-transfer-directory", &path, source)),
    }
    sync_directory(root)
}

pub(super) fn cleanup_staging(path: &Path) -> Result<(), CampaignTransferJournalError> {
    let mut entries = 0_usize;
    for entry in
        fs::read_dir(path).map_err(|source| io_error("read-transfer-staging", path, source))?
    {
        entries = entries
            .checked_add(1)
            .ok_or(CampaignTransferJournalError::RecordLimit)?;
        if entries > MAX_TRANSFER_RECORDS {
            return Err(CampaignTransferJournalError::RecordLimit);
        }
        let entry = entry.map_err(|source| io_error("read-transfer-staging", path, source))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| CampaignTransferJournalError::UnexpectedEntry)?;
        let valid_name = name.strip_suffix(".staging").is_some_and(|stem| {
            stem.len() == 64 && stem.bytes().all(|byte| byte.is_ascii_hexdigit())
        }) || (name.starts_with('.') && name.ends_with(".tmp"));
        if !valid_name
            || !entry
                .file_type()
                .map_err(|source| io_error("stat-transfer-staging", &entry.path(), source))?
                .is_file()
        {
            return Err(CampaignTransferJournalError::UnexpectedEntry);
        }
        fs::remove_file(entry.path())
            .map_err(|source| io_error("remove-transfer-staging", path, source))?;
    }
    if entries != 0 {
        sync_directory(path)?;
    }
    Ok(())
}

pub(super) fn hash_field(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

pub(super) fn sync_directory(path: &Path) -> Result<(), CampaignTransferJournalError> {
    #[cfg(test)]
    if super::FAIL_NEXT_DIRECTORY_SYNC.with(|fail| fail.replace(false)) {
        return Err(io_error(
            "sync-transfer-directory",
            path,
            io::Error::other("injected directory sync failure"),
        ));
    }
    aos_fs::sync_directory(path).map_err(|error| {
        io_error(
            "sync-transfer-directory",
            path,
            anchored_fs::fs_error_to_io(error),
        )
    })
}

#[cfg(test)]
pub(super) fn fail_next_directory_sync() {
    super::FAIL_NEXT_DIRECTORY_SYNC.with(|fail| fail.set(true));
}

pub(super) fn io_error(
    operation: &'static str,
    path: &Path,
    source: io::Error,
) -> CampaignTransferJournalError {
    CampaignTransferJournalError::Io {
        operation,
        path: path.to_path_buf(),
        source,
    }
}
