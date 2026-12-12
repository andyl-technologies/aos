//! Anchored filesystem operations, namespace validation, and atomic file helpers.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::owned_advisory_lock::OwnedAdvisoryLock;
use crate::{AttemptExecutionKey, MAX_PREPARED_SEMANTIC_RESULT_BYTES};

use super::{
    JOURNAL_RESULT_FILE, JOURNAL_STATE_FILE, MAX_JOURNAL_STATE_BYTES, PreparedResultJournalError,
};

const JOURNAL_LOCK_PREFIX: &str = ".lock-";
const JOURNAL_OWNER_LOCK: &str = ".lock-runtime-owner";
const JOURNAL_STAGED_PREFIX: &str = ".staged-";
const MAX_ORPHAN_DIRECTORY_ENTRIES: usize = 4;
const MAX_RUNTIME_JOURNAL_ENTRIES: usize = 1_000_000;

static JOURNAL_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Descriptor-bound process authority for one prepared-result namespace.
///
/// Construction acquires the namespace's single-owner lease and validates its
/// complete current-format inventory before any worker can use it.
#[derive(Clone, Debug)]
pub struct PreparedResultJournalNamespace {
    runtime: Arc<PreparedResultJournalRuntime>,
}

#[derive(Debug)]
struct PreparedResultJournalRuntime {
    directory: crate::anchored_fs::AnchoredDirectory,
    owner_lock: OwnedAdvisoryLock,
}

impl PreparedResultJournalNamespace {
    /// Opens and validates one exact v2/v6 runtime namespace.
    ///
    /// # Errors
    ///
    /// Returns [`PreparedResultJournalError`] if the directory or owner lock is
    /// replaced, another process owns it, or any entry is malformed, unsupported,
    /// unbounded, or outside the current journal layout.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, PreparedResultJournalError> {
        let path = path.as_ref();
        validate_namespace(path)?;
        let canonical = fs::canonicalize(path)
            .map_err(|source| io_error("canonicalize-journal-namespace", path, source))?;
        let directory = crate::anchored_fs::AnchoredDirectory::open(canonical)
            .map_err(|source| anchored_journal_error(source, "open-journal-namespace"))?;
        let lock_path = directory.path().join(JOURNAL_OWNER_LOCK);
        let lock = directory
            .open_or_create_regular(&lock_path, "open-journal-owner-lock")
            .map_err(|source| anchored_journal_error(source, "open-journal-owner-lock"))?;
        let owner_lock = OwnedAdvisoryLock::try_exclusive_bound(lock)
            .map_err(|source| anchored_journal_error(source, "lock-journal-namespace"))?;
        validate_runtime_namespace(&directory)?;
        directory
            .verify_path_binding()
            .map_err(|source| anchored_journal_error(source, "verify-journal-namespace"))?;

        Ok(Self {
            runtime: Arc::new(PreparedResultJournalRuntime {
                directory,
                owner_lock,
            }),
        })
    }

    pub(super) fn root(&self) -> PathBuf {
        self.runtime.directory.path().to_owned()
    }

    pub(super) fn directory(&self) -> &crate::anchored_fs::AnchoredDirectory {
        &self.runtime.directory
    }

    pub(super) fn verify(&self) -> Result<(), PreparedResultJournalError> {
        self.runtime
            .owner_lock
            .verify_path_binding()
            .map_err(|source| anchored_journal_error(source, "verify-journal-owner-lock"))?;
        self.runtime
            .directory
            .verify_path_binding()
            .map_err(|source| anchored_journal_error(source, "verify-journal-namespace"))
    }
}

pub(super) fn journal_path(namespace: &Path, key: AttemptExecutionKey) -> PathBuf {
    namespace.join(hex(key.storage_digest().as_bytes()))
}

pub(super) fn namespace_lock_path(namespace: &Path, key: AttemptExecutionKey) -> PathBuf {
    namespace.join(format!(
        "{JOURNAL_LOCK_PREFIX}{}",
        hex(key.storage_digest().as_bytes())
    ))
}

pub(super) fn staged_path(namespace: &Path, key: AttemptExecutionKey) -> PathBuf {
    namespace.join(format!(
        "{JOURNAL_STAGED_PREFIX}{}",
        hex(key.storage_digest().as_bytes())
    ))
}

pub(super) fn create_staging_directory(
    namespace: &PreparedResultJournalNamespace,
    key: AttemptExecutionKey,
) -> Result<crate::anchored_fs::AnchoredDirectory, PreparedResultJournalError> {
    let staging = staged_path(&namespace.root(), key);
    namespace
        .directory()
        .create_new_directory(&staging, "create-journal-staging-directory")
        .map_err(|source| match source {
            crate::anchored_fs::AnchoredFsError::Io { ref source, .. }
                if source.kind() == io::ErrorKind::AlreadyExists =>
            {
                PreparedResultJournalError::RecoveryRequired
            }
            source => anchored_journal_error(source, "create-journal-staging-directory"),
        })
}

pub(super) fn initialize_new(
    root: &crate::anchored_fs::AnchoredDirectory,
    payload: &[u8],
    state: &[u8],
) -> Result<(), PreparedResultJournalError> {
    write_atomic(root, JOURNAL_RESULT_FILE, payload)?;
    write_atomic(root, JOURNAL_STATE_FILE, state)?;
    root.sync()
        .map_err(|source| anchored_journal_error(source, "sync-journal-directory-after-initialize"))
}

pub(super) fn directory_presence(
    namespace: &crate::anchored_fs::AnchoredDirectory,
    path: &Path,
    operation: &'static str,
) -> Result<bool, PreparedResultJournalError> {
    namespace
        .open_directory_optional(path, operation)
        .map(|directory| directory.is_some())
        .map_err(|source| anchored_journal_error(source, operation))
}

pub(super) fn remove_orphan_directory(
    namespace: &PreparedResultJournalNamespace,
    root: &Path,
    expected_identity: Option<(u64, u64)>,
) -> Result<bool, PreparedResultJournalError> {
    namespace.verify()?;
    let Some(root_authority) = namespace
        .directory()
        .open_directory_optional(root, "open-journal-orphan")
        .map_err(|source| anchored_journal_error(source, "open-journal-orphan"))?
    else {
        return Ok(false);
    };
    if expected_identity.is_some_and(|expected| expected != root_authority.identity()) {
        return Err(PreparedResultJournalError::RecoveryRequired);
    }
    let mut entries = Vec::new();
    for name in root_authority
        .entry_names(MAX_ORPHAN_DIRECTORY_ENTRIES + 1, "read-journal-orphan")
        .map_err(|source| anchored_journal_error(source, "read-journal-orphan"))?
    {
        let name = name
            .to_str()
            .ok_or(PreparedResultJournalError::InvalidDirectory)?;
        if entries.len() == MAX_ORPHAN_DIRECTORY_ENTRIES || !is_owned_orphan_file(name) {
            return Err(PreparedResultJournalError::InvalidDirectory);
        }
        let file = root_authority
            .open_regular_optional(&root.join(name), "open-journal-orphan-file")
            .map_err(|source| anchored_journal_error(source, "open-journal-orphan-file"))?
            .ok_or(PreparedResultJournalError::InvalidDirectory)?;
        entries.push(file);
    }
    for entry in entries {
        root_authority
            .remove_file(&entry, "remove-journal-orphan-file")
            .map_err(|source| anchored_journal_error(source, "remove-journal-orphan-file"))?;
    }
    namespace
        .directory()
        .remove_directory(&root_authority, "remove-journal-directory")
        .map_err(|source| anchored_journal_error(source, "remove-journal-directory"))?;
    namespace.verify()?;
    Ok(true)
}

fn is_owned_orphan_file(name: &str) -> bool {
    name == JOURNAL_STATE_FILE
        || name == JOURNAL_RESULT_FILE
        || is_current_temporary_name(name, JOURNAL_STATE_FILE)
        || is_current_temporary_name(name, JOURNAL_RESULT_FILE)
}

fn write_atomic(
    root: &crate::anchored_fs::AnchoredDirectory,
    name: &str,
    bytes: &[u8],
) -> Result<(), PreparedResultJournalError> {
    let temporary = loop {
        let suffix = JOURNAL_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = root
            .path()
            .join(format!(".{name}.{}.{}", std::process::id(), suffix));
        match root.create_new_regular(&path, "create-journal-temporary") {
            Ok(file) => break file,
            Err(crate::anchored_fs::AnchoredFsError::Io { ref source, .. })
                if source.kind() == io::ErrorKind::AlreadyExists =>
            {
                continue;
            }
            Err(source) => {
                return Err(anchored_journal_error(source, "create-journal-temporary"));
            }
        }
    };
    temporary
        .write_all_sync(bytes)
        .map_err(|source| anchored_journal_error(source, "write-journal-temporary"))?;
    let destination = root.path().join(name);
    root.rename_file(&temporary, &destination, true, "publish-journal-file")
        .map_err(|source| anchored_journal_error(source, "publish-journal-file"))?;
    root.sync()
        .map_err(|source| anchored_journal_error(source, "sync-journal-directory-after-file"))
}

pub(super) fn read_bounded_file(
    root: &crate::anchored_fs::AnchoredDirectory,
    path: &Path,
    maximum: usize,
    operation: &'static str,
) -> Result<Vec<u8>, PreparedResultJournalError> {
    let file = root
        .open_regular_optional(path, operation)
        .map_err(|source| anchored_journal_error(source, operation))?
        .ok_or(PreparedResultJournalError::Incomplete)?;
    let length = file
        .length()
        .map_err(|source| anchored_journal_error(source, operation))?;
    if length > maximum as u64 {
        return Err(PreparedResultJournalError::InvalidState);
    }
    let bytes = file
        .read_bounded(maximum as u64)
        .map_err(|source| anchored_journal_error(source, operation))?;
    if bytes.len() > maximum {
        return Err(PreparedResultJournalError::InvalidState);
    }
    file.verify_path_binding()
        .map_err(|source| anchored_journal_error(source, operation))?;
    root.verify_path_binding()
        .map_err(|source| anchored_journal_error(source, operation))?;
    Ok(bytes)
}

pub(super) fn acquire_namespace_lock(
    namespace: &PreparedResultJournalNamespace,
    key: AttemptExecutionKey,
) -> Result<OwnedAdvisoryLock, PreparedResultJournalError> {
    namespace.verify()?;
    let path = namespace_lock_path(namespace.directory().path(), key);
    let lock = namespace
        .directory()
        .open_or_create_regular(&path, "open-journal-key-lock")
        .map_err(|source| anchored_journal_error(source, "open-journal-key-lock"))?;
    OwnedAdvisoryLock::try_exclusive_bound(lock)
        .map_err(|source| anchored_journal_error(source, "lock-journal-key"))
}

pub(super) fn anchored_journal_error(
    source: crate::anchored_fs::AnchoredFsError,
    operation: &'static str,
) -> PreparedResultJournalError {
    let (operation, path, source) = source.into_io_parts(operation);
    io_error(operation, &path, source)
}

fn validate_namespace(path: &Path) -> Result<(), PreparedResultJournalError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_dir() => Ok(()),
        Ok(_) => Err(PreparedResultJournalError::InvalidNamespace),
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            Err(PreparedResultJournalError::InvalidNamespace)
        }
        Err(source) => Err(io_error("inspect-journal-namespace", path, source)),
    }
}

fn validate_runtime_namespace(
    namespace: &crate::anchored_fs::AnchoredDirectory,
) -> Result<(), PreparedResultJournalError> {
    let root = namespace.path().to_owned();
    let mut entry_count = 0usize;
    let mut journal_keys = std::collections::BTreeSet::new();
    for entry_name in namespace
        .entry_names(
            MAX_RUNTIME_JOURNAL_ENTRIES,
            "read-runtime-journal-namespace",
        )
        .map_err(|source| anchored_journal_error(source, "read-runtime-journal-namespace"))?
    {
        entry_count = entry_count
            .checked_add(1)
            .ok_or(PreparedResultJournalError::RecoveryRequired)?;
        if entry_count > MAX_RUNTIME_JOURNAL_ENTRIES {
            return Err(PreparedResultJournalError::RecoveryRequired);
        }
        let name = entry_name
            .into_string()
            .map_err(|_| PreparedResultJournalError::InvalidDirectory)?;
        let path = root.join(&name);

        if name == JOURNAL_OWNER_LOCK {
            validate_runtime_lock(namespace, &path)?;
            continue;
        }
        if let Some(digest) = name.strip_prefix(JOURNAL_LOCK_PREFIX) {
            if !is_lower_hex(digest, 64) {
                return Err(PreparedResultJournalError::InvalidDirectory);
            }
            validate_runtime_lock(namespace, &path)?;
            continue;
        }

        let (digest, incomplete) = if is_lower_hex(&name, 64) {
            (name.as_str(), false)
        } else if let Some(digest) = name.strip_prefix(JOURNAL_STAGED_PREFIX) {
            (digest, true)
        } else {
            return Err(PreparedResultJournalError::InvalidDirectory);
        };
        if !is_lower_hex(digest, 64) || !journal_keys.insert(digest.to_owned()) {
            return Err(PreparedResultJournalError::RecoveryRequired);
        }
        let journal = namespace
            .open_directory(&path, "open-runtime-journal-entry")
            .map_err(|source| anchored_journal_error(source, "open-runtime-journal-entry"))?;
        validate_runtime_journal_directory(&journal, incomplete, &mut entry_count)?;
    }
    Ok(())
}

fn validate_runtime_lock(
    namespace: &crate::anchored_fs::AnchoredDirectory,
    path: &Path,
) -> Result<(), PreparedResultJournalError> {
    let lock = namespace
        .open_regular_optional(path, "open-runtime-journal-lock")
        .map_err(|source| anchored_journal_error(source, "open-runtime-journal-lock"))?
        .ok_or(PreparedResultJournalError::InvalidDirectory)?;
    let length = lock
        .length()
        .map_err(|source| anchored_journal_error(source, "inspect-runtime-journal-lock"))?;
    if length == 0 {
        Ok(())
    } else {
        Err(PreparedResultJournalError::InvalidDirectory)
    }
}

pub(super) fn validate_runtime_journal_directory(
    journal: &crate::anchored_fs::AnchoredDirectory,
    incomplete: bool,
    total_entries: &mut usize,
) -> Result<(), PreparedResultJournalError> {
    let root = journal.path().to_owned();
    let mut result_present = false;
    let mut state_present = false;
    let mut local_entries = 0usize;
    for entry_name in journal
        .entry_names(
            MAX_ORPHAN_DIRECTORY_ENTRIES + 1,
            "read-runtime-journal-directory",
        )
        .map_err(|source| anchored_journal_error(source, "read-runtime-journal-directory"))?
    {
        local_entries += 1;
        *total_entries = total_entries
            .checked_add(1)
            .ok_or(PreparedResultJournalError::RecoveryRequired)?;
        if local_entries > MAX_ORPHAN_DIRECTORY_ENTRIES
            || *total_entries > MAX_RUNTIME_JOURNAL_ENTRIES
        {
            return Err(PreparedResultJournalError::RecoveryRequired);
        }
        let name = entry_name
            .into_string()
            .map_err(|_| PreparedResultJournalError::InvalidDirectory)?;
        let maximum = if name == JOURNAL_RESULT_FILE {
            result_present = true;
            MAX_PREPARED_SEMANTIC_RESULT_BYTES
        } else if name == JOURNAL_STATE_FILE {
            state_present = true;
            MAX_JOURNAL_STATE_BYTES
        } else if incomplete && is_current_temporary_name(&name, JOURNAL_RESULT_FILE) {
            MAX_PREPARED_SEMANTIC_RESULT_BYTES
        } else if incomplete && is_current_temporary_name(&name, JOURNAL_STATE_FILE) {
            MAX_JOURNAL_STATE_BYTES
        } else {
            return Err(PreparedResultJournalError::InvalidDirectory);
        };
        let file = journal
            .open_regular_optional(&root.join(&name), "open-runtime-journal-file")
            .map_err(|source| anchored_journal_error(source, "open-runtime-journal-file"))?
            .ok_or(PreparedResultJournalError::InvalidDirectory)?;
        if file
            .length()
            .map_err(|source| anchored_journal_error(source, "inspect-runtime-journal-file"))?
            > maximum as u64
        {
            return Err(PreparedResultJournalError::InvalidState);
        }
    }
    if !incomplete && (!result_present || !state_present || local_entries != 2) {
        return Err(PreparedResultJournalError::Incomplete);
    }
    Ok(())
}

fn is_current_temporary_name(name: &str, stable: &str) -> bool {
    let Some(suffix) = name.strip_prefix(&format!(".{stable}.")) else {
        return false;
    };
    let Some((process, ordinal)) = suffix.split_once('.') else {
        return false;
    };
    !process.is_empty()
        && process.bytes().all(|byte| byte.is_ascii_digit())
        && !ordinal.is_empty()
        && ordinal.bytes().all(|byte| byte.is_ascii_digit())
}

fn is_lower_hex(value: &str, length: usize) -> bool {
    aos_core::digest::is_lower_hex_len(value, length)
}

fn io_error(operation: &'static str, path: &Path, source: io::Error) -> PreparedResultJournalError {
    PreparedResultJournalError::Io {
        operation,
        path: path.to_path_buf(),
        source,
    }
}

fn hex(bytes: [u8; 32]) -> String {
    aos_core::digest::encode_hex(&bytes)
}
