//! Crash-safe local ownership of one prepared semantic attempt result.
//!
//! Each execution key selects one directory in an operator-owned namespace:
//!
//! ```text
//! <namespace>/.lock-runtime-owner
//! <namespace>/.lock-<execution-key-digest>
//! <namespace>/<execution-key-digest>/result-v2
//! <namespace>/<execution-key-digest>/state-v2
//! <namespace>/.staged-<execution-key-digest>/...
//! ```
//!
//! The result contains the complete typed observation/finding closure. State
//! binds its hash and exact publication IDs to the lineage, attempt, and
//! versioned execution scope. The complete pair remains hidden until the
//! operational ledger grants `Publishing`, then one rename makes it visible.
//! A visible directory
//! without both authenticated files is incomplete and fails closed; recovery
//! must inspect the operational ledger before deciding whether such a pre-stage
//! orphan may be removed.
//!
//! ```text
//! state-v2 := magic, key-digest, lineage, attempt, scope, execution,
//!             payload-limit, observation, measurement-evidence-count,
//!             measurement-evidence-set-hash, finding-present, [finding],
//!             payload-length, payload-hash, state-checksum
//! result-v2 := prepared-semantic-attempt-result-v7
//! ```
//!
//! State is bounded at 16 KiB. The result has both the format ceiling and the
//! smaller operational ceiling authenticated in state. Noncurrent file pairs fail
//! closed at ordinary journal open.

use std::io;
use std::path::{Path, PathBuf};

use thiserror::Error;

use crucible_campaign::ExecutionId;

use crate::owned_advisory_lock::OwnedAdvisoryLock;
use crate::{AttemptExecutionKey, PreparedSemanticAttemptResult, PreparedSemanticResultCodecError};

mod codec;
mod fs_helpers;
#[cfg(test)]
mod tests;

pub use fs_helpers::PreparedResultJournalNamespace;

use codec::{
    decode_state, encode_state, validate_payload_limit, validate_result_key, validate_semantic_key,
};
#[cfg(test)]
use fs_helpers::namespace_lock_path;
use fs_helpers::{
    acquire_namespace_lock, anchored_journal_error, create_staging_directory, directory_presence,
    initialize_new, journal_path, read_bounded_file, remove_orphan_directory, staged_path,
    validate_runtime_journal_directory,
};

const JOURNAL_RESULT_FILE: &str = "result-v2";
const JOURNAL_STATE_FILE: &str = "state-v2";
const MAX_JOURNAL_STATE_BYTES: usize = 16 * 1024;

/// Outcome of idempotently creating one prepared-result journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreparedResultJournalCreateDisposition {
    /// This call durably created the exact journal.
    Created,
    /// The exact journal already existed and was reopened.
    Existing,
}

/// Bounded outcome of a ledger-authorized orphan cleanup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PreparedResultJournalCleanupDisposition {
    /// Whether an incomplete visible directory was removed.
    pub visible_removed: bool,
    /// Whether a pre-publication staging directory was removed.
    pub staged_removed: bool,
}

/// Exclusive authenticated owner of one prepared semantic result journal.
#[derive(Debug)]
pub struct DirectoryPreparedResultJournal {
    namespace: PreparedResultJournalNamespace,
    root: PathBuf,
    root_authority: crate::anchored_fs::AnchoredDirectory,
    key: AttemptExecutionKey,
    execution: ExecutionId,
    maximum_payload_bytes: usize,
    result: PreparedSemanticAttemptResult,
    namespace_lock: OwnedAdvisoryLock,
    staged: bool,
}

impl DirectoryPreparedResultJournal {
    /// Creates or reopens the journal for `key` below `namespace`.
    ///
    /// `namespace` must already exist as an ordinary operator-owned directory.
    /// An existing journal is accepted only when its complete result equals
    /// `result` exactly.
    ///
    /// # Errors
    ///
    /// Returns [`PreparedResultJournalError`] when encoding, filesystem
    /// durability, locking, authentication, or exact replay validation fails.
    pub fn create(
        namespace: &PreparedResultJournalNamespace,
        key: AttemptExecutionKey,
        execution: ExecutionId,
        maximum_payload_bytes: usize,
        result: PreparedSemanticAttemptResult,
    ) -> Result<(Self, PreparedResultJournalCreateDisposition), PreparedResultJournalError> {
        let (mut journal, disposition) =
            Self::prepare_staged(namespace, key, execution, maximum_payload_bytes, result)?;
        journal.commit_staged()?;
        Ok((journal, disposition))
    }

    /// Durably prepares a hidden journal without granting publication authority.
    ///
    /// The caller must commit the operational ledger's `Publishing` state before
    /// calling [`Self::commit_staged`]. An exact existing hidden or visible
    /// journal is reopened idempotently.
    ///
    /// # Errors
    ///
    /// Returns [`PreparedResultJournalError`] when the namespace, result,
    /// journal identity, lock, or durable write is invalid.
    pub(crate) fn prepare_staged(
        namespace: &PreparedResultJournalNamespace,
        key: AttemptExecutionKey,
        execution: ExecutionId,
        maximum_payload_bytes: usize,
        result: PreparedSemanticAttemptResult,
    ) -> Result<(Self, PreparedResultJournalCreateDisposition), PreparedResultJournalError> {
        namespace.verify()?;
        let namespace_root = namespace.root();
        validate_semantic_key(key)?;
        let maximum_payload_bytes = validate_payload_limit(maximum_payload_bytes)?;
        validate_result_key(key, &result)?;
        let namespace_lock = acquire_namespace_lock(namespace, key)?;
        let root = journal_path(&namespace_root, key);
        let staging = staged_path(&namespace_root, key);
        let root_present = directory_presence(
            namespace.directory(),
            &root,
            "inspect-journal-before-create",
        )?;
        let staging_present = directory_presence(
            namespace.directory(),
            &staging,
            "inspect-staged-journal-before-create",
        )?;
        if root_present && staging_present {
            return Err(PreparedResultJournalError::RecoveryRequired);
        }
        if root_present {
            let journal = Self::open_locked(
                namespace.clone(),
                root,
                key,
                Some(execution),
                maximum_payload_bytes,
                namespace_lock,
                false,
            )?;
            if journal.result != result {
                return Err(PreparedResultJournalError::ResultMismatch);
            }
            return Ok((journal, PreparedResultJournalCreateDisposition::Existing));
        }
        if staging_present {
            let journal = match Self::open_locked(
                namespace.clone(),
                staging,
                key,
                Some(execution),
                maximum_payload_bytes,
                namespace_lock,
                true,
            ) {
                Ok(journal) => journal,
                Err(source @ PreparedResultJournalError::Io { .. }) => return Err(source),
                Err(_) => return Err(PreparedResultJournalError::RecoveryRequired),
            };
            if journal.result != result {
                return Err(PreparedResultJournalError::ResultMismatch);
            }
            return Ok((journal, PreparedResultJournalCreateDisposition::Existing));
        }
        let payload = result.canonical_bytes_with_limit(maximum_payload_bytes)?;
        let state = encode_state(key, execution, maximum_payload_bytes, &result, &payload)?;
        let root_authority = create_staging_directory(namespace, key)?;
        initialize_new(&root_authority, &payload, &state)?;
        namespace.verify()?;
        Ok((
            Self {
                namespace: namespace.clone(),
                root: staging,
                root_authority,
                key,
                execution,
                maximum_payload_bytes,
                result,
                namespace_lock,
                staged: true,
            },
            PreparedResultJournalCreateDisposition::Created,
        ))
    }

    /// Makes a prepared journal visible after the ledger grants publication.
    ///
    /// Repeating the operation on an already visible journal is a no-op.
    ///
    /// # Errors
    ///
    /// Returns [`PreparedResultJournalError`] when authority was replaced, a
    /// conflicting visible name exists, or the rename cannot be made durable.
    pub(crate) fn commit_staged(&mut self) -> Result<(), PreparedResultJournalError> {
        if !self.staged {
            self.namespace.verify()?;
            self.root_authority
                .verify_path_binding()
                .map_err(|source| anchored_journal_error(source, "verify-visible-journal"))?;
            return Ok(());
        }

        self.namespace.verify()?;
        self.namespace_lock
            .verify_path_binding()
            .map_err(|source| anchored_journal_error(source, "verify-journal-key-lock"))?;
        let namespace_authority = self.namespace.directory();
        let visible = journal_path(&self.namespace.root(), self.key);
        let staged_present = directory_presence(
            namespace_authority,
            &self.root,
            "inspect-staged-journal-before-commit",
        )?;
        let visible_present = directory_presence(
            namespace_authority,
            &visible,
            "inspect-visible-journal-before-commit",
        )?;
        let committed = match (staged_present, visible_present) {
            (true, false) => namespace_authority
                .rename_directory(
                    &self.root_authority,
                    &visible,
                    true,
                    "commit-staged-journal",
                )
                .map_err(|source| anchored_journal_error(source, "commit-staged-journal"))?,
            (false, true) => namespace_authority
                .open_directory(&visible, "open-committed-journal")
                .map_err(|source| anchored_journal_error(source, "open-committed-journal"))?,
            (true, true) | (false, false) => {
                return Err(PreparedResultJournalError::RecoveryRequired);
            }
        };
        namespace_authority
            .sync()
            .map_err(|source| anchored_journal_error(source, "sync-journal-after-commit"))?;
        if committed.identity() != self.root_authority.identity() {
            return Err(PreparedResultJournalError::RecoveryRequired);
        }

        self.root = visible;
        self.root_authority = committed;
        self.staged = false;
        self.namespace.verify()
    }

    /// Opens and authenticates the complete journal for `key`.
    ///
    /// # Errors
    ///
    /// Returns [`PreparedResultJournalError`] when the expected directory is
    /// incomplete, malformed, corrupt, locked, or bound to different result
    /// IDs or execution-key material.
    pub fn open(
        namespace: &PreparedResultJournalNamespace,
        key: AttemptExecutionKey,
        execution: ExecutionId,
        maximum_payload_bytes: usize,
    ) -> Result<Self, PreparedResultJournalError> {
        namespace.verify()?;
        let namespace_root = namespace.root();
        validate_semantic_key(key)?;
        let maximum_payload_bytes = validate_payload_limit(maximum_payload_bytes)?;
        let namespace_lock = acquire_namespace_lock(namespace, key)?;
        let root = journal_path(&namespace_root, key);
        Self::open_locked(
            namespace.clone(),
            root,
            key,
            Some(execution),
            maximum_payload_bytes,
            namespace_lock,
            false,
        )
    }

    /// Opens a hidden journal for restart reconciliation against the ledger.
    ///
    /// Absence is distinct from malformed or conflicting visible state.
    ///
    /// # Errors
    ///
    /// Returns [`PreparedResultJournalError`] when authority, locking, state,
    /// or exact v2/v6 result authentication fails.
    pub(crate) fn open_staged_for_recovery(
        namespace: &PreparedResultJournalNamespace,
        key: AttemptExecutionKey,
        maximum_payload_bytes: usize,
    ) -> Result<Option<Self>, PreparedResultJournalError> {
        namespace.verify()?;
        let namespace_root = namespace.root();
        validate_semantic_key(key)?;
        let maximum_payload_bytes = validate_payload_limit(maximum_payload_bytes)?;
        let namespace_lock = acquire_namespace_lock(namespace, key)?;
        let staged = staged_path(&namespace_root, key);
        if !directory_presence(
            namespace.directory(),
            &staged,
            "inspect-staged-journal-for-recovery",
        )? {
            return Ok(None);
        }
        if directory_presence(
            namespace.directory(),
            &journal_path(&namespace_root, key),
            "inspect-visible-journal-beside-staged",
        )? {
            return Err(PreparedResultJournalError::RecoveryRequired);
        }
        Self::open_locked(
            namespace.clone(),
            staged,
            key,
            None,
            maximum_payload_bytes,
            namespace_lock,
            true,
        )
        .map(Some)
    }

    /// Opens a complete journal without replacing its producer execution.
    ///
    /// This is the restart path used after the supervisor allocates a fresh
    /// process-local recovery execution. The execution authenticated in journal
    /// state remains available through [`Self::execution`] and is never
    /// rewritten. Absence is returned separately from malformed or incomplete
    /// journal state.
    ///
    /// # Errors
    ///
    /// Returns [`PreparedResultJournalError`] when the namespace, key, locking,
    /// journal authentication, or exact result validation fails.
    pub fn open_for_recovery(
        namespace: &PreparedResultJournalNamespace,
        key: AttemptExecutionKey,
        maximum_payload_bytes: usize,
    ) -> Result<Option<Self>, PreparedResultJournalError> {
        namespace.verify()?;
        let namespace_root = namespace.root();
        validate_semantic_key(key)?;
        let maximum_payload_bytes = validate_payload_limit(maximum_payload_bytes)?;
        let namespace_lock = acquire_namespace_lock(namespace, key)?;
        let root = journal_path(&namespace_root, key);
        if !directory_presence(namespace.directory(), &root, "inspect-journal-for-recovery")? {
            if directory_presence(
                namespace.directory(),
                &staged_path(&namespace_root, key),
                "inspect-staged-journal-for-recovery",
            )? {
                return Err(PreparedResultJournalError::RecoveryRequired);
            }
            return Ok(None);
        }
        Self::open_locked(
            namespace.clone(),
            root,
            key,
            None,
            maximum_payload_bytes,
            namespace_lock,
            false,
        )
        .map(Some)
    }

    /// Reports whether this key has a visible journal or interrupted transition.
    ///
    /// This inventory probe does not acquire the per-key journal lock. Callers
    /// must already exclude ledger writers and repository GC, and must use a
    /// locked open or cleanup operation before trusting or removing any bytes.
    ///
    /// # Errors
    ///
    /// Returns [`PreparedResultJournalError`] when the namespace or key is
    /// invalid or any owned path cannot be inspected safely.
    pub(crate) fn artifacts_present(
        namespace: &PreparedResultJournalNamespace,
        key: AttemptExecutionKey,
    ) -> Result<bool, PreparedResultJournalError> {
        namespace.verify()?;
        let namespace_root = namespace.root();
        validate_semantic_key(key)?;

        Ok(directory_presence(
            namespace.directory(),
            &journal_path(&namespace_root, key),
            "inventory-prepared-result-journal",
        )? || directory_presence(
            namespace.directory(),
            &staged_path(&namespace_root, key),
            "inventory-staged-prepared-result-journal",
        )?)
    }

    fn open_locked(
        namespace: PreparedResultJournalNamespace,
        root: PathBuf,
        key: AttemptExecutionKey,
        expected_execution: Option<ExecutionId>,
        maximum_payload_bytes: usize,
        namespace_lock: OwnedAdvisoryLock,
        staged: bool,
    ) -> Result<Self, PreparedResultJournalError> {
        namespace.verify()?;
        let root_authority = namespace
            .directory()
            .open_directory(&root, "open-journal-directory")
            .map_err(|source| anchored_journal_error(source, "open-journal-directory"))?;
        root_authority
            .sync()
            .map_err(|source| anchored_journal_error(source, "sync-journal-directory-on-open"))?;
        namespace
            .directory()
            .sync()
            .map_err(|source| anchored_journal_error(source, "sync-journal-parent-on-open"))?;

        let mut journal_entries = 0;
        validate_runtime_journal_directory(&root_authority, false, &mut journal_entries)?;
        let state = read_bounded_file(
            &root_authority,
            &root.join(JOURNAL_STATE_FILE),
            MAX_JOURNAL_STATE_BYTES,
            "read-journal-state",
        )?;
        let envelope = decode_state(&state, key, expected_execution, maximum_payload_bytes)?;
        let payload = read_bounded_file(
            &root_authority,
            &root.join(JOURNAL_RESULT_FILE),
            maximum_payload_bytes,
            "read-journal-result",
        )?;
        envelope.validate_payload(&payload)?;
        let result = PreparedSemanticAttemptResult::from_canonical_bytes_with_limit(
            &payload,
            maximum_payload_bytes,
        )?;
        envelope.validate_result(&result)?;
        validate_result_key(key, &result)?;
        namespace_lock
            .verify_path_binding()
            .map_err(|source| anchored_journal_error(source, "verify-journal-key-lock"))?;
        root_authority
            .verify_path_binding()
            .map_err(|source| anchored_journal_error(source, "verify-journal-directory"))?;
        namespace.verify()?;

        Ok(Self {
            namespace,
            root,
            root_authority,
            key,
            execution: envelope.execution,
            maximum_payload_bytes,
            result,
            namespace_lock,
            staged,
        })
    }

    /// Returns the exact journal directory selected by the scoped key.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the exact lineage, attempt, and execution-scope key.
    #[must_use]
    pub const fn key(&self) -> AttemptExecutionKey {
        self.key
    }

    /// Returns the exact local execution incarnation that produced the result.
    #[must_use]
    pub const fn execution(&self) -> ExecutionId {
        self.execution
    }

    /// Returns the operational encoded-payload ceiling bound into state.
    #[must_use]
    pub const fn maximum_payload_bytes(&self) -> usize {
        self.maximum_payload_bytes
    }

    /// Returns the complete prepared publication value.
    #[must_use]
    pub const fn result(&self) -> &PreparedSemanticAttemptResult {
        &self.result
    }

    /// Deletes this journal after the operational ledger proves it is no longer
    /// needed for publication recovery.
    ///
    /// Removal occurs while the journal lock is held. The parent directory is
    /// synced after the name disappears.
    ///
    /// # Errors
    ///
    /// Returns [`PreparedResultJournalError`] if a file or directory cannot be
    /// removed or the parent cannot be synced. The caller must treat an error as
    /// indeterminate cleanup and retry without rerunning guest execution.
    pub fn remove(&self) -> Result<(), PreparedResultJournalError> {
        let _held_lock = &self.namespace_lock;
        self.namespace.verify()?;
        self.namespace_lock
            .verify_path_binding()
            .map_err(|source| anchored_journal_error(source, "verify-journal-key-lock"))?;
        remove_orphan_directory(
            &self.namespace,
            &self.root,
            Some(self.root_authority.identity()),
        )?;
        self.namespace
            .directory()
            .sync()
            .map_err(|source| anchored_journal_error(source, "sync-journal-parent-after-remove"))?;
        self.namespace.verify()
    }

    /// Removes at most the fixed visible and staged orphans for `key`.
    ///
    /// The caller must first acquire the production repository-GC and ledger
    /// exclusions, prove that `key` has no result requiring recovery, and retain
    /// those exclusions through this call. An active publication may already
    /// hold this key's journal lock while it enters repository or ledger code,
    /// so namespace acquisition is nonblocking. Contention returns an I/O error;
    /// callers must release outer fences before retrying.
    ///
    /// # Errors
    ///
    /// Returns [`PreparedResultJournalError`] for an invalid key or namespace,
    /// lock contention, unexpected orphan contents, or failed durable removal.
    pub fn cleanup_orphans_after_ledger_check(
        namespace: &PreparedResultJournalNamespace,
        key: AttemptExecutionKey,
    ) -> Result<PreparedResultJournalCleanupDisposition, PreparedResultJournalError> {
        namespace.verify()?;
        let namespace_root = namespace.root();
        validate_semantic_key(key)?;
        let namespace_lock = acquire_namespace_lock(namespace, key)?;
        let visible_removed =
            remove_orphan_directory(namespace, &journal_path(&namespace_root, key), None)?;
        let staged_removed =
            remove_orphan_directory(namespace, &staged_path(&namespace_root, key), None)?;
        // Retry the durability barrier even when a prior call removed the
        // names and failed its parent sync.
        namespace.directory().sync().map_err(|source| {
            anchored_journal_error(source, "sync-journal-parent-after-cleanup")
        })?;
        namespace.verify()?;
        drop(namespace_lock);
        Ok(PreparedResultJournalCleanupDisposition {
            visible_removed,
            staged_removed,
        })
    }
}

/// Failure to persist, reopen, authenticate, or remove a prepared result.
#[derive(Debug, Error)]
pub enum PreparedResultJournalError {
    /// A filesystem operation failed.
    #[error("prepared-result journal {operation} failed for {path}")]
    Io {
        /// Stable operation label.
        operation: &'static str,
        /// Affected journal path.
        path: PathBuf,
        /// Underlying filesystem failure.
        #[source]
        source: io::Error,
    },
    /// The result codec rejected nested immutable records.
    #[error(transparent)]
    Result(#[from] PreparedSemanticResultCodecError),
    /// The namespace is absent or is not an ordinary directory.
    #[error("prepared-result journal namespace is not an ordinary directory")]
    InvalidNamespace,
    /// The journal path is absent or is not an ordinary directory.
    #[error("prepared-result journal path is not an ordinary directory")]
    InvalidDirectory,
    /// Initial publication did not complete.
    #[error("prepared-result journal is incomplete")]
    Incomplete,
    /// State does not authenticate the scoped key, result IDs, length, or hash.
    #[error("prepared-result journal state is invalid")]
    InvalidState,
    /// An existing journal retains a different prepared result.
    #[error("prepared-result journal retains a different result")]
    ResultMismatch,
    /// A fixed visible or staging name requires ledger-authorized recovery.
    #[error("prepared-result journal requires ledger-authorized orphan recovery")]
    RecoveryRequired,
    /// The observation belongs to a different admitted attempt than the key.
    #[error("prepared-result journal observation attempt does not match its execution key")]
    AttemptMismatch,
    /// This journal accepts semantic attempt execution only.
    #[error("prepared-result journal key is not semantic execution")]
    NonSemanticKey,
    /// The operational payload ceiling is zero or exceeds the format ceiling.
    #[error("prepared-result journal payload limit is invalid")]
    InvalidPayloadLimit,
}
