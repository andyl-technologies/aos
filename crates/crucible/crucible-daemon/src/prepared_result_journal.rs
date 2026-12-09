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

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use thiserror::Error;

use crucible_campaign::{AttemptExecutionScope, ExecutionId};

use crate::owned_advisory_lock::OwnedAdvisoryLock;
use crate::{
    AttemptExecutionKey, MAX_PREPARED_SEMANTIC_RESULT_BYTES, PreparedSemanticAttemptResult,
    PreparedSemanticResultCodecError,
};

const JOURNAL_LOCK_PREFIX: &str = ".lock-";
const JOURNAL_OWNER_LOCK: &str = ".lock-runtime-owner";
const JOURNAL_STAGED_PREFIX: &str = ".staged-";
const JOURNAL_RESULT_FILE: &str = "result-v2";
const JOURNAL_STATE_FILE: &str = "state-v2";
const JOURNAL_STATE_MAGIC_V2: &[u8] = b"crucible.executor.prepared-result-journal-state.v2\0";
const JOURNAL_STATE_HASH_DOMAIN_V2: &str = "crucible.executor.prepared-result-journal-state.v2";
const JOURNAL_MEASUREMENT_EVIDENCE_HASH_DOMAIN: &str =
    "crucible.executor.prepared-result-journal-measurement-evidence.v1";
const MAX_JOURNAL_STATE_BYTES: usize = 16 * 1024;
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

    fn root(&self) -> PathBuf {
        self.runtime.directory.path().to_owned()
    }

    fn verify(&self) -> Result<(), PreparedResultJournalError> {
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
            &namespace.runtime.directory,
            &root,
            "inspect-journal-before-create",
        )?;
        let staging_present = directory_presence(
            &namespace.runtime.directory,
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
        let namespace_authority = &self.namespace.runtime.directory;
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
            &namespace.runtime.directory,
            &staged,
            "inspect-staged-journal-for-recovery",
        )? {
            return Ok(None);
        }
        if directory_presence(
            &namespace.runtime.directory,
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
        if !directory_presence(
            &namespace.runtime.directory,
            &root,
            "inspect-journal-for-recovery",
        )? {
            if directory_presence(
                &namespace.runtime.directory,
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
            &namespace.runtime.directory,
            &journal_path(&namespace_root, key),
            "inventory-prepared-result-journal",
        )? || directory_presence(
            &namespace.runtime.directory,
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
            .runtime
            .directory
            .open_directory(&root, "open-journal-directory")
            .map_err(|source| anchored_journal_error(source, "open-journal-directory"))?;
        root_authority
            .sync()
            .map_err(|source| anchored_journal_error(source, "sync-journal-directory-on-open"))?;
        namespace
            .runtime
            .directory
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
            .runtime
            .directory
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
        namespace.runtime.directory.sync().map_err(|source| {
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

fn journal_path(namespace: &Path, key: AttemptExecutionKey) -> PathBuf {
    namespace.join(hex(key.storage_digest().as_bytes()))
}

fn namespace_lock_path(namespace: &Path, key: AttemptExecutionKey) -> PathBuf {
    namespace.join(format!(
        "{JOURNAL_LOCK_PREFIX}{}",
        hex(key.storage_digest().as_bytes())
    ))
}

fn staged_path(namespace: &Path, key: AttemptExecutionKey) -> PathBuf {
    namespace.join(format!(
        "{JOURNAL_STAGED_PREFIX}{}",
        hex(key.storage_digest().as_bytes())
    ))
}

fn create_staging_directory(
    namespace: &PreparedResultJournalNamespace,
    key: AttemptExecutionKey,
) -> Result<crate::anchored_fs::AnchoredDirectory, PreparedResultJournalError> {
    let staging = staged_path(&namespace.root(), key);
    namespace
        .runtime
        .directory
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

fn initialize_new(
    root: &crate::anchored_fs::AnchoredDirectory,
    payload: &[u8],
    state: &[u8],
) -> Result<(), PreparedResultJournalError> {
    write_atomic(root, JOURNAL_RESULT_FILE, payload)?;
    write_atomic(root, JOURNAL_STATE_FILE, state)?;
    root.sync()
        .map_err(|source| anchored_journal_error(source, "sync-journal-directory-after-initialize"))
}

fn encode_state(
    key: AttemptExecutionKey,
    execution: ExecutionId,
    maximum_payload_bytes: usize,
    result: &PreparedSemanticAttemptResult,
    payload: &[u8],
) -> Result<Vec<u8>, PreparedResultJournalError> {
    let observation = result
        .observation()
        .observation()
        .id()
        .map_err(PreparedSemanticResultCodecError::from)?;
    let finding = result
        .finding()
        .map(|finding| finding.id().map_err(PreparedSemanticResultCodecError::from))
        .transpose()?;
    let (measurement_evidence_count, measurement_evidence_hash) =
        measurement_evidence_identity(result)?;
    let mut state = Vec::new();
    state.extend_from_slice(JOURNAL_STATE_MAGIC_V2);
    state.extend_from_slice(&key.storage_digest().as_bytes());
    push_text(&mut state, &key.lineage().content_id().encode())?;
    push_text(&mut state, &key.attempt().content_id().encode())?;
    push_bytes(&mut state, &key.scope().canonical_bytes())?;
    state.extend_from_slice(&execution.as_bytes());
    state.extend_from_slice(
        &u64::try_from(maximum_payload_bytes)
            .map_err(|_| PreparedResultJournalError::InvalidPayloadLimit)?
            .to_be_bytes(),
    );
    push_text(&mut state, &observation.content_id().encode())?;
    state.extend_from_slice(
        &u64::try_from(measurement_evidence_count)
            .map_err(|_| PreparedResultJournalError::InvalidState)?
            .to_be_bytes(),
    );
    state.extend_from_slice(&measurement_evidence_hash);
    match finding {
        Some(finding) => {
            state.push(1);
            push_text(&mut state, &finding.content_id().encode())?;
        }
        None => state.push(0),
    }
    state.extend_from_slice(
        &u64::try_from(payload.len())
            .map_err(|_| PreparedResultJournalError::InvalidState)?
            .to_be_bytes(),
    );
    state.extend_from_slice(blake3::hash(payload).as_bytes());
    let checksum_key = blake3::derive_key(JOURNAL_STATE_HASH_DOMAIN_V2, JOURNAL_STATE_MAGIC_V2);
    let checksum = blake3::keyed_hash(&checksum_key, &state);
    state.extend_from_slice(checksum.as_bytes());
    if state.len() > MAX_JOURNAL_STATE_BYTES {
        return Err(PreparedResultJournalError::InvalidState);
    }
    Ok(state)
}

struct JournalStateEnvelope<'a> {
    execution: ExecutionId,
    observation: &'a [u8],
    measurement_evidence: Option<(usize, [u8; 32])>,
    finding: Option<&'a [u8]>,
    payload_length: usize,
    payload_hash: [u8; 32],
}

impl JournalStateEnvelope<'_> {
    fn validate_payload(&self, payload: &[u8]) -> Result<(), PreparedResultJournalError> {
        if payload.len() != self.payload_length
            || blake3::hash(payload).as_bytes() != &self.payload_hash
        {
            return Err(PreparedResultJournalError::InvalidState);
        }
        Ok(())
    }

    fn validate_result(
        &self,
        result: &PreparedSemanticAttemptResult,
    ) -> Result<(), PreparedResultJournalError> {
        let observation = result
            .observation()
            .observation()
            .id()
            .map_err(PreparedSemanticResultCodecError::from)?;
        if self.observation != observation.content_id().encode().as_bytes() {
            return Err(PreparedResultJournalError::InvalidState);
        }

        let actual_measurement_evidence = measurement_evidence_identity(result)?;
        match self.measurement_evidence {
            Some(expected) if expected != actual_measurement_evidence => {
                return Err(PreparedResultJournalError::InvalidState);
            }
            None if actual_measurement_evidence.0 != 0 => {
                return Err(PreparedResultJournalError::InvalidState);
            }
            _ => {}
        }

        let finding = result
            .finding()
            .map(|finding| {
                finding
                    .id()
                    .map(|id| id.content_id().encode())
                    .map_err(PreparedSemanticResultCodecError::from)
            })
            .transpose()?;
        if self.finding != finding.as_deref().map(str::as_bytes) {
            return Err(PreparedResultJournalError::InvalidState);
        }
        Ok(())
    }
}

fn decode_state<'a>(
    state: &'a [u8],
    key: AttemptExecutionKey,
    expected_execution: Option<ExecutionId>,
    maximum_payload_bytes: usize,
) -> Result<JournalStateEnvelope<'a>, PreparedResultJournalError> {
    let checksum_offset = state
        .len()
        .checked_sub(32)
        .ok_or(PreparedResultJournalError::InvalidState)?;
    let (body, checksum) = state.split_at(checksum_offset);
    let checksum_key = blake3::derive_key(JOURNAL_STATE_HASH_DOMAIN_V2, JOURNAL_STATE_MAGIC_V2);
    if blake3::keyed_hash(&checksum_key, body).as_bytes() != checksum {
        return Err(PreparedResultJournalError::InvalidState);
    }

    let mut decoder = JournalStateDecoder::new(body);
    decoder.expect_exact(JOURNAL_STATE_MAGIC_V2)?;
    decoder.expect_exact(key.storage_digest().as_bytes().as_slice())?;
    decoder.expect_bytes(key.lineage().content_id().encode().as_bytes())?;
    decoder.expect_bytes(key.attempt().content_id().encode().as_bytes())?;
    decoder.expect_bytes(&key.scope().canonical_bytes())?;
    let execution_bytes: [u8; 16] = decoder
        .take(16)?
        .try_into()
        .map_err(|_| PreparedResultJournalError::InvalidState)?;
    let execution = ExecutionId::from_bytes(execution_bytes)
        .map_err(|_| PreparedResultJournalError::InvalidState)?;
    if expected_execution.is_some_and(|expected| expected != execution) {
        return Err(PreparedResultJournalError::InvalidState);
    }
    let expected_payload_limit = u64::try_from(maximum_payload_bytes)
        .map_err(|_| PreparedResultJournalError::InvalidPayloadLimit)?;
    if decoder.u64()? != expected_payload_limit {
        return Err(PreparedResultJournalError::InvalidState);
    }
    let observation = decoder.bytes()?;
    let count =
        usize::try_from(decoder.u64()?).map_err(|_| PreparedResultJournalError::InvalidState)?;
    let hash = decoder
        .take(32)?
        .try_into()
        .map_err(|_| PreparedResultJournalError::InvalidState)?;
    let measurement_evidence = Some((count, hash));
    let finding = match decoder.byte()? {
        0 => None,
        1 => Some(decoder.bytes()?),
        _ => return Err(PreparedResultJournalError::InvalidState),
    };
    let payload_length =
        usize::try_from(decoder.u64()?).map_err(|_| PreparedResultJournalError::InvalidState)?;
    if payload_length > maximum_payload_bytes {
        return Err(PreparedResultJournalError::InvalidState);
    }
    let payload_hash = decoder
        .take(32)?
        .try_into()
        .map_err(|_| PreparedResultJournalError::InvalidState)?;
    decoder.finish()?;

    Ok(JournalStateEnvelope {
        execution,
        observation,
        measurement_evidence,
        finding,
        payload_length,
        payload_hash,
    })
}

fn measurement_evidence_identity(
    result: &PreparedSemanticAttemptResult,
) -> Result<(usize, [u8; 32]), PreparedResultJournalError> {
    let mut hasher = blake3::Hasher::new_derive_key(JOURNAL_MEASUREMENT_EVIDENCE_HASH_DOMAIN);
    for evidence in result.measurement_replay_evidence() {
        let id = evidence
            .id()
            .map_err(PreparedSemanticResultCodecError::from)?;
        let encoded = id.encode();
        hasher.update(&(encoded.len() as u64).to_be_bytes());
        hasher.update(encoded.as_bytes());
    }
    Ok((
        result.measurement_replay_evidence().len(),
        *hasher.finalize().as_bytes(),
    ))
}

struct JournalStateDecoder<'a> {
    remaining: &'a [u8],
}

impl<'a> JournalStateDecoder<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }

    fn finish(self) -> Result<(), PreparedResultJournalError> {
        if self.remaining.is_empty() {
            Ok(())
        } else {
            Err(PreparedResultJournalError::InvalidState)
        }
    }

    fn expect_exact(&mut self, expected: &[u8]) -> Result<(), PreparedResultJournalError> {
        if self.take(expected.len())? == expected {
            Ok(())
        } else {
            Err(PreparedResultJournalError::InvalidState)
        }
    }

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), PreparedResultJournalError> {
        if self.bytes()? == expected {
            Ok(())
        } else {
            Err(PreparedResultJournalError::InvalidState)
        }
    }

    fn byte(&mut self) -> Result<u8, PreparedResultJournalError> {
        Ok(self.take(1)?[0])
    }

    fn u64(&mut self) -> Result<u64, PreparedResultJournalError> {
        Ok(u64::from_be_bytes(
            self.take(8)?
                .try_into()
                .map_err(|_| PreparedResultJournalError::InvalidState)?,
        ))
    }

    fn bytes(&mut self) -> Result<&'a [u8], PreparedResultJournalError> {
        let length = u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| PreparedResultJournalError::InvalidState)?,
        ) as usize;
        self.take(length)
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], PreparedResultJournalError> {
        if self.remaining.len() < length {
            return Err(PreparedResultJournalError::InvalidState);
        }
        let (value, remaining) = self.remaining.split_at(length);
        self.remaining = remaining;
        Ok(value)
    }
}

fn push_text(bytes: &mut Vec<u8>, value: &str) -> Result<(), PreparedResultJournalError> {
    push_bytes(bytes, value.as_bytes())
}

fn push_bytes(bytes: &mut Vec<u8>, value: &[u8]) -> Result<(), PreparedResultJournalError> {
    let length =
        u32::try_from(value.len()).map_err(|_| PreparedResultJournalError::InvalidState)?;
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(value);
    Ok(())
}

fn validate_semantic_key(key: AttemptExecutionKey) -> Result<(), PreparedResultJournalError> {
    if key.scope() == AttemptExecutionScope::Semantic {
        Ok(())
    } else {
        Err(PreparedResultJournalError::NonSemanticKey)
    }
}

fn validate_result_key(
    key: AttemptExecutionKey,
    result: &PreparedSemanticAttemptResult,
) -> Result<(), PreparedResultJournalError> {
    if result.observation().observation().attempt() == key.attempt() {
        Ok(())
    } else {
        Err(PreparedResultJournalError::AttemptMismatch)
    }
}

fn validate_payload_limit(maximum: usize) -> Result<usize, PreparedResultJournalError> {
    if maximum == 0 || maximum > MAX_PREPARED_SEMANTIC_RESULT_BYTES {
        Err(PreparedResultJournalError::InvalidPayloadLimit)
    } else {
        Ok(maximum)
    }
}

fn directory_presence(
    namespace: &crate::anchored_fs::AnchoredDirectory,
    path: &Path,
    operation: &'static str,
) -> Result<bool, PreparedResultJournalError> {
    namespace
        .open_directory_optional(path, operation)
        .map(|directory| directory.is_some())
        .map_err(|source| anchored_journal_error(source, operation))
}

fn remove_orphan_directory(
    namespace: &PreparedResultJournalNamespace,
    root: &Path,
    expected_identity: Option<(u64, u64)>,
) -> Result<bool, PreparedResultJournalError> {
    namespace.verify()?;
    let Some(root_authority) = namespace
        .runtime
        .directory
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
        .runtime
        .directory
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

fn read_bounded_file(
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

fn acquire_namespace_lock(
    namespace: &PreparedResultJournalNamespace,
    key: AttemptExecutionKey,
) -> Result<OwnedAdvisoryLock, PreparedResultJournalError> {
    namespace.verify()?;
    let path = namespace_lock_path(namespace.runtime.directory.path(), key);
    let lock = namespace
        .runtime
        .directory
        .open_or_create_regular(&path, "open-journal-key-lock")
        .map_err(|source| anchored_journal_error(source, "open-journal-key-lock"))?;
    OwnedAdvisoryLock::try_exclusive_bound(lock)
        .map_err(|source| anchored_journal_error(source, "lock-journal-key"))
}

fn anchored_journal_error(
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

fn validate_runtime_journal_directory(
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
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn io_error(operation: &'static str, path: &Path, source: io::Error) -> PreparedResultJournalError {
    PreparedResultJournalError::Io {
        operation,
        path: path.to_path_buf(),
        source,
    }
}

fn hex(bytes: [u8; 32]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(64);
    for byte in bytes {
        encoded.push(char::from(DIGITS[(byte >> 4) as usize]));
        encoded.push(char::from(DIGITS[(byte & 0x0f) as usize]));
    }
    encoded
}

#[cfg(test)]
mod tests;
