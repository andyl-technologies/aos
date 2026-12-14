//! Crash-safe directory-backed assignment ledger and bounded inventory scanning.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use crucible_campaign::{
    AssignmentId, AttemptExecutionScope, CampaignCodecError, ExactCheckpointId,
};
use crucible_engine::formal_trace::FileFormalEventSink;
use crucible_engine::{FormalEventSink, FormalSinkSlot, FormalTraceEvent, TraceChannel};

use crate::owned_advisory_lock::OwnedAdvisoryLock;

use super::*;

/// Failure from an assignment ledger.
#[derive(Debug, thiserror::Error)]
pub enum AssignmentLedgerError {
    /// A filesystem operation failed.
    #[error("assignment ledger {operation} failed for {}: {source}", path.display())]
    Io {
        /// Stable operation category.
        operation: &'static str,
        /// Exact path being operated on.
        path: PathBuf,
        /// Underlying filesystem failure.
        #[source]
        source: std::io::Error,
    },
    /// A canonical component message failed strict decoding.
    #[error(transparent)]
    Codec(#[from] CampaignCodecError),
    /// A ledger record was truncated, corrupt, or internally inconsistent.
    #[error("assignment ledger record is corrupt: {reason}")]
    Corrupt {
        /// Stable corruption category.
        reason: &'static str,
    },
    /// A monotonic operational-retention generation was exhausted.
    #[error("assignment ledger retention generation exhausted")]
    GenerationExhausted,
}

/// Crash-safe directory ledger with one nonblocking process writer lock.
pub struct DirectoryAssignmentLedger {
    root: PathBuf,
    authority: crate::anchored_fs::AnchoredDirectory,
    pub(super) writer_lock: OwnedAdvisoryLock,
    retention_state: AssignmentRetentionState,
    formal_sink: FormalSinkSlot,
    env_scoped_formal_sink: bool,
}

impl DirectoryAssignmentLedger {
    /// Opens a durable ledger and acquires exclusive single-writer ownership.
    ///
    /// Direct record lookup keeps restart memory proportional to active work,
    /// not historical assignments.
    ///
    /// # Errors
    ///
    /// Returns [`AssignmentLedgerError`] when the directory cannot be created,
    /// another writer owns it, or the lock cannot be acquired safely.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, AssignmentLedgerError> {
        let root = root.into();
        create_directory_durable(&root)?;
        let authority = crate::anchored_fs::AnchoredDirectory::open(root.clone())
            .map_err(|source| anchored_ledger_error(source, "open-ledger-root"))?;
        let lock_path = root.join("writer.lock");
        let lock_file = authority
            .open_or_create_regular(&lock_path, "open-writer-lock")
            .map_err(|source| anchored_ledger_error(source, "open-writer-lock"))?;
        let writer_lock = OwnedAdvisoryLock::try_exclusive_bound(lock_file)
            .map_err(|source| anchored_ledger_error(source, "lock-writer"))?;
        validate_runtime_attempt_inventory(&authority)?;
        authority
            .sync()
            .map_err(|source| anchored_ledger_error(source, "sync-ledger-root"))?;
        let retention_state = load_or_create_retention_state(&authority, &root)?;
        let mut formal_sink = FormalSinkSlot::none();
        let mut env_scoped_formal_sink = false;
        if let Some(sink) = FileFormalEventSink::from_env_path(
            "CRUCIBLE_AUTHORITY_FORMAL_TRACE",
            TraceChannel::LIFECYCLE.mask(),
        ) {
            formal_sink.set(Some(sink));
            env_scoped_formal_sink = true;
        }
        let ledger = Self {
            root,
            authority,
            writer_lock,
            retention_state,
            formal_sink,
            env_scoped_formal_sink,
        };
        ledger.verify_authority()?;
        Ok(ledger)
    }

    /// Attaches an observation-only [`FormalEventSink`] for attempt CAS tracing.
    #[must_use]
    pub fn with_formal_sink(mut self, sink: Arc<dyn FormalEventSink>) -> Self {
        self.formal_sink.set(Some(sink));
        self.env_scoped_formal_sink = false;
        self
    }

    /// Replaces or clears the optional observation-only [`FormalEventSink`].
    pub fn set_formal_sink(&mut self, sink: Option<Arc<dyn FormalEventSink>>) {
        self.formal_sink.set(sink);
        self.env_scoped_formal_sink = false;
    }

    fn emit_cas_trace(
        &self,
        key: AttemptExecutionKey,
        expected: Option<AttemptRuntimeState>,
        next: Option<AttemptRuntimeState>,
        accepted: bool,
    ) {
        if !self.env_scoped_formal_sink {
            emit_attempt_cas_event(&self.formal_sink, key, expected, next, accepted);
            return;
        }

        let expected_label = expected.map_or("absent", AttemptRuntimeState::formal_state_label);
        let next_label = next.map_or("absent", AttemptRuntimeState::formal_state_label);
        // Same-phase metadata updates (such as acknowledging a finding candidate
        // on an already-completed attempt) and terminal failure/cancel states are
        // outside the 9-state authority lifecycle oracle transition graph.
        if (accepted && expected_label == next_label)
            || matches!(expected_label, "canceled" | "terminal_failure")
            || matches!(next_label, "canceled" | "terminal_failure")
        {
            return;
        }

        let instance_prefix = encode_hex(&self.retention_state.instance[..8]);
        let run_id = format!("ledger-{instance_prefix}:{}", key.lineage().to_text());
        let attempt_id = match key.scope() {
            AttemptExecutionScope::Semantic => key.attempt().to_text(),
            AttemptExecutionScope::SavepointCapture { request } => {
                format!("{}:capture:{}", key.attempt().to_text(), request.to_text())
            }
        };
        self.formal_sink.emit(TraceChannel::LIFECYCLE, || {
            FormalTraceEvent::AuthorityAttemptCas {
                run_id,
                attempt_id,
                expected_state: expected_label.to_owned(),
                next_state: next_label.to_owned(),
                accepted,
            }
        });
    }

    /// Returns the physical ledger root.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn assignment_path(&self, assignment: AssignmentId) -> PathBuf {
        let encoded = encode_hex(&assignment.as_bytes());
        self.root
            .join("assignments")
            .join(&encoded[..2])
            .join(encoded)
    }

    pub(super) fn attempt_path(&self, key: AttemptExecutionKey) -> PathBuf {
        attempt_path_at(&self.root, key)
    }

    fn advance_retention_state(&mut self) -> Result<(), AssignmentLedgerError> {
        let mut next = self.retention_state;
        next.advance()?;
        self.verify_authority()?;
        persist_retention_state(&self.authority, &self.root, next)?;
        self.verify_authority()?;
        self.retention_state = next;
        Ok(())
    }

    fn visit_attempt_records(
        &self,
        visitor: &mut dyn FnMut(AttemptExecutionKey, AttemptRuntimeState),
    ) -> Result<(), AssignmentLedgerError> {
        self.verify_authority()?;
        let complete = visit_directory_attempt_states_with_authority(
            &self.authority,
            &self.root,
            MAX_RUNTIME_ATTEMPT_RECORDS,
            RecordReadMode::WriterLocked,
            visitor,
        )?;
        if !complete {
            return Err(corrupt("runtime-attempt-inventory-limit"));
        }
        self.verify_authority()?;
        Ok(())
    }

    fn verify_authority(&self) -> Result<(), AssignmentLedgerError> {
        self.writer_lock
            .verify_path_binding()
            .map_err(|source| anchored_ledger_error(source, "verify-writer-lock"))?;
        self.authority
            .verify_path_binding()
            .map_err(|source| anchored_ledger_error(source, "verify-ledger-root"))
    }
}

fn anchored_ledger_error(
    source: crate::anchored_fs::AnchoredFsError,
    operation: &'static str,
) -> AssignmentLedgerError {
    let (operation, path, source) = source.into_io_parts(operation);
    io_error(operation, &path, source)
}

fn attempt_path_at(root: &Path, key: AttemptExecutionKey) -> PathBuf {
    let encoded = key.storage_digest().to_hex();
    root.join("attempts").join(&encoded[..2]).join(encoded)
}

/// Loads the persistent generation surrounding a read-only status inventory.
pub(crate) fn directory_assignment_retention_generation(
    root: &Path,
) -> Result<AssignmentRetentionGeneration, AssignmentLedgerError> {
    let authority = crate::anchored_fs::AnchoredDirectory::open(root.to_owned())
        .map_err(|source| anchored_ledger_error(source, "open-ledger-root"))?;
    let path = root.join(RETENTION_STATE_FILE);
    let bytes = read_optional_with_mode(
        &authority,
        &path,
        MAX_RETENTION_STATE_BYTES,
        "retention-state-size",
        RecordReadMode::ConcurrentReadOnly,
    )?
    .ok_or_else(|| corrupt("retention-state-is-missing"))?;
    authority
        .verify_path_binding()
        .map_err(|source| anchored_ledger_error(source, "verify-ledger-root"))?;
    decode_retention_state(&bytes).map(AssignmentRetentionState::digest)
}

/// Streams at most `maximum` durable runtime records from a directory ledger.
///
/// The returned boolean is true only when the complete authenticated directory
/// inventory fit within the supplied bound. This reader does not acquire the
/// ledger's exclusive writer lock. Every returned record is authenticated, but
/// concurrent writes can span the inventory; callers that require one coherent
/// operational projection must use the generation-bound campaign status API.
///
/// # Errors
///
/// Returns [`AssignmentLedgerError`] when the directory shape or any visited
/// runtime record is malformed, corrupt, unavailable, or exceeds its bound.
pub fn visit_directory_attempt_states_bounded(
    root: &Path,
    maximum: usize,
    visitor: &mut dyn FnMut(AttemptExecutionKey, AttemptRuntimeState),
) -> Result<bool, AssignmentLedgerError> {
    let authority = crate::anchored_fs::AnchoredDirectory::open(root.to_owned())
        .map_err(|source| anchored_ledger_error(source, "open-ledger-root"))?;
    visit_directory_attempt_states_with_authority(
        &authority,
        root,
        maximum,
        RecordReadMode::ConcurrentReadOnly,
        visitor,
    )
}

fn is_in_flight_staging_entry(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(".staging-") else {
        return false;
    };
    let Some((pid, ordinal)) = rest.split_once('-') else {
        return false;
    };
    !pid.is_empty()
        && !ordinal.is_empty()
        && pid.bytes().all(|byte| byte.is_ascii_digit())
        && ordinal.bytes().all(|byte| byte.is_ascii_digit())
}

fn visit_directory_attempt_states_with_authority(
    authority: &crate::anchored_fs::AnchoredDirectory,
    root: &Path,
    maximum: usize,
    mode: RecordReadMode,
    visitor: &mut dyn FnMut(AttemptExecutionKey, AttemptRuntimeState),
) -> Result<bool, AssignmentLedgerError> {
    let attempts = root.join("attempts");
    let Some(attempts_authority) = authority
        .open_directory_optional(&attempts, "open-attempt-root")
        .map_err(|source| anchored_ledger_error(source, "open-attempt-root"))?
    else {
        return Ok(true);
    };
    let shards = attempts_authority
        .entry_names(MAX_RUNTIME_ATTEMPT_SHARDS, "read-attempt-root-shards")
        .map_err(|source| anchored_ledger_error(source, "read-attempt-root-shards"))?;
    let mut visited = 0_usize;
    for shard_name in shards {
        let shard_name = shard_name
            .to_str()
            .ok_or_else(|| corrupt("attempt-root-shard-name"))?;
        if !aos_core::digest::is_lower_hex_len(shard_name, 2) {
            return Err(corrupt("attempt-root-shard-name"));
        }
        let shard_path = attempts.join(shard_name);
        let shard_authority = attempts_authority
            .open_directory(&shard_path, "open-attempt-root-shard")
            .map_err(|source| anchored_ledger_error(source, "open-attempt-root-shard"))?;
        let records = shard_authority
            .entry_names(MAX_RUNTIME_ATTEMPT_RECORDS, "read-attempt-root-records")
            .map_err(|source| anchored_ledger_error(source, "read-attempt-root-records"))?;
        for name in records {
            let path = shard_path.join(&name);
            let name = name
                .to_str()
                .ok_or_else(|| corrupt("attempt-root-record-name"))?;
            if name.starts_with('.') {
                // Concurrent read-only scans may observe an active writer's
                // atomic `.staging-<pid>-<ordinal>` file before rename on
                // slower durable filesystems. Writer-locked validation and any
                // other hidden entry still fail closed.
                if mode == RecordReadMode::ConcurrentReadOnly && is_in_flight_staging_entry(name) {
                    continue;
                }
                return Err(corrupt("attempt-root-unknown-hidden-entry"));
            }
            if !aos_core::digest::is_lower_hex_len(name, 64) {
                return Err(corrupt("attempt-root-record-name"));
            }
            if visited >= maximum {
                return Ok(false);
            }
            let Some(bytes) = read_optional_bounded(&shard_authority, &path, mode)? else {
                if mode == RecordReadMode::ConcurrentReadOnly {
                    shard_authority.verify_path_binding().map_err(|source| {
                        anchored_ledger_error(source, "verify-attempt-root-shard")
                    })?;
                    continue;
                }
                return Err(corrupt("attempt-root-record-disappeared"));
            };
            let (key, state) = decode_attempt_state(&bytes)?;
            if attempt_path_at(root, key) != path {
                return Err(corrupt("attempt-root-record-path-identity-mismatch"));
            }
            visitor(key, state);
            visited = visited
                .checked_add(1)
                .ok_or_else(|| corrupt("attempt-record-count-overflow"))?;
        }
        shard_authority
            .verify_path_binding()
            .map_err(|source| anchored_ledger_error(source, "verify-attempt-root-shard"))?;
    }
    attempts_authority
        .verify_path_binding()
        .map_err(|source| anchored_ledger_error(source, "verify-attempt-root"))?;
    authority
        .verify_path_binding()
        .map_err(|source| anchored_ledger_error(source, "verify-ledger-root"))?;
    Ok(true)
}

fn validate_runtime_attempt_inventory(
    authority: &crate::anchored_fs::AnchoredDirectory,
) -> Result<(), AssignmentLedgerError> {
    let complete = visit_directory_attempt_states_with_authority(
        authority,
        authority.path(),
        MAX_RUNTIME_ATTEMPT_RECORDS,
        RecordReadMode::WriterLocked,
        &mut |_key, _state| {},
    )?;
    if complete {
        Ok(())
    } else {
        Err(corrupt("runtime-attempt-inventory-limit"))
    }
}

impl AssignmentLedger for DirectoryAssignmentLedger {
    type Error = AssignmentLedgerError;

    fn load_assignment(
        &self,
        assignment: AssignmentId,
    ) -> Result<Option<AssignmentRecord>, Self::Error> {
        self.verify_authority()?;
        let path = self.assignment_path(assignment);
        let Some(bytes) =
            read_optional_bounded(&self.authority, &path, RecordReadMode::WriterLocked)?
        else {
            return Ok(None);
        };
        sync_record_parent(&self.authority, &path)?;
        let record = decode_assignment_record(&bytes)?;
        if record.request.assignment() != assignment {
            return Err(corrupt("assignment-path-identity-mismatch"));
        }
        Ok(Some(record))
    }

    fn publish_assignment(
        &mut self,
        record: &AssignmentRecord,
    ) -> Result<AssignmentPublish, Self::Error> {
        self.verify_authority()?;
        let assignment = record.request.assignment();
        if let Some(existing) = self.load_assignment(assignment)? {
            return Ok(if existing == *record {
                AssignmentPublish::Existing
            } else {
                AssignmentPublish::Conflict
            });
        }

        let path = self.assignment_path(assignment);
        let published =
            publish_immutable(&self.authority, &path, &encode_assignment_record(record))?;
        self.verify_authority()?;
        if published {
            return Ok(AssignmentPublish::Stored);
        }
        let existing = self
            .load_assignment(assignment)?
            .ok_or_else(|| corrupt("assignment-publish-lost-race"))?;
        Ok(if existing == *record {
            AssignmentPublish::Existing
        } else {
            AssignmentPublish::Conflict
        })
    }

    fn load_attempt(
        &self,
        key: AttemptExecutionKey,
    ) -> Result<Option<AttemptRuntimeState>, Self::Error> {
        self.verify_authority()?;
        let path = self.attempt_path(key);
        let Some(bytes) =
            read_optional_bounded(&self.authority, &path, RecordReadMode::WriterLocked)?
        else {
            return Ok(None);
        };
        sync_record_parent(&self.authority, &path)?;
        let (recorded_key, state) = decode_attempt_state(&bytes)?;
        if recorded_key != key {
            return Err(corrupt("attempt-path-identity-mismatch"));
        }
        Ok(Some(state))
    }

    fn compare_exchange_attempt(
        &mut self,
        key: AttemptExecutionKey,
        expected: Option<AttemptRuntimeState>,
        next: Option<AttemptRuntimeState>,
    ) -> Result<AttemptStateCas, Self::Error> {
        self.verify_authority()?;
        if next.is_some_and(|state| !state.validates_for_key(key)) {
            self.emit_cas_trace(key, expected, next, false);
            return Err(corrupt("attempt-state-does-not-match-execution-scope"));
        }
        let current = self.load_attempt(key)?;
        if current != expected {
            self.emit_cas_trace(key, expected, next, false);
            return Ok(AttemptStateCas::Conflict {
                current: current.map(Box::new),
            });
        }
        self.advance_retention_state()?;
        let path = self.attempt_path(key);
        match next {
            Some(next) => {
                replace_mutable(&self.authority, &path, &encode_attempt_state(key, next))?
            }
            None => remove_mutable(&self.authority, &path)?,
        }
        self.verify_authority()?;
        self.emit_cas_trace(key, expected, next, true);
        Ok(AttemptStateCas::Advanced)
    }

    fn visit_attempt_states(
        &self,
        visitor: &mut dyn FnMut(AttemptExecutionKey, AttemptRuntimeState),
    ) -> Result<(), Self::Error> {
        self.visit_attempt_records(visitor)
    }

    fn visit_observation_roots(
        &self,
        visitor: &mut dyn FnMut(ObservationId),
    ) -> Result<(), Self::Error> {
        self.visit_attempt_records(&mut |_key, state| {
            if let Some(observation) = state.observation() {
                visitor(observation);
            }
        })
    }

    fn visit_checkpoint_roots(
        &self,
        visitor: &mut dyn FnMut(ExactCheckpointId),
    ) -> Result<(), Self::Error> {
        self.visit_attempt_records(&mut |_key, state| {
            for checkpoint in state.retained_checkpoint_roots().into_iter().flatten() {
                visitor(checkpoint);
            }
        })
    }
}

impl AssignmentRetentionAdmin for DirectoryAssignmentLedger {
    type Error = AssignmentLedgerError;

    fn acquire_retention_fence(
        &mut self,
    ) -> Result<Box<dyn AssignmentRetentionFence<BackendError = Self::Error> + '_>, Self::Error>
    {
        Ok(Box::new(DirectoryAssignmentRetentionFence { ledger: self }))
    }
}

struct DirectoryAssignmentRetentionFence<'a> {
    ledger: &'a mut DirectoryAssignmentLedger,
}

impl AssignmentRetentionFence for DirectoryAssignmentRetentionFence<'_> {
    type BackendError = AssignmentLedgerError;

    fn visit_roots(
        &mut self,
        visitor: &mut dyn FnMut(
            AssignmentRetentionRoot,
        ) -> Result<(), AssignmentRetentionVisitorError>,
    ) -> Result<AssignmentRetentionSummary, AssignmentRetentionInventoryError<Self::BackendError>>
    {
        let mut summary =
            AssignmentRetentionSummary::new(self.ledger.retention_state.digest(), 0, 0, 0, 0);
        let mut visitor_error = None;
        self.ledger
            .visit_attempt_states(&mut |_key, state| {
                if visitor_error.is_none()
                    && let Err(source) = summary.visit(state, visitor)
                {
                    visitor_error = Some(source);
                }
            })
            .map_err(AssignmentRetentionInventoryError::Backend)?;
        if let Some(source) = visitor_error {
            return Err(AssignmentRetentionInventoryError::Visitor(source));
        }
        Ok(summary)
    }

    fn load_attempt(
        &mut self,
        key: AttemptExecutionKey,
    ) -> Result<Option<AttemptRuntimeState>, Self::BackendError> {
        self.ledger.load_attempt(key)
    }

    fn compare_exchange_attempt(
        &mut self,
        key: AttemptExecutionKey,
        expected: Option<AttemptRuntimeState>,
        next: Option<AttemptRuntimeState>,
    ) -> Result<AttemptStateCas, Self::BackendError> {
        self.ledger.compare_exchange_attempt(key, expected, next)
    }
}

/// Maximum retries for an unlocked read-only observer when a concurrent writer
/// atomically replaces a mutable record under an authenticated directory.
pub(super) const MAX_CONCURRENT_READ_RETRIES: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RecordReadMode {
    /// Caller owns the exclusive writer lock; any leaf replacement fails closed.
    WriterLocked,
    /// Unlocked read-only observer; tolerates bounded concurrent atomic leaf
    /// replacement while keeping directory-authority fencing fail-closed.
    ConcurrentReadOnly,
}

fn read_optional_bounded(
    authority: &crate::anchored_fs::AnchoredDirectory,
    path: &Path,
    mode: RecordReadMode,
) -> Result<Option<Vec<u8>>, AssignmentLedgerError> {
    read_optional_with_mode(
        authority,
        path,
        MAX_LEDGER_RECORD_BYTES,
        "record-size",
        mode,
    )
}

pub(super) fn read_optional_with_limit(
    authority: &crate::anchored_fs::AnchoredDirectory,
    path: &Path,
    limit: u64,
    size_reason: &'static str,
) -> Result<Option<Vec<u8>>, AssignmentLedgerError> {
    read_optional_with_mode(
        authority,
        path,
        limit,
        size_reason,
        RecordReadMode::WriterLocked,
    )
}

fn read_optional_with_mode(
    authority: &crate::anchored_fs::AnchoredDirectory,
    path: &Path,
    limit: u64,
    size_reason: &'static str,
    mode: RecordReadMode,
) -> Result<Option<Vec<u8>>, AssignmentLedgerError> {
    read_optional_with_mode_hook(authority, path, limit, size_reason, mode, |_| {})
}

pub(super) fn read_optional_with_mode_hook(
    authority: &crate::anchored_fs::AnchoredDirectory,
    path: &Path,
    limit: u64,
    size_reason: &'static str,
    mode: RecordReadMode,
    mut after_read: impl FnMut(usize),
) -> Result<Option<Vec<u8>>, AssignmentLedgerError> {
    let mut attempt = 0_usize;
    let mut retries_remaining = match mode {
        RecordReadMode::WriterLocked => 0,
        RecordReadMode::ConcurrentReadOnly => MAX_CONCURRENT_READ_RETRIES,
    };

    loop {
        let Some(file) = authority
            .open_regular_optional(path, "open-record")
            .map_err(|source| anchored_ledger_error(source, "open-record"))?
        else {
            return Ok(None);
        };
        let bytes = file
            .read_bounded(limit)
            .map_err(|source| anchored_ledger_error(source, "read-record"))?;
        if bytes.len() as u64 > limit {
            return Err(corrupt(size_reason));
        }

        after_read(attempt);

        match file.verify_path_binding() {
            Ok(()) => {
                authority
                    .verify_path_binding()
                    .map_err(|source| anchored_ledger_error(source, "verify-ledger-root"))?;
                return Ok(Some(bytes));
            }
            Err(source)
                if mode == RecordReadMode::ConcurrentReadOnly
                    && is_concurrent_leaf_change(&source, file.path()) =>
            {
                // Re-authenticate the directory authority before retrying so a
                // replaced ledger root or shard directory fails closed immediately.
                authority.verify_path_binding().map_err(|auth_source| {
                    anchored_ledger_error(auth_source, "verify-ledger-root")
                })?;
                if retries_remaining == 0 {
                    return Err(anchored_ledger_error(source, "verify-record"));
                }
                retries_remaining -= 1;
                attempt = attempt.saturating_add(1);
            }
            Err(source) => return Err(anchored_ledger_error(source, "verify-record")),
        }
    }
}

fn is_concurrent_leaf_change(
    error: &crate::anchored_fs::AnchoredFsError,
    file_path: &Path,
) -> bool {
    match error {
        crate::anchored_fs::AnchoredFsError::Replaced { path } => path == file_path,
        crate::anchored_fs::AnchoredFsError::Io {
            operation: "reopen-file",
            source,
            ..
        } => source.kind() == std::io::ErrorKind::NotFound,
        _ => false,
    }
}

fn publish_immutable(
    authority: &crate::anchored_fs::AnchoredDirectory,
    path: &Path,
    bytes: &[u8],
) -> Result<bool, AssignmentLedgerError> {
    let directory = record_directory(authority, path)?;
    let staging = create_staging(&directory)?;
    staging
        .write_all_sync(bytes)
        .map_err(|source| anchored_ledger_error(source, "write-assignment-staging"))?;
    let published = directory
        .link_file_noreplace(&staging, path, "publish-assignment")
        .map_err(|source| anchored_ledger_error(source, "publish-assignment"))?;
    directory
        .remove_file(&staging, "remove-assignment-staging")
        .map_err(|source| anchored_ledger_error(source, "remove-assignment-staging"))?;
    directory
        .sync()
        .map_err(|source| anchored_ledger_error(source, "sync-record-directory"))?;
    Ok(published)
}

pub(super) fn replace_mutable(
    authority: &crate::anchored_fs::AnchoredDirectory,
    path: &Path,
    bytes: &[u8],
) -> Result<(), AssignmentLedgerError> {
    let directory = record_directory(authority, path)?;
    let staging = create_staging(&directory)?;
    staging
        .write_all_sync(bytes)
        .map_err(|source| anchored_ledger_error(source, "write-attempt-staging"))?;
    directory
        .rename_file(&staging, path, false, "publish-attempt-state")
        .map_err(|source| anchored_ledger_error(source, "publish-attempt-state"))?;
    directory
        .sync()
        .map_err(|source| anchored_ledger_error(source, "sync-record-directory"))
}

fn remove_mutable(
    authority: &crate::anchored_fs::AnchoredDirectory,
    path: &Path,
) -> Result<(), AssignmentLedgerError> {
    authority
        .remove_regular_optional(path, "remove-attempt-state")
        .map_err(|source| anchored_ledger_error(source, "remove-attempt-state"))?;
    authority
        .sync_parent(path, "sync-record-directory")
        .map_err(|source| anchored_ledger_error(source, "sync-record-directory"))
}

fn record_directory(
    authority: &crate::anchored_fs::AnchoredDirectory,
    path: &Path,
) -> Result<crate::anchored_fs::AnchoredDirectory, AssignmentLedgerError> {
    let directory = path
        .parent()
        .ok_or_else(|| corrupt("record-path-has-no-parent"))?;
    authority
        .ensure_directory(directory, "create-record-directory")
        .map_err(|source| anchored_ledger_error(source, "create-record-directory"))
}

fn sync_record_parent(
    authority: &crate::anchored_fs::AnchoredDirectory,
    path: &Path,
) -> Result<(), AssignmentLedgerError> {
    authority
        .sync_parent(path, "sync-record-directory")
        .map_err(|source| anchored_ledger_error(source, "sync-record-directory"))
}

fn create_staging(
    directory: &crate::anchored_fs::AnchoredDirectory,
) -> Result<crate::anchored_fs::AnchoredFile, AssignmentLedgerError> {
    loop {
        let ordinal = STAGING_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = directory
            .path()
            .join(format!(".staging-{}-{ordinal}", std::process::id()));
        match directory.create_new_regular(&path, "create-staging") {
            Ok(file) => return Ok(file),
            Err(crate::anchored_fs::AnchoredFsError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::AlreadyExists =>
            {
                continue;
            }
            Err(source) => return Err(anchored_ledger_error(source, "create-staging")),
        }
    }
}

fn create_directory_durable(path: &Path) -> Result<(), AssignmentLedgerError> {
    if path.as_os_str().is_empty() || path == Path::new(".") {
        return Ok(());
    }
    if path.is_dir() {
        return Ok(());
    }
    let parent = path
        .parent()
        .ok_or_else(|| corrupt("directory-has-no-parent"))?;
    if parent != path {
        create_directory_durable(parent)?;
    }
    match fs::create_dir(path) {
        Ok(()) => sync_directory(parent),
        Err(source) if source.kind() == std::io::ErrorKind::AlreadyExists && path.is_dir() => {
            Ok(())
        }
        Err(source) => Err(io_error("create-directory", path, source)),
    }
}

fn sync_directory(path: &Path) -> Result<(), AssignmentLedgerError> {
    aos_fs::sync_directory(path).map_err(|error| {
        io_error(
            "sync-directory",
            path,
            crate::anchored_fs::fs_error_to_io(error),
        )
    })
}

pub(super) fn encode_hex(bytes: &[u8]) -> String {
    aos_core::digest::encode_hex(bytes)
}

pub(super) fn corrupt(reason: &'static str) -> AssignmentLedgerError {
    AssignmentLedgerError::Corrupt { reason }
}

pub(super) fn io_error(
    operation: &'static str,
    path: &Path,
    source: std::io::Error,
) -> AssignmentLedgerError {
    AssignmentLedgerError::Io {
        operation,
        path: path.to_path_buf(),
        source,
    }
}
