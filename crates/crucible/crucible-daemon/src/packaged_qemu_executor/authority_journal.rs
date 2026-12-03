//! Durable Run Authority Journal persisted outside retired native namespaces.
//!
//! Live operating-system resources (QEMU processes, attempt cgroups, and
//! temporary workspaces) cannot be reclaimed solely by in-process drop guards
//! across a crash or abrupt termination. Storing process ownership only inside
//! ephemeral native namespaces caused prior `run-state.json` records to be
//! retired and deleted unread on restart.
//!
//! This module persists checksummed, atomically committed ownership records in
//! the dedicated non-retired `campaign-run-authority` namespace and reconciles
//! both journaled records and any legacy `run-state.json` files strictly before
//! startup retires ephemeral native namespaces.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crucible_campaign::{DaemonEpoch, ExecutionId};
use crucible_qemu_host::{QemuProcessIdentity, quarantine_orphaned_qemu_process};
use serde::{Deserialize, Serialize};

use super::PACKAGED_NATIVE_NAMESPACES;

/// Non-retired durable namespace holding per-run authority ownership records.
pub const PACKAGED_AUTHORITY_JOURNAL_NAMESPACE: &str = "campaign-run-authority";

const AUTHORITY_RECORD_MAGIC: &[u8] = b"crucible.executor.run-authority-record.v1\0";
const AUTHORITY_RECORD_CHECKSUM_DOMAIN: &str = "crucible.executor.run-authority-record.v1";
const AUTHORITY_RECORD_EXTENSION: &str = "authority";
const MAX_AUTHORITY_RECORD_BYTES: u64 = 256 * 1024;
const MAX_AUTHORITY_RECORDS: usize = 65_536;
const ORPHAN_PROCESS_QUARANTINE_TIMEOUT: Duration = Duration::from_millis(500);

/// Lifecycle state of one durable run-authority ownership record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RunAuthorityState {
    /// The run currently owns live operating-system resources.
    Active,
    /// Every recorded resource was reclaimed cleanly.
    Reaped,
    /// One or more resources could not be reclaimed and remain quarantined.
    Quarantined {
        /// Diagnostic summary of the reclamation failure.
        reason: String,
    },
}

/// Durable ownership record for one attempt's live operating-system resources.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunAuthorityRecord {
    /// Stable filename-safe identifier for this run ownership slot.
    pub run_id: String,
    /// Daemon incarnation that acquired the resources.
    pub daemon_epoch: [u8; 16],
    /// Optional canonical attempt identifier for operational diagnostics.
    pub attempt_id: Option<String>,
    /// Optional local execution identity bytes.
    pub execution: Option<[u8; 16]>,
    /// Recorded Linux cgroup directory owned by the attempt, if any.
    pub cgroup_path: Option<PathBuf>,
    /// Recorded temporary workspace directory owned by the attempt, if any.
    pub workspace_path: Option<PathBuf>,
    /// Live QEMU process identities verified by PID and Linux start time.
    pub processes: Vec<QemuProcessIdentity>,
    /// Current ownership or quarantine state.
    pub state: RunAuthorityState,
}

impl RunAuthorityRecord {
    /// Builds an active authority record for one daemon epoch.
    #[must_use]
    pub fn active(
        run_id: impl Into<String>,
        daemon_epoch: DaemonEpoch,
        attempt_id: Option<String>,
        execution: Option<ExecutionId>,
        cgroup_path: Option<PathBuf>,
        workspace_path: Option<PathBuf>,
        processes: Vec<QemuProcessIdentity>,
    ) -> Self {
        Self {
            run_id: run_id.into(),
            daemon_epoch: daemon_epoch.as_bytes(),
            attempt_id,
            execution: execution.map(ExecutionId::as_bytes),
            cgroup_path,
            workspace_path,
            processes,
            state: RunAuthorityState::Active,
        }
    }

    /// Returns whether this record was written by `epoch`.
    #[must_use]
    pub fn belongs_to_epoch(&self, epoch: DaemonEpoch) -> bool {
        self.daemon_epoch == epoch.as_bytes()
    }
}

/// Summary of startup authority reconciliation performed before namespace retirement.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RunAuthorityReconciliationReport {
    /// Number of prior-epoch journal records inspected and processed.
    pub reconciled_records: usize,
    /// Number of verified orphan processes signaled/reaped.
    pub reaped_processes: usize,
    /// Number of orphaned cgroup directories removed.
    pub removed_cgroups: usize,
    /// Number of orphaned workspace directories removed.
    pub removed_workspaces: usize,
    /// Number of records left quarantined after a reclamation error.
    pub quarantined_records: usize,
    /// Number of legacy `run-state.json` files recovered before namespace retirement.
    pub recovered_legacy_run_states: usize,
}

/// Failure while opening, reading, writing, or reconciling the Run Authority Journal.
#[derive(Debug, thiserror::Error)]
pub enum RunAuthorityJournalError {
    /// The journal directory or a record path was not a valid directory or regular file.
    #[error("invalid run-authority journal path: {path}")]
    InvalidPath {
        /// Offending filesystem path.
        path: PathBuf,
    },
    /// A record identifier contained unsafe or empty path characters.
    #[error("invalid run-authority record identifier `{run_id}`")]
    InvalidRunId {
        /// Rejected identifier string.
        run_id: String,
    },
    /// A stored record failed checksum, magic, size, or schema verification.
    #[error("corrupt run-authority journal record at {path}: {reason}")]
    CorruptRecord {
        /// Path of the corrupt record file.
        path: PathBuf,
        /// Specific verification failure.
        reason: &'static str,
    },
    /// The authority journal contained more records than the startup bound permits.
    #[error("run-authority journal exceeds {maximum} records")]
    TooManyRecords {
        /// Configured hard record ceiling.
        maximum: usize,
    },
    /// Underlying filesystem error.
    #[error("{operation} run-authority journal path {path}: {source}")]
    Io {
        /// Stable filesystem operation label.
        operation: &'static str,
        /// Exact path involved in the operation.
        path: PathBuf,
        /// Underlying operating-system error.
        #[source]
        source: std::io::Error,
    },
}

/// Durable directory-backed store for per-run authority ownership records.
#[derive(Clone, Debug)]
pub struct RunAuthorityJournal {
    root: PathBuf,
}

impl RunAuthorityJournal {
    /// Opens or creates the durable authority journal directory.
    ///
    /// # Errors
    ///
    /// Returns [`RunAuthorityJournalError`] if the path cannot be created, is
    /// not a real directory, or cannot be synchronized.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, RunAuthorityJournalError> {
        let root = root.into();
        fs::create_dir_all(&root).map_err(|source| RunAuthorityJournalError::Io {
            operation: "create",
            path: root.clone(),
            source,
        })?;
        let metadata =
            fs::symlink_metadata(&root).map_err(|source| RunAuthorityJournalError::Io {
                operation: "inspect",
                path: root.clone(),
                source,
            })?;
        if !metadata.file_type().is_dir() {
            return Err(RunAuthorityJournalError::InvalidPath { path: root });
        }
        sync_directory(&root)?;
        if let Some(parent) = root.parent() {
            sync_directory(parent)?;
        }
        Ok(Self { root })
    }

    /// Atomically persists one checksummed authority ownership record.
    ///
    /// # Errors
    ///
    /// Returns [`RunAuthorityJournalError`] when `record.run_id` is invalid,
    /// encoding exceeds the hard size ceiling, or atomic persistence fails.
    pub fn record_live(&self, record: &RunAuthorityRecord) -> Result<(), RunAuthorityJournalError> {
        validate_run_id(&record.run_id)?;
        let encoded = encode_authority_record(record)?;
        let final_path = self.record_path(&record.run_id);
        let staging_path = self.root.join(format!(
            ".{}.{AUTHORITY_RECORD_EXTENSION}.next",
            record.run_id
        ));
        let mut file =
            File::create(&staging_path).map_err(|source| RunAuthorityJournalError::Io {
                operation: "create staging",
                path: staging_path.clone(),
                source,
            })?;
        file.write_all(&encoded)
            .and_then(|()| file.sync_all())
            .map_err(|source| RunAuthorityJournalError::Io {
                operation: "write staging",
                path: staging_path.clone(),
                source,
            })?;
        drop(file);
        fs::rename(&staging_path, &final_path).map_err(|source| RunAuthorityJournalError::Io {
            operation: "commit",
            path: final_path,
            source,
        })?;
        sync_directory(&self.root)
    }

    /// Removes a fully reaped ownership record from the durable journal.
    ///
    /// # Errors
    ///
    /// Returns [`RunAuthorityJournalError`] if removal or directory
    /// synchronization fails.
    pub fn mark_reaped(&self, run_id: &str) -> Result<(), RunAuthorityJournalError> {
        validate_run_id(run_id)?;
        let path = self.record_path(run_id);
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(source) => {
                return Err(RunAuthorityJournalError::Io {
                    operation: "remove",
                    path,
                    source,
                });
            }
        }
        sync_directory(&self.root)
    }

    /// Persists an updated quarantined state for a record whose cleanup failed.
    ///
    /// # Errors
    ///
    /// Returns [`RunAuthorityJournalError`] when the updated record cannot be
    /// committed atomically.
    pub fn mark_quarantined(
        &self,
        record: &RunAuthorityRecord,
        reason: String,
    ) -> Result<(), RunAuthorityJournalError> {
        let mut quarantined = record.clone();
        quarantined.state = RunAuthorityState::Quarantined { reason };
        self.record_live(&quarantined)
    }

    /// Loads every committed ownership record in deterministic sorted order.
    ///
    /// # Errors
    ///
    /// Returns [`RunAuthorityJournalError`] if directory enumeration fails,
    /// the record ceiling is exceeded, or any record is corrupt.
    pub fn load_all(&self) -> Result<Vec<RunAuthorityRecord>, RunAuthorityJournalError> {
        let entries = fs::read_dir(&self.root).map_err(|source| RunAuthorityJournalError::Io {
            operation: "read directory",
            path: self.root.clone(),
            source,
        })?;
        let mut paths = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|source| RunAuthorityJournalError::Io {
                operation: "read directory entry",
                path: self.root.clone(),
                source,
            })?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
                continue;
            };
            if name.starts_with('.') {
                // Clean up leftover staging files from an interrupted commit.
                let _ = fs::remove_file(&path);
                continue;
            }
            if path.extension().and_then(|ext| ext.to_str()) != Some(AUTHORITY_RECORD_EXTENSION) {
                continue;
            }
            paths.push(path);
            if paths.len() > MAX_AUTHORITY_RECORDS {
                return Err(RunAuthorityJournalError::TooManyRecords {
                    maximum: MAX_AUTHORITY_RECORDS,
                });
            }
        }
        paths.sort();
        let mut records = Vec::with_capacity(paths.len());
        for path in paths {
            let metadata =
                fs::symlink_metadata(&path).map_err(|source| RunAuthorityJournalError::Io {
                    operation: "inspect record",
                    path: path.clone(),
                    source,
                })?;
            if !metadata.file_type().is_file() {
                return Err(RunAuthorityJournalError::InvalidPath { path });
            }
            if metadata.len() > MAX_AUTHORITY_RECORD_BYTES {
                return Err(RunAuthorityJournalError::CorruptRecord {
                    path,
                    reason: "record-exceeds-maximum-bytes",
                });
            }
            let bytes = fs::read(&path).map_err(|source| RunAuthorityJournalError::Io {
                operation: "read record",
                path: path.clone(),
                source,
            })?;
            records.push(decode_authority_record(&path, &bytes)?);
        }
        Ok(records)
    }

    fn record_path(&self, run_id: &str) -> PathBuf {
        self.root
            .join(format!("{run_id}.{AUTHORITY_RECORD_EXTENSION}"))
    }
}

/// Host reclamation operations invoked in reverse dependency order during startup.
pub trait RunAuthorityReconciler {
    /// Signals and reaps one verified orphaned QEMU process identity.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic message when the verified process cannot be stopped or reaped.
    fn reap_process(&mut self, identity: &QemuProcessIdentity) -> Result<(), String>;

    /// Removes one orphaned attempt cgroup directory after processes exit.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic message when the cgroup directory cannot be removed.
    fn remove_cgroup(&mut self, path: &Path) -> Result<(), String>;

    /// Removes one orphaned attempt workspace directory after cgroup cleanup.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic message when the workspace directory cannot be removed.
    fn remove_workspace(&mut self, path: &Path) -> Result<(), String>;
}

/// Default production Linux reconciler using verified PID/start-time checks.
#[derive(Default)]
pub struct LinuxRunAuthorityReconciler;

impl RunAuthorityReconciler for LinuxRunAuthorityReconciler {
    fn reap_process(&mut self, identity: &QemuProcessIdentity) -> Result<(), String> {
        quarantine_orphaned_qemu_process(identity, ORPHAN_PROCESS_QUARANTINE_TIMEOUT)
            .map_err(|error| error.to_string())
    }

    fn remove_cgroup(&mut self, path: &Path) -> Result<(), String> {
        match fs::remove_dir(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(format!(
                "remove orphaned cgroup {}: {error}",
                path.display()
            )),
        }
    }

    fn remove_workspace(&mut self, path: &Path) -> Result<(), String> {
        match fs::remove_dir_all(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(format!(
                "remove orphaned workspace {}: {error}",
                path.display()
            )),
        }
    }
}

/// Reconciles durable authority records and legacy `run-state.json` files
/// strictly before startup retires ephemeral native namespaces.
///
/// Reclamation runs in reverse dependency order per record: verified processes
/// first, then attempt cgroups, then temporary workspaces. A record whose
/// reclamation succeeds is removed; a record whose reclamation fails is
/// persisted as [`RunAuthorityState::Quarantined`] so it is never lost.
///
/// # Errors
///
/// Returns [`RunAuthorityJournalError`] if the durable journal directory or any
/// stored record is corrupt or unreadable.
pub fn reconcile_packaged_run_authority<R: RunAuthorityReconciler>(
    run_state_root: &Path,
    current_epoch: DaemonEpoch,
    reconciler: &mut R,
) -> Result<RunAuthorityReconciliationReport, RunAuthorityJournalError> {
    let journal =
        RunAuthorityJournal::open(run_state_root.join(PACKAGED_AUTHORITY_JOURNAL_NAMESPACE))?;
    let mut report = RunAuthorityReconciliationReport::default();

    // Recover any legacy `run-state.json` files inside soon-to-be-retired
    // native namespaces before retirement removes them.
    reconcile_legacy_native_run_states(run_state_root, reconciler, &mut report);

    let records = journal.load_all()?;
    for record in records {
        if record.belongs_to_epoch(current_epoch) {
            continue;
        }
        report.reconciled_records += 1;
        if record.state == RunAuthorityState::Reaped {
            journal.mark_reaped(&record.run_id)?;
            continue;
        }

        let mut failures = Vec::new();
        for process in &record.processes {
            match reconciler.reap_process(process) {
                Ok(()) => report.reaped_processes += 1,
                Err(reason) => failures.push(reason),
            }
        }
        if let Some(cgroup) = record.cgroup_path.as_deref() {
            match reconciler.remove_cgroup(cgroup) {
                Ok(()) => report.removed_cgroups += 1,
                Err(reason) => failures.push(reason),
            }
        }
        if let Some(workspace) = record.workspace_path.as_deref() {
            match reconciler.remove_workspace(workspace) {
                Ok(()) => report.removed_workspaces += 1,
                Err(reason) => failures.push(reason),
            }
        }

        if failures.is_empty() {
            journal.mark_reaped(&record.run_id)?;
        } else {
            journal.mark_quarantined(&record, failures.join("; "))?;
            report.quarantined_records += 1;
        }
    }

    Ok(report)
}

#[derive(Deserialize)]
struct LegacyRunStateSummary {
    manifest: LegacyRunManifestSummary,
}

#[derive(Deserialize)]
struct LegacyRunManifestSummary {
    #[serde(default)]
    processes: std::collections::BTreeMap<String, QemuProcessIdentity>,
    #[serde(default)]
    staged_processes: std::collections::BTreeMap<String, QemuProcessIdentity>,
}

fn reconcile_legacy_native_run_states<R: RunAuthorityReconciler>(
    run_state_root: &Path,
    reconciler: &mut R,
    report: &mut RunAuthorityReconciliationReport,
) {
    for namespace in PACKAGED_NATIVE_NAMESPACES {
        let root = run_state_root.join(namespace);
        let mut stack = vec![root];
        let mut visited = 0usize;
        while let Some(dir) = stack.pop() {
            visited += 1;
            if visited > MAX_AUTHORITY_RECORDS {
                break;
            }
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            let mut child_paths = entries
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .collect::<Vec<_>>();
            child_paths.sort();
            for path in child_paths {
                let Ok(metadata) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if metadata.file_type().is_dir() {
                    stack.push(path);
                } else if metadata.file_type().is_file()
                    && path.file_name().and_then(|name| name.to_str()) == Some("run-state.json")
                    && metadata.len() <= MAX_AUTHORITY_RECORD_BYTES
                    && let Ok(bytes) = fs::read(&path)
                    && let Ok(summary) = serde_json::from_slice::<LegacyRunStateSummary>(&bytes)
                {
                    report.recovered_legacy_run_states += 1;
                    for process in summary
                        .manifest
                        .processes
                        .values()
                        .chain(summary.manifest.staged_processes.values())
                    {
                        if reconciler.reap_process(process).is_ok() {
                            report.reaped_processes += 1;
                        }
                    }
                }
            }
        }
    }
}

fn validate_run_id(run_id: &str) -> Result<(), RunAuthorityJournalError> {
    if run_id.is_empty()
        || run_id.len() > 128
        || !run_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(RunAuthorityJournalError::InvalidRunId {
            run_id: run_id.to_owned(),
        });
    }
    Ok(())
}

fn encode_authority_record(
    record: &RunAuthorityRecord,
) -> Result<Vec<u8>, RunAuthorityJournalError> {
    let body = serde_json::to_vec(record).map_err(|_| RunAuthorityJournalError::CorruptRecord {
        path: PathBuf::from(&record.run_id),
        reason: "serialize-authority-record",
    })?;
    let mut payload = Vec::with_capacity(AUTHORITY_RECORD_MAGIC.len() + body.len());
    payload.extend_from_slice(AUTHORITY_RECORD_MAGIC);
    payload.extend_from_slice(&body);
    let digest = blake3::derive_key(AUTHORITY_RECORD_CHECKSUM_DOMAIN, &payload);
    let mut sealed = Vec::with_capacity(payload.len() + digest.len());
    sealed.extend_from_slice(&payload);
    sealed.extend_from_slice(&digest);
    if u64::try_from(sealed.len()).unwrap_or(u64::MAX) > MAX_AUTHORITY_RECORD_BYTES {
        return Err(RunAuthorityJournalError::CorruptRecord {
            path: PathBuf::from(&record.run_id),
            reason: "record-exceeds-maximum-bytes",
        });
    }
    Ok(sealed)
}

fn decode_authority_record(
    path: &Path,
    bytes: &[u8],
) -> Result<RunAuthorityRecord, RunAuthorityJournalError> {
    if bytes.len() < AUTHORITY_RECORD_MAGIC.len() + 32 {
        return Err(RunAuthorityJournalError::CorruptRecord {
            path: path.to_path_buf(),
            reason: "record-truncated",
        });
    }
    let split = bytes.len() - 32;
    let (payload, checksum) = bytes.split_at(split);
    let expected = blake3::derive_key(AUTHORITY_RECORD_CHECKSUM_DOMAIN, payload);
    if checksum != expected {
        return Err(RunAuthorityJournalError::CorruptRecord {
            path: path.to_path_buf(),
            reason: "checksum-mismatch",
        });
    }
    let Some(body) = payload.strip_prefix(AUTHORITY_RECORD_MAGIC) else {
        return Err(RunAuthorityJournalError::CorruptRecord {
            path: path.to_path_buf(),
            reason: "magic-mismatch",
        });
    };
    let record: RunAuthorityRecord =
        serde_json::from_slice(body).map_err(|_| RunAuthorityJournalError::CorruptRecord {
            path: path.to_path_buf(),
            reason: "invalid-record-json",
        })?;
    validate_run_id(&record.run_id)?;
    Ok(record)
}

fn sync_directory(path: &Path) -> Result<(), RunAuthorityJournalError> {
    let directory = match File::open(path) {
        Ok(directory) => directory,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(RunAuthorityJournalError::Io {
                operation: "open directory for sync",
                path: path.to_path_buf(),
                source,
            });
        }
    };
    directory
        .sync_all()
        .map_err(|source| RunAuthorityJournalError::Io {
            operation: "synchronize directory",
            path: path.to_path_buf(),
            source,
        })
}

#[cfg(test)]
// crucible-lint: allow panic-shortcut -- unit tests use expect for failure localization.
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct RecordingReconciler {
        events: Vec<String>,
        fail_cgroup: bool,
        run_state_dir_to_verify_present: Option<PathBuf>,
    }

    impl RunAuthorityReconciler for RecordingReconciler {
        fn reap_process(&mut self, identity: &QemuProcessIdentity) -> Result<(), String> {
            if let Some(dir) = &self.run_state_dir_to_verify_present {
                assert!(
                    dir.exists(),
                    "native namespace must still exist during pre-retirement reconciliation"
                );
            }
            self.events.push(format!("process:{}", identity.process_id));
            Ok(())
        }

        fn remove_cgroup(&mut self, path: &Path) -> Result<(), String> {
            self.events.push(format!("cgroup:{}", path.display()));
            if self.fail_cgroup {
                return Err(String::from("busy cgroup"));
            }
            Ok(())
        }

        fn remove_workspace(&mut self, path: &Path) -> Result<(), String> {
            self.events.push(format!("workspace:{}", path.display()));
            Ok(())
        }
    }

    fn sample_process(process_id: u32) -> QemuProcessIdentity {
        QemuProcessIdentity {
            process_id,
            start_time_ticks: 42_000 + u64::from(process_id),
            executable: PathBuf::from("/usr/bin/qemu-system-x86_64"),
        }
    }

    #[test]
    fn authority_journal_round_trips_and_rejects_tampered_checksum() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let journal = RunAuthorityJournal::open(tempdir.path().join("authority")).expect("open");
        let epoch = DaemonEpoch::from_bytes([0x11; 16]).expect("epoch");
        let execution = ExecutionId::from_bytes([0x22; 16]).expect("execution");
        let record = RunAuthorityRecord::active(
            "run-001",
            epoch,
            Some(String::from("attempt-1")),
            Some(execution),
            Some(PathBuf::from("/sys/fs/cgroup/crucible/run-001")),
            Some(PathBuf::from("/tmp/crucible-run-001")),
            vec![sample_process(1234)],
        );
        journal.record_live(&record).expect("record live");
        assert_eq!(journal.load_all().expect("load"), vec![record]);

        let file_path = tempdir.path().join("authority").join("run-001.authority");
        let mut bytes = fs::read(&file_path).expect("read raw");
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        fs::write(&file_path, bytes).expect("corrupt raw");
        assert!(matches!(
            journal.load_all(),
            Err(RunAuthorityJournalError::CorruptRecord {
                reason: "checksum-mismatch",
                ..
            })
        ));
    }

    #[test]
    fn startup_reconciles_authority_journal_and_legacy_run_state_before_namespace_retirement() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let run_state_root = tempdir.path();
        let old_epoch = DaemonEpoch::from_bytes([0x31; 16]).expect("old epoch");
        let new_epoch = DaemonEpoch::from_bytes([0x32; 16]).expect("new epoch");

        let journal =
            RunAuthorityJournal::open(run_state_root.join(PACKAGED_AUTHORITY_JOURNAL_NAMESPACE))
                .expect("open authority journal");
        let record = RunAuthorityRecord::active(
            "attempt-alpha",
            old_epoch,
            Some(String::from("alpha")),
            None,
            Some(PathBuf::from("/sys/fs/cgroup/crucible/alpha")),
            Some(PathBuf::from("/var/tmp/crucible/alpha")),
            vec![sample_process(9001)],
        );
        journal.record_live(&record).expect("record active run");

        // Seed a legacy `run-state.json` inside `campaign-workers` to prove it is
        // read and reaped strictly before native namespace retirement removes it.
        let legacy_dir = run_state_root
            .join("campaign-workers")
            .join("worker-000")
            .join("run-0001");
        fs::create_dir_all(&legacy_dir).expect("create legacy worker dir");
        let legacy_json = serde_json::json!({
            "version": 2,
            "manifest": {
                "processes": {
                    "node-a": {
                        "process_id": 8001,
                        "start_time_ticks": 10001,
                        "executable": "/usr/bin/qemu-system-x86_64"
                    }
                },
                "staged_processes": {}
            }
        });
        fs::write(
            legacy_dir.join("run-state.json"),
            serde_json::to_vec(&legacy_json).expect("encode legacy run-state"),
        )
        .expect("write legacy run-state");

        let mut reconciler = RecordingReconciler {
            events: Vec::new(),
            fail_cgroup: false,
            run_state_dir_to_verify_present: Some(legacy_dir.clone()),
        };
        let report = reconcile_packaged_run_authority(run_state_root, new_epoch, &mut reconciler)
            .expect("reconcile authority before retirement");
        assert_eq!(report.reconciled_records, 1);
        assert_eq!(report.recovered_legacy_run_states, 1);
        assert_eq!(report.reaped_processes, 2);
        assert_eq!(report.removed_cgroups, 1);
        assert_eq!(report.removed_workspaces, 1);
        assert_eq!(report.quarantined_records, 0);
        assert_eq!(
            reconciler.events,
            vec![
                String::from("process:8001"),
                String::from("process:9001"),
                String::from("cgroup:/sys/fs/cgroup/crucible/alpha"),
                String::from("workspace:/var/tmp/crucible/alpha"),
            ]
        );
        assert!(journal.load_all().expect("load after reap").is_empty());

        // Only after authority reconciliation completes does namespace retirement run.
        crate::packaged_qemu_executor::reconcile_packaged_native_catalogs(run_state_root)
            .expect("retire native namespaces");
        assert!(!legacy_dir.exists());
        assert!(
            run_state_root
                .join(PACKAGED_AUTHORITY_JOURNAL_NAMESPACE)
                .is_dir(),
            "authority journal namespace must survive native namespace retirement"
        );
    }

    #[test]
    fn failed_reclamation_persists_quarantined_record_until_next_startup_reaps_it() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let run_state_root = tempdir.path();
        let old_epoch = DaemonEpoch::from_bytes([0x41; 16]).expect("old epoch");
        let new_epoch = DaemonEpoch::from_bytes([0x42; 16]).expect("new epoch");

        let journal =
            RunAuthorityJournal::open(run_state_root.join(PACKAGED_AUTHORITY_JOURNAL_NAMESPACE))
                .expect("open authority journal");
        let record = RunAuthorityRecord::active(
            "attempt-beta",
            old_epoch,
            None,
            None,
            Some(PathBuf::from("/sys/fs/cgroup/crucible/beta")),
            None,
            vec![sample_process(9002)],
        );
        journal.record_live(&record).expect("record live");

        let mut failing = RecordingReconciler {
            events: Vec::new(),
            fail_cgroup: true,
            run_state_dir_to_verify_present: None,
        };
        let first_report =
            reconcile_packaged_run_authority(run_state_root, new_epoch, &mut failing)
                .expect("quarantine instead of dropping");
        assert_eq!(first_report.quarantined_records, 1);
        let remaining = journal.load_all().expect("load quarantined");
        assert_eq!(remaining.len(), 1);
        assert_eq!(
            remaining[0].state,
            RunAuthorityState::Quarantined {
                reason: String::from("busy cgroup"),
            }
        );

        let mut succeeding = RecordingReconciler::default();
        let second_report =
            reconcile_packaged_run_authority(run_state_root, new_epoch, &mut succeeding)
                .expect("reap previously quarantined record");
        assert_eq!(second_report.reconciled_records, 1);
        assert_eq!(second_report.quarantined_records, 0);
        assert!(journal.load_all().expect("empty after reap").is_empty());
    }
}
