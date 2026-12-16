//! Production run directory preparation, single-writer run locking, and resume state.

use super::*;

#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProductionRunState {
    pub(super) version: u32,
    pub(super) runtime_event_records: u64,
    pub(super) runtime_event_log_bytes: u64,
    pub(super) manifest: ProductionRunManifest,
    pub(super) journal: ProductionLifecycleJournal,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProductionRunLockRecord {
    pub(super) version: u32,
    pub(super) owner: QemuProcessIdentity,
}

pub(super) const PRODUCTION_RUN_LOCK_VERSION: u32 = 1;

pub(super) struct ProductionRunLock {
    pub(super) path: PathBuf,
}

impl Drop for ProductionRunLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub(super) struct ProductionRunDirectory {
    pub(super) path: PathBuf,
    pub(super) _temporary: Option<tempfile::TempDir>,
}

impl ProductionRunDirectory {
    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn temporary() -> Result<Self, std::io::Error> {
        let temporary = tempfile::tempdir()?;
        Ok(Self {
            path: temporary.path().to_path_buf(),
            _temporary: Some(temporary),
        })
    }
}

/// Exact scheduler/evidence boundary exposed after production checkpoint restore.
#[derive(Clone, Debug)]
pub struct ProductionVmLifecycleResumeState {
    pub(super) configuration: Configuration,
    pub(super) event_log: Vec<SchedulerEventLogEntry>,
    pub(super) event_log_base_events: u64,
    pub(super) scheduler_quanta: u64,
    pub(super) scheduler_frontier: VirtualTime,
    pub(super) scheduler_quiescence: SchedulerQuiescence,
    pub(super) terminal_verdict: Option<QuantumTerminalVerdict>,
}

impl ProductionVmLifecycleResumeState {
    /// Binds one complete retained event history to its exact restored boundary.
    ///
    /// `event_log_base_events` records how many earlier events are absent from
    /// `event_log`. Callers that require cumulative attempt evidence must reject
    /// a nonzero value rather than silently treating the retained suffix as the
    /// whole run.
    #[must_use]
    pub fn new(
        configuration: Configuration,
        event_log: Vec<SchedulerEventLogEntry>,
        event_log_base_events: u64,
        scheduler_quanta: u64,
        scheduler_frontier: VirtualTime,
        scheduler_quiescence: SchedulerQuiescence,
        terminal_verdict: Option<QuantumTerminalVerdict>,
    ) -> Self {
        Self {
            configuration,
            event_log,
            event_log_base_events,
            scheduler_quanta,
            scheduler_frontier,
            scheduler_quiescence,
            terminal_verdict,
        }
    }

    /// Returns the absolute scheduler-quantum coordinate at the restored boundary.
    #[must_use]
    pub const fn scheduler_quanta(&self) -> u64 {
        self.scheduler_quanta
    }

    /// Returns the absolute virtual-time coordinate at the restored boundary.
    #[must_use]
    pub const fn scheduler_frontier(&self) -> VirtualTime {
        self.scheduler_frontier
    }

    /// Consumes the state into its exact retained evidence and stop boundary.
    #[must_use]
    pub fn into_parts(
        self,
    ) -> (
        Configuration,
        Vec<SchedulerEventLogEntry>,
        u64,
        u64,
        VirtualTime,
        SchedulerQuiescence,
        Option<QuantumTerminalVerdict>,
    ) {
        (
            self.configuration,
            self.event_log,
            self.event_log_base_events,
            self.scheduler_quanta,
            self.scheduler_frontier,
            self.scheduler_quiescence,
            self.terminal_verdict,
        )
    }
}

// crucible-lint: allow stringly-error -- private run-directory decoding diagnostics are immediately wrapped in LifecycleApiError.
pub(super) fn decode_run_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, String> {
    decode_run_json_bounded(path, 1_048_576)
}

pub(super) fn acquire_production_run_lock(
    scenario_directory: &Path,
) -> Result<ProductionRunLock, LifecycleApiError> {
    let path = scenario_directory.join("active-run.lock");
    let owner = linux_process_identity(std::process::id())
        .map_err(|error| loop_factory_error(format!("identify lifecycle process: {error}")))?
        .ok_or_else(|| loop_factory_error("lifecycle process has no Linux process identity"))?;
    let record = ProductionRunLockRecord {
        version: PRODUCTION_RUN_LOCK_VERSION,
        owner: owner.clone(),
    };
    for _ in 0..2 {
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                let bytes = serde_json::to_vec_pretty(&record).map_err(|error| {
                    loop_factory_error(format!("encode lifecycle run lock: {error}"))
                })?;
                file.write_all(&bytes)
                    .and_then(|()| file.sync_all())
                    .map_err(|error| {
                        loop_factory_error(format!(
                            "persist lifecycle run lock {}: {error}",
                            path.display()
                        ))
                    })?;
                crate::anchored_fs::sync_directory(scenario_directory).map_err(|error| {
                    loop_factory_error(format!("flush lifecycle run-lock directory: {error}"))
                })?;
                return Ok(ProductionRunLock { path });
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let existing = decode_production_run_lock(&path)?;
                let live = linux_process_identity(existing.owner.process_id).map_err(|error| {
                    loop_factory_error(format!("validate lifecycle run-lock owner: {error}"))
                })?;
                if live.as_ref() == Some(&existing.owner) {
                    return Err(loop_factory_error(format!(
                        "scenario already has an active production lifecycle owned by PID {}",
                        existing.owner.process_id
                    )));
                }
                fs::remove_file(&path).map_err(|remove_error| {
                    loop_factory_error(format!(
                        "remove stale lifecycle run lock {}: {remove_error}",
                        path.display()
                    ))
                })?;
            }
            Err(error) => {
                return Err(loop_factory_error(format!(
                    "create lifecycle run lock {}: {error}",
                    path.display()
                )));
            }
        }
    }
    Err(loop_factory_error(
        "lifecycle run-lock acquisition did not converge",
    ))
}

pub(super) fn decode_production_run_lock(
    path: &Path,
) -> Result<ProductionRunLockRecord, LifecycleApiError> {
    let record: ProductionRunLockRecord = decode_run_json(path)
        .map_err(|message| loop_factory_error(format!("invalid run lock: {message}")))?;
    if record.version != PRODUCTION_RUN_LOCK_VERSION {
        return Err(loop_factory_error(format!(
            "unsupported run lock version {}",
            record.version
        )));
    }
    Ok(record)
}

pub(super) fn production_run_directory(
    scenario: &ScenarioDef,
    config: &ProductionVmLifecycleConfig,
    resource_limits: FaultResourceLimits,
) -> Result<
    (
        ProductionRunDirectory,
        ProductionRunManifest,
        ProductionLifecycleJournal,
    ),
    LifecycleApiError,
> {
    let scenario_identity = scenario.id().to_hex();
    // QEMU control channels use filesystem-backed AF_UNIX sockets. Leave room
    // below the caller-provided root for the run, node, role, and socket names
    // while retaining the complete identity in every run manifest. A prefix
    // collision therefore fails closed during manifest validation below.
    let scenario_directory = config.run_state_root.join(&scenario_identity[..32]);
    fs::create_dir_all(&scenario_directory).map_err(|error| {
        loop_factory_error(format!(
            "create durable lifecycle state directory {}: {error}",
            scenario_directory.display()
        ))
    })?;
    let lock = acquire_production_run_lock(&scenario_directory)?;
    let mut run_indexes = Vec::new();
    for entry in fs::read_dir(&scenario_directory)
        .map_err(|error| loop_factory_error(format!("enumerate prior lifecycle runs: {error}")))?
    {
        let entry = entry
            .map_err(|error| loop_factory_error(format!("read prior lifecycle run: {error}")))?;
        if !entry
            .file_type()
            .map_err(|error| loop_factory_error(format!("inspect prior lifecycle run: {error}")))?
            .is_dir()
        {
            continue;
        }
        let name = entry.file_name();
        let Some(index) = name
            .to_str()
            .and_then(|name| name.strip_prefix("run-"))
            .and_then(|index| index.parse::<u64>().ok())
        else {
            continue;
        };
        run_indexes.push((index, entry.path()));
    }
    run_indexes.sort_by_key(|(index, _)| *index);
    let mut live_prior_run = false;
    let mut retained_last_index: Option<u64> = None;
    for (index, directory) in &run_indexes {
        let (mut manifest, mut journal, runtime_event_records, runtime_event_log_bytes) =
            decode_prior_run_state_with_max_bytes(
                directory,
                &scenario_identity,
                resource_limits,
                config.max_run_state_bytes,
            )
            .map_err(durable_run_state_api_error)?;
        let state_path = directory.join(PRODUCTION_RUN_STATE_FILE);
        if !manifest.clean_shutdown {
            let live_owner =
                linux_process_identity(manifest.owner.process_id).map_err(|error| {
                    loop_factory_error(format!("validate lifecycle run owner: {error}"))
                })?;
            if live_owner.as_ref() == Some(&manifest.owner) {
                live_prior_run = true;
                retained_last_index = Some(*index);
                continue;
            }
            for identity in manifest
                .processes
                .values()
                .chain(manifest.staged_processes.values())
            {
                quarantine_orphaned_qemu_process(identity, config.completion_timeout).map_err(
                    |error| {
                        loop_factory_error(format!(
                            "contain prior QEMU process {}: {error}",
                            identity.process_id
                        ))
                    },
                )?;
            }
            journal.phase = ProductionLifecycleJournalPhase::Quarantined;
            manifest.clean_shutdown = true;
            manifest.recovered_after_host_exit = true;
            persist_run_state_atomic(
                &state_path,
                &manifest,
                &journal,
                resource_limits,
                runtime_event_records,
                runtime_event_log_bytes,
            )
            .map_err(durable_run_state_api_error)?;
        }
        checkpoint_recovery::reconcile_abandoned_run_checkpoint_staging(directory)?;
        if manifest.clean_shutdown && !manifest.recovered_after_host_exit {
            fs::remove_dir_all(directory).map_err(|error| {
                loop_factory_error(format!(
                    "prune completed lifecycle run {}: {error}",
                    directory.display()
                ))
            })?;
        } else {
            retained_last_index = Some(*index);
        }
    }
    if !live_prior_run {
        checkpoint_recovery::reconcile_abandoned_checkpoint_store_staging(
            &config.run_state_root,
            scenario.id(),
        )?;
    }
    let next_index = retained_last_index.map_or(Ok(0), |index| {
        index
            .checked_add(1)
            .ok_or_else(|| loop_factory_error("production lifecycle run sequence exhausted"))
    })?;
    let path = scenario_directory.join(format!("run-{next_index:020}"));
    fs::create_dir(&path).map_err(|error| {
        loop_factory_error(format!("create lifecycle run {}: {error}", path.display()))
    })?;
    let manifest = ProductionRunManifest {
        version: 2,
        scenario: scenario_identity,
        owner: linux_process_identity(std::process::id())
            .map_err(|error| loop_factory_error(format!("identify lifecycle owner: {error}")))?
            .ok_or_else(|| loop_factory_error("lifecycle process has no Linux process identity"))?,
        processes: process_owners::ProductionProcessOwners::new(),
        staged_processes: process_owners::ProductionProcessOwners::new(),
        clean_shutdown: false,
        recovered_after_host_exit: false,
    };
    let journal = ProductionLifecycleJournal {
        version: 1,
        transaction: 0,
        phase: ProductionLifecycleJournalPhase::Idle,
        nodes: Vec::new().into(),
        completed_exits: Vec::new().into(),
    };
    persist_run_state_atomic(
        &path.join(PRODUCTION_RUN_STATE_FILE),
        &manifest,
        &journal,
        resource_limits,
        0,
        0,
    )
    .map_err(durable_run_state_api_error)?;
    drop(lock);
    Ok((
        ProductionRunDirectory {
            path,
            _temporary: None,
        },
        manifest,
        journal,
    ))
}

#[cfg(test)]
mod run_lock_schema_tests {
    use super::*;

    #[test]
    fn run_lock_requires_current_version() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("active-run.lock");
        let owner = linux_process_identity(std::process::id())?
            .ok_or_else(|| std::io::Error::other("current process has no identity"))?;
        let current = ProductionRunLockRecord {
            version: PRODUCTION_RUN_LOCK_VERSION,
            owner: owner.clone(),
        };
        fs::write(&path, serde_json::to_vec(&current)?)?;

        let decoded = decode_production_run_lock(&path)?;
        assert_eq!(decoded.version, PRODUCTION_RUN_LOCK_VERSION);
        assert_eq!(decoded.owner, owner);

        let unversioned = serde_json::json!({ "owner": owner.clone() });
        fs::write(&path, serde_json::to_vec(&unversioned)?)?;
        assert!(decode_production_run_lock(&path).is_err());

        let future = serde_json::json!({ "version": 2, "owner": owner });
        fs::write(&path, serde_json::to_vec(&future)?)?;
        assert!(decode_production_run_lock(&path).is_err());

        Ok(())
    }
}
