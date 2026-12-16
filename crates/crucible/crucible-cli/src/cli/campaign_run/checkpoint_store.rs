//! Durable exact-checkpoint store resolution and lookup for `crucible save` and `crucible resume`.

use super::*;

/// Result of checking a durable checkpoint store for a savepoint's exact checkpoint.
pub(crate) enum DurableCheckpointLookup {
    /// The exact checkpoint is present and authenticated for the savepoint's scenario and configuration.
    Available {
        /// Durable checkpoint store root directory.
        #[cfg(test)]
        store_root: PathBuf,
        /// Opened durable exact checkpoint store.
        checkpoints: Arc<ExactCheckpointStore>,
        /// Authenticated exact checkpoint identifier.
        checkpoint_id: crucible_campaign::ExactCheckpointId,
    },
    /// The exact checkpoint is absent or unavailable; caller should emit `notice` and fall back to genesis replay.
    MissingFallback {
        /// Human-readable diagnostic notice explaining why genesis replay is used.
        notice: String,
    },
}

/// Resolves the durable checkpoint store directory for `crucible save`.
///
/// Precedence:
/// 1. Explicit `--checkpoint-store <DIR>`
/// 2. Sibling `<savepoint>.checkpoints/` when `--out <PATH>` is specified
/// 3. `$XDG_CACHE_HOME/crucible/checkpoints/` (or `$HOME/.cache/crucible/checkpoints/`,
///    falling back to `<artifact-dir>/checkpoints/`)
pub(crate) fn resolve_save_checkpoint_store_root(save_plan: &SaveInvocationPlan) -> PathBuf {
    if let Some(explicit) = save_plan.checkpoint_store.as_ref() {
        return explicit.clone();
    }
    match &save_plan.output {
        SaveOutputTarget::Explicit(path) => sibling_checkpoint_store_path(path),
        SaveOutputTarget::ArtifactDir(dir) => {
            xdg_cache_checkpoint_store_root().unwrap_or_else(|| dir.join("checkpoints"))
        }
    }
}

/// Resolves the durable checkpoint store directory for `crucible resume`.
///
/// Precedence:
/// 1. Explicit `--checkpoint-store <DIR>`
/// 2. Sibling `<savepoint>.checkpoints/` if it exists (or when no XDG cache dir exists)
/// 3. `$XDG_CACHE_HOME/crucible/checkpoints/` (or `$HOME/.cache/crucible/checkpoints/`)
pub(crate) fn resolve_resume_checkpoint_store_root(resume_plan: &ResumeInvocationPlan) -> PathBuf {
    if let Some(explicit) = resume_plan.checkpoint_store.as_ref() {
        return explicit.clone();
    }
    if let ResumeSavepointRef::Handle(resolved) = &resume_plan.savepoint {
        let sibling = sibling_checkpoint_store_path(&resolved.path);
        if sibling.is_dir() {
            return sibling;
        }
        return xdg_cache_checkpoint_store_root().unwrap_or(sibling);
    }
    xdg_cache_checkpoint_store_root().unwrap_or_else(|| resume_plan.store_root.join("checkpoints"))
}

/// Computes the default sibling checkpoint store directory `<path>.checkpoints`.
pub(crate) fn sibling_checkpoint_store_path(savepoint_path: &Path) -> PathBuf {
    let mut os_name = savepoint_path.as_os_str().to_os_string();
    os_name.push(".checkpoints");
    PathBuf::from(os_name)
}

fn xdg_cache_checkpoint_store_root() -> Option<PathBuf> {
    if let Some(xdg_cache) = std::env::var_os("XDG_CACHE_HOME")
        && !xdg_cache.is_empty()
    {
        return Some(
            PathBuf::from(xdg_cache)
                .join("crucible")
                .join("checkpoints"),
        );
    }
    std::env::var_os("HOME")
        .filter(|home| !home.is_empty())
        .map(|home| {
            PathBuf::from(home)
                .join(".cache")
                .join("crucible")
                .join("checkpoints")
        })
}

/// Opens (creating if needed) a durable [`ExactCheckpointStore`] backed by `root`.
///
/// # Errors
///
/// Returns [`CliError`] when `root` cannot be created or the checkpoint store
/// rejects the configured disk budget.
pub(crate) fn open_durable_exact_checkpoint_store(
    root: &Path,
    max_disk_bytes: u64,
) -> Result<Arc<ExactCheckpointStore>, CliError> {
    std::fs::create_dir_all(root).map_err(|error| {
        campaign_run_error(
            &format!("create durable exact checkpoint store {}", root.display()),
            error,
        )
    })?;
    let backend: Arc<dyn ImmutableBlobBackend> = Arc::new(DirectoryBlobBackend::new(
        "durable-savepoint-checkpoints",
        root,
    ));
    ExactCheckpointStore::new(backend, max_disk_bytes)
        .map(Arc::new)
        .map_err(|error| campaign_run_error("open durable exact checkpoint store", error))
}

/// Checks whether the savepoint's durable exact checkpoint can be restored directly.
///
/// Never fails with a hard error when a checkpoint is absent (for example,
/// when a portable savepoint handle was copied to another host); instead
/// returns [`DurableCheckpointLookup::MissingFallback`] with an explicit
/// diagnostic notice so `crucible resume` can fall back cleanly to genesis replay.
pub(crate) fn lookup_durable_exact_checkpoint(
    resume_plan: &ResumeInvocationPlan,
    evidence: &ResumeHandleEvidence,
    max_disk_bytes: u64,
) -> DurableCheckpointLookup {
    let Some(checkpoint_id) = evidence.exact_checkpoint else {
        return DurableCheckpointLookup::MissingFallback {
            notice: String::from(
                "crucible: savepoint handle does not carry a durable exact checkpoint id; falling back to genesis replay",
            ),
        };
    };
    let store_root = resolve_resume_checkpoint_store_root(resume_plan);
    if !store_root.is_dir() {
        return DurableCheckpointLookup::MissingFallback {
            notice: format!(
                "crucible: durable checkpoint store {} does not exist for exact checkpoint {checkpoint_id}; falling back to genesis replay",
                store_root.display()
            ),
        };
    }
    let backend: Arc<dyn ImmutableBlobBackend> = Arc::new(DirectoryBlobBackend::new(
        "durable-savepoint-checkpoints",
        &store_root,
    ));
    let checkpoints = match ExactCheckpointStore::new(backend, max_disk_bytes) {
        Ok(store) => Arc::new(store),
        Err(error) => {
            return DurableCheckpointLookup::MissingFallback {
                notice: format!(
                    "crucible: durable checkpoint store {} could not be opened ({error}); falling back to genesis replay",
                    store_root.display()
                ),
            };
        }
    };
    let loaded = match checkpoints.load_attempt_checkpoint(checkpoint_id) {
        Ok(loaded) => loaded,
        Err(error) => {
            return DurableCheckpointLookup::MissingFallback {
                notice: format!(
                    "crucible: exact checkpoint {checkpoint_id} is not available in {} ({error}); falling back to genesis replay",
                    store_root.display()
                ),
            };
        }
    };
    if loaded.root() != checkpoint_id
        || loaded.scenario().bytes != evidence.scenario.id().bytes
        || loaded.configuration().bytes != evidence.configuration.id().bytes
    {
        return DurableCheckpointLookup::MissingFallback {
            notice: format!(
                "crucible: exact checkpoint {checkpoint_id} in {} does not match savepoint scenario/configuration; falling back to genesis replay",
                store_root.display()
            ),
        };
    }
    DurableCheckpointLookup::Available {
        #[cfg(test)]
        store_root,
        checkpoints,
        checkpoint_id,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crucible_campaign::ExactCheckpointId;
    use crucible_daemon::campaign_store_composition::{ContentId, ObjectKind};
    use crucible_daemon::qemu_campaign_lifecycle::run_guarded_default_campaign_test_fixture_with_choice_offer;
    use crucible_daemon::{LinuxQemuAttemptHostConfig, ProductionVmLifecycleConfig};

    #[test]
    fn save_checkpoint_store_root_prefers_explicit_flag_then_sibling_dir() -> Result<(), CliError> {
        let save_args = SaveArgs {
            scenario: Some(String::from("builtin:happy-path.scn")),
            at: Some(SaveAtArg::Quiescence),
            label: Some(String::from("boot")),
            max_virtual_time: None,
            property: None,
            marker: None,
            out: Some(PathBuf::from("/tmp/example/boot.crucible-savepoint")),
            checkpoint_store: Some(PathBuf::from("/tmp/custom-checkpoints")),
            guest_assets: GuestAssetArgs::default(),
            execution_limits: ExecutionLimitsArgs::default(),
        };
        let plan = plan_save_invocation(
            &save_args,
            Path::new("/tmp/store"),
            Path::new("/tmp/artifacts"),
        )?;
        assert_eq!(
            resolve_save_checkpoint_store_root(&plan),
            PathBuf::from("/tmp/custom-checkpoints")
        );

        let sibling_args = SaveArgs {
            checkpoint_store: None,
            ..save_args
        };
        let sibling_plan = plan_save_invocation(
            &sibling_args,
            Path::new("/tmp/store"),
            Path::new("/tmp/artifacts"),
        )?;
        assert_eq!(
            resolve_save_checkpoint_store_root(&sibling_plan),
            PathBuf::from("/tmp/example/boot.crucible-savepoint.checkpoints")
        );
        Ok(())
    }

    #[test]
    fn durable_checkpoint_persists_across_save_and_resume_and_falls_back_cleanly_when_missing()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let temp = tempfile::tempdir()?;
        let store_dir = temp.path().join("durable.checkpoints");
        let checkpoint_fixture =
            crucible_daemon::build_exact_ram_production_checkpoint_codec_fixture(
                &temp.path().join("request-checkpoint-fixture"),
            )?;
        let scenario = checkpoint_fixture.source().clone();
        let scenario_def = scenario.scenario_def();
        let resources = AttemptResourceLimits::new(1, 256 * 1024 * 1024, 1024 * 1024, 16)?;
        let host = LinuxQemuAttemptHostConfig::new(
            "/sys/fs/cgroup/crucible-durable-checkpoint-test",
            "/tmp/crucible-durable-checkpoint-test",
            "durable-checkpoint-test",
            1,
            1,
            65_525,
            65_525,
            16,
            1_024,
            Duration::from_secs(1),
        )?;
        let exact_store =
            open_durable_exact_checkpoint_store(&store_dir, resources.maximum_disk_bytes())?;
        let request = GuardedDefaultCampaignRunRequest::new(
            scenario.clone(),
            scenario_def.seed(),
            "durable-checkpoint-test-engine",
            "durable-checkpoint-test-qemu",
            ProductionVmLifecycleConfig::new(
                "qemu",
                "plugin",
                "kernel",
                "root",
                temp.path().join("run-state"),
            ),
            host,
            resources,
        )
        .with_discovery_stop(StopCondition::Observation(
            ObservationCondition::SchedulerQuiescent,
        ))
        .with_reached_stop_savepoint_capture(Arc::clone(&exact_store));
        let campaign = run_guarded_default_campaign_test_fixture_with_choice_offer(request, false)?;
        let saved = campaign
            .savepoint()
            .ok_or("campaign fixture did not capture a savepoint")?;
        let stored_id: ExactCheckpointId = saved.checkpoint();
        let saved_configuration = campaign.terminal_configuration().clone();
        let saved_checkpoint = recorded_checkpoint_for_configuration(
            &saved_configuration,
            saved.evidence().frontier(),
        )?;
        let replay_closure = campaign.replay_closure().clone();
        assert!(store_dir.is_dir(), "durable store must persist on disk");
        drop(exact_store);

        let evidence = ResumeHandleEvidence {
            scenario_form: scenario,
            scenario: scenario_def,
            schedule: saved_configuration.schedule.clone(),
            configuration: saved_configuration,
            checkpoint: saved_checkpoint.clone(),
            exact_checkpoint: Some(stored_id),
            replay_closure,
            source_observation_proof: None,
            source_observation_evidence: None,
        };
        let mut resume_plan = ResumeInvocationPlan {
            artifact_dir: temp.path().to_path_buf(),
            campaign_deployment: None,
            savepoint: ResumeSavepointRef::CheckpointHash(saved_checkpoint.id),
            store_root: temp.path().join("dag-store"),
            checkpoint_store: Some(store_dir.clone()),
            terminal_condition: RunTerminalCondition::Quiescence,
            max_virtual_time: None,
            max_virtual_time_ticks: None,
            max_quanta: None,
            execution_mode: RunExecutionMode::ToCompletion,
            watch_streams_live_status: false,
            startup_commands: vec![SessionCommandKind::Start, SessionCommandKind::Continue],
            initial_control_commands: vec![SessionCommandKind::Query],
            accepted_interactive_commands: Vec::new(),
            guest_assets: GuestAssetOverrides::default(),
            execution_limits: ExecutionLimitOverrides::default(),
        };

        // Present in durable checkpoint store -> direct restore available.
        match lookup_durable_exact_checkpoint(
            &resume_plan,
            &evidence,
            resources.maximum_disk_bytes(),
        ) {
            DurableCheckpointLookup::Available {
                store_root,
                checkpoint_id,
                ..
            } => {
                assert_eq!(store_root, store_dir);
                assert_eq!(checkpoint_id, stored_id);
            }
            DurableCheckpointLookup::MissingFallback { notice } => {
                panic!("expected durable checkpoint hit, got fallback: {notice}");
            }
        }

        // Moved to another host with empty checkpoint store -> clean fallback with explicit notice.
        let other_host_store = temp.path().join("empty-host.checkpoints");
        std::fs::create_dir_all(&other_host_store)?;
        resume_plan.checkpoint_store = Some(other_host_store);
        match lookup_durable_exact_checkpoint(
            &resume_plan,
            &evidence,
            resources.maximum_disk_bytes(),
        ) {
            DurableCheckpointLookup::Available { .. } => {
                panic!("empty store must not claim checkpoint is available");
            }
            DurableCheckpointLookup::MissingFallback { notice } => {
                assert!(notice.contains("falling back to genesis replay"));
                assert!(notice.contains(&stored_id.to_string()));
            }
        }

        // Absent directory -> clean fallback with explicit notice.
        resume_plan.checkpoint_store = Some(temp.path().join("nonexistent.checkpoints"));
        let fake_id = ExactCheckpointId::try_from(ContentId::for_bytes(
            ObjectKind::ExactManifest,
            5,
            b"absent-checkpoint",
        ))?;
        let missing_evidence = ResumeHandleEvidence {
            exact_checkpoint: Some(fake_id),
            ..evidence
        };
        match lookup_durable_exact_checkpoint(
            &resume_plan,
            &missing_evidence,
            resources.maximum_disk_bytes(),
        ) {
            DurableCheckpointLookup::Available { .. } => {
                panic!("nonexistent store must not claim checkpoint is available");
            }
            DurableCheckpointLookup::MissingFallback { notice } => {
                assert!(notice.contains("falling back to genesis replay"));
                assert!(notice.contains("does not exist"));
            }
        }

        Ok(())
    }
}
