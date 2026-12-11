//! Attempt-guarded production VM lifecycle factory and host watchdog configuration.

use super::*;

/// Factory that binds one admitted attempt to the guarded production lifecycle.
pub(crate) struct QemuAttemptProductionVmLifecycleFactory<R> {
    config: ProductionVmLifecycleConfig,
    resources: R,
    terminal_checkpoints: Option<Arc<ExactCheckpointStore>>,
    replay_candidate_factory: Option<crate::qemu_lifecycle_launcher::DebugReplayCandidateFactory>,
    continuations: Vec<OwnedQemuAttemptContinuation>,
    authenticated_network_selections: Vec<SelectionDecision>,
}

/// Owned continuation state retained between admission and lifecycle startup.
#[derive(Clone, Debug)]
pub(super) struct OwnedQemuAttemptContinuation {
    pub(super) input: AttemptContinuationInput,
    pub(super) source: Configuration,
}

/// Applies the remaining assignment deadline to one newly constructed QEMU lifecycle.
pub(crate) fn config_for_assignment_host_watchdog(
    config: ProductionVmLifecycleConfig,
    context: &AttemptExecutionContext,
) -> Result<ProductionVmLifecycleConfig, QemuAttemptProductionVmLifecycleError> {
    let Some(remaining) = context.remaining_host_watchdog() else {
        // Campaign advances use virtual bounds. The finite per-operation
        // ceiling remains a polling slice and transport/lifecycle safety bound.
        return Ok(config.with_unbounded_advance_completion());
    };
    if remaining.is_zero() {
        return Err(QemuAttemptProductionVmLifecycleError::HostWatchdogExpired);
    }
    // The campaign's explicit assignment watchdog supersedes the fixed
    // transport fallback. Its separate timer interrupts a child even when
    // many short QEMU awaits would each finish within this initial remainder.
    Ok(config.with_completion_timeout(remaining))
}

impl<R> QemuAttemptProductionVmLifecycleFactory<R> {
    /// Creates a factory from trusted lifecycle configuration and host resources.
    #[must_use]
    pub const fn new(config: ProductionVmLifecycleConfig, resources: R) -> Self {
        Self {
            config,
            resources,
            terminal_checkpoints: None,
            replay_candidate_factory: None,
            continuations: Vec::new(),
            authenticated_network_selections: Vec::new(),
        }
    }

    /// Selects the campaign store for recoverable terminal checkpoint imports.
    #[must_use]
    pub(crate) fn with_terminal_checkpoints(
        mut self,
        checkpoints: Arc<ExactCheckpointStore>,
    ) -> Self {
        self.terminal_checkpoints = Some(checkpoints);
        self
    }

    /// Admits independent guarded replay worlds for interactive debugger sessions.
    #[must_use]
    pub(crate) fn with_replay_candidate_factory(
        mut self,
        factory: crate::qemu_lifecycle_launcher::DebugReplayCandidateFactory,
    ) -> Self {
        self.replay_candidate_factory = Some(factory);
        self
    }
}

impl<R> QemuAttemptProductionVmLifecycleFactory<R>
where
    R: QemuAttemptResourceGuardFactory,
    R::Guard: QemuAttemptProcessResourceGuard + Send + 'static,
{
    pub(crate) fn begin_fresh(
        &mut self,
        scenario: &ScenarioDef,
        source: &ScenarioDefForm,
        context: &AttemptExecutionContext,
    ) -> Result<ProductionVmLifecycleLoop, QemuAttemptProductionVmLifecycleError> {
        self.begin_fresh_with_config(scenario, source, context, self.config.clone())
    }

    /// Builds one resumed lifecycle from an exact promoted version-nine root.
    ///
    /// The campaign root is installed and completely authenticated before the
    /// attempt process guard exists. Only a closure whose every live snapshot
    /// carries source-bound matching replay evidence reaches the guarded
    /// multi-node launcher. Missing or invalid roots never fall back to fresh
    /// construction.
    ///
    /// # Errors
    ///
    /// Returns [`QemuAttemptProductionVmLifecycleError`] when the context/root
    /// basis, scenario, branch prefix, replay evidence, resource contract, or
    /// guarded lifecycle construction is invalid or unavailable.
    pub fn begin_resume(
        &mut self,
        checkpoints: &ExactCheckpointStore,
        checkpoint: ExactCheckpointId,
        basis: QemuExactResumeBasis<'_>,
        context: &AttemptExecutionContext,
    ) -> Result<ProductionVmLifecycleLoop, QemuAttemptProductionVmLifecycleError> {
        validate_exact_resume_request(checkpoint, basis, context)?;
        let QemuExactResumeBasis {
            scenario,
            source,
            initial,
            post_selection,
            signal_fault_replay,
        } = basis;

        let maximum_nodes = source.world().vm_nodes().len();
        if maximum_nodes == 0 || maximum_nodes > MAX_QEMU_ATTEMPT_GENERATION_NODES {
            return Err(QemuAttemptProductionVmLifecycleError::InvalidNodeCount(
                maximum_nodes,
            ));
        }

        let installed = install_attempt_production_resume_checkpoint(
            checkpoints,
            checkpoint,
            source,
            initial,
            post_selection,
            context.cancellation(),
        )
        .map_err(|error| {
            QemuAttemptProductionVmLifecycleError::CheckpointRestore(Box::new(error))
        })?;
        let config = production_lifecycle_config_for_start(
            &self.config,
            source,
            installed.configuration(),
            None,
            &[],
        )?;
        let config = apply_exact_resume_network_fault_replay(
            config,
            initial,
            post_selection,
            installed.configuration(),
            signal_fault_replay,
        )?;
        let config = config_for_assignment_host_watchdog(config, context)?;
        let decoded = installed.into_decoded();
        self.with_attempt_launcher(context, source, maximum_nodes, |launcher| {
            build_production_vm_exact_resume_lifecycle(scenario, source, &config, decoded, launcher)
        })
    }

    /// Builds one resumed interactive savepoint lifecycle from an authenticated
    /// exact version-nine root without requiring campaign replay-oracle promotion.
    ///
    /// Used by `crucible save` → `crucible resume`, where the savepoint handle
    /// directly names a freshly captured exact checkpoint stored locally. Multi-attempt
    /// campaign branch execution continues to use [`Self::begin_resume`], which requires
    /// replay-oracle promotion.
    ///
    /// # Errors
    ///
    /// Returns [`QemuAttemptProductionVmLifecycleError`] when the context/root basis,
    /// scenario, branch prefix, resource contract, or guarded lifecycle construction fails.
    pub(crate) fn begin_resume_interactive_savepoint(
        &mut self,
        checkpoints: &ExactCheckpointStore,
        checkpoint: ExactCheckpointId,
        basis: QemuExactResumeBasis<'_>,
        context: &AttemptExecutionContext,
    ) -> Result<ProductionVmLifecycleLoop, QemuAttemptProductionVmLifecycleError> {
        validate_exact_resume_request(checkpoint, basis, context)?;
        let QemuExactResumeBasis {
            scenario,
            source,
            initial,
            post_selection,
            signal_fault_replay,
        } = basis;

        let maximum_nodes = source.world().vm_nodes().len();
        if maximum_nodes == 0 || maximum_nodes > MAX_QEMU_ATTEMPT_GENERATION_NODES {
            return Err(QemuAttemptProductionVmLifecycleError::InvalidNodeCount(
                maximum_nodes,
            ));
        }

        let installed =
            crate::exact_checkpoint_restore::install_attempt_production_exact_checkpoint(
                checkpoints,
                checkpoint,
                source,
                initial,
                post_selection,
                context.cancellation(),
            )
            .map_err(|error| {
                QemuAttemptProductionVmLifecycleError::CheckpointRestore(Box::new(error))
            })?;
        let config = production_lifecycle_config_for_start(
            &self.config,
            source,
            installed.configuration(),
            None,
            &[],
        )?;
        let config = apply_exact_resume_network_fault_replay(
            config,
            initial,
            post_selection,
            installed.configuration(),
            signal_fault_replay,
        )?;
        let config = config_for_assignment_host_watchdog(config, context)?;
        let decoded = installed.into_decoded().map_err(|error| {
            QemuAttemptProductionVmLifecycleError::CheckpointRestore(Box::new(error))
        })?;
        self.with_attempt_launcher(context, source, maximum_nodes, |launcher| {
            build_production_vm_exact_resume_lifecycle(scenario, source, &config, decoded, launcher)
        })
    }

    /// Authenticates one resume boundary without launching a guest process.
    ///
    /// # Errors
    ///
    /// Returns the same source and semantic validation errors as [`Self::begin_resume`],
    /// or [`QemuAttemptProductionVmLifecycleError::InvalidResumeBoundary`] when
    /// the portable scheduler retains only an event suffix.
    pub fn authenticate_resume_boundary(
        &mut self,
        checkpoints: &ExactCheckpointStore,
        checkpoint: ExactCheckpointId,
        basis: QemuExactResumeBasis<'_>,
        context: &AttemptExecutionContext,
    ) -> Result<
        (
            crate::qemu_campaign_driver::QemuSelectedResumeBoundary,
            ProductionVmExactHotForkSourceBoundary,
        ),
        QemuAttemptProductionVmLifecycleError,
    > {
        validate_exact_resume_request(checkpoint, basis, context)?;
        let QemuExactResumeBasis {
            source,
            initial,
            post_selection,
            ..
        } = basis;

        let boundary = authenticate_attempt_production_resume_boundary(
            checkpoints,
            checkpoint,
            source,
            initial,
            post_selection,
            context.cancellation(),
        )
        .map_err(|error| {
            QemuAttemptProductionVmLifecycleError::CheckpointRestore(Box::new(error))
        })?;
        let scheduler = boundary.scheduler();
        if scheduler.retained_event_log_base_events() != 0 {
            return Err(QemuAttemptProductionVmLifecycleError::InvalidResumeBoundary);
        }
        let proof = QemuSavepointReplayProof::from_reached_boundary(
            boundary.configuration(),
            scheduler.quanta(),
            scheduler.frontier(),
            scheduler.retained_event_log_entries(),
        )
        .map_err(|_| QemuAttemptProductionVmLifecycleError::InvalidResumeBoundary)?;
        let selected = crate::qemu_campaign_driver::QemuSelectedResumeBoundary::new(
            boundary.configuration().clone(),
            proof,
        );
        Ok((selected, boundary.into_hot_fork_source()))
    }

    fn begin_fresh_with_config(
        &mut self,
        scenario: &ScenarioDef,
        source: &ScenarioDefForm,
        context: &AttemptExecutionContext,
        config: ProductionVmLifecycleConfig,
    ) -> Result<ProductionVmLifecycleLoop, QemuAttemptProductionVmLifecycleError> {
        if let Some(checkpoint) = context.resume_checkpoint() {
            return Err(
                QemuAttemptProductionVmLifecycleError::ResumeCheckpointUnsupported(checkpoint),
            );
        }
        if source.scenario_def() != *scenario {
            return Err(QemuAttemptProductionVmLifecycleError::ScenarioIdentityMismatch);
        }
        let maximum_nodes = source.world().vm_nodes().len();
        if maximum_nodes == 0 || maximum_nodes > MAX_QEMU_ATTEMPT_GENERATION_NODES {
            return Err(QemuAttemptProductionVmLifecycleError::InvalidNodeCount(
                maximum_nodes,
            ));
        }

        let config = config_for_assignment_host_watchdog(config, context)?;
        self.with_attempt_launcher(context, source, maximum_nodes, |launcher| {
            build_production_vm_lifecycle_loop_with_launcher(scenario, source, &config, launcher)
        })
    }

    pub(super) fn with_attempt_launcher<T>(
        &mut self,
        context: &AttemptExecutionContext,
        source: &ScenarioDefForm,
        maximum_nodes: usize,
        build: impl FnOnce(
            QemuAttemptProductionVmNodeLauncher<R::Guard>,
        ) -> Result<T, LifecycleApiError>,
    ) -> Result<T, QemuAttemptProductionVmLifecycleError> {
        let process_resources = context
            .process_resources()
            .map_err(QemuAttemptProductionVmLifecycleError::ResourceRefusal)?;
        let selected_checkpoint = context.take_selected_checkpoint();
        let guard = self.resources.begin(
            process_resources,
            context.cancellation().clone(),
            selected_checkpoint,
        );
        let mut guard = match guard {
            Ok(guard) => guard,
            Err(failure) => {
                let (error, selected_checkpoint) = failure.into_parts();
                if let Some(selected_checkpoint) = selected_checkpoint {
                    context.restore_selected_checkpoint(selected_checkpoint);
                }
                return Err(QemuAttemptProductionVmLifecycleError::ResourceInstallation(
                    error,
                ));
            }
        };
        if guard.resource_limits() != process_resources
            || !guard
                .cancellation()
                .same_incarnation(context.cancellation())
        {
            guard
                .finish()
                .map_err(QemuAttemptProductionVmLifecycleError::ResourceContractCleanup)?;
            return Err(QemuAttemptProductionVmLifecycleError::ResourceContractMismatch);
        }

        let owner = QemuAttemptGenerationResourceOwner::new(guard, maximum_nodes)
            .map_err(QemuAttemptProductionVmLifecycleError::Lifecycle)?;
        let mut launcher = QemuAttemptProductionVmNodeLauncher::new(owner);
        if let Some(checkpoints) = &self.terminal_checkpoints {
            launcher = launcher.with_terminal_checkpoint_import(
                Arc::clone(checkpoints),
                source.clone(),
                context.cancellation().clone(),
            );
        }
        if let Some(factory) = &self.replay_candidate_factory {
            launcher = launcher.with_replay_candidate_factory(Arc::clone(factory));
        }
        build(launcher).map_err(QemuAttemptProductionVmLifecycleError::Lifecycle)
    }
}

impl<R> QemuFreshAttemptLifecycleFactory for QemuAttemptProductionVmLifecycleFactory<R>
where
    R: QemuAttemptResourceGuardFactory,
    R::Guard: QemuAttemptProcessResourceGuard + Send + 'static,
{
    type Lifecycle = ProductionVmLifecycleLoop;
    type Error = QemuAttemptProductionVmLifecycleError;

    fn configure_authenticated_start(&mut self, start: &CrucibleResolvedAttemptStart) {
        self.authenticated_network_selections = authenticated_live_network_start_selection(start)
            .into_iter()
            .collect();
    }

    fn configure_attempt_continuations(
        &mut self,
        continuations: &[QemuAttemptContinuation<'_>],
    ) -> bool {
        self.continuations.clear();
        self.continuations
            .extend(
                continuations
                    .iter()
                    .map(|continuation| OwnedQemuAttemptContinuation {
                        input: continuation.input().clone(),
                        source: continuation.source().clone(),
                    }),
            );
        true
    }

    fn start_fresh_lifecycle(
        &mut self,
        scenario: &ScenarioDef,
        source: &ScenarioDefForm,
        start: &Configuration,
        signal_fault_replay: &crucible_engine::SignalFaultCampaignReplayPlan,
        context: &AttemptExecutionContext,
    ) -> Result<Self::Lifecycle, AttemptWorkerFailure<Self::Error>> {
        let config = production_lifecycle_config_for_start(
            &self.config,
            source,
            start,
            Some(signal_fault_replay),
            &std::mem::take(&mut self.authenticated_network_selections),
        )
        .map_err(AttemptWorkerFailure::Terminal)?;
        let config = production_lifecycle_config_for_continuations(config, &self.continuations)
            .map_err(AttemptWorkerFailure::Terminal)?;
        self.begin_fresh_with_config(scenario, source, context, config)
            .map_err(classify_production_lifecycle_failure)
    }
}

fn apply_exact_resume_network_fault_replay(
    config: ProductionVmLifecycleConfig,
    initial: &Configuration,
    post_selection: Option<&Configuration>,
    installed_configuration: &Configuration,
    signal_fault_replay: Option<&crucible_engine::SignalFaultCampaignReplayPlan>,
) -> Result<ProductionVmLifecycleConfig, QemuAttemptProductionVmLifecycleError> {
    let Some(replay) = signal_fault_replay else {
        return Ok(config);
    };
    if replay.network_branches().is_empty() {
        return Ok(config);
    }
    let expected_target = post_selection.unwrap_or(initial);
    if replay.target() != expected_target && replay.target() != installed_configuration {
        return Err(
            QemuAttemptProductionVmLifecycleError::InvalidSignalFaultBranchReplay(String::from(
                "signal-fault replay target differs from the admitted resume configuration",
            )),
        );
    }
    // Signal-fault state is restored directly from the checkpoint's
    // SignalBoundarySnapshot, whereas selected campaign network intervals must
    // be re-supplied on exact restore and verified against the checkpoint's
    // authenticated branch identity.
    let network_only_replay =
        crucible_engine::SignalFaultCampaignReplayPlan::empty(replay.target().clone())
            .with_network_branches(replay.network_branches().to_vec())
            .map_err(|error| {
                QemuAttemptProductionVmLifecycleError::InvalidSignalFaultBranchReplay(
                    error.to_string(),
                )
            })?;
    Ok(config.with_signal_fault_campaign_replay(network_only_replay))
}
