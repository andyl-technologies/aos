//! Runtime construction, restore, replay, and trace access.

use super::*;

impl ProductionFaultRuntime {
    /// Fallibly clones the live production continuation for transactional rollback.
    ///
    /// # Errors
    ///
    /// Returns [`ProductionFaultRuntimeError`] when canonical ledger storage
    /// cannot be reserved for the clone.
    pub fn try_clone(&self) -> Result<Self, ProductionFaultRuntimeError> {
        self.require_usable()?;
        if self.lifecycle_work_in_flight.is_some() || self.lifecycle_release_in_flight.is_some() {
            return Err(ProductionFaultRuntimeError::PendingNodeLifecycleWork);
        }
        let lifecycle_owner_instance = next_lifecycle_owner_instance()?;
        Ok(Self {
            plan_id: self.plan_id,
            resource_limits: self.resource_limits,
            poisoned: false,
            runtime: self.runtime.clone(),
            host: self.host.clone(),
            restored_network_state: self.restored_network_state.clone(),
            emitted_events: self.emitted_events.clone(),
            qemu_issued_actions: self.qemu_issued_actions.try_clone_with(
                |identity| Ok(*identity),
                |action| {
                    try_clone_action(action, || {
                        runtime_clone_allocation(
                            "event_records",
                            self.qemu_issued_actions.len(),
                            self.resource_limits,
                        )
                    })
                },
                || {
                    runtime_clone_allocation(
                        "event_records",
                        self.qemu_issued_actions.len(),
                        self.resource_limits,
                    )
                },
            )?,
            qemu_action_commits: self.qemu_action_commits.try_clone_with(
                |identity| Ok(*identity),
                |commit| Ok(*commit),
                || {
                    runtime_clone_allocation(
                        "event_records",
                        self.qemu_action_commits.len(),
                        self.resource_limits,
                    )
                },
            )?,
            qemu_active_rule_ids: self.qemu_active_rule_ids.try_clone_with(
                |identity| Ok(*identity),
                || {
                    runtime_clone_allocation(
                        "event_records",
                        self.qemu_active_rule_ids.len(),
                        self.resource_limits,
                    )
                },
            )?,
            pending_qemu_observations: self.pending_qemu_observations.clone(),
            pending_qemu_events: self.pending_qemu_events.try_clone_with(
                |node| {
                    try_clone_ledger_node_id(node, || {
                        runtime_clone_allocation(
                            "nodes",
                            self.pending_qemu_events.len(),
                            self.resource_limits,
                        )
                    })
                },
                |events| {
                    try_clone_fault_events(events, || {
                        runtime_clone_allocation(
                            "event_records",
                            self.pending_qemu_events
                                .values()
                                .map(Vec::len)
                                .fold(0_usize, usize::saturating_add),
                            self.resource_limits,
                        )
                    })
                },
                || {
                    runtime_clone_allocation(
                        "nodes",
                        self.pending_qemu_events.len(),
                        self.resource_limits,
                    )
                },
            )?,
            pending_node_lifecycle: self.pending_node_lifecycle.clone(),
            pending_node_boot: self.pending_node_boot.clone(),
            lifecycle_owner_instance,
            lifecycle_work_sequence: self.lifecycle_work_sequence,
            lifecycle_work_in_flight: None,
            lifecycle_release_in_flight: None,
            pending_search_choices: self.pending_search_choices.clone(),
            formal_sink: self.formal_sink.clone(),
        })
    }

    /// Admits a complete plan and creates an empty production continuation.
    ///
    /// # Errors
    ///
    /// Returns [`ProductionFaultRuntimeError`] when graph state or an exact backend
    /// capability required by a nonempty plan cannot be admitted.
    pub fn new(
        plan: FaultSignalPlan,
        artifacts: Option<Arc<dyn SignalArtifactProvider>>,
        boundary: SignalBoundarySnapshot,
        scenario_seed: ContentHash,
        host_manifests: HostFaultAdapterManifests,
        nodes: &QemuNodeSet,
    ) -> Result<Self, ProductionFaultRuntimeError> {
        Self::new_with_search_overrides(
            plan,
            artifacts,
            boundary,
            scenario_seed,
            host_manifests,
            nodes,
            BTreeMap::new(),
        )
    }

    /// Admits a complete plan with concrete finite explorer overrides.
    ///
    /// # Errors
    ///
    /// Returns [`ProductionFaultRuntimeError`] under the same conditions as
    /// [`Self::new`], or when the override set exceeds admitted bounds.
    pub fn new_with_search_overrides(
        plan: FaultSignalPlan,
        artifacts: Option<Arc<dyn SignalArtifactProvider>>,
        boundary: SignalBoundarySnapshot,
        scenario_seed: ContentHash,
        host_manifests: HostFaultAdapterManifests,
        nodes: &QemuNodeSet,
        search_overrides: BTreeMap<SearchChoiceId, SearchOverride>,
    ) -> Result<Self, ProductionFaultRuntimeError> {
        validate_ready_marker_admission(&plan, nodes)?;
        let manifests = production_manifests(nodes, host_manifests)?;
        let plan_id = plan.id();
        let resource_limits = plan.resource_limits();
        let runtime = if plan.programs().is_empty() {
            None
        } else {
            let artifacts =
                artifacts.ok_or(ProductionFaultRuntimeError::MissingArtifactProvider)?;
            Some(OwnedFaultExecutionRuntime::new_with_search_overrides(
                plan,
                artifacts,
                boundary,
                scenario_seed,
                manifests,
                search_overrides,
            )?)
        };
        let lifecycle_owner_instance = next_lifecycle_owner_instance()?;
        Ok(Self {
            plan_id,
            resource_limits,
            poisoned: false,
            runtime,
            host: HostFaultActionSink::new(resource_limits),
            restored_network_state: None,
            emitted_events: Vec::new(),
            qemu_issued_actions: QemuActionMap::new(),
            qemu_action_commits: QemuActionMap::new(),
            qemu_active_rule_ids: QemuActionSet::new(),
            pending_qemu_observations: Vec::new(),
            pending_qemu_events: PendingQemuEventMap::new(),
            pending_node_lifecycle: Vec::new(),
            pending_node_boot: Vec::new(),
            lifecycle_owner_instance,
            lifecycle_work_sequence: 0,
            lifecycle_work_in_flight: None,
            lifecycle_release_in_flight: None,
            pending_search_choices: Vec::new(),
            formal_sink: FormalSinkSlot::none(),
        })
    }

    /// Attaches a zero-perturbation formal-trace observer sink to this runtime.
    ///
    /// The sink is forwarded to every [`ProductionFaultActionSink`] constructed
    /// during boundary and opportunity evaluation and is also used to emit
    /// [`FormalTraceEvent::FaultEngineVmStateEvent`] snapshot/restore markers.
    /// Observer state is excluded from checkpoints and never perturbs
    /// simulation behavior.
    #[must_use]
    pub fn with_formal_sink(mut self, sink: Arc<dyn FormalEventSink>) -> Self {
        self.set_formal_sink(Some(sink));
        self
    }

    /// Replaces or clears the formal-trace observer sink attached to this runtime.
    pub fn set_formal_sink(&mut self, sink: Option<Arc<dyn FormalEventSink>>) {
        if let Some(runtime) = self.runtime.as_mut() {
            runtime.set_formal_sink(sink.clone());
        }
        self.formal_sink.set(sink);
    }

    /// Returns a cloned handle to the formal-trace observer sink attached to
    /// this runtime, if any.
    #[must_use]
    pub fn formal_sink(&self) -> Option<Arc<dyn FormalEventSink>> {
        self.formal_sink.cloned_sink()
    }

    /// Emits [`FormalTraceEvent::FaultEngineVmStateEvent`] (`op: "restore"`)
    /// markers on [`TraceChannel::FAULT_SIGNAL`] for every live node in `nodes`
    /// when a formal sink is attached and enabled.
    pub fn emit_vmstate_restore(&self, nodes: &QemuNodeSet) {
        if !self.formal_sink.is_enabled(TraceChannel::FAULT_SIGNAL) {
            return;
        }
        let mut node_names = nodes
            .node_ids()
            .map(|id| id.name.as_str())
            .collect::<Vec<_>>();
        node_names.sort_unstable();
        let rule_count = self.qemu_active_rule_ids.len();
        for node in node_names {
            self.formal_sink.emit(TraceChannel::FAULT_SIGNAL, || {
                FormalTraceEvent::FaultEngineVmStateEvent {
                    node: node.to_owned(),
                    op: String::from("restore"),
                    active_applying_count: 0,
                    rule_count,
                }
            });
        }
    }

    /// Restores one authenticated production continuation.
    ///
    /// # Errors
    ///
    /// Returns [`ProductionFaultRuntimeError`] when the checkpoint's runtime presence
    /// disagrees with the plan or any runtime identity/capability check fails.
    pub fn restore(
        plan: FaultSignalPlan,
        artifacts: Option<Arc<dyn SignalArtifactProvider>>,
        scenario_seed: ContentHash,
        checkpoint: ProductionFaultRuntimeCheckpoint,
        host_manifests: HostFaultAdapterManifests,
        nodes: &mut QemuNodeSet,
    ) -> Result<Self, ProductionFaultRuntimeError> {
        Self::restore_inner(
            plan,
            artifacts,
            scenario_seed,
            checkpoint,
            host_manifests,
            nodes,
            true,
        )
    }

    /// Restores one authenticated production continuation onto newly forked
    /// hot-fork children whose paused RAM and CPU state were atomically
    /// inherited from the authenticated source template without executing any
    /// guest instructions since `fork()`.
    ///
    /// Unlike [`Self::restore`], this validates the exact live node roster
    /// against `checkpoint.qemu_fingerprints` without re-hashing every byte of
    /// COW-shared guest RAM on each child process.
    ///
    /// # Errors
    ///
    /// Returns [`ProductionFaultRuntimeError`] when the checkpoint's runtime
    /// presence, identity, staging state, capabilities, or live node roster
    /// disagrees with the plan or adopted node set.
    pub fn restore_hot_fork(
        plan: FaultSignalPlan,
        artifacts: Option<Arc<dyn SignalArtifactProvider>>,
        scenario_seed: ContentHash,
        checkpoint: ProductionFaultRuntimeCheckpoint,
        host_manifests: HostFaultAdapterManifests,
        nodes: &mut QemuNodeSet,
    ) -> Result<Self, ProductionFaultRuntimeError> {
        Self::restore_inner(
            plan,
            artifacts,
            scenario_seed,
            checkpoint,
            host_manifests,
            nodes,
            false,
        )
    }

    // crucible-lint: allow rust-allow -- shared restore entrypoint keeps live-fingerprint verification explicit.
    #[allow(clippy::too_many_arguments)]
    fn restore_inner(
        plan: FaultSignalPlan,
        artifacts: Option<Arc<dyn SignalArtifactProvider>>,
        scenario_seed: ContentHash,
        checkpoint: ProductionFaultRuntimeCheckpoint,
        host_manifests: HostFaultAdapterManifests,
        nodes: &mut QemuNodeSet,
        verify_live_fingerprints: bool,
    ) -> Result<Self, ProductionFaultRuntimeError> {
        validate_ready_marker_admission(&plan, nodes)?;
        let manifests = production_manifests(nodes, host_manifests)?;
        let plan_id = plan.id();
        let resource_limits = plan.resource_limits();
        validate_production_record_state(
            &checkpoint.emitted_events,
            &checkpoint.pending_qemu_observations,
            &checkpoint.pending_qemu_events,
            &checkpoint.qemu_issued_actions,
            &checkpoint.qemu_action_commits,
            &checkpoint.qemu_active_rule_ids,
            resource_limits,
        )?;
        validate_pending_qemu_event_sequences(
            &checkpoint.pending_qemu_events,
            checkpoint.qemu_fault_event_sequences.as_ref(),
        )?;
        validate_qemu_action_ledger(
            &checkpoint.qemu_issued_actions,
            &checkpoint.qemu_action_commits,
            &checkpoint.qemu_active_rule_ids,
        )?;
        let current_event_records = production_record_state_usage(
            &checkpoint.emitted_events,
            &checkpoint.pending_qemu_observations,
            &checkpoint.pending_qemu_events,
            &checkpoint.qemu_issued_actions,
            &checkpoint.qemu_action_commits,
            &checkpoint.qemu_active_rule_ids,
            resource_limits,
        )?;
        let remaining_event_records = resource_limits
            .event_records
            .checked_sub(current_event_records)
            .and_then(|remaining| usize::try_from(remaining).ok())
            .ok_or(FaultResourceLimitError::Representation {
                field: "event_records",
                value: current_event_records,
            })?;
        let configured_event_records =
            usize::try_from(resource_limits.event_records).map_err(|_| {
                FaultResourceLimitError::Representation {
                    field: "event_records",
                    value: resource_limits.event_records,
                }
            })?;
        if checkpoint.identity
            != production_checkpoint_identity(
                plan.id(),
                resource_limits,
                checkpoint.runtime.as_ref(),
                &checkpoint.host,
                &checkpoint.qemu_fingerprints,
                &checkpoint.qemu_fault_sequences,
                &checkpoint.qemu_fault_event_sequences,
                &checkpoint.qemu_issued_actions,
                &checkpoint.qemu_action_commits,
                &checkpoint.qemu_active_rule_ids,
                checkpoint.network_state.as_ref(),
                &checkpoint.emitted_events,
                &checkpoint.pending_qemu_observations,
                &checkpoint.pending_qemu_events,
            )?
        {
            return Err(FaultExecutionError::CheckpointPresence.into());
        }
        // Authentication precedes every live-node mutation. A rejected
        // envelope must not change event-staging policy, and a successful
        // restore starts from the same empty occurrence continuation required
        // by capture.
        if nodes.has_pending_fault_events()? {
            return Err(ProductionFaultRuntimeError::PendingQemuFaultEvents);
        }
        nodes.set_fault_event_staging_limit(remaining_event_records, configured_event_records)?;
        if verify_live_fingerprints {
            let observed_qemu_fingerprints = super::checkpoint::qemu_fingerprint_map(
                nodes,
                resource_limits,
                remaining_event_records,
            )?;
            if nodes.has_pending_fault_events()? {
                return Err(ProductionFaultRuntimeError::PendingQemuFaultEvents);
            }
            validate_checkpoint_qemu_fingerprints(
                &checkpoint.qemu_fingerprints,
                &observed_qemu_fingerprints,
            )?;
        } else {
            if nodes.has_pending_fault_events()? {
                return Err(ProductionFaultRuntimeError::PendingQemuFaultEvents);
            }
            validate_checkpoint_qemu_node_roster(&checkpoint.qemu_fingerprints, nodes)?;
        }
        if plan.programs().is_empty() && !checkpoint.host.is_empty() {
            return Err(FaultExecutionError::CheckpointPresence.into());
        }
        checkpoint
            .host
            .validate_mirror(
                &checkpoint
                    .runtime
                    .as_ref()
                    .map_or_else(Default::default, |runtime| {
                        runtime.binding_runtime.active.clone()
                    }),
            )
            .map_err(FaultExecutionError::from)?;
        let qemu_fault_sequences = checkpoint.qemu_fault_sequences;
        let qemu_fault_event_sequences = checkpoint.qemu_fault_event_sequences;
        let qemu_issued_actions = checkpoint.qemu_issued_actions;
        let qemu_action_commits = checkpoint.qemu_action_commits;
        let qemu_active_rule_ids = checkpoint.qemu_active_rule_ids;
        let host = checkpoint.host;
        let restored_network_state = checkpoint.network_state;
        let emitted_events = checkpoint.emitted_events;
        let pending_qemu_observations = checkpoint.pending_qemu_observations;
        let pending_qemu_events = checkpoint.pending_qemu_events;
        let runtime = match (plan.programs().is_empty(), checkpoint.runtime) {
            (true, None) => None,
            (false, Some(checkpoint)) => {
                let artifacts =
                    artifacts.ok_or(ProductionFaultRuntimeError::MissingArtifactProvider)?;
                Some(OwnedFaultExecutionRuntime::restore(
                    plan,
                    artifacts,
                    scenario_seed,
                    manifests,
                    checkpoint,
                )?)
            }
            _ => return Err(FaultExecutionError::CheckpointPresence.into()),
        };
        nodes.restore_ordered_fault_sequences(
            qemu_fault_sequences.as_slice(),
            qemu_fault_event_sequences.as_slice(),
        )?;
        nodes.set_fault_event_staging_limit(remaining_event_records, configured_event_records)?;
        let lifecycle_owner_instance = next_lifecycle_owner_instance()?;
        Ok(Self {
            plan_id,
            resource_limits,
            poisoned: false,
            runtime,
            host: HostFaultActionSink::from_state(host, resource_limits),
            restored_network_state,
            emitted_events,
            qemu_issued_actions,
            qemu_action_commits,
            qemu_active_rule_ids,
            pending_qemu_observations,
            pending_qemu_events,
            pending_node_lifecycle: Vec::new(),
            pending_node_boot: Vec::new(),
            lifecycle_owner_instance,
            lifecycle_work_sequence: 0,
            lifecycle_work_in_flight: None,
            lifecycle_release_in_flight: None,
            pending_search_choices: Vec::new(),
            formal_sink: FormalSinkSlot::none(),
        })
    }

    /// Takes the authenticated network continuation paired with this restore.
    #[must_use]
    pub fn take_restored_network_state(&mut self) -> Option<ProductionNetworkStateCheckpoint> {
        self.restored_network_state.take()
    }

    /// Installs a fresh authoritative replay trace for subsequent live execution.
    ///
    /// # Errors
    ///
    /// Returns [`ProductionFaultRuntimeError`] when the plan is inert or the
    /// trace is malformed, oversized, already consumed, or mode-incompatible.
    pub fn install_replay(
        &mut self,
        trace: ResolvedEffectTrace,
    ) -> Result<(), ProductionFaultRuntimeError> {
        self.runtime
            .as_mut()
            .ok_or(FaultExecutionError::CheckpointPresence)?
            .install_replay(trace)?;
        Ok(())
    }

    /// Requires every installed replay record to have been consumed.
    ///
    /// # Errors
    ///
    /// Returns [`ProductionFaultRuntimeError`] when no trace is installed or
    /// the run stopped before consuming the complete trace.
    pub fn verify_replay_exhausted(&self) -> Result<(), ProductionFaultRuntimeError> {
        self.runtime
            .as_ref()
            .ok_or(FaultExecutionError::CheckpointPresence)?
            .verify_replay_exhausted()?;
        Ok(())
    }

    /// Requires every installed finite search override to be consumed once.
    ///
    /// # Errors
    ///
    /// Returns [`ProductionFaultRuntimeError`] when the plan is inert or an
    /// installed override was never reached.
    pub fn verify_search_overrides_consumed(&self) -> Result<(), ProductionFaultRuntimeError> {
        self.runtime
            .as_ref()
            .ok_or(FaultExecutionError::CheckpointPresence)?
            .verify_search_overrides_consumed()?;
        Ok(())
    }

    /// Reports whether one exact finite search override was consumed.
    #[must_use]
    pub fn search_override_consumed(
        &self,
        choice: SearchChoiceId,
        expected: &SearchOverride,
    ) -> bool {
        self.runtime
            .as_ref()
            .is_some_and(|runtime| runtime.search_override_consumed(choice, expected))
    }

    /// Returns the exact finite search overrides already consumed by execution.
    #[must_use]
    pub fn consumed_search_overrides(&self) -> BTreeMap<SearchChoiceId, SearchOverride> {
        self.runtime.as_ref().map_or_else(
            BTreeMap::new,
            OwnedFaultExecutionRuntime::consumed_search_overrides,
        )
    }

    /// Returns the last committed scheduler cursor recorded by the signal runtime.
    #[must_use]
    pub fn scheduler_cursor(&self) -> Option<FaultSchedulerCursor> {
        self.runtime
            .as_ref()
            .and_then(OwnedFaultExecutionRuntime::scheduler_cursor)
    }

    /// Splices strictly future finite explorer overrides into a live or restored
    /// production fault continuation while keeping consumed overrides intact.
    ///
    /// # Errors
    ///
    /// Returns [`ProductionFaultRuntimeError`] when the runtime is poisoned,
    /// an inert plan receives non-empty overrides, or any override violates
    /// future-only splicing, uniqueness, or resource-limit invariants.
    pub fn install_future_search_overrides(
        &mut self,
        future_overrides: impl IntoIterator<Item = FutureSearchOverride>,
    ) -> Result<(), ProductionFaultRuntimeError> {
        self.require_usable()?;
        let future_overrides: Vec<FutureSearchOverride> = future_overrides.into_iter().collect();
        match self.runtime.as_mut() {
            Some(runtime) => {
                runtime.install_future_search_overrides(future_overrides)?;
                Ok(())
            }
            None if future_overrides.is_empty() => Ok(()),
            None => Err(FaultExecutionError::CheckpointPresence.into()),
        }
    }

    /// Returns every committed production effect as an unconsumed replay trace.
    ///
    /// # Errors
    ///
    /// Returns [`ProductionFaultRuntimeError`] when the plan is inert or the
    /// selected replay mode rejects one of the recorded effects.
    pub fn recorded_trace(
        &self,
        mode: FaultReplayMode,
    ) -> Result<ResolvedEffectTrace, ProductionFaultRuntimeError> {
        Ok(self
            .runtime
            .as_ref()
            .ok_or(FaultExecutionError::CheckpointPresence)?
            .recorded_trace(mode)?)
    }

    /// Returns committed signal-effect usage of the shared resolved-record budget.
    #[must_use]
    pub fn recorded_effect_count(&self) -> u64 {
        self.runtime
            .as_ref()
            .map_or(0, OwnedFaultExecutionRuntime::recorded_effect_count)
    }

    /// Charges campaign-owned committed effects against the shared signal budget.
    pub fn set_external_effect_count(&mut self, count: u64) {
        if let Some(runtime) = self.runtime.as_mut() {
            runtime.set_external_effect_count(count);
        }
    }
}

fn runtime_clone_allocation(
    field: &'static str,
    requested: usize,
    limits: FaultResourceLimits,
) -> ProductionFaultRuntimeError {
    FaultResourceLimitError::Exceeded {
        field,
        current: 0,
        requested: u64::try_from(requested).unwrap_or(u64::MAX),
        configured: limits.configured(field).unwrap_or(0),
        hard: FaultResourceLimits::compiled_maximum()
            .configured(field)
            .unwrap_or(0),
    }
    .into()
}

fn validate_checkpoint_qemu_fingerprints(
    expected: &QemuNodeMap<ContentHash>,
    observed: &QemuNodeMap<ContentHash>,
) -> Result<(), ProductionFaultRuntimeError> {
    if expected.len() == observed.len()
        && expected
            .iter()
            .all(|(node, fingerprint)| observed.get(node) == Some(fingerprint))
    {
        return Ok(());
    }

    let node = expected
        .keys()
        .chain(observed.keys())
        .find(|node| expected.get(*node) != observed.get(*node))
        .cloned()
        .ok_or(FaultExecutionError::CheckpointPresence)?;
    Err(ProductionFaultRuntimeError::QemuFingerprintMismatch {
        expected: expected
            .get(&node)
            .map_or_else(|| String::from("<missing>"), |hash| (*hash).to_hex()),
        observed: observed
            .get(&node)
            .map_or_else(|| String::from("<missing>"), |hash| (*hash).to_hex()),
        node: node.name,
    })
}

fn validate_checkpoint_qemu_node_roster(
    expected: &QemuNodeMap<ContentHash>,
    nodes: &QemuNodeSet,
) -> Result<(), ProductionFaultRuntimeError> {
    if expected.len() == nodes.len() && nodes.node_ids().all(|node| expected.get(node).is_some()) {
        return Ok(());
    }

    if let Some(missing) = expected
        .keys()
        .find(|node| !nodes.node_ids().any(|live| live == *node))
    {
        return Err(ProductionFaultRuntimeError::QemuFingerprintMismatch {
            expected: expected
                .get(missing)
                .map_or_else(|| String::from("<missing>"), |hash| (*hash).to_hex()),
            observed: String::from("<missing>"),
            node: missing.name.clone(),
        });
    }
    if let Some(extra) = nodes.node_ids().find(|node| expected.get(node).is_none()) {
        return Err(ProductionFaultRuntimeError::QemuFingerprintMismatch {
            expected: String::from("<missing>"),
            observed: String::from("<present>"),
            node: extra.name.clone(),
        });
    }
    Err(FaultExecutionError::CheckpointPresence.into())
}
