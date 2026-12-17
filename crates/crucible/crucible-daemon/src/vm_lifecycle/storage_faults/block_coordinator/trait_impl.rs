//! `QemuBlockFaultCoordinator` trait implementation for the production block coordinator.

use super::*;

impl QemuBlockFaultCoordinator for ProductionBlockFaultCoordinator {
    fn apply_boundary_actions(
        &mut self,
        servicer: &mut QemuLiveBlockIoServicer,
        _coordinate: FaultCoordinate,
        evaluation_sequence: u64,
        actions: &[ResolvedBindingAction],
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        let (coupled_node_actions, storage_actions): (Vec<_>, Vec<_>) =
            actions.iter().partition(|action| {
                super::super::quantum_loop::coupled_volatile_cache_loss_target_node(action)
                    .is_some()
            });
        super::fault_implementation::require_storage_actions_implemented(
            storage_actions.iter().copied(),
        )
        .map_err(|error| {
            storage_error(
                "apply storage boundary action",
                format!(
                    "storage action is absent from the production implementation registry: {error}"
                ),
            )
        })?;
        super::fault_implementation::require_node_actions_implemented(
            coupled_node_actions.iter().copied(),
        )
        .map_err(|error| {
            storage_error(
                "apply coupled node-lifecycle volatile-cache loss",
                format!(
                    "node action is absent from the production implementation registry: {error}"
                ),
            )
        })?;
        let matching = actions
            .iter()
            .filter(|action| {
                self.targets_attached_device(&action.target)
                    || super::super::quantum_loop::coupled_volatile_cache_loss_target_node(action)
                        .is_some_and(|node| node.as_str() == self.owner.name)
            })
            .collect::<Vec<_>>();
        let mut staged = servicer
            .storage_fault_state()
            .map_err(|error| storage_error("inspect block boundary state", error))?;
        let mut selected = Vec::new();
        let mut controller_transitions = Vec::new();
        let mut observations = Vec::new();
        let mut power_loss_events = Vec::new();
        for action in matching {
            match action.effect.specification() {
                EffectSpecification::Node(
                    crucible_engine::model::NodeEffectSpecification::Lifecycle {
                        transition:
                            crucible_engine::model::NodeLifecycleTransition::PowerCycle
                            | crucible_engine::model::NodeLifecycleTransition::Crash
                            | crucible_engine::model::NodeLifecycleTransition::PowerOff,
                        coupled_volatile_cache_loss: true,
                        ..
                    },
                ) => {
                    let entry_set_digest = staged.volatile_entries_digest();
                    let durable_frontier_before = staged.actual_durable_frontier();
                    let lost_sequences =
                        super::super::quantum_loop::select_coupled_volatile_cache_loss_sequences(
                            &staged,
                        );
                    staged.lose_volatile(&lost_sequences).map_err(|error| {
                        storage_error("stage coupled volatile-cache loss", error)
                    })?;
                    let durable_frontier_after = staged.actual_durable_frontier();
                    selected.extend(lost_sequences.iter().copied());
                    power_loss_events
                        .push((action.coordinate.virtual_ticks, durable_frontier_after));
                    observations.push(FaultObservation {
                        semantic_version: FAULT_RUNTIME_STATE_VERSION,
                        kind: FaultObservationKind::EffectApplied,
                        coordinate: action.coordinate,
                        binding: Some(action.binding.clone()),
                        target: Some(self.target.clone()),
                        opportunity: action.opportunity,
                        evidence: super::super::quantum_loop::coupled_volatile_cache_loss_evidence(
                            action,
                            &self.target,
                            entry_set_digest,
                            &lost_sequences,
                            durable_frontier_before,
                            durable_frontier_after,
                        ),
                    });
                }
                EffectSpecification::Storage(StorageEffectSpecification::VolatileCacheLoss {
                    ..
                }) => {
                    let resolved = resolve_volatile_cache_loss(
                        &action.target,
                        &staged,
                        self.context,
                        action,
                        VolatileCacheLossReplay::Record,
                    )
                    .map_err(|error| {
                        storage_error("resolve volatile-cache loss boundary", error)
                    })?;
                    staged
                        .lose_volatile(&resolved.selected_sequences)
                        .map_err(|error| storage_error("stage volatile-cache loss", error))?;
                    let durable_frontier_after = staged.actual_durable_frontier();
                    selected.extend(resolved.selected_sequences.iter().copied());
                    power_loss_events
                        .push((action.coordinate.virtual_ticks, durable_frontier_after));
                    observations.push(FaultObservation {
                        semantic_version: FAULT_RUNTIME_STATE_VERSION,
                        kind: FaultObservationKind::EffectApplied,
                        coordinate: action.coordinate,
                        binding: Some(action.binding.clone()),
                        target: Some(action.target.clone()),
                        opportunity: action.opportunity,
                        evidence: volatile_cache_loss_evidence(&resolved),
                    });
                }
                EffectSpecification::Storage(StorageEffectSpecification::ControllerLifecycle {
                    ..
                }) => {
                    let transition = resolve_block_controller_transition(&self.world, action)
                        .map_err(|error| {
                            storage_error("resolve controller lifecycle boundary", error)
                        })?;
                    let boundary_ticks = action.coordinate.virtual_ticks;
                    let _staged_responses = staged
                        .apply_transport_reset(
                            transition
                                .transport_reset(staged.transport_epoch().unwrap_or(0))
                                .map_err(|error| {
                                    storage_error("stage controller lifecycle boundary", error)
                                })?,
                            boundary_ticks,
                        )
                        .map_err(|error| {
                            storage_error("stage controller lifecycle boundary", error)
                        })?;
                    controller_transitions.push((transition.clone(), boundary_ticks));
                    observations.push(FaultObservation {
                        semantic_version: FAULT_RUNTIME_STATE_VERSION,
                        kind: FaultObservationKind::EffectApplied,
                        coordinate: action.coordinate,
                        binding: Some(action.binding.clone()),
                        target: Some(action.target.clone()),
                        opportunity: action.opportunity,
                        evidence: controller_transition_evidence(&transition),
                    });
                }
                EffectSpecification::Storage(_) => {
                    return Err(storage_error(
                        "apply storage boundary action",
                        format!(
                            "storage effect `{}` has no block boundary mutation",
                            action.effect.kind().as_str()
                        ),
                    ));
                }
                _ => {
                    return Err(storage_error(
                        "apply storage boundary action",
                        "non-storage action crossed the block adapter boundary",
                    ));
                }
            }
        }
        if selected.is_empty() && observations.is_empty() {
            return Ok(());
        }
        let mut queued = self.observations.lock().map_err(|_| {
            storage_error(
                "record volatile-cache loss boundary",
                "storage observation queue lock is poisoned",
            )
        })?;
        queued.ensure_capacity(observations.len())?;
        servicer
            .shared_device()
            .apply_storage_boundary_mutations(&selected, &controller_transitions)
            .map_err(|error| storage_error("apply storage boundary mutations", error))?;
        if !selected.is_empty() {
            servicer.record_guest_tape_power_loss();
        }
        if !power_loss_events.is_empty() && self.formal_sink.is_enabled(TraceChannel::DISK_IO) {
            for (virtual_time_ticks, durable_frontier_after) in power_loss_events {
                self.formal_sink.emit(TraceChannel::DISK_IO, || {
                    FormalTraceEvent::disk_power_loss(
                        virtual_time_ticks,
                        self.owner.name.clone(),
                        durable_frontier_after,
                    )
                });
            }
        }
        queued.append(evaluation_sequence, observations)
    }

    fn service_block_io(
        &mut self,
        servicer: &mut QemuLiveBlockIoServicer,
        guest_icount: u64,
    ) -> Result<QemuLiveBlockIoServiceStep, QemuAsyncDriverRuntimeError> {
        let now_ticks = guest_icount;
        let (pending_operations, largest_request) = servicer
            .storage_pending_operation_usage()
            .map_err(|error| storage_error("validate pending block operations", error))?;
        reserve_storage_resource(
            "storage_pending_operations",
            0,
            pending_operations,
            self.resource_limits,
        )?;
        reserve_storage_resource(
            "storage_request_bytes",
            0,
            largest_request,
            self.resource_limits,
        )?;
        let storage_state = servicer
            .storage_fault_state()
            .map_err(|error| storage_error("inspect retained block completions", error))?;
        let recovery_events = self
            .runtime
            .lock()
            .map_err(|_| {
                storage_error(
                    "read storage recovery events",
                    "fault runtime lock is poisoned",
                )
            })?
            .emitted_events()
            .iter()
            .filter(|event| event.coordinate.virtual_ticks <= now_ticks)
            .map(|event| {
                (
                    event.signal.clone(),
                    event.coordinate.virtual_ticks,
                    event.same_coordinate_sequence,
                    event.evidence,
                )
            })
            .collect::<Vec<_>>();
        let mut releases = std::collections::BTreeMap::new();
        for (signal, event_ticks, event_sequence, event_evidence) in recovery_events {
            let signal = crucible_engine::model::FaultObjectId::parse(signal.as_str())
                .map_err(|error| storage_error("resolve storage recovery event", error))?;
            let key = storage_recovery_event_key(&signal);
            for identity in storage_state.retained_recoveries_for(key, event_ticks, event_sequence)
            {
                let retained = storage_state.retained_completion(identity).ok_or_else(|| {
                    storage_error(
                        "select recovered block completion",
                        "retained completion disappeared during selection",
                    )
                })?;
                if event_ticks <= retained.timeout_ticks {
                    releases
                        .entry(identity)
                        .and_modify(
                            |selected: &mut (BlockRetainedRelease, u64, u64, ContentHash)| {
                                if (event_ticks, event_sequence) < (selected.1, selected.2) {
                                    *selected = (
                                        BlockRetainedRelease::Recovery {
                                            event_ticks,
                                            event_sequence,
                                        },
                                        event_ticks,
                                        event_sequence,
                                        event_evidence,
                                    );
                                }
                            },
                        )
                        .or_insert((
                            BlockRetainedRelease::Recovery {
                                event_ticks,
                                event_sequence,
                            },
                            event_ticks,
                            event_sequence,
                            event_evidence,
                        ));
                }
            }
        }
        for identity in storage_state.retained_timeouts_due(now_ticks) {
            let retained = storage_state.retained_completion(identity).ok_or_else(|| {
                storage_error(
                    "select timed-out block completion",
                    "retained completion disappeared during selection",
                )
            })?;
            releases.entry(identity).or_insert_with(|| {
                (
                    BlockRetainedRelease::Timeout,
                    retained.timeout_ticks,
                    0,
                    retained_release_evidence(
                        identity,
                        BlockRetainedRelease::Timeout,
                        retained.timeout_ticks,
                        None,
                    ),
                )
            });
        }
        if !releases.is_empty() {
            let device_releases = releases
                .iter()
                .map(|(identity, (release, _, _, _))| (*identity, *release))
                .collect::<Vec<_>>();
            let release_outcomes = servicer
                .preview_storage_completion_releases(&device_releases)
                .map_err(|error| storage_error("preview retained block completions", error))?;
            let mut cursor = self.cursor.lock().map_err(|_| {
                storage_error(
                    "sequence retained block releases",
                    "production fault evaluation cursor lock is poisoned",
                )
            })?;
            let mut journal = self.observations.lock().map_err(|_| {
                storage_error(
                    "record retained block releases",
                    "storage observation queue lock is poisoned",
                )
            })?;
            let mut staged_cursor = cursor.clone();
            let mut staged_journal = journal.clone();
            let mut batches = Vec::with_capacity(releases.len());
            for ((identity, (release, release_ticks, _release_sequence, cause)), outcome) in
                releases.iter().zip(&release_outcomes)
            {
                if *outcome
                    == crucible_device::block::BlockRetainedReleaseOutcome::PendingPersistence
                {
                    continue;
                }
                let sequence = staged_cursor
                    .next_sequence(*release_ticks)
                    .map_err(|error| storage_error("sequence retained block release", error))?;
                self.ensure_observed_tick(*release_ticks, guest_icount)?;
                batches.push((
                    sequence.journal,
                    FaultObservation {
                        semantic_version: FAULT_RUNTIME_STATE_VERSION,
                        kind: FaultObservationKind::EffectApplied,
                        coordinate: FaultCoordinate {
                            virtual_ticks: *release_ticks,
                            retired_instructions: None,
                        },
                        binding: None,
                        target: Some(self.target.clone()),
                        opportunity: None,
                        evidence: retained_release_evidence(
                            *identity,
                            *release,
                            *release_ticks,
                            Some(*cause),
                        ),
                    },
                ));
            }
            staged_journal.append_batches(batches)?;
            let committed_outcomes = servicer
                .release_storage_completions(&device_releases)
                .map_err(|error| storage_error("release retained block completions", error))?;
            if committed_outcomes != release_outcomes {
                return Err(storage_error(
                    "release retained block completions",
                    "release outcome changed between transactional preview and commit",
                ));
            }
            *cursor = staged_cursor;
            *journal = staged_journal;
        }
        self.record_device_outcomes(servicer, guest_icount)?;
        self.service_array_rebuild(servicer, now_ticks)?;
        let mut aggregate = QemuLiveBlockIoServiceStep::default();
        // Settle any already-admitted opportunity due at or before `now_ticks`
        // (for example, a WRITE/FLUSH that previously paused pre-commit at a
        // Resolve/Persist/Deliver storage choice cutpoint) before admitting a
        // newer request from the ring.
        let had_unsettled_opportunity = servicer
            .next_storage_execution_opportunity(now_ticks)
            .map_err(|error| storage_error("inspect block execution opportunity", error))?
            .is_some()
            || servicer
                .next_storage_persistence_opportunity(now_ticks)
                .map_err(|error| storage_error("inspect block persistence opportunity", error))?
                .is_some()
            || servicer
                .next_storage_delivery_opportunity(now_ticks)
                .map_err(|error| storage_error("inspect block delivery opportunity", error))?
                .is_some();
        if had_unsettled_opportunity {
            self.settle_opportunities(
                servicer,
                guest_icount,
                guest_icount,
                now_ticks,
                &mut aggregate,
            )?;
            if aggregate.choice_pause_icount.is_none() {
                self.verify_post_settlement_invariants(servicer, guest_icount, None)?;
            }
            return Ok(aggregate);
        }
        let mut effective_icount = guest_icount;
        let mut admitted_request_ticks = None;
        match self.admit_head_request(servicer, guest_icount)? {
            AdmitHeadRequestOutcome::Empty => {}
            AdmitHeadRequestOutcome::PausedForChoice(pause_tick) => {
                aggregate.choice_pause_icount = Some(pause_tick);
                return Ok(aggregate);
            }
            AdmitHeadRequestOutcome::Admitted(request_ticks) => {
                // The ring entry proves the guest has reached at least
                // `request_ticks`, even when the host's lock-free `NodeSlot`
                // snapshot predates `current_icount` publication. Clamp settlement
                // up to `request_ticks` so zero-latency resolve/deliver phases
                // cannot defer behind a subsequent request's admit phase.
                effective_icount = effective_icount.max(request_ticks);
                if effective_icount < request_ticks {
                    if let Ok(mut runtime) = self.runtime.lock() {
                        runtime.poison();
                    }
                    return Err(storage_error(
                        "validate block service icount",
                        format!(
                            "effective settlement icount {effective_icount} is behind admitted request icount {request_ticks}"
                        ),
                    ));
                }
                admitted_request_ticks = Some(request_ticks);
                let intake = servicer
                    .process_one_storage_request()
                    .map_err(|error| storage_error("consume coordinated block request", error))?;
                absorb_intake(&mut aggregate, intake)?;
            }
        }
        self.settle_opportunities(
            servicer,
            guest_icount,
            effective_icount,
            effective_icount,
            &mut aggregate,
        )?;
        if aggregate.choice_pause_icount.is_none() {
            self.verify_post_settlement_invariants(
                servicer,
                effective_icount,
                admitted_request_ticks,
            )?;
        }
        Ok(aggregate)
    }
}
