//! Production 9p filesystem fault coordinator and visibility-policy engine.

use super::*;

/// Coordinates one live 9p servicer with the authoritative signal runtime.
pub(in crate::vm_lifecycle) struct ProductionNinepFaultCoordinator {
    pub(super) runtime: Arc<Mutex<ProductionFaultRuntime>>,
    pub(super) cursor: SharedProductionFaultEvaluationCursor,
    pub(super) observations: ProductionStorageObservations,
    pub(super) world: World,
    pub(super) owner: NodeId,
    pub(super) target: ResolvedFaultTarget,
    pub(super) resource_limits: FaultResourceLimits,
}

impl ProductionNinepFaultCoordinator {
    /// Binds one World 9p target to the shared production continuation.
    pub(in crate::vm_lifecycle) fn new(
        runtime: Arc<Mutex<ProductionFaultRuntime>>,
        cursor: SharedProductionFaultEvaluationCursor,
        observations: ProductionStorageObservations,
        world: World,
        owner: NodeId,
        target: ResolvedFaultTarget,
        resource_limits: FaultResourceLimits,
    ) -> Self {
        Self {
            runtime,
            cursor,
            observations,
            world,
            owner,
            target,
            resource_limits,
        }
    }

    fn admit_fault_resource_usage(
        &self,
        servicer: &QemuLive9pIoServicer,
    ) -> Result<crucible_device::ninep::NinepFaultResourceUsage, QemuAsyncDriverRuntimeError> {
        let usage = servicer
            .fault_resource_usage()
            .map_err(|error| storage_error("measure retained 9p ownership", error))?;
        for (field, current) in [
            ("ninep_sessions_per_device", usage.sessions),
            ("ninep_fids_per_session", usage.fids),
            ("ninep_object_versions", usage.object_versions),
        ] {
            reserve_storage_resource(field, 0, current, self.resource_limits)?;
        }
        Ok(usage)
    }

    fn operation(operation: NinepOperation) -> FaultOperation {
        match operation {
            NinepOperation::Read => FaultOperation::StorageRead,
            NinepOperation::Enumerate => FaultOperation::StorageEnumerate,
            NinepOperation::Admit => FaultOperation::StorageAdmit,
            NinepOperation::Flush => FaultOperation::StorageFlush,
            NinepOperation::Complete => FaultOperation::StorageComplete,
            NinepOperation::Write => FaultOperation::StorageWrite,
        }
    }

    fn opportunity(
        &self,
        request: &NinepRequestOpportunity,
        phase: FaultPhase,
        icount: u64,
    ) -> Result<FaultOpportunity, QemuAsyncDriverRuntimeError> {
        FaultOpportunity::new(
            self.target.clone(),
            Self::operation(request.operation),
            phase,
            FaultCoordinate {
                virtual_ticks: icount,
                retired_instructions: None,
            },
            u64::from(request.identity.transport_sequence),
            None,
            OpportunityPayload::StorageRequest {
                request_sequence: u64::from(request.identity.transport_sequence),
                start_byte: None,
                length_bytes: None,
                request_digest: ContentHash {
                    bytes: request.identity.digest,
                },
            },
        )
        .map_err(|error| storage_error("construct 9p fault opportunity", error))
    }

    fn evaluate_phase(
        &mut self,
        opportunity: &FaultOpportunity,
    ) -> Result<EvaluatedStoragePhase, QemuAsyncDriverRuntimeError> {
        let mut cursor = self.cursor.lock().map_err(|_| {
            storage_error(
                "sequence 9p fault opportunity",
                "production fault evaluation cursor lock is poisoned",
            )
        })?;
        let mut cursor_rollback = cursor.begin_rollback();
        let sequence = cursor
            .next_sequence_recorded(opportunity.coordinate().virtual_ticks, &mut cursor_rollback)
            .map_err(|error| storage_error("sequence 9p fault opportunity", error))?;
        let mut runtime = self.runtime.lock().map_err(|_| {
            storage_error(
                "evaluate 9p fault opportunity",
                "production fault runtime lock is poisoned",
            )
        })?;
        let evaluation =
            match runtime.evaluate_host_opportunity(opportunity, sequence.same_coordinate) {
                Ok(evaluation) => evaluation,
                Err(error) => {
                    cursor.rollback(cursor_rollback);
                    return Err(storage_error("evaluate 9p fault opportunity", error));
                }
            };
        let impulses = runtime.drain_host_impulses();
        if impulses.iter().any(|action| {
            action.target != *opportunity.target() || action.phase != opportunity.phase()
        }) {
            runtime.poison();
            return Err(storage_error(
                "evaluate 9p fault opportunity",
                "host impulse escaped its exact 9p target or phase",
            ));
        }
        let mut actions = runtime
            .host_state()
            .matching(opportunity.target(), opportunity.phase())
            .cloned()
            .collect::<Vec<_>>();
        actions.extend(impulses);
        if let Err(error) =
            super::fault_implementation::require_storage_actions_implemented(actions.iter())
        {
            runtime.poison();
            return Err(storage_error(
                "evaluate 9p fault opportunity",
                format!("9p action is absent from the production implementation registry: {error}"),
            ));
        }
        actions.sort_by(|left, right| left.binding.cmp(&right.binding));
        self.observations
            .lock()
            .map_err(|_| {
                storage_error(
                    "record 9p fault observations",
                    "storage observation queue lock is poisoned",
                )
            })?
            .append(sequence.journal, evaluation.observations)?;
        Ok(EvaluatedStoragePhase {
            actions,
            same_coordinate_sequence: sequence.same_coordinate,
            journal_sequence: sequence.journal,
        })
    }

    fn object(
        &self,
        id: &crucible_engine::model::FaultObjectId,
    ) -> Result<NinepObjectVersion, QemuAsyncDriverRuntimeError> {
        let declaration = self
            .world
            .fault_topology()
            .storage_policy_artifact(id)
            .ok_or_else(|| storage_error("resolve 9p object", "object artifact is absent"))?;
        let StoragePolicyArtifactKind::NinePObject(object) = &declaration.artifact else {
            return Err(storage_error(
                "resolve 9p object",
                "referenced artifact is not a 9p object",
            ));
        };
        let version = u32::try_from(object.version)
            .map_err(|_| storage_error("resolve 9p object", "object version exceeds u32"))?;
        Ok(NinepObjectVersion {
            path: object.path.clone(),
            version,
            mode: object.mode,
            data: object.data.clone(),
            deleted: object.deleted,
        })
    }

    fn visibility_policy(
        &self,
        id: &crucible_engine::model::FaultObjectId,
    ) -> Result<NinepVisibilityPolicy, QemuAsyncDriverRuntimeError> {
        let declaration = self
            .world
            .fault_topology()
            .storage_policy_artifact(id)
            .ok_or_else(|| storage_error("resolve 9p visibility", "policy artifact is absent"))?;
        let StoragePolicyArtifactKind::NinePVisibility(policy) = &declaration.artifact else {
            return Err(storage_error(
                "resolve 9p visibility",
                "referenced artifact is not a 9p visibility policy",
            ));
        };
        Ok(NinepVisibilityPolicy {
            scope: match policy.scope {
                StoragePolicyNinePVisibilityScope::Global => NinepVisibilityScope::Global,
                StoragePolicyNinePVisibilityScope::PerSession => NinepVisibilityScope::PerSession,
                StoragePolicyNinePVisibilityScope::WriterImmediate => {
                    NinepVisibilityScope::WriterImmediate
                }
            },
            atomic_metadata_and_data: policy.atomic_metadata_and_data,
            retain_deleted_objects: policy.retain_deleted_objects,
        })
    }

    pub(super) fn resolve_result(
        &self,
        request: &NinepRequestOpportunity,
        actions: &[ResolvedBindingAction],
    ) -> Result<NinepResultDirective, QemuAsyncDriverRuntimeError> {
        let operation = Self::operation(request.operation);
        let mut selected = NinepResultDirective::Normal;
        for action in actions {
            let EffectSpecification::Storage(StorageEffectSpecification::NinePResult {
                operations,
                kind,
                errno,
                version,
                object,
            }) = action.effect.specification()
            else {
                return Err(storage_error(
                    "resolve 9p result",
                    "non-result effect crossed the 9p resolve phase",
                ));
            };
            if !operations.contains(operation) {
                continue;
            }
            let candidate = match kind {
                NinePResultKind::Errno => {
                    let errno = errno.filter(|errno| *errno > 0).ok_or_else(|| {
                        storage_error("resolve 9p result", "errno is not positive")
                    })?;
                    NinepResultDirective::Errno(
                        u32::try_from(errno)
                            .map_err(|_| storage_error("resolve 9p result", "errno exceeds u32"))?,
                    )
                }
                NinePResultKind::Stale => {
                    NinepResultDirective::Stale(self.object(version.as_ref().ok_or_else(
                        || storage_error("resolve 9p result", "stale object is absent"),
                    )?)?)
                }
                NinePResultKind::Misdirected => {
                    NinepResultDirective::Misdirected(self.object(object.as_ref().ok_or_else(
                        || storage_error("resolve 9p result", "misdirected object is absent"),
                    )?)?)
                }
            };
            if matches!(candidate, NinepResultDirective::Errno(_))
                || !matches!(selected, NinepResultDirective::Errno(_))
            {
                selected = candidate;
            }
        }
        Ok(selected)
    }

    pub(super) fn apply_visibility(
        &self,
        servicer: &mut QemuLive9pIoServicer,
        actions: &[ResolvedBindingAction],
    ) -> Result<Vec<FaultObservation>, QemuAsyncDriverRuntimeError> {
        let mut observations = Vec::new();
        for action in actions {
            let EffectSpecification::Storage(StorageEffectSpecification::NinePVisibility {
                update,
                delay_nanos,
                visibility_event,
                visibility_policy,
            }) = action.effect.specification()
            else {
                return Err(storage_error(
                    "apply 9p visibility",
                    "non-visibility effect crossed a 9p visibility phase",
                ));
            };
            let release = match (delay_nanos, visibility_event) {
                (Some(delay), None) => {
                    let delay_ticks = crucible_device::ns_to_tick(delay.get())
                        .map_err(|error| storage_error("apply 9p visibility", error))?;
                    let release_tick = action
                        .coordinate
                        .virtual_ticks
                        .checked_add(delay_ticks)
                        .ok_or_else(|| {
                            storage_error("apply 9p visibility", "visibility deadline overflow")
                        })?;
                    NinepVisibilityRelease::AtTicks(release_tick)
                }
                (None, Some(event)) => {
                    NinepVisibilityRelease::OnEvent(storage_recovery_event_key(event))
                }
                _ => {
                    return Err(storage_error(
                        "apply 9p visibility",
                        "visibility release is not exclusive",
                    ));
                }
            };
            let update_id = ContentHash::from_canonical_material(
                "crucible.ninep.visibility-update.v1",
                &format!(
                    "action={}\nupdate={}",
                    action.committed_state_id().to_hex(),
                    update.as_str()
                ),
            );
            let object = self.object(update)?;
            let policy = self.visibility_policy(visibility_policy)?;
            let data_lag_nanos = self.visibility_data_lag(visibility_policy)?;
            let usage = self.admit_fault_resource_usage(servicer)?;
            let requested = u64::from(!servicer.contains_visibility_update(&update_id.bytes));
            reserve_storage_resource(
                "ninep_object_versions",
                usage.object_versions,
                requested,
                self.resource_limits,
            )?;
            let sequence = servicer
                .commit_visibility_update(
                    update_id.bytes,
                    object.clone(),
                    policy,
                    release,
                    data_lag_nanos,
                )
                .map_err(|error| storage_error("apply 9p visibility", error))?;
            observations.push(FaultObservation {
                semantic_version: FAULT_RUNTIME_STATE_VERSION,
                kind: FaultObservationKind::EffectApplied,
                coordinate: action.coordinate,
                binding: Some(action.binding.clone()),
                target: Some(action.target.clone()),
                opportunity: action.opportunity,
                evidence: ninep_visibility_evidence(
                    action,
                    update_id,
                    sequence,
                    &object,
                    policy,
                    release,
                    data_lag_nanos,
                    servicer.visibility_session(),
                    servicer.visibility_state(),
                ),
            });
        }
        Ok(observations)
    }

    fn observed_visibility_events(
        &self,
        now_ticks: u64,
    ) -> Result<std::collections::BTreeMap<[u8; 32], u64>, QemuAsyncDriverRuntimeError> {
        self.runtime
            .lock()
            .map_err(|_| {
                storage_error(
                    "read 9p visibility events",
                    "fault runtime lock is poisoned",
                )
            })?
            .emitted_events()
            .iter()
            .filter(|event| event.coordinate.virtual_ticks <= now_ticks)
            .map(|event| {
                crucible_engine::model::FaultObjectId::parse(event.signal.as_str())
                    .map(|id| {
                        (
                            storage_recovery_event_key(&id),
                            event.coordinate.virtual_ticks,
                        )
                    })
                    .map_err(|error| storage_error("read 9p visibility events", error))
            })
            .collect()
    }

    fn advance_visibility(
        &self,
        servicer: &mut QemuLive9pIoServicer,
        now_ticks: u64,
        events: &BTreeMap<[u8; 32], u64>,
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        let session = servicer.visibility_session();
        let before = servicer.visibility_state().visible_frontier(session);
        let after = servicer
            .advance_visibility(now_ticks, events)
            .map_err(|error| storage_error("advance 9p visibility", error))?;
        if before == after {
            return Ok(());
        }
        let mut sequences = std::collections::BTreeSet::new();
        sequences.extend(before.0..after.0);
        sequences.extend(before.1..after.1);
        let updates = sequences
            .into_iter()
            .flat_map(|sequence| {
                servicer
                    .visibility_state()
                    .updates_between(sequence, sequence.saturating_add(1))
            })
            .collect::<Vec<_>>();
        let evidence = ninep_visibility_advance_evidence(
            session,
            before,
            after,
            now_ticks,
            events,
            &updates,
            servicer.visibility_state(),
        );
        let mut cursor = self.cursor.lock().map_err(|_| {
            storage_error(
                "sequence 9p visibility advancement",
                "production fault evaluation cursor lock is poisoned",
            )
        })?;
        let mut cursor_rollback = cursor.begin_rollback();
        let sequence = cursor
            .next_sequence_recorded(now_ticks, &mut cursor_rollback)
            .map_err(|error| storage_error("sequence 9p visibility advancement", error))?;
        let observation = FaultObservation {
            semantic_version: FAULT_RUNTIME_STATE_VERSION,
            kind: FaultObservationKind::EffectApplied,
            coordinate: FaultCoordinate {
                virtual_ticks: now_ticks,
                retired_instructions: None,
            },
            binding: None,
            target: Some(self.target.clone()),
            opportunity: None,
            evidence,
        };
        if let Err(error) = self
            .observations
            .lock()
            .map_err(|_| storage_error("record 9p visibility advancement", "journal is poisoned"))?
            .append(sequence.journal, vec![observation])
        {
            cursor.rollback(cursor_rollback);
            return Err(error);
        }
        Ok(())
    }

    fn visibility_data_lag(
        &self,
        id: &crucible_engine::model::FaultObjectId,
    ) -> Result<u64, QemuAsyncDriverRuntimeError> {
        let declaration = self
            .world
            .fault_topology()
            .storage_policy_artifact(id)
            .ok_or_else(|| storage_error("resolve 9p visibility", "policy artifact is absent"))?;
        let StoragePolicyArtifactKind::NinePVisibility(policy) = &declaration.artifact else {
            return Err(storage_error(
                "resolve 9p visibility",
                "referenced artifact is not a 9p visibility policy",
            ));
        };
        Ok(policy
            .data_visibility_lag_nanos
            .map(crucible_engine::model::PositiveU64::get)
            .unwrap_or_default())
    }

    fn service_ninep_io_transaction(
        &mut self,
        servicer: &mut QemuLive9pIoServicer,
        guest_icount: u64,
        shared_commit_started: &mut bool,
    ) -> Result<QemuLive9pIoServiceStep, QemuAsyncDriverRuntimeError> {
        self.admit_fault_resource_usage(servicer)?;
        let (pending_operations, largest_request) = servicer
            .pending_fault_operation_usage()
            .map_err(|error| storage_error("validate pending 9p operations", error))?;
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
        let mut result = QemuLive9pIoServiceStep {
            next_completion_icount: servicer.next_completion_icount(),
            ..QemuLive9pIoServiceStep::default()
        };
        let due = servicer.due_fault_opportunities(guest_icount);
        for (completion_icount, request) in &due {
            // Advance visibility only to each due completion's exact deterministic
            // coordinate rather than wall-clock-polled `guest_icount`.
            let events = self.observed_visibility_events(*completion_icount)?;
            self.advance_visibility(servicer, *completion_icount, &events)?;
            let visibility = self.evaluate_phase(&self.opportunity(
                request,
                FaultPhase::Visibility,
                *completion_icount,
            )?)?;
            let applied = self.apply_visibility(servicer, &visibility.actions)?;
            self.observations
                .lock()
                .map_err(|_| storage_error("record 9p visibility", "journal is poisoned"))?
                .append(visibility.journal_sequence, applied)?;
            let deliver = self.evaluate_phase(&self.opportunity(
                request,
                FaultPhase::Deliver,
                *completion_icount,
            )?)?;
            let applied = self.apply_visibility(servicer, &deliver.actions)?;
            self.observations
                .lock()
                .map_err(|_| storage_error("record 9p delivery", "journal is poisoned"))?
                .append(deliver.journal_sequence, applied)?;
            servicer
                .authorize_fault_opportunities(
                    guest_icount,
                    &[(*completion_icount, request.identity)],
                )
                .map_err(|error| storage_error("authorize 9p delivery", error))?;
        }
        if servicer.has_authorized_due(guest_icount) {
            let (delivered, completed_ticks) =
                match servicer.deliver_due_with_completions(guest_icount) {
                    Ok(delivered) => delivered,
                    Err(failure) => {
                        *shared_commit_started = failure.shared_transition_started;
                        return Err(storage_error(
                            "deliver coordinated 9p replies",
                            failure.source,
                        ));
                    }
                };
            *shared_commit_started = delivered.delivered > 0;
            if !completed_ticks.is_empty() {
                self.observations
                    .lock()
                    .map_err(|_| storage_error("record 9p I/O completions", "journal is poisoned"))?
                    .append_io_completions(completed_ticks.into_iter().map(|completion_ticks| {
                        PendingIoCompletion {
                            completion_ticks,
                            node: self.owner.clone(),
                            kind: crucible_engine::IoEventKind::NineP,
                        }
                    }))?;
            }
            result.delivered = delivered.delivered;
            result.next_completion_icount = delivered.next_completion_icount;
            return Ok(result);
        }

        if let Some(pin) = servicer
            .pin_next_request()
            .map_err(|error| storage_error("pin 9p request", error))?
        {
            // Advance visibility only to this request's deterministic submission
            // coordinate so releases between submission and host poll cannot race.
            let request_ticks = pin.opportunity.request_icount;
            let events = self.observed_visibility_events(request_ticks)?;
            self.advance_visibility(servicer, request_ticks, &events)?;
            let request_bytes = u64::try_from(pin.opportunity.frame.len()).map_err(|_| {
                storage_resource_error(
                    FaultResourceLimitError::Representation {
                        field: "storage_request_bytes",
                        value: u64::MAX,
                    },
                    self.resource_limits,
                )
            })?;
            reserve_storage_resource(
                "storage_request_bytes",
                0,
                request_bytes,
                self.resource_limits,
            )?;
            reserve_storage_resource(
                "storage_pending_operations",
                pending_operations,
                1,
                self.resource_limits,
            )?;
            let resolve = self.evaluate_phase(&self.opportunity(
                &pin.opportunity,
                FaultPhase::Resolve,
                pin.opportunity.request_icount,
            )?)?;
            let selected = self.resolve_result(&pin.opportunity, &resolve.actions)?;
            let object_result = matches!(
                &selected,
                NinepResultDirective::Stale(_) | NinepResultDirective::Misdirected(_)
            );
            let usage = self.admit_fault_resource_usage(servicer)?;
            reserve_storage_resource(
                "ninep_sessions_per_device",
                usage.sessions,
                servicer.potential_session_growth(&pin.opportunity.frame),
                self.resource_limits,
            )?;
            reserve_storage_resource(
                "ninep_fids_per_session",
                usage.fids,
                servicer.potential_fid_growth(&pin.opportunity.frame, object_result),
                self.resource_limits,
            )?;
            reserve_storage_resource(
                "ninep_object_versions",
                usage.object_versions,
                u64::from(object_result),
                self.resource_limits,
            )?;
            servicer
                .install_fault_directive(
                    pin.opportunity.request_icount,
                    pin.opportunity.identity.transport_sequence,
                    &pin.opportunity.frame,
                    ResolvedNinepRequestDirective {
                        identity: pin.opportunity.identity,
                        operation: pin.opportunity.operation,
                        result: selected.clone(),
                    },
                )
                .map_err(|error| storage_error("install 9p result", error))?;
            let persist = self.evaluate_phase(&self.opportunity(
                &pin.opportunity,
                FaultPhase::Persist,
                pin.opportunity.request_icount,
            )?)?;
            let applied = self.apply_visibility(servicer, &persist.actions)?;
            self.observations
                .lock()
                .map_err(|_| storage_error("record 9p persistence", "journal is poisoned"))?
                .append(persist.journal_sequence, applied)?;
            let prepared = servicer
                .prepare_request(&pin)
                .map_err(|error| storage_error("prepare computed 9p response", error))?;
            let response = prepared.evidence();
            let applied = resolve
                .actions
                .iter()
                .filter(|action| {
                    matches!(
                        action.effect.specification(),
                        EffectSpecification::Storage(StorageEffectSpecification::NinePResult {
                            operations,
                            ..
                        }) if operations.contains(Self::operation(pin.opportunity.operation))
                    )
                })
                .map(|action| FaultObservation {
                    semantic_version: FAULT_RUNTIME_STATE_VERSION,
                    kind: FaultObservationKind::EffectApplied,
                    coordinate: action.coordinate,
                    binding: Some(action.binding.clone()),
                    target: Some(action.target.clone()),
                    opportunity: action.opportunity,
                    evidence: ninep_result_evidence(action, &pin.opportunity, &selected, response),
                })
                .collect();
            self.observations
                .lock()
                .map_err(|_| storage_error("record 9p result", "journal is poisoned"))?
                .append(resolve.journal_sequence, applied)?;
            let processed = match servicer.commit_prepared_request(prepared) {
                Ok(processed) => processed,
                Err(failure) => {
                    *shared_commit_started = failure.shared_transition_started;
                    return Err(storage_error(
                        "commit coordinated 9p request",
                        failure.source,
                    ));
                }
            };
            *shared_commit_started = processed.processed > 0;
            result.processed = processed.processed;
            result.first_request_icount = processed.first_request_icount;
            result.computed_completion_icount = processed.computed_completion_icount;
            result.next_completion_icount = processed.next_completion_icount;
        }
        Ok(result)
    }
}

impl QemuNinepFaultCoordinator for ProductionNinepFaultCoordinator {
    fn service_ninep_io(
        &mut self,
        servicer: &mut QemuLive9pIoServicer,
        guest_icount: u64,
    ) -> Result<QemuLive9pIoServiceStep, QemuAsyncDriverRuntimeError> {
        let servicer_before = servicer
            .begin_transaction()
            .map_err(|error| storage_error("begin coordinated 9p transaction", error))?;
        let runtime_before = self
            .runtime
            .lock()
            .map_err(|_| storage_error("begin coordinated 9p transaction", "runtime is poisoned"))?
            .try_clone()
            .map_err(|error| storage_error("clone coordinated 9p runtime", error))?;
        let cursor_before = self
            .cursor
            .lock()
            .map_err(|_| storage_error("begin coordinated 9p transaction", "cursor is poisoned"))?
            .clone();
        let observations_before = self
            .observations
            .lock()
            .map_err(|_| storage_error("begin coordinated 9p transaction", "journal is poisoned"))?
            .clone();
        let mut shared_commit_started = false;
        let error = match self.service_ninep_io_transaction(
            servicer,
            guest_icount,
            &mut shared_commit_started,
        ) {
            Ok(result) => return Ok(result),
            Err(error) => error,
        };
        if shared_commit_started {
            return Err(fail_after_shared_ninep_commit(&self.runtime, error));
        }
        let mut rollback_failures = Vec::new();
        if let Err(rollback) = servicer.rollback_transaction(servicer_before) {
            rollback_failures.push(format!("servicer rollback failed: {rollback}"));
        }
        match self.runtime.lock() {
            Ok(mut runtime) => *runtime = runtime_before,
            Err(_) => rollback_failures.push(String::from("runtime rollback lock is poisoned")),
        }
        match self.cursor.lock() {
            Ok(mut cursor) => *cursor = cursor_before,
            Err(_) => rollback_failures.push(String::from("cursor rollback lock is poisoned")),
        }
        match self.observations.lock() {
            Ok(mut observations) => *observations = observations_before,
            Err(_) => rollback_failures.push(String::from("journal rollback lock is poisoned")),
        }
        if rollback_failures.is_empty() {
            Err(error)
        } else {
            Err(storage_error(
                "roll back coordinated 9p transaction",
                format!("{error}; {}", rollback_failures.join("; ")),
            ))
        }
    }
}
