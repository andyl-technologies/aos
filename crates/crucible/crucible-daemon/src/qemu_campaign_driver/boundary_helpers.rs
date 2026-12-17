//! Guest selectable resolution, stop/timeout proofs, assertion checks, and evidence projection.

use super::*;

pub(super) fn resolve_pending_guest_choices(
    lifecycle: &mut (impl QemuModeledAttemptLifecycle + ?Sized),
    input: &CrucibleAttemptExecution,
    context: &AttemptExecutionContext,
    outcome: &mut QuantumOutcome,
    discoveries: &mut RetainedChoiceDiscoveries,
) -> Result<(), AttemptWorkerFailure<QemuFreshModeledDriverError>> {
    let entries = resolve_pending_guest_choices_at_configuration(
        lifecycle,
        input,
        context,
        &mut outcome.configuration,
        discoveries,
        Some(outcome.frontier),
    )?;
    outcome.event_log_entries.extend(entries);
    Ok(())
}

pub(super) fn resolve_pending_guest_choices_at_configuration(
    lifecycle: &mut (impl QemuModeledAttemptLifecycle + ?Sized),
    input: &CrucibleAttemptExecution,
    context: &AttemptExecutionContext,
    configuration: &mut Configuration,
    discoveries: &mut RetainedChoiceDiscoveries,
    visibility_frontier: Option<VirtualTime>,
) -> Result<Vec<SchedulerEventLogEntry>, AttemptWorkerFailure<QemuFreshModeledDriverError>> {
    let held_host_stop = lifecycle.has_held_host_stop();
    let pending = lifecycle
        .drain_pending_selectable_requests()
        .map_err(classify_scheduler_error)?;
    let mut continuations = Vec::with_capacity(pending.len());
    for pending in pending {
        if !held_host_stop && let Some(frontier) = visibility_frontier {
            let boundary = lifecycle
                .pending_selectable_request_time(&pending)
                .map_err(classify_scheduler_error)?;
            if frontier < boundary {
                // The VM is physically parked ahead of the shared frontier.
                // Leave the request owned by QEMU until peer nodes catch up.
                continue;
            }
        }
        let discovery = resolve_guest_selectable(
            input.lineage().scenario(),
            input.scenario(),
            pending.node(),
            pending.pending(),
        )
        .map_err(|error| {
            AttemptWorkerFailure::Terminal(QemuFreshModeledDriverError::GuestSelectable(error))
        })?;
        let fingerprint = if context.guest_selectable_boundary_diagnostic_sample_permitted() {
            lifecycle.sample_fingerprint(pending.node().clone()).ok()
        } else {
            None
        };
        record_guest_selectable_boundary_diagnostic(
            context,
            input.attempt(),
            GuestSelectableBoundaryDiagnosticStage::SourceDiscovery,
            configuration.schedule.len(),
            pending.node(),
            pending.pending(),
            &discovery,
            None,
            fingerprint,
        );
        discoveries
            .insert(discovery.clone())
            .map_err(AttemptWorkerFailure::Terminal)?;
        if !input.attempt().stop().accepts_next_choice() {
            let selection = Selection::new(
                discovery.opportunity(),
                discovery.domain(),
                discovery.opportunity().default().clone(),
                SelectionOrigin::Default,
            )
            .map_err(|error| {
                AttemptWorkerFailure::Terminal(QemuFreshModeledDriverError::GuestSelectable(
                    GuestSelectableError::Campaign(error),
                ))
            })?;
            let reply = selected_guest_reply(pending.pending(), &discovery, &selection).map_err(
                |error| {
                    AttemptWorkerFailure::Terminal(QemuFreshModeledDriverError::GuestSelectable(
                        error,
                    ))
                },
            )?;
            continuations.push((pending, reply, SelectionDecision::new(&selection)));
        }
    }
    let mut entries = Vec::new();
    for (pending, reply, decision) in continuations {
        let parent = configuration.clone();
        let selected =
            try_step(&parent, Decision::Selection(decision.clone())).map_err(|source| {
                classify_scheduler_error(SchedulerError::BoundaryViolation {
                    message: format!("guest selection violated the scenario model: {source}"),
                })
            })?;
        let reply_entries = lifecycle
            .apply_selectable_reply(&parent, decision, &selected, &pending, &reply)
            .map_err(classify_scheduler_error)?;
        *configuration = selected;
        entries.extend(reply_entries);
    }
    Ok(entries)
}

pub(super) fn require_settled_network(
    lifecycle: &(impl QemuModeledAttemptLifecycle + ?Sized),
) -> Result<(), AttemptWorkerFailure<QemuFreshModeledDriverError>> {
    let pending = lifecycle.unadmitted_pending_network_output_count();
    if pending == 0 {
        Ok(())
    } else {
        Err(AttemptWorkerFailure::Terminal(
            QemuFreshModeledDriverError::PendingNetworkOutput(pending),
        ))
    }
}

pub(super) fn check_operational_signals(
    lifecycle: &mut (impl QemuModeledAttemptLifecycle + ?Sized),
    context: &AttemptExecutionContext,
) -> Result<bool, AttemptWorkerFailure<QemuFreshModeledDriverError>> {
    check_cancellation(context)?;
    checkpoint_is_ready(lifecycle, context)
}

pub(super) fn check_cancellation(
    context: &AttemptExecutionContext,
) -> Result<(), AttemptWorkerFailure<QemuFreshModeledDriverError>> {
    if context.cancellation().is_canceled() {
        return Err(AttemptWorkerFailure::Canceled(
            QemuFreshModeledDriverError::Canceled,
        ));
    }
    Ok(())
}

pub(super) fn checkpoint_is_ready(
    lifecycle: &mut (impl QemuModeledAttemptLifecycle + ?Sized),
    context: &AttemptExecutionContext,
) -> Result<bool, AttemptWorkerFailure<QemuFreshModeledDriverError>> {
    if matches!(
        context.start_mode(),
        AttemptStartMode::SavepointCapture { .. }
    ) {
        return Ok(false);
    }
    if context.checkpoint_request().is_requested() {
        return lifecycle
            .exact_checkpoint_ready()
            .map_err(classify_scheduler_error);
    }
    Ok(false)
}

pub(super) fn classify_scheduler_error(
    error: SchedulerError,
) -> AttemptWorkerFailure<QemuFreshModeledDriverError> {
    let class = match &error {
        SchedulerError::OperationalBoundary { class, .. } => Some(*class),
        SchedulerError::Backend(_)
        | SchedulerError::BoundaryViolation { .. }
        | SchedulerError::ResourceLimit { .. }
        | SchedulerError::TimeConversion(_)
        | SchedulerError::TopologyActivationInPast { .. } => None,
    };
    let error = QemuFreshModeledDriverError::Scheduler(error);
    match class {
        Some(SchedulerOperationalFailureClass::Retryable) => AttemptWorkerFailure::Retryable(error),
        Some(SchedulerOperationalFailureClass::Canceled) => AttemptWorkerFailure::Canceled(error),
        Some(SchedulerOperationalFailureClass::Terminal) | None => {
            AttemptWorkerFailure::Terminal(error)
        }
    }
}

pub(super) struct QuantumStopEvidence<'a> {
    pub(super) properties: &'a crucible_engine::Properties,
    pub(super) outcome: &'a QuantumOutcome,
    pub(super) observed_event_count: usize,
    pub(super) quantum_start_completed_quanta: u64,
    pub(super) completed_quanta: u64,
    pub(super) discoveries: &'a BTreeMap<ChoiceOpportunityId, ChoiceDiscovery>,
    pub(super) prior_entries: &'a [SchedulerEventLogEntry],
}

pub(super) fn observation_stop_proof(
    condition: &ObservationCondition,
    properties: &crucible_engine::Properties,
    outcome: &QuantumOutcome,
    quantum_start_completed_quanta: u64,
    completed_quanta: u64,
    prior_entries: &[SchedulerEventLogEntry],
) -> Result<
    Option<(ObservationStopProof, CrucibleObservationBoundaryEvidence)>,
    QemuFreshModeledDriverError,
> {
    let (satisfaction, assertion_witness) = match condition {
        ObservationCondition::SchedulerQuiescent => {
            if !outcome
                .scheduler_quiescence
                .as_ref()
                .is_some_and(SchedulerQuiescence::is_quiescent)
            {
                return Ok(None);
            }
            (ObservationStopSatisfaction::SchedulerQuiescent, None)
        }
        ObservationCondition::AssertionViolationTransition(assertion) => {
            let Some(entry) = outcome.event_log_entries.iter().find(|entry| {
                matches!(
                    entry.payload(),
                    SchedulerEventLogPayload::Observable(
                        ObservableEventPayload::AssertionStateChanged { name, state }
                    ) if name.name == *assertion
                        && *state == AssertionPhase::Violated
                        && assertion_is_declared(properties, &name.name)
                )
            }) else {
                return Ok(None);
            };
            (
                ObservationStopSatisfaction::AssertionViolationTransition,
                Some(AssertionViolationWitness::new(
                    assertion.clone(),
                    entry.sequence(),
                    CampaignHash::from_bytes(entry.content_hash().bytes),
                )?),
            )
        }
        ObservationCondition::AnyAssertionViolationTransition => {
            let Some((entry, assertion)) = outcome.event_log_entries.iter().find_map(|entry| {
                let SchedulerEventLogPayload::Observable(
                    ObservableEventPayload::AssertionStateChanged { name, state },
                ) = entry.payload()
                else {
                    return None;
                };
                (*state == AssertionPhase::Violated
                    && assertion_is_declared(properties, &name.name))
                .then_some((entry, name.name.as_str()))
            }) else {
                return Ok(None);
            };
            (
                ObservationStopSatisfaction::AssertionViolationTransition,
                Some(AssertionViolationWitness::new(
                    assertion,
                    entry.sequence(),
                    CampaignHash::from_bytes(entry.content_hash().bytes),
                )?),
            )
        }
        ObservationCondition::SchedulerQuiescentOrExecutionQuanta { execution_quanta } => {
            if outcome
                .scheduler_quiescence
                .as_ref()
                .is_some_and(SchedulerQuiescence::is_quiescent)
            {
                (ObservationStopSatisfaction::SchedulerQuiescent, None)
            } else if completed_quanta >= *execution_quanta {
                (ObservationStopSatisfaction::ExecutionQuanta, None)
            } else {
                return Ok(None);
            }
        }
    };
    if completed_quanta <= quantum_start_completed_quanta {
        return Err(QemuFreshModeledDriverError::QuantumCounterDidNotAdvance {
            before: quantum_start_completed_quanta,
            after: completed_quanta,
        });
    }
    let event_count = prior_entries
        .len()
        .checked_add(outcome.event_log_entries.len())
        .ok_or(QemuFreshModeledDriverError::LimitExceeded {
            limit: "observation-stop-event-count",
        })?;
    let portable_event_count =
        u64::try_from(event_count).map_err(|_| QemuFreshModeledDriverError::LimitExceeded {
            limit: "observation-stop-event-count",
        })?;
    if outcome.event_log_offset.events != portable_event_count {
        return Err(QemuFreshModeledDriverError::ObservationStopProof);
    }
    let offset = outcome.event_log_offset;
    let event_log = ObservationEventLogProof::new(
        CampaignHash::from_bytes(offset.prefix.bytes),
        offset
            .appended_segment
            .map(|hash| CampaignHash::from_bytes(hash.bytes)),
        offset.bytes,
        offset.events,
        CampaignHash::from_bytes(savepoint_event_prefix_digest_iter(
            event_count,
            prior_entries.iter().chain(&outcome.event_log_entries),
        )),
    );
    let quantum_start_events = u64::try_from(prior_entries.len()).map_err(|_| {
        QemuFreshModeledDriverError::LimitExceeded {
            limit: "observation-stop-event-count",
        }
    })?;
    let boundary = ObservationQuantumBoundary::new(
        outcome.frontier.ticks,
        quantum_start_completed_quanta,
        completed_quanta,
        quantum_start_events,
    )?;
    let retained_boundary = CrucibleObservationBoundaryEvidence::new(
        outcome.frontier,
        quantum_start_completed_quanta,
        completed_quanta,
        quantum_start_events,
        outcome.event_log_offset,
        outcome
            .scheduler_quiescence
            .as_ref()
            .is_some_and(SchedulerQuiescence::is_quiescent),
    )
    .map_err(QemuFreshModeledDriverError::Measurements)?;
    let proof = ObservationStopProof::new(
        condition.clone(),
        satisfaction,
        ConfigurationId::from_hash(CampaignHash::from_bytes(outcome.configuration.id().bytes)),
        boundary,
        event_log,
        assertion_witness,
    )?;
    Ok(Some((proof, retained_boundary)))
}

fn assertion_is_declared(properties: &crucible_engine::Properties, assertion: &str) -> bool {
    properties
        .assertions()
        .iter()
        .any(|declaration| declaration.id.name == assertion)
}

pub(super) fn initial_requested_stop(
    requested: &StopCondition,
    frontier: VirtualTime,
    completed_quanta: u64,
    observed_event_count: usize,
) -> Option<ModeledStop> {
    if let StopCondition::Bounded { primary, .. } = requested {
        let proof = BoundedStopProof::new(frontier.ticks, completed_quanta);
        if let Some(timeout) = policy_timeout_at(requested, frontier, completed_quanta) {
            return Some(timeout);
        }
        return initial_requested_stop(primary, frontier, completed_quanta, observed_event_count)
            .map(|stop| match stop {
                ModeledStop::Reached(_) => ModeledStop::BoundedPrimaryReached {
                    stop: requested.clone(),
                    proof,
                },
                ModeledStop::ModeledTimeout(_) => ModeledStop::BoundedPrimaryTimeout {
                    stop: requested.clone(),
                    proof,
                },
                other => other,
            });
    }

    let reached = match requested {
        StopCondition::VirtualTimePicoseconds(deadline) => frontier.ticks >= *deadline,
        StopCondition::ExecutionQuanta(bound) => completed_quanta >= *bound,
        StopCondition::VirtualTimeOrExecutionQuanta {
            virtual_time_picoseconds,
            execution_quanta,
        } => frontier.ticks >= *virtual_time_picoseconds || completed_quanta >= *execution_quanta,
        StopCondition::EventCount(count) => {
            u64::try_from(observed_event_count).is_ok_and(|observed| observed >= *count)
        }
        StopCondition::NextChoice
        | StopCondition::NamedBoundary(_)
        | StopCondition::Terminal
        | StopCondition::Observation(_) => false,
        StopCondition::NextChoiceOrExecutionQuanta { execution_quanta } => {
            return (completed_quanta >= *execution_quanta)
                .then(|| ModeledStop::ModeledTimeout(String::from("execution-quanta")));
        }
        StopCondition::Bounded { .. } => return None,
    };
    reached.then(|| ModeledStop::Reached(requested.clone()))
}

pub(super) fn primary_stop_at(
    requested: &StopCondition,
    frontier: VirtualTime,
    completed_quanta: u64,
) -> ModeledStop {
    if matches!(requested, StopCondition::Bounded { .. }) {
        ModeledStop::BoundedPrimaryReached {
            stop: requested.clone(),
            proof: BoundedStopProof::new(frontier.ticks, completed_quanta),
        }
    } else {
        ModeledStop::Reached(requested.clone())
    }
}

pub(super) struct QemuBoundaryProjection {
    pub(super) input: CrucibleAttemptExecution,
    pub(super) child: ConfigurationArtifact,
    pub(super) measurement_evidence: CrucibleMeasurementReplayEvidence,
    pub(super) measurements: crucible_campaign::MeasurementSet,
    pub(super) properties: PropertyVerdictSet,
    pub(super) failures: Vec<FailureClusterReportFailure>,
    pub(super) coverage: CoverageProjection,
    pub(super) discovered_choices: Vec<ChoiceDiscovery>,
    pub(super) discovered_ids: BTreeSet<ChoiceOpportunityId>,
    pub(super) produced_selections: Vec<Selection>,
    pub(super) stop: Option<StopOutcome>,
}

pub(super) fn check_pending_assertions(
    pending: &QemuFreshPendingObservation,
) -> Result<crucible_engine::HostAssertionReport, QemuFreshModeledDriverError> {
    check_pending_assertions_with_limits(pending, QemuCampaignDriverLimits::default())
}

pub(super) fn check_pending_assertions_with_limits(
    pending: &QemuFreshPendingObservation,
    limits: QemuCampaignDriverLimits,
) -> Result<crucible_engine::HostAssertionReport, QemuFreshModeledDriverError> {
    let assertion_count = pending
        .input
        .scenario()
        .properties()
        .assertions()
        .len()
        .max(1);
    let assertion_visits = pending.event_log.len().checked_mul(assertion_count).ok_or(
        QemuFreshModeledDriverError::LimitExceeded {
            limit: "fresh-campaign-assertion-event-visits",
        },
    )?;
    if assertion_visits > limits.max_assertion_event_visits {
        return Err(QemuFreshModeledDriverError::LimitExceeded {
            limit: "fresh-campaign-assertion-event-visits",
        });
    }

    let mut checker = OfflineAssertionChecker::new()
        .with_world_white_box_policies(pending.input.scenario().world());
    if let Some(quiescence) = pending.terminal_quiescence.clone() {
        checker = checker.with_terminal_scheduler_quiescence(quiescence);
    }
    if pending.stop.is_terminal() {
        checker.check_run(pending.input.scenario().properties(), &pending.event_log)
    } else {
        checker.check_prefix(pending.input.scenario().properties(), &pending.event_log)
    }
    .map_err(Into::into)
}

pub(super) fn retain_modeled_timeout(
    pending: &mut QemuFreshPendingObservation,
) -> Result<Option<FailureTimeoutRecord>, QemuFreshModeledDriverError> {
    if let ModeledStop::PolicyTimeout { proof, .. } = &pending.stop
        && (proof.frontier_picoseconds() != pending.terminal_at.ticks
            || proof.completed_quanta() != pending.completed_quanta)
    {
        return Err(QemuFreshModeledDriverError::BoundedStopProof);
    }
    let Some((budget_kind, configured_limit)) = modeled_timeout_limit(pending) else {
        return Ok(None);
    };
    let observed = match budget_kind {
        FailureTimeoutBudgetKind::ExecutionQuanta => pending.completed_quanta,
        FailureTimeoutBudgetKind::VirtualTime => pending.terminal_at.ticks,
    };
    if observed < configured_limit {
        return Ok(None);
    }

    let budget_name = match budget_kind {
        FailureTimeoutBudgetKind::ExecutionQuanta => "execution-quanta",
        FailureTimeoutBudgetKind::VirtualTime => "virtual-time",
    };

    let retained_marker = pending.event_log.iter().rev().find(|entry| {
        entry.event_payload().kind() == "execution_budget_exhausted"
            && entry.event_payload().string("budget_kind") == Some(budget_name)
            && entry.at() == pending.terminal_at
    });
    let marker = if let Some(marker) = retained_marker {
        marker.clone()
    } else {
        let sequence = pending
            .event_log
            .last()
            .map_or(Some(0), |entry| entry.sequence().checked_add(1))
            .ok_or(QemuFreshModeledDriverError::LimitExceeded {
                limit: "fresh-campaign-event-log-sequence",
            })?;
        let boundary = pending
            .event_log
            .last()
            .map_or(pending.terminal_at, |entry| {
                pending.terminal_at.max(entry.at())
            });
        let marker =
            SchedulerEventLogEntry::execution_budget_exhausted(sequence, boundary, budget_name);
        append_event_entries(
            &mut pending.event_log,
            &mut pending.event_log_bytes,
            vec![marker.clone()],
        )?;
        marker
    };

    Ok(Some(FailureTimeoutRecord::new(
        budget_kind,
        Some(configured_limit),
        pending.completed_quanta,
        marker.at(),
        marker
            .time()
            .stamp
            .node
            .as_ref()
            .and_then(|_| marker.time().stamp.retired),
        marker.time().stamp.node.clone(),
        ContentHash::default(),
    )))
}

pub(super) fn retain_modeled_guest_crash(
    pending: &QemuFreshPendingObservation,
) -> Option<FailureGuestCrashRecord> {
    let ModeledStop::GuestCrash(crash_class) = &pending.stop else {
        return None;
    };
    let anchor = pending
        .event_log
        .iter()
        .rev()
        .find(|entry| {
            matches!(
                entry.payload(),
                SchedulerEventLogPayload::Observable(ObservableEventPayload::ConsoleOutput { .. })
            )
        })
        .or_else(|| pending.event_log.last());
    let at_virtual_time = anchor.map_or(pending.terminal_at, |entry| {
        pending.terminal_at.max(entry.at())
    });
    let at_icount = anchor.and_then(|entry| {
        entry
            .time()
            .stamp
            .node
            .as_ref()
            .and_then(|_| entry.time().stamp.retired)
    });
    let node = anchor.and_then(|entry| entry.time().stamp.node.clone());
    Some(FailureGuestCrashRecord::new(
        crash_class.clone(),
        pending.completed_quanta,
        at_virtual_time,
        at_icount,
        node,
        ContentHash::default(),
    ))
}

pub(super) fn modeled_timeout_limit(
    pending: &QemuFreshPendingObservation,
) -> Option<(FailureTimeoutBudgetKind, u64)> {
    if let ModeledStop::ObservationReached { proof, .. } = &pending.stop {
        if proof.satisfaction() != ObservationStopSatisfaction::ExecutionQuanta {
            return None;
        }
        return match proof.condition() {
            ObservationCondition::SchedulerQuiescentOrExecutionQuanta { execution_quanta } => {
                Some((FailureTimeoutBudgetKind::ExecutionQuanta, *execution_quanta))
            }
            ObservationCondition::SchedulerQuiescent
            | ObservationCondition::AssertionViolationTransition(_)
            | ObservationCondition::AnyAssertionViolationTransition => None,
        };
    }

    let stop = match &pending.stop {
        ModeledStop::ReplayBoundary => pending.input.attempt().stop(),
        ModeledStop::Reached(stop) => stop,
        ModeledStop::PolicyTimeout {
            stop,
            kind: PolicyTimeoutKind::ExecutionQuanta,
            ..
        } => {
            return stop
                .bounded_deadlines()
                .and_then(|(_, execution_quanta)| execution_quanta)
                .map(|limit| (FailureTimeoutBudgetKind::ExecutionQuanta, limit));
        }
        ModeledStop::PolicyTimeout {
            stop,
            kind: PolicyTimeoutKind::VirtualTime,
            ..
        } => {
            return stop
                .bounded_deadlines()
                .and_then(|(virtual_time, _)| virtual_time)
                .map(|limit| (FailureTimeoutBudgetKind::VirtualTime, limit));
        }
        ModeledStop::BoundedPrimaryReached { stop, .. } => {
            return match stop.primary() {
                StopCondition::NextChoiceOrExecutionQuanta { .. } => None,
                primary => configured_execution_quanta_limit(primary)
                    .map(|limit| (FailureTimeoutBudgetKind::ExecutionQuanta, limit)),
            };
        }
        ModeledStop::BoundedPrimaryTimeout { .. } => return None,
        ModeledStop::ObservationReached { .. }
        | ModeledStop::ModeledTimeout(_)
        | ModeledStop::GuestCrash(_)
        | ModeledStop::TerminalPassed
        | ModeledStop::TerminalFailed(_) => return None,
    };
    if let StopCondition::Bounded {
        primary,
        virtual_time_picoseconds,
        execution_quanta,
    } = stop
    {
        // A virtual deadline wins over a quantum deadline at one boundary.
        // Primary stops retain only the timeout evidence they actually reached.
        if virtual_time_picoseconds.is_some_and(|deadline| pending.terminal_at.ticks >= deadline) {
            return None;
        }
        if let Some(deadline) = execution_quanta
            && pending.completed_quanta >= *deadline
        {
            return Some((FailureTimeoutBudgetKind::ExecutionQuanta, *deadline));
        }
        return configured_execution_quanta_limit(primary)
            .map(|limit| (FailureTimeoutBudgetKind::ExecutionQuanta, limit));
    }
    configured_execution_quanta_limit(stop)
        .map(|limit| (FailureTimeoutBudgetKind::ExecutionQuanta, limit))
}

pub(super) fn configured_execution_quanta_limit(stop: &StopCondition) -> Option<u64> {
    match stop {
        StopCondition::Bounded { primary, .. } => configured_execution_quanta_limit(primary),
        StopCondition::ExecutionQuanta(limit) => Some(*limit),
        StopCondition::NextChoiceOrExecutionQuanta { execution_quanta } => Some(*execution_quanta),
        StopCondition::VirtualTimeOrExecutionQuanta {
            execution_quanta, ..
        } => Some(*execution_quanta),
        StopCondition::Observation(ObservationCondition::SchedulerQuiescentOrExecutionQuanta {
            execution_quanta,
        }) => Some(*execution_quanta),
        StopCondition::NextChoice
        | StopCondition::NamedBoundary(_)
        | StopCondition::VirtualTimePicoseconds(_)
        | StopCondition::EventCount(_)
        | StopCondition::Terminal
        | StopCondition::Observation(_) => None,
    }
}

pub(crate) fn build_finding_candidate_boundary_evidence(
    mut pending: QemuFreshPendingObservation,
    candidate: &ConfigurationArtifact,
    final_events: Vec<SchedulerEventLogEntry>,
    supplemental_oracle: Option<(&dyn GuardedCampaignFindingOracle, ContentId)>,
) -> Result<QemuFindingCandidateBoundaryEvidence, QemuFreshModeledDriverError> {
    let policy_timeout = match &pending.stop {
        ModeledStop::PolicyTimeout { stop, kind, proof } => Some((stop.clone(), *kind, *proof)),
        _ => None,
    };
    append_event_entries(
        &mut pending.event_log,
        &mut pending.event_log_bytes,
        final_events.clone(),
    )?;
    // The runner first binds `candidate` to the exact encoded target. Reduced
    // candidates can expose later guest defaults; only validated continuations
    // may be rejected as non-preserving replay trials.
    let default_choice_continuation = match pending.input.start() {
        CrucibleResolvedAttemptStart::Discover {
            configuration: target,
        } => {
            let target_decisions = target.schedule.decisions();
            let reached_decisions = pending.configuration.schedule.decisions();
            let target_id = ConfigurationId::from_hash(CampaignHash::from_bytes(target.id().bytes));

            candidate.configuration() == target_id
                && reached_decisions.len() > target_decisions.len()
                && reached_decisions.starts_with(target_decisions)
                && reached_decisions[target_decisions.len()..]
                    .iter()
                    .all(|decision| match decision {
                        Decision::DeliveryOrder(_)
                        | Decision::RngDraw(_)
                        | Decision::Preemption(_) => true,
                        Decision::Override(_) => false,
                        Decision::Selection(decision) => {
                            decision.selection().is_ok_and(|selection| {
                                selection.origin() == SelectionOrigin::Default
                                    && pending
                                        .discoveries
                                        .get(&selection.opportunity())
                                        .is_some_and(|discovery| {
                                            matches!(
                                                discovery.declaration().source(),
                                                crucible_campaign::ChoiceSource::Guest { .. }
                                                    | crucible_campaign::ChoiceSource::Environment { .. }
                                            ) && selection
                                                .validate_replay(
                                                    discovery.opportunity(),
                                                    discovery.domain(),
                                                )
                                                .is_ok()
                                        })
                            })
                        }
                    })
        }
        CrucibleResolvedAttemptStart::AfterAttempt { .. }
        | CrucibleResolvedAttemptStart::Branch { .. } => false,
    };
    let projection = project_boundary(pending, false, supplemental_oracle)?;
    if projection.child != *candidate {
        if default_choice_continuation
            && projection.child.scenario_artifact() == candidate.scenario_artifact()
        {
            return Err(QemuFreshModeledDriverError::FindingCandidateSelectionContinued);
        }
        return Err(QemuFreshModeledDriverError::Artifact(Box::new(
            CrucibleArtifactError::SemanticIdentityMismatch {
                artifact: "finding replay candidate configuration",
            },
        )));
    }
    let replay = CrucibleFindingReplayEvidence::new(
        None,
        projection.child,
        projection.measurements,
        projection.properties.clone(),
        projection.coverage,
        projection.discovered_choices,
        projection.produced_selections,
    )?;
    let causal_entries = projection.measurement_evidence.entries().to_vec();
    let coverage_fingerprint = coverage_fingerprint_from_event_log(&causal_entries);
    Ok(QemuFindingCandidateBoundaryEvidence {
        replay,
        measurement_replay_evidence: vec![projection.measurement_evidence],
        final_events,
        triage: QemuFindingCandidateTriageInputs {
            failures: projection.failures,
            causal_entries,
            coverage_fingerprint,
            // Native QEMU execution has no transport-frame source. Raw frames
            // remain empty rather than synthesizing them from scheduler entries.
            recorded_event_frames: Vec::new(),
            paired_divergence_logs: None,
        },
        policy_timeout,
        paired_reproduced_coverage: None,
    })
}

pub(super) fn stop_outcome(
    stop: ModeledStop,
    report: &crucible_engine::HostAssertionReport,
) -> Result<StopOutcome, QemuFreshModeledDriverError> {
    let assertion_failure = report
        .verdict()
        .failures()
        .first()
        .map(|failure| StopOutcome::AssertionFailure(failure.assertion.name.clone()));
    match stop {
        ModeledStop::ObservationReached { proof, .. } => Ok(StopOutcome::ObservationReached(proof)),
        ModeledStop::Reached(stop) => Ok(assertion_failure.unwrap_or(StopOutcome::Reached(stop))),
        ModeledStop::BoundedPrimaryReached { stop, proof } => {
            Ok(assertion_failure.unwrap_or(StopOutcome::BoundedPrimaryReached { stop, proof }))
        }
        ModeledStop::BoundedPrimaryTimeout { stop, proof } => {
            Ok(assertion_failure.unwrap_or(StopOutcome::BoundedPrimaryTimeout { stop, proof }))
        }
        ModeledStop::PolicyTimeout { stop, kind, proof } => {
            Ok(assertion_failure.unwrap_or(StopOutcome::PolicyTimeout { stop, kind, proof }))
        }
        ModeledStop::ModeledTimeout(name) => {
            Ok(assertion_failure.unwrap_or(StopOutcome::ModeledTimeout(name)))
        }
        ModeledStop::GuestCrash(class) => {
            Ok(assertion_failure.unwrap_or(StopOutcome::GuestCrash(class)))
        }
        ModeledStop::TerminalPassed => {
            Ok(assertion_failure.unwrap_or(StopOutcome::TerminalSuccess))
        }
        ModeledStop::TerminalFailed(reasons) => {
            Ok(assertion_failure.unwrap_or(StopOutcome::ScenarioFailure(reasons)))
        }
        ModeledStop::ReplayBoundary => assertion_failure.map_or_else(
            || Err(QemuFreshModeledDriverError::SelectedResumeBoundaryMismatch),
            Ok,
        ),
    }
}

pub(super) fn modeled_terminal_stop(
    verdict: QuantumTerminalVerdict,
) -> Result<ModeledStop, QemuFreshModeledDriverError> {
    match verdict {
        QuantumTerminalVerdict::Passed => Ok(ModeledStop::TerminalPassed),
        QuantumTerminalVerdict::Failed(reasons) if reasons.is_empty() => {
            Err(QemuFreshModeledDriverError::EmptyScenarioFailure)
        }
        QuantumTerminalVerdict::Failed(reasons) => Ok(ModeledStop::TerminalFailed(reasons)),
    }
}

pub(super) fn coverage_projection(
    event_log: &[SchedulerEventLogEntry],
) -> Result<CoverageProjection, QemuFreshModeledDriverError> {
    let projection = crucible_engine::event_log_coverage_projection(event_log);
    let identities = projection
        .entries()
        .iter()
        .map(|entry| coverage_identity(&entry.observation))
        .collect();
    CoverageProjection::new(identities, BTreeSet::new()).map_err(Into::into)
}

fn coverage_identity(observation: &EventLogCoverageObservation) -> CampaignHash {
    CampaignHash::from_bytes(observation.content_hash().bytes)
}
