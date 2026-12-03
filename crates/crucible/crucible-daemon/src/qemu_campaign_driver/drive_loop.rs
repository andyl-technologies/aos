//! Core modeled quantum-driving loop for campaign QEMU attempts.

use super::*;

/// Drives one already-materialized attempt through its declared modeled stop.
pub(crate) fn drive_modeled_attempt(
    lifecycle: &mut (impl QemuModeledAttemptLifecycle + ?Sized),
    input: &CrucibleAttemptExecution,
    context: &AttemptExecutionContext,
    materialization: QemuFreshStartMaterialization,
) -> Result<
    QemuFreshDriveOutcome<QemuFreshPendingObservation>,
    AttemptWorkerFailure<QemuFreshModeledDriverError>,
> {
    drive_modeled_attempt_inner(lifecycle, input, context, materialization, None)
}

/// Replays one attempt to a private authenticated checkpoint boundary.
pub(crate) fn replay_modeled_attempt_to_boundary(
    lifecycle: &mut (impl QemuModeledAttemptLifecycle + ?Sized),
    input: &CrucibleAttemptExecution,
    context: &AttemptExecutionContext,
    materialization: QemuFreshStartMaterialization,
    target: &QemuSelectedResumeBoundary,
) -> Result<
    QemuFreshDriveOutcome<QemuFreshPendingObservation>,
    AttemptWorkerFailure<QemuFreshModeledDriverError>,
> {
    drive_modeled_attempt_inner(lifecycle, input, context, materialization, Some(target))
}

fn drive_modeled_attempt_inner(
    lifecycle: &mut (impl QemuModeledAttemptLifecycle + ?Sized),
    input: &CrucibleAttemptExecution,
    context: &AttemptExecutionContext,
    mut materialization: QemuFreshStartMaterialization,
    replay_target: Option<&QemuSelectedResumeBoundary>,
) -> Result<
    QemuFreshDriveOutcome<QemuFreshPendingObservation>,
    AttemptWorkerFailure<QemuFreshModeledDriverError>,
> {
    let scenario = input.scenario().scenario_def();
    let mut observed_event_count = materialization.attempt_event_count();
    let replayed_discoveries = materialization.take_replayed_discoveries();
    let mut configuration = materialization
        .restored_configuration()
        .unwrap_or_else(|| input.start().configuration())
        .clone();
    if configuration.def != scenario {
        return Err(AttemptWorkerFailure::Terminal(
            QemuFreshModeledDriverError::ScenarioMismatch,
        ));
    }

    let (
        mut event_log,
        mut event_log_bytes,
        mut completed_quanta,
        frontier,
        mut terminal_quiescence,
        terminal_verdict,
    ) = materialization.into_parts();
    let authoritative_quanta = lifecycle.completed_quanta();
    if completed_quanta != authoritative_quanta {
        return Err(AttemptWorkerFailure::Terminal(
            QemuFreshModeledDriverError::StartQuantumCoordinateMismatch {
                materialized: completed_quanta,
                authoritative: authoritative_quanta,
            },
        ));
    }
    let mut resumed_progress_reported = false;
    lifecycle
        .set_attempt_stop_frontier(None)
        .map_err(classify_scheduler_error)?;
    lifecycle.set_live_network_choice_pause(
        input.attempt().stop().accepts_next_choice() && replay_target.is_none(),
    );
    let mut parallel_boot =
        EnvoyParallelBoot::arm(input, replay_target.is_none(), &event_log, lifecycle);
    let mut terminal_at = frontier;
    let mut discoveries = RetainedChoiceDiscoveries::from_replayed(replayed_discoveries)
        .map_err(AttemptWorkerFailure::Terminal)?;
    check_cancellation(context)?;
    if let Some(verdict) = terminal_verdict {
        let stop = modeled_terminal_stop(verdict).map_err(AttemptWorkerFailure::Terminal)?;
        require_settled_network(lifecycle)?;
        return modeled_stop_outcome(
            lifecycle,
            context,
            QemuFreshPendingObservation {
                input: input.clone(),
                configuration,
                stop,
                event_log,
                event_log_bytes,
                discoveries: discoveries.discoveries,
                preselection: None,
                terminal_quiescence,
                terminal_at,
                completed_quanta,
                attempt_event_count: observed_event_count,
            },
        );
    }
    // A policy deadline already reached at the start remains a modeled timeout.
    // Otherwise a choice-or-quanta fallback can be authenticated only at its
    // exact quantum; an attempt starting past it has no valid primary proof.
    if policy_timeout_at(input.attempt().stop(), terminal_at, completed_quanta).is_none()
        && matches!(
            input.attempt().stop().primary(),
            StopCondition::NextChoiceOrExecutionQuanta { execution_quanta }
                if completed_quanta > *execution_quanta
        )
    {
        return Err(AttemptWorkerFailure::Terminal(
            QemuFreshModeledDriverError::SelectedResumeBeyondAttemptStop,
        ));
    }
    if replay_target.is_some_and(|target| {
        target.matches(&configuration, completed_quanta, terminal_at, &event_log)
    }) {
        require_settled_network(lifecycle)?;
        return modeled_stop_outcome(
            lifecycle,
            context,
            QemuFreshPendingObservation {
                input: input.clone(),
                configuration,
                stop: ModeledStop::ReplayBoundary,
                event_log,
                event_log_bytes,
                discoveries: discoveries.discoveries,
                preselection: None,
                terminal_quiescence,
                terminal_at,
                completed_quanta,
                attempt_event_count: observed_event_count,
            },
        );
    }
    if let Some(initial_stop) = initial_requested_stop(
        input.attempt().stop(),
        terminal_at,
        completed_quanta,
        observed_event_count,
    ) {
        if replay_target.is_some() {
            return Err(AttemptWorkerFailure::Terminal(
                QemuFreshModeledDriverError::SelectedResumeBeyondAttemptStop,
            ));
        }
        require_settled_network(lifecycle)?;
        return modeled_stop_outcome(
            lifecycle,
            context,
            QemuFreshPendingObservation {
                input: input.clone(),
                configuration,
                stop: initial_stop,
                event_log,
                event_log_bytes,
                discoveries: discoveries.discoveries,
                preselection: None,
                terminal_quiescence,
                terminal_at,
                completed_quanta,
                attempt_event_count: observed_event_count,
            },
        );
    }
    if checkpoint_is_ready(lifecycle, context)? {
        return Ok(QemuFreshDriveOutcome::CheckpointRequested(
            QemuCheckpointChoiceProvenance::new(configuration, discoveries.discoveries),
        ));
    }

    let initial_choice_count = discoveries.discoveries.len();
    discover_initial_network_fault_choice(
        lifecycle,
        input,
        &configuration,
        &event_log,
        terminal_at,
        terminal_quiescence.as_ref(),
        &mut discoveries,
    )?;
    if replay_target.is_none()
        && input.attempt().stop().accepts_next_choice()
        && discoveries.discoveries.len() > initial_choice_count
    {
        require_settled_network(lifecycle)?;
        return modeled_stop_outcome(
            lifecycle,
            context,
            QemuFreshPendingObservation {
                input: input.clone(),
                configuration,
                stop: primary_stop_at(input.attempt().stop(), terminal_at, completed_quanta),
                event_log,
                event_log_bytes,
                discoveries: discoveries.discoveries,
                preselection: None,
                terminal_quiescence,
                terminal_at,
                completed_quanta,
                attempt_event_count: observed_event_count,
            },
        );
    }
    // A request retained by an authenticated start is already at that start's
    // boundary. Requests discovered by RUNs need global-frontier admission.
    let initial_reply_entries = resolve_pending_guest_choices_at_configuration(
        lifecycle,
        input,
        context,
        &mut configuration,
        &mut discoveries,
        None,
    )?;
    observed_event_count = observed_event_count
        .checked_add(initial_reply_entries.len())
        .ok_or(AttemptWorkerFailure::Terminal(
            QemuFreshModeledDriverError::LimitExceeded {
                limit: "fresh-campaign-event-log-entry-count",
            },
        ))?;
    append_event_entries(&mut event_log, &mut event_log_bytes, initial_reply_entries)
        .map_err(AttemptWorkerFailure::Terminal)?;
    if replay_target.is_some_and(|target| {
        target.matches(&configuration, completed_quanta, terminal_at, &event_log)
    }) {
        require_settled_network(lifecycle)?;
        return modeled_stop_outcome(
            lifecycle,
            context,
            QemuFreshPendingObservation {
                input: input.clone(),
                configuration,
                stop: ModeledStop::ReplayBoundary,
                event_log,
                event_log_bytes,
                discoveries: discoveries.discoveries,
                preselection: None,
                terminal_quiescence,
                terminal_at,
                completed_quanta,
                attempt_event_count: observed_event_count,
            },
        );
    }
    if input.attempt().stop().accepts_next_choice()
        && discoveries.discoveries.len() > initial_choice_count
    {
        require_settled_network(lifecycle)?;
        return modeled_stop_outcome(
            lifecycle,
            context,
            QemuFreshPendingObservation {
                input: input.clone(),
                configuration,
                stop: primary_stop_at(input.attempt().stop(), terminal_at, completed_quanta),
                event_log,
                event_log_bytes,
                discoveries: discoveries.discoveries,
                preselection: None,
                terminal_quiescence,
                terminal_at,
                completed_quanta,
                attempt_event_count: observed_event_count,
            },
        );
    }
    if matches!(
        input.attempt().stop().primary(),
        StopCondition::EventCount(count)
            if u64::try_from(observed_event_count).is_ok_and(|events| events >= *count)
    ) {
        if replay_target.is_some() {
            return Err(AttemptWorkerFailure::Terminal(
                QemuFreshModeledDriverError::SelectedResumeBeyondAttemptStop,
            ));
        }
        require_settled_network(lifecycle)?;
        return modeled_stop_outcome(
            lifecycle,
            context,
            QemuFreshPendingObservation {
                input: input.clone(),
                configuration,
                stop: primary_stop_at(input.attempt().stop(), terminal_at, completed_quanta),
                event_log,
                event_log_bytes,
                discoveries: discoveries.discoveries,
                preselection: None,
                terminal_quiescence,
                terminal_at,
                completed_quanta,
                attempt_event_count: observed_event_count,
            },
        );
    }

    if let Some(frontier) = requested_attempt_stop_frontier(input.attempt().stop()) {
        lifecycle
            .set_attempt_stop_frontier(Some(frontier))
            .map_err(classify_scheduler_error)?;
    }

    let mut preselection_handoff = None;
    loop {
        if check_operational_signals(lifecycle, context)? {
            return Ok(QemuFreshDriveOutcome::CheckpointRequested(
                QemuCheckpointChoiceProvenance::new(configuration, discoveries.discoveries),
            ));
        }
        context.charge_execution_quantum().map_err(|error| {
            AttemptWorkerFailure::Terminal(QemuFreshModeledDriverError::ResourceRefusal(error))
        })?;
        let quantum_start_completed_quanta = completed_quanta;
        let mut outcome = lifecycle
            .drive_quantum(QuantumRequest {
                configuration: configuration.clone(),
                control: Vec::new(),
            })
            .map_err(classify_scheduler_error)?;
        let next_completed_quanta = lifecycle.completed_quanta();
        if next_completed_quanta < completed_quanta {
            return Err(AttemptWorkerFailure::Terminal(
                QemuFreshModeledDriverError::QuantumCounterRegressed {
                    before: completed_quanta,
                    after: next_completed_quanta,
                },
            ));
        }
        completed_quanta = next_completed_quanta;
        parallel_boot.report_progress(completed_quanta, &outcome);
        let was_parallel_boot = parallel_boot.observe(lifecycle, &outcome)?;
        if outcome.configuration.def != scenario {
            return Err(AttemptWorkerFailure::Terminal(
                QemuFreshModeledDriverError::ScenarioMismatch,
            ));
        }

        discover_quantum_network_fault_choice(
            lifecycle,
            input,
            &event_log,
            &mut outcome,
            was_parallel_boot,
            &discoveries,
        )?;

        // This notice requires a scheduler-owned marker in a completed quantum.
        resumed_progress_reported = report_first_restored_guest_marker(
            context,
            replay_target.is_some(),
            &outcome.event_log_entries,
            completed_quanta,
            resumed_progress_reported,
        );

        check_cancellation(context)?;
        if let Some(choice) = lifecycle.live_network_preselection() {
            let fallback_reached = matches!(
                input.attempt().stop().primary(),
                StopCondition::NextChoiceOrExecutionQuanta { execution_quanta }
                    if completed_quanta >= *execution_quanta
            );
            let higher_priority_stop = lifecycle.terminal_verdict_for_stop().is_some()
                || policy_timeout_at(input.attempt().stop(), outcome.frontier, completed_quanta)
                    .is_some()
                || fallback_reached;
            if higher_priority_stop {
                outcome = lifecycle
                    .settle_live_network_preselection()
                    .map_err(classify_scheduler_error)?;
            } else {
                if outcome.configuration != choice.parent
                    || !outcome.discovered_choices.contains(&choice.discovery)
                {
                    return Err(AttemptWorkerFailure::Terminal(
                        QemuFreshModeledDriverError::Scheduler(SchedulerError::BoundaryViolation {
                            message: String::from(
                                "live-network preselection disagrees with its observed parent",
                            ),
                        }),
                    ));
                }
                lifecycle
                    .handoff_live_network_preselection(&choice)
                    .map_err(classify_scheduler_error)?;
                preselection_handoff = Some(choice);
            }
        }
        let terminal_stop = match lifecycle.terminal_verdict_for_stop() {
            Some(QuantumTerminalVerdict::Passed) => Some(ModeledStop::TerminalPassed),
            Some(verdict @ QuantumTerminalVerdict::Failed(_)) => {
                Some(modeled_terminal_stop(verdict).map_err(AttemptWorkerFailure::Terminal)?)
            }
            None => None,
        };
        if terminal_stop.is_none()
            && replay_target.is_some_and(|target| {
                target.matches_pre_choice_quantum(
                    &outcome.configuration,
                    completed_quanta,
                    terminal_at.max(outcome.frontier),
                    &event_log,
                    &outcome.event_log_entries,
                )
            })
        {
            let attempt_event_count = observed_event_count
                .checked_add(outcome.event_log_entries.len())
                .ok_or(AttemptWorkerFailure::Terminal(
                    QemuFreshModeledDriverError::LimitExceeded {
                        limit: "fresh-campaign-event-log-entry-count",
                    },
                ))?;
            configuration = append_quantum(
                &mut event_log,
                &mut event_log_bytes,
                &mut discoveries,
                &mut terminal_quiescence,
                &mut terminal_at,
                false,
                outcome,
            )?;
            require_settled_network(lifecycle)?;
            return modeled_stop_outcome(
                lifecycle,
                context,
                QemuFreshPendingObservation {
                    input: input.clone(),
                    configuration,
                    stop: ModeledStop::ReplayBoundary,
                    event_log,
                    event_log_bytes,
                    discoveries: discoveries.discoveries,
                    preselection: None,
                    terminal_quiescence,
                    terminal_at,
                    completed_quanta,
                    attempt_event_count,
                },
            );
        }
        let policy_stop = terminal_stop
            .is_none()
            .then(|| policy_timeout_at(input.attempt().stop(), outcome.frontier, completed_quanta))
            .flatten();
        let observation_stop = if terminal_stop.is_none()
            && policy_stop.is_none()
            && matches!(
                input.attempt().stop().primary(),
                StopCondition::Observation(_)
            ) {
            let evidence = QuantumStopEvidence {
                properties: input.scenario().properties(),
                outcome: &outcome,
                observed_event_count,
                quantum_start_completed_quanta,
                completed_quanta,
                discoveries: &discoveries.discoveries,
                prior_entries: &event_log,
            };
            reached_requested_stop(input.attempt().stop(), &evidence)
                .map_err(AttemptWorkerFailure::Terminal)?
        } else {
            None
        };
        if terminal_stop.is_none() && policy_stop.is_none() && observation_stop.is_none() {
            resolve_pending_guest_choices(
                lifecycle,
                input,
                context,
                &mut outcome,
                &mut discoveries,
            )?;
        }
        let stop = if let Some(stop) = terminal_stop {
            Some(stop)
        } else if policy_stop.is_some() {
            policy_stop
        } else if observation_stop.is_some() {
            observation_stop
        } else {
            let evidence = QuantumStopEvidence {
                properties: input.scenario().properties(),
                outcome: &outcome,
                observed_event_count,
                quantum_start_completed_quanta,
                completed_quanta,
                discoveries: &discoveries.discoveries,
                prior_entries: &event_log,
            };
            reached_requested_stop(input.attempt().stop(), &evidence)
                .map_err(AttemptWorkerFailure::Terminal)?
        };
        observed_event_count = observed_event_count
            .checked_add(outcome.event_log_entries.len())
            .ok_or(AttemptWorkerFailure::Terminal(
                QemuFreshModeledDriverError::LimitExceeded {
                    limit: "fresh-campaign-event-log-entry-count",
                },
            ))?;
        let retain_environment_fault_discoveries = matches!(
            stop.as_ref(),
            Some(ModeledStop::Reached(stop))
                if stop == input.attempt().stop().primary() && stop.accepts_next_choice()
        ) || matches!(
            stop.as_ref(),
            Some(ModeledStop::BoundedPrimaryReached { stop, .. })
                if stop.primary().accepts_next_choice()
        );
        configuration = append_quantum(
            &mut event_log,
            &mut event_log_bytes,
            &mut discoveries,
            &mut terminal_quiescence,
            &mut terminal_at,
            retain_environment_fault_discoveries,
            outcome,
        )?;
        if let Some(target) = replay_target {
            if target.matches(&configuration, completed_quanta, terminal_at, &event_log) {
                require_settled_network(lifecycle)?;
                return modeled_stop_outcome(
                    lifecycle,
                    context,
                    QemuFreshPendingObservation {
                        input: input.clone(),
                        configuration,
                        stop: ModeledStop::ReplayBoundary,
                        event_log,
                        event_log_bytes,
                        discoveries: discoveries.discoveries,
                        preselection: None,
                        terminal_quiescence,
                        terminal_at,
                        completed_quanta,
                        attempt_event_count: observed_event_count,
                    },
                );
            }
            if stop.is_some() {
                return Err(AttemptWorkerFailure::Terminal(
                    QemuFreshModeledDriverError::SelectedResumeBeyondAttemptStop,
                ));
            }
            if target.was_passed(completed_quanta, terminal_at) {
                return Err(AttemptWorkerFailure::Terminal(
                    QemuFreshModeledDriverError::SelectedResumeBoundaryMismatch,
                ));
            }
        }
        let Some(stop) = stop else {
            if checkpoint_is_ready(lifecycle, context)? {
                return Ok(QemuFreshDriveOutcome::CheckpointRequested(
                    QemuCheckpointChoiceProvenance::new(configuration, discoveries.discoveries),
                ));
            }
            continue;
        };

        if preselection_handoff.is_some() && !is_next_choice_stop(&stop) {
            return Err(AttemptWorkerFailure::Terminal(
                QemuFreshModeledDriverError::Scheduler(SchedulerError::BoundaryViolation {
                    message: String::from(
                        "live-network preselection was handed off without a next-choice stop",
                    ),
                }),
            ));
        }

        require_settled_network(lifecycle)?;
        return modeled_stop_outcome(
            lifecycle,
            context,
            QemuFreshPendingObservation {
                input: input.clone(),
                configuration,
                stop,
                event_log,
                event_log_bytes,
                discoveries: discoveries.discoveries,
                preselection: preselection_handoff,
                terminal_quiescence,
                terminal_at,
                completed_quanta,
                attempt_event_count: observed_event_count,
            },
        );
    }
}

fn modeled_stop_outcome(
    lifecycle: &mut (impl QemuModeledAttemptLifecycle + ?Sized),
    context: &AttemptExecutionContext,
    pending: QemuFreshPendingObservation,
) -> Result<
    QemuFreshDriveOutcome<QemuFreshPendingObservation>,
    AttemptWorkerFailure<QemuFreshModeledDriverError>,
> {
    if !matches!(
        context.start_mode(),
        AttemptStartMode::SavepointCapture { .. }
    ) {
        return Ok(QemuFreshDriveOutcome::Observation(pending));
    }
    if !context.checkpoint_request().is_requested() {
        return Err(classify_scheduler_error(
            SchedulerError::BoundaryViolation {
                message: String::from(
                    "savepoint capture reached its stop without a checkpoint request",
                ),
            },
        ));
    }
    // A savepoint capture stop that cannot be captured completely fails closed
    // rather than producing a partial checkpoint or advancing further.
    if let Some(refusal) = lifecycle
        .exact_checkpoint_refusal()
        .map_err(classify_scheduler_error)?
    {
        return Err(AttemptWorkerFailure::Terminal(
            QemuFreshModeledDriverError::SavepointCaptureNotCheckpointReady { refusal },
        ));
    }
    Ok(QemuFreshDriveOutcome::CheckpointRequested(
        pending.into_checkpoint_choices(),
    ))
}
