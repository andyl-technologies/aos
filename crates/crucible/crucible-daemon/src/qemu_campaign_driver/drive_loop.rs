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
        input.attempt().stop().accepts_next_choice()
            && replay_target.is_none()
            && crate::qemu_campaign_lifecycle::scenario_uses_live_network_choice_pause(
                input.scenario(),
            ),
    );
    lifecycle.set_live_storage_choice_pause(
        input.attempt().stop().accepts_next_choice()
            && replay_target.is_none()
            && crate::qemu_campaign_lifecycle::scenario_has_searchable_storage_signal_bindings(
                input.scenario(),
            ),
    );
    let mut parallel_boot =
        EnvoyParallelBoot::arm(input, replay_target.is_none(), &event_log, lifecycle);
    let mut console_crash_detector =
        KernelConsoleCrashDetector::new(context.console_crash_detector());
    let mut hang_detector = VirtualTimeHangDetector::new(context.hang_detector());
    if replay_target.is_none() {
        let _ = console_crash_detector.observe_quantum_entries(&event_log);
        hang_detector.seed_from_entries(&event_log);
    }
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

    let mut network_fault_tracker = NetworkFaultMarkerTracker::from_entries(&event_log);
    let mut resolved_network_branches = input.signal_fault_replay().network_branches().to_vec();
    let initial_choice_count = discoveries.discoveries.len();
    let initial_network_entries = discover_or_resolve_initial_network_fault_choice(
        lifecycle,
        input,
        InitialNetworkFaultBoundary {
            configuration: &mut configuration,
            tracker: &network_fault_tracker,
            resolved_branches: &mut resolved_network_branches,
            frontier: terminal_at,
            quiescence: terminal_quiescence.as_ref(),
            discoveries: &mut discoveries,
            replay_target_present: replay_target.is_some(),
        },
    )?;
    if !initial_network_entries.is_empty() {
        observed_event_count = observed_event_count
            .checked_add(initial_network_entries.len())
            .ok_or(AttemptWorkerFailure::Terminal(
                QemuFreshModeledDriverError::LimitExceeded {
                    limit: "fresh-campaign-event-log-entry-count",
                },
            ))?;
        let prev_event_log_len = event_log.len();
        append_event_entries(
            &mut event_log,
            &mut event_log_bytes,
            initial_network_entries,
        )
        .map_err(AttemptWorkerFailure::Terminal)?;
        network_fault_tracker.observe_entries(&event_log[prev_event_log_len..]);
    }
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
    let prev_event_log_len = event_log.len();
    append_event_entries(&mut event_log, &mut event_log_bytes, initial_reply_entries)
        .map_err(AttemptWorkerFailure::Terminal)?;
    network_fault_tracker.observe_entries(&event_log[prev_event_log_len..]);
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
    let mut storage_preselection_handoff = None;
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
        let quantum_start_discoveries_len = discoveries.discoveries.len();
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

        let pending_default_network_fault = discover_quantum_network_fault_choice(
            lifecycle,
            input,
            QuantumNetworkFaultBoundary {
                tracker: &network_fault_tracker,
                resolved_branches: &resolved_network_branches,
                outcome: &mut outcome,
                was_parallel_boot,
                discoveries: &discoveries,
                replay_target_present: replay_target.is_some(),
            },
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
        let mut guest_crash_stop = if replay_target.is_none() {
            console_crash_detector
                .observe_quantum_entries(&outcome.event_log_entries)
                .map(|detection| ModeledStop::GuestCrash(detection.crash_class))
                .or_else(|| {
                    hang_detector
                        .observe_quantum(
                            outcome.frontier,
                            completed_quanta,
                            outcome.scheduler_quiescence.as_ref(),
                            &outcome.event_log_entries,
                        )
                        .map(|detection| {
                            ModeledStop::GuestCrash(String::from(detection.crash_class))
                        })
                })
        } else {
            None
        };
        if let Some(choice) = lifecycle.live_network_preselection() {
            let fallback_reached = matches!(
                input.attempt().stop().primary(),
                StopCondition::NextChoiceOrExecutionQuanta { execution_quanta }
                    if completed_quanta >= *execution_quanta
            );
            let higher_priority_stop = lifecycle.terminal_verdict_for_stop().is_some()
                || guest_crash_stop.is_some()
                || policy_timeout_at(input.attempt().stop(), outcome.frontier, completed_quanta)
                    .is_some()
                || fallback_reached;
            if higher_priority_stop {
                let mut settled_any = false;
                while lifecycle.live_network_preselection().is_some() {
                    let settled = lifecycle
                        .settle_live_network_preselection()
                        .map_err(classify_scheduler_error)?;
                    if settled_any {
                        outcome.configuration = settled.configuration;
                        outcome.frontier = settled.frontier;
                        outcome.decisions.extend(settled.decisions);
                        outcome
                            .discovered_choices
                            .extend(settled.discovered_choices);
                        outcome.event_log_entries.extend(settled.event_log_entries);
                        if settled.advanced_node.is_some() {
                            outcome.advanced_node = settled.advanced_node;
                        }
                        outcome.scheduler_quiescence = settled.scheduler_quiescence;
                    } else {
                        outcome = settled;
                        settled_any = true;
                    }
                }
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
                if replay_target.is_none() && guest_crash_stop.is_none() {
                    guest_crash_stop = console_crash_detector
                        .observe_quantum_entries(&outcome.event_log_entries)
                        .map(|detection| ModeledStop::GuestCrash(detection.crash_class));
                }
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
        if let Some(choice) = lifecycle.live_storage_preselection() {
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
                let mut settled_any = false;
                while lifecycle.live_storage_preselection().is_some() {
                    let settled = lifecycle
                        .settle_live_storage_preselection()
                        .map_err(classify_scheduler_error)?;
                    if settled_any {
                        outcome.configuration = settled.configuration;
                        outcome.frontier = settled.frontier;
                        outcome.decisions.extend(settled.decisions);
                        outcome
                            .discovered_choices
                            .extend(settled.discovered_choices);
                        outcome.event_log_entries.extend(settled.event_log_entries);
                        if settled.advanced_node.is_some() {
                            outcome.advanced_node = settled.advanced_node;
                        }
                        outcome.scheduler_quiescence = settled.scheduler_quiescence;
                    } else {
                        outcome = settled;
                        settled_any = true;
                    }
                }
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
            } else {
                if outcome.configuration != choice.parent
                    || !outcome.discovered_choices.contains(&choice.discovery)
                {
                    return Err(AttemptWorkerFailure::Terminal(
                        QemuFreshModeledDriverError::Scheduler(SchedulerError::BoundaryViolation {
                            message: String::from(
                                "live-storage preselection disagrees with its observed parent",
                            ),
                        }),
                    ));
                }
                lifecycle
                    .handoff_live_storage_preselection(&choice)
                    .map_err(classify_scheduler_error)?;
                storage_preselection_handoff = Some(choice);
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
        let policy_stop = (terminal_stop.is_none() && guest_crash_stop.is_none())
            .then(|| policy_timeout_at(input.attempt().stop(), outcome.frontier, completed_quanta))
            .flatten();
        let observation_stop = if terminal_stop.is_none()
            && guest_crash_stop.is_none()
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
        if terminal_stop.is_none()
            && guest_crash_stop.is_none()
            && policy_stop.is_none()
            && observation_stop.is_none()
        {
            if let Some(selectable) = pending_default_network_fault {
                let entries = resolve_default_network_fault_choice(
                    lifecycle,
                    input,
                    selectable,
                    &mut discoveries,
                    &mut resolved_network_branches,
                    &mut outcome.configuration,
                )?;
                outcome.event_log_entries.extend(entries);
            }
            resolve_pending_guest_choices(
                lifecycle,
                input,
                context,
                &mut outcome,
                &mut discoveries,
            )?;
        }
        let mut stop = if let Some(stop) = terminal_stop {
            Some(stop)
        } else if guest_crash_stop.is_some() {
            guest_crash_stop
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
        if stop.is_none() {
            let fail_closed_on_time_limit = matches!(
                context.start_mode(),
                AttemptStartMode::SavepointCapture { .. }
            ) || replay_target.is_some();
            stop = quantum_quiesced_without_progress(
                lifecycle,
                &outcome,
                &configuration,
                terminal_at,
                quantum_start_completed_quanta,
                completed_quanta,
                quantum_start_discoveries_len,
                discoveries.discoveries.len(),
                preselection_handoff.is_some() || storage_preselection_handoff.is_some(),
                matches!(input.attempt().stop().primary(), StopCondition::Terminal),
                fail_closed_on_time_limit,
            )?;
        }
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
        let prev_event_log_len = event_log.len();
        configuration = append_quantum(
            &mut event_log,
            &mut event_log_bytes,
            &mut discoveries,
            &mut terminal_quiescence,
            &mut terminal_at,
            retain_environment_fault_discoveries,
            outcome,
        )?;
        network_fault_tracker.observe_entries(&event_log[prev_event_log_len..]);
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
            if replay_target.is_none()
                && !configuration.is_genesis()
                && matches!(context.start_mode(), AttemptStartMode::Execute)
                && let Ok(event_count) = u64::try_from(event_log.len())
            {
                lifecycle.observe_pre_failure_checkpoint_boundary(
                    &configuration,
                    &discoveries.discoveries,
                    event_count,
                );
            }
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
        if storage_preselection_handoff.is_some() && !is_next_choice_stop(&stop) {
            return Err(AttemptWorkerFailure::Terminal(
                QemuFreshModeledDriverError::Scheduler(SchedulerError::BoundaryViolation {
                    message: String::from(
                        "live-storage preselection was handed off without a next-choice stop",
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

// crucible-lint: allow rust-allow -- local exception is documented at the allow site.
#[allow(clippy::too_many_arguments)]
fn quantum_quiesced_without_progress(
    lifecycle: &(impl QemuModeledAttemptLifecycle + ?Sized),
    outcome: &QuantumOutcome,
    previous_configuration: &Configuration,
    previous_frontier: VirtualTime,
    quantum_start_completed_quanta: u64,
    completed_quanta: u64,
    quantum_start_discoveries_len: usize,
    discoveries_len: usize,
    has_preselection_handoff: bool,
    allow_time_limit_terminal: bool,
    fail_closed_on_time_limit: bool,
) -> Result<Option<ModeledStop>, AttemptWorkerFailure<QemuFreshModeledDriverError>> {
    let made_no_progress = completed_quanta == quantum_start_completed_quanta
        && outcome.advanced_node.is_none()
        && outcome.resolved_events.is_empty()
        && outcome.decisions.is_empty()
        && outcome.discovered_choices.is_empty()
        && outcome.event_log_entries.is_empty()
        && outcome.frontier <= previous_frontier
        && outcome.configuration == *previous_configuration
        && discoveries_len == quantum_start_discoveries_len
        && !has_preselection_handoff
        && lifecycle.live_network_preselection().is_none()
        && lifecycle.live_storage_preselection().is_none()
        && !lifecycle.has_held_host_stop()
        && lifecycle.pending_network_output_count() == 0;
    if !made_no_progress {
        return Ok(None);
    }

    let is_quiescent = outcome
        .scheduler_quiescence
        .as_ref()
        .is_some_and(SchedulerQuiescence::is_quiescent);
    if is_quiescent {
        return Ok(Some(ModeledStop::TerminalPassed));
    }

    if !lifecycle
        .reached_time_limit()
        .map_err(classify_scheduler_error)?
    {
        return Ok(None);
    }

    if allow_time_limit_terminal {
        return Ok(Some(ModeledStop::TerminalPassed));
    }

    if fail_closed_on_time_limit {
        return Err(AttemptWorkerFailure::Terminal(
            QemuFreshModeledDriverError::Scheduler(SchedulerError::BoundaryViolation {
                message: String::from(
                    "scheduler reached virtual time limit without satisfying the requested stop condition",
                ),
            }),
        ));
    }

    // Normal executions that exhaust the virtual-time ceiling before reaching
    // a non-terminal stop (e.g. default `--until quiescence`) seal as a modeled
    // virtual-time timeout so event logs, guest console output, and artifacts
    // are retained instead of aborted as a boundary violation.
    Ok(Some(ModeledStop::ModeledTimeout(String::from(
        "virtual-time",
    ))))
}
