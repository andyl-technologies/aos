//! Canonical backend evidence admission after a prepared scheduler RUN.

use super::*;

pub(super) struct BackendBoundaryEvidence {
    pub(super) staged_inputs: BTreeSet<ScheduledEventKey>,
    pub(super) rng_evidence: Vec<BackendRngEvidence>,
    pub(super) network_outputs: Vec<BackendNetworkOutput>,
    pub(super) observations: Vec<ObservableEvent>,
}

pub(super) struct BackendOutcomeAdmission<'a, L, B, I> {
    pub(super) loop_impl: &'a mut L,
    pub(super) backend: &'a mut B,
    pub(super) network_output_interceptor: &'a mut I,
    pub(super) pending_network_outputs: &'a mut Vec<BackendNetworkOutput>,
    pub(super) frozen_network_output_times: &'a mut BTreeMap<(NodeId, u64), VirtualTime>,
    pub(super) pending_observations: &'a mut Vec<ObservableEvent>,
    pub(super) preselection: &'a mut Option<BackendPendingPreselection>,
    pub(super) pause_before_live_network_choice: bool,
    pub(super) network_release_at: VirtualTime,
}

/// Returns when one frame may leave the pending queue: its emission time, or
/// a later adapter release coordinate while the frame is in custody.
pub(super) fn pending_network_release_time<L: QuantumLoop>(
    loop_impl: &L,
    frozen_network_output_times: &BTreeMap<(NodeId, u64), VirtualTime>,
    output: &BackendNetworkOutput,
) -> Result<VirtualTime, SchedulerError> {
    let at = pending_network_output_time(loop_impl, frozen_network_output_times, output)?;
    let resume = VirtualTime {
        ticks: output.fault_continuation.cursor().not_before_ticks(),
    };

    Ok(at.max(resume))
}

/// Returns the earliest pending frame and the time it may leave the queue.
pub(super) fn earliest_pending_network_release<'a, L: QuantumLoop>(
    loop_impl: &L,
    frozen_network_output_times: &BTreeMap<(NodeId, u64), VirtualTime>,
    pending_network_outputs: &'a [BackendNetworkOutput],
) -> Result<Option<(VirtualTime, &'a BackendNetworkOutput)>, SchedulerError> {
    let mut earliest: Option<(VirtualTime, &BackendNetworkOutput)> = None;
    for output in pending_network_outputs {
        let at = pending_network_release_time(loop_impl, frozen_network_output_times, output)?;
        if earliest.is_none_or(|(current, _)| at < current) {
            earliest = Some((at, output));
        }
    }

    Ok(earliest)
}

/// Intercepts each frame at its own release time.
///
/// A frame's fault coordinate is its release time from
/// [`pending_network_release_time`], a function of the frame alone. The time
/// of the publication that happens to admit it, or the committed frontier,
/// which an idle node's lagging clock holds back, would depend on how the
/// host split the RUNs around it, and so would every fault decision taken
/// there. `outputs` arrive in release-time order; frames sharing a release
/// time are intercepted together, and the surviving frames keep their order.
///
/// # Errors
///
/// Returns [`SchedulerError`] when a release time cannot be converted or the
/// interceptor refuses a frame.
pub(super) fn intercept_at_release_times<L, B, I>(
    network_output_interceptor: &mut I,
    loop_impl: &mut L,
    backend: &mut B,
    frozen_network_output_times: &BTreeMap<(NodeId, u64), VirtualTime>,
    pending_network_outputs: &mut Vec<BackendNetworkOutput>,
    outputs: &mut Vec<BackendNetworkOutput>,
) -> Result<Vec<SchedulerEventLogAppend>, SchedulerError>
where
    L: QuantumLoop,
    I: BackendNetworkOutputInterceptor<L, B>,
{
    let mut timed = Vec::with_capacity(outputs.len());
    for output in std::mem::take(outputs) {
        let at = pending_network_release_time(loop_impl, frozen_network_output_times, &output)?;
        timed.push((at, output));
    }

    let mut appends = Vec::new();
    let mut timed = timed.into_iter().peekable();
    while let Some((at, first)) = timed.next() {
        let mut group = vec![first];
        while let Some((_, output)) = timed.next_if(|(next_at, _)| *next_at == at) {
            group.push(output);
        }
        appends.extend(network_output_interceptor.intercept_network_outputs(
            loop_impl,
            backend,
            at,
            pending_network_outputs,
            &mut group,
        )?);
        outputs.extend(group);
    }

    Ok(appends)
}

pub(super) fn complete_backend_outcome_on<L, B, I>(
    admission: BackendOutcomeAdmission<'_, L, B, I>,
    mut outcome: QuantumOutcome,
    evidence: BackendBoundaryEvidence,
) -> Result<QuantumOutcome, SchedulerError>
where
    L: QuantumLoop,
    B: SimulationBackend,
    I: BackendNetworkOutputInterceptor<L, B>,
{
    let BackendBoundaryEvidence {
        staged_inputs,
        rng_evidence,
        network_outputs,
        observations,
    } = evidence;
    let BackendOutcomeAdmission {
        loop_impl,
        backend,
        network_output_interceptor,
        pending_network_outputs,
        frozen_network_output_times,
        pending_observations,
        preselection,
        pause_before_live_network_choice,
        network_release_at,
    } = admission;

    for event in &outcome.resolved_events {
        if staged_inputs.contains(&event.key) {
            continue;
        }
        let ScheduledEventPayload::BackendInput(input) = &event.payload else {
            continue;
        };
        let backend_time = loop_impl.backend_effect_time(&input.node, event.key.virtual_time())?;
        backend.apply_to_node(
            &input.node,
            &BackendEffect::DeliverInput(input.clone()),
            backend_time,
        )?;
    }
    let resolved_observations = outcome
        .resolved_events
        .iter()
        .map(|event| loop_impl.resolved_event_observation(event))
        .collect::<Result<Vec<_>, SchedulerError>>()?;
    pending_observations.extend(resolved_observations.into_iter().flatten());
    let observations = normalize_backend_observations(loop_impl, observations, outcome.frontier)?;
    pending_network_outputs.extend(network_outputs);
    let mut timed_network_outputs = std::mem::take(pending_network_outputs)
        .into_iter()
        .map(|output| {
            pending_network_release_time(loop_impl, frozen_network_output_times, &output)
                .map(|at| (at, output))
        })
        .collect::<Result<Vec<_>, _>>()?;
    timed_network_outputs.sort_by(|(left_at, left), (right_at, right)| {
        (
            left_at,
            left.fault_continuation
                .cursor()
                .queue_priority()
                .unwrap_or(crate::model::NetworkBundlePriority::Normal.rank()),
            &left.source,
            left.sequence,
            &left.destination,
            &left.route,
            &left.fault_continuation,
            &left.payload,
        )
            .cmp(&(
                right_at,
                right
                    .fault_continuation
                    .cursor()
                    .queue_priority()
                    .unwrap_or(crate::model::NetworkBundlePriority::Normal.rank()),
                &right.source,
                right.sequence,
                &right.destination,
                &right.route,
                &right.fault_continuation,
                &right.payload,
            ))
    });
    let committed =
        timed_network_outputs.partition_point(|(at, _output)| at.ticks <= network_release_at.ticks);
    *pending_network_outputs = timed_network_outputs
        .drain(committed..)
        .map(|(_at, output)| output)
        .collect();
    let network_outputs = timed_network_outputs
        .into_iter()
        .map(|(_at, output)| output)
        .collect::<Vec<_>>();
    let batches = if pause_before_live_network_choice {
        network_outputs
            .into_iter()
            .map(|output| loop_impl.backend_network_routes(output))
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .flatten()
            .map(|output| vec![output])
            .collect()
    } else {
        vec![network_outputs]
    };
    let mut batches = batches.into_iter();
    while let Some(mut network_outputs) = batches.next() {
        if network_outputs.is_empty() {
            continue;
        }
        if pause_before_live_network_choice && network_outputs.len() == 1 {
            let release_at = pending_network_release_time(
                loop_impl,
                frozen_network_output_times,
                &network_outputs[0],
            )?;
            if let Some(choice) = network_output_interceptor.preview_network_output_preselection(
                loop_impl,
                release_at,
                &network_outputs[0],
            )? {
                outcome.discovered_choices.push(choice.discovery.clone());
                *preselection = Some(BackendPendingPreselection {
                    choice,
                    remaining_outputs: network_outputs,
                    remaining_unintercepted_outputs: batches.flatten().collect(),
                    pending_network_outputs: std::mem::take(pending_network_outputs),
                    pending_observations: std::mem::take(pending_observations),
                    rng_evidence,
                    observations,
                    outcome: outcome.clone(),
                    handed_off: false,
                    from_interceptor: true,
                    selected: None,
                    selected_decision_count: 0,
                    selected_event_count: 0,
                });
                return Ok(outcome);
            }
        }
        let appends = intercept_at_release_times(
            network_output_interceptor,
            loop_impl,
            backend,
            frozen_network_output_times,
            pending_network_outputs,
            &mut network_outputs,
        )?;
        for append in appends {
            outcome.event_log_entries.extend(append.entries);
            outcome.event_log_segment_bytes = append.segment_bytes;
            outcome.event_log_segment_text = append.segment_text;
            outcome.event_log_segment_hash = append.segment_hash;
            outcome.event_log_offset = append.offset;
        }
        if network_outputs.is_empty() {
            continue;
        }
        // The current physical route was intercepted before any later route.
        // A pure interceptor may produce a further ordered suffix; the
        // scheduler reserves that suffix without selecting it by default.
        let routes_are_exact = if pause_before_live_network_choice {
            network_outputs.iter().try_fold(true, |exact, output| {
                loop_impl
                    .backend_network_route_count(output)
                    .map(|count| exact && count == 1)
            })?
        } else {
            false
        };
        if pause_before_live_network_choice && !routes_are_exact {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "live network choice pause requires an exact directed World route",
                ),
            });
        }
        let can_pause = pause_before_live_network_choice;
        let admission = if can_pause {
            loop_impl.append_backend_network_outputs_until_choice(
                network_outputs,
                frozen_network_output_times,
            )?
        } else {
            let (decisions, discoveries, configuration, append) = loop_impl
                .append_backend_network_outputs(network_outputs, frozen_network_output_times)?;
            BackendNetworkAdmission::Settled {
                decisions,
                discoveries,
                configuration,
                append,
            }
        };
        let (recorded, discovered_choices, configuration, append, pending) = match admission {
            BackendNetworkAdmission::Settled {
                decisions,
                discoveries,
                configuration,
                append,
            } => (decisions, discoveries, configuration, append, None),
            BackendNetworkAdmission::Preselection {
                decisions,
                discoveries,
                configuration,
                append,
                reservation,
                remaining,
            } => (
                decisions,
                discoveries,
                configuration,
                append,
                Some((*reservation, remaining)),
            ),
        };
        outcome.decisions.extend(recorded);
        outcome.discovered_choices.extend(discovered_choices);
        outcome.configuration = configuration;
        outcome.event_log_entries.extend(append.entries);
        outcome.event_log_segment_bytes = append.segment_bytes;
        outcome.event_log_segment_text = append.segment_text;
        outcome.event_log_segment_hash = append.segment_hash;
        outcome.event_log_offset = append.offset;
        if let Some((choice, remaining_outputs)) = pending {
            *preselection = Some(BackendPendingPreselection {
                choice,
                remaining_outputs,
                remaining_unintercepted_outputs: batches.flatten().collect(),
                pending_network_outputs: std::mem::take(pending_network_outputs),
                pending_observations: std::mem::take(pending_observations),
                rng_evidence,
                observations,
                outcome: outcome.clone(),
                handed_off: false,
                from_interceptor: false,
                selected: None,
                selected_decision_count: 0,
                selected_event_count: 0,
            });
            return Ok(outcome);
        }
    }
    let causal_decisions = rng_evidence;
    if !causal_decisions.is_empty() {
        let (recorded, discovered_choices, configuration, append) =
            loop_impl.append_backend_rng_evidence(causal_decisions)?;
        outcome.decisions.extend(recorded);
        outcome.discovered_choices.extend(discovered_choices);
        outcome.configuration = configuration;
        outcome.event_log_entries.extend(append.entries);
        outcome.event_log_segment_bytes = append.segment_bytes;
        outcome.event_log_segment_text = append.segment_text;
        outcome.event_log_segment_hash = append.segment_hash;
        outcome.event_log_offset = append.offset;
    }
    pending_observations.extend(observations);
    sort_pending_observations(pending_observations);
    let committed =
        pending_observations.partition_point(|event| event.at().ticks <= outcome.frontier.ticks);
    let observations = pending_observations.drain(..committed).collect::<Vec<_>>();
    if !observations.is_empty() {
        let append =
            loop_impl.append_backend_observations_at_boundary(observations, outcome.frontier)?;
        outcome.event_log_entries.extend(append.entries);
        outcome.event_log_segment_bytes = append.segment_bytes;
        outcome.event_log_segment_text = append.segment_text;
        outcome.event_log_segment_hash = append.segment_hash;
        outcome.event_log_offset = append.offset;
    }
    Ok(outcome)
}
