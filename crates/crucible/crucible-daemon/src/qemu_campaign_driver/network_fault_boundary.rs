//! Host-verified all-VM boundary for one atomic network fault choice.

use super::*;
use crucible_engine::{
    Icount, NetworkFaultSelectable, SIM_TICKS_PER_INSTRUCTION, SchedulerQuiescenceBlocker,
    SchedulingNodeKind,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct TrackedPhaseMarker {
    node: NodeId,
    retired_icount: Icount,
    at: VirtualTime,
    sequence: u64,
}

/// Incremental tracker for network-fault phase markers and trailing observable
/// or resolved event-log sequences over the retained attempt event log.
#[derive(Clone, Debug, Default)]
pub(super) struct NetworkFaultMarkerTracker {
    latest_phase: Option<(u64, NetworkFaultPhase)>,
    phase_markers: [Vec<TrackedPhaseMarker>; 2],
    latest_observable_or_resolved_seq: Option<u64>,
}

impl NetworkFaultMarkerTracker {
    /// Seeds a tracker from an initial retained event-log prefix.
    pub(super) fn from_entries(entries: &[SchedulerEventLogEntry]) -> Self {
        let mut tracker = Self::default();
        tracker.observe_entries(entries);
        tracker
    }

    /// Folds newly committed event-log entries into the tracked marker state.
    pub(super) fn observe_entries(&mut self, entries: &[SchedulerEventLogEntry]) {
        for entry in entries {
            self.observe_entry(entry);
        }
    }

    fn observe_entry(&mut self, entry: &SchedulerEventLogEntry) {
        if is_observable_or_resolved_entry(entry) {
            self.latest_observable_or_resolved_seq = Some(
                self.latest_observable_or_resolved_seq
                    .map_or(entry.sequence(), |prev| prev.max(entry.sequence())),
            );
        }
        let SchedulerEventLogPayload::Observable(ObservableEventPayload::GuestMarker {
            retired_icount,
            node,
            marker,
        }) = entry.payload()
        else {
            return;
        };
        let Some(phase) = marker_phase(&marker.name) else {
            return;
        };
        if self
            .latest_phase
            .is_none_or(|(sequence, _)| entry.sequence() >= sequence)
        {
            self.latest_phase = Some((entry.sequence(), phase));
        }
        self.phase_markers[phase_index(phase)].push(TrackedPhaseMarker {
            node: node.clone(),
            retired_icount: *retired_icount,
            at: entry.at(),
            sequence: entry.sequence(),
        });
    }

    fn markers_for_phase(&self, phase: NetworkFaultPhase) -> &[TrackedPhaseMarker] {
        &self.phase_markers[phase_index(phase)]
    }
}

const fn phase_index(phase: NetworkFaultPhase) -> usize {
    match phase {
        NetworkFaultPhase::First => 0,
        NetworkFaultPhase::Followup => 1,
    }
}

fn is_observable_or_resolved_entry(entry: &SchedulerEventLogEntry) -> bool {
    matches!(
        entry.payload(),
        SchedulerEventLogPayload::Observable(_)
            | SchedulerEventLogPayload::ResolvedHappening(_)
            | SchedulerEventLogPayload::FaultObservation(_)
    )
}

/// Mutable driver state and boundary evidence for initial network-fault choice discovery.
pub(super) struct InitialNetworkFaultBoundary<'a> {
    pub(super) configuration: &'a mut Configuration,
    pub(super) tracker: &'a NetworkFaultMarkerTracker,
    pub(super) resolved_branches: &'a mut Vec<crucible_engine::NetworkFaultCampaignBranch>,
    pub(super) frontier: VirtualTime,
    pub(super) quiescence: Option<&'a SchedulerQuiescence>,
    pub(super) discoveries: &'a mut RetainedChoiceDiscoveries,
    pub(super) replay_target_present: bool,
}

/// Adds or resolves a network choice already proven at the initial scheduler boundary.
///
/// # Errors
///
/// Returns an attempt failure if discovery, default resolution, or bounded retention fails.
pub(super) fn discover_or_resolve_initial_network_fault_choice(
    lifecycle: &mut (impl QemuModeledAttemptLifecycle + ?Sized),
    input: &CrucibleAttemptExecution,
    boundary: InitialNetworkFaultBoundary<'_>,
) -> Result<Vec<SchedulerEventLogEntry>, AttemptWorkerFailure<QemuFreshModeledDriverError>> {
    let InitialNetworkFaultBoundary {
        configuration,
        tracker,
        resolved_branches,
        frontier,
        quiescence,
        discoveries,
        replay_target_present,
    } = boundary;
    let Some(selectable) = next_network_fault_selectable_with_tracker(
        lifecycle,
        input,
        NetworkFaultBoundaryObservation {
            parent: configuration,
            tracker,
            new_entries: &[],
            branches: resolved_branches,
            frontier,
            quiescence,
        },
    )
    .map_err(AttemptWorkerFailure::Terminal)?
    else {
        return Ok(Vec::new());
    };
    if input.attempt().stop().accepts_next_choice() {
        let discovery = selectable.discovery().map_err(|error| {
            AttemptWorkerFailure::Terminal(QemuFreshModeledDriverError::Campaign(error))
        })?;
        discoveries
            .insert(discovery)
            .map_err(AttemptWorkerFailure::Terminal)?;
        return Ok(Vec::new());
    }
    if replay_target_present {
        return Ok(Vec::new());
    }
    resolve_default_network_fault_choice(
        lifecycle,
        input,
        selectable,
        discoveries,
        resolved_branches,
        configuration,
    )
}

/// Adds a new quantum's network discovery once, preserving retained order.
///
/// # Errors
///
/// Returns an attempt failure if the opportunity identity cannot be addressed.
pub(super) fn append_new_network_fault_discovery(
    discovery: ChoiceDiscovery,
    retained: &RetainedChoiceDiscoveries,
    outcome: &mut QuantumOutcome,
) -> Result<(), AttemptWorkerFailure<QemuFreshModeledDriverError>> {
    let opportunity_id = discovery.opportunity().id().map_err(|error| {
        AttemptWorkerFailure::Terminal(QemuFreshModeledDriverError::Campaign(error))
    })?;
    if !retained.discoveries.contains_key(&opportunity_id)
        && !outcome.discovered_choices.iter().any(|existing| {
            existing
                .opportunity()
                .id()
                .is_ok_and(|existing_id| existing_id == opportunity_id)
        })
    {
        outcome.discovered_choices.push(discovery);
    }
    Ok(())
}

/// Post-quantum state and boot-mode context for network-fault choice discovery.
pub(super) struct QuantumNetworkFaultBoundary<'a> {
    pub(super) tracker: &'a NetworkFaultMarkerTracker,
    pub(super) resolved_branches: &'a [crucible_engine::NetworkFaultCampaignBranch],
    pub(super) outcome: &'a mut QuantumOutcome,
    pub(super) was_parallel_boot: bool,
    pub(super) discoveries: &'a RetainedChoiceDiscoveries,
    pub(super) replay_target_present: bool,
}

/// Admits a post-quantum network choice only after the serial boot boundary.
///
/// Returns a pending selectable when the attempt stop does not accept
/// `NextChoice` and the driver must apply the declared default selection to
/// release the all-VM phase barrier.
///
/// # Errors
///
/// Returns an attempt failure if the all-VM proof, boot boundary, or choice
/// identity is invalid.
pub(super) fn discover_quantum_network_fault_choice(
    lifecycle: &mut (impl QemuModeledAttemptLifecycle + ?Sized),
    input: &CrucibleAttemptExecution,
    boundary: QuantumNetworkFaultBoundary<'_>,
) -> Result<Option<NetworkFaultSelectable>, AttemptWorkerFailure<QemuFreshModeledDriverError>> {
    let QuantumNetworkFaultBoundary {
        tracker,
        resolved_branches,
        outcome,
        was_parallel_boot,
        discoveries,
        replay_target_present,
    } = boundary;
    let Some(selectable) = next_network_fault_selectable_with_tracker(
        lifecycle,
        input,
        NetworkFaultBoundaryObservation {
            parent: &outcome.configuration,
            tracker,
            new_entries: &outcome.event_log_entries,
            branches: resolved_branches,
            frontier: outcome.frontier,
            quiescence: outcome.scheduler_quiescence.as_ref(),
        },
    )
    .map_err(AttemptWorkerFailure::Terminal)?
    else {
        return Ok(None);
    };
    EnvoyParallelBoot::require_serial_network_boundary(was_parallel_boot)?;
    if input.attempt().stop().accepts_next_choice() || replay_target_present {
        let discovery = selectable.discovery().map_err(|error| {
            AttemptWorkerFailure::Terminal(QemuFreshModeledDriverError::Campaign(error))
        })?;
        append_new_network_fault_discovery(discovery, discoveries, outcome)?;
        return Ok(None);
    }
    Ok(Some(selectable))
}

/// Applies the declared default network-fault selection and releases all parked VMs.
///
/// # Errors
///
/// Returns an attempt failure if discovery retention, default selection
/// validation, or lifecycle application fails.
pub(super) fn resolve_default_network_fault_choice(
    lifecycle: &mut (impl QemuModeledAttemptLifecycle + ?Sized),
    input: &CrucibleAttemptExecution,
    selectable: NetworkFaultSelectable,
    discoveries: &mut RetainedChoiceDiscoveries,
    resolved_branches: &mut Vec<crucible_engine::NetworkFaultCampaignBranch>,
    configuration: &mut Configuration,
) -> Result<Vec<SchedulerEventLogEntry>, AttemptWorkerFailure<QemuFreshModeledDriverError>> {
    let discovery = selectable.discovery().map_err(|error| {
        AttemptWorkerFailure::Terminal(QemuFreshModeledDriverError::Campaign(error))
    })?;
    discoveries
        .insert(discovery)
        .map_err(AttemptWorkerFailure::Terminal)?;
    let selection = selectable.default_selection().map_err(|error| {
        AttemptWorkerFailure::Terminal(QemuFreshModeledDriverError::Campaign(error))
    })?;
    let branch = selectable.resolve_default(&selection).map_err(|error| {
        AttemptWorkerFailure::Terminal(QemuFreshModeledDriverError::NetworkFault(Box::new(error)))
    })?;
    let expected_nodes = input
        .scenario()
        .world()
        .vm_nodes()
        .iter()
        .map(|vm| vm.id.clone())
        .collect::<BTreeSet<_>>();
    let entries = lifecycle
        .apply_default_network_fault_branch(&branch, &expected_nodes)
        .map_err(classify_scheduler_error)?;
    *configuration = branch.selected().clone();
    resolved_branches.push(branch);
    Ok(entries)
}

pub(crate) fn phase_marker(phase: NetworkFaultPhase) -> &'static str {
    match phase {
        NetworkFaultPhase::First => "fault.transport.ready",
        NetworkFaultPhase::Followup => "fault.followup.ready",
    }
}

fn marker_phase(marker: &str) -> Option<NetworkFaultPhase> {
    match marker {
        "fault.transport.ready" => Some(NetworkFaultPhase::First),
        "fault.followup.ready" => Some(NetworkFaultPhase::Followup),
        _ => None,
    }
}

pub(super) fn validate_phase_marker_coordinate(
    phase: NetworkFaultPhase,
    entry: &SchedulerEventLogEntry,
    node: &NodeId,
    expected_nodes: &BTreeSet<NodeId>,
    frontier: VirtualTime,
) -> Result<(), QemuFreshModeledDriverError> {
    validate_phase_marker_coordinate_parts(
        phase,
        entry.sequence(),
        entry.at(),
        node,
        expected_nodes,
        frontier,
    )
}

fn validate_phase_marker_coordinate_parts(
    phase: NetworkFaultPhase,
    sequence: u64,
    at: VirtualTime,
    node: &NodeId,
    expected_nodes: &BTreeSet<NodeId>,
    frontier: VirtualTime,
) -> Result<(), QemuFreshModeledDriverError> {
    if !expected_nodes.contains(node) {
        return Err(QemuFreshModeledDriverError::NetworkFaultMarkerUnknownVm {
            phase: phase_marker(phase),
            sequence,
            node: node.name.clone(),
        });
    }
    if at > frontier {
        return Err(QemuFreshModeledDriverError::NetworkFaultMarkerFuture {
            phase: phase_marker(phase),
            sequence,
            node: node.name.clone(),
            marker_tick: at.ticks,
            frontier_tick: frontier.ticks,
        });
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn next_network_fault_discovery(
    lifecycle: &mut (impl QemuModeledAttemptLifecycle + ?Sized),
    input: &CrucibleAttemptExecution,
    parent: &Configuration,
    retained: &[SchedulerEventLogEntry],
    new_entries: &[SchedulerEventLogEntry],
    frontier: VirtualTime,
    quiescence: Option<&SchedulerQuiescence>,
) -> Result<Option<ChoiceDiscovery>, QemuFreshModeledDriverError> {
    let tracker = NetworkFaultMarkerTracker::from_entries(retained);
    next_network_fault_discovery_with_tracker(
        lifecycle,
        input,
        parent,
        &tracker,
        new_entries,
        frontier,
        quiescence,
    )
}

/// Observed boundary evidence evaluated when checking for a network-fault selectable.
pub(super) struct NetworkFaultBoundaryObservation<'a> {
    pub(super) parent: &'a Configuration,
    pub(super) tracker: &'a NetworkFaultMarkerTracker,
    pub(super) new_entries: &'a [SchedulerEventLogEntry],
    pub(super) branches: &'a [crucible_engine::NetworkFaultCampaignBranch],
    pub(super) frontier: VirtualTime,
    pub(super) quiescence: Option<&'a SchedulerQuiescence>,
}

#[cfg(test)]
pub(super) fn next_network_fault_discovery_with_tracker(
    lifecycle: &mut (impl QemuModeledAttemptLifecycle + ?Sized),
    input: &CrucibleAttemptExecution,
    parent: &Configuration,
    tracker: &NetworkFaultMarkerTracker,
    new_entries: &[SchedulerEventLogEntry],
    frontier: VirtualTime,
    quiescence: Option<&SchedulerQuiescence>,
) -> Result<Option<ChoiceDiscovery>, QemuFreshModeledDriverError> {
    next_network_fault_selectable_with_tracker(
        lifecycle,
        input,
        NetworkFaultBoundaryObservation {
            parent,
            tracker,
            new_entries,
            branches: input.signal_fault_replay().network_branches(),
            frontier,
            quiescence,
        },
    )?
    .map(|selectable| {
        selectable
            .discovery()
            .map_err(QemuFreshModeledDriverError::Campaign)
    })
    .transpose()
}

pub(super) fn next_network_fault_selectable_with_tracker(
    lifecycle: &mut (impl QemuModeledAttemptLifecycle + ?Sized),
    input: &CrucibleAttemptExecution,
    observation: NetworkFaultBoundaryObservation<'_>,
) -> Result<Option<NetworkFaultSelectable>, QemuFreshModeledDriverError> {
    let NetworkFaultBoundaryObservation {
        parent,
        tracker,
        new_entries,
        branches,
        frontier,
        quiescence,
    } = observation;
    if input
        .scenario()
        .selectables()
        .declaration("fault.network")
        .is_none()
    {
        // The marker name is inert in scenarios that did not opt into this
        // environment adapter. The producer still rejects scalar stand-ins.
        NetworkFaultSelectable::next(
            input.scenario(),
            parent,
            NetworkFaultPhase::First,
            frontier,
            &[],
        )
        .map_err(|error| QemuFreshModeledDriverError::NetworkFault(Box::new(error)))?;
        return Ok(None);
    }
    let mut latest_phase = tracker.latest_phase;
    for entry in new_entries {
        let SchedulerEventLogPayload::Observable(ObservableEventPayload::GuestMarker {
            marker,
            ..
        }) = entry.payload()
        else {
            continue;
        };
        if let Some(phase) = marker_phase(&marker.name)
            && latest_phase.is_none_or(|(sequence, _)| entry.sequence() >= sequence)
        {
            latest_phase = Some((entry.sequence(), phase));
        }
    }
    let Some((_, phase)) = latest_phase else {
        return Ok(None);
    };
    let expected_nodes = input
        .scenario()
        .world()
        .vm_nodes()
        .iter()
        .map(|vm| vm.id.clone())
        .collect::<BTreeSet<_>>();
    let mut markers = BTreeMap::new();
    for tracked in tracker.markers_for_phase(phase) {
        validate_phase_marker_coordinate_parts(
            phase,
            tracked.sequence,
            tracked.at,
            &tracked.node,
            &expected_nodes,
            frontier,
        )?;
        if markers
            .insert(
                tracked.node.clone(),
                (tracked.retired_icount, tracked.at, tracked.sequence),
            )
            .is_some()
        {
            return Err(QemuFreshModeledDriverError::NetworkFaultBoundary {
                reason: "a VM emitted the same phase marker more than once",
            });
        }
    }
    for entry in new_entries {
        let SchedulerEventLogPayload::Observable(ObservableEventPayload::GuestMarker {
            retired_icount,
            node,
            marker,
        }) = entry.payload()
        else {
            continue;
        };
        if marker_phase(&marker.name) != Some(phase) {
            continue;
        }
        validate_phase_marker_coordinate(phase, entry, node, &expected_nodes, frontier)?;
        if markers
            .insert(
                node.clone(),
                (*retired_icount, entry.at(), entry.sequence()),
            )
            .is_some()
        {
            return Err(QemuFreshModeledDriverError::NetworkFaultBoundary {
                reason: "a VM emitted the same phase marker more than once",
            });
        }
    }
    if markers.len() != expected_nodes.len() {
        // Scheduler quiescence can occur between staggered guest markers.
        // A missing event is terminal only when every VM has already parked
        // for this phase and no further marker can arrive.
        let mut every_vm_parked = true;
        for node in &expected_nodes {
            let parked = lifecycle
                .parked_campaign_marker(node)
                .map_err(QemuFreshModeledDriverError::Scheduler)?;
            every_vm_parked &= parked
                .as_ref()
                .is_some_and(|proof| proof.marker == phase_marker(phase));
        }
        if every_vm_parked {
            return Err(QemuFreshModeledDriverError::NetworkFaultBoundary {
                reason: "parked network phase omitted one or more authenticated VM markers",
            });
        }
        return Ok(None);
    }

    let selected_phase = branches.iter().find(|branch| branch.phase() == phase);
    let mut parked_count = 0;
    for node in &expected_nodes {
        let parked = lifecycle
            .parked_campaign_marker(node)
            .map_err(QemuFreshModeledDriverError::Scheduler)?;
        let Some(parked) = parked else {
            continue;
        };
        let (retired, _, _) =
            markers
                .get(node)
                .ok_or(QemuFreshModeledDriverError::NetworkFaultBoundary {
                    reason: "parked VM has no authenticated phase marker",
                })?;
        if parked.marker != phase_marker(phase)
            || parked.marker_icount != *retired
            || retired.retired.checked_add(SIM_TICKS_PER_INSTRUCTION)
                != Some(parked.physical_icount.retired)
            || parked.physical_raw_icount.retired == 0
            || parked
                .physical_raw_icount
                .retired
                .checked_mul(SIM_TICKS_PER_INSTRUCTION)
                .is_none_or(|raw_ps| parked.physical_icount.retired < raw_ps)
        {
            return Err(QemuFreshModeledDriverError::NetworkFaultBoundary {
                reason: "physical VMStop differs from the authenticated phase marker",
            });
        }
        parked_count += 1;
    }
    if let Some(selected) = selected_phase.filter(|_| parked_count == 0) {
        // An empty park set is safe only when every exact release was committed
        // into the authenticated network checkpoint for this selected branch.
        for node in &expected_nodes {
            if !lifecycle
                .campaign_marker_release_committed(
                    node,
                    phase_marker(phase),
                    selected.selected().id(),
                )
                .map_err(QemuFreshModeledDriverError::Scheduler)?
            {
                return Err(QemuFreshModeledDriverError::NetworkFaultBoundary {
                    reason: "selected network phase lost a marker park without release proof",
                });
            }
        }
        return Ok(None);
    }
    if parked_count != expected_nodes.len() {
        if quiescence.is_some_and(SchedulerQuiescence::is_quiescent) {
            return Err(QemuFreshModeledDriverError::NetworkFaultBoundary {
                reason: "quiescent network phase has an unparked VM",
            });
        }
        return Ok(None);
    }

    let quiescence_state = classify_barrier_quiescence(quiescence, &expected_nodes);
    let pending_network_outputs = lifecycle.pending_network_output_count();
    if quiescence_state != BarrierQuiescenceState::Invalid
        && (pending_network_outputs > 0
            || quiescence_state == BarrierQuiescenceState::InFlightDrainable)
    {
        // All VMs are physically parked at the barrier, but in-flight fabric
        // outputs or scheduled events remain; let the drive loop advance
        // another quantum to drain them before finalizing the barrier.
        return Ok(None);
    }

    let marker_sequence = markers
        .values()
        .map(|(_, _, sequence)| *sequence)
        .max()
        .ok_or(QemuFreshModeledDriverError::NetworkFaultBoundary {
            reason: "network phase has no final marker sequence",
        })?;
    let last_marker_at = markers.values().map(|(_, at, _)| *at).max().ok_or(
        QemuFreshModeledDriverError::NetworkFaultBoundary {
            reason: "network phase has no final marker time",
        },
    )?;
    let latest_observable_or_resolved_seq = new_entries
        .iter()
        .filter(|entry| is_observable_or_resolved_entry(entry))
        .map(SchedulerEventLogEntry::sequence)
        .fold(tracker.latest_observable_or_resolved_seq, |acc, seq| {
            Some(acc.map_or(seq, |prev| prev.max(seq)))
        });
    validate_network_fault_boundary_with_latest_seq(
        marker_sequence,
        last_marker_at,
        frontier,
        quiescence,
        &expected_nodes,
        pending_network_outputs,
        latest_observable_or_resolved_seq,
    )?;
    if !lifecycle
        .exact_checkpoint_ready()
        .map_err(QemuFreshModeledDriverError::Scheduler)?
        || !lifecycle
            .campaign_network_queues_empty()
            .map_err(QemuFreshModeledDriverError::Scheduler)?
    {
        return Err(QemuFreshModeledDriverError::NetworkFaultBoundary {
            reason: "device I/O, selectable catalogs, or network queues are not checkpoint ready",
        });
    }

    if let Some(selected) = selected_phase {
        if selected.at() != frontier {
            return Err(QemuFreshModeledDriverError::NetworkFaultBoundary {
                reason: "selected network phase differs from the parked frontier",
            });
        }
        for node in &expected_nodes {
            lifecycle
                .release_parked_campaign_marker(node, phase_marker(phase), selected.selected().id())
                .map_err(QemuFreshModeledDriverError::Scheduler)?;
        }
        return Ok(None);
    }

    NetworkFaultSelectable::next(input.scenario(), parent, phase, frontier, branches)
        .map_err(|error| QemuFreshModeledDriverError::NetworkFault(Box::new(error)))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BarrierQuiescenceState {
    Quiescent,
    InFlightDrainable,
    Invalid,
}

pub(crate) fn classify_barrier_quiescence(
    quiescence: Option<&SchedulerQuiescence>,
    expected_nodes: &BTreeSet<NodeId>,
) -> BarrierQuiescenceState {
    let Some(quiescence) = quiescence else {
        return BarrierQuiescenceState::Invalid;
    };
    let mut has_in_flight = false;
    for blocker in &quiescence.blockers {
        match blocker {
            SchedulerQuiescenceBlocker::RunnableNode { node }
            | SchedulerQuiescenceBlocker::ActiveVcpu { node, .. }
            | SchedulerQuiescenceBlocker::PendingVcpuTimer { node, .. }
            | SchedulerQuiescenceBlocker::PendingVcpuInput { node, .. }
            | SchedulerQuiescenceBlocker::PendingExactLocalEvent { node, .. } => {
                // Live VMs remain Runnable with an unhalted vCPU, armed future
                // guest timers, and already-delivered vCPU inputs while
                // physically parked at the campaign marker; none can run until
                // the barrier releases them. Any other node activity is an
                // unparked participant and fails closed.
                if node.kind != SchedulingNodeKind::Vm || !expected_nodes.contains(&node.node) {
                    return BarrierQuiescenceState::Invalid;
                }
            }
            SchedulerQuiescenceBlocker::PendingGlobalEvaluation { .. } => {
                // Future global trigger/signal evaluations lie strictly beyond
                // the current frontier and cannot fire while all VMs are parked.
            }
            SchedulerQuiescenceBlocker::PendingEvent { .. }
            | SchedulerQuiescenceBlocker::DeviceCompletionInFlight { .. } => {
                has_in_flight = true;
            }
            SchedulerQuiescenceBlocker::PendingControl { .. }
            | SchedulerQuiescenceBlocker::PendingPreemption { .. }
            | SchedulerQuiescenceBlocker::PendingTopologyChange { .. } => {
                return BarrierQuiescenceState::Invalid;
            }
        }
    }
    if has_in_flight {
        BarrierQuiescenceState::InFlightDrainable
    } else {
        BarrierQuiescenceState::Quiescent
    }
}

#[cfg(test)]
pub(super) struct NetworkFaultBoundaryCheck<'a> {
    pub(super) marker_sequence: u64,
    pub(super) marker_at: VirtualTime,
    pub(super) frontier: VirtualTime,
    pub(super) quiescence: Option<&'a SchedulerQuiescence>,
    pub(super) expected_nodes: &'a BTreeSet<NodeId>,
    pub(super) pending_network_outputs: usize,
    pub(super) retained: &'a [SchedulerEventLogEntry],
    pub(super) new_entries: &'a [SchedulerEventLogEntry],
}

#[cfg(test)]
pub(super) fn validate_network_fault_boundary(
    check: NetworkFaultBoundaryCheck<'_>,
) -> Result<(), QemuFreshModeledDriverError> {
    let NetworkFaultBoundaryCheck {
        marker_sequence,
        marker_at,
        frontier,
        quiescence,
        expected_nodes,
        pending_network_outputs,
        retained,
        new_entries,
    } = check;
    let latest_observable_or_resolved_seq = retained
        .iter()
        .chain(new_entries)
        .filter(|entry| is_observable_or_resolved_entry(entry))
        .map(SchedulerEventLogEntry::sequence)
        .max();
    validate_network_fault_boundary_with_latest_seq(
        marker_sequence,
        marker_at,
        frontier,
        quiescence,
        expected_nodes,
        pending_network_outputs,
        latest_observable_or_resolved_seq,
    )
}

fn validate_network_fault_boundary_with_latest_seq(
    marker_sequence: u64,
    marker_at: VirtualTime,
    frontier: VirtualTime,
    quiescence: Option<&SchedulerQuiescence>,
    expected_nodes: &BTreeSet<NodeId>,
    pending_network_outputs: usize,
    latest_observable_or_resolved_seq: Option<u64>,
) -> Result<(), QemuFreshModeledDriverError> {
    if marker_at > frontier {
        return Err(QemuFreshModeledDriverError::NetworkFaultBoundary {
            reason: "phase marker lies beyond the scheduler frontier",
        });
    }
    if classify_barrier_quiescence(quiescence, expected_nodes) != BarrierQuiescenceState::Quiescent
    {
        return Err(QemuFreshModeledDriverError::NetworkFaultBoundary {
            reason: "scheduler-owned world state is not quiescent",
        });
    }
    if pending_network_outputs != 0 {
        return Err(QemuFreshModeledDriverError::NetworkFaultBoundary {
            reason: "the virtual fabric retains pending output",
        });
    }
    if latest_observable_or_resolved_seq.is_some_and(|sequence| sequence > marker_sequence) {
        return Err(QemuFreshModeledDriverError::NetworkFaultBoundary {
            reason: "an observable or resolved operation followed the final phase marker",
        });
    }
    Ok(())
}
