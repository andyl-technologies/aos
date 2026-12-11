//! Timed state records, bounds checks, and topology validation for boundary network effects.

use std::collections::{BTreeMap, BTreeSet};

use super::control_plane::validate_control_plane_topology;
use super::{
    ContentHash, FaultObjectId, NetworkEffectStateKey, NetworkInFlightPolicy,
    ResolvedBindingAction, SchedulerError, network_duration_ticks,
    network_effect_application_error,
};

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(super) struct TimedOutage {
    pub(super) unavailable_from: u64,
    pub(super) unavailable_until: u64,
    pub(super) transition_sequence: u64,
    pub(super) queue_policy: crucible_engine::model::NetworkStatePolicy,
    pub(super) table_policy: crucible_engine::model::NetworkStatePolicy,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(super) struct NegotiatedModeState {
    pub(super) usable_after: u64,
    pub(super) rate_bps: u64,
    pub(super) duplex: crucible_engine::model::NetworkDuplex,
    pub(super) lanes: u32,
    pub(super) fec: crucible_engine::model::NetworkFecMode,
    pub(super) transition_sequence: u64,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(super) struct RouteTransitionState {
    pub(super) converged_after: u64,
    pub(super) old_route: FaultObjectId,
    pub(super) new_route: FaultObjectId,
    pub(super) in_flight_policy: NetworkInFlightPolicy,
    pub(super) transition_sequence: u64,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(super) struct ContactPlanState {
    pub(super) intervals: Vec<crucible_engine::model::NetworkPolicyContactInterval>,
    pub(super) transition_sequence: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) enum AssociationPhase {
    Searching,
    Candidate,
    Authenticating,
    Associated,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(super) struct AssociationState {
    pub(super) policy: FaultObjectId,
    pub(super) candidates: Vec<(FaultObjectId, i64)>,
    pub(super) phase: AssociationPhase,
    pub(super) current: Option<FaultObjectId>,
    pub(super) pending: Option<FaultObjectId>,
    pub(super) pending_since_ticks: Option<u64>,
    pub(super) transfer_complete_ticks: Option<u64>,
    pub(super) next_scan_ticks: u64,
    pub(super) preserve_queued: bool,
    pub(super) preserve_address: bool,
    pub(super) transition_sequence: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct ControlPlaneContribution {
    pub(super) service_curve: FaultObjectId,
    pub(super) overflow_policy: FaultObjectId,
    pub(super) activation_ticks: u64,
    pub(super) segments: Vec<crucible_engine::model::NetworkServiceSegment>,
    pub(super) queue_bound: u64,
    pub(super) overflow: crucible_engine::model::NetworkPolicyOverflow,
    pub(super) timeout_nanos: Option<u64>,
    pub(super) typed_error: Option<FaultObjectId>,
    pub(super) event_work_bits: u64,
    pub(super) service_cursor_ticks: u64,
    pub(super) transition_sequence: u64,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(in crate::vm_lifecycle::network_faults) struct QueuedNetworkControlEvent {
    pub(in crate::vm_lifecycle::network_faults) sequence: u64,
    pub(in crate::vm_lifecycle::network_faults) operation: crucible_engine::model::FaultOperation,
    pub(in crate::vm_lifecycle::network_faults) technology: FaultObjectId,
    pub(in crate::vm_lifecycle::network_faults) result_schema: FaultObjectId,
    pub(in crate::vm_lifecycle::network_faults) result_digest: ContentHash,
    pub(in crate::vm_lifecycle::network_faults) release_ticks: u64,
    pub(in crate::vm_lifecycle::network_faults) action: ResolvedBindingAction,
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub(super) struct ControlPlaneTargetState {
    pub(super) contributions: BTreeMap<FaultObjectId, ControlPlaneContribution>,
    pub(super) events: Vec<QueuedNetworkControlEvent>,
    pub(super) overflow_timeouts: Vec<ControlPlaneTimeout>,
    pub(super) next_sequence: u64,
    pub(super) dropped_events: u64,
    pub(super) typed_errors: u64,
    pub(super) timed_out_events: u64,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(super) struct ControlPlaneTimeout {
    pub(super) deadline_ticks: u64,
    pub(super) action: ResolvedBindingAction,
}

#[derive(Clone, Copy, Debug)]
pub(in crate::vm_lifecycle::network_faults) enum ControlPlaneOutcomeKind {
    Dropped,
    TypedError,
    TimedOut,
}

#[derive(Clone, Debug)]
pub(in crate::vm_lifecycle::network_faults) struct ControlPlaneOutcome {
    pub(in crate::vm_lifecycle::network_faults) action: ResolvedBindingAction,
    pub(in crate::vm_lifecycle::network_faults) kind: ControlPlaneOutcomeKind,
    pub(in crate::vm_lifecycle::network_faults) result: Option<FaultObjectId>,
}

impl ContactPlanState {
    pub(super) fn carries_traffic(&self, now: u64) -> bool {
        self.intervals.iter().any(|interval| {
            let open = interval
                .acquisition_nanos
                .checked_mul(crucible_engine::model::SIM_TICKS_PER_NS)
                .and_then(|duration| interval.start_ticks.checked_add(duration));
            let teardown = interval
                .teardown_nanos
                .checked_mul(crucible_engine::model::SIM_TICKS_PER_NS)
                .and_then(|duration| interval.end_ticks.checked_sub(duration));
            open.is_some_and(|open| teardown.is_some_and(|teardown| open <= now && now < teardown))
        })
    }

    pub(super) fn next_boundary(&self, now: u64) -> Option<u64> {
        self.intervals
            .iter()
            .flat_map(|interval| {
                [
                    Some(interval.start_ticks),
                    interval
                        .acquisition_nanos
                        .checked_mul(crucible_engine::model::SIM_TICKS_PER_NS)
                        .and_then(|duration| interval.start_ticks.checked_add(duration)),
                    interval
                        .teardown_nanos
                        .checked_mul(crucible_engine::model::SIM_TICKS_PER_NS)
                        .and_then(|duration| interval.end_ticks.checked_sub(duration)),
                    Some(interval.end_ticks),
                ]
            })
            .flatten()
            .filter(|boundary| *boundary > now)
            .min()
    }
}

/// Exact mutable state for all network effects admitted at `boundary`.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub(in crate::vm_lifecycle::network_faults) struct BoundaryNetworkState {
    #[serde(with = "crate::vm_lifecycle::network_faults::ordered_map_entries")]
    pub(super) outages: BTreeMap<NetworkEffectStateKey, TimedOutage>,
    #[serde(with = "crate::vm_lifecycle::network_faults::ordered_map_entries")]
    pub(super) negotiated_modes: BTreeMap<NetworkEffectStateKey, NegotiatedModeState>,
    #[serde(with = "crate::vm_lifecycle::network_faults::ordered_map_entries")]
    pub(super) route_transitions: BTreeMap<NetworkEffectStateKey, RouteTransitionState>,
    #[serde(with = "crate::vm_lifecycle::network_faults::ordered_map_entries")]
    pub(super) contact_plans: BTreeMap<NetworkEffectStateKey, ContactPlanState>,
    #[serde(with = "crate::vm_lifecycle::network_faults::ordered_map_entries")]
    pub(super) associations: BTreeMap<NetworkEffectStateKey, AssociationState>,
    #[serde(with = "crate::vm_lifecycle::network_faults::ordered_map_entries")]
    pub(super) control_planes:
        BTreeMap<crucible_engine::model::ResolvedFaultTarget, ControlPlaneTargetState>,
}

/// Nonlocal mutations requested by a boundary action batch.
#[derive(Debug, Default)]
pub(in crate::vm_lifecycle::network_faults) struct BoundaryNetworkApplication {
    /// Earliest adapter-owned timer coordinate.
    pub(in crate::vm_lifecycle::network_faults) next_wakeup_ticks: Option<u64>,
    /// Targets whose queued frames must be discarded.
    pub(in crate::vm_lifecycle::network_faults) clear_queued_targets:
        BTreeSet<crucible_engine::model::ResolvedFaultTarget>,
    /// Forwarders whose connection and protocol state must be discarded.
    pub(in crate::vm_lifecycle::network_faults) clear_table_targets:
        BTreeSet<crucible_engine::model::ResolvedFaultTarget>,
    /// Forwarder outages that must begin only after their queues drain.
    pub(in crate::vm_lifecycle::network_faults) drain_queued_targets: Vec<(
        crucible_engine::model::ResolvedFaultTarget,
        BTreeSet<crucible_engine::model::ResolvedFaultTarget>,
        u64,
    )>,
    /// Route transitions that must update queued and in-flight path ownership.
    pub(in crate::vm_lifecycle::network_faults) route_transitions: Vec<BoundaryRouteApplication>,
    /// Attachment transitions whose pre-transition frames cannot retain addressing.
    pub(in crate::vm_lifecycle::network_faults) address_discontinuities:
        BTreeSet<crucible_engine::model::ResolvedFaultTarget>,
    /// Control events whose shared service completed at this boundary.
    pub(in crate::vm_lifecycle::network_faults) ready_control_events:
        Vec<QueuedNetworkControlEvent>,
    /// Immediate or timer-matured control queue overflow outcomes.
    pub(in crate::vm_lifecycle::network_faults) control_outcomes: Vec<ControlPlaneOutcome>,
}

/// One committed route-version transition and its traffic treatment.
#[derive(Clone, Debug)]
pub(in crate::vm_lifecycle::network_faults) struct BoundaryRouteApplication {
    pub(in crate::vm_lifecycle::network_faults) target: crucible_engine::model::ResolvedFaultTarget,
    pub(in crate::vm_lifecycle::network_faults) old_route: FaultObjectId,
    pub(in crate::vm_lifecycle::network_faults) policy: NetworkInFlightPolicy,
}

impl BoundaryNetworkState {
    pub(in crate::vm_lifecycle::network_faults) fn is_empty(&self) -> bool {
        self.outages.is_empty()
            && self.negotiated_modes.is_empty()
            && self.route_transitions.is_empty()
            && self.contact_plans.is_empty()
            && self.associations.is_empty()
            && self.control_planes.is_empty()
    }

    pub(in crate::vm_lifecycle::network_faults) fn active_outages(
        &self,
        now: u64,
    ) -> Vec<(crucible_engine::model::ResolvedFaultTarget, u64)> {
        self.outages
            .iter()
            .filter_map(|(key, outage)| {
                (outage.unavailable_from <= now && now < outage.unavailable_until)
                    .then_some((key.target.clone(), outage.unavailable_until))
            })
            .collect()
    }

    pub(in crate::vm_lifecycle::network_faults) fn activate_timed_outage(
        &mut self,
        action: &ResolvedBindingAction,
        now: u64,
        duration_nanos: u64,
    ) -> Result<u64, SchedulerError> {
        let unavailable_until = now
            .checked_add(network_duration_ticks(duration_nanos)?)
            .ok_or_else(|| {
                network_effect_application_error(action, "timed outage coordinate overflowed")
            })?;
        self.outages.insert(
            NetworkEffectStateKey::from_action(action),
            TimedOutage {
                unavailable_from: now,
                unavailable_until,
                transition_sequence: action.transition_sequence,
                queue_policy: crucible_engine::model::NetworkStatePolicy::Preserve,
                table_policy: crucible_engine::model::NetworkStatePolicy::Preserve,
            },
        );
        Ok(unavailable_until)
    }

    pub(in crate::vm_lifecycle::network_faults) fn defer_outage_until_queues_drain(
        &mut self,
        target: &crucible_engine::model::ResolvedFaultTarget,
        unavailable_from: u64,
        downtime_nanos: u64,
    ) -> Result<u64, SchedulerError> {
        let unavailable_until = unavailable_from
            .checked_add(network_duration_ticks(downtime_nanos)?)
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: String::from("drained forwarder outage coordinate overflowed"),
            })?;
        for (key, outage) in &mut self.outages {
            if &key.target == target
                && outage.queue_policy == crucible_engine::model::NetworkStatePolicy::Drain
            {
                outage.unavailable_from = unavailable_from;
                outage.unavailable_until = unavailable_until;
            }
        }
        Ok(unavailable_until)
    }

    pub(in crate::vm_lifecycle::network_faults) fn validate_bounds(
        &self,
    ) -> Result<(), SchedulerError> {
        let association_candidates = self
            .associations
            .values()
            .try_fold(0_usize, |total, association| {
                total.checked_add(association.candidates.len())
            });
        let control_entries = self
            .control_planes
            .values()
            .try_fold(0_usize, |total, control| {
                total
                    .checked_add(control.contributions.len())
                    .and_then(|value| value.checked_add(control.events.len()))
                    .and_then(|value| value.checked_add(control.overflow_timeouts.len()))
            });
        if self.outages.len() > 65_536
            || self.negotiated_modes.len() > 65_536
            || self.route_transitions.len() > 65_536
            || self.contact_plans.len() > 65_536
            || self.associations.len() > 65_536
            || association_candidates.is_none_or(|count| count > 65_536)
            || self.control_planes.len() > 65_536
            || control_entries.is_none_or(|count| count > 262_144)
        {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("network boundary checkpoint exceeds hard state bounds"),
            });
        }
        Ok(())
    }

    pub(in crate::vm_lifecycle::network_faults) fn validate_topology(
        &self,
        topology: &crucible_engine::model::WorldFaultTopology,
    ) -> Result<(), SchedulerError> {
        for (key, association) in &self.associations {
            let declaration = topology
                .network_policy_artifact(&association.policy)
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: format!(
                        "restored association policy `{}` is absent from World",
                        association.policy
                    ),
                })?;
            let crucible_engine::model::NetworkPolicyArtifactKind::Association(policy) =
                &declaration.artifact
            else {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "restored association policy `{}` has the wrong class",
                        association.policy
                    ),
                });
            };
            let expected = policy
                .candidates
                .iter()
                .map(|candidate| &candidate.candidate)
                .collect::<Vec<_>>();
            let actual = association
                .candidates
                .iter()
                .map(|(candidate, _score)| candidate)
                .collect::<Vec<_>>();
            let contains = |candidate: Option<&FaultObjectId>| {
                candidate.is_none_or(|candidate| actual.binary_search(&candidate).is_ok())
            };
            let phase_valid = match association.phase {
                AssociationPhase::Searching => {
                    association.current.is_none()
                        && association.pending.is_none()
                        && association.pending_since_ticks.is_none()
                        && association.transfer_complete_ticks.is_none()
                }
                AssociationPhase::Candidate => {
                    association.pending.is_some()
                        && association.pending_since_ticks.is_some()
                        && association.transfer_complete_ticks.is_none()
                }
                AssociationPhase::Authenticating => {
                    association.pending.is_some()
                        && association.pending_since_ticks.is_some()
                        && association.transfer_complete_ticks.is_some()
                }
                AssociationPhase::Associated => {
                    association.current.is_some()
                        && association.pending.is_none()
                        && association.pending_since_ticks.is_none()
                        && association.transfer_complete_ticks.is_none()
                }
            };
            if expected != actual
                || !contains(association.current.as_ref())
                || !contains(association.pending.as_ref())
                || !phase_valid
                || association.preserve_queued != policy.preserve_queued
                || association.preserve_address != policy.preserve_address
                || !matches!(
                    key.target,
                    crucible_engine::model::ResolvedFaultTarget::NetworkAttachment { .. }
                )
            {
                return Err(SchedulerError::BoundaryViolation {
                    message: String::from(
                        "restored association state violates its admitted World contract",
                    ),
                });
            }
        }
        validate_control_plane_topology(self, topology)
    }
}
