//! Canonical hashing for network state and control-plane outcomes.

use super::*;

pub(super) fn parse_control_object_id(
    bytes: &[u8],
    action: &ResolvedBindingAction,
) -> Result<FaultObjectId, SchedulerError> {
    let text = std::str::from_utf8(bytes).map_err(|_error| {
        network_effect_application_error(action, "replacement control object ID is not UTF-8")
    })?;
    FaultObjectId::parse(text.to_owned()).map_err(|_error| {
        network_effect_application_error(action, "replacement control object ID is invalid")
    })
}

pub(super) fn control_plane_outcome_evidence(
    outcome: &boundary::ControlPlaneOutcome,
) -> Result<ContentHash, SchedulerError> {
    let kind_tag = match outcome.kind {
        boundary::ControlPlaneOutcomeKind::Dropped => 1_u8,
        boundary::ControlPlaneOutcomeKind::TypedError => 2_u8,
        boundary::ControlPlaneOutcomeKind::TimedOut => 3_u8,
    };
    let encoded = serde_json::to_vec(&(
        outcome.action.committed_state_id().bytes,
        kind_tag,
        outcome.result.as_ref().map(FaultObjectId::as_str),
    ))
    .map_err(|error| SchedulerError::BoundaryViolation {
        message: format!("encode control-plane outcome digest: {error}"),
    })?;
    Ok(ContentHash::from_bytes(&encoded))
}

// crucible-lint: allow rust-allow -- transition digest commits every independent availability-transition input.
#[allow(
    clippy::too_many_arguments,
    reason = "transition digest commits every independent availability-transition input"
)]
pub(super) fn availability_transition_evidence(
    action: &ResolvedBindingAction,
    old_state: NetworkAvailabilityState,
    state: NetworkAvailabilityState,
    queued_policy: NetworkInFlightPolicy,
    in_flight_policy: NetworkInFlightPolicy,
    source: &crucible_engine::NodeId,
    destination: &crucible_engine::NodeId,
    in_flight: &crucible_engine::NetworkInFlightDropEvidence,
    queued: &[crucible_engine::BackendNetworkOutput],
) -> Result<ContentHash, SchedulerError> {
    let mut material = serde_json::to_vec(&(
        action.committed_state_id().bytes,
        action.transition_sequence,
        action.phase.as_str(),
        availability_state_tag(old_state),
        availability_state_tag(state),
        in_flight_policy_tag(queued_policy),
        in_flight_policy_tag(in_flight_policy),
        source.name.as_str(),
        destination.name.as_str(),
        in_flight.evidence.bytes,
        queued.len() as u64,
    ))
    .map_err(|error| SchedulerError::BoundaryViolation {
        message: format!("encode availability transition digest: {error}"),
    })?;
    for output in queued {
        append_backend_output_evidence(&mut material, output)?;
    }
    Ok(ContentHash::from_bytes(&material))
}

pub(super) fn append_backend_output_evidence(
    material: &mut Vec<u8>,
    output: &crucible_engine::BackendNetworkOutput,
) -> Result<(), SchedulerError> {
    let encoded = output
        .canonical_bytes()
        .map_err(|error| SchedulerError::BoundaryViolation {
            message: format!("encode backend network output digest: {error}"),
        })?;
    append_length_prefixed(material, &encoded)
}

pub(super) fn append_network_effect_state(
    material: &mut Vec<u8>,
    state: &NetworkEffectRuntimeState,
) -> Result<(), SchedulerError> {
    let encoded = serde_json::to_vec(state).map_err(|error| SchedulerError::BoundaryViolation {
        message: format!("encode network effect runtime state digest: {error}"),
    })?;
    append_length_prefixed(material, &encoded)
}

fn append_length_prefixed(output: &mut Vec<u8>, value: &[u8]) -> Result<(), SchedulerError> {
    let length =
        u64::try_from(value.len()).map_err(|_error| SchedulerError::BoundaryViolation {
            message: String::from("network digest payload exceeds the canonical width"),
        })?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value);
    Ok(())
}

const fn availability_state_tag(state: NetworkAvailabilityState) -> u8 {
    match state {
        NetworkAvailabilityState::Up => 1,
        NetworkAvailabilityState::Down => 2,
        NetworkAvailabilityState::ReceiveOnly => 3,
        NetworkAvailabilityState::TransmitOnly => 4,
    }
}

const fn in_flight_policy_tag(policy: NetworkInFlightPolicy) -> u8 {
    match policy {
        NetworkInFlightPolicy::Preserve => 1,
        NetworkInFlightPolicy::Reevaluate => 2,
        NetworkInFlightPolicy::Drop => 3,
        NetworkInFlightPolicy::TypedError => 4,
    }
}

impl ProductionFaultNetworkInterceptor {
    pub(in crate::vm_lifecycle) fn active_queue_evidence(
        &self,
    ) -> Result<Vec<super::super::ProductionNetworkQueueEvidence>, SchedulerError> {
        self.effect_state
            .queues
            .iter()
            .filter(|(_target, queue)| !queue.reservations.is_empty())
            .map(|(target, queue)| {
                let encoded = serde_json::to_vec(&(target, queue)).map_err(|error| {
                    SchedulerError::BoundaryViolation {
                        message: format!("encode production queue evidence: {error}"),
                    }
                })?;
                Ok(super::super::ProductionNetworkQueueEvidence {
                    target: target.clone(),
                    reservations: queue.reservations.len(),
                    continuation_digest: ContentHash::from_bytes(&encoded),
                    last_finish_ticks: queue
                        .reservations
                        .iter()
                        .map(|reservation| reservation.finish_ticks)
                        .max(),
                })
            })
            .collect()
    }
}
