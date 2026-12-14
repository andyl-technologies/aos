//! Forwarding, queueing, shared-medium, and typed-response frame policy.
//!
//! The parent route executor owns transaction boundaries; this module computes
//! the deterministic frame disposition and reservations made within one such
//! transaction.

use super::*;

#[derive(Clone, Debug, Default)]
pub(super) struct NetworkFrameApplication {
    pub(super) defer_until: Option<u64>,
    pub(super) repeat_effect_on_resume: Option<crucible_engine::model::EffectKind>,
    pub(super) queue_priority: Option<u8>,
    pub(super) next_wakeup_ticks: Option<u64>,
    pub(super) expanded_payloads: Vec<Vec<u8>>,
    pub(super) typed_response: Option<FaultObjectId>,
    pub(super) forwarding_recipients: Option<Vec<FaultObjectId>>,
}

mod forwarding_firewall_mtu;
mod queue_and_shaping;
mod shared_medium;
mod state_machine;

pub(in super::super) use forwarding_firewall_mtu::*;
pub(in super::super) use queue_and_shaping::*;
pub(in super::super) use shared_medium::*;
pub(in super::super) use state_machine::*;

pub(in super::super) fn apply_network_pause_action(
    state: &mut NetworkEffectRuntimeState,
    action: &ResolvedBindingAction,
    class: &FaultObjectId,
    pause_nanos: Option<crucible_engine::model::PositiveU64>,
    now: u64,
) -> Result<(), SchedulerError> {
    let key = NetworkEffectStateKey::from_action(action);
    if action.kind == BindingActionKind::RemovePersistent {
        state.backpressure.remove(&key);
        return Ok(());
    }
    let paused_until = pause_nanos
        .map(|duration| {
            action
                .coordinate
                .virtual_ticks
                .checked_add(network_duration_ticks(duration.get())?)
                .ok_or_else(|| {
                    network_effect_application_error(action, "backpressure boundary overflowed")
                })
        })
        .transpose()?;
    if paused_until.is_some_and(|until| until <= now) {
        state.backpressure.remove(&key);
        return Ok(());
    }
    if let Some(existing) = state.backpressure.get(&key) {
        if action.transition_sequence < existing.transition_sequence {
            return Err(network_effect_application_error(
                action,
                "backpressure transition sequence regressed",
            ));
        }
        if action.transition_sequence == existing.transition_sequence {
            if existing.class != *class || existing.paused_until != paused_until {
                return Err(network_effect_application_error(
                    action,
                    "backpressure transition replay changed state",
                ));
            }
            return Ok(());
        }
    }
    state.backpressure.insert(
        key,
        NetworkPauseState {
            class: class.clone(),
            paused_until,
            transition_sequence: action.transition_sequence,
        },
    );
    Ok(())
}

pub(in super::super) fn next_network_pause_wakeup(
    pauses: &BTreeMap<NetworkEffectStateKey, NetworkPauseState>,
    now: u64,
) -> Option<u64> {
    pauses
        .values()
        .filter_map(|pause| pause.paused_until)
        .filter(|until| *until > now)
        .min()
}

pub(in super::super) fn apply_network_backpressure_transitions(
    state: &mut NetworkEffectRuntimeState,
    pending_outputs: &mut [crucible_engine::BackendNetworkOutput],
    actions: &[ResolvedBindingAction],
    topology: &crucible_engine::model::WorldFaultTopology,
    now: u64,
) -> Result<Option<u64>, SchedulerError> {
    let mut affected = BTreeSet::new();
    let expired = state
        .backpressure
        .iter()
        .filter(|(_key, pause)| pause.paused_until.is_some_and(|until| until <= now))
        .map(|(key, _pause)| key.clone())
        .collect::<Vec<_>>();
    for key in expired {
        affected.insert(key.target.clone());
        state.backpressure.remove(&key);
    }
    for action in actions {
        let EffectSpecification::Network(NetworkEffectSpecification::PauseBackpressure {
            class,
            pause_nanos,
        }) = action.effect.specification()
        else {
            continue;
        };
        affected.insert(action.target.clone());
        apply_network_pause_action(state, action, class, *pause_nanos, now)?;
    }
    for target in affected {
        let Some(queue) = state.queues.get_mut(&target) else {
            continue;
        };
        let configuration =
            queue
                .configuration
                .clone()
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: String::from("backpressure target queue omitted its configuration"),
                })?;
        retire_network_queue(queue, now, &configuration.owner)?;
        for reservation in &mut queue.reservations {
            reservation.ready_ticks = network_pause_boundary(
                &state.backpressure,
                &target,
                reservation.class.as_ref(),
                now,
            )
            .map_or(reservation.base_ready_ticks, |until| {
                reservation.base_ready_ticks.max(until)
            });
        }
        let parameters = configuration
            .discipline_parameters
            .as_ref()
            .map(|reference| {
                network_queue_discipline(topology, Some(reference), &configuration.owner)
            })
            .transpose()?;
        reschedule_network_queue(
            queue,
            pending_outputs,
            &configuration.owner,
            NetworkQueueRescheduleSpec {
                discipline: configuration.discipline,
                parameters,
                now,
                arriving: None,
            },
        )?;
    }
    Ok(next_network_pause_wakeup(&state.backpressure, now))
}
