//! Production ownership of signal-driven network interception.
//!
//! The interceptor lives inside the backend quantum loop so committed QEMU
//! frames cannot bypass the exact pre-routing fault boundary. The executable
//! network adapter is layered onto this owner; the runtime itself is never
//! shared through a test-only or process-global side channel.

mod boundary;
mod campaign_state;
mod campaign_trace;
mod evidence;
mod lifecycle;
#[path = "network_faults/ordered_map_entries.rs"]
pub(super) mod ordered_map_entries;
#[path = "network_faults/ordered_nested_map_entries.rs"]
mod ordered_nested_map_entries;
#[cfg(test)]
mod production_evidence;
mod resource_limits;
mod route;
use campaign_state::CampaignMarkerReleaseRecord;
#[cfg(test)]
use campaign_state::validate_campaign_replay_restore;
pub(super) use campaign_trace::{
    campaign_network_binding_name, split_campaign_network_trace,
    trace_with_campaign_network_records,
};
use evidence::*;

#[cfg(test)]
pub(super) use production_evidence::record_production_effect_rows;

use resource_limits::{
    admit_network_connection_entry, map_network_resource_limit, network_queue_resource_usage,
    reserve_network_resource, reserve_network_resource_u64, stage_pending_network_output,
    validate_pending_network_outputs,
};
use route::{availability_allows, earliest_wakeup, network_effect_application_error};

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use super::*;
use crucible_engine::model::{
    BindingActionKind, ContentHash, EffectSpecification, FAULT_RUNTIME_STATE_VERSION,
    FaultObjectId, FaultObservation, FaultObservationKind, FaultOpportunity, FaultPhase,
    FaultResourceLimitError, FaultResourceLimits, NetworkAvailabilityState,
    NetworkEffectSpecification, NetworkInFlightPolicy, OpportunityPayload, ResolvedBindingAction,
    ResolvedEffectRecord,
};
use crucible_engine::{BackendNetworkOutputInterceptor, SchedulerEventLogAppend};

const HARD_PENDING_NETWORK_FRAMES: usize =
    FaultResourceLimits::compiled_maximum().network_queue_frames as usize;
const HARD_PENDING_NETWORK_BYTES: usize =
    FaultResourceLimits::compiled_maximum().network_queue_bytes as usize;
const HARD_CONTACT_SERVICE_ENTRIES: usize =
    FaultResourceLimits::compiled_maximum().network_contact_entries as usize;
const NETWORK_ADAPTER_CHECKPOINT_VERSION: u16 = 12;
const NETWORK_TICK_RATE_SCALE: u128 =
    1_000_000_000 * crucible_engine::model::SIM_TICKS_PER_NS as u128;

fn network_duration_ticks(nanos: u64) -> Result<u64, SchedulerError> {
    nanos
        .checked_mul(crucible_engine::model::SIM_TICKS_PER_NS)
        .ok_or_else(|| SchedulerError::BoundaryViolation {
            message: String::from("network duration exceeds the exact tick coordinate range"),
        })
}

fn network_signed_duration_ticks(nanos: i64) -> Result<i64, SchedulerError> {
    nanos
        .checked_mul(crucible_engine::model::SIM_TICKS_PER_NS as i64)
        .ok_or_else(|| SchedulerError::BoundaryViolation {
            message: String::from("network signed duration exceeds the exact tick range"),
        })
}

fn validate_network_adapter_checkpoint(
    checkpoint: &NetworkAdapterCheckpoint,
    limits: FaultResourceLimits,
) -> Result<(), SchedulerError> {
    let per_coordinate_total =
        checkpoint
            .per_coordinate_sequence
            .values()
            .try_fold(0_u64, |total, sequence| {
                sequence
                    .checked_add(1)
                    .and_then(|count| total.checked_add(count))
            });
    let per_coordinate_valid = match checkpoint.coordinate {
        None => {
            checkpoint.coordinate_sequence == 0
                && checkpoint.journal_sequence == 0
                && checkpoint.per_coordinate_sequence.is_empty()
        }
        Some(coordinate) => {
            checkpoint.journal_sequence > checkpoint.coordinate_sequence
                && checkpoint.per_coordinate_sequence.get(&coordinate)
                    == Some(&checkpoint.coordinate_sequence)
                && per_coordinate_total == Some(checkpoint.journal_sequence)
        }
    };
    if checkpoint.semantic_version != NETWORK_ADAPTER_CHECKPOINT_VERSION
        || !per_coordinate_valid
        || !checkpoint
            .observations
            .validate(checkpoint.journal_sequence)
        || checkpoint.effect_state.token_buckets.len() > 65_536
        || checkpoint.effect_state.queues.len() > 65_536
        || checkpoint.effect_state.burst_states.len() > 65_536
        || checkpoint.effect_state.state_machines.len() > 65_536
        || checkpoint.effect_state.connection_tables.len() > 65_536
        || checkpoint.effect_state.shared_media.len() > 65_536
        || checkpoint.effect_state.backpressure.len() > 65_536
        || checkpoint.effect_state.custody_queues.len() > 65_536
        || checkpoint.effect_state.contact_services.len() > HARD_CONTACT_SERVICE_ENTRIES
    {
        return Err(SchedulerError::BoundaryViolation {
            message: String::from(
                "network adapter checkpoint schema or top-level bounds are invalid",
            ),
        });
    }
    let record_count = u64::try_from(checkpoint.campaign_records.len()).map_err(|_| {
        SchedulerError::BoundaryViolation {
            message: String::from("campaign network effect record count exceeds u64"),
        }
    })?;
    limits
        .reserve("resolved_effect_records", 0, record_count)
        .map_err(|error| SchedulerError::BoundaryViolation {
            message: format!("campaign network effect records exceed authored limits: {error}"),
        })?;
    for record in &checkpoint.campaign_records {
        record
            .validate()
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!("invalid campaign network effect record: {error}"),
            })?;
    }
    let mut released = BTreeSet::new();
    for proof in &checkpoint.campaign_marker_releases {
        if checkpoint.campaign_replay_identity.is_none()
            || !matches!(
                proof.marker.as_str(),
                "fault.transport.ready" | "fault.followup.ready"
            )
            || proof
                .marker_icount
                .retired
                .checked_add(crucible_engine::SIM_TICKS_PER_INSTRUCTION)
                != Some(proof.physical_icount.retired)
            || proof.physical_raw_icount.retired == 0
            || proof
                .physical_raw_icount
                .retired
                .checked_mul(crucible_engine::SIM_TICKS_PER_INSTRUCTION)
                .is_none_or(|raw_ps| proof.physical_icount.retired < raw_ps)
            || !released.insert((&proof.node, &proof.marker))
        {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("network checkpoint has invalid marker release proof"),
            });
        }
    }
    let connection_entries = checkpoint
        .effect_state
        .connection_tables
        .values()
        .try_fold(0_usize, |total, table| total.checked_add(table.len()))
        .ok_or_else(|| SchedulerError::BoundaryViolation {
            message: String::from("network connection checkpoint count overflowed"),
        })?;
    reserve_network_resource("network_connection_entries", 0, connection_entries, limits)?;
    if checkpoint
        .effect_state
        .connection_tables
        .iter()
        .any(|(key, table)| {
            key.effect != crucible_engine::model::EffectKind::NetworkConnectionState
                || table.len() > 4_194_304
                || table.values().any(|entry| {
                    entry.machine.current.as_str().is_empty()
                        || entry.machine.pending.len() > 65_536
                        || entry
                            .machine
                            .pending
                            .iter()
                            .any(|pending| pending.state.as_str().is_empty())
                        || entry
                            .machine
                            .pending
                            .windows(2)
                            .any(|pair| pair[0].commit_ticks > pair[1].commit_ticks)
                })
        })
    {
        return Err(SchedulerError::BoundaryViolation {
            message: String::from("network connection checkpoint exceeds hard bounds"),
        });
    }
    if checkpoint
        .effect_state
        .state_machines
        .iter()
        .any(|(key, machine)| {
            key.effect != crucible_engine::model::EffectKind::NetworkFirewallDisposition
                || machine.current.as_str().is_empty()
                || machine.pending.len() > 65_536
                || machine
                    .pending
                    .iter()
                    .any(|pending| pending.state.as_str().is_empty())
                || machine
                    .pending
                    .windows(2)
                    .any(|pair| pair[0].commit_ticks > pair[1].commit_ticks)
        })
    {
        return Err(SchedulerError::BoundaryViolation {
            message: String::from("network state-machine checkpoint is invalid"),
        });
    }
    let medium_key_bytes = checkpoint
        .effect_state
        .shared_media
        .values()
        .flat_map(|medium| &medium.reservations)
        .try_fold(0_usize, |total, reservation| {
            total.checked_add(reservation.arbitration_key.len())
        })
        .ok_or_else(|| SchedulerError::BoundaryViolation {
            message: String::from("network medium checkpoint key bytes overflowed"),
        })?;
    let medium_reservations = checkpoint
        .effect_state
        .shared_media
        .values()
        .try_fold(0_usize, |total, medium| {
            total.checked_add(medium.reservations.len())
        })
        .ok_or_else(|| SchedulerError::BoundaryViolation {
            message: String::from("network medium checkpoint reservation count overflowed"),
        })?;
    let medium_bytes = checkpoint
        .effect_state
        .shared_media
        .values()
        .flat_map(|medium| &medium.reservations)
        .try_fold(0_u64, |total, reservation| {
            total.checked_add(reservation.bytes)
        })
        .ok_or_else(|| SchedulerError::BoundaryViolation {
            message: String::from("network medium checkpoint payload bytes overflowed"),
        })?;
    if medium_key_bytes > HARD_PENDING_NETWORK_BYTES
        || medium_reservations > HARD_PENDING_NETWORK_FRAMES
        || checkpoint
            .effect_state
            .shared_media
            .iter()
            .any(|(key, medium)| {
                key.effect != crucible_engine::model::EffectKind::NetworkSharedMedium
                    || medium.resources.is_empty()
                    || medium.resources.len() > 65_536
                    || medium.policy.as_str().is_empty()
                    || medium.reservations.len() > HARD_PENDING_NETWORK_FRAMES
                    || medium.resources.windows(2).any(|pair| pair[0] >= pair[1])
                    || medium.reservations.iter().any(|reservation| {
                        reservation.producer.as_str().is_empty()
                            || reservation.arbitration_key.len() > HARD_PENDING_NETWORK_BYTES
                            || reservation.bytes == 0
                            || reservation.arrival_ticks > reservation.start_ticks
                            || reservation.start_ticks >= reservation.finish_ticks
                            || reservation.duration_ticks
                                != reservation.finish_ticks - reservation.start_ticks
                            || reservation.transmit_power_femtowatts == 0
                    })
            })
    {
        return Err(SchedulerError::BoundaryViolation {
            message: String::from("network shared-medium checkpoint exceeds hard bounds"),
        });
    }
    for medium in checkpoint.effect_state.shared_media.values() {
        let mut opportunities = BTreeSet::new();
        if medium.reservations.iter().any(|reservation| {
            medium
                .resources
                .binary_search(&reservation.producer)
                .is_err()
                || !opportunities.insert(reservation.opportunity)
        }) {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "network shared-medium checkpoint has an unknown producer or repeated reservation",
                ),
            });
        }
    }
    for (target, queue) in &checkpoint.effect_state.queues {
        if queue.reservations.len() > HARD_PENDING_NETWORK_FRAMES
            || queue.served_frames_by_class.len() > 65_536
            || queue.served_bytes_by_class.len() > 65_536
            || queue.reservations.iter().any(|reservation| {
                reservation.service_curves.len() > 65_536
                    || reservation.base_ready_ticks > reservation.ready_ticks
                    || reservation.ready_ticks > reservation.service_start_ticks
                    || reservation.service_start_ticks > reservation.finish_ticks
                    || reservation
                        .bytes
                        .checked_mul(8)
                        .is_none_or(|bits| bits != reservation.payload_bits)
                    || reservation.remaining_tick_bits == 0
                    || u128::from(reservation.payload_bits)
                        .checked_mul(NETWORK_TICK_RATE_SCALE)
                        .is_none_or(|demand| reservation.remaining_tick_bits > demand)
                    || reservation
                        .service_curves
                        .iter()
                        .any(|curve| curve.segments.is_empty() || curve.segments.len() > 65_536)
            })
        {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("network adapter queue checkpoint exceeds hard bounds"),
            });
        }
        if queue.configuration.is_none() && !queue.reservations.is_empty() {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("network queue checkpoint omitted its configuration"),
            });
        }
        if let Some(configuration) = &queue.configuration {
            let parameters_required = !matches!(
                configuration.discipline,
                crucible_engine::model::NetworkQueueDiscipline::Fifo
            );
            if &configuration.owner.target != target
                || !matches!(
                    configuration.owner.effect,
                    crucible_engine::model::EffectKind::NetworkQueuePolicy
                        | crucible_engine::model::EffectKind::NetworkServiceCurve
                )
                || parameters_required != configuration.discipline_parameters.is_some()
            {
                return Err(SchedulerError::BoundaryViolation {
                    message: String::from("network queue checkpoint configuration is invalid"),
                });
            }
        }
        let mut opportunities = BTreeSet::new();
        if queue
            .reservations
            .iter()
            .any(|reservation| !opportunities.insert(reservation.opportunity))
            || queue
                .reservations
                .windows(2)
                .any(|pair| pair[0].finish_ticks > pair[1].service_start_ticks)
        {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("network queue checkpoint schedule overlaps or repeats"),
            });
        }
    }
    let queued_frames = checkpoint
        .effect_state
        .queues
        .values()
        .try_fold(0_u64, |total, queue| {
            u64::try_from(queue.reservations.len())
                .ok()
                .and_then(|count| total.checked_add(count))
        })
        .ok_or_else(|| SchedulerError::BoundaryViolation {
            message: String::from("network queue checkpoint frame count overflowed"),
        })?;
    let queued_bytes = checkpoint
        .effect_state
        .queues
        .values()
        .flat_map(|queue| &queue.reservations)
        .try_fold(0_u64, |total, reservation| {
            total.checked_add(reservation.bytes)
        })
        .ok_or_else(|| SchedulerError::BoundaryViolation {
            message: String::from("network queue checkpoint payload bytes overflowed"),
        })?;
    if checkpoint
        .effect_state
        .backpressure
        .iter()
        .any(|(key, pause)| {
            key.effect != crucible_engine::model::EffectKind::NetworkPauseBackpressure
                || pause.class.as_str().is_empty()
        })
    {
        return Err(SchedulerError::BoundaryViolation {
            message: String::from("network backpressure checkpoint is invalid"),
        });
    }
    let custody_entries = checkpoint
        .effect_state
        .custody_queues
        .values()
        .try_fold(0_usize, |total, queue| {
            total
                .checked_add(queue.reservations.len())
                .and_then(|total| total.checked_add(queue.overflow_timeouts.len()))
        })
        .ok_or_else(|| SchedulerError::BoundaryViolation {
            message: String::from("network custody checkpoint count overflowed"),
        })?;
    let contact_reservations = checkpoint
        .effect_state
        .contact_services
        .values()
        .try_fold(0_usize, |total, service| {
            total.checked_add(service.reservations.len())
        })
        .ok_or_else(|| SchedulerError::BoundaryViolation {
            message: String::from("network contact reservation count overflowed"),
        })?;
    let custody_bytes = checkpoint
        .effect_state
        .custody_queues
        .values()
        .flat_map(|queue| {
            queue
                .reservations
                .iter()
                .map(|reservation| reservation.bytes)
                .chain(
                    queue
                        .overflow_timeouts
                        .iter()
                        .map(|timeout| timeout.bundle.length_bytes),
                )
        })
        .try_fold(0_u64, |total, bytes| total.checked_add(bytes))
        .ok_or_else(|| SchedulerError::BoundaryViolation {
            message: String::from("network custody checkpoint payload bytes overflowed"),
        })?;
    let queue_frames = u64::try_from(medium_reservations)
        .ok()
        .and_then(|medium| medium.checked_add(queued_frames))
        .and_then(|total| {
            u64::try_from(custody_entries)
                .ok()
                .and_then(|count| total.checked_add(count))
        })
        .ok_or_else(|| SchedulerError::BoundaryViolation {
            message: String::from("network aggregate queue frame count overflowed"),
        })?;
    let queue_bytes = medium_bytes
        .checked_add(queued_bytes)
        .and_then(|total| total.checked_add(custody_bytes))
        .ok_or_else(|| SchedulerError::BoundaryViolation {
            message: String::from("network aggregate queue byte count overflowed"),
        })?;
    for bytes in checkpoint
        .effect_state
        .shared_media
        .values()
        .flat_map(|medium| {
            medium
                .reservations
                .iter()
                .map(|reservation| reservation.bytes)
        })
        .chain(checkpoint.effect_state.queues.values().flat_map(|queue| {
            queue
                .reservations
                .iter()
                .map(|reservation| reservation.bytes)
        }))
        .chain(
            checkpoint
                .effect_state
                .custody_queues
                .values()
                .flat_map(|queue| {
                    queue
                        .reservations
                        .iter()
                        .map(|reservation| reservation.bytes)
                        .chain(
                            queue
                                .overflow_timeouts
                                .iter()
                                .map(|timeout| timeout.bundle.length_bytes),
                        )
                }),
        )
        .chain(
            checkpoint
                .effect_state
                .contact_services
                .values()
                .flat_map(|service| {
                    service
                        .reservations
                        .iter()
                        .map(|reservation| reservation.bytes)
                }),
        )
    {
        reserve_network_resource_u64("network_frame_bytes", 0, bytes, limits)?;
    }
    reserve_network_resource_u64("network_queue_frames", 0, queue_frames, limits)?;
    reserve_network_resource_u64("network_queue_bytes", 0, queue_bytes, limits)?;
    reserve_network_resource("network_custody_bundles", 0, custody_entries, limits)?;
    let contact_entries = checkpoint
        .effect_state
        .contact_services
        .len()
        .checked_add(contact_reservations)
        .ok_or_else(|| SchedulerError::BoundaryViolation {
            message: String::from("network contact checkpoint entry count overflowed"),
        })?;
    reserve_network_resource("network_contact_entries", 0, contact_entries, limits)?;
    if custody_entries > HARD_PENDING_NETWORK_FRAMES
        || contact_entries > HARD_CONTACT_SERVICE_ENTRIES
        || checkpoint
            .effect_state
            .custody_queues
            .iter()
            .any(|(key, queue)| {
                key.effect != crucible_engine::model::EffectKind::NetworkCustodyQueue
                    || queue.configuration.as_ref().is_none_or(|configuration| {
                        &configuration.owner != key
                            || configuration.capacity_bytes == 0
                            || configuration.capacity_bundles == 0
                            || configuration.expiry_ticks == 0
                            || configuration.max_visited_hops == 0
                            || configuration.max_visited_hops > 256
                            || u64::try_from(queue.reservations.len())
                                .ok()
                                .is_none_or(|count| count > configuration.capacity_bundles)
                            || queue
                                .reservations
                                .iter()
                                .try_fold(0_u64, |total, reservation| {
                                    total.checked_add(reservation.bytes)
                                })
                                .is_none_or(|bytes| bytes > configuration.capacity_bytes)
                            || queue.reservations.iter().any(|reservation| {
                                reservation.bundle.priority != configuration.priority
                                    || reservation
                                        .enqueue_ticks
                                        .checked_add(configuration.expiry_ticks)
                                        != Some(reservation.expiry_ticks)
                            })
                            || queue.overflow_timeouts.iter().any(|timeout| {
                                timeout.bundle.priority != configuration.priority
                                    || timeout.enqueue_ticks >= timeout.deadline_ticks
                                    || timeout.deadline_ticks > timeout.expiry_ticks
                                    || timeout
                                        .enqueue_ticks
                                        .checked_add(configuration.expiry_ticks)
                                        != Some(timeout.expiry_ticks)
                            })
                    })
                    || queue.reservations.windows(2).any(|pair| {
                        (
                            pair[0].bundle.priority.rank(),
                            pair[0].enqueue_ticks,
                            &pair[0].bundle,
                        ) >= (
                            pair[1].bundle.priority.rank(),
                            pair[1].enqueue_ticks,
                            &pair[1].bundle,
                        )
                    })
                    || queue.overflow_timeouts.windows(2).any(|pair| {
                        (pair[0].deadline_ticks, &pair[0].bundle)
                            >= (pair[1].deadline_ticks, &pair[1].bundle)
                    })
                    || queue.reservations.iter().any(|reservation| {
                        reservation.bytes != reservation.bundle.length_bytes
                            || reservation.enqueue_ticks >= reservation.expiry_ticks
                            || reservation.release_ticks > reservation.expiry_ticks
                            || reservation.contact_path.len()
                                > usize::try_from(
                                    queue
                                        .configuration
                                        .as_ref()
                                        .map_or(0, |configuration| configuration.max_visited_hops),
                                )
                                .unwrap_or(0)
                            || reservation.contact_path_committed
                                && reservation.contact_path.is_empty()
                    })
            })
        || checkpoint
            .effect_state
            .contact_services
            .iter()
            .any(|(key, service)| {
                key.source == key.destination
                    || key.start_ticks >= key.end_ticks
                    || service.settled_cursor_ticks < key.start_ticks
                    || service.settled_cursor_ticks > service.service_cursor_ticks
                    || service.service_cursor_ticks < key.start_ticks
                    || service.reservations.windows(2).any(|pair| {
                        (
                            pair[0].start_ticks,
                            pair[0].finish_ticks,
                            pair[0].opportunity,
                        ) >= (
                            pair[1].start_ticks,
                            pair[1].finish_ticks,
                            pair[1].opportunity,
                        ) || pair[0].finish_ticks > pair[1].start_ticks
                    })
                    || service.reservations.iter().any(|reservation| {
                        reservation.start_ticks >= reservation.finish_ticks
                            || reservation.finish_ticks > reservation.arrival_ticks
                            || reservation.finish_ticks > key.end_ticks
                            || reservation.bytes == 0
                    })
                    || service.service_cursor_ticks
                        != service.settled_cursor_ticks.max(
                            service
                                .reservations
                                .iter()
                                .map(|reservation| reservation.finish_ticks)
                                .max()
                                .unwrap_or(key.start_ticks),
                        )
                    || service.served_bundles
                        < u64::try_from(service.reservations.len()).unwrap_or(u64::MAX)
                    || service.served_bytes
                        < service
                            .reservations
                            .iter()
                            .try_fold(0_u64, |total, reservation| {
                                total.checked_add(reservation.bytes)
                            })
                            .unwrap_or(u64::MAX)
            })
    {
        return Err(SchedulerError::BoundaryViolation {
            message: String::from("network custody/contact checkpoint is invalid"),
        });
    }
    let mut custody_bundles = BTreeSet::new();
    let mut custody_opportunities = BTreeSet::new();
    if checkpoint
        .effect_state
        .custody_queues
        .values()
        .flat_map(|queue| {
            queue
                .reservations
                .iter()
                .map(|reservation| (&reservation.bundle, reservation.opportunity))
                .chain(
                    queue
                        .overflow_timeouts
                        .iter()
                        .map(|timeout| (&timeout.bundle, timeout.opportunity)),
                )
        })
        .any(|(bundle, opportunity)| {
            !custody_bundles.insert(bundle.clone()) || !custody_opportunities.insert(opportunity)
        })
    {
        return Err(SchedulerError::BoundaryViolation {
            message: String::from("network custody checkpoint repeats bundle ownership"),
        });
    }
    checkpoint.effect_state.boundary.validate_bounds()
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
struct NetworkEffectStateKey {
    binding: FaultObjectId,
    target: crucible_engine::model::ResolvedFaultTarget,
    effect: crucible_engine::model::EffectKind,
}

impl NetworkEffectStateKey {
    fn from_action(action: &ResolvedBindingAction) -> Self {
        Self {
            binding: action.binding.clone(),
            target: action.target.clone(),
            effect: action.effect.kind(),
        }
    }
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
struct NetworkTokenBucketState {
    tokens_tick_bits: u128,
    last_refill_ticks: u64,
    transition_sequence: u64,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct NetworkQueueReservation {
    enqueue_ticks: u64,
    base_ready_ticks: u64,
    ready_ticks: u64,
    service_start_ticks: u64,
    finish_ticks: u64,
    bytes: u64,
    payload_bits: u64,
    remaining_tick_bits: u128,
    base_rate_bps: Option<u64>,
    service_curves: Vec<NetworkServiceCurveState>,
    class: Option<FaultObjectId>,
    opportunity: ContentHash,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct NetworkServiceCurveState {
    activation_ticks: u64,
    segments: Vec<crucible_engine::model::NetworkServiceSegment>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct NetworkQueueConfiguration {
    owner: NetworkEffectStateKey,
    discipline: crucible_engine::model::NetworkQueueDiscipline,
    discipline_parameters: Option<FaultObjectId>,
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
struct NetworkQueueState {
    configuration: Option<NetworkQueueConfiguration>,
    service_cursor_ticks: u64,
    reservations: Vec<NetworkQueueReservation>,
    served_frames_by_class: BTreeMap<FaultObjectId, u64>,
    served_bytes_by_class: BTreeMap<FaultObjectId, u64>,
    red_average_bytes_q32: u128,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct NetworkPauseState {
    class: FaultObjectId,
    paused_until: Option<u64>,
    transition_sequence: u64,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct NetworkPendingStateTransition {
    state: FaultObjectId,
    commit_ticks: u64,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct NetworkStateMachineRuntime {
    current: FaultObjectId,
    pending: Vec<NetworkPendingStateTransition>,
    transition_sequence: u64,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct NetworkConnectionEntry {
    machine: NetworkStateMachineRuntime,
    created_by: ContentHash,
    last_used_ticks: u64,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct NetworkMediumReservation {
    opportunity: ContentHash,
    producer: FaultObjectId,
    arbitration_key: Vec<u8>,
    bytes: u64,
    arrival_ticks: u64,
    start_ticks: u64,
    finish_ticks: u64,
    duration_ticks: u64,
    transmit_power_femtowatts: u64,
    terminal_collision_applied: bool,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct NetworkMediumState {
    resources: Vec<FaultObjectId>,
    policy: FaultObjectId,
    transition_sequence: u64,
    service_cursor_ticks: u64,
    reservations: Vec<NetworkMediumReservation>,
}

/// Stable identity of one guest-originated bundle across queue retries.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
struct NetworkBundleIdentity {
    producer: FaultObjectId,
    destination: FaultObjectId,
    producer_sequence: u64,
    protocol_expansion_path: Vec<u16>,
    generated_response_depth: u8,
    generated_response_cause: Option<ContentHash>,
    forwarding_mutation_path: Vec<ContentHash>,
    length_bytes: u64,
    payload_digest: ContentHash,
    priority: crucible_engine::model::NetworkBundlePriority,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct NetworkCustodyConfiguration {
    owner: NetworkEffectStateKey,
    capacity_bytes: u64,
    capacity_bundles: u64,
    expiry_ticks: u64,
    custody_policy: FaultObjectId,
    route_contact_plan: FaultObjectId,
    priority: crucible_engine::model::NetworkBundlePriority,
    max_visited_hops: u32,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct NetworkCustodyReservation {
    bundle: NetworkBundleIdentity,
    opportunity: ContentHash,
    enqueue_ticks: u64,
    expiry_ticks: u64,
    release_ticks: u64,
    bytes: u64,
    contact_path: Vec<FaultObjectId>,
    contact_path_committed: bool,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct NetworkCustodyTimeout {
    bundle: NetworkBundleIdentity,
    opportunity: ContentHash,
    enqueue_ticks: u64,
    expiry_ticks: u64,
    deadline_ticks: u64,
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
struct NetworkCustodyQueueState {
    configuration: Option<NetworkCustodyConfiguration>,
    reservations: Vec<NetworkCustodyReservation>,
    overflow_timeouts: Vec<NetworkCustodyTimeout>,
    admitted_bundles: u64,
    released_bundles: u64,
    dropped_bundles: u64,
    expired_bundles: u64,
    missed_contact_bundles: u64,
    stale_plan_bundles: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
struct NetworkContactServiceKey {
    plan: FaultObjectId,
    contact: FaultObjectId,
    service_resource: FaultObjectId,
    source: FaultObjectId,
    destination: FaultObjectId,
    start_ticks: u64,
    end_ticks: u64,
}

fn network_contact_service_identity(key: &NetworkContactServiceKey) -> [u8; 32] {
    let mut material = Vec::new();
    for value in [
        &key.plan,
        &key.contact,
        &key.service_resource,
        &key.source,
        &key.destination,
    ] {
        let bytes = value.as_str().as_bytes();
        material.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        material.extend_from_slice(bytes);
    }
    material.extend_from_slice(&key.start_ticks.to_be_bytes());
    material.extend_from_slice(&key.end_ticks.to_be_bytes());
    ContentHash::from_bytes(&material).bytes
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
struct NetworkContactServiceState {
    settled_cursor_ticks: u64,
    service_cursor_ticks: u64,
    served_bundles: u64,
    served_bytes: u64,
    reservations: Vec<NetworkContactServiceReservation>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct NetworkContactServiceReservation {
    custody_owner: Option<NetworkEffectStateKey>,
    opportunity: ContentHash,
    start_ticks: u64,
    finish_ticks: u64,
    arrival_ticks: u64,
    bytes: u64,
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
struct NetworkEffectRuntimeState {
    #[serde(with = "ordered_map_entries")]
    token_buckets: BTreeMap<NetworkEffectStateKey, NetworkTokenBucketState>,
    #[serde(with = "ordered_map_entries")]
    queues: BTreeMap<crucible_engine::model::ResolvedFaultTarget, NetworkQueueState>,
    #[serde(with = "ordered_map_entries")]
    burst_states: BTreeMap<NetworkEffectStateKey, FaultObjectId>,
    #[serde(with = "ordered_map_entries")]
    state_machines: BTreeMap<NetworkEffectStateKey, NetworkStateMachineRuntime>,
    #[serde(with = "ordered_nested_map_entries")]
    connection_tables:
        BTreeMap<NetworkEffectStateKey, BTreeMap<ContentHash, NetworkConnectionEntry>>,
    #[serde(with = "ordered_map_entries")]
    shared_media: BTreeMap<NetworkEffectStateKey, NetworkMediumState>,
    #[serde(with = "ordered_map_entries")]
    backpressure: BTreeMap<NetworkEffectStateKey, NetworkPauseState>,
    #[serde(with = "ordered_map_entries")]
    custody_queues: BTreeMap<NetworkEffectStateKey, NetworkCustodyQueueState>,
    #[serde(with = "ordered_map_entries")]
    contact_services: BTreeMap<NetworkContactServiceKey, NetworkContactServiceState>,
    boundary: boundary::BoundaryNetworkState,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkAdapterCheckpoint {
    semantic_version: u16,
    coordinate: Option<u64>,
    coordinate_sequence: u64,
    #[serde(with = "ordered_map_entries")]
    per_coordinate_sequence: BTreeMap<u64, u64>,
    journal_sequence: u64,
    observations: super::storage_faults::ProductionFaultObservationJournal,
    effect_state: NetworkEffectRuntimeState,
    campaign_records: Vec<ResolvedEffectRecord>,
    campaign_replay_identity: Option<ContentHash>,
    campaign_marker_releases: Vec<CampaignMarkerReleaseRecord>,
}

struct StagedNetworkRestore {
    committed_frontier: VirtualTime,
    pending_outputs: Vec<crucible_engine::BackendNetworkOutput>,
    adapter: NetworkAdapterCheckpoint,
    identity: ContentHash,
}

fn stage_network_restore(
    checkpoint: &ProductionFaultRuntimeCheckpoint,
    scheduler: &SingleScheduler,
    limits: FaultResourceLimits,
) -> Result<StagedNetworkRestore, SchedulerError> {
    let network =
        checkpoint
            .network_state()
            .cloned()
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: String::from(
                    "restored production fault runtime omitted its network continuation",
                ),
            })?;
    let (scheduler_state, committed_frontier, pending_outputs, adapter_bytes, identity) =
        network.into_parts();
    validate_pending_network_outputs(&pending_outputs, limits)?;
    if scheduler.network_checkpoint() != scheduler_state {
        return Err(SchedulerError::BoundaryViolation {
            message: String::from("scheduler and production-fault network continuations differ"),
        });
    }
    let adapter: NetworkAdapterCheckpoint =
        serde_json::from_slice(&adapter_bytes).map_err(|error| {
            SchedulerError::BoundaryViolation {
                message: format!("decode production network adapter checkpoint: {error}"),
            }
        })?;
    validate_network_adapter_checkpoint(&adapter, limits)?;
    validate_medium_pending_links(&adapter.effect_state, &pending_outputs)?;
    let actual = network_state_digest_from_parts(NetworkStateDigestView {
        scheduler,
        committed_frontier,
        pending_outputs: &pending_outputs,
        coordinate: adapter.coordinate,
        coordinate_sequence: adapter.coordinate_sequence,
        per_coordinate_sequence: &adapter.per_coordinate_sequence,
        journal_sequence: adapter.journal_sequence,
        observations: &adapter.observations,
        effect_state: &adapter.effect_state,
        campaign_records: &adapter.campaign_records,
        campaign_replay_identity: adapter.campaign_replay_identity,
        campaign_marker_releases: &adapter.campaign_marker_releases,
    })?;
    if actual != identity {
        return Err(SchedulerError::BoundaryViolation {
            message: format!(
                "restored network continuation identity {}, expected {}",
                actual.to_hex(),
                identity.to_hex()
            ),
        });
    }
    Ok(StagedNetworkRestore {
        committed_frontier,
        pending_outputs,
        adapter,
        identity,
    })
}

fn validate_medium_pending_links(
    state: &NetworkEffectRuntimeState,
    pending_outputs: &[crucible_engine::BackendNetworkOutput],
) -> Result<(), SchedulerError> {
    let pending_opportunities = pending_outputs
        .iter()
        .filter_map(|output| output.fault_continuation.cursor().queue_opportunity())
        .collect::<Vec<_>>();
    let pending = pending_opportunities
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();
    if pending.len() != pending_opportunities.len() {
        return Err(SchedulerError::BoundaryViolation {
            message: String::from("pending network frames repeat queue opportunity ownership"),
        });
    }
    if state
        .shared_media
        .values()
        .flat_map(|medium| &medium.reservations)
        .any(|reservation| !pending.contains(&reservation.opportunity))
    {
        return Err(SchedulerError::BoundaryViolation {
            message: String::from(
                "network shared-medium checkpoint reservation has no pending frame",
            ),
        });
    }
    if state
        .custody_queues
        .values()
        .flat_map(|queue| {
            queue
                .reservations
                .iter()
                .map(|reservation| reservation.opportunity)
                .chain(
                    queue
                        .overflow_timeouts
                        .iter()
                        .map(|timeout| timeout.opportunity),
                )
        })
        .any(|opportunity| !pending.contains(&opportunity))
    {
        return Err(SchedulerError::BoundaryViolation {
            message: String::from("network custody checkpoint entry has no pending frame"),
        });
    }
    Ok(())
}

fn validate_custody_contact_topology(
    state: &NetworkEffectRuntimeState,
    pending_outputs: &[crucible_engine::BackendNetworkOutput],
    topology: &crucible_engine::model::WorldFaultTopology,
) -> Result<(), SchedulerError> {
    let invalid = || SchedulerError::BoundaryViolation {
        message: String::from("network custody/contact checkpoint topology join is invalid"),
    };
    let output_bundle = |output: &crucible_engine::BackendNetworkOutput,
                         priority: crucible_engine::model::NetworkBundlePriority|
     -> Result<NetworkBundleIdentity, SchedulerError> {
        let route = output.route.as_ref().ok_or_else(invalid)?;
        Ok(NetworkBundleIdentity {
            producer: FaultObjectId::parse(&output.source.name).map_err(|_error| invalid())?,
            destination: FaultObjectId::parse(&route.destination.name)
                .map_err(|_error| invalid())?,
            producer_sequence: output.sequence,
            protocol_expansion_path: output.fault_continuation.protocol_expansion_path().to_vec(),
            generated_response_depth: output.fault_continuation.generated_response_depth(),
            generated_response_cause: output.fault_continuation.generated_response_cause(),
            forwarding_mutation_path: output
                .fault_continuation
                .forwarding_mutation_path()
                .to_vec(),
            length_bytes: u64::try_from(output.payload.len()).map_err(|_error| invalid())?,
            payload_digest: ContentHash::from_bytes(&output.payload),
            priority,
        })
    };
    for (key, service) in &state.contact_services {
        let plan = topology
            .network_policy_artifact(&key.plan)
            .ok_or_else(invalid)?;
        let crucible_engine::model::NetworkPolicyArtifactKind::ContactPlan { intervals } =
            &plan.artifact
        else {
            return Err(invalid());
        };
        let interval = intervals
            .iter()
            .find(|interval| interval.contact == key.contact)
            .ok_or_else(invalid)?;
        let traffic_open = interval
            .start_ticks
            .checked_add(network_duration_ticks(interval.acquisition_nanos)?)
            .ok_or_else(invalid)?;
        let traffic_close = interval
            .end_ticks
            .checked_sub(network_duration_ticks(interval.teardown_nanos)?)
            .ok_or_else(invalid)?;
        if interval.service_resource != key.service_resource
            || interval.source != key.source
            || interval.destination != key.destination
            || interval.start_ticks != key.start_ticks
            || interval.end_ticks != key.end_ticks
            || service.service_cursor_ticks > traffic_close
            || service.reservations.iter().any(|reservation| {
                reservation.start_ticks < traffic_open || reservation.finish_ticks > traffic_close
            })
        {
            return Err(invalid());
        }
    }
    for (owner, queue) in &state.custody_queues {
        let configuration = queue.configuration.as_ref().ok_or_else(invalid)?;
        let plan = topology
            .network_policy_artifact(&configuration.route_contact_plan)
            .ok_or_else(invalid)?;
        let crucible_engine::model::NetworkPolicyArtifactKind::ContactPlan { intervals } =
            &plan.artifact
        else {
            return Err(invalid());
        };
        for reservation in &queue.reservations {
            let output = pending_outputs
                .iter()
                .find(|output| {
                    output.fault_continuation.cursor().queue_opportunity()
                        == Some(reservation.opportunity)
                })
                .ok_or_else(invalid)?;
            if reservation.bundle.priority != configuration.priority
                || output_bundle(output, reservation.bundle.priority)? != reservation.bundle
            {
                return Err(invalid());
            }
            let cursor = output.fault_continuation.cursor();
            if cursor.not_before_ticks() != reservation.release_ticks
                || cursor.release_ticks() != reservation.release_ticks
                || cursor.repeated_phase_effect()
                    != Some(crucible_engine::model::EffectKind::NetworkCustodyQueue)
                || cursor.queue_priority() != Some(reservation.bundle.priority.rank())
            {
                return Err(invalid());
            }
            let mut node = reservation.bundle.producer.clone();
            let mut seen = BTreeSet::new();
            let mut expected_identities = BTreeSet::new();
            let mut last_arrival = None;
            let mut previous_arrival = None;
            let mut first_open = None;
            for contact in &reservation.contact_path {
                if !seen.insert(contact.clone()) {
                    return Err(invalid());
                }
                let interval = intervals
                    .iter()
                    .find(|interval| &interval.contact == contact)
                    .ok_or_else(invalid)?;
                if interval.source != node {
                    return Err(invalid());
                }
                first_open.get_or_insert(
                    interval
                        .start_ticks
                        .checked_add(network_duration_ticks(interval.acquisition_nanos)?)
                        .ok_or_else(invalid)?,
                );
                node = interval.destination.clone();
                let service_key = NetworkContactServiceKey {
                    plan: configuration.route_contact_plan.clone(),
                    contact: interval.contact.clone(),
                    service_resource: interval.service_resource.clone(),
                    source: interval.source.clone(),
                    destination: interval.destination.clone(),
                    start_ticks: interval.start_ticks,
                    end_ticks: interval.end_ticks,
                };
                let ledger = state
                    .contact_services
                    .get(&service_key)
                    .and_then(|service| {
                        service.reservations.iter().find(|entry| {
                            entry.custody_owner.as_ref() == Some(owner)
                                && entry.opportunity == reservation.opportunity
                        })
                    });
                if reservation.contact_path_committed {
                    let ledger = ledger.ok_or_else(invalid)?;
                    let expected_arrival = ledger
                        .finish_ticks
                        .checked_add(network_duration_ticks(interval.routing_propagation_nanos)?)
                        .ok_or_else(invalid)?;
                    let earliest_start = previous_arrival.unwrap_or(reservation.enqueue_ticks);
                    if ledger.bytes != reservation.bytes
                        || ledger.arrival_ticks != expected_arrival
                        || ledger.start_ticks < earliest_start
                    {
                        return Err(invalid());
                    }
                    if !expected_identities.insert(network_contact_service_identity(&service_key)) {
                        return Err(invalid());
                    }
                    last_arrival = Some(ledger.arrival_ticks);
                    previous_arrival = Some(ledger.arrival_ticks);
                } else if ledger.is_some() {
                    return Err(invalid());
                }
            }
            if !reservation.contact_path.is_empty() && node != reservation.bundle.destination {
                return Err(invalid());
            }
            if reservation.contact_path_committed {
                let expected_identities = expected_identities.into_iter().collect::<Vec<_>>();
                if last_arrival != Some(reservation.release_ticks)
                    || output
                        .fault_continuation
                        .resolved_frame_effects()
                        .accounted_contact_services()
                        != expected_identities
                {
                    return Err(invalid());
                }
            } else if let Some(first_open) = first_open
                && (reservation.release_ticks < first_open
                    || !output
                        .fault_continuation
                        .resolved_frame_effects()
                        .accounted_contact_services()
                        .is_empty())
            {
                return Err(invalid());
            }
        }
        for timeout in &queue.overflow_timeouts {
            let policy = topology
                .network_policy_artifact(&configuration.custody_policy)
                .ok_or_else(invalid)?;
            let crucible_engine::model::NetworkPolicyArtifactKind::Overflow {
                disposition: crucible_engine::model::NetworkPolicyOverflow::Timeout,
                timeout_nanos: Some(timeout_duration),
                typed_error: None,
            } = &policy.artifact
            else {
                return Err(invalid());
            };
            let expected_deadline = timeout
                .enqueue_ticks
                .checked_add(network_duration_ticks(timeout_duration.get())?)
                .ok_or_else(invalid)?
                .min(timeout.expiry_ticks);
            let output = pending_outputs
                .iter()
                .find(|output| {
                    output.fault_continuation.cursor().queue_opportunity()
                        == Some(timeout.opportunity)
                })
                .ok_or_else(invalid)?;
            if timeout.bundle.priority != configuration.priority
                || output_bundle(output, timeout.bundle.priority)? != timeout.bundle
                || !output
                    .fault_continuation
                    .resolved_frame_effects()
                    .accounted_contact_services()
                    .is_empty()
            {
                return Err(invalid());
            }
            let cursor = output.fault_continuation.cursor();
            if timeout.deadline_ticks != expected_deadline
                || cursor.not_before_ticks() != timeout.deadline_ticks
                || cursor.release_ticks() != timeout.deadline_ticks
                || cursor.repeated_phase_effect()
                    != Some(crucible_engine::model::EffectKind::NetworkCustodyQueue)
                || cursor.queue_priority() != Some(timeout.bundle.priority.rank())
            {
                return Err(invalid());
            }
        }
    }
    for (key, service) in &state.contact_services {
        for ledger in &service.reservations {
            let Some(owner) = &ledger.custody_owner else {
                continue;
            };
            let queue = state.custody_queues.get(owner).ok_or_else(invalid)?;
            let mut matching = queue.reservations.iter().filter(|reservation| {
                reservation.opportunity == ledger.opportunity
                    && reservation.contact_path_committed
                    && reservation.bytes == ledger.bytes
                    && reservation.contact_path.contains(&key.contact)
            });
            if matching.next().is_none() || matching.next().is_some() {
                return Err(invalid());
            }
        }
    }
    Ok(())
}

fn checkpoint_network_effect_state(
    state: &NetworkEffectRuntimeState,
    pending_outputs: &[crucible_engine::BackendNetworkOutput],
    now: u64,
) -> NetworkEffectRuntimeState {
    let pending = pending_outputs
        .iter()
        .filter_map(|output| output.fault_continuation.cursor().queue_opportunity())
        .collect::<BTreeSet<_>>();
    let mut checkpoint = state.clone();
    checkpoint.shared_media.retain(|_key, medium| {
        medium
            .reservations
            .retain(|reservation| pending.contains(&reservation.opportunity));
        !medium.reservations.is_empty()
    });
    checkpoint.custody_queues.retain(|_key, queue| {
        queue
            .reservations
            .retain(|reservation| pending.contains(&reservation.opportunity));
        queue
            .overflow_timeouts
            .retain(|timeout| pending.contains(&timeout.opportunity));
        queue.configuration.is_some()
    });
    for (key, service) in &mut checkpoint.contact_services {
        service.reservations.retain(|reservation| {
            let retained_custody = reservation
                .custody_owner
                .as_ref()
                .is_some_and(|_owner| pending.contains(&reservation.opportunity));
            if reservation.finish_ticks <= now && !retained_custody {
                service.settled_cursor_ticks =
                    service.settled_cursor_ticks.max(reservation.finish_ticks);
                false
            } else {
                true
            }
        });
        service.service_cursor_ticks = service.settled_cursor_ticks.max(
            service
                .reservations
                .iter()
                .map(|reservation| reservation.finish_ticks)
                .max()
                .unwrap_or(key.start_ticks),
        );
    }
    checkpoint
}

struct NetworkStateDigestView<'a> {
    scheduler: &'a SingleScheduler,
    committed_frontier: VirtualTime,
    pending_outputs: &'a [crucible_engine::BackendNetworkOutput],
    coordinate: Option<u64>,
    coordinate_sequence: u64,
    per_coordinate_sequence: &'a BTreeMap<u64, u64>,
    journal_sequence: u64,
    observations: &'a super::storage_faults::ProductionFaultObservationJournal,
    effect_state: &'a NetworkEffectRuntimeState,
    campaign_records: &'a [ResolvedEffectRecord],
    campaign_replay_identity: Option<ContentHash>,
    campaign_marker_releases: &'a [CampaignMarkerReleaseRecord],
}

fn network_state_digest_from_parts(
    state: NetworkStateDigestView<'_>,
) -> Result<ContentHash, SchedulerError> {
    let mut material = Vec::new();
    material.extend_from_slice(&state.scheduler.network_continuation_digest()?.bytes);
    material.extend_from_slice(&state.committed_frontier.ticks.to_be_bytes());
    material.extend_from_slice(&state.coordinate.unwrap_or(u64::MAX).to_be_bytes());
    material.extend_from_slice(&state.coordinate_sequence.to_be_bytes());
    let per_coordinate_count =
        u64::try_from(state.per_coordinate_sequence.len()).map_err(|_| {
            SchedulerError::BoundaryViolation {
                message: String::from(
                    "per-coordinate fault sequence map exceeds the checkpoint width",
                ),
            }
        })?;
    material.extend_from_slice(&per_coordinate_count.to_be_bytes());
    for (coordinate, sequence) in state.per_coordinate_sequence {
        material.extend_from_slice(&coordinate.to_be_bytes());
        material.extend_from_slice(&sequence.to_be_bytes());
    }
    material.extend_from_slice(&state.journal_sequence.to_be_bytes());
    let encoded_observations = serde_json::to_vec(state.observations).map_err(|error| {
        SchedulerError::BoundaryViolation {
            message: format!("encode pending production fault observations: {error}"),
        }
    })?;
    material.extend_from_slice(&encoded_observations);
    let pending_count = u64::try_from(state.pending_outputs.len()).map_err(|_error| {
        SchedulerError::BoundaryViolation {
            message: String::from("pending network output count exceeds the checkpoint width"),
        }
    })?;
    material.extend_from_slice(&pending_count.to_be_bytes());
    for output in state.pending_outputs {
        append_backend_output_evidence(&mut material, output)?;
    }
    append_network_effect_state(&mut material, state.effect_state)?;
    let encoded_campaign_records = serde_json::to_vec(state.campaign_records).map_err(|error| {
        SchedulerError::BoundaryViolation {
            message: format!("encode campaign network effect records: {error}"),
        }
    })?;
    material.extend_from_slice(&encoded_campaign_records);
    material.extend_from_slice(
        &serde_json::to_vec(&state.campaign_replay_identity).map_err(|error| {
            SchedulerError::BoundaryViolation {
                message: format!("encode campaign replay identity: {error}"),
            }
        })?,
    );
    material.extend_from_slice(&serde_json::to_vec(state.campaign_marker_releases).map_err(
        |error| SchedulerError::BoundaryViolation {
            message: format!("encode campaign marker releases: {error}"),
        },
    )?);
    Ok(ContentHash::from_bytes(&material))
}

/// One globally ordered cursor shared by every production fault opportunity.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct ProductionFaultEvaluationCursor {
    last_coordinate: Option<u64>,
    per_coordinate_sequence: Arc<BTreeMap<u64, u64>>,
    journal_sequence: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ProductionFaultEvaluationSequence {
    pub(super) same_coordinate: u64,
    pub(super) journal: u64,
}

/// Undo log for reversing speculative [`ProductionFaultEvaluationCursor`] advances
/// without cloning its `Arc<BTreeMap<u64, u64>>`.
#[derive(Debug)]
pub(super) struct ProductionFaultCursorRollback {
    prev_last_coordinate: Option<u64>,
    prev_journal_sequence: u64,
    previous_entries: Vec<(u64, Option<u64>)>,
}

impl ProductionFaultEvaluationCursor {
    pub(super) fn preview_next_sequence(
        &self,
        coordinate: u64,
    ) -> Result<ProductionFaultEvaluationSequence, SchedulerError> {
        let same_coordinate = match self.per_coordinate_sequence.get(&coordinate).copied() {
            Some(previous) => {
                previous
                    .checked_add(1)
                    .ok_or_else(|| SchedulerError::BoundaryViolation {
                        message: String::from(
                            "signal fault evaluation sequence space is exhausted",
                        ),
                    })?
            }
            None => 0,
        };
        let journal = self.journal_sequence;
        let _ = self.journal_sequence.checked_add(1).ok_or_else(|| {
            SchedulerError::BoundaryViolation {
                message: String::from("fault observation journal sequence space is exhausted"),
            }
        })?;
        Ok(ProductionFaultEvaluationSequence {
            same_coordinate,
            journal,
        })
    }

    pub(super) fn begin_rollback(&self) -> ProductionFaultCursorRollback {
        ProductionFaultCursorRollback {
            prev_last_coordinate: self.last_coordinate,
            prev_journal_sequence: self.journal_sequence,
            previous_entries: Vec::new(),
        }
    }

    pub(super) fn next_sequence_recorded(
        &mut self,
        coordinate: u64,
        rollback: &mut ProductionFaultCursorRollback,
    ) -> Result<ProductionFaultEvaluationSequence, SchedulerError> {
        let previous = self.per_coordinate_sequence.get(&coordinate).copied();
        let same_coordinate = match previous {
            Some(previous) => {
                previous
                    .checked_add(1)
                    .ok_or_else(|| SchedulerError::BoundaryViolation {
                        message: String::from(
                            "signal fault evaluation sequence space is exhausted",
                        ),
                    })?
            }
            None => 0,
        };
        let journal = self.journal_sequence;
        let next_journal = self.journal_sequence.checked_add(1).ok_or_else(|| {
            SchedulerError::BoundaryViolation {
                message: String::from("fault observation journal sequence space is exhausted"),
            }
        })?;
        rollback.previous_entries.push((coordinate, previous));
        Arc::make_mut(&mut self.per_coordinate_sequence).insert(coordinate, same_coordinate);
        self.last_coordinate = Some(coordinate);
        self.journal_sequence = next_journal;
        Ok(ProductionFaultEvaluationSequence {
            same_coordinate,
            journal,
        })
    }

    pub(super) fn rollback(&mut self, rollback: ProductionFaultCursorRollback) {
        let map = Arc::make_mut(&mut self.per_coordinate_sequence);
        for (coordinate, previous) in rollback.previous_entries.into_iter().rev() {
            match previous {
                Some(value) => {
                    map.insert(coordinate, value);
                }
                None => {
                    map.remove(&coordinate);
                }
            }
        }
        self.last_coordinate = rollback.prev_last_coordinate;
        self.journal_sequence = rollback.prev_journal_sequence;
    }

    pub(super) fn next_sequence(
        &mut self,
        coordinate: u64,
    ) -> Result<ProductionFaultEvaluationSequence, SchedulerError> {
        let same_coordinate = match self.per_coordinate_sequence.get(&coordinate).copied() {
            Some(previous) => {
                previous
                    .checked_add(1)
                    .ok_or_else(|| SchedulerError::BoundaryViolation {
                        message: String::from(
                            "signal fault evaluation sequence space is exhausted",
                        ),
                    })?
            }
            None => 0,
        };
        let journal = self.journal_sequence;
        let next_journal = self.journal_sequence.checked_add(1).ok_or_else(|| {
            SchedulerError::BoundaryViolation {
                message: String::from("fault observation journal sequence space is exhausted"),
            }
        })?;
        Arc::make_mut(&mut self.per_coordinate_sequence).insert(coordinate, same_coordinate);
        self.last_coordinate = Some(coordinate);
        self.journal_sequence = next_journal;
        Ok(ProductionFaultEvaluationSequence {
            same_coordinate,
            journal,
        })
    }

    pub(super) fn last_coordinate(&self) -> Option<u64> {
        self.last_coordinate
    }

    pub(super) fn last_coordinate_sequence(&self) -> u64 {
        self.last_coordinate
            .and_then(|coordinate| self.per_coordinate_sequence.get(&coordinate).copied())
            .unwrap_or(0)
    }
}

/// Thread-safe owner of the global production fault evaluation cursor.
pub(super) type SharedProductionFaultEvaluationCursor = Arc<Mutex<ProductionFaultEvaluationCursor>>;

/// Owns the production signal continuation at the pre-routing network seam.
#[derive(Clone)]
pub(super) struct ProductionFaultNetworkInterceptor {
    runtime: Arc<Mutex<ProductionFaultRuntime>>,
    cursor: SharedProductionFaultEvaluationCursor,
    observations: super::storage_faults::ProductionStorageObservations,
    resource_limits: FaultResourceLimits,
    topology: crucible_engine::model::WorldFaultTopology,
    links: Vec<crucible_engine::LinkDef>,
    effect_state: Arc<NetworkEffectRuntimeState>,
    campaign_replay: Option<crucible_engine::NetworkFaultCampaignReplayPlan>,
    campaign_records: Vec<ResolvedEffectRecord>,
    campaign_replay_identity: Option<ContentHash>,
    campaign_marker_releases: Vec<CampaignMarkerReleaseRecord>,
    campaign_effect_replay: Option<Vec<ResolvedEffectRecord>>,
    campaign_effect_replay_cursor: usize,
}

impl ProductionFaultNetworkInterceptor {
    /// Returns the restored runtime shared by non-network fault coordinators.
    pub(super) fn shared_runtime(&self) -> Arc<Mutex<ProductionFaultRuntime>> {
        Arc::clone(&self.runtime)
    }

    /// Returns the restored evaluation cursor shared by device coordinators.
    pub(super) fn shared_cursor(&self) -> SharedProductionFaultEvaluationCursor {
        Arc::clone(&self.cursor)
    }

    #[cfg(test)]
    fn new(
        runtime: ProductionFaultRuntime,
        topology: crucible_engine::model::WorldFaultTopology,
        links: Vec<crucible_engine::LinkDef>,
    ) -> Self {
        let resource_limits = runtime.resource_limits();
        Self::with_shared_runtime(
            Arc::new(Mutex::new(runtime)),
            Arc::new(Mutex::new(ProductionFaultEvaluationCursor::default())),
            Arc::new(Mutex::new(
                super::storage_faults::ProductionFaultObservationJournal::default(),
            )),
            resource_limits,
            topology,
            links,
        )
    }

    /// Creates an interceptor sharing one continuation with device coordinators.
    pub(super) fn with_shared_runtime(
        runtime: Arc<Mutex<ProductionFaultRuntime>>,
        cursor: SharedProductionFaultEvaluationCursor,
        observations: super::storage_faults::ProductionStorageObservations,
        resource_limits: FaultResourceLimits,
        topology: crucible_engine::model::WorldFaultTopology,
        links: Vec<crucible_engine::LinkDef>,
    ) -> Self {
        Self {
            runtime,
            cursor,
            observations,
            resource_limits,
            topology,
            links,
            effect_state: Arc::new(NetworkEffectRuntimeState::default()),
            campaign_replay: None,
            campaign_records: Vec::new(),
            campaign_replay_identity: None,
            campaign_marker_releases: Vec::new(),
            campaign_effect_replay: None,
            campaign_effect_replay_cursor: 0,
        }
    }

    /// Restores an authenticated adapter, scheduler, and pending-frame continuation.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the runtime has no paired network state,
    /// its schema/bounds are invalid, scheduler restoration fails, or the
    /// independently recomputed continuation identity differs.
    // crucible-lint: allow rust-allow -- restore authenticates and atomically stages each independent runtime owner.
    #[allow(
        clippy::too_many_arguments,
        reason = "restore authenticates and atomically stages each independent runtime owner"
    )]
    // crucible-lint: allow rust-allow -- restore binds every authenticated subsystem in one call.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn restore(
        plan: crucible_engine::model::FaultSignalPlan,
        artifacts: Option<Arc<dyn SignalArtifactProvider>>,
        scenario_seed: ContentHash,
        checkpoint: ProductionFaultRuntimeCheckpoint,
        host_manifests: crucible_engine::model::HostFaultAdapterManifests,
        nodes: &mut QemuNodeSet,
        topology: crucible_engine::model::WorldFaultTopology,
        links: Vec<crucible_engine::LinkDef>,
        scheduler: &mut SingleScheduler,
        pending_outputs: &mut Vec<crucible_engine::BackendNetworkOutput>,
        observations: super::storage_faults::ProductionStorageObservations,
    ) -> Result<(Self, VirtualTime), SchedulerError> {
        Self::restore_inner(
            plan,
            artifacts,
            scenario_seed,
            checkpoint,
            host_manifests,
            nodes,
            topology,
            links,
            scheduler,
            pending_outputs,
            observations,
            false,
        )
    }

    // crucible-lint: allow rust-allow -- hot-fork restore binds every authenticated subsystem in one call.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn restore_hot_fork(
        plan: crucible_engine::model::FaultSignalPlan,
        artifacts: Option<Arc<dyn SignalArtifactProvider>>,
        scenario_seed: ContentHash,
        checkpoint: ProductionFaultRuntimeCheckpoint,
        host_manifests: crucible_engine::model::HostFaultAdapterManifests,
        nodes: &mut QemuNodeSet,
        topology: crucible_engine::model::WorldFaultTopology,
        links: Vec<crucible_engine::LinkDef>,
        scheduler: &mut SingleScheduler,
        pending_outputs: &mut Vec<crucible_engine::BackendNetworkOutput>,
        observations: super::storage_faults::ProductionStorageObservations,
    ) -> Result<(Self, VirtualTime), SchedulerError> {
        Self::restore_inner(
            plan,
            artifacts,
            scenario_seed,
            checkpoint,
            host_manifests,
            nodes,
            topology,
            links,
            scheduler,
            pending_outputs,
            observations,
            true,
        )
    }

    // crucible-lint: allow rust-allow -- shared restore helper keeps hot-fork fingerprint mode explicit.
    #[allow(clippy::too_many_arguments)]
    fn restore_inner(
        plan: crucible_engine::model::FaultSignalPlan,
        artifacts: Option<Arc<dyn SignalArtifactProvider>>,
        scenario_seed: ContentHash,
        checkpoint: ProductionFaultRuntimeCheckpoint,
        host_manifests: crucible_engine::model::HostFaultAdapterManifests,
        nodes: &mut QemuNodeSet,
        topology: crucible_engine::model::WorldFaultTopology,
        links: Vec<crucible_engine::LinkDef>,
        scheduler: &mut SingleScheduler,
        pending_outputs: &mut Vec<crucible_engine::BackendNetworkOutput>,
        observations: super::storage_faults::ProductionStorageObservations,
        hot_fork_inherited_fingerprints: bool,
    ) -> Result<(Self, VirtualTime), SchedulerError> {
        let resource_limits = plan.resource_limits();
        let staged = stage_network_restore(&checkpoint, scheduler, resource_limits)?;
        staged
            .adapter
            .effect_state
            .boundary
            .validate_topology(&topology)?;
        validate_custody_contact_topology(
            &staged.adapter.effect_state,
            &staged.pending_outputs,
            &topology,
        )?;
        let mut runtime = if hot_fork_inherited_fingerprints {
            ProductionFaultRuntime::restore_hot_fork(
                plan,
                artifacts,
                scenario_seed,
                checkpoint,
                host_manifests,
                nodes,
            )
        } else {
            ProductionFaultRuntime::restore(
                plan,
                artifacts,
                scenario_seed,
                checkpoint,
                host_manifests,
                nodes,
            )
        }
        .map_err(|error| SchedulerError::BoundaryViolation {
            message: format!("restore production signal fault continuation: {error}"),
        })?;
        let authenticated = runtime.take_restored_network_state().ok_or_else(|| {
            SchedulerError::BoundaryViolation {
                message: String::from(
                    "authenticated production fault runtime lost its network continuation",
                ),
            }
        })?;
        if authenticated.id() != staged.identity {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "production fault and staged network continuation identities differ",
                ),
            });
        }
        *observations
            .lock()
            .map_err(|_| SchedulerError::BoundaryViolation {
                message: String::from("production fault observation journal lock is poisoned"),
            })? = staged.adapter.observations.clone();
        let restored = Self {
            runtime: Arc::new(Mutex::new(runtime)),
            cursor: Arc::new(Mutex::new(ProductionFaultEvaluationCursor {
                last_coordinate: staged.adapter.coordinate,
                per_coordinate_sequence: Arc::new(staged.adapter.per_coordinate_sequence),
                journal_sequence: staged.adapter.journal_sequence,
            })),
            observations,
            resource_limits,
            topology,
            links,
            effect_state: Arc::new(staged.adapter.effect_state),
            campaign_replay: None,
            campaign_records: staged.adapter.campaign_records,
            campaign_replay_identity: staged.adapter.campaign_replay_identity,
            campaign_marker_releases: staged.adapter.campaign_marker_releases,
            campaign_effect_replay: None,
            campaign_effect_replay_cursor: 0,
        };
        *pending_outputs = staged.pending_outputs;
        Ok((restored, staged.committed_frontier))
    }

    /// Captures the fault runtime together with all network adapter state.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if the scheduler/pending state cannot be
    /// encoded or a live QEMU node cannot supply checkpoint evidence.
    pub(super) fn checkpoint(
        &self,
        scheduler: &SingleScheduler,
        committed_frontier: VirtualTime,
        pending_outputs: &[crucible_engine::BackendNetworkOutput],
        backend: &mut QemuNodeSet,
    ) -> Result<ProductionFaultRuntimeCheckpoint, SchedulerError> {
        self.checkpoint_for_lifecycle_work(
            scheduler,
            committed_frontier,
            pending_outputs,
            backend,
            None,
        )
    }

    pub(super) fn checkpoint_for_lifecycle_work(
        &self,
        scheduler: &SingleScheduler,
        committed_frontier: VirtualTime,
        pending_outputs: &[crucible_engine::BackendNetworkOutput],
        backend: &mut QemuNodeSet,
        lifecycle_work: Option<&crucible_qemu_host::QemuNodeLifecycleWork>,
    ) -> Result<ProductionFaultRuntimeCheckpoint, SchedulerError> {
        let cursor_guard = self
            .cursor
            .lock()
            .map_err(|_| SchedulerError::BoundaryViolation {
                message: String::from("production fault evaluation cursor lock is poisoned"),
            })?;
        let mut runtime = self
            .runtime
            .lock()
            .map_err(|_| SchedulerError::BoundaryViolation {
                message: String::from("production fault runtime lock is poisoned"),
            })?;
        let observations =
            self.observations
                .lock()
                .map_err(|_| SchedulerError::BoundaryViolation {
                    message: String::from("production fault observation journal lock is poisoned"),
                })?;
        if !observations.validate(cursor_guard.journal_sequence) {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("production fault observation journal is inconsistent"),
            });
        }
        let cursor = cursor_guard.clone();
        let coordinate = cursor.last_coordinate();
        let coordinate_sequence = cursor.last_coordinate_sequence();
        let effect_state = checkpoint_network_effect_state(
            &self.effect_state,
            pending_outputs,
            coordinate.unwrap_or(0),
        );
        let network_state = network_state_digest_from_parts(NetworkStateDigestView {
            scheduler,
            committed_frontier,
            pending_outputs,
            coordinate,
            coordinate_sequence,
            per_coordinate_sequence: &cursor.per_coordinate_sequence,
            journal_sequence: cursor.journal_sequence,
            observations: &observations,
            effect_state: &effect_state,
            campaign_records: &self.campaign_records,
            campaign_replay_identity: self.campaign_replay_identity,
            campaign_marker_releases: &self.campaign_marker_releases,
        })?;
        let adapter_state = serde_json::to_vec(&NetworkAdapterCheckpoint {
            semantic_version: NETWORK_ADAPTER_CHECKPOINT_VERSION,
            coordinate,
            coordinate_sequence,
            per_coordinate_sequence: (*cursor.per_coordinate_sequence).clone(),
            journal_sequence: cursor.journal_sequence,
            observations: observations.clone(),
            effect_state,
            campaign_records: self.campaign_records.clone(),
            campaign_replay_identity: self.campaign_replay_identity,
            campaign_marker_releases: self.campaign_marker_releases.clone(),
        })
        .map_err(|error| SchedulerError::BoundaryViolation {
            message: format!("encode production network adapter checkpoint: {error}"),
        })?;
        let network_checkpoint = ProductionNetworkStateCheckpoint::new(
            network_state,
            scheduler.network_checkpoint(),
            committed_frontier,
            pending_outputs.to_vec(),
            adapter_state,
        );
        if lifecycle_work.is_none() {
            let frontier_ticks = scheduler.frontier().ticks;
            for node in scheduler.world_scheduling_nodes() {
                if node.kind != crucible_engine::SchedulingNodeKind::Vm {
                    continue;
                }
                super::quantum_loop::sync_node_fault_time_offset(
                    scheduler,
                    backend,
                    &node.node,
                    frontier_ticks,
                );
            }
            runtime
                .drain_pending_qemu_observations_for_checkpoint(
                    backend,
                    crucible_engine::model::FaultCoordinate {
                        virtual_ticks: frontier_ticks,
                        retired_instructions: None,
                    },
                )
                .map_err(|error| SchedulerError::BoundaryViolation {
                    message: format!(
                        "drain pending QEMU fault observations for checkpoint: {error}"
                    ),
                })?;
        }
        let checkpoint = match lifecycle_work {
            Some(work) => runtime.checkpoint_with_network_state_for_lifecycle_work(
                backend,
                network_checkpoint,
                work,
            ),
            None => runtime.checkpoint_with_network_state(backend, network_checkpoint),
        };
        checkpoint.map_err(|error| SchedulerError::BoundaryViolation {
            message: format!("capture production fault continuation: {error}"),
        })
    }

    /// Evaluates one ordered scheduler boundary through the owned continuation.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the per-coordinate sequence overflows or
    /// the production runtime rejects evaluation.
    #[cfg(test)]
    pub(super) fn evaluate_boundary(
        &mut self,
        coordinate: FaultCoordinate,
        scheduler: &mut SingleScheduler,
        backend: &mut QemuNodeSet,
        pending_outputs: &mut Vec<crucible_engine::BackendNetworkOutput>,
    ) -> Result<SchedulerEventLogAppend, SchedulerError> {
        self.evaluate_boundary_with_event_reservation(
            coordinate,
            scheduler,
            backend,
            pending_outputs,
            (0, 0),
        )
    }

    pub(super) fn evaluate_boundary_with_event_reservation(
        &mut self,
        coordinate: FaultCoordinate,
        scheduler: &mut SingleScheduler,
        backend: &mut QemuNodeSet,
        pending_outputs: &mut Vec<crucible_engine::BackendNetworkOutput>,
        reserved_event_usage: (u64, u64),
    ) -> Result<SchedulerEventLogAppend, SchedulerError> {
        let mut cursor = self
            .cursor
            .lock()
            .map_err(|_| SchedulerError::BoundaryViolation {
                message: String::from("production fault evaluation cursor lock is poisoned"),
            })?;
        let mut cursor_rollback = cursor.begin_rollback();
        let sequence =
            cursor.next_sequence_recorded(coordinate.virtual_ticks, &mut cursor_rollback)?;
        let mut staged_scheduler = scheduler.clone();
        let mut staged_pending = pending_outputs.clone();
        let mut staged_effect_state = Arc::clone(&self.effect_state);
        let shared_runtime = Arc::clone(&self.runtime);
        let mut runtime = shared_runtime
            .lock()
            .map_err(|_| SchedulerError::BoundaryViolation {
                message: String::from("production fault runtime lock is poisoned"),
            })?;
        let host_before = runtime.host_state().clone();
        let mut evaluation = match runtime.evaluate_boundary_with_event_reservation(
            coordinate,
            sequence.same_coordinate,
            backend,
            reserved_event_usage.0,
            reserved_event_usage.1,
        ) {
            Ok(evaluation) => evaluation,
            Err(error) => {
                cursor.rollback(cursor_rollback);
                return Err(SchedulerError::BoundaryViolation {
                    message: format!("signal fault boundary failed closed: {error}"),
                });
            }
        };
        let staged = (|| {
            let impulses = runtime.drain_host_impulses();
            staged_scheduler
                .record_pending_signal_fault_search_frontiers(runtime.drain_search_choices())?;
            if impulses
                .iter()
                .any(|action| action.phase != FaultPhase::Boundary)
            {
                return Err(SchedulerError::BoundaryViolation {
                    message: String::from("network boundary produced a non-boundary impulse"),
                });
            }
            let network_actions = evaluation
                .actions
                .iter()
                .filter(|action| {
                    matches!(
                        action.effect.specification(),
                        EffectSpecification::Network(_)
                    )
                })
                .cloned()
                .collect::<Vec<_>>();
            super::fault_implementation::require_network_actions_implemented(
                network_actions.iter(),
            )
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!(
                    "network action is absent from the production implementation registry: {error}"
                ),
            })?;
            let mut network_boundary_actions = network_actions
                .iter()
                .filter(|action| action.phase == FaultPhase::Boundary)
                .cloned()
                .collect::<Vec<_>>();
            let mut storage_boundary_actions = Vec::new();
            for action in impulses {
                match action.effect.specification() {
                    EffectSpecification::Network(_) => {
                        super::fault_implementation::require_network_actions_implemented([
                            &action,
                        ])
                        .map_err(|error| SchedulerError::BoundaryViolation {
                            message: format!(
                                "network impulse is absent from the production implementation registry: {error}"
                            ),
                        })?;
                        network_boundary_actions.push(action);
                    }
                    EffectSpecification::Storage(_) => storage_boundary_actions.push(action),
                    EffectSpecification::Node(_) => {
                        return Err(SchedulerError::BoundaryViolation {
                            message: String::from(
                                "node action escaped the QEMU boundary adapter as a host impulse",
                            ),
                        });
                    }
                }
            }
            let _custody_release_due =
                if staged_effect_state.custody_queues.is_empty() && network_actions.is_empty() {
                    false
                } else {
                    route::apply_network_custody_removals(
                        Arc::make_mut(&mut staged_effect_state),
                        &mut staged_pending,
                        &network_actions,
                        coordinate.virtual_ticks,
                    )?
                };
            let boundary_due = staged_effect_state
                .boundary
                .next_wakeup_ticks(coordinate.virtual_ticks)
                .is_some_and(|wakeup| wakeup <= coordinate.virtual_ticks);
            let mut boundary_application = if network_boundary_actions.is_empty()
                && !boundary_due
                && staged_effect_state.boundary.is_empty()
            {
                boundary::BoundaryNetworkApplication {
                    next_wakeup_ticks: None,
                    ..Default::default()
                }
            } else {
                Arc::make_mut(&mut staged_effect_state)
                    .boundary
                    .apply_actions(coordinate, network_boundary_actions, &self.topology)?
            };
            let mut ready_control_events =
                std::mem::take(&mut boundary_application.ready_control_events);
            let mut control_index = 0_usize;
            while control_index < ready_control_events.len() {
                if ready_control_events.len() > 262_144 {
                    return Err(SchedulerError::BoundaryViolation {
                        message: String::from(
                            "network control-event batch exceeds the hard action bound",
                        ),
                    });
                }
                let event = ready_control_events[control_index].clone();
                control_index += 1;
                let opportunity_sequence = cursor.next_sequence(coordinate.virtual_ticks)?;
                let opportunity = FaultOpportunity::new(
                    event.action.target.clone(),
                    event.operation,
                    FaultPhase::Resolve,
                    coordinate,
                    opportunity_sequence.same_coordinate,
                    None,
                    OpportunityPayload::NetworkControl {
                        technology: event.technology.clone(),
                        event_sequence: event.sequence,
                        request_digest: event.action.committed_state_id(),
                        result_schema: event.result_schema.clone(),
                        result_digest: event.result_digest,
                    },
                )
                .map_err(|error| SchedulerError::BoundaryViolation {
                    message: format!("construct network control opportunity: {error}"),
                })?;
                let control_evaluation = runtime
                    .evaluate_opportunity(
                        &opportunity,
                        opportunity_sequence.same_coordinate,
                        backend,
                    )
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: format!("signal network control opportunity failed: {error}"),
                    })?;
                if !runtime.drain_host_impulses().is_empty() {
                    return Err(SchedulerError::BoundaryViolation {
                        message: String::from(
                            "network control opportunity produced a boundary impulse",
                        ),
                    });
                }
                evaluation
                    .observations
                    .extend(control_evaluation.observations);
                evaluation.next_wakeup_ticks = earliest_wakeup(
                    evaluation.next_wakeup_ticks,
                    control_evaluation.next_wakeup_ticks,
                );
                super::fault_implementation::require_network_actions_implemented(
                    control_evaluation.actions.iter(),
                )
                .map_err(|error| SchedulerError::BoundaryViolation {
                    message: format!(
                        "network control action is absent from the production implementation registry: {error}"
                    ),
                })?;
                let transformed = apply_network_control_transforms(
                    event,
                    &control_evaluation.actions,
                    &self.topology,
                )?;
                let Some(transformed) = transformed else {
                    continue;
                };
                let mut applied = Arc::make_mut(&mut staged_effect_state)
                    .boundary
                    .apply_ready_control_event(coordinate, transformed, &self.topology)?;
                boundary_application.next_wakeup_ticks = earliest_wakeup(
                    boundary_application.next_wakeup_ticks,
                    applied.next_wakeup_ticks,
                );
                boundary_application
                    .clear_queued_targets
                    .append(&mut applied.clear_queued_targets);
                boundary_application
                    .clear_table_targets
                    .append(&mut applied.clear_table_targets);
                boundary_application
                    .address_discontinuities
                    .append(&mut applied.address_discontinuities);
                boundary_application
                    .route_transitions
                    .append(&mut applied.route_transitions);
                boundary_application
                    .control_outcomes
                    .append(&mut applied.control_outcomes);
                ready_control_events.append(&mut applied.ready_control_events);
            }
            for outcome in &boundary_application.control_outcomes {
                evaluation.observations.push(FaultObservation {
                    semantic_version: FAULT_RUNTIME_STATE_VERSION,
                    kind: FaultObservationKind::EffectRejected,
                    coordinate,
                    binding: Some(outcome.action.binding.clone()),
                    target: Some(outcome.action.target.clone()),
                    opportunity: outcome.action.opportunity,
                    evidence: control_plane_outcome_evidence(outcome)?,
                });
            }
            for (target, queue_targets, downtime_nanos) in
                &boundary_application.drain_queued_targets
            {
                let unavailable_from = queue_targets
                    .iter()
                    .filter_map(|queue_target| staged_effect_state.queues.get(queue_target))
                    .flat_map(|queue| queue.reservations.iter())
                    .map(|reservation| reservation.finish_ticks)
                    .max()
                    .unwrap_or(coordinate.virtual_ticks)
                    .max(coordinate.virtual_ticks);
                Arc::make_mut(&mut staged_effect_state)
                    .boundary
                    .defer_outage_until_queues_drain(target, unavailable_from, *downtime_nanos)?;
            }
            boundary_application.next_wakeup_ticks = staged_effect_state
                .boundary
                .next_wakeup_ticks(coordinate.virtual_ticks);
            for target in boundary_application.clear_queued_targets {
                if staged_effect_state.queues.contains_key(&target)
                    && let Some(queue) = Arc::make_mut(&mut staged_effect_state)
                        .queues
                        .remove(&target)
                {
                    let removed = queue
                        .reservations
                        .into_iter()
                        .map(|reservation| reservation.opportunity)
                        .collect::<BTreeSet<_>>();
                    staged_pending.retain(|output| {
                        output
                            .fault_continuation
                            .cursor()
                            .queue_opportunity()
                            .is_none_or(|opportunity| !removed.contains(&opportunity))
                    });
                }
            }
            if !boundary_application.clear_table_targets.is_empty() {
                let state = Arc::make_mut(&mut staged_effect_state);
                for target in boundary_application.clear_table_targets {
                    state
                        .state_machines
                        .retain(|key, _machine| key.target != target);
                    state
                        .connection_tables
                        .retain(|key, _table| key.target != target);
                }
            }
            let mut removed_attachment_opportunities = BTreeSet::new();
            for target in &boundary_application.address_discontinuities {
                let crucible_engine::model::ResolvedFaultTarget::NetworkAttachment {
                    endpoint, ..
                } = target
                else {
                    return Err(SchedulerError::BoundaryViolation {
                        message: String::from(
                            "association address discontinuity did not target an attachment",
                        ),
                    });
                };
                staged_pending.retain(|output| {
                    let affected = output.source.name == endpoint.as_str()
                        || output.destination.name == endpoint.as_str()
                        || output
                            .fault_continuation
                            .cursor()
                            .completed_phases()
                            .iter()
                            .any(|completed| &completed.target == target);
                    if affected
                        && let Some(opportunity) =
                            output.fault_continuation.cursor().queue_opportunity()
                    {
                        removed_attachment_opportunities.insert(opportunity);
                    }
                    !affected
                });
                for link in &self.links {
                    let (endpoint_a, endpoint_b) = link.endpoints();
                    if endpoint_a.name == endpoint.as_str() || endpoint_b.name == endpoint.as_str()
                    {
                        let _a_to_b = staged_scheduler
                            .drop_network_inflight_for_route(endpoint_a, endpoint_b)?;
                        let _b_to_a = staged_scheduler
                            .drop_network_inflight_for_route(endpoint_b, endpoint_a)?;
                    }
                }
            }
            if !removed_attachment_opportunities.is_empty() {
                for queue in Arc::make_mut(&mut staged_effect_state).queues.values_mut() {
                    queue.reservations.retain(|reservation| {
                        !removed_attachment_opportunities.contains(&reservation.opportunity)
                    });
                }
            }
            let mut removed_route_opportunities = BTreeSet::new();
            for transition in &boundary_application.route_transitions {
                staged_pending.retain_mut(|output| {
                    if output.fault_continuation.cursor().route_path_version()
                        != Some(&transition.old_route)
                    {
                        return true;
                    }
                    match transition.policy {
                        NetworkInFlightPolicy::Preserve => true,
                        NetworkInFlightPolicy::Reevaluate => {
                            output
                                .fault_continuation
                                .cursor_mut()
                                .reevaluate_route_path();
                            true
                        }
                        NetworkInFlightPolicy::Drop | NetworkInFlightPolicy::TypedError => {
                            if let Some(opportunity) =
                                output.fault_continuation.cursor().queue_opportunity()
                            {
                                removed_route_opportunities.insert(opportunity);
                            }
                            false
                        }
                    }
                });
                if matches!(
                    transition.policy,
                    NetworkInFlightPolicy::Drop | NetworkInFlightPolicy::TypedError
                ) {
                    let crucible_engine::model::ResolvedFaultTarget::NetworkPath {
                        direction, ..
                    } = &transition.target
                    else {
                        return Err(SchedulerError::BoundaryViolation {
                            message: String::from(
                                "route transition action did not target a network path",
                            ),
                        });
                    };
                    let (source, destination) = self
                        .topology
                        .network_path_endpoints(&transition.old_route, *direction)
                        .map_err(|error| SchedulerError::BoundaryViolation {
                            message: format!("resolve route-transition path endpoints: {error}"),
                        })?;
                    let _dropped = staged_scheduler.drop_network_inflight_for_route(
                        &crucible_engine::NodeId {
                            name: source.as_str().to_owned(),
                        },
                        &crucible_engine::NodeId {
                            name: destination.as_str().to_owned(),
                        },
                    )?;
                }
            }
            if !removed_route_opportunities.is_empty() {
                for queue in Arc::make_mut(&mut staged_effect_state).queues.values_mut() {
                    queue.reservations.retain(|reservation| {
                        !removed_route_opportunities.contains(&reservation.opportunity)
                    });
                }
            }
            let observations = self.stage_availability_transition_drops(
                coordinate,
                &network_actions,
                &host_before,
                &mut staged_scheduler,
                &mut staged_pending,
                None,
            )?;
            evaluation.observations.extend(observations);
            let backpressure_wakeup =
                if staged_effect_state.backpressure.is_empty() && network_actions.is_empty() {
                    None
                } else {
                    route::apply_network_backpressure_transitions(
                        Arc::make_mut(&mut staged_effect_state),
                        &mut staged_pending,
                        &network_actions,
                        &self.topology,
                        coordinate.virtual_ticks,
                    )?
                };
            let pending_network_wakeup = staged_pending
                .iter()
                .map(|output| output.fault_continuation.cursor().not_before_ticks())
                .filter(|ticks| *ticks > staged_scheduler.frontier().ticks)
                .min();
            staged_scheduler.set_signal_fault_wakeup(earliest_wakeup(
                evaluation.next_wakeup_ticks,
                earliest_wakeup(
                    boundary_application.next_wakeup_ticks,
                    earliest_wakeup(backpressure_wakeup, pending_network_wakeup),
                ),
            ))?;
            {
                let mut journal =
                    self.observations
                        .lock()
                        .map_err(|_| SchedulerError::BoundaryViolation {
                            message: String::from(
                                "production fault observation journal lock is poisoned",
                            ),
                        })?;
                if journal.contains_sequence(sequence.journal) {
                    return Err(SchedulerError::BoundaryViolation {
                        message: format!(
                            "fault observation sequence {} was reused at a scheduler boundary",
                            sequence.journal,
                        ),
                    });
                }
                journal
                    .append(sequence.journal, evaluation.observations)
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: error.to_string(),
                    })?;
            }
            let block_rollback = if storage_boundary_actions.is_empty() {
                None
            } else {
                let rollback = backend.checkpoint_block_boundary_state().map_err(|error| {
                    SchedulerError::BoundaryViolation {
                        message: format!("capture storage boundary rollback state: {error}"),
                    }
                })?;
                if let Err(error) = backend.apply_block_boundary_actions(
                    coordinate,
                    sequence.journal,
                    &storage_boundary_actions,
                ) {
                    self.observations
                        .lock()
                        .map_err(|_| SchedulerError::BoundaryViolation {
                            message: String::from(
                                "production fault observation journal lock is poisoned",
                            ),
                        })?
                        .rollback_sequence(sequence.journal)
                        .map_err(|rollback_error| SchedulerError::BoundaryViolation {
                            message: rollback_error.to_string(),
                        })?;
                    return Err(SchedulerError::BoundaryViolation {
                        message: format!("apply storage fault boundary: {error}"),
                    });
                }
                Some(rollback)
            };
            let journal_commit = (|| {
                let mut journal =
                    self.observations
                        .lock()
                        .map_err(|_| SchedulerError::BoundaryViolation {
                            message: String::from(
                                "production fault observation journal lock is poisoned",
                            ),
                        })?;
                let committed = staged_scheduler
                    .condition_event_log_prefix()
                    .point()
                    .at()
                    .ticks;
                let append =
                    staged_scheduler.append_fault_observations(journal.drain_ready(committed))?;
                Ok(append)
            })();
            let append = match journal_commit {
                Ok(append) => append,
                Err(error) => {
                    let block_rollback_error = block_rollback
                        .and_then(|rollback| backend.restore_block_boundary_state(rollback).err());
                    self.observations
                        .lock()
                        .map_err(|_| SchedulerError::BoundaryViolation {
                            message: String::from(
                                "production fault observation journal lock is poisoned",
                            ),
                        })?
                        .rollback_sequence(sequence.journal)
                        .map_err(|rollback_error| SchedulerError::BoundaryViolation {
                            message: rollback_error.to_string(),
                        })?;
                    if let Some(rollback_error) = block_rollback_error {
                        return Err(SchedulerError::BoundaryViolation {
                            message: format!(
                                "storage boundary failed and its exact rollback failed: {error}; {rollback_error}"
                            ),
                        });
                    }
                    return Err(error);
                }
            };
            Ok(append)
        })();
        let append = match staged {
            Ok(staged) => staged,
            Err(error) => {
                runtime.poison();
                return Err(error);
            }
        };
        *scheduler = staged_scheduler;
        *pending_outputs = staged_pending;
        self.effect_state = staged_effect_state;
        Ok(append)
    }

    fn stage_availability_transition_drops(
        &self,
        coordinate: FaultCoordinate,
        actions: &[ResolvedBindingAction],
        host_before: &crucible_engine::model::HostFaultActionState,
        scheduler: &mut SingleScheduler,
        queued_outputs: &mut Vec<crucible_engine::BackendNetworkOutput>,
        ready_outputs: Option<&mut Vec<crucible_engine::BackendNetworkOutput>>,
    ) -> Result<Vec<FaultObservation>, SchedulerError> {
        let transitions = actions
            .iter()
            .filter(|action| action.kind == BindingActionKind::UpsertPersistent)
            .filter(|action| {
                matches!(
                    action.effect.specification(),
                    EffectSpecification::Network(NetworkEffectSpecification::Availability {
                        state,
                        ..
                    }) if *state != NetworkAvailabilityState::Up
                )
            })
            .collect::<Vec<_>>();
        if transitions.is_empty() {
            return Ok(Vec::new());
        }

        let mut blockers = BTreeMap::<
            (crucible_engine::NodeId, crucible_engine::NodeId),
            Vec<&ResolvedBindingAction>,
        >::new();
        for link in &self.links {
            let (endpoint_a, endpoint_b) = link.endpoints();
            for (source, destination) in [(endpoint_a, endpoint_b), (endpoint_b, endpoint_a)] {
                let stages = self
                    .topology
                    .network_route_fault_targets(
                        &source.name,
                        &destination.name,
                        coordinate.virtual_ticks,
                    )
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: format!(
                            "cannot resolve availability transition route `{}` to `{}`: {error}",
                            source.name, destination.name
                        ),
                    })?;
                let matching = transitions
                    .iter()
                    .copied()
                    .filter(|action| transition_blocks_route(action, &stages))
                    .collect::<Vec<_>>();
                if !matching.is_empty() {
                    blockers.insert((source.clone(), destination.clone()), matching);
                }
            }
        }

        let mut queued_by_route = BTreeMap::<
            (crucible_engine::NodeId, crucible_engine::NodeId),
            Vec<crucible_engine::BackendNetworkOutput>,
        >::new();
        partition_transition_queued_outputs(
            scheduler,
            &blockers,
            queued_outputs,
            &mut queued_by_route,
        )?;
        if let Some(ready_outputs) = ready_outputs {
            partition_transition_queued_outputs(
                scheduler,
                &blockers,
                ready_outputs,
                &mut queued_by_route,
            )?;
        }

        let mut observations = Vec::new();
        for ((source, destination), route_blockers) in blockers {
            let destructive_in_flight = route_blockers.iter().any(|action| {
                let EffectSpecification::Network(NetworkEffectSpecification::Availability {
                    in_flight_policy,
                    ..
                }) = action.effect.specification()
                else {
                    return false;
                };
                matches!(
                    in_flight_policy,
                    NetworkInFlightPolicy::Drop | NetworkInFlightPolicy::TypedError
                )
            });
            let in_flight = if destructive_in_flight {
                scheduler.drop_network_inflight_for_route(&source, &destination)?
            } else {
                let mut preview = scheduler.clone();
                preview.drop_network_inflight_for_route(&source, &destination)?
            };
            let queued = queued_by_route
                .remove(&(source.clone(), destination.clone()))
                .unwrap_or_default();
            if in_flight.frame_count == 0 && queued.is_empty() {
                continue;
            }
            for action in route_blockers {
                let EffectSpecification::Network(NetworkEffectSpecification::Availability {
                    state,
                    queued_policy,
                    in_flight_policy,
                }) = action.effect.specification()
                else {
                    continue;
                };
                let old_state = host_before
                    .matching(&action.target, action.phase)
                    .find(|prior| prior.binding == action.binding)
                    .and_then(|prior| {
                        let EffectSpecification::Network(
                            NetworkEffectSpecification::Availability { state, .. },
                        ) = prior.effect.specification()
                        else {
                            return None;
                        };
                        Some(*state)
                    })
                    .unwrap_or(NetworkAvailabilityState::Up);
                let evidence = availability_transition_evidence(
                    action,
                    old_state,
                    *state,
                    *queued_policy,
                    *in_flight_policy,
                    &source,
                    &destination,
                    &in_flight,
                    &queued,
                )?;
                observations.push(FaultObservation {
                    semantic_version: FAULT_RUNTIME_STATE_VERSION,
                    kind: FaultObservationKind::NetworkProfile,
                    coordinate,
                    binding: Some(action.binding.clone()),
                    target: Some(action.target.clone()),
                    opportunity: action.opportunity,
                    evidence,
                });
                if *queued_policy == NetworkInFlightPolicy::TypedError
                    || *in_flight_policy == NetworkInFlightPolicy::TypedError
                {
                    observations.push(FaultObservation {
                        semantic_version: FAULT_RUNTIME_STATE_VERSION,
                        kind: FaultObservationKind::EffectRejected,
                        coordinate,
                        binding: Some(action.binding.clone()),
                        target: Some(action.target.clone()),
                        opportunity: action.opportunity,
                        evidence,
                    });
                }
            }
        }
        Ok(observations)
    }
}

fn transition_blocks_route(
    action: &ResolvedBindingAction,
    stages: &[crucible_engine::model::WorldNetworkRouteFaultTarget],
) -> bool {
    let EffectSpecification::Network(NetworkEffectSpecification::Availability { state, .. }) =
        action.effect.specification()
    else {
        return false;
    };
    stages.iter().any(|stage| {
        stage.target == action.target
            && stage.phases().contains(&action.phase)
            && !availability_allows(*state, stage.direction)
    })
}

fn partition_transition_queued_outputs(
    scheduler: &SingleScheduler,
    blockers: &BTreeMap<
        (crucible_engine::NodeId, crucible_engine::NodeId),
        Vec<&ResolvedBindingAction>,
    >,
    outputs: &mut Vec<crucible_engine::BackendNetworkOutput>,
    dropped: &mut BTreeMap<
        (crucible_engine::NodeId, crucible_engine::NodeId),
        Vec<crucible_engine::BackendNetworkOutput>,
    >,
) -> Result<(), SchedulerError> {
    let mut retained = Vec::new();
    for output in std::mem::take(outputs) {
        for route in scheduler.resolve_backend_network_routes(&output)? {
            let key = (output.source.clone(), route.destination.clone());
            let mut routed = output.clone();
            routed.destination = route.destination.clone();
            routed.route = Some(route);
            let Some(route_blockers) = blockers.get(&key) else {
                retained.push(routed);
                continue;
            };
            let mut destructive = false;
            for action in route_blockers {
                let EffectSpecification::Network(NetworkEffectSpecification::Availability {
                    queued_policy,
                    ..
                }) = action.effect.specification()
                else {
                    continue;
                };
                match queued_policy {
                    NetworkInFlightPolicy::Preserve => {
                        routed.fault_continuation.preserve_availability(
                            action.binding.clone(),
                            action.target.clone(),
                            action.phase,
                            action.transition_sequence,
                        )
                    }
                    NetworkInFlightPolicy::Reevaluate => {}
                    NetworkInFlightPolicy::Drop | NetworkInFlightPolicy::TypedError => {
                        destructive = true;
                    }
                }
            }
            dropped.entry(key).or_default().push(routed.clone());
            if !destructive {
                retained.push(routed);
            }
        }
    }
    *outputs = retained;
    Ok(())
}

fn apply_network_control_transforms(
    mut event: boundary::QueuedNetworkControlEvent,
    actions: &[ResolvedBindingAction],
    topology: &crucible_engine::model::WorldFaultTopology,
) -> Result<Option<boundary::QueuedNetworkControlEvent>, SchedulerError> {
    for action in actions {
        let EffectSpecification::Network(NetworkEffectSpecification::ControlResultTransform {
            technology,
            operations,
            kind,
            result,
        }) = action.effect.specification()
        else {
            return Err(network_effect_application_error(
                action,
                "non-transform effect matched a network control opportunity",
            ));
        };
        if technology != &event.technology || !operations.contains(event.operation) {
            return Err(network_effect_application_error(
                action,
                "network control transform violated its admitted technology or operation filter",
            ));
        }
        match kind {
            crucible_engine::model::NetworkControlResultKind::Drop
            | crucible_engine::model::NetworkControlResultKind::Stale
            | crucible_engine::model::NetworkControlResultKind::Error => return Ok(None),
            crucible_engine::model::NetworkControlResultKind::Bias => {
                let (schema, bytes) = network_control_result(topology, result.as_ref(), action)?;
                if schema.as_str() != "network-score-bias-i64-v1" || bytes.len() != 8 {
                    return Err(network_effect_application_error(
                        action,
                        "association bias requires network-score-bias-i64-v1 and eight bytes",
                    ));
                }
                let bias = i64::from_be_bytes(bytes.as_slice().try_into().map_err(|_error| {
                    network_effect_application_error(action, "control bias has the wrong width")
                })?);
                bias_control_mapping(&mut event.action, bias, action)?;
                event.result_digest = ContentHash::from_bytes(
                    &route::mapped_network_integers(&event.action)?
                        .into_iter()
                        .flat_map(i64::to_be_bytes)
                        .collect::<Vec<_>>(),
                );
            }
            crucible_engine::model::NetworkControlResultKind::Replace => {
                let (schema, bytes) = network_control_result(topology, result.as_ref(), action)?;
                replace_control_result(&mut event, schema, bytes, topology, action)?;
            }
        }
    }
    Ok(Some(event))
}

fn network_control_result<'a>(
    topology: &'a crucible_engine::model::WorldFaultTopology,
    result: Option<&FaultObjectId>,
    action: &ResolvedBindingAction,
) -> Result<(&'a FaultObjectId, &'a Vec<u8>), SchedulerError> {
    let result = result.ok_or_else(|| {
        network_effect_application_error(action, "control transform omitted its result artifact")
    })?;
    let declaration = topology.network_policy_artifact(result).ok_or_else(|| {
        network_effect_application_error(action, "control result disappeared after admission")
    })?;
    let crucible_engine::model::NetworkPolicyArtifactKind::ControlResult { schema, bytes } =
        &declaration.artifact
    else {
        return Err(network_effect_application_error(
            action,
            "control result changed type after admission",
        ));
    };
    Ok((schema, bytes))
}

fn bias_control_mapping(
    action: &mut ResolvedBindingAction,
    bias: i64,
    transform: &ResolvedBindingAction,
) -> Result<(), SchedulerError> {
    let mut mapping = action.mapping_output.as_ref().clone();
    let values = match &mut mapping {
        crucible_engine::model::ResolvedMappingOutput::Parameter { value, .. } => {
            std::slice::from_mut(value)
        }
        crucible_engine::model::ResolvedMappingOutput::ServiceProfile { inputs, .. } => {
            inputs.as_mut_slice()
        }
        _ => {
            return Err(network_effect_application_error(
                transform,
                "control bias requires a numeric association mapping",
            ));
        }
    };
    for value in values {
        *value = match value {
            crucible_engine::model::SignalValue::I64(value) => {
                crucible_engine::model::SignalValue::I64(value.checked_add(bias).ok_or_else(
                    || network_effect_application_error(transform, "control bias overflowed i64"),
                )?)
            }
            crucible_engine::model::SignalValue::U64(value) => {
                let biased = i128::from(*value) + i128::from(bias);
                crucible_engine::model::SignalValue::U64(u64::try_from(biased).map_err(
                    |_error| {
                        network_effect_application_error(transform, "control bias overflowed u64")
                    },
                )?)
            }
            crucible_engine::model::SignalValue::DurationNanos(value) => {
                let biased = i128::from(*value) + i128::from(bias);
                crucible_engine::model::SignalValue::DurationNanos(u64::try_from(biased).map_err(
                    |_error| {
                        network_effect_application_error(
                            transform,
                            "control bias overflowed duration",
                        )
                    },
                )?)
            }
            crucible_engine::model::SignalValue::RatePerSecond(value) => {
                let biased = i128::from(*value) + i128::from(bias);
                crucible_engine::model::SignalValue::RatePerSecond(u64::try_from(biased).map_err(
                    |_error| {
                        network_effect_application_error(transform, "control bias overflowed rate")
                    },
                )?)
            }
            crucible_engine::model::SignalValue::ProbabilityMillionths(value) => {
                let biased = i64::from(*value).checked_add(bias).ok_or_else(|| {
                    network_effect_application_error(
                        transform,
                        "control bias overflowed probability",
                    )
                })?;
                crucible_engine::model::SignalValue::ProbabilityMillionths(
                    u32::try_from(biased).map_err(|_error| {
                        network_effect_application_error(
                            transform,
                            "control bias left the probability domain",
                        )
                    })?,
                )
            }
            _ => {
                return Err(network_effect_application_error(
                    transform,
                    "control bias encountered a non-integer mapping",
                ));
            }
        };
    }
    action.mapping_output = Arc::new(mapping);
    action.mapped_digest = ContentHash::from_bytes(
        &serde_json::to_vec(action.mapping_output.as_ref()).map_err(|error| {
            network_effect_application_error(
                transform,
                &format!("encode biased control mapping: {error}"),
            )
        })?,
    );
    Ok(())
}

fn replace_control_result(
    event: &mut boundary::QueuedNetworkControlEvent,
    schema: &FaultObjectId,
    bytes: &[u8],
    topology: &crucible_engine::model::WorldFaultTopology,
    transform: &ResolvedBindingAction,
) -> Result<(), SchedulerError> {
    let EffectSpecification::Network(specification) = event.action.effect.specification() else {
        return Err(network_effect_application_error(
            transform,
            "control event lost its network effect",
        ));
    };
    let replacement = match specification {
        NetworkEffectSpecification::RouteTransition {
            old_route,
            convergence_events,
            in_flight_policy,
            ..
        } if schema.as_str() == "network-route-id-v1" => {
            let route = parse_control_object_id(bytes, transform)?;
            if !topology
                .network_paths
                .iter()
                .any(|candidate| candidate.id.as_str() == route.as_str())
            {
                return Err(network_effect_application_error(
                    transform,
                    "replacement route is absent from World",
                ));
            }
            NetworkEffectSpecification::RouteTransition {
                old_route: old_route.clone(),
                new_route: route,
                convergence_events: convergence_events.clone(),
                in_flight_policy: *in_flight_policy,
            }
        }
        NetworkEffectSpecification::Association { policy }
            if schema.as_str() == "network-association-inputs-i64-v1" =>
        {
            if bytes.is_empty() || !bytes.len().is_multiple_of(8) {
                return Err(network_effect_application_error(
                    transform,
                    "replacement association inputs require nonempty packed i64 values",
                ));
            }
            let inputs = bytes
                .as_chunks::<8>()
                .0
                .iter()
                .map(|encoded| {
                    crucible_engine::model::SignalValue::I64(i64::from_be_bytes(*encoded))
                })
                .collect::<Vec<_>>();
            let mut mapping = event.action.mapping_output.as_ref().clone();
            match &mut mapping {
                crucible_engine::model::ResolvedMappingOutput::Parameter { value, .. }
                    if inputs.len() == 1 =>
                {
                    *value = inputs[0].clone();
                }
                crucible_engine::model::ResolvedMappingOutput::ServiceProfile {
                    inputs: current,
                    ..
                } if inputs.len() == 1 || inputs.len() == current.len() => {
                    *current = inputs;
                }
                _ => {
                    return Err(network_effect_application_error(
                        transform,
                        "replacement association input arity is invalid",
                    ));
                }
            }
            event.action.mapping_output = Arc::new(mapping);
            event.action.mapped_digest = ContentHash::from_bytes(
                &serde_json::to_vec(event.action.mapping_output.as_ref()).map_err(|error| {
                    network_effect_application_error(
                        transform,
                        &format!("encode replaced control mapping: {error}"),
                    )
                })?,
            );
            NetworkEffectSpecification::Association {
                policy: policy.clone(),
            }
        }
        NetworkEffectSpecification::Contact {
            range_delay_lookup,
            beams,
            gateways,
            ..
        } if schema.as_str() == "network-contact-plan-v1" => {
            let intervals = parse_control_object_id(bytes, transform)?;
            let Some(declaration) = topology.network_policy_artifact(&intervals) else {
                return Err(network_effect_application_error(
                    transform,
                    "replacement contact plan is absent",
                ));
            };
            let crucible_engine::model::NetworkPolicyArtifactKind::ContactPlan {
                intervals: replacement_intervals,
            } = &declaration.artifact
            else {
                return Err(network_effect_application_error(
                    transform,
                    "replacement contact plan has the wrong class",
                ));
            };
            if replacement_intervals.iter().any(|interval| {
                beams.as_slice().binary_search(&interval.beam).is_err()
                    || gateways
                        .as_slice()
                        .binary_search(&interval.gateway)
                        .is_err()
            }) {
                return Err(network_effect_application_error(
                    transform,
                    "replacement contact plan uses an undeclared beam or gateway",
                ));
            }
            NetworkEffectSpecification::Contact {
                intervals,
                range_delay_lookup: range_delay_lookup.clone(),
                beams: beams.clone(),
                gateways: gateways.clone(),
            }
        }
        NetworkEffectSpecification::ForwarderLifecycle {
            downtime_nanos,
            queue_policy,
            table_policy,
            ..
        } if schema.as_str() == "network-forwarder-state-v1" && bytes.len() == 1 => {
            let transition = match bytes[0] {
                1 => crucible_engine::model::NetworkForwarderTransition::Restart,
                2 => crucible_engine::model::NetworkForwarderTransition::Reset,
                3 => crucible_engine::model::NetworkForwarderTransition::PowerLoss,
                _ => {
                    return Err(network_effect_application_error(
                        transform,
                        "replacement forwarder transition tag is invalid",
                    ));
                }
            };
            NetworkEffectSpecification::ForwarderLifecycle {
                transition,
                downtime_nanos: *downtime_nanos,
                queue_policy: *queue_policy,
                table_policy: *table_policy,
            }
        }
        _ => {
            return Err(network_effect_application_error(
                transform,
                "replacement control-result schema does not match the operation",
            ));
        }
    };
    event.action.effect = Arc::new(
        crucible_engine::model::EffectRequest::new(
            crucible_engine::model::EFFECT_SEMANTIC_VERSION,
            event.action.effect.lifetime(),
            EffectSpecification::Network(replacement),
        )
        .map_err(|error| {
            network_effect_application_error(
                transform,
                &format!("validate replacement control result: {error}"),
            )
        })?,
    );
    event.result_schema = schema.clone();
    event.result_digest = ContentHash::from_bytes(bytes);
    Ok(())
}

#[cfg(test)]
#[path = "network_faults/tests.rs"]
mod tests;
