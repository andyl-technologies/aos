//! Runtime state records, deterministic digesting, and evaluation cursor for network faults.

use super::*;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub(super) struct NetworkEffectStateKey {
    pub(super) binding: FaultObjectId,
    pub(super) target: crucible_engine::model::ResolvedFaultTarget,
    pub(super) effect: crucible_engine::model::EffectKind,
}

impl NetworkEffectStateKey {
    pub(super) fn from_action(action: &ResolvedBindingAction) -> Self {
        Self {
            binding: action.binding.clone(),
            target: action.target.clone(),
            effect: action.effect.kind(),
        }
    }
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub(super) struct NetworkTokenBucketState {
    pub(super) tokens_tick_bits: u128,
    pub(super) last_refill_ticks: u64,
    pub(super) transition_sequence: u64,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(super) struct NetworkQueueReservation {
    pub(super) enqueue_ticks: u64,
    pub(super) base_ready_ticks: u64,
    pub(super) ready_ticks: u64,
    pub(super) service_start_ticks: u64,
    pub(super) finish_ticks: u64,
    pub(super) bytes: u64,
    pub(super) payload_bits: u64,
    pub(super) remaining_tick_bits: u128,
    pub(super) base_rate_bps: Option<u64>,
    pub(super) service_curves: Vec<NetworkServiceCurveState>,
    pub(super) class: Option<FaultObjectId>,
    pub(super) opportunity: ContentHash,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(super) struct NetworkServiceCurveState {
    pub(super) activation_ticks: u64,
    pub(super) segments: Vec<crucible_engine::model::NetworkServiceSegment>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct NetworkQueueConfiguration {
    pub(super) owner: NetworkEffectStateKey,
    pub(super) discipline: crucible_engine::model::NetworkQueueDiscipline,
    pub(super) discipline_parameters: Option<FaultObjectId>,
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub(super) struct NetworkQueueState {
    pub(super) configuration: Option<NetworkQueueConfiguration>,
    pub(super) service_cursor_ticks: u64,
    pub(super) reservations: Vec<NetworkQueueReservation>,
    pub(super) served_frames_by_class: BTreeMap<FaultObjectId, u64>,
    pub(super) served_bytes_by_class: BTreeMap<FaultObjectId, u64>,
    pub(super) red_average_bytes_q32: u128,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(super) struct NetworkPauseState {
    pub(super) class: FaultObjectId,
    pub(super) paused_until: Option<u64>,
    pub(super) transition_sequence: u64,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(super) struct NetworkPendingStateTransition {
    pub(super) state: FaultObjectId,
    pub(super) commit_ticks: u64,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(super) struct NetworkStateMachineRuntime {
    pub(super) current: FaultObjectId,
    pub(super) pending: Vec<NetworkPendingStateTransition>,
    pub(super) transition_sequence: u64,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(super) struct NetworkConnectionEntry {
    pub(super) machine: NetworkStateMachineRuntime,
    pub(super) created_by: ContentHash,
    pub(super) last_used_ticks: u64,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(super) struct NetworkMediumReservation {
    pub(super) opportunity: ContentHash,
    pub(super) producer: FaultObjectId,
    pub(super) arbitration_key: Vec<u8>,
    pub(super) bytes: u64,
    pub(super) arrival_ticks: u64,
    pub(super) start_ticks: u64,
    pub(super) finish_ticks: u64,
    pub(super) duration_ticks: u64,
    pub(super) transmit_power_femtowatts: u64,
    pub(super) terminal_collision_applied: bool,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(super) struct NetworkMediumState {
    pub(super) resources: Vec<FaultObjectId>,
    pub(super) policy: FaultObjectId,
    pub(super) transition_sequence: u64,
    pub(super) service_cursor_ticks: u64,
    pub(super) reservations: Vec<NetworkMediumReservation>,
}

/// Stable identity of one guest-originated bundle across queue retries.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub(super) struct NetworkBundleIdentity {
    pub(super) producer: FaultObjectId,
    pub(super) destination: FaultObjectId,
    pub(super) producer_sequence: u64,
    pub(super) protocol_expansion_path: Vec<u16>,
    pub(super) generated_response_depth: u8,
    pub(super) generated_response_cause: Option<ContentHash>,
    pub(super) forwarding_mutation_path: Vec<ContentHash>,
    pub(super) length_bytes: u64,
    pub(super) payload_digest: ContentHash,
    pub(super) priority: crucible_engine::model::NetworkBundlePriority,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct NetworkCustodyConfiguration {
    pub(super) owner: NetworkEffectStateKey,
    pub(super) capacity_bytes: u64,
    pub(super) capacity_bundles: u64,
    pub(super) expiry_ticks: u64,
    pub(super) custody_policy: FaultObjectId,
    pub(super) route_contact_plan: FaultObjectId,
    pub(super) priority: crucible_engine::model::NetworkBundlePriority,
    pub(super) max_visited_hops: u32,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(super) struct NetworkCustodyReservation {
    pub(super) bundle: NetworkBundleIdentity,
    pub(super) opportunity: ContentHash,
    pub(super) enqueue_ticks: u64,
    pub(super) expiry_ticks: u64,
    pub(super) release_ticks: u64,
    pub(super) bytes: u64,
    pub(super) contact_path: Vec<FaultObjectId>,
    pub(super) contact_path_committed: bool,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(super) struct NetworkCustodyTimeout {
    pub(super) bundle: NetworkBundleIdentity,
    pub(super) opportunity: ContentHash,
    pub(super) enqueue_ticks: u64,
    pub(super) expiry_ticks: u64,
    pub(super) deadline_ticks: u64,
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub(super) struct NetworkCustodyQueueState {
    pub(super) configuration: Option<NetworkCustodyConfiguration>,
    pub(super) reservations: Vec<NetworkCustodyReservation>,
    pub(super) overflow_timeouts: Vec<NetworkCustodyTimeout>,
    pub(super) admitted_bundles: u64,
    pub(super) released_bundles: u64,
    pub(super) dropped_bundles: u64,
    pub(super) expired_bundles: u64,
    pub(super) missed_contact_bundles: u64,
    pub(super) stale_plan_bundles: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub(super) struct NetworkContactServiceKey {
    pub(super) plan: FaultObjectId,
    pub(super) contact: FaultObjectId,
    pub(super) service_resource: FaultObjectId,
    pub(super) source: FaultObjectId,
    pub(super) destination: FaultObjectId,
    pub(super) start_ticks: u64,
    pub(super) end_ticks: u64,
}

pub(super) fn network_contact_service_identity(key: &NetworkContactServiceKey) -> [u8; 32] {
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
pub(super) struct NetworkContactServiceState {
    pub(super) settled_cursor_ticks: u64,
    pub(super) service_cursor_ticks: u64,
    pub(super) served_bundles: u64,
    pub(super) served_bytes: u64,
    pub(super) reservations: Vec<NetworkContactServiceReservation>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(super) struct NetworkContactServiceReservation {
    pub(super) custody_owner: Option<NetworkEffectStateKey>,
    pub(super) opportunity: ContentHash,
    pub(super) start_ticks: u64,
    pub(super) finish_ticks: u64,
    pub(super) arrival_ticks: u64,
    pub(super) bytes: u64,
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub(super) struct NetworkEffectRuntimeState {
    #[serde(with = "ordered_map_entries")]
    pub(super) token_buckets: BTreeMap<NetworkEffectStateKey, NetworkTokenBucketState>,
    #[serde(with = "ordered_map_entries")]
    pub(super) queues: BTreeMap<crucible_engine::model::ResolvedFaultTarget, NetworkQueueState>,
    #[serde(with = "ordered_map_entries")]
    pub(super) burst_states: BTreeMap<NetworkEffectStateKey, FaultObjectId>,
    #[serde(with = "ordered_map_entries")]
    pub(super) state_machines: BTreeMap<NetworkEffectStateKey, NetworkStateMachineRuntime>,
    #[serde(with = "ordered_nested_map_entries")]
    pub(super) connection_tables:
        BTreeMap<NetworkEffectStateKey, BTreeMap<ContentHash, NetworkConnectionEntry>>,
    #[serde(with = "ordered_map_entries")]
    pub(super) shared_media: BTreeMap<NetworkEffectStateKey, NetworkMediumState>,
    #[serde(with = "ordered_map_entries")]
    pub(super) backpressure: BTreeMap<NetworkEffectStateKey, NetworkPauseState>,
    #[serde(with = "ordered_map_entries")]
    pub(super) custody_queues: BTreeMap<NetworkEffectStateKey, NetworkCustodyQueueState>,
    #[serde(with = "ordered_map_entries")]
    pub(super) contact_services: BTreeMap<NetworkContactServiceKey, NetworkContactServiceState>,
    pub(super) boundary: boundary::BoundaryNetworkState,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NetworkAdapterCheckpoint {
    pub(super) semantic_version: u16,
    pub(super) coordinate: Option<u64>,
    pub(super) coordinate_sequence: u64,
    #[serde(with = "ordered_map_entries")]
    pub(super) per_coordinate_sequence: BTreeMap<u64, u64>,
    pub(super) journal_sequence: u64,
    pub(super) observations: super::storage_faults::ProductionFaultObservationJournal,
    pub(super) effect_state: NetworkEffectRuntimeState,
    pub(super) campaign_records: Vec<ResolvedEffectRecord>,
    pub(super) campaign_replay_identity: Option<ContentHash>,
    pub(super) campaign_marker_releases: Vec<CampaignMarkerReleaseRecord>,
}

pub(super) fn checkpoint_network_effect_state(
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

pub(super) struct NetworkStateDigestView<'a> {
    pub(super) scheduler: &'a SingleScheduler,
    pub(super) committed_frontier: VirtualTime,
    pub(super) pending_outputs: &'a [crucible_engine::BackendNetworkOutput],
    pub(super) coordinate: Option<u64>,
    pub(super) coordinate_sequence: u64,
    pub(super) per_coordinate_sequence: &'a BTreeMap<u64, u64>,
    pub(super) journal_sequence: u64,
    pub(super) observations: &'a super::storage_faults::ProductionFaultObservationJournal,
    pub(super) effect_state: &'a NetworkEffectRuntimeState,
    pub(super) campaign_records: &'a [ResolvedEffectRecord],
    pub(super) campaign_replay_identity: Option<ContentHash>,
    pub(super) campaign_marker_releases: &'a [CampaignMarkerReleaseRecord],
}

pub(super) fn network_state_digest_from_parts(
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
pub(in crate::vm_lifecycle) struct ProductionFaultEvaluationCursor {
    pub(super) last_coordinate: Option<u64>,
    pub(super) per_coordinate_sequence: Arc<BTreeMap<u64, u64>>,
    pub(super) journal_sequence: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm_lifecycle) struct ProductionFaultEvaluationSequence {
    pub(in crate::vm_lifecycle) same_coordinate: u64,
    pub(in crate::vm_lifecycle) journal: u64,
}

/// Undo log for reversing speculative [`ProductionFaultEvaluationCursor`] advances
/// without cloning its `Arc<BTreeMap<u64, u64>>`.
#[derive(Debug)]
pub(in crate::vm_lifecycle) struct ProductionFaultCursorRollback {
    pub(super) prev_last_coordinate: Option<u64>,
    pub(super) prev_journal_sequence: u64,
    pub(super) previous_entries: Vec<(u64, Option<u64>)>,
}

impl ProductionFaultEvaluationCursor {
    pub(in crate::vm_lifecycle) fn preview_next_sequence(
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

    pub(in crate::vm_lifecycle) fn begin_rollback(&self) -> ProductionFaultCursorRollback {
        ProductionFaultCursorRollback {
            prev_last_coordinate: self.last_coordinate,
            prev_journal_sequence: self.journal_sequence,
            previous_entries: Vec::new(),
        }
    }

    pub(in crate::vm_lifecycle) fn next_sequence_recorded(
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

    pub(in crate::vm_lifecycle) fn rollback(&mut self, rollback: ProductionFaultCursorRollback) {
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

    pub(in crate::vm_lifecycle) fn next_sequence(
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

    pub(in crate::vm_lifecycle) fn last_coordinate(&self) -> Option<u64> {
        self.last_coordinate
    }

    pub(in crate::vm_lifecycle) fn last_coordinate_sequence(&self) -> u64 {
        self.last_coordinate
            .and_then(|coordinate| self.per_coordinate_sequence.get(&coordinate).copied())
            .unwrap_or(0)
    }
}

/// Thread-safe owner of the global production fault evaluation cursor.
pub(in crate::vm_lifecycle) type SharedProductionFaultEvaluationCursor =
    Arc<Mutex<ProductionFaultEvaluationCursor>>;
