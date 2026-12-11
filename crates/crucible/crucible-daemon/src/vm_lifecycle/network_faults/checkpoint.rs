//! Checkpoint validation, restore staging, and topology verification for network faults.

use super::*;

pub(super) fn validate_network_adapter_checkpoint(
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

pub(super) struct StagedNetworkRestore {
    pub(super) committed_frontier: VirtualTime,
    pub(super) pending_outputs: Vec<crucible_engine::BackendNetworkOutput>,
    pub(super) adapter: NetworkAdapterCheckpoint,
    pub(super) identity: ContentHash,
}

pub(super) fn stage_network_restore(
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

pub(super) fn validate_medium_pending_links(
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

pub(super) fn validate_custody_contact_topology(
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
