//! Ordered per-frame execution for signal-driven network effects.
//!
//! The route executor evaluates every declared target and phase, owns resumable
//! queue continuations, and composes exact per-frame outcomes before the
//! fault-free link delivery model receives a frame.

use super::*;

mod connection_policy;
mod contact_service;
mod contact_state;
mod custody_and_payload;
mod custody_queue;
mod frame_action;
mod frame_policy;
mod payload_policy;
mod random_and_selection;

pub(super) use connection_policy::*;
pub(super) use contact_state::*;
pub(super) use custody_and_payload::*;
pub(super) use frame_policy::*;
pub(super) use random_and_selection::*;

/// Reports whether `topology` declares no network or spatial fault objects.
fn network_topology_is_inert(topology: &crucible_engine::model::WorldFaultTopology) -> bool {
    topology.network_interfaces.is_empty()
        && topology.network_segments.is_empty()
        && topology.network_media.is_empty()
        && topology.network_forwarders.is_empty()
        && topology.network_queues.is_empty()
        && topology.network_paths.is_empty()
        && topology.network_attachments.is_empty()
        && topology.network_contact_plans.is_empty()
        && topology.network_policy_artifacts.is_empty()
        && topology.mobile_endpoints.is_empty()
}

/// Reports whether the network adapter holds no active runtime effect state.
fn network_effect_state_is_inert(state: &NetworkEffectRuntimeState) -> bool {
    state.token_buckets.is_empty()
        && state.queues.is_empty()
        && state.burst_states.is_empty()
        && state.state_machines.is_empty()
        && state.connection_tables.is_empty()
        && state.shared_media.is_empty()
        && state.backpressure.is_empty()
        && state.custody_queues.is_empty()
        && state.contact_services.is_empty()
        && state.boundary.is_empty()
}

/// Allocation-free check matching `FaultObjectId::parse` validity rules.
fn is_valid_fault_object_id(value: &str) -> bool {
    const MAX_BYTES: usize = 96;
    if value.is_empty() || value.len() > MAX_BYTES || !value.is_ascii() {
        return false;
    }
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_lowercase() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return false;
    }
    let mut previous_hyphen = false;
    for byte in bytes {
        let hyphen = *byte == b'-';
        if !(byte.is_ascii_lowercase() || byte.is_ascii_digit() || hyphen)
            || (hyphen && previous_hyphen)
        {
            return false;
        }
        previous_hyphen = hyphen;
    }
    true
}

/// Reports whether every frame in `outputs` requires no fault-path processing
/// when the interceptor itself is completely inert.
fn outputs_allow_inert_fast_path(
    outputs: &[crucible_engine::BackendNetworkOutput],
    frontier: VirtualTime,
) -> bool {
    outputs.iter().all(|output| {
        frontier.ticks >= output.fault_continuation.cursor().not_before_ticks()
            && output
                .fault_continuation
                .cursor()
                .route_path_version()
                .is_none()
            && output
                .fault_continuation
                .forced_route_destination()
                .is_none()
            && output.payload.len() >= 6
            && is_valid_fault_object_id(&output.source.name)
    })
}

impl BackendNetworkOutputInterceptor<SingleScheduler, QemuNodeSet>
    for ProductionFaultNetworkInterceptor
{
    fn intercept_network_outputs(
        &mut self,
        loop_impl: &mut SingleScheduler,
        _backend: &mut QemuNodeSet,
        frontier: VirtualTime,
        pending_outputs: &mut Vec<crucible_engine::BackendNetworkOutput>,
        outputs: &mut Vec<crucible_engine::BackendNetworkOutput>,
    ) -> Result<Vec<SchedulerEventLogAppend>, SchedulerError> {
        let shared_cursor = Arc::clone(&self.cursor);
        let mut cursor = shared_cursor
            .lock()
            .map_err(|_| SchedulerError::BoundaryViolation {
                message: String::from("production fault evaluation cursor lock is poisoned"),
            })?;
        let shared_runtime = Arc::clone(&self.runtime);
        let mut runtime = shared_runtime
            .lock()
            .map_err(|_| SchedulerError::BoundaryViolation {
                message: String::from("production fault runtime lock is poisoned"),
            })?;

        // Fast path: when there are no frames to intercept, or when the network
        // fault runtime, campaign replay, effect state, and topology/spatial
        // registries are completely inert, avoid cloning the scheduler, pending
        // queue, cursor, and frame payloads.
        let is_empty_outputs = outputs.is_empty();
        let is_inert_batch = !is_empty_outputs
            && self.campaign_replay.is_none()
            && self.campaign_effect_replay.is_none()
            && network_topology_is_inert(&self.topology)
            && network_effect_state_is_inert(&self.effect_state)
            && runtime.scenario_seed().is_none()
            && runtime.host_state().is_empty()
            && outputs_allow_inert_fast_path(outputs, frontier);
        if is_empty_outputs || is_inert_batch {
            let search_choices = runtime.drain_search_choices();
            if search_choices.is_empty() {
                let mut journal =
                    self.observations
                        .lock()
                        .map_err(|_| SchedulerError::BoundaryViolation {
                            message: String::from(
                                "production fault observation journal lock is poisoned",
                            ),
                        })?;
                let observations =
                    journal.drain_ready(loop_impl.condition_event_log_prefix().point().at().ticks);
                if observations.is_empty() {
                    return Ok(Vec::new());
                }
                let mut staged_scheduler = loop_impl.clone();
                let append = staged_scheduler.append_fault_observations(observations)?;
                *loop_impl = staged_scheduler;
                return Ok(vec![append]);
            }

            let mut staged_scheduler = loop_impl.clone();
            staged_scheduler.record_pending_signal_fault_search_frontiers(search_choices)?;
            let mut journal =
                self.observations
                    .lock()
                    .map_err(|_| SchedulerError::BoundaryViolation {
                        message: String::from(
                            "production fault observation journal lock is poisoned",
                        ),
                    })?;
            let observations = journal.drain_ready(
                staged_scheduler
                    .condition_event_log_prefix()
                    .point()
                    .at()
                    .ticks,
            );
            let appends = if observations.is_empty() {
                Vec::new()
            } else {
                vec![staged_scheduler.append_fault_observations(observations)?]
            };
            *loop_impl = staged_scheduler;
            return Ok(appends);
        }

        let mut cursor_rollback = cursor.begin_rollback();
        let mut staged_scheduler = loop_impl.clone();
        let mut staged_pending = pending_outputs.clone();
        let source_outputs = outputs.clone();
        let mut routed = Vec::with_capacity(source_outputs.len());
        let mut dropped_messages = Vec::new();
        let mut observation_batches = Vec::new();
        let mut next_wakeup_ticks = None;
        let mut runtime_committed = false;
        let mut staged_effect_state = Arc::clone(&self.effect_state);
        let mut staged_campaign_records = Vec::new();
        let mut staged_campaign_replay_cursor = self.campaign_effect_replay_cursor;
        let staged = (|| {
            for output in source_outputs {
                let routes = staged_scheduler.resolve_backend_network_routes(&output)?;
                let route_count = routes.len();
                let mut output_slot = Some(output);
                'route: for (route_index, route) in routes.into_iter().enumerate() {
                    let mut output = if route_index + 1 == route_count {
                        output_slot
                            .take()
                            .ok_or_else(|| SchedulerError::BoundaryViolation {
                                message: String::from("network output route ownership exhausted"),
                            })?
                    } else {
                        output_slot
                            .as_ref()
                            .ok_or_else(|| SchedulerError::BoundaryViolation {
                                message: String::from("network output route ownership exhausted"),
                            })?
                            .clone()
                    };
                    output.route = Some(route.clone());
                    let mut stages = self
                    .topology
                    .network_route_fault_targets(
                        &output.source.name,
                        &route.destination.name,
                        frontier.ticks,
                    )
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: format!(
                            "network fault route `{}` {:?} is not represented by the admitted World fault topology: {error}",
                            route.link.name, route.direction
                        ),
                    })?;
                    let current_path = stages.iter().find_map(|stage| match &stage.target {
                        crucible_engine::model::ResolvedFaultTarget::NetworkPath {
                            path_version,
                            ..
                        } => Some(path_version),
                        _ => None,
                    });
                    let path_override = output
                        .fault_continuation
                        .cursor()
                        .route_path_version()
                        .or_else(|| {
                            current_path.and_then(|path| {
                                staged_effect_state
                                    .boundary
                                    .route_path_override(path, frontier.ticks)
                            })
                        });
                    if let Some(path_override) = path_override {
                        stages = self
                            .topology
                            .network_route_fault_targets_with_path(
                                &output.source.name,
                                &route.destination.name,
                                frontier.ticks,
                                Some(path_override),
                            )
                            .map_err(|error| SchedulerError::BoundaryViolation {
                                message: format!(
                                    "network route transition selected invalid path `{path_override}`: {error}"
                                ),
                            })?;
                    }
                    if output
                        .fault_continuation
                        .cursor()
                        .route_path_version()
                        .is_none()
                        && let Some(path) = stages.iter().find_map(|stage| match &stage.target {
                            crucible_engine::model::ResolvedFaultTarget::NetworkPath {
                                path_version,
                                ..
                            } => Some(path_version.clone()),
                            _ => None,
                        })
                    {
                        output.fault_continuation.cursor_mut().lock_route_path(path);
                    }
                    let producer = FaultObjectId::parse(&output.source.name).map_err(|error| {
                        SchedulerError::BoundaryViolation {
                            message: format!(
                                "network frame producer `{}` is not a canonical fault object: {error}",
                                output.source.name
                            ),
                        }
                    })?;
                    if frontier.ticks < output.fault_continuation.cursor().not_before_ticks() {
                        return Err(SchedulerError::BoundaryViolation {
                            message: format!(
                                "network frame {} resumed at {} before its adapter release coordinate {}",
                                output.sequence,
                                frontier.ticks,
                                output.fault_continuation.cursor().not_before_ticks()
                            ),
                        });
                    }
                    let mut admitted = true;
                    let mut resolved_effects =
                        output.fault_continuation.resolved_frame_effects().clone();
                    let mut cached_destination: Option<FaultObjectId> = None;
                    for stage in &stages {
                        for phase in stage.phases().iter().copied() {
                            if output
                                .fault_continuation
                                .cursor()
                                .is_complete(&stage.target, phase)
                            {
                                continue;
                            }
                            let destination = match cached_destination.as_ref() {
                                Some(destination) => destination.clone(),
                                None => {
                                    let parsed = FaultObjectId::parse(&route.destination.name)
                                        .map_err(|error| SchedulerError::BoundaryViolation {
                                            message: format!(
                                                "network frame recipient `{}` is not a canonical fault object: {error}",
                                                route.destination.name
                                            ),
                                        })?;
                                    cached_destination = Some(parsed.clone());
                                    parsed
                                }
                            };
                            let length_bytes =
                                u64::try_from(output.payload.len()).map_err(|_error| {
                                    SchedulerError::BoundaryViolation {
                                        message: String::from(
                                            "network frame length exceeds the fault ABI width",
                                        ),
                                    }
                                })?;
                            let payload_digest = ContentHash::from_bytes(&output.payload);
                            let payload = OpportunityPayload::NetworkFrame {
                                producer: producer.clone(),
                                destination,
                                producer_sequence: output.sequence,
                                protocol_expansion_path: output
                                    .fault_continuation
                                    .protocol_expansion_path()
                                    .to_vec(),
                                generated_response_depth: output
                                    .fault_continuation
                                    .generated_response_depth(),
                                generated_response_cause: output
                                    .fault_continuation
                                    .generated_response_cause(),
                                forwarding_mutation_path: output
                                    .fault_continuation
                                    .forwarding_mutation_path()
                                    .to_vec(),
                                length_bytes,
                                payload_digest,
                            };
                            let opportunity = FaultOpportunity::new(
                                stage.target.clone(),
                                stage.operation,
                                phase,
                                FaultCoordinate {
                                    virtual_ticks: frontier.ticks,
                                    retired_instructions: None,
                                },
                                output.sequence,
                                Some(stage.direction),
                                payload,
                            )
                            .map_err(|error| {
                                SchedulerError::BoundaryViolation {
                                    message: format!(
                                        "construct network admission opportunity: {error}"
                                    ),
                                }
                            })?;
                            let sequence = cursor
                                .next_sequence_recorded(frontier.ticks, &mut cursor_rollback)?;
                            let host_before = runtime.host_state().clone();
                            let evaluation = runtime
                                .evaluate_opportunity(
                                    &opportunity,
                                    sequence.same_coordinate,
                                    _backend,
                                )
                                .map_err(|error| SchedulerError::BoundaryViolation {
                                    message: format!(
                                        "signal network opportunity failed closed: {error}"
                                    ),
                                })?;
                            super::super::fault_implementation::require_network_actions_implemented(
                                evaluation.actions.iter(),
                            )
                            .map_err(|error| SchedulerError::BoundaryViolation {
                                message: format!(
                                    "network frame action is absent from the production implementation registry: {error}"
                                ),
                            })?;
                            runtime_committed = true;
                            next_wakeup_ticks =
                                earliest_wakeup(next_wakeup_ticks, evaluation.next_wakeup_ticks);
                            let impulses = runtime.drain_host_impulses();
                            let transition_observations = self
                                .stage_availability_transition_drops(
                                    opportunity.coordinate(),
                                    &evaluation.actions,
                                    &host_before,
                                    &mut staged_scheduler,
                                    &mut staged_pending,
                                    Some(&mut routed),
                                )?;
                            let mut evaluation_observations = evaluation.observations;
                            evaluation_observations.extend(transition_observations);
                            if !evaluation_observations.is_empty() {
                                observation_batches
                                    .push((sequence.journal, evaluation_observations));
                            }
                            let mut frame_actions = Vec::new();
                            if !staged_effect_state.boundary.is_empty() {
                                Arc::make_mut(&mut staged_effect_state)
                                    .boundary
                                    .apply_frame(
                                        opportunity.target(),
                                        output.fault_continuation.cursor().route_path_version(),
                                        &self.topology,
                                        frontier.ticks,
                                        &mut resolved_effects,
                                    )?;
                            }
                            for action in runtime.host_state().matching(opportunity.target(), phase)
                            {
                                if output.fault_continuation.preserves_availability(
                                    &action.binding,
                                    &action.target,
                                    phase,
                                    action.transition_sequence,
                                ) {
                                    continue;
                                }
                                let EffectSpecification::Network(
                                    NetworkEffectSpecification::Availability { state, .. },
                                ) = action.effect.specification()
                                else {
                                    frame_actions.push(action.clone());
                                    continue;
                                };
                                admitted &= availability_allows(*state, stage.direction);
                            }
                            for action in &impulses {
                                if action.target != *opportunity.target()
                                    || action.phase != phase
                                    || action.opportunity != Some(opportunity.id())
                                {
                                    return Err(SchedulerError::BoundaryViolation {
                                        message: format!(
                                            "network impulse `{}` does not match its exact opportunity",
                                            action.binding
                                        ),
                                    });
                                }
                                frame_actions.push(action.clone());
                            }
                            let campaign_actions = self
                                .campaign_replay
                                .as_ref()
                                .map(|replay| {
                                    replay.actions_for_opportunity(&self.topology, &opportunity)
                                })
                                .transpose()
                                .map_err(|error| SchedulerError::BoundaryViolation {
                                    message: format!(
                                        "resolve selected network fault action: {error}"
                                    ),
                                })?
                                .unwrap_or_default();
                            super::super::fault_implementation::require_network_actions_implemented(
                                campaign_actions.iter(),
                            )
                            .map_err(|error| SchedulerError::BoundaryViolation {
                                message: format!(
                                    "selected network availability lacks a production implementation: {error}"
                                ),
                            })?;
                            for action in &campaign_actions {
                                if let EffectSpecification::Network(
                                    NetworkEffectSpecification::Availability { state, .. },
                                ) = action.effect.specification()
                                {
                                    admitted &= availability_allows(*state, stage.direction);
                                    if !admitted {
                                        resolved_effects.mark_drop();
                                    }
                                } else {
                                    frame_actions.push(action.clone());
                                }
                            }
                            super::super::fault_implementation::require_network_actions_implemented(
                                frame_actions.iter(),
                            )
                            .map_err(|error| SchedulerError::BoundaryViolation {
                                message: format!(
                                    "active network frame action is absent from the production implementation registry: {error}"
                                ),
                            })?;
                            let campaign_precondition = payload_digest;
                            let application = if !frame_actions.is_empty() {
                                let base_rate_bps = output
                                    .route
                                    .as_ref()
                                    .and_then(|selected| {
                                        self.links.iter().find(|link| {
                                            let (left, right) = link.endpoints();
                                            crucible_engine::LinkId::for_endpoints(left, right)
                                                == selected.link
                                        })
                                    })
                                    .and_then(crucible_engine::LinkDef::bandwidth_bps);
                                let repeated_phase_effect =
                                    output.fault_continuation.cursor().repeated_phase_effect();
                                apply_network_frame_actions_with_limits(
                                    &mut output.payload,
                                    &mut resolved_effects,
                                    &frame_actions,
                                    &opportunity,
                                    runtime
                                        .scenario_seed()
                                        .or_else(|| {
                                            self.campaign_replay
                                                .as_ref()
                                                .map(|replay| replay.target().def.id())
                                        })
                                        .ok_or_else(|| {
                                        SchedulerError::BoundaryViolation {
                                            message: String::from(
                                                "production network runtime omitted its scenario seed",
                                            ),
                                        }
                                        })?,
                                    &self.topology,
                                    Arc::make_mut(&mut staged_effect_state),
                                    &mut staged_pending,
                                    base_rate_bps,
                                    repeated_phase_effect,
                                    self.resource_limits,
                                )?
                            } else {
                                NetworkFrameApplication::default()
                            };
                            if !campaign_actions.is_empty() {
                                let campaign_current = self
                                    .campaign_records
                                    .len()
                                    .checked_add(staged_campaign_records.len())
                                    .and_then(|count| u64::try_from(count).ok())
                                    .ok_or_else(|| SchedulerError::BoundaryViolation {
                                        message: String::from(
                                            "campaign network effect record count exceeds u64",
                                        ),
                                    })?;
                                let current = runtime
                                    .recorded_effect_count()
                                    .checked_add(campaign_current)
                                    .ok_or_else(|| SchedulerError::BoundaryViolation {
                                        message: String::from(
                                            "combined resolved-effect record count exceeds u64",
                                        ),
                                    })?;
                                let requested =
                                    u64::try_from(campaign_actions.len()).map_err(|_| {
                                        SchedulerError::BoundaryViolation {
                                            message: String::from(
                                                "campaign network action count exceeds u64",
                                            ),
                                        }
                                    })?;
                                self.resource_limits
                                    .reserve("resolved_effect_records", current, requested)
                                    .map_err(|error| SchedulerError::BoundaryViolation {
                                        message: format!(
                                            "campaign network effect evidence exceeds authored limits: {error}"
                                        ),
                                    })?;
                                let mut outcome_material = Vec::new();
                                outcome_material.extend_from_slice(b"campaign-network-outcome-v1");
                                outcome_material.extend_from_slice(
                                    &ContentHash::from_bytes(&output.payload).bytes,
                                );
                                outcome_material.push(u8::from(resolved_effects.is_dropped()));
                                outcome_material.extend_from_slice(
                                    &resolved_effects.additional_delay_ticks().to_be_bytes(),
                                );
                                outcome_material.extend_from_slice(
                                    &resolved_effects.latency_delta_ticks().to_be_bytes(),
                                );
                                let evidence_digest = ContentHash::from_bytes(&outcome_material);
                                for action in &campaign_actions {
                                    let record = crucible_engine::model::ResolvedEffectRecord::from_committed_action(
                                        action,
                                        Some(&opportunity),
                                        sequence.same_coordinate,
                                        action.mapped_digest,
                                        Some(campaign_precondition),
                                        evidence_digest,
                                    )
                                    .map_err(|error| SchedulerError::BoundaryViolation {
                                        message: format!("record selected network fault effect: {error}"),
                                    })?;
                                    if let Some(expected) = &self.campaign_effect_replay {
                                        if expected.get(staged_campaign_replay_cursor)
                                            != Some(&record)
                                        {
                                            return Err(SchedulerError::BoundaryViolation {
                                                message: String::from(
                                                    "selected network effect differs from exact replay evidence",
                                                ),
                                            });
                                        }
                                        staged_campaign_replay_cursor += 1;
                                    }
                                    staged_campaign_records.push(record);
                                }
                                runtime.set_external_effect_count(
                                    campaign_current.checked_add(requested).ok_or_else(|| {
                                        SchedulerError::BoundaryViolation {
                                            message: String::from(
                                                "campaign resolved-effect record count exceeds u64",
                                            ),
                                        }
                                    })?,
                                );
                            }
                            if application.repeat_effect_on_resume.is_none() {
                                output
                                    .fault_continuation
                                    .cursor_mut()
                                    .complete(stage.target.clone(), phase)
                                    .map_err(|error| SchedulerError::BoundaryViolation {
                                        message: format!(
                                            "network fault continuation cursor failed: {error}"
                                        ),
                                    })?;
                            }
                            next_wakeup_ticks =
                                earliest_wakeup(next_wakeup_ticks, application.next_wakeup_ticks);
                            if let Some(response) = application.typed_response.as_ref() {
                                if !resolved_effects.is_dropped() {
                                    return Err(SchedulerError::BoundaryViolation {
                                        message: String::from(
                                            "typed network response did not reject its forward frame",
                                        ),
                                    });
                                }
                                let response_wakeup = stage_typed_network_response(
                                    &staged_scheduler,
                                    &mut staged_pending,
                                    &self.topology,
                                    TypedNetworkResponseRequest {
                                        rejected: &output,
                                        route: &route,
                                        response_id: response,
                                        cause: opportunity.id(),
                                        frontier,
                                    },
                                    self.resource_limits,
                                )?;
                                next_wakeup_ticks =
                                    earliest_wakeup(next_wakeup_ticks, response_wakeup);
                                dropped_messages.push(crucible_engine::NetworkMessageDrop {
                                    at: frontier,
                                    from: output.source.clone(),
                                    to: route.destination.clone(),
                                    link: route.link.clone(),
                                    reason: String::from("typed-reject"),
                                });
                                continue 'route;
                            }
                            if let Some(recipients) = application.forwarding_recipients.as_ref() {
                                output
                                    .fault_continuation
                                    .set_resolved_frame_effects(resolved_effects.clone());
                                for recipient in recipients {
                                    let recipient = crucible_engine::NodeId {
                                        name: recipient.as_str().to_owned(),
                                    };
                                    let mut rerouted = output.clone();
                                    rerouted.destination = recipient.clone();
                                    rerouted.route = None;
                                    rerouted.fault_continuation = output
                                        .fault_continuation
                                        .forwarding_mutation(opportunity.id(), recipient)
                                        .ok_or_else(|| SchedulerError::BoundaryViolation {
                                            message: format!(
                                                "network forwarding mutation exceeds depth bound {}",
                                                crucible_engine::model::HARD_NETWORK_FORWARDING_MUTATION_DEPTH
                                            ),
                                        })?;
                                    staged_scheduler.resolve_backend_network_routes(&rerouted)?;
                                    stage_pending_network_output(
                                        &mut staged_pending,
                                        rerouted,
                                        self.resource_limits,
                                    )?;
                                }
                                continue 'route;
                            }
                            if !application.expanded_payloads.is_empty() {
                                if admitted && !resolved_effects.is_dropped() {
                                    resolved_effects.require_serialization();
                                    output
                                        .fault_continuation
                                        .set_resolved_frame_effects(resolved_effects.clone());
                                    for (ordinal, payload) in
                                        application.expanded_payloads.into_iter().enumerate()
                                    {
                                        let mut fragment = output.clone();
                                        fragment.payload = payload;
                                        if fragment
                                            .fault_continuation
                                            .protocol_expansion_path()
                                            .len()
                                            >= crucible_engine::model::HARD_NETWORK_PROTOCOL_EXPANSION_DEPTH
                                        {
                                            return Err(SchedulerError::BoundaryViolation {
                                                message: String::from(
                                                    "network protocol-expansion depth exceeds its hard bound",
                                                ),
                                            });
                                        }
                                        fragment
                                            .fault_continuation
                                            .append_protocol_expansion_ordinal(
                                                u16::try_from(ordinal).map_err(|_error| {
                                                    SchedulerError::BoundaryViolation {
                                                        message: String::from(
                                                            "network fragment ordinal exceeds u16",
                                                        ),
                                                    }
                                                })?,
                                            );
                                        stage_pending_network_output(
                                            &mut staged_pending,
                                            fragment,
                                            self.resource_limits,
                                        )?;
                                    }
                                } else {
                                    dropped_messages.push(crucible_engine::NetworkMessageDrop {
                                        at: frontier,
                                        from: output.source.clone(),
                                        to: route.destination.clone(),
                                        link: route.link.clone(),
                                        reason: String::from("fault-drop"),
                                    });
                                }
                                continue 'route;
                            }
                            if let Some(not_before_ticks) = application.defer_until {
                                if not_before_ticks <= frontier.ticks {
                                    return Err(SchedulerError::BoundaryViolation {
                                        message: format!(
                                            "network queue deferred frame {} to nonfuture coordinate {not_before_ticks}",
                                            output.sequence
                                        ),
                                    });
                                }
                                if let Some(effect) = application.repeat_effect_on_resume {
                                    output
                                        .fault_continuation
                                        .cursor_mut()
                                        .defer_repeated_effect_until(
                                            not_before_ticks,
                                            opportunity.id(),
                                            effect,
                                            application.queue_priority,
                                        );
                                } else {
                                    output
                                        .fault_continuation
                                        .cursor_mut()
                                        .defer_until(not_before_ticks, opportunity.id());
                                }
                                output
                                    .fault_continuation
                                    .set_resolved_frame_effects(resolved_effects);
                                stage_pending_network_output(
                                    &mut staged_pending,
                                    output,
                                    self.resource_limits,
                                )?;
                                continue 'route;
                            }
                        }
                    }
                    if admitted {
                        output
                            .fault_continuation
                            .set_resolved_frame_effects(resolved_effects);
                        routed.push(output);
                    } else {
                        dropped_messages.push(crucible_engine::NetworkMessageDrop {
                            at: frontier,
                            from: output.source.clone(),
                            to: route.destination.clone(),
                            link: route.link.clone(),
                            reason: String::from("network-availability"),
                        });
                    }
                }
            }
            let frontier_ticks = staged_scheduler.frontier().ticks;
            let runtime_wakeup = runtime.next_wakeup_after(frontier_ticks).map_err(|error| {
                SchedulerError::BoundaryViolation {
                    message: format!("compute signal fault wakeup after network routing: {error}"),
                }
            })?;
            let boundary_wakeup = staged_effect_state
                .boundary
                .next_wakeup_ticks(frontier_ticks)
                .filter(|ticks| *ticks > frontier_ticks);
            let pending_network_wakeup = staged_pending
                .iter()
                .map(|output| output.fault_continuation.cursor().not_before_ticks())
                .filter(|ticks| *ticks > frontier_ticks)
                .min();
            let merged_wakeup = earliest_wakeup(
                runtime_wakeup,
                earliest_wakeup(
                    boundary_wakeup,
                    earliest_wakeup(pending_network_wakeup, next_wakeup_ticks),
                ),
            );
            staged_scheduler.set_signal_fault_wakeup(merged_wakeup)?;
            staged_scheduler
                .record_pending_signal_fault_search_frontiers(runtime.drain_search_choices())?;
            let mut journal =
                self.observations
                    .lock()
                    .map_err(|_| SchedulerError::BoundaryViolation {
                        message: String::from(
                            "production fault observation journal lock is poisoned",
                        ),
                    })?;
            journal
                .append_observation_batches(observation_batches)
                .map_err(|error| SchedulerError::BoundaryViolation {
                    message: error.to_string(),
                })?;
            let observations = journal.drain_ready(
                staged_scheduler
                    .condition_event_log_prefix()
                    .point()
                    .at()
                    .ticks,
            );
            let mut appends = Vec::new();
            if !observations.is_empty() {
                appends.push(staged_scheduler.append_fault_observations(observations)?);
            }
            if !dropped_messages.is_empty() {
                appends.push(staged_scheduler.append_message_dropped_events(dropped_messages)?);
            }
            Ok(appends)
        })();
        let appends = match staged {
            Ok(appends) => appends,
            Err(error) => {
                if runtime_committed {
                    runtime.poison();
                } else {
                    cursor.rollback(cursor_rollback);
                    runtime.set_external_effect_count(
                        u64::try_from(self.campaign_records.len()).map_err(|_| {
                            SchedulerError::BoundaryViolation {
                                message: String::from(
                                    "campaign network effect record count exceeds u64",
                                ),
                            }
                        })?,
                    );
                }
                return Err(error);
            }
        };
        *loop_impl = staged_scheduler;
        *pending_outputs = staged_pending;
        *outputs = routed;
        self.effect_state = staged_effect_state;
        self.campaign_records.extend(staged_campaign_records);
        self.campaign_effect_replay_cursor = staged_campaign_replay_cursor;
        Ok(appends)
    }

    fn preview_network_output_preselection(
        &self,
        loop_impl: &SingleScheduler,
        frontier: VirtualTime,
        output: &crucible_engine::BackendNetworkOutput,
    ) -> Result<Option<crucible_engine::LiveNetworkPreselection>, SchedulerError> {
        let runtime = self
            .runtime
            .lock()
            .map_err(|_| SchedulerError::BoundaryViolation {
                message: String::from("production fault runtime lock is poisoned"),
            })?;
        if runtime.scenario_seed().is_none()
            || (network_topology_is_inert(&self.topology)
                && network_effect_state_is_inert(&self.effect_state)
                && runtime.host_state().is_empty())
        {
            return Ok(None);
        }
        let routes = loop_impl.resolve_backend_network_routes(output)?;
        let [route] = routes.as_slice() else {
            return Ok(None);
        };
        let mut stages = self
            .topology
            .network_route_fault_targets(&output.source.name, &route.destination.name, frontier.ticks)
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!(
                    "network fault route `{}` {:?} is not represented by the admitted World fault topology: {error}",
                    route.link.name, route.direction
                ),
            })?;
        let current_path = stages.iter().find_map(|stage| match &stage.target {
            crucible_engine::model::ResolvedFaultTarget::NetworkPath { path_version, .. } => {
                Some(path_version)
            }
            _ => None,
        });
        let path_override = output
            .fault_continuation
            .cursor()
            .route_path_version()
            .or_else(|| {
                current_path.and_then(|path| {
                    self.effect_state
                        .boundary
                        .route_path_override(path, frontier.ticks)
                })
            });
        if let Some(path_override) = path_override {
            stages = self
                .topology
                .network_route_fault_targets_with_path(
                    &output.source.name,
                    &route.destination.name,
                    frontier.ticks,
                    Some(path_override),
                )
                .map_err(|error| SchedulerError::BoundaryViolation {
                    message: format!(
                        "network route transition selected invalid path `{path_override}`: {error}"
                    ),
                })?;
        }
        let producer = FaultObjectId::parse(&output.source.name).map_err(|error| {
            SchedulerError::BoundaryViolation {
                message: format!(
                    "network frame producer `{}` is not a canonical fault object: {error}",
                    output.source.name
                ),
            }
        })?;
        let destination = FaultObjectId::parse(&route.destination.name).map_err(|error| {
            SchedulerError::BoundaryViolation {
                message: format!(
                    "network frame recipient `{}` is not a canonical fault object: {error}",
                    route.destination.name
                ),
            }
        })?;
        let length_bytes =
            u64::try_from(output.payload.len()).map_err(|_| SchedulerError::BoundaryViolation {
                message: String::from("network frame length exceeds the fault ABI width"),
            })?;
        let payload_digest = ContentHash::from_bytes(&output.payload);
        let mut preview_cursor = self
            .cursor
            .lock()
            .map_err(|_| SchedulerError::BoundaryViolation {
                message: String::from("production fault evaluation cursor lock is poisoned"),
            })?
            .clone();
        let parent = loop_impl.configuration();
        for stage in &stages {
            for phase in stage.phases().iter().copied() {
                if output
                    .fault_continuation
                    .cursor()
                    .is_complete(&stage.target, phase)
                {
                    continue;
                }
                let payload = OpportunityPayload::NetworkFrame {
                    producer: producer.clone(),
                    destination: destination.clone(),
                    producer_sequence: output.sequence,
                    protocol_expansion_path: output
                        .fault_continuation
                        .protocol_expansion_path()
                        .to_vec(),
                    generated_response_depth: output.fault_continuation.generated_response_depth(),
                    generated_response_cause: output.fault_continuation.generated_response_cause(),
                    forwarding_mutation_path: output
                        .fault_continuation
                        .forwarding_mutation_path()
                        .to_vec(),
                    length_bytes,
                    payload_digest,
                };
                let opportunity = FaultOpportunity::new(
                    stage.target.clone(),
                    stage.operation,
                    phase,
                    FaultCoordinate {
                        virtual_ticks: frontier.ticks,
                        retired_instructions: None,
                    },
                    output.sequence,
                    Some(stage.direction),
                    payload,
                )
                .map_err(|error| SchedulerError::BoundaryViolation {
                    message: format!("construct network preview opportunity: {error}"),
                })?;
                let sequence = preview_cursor.next_sequence(frontier.ticks)?;
                let preview = runtime
                    .preview_host_opportunity(&opportunity, sequence.same_coordinate)
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: format!("preview signal network opportunity failed: {error}"),
                    })?;
                if let Some(choice) = preview
                    .search_choices
                    .into_iter()
                    .find(|choice| !choice.overridden)
                {
                    let selectable = crucible_engine::SignalFaultSelectable::from_binding_choice(
                        parent, frontier, &choice,
                    )
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: format!("normalize previewed signal-network choice: {error}"),
                    })?;
                    let discovery = selectable.discovery().map_err(|error| {
                        SchedulerError::BoundaryViolation {
                            message: format!(
                                "build discovery for previewed signal-network choice: {error}"
                            ),
                        }
                    })?;
                    let search_frontier = crucible_engine::SignalFaultSelectable::runtime_frontier(
                        parent, frontier, &choice,
                    )
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: format!(
                            "build frontier for previewed signal-network choice: {error}"
                        ),
                    })?;
                    return Ok(Some(crucible_engine::LiveNetworkPreselection {
                        parent: parent.clone(),
                        at: frontier,
                        discovery,
                        frontier: search_frontier,
                        output: output.clone(),
                        route: route.clone(),
                    }));
                }
            }
        }
        Ok(None)
    }
}

// crucible-lint: allow rust-allow -- frame mutation joins independently authenticated opportunity, topology, state, and output owners.
#[allow(
    clippy::too_many_arguments,
    reason = "frame mutation joins the independently authenticated opportunity, topology, state, and output owners"
)]
fn apply_network_frame_actions_with_limits(
    payload: &mut Vec<u8>,
    effects: &mut crucible_engine::ResolvedNetworkFrameEffects,
    actions: &[ResolvedBindingAction],
    opportunity: &FaultOpportunity,
    scenario_seed: ContentHash,
    topology: &crucible_engine::model::WorldFaultTopology,
    state: &mut NetworkEffectRuntimeState,
    pending_outputs: &mut Vec<crucible_engine::BackendNetworkOutput>,
    base_rate_bps: Option<u64>,
    repeated_phase_effect: Option<crucible_engine::model::EffectKind>,
    resource_limits: FaultResourceLimits,
) -> Result<NetworkFrameApplication, SchedulerError> {
    let actions = actions
        .iter()
        .filter(|action| repeated_phase_effect.is_none_or(|effect| action.effect.kind() == effect))
        .cloned()
        .collect::<Vec<_>>();
    let actions = actions.as_slice();
    if opportunity.phase() == FaultPhase::Queue {
        let custody_count = actions
            .iter()
            .filter(|action| {
                action.effect.kind() == crucible_engine::model::EffectKind::NetworkCustodyQueue
            })
            .count();
        if custody_count > 1 {
            let action = actions
                .iter()
                .find(|action| {
                    action.effect.kind() == crucible_engine::model::EffectKind::NetworkCustodyQueue
                })
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: String::from("custody conflict lost its owning action"),
                })?;
            return Err(network_effect_application_error(
                action,
                "multiple custody queues survived conflict composition",
            ));
        }
        let queue_policy_count = actions
            .iter()
            .filter(|action| {
                action.effect.kind() == crucible_engine::model::EffectKind::NetworkQueuePolicy
            })
            .count();
        if queue_policy_count > 1 {
            let action = actions
                .iter()
                .find(|action| {
                    action.effect.kind() == crucible_engine::model::EffectKind::NetworkQueuePolicy
                })
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: String::from("queue-policy conflict lost its owning action"),
                })?;
            return Err(network_effect_application_error(
                action,
                "multiple queue policies survived conflict composition",
            ));
        }
    }
    let mut deferred_until = None;
    let mut queue_policy = None;
    let mut service_curves = Vec::new();
    let mut mtu_policy: Option<(&ResolvedBindingAction, &NetworkEffectSpecification)> = None;
    let mut typed_response = None;
    let mut forwarding_recipients = None;
    let mut state_machine_wakeup = None;
    let mut repeat_effect_on_resume = None;
    let mut queue_priority = None;
    let backpressure_wakeup = apply_network_backpressure_transitions(
        state,
        pending_outputs,
        actions,
        topology,
        opportunity.coordinate().virtual_ticks,
    )?;
    for action in actions {
        let EffectSpecification::Network(specification) = action.effect.specification() else {
            return Err(network_effect_application_error(
                action,
                "non-network effect reached the network adapter",
            ));
        };
        match specification {
            NetworkEffectSpecification::ServiceCurve { segments } => {
                service_curves.push(NetworkServiceCurveState {
                    activation_ticks: action.coordinate.virtual_ticks,
                    segments: segments.as_slice().to_vec(),
                });
            }
            NetworkEffectSpecification::TokenBucket {
                rate_bps,
                burst_bits,
                initial_bits,
            } => {
                let delay = apply_network_token_bucket(
                    state,
                    action,
                    opportunity,
                    payload.len(),
                    NetworkTokenBucketPolicy {
                        rate_bps: rate_bps.get(),
                        burst_bits: burst_bits.get(),
                        initial_bits: *initial_bits,
                    },
                )?;
                deferred_until = latest_wakeup(
                    deferred_until,
                    opportunity.coordinate().virtual_ticks.checked_add(delay),
                );
            }
            NetworkEffectSpecification::BurstErrorState {
                good_to_bad,
                bad_to_good,
                state_parameters,
            } => apply_network_burst_error(
                payload,
                effects,
                state,
                FrameActionContext {
                    action,
                    opportunity,
                    scenario_seed,
                    topology,
                    resource_limits,
                },
                NetworkBurstErrorPolicy {
                    good_to_bad: *good_to_bad,
                    bad_to_good: *bad_to_good,
                    parameters: state_parameters,
                },
            )?,
            NetworkEffectSpecification::PauseBackpressure { .. } => {}
            NetworkEffectSpecification::Mtu { .. } => {
                if let Some((existing, existing_specification)) = mtu_policy {
                    let NetworkEffectSpecification::Mtu {
                        mtu_bytes: existing_mtu,
                        oversize: existing_oversize,
                        fragmentation_protocol: existing_protocol,
                        typed_error: existing_error,
                    } = existing_specification
                    else {
                        return Err(network_effect_application_error(
                            action,
                            "MTU composition lost its typed parameters",
                        ));
                    };
                    let NetworkEffectSpecification::Mtu {
                        mtu_bytes,
                        oversize,
                        fragmentation_protocol,
                        typed_error,
                    } = specification
                    else {
                        return Err(network_effect_application_error(
                            action,
                            "MTU composition received non-MTU parameters",
                        ));
                    };
                    if existing_oversize != oversize
                        || existing_protocol != fragmentation_protocol
                        || existing_error != typed_error
                    {
                        return Err(network_effect_application_error(
                            action,
                            "simultaneous MTU effects disagree on oversize disposition",
                        ));
                    }
                    mtu_policy = Some(if mtu_bytes.get() < existing_mtu.get() {
                        (action, specification)
                    } else {
                        (existing, existing_specification)
                    });
                } else {
                    mtu_policy = Some((action, specification));
                }
            }
            NetworkEffectSpecification::QueuePolicy { .. }
                if opportunity.phase() == FaultPhase::Queue =>
            {
                if queue_policy.replace((action, specification)).is_some() {
                    return Err(network_effect_application_error(
                        action,
                        "multiple queue policies survived conflict composition",
                    ));
                }
            }
            NetworkEffectSpecification::QueuePolicy { .. } => {}
            NetworkEffectSpecification::FirewallDisposition {
                action: disposition,
                typed_reject,
                rule,
                state_machine,
                transition_event,
            } => {
                if action.kind == BindingActionKind::RemovePersistent {
                    state
                        .state_machines
                        .remove(&NetworkEffectStateKey::from_action(action));
                    continue;
                }
                let release = apply_network_firewall(
                    payload,
                    effects,
                    state,
                    FrameActionContext {
                        action,
                        opportunity,
                        scenario_seed,
                        topology,
                        resource_limits,
                    },
                    NetworkFirewallPolicy {
                        disposition: *disposition,
                        typed_reject: typed_reject.as_ref(),
                        rule,
                        state_machine,
                        transition_event,
                    },
                    &mut typed_response,
                )?;
                state_machine_wakeup = earliest_wakeup(state_machine_wakeup, release);
            }
            NetworkEffectSpecification::ConnectionState {
                table_bound,
                flow_key,
                state_machine,
                transition_event,
                overflow,
                ..
            } => {
                if action.kind == BindingActionKind::RemovePersistent {
                    state
                        .connection_tables
                        .remove(&NetworkEffectStateKey::from_action(action));
                    continue;
                }
                let release = apply_network_connection_state(
                    payload,
                    effects,
                    state,
                    FrameActionContext {
                        action,
                        opportunity,
                        scenario_seed,
                        topology,
                        resource_limits,
                    },
                    NetworkConnectionStatePolicy {
                        table_bound: table_bound.get(),
                        flow_key,
                        state_machine,
                        transition_event,
                        overflow,
                    },
                    &mut typed_response,
                )?;
                state_machine_wakeup = earliest_wakeup(state_machine_wakeup, release);
            }
            NetworkEffectSpecification::SharedMedium {
                resources,
                policy,
                transmit_power_femtowatts,
            } => {
                let service_rate = effects.serialization_rate_cap_bps().or(base_rate_bps);
                let release = apply_network_shared_medium_with_limits(
                    NetworkSharedMediumRuntime {
                        payload,
                        effects,
                        state,
                        pending_outputs,
                    },
                    FrameActionContext {
                        action,
                        opportunity,
                        scenario_seed,
                        topology,
                        resource_limits,
                    },
                    NetworkSharedMediumPolicy {
                        resources,
                        policy_id: policy,
                        transmit_power_femtowatts: transmit_power_femtowatts.get(),
                        service_rate_bps: service_rate,
                    },
                )?;
                deferred_until = latest_wakeup(deferred_until, release);
            }
            NetworkEffectSpecification::CustodyQueue {
                capacity_bytes,
                capacity_bundles,
                expiry_nanos,
                custody_policy,
                route_contact_plan,
                priority,
                max_visited_hops,
            } if opportunity.phase() == FaultPhase::Queue => {
                let application = apply_network_custody_queue_with_limits(
                    payload,
                    CustodyQueueRuntime {
                        effects,
                        state,
                        pending_outputs,
                        typed_response: &mut typed_response,
                    },
                    topology,
                    action,
                    opportunity,
                    CustodyQueuePolicy {
                        capacity_bytes: capacity_bytes.get(),
                        capacity_bundles: u64::from(capacity_bundles.get()),
                        expiry_duration: network_duration_ticks(expiry_nanos.get())?,
                        custody_policy,
                        route_contact_plan,
                        priority: *priority,
                        max_visited_hops: max_visited_hops.get(),
                    },
                    resource_limits,
                )?;
                deferred_until = latest_wakeup(deferred_until, application.defer_until);
                if application.repeat_phase_on_resume {
                    repeat_effect_on_resume =
                        Some(crucible_engine::model::EffectKind::NetworkCustodyQueue);
                    queue_priority = Some(priority.rank());
                }
            }
            NetworkEffectSpecification::CustodyQueue { .. } => {}
            NetworkEffectSpecification::ForwardingMutation { selector, mutation } => {
                apply_network_forwarding_mutation(
                    payload,
                    FrameActionContext {
                        action,
                        opportunity,
                        scenario_seed,
                        topology,
                        resource_limits,
                    },
                    NetworkForwardingMutationPolicy { selector, mutation },
                    &mut forwarding_recipients,
                )?;
                if forwarding_recipients.is_some() {
                    effects.mark_drop();
                }
            }
            NetworkEffectSpecification::Availability { .. }
            | NetworkEffectSpecification::Flap { .. }
            | NetworkEffectSpecification::NegotiatedMode { .. }
            | NetworkEffectSpecification::ProfileDelta { .. }
            | NetworkEffectSpecification::PropagationDelay { .. }
            | NetworkEffectSpecification::AccessDelay { .. }
            | NetworkEffectSpecification::Jitter { .. }
            | NetworkEffectSpecification::FrameLoss { .. }
            | NetworkEffectSpecification::Duplicate { .. }
            | NetworkEffectSpecification::Reorder { .. }
            | NetworkEffectSpecification::PayloadTransform { .. }
            | NetworkEffectSpecification::DetectedFrameError { .. }
            | NetworkEffectSpecification::RecipientSubset { .. }
            | NetworkEffectSpecification::ForwarderLifecycle { .. }
            | NetworkEffectSpecification::RouteTransition { .. }
            | NetworkEffectSpecification::ControlPlaneService { .. }
            | NetworkEffectSpecification::Association { .. }
            | NetworkEffectSpecification::ControlResultTransform { .. }
            | NetworkEffectSpecification::Contact { .. }
            | NetworkEffectSpecification::RfChannel { .. } => {
                apply_network_frame_action_with_limits(
                    payload,
                    effects,
                    state,
                    FrameActionContext {
                        action,
                        opportunity,
                        scenario_seed,
                        topology,
                        resource_limits,
                    },
                )?
            }
        }
    }
    let expanded_payloads = if let Some((action, specification)) = mtu_policy {
        apply_network_mtu(payload, effects, action, specification, &mut typed_response)?
    } else {
        None
    };
    if let Some(expanded_payloads) = expanded_payloads {
        return Ok(NetworkFrameApplication {
            expanded_payloads,
            typed_response,
            next_wakeup_ticks: earliest_wakeup(
                state
                    .boundary
                    .next_wakeup_ticks(opportunity.coordinate().virtual_ticks),
                backpressure_wakeup,
            ),
            ..NetworkFrameApplication::default()
        });
    }
    if let Some((
        action,
        NetworkEffectSpecification::QueuePolicy {
            capacity_bytes,
            capacity_frames,
            discipline,
            discipline_parameters,
            overflow,
            typed_error,
        },
    )) = queue_policy
    {
        let service_rate = effects.serialization_rate_cap_bps().or(base_rate_bps);
        let release = apply_network_queue_policy(
            payload,
            NetworkQueuePolicyRuntime {
                state,
                pending_outputs,
                effects,
                typed_response: &mut typed_response,
            },
            FrameActionContext {
                action,
                opportunity,
                scenario_seed,
                topology,
                resource_limits,
            },
            NetworkQueuePolicySpec {
                capacity_bytes: capacity_bytes.get(),
                capacity_frames: u64::from(capacity_frames.get()),
                discipline: *discipline,
                discipline_parameters: discipline_parameters.as_ref(),
                overflow: *overflow,
                overflow_response: typed_error.as_ref(),
                base_rate_bps: service_rate,
                service_curves: &service_curves,
                prerequisite_release: deferred_until,
            },
        )?;
        deferred_until = latest_wakeup(deferred_until, release);
    } else if !service_curves.is_empty() {
        let action = actions
            .iter()
            .find(|action| {
                matches!(
                    action.effect.specification(),
                    EffectSpecification::Network(NetworkEffectSpecification::ServiceCurve { .. })
                )
            })
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: String::from("network service curve lost its owning action"),
            })?;
        let service_rate = effects.serialization_rate_cap_bps().or(base_rate_bps);
        let release = apply_network_queue_policy(
            payload,
            NetworkQueuePolicyRuntime {
                state,
                pending_outputs,
                effects,
                typed_response: &mut typed_response,
            },
            FrameActionContext {
                action,
                opportunity,
                scenario_seed,
                topology,
                resource_limits,
            },
            NetworkQueuePolicySpec {
                capacity_bytes: resource_limits.network_queue_bytes,
                capacity_frames: resource_limits.network_queue_frames,
                discipline: crucible_engine::model::NetworkQueueDiscipline::Fifo,
                discipline_parameters: None,
                overflow: crucible_engine::model::NetworkQueueOverflow::TailDrop,
                overflow_response: None,
                base_rate_bps: service_rate,
                service_curves: &service_curves,
                prerequisite_release: deferred_until,
            },
        )?;
        deferred_until = latest_wakeup(deferred_until, release);
    }
    let defer_until =
        deferred_until.filter(|coordinate| *coordinate > opportunity.coordinate().virtual_ticks);
    Ok(NetworkFrameApplication {
        defer_until,
        repeat_effect_on_resume,
        queue_priority,
        next_wakeup_ticks: earliest_wakeup(
            earliest_wakeup(defer_until, state_machine_wakeup),
            earliest_wakeup(
                state
                    .boundary
                    .next_wakeup_ticks(opportunity.coordinate().virtual_ticks),
                backpressure_wakeup,
            ),
        ),
        expanded_payloads: Vec::new(),
        typed_response,
        forwarding_recipients,
    })
}

#[cfg(test)]
#[path = "route_tests.rs"]
mod tests;

#[cfg(test)]
// crucible-lint: allow panic-shortcut -- unit tests use expect for failure localization.
#[allow(clippy::expect_used)]
mod inert_fast_path_tests {
    use super::*;
    use crucible_engine::model::{SignalBoundarySnapshot, SignalId, WorldNetworkSegmentKind};
    use crucible_engine::{
        BackendNetworkOutput, Icount, LinkDef, MemoryDagStore, NodeId, NodeTemplate, ReadyPoint,
        SchedulerLivenessScenario, SimInstant, VmArchitecture, WhiteBoxPolicy, World,
        WorldIoLayoutPolicy, WorldNode, deterministic_node_mac,
    };
    use crucible_qemu_host::ProductionFaultRuntime;

    fn test_vm_node(name: &str) -> WorldNode {
        WorldNode {
            id: NodeId {
                name: String::from(name),
            },
            arch: VmArchitecture::X86_64,
            memory_mib: 128,
            cmdline: String::from("console=ttyS0"),
            kernel: None,
            initrd: None,
            root_image: None,
            smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
            ready_point: ReadyPoint::AgentSignal,
            white_box: WhiteBoxPolicy::Enabled,
        }
    }

    fn inert_world_and_scheduler() -> (World, SingleScheduler) {
        let left = test_vm_node("left");
        let right = test_vm_node("right");
        let link = LinkDef::new(left.id.clone(), right.id.clone()).expect("link");
        let world = World::from_nodes_and_links(vec![left, right], vec![link]).expect("world");
        let scenario = SchedulerLivenessScenario::from_runnable_world(
            "inert-network-fast-path",
            16,
            SimInstant {
                ticks: 128 * crucible_engine::model::SIM_TICKS_PER_NS,
            },
            0,
            &world,
        );
        let scheduler = SingleScheduler::from_world(
            scenario,
            &world,
            &MemoryDagStore::new(),
            WorldIoLayoutPolicy::default(),
        )
        .expect("scheduler");
        (world, scheduler)
    }

    fn test_frame(source: &str, destination: &str, sequence: u64) -> BackendNetworkOutput {
        let dest = NodeId {
            name: String::from(destination),
        };
        let mut payload = vec![0_u8; 14];
        payload[..6].copy_from_slice(&deterministic_node_mac(&dest));
        BackendNetworkOutput {
            source: NodeId {
                name: String::from(source),
            },
            destination: dest,
            emit_icount: Icount { retired: 0 },
            sequence,
            payload,
            route: None,
            fault_continuation: Default::default(),
        }
    }

    #[test]
    fn fault_object_id_fast_validator_matches_canonical_parser() {
        let max_valid = "a".repeat(96);
        let over_max = "a".repeat(97);
        let cases = [
            "",
            "a",
            "left",
            "router-a",
            "node-01",
            "1-leading-digit",
            "-leading-hyphen",
            "trailing-hyphen-",
            "double--hyphen",
            "UpperCase",
            "under_score",
            "non-ascii-\u{00e9}",
            max_valid.as_str(),
            over_max.as_str(),
        ];
        for candidate in cases {
            assert_eq!(
                is_valid_fault_object_id(candidate),
                FaultObjectId::parse(candidate).is_ok(),
                "mismatch for candidate `{candidate}`"
            );
        }
    }

    #[test]
    fn inert_fast_path_handles_empty_and_valid_batches_without_cursor_or_frame_mutation() {
        let (world, mut scheduler) = inert_world_and_scheduler();
        let mut nodes = QemuNodeSet::new();
        let runtime = ProductionFaultRuntime::new(
            crucible_engine::model::FaultSignalPlan::empty(),
            None,
            SignalBoundarySnapshot::default(),
            ContentHash::from_bytes(b"inert-fast-path"),
            super::super::fault_implementation::test_host_manifests(),
            &nodes,
        )
        .expect("inert runtime");
        let mut interceptor = ProductionFaultNetworkInterceptor::new(
            runtime,
            world.fault_topology().clone(),
            world.links().to_vec(),
        );
        let mut pending = Vec::new();

        // Empty batch returns immediately with zero appends and untouched cursor.
        let mut empty_outputs = Vec::new();
        let empty_appends = interceptor
            .intercept_network_outputs(
                &mut scheduler,
                &mut nodes,
                VirtualTime { ticks: 10 },
                &mut pending,
                &mut empty_outputs,
            )
            .expect("empty batch succeeds");
        assert!(empty_appends.is_empty());
        assert!(
            interceptor
                .shared_cursor()
                .lock()
                .expect("cursor")
                .last_coordinate()
                .is_none()
        );

        // Non-empty valid batch on an inert interceptor passes through untouched.
        let frame = test_frame("left", "right", 1);
        let expected_payload = frame.payload.clone();
        let mut outputs = vec![frame];
        let appends = interceptor
            .intercept_network_outputs(
                &mut scheduler,
                &mut nodes,
                VirtualTime { ticks: 10 },
                &mut pending,
                &mut outputs,
            )
            .expect("inert batch succeeds");
        assert!(appends.is_empty());
        assert_eq!(outputs.len(), 1);
        assert_eq!(outputs[0].payload, expected_payload);
        assert!(pending.is_empty());
        assert!(
            interceptor
                .shared_cursor()
                .lock()
                .expect("cursor")
                .last_coordinate()
                .is_none()
        );
    }

    #[test]
    fn inert_fast_path_falls_through_and_fails_closed_for_early_resume_and_truncated_frame() {
        let (world, mut scheduler) = inert_world_and_scheduler();
        let mut nodes = QemuNodeSet::new();
        let runtime = ProductionFaultRuntime::new(
            crucible_engine::model::FaultSignalPlan::empty(),
            None,
            SignalBoundarySnapshot::default(),
            ContentHash::from_bytes(b"inert-fail-closed"),
            super::super::fault_implementation::test_host_manifests(),
            &nodes,
        )
        .expect("inert runtime");
        let mut interceptor = ProductionFaultNetworkInterceptor::new(
            runtime,
            world.fault_topology().clone(),
            world.links().to_vec(),
        );
        let mut pending = Vec::new();

        // A frame resumed before its adapter release coordinate must fail closed.
        let mut early = test_frame("left", "right", 1);
        early
            .fault_continuation
            .cursor_mut()
            .defer_until(50, ContentHash::from_bytes(b"defer"));
        let mut early_outputs = vec![early];
        let early_err = interceptor
            .intercept_network_outputs(
                &mut scheduler,
                &mut nodes,
                VirtualTime { ticks: 10 },
                &mut pending,
                &mut early_outputs,
            )
            .expect_err("early frame must fail closed");
        assert!(
            early_err
                .to_string()
                .contains("before its adapter release coordinate"),
            "unexpected error: {early_err}"
        );

        // A frame shorter than an Ethernet header must fail closed.
        let mut short = test_frame("left", "right", 2);
        short.payload = vec![0_u8; 3];
        let mut short_outputs = vec![short];
        let short_err = interceptor
            .intercept_network_outputs(
                &mut scheduler,
                &mut nodes,
                VirtualTime { ticks: 10 },
                &mut pending,
                &mut short_outputs,
            )
            .expect_err("truncated frame must fail closed");
        assert!(
            short_err
                .to_string()
                .contains("shorter than an Ethernet header"),
            "unexpected error: {short_err}"
        );
    }

    #[test]
    fn active_network_or_spatial_topology_disables_inert_fast_path() {
        let default_topology = crucible_engine::model::WorldFaultTopology::default();
        assert!(network_topology_is_inert(&default_topology));

        let mut spatial_topology = default_topology.clone();
        spatial_topology
            .mobile_endpoints
            .push(crucible_engine::model::WorldMobileEndpoint {
                id: SignalId::parse("mobile-left").expect("id"),
                node: SignalId::parse("left").expect("node"),
                truth_trajectory: SignalId::parse("traj-sig").expect("signal"),
            });
        assert!(!network_topology_is_inert(&spatial_topology));

        let mut segment_topology = default_topology;
        segment_topology
            .network_segments
            .push(crucible_engine::model::WorldNetworkSegment {
                id: SignalId::parse("seg-a").expect("seg"),
                kind: WorldNetworkSegmentKind::Ethernet,
                interface_a: SignalId::parse("left-nic").expect("a"),
                interface_b: SignalId::parse("right-nic").expect("b"),
                minimum_latency_nanos: 1,
                mtu_bytes: 1500,
                medium: None,
                forwarders: Vec::new(),
                fault_domains: Vec::new(),
            });
        assert!(!network_topology_is_inert(&segment_topology));
    }

    #[test]
    fn preview_network_output_preselection_pauses_unoverridden_searchable_binding_and_skips_overridden()
     {
        use crucible_engine::model::{
            BindingMapping, BindingObservabilityPolicy, BindingSampling, BindingSearchPolicy,
            EFFECT_SEMANTIC_VERSION, EffectLifetime, EffectRequest, EffectSpecification,
            FaultAdapter, FaultBinding, FaultDirection, FaultOperation, FaultPhase,
            FaultResourceLimits, FaultSignalPlan, FaultTargetKind, FutureSearchOverride,
            NetworkEffectSpecification, NetworkLossDecision, OperationSet, OpportunityFilter,
            PositiveU64, ResolvedFaultTarget, ResolvedTargetSet, SampleObservation, SignalDomain,
            SignalNode, SignalNodeKind, SignalProgram, SignalResourceLimits, SignalShape,
            SignalValue, SignalValueType, TargetSelector, WorldFaultTopology,
            WorldNetworkInterface, WorldNetworkSegment, WorldNetworkSegmentKind,
            WorldNetworkTechnology,
        };

        let left = test_vm_node("left");
        let right = test_vm_node("right");
        let link = LinkDef::new(left.id.clone(), right.id.clone()).expect("link");
        let segment = link.fault_segment_id().expect("segment id");
        let seg_signal = SignalId::parse(segment.as_str()).expect("seg signal");
        let left_nic = SignalId::parse("left-nic").expect("left nic");
        let right_nic = SignalId::parse("right-nic").expect("right nic");
        let topology = WorldFaultTopology {
            network_interfaces: vec![
                WorldNetworkInterface {
                    id: left_nic.clone(),
                    endpoint: SignalId::parse("left").expect("left node"),
                    technology: WorldNetworkTechnology::Ethernet,
                    addresses: Vec::new(),
                    fault_domains: Vec::new(),
                },
                WorldNetworkInterface {
                    id: right_nic.clone(),
                    endpoint: SignalId::parse("right").expect("right node"),
                    technology: WorldNetworkTechnology::Ethernet,
                    addresses: Vec::new(),
                    fault_domains: Vec::new(),
                },
            ],
            network_segments: vec![WorldNetworkSegment {
                id: seg_signal,
                kind: WorldNetworkSegmentKind::Ethernet,
                interface_a: left_nic,
                interface_b: right_nic,
                minimum_latency_nanos: 1,
                mtu_bytes: 1500,
                medium: None,
                forwarders: Vec::new(),
                fault_domains: Vec::new(),
            }],
            ..WorldFaultTopology::default()
        };
        let world = World::from_nodes_and_links(vec![left, right], vec![link])
            .expect("world")
            .with_fault_topology(topology)
            .expect("topology");

        let prob_id = SignalId::parse("net-drop-prob").expect("prob id");
        let prob_shape = SignalShape::new(
            SignalValueType::ProbabilityMillionths,
            crucible_engine::model::SignalUnit::ProbabilityMillionths,
            0,
        )
        .expect("prob shape");
        let program = SignalProgram::new(
            vec![SignalNode {
                id: prob_id.clone(),
                domain: SignalDomain::VirtualTime,
                output: prob_shape,
                inputs: Vec::new(),
                kind: SignalNodeKind::Constant {
                    value: SignalValue::ProbabilityMillionths(1_000_000),
                },
            }],
            vec![prob_id.clone()],
            SignalResourceLimits::default(),
        )
        .expect("program");

        let seg_target = ResolvedFaultTarget::NetworkSegment {
            segment,
            direction: FaultDirection::AToB,
        };
        let target_set = ResolvedTargetSet::new(vec![seg_target], false).expect("target set");
        let phases: std::collections::BTreeSet<FaultPhase> =
            [FaultPhase::Resolve].into_iter().collect();
        let ops = OperationSet::new(vec![FaultOperation::NetworkTraverse]).expect("ops");
        let filter = OpportunityFilter {
            adapter: FaultAdapter::Network,
            target_kinds: [FaultTargetKind::NetworkSegment].into_iter().collect(),
            operations: ops,
            phases: phases.clone(),
        };
        let drop_effect = EffectRequest::new(
            EFFECT_SEMANTIC_VERSION,
            EffectLifetime::Opportunity,
            EffectSpecification::Network(NetworkEffectSpecification::FrameLoss {
                probability: None,
                outcome: Some(NetworkLossDecision::Drop),
            }),
        )
        .expect("drop effect");
        let binding = FaultBinding::new(
            FaultObjectId::parse("net-drop-branch").expect("binding id"),
            vec![prob_id],
            BindingSampling::AtOpportunity,
            BindingMapping::Hazard,
            TargetSelector::Exact(target_set),
            phases,
            drop_effect,
            Some(filter),
            BindingSearchPolicy::BranchOutcome {
                maximum_branches: PositiveU64::new("maximum_branches", 2).expect("max"),
                max_fires_per_path: None,
            },
            BindingObservabilityPolicy {
                samples: SampleObservation::ChangesAndEffects,
                record_inactive_opportunities: false,
                retain_mapped_values: true,
            },
            &program,
        )
        .expect("searchable network binding");
        let plan =
            FaultSignalPlan::new(vec![program], vec![binding], FaultResourceLimits::default())
                .expect("signal plan");

        let scenario = crucible_engine::ScenarioDefForm::from_components(
            &world,
            &crucible_engine::Plan::empty().with_fault_signals(plan.clone()),
            &crucible_engine::Properties::empty(),
            crucible_engine::Seed::from_u64(42),
        )
        .expect("scenario");
        // Verify decoupled network pause predicate activates WITHOUT any white-box "fault.network" selectable!
        assert!(
            scenario
                .selectables()
                .declaration("fault.network")
                .is_none(),
            "black-box signal-fault network scenario has no white-box fault.network selectable"
        );
        assert!(
            crate::qemu_campaign_lifecycle::scenario_uses_live_network_choice_pause(&scenario),
            "searchable signal-fault network binding must enable live network choice pause"
        );

        let scheduler_scenario = SchedulerLivenessScenario::from_runnable_world(
            "signal-network-preselection",
            1_000,
            SimInstant { ticks: 10_000 },
            0,
            &world,
        )
        .with_scenario_def(scenario.scenario_def());
        let scheduler = SingleScheduler::from_world(
            scheduler_scenario,
            &world,
            &MemoryDagStore::new(),
            WorldIoLayoutPolicy::default(),
        )
        .expect("scheduler");
        let mut nodes = QemuNodeSet::new();
        let artifacts: Arc<dyn crucible_engine::model::SignalArtifactProvider> =
            Arc::new(crucible_engine::model::OwnedDagSignalArtifactProvider::new(
                Arc::new(MemoryDagStore::new()),
            ));
        let mut runtime = ProductionFaultRuntime::new(
            plan,
            Some(artifacts),
            SignalBoundarySnapshot::default(),
            ContentHash::from_bytes(b"net-preselection-seed"),
            super::super::fault_implementation::test_host_manifests(),
            &nodes,
        )
        .expect("runtime");
        runtime
            .evaluate_boundary(
                crucible_engine::model::FaultCoordinate {
                    virtual_ticks: 0,
                    retired_instructions: None,
                },
                0,
                &mut nodes,
            )
            .expect("initial boundary");
        let interceptor = ProductionFaultNetworkInterceptor::new(
            runtime,
            world.fault_topology().clone(),
            world.links().to_vec(),
        );
        let frame = test_frame("left", "right", 1);

        // 1. Un-overridden searchable network frame pauses cleanly pre-frame without mutating runtime.
        let preselection = interceptor
            .preview_network_output_preselection(&scheduler, VirtualTime { ticks: 10 }, &frame)
            .expect("preview should succeed")
            .expect("un-overridden searchable network binding must return a preselection cutpoint");
        assert_eq!(preselection.frontier.at, VirtualTime { ticks: 10 });
        assert!(
            interceptor
                .shared_runtime()
                .lock()
                .expect("runtime")
                .drain_search_choices()
                .is_empty(),
            "preview must not mutate fault runtime state"
        );

        // 2. Installing an explicit SearchOverride skips pre-frame pause.
        let selectable =
            crucible_engine::SignalFaultSelectable::from_frontier(&preselection.frontier)
                .expect("normalize signal-fault network frontier");
        let selected = selectable
            .branch_selection(&preselection.parent, 0)
            .expect("select candidate 0");
        let branch = selectable
            .resolve_branch(&selected)
            .expect("resolve branch");
        let (choice_id, search_override) = branch
            .expected_search_override()
            .expect("expected search override");
        interceptor
            .shared_runtime()
            .lock()
            .expect("runtime")
            .install_future_search_overrides(vec![FutureSearchOverride::at_frontier(
                choice_id,
                search_override,
                10,
            )])
            .expect("install override");
        let skipped = interceptor
            .preview_network_output_preselection(&scheduler, VirtualTime { ticks: 10 }, &frame)
            .expect("preview with override should succeed");
        assert!(
            skipped.is_none(),
            "explicit override at frame frontier must bypass pre-frame pause"
        );
    }
}
