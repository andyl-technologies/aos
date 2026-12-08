//! Ordered per-frame execution for signal-driven network effects.
//!
//! The route executor evaluates every declared target and phase, owns resumable
//! queue continuations, and composes exact per-frame outcomes before the
//! fault-free link delivery model receives a frame.

use super::*;

mod connection_policy;
mod contact_state;
mod custody_and_payload;
mod frame_policy;
mod random_and_selection;

pub(super) use connection_policy::*;
pub(super) use contact_state::*;
pub(super) use custody_and_payload::*;
pub(super) use frame_policy::*;
pub(super) use random_and_selection::*;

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
        let mut cursor_rollback = cursor.begin_rollback();
        let shared_runtime = Arc::clone(&self.runtime);
        let mut runtime = shared_runtime
            .lock()
            .map_err(|_| SchedulerError::BoundaryViolation {
                message: String::from("production fault runtime lock is poisoned"),
            })?;
        let mut staged_scheduler = loop_impl.clone();
        let mut staged_pending = pending_outputs.clone();
        let source_outputs = outputs.clone();
        let mut routed = Vec::new();
        let mut dropped_messages = Vec::new();
        let mut observation_batches = Vec::new();
        let mut next_wakeup_ticks = None;
        let mut runtime_committed = false;
        let mut staged_effect_state = Arc::clone(&self.effect_state);
        let mut staged_campaign_records = Vec::new();
        let mut staged_campaign_replay_cursor = self.campaign_effect_replay_cursor;
        let staged = (|| {
            for output in source_outputs {
                'route: for route in staged_scheduler.resolve_backend_network_routes(&output)? {
                    let mut output = output.clone();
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
                    for stage in &stages {
                        for phase in stage.phases().iter().copied() {
                            if output
                                .fault_continuation
                                .cursor()
                                .is_complete(&stage.target, phase)
                            {
                                continue;
                            }
                            let length_bytes =
                                u64::try_from(output.payload.len()).map_err(|_error| {
                                    SchedulerError::BoundaryViolation {
                                        message: String::from(
                                            "network frame length exceeds the fault ABI width",
                                        ),
                                    }
                                })?;
                            let payload = OpportunityPayload::NetworkFrame {
                                producer: producer.clone(),
                                destination: FaultObjectId::parse(&route.destination.name)
                                    .map_err(|error| {
                                        SchedulerError::BoundaryViolation {
                                        message: format!(
                                            "network frame recipient `{}` is not a canonical fault object: {error}",
                                            route.destination.name
                                        ),
                                        }
                                    })?,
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
                                payload_digest: ContentHash::from_bytes(&output.payload),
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
                                payload.clone(),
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
                            observation_batches.push((sequence.journal, evaluation_observations));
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
                            let campaign_precondition = ContentHash::from_bytes(&output.payload);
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
                                    &output,
                                    &route,
                                    response,
                                    opportunity.id(),
                                    frontier,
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
                    rate_bps.get(),
                    burst_bits.get(),
                    *initial_bits,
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
                action,
                opportunity,
                scenario_seed,
                topology,
                *good_to_bad,
                *bad_to_good,
                state_parameters,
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
                    topology,
                    action,
                    opportunity,
                    *disposition,
                    typed_reject.as_ref(),
                    rule,
                    state_machine,
                    transition_event,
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
                    topology,
                    action,
                    opportunity,
                    scenario_seed,
                    table_bound.get(),
                    flow_key,
                    state_machine,
                    transition_event,
                    overflow,
                    &mut typed_response,
                    resource_limits,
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
                    payload,
                    effects,
                    state,
                    pending_outputs,
                    topology,
                    action,
                    opportunity,
                    scenario_seed,
                    resources,
                    policy,
                    transmit_power_femtowatts.get(),
                    service_rate,
                    resource_limits,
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
                    effects,
                    state,
                    pending_outputs,
                    topology,
                    action,
                    opportunity,
                    capacity_bytes.get(),
                    u64::from(capacity_bundles.get()),
                    network_duration_ticks(expiry_nanos.get())?,
                    custody_policy,
                    route_contact_plan,
                    *priority,
                    max_visited_hops.get(),
                    &mut typed_response,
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
                    topology,
                    action,
                    opportunity,
                    selector,
                    mutation,
                    &mut forwarding_recipients,
                    resource_limits,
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
                    action,
                    opportunity,
                    scenario_seed,
                    topology,
                    state,
                    resource_limits,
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
            state,
            pending_outputs,
            effects,
            action,
            opportunity,
            scenario_seed,
            topology,
            payload,
            capacity_bytes.get(),
            u64::from(capacity_frames.get()),
            *discipline,
            discipline_parameters.as_ref(),
            *overflow,
            typed_error.as_ref(),
            &mut typed_response,
            service_rate,
            &service_curves,
            deferred_until,
            resource_limits,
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
        let release = apply_network_queue_policy(
            state,
            pending_outputs,
            effects,
            action,
            opportunity,
            scenario_seed,
            topology,
            payload,
            resource_limits.network_queue_bytes,
            resource_limits.network_queue_frames,
            crucible_engine::model::NetworkQueueDiscipline::Fifo,
            None,
            crucible_engine::model::NetworkQueueOverflow::TailDrop,
            None,
            &mut typed_response,
            effects.serialization_rate_cap_bps().or(base_rate_bps),
            &service_curves,
            deferred_until,
            resource_limits,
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
