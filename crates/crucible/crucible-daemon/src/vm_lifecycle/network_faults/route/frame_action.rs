//! Per-frame network fault effect execution across profile, link, contact, and RF actions.

use super::*;

/// Immutable admission context shared across one frame-level effect application.
#[derive(Clone, Copy)]
pub(in super::super) struct FrameActionContext<'a> {
    pub(in super::super) action: &'a ResolvedBindingAction,
    pub(in super::super) opportunity: &'a FaultOpportunity,
    pub(in super::super) scenario_seed: ContentHash,
    pub(in super::super) topology: &'a crucible_engine::model::WorldFaultTopology,
    pub(in super::super) resource_limits: FaultResourceLimits,
}

pub(in super::super) fn apply_network_frame_action_with_limits(
    payload: &mut Vec<u8>,
    effects: &mut crucible_engine::ResolvedNetworkFrameEffects,
    state: &mut NetworkEffectRuntimeState,
    context: FrameActionContext<'_>,
) -> Result<(), SchedulerError> {
    let FrameActionContext {
        action,
        opportunity,
        scenario_seed,
        topology,
        resource_limits,
    } = context;
    let EffectSpecification::Network(specification) = action.effect.specification() else {
        return Err(network_effect_application_error(
            action,
            "non-network effect reached the network adapter",
        ));
    };
    if matches!(
        action.mapping_output.as_ref(),
        crucible_engine::model::ResolvedMappingOutput::Hazard { fired: false, .. }
    ) {
        return Ok(());
    }
    let map_effect_error = |error: crucible_engine::ResolvedNetworkFrameEffectsError| {
        network_effect_application_error(action, &error.to_string())
    };
    match specification {
        NetworkEffectSpecification::Availability { .. } => {}
        NetworkEffectSpecification::ProfileDelta {
            latency_nanos,
            rate_cap_bps,
            loss_hazard,
            corruption_hazard,
            technology_metrics,
        } => {
            if let Some(latency_nanos) = latency_nanos {
                effects
                    .add_latency_delta(network_signed_duration_ticks(*latency_nanos)?)
                    .map_err(map_effect_error)?;
            }
            if let Some(rate_cap_bps) = rate_cap_bps {
                effects
                    .constrain_rate(rate_cap_bps.get())
                    .map_err(map_effect_error)?;
            }
            let input = if loss_hazard.is_some()
                || corruption_hazard.is_some()
                || technology_metrics.is_some()
            {
                Some(mapped_network_integer(action)?)
            } else {
                None
            };
            for (reference, axis) in [
                (loss_hazard.as_ref(), "profile-loss"),
                (corruption_hazard.as_ref(), "profile-corruption"),
            ] {
                if let Some(reference) = reference {
                    let probability = network_policy_lookup(
                        topology,
                        reference,
                        input.ok_or_else(|| {
                            network_effect_application_error(
                                action,
                                "profile lookup omitted its mapped input",
                            )
                        })?,
                    )?;
                    let probability = u32::try_from(probability)
                        .ok()
                        .and_then(|value| {
                            crucible_engine::model::ProbabilityMillionths::new(value).ok()
                        })
                        .ok_or_else(|| {
                            network_effect_application_error(
                                action,
                                "profile hazard lookup did not return probability millionths",
                            )
                        })?;
                    if probability_fires(
                        probability,
                        network_effect_draw(scenario_seed, opportunity, action, axis, 0),
                    ) {
                        effects.mark_drop();
                    }
                }
            }
            if let Some(reference) = technology_metrics {
                let latency = network_policy_lookup(
                    topology,
                    reference,
                    input.ok_or_else(|| {
                        network_effect_application_error(
                            action,
                            "technology metric lookup omitted its mapped input",
                        )
                    })?,
                )?;
                effects
                    .add_latency_delta(network_signed_duration_ticks(latency)?)
                    .map_err(map_effect_error)?;
            }
        }
        NetworkEffectSpecification::PropagationDelay {
            delay_nanos: Some(delay_nanos),
            distance_velocity_lookup: None,
        }
        | NetworkEffectSpecification::AccessDelay { delay_nanos, .. } => effects
            .add_delay(network_duration_ticks(delay_nanos.get())?)
            .map_err(map_effect_error)?,
        NetworkEffectSpecification::PropagationDelay {
            delay_nanos: None,
            distance_velocity_lookup: Some(reference),
        } => {
            let delay =
                network_policy_lookup(topology, reference, mapped_network_integer(action)?)?;
            let delay = u64::try_from(delay).map_err(|_error| {
                network_effect_application_error(
                    action,
                    "propagation lookup returned a negative delay",
                )
            })?;
            effects
                .add_delay(network_duration_ticks(delay)?)
                .map_err(map_effect_error)?;
        }
        NetworkEffectSpecification::Jitter {
            maximum_nanos,
            distribution: crucible_engine::model::NetworkDistribution::Uniform,
            distribution_lookup: None,
        } => {
            let draw = network_effect_draw(scenario_seed, opportunity, action, "jitter", 0);
            effects
                .add_delay(network_duration_ticks(uniform_inclusive(
                    draw,
                    maximum_nanos.get(),
                ))?)
                .map_err(map_effect_error)?;
        }
        NetworkEffectSpecification::Jitter {
            maximum_nanos,
            distribution:
                crucible_engine::model::NetworkDistribution::NormalLookup
                | crucible_engine::model::NetworkDistribution::ExponentialLookup,
            distribution_lookup: Some(reference),
        } => {
            let draw = network_effect_draw(scenario_seed, opportunity, action, "jitter", 0);
            let quantile = i64::from(u32::try_from(draw % 1_000_000).map_err(|_error| {
                network_effect_application_error(action, "jitter quantile conversion failed")
            })?);
            let sampled = network_policy_lookup(topology, reference, quantile)?;
            let sampled = u64::try_from(sampled).map_err(|_error| {
                network_effect_application_error(action, "jitter lookup returned a negative delay")
            })?;
            effects
                .add_delay(network_duration_ticks(sampled.min(maximum_nanos.get()))?)
                .map_err(map_effect_error)?;
        }
        NetworkEffectSpecification::FrameLoss {
            probability,
            outcome,
        } => {
            let drop = match (probability, outcome) {
                (Some(probability), None) => match action.mapping_output.as_ref() {
                    crucible_engine::model::ResolvedMappingOutput::Hazard { fired, .. } => *fired,
                    _ => probability_fires(
                        *probability,
                        network_effect_draw(scenario_seed, opportunity, action, "frame-loss", 0),
                    ),
                },
                (None, Some(crucible_engine::model::NetworkLossDecision::Drop)) => true,
                (None, Some(crucible_engine::model::NetworkLossDecision::Preserve)) => false,
                _ => {
                    return Err(network_effect_application_error(
                        action,
                        "frame-loss alternatives are not canonical",
                    ));
                }
            };
            if drop {
                effects.mark_drop();
            }
        }
        NetworkEffectSpecification::Duplicate {
            probability,
            gap_nanos,
            copies,
        } => {
            let duplicate = match action.mapping_output.as_ref() {
                crucible_engine::model::ResolvedMappingOutput::Hazard { fired, .. } => *fired,
                _ => probability_fires(
                    *probability,
                    network_effect_draw(scenario_seed, opportunity, action, "duplicate", 0),
                ),
            };
            if duplicate {
                reserve_network_resource(
                    "network_duplicates_per_frame_per_hop",
                    effects.duplicate_gaps_ticks().len(),
                    usize::try_from(copies.get()).map_err(|_| {
                        map_network_resource_limit(
                            FaultResourceLimitError::Representation {
                                field: "network_duplicates_per_frame_per_hop",
                                value: u64::MAX,
                            },
                            resource_limits,
                        )
                    })?,
                    resource_limits,
                )?;
                for copy in 1..=copies.get() {
                    let gap = gap_nanos.checked_mul(u64::from(copy)).ok_or_else(|| {
                        network_effect_application_error(action, "duplicate gap overflowed")
                    })?;
                    effects
                        .add_duplicate_gap(network_duration_ticks(gap)?)
                        .map_err(map_effect_error)?;
                }
            }
        }
        NetworkEffectSpecification::Reorder {
            window_nanos,
            selection,
        } => {
            let delay = match selection {
                crucible_engine::model::NetworkSelection::Oldest => 0,
                crucible_engine::model::NetworkSelection::Newest => window_nanos.get(),
                crucible_engine::model::NetworkSelection::KeyedUniform
                | crucible_engine::model::NetworkSelection::CanonicalOrder => uniform_inclusive(
                    network_effect_draw(scenario_seed, opportunity, action, "reorder", 0),
                    window_nanos.get(),
                ),
            };
            effects
                .add_delay(network_duration_ticks(delay)?)
                .map_err(map_effect_error)?;
        }
        NetworkEffectSpecification::PayloadTransform { mutation } => match mutation {
            crucible_engine::model::NetworkPayloadMutation::BitFlip {
                offset_bytes,
                length_bytes,
                mask,
            } => {
                let start = usize::try_from(*offset_bytes).map_err(|_error| {
                    network_effect_application_error(action, "payload offset exceeds host width")
                })?;
                let length = usize::try_from(length_bytes.get()).map_err(|_error| {
                    network_effect_application_error(action, "payload length exceeds host width")
                })?;
                let end = start.checked_add(length).ok_or_else(|| {
                    network_effect_application_error(action, "payload byte range overflowed")
                })?;
                let selected = payload.get_mut(start..end).ok_or_else(|| {
                    network_effect_application_error(
                        action,
                        "payload transform selected bytes outside the frame",
                    )
                })?;
                for byte in selected {
                    *byte ^= *mask;
                }
            }
            crucible_engine::model::NetworkPayloadMutation::Truncate { length_bytes } => {
                let length = usize::try_from(*length_bytes).map_err(|_error| {
                    network_effect_application_error(
                        action,
                        "payload truncation length exceeds host width",
                    )
                })?;
                payload.truncate(length);
            }
            crucible_engine::model::NetworkPayloadMutation::FieldMutation {
                field,
                replacement,
            } => {
                apply_network_field_mutation(payload, topology, field, replacement, action)?;
            }
            crucible_engine::model::NetworkPayloadMutation::UndetectedCorruption { transform } => {
                let bytes = network_byte_template(topology, transform, action)?;
                if bytes.is_empty() {
                    return Err(network_effect_application_error(
                        action,
                        "undetected corruption template is empty",
                    ));
                }
                for (index, byte) in payload.iter_mut().enumerate() {
                    *byte ^= bytes[index % bytes.len()];
                }
            }
        },
        NetworkEffectSpecification::DetectedFrameError {
            receiver_action: crucible_engine::model::DetectedFrameErrorAction::Corrected,
            ..
        } => {}
        NetworkEffectSpecification::DetectedFrameError {
            receiver_action: crucible_engine::model::DetectedFrameErrorAction::Drop,
            ..
        } => effects.mark_drop(),
        NetworkEffectSpecification::DetectedFrameError {
            receiver_action: crucible_engine::model::DetectedFrameErrorAction::Retry,
            retry_delay_nanos: Some(retry_delay_nanos),
            retry_attempts: Some(retry_attempts),
            retry_succeeds: Some(retry_succeeds),
            ..
        } => {
            reserve_network_resource_u64(
                "network_retries_per_frame_per_hop",
                0,
                u64::from(retry_attempts.get()),
                resource_limits,
            )?;
            let retry_delay = retry_delay_nanos
                .get()
                .checked_mul(u64::from(retry_attempts.get()))
                .ok_or_else(|| {
                    network_effect_application_error(action, "detected-error retries overflowed")
                })?;
            effects
                .add_delay(network_duration_ticks(retry_delay)?)
                .map_err(map_effect_error)?;
            if !retry_succeeds {
                effects.mark_drop();
            }
        }
        NetworkEffectSpecification::DetectedFrameError {
            receiver_action: crucible_engine::model::DetectedFrameErrorAction::LinkReset,
            reset_nanos: Some(reset_nanos),
            ..
        } => {
            state.boundary.activate_timed_outage(
                action,
                opportunity.coordinate().virtual_ticks,
                reset_nanos.get(),
            )?;
            effects.mark_drop();
        }
        NetworkEffectSpecification::DetectedFrameError { .. } => {
            return Err(network_effect_application_error(
                action,
                "detected-frame-error parameters contradicted admission",
            ));
        }
        NetworkEffectSpecification::Mtu { .. } => {
            return Err(network_effect_application_error(
                action,
                "MTU effects require the composed frame executor",
            ));
        }
        NetworkEffectSpecification::RecipientSubset {
            membership_version,
            drop_members,
            selection,
            retain_count,
        } => {
            apply_network_recipient_subset(
                effects,
                action,
                opportunity,
                scenario_seed,
                topology,
                NetworkRecipientSubsetPolicy {
                    membership_version,
                    drop_members: drop_members.as_ref(),
                    selection: selection.as_ref(),
                    retain_count: retain_count.as_ref(),
                },
            )?;
        }
        NetworkEffectSpecification::FirewallDisposition {
            action: crucible_engine::model::NetworkFirewallAction::Accept,
            ..
        } => {}
        NetworkEffectSpecification::FirewallDisposition {
            action: crucible_engine::model::NetworkFirewallAction::Drop,
            ..
        }
        | NetworkEffectSpecification::ForwardingMutation {
            mutation: crucible_engine::model::NetworkForwardingMutationKind::Blackhole,
            ..
        } => effects.mark_drop(),
        NetworkEffectSpecification::Contact {
            intervals,
            range_delay_lookup,
            ..
        } => {
            let contact_plan = intervals;
            let declaration = topology
                .network_policy_artifact(contact_plan)
                .ok_or_else(|| {
                    network_effect_application_error(action, "contact plan disappeared")
                })?;
            let crucible_engine::model::NetworkPolicyArtifactKind::ContactPlan {
                intervals: contact_intervals,
            } = &declaration.artifact
            else {
                return Err(network_effect_application_error(
                    action,
                    "contact plan changed type after admission",
                ));
            };
            let now = opportunity.coordinate().virtual_ticks;
            let OpportunityPayload::NetworkFrame {
                producer,
                destination,
                ..
            } = opportunity.payload()
            else {
                return Err(network_effect_application_error(
                    action,
                    "contact effect received a non-frame opportunity",
                ));
            };
            if contact_intervals.iter().any(|interval| {
                effects.contact_service_is_accounted(&network_contact_service_identity(
                    &NetworkContactServiceKey {
                        plan: contact_plan.clone(),
                        contact: interval.contact.clone(),
                        service_resource: interval.service_resource.clone(),
                        source: interval.source.clone(),
                        destination: interval.destination.clone(),
                        start_ticks: interval.start_ticks,
                        end_ticks: interval.end_ticks,
                    },
                ))
            }) {
                return Ok(());
            }
            let interval = contact_intervals.iter().find(|interval| {
                let open = interval
                    .acquisition_nanos
                    .checked_mul(crucible_engine::model::SIM_TICKS_PER_NS)
                    .and_then(|duration| interval.start_ticks.checked_add(duration));
                let teardown = interval
                    .teardown_nanos
                    .checked_mul(crucible_engine::model::SIM_TICKS_PER_NS)
                    .and_then(|duration| interval.end_ticks.checked_sub(duration));
                &interval.source == producer
                    && &interval.destination == destination
                    && open.is_some_and(|open| {
                        teardown.is_some_and(|teardown| open <= now && now < teardown)
                    })
            });
            let Some(interval) = interval else {
                effects.mark_drop();
                return Ok(());
            };
            let range = u64::try_from(mapped_network_service_input(
                action,
                "range",
                &crucible_engine::model::SignalShape {
                    value_type: crucible_engine::model::SignalValueType::U64,
                    unit: crucible_engine::model::SignalUnit::Millimetres,
                    scale_decimal_exponent: 0,
                },
            )?)
            .map_err(|_error| {
                network_effect_application_error(action, "contact range is negative")
            })?;
            if range < interval.minimum_range_mm || range > interval.maximum_range_mm {
                return Err(network_effect_application_error(
                    action,
                    "contact range lies outside the admitted interval bounds",
                ));
            }
            let delay = network_policy_lookup(
                topology,
                range_delay_lookup,
                i64::try_from(range).map_err(|_error| {
                    network_effect_application_error(action, "contact range exceeds i64")
                })?,
            )?;
            effects
                .add_delay(network_duration_ticks(u64::try_from(delay).map_err(
                    |_error| network_effect_application_error(action, "contact delay is negative"),
                )?)?)
                .map_err(map_effect_error)?;
            let contact_key = NetworkContactServiceKey {
                plan: contact_plan.clone(),
                contact: interval.contact.clone(),
                service_resource: interval.service_resource.clone(),
                source: producer.clone(),
                destination: destination.clone(),
                start_ticks: interval.start_ticks,
                end_ticks: interval.end_ticks,
            };
            let contact_identity = network_contact_service_identity(&contact_key);
            debug_assert!(!effects.contact_service_is_accounted(&contact_identity));
            let payload_bytes = u64::try_from(payload.len()).map_err(|_error| {
                network_effect_application_error(action, "contact frame size exceeds u64")
            })?;
            let Some((finish, reserved_identity)) = reserve_network_contact_service(
                state,
                topology,
                ContactServiceRequest {
                    plan: contact_plan,
                    interval,
                    producer,
                    destination,
                    now,
                    payload_bytes,
                    opportunity: opportunity.id(),
                },
                action,
                resource_limits,
            )?
            else {
                effects.mark_drop();
                return Ok(());
            };
            effects
                .add_delay(finish.checked_sub(now).ok_or_else(|| {
                    network_effect_application_error(action, "contact service regressed")
                })?)
                .map_err(map_effect_error)?;
            effects
                .mark_contact_service_accounted(reserved_identity)
                .map_err(map_effect_error)?;
        }
        NetworkEffectSpecification::RfChannel {
            transmit_power_femtowatts,
            receiver_noise_femtowatts,
            propagation_fields,
            sinr_transfer,
            ..
        } => {
            let distance = mapped_network_service_u64(
                action,
                "distance",
                &crucible_engine::model::SignalShape {
                    value_type: crucible_engine::model::SignalValueType::U64,
                    unit: crucible_engine::model::SignalUnit::Millimetres,
                    scale_decimal_exponent: 0,
                },
            )?;
            let orientation = mapped_network_service_input(
                action,
                "orientation",
                &crucible_engine::model::SignalShape {
                    value_type: crucible_engine::model::SignalValueType::I64,
                    unit: crucible_engine::model::SignalUnit::Millidegrees,
                    scale_decimal_exponent: 0,
                },
            )?;
            let propagation = topology
                .network_policy_artifact(propagation_fields)
                .ok_or_else(|| {
                    network_effect_application_error(action, "RF propagation policy disappeared")
                })?;
            let crucible_engine::model::NetworkPolicyArtifactKind::RfPropagation(propagation) =
                &propagation.artifact
            else {
                return Err(network_effect_application_error(
                    action,
                    "RF propagation policy changed type after admission",
                ));
            };
            let path_gain = lookup_network_integer_table(
                &propagation.path_gain_ratio,
                i64::try_from(distance).map_err(|_error| {
                    network_effect_application_error(action, "RF distance exceeds lookup width")
                })?,
                "rf.path_gain_ratio",
            )?;
            let antenna_gain = lookup_network_integer_table(
                &propagation.antenna_gain_ratio,
                orientation,
                "rf.antenna_gain_ratio",
            )?;
            let fading = mapped_network_service_u64(
                action,
                "fading",
                &crucible_engine::model::SignalShape {
                    value_type: crucible_engine::model::SignalValueType::U64,
                    unit: crucible_engine::model::SignalUnit::PartsPerMillion,
                    scale_decimal_exponent: 0,
                },
            )?;
            let path_gain = u64::try_from(path_gain).map_err(|_error| {
                network_effect_application_error(action, "RF path gain ratio is negative")
            })?;
            let antenna_gain = u64::try_from(antenna_gain).map_err(|_error| {
                network_effect_application_error(action, "RF antenna gain ratio is negative")
            })?;
            let signal = multiply_ratio_millionths(*transmit_power_femtowatts, path_gain, action)?;
            let signal = multiply_ratio_millionths(signal, antenna_gain, action)?;
            let signal = multiply_ratio_millionths(signal, fading, action)?;
            let interference = mapped_network_service_u64(
                action,
                "interference",
                &crucible_engine::model::SignalShape {
                    value_type: crucible_engine::model::SignalValueType::U64,
                    unit: crucible_engine::model::SignalUnit::Femtowatts,
                    scale_decimal_exponent: 0,
                },
            )?;
            let denominator = interference
                .checked_add(*receiver_noise_femtowatts)
                .ok_or_else(|| {
                    network_effect_application_error(action, "RF noise power overflowed")
                })?;
            if denominator == 0 {
                return Err(network_effect_application_error(
                    action,
                    "RF interference plus receiver noise must be positive",
                ));
            }
            let sinr = divide_ties_to_even(
                u128::from(signal).checked_mul(1_000_000).ok_or_else(|| {
                    network_effect_application_error(action, "RF SINR numerator overflowed")
                })?,
                u128::from(denominator),
            );
            let sinr = i64::try_from(sinr).map_err(|_error| {
                network_effect_application_error(action, "RF SINR exceeds transfer-table width")
            })?;
            let transfer = topology
                .network_policy_artifact(sinr_transfer)
                .ok_or_else(|| {
                    network_effect_application_error(action, "RF transfer policy disappeared")
                })?;
            let crucible_engine::model::NetworkPolicyArtifactKind::RfTransfer(transfer) =
                &transfer.artifact
            else {
                return Err(network_effect_application_error(
                    action,
                    "RF transfer policy changed type after admission",
                ));
            };
            let profile_index = transfer
                .profiles
                .partition_point(|profile| profile.minimum_sinr <= sinr)
                .checked_sub(1)
                .ok_or_else(|| {
                    network_effect_application_error(action, "RF SINR precedes every profile")
                })?;
            let profile = &transfer.profiles[profile_index];
            reserve_network_resource_u64(
                "network_retries_per_frame_per_hop",
                0,
                u64::from(profile.maximum_retries),
                resource_limits,
            )?;
            effects
                .constrain_rate(profile.rate_bps.get())
                .map_err(map_effect_error)?;
            for attempt in 0..=profile.maximum_retries {
                let ordinal = u64::from(attempt);
                let lost = probability_fires(
                    profile.loss,
                    network_effect_draw(scenario_seed, opportunity, action, "rf-loss", ordinal),
                );
                if lost {
                    if attempt == profile.maximum_retries {
                        effects.mark_drop();
                        break;
                    }
                    effects
                        .add_delay(network_duration_ticks(profile.retry_delay_nanos)?)
                        .map_err(map_effect_error)?;
                    continue;
                }
                let corrupted = probability_fires(
                    profile.corruption,
                    network_effect_draw(
                        scenario_seed,
                        opportunity,
                        action,
                        "rf-corruption",
                        ordinal,
                    ),
                );
                if !corrupted {
                    break;
                }
                match &profile.corruption_action {
                    crucible_engine::model::NetworkPolicyRfCorruption::Corrected => break,
                    crucible_engine::model::NetworkPolicyRfCorruption::Undetected { transform } => {
                        let bytes = network_byte_template(topology, transform, action)?;
                        if bytes.is_empty() {
                            return Err(network_effect_application_error(
                                action,
                                "RF undetected-corruption template is empty",
                            ));
                        }
                        for (index, byte) in payload.iter_mut().enumerate() {
                            *byte ^= bytes[index % bytes.len()];
                        }
                        break;
                    }
                    crucible_engine::model::NetworkPolicyRfCorruption::Detected => {
                        if attempt == profile.maximum_retries {
                            effects.mark_drop();
                            break;
                        }
                        effects
                            .add_delay(network_duration_ticks(profile.retry_delay_nanos)?)
                            .map_err(map_effect_error)?;
                    }
                }
            }
        }
        NetworkEffectSpecification::SharedMedium { .. } => {
            return Err(network_effect_application_error(
                action,
                "shared-medium effect bypassed its joint state executor",
            ));
        }
        NetworkEffectSpecification::Flap { .. }
        | NetworkEffectSpecification::NegotiatedMode { .. }
        | NetworkEffectSpecification::PropagationDelay { .. }
        | NetworkEffectSpecification::Jitter { .. }
        | NetworkEffectSpecification::ServiceCurve { .. }
        | NetworkEffectSpecification::TokenBucket { .. }
        | NetworkEffectSpecification::QueuePolicy { .. }
        | NetworkEffectSpecification::BurstErrorState { .. }
        | NetworkEffectSpecification::PauseBackpressure { .. }
        | NetworkEffectSpecification::ForwarderLifecycle { .. }
        | NetworkEffectSpecification::ForwardingMutation { .. }
        | NetworkEffectSpecification::RouteTransition { .. }
        | NetworkEffectSpecification::ControlPlaneService { .. }
        | NetworkEffectSpecification::FirewallDisposition { .. }
        | NetworkEffectSpecification::ConnectionState { .. }
        | NetworkEffectSpecification::Association { .. }
        | NetworkEffectSpecification::ControlResultTransform { .. }
        | NetworkEffectSpecification::CustodyQueue { .. } => {
            return Err(network_effect_application_error(
                action,
                "effect requires network phase state that is not yet present",
            ));
        }
    }
    Ok(())
}

pub(in super::super) trait NetworkEffectContext {
    fn binding(&self) -> &FaultObjectId;
    fn effect_kind(&self) -> crucible_engine::model::EffectKind;
}

impl NetworkEffectContext for ResolvedBindingAction {
    fn binding(&self) -> &FaultObjectId {
        &self.binding
    }

    fn effect_kind(&self) -> crucible_engine::model::EffectKind {
        self.effect.kind()
    }
}

impl NetworkEffectContext for NetworkEffectStateKey {
    fn binding(&self) -> &FaultObjectId {
        &self.binding
    }

    fn effect_kind(&self) -> crucible_engine::model::EffectKind {
        self.effect
    }
}

#[cfg(test)]
pub(in super::super) fn apply_network_frame_action(
    payload: &mut Vec<u8>,
    effects: &mut crucible_engine::ResolvedNetworkFrameEffects,
    action: &ResolvedBindingAction,
    opportunity: &FaultOpportunity,
    scenario_seed: ContentHash,
    topology: &crucible_engine::model::WorldFaultTopology,
    state: &mut NetworkEffectRuntimeState,
) -> Result<(), SchedulerError> {
    apply_network_frame_action_with_limits(
        payload,
        effects,
        state,
        FrameActionContext {
            action,
            opportunity,
            scenario_seed,
            topology,
            resource_limits: FaultResourceLimits::default(),
        },
    )
}
