//! Network effect policy-reference validation against a scenario [`World`].
//!
//! Verifies that every network effect binding references declared world
//! paths, VM nodes, attachments, media, service inputs, and policy artifacts
//! compatible with the resolved targets.

use std::collections::BTreeSet;

use crate::model::{
    NetworkPolicyArtifactClass as Class, NetworkPolicyArtifactKind, NetworkPolicyRfCorruption,
};

use super::super::*;
use super::PolicyRefValidator;

impl PolicyRefValidator<'_> {
    pub(super) fn validate_network_effect_policy_references(
        &self,
    ) -> Result<(), FaultSignalAuthoringError> {
        let EffectSpecification::Network(specification) = self.binding.effect().specification()
        else {
            return Ok(());
        };
        let topology = self.topology();

        match specification {
            NetworkEffectSpecification::ProfileDelta {
                loss_hazard,
                corruption_hazard,
                technology_metrics,
                ..
            } => {
                for (reference, field) in [
                    (loss_hazard.as_ref(), "loss_hazard"),
                    (corruption_hazard.as_ref(), "corruption_hazard"),
                    (technology_metrics.as_ref(), "technology_metrics"),
                ] {
                    if let Some(reference) = reference {
                        self.require_network(reference, Class::IntegerLookup, field)?;
                    }
                }
            }
            NetworkEffectSpecification::PropagationDelay {
                distance_velocity_lookup: Some(reference),
                ..
            } => {
                self.require_network(reference, Class::IntegerLookup, "distance_velocity_lookup")?;
            }
            NetworkEffectSpecification::Jitter {
                distribution_lookup: Some(reference),
                ..
            } => {
                self.require_network(reference, Class::IntegerLookup, "distribution_lookup")?;
            }
            NetworkEffectSpecification::QueuePolicy {
                discipline,
                discipline_parameters,
                typed_error,
                ..
            } => {
                if let Some(reference) = discipline_parameters {
                    let declaration = self.require_network(
                        reference,
                        Class::QueueDiscipline,
                        "discipline_parameters",
                    )?;
                    let NetworkPolicyArtifactKind::QueueDiscipline(parameters) =
                        &declaration.artifact
                    else {
                        return Err(self.network_err(
                            reference.as_str(),
                            "discipline_parameters",
                            "queue_discipline",
                            Some(declaration.artifact.class().as_str()),
                        ));
                    };
                    let class_discipline = matches!(
                        discipline,
                        NetworkQueueDiscipline::StrictPriority
                            | NetworkQueueDiscipline::WeightedRoundRobin
                            | NetworkQueueDiscipline::DeficitRoundRobin
                    );
                    if class_discipline == parameters.classes.is_empty()
                        || matches!(discipline, NetworkQueueDiscipline::Red)
                            && !parameters.classes.is_empty()
                    {
                        return Err(self.network_err(
                            reference.as_str(),
                            "discipline_parameters.classes",
                            if class_discipline {
                                "nonempty queue classes"
                            } else {
                                "no queue classes"
                            },
                            Some(if parameters.classes.is_empty() {
                                "empty"
                            } else {
                                "nonempty"
                            }),
                        ));
                    }
                    for class in &parameters.classes {
                        self.require_network(
                            &class.selector,
                            Class::PacketSelector,
                            "queue_class.selector",
                        )?;
                    }
                }
                if let Some(reference) = typed_error {
                    self.require_network(reference, Class::TypedResponse, "typed_error")?;
                }
            }
            NetworkEffectSpecification::BurstErrorState {
                state_parameters, ..
            } => {
                let declaration = self.require_network(
                    state_parameters,
                    Class::ErrorStateTable,
                    "state_parameters",
                )?;
                if let NetworkPolicyArtifactKind::ErrorStateTable { states, .. } =
                    &declaration.artifact
                {
                    if states.len() != 2 {
                        return Err(self.network_err(
                            state_parameters.as_str(),
                            "state_parameters",
                            "two-state error_state_table",
                            Some("error_state_table"),
                        ));
                    }
                    for state in states {
                        if let Some(transform) = &state.corruption_transform {
                            self.require_network(
                                transform,
                                Class::ByteTemplate,
                                "error_state.corruption_transform",
                            )?;
                        }
                    }
                }
            }
            NetworkEffectSpecification::PayloadTransform { mutation } => match mutation {
                NetworkPayloadMutation::FieldMutation { field, replacement } => {
                    self.require_network(field, Class::PacketSelector, "field")?;
                    self.require_network(replacement, Class::ByteTemplate, "replacement")?;
                }
                NetworkPayloadMutation::UndetectedCorruption { transform } => {
                    self.require_nonempty_byte_template(transform, "transform")?;
                }
                NetworkPayloadMutation::BitFlip { .. }
                | NetworkPayloadMutation::Truncate { .. } => {}
            },
            NetworkEffectSpecification::Mtu {
                typed_error: Some(reference),
                ..
            } => {
                self.require_network(reference, Class::TypedResponse, "typed_error")?;
            }
            NetworkEffectSpecification::ForwardingMutation { selector, mutation } => {
                self.require_network(selector, Class::PacketSelector, "selector")?;
                match mutation {
                    NetworkForwardingMutationKind::WrongPort { recipient } => {
                        self.require_vm(recipient, "recipient")?;
                    }
                    NetworkForwardingMutationKind::Flood { recipients } => {
                        for recipient in recipients.as_slice() {
                            self.require_vm(recipient, "recipients")?;
                        }
                    }
                    NetworkForwardingMutationKind::Loop { next_hop, .. } => {
                        self.require_vm(next_hop, "next_hop")?;
                    }
                    NetworkForwardingMutationKind::StaleAge {
                        expired: NetworkStaleEntryDisposition::Flood { recipients },
                        ..
                    } => {
                        for recipient in recipients.as_slice() {
                            self.require_vm(recipient, "expired.recipients")?;
                        }
                    }
                    NetworkForwardingMutationKind::Blackhole
                    | NetworkForwardingMutationKind::StaleAge { .. } => {}
                }
            }
            NetworkEffectSpecification::RouteTransition {
                old_route,
                new_route,
                convergence_events,
                ..
            } => {
                self.require_network_path(old_route, "old_route")?;
                self.require_network_path(new_route, "new_route")?;
                self.require_network(
                    convergence_events,
                    Class::StateMachine,
                    "convergence_events",
                )?;
            }
            NetworkEffectSpecification::ControlPlaneService {
                service_curve,
                overflow_policy,
                ..
            } => {
                self.require_network(service_curve, Class::ServiceCurve, "service_curve")?;
                self.require_network(overflow_policy, Class::Overflow, "overflow_policy")?;
                self.require_overflow_typed_error(
                    overflow_policy,
                    Class::ControlResult,
                    "overflow_policy.typed_error",
                )?;
            }
            NetworkEffectSpecification::FirewallDisposition {
                typed_reject,
                rule,
                state_machine: machine,
                transition_event,
                ..
            } => {
                self.require_network(rule, Class::PacketSelector, "rule")?;
                self.require_exhaustive_event(machine, transition_event, "state_machine")?;
                if let Some(reference) = typed_reject {
                    self.require_network(reference, Class::TypedResponse, "typed_reject")?;
                }
            }
            NetworkEffectSpecification::ConnectionState {
                flow_key,
                state_machine: machine,
                transition_event,
                overflow,
                ..
            } => {
                self.require_network(flow_key, Class::PacketKey, "flow_key")?;
                self.require_exhaustive_event(machine, transition_event, "state_machine")?;
                if let NetworkConnectionOverflow::TypedError { response } = overflow {
                    self.require_network(response, Class::TypedResponse, "overflow.response")?;
                }
            }
            NetworkEffectSpecification::SharedMedium {
                resources, policy, ..
            } => {
                self.require_network(policy, Class::MediumAccess, "policy")?;
                let invalid_medium =
                    |field| FaultSignalAuthoringError::InvalidNetworkMediumContract {
                        binding: self.binding.id().as_str().to_owned(),
                        field,
                    };
                let actual_participants = resources
                    .as_slice()
                    .iter()
                    .map(FaultObjectId::as_str)
                    .collect::<BTreeSet<_>>();
                for target in self.binding.selector().resolved().targets() {
                    let ResolvedFaultTarget::NetworkMedium { medium, resource } = target else {
                        return Err(invalid_medium("target"));
                    };
                    let declaration = topology
                        .network_media
                        .iter()
                        .find(|candidate| candidate.id.as_str() == medium.as_str())
                        .ok_or_else(|| invalid_medium("medium"))?;
                    if declaration.access_policy.as_str() != policy.as_str()
                        || !declaration
                            .resources
                            .iter()
                            .any(|candidate| candidate.as_str() == resource.as_str())
                    {
                        return Err(invalid_medium("policy_or_channel"));
                    }
                    let attached_interfaces = topology
                        .network_segments
                        .iter()
                        .filter(|segment| {
                            segment.medium.as_ref().is_some_and(|candidate| {
                                candidate.as_str() == declaration.id.as_str()
                            })
                        })
                        .flat_map(|segment| [&segment.interface_a, &segment.interface_b])
                        .collect::<BTreeSet<_>>();
                    let expected_participants = topology
                        .network_interfaces
                        .iter()
                        .filter(|interface| attached_interfaces.contains(&interface.id))
                        .map(|interface| interface.endpoint.as_str())
                        .collect::<BTreeSet<_>>();
                    if expected_participants.is_empty()
                        || actual_participants != expected_participants
                    {
                        return Err(invalid_medium("participants"));
                    }
                }
            }
            NetworkEffectSpecification::RfChannel {
                propagation_fields,
                sinr_transfer,
                ..
            } => {
                let inputs = vec![
                    service_profile_input(
                        "distance",
                        SignalValueType::U64,
                        SignalUnit::Millimetres,
                    )?,
                    service_profile_input(
                        "orientation",
                        SignalValueType::I64,
                        SignalUnit::Millidegrees,
                    )?,
                    service_profile_input(
                        "interference",
                        SignalValueType::U64,
                        SignalUnit::Femtowatts,
                    )?,
                    service_profile_input(
                        "fading",
                        SignalValueType::U64,
                        SignalUnit::PartsPerMillion,
                    )?,
                ];
                self.require_service_inputs("rf_channel", inputs)?;
                self.require_network(
                    propagation_fields,
                    Class::RfPropagation,
                    "propagation_fields",
                )?;
                let declaration =
                    self.require_network(sinr_transfer, Class::RfTransfer, "sinr_transfer")?;
                if let NetworkPolicyArtifactKind::RfTransfer(transfer) = &declaration.artifact {
                    for profile in &transfer.profiles {
                        if let NetworkPolicyRfCorruption::Undetected { transform } =
                            &profile.corruption_action
                        {
                            self.require_nonempty_byte_template(
                                transform,
                                "sinr_transfer.corruption_action.transform",
                            )?;
                        }
                    }
                }
            }
            NetworkEffectSpecification::Association { policy } => {
                let declaration = self.require_network(policy, Class::Association, "policy")?;
                if let NetworkPolicyArtifactKind::Association(association_policy) =
                    &declaration.artifact
                {
                    let mut declared = association_policy
                        .candidates
                        .iter()
                        .map(|candidate| candidate.candidate.clone())
                        .collect::<Vec<_>>();
                    declared.sort();
                    declared.dedup();
                    let mismatched_target = self
                        .binding
                        .selector()
                        .resolved()
                        .targets()
                        .iter()
                        .any(|target| {
                            let ResolvedFaultTarget::NetworkAttachment { attachment, .. } = target
                            else {
                                return true;
                            };
                            let Some(attachment) = topology
                                .network_attachments
                                .iter()
                                .find(|candidate| candidate.id.as_str() == attachment.as_str())
                            else {
                                return true;
                            };
                            attachment.candidates.len() != declared.len()
                                || attachment
                                    .candidates
                                    .iter()
                                    .map(SignalId::as_str)
                                    .ne(declared.iter().map(FaultObjectId::as_str))
                        });
                    if mismatched_target {
                        return Err(self.network_err(
                            policy.as_str(),
                            "policy.candidates",
                            "exact World attachment candidate set",
                            Some("different candidate set"),
                        ));
                    }
                }
            }
            NetworkEffectSpecification::ControlResultTransform {
                technology,
                operations,
                kind,
                result,
            } => {
                if self
                    .binding
                    .opportunity_filter()
                    .is_none_or(|filter| filter.operations != *operations)
                {
                    return Err(self.network_err(
                        technology.as_str(),
                        "opportunity_filter.operations",
                        "exact control-result transform operation set",
                        Some("different or absent operation set"),
                    ));
                }
                let result_schema = if let Some(result) = result {
                    let artifact = self.require_network(result, Class::ControlResult, "result")?;
                    match &artifact.artifact {
                        NetworkPolicyArtifactKind::ControlResult { schema, .. } => {
                            Some(schema.as_str())
                        }
                        _ => None,
                    }
                } else {
                    None
                };
                for target in self.binding.selector().resolved().targets() {
                    let (expected_technology, allowed_operations, replacement_schema) = match target
                    {
                        ResolvedFaultTarget::NetworkPath { .. } => (
                            "network-routing-v1",
                            &[FaultOperation::NetworkRoute][..],
                            "network-route-id-v1",
                        ),
                        ResolvedFaultTarget::NetworkAttachment { attachment, .. } => {
                            let attachment = topology
                                .network_attachments
                                .iter()
                                .find(|candidate| candidate.id.as_str() == attachment.as_str())
                                .ok_or_else(|| {
                                    self.network_err(
                                        attachment.as_str(),
                                        "target.attachment",
                                        "declared network attachment",
                                        None,
                                    )
                                })?;
                            (
                                attachment.technology.as_str(),
                                &[
                                    FaultOperation::NetworkAssociate,
                                    FaultOperation::NetworkHandoff,
                                ][..],
                                "network-association-inputs-i64-v1",
                            )
                        }
                        ResolvedFaultTarget::NetworkForwarder { .. } => (
                            "network-forwarder-v1",
                            &[FaultOperation::NetworkChange][..],
                            "network-forwarder-state-v1",
                        ),
                        ResolvedFaultTarget::NetworkContact { .. } => (
                            "network-contact-v1",
                            &[
                                FaultOperation::NetworkAcquire,
                                FaultOperation::NetworkTeardown,
                            ][..],
                            "network-contact-plan-v1",
                        ),
                        _ => {
                            return Err(self.network_err(
                                technology.as_str(),
                                "target",
                                "network control target",
                                Some("different target kind"),
                            ));
                        }
                    };
                    let operations_valid = operations
                        .as_slice()
                        .iter()
                        .all(|operation| allowed_operations.contains(operation));
                    let schema_valid = match kind {
                        NetworkControlResultKind::Drop | NetworkControlResultKind::Stale => {
                            result_schema.is_none()
                        }
                        NetworkControlResultKind::Bias => {
                            matches!(target, ResolvedFaultTarget::NetworkAttachment { .. })
                                && result_schema == Some("network-score-bias-i64-v1")
                        }
                        NetworkControlResultKind::Replace => {
                            result_schema == Some(replacement_schema)
                        }
                        NetworkControlResultKind::Error => {
                            result_schema == Some("network-control-error-v1")
                        }
                    };
                    if technology.as_str() != expected_technology
                        || !operations_valid
                        || !schema_valid
                    {
                        return Err(self.network_err(
                            technology.as_str(),
                            "technology/operations/result",
                            "target-specific control technology, operations, and result schema",
                            Some("incompatible control transform contract"),
                        ));
                    }
                }
            }
            NetworkEffectSpecification::RecipientSubset {
                membership_version,
                drop_members,
                retain_count,
                ..
            } => {
                let declaration = self.require_network(
                    membership_version,
                    Class::RecipientMembership,
                    "membership_version",
                )?;
                if let NetworkPolicyArtifactKind::RecipientMembership { members } =
                    &declaration.artifact
                {
                    let invalid_drop = drop_members.as_ref().is_some_and(|dropped| {
                        dropped.as_slice().iter().any(|member| {
                            members
                                .binary_search_by(|candidate| candidate.member.cmp(member))
                                .is_err()
                        })
                    });
                    let invalid_retain = retain_count.as_ref().is_some_and(|count| {
                        usize::try_from(count.get())
                            .map_or(true, |count| count > members.as_slice().len())
                    });
                    if invalid_drop || invalid_retain {
                        return Err(self.network_err(
                            declaration.id.as_str(),
                            "recipient_subset",
                            "drop subset and retain count within membership",
                            Some("out-of-membership selection"),
                        ));
                    }
                }
            }
            NetworkEffectSpecification::Contact {
                intervals,
                range_delay_lookup,
                beams,
                gateways,
            } => {
                self.require_service_inputs(
                    "contact",
                    vec![service_profile_input(
                        "range",
                        SignalValueType::U64,
                        SignalUnit::Millimetres,
                    )?],
                )?;
                let declaration =
                    self.require_network(intervals, Class::ContactPlan, "intervals")?;
                self.require_network(
                    range_delay_lookup,
                    Class::IntegerLookup,
                    "range_delay_lookup",
                )?;
                if let NetworkPolicyArtifactKind::ContactPlan { intervals } = &declaration.artifact
                    && intervals.iter().any(|interval| {
                        beams.as_slice().binary_search(&interval.beam).is_err()
                            || gateways
                                .as_slice()
                                .binary_search(&interval.gateway)
                                .is_err()
                    })
                {
                    return Err(self.network_err(
                        declaration.id.as_str(),
                        "intervals.beam/gateway",
                        "members of the effect beam and gateway sets",
                        Some("undeclared contact member"),
                    ));
                }
            }
            NetworkEffectSpecification::CustodyQueue {
                custody_policy,
                route_contact_plan,
                ..
            } => {
                self.require_network(custody_policy, Class::Overflow, "custody_policy")?;
                self.require_network(route_contact_plan, Class::ContactPlan, "route_contact_plan")?;
                self.require_overflow_typed_error(
                    custody_policy,
                    Class::TypedResponse,
                    "custody_policy.typed_error",
                )?;
            }
            NetworkEffectSpecification::Availability { .. }
            | NetworkEffectSpecification::Flap { .. }
            | NetworkEffectSpecification::NegotiatedMode { .. }
            | NetworkEffectSpecification::PropagationDelay { .. }
            | NetworkEffectSpecification::AccessDelay { .. }
            | NetworkEffectSpecification::Jitter { .. }
            | NetworkEffectSpecification::ServiceCurve { .. }
            | NetworkEffectSpecification::TokenBucket { .. }
            | NetworkEffectSpecification::FrameLoss { .. }
            | NetworkEffectSpecification::Duplicate { .. }
            | NetworkEffectSpecification::Reorder { .. }
            | NetworkEffectSpecification::DetectedFrameError { .. }
            | NetworkEffectSpecification::Mtu { .. }
            | NetworkEffectSpecification::PauseBackpressure { .. }
            | NetworkEffectSpecification::ForwarderLifecycle { .. } => {}
        }
        Ok(())
    }

    fn require_service_inputs(
        &self,
        effect: &'static str,
        expected: Vec<ServiceProfileInput>,
    ) -> Result<(), FaultSignalAuthoringError> {
        let actual = self
            .binding
            .service_declaration()
            .map(|declaration| declaration.inputs.clone());
        if actual.as_ref() == Some(&expected) {
            return Ok(());
        }
        Err(FaultSignalAuthoringError::InvalidNetworkServiceInputs {
            binding: self.binding.id().as_str().to_owned(),
            effect,
            expected,
            actual,
        })
    }

    fn require_network_path(
        &self,
        reference: &FaultObjectId,
        field: &'static str,
    ) -> Result<(), FaultSignalAuthoringError> {
        if self
            .topology()
            .network_paths
            .iter()
            .any(|path| path.id.as_str() == reference.as_str())
        {
            return Ok(());
        }
        Err(self.network_err(reference.as_str(), field, "world network path", None))
    }

    fn require_vm(
        &self,
        reference: &FaultObjectId,
        field: &'static str,
    ) -> Result<(), FaultSignalAuthoringError> {
        if self
            .world
            .vm_nodes()
            .iter()
            .any(|node| node.id.name == reference.as_str())
        {
            return Ok(());
        }
        Err(self.network_err(reference.as_str(), field, "world VM node", None))
    }

    fn require_nonempty_byte_template(
        &self,
        transform: &FaultObjectId,
        field: &'static str,
    ) -> Result<(), FaultSignalAuthoringError> {
        let declaration = self.require_network(transform, Class::ByteTemplate, field)?;
        let nonempty = matches!(
            &declaration.artifact,
            NetworkPolicyArtifactKind::ByteTemplate { bytes } if !bytes.is_empty()
        );
        if nonempty {
            return Ok(());
        }
        Err(self.network_err(
            transform.as_str(),
            field,
            "nonempty byte_template",
            Some("empty byte_template"),
        ))
    }

    fn require_exhaustive_event(
        &self,
        machine: &FaultObjectId,
        event: &FaultObjectId,
        field: &'static str,
    ) -> Result<(), FaultSignalAuthoringError> {
        let declaration = self.require_network(machine, Class::StateMachine, field)?;
        let NetworkPolicyArtifactKind::StateMachine {
            states,
            transitions,
            ..
        } = &declaration.artifact
        else {
            return Err(self.network_err(
                machine.as_str(),
                field,
                "state_machine",
                Some(declaration.artifact.class().as_str()),
            ));
        };
        if states.iter().all(|state| {
            transitions
                .iter()
                .filter(|edge| {
                    &edge.from == state
                        && &edge.event == event
                        && edge.traffic_policy == NetworkInFlightPolicy::Preserve
                })
                .count()
                == 1
        }) {
            return Ok(());
        }
        Err(self.network_err(
            machine.as_str(),
            field,
            format!("one `{event}` transition with preserve traffic policy from every state"),
            Some("non-exhaustive state machine"),
        ))
    }

    fn require_overflow_typed_error(
        &self,
        overflow: &FaultObjectId,
        expected: Class,
        field: &'static str,
    ) -> Result<(), FaultSignalAuthoringError> {
        require_overflow_typed_error(self.topology(), self.binding, overflow, expected, field)
    }
}

pub(super) fn require_overflow_typed_error(
    topology: &crate::model::WorldFaultTopology,
    binding: &FaultBinding,
    overflow: &FaultObjectId,
    expected: Class,
    field: &'static str,
) -> Result<(), FaultSignalAuthoringError> {
    let err = |reference: &FaultObjectId, expected_str: &'static str, actual| {
        FaultSignalAuthoringError::InvalidNetworkPolicyReference {
            binding: binding.id().as_str().to_owned(),
            reference: reference.as_str().to_owned(),
            field,
            expected: String::from(expected_str),
            actual,
        }
    };
    let declaration = topology
        .network_policy_artifact(overflow)
        .ok_or_else(|| err(overflow, "overflow", None))?;
    let NetworkPolicyArtifactKind::Overflow { typed_error, .. } = &declaration.artifact else {
        return Ok(());
    };
    let Some(typed_error) = typed_error else {
        return Ok(());
    };
    let actual = topology
        .network_policy_artifact(typed_error)
        .map(|result| result.artifact.class());
    if actual == Some(expected) {
        return Ok(());
    }
    Err(err(
        typed_error,
        expected.as_str(),
        actual.map(Class::as_str),
    ))
}

fn service_profile_input(
    role: &str,
    value_type: SignalValueType,
    unit: SignalUnit,
) -> Result<ServiceProfileInput, FaultSignalAuthoringError> {
    Ok(ServiceProfileInput {
        role: FaultObjectId::parse(role).map_err(|_error| {
            FaultSignalAuthoringError::InvalidField("service_profile.inputs.role")
        })?,
        shape: SignalShape {
            value_type,
            unit,
            scale_decimal_exponent: 0,
        },
    })
}
