//! Trigger action formatting, application helpers, and world network-link instantiation.

use super::*;

pub(in crate::scheduler) fn trigger_action_application_material(
    application: &TriggerActionApplication,
) -> String {
    let mut lines = Vec::new();
    lines.push(format!("trigger_action_sequence={}", application.sequence));
    lines.push(format!("event_len={}", application.event.name.len()));
    lines.push(format!("event={}", application.event.name));
    lines.push(format!("applied_at_ticks={}", application.at.ticks));
    lines.push(format!("path_len={}", application.path.len()));
    for (depth, index) in application.path.iter().enumerate() {
        lines.push(format!("path.{depth}={index}"));
    }
    lines.push(trigger_action_material("action", &application.action));
    lines.join("\n")
}

pub(in crate::scheduler) fn trigger_firing_material(firing: &EventFiring) -> String {
    let mut lines = Vec::new();
    lines.push(format!("event_len={}", firing.event().name.len()));
    lines.push(format!("event={}", firing.event().name));
    lines.push(format!("fired_at_ticks={}", firing.at().ticks));
    lines.push(format!(
        "condition_summary_len={}",
        firing.condition_summary().len()
    ));
    lines.push(format!("condition_summary={}", firing.condition_summary()));
    lines.push(trigger_action_material("action", firing.action()));
    lines.join("\n")
}

pub(in crate::scheduler) fn trigger_action_material(prefix: &str, action: &Action) -> String {
    let mut lines = Vec::new();
    match action {
        Action::ArmTimer { name, after } => {
            lines.push(format!("{prefix}.kind=arm-timer"));
            lines.push(trigger_timer_material(&format!("{prefix}.timer"), name));
            lines.push(format!("{prefix}.after_ticks={}", after.ticks));
        }
        Action::CancelTimer { name } => {
            lines.push(format!("{prefix}.kind=cancel-timer"));
            lines.push(trigger_timer_material(&format!("{prefix}.timer"), name));
        }
        Action::StartNode { node } => {
            lines.push(format!("{prefix}.kind=start-node"));
            lines.push(trigger_node_material(&format!("{prefix}.node"), node));
        }
        Action::StopNode { node } => {
            lines.push(format!("{prefix}.kind=stop-node"));
            lines.push(trigger_node_material(&format!("{prefix}.node"), node));
        }
        Action::CreateSavepoint { label } => {
            lines.push(format!("{prefix}.kind=create-savepoint"));
            lines.push(trigger_optional_label_material(
                &format!("{prefix}.label"),
                label,
            ));
        }
        Action::Fork { label } => {
            lines.push(format!("{prefix}.kind=fork"));
            lines.push(trigger_optional_label_material(
                &format!("{prefix}.label"),
                label,
            ));
        }
        Action::Pass => {
            lines.push(format!("{prefix}.kind=pass"));
        }
        Action::Fail { reason } => {
            lines.push(format!("{prefix}.kind=fail"));
            lines.push(format!("{prefix}.reason_len={}", reason.len()));
            lines.push(format!("{prefix}.reason={reason}"));
        }
        Action::Log { level, message } => {
            lines.push(format!("{prefix}.kind=log"));
            lines.push(format!(
                "{prefix}.level={}",
                trigger_log_level_label(*level)
            ));
            lines.push(format!("{prefix}.message_len={}", message.len()));
            lines.push(format!("{prefix}.message={message}"));
        }
        Action::Group(actions) => {
            lines.push(format!("{prefix}.kind=group"));
            lines.push(format!("{prefix}.actions={}", actions.len()));
            for (index, action) in actions.iter().enumerate() {
                lines.push(trigger_action_material(
                    &format!("{prefix}.action.{index}"),
                    action,
                ));
            }
        }
    }
    lines.join("\n")
}

pub(in crate::scheduler) fn trigger_node_material(prefix: &str, node: &NodeId) -> String {
    format!("{prefix}.len={}\n{prefix}={}", node.name.len(), node.name)
}

pub(in crate::scheduler) fn trigger_timer_material(prefix: &str, timer: &TimerId) -> String {
    format!("{prefix}.len={}\n{prefix}={}", timer.name.len(), timer.name)
}

pub(in crate::scheduler) fn trigger_optional_label_material(
    prefix: &str,
    label: &Option<String>,
) -> String {
    match label {
        Some(label) => format!(
            "{prefix}.present=true\n{prefix}.len={}\n{prefix}={label}",
            label.len()
        ),
        None => format!("{prefix}.present=false"),
    }
}

pub(in crate::scheduler) fn trigger_log_level_label(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Debug => "debug",
        LogLevel::Info => "info",
        LogLevel::Warn => "warn",
        LogLevel::Error => "error",
    }
}

pub(in crate::scheduler) fn scheduler_link_id_for_nodes(left: &NodeId, right: &NodeId) -> LinkId {
    LinkId::for_endpoints(left, right)
}

pub(in crate::scheduler) fn instantiate_world_network_links(
    world: &World,
) -> Result<
    BTreeMap<(LinkId, NetworkLinkDirection), WorldNetworkLinkRuntime>,
    SchedulerWorldInstantiationError,
> {
    let mut links = BTreeMap::new();
    for (index, definition) in world.links().iter().enumerate() {
        let canonical_id =
            scheduler_link_id_for_nodes(definition.endpoints().0, definition.endpoints().1);
        for (direction_index, direction) in [
            NetworkLinkDirection::EndpointAToEndpointB,
            NetworkLinkDirection::EndpointBToEndpointA,
        ]
        .into_iter()
        .enumerate()
        {
            let physical_index = index
                .checked_mul(2)
                .and_then(|value| value.checked_add(direction_index))
                .ok_or(SchedulerWorldInstantiationError::TooManyNetworkLinks { count: index })?;
            let source_node = u32::try_from(physical_index).map_err(|_| {
                SchedulerWorldInstantiationError::TooManyNetworkLinks {
                    count: physical_index,
                }
            })?;
            let base_faults = world_link_base_faults(definition).ok_or_else(|| {
                SchedulerWorldInstantiationError::NetworkTimingOverflow {
                    link: canonical_id.clone(),
                    direction,
                }
            })?;
            let minimum_latency = definition
                .latency()
                .ticks
                .saturating_sub(definition.jitter().ticks);
            let link = crucible_device::NetLink::new(
                source_node,
                minimum_latency,
                MIN_LINK_LATENCY.ticks,
                base_faults.clone(),
            )
            .map_err(|source| SchedulerWorldInstantiationError::Network {
                link: canonical_id.clone(),
                direction,
                source,
            })?;
            links.insert(
                (canonical_id.clone(), direction),
                WorldNetworkLinkRuntime {
                    canonical_id: canonical_id.clone(),
                    endpoint_a: definition.endpoints().0.clone(),
                    endpoint_b: definition.endpoints().1.clone(),
                    direction,
                    scheduler_node: definition.scheduler_node_id(),
                    rng_stream: RngStreamId::for_link(canonical_id.name.clone()),
                    fault_id: crate::DeviceId::from_name(format!(
                        "{}\nnetwork_direction={direction:?}",
                        canonical_id.name
                    )),
                    link,
                },
            );
        }
    }
    Ok(links)
}

pub(in crate::scheduler) fn world_link_base_faults(
    link: &LinkDef,
) -> Option<crucible_device::LinkFaults> {
    let mut faults = crucible_device::LinkFaults::none();
    faults.jitter_window_ticks = link.jitter().ticks.checked_mul(2)?;
    if link.loss().millionths() != 0 {
        faults.loss =
            crucible_device::Probability::new(u64::from(link.loss().millionths()), 1_000_000);
    }
    if let Some(bits_per_second) = link.bandwidth_bps() {
        faults.bandwidth_bits_per_sec.push(bits_per_second);
    }
    Some(faults)
}

pub(in crate::scheduler) fn apply_trigger_action(
    state: &mut TriggerActionState,
    static_topology: Option<&WorldStaticTopology>,
    firing: &EventFiring,
    action: &Action,
    path: &mut Vec<u64>,
    entries: &mut Vec<TriggerActionApplication>,
) -> Result<(), SchedulerError> {
    match action {
        Action::Group(actions) => {
            for (index, action) in actions.iter().enumerate() {
                let index =
                    u64::try_from(index).map_err(|_| SchedulerError::BoundaryViolation {
                        message: String::from("trigger action group index exceeds u64"),
                    })?;
                path.push(index);
                apply_trigger_action(state, static_topology, firing, action, path, entries)?;
                path.pop();
            }
            Ok(())
        }
        Action::ArmTimer { .. }
        | Action::CancelTimer { .. }
        | Action::StartNode { .. }
        | Action::StopNode { .. }
        | Action::CreateSavepoint { .. }
        | Action::Fork { .. }
        | Action::Pass
        | Action::Fail { .. }
        | Action::Log { .. } => {
            let sequence = u64::try_from(state.applications.len()).map_err(|_| {
                SchedulerError::BoundaryViolation {
                    message: String::from("trigger action sequence exceeds u64"),
                }
            })?;
            let application = TriggerActionApplication {
                sequence,
                event: firing.event().clone(),
                at: firing.at(),
                path: path.clone(),
                action: action.clone(),
            };
            apply_trigger_effect(state, static_topology, &application)?;
            state.applications.push(application.clone());
            entries.push(application);
            Ok(())
        }
    }
}

pub(in crate::scheduler) fn apply_trigger_effect(
    state: &mut TriggerActionState,
    static_topology: Option<&WorldStaticTopology>,
    application: &TriggerActionApplication,
) -> Result<(), SchedulerError> {
    match &application.action {
        Action::ArmTimer { name, after } => {
            let ticks = application
                .at
                .ticks
                .checked_add(after.ticks)
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: format!(
                        "trigger timer `{}` overflows virtual time at {} + {}",
                        name.name, application.at.ticks, after.ticks
                    ),
                })?;
            state
                .armed_timers
                .insert(name.clone(), VirtualTime { ticks });
        }
        Action::CancelTimer { name } => {
            state.armed_timers.remove(name);
        }
        Action::StartNode { node } => {
            validate_trigger_node_schedule_target(static_topology, node)?;
            state
                .node_states
                .insert(node.clone(), NodeLifecycle::Started);
        }
        Action::StopNode { node } => {
            validate_trigger_node_schedule_target(static_topology, node)?;
            state
                .node_states
                .insert(node.clone(), NodeLifecycle::Exited);
        }
        Action::CreateSavepoint { label } => {
            state.savepoints.push(TriggerLabelRecord {
                sequence: application.sequence,
                event: application.event.clone(),
                at: application.at,
                label: label.clone(),
            });
        }
        Action::Fork { label } => {
            state.forks.push(TriggerLabelRecord {
                sequence: application.sequence,
                event: application.event.clone(),
                at: application.at,
                label: label.clone(),
            });
        }
        Action::Pass => {
            apply_trigger_verdict_effect(state, application);
        }
        Action::Fail { .. } => {
            apply_trigger_verdict_effect(state, application);
        }
        Action::Log { level, message } => {
            state.diagnostics.push(TriggerDiagnosticRecord {
                sequence: application.sequence,
                event: application.event.clone(),
                at: application.at,
                level: *level,
                message: message.clone(),
            });
        }
        Action::Group(_) => {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("trigger group action must be flattened before application"),
            });
        }
    }
    Ok(())
}

pub(in crate::scheduler) fn apply_trigger_verdict_effect(
    state: &mut TriggerActionState,
    application: &TriggerActionApplication,
) {
    match &application.action {
        Action::Pass => {
            state.termination_requested = true;
            if !matches!(
                state.verdict.as_ref(),
                Some(verdict) if verdict.failed_reason.is_some()
            ) {
                state.verdict = Some(TriggerVerdict {
                    sequence: application.sequence,
                    event: application.event.clone(),
                    at: application.at,
                    failed_reason: None,
                });
            }
        }
        Action::Fail { reason } => {
            state.termination_requested = true;
            if !matches!(
                state.verdict.as_ref(),
                Some(verdict) if verdict.failed_reason.is_some()
            ) {
                state.verdict = Some(TriggerVerdict {
                    sequence: application.sequence,
                    event: application.event.clone(),
                    at: application.at,
                    failed_reason: Some(reason.clone()),
                });
            }
        }
        _ => {}
    }
}

pub(in crate::scheduler) fn validate_trigger_node_schedule_target(
    static_topology: Option<&WorldStaticTopology>,
    node: &NodeId,
) -> Result<(), SchedulerError> {
    let Some(static_topology) = static_topology else {
        return Err(SchedulerError::BoundaryViolation {
            message: format!(
                "trigger node scheduling action for `{}` has no world static topology",
                node.name
            ),
        });
    };
    if !static_topology.participants.contains(node) {
        return Err(SchedulerError::BoundaryViolation {
            message: format!(
                "trigger node scheduling action references undeclared node `{}`",
                node.name
            ),
        });
    }
    if !static_topology.bake_nodes.contains(node) {
        return Err(SchedulerError::BoundaryViolation {
            message: format!(
                "trigger node scheduling action references unbaked node `{}`",
                node.name
            ),
        });
    }
    Ok(())
}
