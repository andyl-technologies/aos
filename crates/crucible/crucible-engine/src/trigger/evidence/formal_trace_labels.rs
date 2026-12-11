//! External formal-trace encoding for trigger actions, identifiers, and enum labels.

use super::*;

pub(in crate::trigger) fn external_event_firing_material(firing: &EventFiring) -> String {
    let mut lines = Vec::new();
    lines.push(external_event_id_material("firing.event", firing.event()));
    lines.push(format!("firing.at_ticks={}", firing.at().ticks));
    lines.push(external_action_material("firing.action", firing.action()));
    lines.join("\n")
}

pub(in crate::trigger) fn external_trigger_action_application_material(
    application: &TriggerActionApplication,
) -> String {
    let mut lines = Vec::new();
    lines.push(format!("application.sequence={}", application.sequence));
    lines.push(external_event_id_material(
        "application.event",
        &application.event,
    ));
    lines.push(format!("application.at_ticks={}", application.at.ticks));
    lines.push(format!("application.path_len={}", application.path.len()));
    for (index, path) in application.path.iter().enumerate() {
        lines.push(format!("application.path.{index}={path}"));
    }
    lines.push(external_action_material(
        "application.action",
        &application.action,
    ));
    lines.join("\n")
}

pub(in crate::trigger) fn external_action_material(prefix: &str, action: &Action) -> String {
    let mut lines = Vec::new();
    match action {
        Action::ArmTimer { name, after } => {
            lines.push(format!("{prefix}=arm-timer"));
            lines.push(external_timer_id_material(&format!("{prefix}.timer"), name));
            lines.push(format!("{prefix}.after_nanos={}", after.ticks));
        }
        Action::CancelTimer { name } => {
            lines.push(format!("{prefix}=cancel-timer"));
            lines.push(external_timer_id_material(&format!("{prefix}.timer"), name));
        }
        Action::StartNode { node } => {
            lines.push(format!("{prefix}=start-node"));
            lines.push(external_node_id_material(&format!("{prefix}.node"), node));
        }
        Action::StopNode { node } => {
            lines.push(format!("{prefix}=stop-node"));
            lines.push(external_node_id_material(&format!("{prefix}.node"), node));
        }
        Action::CreateSavepoint { label } => {
            lines.push(format!("{prefix}=create-savepoint"));
            lines.push(external_optional_label_material(
                &format!("{prefix}.label"),
                label,
            ));
        }
        Action::Fork { label } => {
            lines.push(format!("{prefix}=fork"));
            lines.push(external_optional_label_material(
                &format!("{prefix}.label"),
                label,
            ));
        }
        Action::Pass => {
            lines.push(format!("{prefix}=pass"));
        }
        Action::Fail { reason } => {
            lines.push(format!("{prefix}=fail"));
            lines.push(external_string_material(
                &format!("{prefix}.reason"),
                reason,
            ));
        }
        Action::Log { level, message } => {
            lines.push(format!("{prefix}=log"));
            lines.push(format!(
                "{prefix}.level={}",
                external_log_level_label(*level)
            ));
            lines.push(external_string_material(
                &format!("{prefix}.message"),
                message,
            ));
        }
        Action::Group(actions) => {
            lines.push(format!("{prefix}=group"));
            lines.push(format!("{prefix}.actions={}", actions.len()));
            for (index, action) in actions.iter().enumerate() {
                lines.push(external_action_material(
                    &format!("{prefix}.action.{index}"),
                    action,
                ));
            }
        }
    }
    lines.join("\n")
}

pub(in crate::trigger) fn external_control_operation_kind_material(
    prefix: &str,
    kind: &ControlOperationKind,
) -> String {
    let mut lines = Vec::new();
    match kind {
        ControlOperationKind::Pause => lines.push(format!("{prefix}=pause")),
        ControlOperationKind::Resume => lines.push(format!("{prefix}=resume")),
        ControlOperationKind::Step => lines.push(format!("{prefix}=step")),
        ControlOperationKind::Snapshot => lines.push(format!("{prefix}=snapshot")),
        ControlOperationKind::Fork => lines.push(format!("{prefix}=fork")),
        ControlOperationKind::Query => lines.push(format!("{prefix}=query")),
    }
    lines.join("\n")
}

pub(in crate::trigger) fn external_event_key_material(prefix: &str, key: &EventKey) -> String {
    let mut lines = Vec::new();
    lines.push(format!("{prefix}.time_ticks={}", key.virtual_time.ticks));
    lines.push(external_scheduler_node_material(
        &format!("{prefix}.consumer"),
        &key.consumer,
    ));
    lines.push(external_scheduler_node_material(
        &format!("{prefix}.producer"),
        &key.producer,
    ));
    lines.push(format!("{prefix}.sequence={}", key.sequence));
    lines.join("\n")
}

pub(in crate::trigger) fn external_scheduler_node_material(
    prefix: &str,
    node: &SchedulerNodeId,
) -> String {
    format!(
        "{}\n{prefix}.kind={}",
        external_node_id_material(&format!("{prefix}.node"), &node.node),
        external_scheduling_node_kind_label(node.kind)
    )
}

pub(in crate::trigger) fn external_node_id_material(prefix: &str, node: &NodeId) -> String {
    external_string_material(prefix, &node.name)
}

pub(in crate::trigger) fn external_event_id_material(prefix: &str, id: &EventId) -> String {
    external_string_material(prefix, &id.name)
}

pub(in crate::trigger) fn external_assertion_id_material(prefix: &str, id: &AssertionId) -> String {
    external_string_material(prefix, &id.name)
}

pub(in crate::trigger) fn external_marker_id_material(prefix: &str, id: &MarkerId) -> String {
    external_string_material(prefix, &id.name)
}

pub(in crate::trigger) fn external_timer_id_material(prefix: &str, id: &TimerId) -> String {
    external_string_material(prefix, &id.name)
}

pub(in crate::trigger) fn external_rng_stream_material(
    prefix: &str,
    stream: &RngStreamId,
) -> String {
    format!(
        "{}\n{}",
        external_string_material(&format!("{prefix}.domain"), &stream.domain),
        external_string_material(&format!("{prefix}.name"), &stream.name)
    )
}

pub(in crate::trigger) fn external_optional_label_material(
    prefix: &str,
    label: &Option<String>,
) -> String {
    match label {
        Some(label) => format!(
            "{prefix}.present=true\n{}",
            external_string_material(prefix, label)
        ),
        None => format!("{prefix}.present=false"),
    }
}

pub(in crate::trigger) fn external_optional_link_material(
    prefix: &str,
    link: &Option<LinkId>,
) -> String {
    match link {
        Some(link) => format!(
            "{prefix}.present=true\n{}",
            external_link_id_material(prefix, link)
        ),
        None => format!("{prefix}.present=false"),
    }
}

pub(in crate::trigger) fn external_optional_node_id_material(
    prefix: &str,
    node: &Option<NodeId>,
) -> String {
    match node {
        Some(node) => format!(
            "{prefix}.present=true\n{}",
            external_node_id_material(prefix, node)
        ),
        None => format!("{prefix}.present=false"),
    }
}

pub(in crate::trigger) fn external_link_id_material(prefix: &str, id: &LinkId) -> String {
    external_string_material(prefix, &id.name)
}

pub(in crate::trigger) fn external_resolved_mem_place_material(
    prefix: &str,
    place: &ResolvedMemPlace,
) -> String {
    match place {
        ResolvedMemPlace::PhysicalAddress { address, bytes } => {
            format!("{prefix}=physical-address\n{prefix}.address={address}\n{prefix}.bytes={bytes}")
        }
        ResolvedMemPlace::VirtualAddress { address, bytes } => {
            format!("{prefix}=virtual-address\n{prefix}.address={address}\n{prefix}.bytes={bytes}")
        }
        ResolvedMemPlace::Register { name, bytes } => format!(
            "{prefix}=register\n{}\n{prefix}.bytes={bytes}",
            external_string_material(&format!("{prefix}.name"), name)
        ),
    }
}

pub(in crate::trigger) fn external_string_material(prefix: &str, value: &str) -> String {
    format!(
        "{prefix}.bytes_len={}\n{prefix}.bytes={}",
        value.len(),
        external_hex_bytes(value.as_bytes())
    )
}

pub(in crate::trigger) fn external_preemption_kind_material(
    prefix: &str,
    kind: &PreemptionKind,
) -> String {
    match kind {
        PreemptionKind::VcpuSwitch { from_vcpu, to_vcpu } => format!(
            "{prefix}=vcpu-switch\n{prefix}.from_vcpu={}\n{prefix}.to_vcpu={}",
            from_vcpu.index, to_vcpu.index
        ),
        PreemptionKind::InterruptAt { target_vcpu, irq } => format!(
            "{prefix}=interrupt-at\n{prefix}.target_vcpu={}\n{prefix}.irq={}",
            target_vcpu.index, irq.vector
        ),
    }
}

pub(in crate::trigger) fn external_scheduler_evaluation_boundary_kind_label(
    kind: SchedulerEvaluationBoundaryKind,
) -> &'static str {
    match kind {
        SchedulerEvaluationBoundaryKind::Quantum => "quantum",
        SchedulerEvaluationBoundaryKind::Rendezvous => "rendezvous",
    }
}

pub(in crate::trigger) fn external_scheduled_event_resolve_class_label(
    class: ScheduledEventResolveClass,
) -> &'static str {
    match class {
        ScheduledEventResolveClass::FrameDelivery => "frame-delivery",
        ScheduledEventResolveClass::IoCompletion => "io-completion",
        ScheduledEventResolveClass::Control => "control",
    }
}

pub(in crate::trigger) fn external_scheduling_node_kind_label(
    kind: SchedulingNodeKind,
) -> &'static str {
    match kind {
        SchedulingNodeKind::Vm => "vm",
        SchedulingNodeKind::Disk => "disk",
        SchedulingNodeKind::NineP => "9p",
        SchedulingNodeKind::Network => "network",
        SchedulingNodeKind::ControlPlane => "control-plane",
    }
}

pub(in crate::trigger) fn external_io_event_kind_label(kind: IoEventKind) -> &'static str {
    match kind {
        IoEventKind::Any => "any",
        IoEventKind::BlockRead => "block-read",
        IoEventKind::BlockWrite => "block-write",
        IoEventKind::Fsync => "fsync",
        IoEventKind::NineP => "9p",
        IoEventKind::Network => "network",
    }
}

pub(in crate::trigger) fn external_node_lifecycle_label(state: NodeLifecycle) -> &'static str {
    match state {
        NodeLifecycle::Started => "started",
        NodeLifecycle::Crashed => "crashed",
        NodeLifecycle::Hung => "hung",
        NodeLifecycle::Exited => "exited",
    }
}

pub(in crate::trigger) fn external_assertion_phase_label(phase: AssertionPhase) -> &'static str {
    match phase {
        AssertionPhase::Satisfied => "satisfied",
        AssertionPhase::Violated => "violated",
    }
}

pub(in crate::trigger) fn external_assertion_quantifier_label(
    flavor: AssertionQuantifierKind,
) -> &'static str {
    match flavor {
        AssertionQuantifierKind::Always => "always",
        AssertionQuantifierKind::Sometimes => "sometimes",
        AssertionQuantifierKind::Eventually => "eventually",
        AssertionQuantifierKind::AfterQuiescence => "after-quiescence",
        AssertionQuantifierKind::Reachable => "reachable",
        AssertionQuantifierKind::GuestAlways => "guest-always",
        AssertionQuantifierKind::GuestSometimes => "guest-sometimes",
        AssertionQuantifierKind::GuestReachable => "guest-reachable",
        AssertionQuantifierKind::GuestUnreachable => "guest-unreachable",
    }
}

pub(in crate::trigger) fn external_guest_assertion_kind_label(
    kind: GuestAssertionKind,
) -> &'static str {
    match kind {
        GuestAssertionKind::Always => "always",
        GuestAssertionKind::Sometimes => "sometimes",
        GuestAssertionKind::Reachable => "reachable",
        GuestAssertionKind::Unreachable => "unreachable",
    }
}

pub(in crate::trigger) fn external_log_level_label(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Debug => "debug",
        LogLevel::Info => "info",
        LogLevel::Warn => "warn",
        LogLevel::Error => "error",
    }
}

pub(in crate::trigger) fn external_event_level_label(level: EventLevel) -> &'static str {
    match level {
        EventLevel::Trace => "trace",
        EventLevel::Debug => "debug",
        EventLevel::Info => "info",
        EventLevel::Warn => "warn",
        EventLevel::Error => "error",
    }
}

pub(in crate::trigger) fn external_hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}
