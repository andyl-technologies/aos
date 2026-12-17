//! Plan, trigger event, fire-policy, and action TOML conversions.

use super::*;

pub(in crate::model) fn plan_to_toml(plan: &Plan) -> Result<PlanToml, EngineError> {
    let fault_signals = FaultSignalAuthoringRows::from_plan(plan.fault_signals())
        .map_err(|error| scenario_serialization_error(error.to_string()))?;
    Ok(PlanToml {
        id: Some(format_content_hash_ref(plan.content_hash())),
        fault_model: FaultModelToml::SignalBindingsV2,
        fault_signal_semantic_version: fault_signals.semantic_version,
        signal: fault_signals.signals,
        fault_binding: fault_signals.bindings,
        resource_limits: fault_signals.resource_limits,
        max_total_fault_fires_per_path: fault_signals.max_total_fault_fires_per_path,
        event: plan
            .graph
            .events()
            .iter()
            .map(event_to_toml)
            .collect::<Result<_, _>>()?,
    })
}

pub(in crate::model) fn plan_from_toml(world: &World, toml: PlanToml) -> Result<Plan, EngineError> {
    plan_from_toml_with_assertions(world, [], toml)
}

pub(in crate::model) fn plan_from_toml_with_assertions(
    world: &World,
    assertions: impl IntoIterator<Item = AssertionId>,
    toml: PlanToml,
) -> Result<Plan, EngineError> {
    plan_from_toml_with_assertions_and_policy(world, assertions, toml, TomlIdPolicy::VerifyExact)
}

pub(in crate::model) fn plan_from_toml_with_assertions_and_policy(
    world: &World,
    assertions: impl IntoIterator<Item = AssertionId>,
    toml: PlanToml,
    policy: TomlIdPolicy,
) -> Result<Plan, EngineError> {
    let expected_id = match policy {
        TomlIdPolicy::VerifyExact => Some(require_toml_id("plan.id", toml.id.as_deref())?),
        TomlIdPolicy::Recompute => None,
    };
    let fault_signals = FaultSignalAuthoringRows {
        semantic_version: toml.fault_signal_semantic_version,
        resource_limits: toml.resource_limits,
        max_total_fault_fires_per_path: toml.max_total_fault_fires_per_path,
        signals: toml.signal,
        bindings: toml.fault_binding,
    }
    .admit(world)
    .map_err(|error| scenario_serialization_error(error.to_string()))?;
    let events = toml
        .event
        .into_iter()
        .map(event_from_toml)
        .collect::<Result<Vec<_>, _>>()?;
    let graph = EventGraph::from_unchecked_events_for_model(events);
    let plan = Plan::from_event_graph_with_assertions_for_world(world, assertions, graph)?
        .with_fault_signals(fault_signals);
    if let Some(id) = expected_id {
        validate_serialized_id("plan", id, plan.content_hash())?;
    }
    Ok(plan)
}

pub(in crate::model) fn event_to_toml(event: &Event) -> Result<EventToml, EngineError> {
    Ok(EventToml {
        id: event.id.name.clone(),
        trigger: event.trigger.as_ref().map(predicate_to_toml).transpose()?,
        action: action_to_toml(&event.action)?,
        policy: fire_policy_to_toml(event.policy),
    })
}

pub(in crate::model) fn event_from_toml(toml: EventToml) -> Result<Event, EngineError> {
    Ok(Event {
        id: EventId { name: toml.id },
        trigger: toml.trigger.map(predicate_from_toml).transpose()?,
        action: action_from_toml(toml.action)?,
        policy: fire_policy_from_toml(toml.policy),
    })
}

pub(in crate::model) fn default_fire_policy_toml() -> FirePolicyToml {
    FirePolicyToml::Once
}

pub(in crate::model) fn fire_policy_to_toml(policy: FirePolicy) -> FirePolicyToml {
    match policy {
        FirePolicy::Once => FirePolicyToml::Once,
        FirePolicy::Repeatable => FirePolicyToml::Repeatable,
    }
}

pub(in crate::model) fn fire_policy_from_toml(toml: FirePolicyToml) -> FirePolicy {
    match toml {
        FirePolicyToml::Once => FirePolicy::Once,
        FirePolicyToml::Repeatable => FirePolicy::Repeatable,
    }
}

pub(in crate::model) fn action_to_toml(action: &Action) -> Result<ActionToml, EngineError> {
    Ok(match action {
        Action::ArmTimer { name, after } => ActionToml::ArmTimer {
            name: name.name.clone(),
            after_ticks: after.ticks,
        },
        Action::CancelTimer { name } => ActionToml::CancelTimer {
            name: name.name.clone(),
        },
        Action::StartNode { node } => ActionToml::StartNode {
            node: node.name.clone(),
        },
        Action::StopNode { node } => ActionToml::StopNode {
            node: node.name.clone(),
        },
        Action::CreateSavepoint { label } => ActionToml::CreateSavepoint {
            label: label.clone(),
        },
        Action::Fork { label } => ActionToml::Fork {
            label: label.clone(),
        },
        Action::Pass => ActionToml::Pass,
        Action::Fail { reason } => ActionToml::Fail {
            reason: reason.clone(),
        },
        Action::Log { level, message } => ActionToml::Log {
            level: log_level_to_toml(*level),
            message: message.clone(),
        },
        Action::Group(actions) => ActionToml::Group {
            actions: actions
                .iter()
                .map(action_to_toml)
                .collect::<Result<_, _>>()?,
        },
    })
}

pub(in crate::model) fn action_from_toml(toml: ActionToml) -> Result<Action, EngineError> {
    Ok(match toml {
        ActionToml::ArmTimer { name, after_ticks } => Action::ArmTimer {
            name: TimerId { name },
            after: SimDuration { ticks: after_ticks },
        },
        ActionToml::CancelTimer { name } => Action::CancelTimer {
            name: TimerId { name },
        },
        ActionToml::StartNode { node } => Action::StartNode {
            node: NodeId { name: node },
        },
        ActionToml::StopNode { node } => Action::StopNode {
            node: NodeId { name: node },
        },
        ActionToml::CreateSavepoint { label } => Action::CreateSavepoint { label },
        ActionToml::Fork { label } => Action::Fork { label },
        ActionToml::Pass => Action::Pass,
        ActionToml::Fail { reason } => Action::Fail { reason },
        ActionToml::Log { level, message } => Action::Log {
            level: log_level_from_toml(level),
            message,
        },
        ActionToml::Group { actions } => Action::Group(
            actions
                .into_iter()
                .map(action_from_toml)
                .collect::<Result<Vec<_>, _>>()?,
        ),
    })
}

pub(in crate::model) fn log_level_to_toml(level: LogLevel) -> LogLevelToml {
    match level {
        LogLevel::Debug => LogLevelToml::Debug,
        LogLevel::Info => LogLevelToml::Info,
        LogLevel::Warn => LogLevelToml::Warn,
        LogLevel::Error => LogLevelToml::Error,
    }
}

pub(in crate::model) fn log_level_from_toml(toml: LogLevelToml) -> LogLevel {
    match toml {
        LogLevelToml::Debug => LogLevel::Debug,
        LogLevelToml::Info => LogLevel::Info,
        LogLevelToml::Warn => LogLevel::Warn,
        LogLevelToml::Error => LogLevel::Error,
    }
}
