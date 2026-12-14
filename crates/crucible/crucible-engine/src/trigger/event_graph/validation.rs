//! Static reference, dependency-cycle, and reachability validation for event graphs.

use super::error::EventGraphError;
use super::model::{Action, Event, FirePolicy};
use super::*;

#[derive(Clone, Debug)]
pub(super) struct EventGraphTopology {
    nodes: BTreeSet<NodeId>,
    links: BTreeSet<LinkId>,
}

impl EventGraphTopology {
    pub(super) fn from_world(world: &World) -> Self {
        Self {
            nodes: world
                .static_topology()
                .participants
                .into_iter()
                .collect::<BTreeSet<_>>(),
            links: event_graph_link_ids(world.links()),
        }
    }
}

pub(super) struct ValidationContext<'a> {
    pub(super) event_ids: &'a BTreeSet<EventId>,
    pub(super) timer_names: &'a BTreeSet<TimerId>,
    pub(super) assertion_ids: &'a BTreeSet<AssertionId>,
    pub(super) white_box_nodes: &'a BTreeSet<NodeId>,
    pub(super) topology: Option<&'a EventGraphTopology>,
}

pub(super) fn world_device_kind_name(kind: WorldDeviceKind) -> &'static str {
    match kind {
        WorldDeviceKind::Block => "block",
        WorldDeviceKind::NineP => "9p",
    }
}

fn event_graph_link_ids(links: &[LinkDef]) -> BTreeSet<LinkId> {
    links.iter().map(canonical_link_id_for_world_link).collect()
}

fn canonical_link_id_for_world_link(link: &LinkDef) -> LinkId {
    let (endpoint_a, endpoint_b) = link.endpoints();
    LinkId::from_name(format!(
        "link_endpoint_a_len={}\nlink_endpoint_a={}\nlink_endpoint_b_len={}\nlink_endpoint_b={}",
        endpoint_a.name.len(),
        endpoint_a.name,
        endpoint_b.name.len(),
        endpoint_b.name
    ))
}

pub(super) fn armed_timer_names(events: &[Event]) -> BTreeSet<TimerId> {
    let mut timers = BTreeSet::new();
    for event in events {
        collect_timer_names(&event.action, &mut timers);
    }
    timers
}

fn collect_timer_names(action: &Action, timers: &mut BTreeSet<TimerId>) {
    match action {
        Action::ArmTimer { name, .. } => {
            timers.insert(name.clone());
        }
        Action::Group(actions) => {
            for action in actions {
                collect_timer_names(action, timers);
            }
        }
        Action::CancelTimer { .. }
        | Action::StartNode { .. }
        | Action::StopNode { .. }
        | Action::CreateSavepoint { .. }
        | Action::Fork { .. }
        | Action::Pass
        | Action::Fail { .. }
        | Action::Log { .. } => {}
    }
}

pub(super) fn validate_action_references(
    event: &Event,
    action: &Action,
    static_topology: Option<&WorldStaticTopology>,
) -> Result<(), EventGraphError> {
    match action {
        Action::StartNode { node } | Action::StopNode { node } => {
            let Some(static_topology) = static_topology else {
                return Err(EventGraphError::NodeScheduleTargetRequiresWorld {
                    event: event.id.clone(),
                    node: node.clone(),
                });
            };
            if !static_topology.participants.contains(node) {
                return Err(EventGraphError::UndeclaredNodeScheduleTarget {
                    event: event.id.clone(),
                    node: node.clone(),
                });
            }
            if !static_topology.bake_nodes.contains(node) {
                return Err(EventGraphError::UnbakedNodeScheduleTarget {
                    event: event.id.clone(),
                    node: node.clone(),
                });
            }
            Ok(())
        }
        Action::Group(actions) => {
            for action in actions {
                validate_action_references(event, action, static_topology)?;
            }
            Ok(())
        }
        Action::ArmTimer { .. }
        | Action::CancelTimer { .. }
        | Action::CreateSavepoint { .. }
        | Action::Fork { .. }
        | Action::Pass
        | Action::Fail { .. }
        | Action::Log { .. } => Ok(()),
    }
}

pub(super) fn enabled_white_box_nodes(world: &World) -> BTreeSet<NodeId> {
    world
        .vm_nodes()
        .iter()
        .filter(|node| node.white_box == WhiteBoxPolicy::Enabled)
        .map(|node| node.id.clone())
        .collect()
}

pub(super) fn validate_condition_references(
    event: &Event,
    condition: &Condition,
    context: &ValidationContext<'_>,
) -> Result<(), EventGraphError> {
    match condition {
        Condition::After { of, .. } => {
            if context.event_ids.contains(of) {
                Ok(())
            } else {
                Err(EventGraphError::UnknownEventReference {
                    event: event.id.clone(),
                    reference: of.clone(),
                })
            }
        }
        Condition::Timer { name } => {
            if context.timer_names.contains(name) {
                Ok(())
            } else {
                Err(EventGraphError::UnknownTimerReference {
                    event: event.id.clone(),
                    timer: name.clone(),
                })
            }
        }
        Condition::NetworkMatch { link, .. } => match link {
            Some(link) => validate_link_reference(event, link, context.topology),
            None => Ok(()),
        },
        Condition::ConsoleMatch { node, regex } => {
            validate_node_reference(event, node, context.topology)?;
            validate_condition_regex(event, regex)
        }
        Condition::CoveragePoint { node, .. }
        | Condition::MemoryPredicate { node, .. }
        | Condition::IoPattern { node, .. }
        | Condition::NodeState { node, .. } => {
            validate_node_reference(event, node, context.topology)
        }
        Condition::Named { nodes, .. } => {
            for node in nodes {
                validate_node_reference(event, node, context.topology)?;
            }
            Ok(())
        }
        Condition::AssertionState { name, .. } => {
            if context.assertion_ids.contains(name) {
                Ok(())
            } else {
                Err(EventGraphError::UnknownAssertionReference {
                    event: event.id.clone(),
                    assertion: name.clone(),
                })
            }
        }
        Condition::GuestMarker { marker } => {
            if context.white_box_nodes.is_empty() {
                Err(EventGraphError::GuestMarkerWithoutWhiteBoxOptIn {
                    event: event.id.clone(),
                    marker: marker.clone(),
                })
            } else {
                Ok(())
            }
        }
        Condition::AllOf { predicates } => {
            validate_compound_condition_references(event, "all-of", predicates, context)
        }
        Condition::AnyOf { predicates } => {
            validate_compound_condition_references(event, "any-of", predicates, context)
        }
        Condition::Once { predicate } | Condition::Not { predicate } => {
            validate_condition_references(event, predicate, context)
        }
        Condition::At { .. } | Condition::Quiescent => Ok(()),
    }
}

fn validate_compound_condition_references(
    event: &Event,
    kind: &'static str,
    predicates: &[Condition],
    context: &ValidationContext<'_>,
) -> Result<(), EventGraphError> {
    if predicates.is_empty() {
        return Err(EventGraphError::EmptyCompound {
            event: event.id.clone(),
            kind,
        });
    }

    for predicate in predicates {
        validate_condition_references(event, predicate, context)?;
    }

    Ok(())
}

fn validate_node_reference(
    event: &Event,
    node: &NodeId,
    topology: Option<&EventGraphTopology>,
) -> Result<(), EventGraphError> {
    let Some(topology) = topology else {
        return Err(EventGraphError::NodeReferenceRequiresWorld {
            event: event.id.clone(),
            node: node.clone(),
        });
    };
    if topology.nodes.contains(node) {
        Ok(())
    } else {
        Err(EventGraphError::UnknownNodeReference {
            event: event.id.clone(),
            node: node.clone(),
        })
    }
}

fn validate_link_reference(
    event: &Event,
    link: &LinkId,
    topology: Option<&EventGraphTopology>,
) -> Result<(), EventGraphError> {
    let Some(topology) = topology else {
        return Err(EventGraphError::LinkReferenceRequiresWorld {
            event: event.id.clone(),
            link: link.clone(),
        });
    };
    if topology.links.contains(link) {
        Ok(())
    } else {
        Err(EventGraphError::UnknownLinkReference {
            event: event.id.clone(),
            link: link.clone(),
        })
    }
}

fn validate_condition_regex(event: &Event, regex: &RegexProgram) -> Result<(), EventGraphError> {
    regex::bytes::Regex::new(&regex.pattern)
        .map(|_| ())
        .map_err(|source| EventGraphError::InvalidRegex {
            event: event.id.clone(),
            pattern: regex.pattern.clone(),
            reason: source.to_string(),
        })
}

pub(super) fn validate_event_graph_dependencies(
    events: &[Event],
    timer_names: &BTreeSet<TimerId>,
) -> Result<(), EventGraphError> {
    let armers = timer_armers(events);
    validate_non_repeatable_cycles(events, &armers)?;
    validate_event_reachability(events, timer_names, &armers)
}

fn timer_armers(events: &[Event]) -> BTreeMap<TimerId, BTreeSet<EventId>> {
    let mut armers = BTreeMap::new();
    for event in events {
        collect_timer_armers(&event.action, &event.id, &mut armers);
    }
    armers
}

fn collect_timer_armers(
    action: &Action,
    event: &EventId,
    armers: &mut BTreeMap<TimerId, BTreeSet<EventId>>,
) {
    match action {
        Action::ArmTimer { name, .. } => {
            armers
                .entry(name.clone())
                .or_default()
                .insert(event.clone());
        }
        Action::Group(actions) => {
            for action in actions {
                collect_timer_armers(action, event, armers);
            }
        }
        Action::CancelTimer { .. }
        | Action::StartNode { .. }
        | Action::StopNode { .. }
        | Action::CreateSavepoint { .. }
        | Action::Fork { .. }
        | Action::Pass
        | Action::Fail { .. }
        | Action::Log { .. } => {}
    }
}

fn validate_non_repeatable_cycles(
    events: &[Event],
    armers: &BTreeMap<TimerId, BTreeSet<EventId>>,
) -> Result<(), EventGraphError> {
    let policies = events
        .iter()
        .map(|event| (event.id.clone(), event.policy))
        .collect::<BTreeMap<_, _>>();
    let mut graph = BTreeMap::<EventId, BTreeSet<EventId>>::new();
    for event in events {
        if event.policy == FirePolicy::Repeatable {
            continue;
        }
        let dependencies = event
            .trigger
            .as_ref()
            .map(|condition| hard_event_dependencies(condition, armers))
            .unwrap_or_default()
            .into_iter()
            .filter(|dependency| policies.get(dependency) != Some(&FirePolicy::Repeatable))
            .collect::<BTreeSet<_>>();
        graph.insert(event.id.clone(), dependencies);
    }

    let mut marks = BTreeMap::<EventId, DfsMark>::new();
    let mut stack = Vec::new();
    for event in events {
        if event.policy != FirePolicy::Repeatable {
            visit_non_repeatable_event(&event.id, &graph, &mut marks, &mut stack)?;
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DfsMark {
    Gray,
    Black,
}

fn visit_non_repeatable_event(
    event: &EventId,
    graph: &BTreeMap<EventId, BTreeSet<EventId>>,
    marks: &mut BTreeMap<EventId, DfsMark>,
    stack: &mut Vec<EventId>,
) -> Result<(), EventGraphError> {
    match marks.get(event) {
        Some(DfsMark::Black) => return Ok(()),
        Some(DfsMark::Gray) => {
            let start = stack
                .iter()
                .position(|stacked| stacked == event)
                .unwrap_or(0);
            let mut cycle = stack[start..].to_vec();
            cycle.push(event.clone());
            return Err(EventGraphError::NonRepeatableCycle { events: cycle });
        }
        None => {}
    }

    marks.insert(event.clone(), DfsMark::Gray);
    stack.push(event.clone());
    if let Some(dependencies) = graph.get(event) {
        for dependency in dependencies {
            if graph.contains_key(dependency) {
                visit_non_repeatable_event(dependency, graph, marks, stack)?;
            }
        }
    }
    stack.pop();
    marks.insert(event.clone(), DfsMark::Black);
    Ok(())
}

fn hard_event_dependencies(
    condition: &Condition,
    armers: &BTreeMap<TimerId, BTreeSet<EventId>>,
) -> BTreeSet<EventId> {
    match condition {
        Condition::After { of, .. } => BTreeSet::from([of.clone()]),
        Condition::Timer { name } => armers
            .get(name)
            .filter(|timer_armers| timer_armers.len() == 1)
            .cloned()
            .unwrap_or_default(),
        Condition::AllOf { predicates } => predicates
            .iter()
            .flat_map(|predicate| hard_event_dependencies(predicate, armers))
            .collect(),
        Condition::AnyOf { predicates } => {
            let mut iter = predicates
                .iter()
                .map(|predicate| hard_event_dependencies(predicate, armers));
            let Some(first) = iter.next() else {
                return BTreeSet::new();
            };
            iter.fold(first, |common, dependencies| {
                common.intersection(&dependencies).cloned().collect()
            })
        }
        Condition::Once { predicate } => hard_event_dependencies(predicate, armers),
        Condition::Not { .. }
        | Condition::At { .. }
        | Condition::NetworkMatch { .. }
        | Condition::ConsoleMatch { .. }
        | Condition::CoveragePoint { .. }
        | Condition::MemoryPredicate { .. }
        | Condition::IoPattern { .. }
        | Condition::NodeState { .. }
        | Condition::AssertionState { .. }
        | Condition::Quiescent
        | Condition::Named { .. }
        | Condition::GuestMarker { .. } => BTreeSet::new(),
    }
}

fn validate_event_reachability(
    events: &[Event],
    timer_names: &BTreeSet<TimerId>,
    armers: &BTreeMap<TimerId, BTreeSet<EventId>>,
) -> Result<(), EventGraphError> {
    let mut alternatives = BTreeMap::<EventId, Vec<BTreeSet<EventId>>>::new();
    for event in events {
        let event_alternatives = event
            .trigger
            .as_ref()
            .map(|condition| possible_dependency_alternatives(condition, timer_names, armers))
            .unwrap_or_else(|| vec![BTreeSet::new()]);
        alternatives.insert(event.id.clone(), event_alternatives);
    }

    let mut reachable = BTreeSet::<EventId>::new();
    loop {
        let mut changed = false;
        for event in events {
            if reachable.contains(&event.id) {
                continue;
            }
            let Some(event_alternatives) = alternatives.get(&event.id) else {
                continue;
            };
            if event_alternatives
                .iter()
                .any(|alternative| alternative.is_subset(&reachable))
            {
                reachable.insert(event.id.clone());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    for event in events {
        if !reachable.contains(&event.id) {
            return Err(EventGraphError::UnreachableEvent {
                event: event.id.clone(),
            });
        }
    }
    Ok(())
}

fn possible_dependency_alternatives(
    condition: &Condition,
    timer_names: &BTreeSet<TimerId>,
    armers: &BTreeMap<TimerId, BTreeSet<EventId>>,
) -> Vec<BTreeSet<EventId>> {
    match condition {
        Condition::After { of, .. } => vec![BTreeSet::from([of.clone()])],
        Condition::Timer { name } => {
            if timer_names.contains(name) {
                armers
                    .get(name)
                    .into_iter()
                    .flat_map(|timer_armers| timer_armers.iter().cloned())
                    .map(|event| BTreeSet::from([event]))
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            }
        }
        Condition::AllOf { predicates } => {
            let mut alternatives = vec![BTreeSet::new()];
            for predicate in predicates {
                let child_alternatives =
                    possible_dependency_alternatives(predicate, timer_names, armers);
                alternatives = combine_dependency_alternatives(&alternatives, &child_alternatives);
            }
            alternatives
        }
        Condition::AnyOf { predicates } => predicates
            .iter()
            .flat_map(|predicate| possible_dependency_alternatives(predicate, timer_names, armers))
            .collect(),
        Condition::Once { predicate } => {
            possible_dependency_alternatives(predicate, timer_names, armers)
        }
        Condition::Not { .. }
        | Condition::At { .. }
        | Condition::NetworkMatch { .. }
        | Condition::ConsoleMatch { .. }
        | Condition::CoveragePoint { .. }
        | Condition::MemoryPredicate { .. }
        | Condition::IoPattern { .. }
        | Condition::NodeState { .. }
        | Condition::AssertionState { .. }
        | Condition::Quiescent
        | Condition::Named { .. }
        | Condition::GuestMarker { .. } => vec![BTreeSet::new()],
    }
}

fn combine_dependency_alternatives(
    left: &[BTreeSet<EventId>],
    right: &[BTreeSet<EventId>],
) -> Vec<BTreeSet<EventId>> {
    let mut combined = Vec::new();
    for left_alternative in left {
        for right_alternative in right {
            let mut dependency_set = left_alternative.clone();
            dependency_set.extend(right_alternative.iter().cloned());
            combined.push(dependency_set);
        }
    }
    combined
}
