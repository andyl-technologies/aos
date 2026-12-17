//! Projection of lifecycle and assertion state into observable events.

use super::*;

impl ProductionVmLifecycleLoop {
    pub(super) fn production_node_fault_evidence(
        &self,
        node: &NodeId,
    ) -> Result<ProductionNodeFaultEvidence, SchedulerError> {
        let generation = self
            .authority
            .node_generations
            .get(node)
            .copied()
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: format!("production node `{}` has no generation", node.name),
            })?;
        let service_state = match self.arena.node_service_states.get(node) {
            Some(ProductionNodeServiceState::Running) => "running",
            Some(ProductionNodeServiceState::PoweredOff) => "powered_off",
            Some(ProductionNodeServiceState::PermanentlyFailed) => "permanently_failed",
            None => {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!("production node `{}` has no service state", node.name),
                });
            }
        };
        let scheduler_activity = self.authority.inner.loop_impl().vm_node_activity(node)?;
        let backend_owned = self.authority.inner.backend().contains(node);
        let backend_identity = if backend_owned {
            Some(self.authority.inner.backend().process_identity(node)?)
        } else {
            None
        };
        let manifest_identity = self.authority.run_manifest.processes.get(&node.name);
        let staged_identity = self.authority.run_manifest.staged_processes.get(&node.name);
        let process_ownership = match (backend_identity.as_ref(), manifest_identity) {
            (Some(backend), Some(manifest)) if backend == manifest && staged_identity.is_none() => {
                "exact"
            }
            (None, None) if staged_identity.is_none() => "absent",
            _ => "inconsistent",
        };
        Ok(ProductionNodeFaultEvidence {
            node: node.clone(),
            generation,
            service_state,
            scheduler_activity,
            backend_owned,
            process_ownership,
        })
    }
}

pub(super) fn initial_node_state_events(
    source: &ScenarioDefForm,
    at: VirtualTime,
) -> Vec<ObservableEvent> {
    source
        .world()
        .vm_nodes()
        .iter()
        .map(|node| ObservableEvent::node_state(at, node.id.clone(), NodeLifecycle::Started))
        .collect()
}

pub(in crate::vm_lifecycle) fn lifecycle_transition_node_state_events(
    decisions: &[QemuNodeLifecycleDecision],
    boot_requests: &[NodeId],
    at: VirtualTime,
) -> Vec<ObservableEvent> {
    let mut events = Vec::new();
    for decision in decisions {
        match decision.effective_transition {
            crucible_engine::model::NodeLifecycleTransition::Crash => {
                // An immediate Crash replacement crashes the retiring generation
                // and publishes the restarted generation as Running at the same
                // boundary coordinate.
                events.push(ObservableEvent::node_state(
                    at,
                    decision.node.clone(),
                    NodeLifecycle::Crashed,
                ));
                events.push(ObservableEvent::node_state(
                    at,
                    decision.node.clone(),
                    NodeLifecycle::Started,
                ));
            }
            crucible_engine::model::NodeLifecycleTransition::PermanentFailure => {
                events.push(ObservableEvent::node_state(
                    at,
                    decision.node.clone(),
                    NodeLifecycle::Crashed,
                ));
            }
            crucible_engine::model::NodeLifecycleTransition::Boot => {
                events.push(ObservableEvent::node_state(
                    at,
                    decision.node.clone(),
                    NodeLifecycle::Started,
                ));
            }
            crucible_engine::model::NodeLifecycleTransition::NoOp
            | crucible_engine::model::NodeLifecycleTransition::PowerOff
            | crucible_engine::model::NodeLifecycleTransition::Reset
            | crucible_engine::model::NodeLifecycleTransition::PowerCycle => {}
        }
    }
    for node in boot_requests {
        events.push(ObservableEvent::node_state(
            at,
            node.clone(),
            NodeLifecycle::Started,
        ));
    }
    events
}

pub(super) fn assertion_state_event_from_outcome(
    outcome: &HostAssertionOutcome,
) -> Option<ObservableEvent> {
    let state = match outcome.kind {
        HostAssertionOutcomeKind::Satisfied => AssertionPhase::Satisfied,
        HostAssertionOutcomeKind::Violated => AssertionPhase::Violated,
        HostAssertionOutcomeKind::Passed
        | HostAssertionOutcomeKind::Warning
        | HostAssertionOutcomeKind::NeverEvaluated
        | HostAssertionOutcomeKind::NeverTriggered
        | HostAssertionOutcomeKind::NeverReachedWarn
        | HostAssertionOutcomeKind::NeverReachedFail => return None,
    };
    Some(ObservableEvent::assertion_state_changed(
        outcome.at,
        outcome.assertion.clone(),
        state,
    ))
}
