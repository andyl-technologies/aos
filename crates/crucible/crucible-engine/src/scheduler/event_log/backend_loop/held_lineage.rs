//! Private canonical extensions issued by one live held-output union.
//!
//! These records retain actual scheduler states on both sides of canonical
//! publication. They never replace a RUN's immutable owner or enter a public
//! protocol, checkpoint, or numeric authority token.

use super::held_stop::HeldHostStopController;
use super::*;

// An actor refuses before a further effect when its private evidence budget is
// exhausted. Retention cannot grow without bound under repeated physical waves.
const MAX_CANONICAL_EXTENSIONS: u64 = 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::scheduler) struct LineageNodeSnapshot {
    pub(in crate::scheduler) id: SchedulerNodeId,
    pub(in crate::scheduler) time_mapping: NodeTimeMapping,
    pub(in crate::scheduler) counter: NodeCounter,
}

/// Lightweight scheduler-authority snapshot inspected by held-run lineage and
/// admission validation without cloning the event log or publication tables.
#[derive(Clone, Debug)]
pub(in crate::scheduler) struct LineageContext {
    pub(in crate::scheduler) configuration: Configuration,
    pub(in crate::scheduler) event_log_offset: EventLogOffset,
    pub(in crate::scheduler) effective_topology: SchedulerLookaheadGraph,
    pub(in crate::scheduler) topology_epoch: u64,
    pub(in crate::scheduler) preemption_requests: Vec<PreemptionDecision>,
    pub(in crate::scheduler) nodes: Vec<LineageNodeSnapshot>,
}

impl LineageContext {
    pub(in crate::scheduler) fn capture(scheduler: &SingleScheduler) -> Self {
        Self {
            configuration: scheduler.configuration.clone(),
            event_log_offset: scheduler.event_log.offset(),
            effective_topology: scheduler.effective_topology.clone(),
            topology_epoch: scheduler.topology_epoch,
            preemption_requests: scheduler.preemption_requests.clone(),
            nodes: scheduler
                .nodes
                .iter()
                .map(|node| LineageNodeSnapshot {
                    id: node.id.clone(),
                    time_mapping: node.time_mapping,
                    counter: node.counter,
                })
                .collect(),
        }
    }

    pub(in crate::scheduler) fn matches_context(&self, other: &Self) -> bool {
        self.configuration == other.configuration
            && self.event_log_offset == other.event_log_offset
            && self.effective_topology == other.effective_topology
            && self.topology_epoch == other.topology_epoch
            && self.preemption_requests == other.preemption_requests
            && self.nodes.len() == other.nodes.len()
            && self
                .nodes
                .iter()
                .zip(&other.nodes)
                .all(|(left, right)| left.id == right.id && left.time_mapping == right.time_mapping)
    }

    pub(in crate::scheduler) fn matches_scheduler(&self, scheduler: &SingleScheduler) -> bool {
        self.configuration == scheduler.configuration
            && self.event_log_offset == scheduler.event_log.offset()
            && self.effective_topology == scheduler.effective_topology
            && self.topology_epoch == scheduler.topology_epoch
            && self.preemption_requests == scheduler.preemption_requests
            && self.nodes.len() == scheduler.nodes.len()
            && self
                .nodes
                .iter()
                .zip(&scheduler.nodes)
                .all(|(left, right)| left.id == right.id && left.time_mapping == right.time_mapping)
    }
}

#[derive(Debug)]
struct CanonicalExtension {
    previous: Option<Arc<CanonicalExtension>>,
    before: LineageContext,
    after: LineageContext,
    affected_node: NodeId,
    generation: u64,
}

#[derive(Clone, Debug)]
pub(in crate::scheduler) struct HeldRunLineage {
    controller: HeldHostStopController,
    union: Arc<()>,
    actor_generation: u64,
    root: Arc<LineageContext>,
    tip: Option<Arc<CanonicalExtension>>,
}

fn rejected(message: &str) -> SchedulerError {
    SchedulerError::BoundaryViolation {
        message: message.to_owned(),
    }
}

impl HeldRunLineage {
    pub(super) fn begin(
        controller: HeldHostStopController,
        actor_generation: u64,
        scheduler: &SingleScheduler,
    ) -> Self {
        Self {
            controller,
            union: Arc::new(()),
            actor_generation,
            root: Arc::new(LineageContext::capture(scheduler)),
            tip: None,
        }
    }

    fn current_context(&self) -> &LineageContext {
        self.tip.as_ref().map_or(&self.root, |tip| &tip.after)
    }

    pub(super) fn context_matches(&self, context: &LineageContext) -> bool {
        self.current_context().matches_context(context)
    }

    pub(super) fn authenticate(
        &self,
        controller: &HeldHostStopController,
        actor_generation: u64,
        run: &PreparedHostRun,
        scheduler: &SingleScheduler,
    ) -> Result<(), SchedulerError> {
        let retained = run
            .canonical_lineage
            .as_ref()
            .ok_or_else(|| rejected("held RUN has no actual canonical union lineage"))?;
        let same_tip = match (&self.tip, &retained.tip) {
            (None, None) => true,
            (Some(left), Some(right)) => Arc::ptr_eq(left, right),
            _ => false,
        };
        if self.controller != *controller
            || self.actor_generation != actor_generation
            || !Arc::ptr_eq(&self.union, &retained.union)
            || !same_tip
            || !self.current_context().matches_scheduler(scheduler)
        {
            return Err(rejected(
                "held RUN changed its canonical actor, union or extension tip",
            ));
        }
        Ok(())
    }

    pub(super) fn extend_commit(
        &mut self,
        before: LineageContext,
        after: &SingleScheduler,
        affected_node: &NodeId,
    ) -> Result<(), SchedulerError> {
        self.ensure_extension_room()?;
        if !self.current_context().matches_context(&before)
            || before.configuration.def != after.configuration.def
            || before.effective_topology != after.effective_topology
            || before.topology_epoch != after.topology_epoch
            || after.event_log.offset().events < before.event_log_offset.events
            || after.event_log.offset().bytes < before.event_log_offset.bytes
            || before.nodes.len() != after.nodes.len()
            || before
                .nodes
                .iter()
                .zip(&after.nodes)
                .any(|(before, after)| {
                    before.id != after.id
                        || before.time_mapping != after.time_mapping
                        || (before.id.node != *affected_node && before.counter != after.counter)
                })
            || before
                .preemption_requests
                .iter()
                .filter(|command| command.node != *affected_node)
                .ne(after
                    .preemption_requests
                    .iter()
                    .filter(|command| command.node != *affected_node))
        {
            return Err(rejected("canonical commit changed unrelated RUN authority"));
        }
        let generation = self
            .tip
            .as_ref()
            .map_or(Some(1), |tip| tip.generation.checked_add(1))
            .ok_or_else(|| rejected("canonical extension generation exhausted"))?;
        self.tip = Some(Arc::new(CanonicalExtension {
            previous: self.tip.clone(),
            before,
            after: LineageContext::capture(after),
            affected_node: affected_node.clone(),
            generation,
        }));
        Ok(())
    }

    pub(super) fn ensure_extension_room(&self) -> Result<(), SchedulerError> {
        if self
            .tip
            .as_ref()
            .is_some_and(|tip| tip.generation >= MAX_CANONICAL_EXTENSIONS)
        {
            return Err(rejected("canonical extension evidence capacity exhausted"));
        }
        Ok(())
    }

    pub(in crate::scheduler) fn validate_context(
        &self,
        original: &LineageContext,
        scheduler: &SingleScheduler,
    ) -> bool {
        // Rewalk the retained chain rather than accepting a matching final
        // hash or numeric generation as authority for an unrelated mutation.
        let mut cursor = self.tip.as_ref();
        let mut origin_bound = original.matches_context(&self.root);
        while let Some(extension) = cursor {
            origin_bound |= original.matches_context(&extension.after);
            let previous = extension
                .previous
                .as_ref()
                .map_or(self.root.as_ref(), |tip| &tip.after);
            if !previous.matches_context(&extension.before)
                || !extension
                    .after
                    .nodes
                    .iter()
                    .any(|node| node.id.node == extension.affected_node)
            {
                return false;
            }
            cursor = extension.previous.as_ref();
        }
        origin_bound && self.current_context().matches_scheduler(scheduler)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prepared_peer_commit() -> (
        SingleScheduler,
        PreparedHostRun,
        HeldRunLineage,
        HeldHostStopController,
    ) {
        let nodes = ["a", "b"]
            .into_iter()
            .map(|name| SchedulerScenarioNode {
                id: SchedulerNodeId {
                    node: NodeId {
                        name: name.to_owned(),
                    },
                    kind: SchedulingNodeKind::Vm,
                },
                counter: NodeCounter { ticks: 0 },
                activity: SchedulerNodeActivity::Runnable,
                network_lookahead: NetworkLookahead::Infinite,
                exact_local_event: ExactLocalEvent::NoArmedTimer,
            })
            .collect();
        let scheduler = SingleScheduler::new(SchedulerLivenessScenario::from_canonical_material(
            "private-canonical-lineage",
            64,
            SimInstant { ticks: 64 },
            nodes,
            Vec::new(),
        ))
        .unwrap_or_else(|error| panic!("actual planner fixture: {error}"));
        let mut prepared = scheduler
            .prepare_host_concurrent_quantum_limited(
                QuantumRequest {
                    configuration: scheduler.configuration().clone(),
                    control: Vec::new(),
                },
                2,
            )
            .unwrap_or_else(|error| panic!("actual two-node finalized PICK: {error}"));
        let controller = HeldHostStopController::new();
        let mut lineage = HeldRunLineage::begin(controller.clone(), 1, &prepared.next);
        let mut run = prepared.runs.remove(0);
        run.canonical_lineage = Some(lineage.clone());
        let peer = prepared.runs.remove(0);
        let before = LineageContext::capture(&prepared.next);
        // The physical reached coordinate models a backend stop. The actual
        // scheduler STEP and its immutable configuration/prefix are exercised.
        prepared
            .next
            .commit_prepared_host_run(peer, 40, &[], Vec::new(), Vec::new())
            .unwrap_or_else(|error| panic!("actual canonical peer STEP: {error}"));
        lineage
            .extend_commit(
                before,
                &prepared.next,
                &NodeId {
                    name: String::from("b"),
                },
            )
            .unwrap_or_else(|error| {
                panic!("live actor records exact before/after publication: {error}")
            });
        (prepared.next, run, lineage, controller)
    }

    #[test]
    fn canonical_peer_extension_preserves_original_owner_and_rejects_replayed_tip() {
        let (mut scheduler, mut run, lineage, controller) = prepared_peer_commit();
        assert!(
            lineage
                .authenticate(&controller, 1, &run, &scheduler)
                .is_err()
        );
        run.canonical_lineage = Some(lineage.clone());
        lineage
            .authenticate(&controller, 1, &run, &scheduler)
            .unwrap_or_else(|error| panic!("exact live extension tip: {error}"));
        let original = run.admission.clone();
        let refreshed = scheduler
            .refresh_input_boundary_run(&run, NodeCounter { ticks: 10 })
            .unwrap_or_else(|error| {
                panic!("peer STEP is a retained private canonical extension: {error}")
            });
        assert_eq!(
            refreshed.admission.control_token(),
            original.control_token()
        );
        assert_eq!(refreshed.admission.context(), original.context());
        assert_eq!(refreshed.plan.before, NodeCounter { ticks: 0 });

        let foreign = HeldRunLineage::begin(controller.clone(), 1, &scheduler);
        assert!(
            foreign
                .authenticate(&controller, 1, &run, &scheduler)
                .is_err()
        );
        assert!(
            lineage
                .authenticate(&HeldHostStopController::new(), 1, &run, &scheduler)
                .is_err()
        );
        assert!(
            lineage
                .authenticate(&controller, 2, &run, &scheduler)
                .is_err()
        );
    }

    #[test]
    fn unrelated_prefix_configuration_topology_command_and_mapping_refuse_extension_readmission() {
        for change in 0..5 {
            let (mut scheduler, mut run, lineage, controller) = prepared_peer_commit();
            run.canonical_lineage = Some(lineage.clone());
            match change {
                0 => {
                    QuantumLoop::append_backend_observable_events(
                        &mut scheduler,
                        vec![ObservableEvent::console_output(
                            VirtualTime { ticks: 40 },
                            NodeId {
                                name: String::from("b"),
                            },
                            b"unrelated".to_vec(),
                        )],
                    )
                    .unwrap_or_else(|error| panic!("actual unrelated prefix append: {error}"));
                }
                1 => {
                    scheduler.configuration =
                        Configuration::genesis(crate::ScenarioDef::from_canonical_material(
                            "unrelated-definition",
                            "changed",
                        ))
                }
                2 => scheduler.topology_epoch += 1,
                3 => scheduler.preemption_requests.push(PreemptionDecision {
                    node: run.plan.node.node.clone(),
                    at: SimInstant { ticks: 60 },
                    kind: PreemptionKind::VcpuSwitch {
                        from_vcpu: VcpuId { index: 0 },
                        to_vcpu: VcpuId { index: 1 },
                    },
                }),
                _ => {
                    scheduler.nodes[run.plan.index].time_mapping = NodeTimeMapping {
                        anchor_counter: NodeCounter { ticks: 1 },
                        anchor_time: SimInstant::EPOCH,
                    }
                }
            }
            let publications = scheduler.ceiling_publications.len();
            assert!(
                lineage
                    .authenticate(&controller, 1, &run, &scheduler)
                    .is_err()
            );
            assert!(
                scheduler
                    .refresh_input_boundary_run(&run, NodeCounter { ticks: 10 })
                    .is_err()
            );
            assert_eq!(scheduler.ceiling_publications.len(), publications);
            assert_eq!(
                scheduler.nodes[run.plan.index].counter,
                NodeCounter { ticks: 0 }
            );
        }
    }
}
