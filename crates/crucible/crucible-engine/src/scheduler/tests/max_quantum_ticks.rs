//! Unit tests for deterministic per-RUN virtual-time step capping (`max_quantum_ticks`).

use super::*;
use crate::model::{
    AssertionDef, AssertionId, Properties, Property, ReadyPoint, RegexProgram, VmArchitecture,
    WhiteBoxPolicy, World, WorldNode,
};
use crate::trigger::{
    Action, BlackBoxHostOracle, Condition, ConditionEvaluationPass, ConditionLeaf, Event,
    EventGraph, EventGraphState, HostAssertionEvaluator, HostAssertionOutcomeKind,
};
use crate::{
    AdvanceOutcome, BackendEffect, BackendError, BackendQuantumLoop, BackendSnapshot,
    FingerprintSample, Icount, MockSimulationBackend, NodeId, ObservableEvent, StepObservation,
};

fn single_vm_scenario(time_limit_ticks: u64, quantum_budget: u64) -> SchedulerLivenessScenario {
    let node = SchedulerNodeId {
        node: NodeId {
            name: String::from("vm-0"),
        },
        kind: SchedulingNodeKind::Vm,
    };
    SchedulerLivenessScenario::from_canonical_material(
        "max-quantum-ticks-single-vm",
        quantum_budget,
        SimInstant {
            ticks: time_limit_ticks,
        },
        vec![SchedulerScenarioNode {
            id: node,
            counter: NodeCounter { ticks: 0 },
            activity: SchedulerNodeActivity::Runnable,
            network_lookahead: NetworkLookahead::Infinite,
            exact_local_event: ExactLocalEvent::NoArmedTimer,
        }],
        Vec::new(),
    )
}

fn single_vm_world() -> World {
    World::from_nodes(vec![WorldNode {
        id: NodeId {
            name: String::from("vm-0"),
        },
        arch: VmArchitecture::X86_64,
        memory_mib: crate::model::NodeTemplate::DEFAULT_MEMORY_MIB,
        cmdline: String::new(),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 1 },
        },
        white_box: WhiteBoxPolicy::Disabled,
        smp_vcpus: crate::model::NodeTemplate::DEFAULT_SMP_VCPUS,
        kernel: None,
        root_image: None,
        initrd: None,
    }])
    .expect("single-VM world should validate")
}

#[test]
fn max_quantum_ticks_defaults_to_none_and_treats_zero_as_disabled() {
    let time_limit = 5_000_u64;
    let mut default_scheduler =
        SingleScheduler::new(single_vm_scenario(time_limit, 64)).expect("build default scheduler");
    assert_eq!(default_scheduler.max_quantum_ticks(), None);

    let outcome = default_scheduler
        .drive_quantum(QuantumRequest {
            configuration: default_scheduler.configuration().clone(),
            control: Vec::new(),
        })
        .expect("drive unsliced quantum");
    assert_eq!(outcome.frontier, VirtualTime { ticks: time_limit });
    assert_eq!(default_scheduler.quanta(), 1);

    let mut zero_capped = SingleScheduler::new(single_vm_scenario(time_limit, 64))
        .expect("build zero-capped scheduler")
        .with_max_quantum_ticks(Some(0));
    assert_eq!(zero_capped.max_quantum_ticks(), None);

    let zero_outcome = zero_capped
        .drive_quantum(QuantumRequest {
            configuration: zero_capped.configuration().clone(),
            control: Vec::new(),
        })
        .expect("drive zero-capped quantum");
    assert_eq!(zero_outcome.frontier, VirtualTime { ticks: time_limit });
    assert_eq!(zero_capped.quanta(), 1);
}

#[test]
fn max_quantum_ticks_slices_long_time_limit_deterministically_without_parking_idle() {
    let time_limit = 5_000_u64;
    let step = 1_500_u64;
    let mut scheduler = SingleScheduler::new(single_vm_scenario(time_limit, 64))
        .expect("build sliced scheduler")
        .with_max_quantum_ticks(Some(step));
    assert_eq!(scheduler.max_quantum_ticks(), Some(step));

    let mut frontiers = Vec::new();
    while !scheduler.reached_time_limit().expect("check time limit") {
        let outcome = scheduler
            .drive_quantum(QuantumRequest {
                configuration: scheduler.configuration().clone(),
                control: Vec::new(),
            })
            .expect("drive sliced quantum");
        frontiers.push(outcome.frontier.ticks);
        if outcome.frontier.ticks < time_limit {
            assert_eq!(scheduler.nodes[0].activity, SchedulerNodeActivity::Runnable);
        }
    }

    assert_eq!(frontiers, vec![1_500, 3_000, 4_500, 5_000]);
    assert_eq!(scheduler.quanta(), 4);
}

#[test]
fn max_quantum_ticks_does_not_override_tighter_horizons_and_keeps_exact_timer_quiescence() {
    let node_id = SchedulerNodeId {
        node: NodeId {
            name: String::from("vm-0"),
        },
        kind: SchedulingNodeKind::Vm,
    };
    let scenario = SchedulerLivenessScenario::from_canonical_material(
        "max-quantum-ticks-tighter-timer",
        64,
        SimInstant { ticks: 10_000 },
        vec![SchedulerScenarioNode {
            id: node_id,
            counter: NodeCounter { ticks: 0 },
            activity: SchedulerNodeActivity::Runnable,
            network_lookahead: NetworkLookahead::Infinite,
            exact_local_event: ExactLocalEvent::TimerDeadline {
                virtual_time: SimInstant { ticks: 1_000 },
            },
        }],
        Vec::new(),
    );

    // Step equal to the exact timer deadline preserves genuine quiescence.
    let mut exact_match = SingleScheduler::new(scenario.clone())
        .expect("build exact-match scheduler")
        .with_max_quantum_ticks(Some(1_000));
    let exact_outcome = exact_match
        .drive_quantum(QuantumRequest {
            configuration: exact_match.configuration().clone(),
            control: Vec::new(),
        })
        .expect("drive exact timer quantum");
    assert_eq!(exact_outcome.frontier, VirtualTime { ticks: 1_000 });
    assert_eq!(exact_match.nodes[0].activity, SchedulerNodeActivity::Idle);

    // Larger step does not override the tighter timer deadline.
    let mut larger_step = SingleScheduler::new(scenario)
        .expect("build larger-step scheduler")
        .with_max_quantum_ticks(Some(5_000));
    let larger_outcome = larger_step
        .drive_quantum(QuantumRequest {
            configuration: larger_step.configuration().clone(),
            control: Vec::new(),
        })
        .expect("drive larger-step quantum");
    assert_eq!(larger_outcome.frontier, VirtualTime { ticks: 1_000 });
    assert_eq!(larger_step.nodes[0].activity, SchedulerNodeActivity::Idle);
}

#[test]
fn max_quantum_ticks_slices_far_idle_wake_deadlines() {
    let node_id = SchedulerNodeId {
        node: NodeId {
            name: String::from("vm-0"),
        },
        kind: SchedulingNodeKind::Vm,
    };
    let scenario = SchedulerLivenessScenario::from_canonical_material(
        "max-quantum-ticks-idle-wake",
        64,
        SimInstant { ticks: 10_000 },
        vec![SchedulerScenarioNode {
            id: node_id,
            counter: NodeCounter { ticks: 0 },
            activity: SchedulerNodeActivity::Idle,
            network_lookahead: NetworkLookahead::Infinite,
            exact_local_event: ExactLocalEvent::TimerDeadline {
                virtual_time: SimInstant { ticks: 2_500 },
            },
        }],
        Vec::new(),
    );

    let mut scheduler = SingleScheduler::new(scenario)
        .expect("build idle-wake scheduler")
        .with_max_quantum_ticks(Some(1_000));

    let mut frontiers = Vec::new();
    for _ in 0..3 {
        let outcome = scheduler
            .drive_quantum(QuantumRequest {
                configuration: scheduler.configuration().clone(),
                control: Vec::new(),
            })
            .expect("drive idle-wake slice");
        frontiers.push(outcome.frontier.ticks);
    }

    assert_eq!(frontiers, vec![1_000, 2_000, 2_500]);
    assert_eq!(scheduler.nodes[0].activity, SchedulerNodeActivity::Idle);
}

/// Minimal single-VM backend that drains scripted console lines at each RUN
/// boundary once virtual time reaches their timestamp.
struct ConsoleScriptBackend {
    inner: MockSimulationBackend,
    scripted_lines: Vec<(u64, Vec<u8>, bool)>,
    observed_run_ceilings: Vec<u64>,
}

impl ConsoleScriptBackend {
    fn new(scripted_lines: Vec<(u64, Vec<u8>)>) -> Self {
        Self {
            inner: MockSimulationBackend::new(),
            scripted_lines: scripted_lines
                .into_iter()
                .map(|(at, bytes)| (at, bytes, false))
                .collect(),
            observed_run_ceilings: Vec::new(),
        }
    }
}

impl SimulationBackend for ConsoleScriptBackend {
    fn io_inventory_authority(&self) -> crate::BackendIoInventoryAuthority {
        crate::BackendIoInventoryAuthority::SchedulerOwnedModel
    }

    fn step_to(&mut self, ceiling: VirtualTime) -> Result<StepObservation, BackendError> {
        self.inner.step_to(ceiling)
    }

    fn apply(&mut self, effect: &BackendEffect, at: VirtualTime) -> Result<(), BackendError> {
        self.inner.apply(effect, at)
    }

    fn apply_to_node(
        &mut self,
        node: &NodeId,
        effect: &BackendEffect,
        at: VirtualTime,
    ) -> Result<(), BackendError> {
        self.inner.apply_to_node(node, effect, at)
    }

    fn snapshot(&mut self) -> Result<BackendSnapshot, BackendError> {
        self.inner.snapshot()
    }

    fn restore(&mut self, snapshot: &BackendSnapshot) -> Result<(), BackendError> {
        self.inner.restore(snapshot)
    }

    fn now(&self) -> VirtualTime {
        self.inner.now()
    }

    fn fingerprint(&mut self, node: NodeId) -> Result<FingerprintSample, BackendError> {
        self.inner.fingerprint(node)
    }

    fn shutdown(&mut self) -> Result<(), BackendError> {
        self.inner.shutdown()
    }
}

impl ConcurrentSimulationBackend for ConsoleScriptBackend {
    fn execute_concurrent_runs(
        &mut self,
        runs: Vec<ConcurrentBackendRun>,
        _max_host_workers: usize,
    ) -> Result<Vec<ConcurrentBackendRunResult>, BackendError> {
        runs.into_iter()
            .map(|run| {
                let node = run.node().clone();
                let ceiling = run.ceiling();
                self.observed_run_ceilings.push(ceiling.ticks);
                let step =
                    StepObservation::from_advance_outcome(ceiling, AdvanceOutcome::ReachedHorizon);
                self.inner.step_node_to(&node, step.reached)?;
                let reached_time = NodeCounter {
                    ticks: step.reached.ticks,
                }
                .to_virtual()
                .ticks;
                let mut observations = Vec::new();
                for (at_ticks, bytes, emitted) in &mut self.scripted_lines {
                    if !*emitted && *at_ticks <= reached_time {
                        *emitted = true;
                        observations.push(ObservableEvent::console_output(
                            VirtualTime { ticks: *at_ticks },
                            node.clone(),
                            bytes.clone(),
                        ));
                    }
                }
                Ok(ConcurrentBackendRunResult::Completed(
                    ConcurrentBackendRunOutcome {
                        node,
                        step,
                        rng_evidence: Vec::new(),
                        network_outputs: Vec::new(),
                        observations,
                        block_ops: Vec::new(),
                        ninep_ops: Vec::new(),
                    },
                ))
            })
            .collect()
    }
}

#[test]
fn max_quantum_ticks_stops_single_vm_immediately_when_console_match_fires() {
    let time_limit = 30_000_000_000_000_u64; // 30s in ps ticks
    let step = 500_000_000_000_u64; // 500ms in ps ticks
    let emit_at = 2_400_000_000_000_u64; // 2.4s -> caught on the 2.5s (5th) slice
    let world = single_vm_world();
    let vm = NodeId {
        name: String::from("vm-0"),
    };

    let scheduler = SingleScheduler::new(single_vm_scenario(time_limit, 1_000).with_world(&world))
        .expect("build single-VM scheduler")
        .with_max_quantum_ticks(Some(step));
    let backend = ConsoleScriptBackend::new(vec![(emit_at, b"CRUCIBLE_WORKLOAD_OK\n".to_vec())]);
    let mut adapter = BackendQuantumLoop::new(scheduler, backend);

    let graph = EventGraph::new_for_world(
        vec![Event::once(
            crate::model::EventId::from_name("workload-ok"),
            Some(Condition::console_match(
                vm.clone(),
                RegexProgram::from_pattern("CRUCIBLE_WORKLOAD_OK"),
            )),
            Action::Pass,
        )],
        &world,
    )
    .expect("console_match pass event graph should validate");
    let mut trigger_state = EventGraphState::new();

    let properties = Properties::from_assertions_for_world(
        &world,
        vec![AssertionDef {
            id: AssertionId::from_name("no-bug-found"),
            message: String::from("guest must not print CRUCIBLE_BUG_FOUND"),
            property: Property::Always {
                predicate: Condition::not(Condition::console_match(
                    vm,
                    RegexProgram::from_pattern("CRUCIBLE_BUG_FOUND"),
                )),
            },
        }],
    )
    .expect("console_match always assertion should validate");
    let mut assertions = HostAssertionEvaluator::new(&properties);
    let mut oracle = BlackBoxHostOracle;

    let mut configuration = adapter.loop_impl().configuration().clone();
    let mut passed_at_quantum = None;
    for quantum in 1..=60 {
        let result = adapter
            .drive_concurrent_quantum(
                QuantumRequest {
                    configuration: configuration.clone(),
                    control: Vec::new(),
                },
                1,
            )
            .expect("drive 500ms slice");
        configuration = result
            .outcomes
            .last()
            .expect("slice must commit an outcome")
            .configuration
            .clone();

        let prefix = adapter.loop_impl().condition_event_log_prefix();
        assertions.observe_prefix(prefix, &mut oracle);
        let mut pass =
            ConditionEvaluationPass::from_log_prefix_ref(prefix, |_leaf: ConditionLeaf<'_>| false);
        let firings = pass.evaluate_event_graph_at_frontier(
            &graph,
            &mut trigger_state,
            adapter.loop_impl().frontier(),
        );
        if firings
            .iter()
            .any(|firing| matches!(firing.action(), Action::Pass))
        {
            passed_at_quantum = Some(quantum);
            break;
        }
    }

    assert_eq!(passed_at_quantum, Some(5));
    assert_eq!(
        adapter.loop_impl().frontier(),
        VirtualTime {
            ticks: 2_500_000_000_000
        }
    );
    assert_eq!(adapter.backend().observed_run_ceilings.len(), 5);
    let expected_ceilings: Vec<u64> = (1..=5).map(|slice| slice * step).collect();
    assert_eq!(adapter.backend().observed_run_ceilings, expected_ceilings);

    let report = assertions.finalize_prefix(
        adapter.loop_impl().condition_event_log_prefix(),
        &mut oracle,
    );
    assert!(
        report
            .outcomes()
            .iter()
            .all(|outcome| outcome.kind != HostAssertionOutcomeKind::Violated)
    );
}
