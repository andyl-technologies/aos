//! Frontier-committed black-box observation ordering and deferred pulse regressions.

use super::*;
use crate::model::{
    AssertionDef, AssertionId, FramePredicate, Properties, Property, ReadyPoint, RegexProgram,
    VmArchitecture, WhiteBoxPolicy, World, WorldNode,
};
use crate::trigger::{
    Action, BlackBoxHostOracle, Condition, ConditionEvaluationPass, ConditionLeaf, Event,
    EventGraph, EventGraphState, HostAssertionEvaluator, HostAssertionOutcomeKind,
    OfflineAssertionChecker,
};

struct LeapfrogObservationBackend {
    inner: MockSimulationBackend,
    network_outputs: BTreeMap<NodeId, std::collections::VecDeque<BackendNetworkOutput>>,
    scheduled_observations: BTreeMap<NodeId, Vec<(u64, ObservableEvent)>>,
    delivered_observations: BTreeSet<(NodeId, usize)>,
    retained_dispatch: BTreeMap<NodeId, BackendRunDispatchBoundary>,
}

impl LeapfrogObservationBackend {
    fn new() -> Self {
        Self {
            inner: MockSimulationBackend::new(),
            network_outputs: BTreeMap::new(),
            scheduled_observations: BTreeMap::new(),
            delivered_observations: BTreeSet::new(),
            retained_dispatch: BTreeMap::new(),
        }
    }

    fn with_network_output(
        mut self,
        source: &str,
        destination: &str,
        emit_tick: u64,
        tag: &[u8],
    ) -> Self {
        let node = NodeId {
            name: source.to_owned(),
        };
        let outputs = self.network_outputs.entry(node.clone()).or_default();
        let sequence = outputs.len() as u64;
        let mut payload = vec![0_u8; 60];
        payload[..6].copy_from_slice(&[0xff; 6]);
        payload[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        payload[12..14].copy_from_slice(&[0x08, 0x00]);
        let end = (14 + tag.len()).min(payload.len());
        payload[14..end].copy_from_slice(&tag[..(end - 14)]);
        outputs.push_back(BackendNetworkOutput {
            source: node,
            destination: NodeId {
                name: destination.to_owned(),
            },
            emit_icount: Icount { retired: emit_tick },
            sequence,
            payload,
            route: None,
            fault_continuation: BackendNetworkFaultContinuation::default(),
        });
        self
    }

    fn with_observation(
        mut self,
        node_name: &str,
        trigger_tick: u64,
        event: ObservableEvent,
    ) -> Self {
        self.scheduled_observations
            .entry(NodeId {
                name: node_name.to_owned(),
            })
            .or_default()
            .push((trigger_tick, event));
        self
    }

    fn take_due_observations(&mut self, node: &NodeId, reached: u64) -> Vec<ObservableEvent> {
        let Some(entries) = self.scheduled_observations.get(node) else {
            return Vec::new();
        };
        let mut ready = Vec::new();
        for (index, (trigger_tick, event)) in entries.iter().enumerate() {
            if *trigger_tick <= reached && self.delivered_observations.insert((node.clone(), index))
            {
                ready.push(event.clone());
            }
        }
        ready
    }
}

impl SimulationBackend for LeapfrogObservationBackend {
    fn dispatch_contract(&self) -> crate::BackendDispatchContract {
        crate::BackendDispatchContract::ControlV3
    }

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

    fn stage_dispatch_boundary_effect(
        &mut self,
        boundary: &BackendRunDispatchBoundary,
        key: &ScheduledEventKey,
        effect: &BackendEffect,
        at: VirtualTime,
    ) -> Result<(), BackendError> {
        if self.retained_dispatch.get(boundary.admission.node()) != Some(boundary)
            || at.ticks != boundary.reached.ticks
        {
            return Err(BackendError::Rejected {
                message: String::from("modeled dispatch input changed owner"),
            });
        }
        boundary
            .admission
            .validate_input_delivery_coordinate(key, NodeCounter { ticks: at.ticks })?;
        self.inner
            .apply_to_node(boundary.admission.node(), effect, at)
    }
}

impl ConcurrentSimulationBackend for LeapfrogObservationBackend {
    fn execute_concurrent_runs(
        &mut self,
        runs: Vec<ConcurrentBackendRun>,
        _max_host_workers: usize,
    ) -> Result<Vec<ConcurrentBackendRunResult>, BackendError> {
        runs.into_iter()
            .map(|run| {
                let node = run.node().clone();
                let network_outputs = self
                    .network_outputs
                    .get_mut(&node)
                    .filter(|outputs| {
                        outputs
                            .front()
                            .is_some_and(|output| output.emit_icount.retired <= run.ceiling().ticks)
                    })
                    .and_then(std::collections::VecDeque::pop_front)
                    .into_iter()
                    .collect::<Vec<_>>();
                let outcome =
                    network_outputs
                        .first()
                        .map_or(AdvanceOutcome::ReachedHorizon, |output| {
                            AdvanceOutcome::Paused {
                                at: output.emit_icount,
                            }
                        });
                let mut step = StepObservation::from_advance_outcome(run.ceiling(), outcome);
                if !network_outputs.is_empty() {
                    step.physical_stop = crate::BackendPhysicalStop::NetworkOutput;
                }
                self.inner.step_node_to(&node, step.reached)?;
                step.applied_preemptions = run
                    .preemptions
                    .into_iter()
                    .filter(|command| command.at.ticks <= step.reached.ticks)
                    .collect();
                let observations = self.take_due_observations(&node, step.reached.ticks);
                Ok(ConcurrentBackendRunResult::Completed(
                    ConcurrentBackendRunOutcome {
                        node,
                        step,
                        rng_evidence: Vec::new(),
                        network_outputs,
                        observations,
                        block_ops: Vec::new(),
                        ninep_ops: Vec::new(),
                    },
                ))
            })
            .collect()
    }

    fn resume_dispatch_boundary(
        &mut self,
        run: ConcurrentBackendRun,
        boundary: &BackendRunDispatchBoundary,
    ) -> Result<ConcurrentBackendRunResult, BackendError> {
        if self.retained_dispatch.get(run.node()) != Some(boundary)
            || run.admission.context() != boundary.admission.context()
            || run.admission.control_token() != boundary.admission.control_token()
            || run.admission.input_inventory().generation()
                <= boundary.admission.input_inventory().generation()
        {
            return Err(BackendError::Rejected {
                message: String::from("modeled dispatch readmission changed owner"),
            });
        }
        self.retained_dispatch.remove(run.node());
        let mut results = self.execute_concurrent_runs(vec![run], 1)?;
        Ok(results.remove(0))
    }
}

fn leapfrog_world() -> World {
    let make_node = |name: &str| WorldNode {
        id: NodeId {
            name: name.to_owned(),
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
    };
    World::from_nodes(vec![
        make_node("node-a"),
        make_node("node-b"),
        make_node("node-c"),
    ])
    .expect("three-node leapfrog world should validate")
}

fn leapfrog_scheduler() -> SingleScheduler {
    const LATENCY: u64 = 64;
    let node_a = NodeId {
        name: String::from("node-a"),
    };
    let node_b = NodeId {
        name: String::from("node-b"),
    };
    // All three VMs start at 0 on a 64-tick lookahead ring:
    //   Round 1: node-a stops at 20 (TX -> node-b delivered at 84), node-b -> 63, node-c -> 63.
    //   Round 2: node-a runs 20 -> 126 buffering ConsoleOutput(70) while frontier = 63;
    //            node-b leaps 63 -> 84 resolving BackendInput(84) while ConsoleOutput(70) is still pending;
    //            node-c advances past 84 raising frontier = 84 < prefix.point().at() = 126,
    //            draining ConsoleOutput(70) strictly before NetworkDelivered(84).
    let mut scenario = SchedulerLivenessScenario::from_canonical_material(
        "test-leapfrog-observation-order",
        256,
        SimInstant { ticks: 500 },
        vec![
            test_scenario_node(
                "node-a",
                0,
                SchedulerNodeActivity::Runnable,
                NetworkLookahead::Infinite,
                ExactLocalEvent::NoArmedTimer,
            ),
            test_scenario_node(
                "node-b",
                0,
                SchedulerNodeActivity::Runnable,
                NetworkLookahead::Infinite,
                ExactLocalEvent::TimerDeadline {
                    virtual_time: SimInstant { ticks: 200 },
                },
            ),
            test_scenario_node(
                "node-c",
                0,
                SchedulerNodeActivity::Runnable,
                NetworkLookahead::Infinite,
                ExactLocalEvent::NoArmedTimer,
            ),
        ],
        Vec::new(),
    );
    scenario.effective_topology = SchedulerLookaheadGraph::from_edges(vec![
        SchedulerLookaheadEdge {
            from: scheduler_node("node-a", SchedulingNodeKind::Vm),
            to: scheduler_node("node-b", SchedulingNodeKind::Vm),
            minimum_latency: SimDuration { ticks: LATENCY },
        },
        SchedulerLookaheadEdge {
            from: scheduler_node("node-b", SchedulingNodeKind::Vm),
            to: scheduler_node("node-c", SchedulingNodeKind::Vm),
            minimum_latency: SimDuration { ticks: LATENCY },
        },
        SchedulerLookaheadEdge {
            from: scheduler_node("node-c", SchedulingNodeKind::Vm),
            to: scheduler_node("node-a", SchedulingNodeKind::Vm),
            minimum_latency: SimDuration { ticks: LATENCY },
        },
    ]);
    let mut scheduler = SingleScheduler::new(scenario).expect("leapfrog scheduler should build");
    let link_id = scheduler_link_id_for_nodes(&node_a, &node_b);
    let direction = NetworkLinkDirection::EndpointAToEndpointB;
    let link = crucible_device::NetLink::new(0, LATENCY, 1, crucible_device::LinkFaults::none())
        .expect("leapfrog link should build");
    scheduler.world_network_links.insert(
        (link_id.clone(), direction),
        WorldNetworkLinkRuntime {
            canonical_id: link_id.clone(),
            endpoint_a: node_a,
            endpoint_b: node_b,
            direction,
            scheduler_node: scheduler_node("link-a-b", SchedulingNodeKind::Network),
            rng_stream: RngStreamId::for_link(link_id.name.clone()),
            fault_id: crate::DeviceId::from_name("link-a-b"),
            link,
        },
    );
    scheduler.world_network_rng_positions.insert(link_id, 0);
    scheduler
}

struct LeapfrogRunSummary {
    entries: Vec<SchedulerEventLogEntry>,
    offset: EventLogOffset,
    console_trigger_fires: usize,
    network_trigger_fires: usize,
    online_verdict: AssertionRunVerdict,
    sometimes_bug_satisfied: bool,
    always_no_bug_violated: bool,
}

fn run_leapfrog_scenario(max_host_workers: usize) -> LeapfrogRunSummary {
    let world = leapfrog_world();
    let node_a = NodeId {
        name: String::from("node-a"),
    };
    let bug_regex = RegexProgram::from_pattern("CRUCIBLE_BUG_FOUND");
    let properties = Properties::from_assertions_for_world(
        &world,
        vec![
            AssertionDef {
                id: AssertionId::from_name("sometimes-bug-found"),
                message: String::from("bug marker appeared on node-a console"),
                property: Property::Sometimes {
                    predicate: Condition::console_match(node_a.clone(), bug_regex.clone()),
                },
            },
            AssertionDef {
                id: AssertionId::from_name("always-no-bug-found"),
                message: String::from("bug marker must not appear on node-a console"),
                property: Property::Always {
                    predicate: Condition::not(Condition::console_match(
                        node_a.clone(),
                        bug_regex.clone(),
                    )),
                },
            },
        ],
    )
    .expect("leapfrog properties should validate");

    let graph = EventGraph::new_for_world(
        vec![
            Event::repeatable(
                crate::model::EventId::from_name("on-console-bug"),
                Some(Condition::console_match(node_a.clone(), bug_regex)),
                Action::Log {
                    level: crate::trigger::LogLevel::Error,
                    message: String::from("console bug observed"),
                },
            ),
            Event::once(
                crate::model::EventId::from_name("on-network-payload"),
                Some(Condition::network_match(
                    None,
                    FramePredicate::contains(b"LEAPFROG_PING".to_vec()),
                )),
                Action::Pass,
            ),
        ],
        &world,
    )
    .expect("leapfrog event graph should validate");

    let backend = LeapfrogObservationBackend::new()
        .with_network_output("node-a", "node-b", 20, b"LEAPFROG_PING")
        .with_observation(
            "node-a",
            70,
            ObservableEvent::console_output(
                VirtualTime { ticks: 70 },
                node_a,
                b"CRUCIBLE_BUG_FOUND\n".to_vec(),
            ),
        );

    let mut adapter = BackendQuantumLoop::new(leapfrog_scheduler(), backend);
    let mut configuration = adapter.loop_impl().configuration().clone();
    let mut trigger_state = EventGraphState::new();
    let mut assertion_evaluator = HostAssertionEvaluator::new(&properties);
    let mut oracle = BlackBoxHostOracle;
    let mut console_trigger_fires = 0_usize;
    let mut network_trigger_fires = 0_usize;

    // Drive until the shared frontier clears both the console observation (40)
    // and the delivered network frame (99) with additional trailing quanta so
    // non-double-firing is also exercised.
    for round in 0..64 {
        if adapter.loop_impl().frontier().ticks >= 200 {
            break;
        }
        let result = adapter
            .drive_concurrent_quantum(
                QuantumRequest {
                    configuration: configuration.clone(),
                    control: Vec::new(),
                },
                max_host_workers,
            )
            .unwrap_or_else(|error| {
                panic!(
                    "multi-VM leapfrog quantum failed (workers={max_host_workers}, round={round}, frontier={}, clocks={:?}): {error}",
                    adapter.loop_impl().frontier().ticks,
                    adapter
                        .loop_impl()
                        .nodes
                        .iter()
                        .map(|n| (n.id.node.name.as_str(), n.counter.ticks, n.activity))
                        .collect::<Vec<_>>(),
                )
            });
        configuration = result
            .outcomes
            .last()
            .expect("concurrent batch should commit at least one outcome")
            .configuration
            .clone();

        let prefix = adapter.loop_impl().condition_event_log_prefix();
        assertion_evaluator.observe_prefix(prefix, &mut oracle);
        let mut pass =
            ConditionEvaluationPass::from_log_prefix_ref(prefix, |_leaf: ConditionLeaf<'_>| false);
        let firings = pass.evaluate_event_graph_at_frontier(
            &graph,
            &mut trigger_state,
            adapter.loop_impl().frontier(),
        );
        for firing in firings.iter() {
            if firing.event().name == "on-console-bug" {
                console_trigger_fires += 1;
            } else if firing.event().name == "on-network-payload" {
                network_trigger_fires += 1;
            }
        }
    }
    assert!(
        adapter.loop_impl().frontier().ticks >= 200,
        "leapfrog scenario should reach frontier >= 200 within 64 rounds (reached {}, quanta {}, entries {}, clocks {:?})",
        adapter.loop_impl().frontier().ticks,
        adapter.loop_impl().quanta(),
        adapter.loop_impl().event_log().retained_entries().len(),
        adapter
            .loop_impl()
            .nodes
            .iter()
            .map(|n| (n.id.node.name.as_str(), n.counter.ticks, n.activity))
            .collect::<Vec<_>>(),
    );

    let final_prefix = adapter.loop_impl().condition_event_log_prefix();
    let online_report = assertion_evaluator.finalize_prefix(final_prefix, &mut oracle);
    let entries = adapter.loop_impl().event_log().retained_entries().to_vec();
    let offline_report = OfflineAssertionChecker::new()
        .check_run(&properties, &entries)
        .expect("offline assertion check must accept the canonical leapfrog log");
    assert_eq!(
        online_report.verdict(),
        offline_report.verdict(),
        "online and offline assertion verdicts must agree on deferred leapfrog pulses"
    );

    let sometimes_bug_satisfied = online_report.outcomes().iter().any(|outcome| {
        outcome.assertion.name == "sometimes-bug-found"
            && outcome.kind == HostAssertionOutcomeKind::Satisfied
    });
    let always_no_bug_violated = online_report.outcomes().iter().any(|outcome| {
        outcome.assertion.name == "always-no-bug-found"
            && outcome.kind == HostAssertionOutcomeKind::Violated
    });

    LeapfrogRunSummary {
        entries,
        offset: adapter.loop_impl().event_log_offset(),
        console_trigger_fires,
        network_trigger_fires,
        online_verdict: online_report.verdict().clone(),
        sometimes_bug_satisfied,
        always_no_bug_violated,
    }
}

#[test]
fn multi_vm_leapfrog_orders_black_box_observations_fires_console_pulse_and_matches_serial_and_concurrent()
 {
    let serial = run_leapfrog_scenario(1);
    let concurrent = run_leapfrog_scenario(3);

    // 1. Canonical event logs must be bit-for-bit identical across worker counts.
    assert_eq!(serial.offset, concurrent.offset);
    assert_eq!(serial.entries, concurrent.entries);

    // 2. Verify black-box observations are strictly non-decreasing,
    //    ConsoleOutput(70) was genuinely deferred behind a higher-timestamp
    //    entry, and ConsoleOutput(70) precedes NetworkDelivered(84).
    let mut black_box_times = Vec::new();
    let mut console_pos = None;
    let mut network_pos = None;
    let mut max_ticks_before_console = 0_u64;
    let mut running_max_ticks = 0_u64;
    for (index, entry) in serial.entries.iter().enumerate() {
        let entry_ticks = entry.at().ticks;
        if let SchedulerEventLogPayload::Observable(payload) = entry.payload() {
            if payload.black_box_observation_kind().is_some() {
                black_box_times.push(entry_ticks);
            }
            match payload {
                ObservableEventPayload::ConsoleOutput { node, bytes }
                    if node.name == "node-a" && bytes == b"CRUCIBLE_BUG_FOUND\n" =>
                {
                    assert_eq!(entry_ticks, 70);
                    max_ticks_before_console = running_max_ticks;
                    console_pos = Some(index);
                }
                ObservableEventPayload::NetworkDelivered { payload, .. }
                    if payload
                        .windows(b"LEAPFROG_PING".len())
                        .any(|w| w == b"LEAPFROG_PING") =>
                {
                    assert_eq!(entry_ticks, 84);
                    network_pos = Some(index);
                }
                _ => {}
            }
        }
        running_max_ticks = running_max_ticks.max(entry_ticks);
    }
    assert!(
        max_ticks_before_console > 70,
        "test must exercise deferred ConsoleOutput(70) behind a leading sibling (max_ticks_before_console={max_ticks_before_console})"
    );
    assert!(
        black_box_times.windows(2).all(|pair| pair[0] <= pair[1]),
        "black-box observation timestamps must be non-decreasing: {black_box_times:?}"
    );
    let console_index = console_pos.expect("ConsoleOutput(70) must be logged");
    let network_index = network_pos.expect("NetworkDelivered(84) must be logged");
    assert!(
        console_index < network_index,
        "ConsoleOutput(70) at seq {console_index} must be logged before NetworkDelivered(84) at seq {network_index}"
    );

    // 3. Verify ConsoleMatch and NetworkMatch triggers and assertions fired
    //    exactly once without silent pulse loss or double-firing.
    assert_eq!(serial.console_trigger_fires, 1);
    assert_eq!(concurrent.console_trigger_fires, 1);
    assert_eq!(serial.network_trigger_fires, 1);
    assert_eq!(concurrent.network_trigger_fires, 1);
    assert!(serial.sometimes_bug_satisfied);
    assert!(concurrent.sometimes_bug_satisfied);
    assert!(serial.always_no_bug_violated);
    assert!(concurrent.always_no_bug_violated);
    assert!(matches!(
        serial.online_verdict,
        AssertionRunVerdict::Failed { .. }
    ));
}

#[test]
fn pending_observation_tie_breaker_is_canonical_across_nodes_and_preserves_within_node_order() {
    let at = VirtualTime { ticks: 50 };
    let node_a = NodeId {
        name: String::from("node-a"),
    };
    let node_b = NodeId {
        name: String::from("node-b"),
    };

    let mut observations = vec![
        ObservableEvent::coverage_block(Icount { retired: 50 }, node_a.clone(), 0x1000, 8),
        ObservableEvent::console_output(at, node_b.clone(), b"b-first".to_vec()),
        ObservableEvent::console_output(at, node_a.clone(), b"a-first".to_vec()),
        ObservableEvent::console_output(at, node_b.clone(), b"b-second".to_vec()),
        ObservableEvent::network_delivered(at, None, b"frame".to_vec()),
        ObservableEvent::console_output(at, node_a.clone(), b"a-second".to_vec()),
    ];

    crate::scheduler::event_log::sort_pending_observations(&mut observations);

    let summary = observations
        .iter()
        .map(|event| match event.payload() {
            ObservableEventPayload::NetworkDelivered { .. } => String::from("net"),
            ObservableEventPayload::ConsoleOutput { node, bytes } => {
                format!("console:{}:{}", node.name, String::from_utf8_lossy(bytes))
            }
            ObservableEventPayload::CoverageBlock { node, .. } => {
                format!("cov:{}", node.name)
            }
            other => format!("{other:?}"),
        })
        .collect::<Vec<_>>();

    assert_eq!(
        summary,
        vec![
            "net",
            "console:node-a:a-first",
            "console:node-a:a-second",
            "console:node-b:b-first",
            "console:node-b:b-second",
            "cov:node-a",
        ]
    );
}
