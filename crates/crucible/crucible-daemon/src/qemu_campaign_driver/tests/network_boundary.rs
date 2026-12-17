//! Exact all-VM network phase boundary and discovery regressions.

use super::*;
use crucible_engine::NetworkFaultSelectable;

use super::super::network_fault_boundary::{
    NetworkFaultMarkerTracker, next_network_fault_discovery,
    next_network_fault_discovery_with_tracker, validate_phase_marker_coordinate,
};

#[test]
fn phase_marker_coordinate_errors_identify_the_node_and_exact_ticks() {
    let mut log = EventLog::new();
    let entries = network_phase_marker(&mut log, "router-a", 10);
    let expected_nodes = BTreeSet::from([node("router-b")]);

    let unknown = validate_phase_marker_coordinate(
        NetworkFaultPhase::First,
        &entries[0],
        &node("router-a"),
        &expected_nodes,
        VirtualTime { ticks: 10 },
    )
    .expect_err("unknown VM must fail closed");
    assert!(matches!(
        unknown,
        QemuFreshModeledDriverError::NetworkFaultMarkerUnknownVm {
            phase: "fault.transport.ready",
            sequence: 0,
            node,
        } if node == "router-a"
    ));

    let expected_nodes = BTreeSet::from([node("router-a")]);
    let future = validate_phase_marker_coordinate(
        NetworkFaultPhase::First,
        &entries[0],
        &node("router-a"),
        &expected_nodes,
        VirtualTime { ticks: 9 },
    )
    .expect_err("future marker must fail closed");
    assert!(matches!(
        future,
        QemuFreshModeledDriverError::NetworkFaultMarkerFuture {
            phase: "fault.transport.ready",
            sequence: 0,
            node,
            marker_tick: 10,
            frontier_tick: 9,
        } if node == "router-a"
    ));
}

#[test]
fn same_named_network_scenario_without_boot_capability_stays_serial() {
    let scenario = network_choice_scenario(&[
        "router-a",
        "router-b",
        "router-c",
        "traffic-east",
        "traffic-west",
    ]);
    let input = input_for_scenario(scenario, StopCondition::NextChoice);

    assert!(!super::super::envoy_boot::envoy_choice_free_boot_eligible(
        &input
    ));
}

struct NetworkBoundaryLifecycle {
    parked: BTreeMap<NodeId, QemuParkedCampaignMarker>,
    released: Vec<NodeId>,
    release_proofs: BTreeSet<(NodeId, String, ContentHash)>,
    checkpoint_ready: bool,
    queues_empty: bool,
    pending_network_outputs: usize,
}

impl NetworkBoundaryLifecycle {
    fn parked(nodes: &[(&str, u64)], marker: &str) -> Self {
        Self::parked_with_logical_offset(nodes, marker, 0)
    }

    fn parked_with_logical_offset(nodes: &[(&str, u64)], marker: &str, offset: u64) -> Self {
        let parked = nodes
            .iter()
            .map(|(name, pre_raw)| {
                let marker_tick = pre_raw * crucible_engine::SIM_TICKS_PER_INSTRUCTION + offset;
                let physical_tick = marker_tick + crucible_engine::SIM_TICKS_PER_INSTRUCTION;
                (
                    node(name),
                    QemuParkedCampaignMarker {
                        marker: marker.to_owned(),
                        marker_icount: Icount {
                            retired: marker_tick,
                        },
                        physical_raw_icount: Icount {
                            retired: pre_raw + 1,
                        },
                        physical_icount: Icount {
                            retired: physical_tick,
                        },
                    },
                )
            })
            .collect();
        Self {
            parked,
            released: Vec::new(),
            release_proofs: BTreeSet::new(),
            checkpoint_ready: true,
            queues_empty: true,
            pending_network_outputs: 0,
        }
    }
}

#[test]
fn ready_marker_with_nonzero_logical_offset_uses_picosecond_stop_proof() {
    let scenario = network_choice_scenario(&["router-a"]);
    let input = input_for_scenario(scenario, StopCondition::NextChoice);
    let configuration = starting_configuration(&input);
    let mut log = EventLog::new();
    let marker_tick = 10 * crucible_engine::SIM_TICKS_PER_INSTRUCTION + 73;
    let marker = log
        .append_observable_events([ObservableEvent::guest_marker(
            Icount {
                retired: marker_tick,
            },
            node("router-a"),
            MarkerId::from_name("fault.transport.ready"),
        )])
        .expect("ready marker");
    let mut lifecycle = NetworkBoundaryLifecycle::parked_with_logical_offset(
        &[("router-a", 10)],
        "fault.transport.ready",
        73,
    );

    assert!(
        next_network_fault_discovery(
            &mut lifecycle,
            &input,
            &configuration,
            &[],
            &marker.entries,
            VirtualTime { ticks: marker_tick },
            Some(&SchedulerQuiescence::default()),
        )
        .expect("nonzero logical offset uses the retained picosecond stop")
        .is_some()
    );
}

impl QemuModeledAttemptLifecycle for NetworkBoundaryLifecycle {
    fn set_attempt_stop_frontier(
        &mut self,
        _frontier: Option<VirtualTime>,
    ) -> Result<(), SchedulerError> {
        Ok(())
    }

    fn drive_quantum(
        &mut self,
        _request: QuantumRequest,
    ) -> Result<QuantumOutcome, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("boundary fixture cannot drive QEMU"),
        })
    }

    fn completed_quanta(&self) -> u64 {
        0
    }

    fn terminal_verdict_for_stop(&mut self) -> Option<QuantumTerminalVerdict> {
        None
    }

    fn exact_checkpoint_ready(&mut self) -> Result<bool, SchedulerError> {
        Ok(self.checkpoint_ready)
    }

    fn parked_campaign_marker(
        &mut self,
        node: &NodeId,
    ) -> Result<Option<QemuParkedCampaignMarker>, SchedulerError> {
        Ok(self.parked.get(node).cloned())
    }

    fn release_parked_campaign_marker(
        &mut self,
        node: &NodeId,
        marker: &str,
        selected: ContentHash,
    ) -> Result<(), SchedulerError> {
        match self.parked.remove(node) {
            Some(proof) if proof.marker == marker => {
                self.released.push(node.clone());
                self.release_proofs
                    .insert((node.clone(), marker.to_owned(), selected));
                Ok(())
            }
            _ => Err(SchedulerError::BoundaryViolation {
                message: String::from("missing matching marker park"),
            }),
        }
    }

    fn apply_default_network_fault_branch(
        &mut self,
        branch: &crucible_engine::NetworkFaultCampaignBranch,
        nodes: &BTreeSet<NodeId>,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        let marker = super::super::network_fault_boundary::phase_marker(branch.phase());
        for node in nodes {
            self.release_parked_campaign_marker(node, marker, branch.selected().id())?;
        }
        Ok(Vec::new())
    }

    fn campaign_marker_release_committed(
        &self,
        node: &NodeId,
        marker: &str,
        selected: ContentHash,
    ) -> Result<bool, SchedulerError> {
        Ok(self
            .release_proofs
            .contains(&(node.clone(), marker.to_owned(), selected)))
    }

    fn campaign_network_queues_empty(&self) -> Result<bool, SchedulerError> {
        Ok(self.queues_empty)
    }

    fn drain_pending_selectable_requests(
        &mut self,
    ) -> Result<Vec<QemuNodeSelectablePendingRequest>, SchedulerError> {
        Ok(Vec::new())
    }

    fn apply_selectable_reply(
        &mut self,
        _parent: &Configuration,
        _decision: SelectionDecision,
        _selected: &Configuration,
        _pending: &QemuNodeSelectablePendingRequest,
        _reply: &SelectionReply,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("boundary fixture has no selectable reply"),
        })
    }

    fn pending_network_output_count(&self) -> usize {
        self.pending_network_outputs
    }

    fn sample_fingerprint(&mut self, _node: NodeId) -> Result<FingerprintSample, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("boundary fixture has no fingerprint"),
        })
    }
}

#[test]
fn network_fault_marker_rejects_a_frame_before_the_quiescent_barrier() {
    let mut log = EventLog::new();
    let marker = log
        .append_observable_events([ObservableEvent::guest_marker(
            Icount { retired: 500 },
            node("node-a"),
            MarkerId::from_name("fault.transport.ready"),
        )])
        .expect("test ready marker");
    let frame = log
        .append_observable_events([ObservableEvent::network_delivered(
            VirtualTime { ticks: 500 },
            None,
            b"frame-after-marker".to_vec(),
        )])
        .expect("test frame delivery");
    let expected = BTreeSet::from([node("node-a")]);

    assert!(
        validate_network_fault_boundary(NetworkFaultBoundaryCheck {
            marker_sequence: marker.entries[0].sequence(),
            marker_at: VirtualTime { ticks: 500 },
            frontier: VirtualTime { ticks: 500 },
            quiescence: Some(&SchedulerQuiescence::default()),
            expected_nodes: &expected,
            pending_network_outputs: 0,
            retained: &marker.entries,
            new_entries: &frame.entries,
        })
        .is_err()
    );
    assert!(
        validate_network_fault_boundary(NetworkFaultBoundaryCheck {
            marker_sequence: marker.entries[0].sequence(),
            marker_at: VirtualTime { ticks: 500 },
            frontier: VirtualTime { ticks: 500 },
            quiescence: Some(&SchedulerQuiescence::default()),
            expected_nodes: &expected,
            pending_network_outputs: 0,
            retained: &marker.entries,
            new_entries: &[],
        })
        .is_ok()
    );
}

#[test]
fn ready_marker_discovers_the_same_public_network_choice_on_repeat() {
    let scenario = network_choice_scenario(&["router-a"]);
    let input = input_for_scenario(scenario, StopCondition::NextChoice);
    let configuration = starting_configuration(&input);
    let mut log = EventLog::new();
    let marker = log
        .append_observable_events([ObservableEvent::guest_marker(
            Icount { retired: 500 },
            node("router-a"),
            MarkerId::from_name("fault.transport.ready"),
        )])
        .expect("ready marker");
    let mut lifecycle =
        NetworkBoundaryLifecycle::parked(&[("router-a", 10)], "fault.transport.ready");
    let quiescence = SchedulerQuiescence::default();

    let first = next_network_fault_discovery(
        &mut lifecycle,
        &input,
        &configuration,
        &[],
        &marker.entries,
        VirtualTime { ticks: 500 },
        Some(&quiescence),
    )
    .expect("first discovery")
    .expect("network choice");
    let repeated = next_network_fault_discovery(
        &mut lifecycle,
        &input,
        &configuration,
        &marker.entries,
        &[],
        VirtualTime { ticks: 500 },
        Some(&quiescence),
    )
    .expect("repeat discovery")
    .expect("network choice");
    assert_eq!(first, repeated);
    assert_eq!(first.declaration().name(), "fault.network");
}

#[test]
fn selected_network_group_releases_the_exact_parked_phase() {
    let scenario = network_choice_scenario(&["router-a"]);
    let parent = Configuration::genesis(scenario.scenario_def());
    let selectable = NetworkFaultSelectable::next(
        &scenario,
        &parent,
        NetworkFaultPhase::First,
        VirtualTime { ticks: 500 },
        &[],
    )
    .expect("first environment group")
    .expect("declared network group");
    let value = NetworkFaultSelectable::selected_value("packet_loss", "primary", 1_000, 0, 0)
        .expect("benign complete tuple");
    let branch = selectable
        .resolve_branch(&selectable.branch_selection(value).expect("group selection"))
        .expect("selected branch");
    let selected = branch.selected().clone();
    let replay = crucible_engine::SignalFaultCampaignReplayPlan::empty(selected.clone())
        .with_network_branches(vec![branch])
        .expect("exact network branch prefix");
    let input = input_for_configuration(scenario, selected.clone(), StopCondition::NextChoice)
        .with_test_signal_fault_replay(replay);
    let mut lifecycle =
        NetworkBoundaryLifecycle::parked(&[("router-a", 10)], "fault.transport.ready");
    let mut log = EventLog::new();
    let entries = network_phase_marker(&mut log, "router-a", 500);

    assert!(
        next_network_fault_discovery(
            &mut lifecycle,
            &input,
            &selected,
            &[],
            &entries,
            VirtualTime { ticks: 500 },
            Some(&SchedulerQuiescence::default()),
        )
        .expect("selected branch releases boundary")
        .is_none()
    );
    assert_eq!(lifecycle.released, vec![node("router-a")]);
    assert!(lifecycle.parked.is_empty());
    assert!(
        next_network_fault_discovery(
            &mut lifecycle,
            &input,
            &selected,
            &[],
            &entries,
            VirtualTime { ticks: 500 },
            Some(&SchedulerQuiescence::default()),
        )
        .expect("checkpointed release proof admits resumed selected phase")
        .is_none()
    );

    let mut vanished = NetworkBoundaryLifecycle::parked(&[], "fault.transport.ready");
    assert!(
        next_network_fault_discovery(
            &mut vanished,
            &input,
            &selected,
            &[],
            &entries,
            VirtualTime { ticks: 500 },
            Some(&SchedulerQuiescence::default()),
        )
        .is_err(),
        "a selected child cannot infer release from a missing park"
    );
}

#[test]
fn network_choice_waits_for_every_parked_vm_marker() {
    let names = ["router-a", "router-b", "router-c", "west", "east"];
    let scenario = network_choice_scenario(&names);
    let input = input_for_scenario(scenario, StopCondition::NextChoice);
    let configuration = starting_configuration(&input);
    let mut lifecycle =
        NetworkBoundaryLifecycle::parked(&[("router-a", 10)], "fault.transport.ready");
    let mut log = EventLog::new();
    let first = network_phase_marker(&mut log, "router-a", 500);

    assert!(
        next_network_fault_discovery(
            &mut lifecycle,
            &input,
            &configuration,
            &[],
            &first,
            VirtualTime { ticks: 500 },
            None,
        )
        .expect("a staggered phase remains live")
        .is_none()
    );
    assert!(
        next_network_fault_discovery(
            &mut lifecycle,
            &input,
            &configuration,
            &[],
            &first,
            VirtualTime { ticks: 500 },
            Some(&SchedulerQuiescence::default()),
        )
        .expect("scheduler quiescence does not complete a partial semantic boundary")
        .is_none()
    );

    lifecycle =
        NetworkBoundaryLifecycle::parked(&names.map(|name| (name, 10)), "fault.transport.ready");
    assert!(
        next_network_fault_discovery(
            &mut lifecycle,
            &input,
            &configuration,
            &[],
            &first,
            VirtualTime { ticks: 500 },
            Some(&SchedulerQuiescence::default()),
        )
        .is_err()
    );

    let mut entries = first;
    for name in &names[1..] {
        entries.extend(network_phase_marker(&mut log, name, 500));
    }
    let discovered = next_network_fault_discovery(
        &mut lifecycle,
        &input,
        &configuration,
        &[],
        &entries,
        VirtualTime { ticks: 500 },
        Some(&SchedulerQuiescence::default()),
    )
    .expect("all VMs reached the exact parked boundary")
    .expect("one atomic network choice");
    assert_eq!(discovered.declaration().name(), "fault.network");
}

#[test]
fn network_choice_rejects_duplicate_unknown_and_stale_physical_markers() {
    let scenario = network_choice_scenario(&["router-a", "router-b"]);
    let input = input_for_scenario(scenario, StopCondition::NextChoice);
    let configuration = starting_configuration(&input);
    let mut log = EventLog::new();
    let mut entries = network_phase_marker(&mut log, "router-a", 500);
    entries.extend(network_phase_marker(&mut log, "router-b", 500));
    let mut lifecycle = NetworkBoundaryLifecycle::parked(
        &[("router-a", 10), ("router-b", 10)],
        "fault.transport.ready",
    );
    let quiescence = SchedulerQuiescence::default();

    // VMStop proof requires exact picosecond separation (marker + 50 == stop)
    // and consistent raw count (raw >= 1 and raw * 50 <= physical_icount).
    lifecycle
        .parked
        .get_mut(&node("router-b"))
        .expect("parked B")
        .physical_icount = Icount { retired: 551 };
    assert!(
        next_network_fault_discovery(
            &mut lifecycle,
            &input,
            &configuration,
            &[],
            &entries,
            VirtualTime { ticks: 500 },
            Some(&quiescence),
        )
        .is_err()
    );

    lifecycle
        .parked
        .get_mut(&node("router-b"))
        .expect("parked B")
        .physical_icount = Icount { retired: 550 };
    lifecycle
        .parked
        .get_mut(&node("router-b"))
        .expect("parked B")
        .physical_raw_icount = Icount { retired: 12 };
    assert!(
        next_network_fault_discovery(
            &mut lifecycle,
            &input,
            &configuration,
            &[],
            &entries,
            VirtualTime { ticks: 500 },
            Some(&quiescence),
        )
        .is_err()
    );

    lifecycle
        .parked
        .get_mut(&node("router-b"))
        .expect("parked B")
        .physical_raw_icount = Icount { retired: 0 };
    assert!(
        next_network_fault_discovery(
            &mut lifecycle,
            &input,
            &configuration,
            &[],
            &entries,
            VirtualTime { ticks: 500 },
            Some(&quiescence),
        )
        .is_err()
    );

    lifecycle
        .parked
        .get_mut(&node("router-b"))
        .expect("parked B")
        .physical_raw_icount = Icount { retired: 11 };
    let mut duplicate = entries.clone();
    duplicate.extend(network_phase_marker(&mut log, "router-a", 500));
    assert!(
        next_network_fault_discovery(
            &mut lifecycle,
            &input,
            &configuration,
            &[],
            &duplicate,
            VirtualTime { ticks: 500 },
            Some(&quiescence),
        )
        .is_err()
    );

    let mut unknown = entries.clone();
    unknown.extend(network_phase_marker(&mut log, "router-d", 500));
    assert!(
        next_network_fault_discovery(
            &mut lifecycle,
            &input,
            &configuration,
            &[],
            &unknown,
            VirtualTime { ticks: 500 },
            Some(&quiescence),
        )
        .is_err()
    );

    lifecycle.queues_empty = false;
    assert!(
        next_network_fault_discovery(
            &mut lifecycle,
            &input,
            &configuration,
            &[],
            &entries,
            VirtualTime { ticks: 500 },
            Some(&quiescence),
        )
        .is_err()
    );
}

#[test]
fn multi_vm_staggered_barrier_waits_for_in_flight_network_and_event_drain() {
    use crucible_engine::{
        ExactLocalEvent, ScheduledEventKey, SchedulerNodeId, SchedulerQuiescenceBlocker,
        SchedulingNodeKind, SharedTimelineKey, SimInstant, VcpuId,
    };

    let names = ["router-a", "router-b", "router-c"];
    let scenario = network_choice_scenario(&names);
    let input = input_for_scenario(scenario, StopCondition::NextChoice);
    let configuration = starting_configuration(&input);
    let mut log = EventLog::new();
    let mut entries = Vec::new();
    for name in names {
        entries.extend(network_phase_marker(&mut log, name, 500));
    }
    let mut lifecycle =
        NetworkBoundaryLifecycle::parked(&names.map(|name| (name, 10)), "fault.transport.ready");

    let parked_vm_blockers = names
        .iter()
        .flat_map(|name| {
            let vm = SchedulerNodeId {
                node: node(name),
                kind: SchedulingNodeKind::Vm,
            };
            [
                SchedulerQuiescenceBlocker::RunnableNode { node: vm.clone() },
                SchedulerQuiescenceBlocker::ActiveVcpu {
                    node: vm,
                    vcpu: VcpuId { index: 0 },
                },
            ]
        })
        .collect::<Vec<_>>();
    let parked_quiescence = SchedulerQuiescence {
        blockers: parked_vm_blockers.clone(),
    };

    // Pending fabric outputs keep the barrier open for another quantum to drain.
    lifecycle.pending_network_outputs = 1;
    assert!(
        next_network_fault_discovery(
            &mut lifecycle,
            &input,
            &configuration,
            &[],
            &entries,
            VirtualTime { ticks: 500 },
            Some(&parked_quiescence),
        )
        .expect("in-flight fabric output waits for drain")
        .is_none()
    );
    lifecycle.pending_network_outputs = 0;

    // Each drainable in-flight scheduler blocker defers finalization without
    // failing prematurely while all VMs are physically parked.
    let vm_a = SchedulerNodeId {
        node: node("router-a"),
        kind: SchedulingNodeKind::Vm,
    };
    let vm_b = SchedulerNodeId {
        node: node("router-b"),
        kind: SchedulingNodeKind::Vm,
    };
    let in_flight_blockers = [
        SchedulerQuiescenceBlocker::PendingEvent {
            key: ScheduledEventKey::new(
                SharedTimelineKey {
                    virtual_time: SimInstant { ticks: 550 },
                    node: vm_b,
                    sequence: 0,
                },
                vm_a.clone(),
            ),
        },
        SchedulerQuiescenceBlocker::DeviceCompletionInFlight {
            target: node("router-a"),
        },
    ];
    for blocker in in_flight_blockers {
        let mut blockers = parked_vm_blockers.clone();
        blockers.push(blocker);
        assert!(
            next_network_fault_discovery(
                &mut lifecycle,
                &input,
                &configuration,
                &[],
                &entries,
                VirtualTime { ticks: 500 },
                Some(&SchedulerQuiescence { blockers }),
            )
            .expect("in-flight scheduler blocker waits for drain")
            .is_none()
        );
    }

    // Armed future timers, local deadlines, already-delivered vCPU inputs, and
    // future global evaluations on parked VMs cannot run while all VMs are
    // parked, so they satisfy barrier quiescence once in-flight fabric and
    // scheduled event queues drain.
    let mut parked_with_future_timers = parked_vm_blockers;
    parked_with_future_timers.push(SchedulerQuiescenceBlocker::PendingVcpuInput {
        node: vm_a.clone(),
        vcpu: VcpuId { index: 0 },
    });
    parked_with_future_timers.push(SchedulerQuiescenceBlocker::PendingExactLocalEvent {
        node: vm_a.clone(),
        event: ExactLocalEvent::TimerDeadline {
            virtual_time: SimInstant { ticks: 600 },
        },
    });
    parked_with_future_timers.push(SchedulerQuiescenceBlocker::PendingGlobalEvaluation {
        at: SimInstant { ticks: 600 },
    });
    parked_with_future_timers.push(SchedulerQuiescenceBlocker::PendingVcpuTimer {
        node: vm_a,
        vcpu: VcpuId { index: 0 },
        deadline: SimInstant { ticks: 600 },
    });
    let discovered = next_network_fault_discovery(
        &mut lifecycle,
        &input,
        &configuration,
        &[],
        &entries,
        VirtualTime { ticks: 500 },
        Some(&SchedulerQuiescence {
            blockers: parked_with_future_timers,
        }),
    )
    .expect("parked VMs with armed future timers are barrier-quiescent after drain")
    .expect("atomic network choice");
    assert_eq!(discovered.declaration().name(), "fault.network");
    let _ = parked_quiescence;
}

#[test]
fn barrier_quiescence_rejects_non_parked_and_control_blockers_fail_closed() {
    use crucible_engine::{
        ControlOperation, ControlOperationKind, ScheduledEventKey, SchedulerNodeId,
        SchedulerQuiescenceBlocker, SchedulingNodeKind, SharedTimelineKey, SimInstant, VcpuId,
    };

    let scenario = network_choice_scenario(&["router-a", "router-b"]);
    let input = input_for_scenario(scenario, StopCondition::NextChoice);
    let configuration = starting_configuration(&input);
    let mut log = EventLog::new();
    let mut entries = network_phase_marker(&mut log, "router-a", 500);
    entries.extend(network_phase_marker(&mut log, "router-b", 500));
    let expected = BTreeSet::from([node("router-a"), node("router-b")]);
    let marker_seq = entries.last().expect("final marker").sequence();

    let vm_a = SchedulerNodeId {
        node: node("router-a"),
        kind: SchedulingNodeKind::Vm,
    };
    let vm_b = SchedulerNodeId {
        node: node("router-b"),
        kind: SchedulingNodeKind::Vm,
    };
    let parked_quiescence = SchedulerQuiescence {
        blockers: vec![
            SchedulerQuiescenceBlocker::RunnableNode { node: vm_a.clone() },
            SchedulerQuiescenceBlocker::ActiveVcpu {
                node: vm_b.clone(),
                vcpu: VcpuId { index: 0 },
            },
        ],
    };
    assert!(
        validate_network_fault_boundary(NetworkFaultBoundaryCheck {
            marker_sequence: marker_seq,
            marker_at: VirtualTime { ticks: 500 },
            frontier: VirtualTime { ticks: 500 },
            quiescence: Some(&parked_quiescence),
            expected_nodes: &expected,
            pending_network_outputs: 0,
            retained: &entries,
            new_entries: &[],
        })
        .is_ok()
    );

    // Direct boundary validation still rejects PendingEvent.
    let pending_event_quiescence = SchedulerQuiescence {
        blockers: vec![SchedulerQuiescenceBlocker::PendingEvent {
            key: ScheduledEventKey::new(
                SharedTimelineKey {
                    virtual_time: SimInstant { ticks: 550 },
                    node: vm_b,
                    sequence: 0,
                },
                vm_a,
            ),
        }],
    };
    assert!(
        validate_network_fault_boundary(NetworkFaultBoundaryCheck {
            marker_sequence: marker_seq,
            marker_at: VirtualTime { ticks: 500 },
            frontier: VirtualTime { ticks: 500 },
            quiescence: Some(&pending_event_quiescence),
            expected_nodes: &expected,
            pending_network_outputs: 0,
            retained: &entries,
            new_entries: &[],
        })
        .is_err()
    );

    // Non-expected VMs, non-VM runnable nodes, missing quiescence, and control
    // blockers fail closed immediately in discovery (even with pending output).
    let invalid_quiescences = [
        None,
        Some(SchedulerQuiescence {
            blockers: vec![SchedulerQuiescenceBlocker::RunnableNode {
                node: SchedulerNodeId {
                    node: node("router-unexpected"),
                    kind: SchedulingNodeKind::Vm,
                },
            }],
        }),
        Some(SchedulerQuiescence {
            blockers: vec![SchedulerQuiescenceBlocker::RunnableNode {
                node: SchedulerNodeId {
                    node: node("router-a"),
                    kind: SchedulingNodeKind::Network,
                },
            }],
        }),
        Some(SchedulerQuiescence {
            blockers: vec![SchedulerQuiescenceBlocker::ActiveVcpu {
                node: SchedulerNodeId {
                    node: node("router-unexpected"),
                    kind: SchedulingNodeKind::Vm,
                },
                vcpu: VcpuId { index: 0 },
            }],
        }),
        Some(SchedulerQuiescence {
            blockers: vec![SchedulerQuiescenceBlocker::PendingControl {
                operation: ControlOperation {
                    sequence: 0,
                    kind: ControlOperationKind::Pause,
                },
            }],
        }),
    ];
    for quiescence in invalid_quiescences {
        let mut lifecycle = NetworkBoundaryLifecycle::parked(
            &[("router-a", 10), ("router-b", 10)],
            "fault.transport.ready",
        );
        lifecycle.pending_network_outputs = 1;
        assert!(
            next_network_fault_discovery(
                &mut lifecycle,
                &input,
                &configuration,
                &[],
                &entries,
                VirtualTime { ticks: 500 },
                quiescence.as_ref(),
            )
            .is_err()
        );
    }
}

#[test]
fn lifecycle_without_marker_proof_cannot_publish_network_choice() {
    let input = input_for_scenario(
        network_choice_scenario(&["router-a"]),
        StopCondition::NextChoice,
    );
    let configuration = starting_configuration(&input);
    let mut lifecycle = TerminalCrossingLifecycle {
        configuration: configuration.clone(),
        attempt_stop_frontier: None,
        completed_quanta: 0,
        terminal: false,
    };
    let mut log = EventLog::new();
    let entries = network_phase_marker(&mut log, "router-a", 10);

    assert!(
        next_network_fault_discovery(
            &mut lifecycle,
            &input,
            &configuration,
            &[],
            &entries,
            VirtualTime { ticks: 10 },
            Some(&SchedulerQuiescence::default()),
        )
        .is_err()
    );
}

#[test]
fn incidental_same_name_marker_is_inert_without_network_declaration() {
    let declared = network_choice_scenario(&["router-a"]);
    let scenario = ScenarioDefForm::from_components(
        declared.world(),
        &Plan::empty(),
        &Properties::empty(),
        Seed::from_u64(20),
    )
    .expect("scenario without fault declaration");
    let input = input_for_scenario(scenario, StopCondition::NextChoice);
    let configuration = starting_configuration(&input);
    let mut lifecycle = TerminalCrossingLifecycle {
        configuration: configuration.clone(),
        attempt_stop_frontier: None,
        completed_quanta: 0,
        terminal: false,
    };
    let mut log = EventLog::new();
    let entries = network_phase_marker(&mut log, "router-a", 10);

    assert!(
        next_network_fault_discovery(
            &mut lifecycle,
            &input,
            &configuration,
            &[],
            &entries,
            VirtualTime { ticks: 10 },
            Some(&SchedulerQuiescence::default()),
        )
        .expect("undeclared fault marker is inert")
        .is_none()
    );
}

#[test]
fn incremental_network_fault_marker_tracker_matches_full_scan_across_quanta() {
    let input = input_for_scenario(
        network_choice_scenario(&["router-a", "router-b"]),
        StopCondition::NextChoice,
    );
    let configuration = starting_configuration(&input);
    let tick_a = 10 * crucible_engine::SIM_TICKS_PER_INSTRUCTION;
    let tick_b = 12 * crucible_engine::SIM_TICKS_PER_INSTRUCTION;
    let mut lifecycle_full = NetworkBoundaryLifecycle::parked(
        &[("router-a", 10), ("router-b", 12)],
        "fault.transport.ready",
    );
    let mut lifecycle_tracked = NetworkBoundaryLifecycle::parked(
        &[("router-a", 10), ("router-b", 12)],
        "fault.transport.ready",
    );

    let mut log = EventLog::new();
    let batch_0 = log
        .append_observable_events([ObservableEvent::guest_marker(
            Icount {
                retired: 5 * crucible_engine::SIM_TICKS_PER_INSTRUCTION,
            },
            node("router-a"),
            MarkerId::from_name("unrelated.boot"),
        )])
        .expect("unrelated marker")
        .entries;
    let batch_1 = network_phase_marker(&mut log, "router-a", tick_a);
    let batch_2 = network_phase_marker(&mut log, "router-b", tick_b);
    let batch_3 = log
        .append_observable_events([ObservableEvent::guest_marker(
            Icount {
                retired: 13 * crucible_engine::SIM_TICKS_PER_INSTRUCTION,
            },
            node("router-a"),
            MarkerId::from_name("post.marker.observable"),
        )])
        .expect("trailing observable")
        .entries;

    let mut retained = Vec::new();
    let mut tracker = NetworkFaultMarkerTracker::from_entries(&retained);
    let mut saw_discovery = false;
    let mut saw_trailing_error = false;
    for (batch, frontier) in [
        (
            &batch_0,
            VirtualTime {
                ticks: 5 * crucible_engine::SIM_TICKS_PER_INSTRUCTION,
            },
        ),
        (&batch_1, VirtualTime { ticks: tick_a }),
        (&batch_2, VirtualTime { ticks: tick_b }),
        (
            &batch_3,
            VirtualTime {
                ticks: 13 * crucible_engine::SIM_TICKS_PER_INSTRUCTION,
            },
        ),
    ] {
        let expected = next_network_fault_discovery(
            &mut lifecycle_full,
            &input,
            &configuration,
            &retained,
            batch,
            frontier,
            Some(&SchedulerQuiescence::default()),
        );
        let actual = next_network_fault_discovery_with_tracker(
            &mut lifecycle_tracked,
            &input,
            &configuration,
            &tracker,
            batch,
            frontier,
            Some(&SchedulerQuiescence::default()),
        );
        assert_eq!(actual.is_ok(), expected.is_ok());
        match (actual, expected) {
            (Ok(actual), Ok(expected)) => {
                assert_eq!(actual, expected);
                if actual.is_some() {
                    saw_discovery = true;
                }
            }
            (Err(actual), Err(expected)) => {
                assert_eq!(actual.to_string(), expected.to_string());
                saw_trailing_error = true;
            }
            _ => unreachable!(),
        }
        retained.extend(batch.iter().cloned());
        tracker.observe_entries(batch);
    }
    assert!(saw_discovery);
    assert!(saw_trailing_error);
}

#[test]
fn non_next_choice_stop_resolves_default_followup_and_releases_parked_vms() {
    use super::super::event_log_retention::RetainedChoiceDiscoveries;
    use super::super::network_fault_boundary::{
        NetworkFaultBoundaryObservation, QuantumNetworkFaultBoundary,
        discover_quantum_network_fault_choice, next_network_fault_selectable_with_tracker,
        resolve_default_network_fault_choice,
    };

    let scenario = network_choice_scenario(&["router-a", "router-b"]);
    let input = input_for_scenario(
        scenario.clone(),
        StopCondition::NamedBoundary(String::from("campaign.complete")),
    );
    let genesis = starting_configuration(&input);

    let first_tick = 10 * crucible_engine::SIM_TICKS_PER_INSTRUCTION;
    let first_selectable = NetworkFaultSelectable::next(
        &scenario,
        &genesis,
        NetworkFaultPhase::First,
        VirtualTime { ticks: first_tick },
        &[],
    )
    .expect("first selectable")
    .expect("some first selectable");
    let first_value =
        NetworkFaultSelectable::selected_value("link_down", "primary", 30_000_000, 0, 0)
            .expect("first value");
    let first_selection = first_selectable
        .branch_selection(first_value)
        .expect("first selection");
    let first_branch = first_selectable
        .resolve_branch(&first_selection)
        .expect("first branch");

    let mut log = EventLog::new();
    let followup_tick = 20 * crucible_engine::SIM_TICKS_PER_INSTRUCTION;
    let mut entries = log
        .append_observable_events([
            ObservableEvent::guest_marker(
                Icount {
                    retired: followup_tick,
                },
                node("router-a"),
                MarkerId::from_name("fault.followup.ready"),
            ),
            ObservableEvent::guest_marker(
                Icount {
                    retired: followup_tick,
                },
                node("router-b"),
                MarkerId::from_name("fault.followup.ready"),
            ),
        ])
        .expect("followup markers")
        .entries;

    let mut lifecycle = NetworkBoundaryLifecycle::parked(
        &[("router-a", 20), ("router-b", 20)],
        "fault.followup.ready",
    );
    let mut tracker = NetworkFaultMarkerTracker::default();
    let mut resolved_branches = vec![first_branch.clone()];
    let mut discoveries = RetainedChoiceDiscoveries::default();
    let mut outcome = QuantumOutcome {
        configuration: first_branch.selected().clone(),
        frontier: VirtualTime {
            ticks: followup_tick,
        },
        advanced_node: None,
        resolved_events: Vec::new(),
        decisions: Vec::new(),
        discovered_choices: Vec::new(),
        event_log_entries: std::mem::take(&mut entries),
        event_log_segment_bytes: Vec::new(),
        event_log_segment_text: String::new(),
        event_log_segment_hash: None,
        event_log_offset: EventLogOffset::default(),
        scheduler_quiescence: Some(SchedulerQuiescence::default()),
    };

    let pending_default = discover_quantum_network_fault_choice(
        &mut lifecycle,
        &input,
        QuantumNetworkFaultBoundary {
            tracker: &tracker,
            resolved_branches: &resolved_branches,
            outcome: &mut outcome,
            was_parallel_boot: false,
            discoveries: &discoveries,
            replay_target_present: false,
        },
    )
    .expect("followup barrier succeeds")
    .expect("non-NextChoice stop returns pending default selectable");
    assert!(outcome.discovered_choices.is_empty());

    resolve_default_network_fault_choice(
        &mut lifecycle,
        &input,
        pending_default,
        &mut discoveries,
        &mut resolved_branches,
        &mut outcome.configuration,
    )
    .expect("default followup resolves and releases parked VMs");

    assert_eq!(resolved_branches.len(), 2);
    assert_eq!(lifecycle.released, vec![node("router-a"), node("router-b")]);
    assert!(lifecycle.parked.is_empty());
    assert_eq!(discoveries.discoveries.len(), 1);
    assert_eq!(outcome.configuration, *resolved_branches[1].selected());

    // Subsequent quanta see the committed release proof and stay clear.
    tracker.observe_entries(&outcome.event_log_entries);
    assert!(
        next_network_fault_selectable_with_tracker(
            &mut lifecycle,
            &input,
            NetworkFaultBoundaryObservation {
                parent: &outcome.configuration,
                tracker: &tracker,
                new_entries: &[],
                branches: &resolved_branches,
                frontier: VirtualTime {
                    ticks: followup_tick + crucible_engine::SIM_TICKS_PER_INSTRUCTION,
                },
                quiescence: Some(&SchedulerQuiescence::default()),
            },
        )
        .expect("committed release proof passes cleanly")
        .is_none()
    );
}

fn network_phase_marker(
    log: &mut EventLog,
    name: &str,
    retired: u64,
) -> Vec<SchedulerEventLogEntry> {
    log.append_observable_events([ObservableEvent::guest_marker(
        Icount { retired },
        node(name),
        MarkerId::from_name("fault.transport.ready"),
    )])
    .expect("network phase marker")
    .entries
}

fn network_choice_scenario(names: &[&str]) -> ScenarioDefForm {
    let nodes = names
        .iter()
        .map(|name| WorldNode {
            id: node(name),
            arch: NodeTemplate::DEFAULT_ARCH,
            memory_mib: NodeTemplate::DEFAULT_MEMORY_MIB,
            cmdline: String::from("network-choice-driver-test"),
            ready_point: ReadyPoint::FixedIcount {
                icount: Icount { retired: 1 },
            },
            white_box: WhiteBoxPolicy::Enabled,
            smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
            kernel: None,
            root_image: None,
            initrd: None,
        })
        .collect();
    let world = World::from_nodes(nodes).expect("network choice world");
    let selectables = ScenarioSelectables::new(
        &world,
        ScenarioSelectableLimits::default(),
        vec![crucible_engine::NetworkFaultSelectable::declaration().expect("network declaration")],
    )
    .expect("network selectables");
    ScenarioDefForm::from_components(
        &world,
        &Plan::empty(),
        &Properties::empty(),
        Seed::from_u64(20),
    )
    .expect("network choice scenario")
    .with_selectables(selectables)
    .expect("attach network selectables")
}

#[test]
fn drive_loop_arms_signal_network_and_storage_choice_pauses_and_hands_off_storage_preselection() {
    use crucible_engine::model::{
        BindingMapping, BindingObservabilityPolicy, BindingSampling,
        BindingSearchCandidateSemantics, BindingSearchChoice, BindingSearchPolicy,
        EFFECT_SEMANTIC_VERSION, EffectLifetime, EffectRequest, EffectSpecification, FaultAdapter,
        FaultBinding, FaultObjectId, FaultOperation, FaultPhase, FaultSignalPlan, FaultTargetKind,
        NetworkEffectSpecification, OperationSet, OpportunityFilter, PositiveU64,
        ResolvedFaultTarget, ResolvedTargetSet, SampleObservation, SearchChoiceId, SignalDomain,
        SignalId, SignalNode, SignalNodeKind, SignalProgram, SignalResourceLimits, SignalShape,
        SignalUnit, SignalValue, SignalValueType, StorageEffectSpecification,
        StoragePolicyArtifactKind, StoragePolicyResult, StoragePolicyTypedResult, TargetSelector,
        WorldFaultTopology, WorldNetworkInterface, WorldNetworkSegment, WorldNetworkSegmentKind,
        WorldStoragePolicyArtifact,
    };

    struct PauseRecordingLifecycle {
        network_pause_armed: bool,
        storage_pause_armed: bool,
        pending_storage: Option<crucible_engine::LiveStoragePreselection>,
        storage_handed_off: bool,
        outcomes: VecDeque<QuantumOutcome>,
        completed: u64,
    }

    impl QemuFreshAttemptLifecycleOwner for PauseRecordingLifecycle {
        fn enable_signal_fault_campaign_promotion(&mut self) {}
        fn set_attempt_stop_frontier(
            &mut self,
            _frontier: Option<VirtualTime>,
        ) -> Result<(), SchedulerError> {
            Ok(())
        }
        fn set_live_network_choice_pause(&mut self, enabled: bool) {
            self.network_pause_armed = enabled;
        }
        fn set_live_storage_choice_pause(&mut self, enabled: bool) {
            self.storage_pause_armed = enabled;
        }
        fn live_storage_preselection(&self) -> Option<crucible_engine::LiveStoragePreselection> {
            if self.storage_handed_off {
                None
            } else {
                self.pending_storage.clone()
            }
        }
        fn handoff_live_storage_preselection(
            &mut self,
            expected: &crucible_engine::LiveStoragePreselection,
        ) -> Result<(), SchedulerError> {
            assert_eq!(self.pending_storage.as_ref(), Some(expected));
            self.storage_handed_off = true;
            Ok(())
        }
        fn drive_quantum(
            &mut self,
            _request: crucible_engine::QuantumRequest,
        ) -> Result<QuantumOutcome, SchedulerError> {
            self.completed += 1;
            Ok(self.outcomes.pop_front().expect("test quantum outcome"))
        }
        fn completed_quanta(&self) -> u64 {
            self.completed
        }
        fn terminal_verdict_for_stop(&mut self) -> Option<QuantumTerminalVerdict> {
            None
        }
        fn prepare_terminal_checkpoint(
            &mut self,
            _cause: crucible_engine::CheckpointTerminalCause,
        ) -> Result<(), SchedulerError> {
            Ok(())
        }
        fn exact_checkpoint_ready(&mut self) -> Result<bool, SchedulerError> {
            Ok(true)
        }
        fn drain_pending_selectable_requests(
            &mut self,
        ) -> Result<Vec<crucible_qemu_host::QemuNodeSelectablePendingRequest>, SchedulerError>
        {
            Ok(Vec::new())
        }
        fn apply_selectable_reply(
            &mut self,
            _parent: &Configuration,
            _decision: crucible_engine::SelectionDecision,
            _selected: &Configuration,
            _pending: &crucible_qemu_host::QemuNodeSelectablePendingRequest,
            _reply: &crucible_qemu_protocol::SelectionReply,
        ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
            Ok(Vec::new())
        }
        fn capture_attempt_checkpoint(
            &mut self,
            _context: &AttemptExecutionContext,
        ) -> Result<crate::CapturedAttemptCheckpoint, SchedulerError> {
            Err(SchedulerError::BoundaryViolation {
                message: String::from("unused"),
            })
        }
        fn replay_launch_profiles(
            &self,
        ) -> Result<Vec<crate::ProductionVmNodeReplayLaunchProfile>, SchedulerError> {
            Ok(Vec::new())
        }
        fn fault_evidence_snapshot(
            &self,
        ) -> Result<crate::ProductionFaultEvidenceSnapshot, SchedulerError> {
            Err(SchedulerError::BoundaryViolation {
                message: String::from("pause-recording lifecycle has no fault evidence"),
            })
        }
        fn pending_network_output_count(&self) -> usize {
            0
        }
        fn sample_fingerprint(
            &mut self,
            _node: NodeId,
        ) -> Result<FingerprintSample, SchedulerError> {
            Err(SchedulerError::BoundaryViolation {
                message: String::from("pause-recording lifecycle has no execution fingerprint"),
            })
        }
        fn prepare_terminal_fingerprints(&mut self) -> Result<(), SchedulerError> {
            Ok(())
        }
        fn resolved_effect_trace(&self) -> Result<Option<Vec<u8>>, SchedulerError> {
            Ok(None)
        }
        fn shutdown(&mut self) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
            Ok(Vec::new())
        }
    }

    // Build a black-box scenario with ZERO white-box "fault.network" selectable,
    // containing BOTH a searchable signal-network binding and a searchable
    // signal-storage binding.
    let vm_left = WorldNode {
        id: node("left"),
        arch: NodeTemplate::DEFAULT_ARCH,
        memory_mib: NodeTemplate::DEFAULT_MEMORY_MIB,
        cmdline: String::new(),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 1 },
        },
        white_box: WhiteBoxPolicy::Disabled,
        smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
        kernel: None,
        root_image: None,
        initrd: None,
    };
    let vm_right = WorldNode {
        id: node("right"),
        ..vm_left.clone()
    };
    let block = crucible_engine::WorldIoNode::block(
        node("disk0"),
        node("left"),
        crucible_engine::WorldIoCoreConfig::new(),
        crucible_engine::ContentAddressedBlobRef::from_hash(ContentHash::from_bytes(&[0_u8; 4096])),
        4096,
        crucible_engine::WorldBlockLatency::new(0, 0, 0, 0, 0),
    );
    let block_target = ResolvedFaultTarget::BlockDevice {
        device: block.fault_target_hash(),
    };
    let link = crucible_engine::LinkDef::new(node("left"), node("right")).expect("link");
    let segment = link.fault_segment_id().expect("segment id");
    let seg_signal = SignalId::parse(segment.as_str()).expect("seg signal");
    let left_nic = SignalId::parse("left-nic").expect("left nic");
    let right_nic = SignalId::parse("right-nic").expect("right nic");
    let eio_id = FaultObjectId::parse("eio-status").expect("eio id");
    let topology = WorldFaultTopology {
        network_interfaces: vec![
            WorldNetworkInterface {
                id: left_nic.clone(),
                endpoint: SignalId::parse("left").expect("left"),
                technology: crucible_engine::model::WorldNetworkTechnology::Ethernet,
                addresses: Vec::new(),
                fault_domains: Vec::new(),
            },
            WorldNetworkInterface {
                id: right_nic.clone(),
                endpoint: SignalId::parse("right").expect("right"),
                technology: crucible_engine::model::WorldNetworkTechnology::Ethernet,
                addresses: Vec::new(),
                fault_domains: Vec::new(),
            },
        ],
        network_segments: vec![WorldNetworkSegment {
            id: seg_signal,
            kind: WorldNetworkSegmentKind::Ethernet,
            interface_a: left_nic,
            interface_b: right_nic,
            minimum_latency_nanos: 1,
            mtu_bytes: 1500,
            medium: None,
            forwarders: Vec::new(),
            fault_domains: Vec::new(),
        }],
        storage_devices: vec![crucible_engine::model::WorldStorageFaultDevice {
            id: SignalId::parse("disk0-contract").expect("contract"),
            device: SignalId::parse("disk0").expect("disk0"),
            kind: crucible_engine::model::WorldStorageKind::Block,
            persistence: crucible_engine::model::WorldStoragePersistence {
                logical_block_bytes: 512,
                physical_sector_bytes: 4096,
                atomic_write_bytes: 512,
                length_bytes: 4096,
                discard_granularity_bytes: 4096,
                maximum_request_bytes: 4096,
                volatile_cache_bytes: 4096,
                controller_buffer_bytes: 0,
                flush_semantics: crucible_engine::model::WorldFlushSemantics::WritebackBarrier,
                discard_semantics: crucible_engine::model::WorldDiscardSemantics::DeterministicZero,
                completion_durability:
                    crucible_engine::model::WorldCompletionDurability::VolatileCacheAccepted,
                cache_entries: 64,
                controller_entries: 0,
                persistence_dependencies: 64,
                retained_versions_per_interval: 4,
            },
            media: crucible_engine::model::WorldStorageMedia::Ram { page_bytes: 4096 },
            fault_domains: Vec::new(),
        }],
        storage_policy_artifacts: vec![WorldStoragePolicyArtifact {
            id: eio_id.clone(),
            semantic_version: 1,
            artifact: StoragePolicyArtifactKind::TypedResult(StoragePolicyTypedResult::Block {
                result: StoragePolicyResult::IoError,
            }),
        }],
        ..WorldFaultTopology::default()
    };
    let world = World::from_node_defs_and_links(
        vec![
            crucible_engine::WorldNodeDef::Vm(vm_left),
            crucible_engine::WorldNodeDef::Vm(vm_right),
            crucible_engine::WorldNodeDef::Io(block),
        ],
        vec![link],
    )
    .expect("world")
    .with_fault_topology(topology)
    .expect("topology");

    let prob_id = SignalId::parse("prob").expect("prob");
    let prob_shape = SignalShape::new(
        SignalValueType::ProbabilityMillionths,
        SignalUnit::ProbabilityMillionths,
        0,
    )
    .expect("shape");
    let program = SignalProgram::new(
        vec![SignalNode {
            id: prob_id.clone(),
            domain: SignalDomain::VirtualTime,
            output: prob_shape,
            inputs: Vec::new(),
            kind: SignalNodeKind::Constant {
                value: SignalValue::ProbabilityMillionths(500_000),
            },
        }],
        vec![prob_id.clone()],
        SignalResourceLimits::default(),
    )
    .expect("program");

    let net_binding = FaultBinding::new(
        FaultObjectId::parse("net-search").expect("net id"),
        vec![prob_id.clone()],
        BindingSampling::AtOpportunity,
        BindingMapping::Hazard,
        TargetSelector::Exact(
            ResolvedTargetSet::new(
                vec![ResolvedFaultTarget::NetworkSegment {
                    segment,
                    direction: crucible_engine::model::FaultDirection::AToB,
                }],
                false,
            )
            .expect("net target set"),
        ),
        [FaultPhase::Resolve].into_iter().collect(),
        EffectRequest::new(
            EFFECT_SEMANTIC_VERSION,
            EffectLifetime::Opportunity,
            EffectSpecification::Network(NetworkEffectSpecification::FrameLoss {
                probability: None,
                outcome: Some(crucible_engine::model::NetworkLossDecision::Drop),
            }),
        )
        .expect("drop effect"),
        Some(OpportunityFilter {
            adapter: FaultAdapter::Network,
            target_kinds: [FaultTargetKind::NetworkSegment].into_iter().collect(),
            operations: OperationSet::new(vec![FaultOperation::NetworkTraverse]).expect("ops"),
            phases: [FaultPhase::Resolve].into_iter().collect(),
        }),
        BindingSearchPolicy::BranchOutcome {
            maximum_branches: PositiveU64::new("max", 2).expect("max"),
            max_fires_per_path: None,
        },
        BindingObservabilityPolicy {
            samples: SampleObservation::ChangesAndEffects,
            record_inactive_opportunities: false,
            retain_mapped_values: true,
        },
        &program,
    )
    .expect("net binding");

    let storage_ops = OperationSet::new(vec![FaultOperation::StorageWrite]).expect("write ops");
    let storage_binding = FaultBinding::new(
        FaultObjectId::parse("storage-search").expect("storage id"),
        vec![prob_id],
        BindingSampling::AtOpportunity,
        BindingMapping::Hazard,
        TargetSelector::Exact(
            ResolvedTargetSet::new(vec![block_target.clone()], false).expect("block target set"),
        ),
        [FaultPhase::Resolve].into_iter().collect(),
        EffectRequest::new(
            EFFECT_SEMANTIC_VERSION,
            EffectLifetime::Opportunity,
            EffectSpecification::Storage(StorageEffectSpecification::OperationFailure {
                operations: storage_ops.clone(),
                probability: crucible_engine::model::ProbabilityMillionths::new(1_000_000)
                    .expect("prob"),
                status: eio_id,
            }),
        )
        .expect("storage effect"),
        Some(OpportunityFilter {
            adapter: FaultAdapter::Storage,
            target_kinds: [FaultTargetKind::BlockDevice].into_iter().collect(),
            operations: storage_ops,
            phases: [FaultPhase::Resolve].into_iter().collect(),
        }),
        BindingSearchPolicy::BranchOutcome {
            maximum_branches: PositiveU64::new("max", 2).expect("max"),
            max_fires_per_path: None,
        },
        BindingObservabilityPolicy {
            samples: SampleObservation::ChangesAndEffects,
            record_inactive_opportunities: false,
            retain_mapped_values: true,
        },
        &program,
    )
    .expect("storage binding");

    let plan = FaultSignalPlan::new(
        vec![program],
        vec![net_binding, storage_binding],
        crucible_engine::model::FaultResourceLimits::default(),
    )
    .expect("signal plan");
    let scenario = ScenarioDefForm::from_components(
        &world,
        &Plan::empty().with_fault_signals(plan),
        &Properties::empty(),
        Seed::from_u64(77),
    )
    .expect("scenario");
    assert!(
        scenario
            .selectables()
            .declaration("fault.network")
            .is_none()
    );

    let input = input_for_scenario(scenario, StopCondition::NextChoice);
    let parent = starting_configuration(&input);
    let choice = BindingSearchChoice {
        id: SearchChoiceId::new(
            ContentHash::from_bytes(b"prog"),
            &FaultObjectId::parse("storage-search").expect("id"),
            None,
            ContentHash::from_bytes(b"sample-150"),
            ContentHash::from_bytes(b"cands"),
        ),
        candidates_digest: ContentHash::from_bytes(b"cands"),
        candidate_count: 2,
        candidate_semantics: BindingSearchCandidateSemantics::Outcome,
        selected_index: Some(0),
        overridden: false,
    };
    let at = VirtualTime { ticks: 150 };
    let selectable =
        crucible_engine::SignalFaultSelectable::from_binding_choice(&parent, at, &choice)
            .expect("selectable");
    let discovery = selectable.discovery().expect("discovery");
    let frontier = crucible_engine::SignalFaultSelectable::runtime_frontier(&parent, at, &choice)
        .expect("frontier");
    let preselection = crucible_engine::LiveStoragePreselection {
        parent: parent.clone(),
        at,
        discovery: discovery.clone(),
        frontier,
        node: node("left"),
        target: block_target,
        operation: FaultOperation::StorageWrite,
        phase: FaultPhase::Deliver,
        request_sequence: 1,
        choice,
    };

    let mut quantum = outcome(parent, Vec::new(), EventLogOffset::default(), 1);
    quantum.frontier = at;
    quantum.discovered_choices.push(discovery);

    let mut owner = PauseRecordingLifecycle {
        network_pause_armed: false,
        storage_pause_armed: false,
        pending_storage: Some(preselection),
        storage_handed_off: false,
        outcomes: VecDeque::from([quantum]),
        completed: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
    let mut driver = QemuFreshModeledDriver::new();

    let pending = expect_observation(
        driver
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::genesis(),
            )
            .expect("next-choice stop at pre-op storage cutpoint"),
    );
    let product = driver.seal(pending, Vec::new()).expect("seal candidate");
    let candidate = prepared_semantic_observation(product);

    assert!(
        owner.network_pause_armed,
        "searchable signal-network binding must arm set_live_network_choice_pause without fault.network selectable"
    );
    assert!(
        owner.storage_pause_armed,
        "searchable signal-storage binding must arm set_live_storage_choice_pause"
    );
    assert!(
        owner.storage_handed_off,
        "drive_loop must hand off live storage preselection on NextChoice stop"
    );
    assert_eq!(
        candidate.observation().stop(),
        &StopOutcome::Reached(StopCondition::NextChoice)
    );
    assert_eq!(candidate.discovered_choices().len(), 1);
}
