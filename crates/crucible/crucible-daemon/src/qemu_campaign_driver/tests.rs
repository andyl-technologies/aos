//! QEMU campaign driver candidate, evidence, and cancellation tests.

// crucible-lint: allow panic-shortcut -- test fixtures use panic shortcuts.
#![allow(clippy::expect_used)]

fn accepted_step(
    configuration: &crucible_engine::Configuration,
    decision: crucible_engine::Decision,
) -> crucible_engine::Configuration {
    match crucible_engine::try_step(configuration, decision) {
        Ok(configuration) => configuration,
        Err(error) => panic!("test configuration step should be accepted: {error}"),
    }
}

use crucible_campaign::{
    Attempt, AttemptResourceLimits, AttemptStart, BooleanDomain, BranchPath, CampaignFactId,
    CampaignHash, CampaignLineage, ChoiceClassContext, ChoiceCoordinate, ChoiceDiscovery,
    ChoiceDomain, ChoiceOpportunity, ChoiceSource, ChoiceValue, ConfigurationArtifactId,
    ConfigurationId, ExecutionRetentionIntent, ObservationCondition, PropertyVerdict,
    ScenarioDefId, SelectableDeclaration, StopCondition, StopOutcome,
};
use crucible_engine::model::{
    Aggregation, BoundarySelector, CohortPolicy, MeasurementDefinition, MeasurementDefinitions,
    MeasurementId, MetricDefinition, MetricId, MetricSource, MetricValueType, UnitId,
};
use crucible_engine::{
    AssertionDef, AssertionId, AssertionPhase, Configuration, ContentHash, EventLog,
    EventLogOffset, FingerprintSample, GuestMeasurementEvent, GuestMeasurementValue, Icount,
    MarkerId, NodeId, NodeTemplate, ObservableEvent, Plan, Predicate, Properties, Property,
    QuantumOutcome, QuantumTerminalVerdict, ReachableDisposition, ReadyPoint, ScenarioDefForm,
    ScenarioSelectableLimits, ScenarioSelectables, SchedulerError, SchedulerEventLogEntry,
    SchedulerQuiescence, Seed, VirtualTime, WhiteBoxPolicy, World, WorldNode,
};
use crucible_qemu_protocol::SelectionRequest;
use crucible_qemu_protocol::selectable_catalog_plan::SelectablePlanPendingRequest;
use crucible_store::content_store::ObjectKind;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::*;
use crate::{ExecutionCancellation, ExecutionCheckpointRequest, QemuFreshAttemptLifecycleOwner};

mod capture_refusal;
mod guest_marker_boundary;
mod network_boundary;

#[test]
fn envoy_boot_arms_only_from_the_authenticated_west_semantic_marker() {
    let payload = crucible_qemu_protocol::WhiteboxMarkerPayload::SemanticMarker(
        crucible_qemu_protocol::WhiteboxSemanticMarkerBody {
            marker: String::from("network.converged"),
            instance: String::from("instance-1"),
            details: Vec::new(),
        },
    );
    let event = crucible_engine::observable_event_from_whitebox_marker_payload(
        Icount { retired: 41 },
        node("traffic-west"),
        &payload,
    )
    .expect("guest semantic marker must project to an observation");
    let marker = crucible_engine::test_support::condition_observation_entry_for_test(0, &event);
    assert!(super::envoy_boot::west_convergence_marker_seen(&[marker]));

    let other_node = SchedulerEventLogEntry::guest_semantic_marker_observation(
        0,
        Icount { retired: 41 },
        node("router-a"),
        String::from("network.converged"),
        String::from("instance-1"),
        Vec::new(),
    );
    assert!(!super::envoy_boot::west_convergence_marker_seen(&[
        other_node
    ]));
}

fn prepared_semantic_observation(product: AttemptExecutionProduct) -> ObservationCandidate {
    let AttemptExecutionProduct::PreparedSemantic(result) = product else {
        panic!("modeled driver must return a prepared semantic result")
    };
    result.into_parts().0
}

fn evaluate_test_measurements(
    definitions: &MeasurementDefinitions,
    entries: Vec<SchedulerEventLogEntry>,
) -> Result<crate::CrucibleMeasurementPublication, CrucibleMeasurementError> {
    evaluate_crucible_measurement_publication(
        ScenarioDefId::from_hash(CampaignHash::derive(
            "test",
            b"qemu-driver-measurement-scenario",
        )),
        ConfigurationId::from_hash(CampaignHash::derive(
            "test",
            b"qemu-driver-measurement-configuration",
        )),
        definitions,
        entries,
        MeasurementTerminalState {
            scenario_ready_at: None,
            at: VirtualTime { ticks: 4 },
            node_icounts: BTreeMap::new(),
            scheduler_quiescent: true,
        },
        MAX_QEMU_CAMPAIGN_EVENT_LOG_BYTES,
    )
}

struct FakeLifecycle {
    outcomes: VecDeque<Result<QuantumOutcome, SchedulerError>>,
    terminal: Option<QuantumTerminalVerdict>,
    initial_quanta: u64,
    drives: u64,
}

struct RestoredFrontierLifecycle {
    expected_first: Configuration,
    next: Option<QuantumOutcome>,
    completed_quanta: u64,
    observed_first: Option<Configuration>,
}

struct TerminalCrossingLifecycle {
    configuration: Configuration,
    attempt_stop_frontier: Option<VirtualTime>,
    completed_quanta: u64,
    terminal: bool,
}

impl QemuModeledAttemptLifecycle for TerminalCrossingLifecycle {
    fn set_attempt_stop_frontier(
        &mut self,
        frontier: Option<VirtualTime>,
    ) -> Result<(), SchedulerError> {
        self.attempt_stop_frontier = frontier;
        Ok(())
    }

    fn drive_quantum(&mut self, request: QuantumRequest) -> Result<QuantumOutcome, SchedulerError> {
        if request.configuration != self.configuration {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("terminal-crossing fixture received another configuration"),
            });
        }

        let frontier = self
            .attempt_stop_frontier
            .unwrap_or(VirtualTime { ticks: 4_000_000 });
        self.completed_quanta += 1;
        self.terminal = frontier.ticks >= 4_000_000;
        Ok(outcome(
            self.configuration.clone(),
            Vec::new(),
            EventLogOffset::default(),
            frontier.ticks,
        ))
    }

    fn completed_quanta(&self) -> u64 {
        self.completed_quanta
    }

    fn terminal_verdict_for_stop(&mut self) -> Option<QuantumTerminalVerdict> {
        self.terminal.then_some(QuantumTerminalVerdict::Passed)
    }

    fn exact_checkpoint_ready(&mut self) -> Result<bool, SchedulerError> {
        Ok(true)
    }

    fn drain_pending_selectable_requests(
        &mut self,
    ) -> Result<Vec<crucible_qemu_host::QemuNodeSelectablePendingRequest>, SchedulerError> {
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
        Err(SchedulerError::BoundaryViolation {
            message: String::from("terminal-crossing fixture has no selectable transport"),
        })
    }

    fn pending_network_output_count(&self) -> usize {
        0
    }

    fn sample_fingerprint(&mut self, _node: NodeId) -> Result<FingerprintSample, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("terminal-crossing fixture has no execution fingerprint"),
        })
    }
}

impl QemuModeledAttemptLifecycle for RestoredFrontierLifecycle {
    fn set_attempt_stop_frontier(
        &mut self,
        _frontier: Option<VirtualTime>,
    ) -> Result<(), SchedulerError> {
        Ok(())
    }

    fn drive_quantum(&mut self, request: QuantumRequest) -> Result<QuantumOutcome, SchedulerError> {
        self.observed_first = Some(request.configuration.clone());
        if request.configuration != self.expected_first {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("first resumed request did not use the restored frontier"),
            });
        }
        self.completed_quanta += 1;
        self.next
            .take()
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: String::from("restored-frontier fixture exhausted outcomes"),
            })
    }

    fn completed_quanta(&self) -> u64 {
        self.completed_quanta
    }

    fn terminal_verdict_for_stop(&mut self) -> Option<QuantumTerminalVerdict> {
        None
    }

    fn exact_checkpoint_ready(&mut self) -> Result<bool, SchedulerError> {
        Ok(false)
    }

    fn drain_pending_selectable_requests(
        &mut self,
    ) -> Result<Vec<crucible_qemu_host::QemuNodeSelectablePendingRequest>, SchedulerError> {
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
        Err(SchedulerError::BoundaryViolation {
            message: String::from("restored-frontier fixture has no selectable transport"),
        })
    }

    fn pending_network_output_count(&self) -> usize {
        0
    }

    fn sample_fingerprint(&mut self, _node: NodeId) -> Result<FingerprintSample, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("restored-frontier fixture has no execution fingerprint"),
        })
    }
}

struct PendingSelectableLifecycle {
    frontier: crucible_engine::Configuration,
    outcomes: VecDeque<QuantumOutcome>,
    completed_coordinates: VecDeque<u64>,
    pending: VecDeque<Vec<crucible_qemu_host::QemuNodeSelectablePendingRequest>>,
    active_pending: Vec<crucible_qemu_host::QemuNodeSelectablePendingRequest>,
    reply_entries: VecDeque<Vec<crucible_engine::SchedulerEventLogEntry>>,
    replies: Vec<crucible_qemu_protocol::SelectionReply>,
    completed_quanta: u64,
    drives: u64,
}

impl QemuFreshAttemptLifecycleOwner for FakeLifecycle {
    fn enable_signal_fault_campaign_promotion(&mut self) {}

    fn set_attempt_stop_frontier(
        &mut self,
        _frontier: Option<crucible_engine::VirtualTime>,
    ) -> Result<(), SchedulerError> {
        Ok(())
    }

    fn drive_quantum(
        &mut self,
        _request: QuantumRequest,
    ) -> Result<QuantumOutcome, SchedulerError> {
        self.drives += 1;
        self.outcomes.pop_front().unwrap_or_else(|| {
            Err(SchedulerError::BoundaryViolation {
                message: String::from("fake lifecycle exhausted outcomes"),
            })
        })
    }

    fn completed_quanta(&self) -> u64 {
        self.initial_quanta + self.drives
    }

    fn terminal_verdict_for_stop(&mut self) -> Option<QuantumTerminalVerdict> {
        self.terminal.clone()
    }

    fn prepare_terminal_checkpoint(
        &mut self,
        _cause: crucible_engine::CheckpointTerminalCause,
    ) -> Result<(), SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("fake lifecycle cannot retain a terminal checkpoint cause"),
        })
    }

    fn exact_checkpoint_ready(&mut self) -> Result<bool, SchedulerError> {
        Ok(true)
    }

    fn drain_pending_selectable_requests(
        &mut self,
    ) -> Result<Vec<crucible_qemu_host::QemuNodeSelectablePendingRequest>, SchedulerError> {
        Ok(Vec::new())
    }

    fn apply_selectable_reply(
        &mut self,
        _parent: &crucible_engine::Configuration,
        _decision: crucible_engine::SelectionDecision,
        _selected: &crucible_engine::Configuration,
        _pending: &crucible_qemu_host::QemuNodeSelectablePendingRequest,
        _reply: &crucible_qemu_protocol::SelectionReply,
    ) -> Result<Vec<crucible_engine::SchedulerEventLogEntry>, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("modeled driver fixture has no selectable transport"),
        })
    }

    fn capture_attempt_checkpoint(
        &mut self,
        _context: &crate::AttemptExecutionContext,
    ) -> Result<crate::CapturedAttemptCheckpoint, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("modeled driver fixture has no checkpoint authority"),
        })
    }

    fn replay_launch_profiles(
        &self,
    ) -> Result<Vec<crate::ProductionVmNodeReplayLaunchProfile>, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("fake lifecycle has no replay launch profiles"),
        })
    }

    fn fault_evidence_snapshot(
        &self,
    ) -> Result<crate::ProductionFaultEvidenceSnapshot, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("fake lifecycle has no fault evidence"),
        })
    }

    fn pending_network_output_count(&self) -> usize {
        0
    }

    fn sample_fingerprint(&mut self, _node: NodeId) -> Result<FingerprintSample, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("fake lifecycle has no execution fingerprint"),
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

impl QemuFreshAttemptLifecycleOwner for PendingSelectableLifecycle {
    fn enable_signal_fault_campaign_promotion(&mut self) {}

    fn set_attempt_stop_frontier(
        &mut self,
        _frontier: Option<crucible_engine::VirtualTime>,
    ) -> Result<(), SchedulerError> {
        Ok(())
    }

    fn drive_quantum(&mut self, request: QuantumRequest) -> Result<QuantumOutcome, SchedulerError> {
        if request.configuration != self.frontier {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "selectable lifecycle request is not its authoritative frontier",
                ),
            });
        }
        self.drives += 1;
        let mut outcome =
            self.outcomes
                .pop_front()
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: String::from("selectable lifecycle exhausted its quantum"),
                })?;
        self.completed_quanta = self.completed_coordinates.pop_front().ok_or_else(|| {
            SchedulerError::BoundaryViolation {
                message: String::from("selectable lifecycle has no quantum coordinate"),
            }
        })?;
        outcome.configuration = request.configuration.clone();
        self.frontier = request.configuration;
        if let Some(new_pending) = self.pending.pop_front()
            && !new_pending.is_empty()
        {
            self.active_pending = new_pending;
        }
        Ok(outcome)
    }

    fn completed_quanta(&self) -> u64 {
        self.completed_quanta
    }

    fn terminal_verdict_for_stop(&mut self) -> Option<QuantumTerminalVerdict> {
        None
    }

    fn prepare_terminal_checkpoint(
        &mut self,
        _cause: crucible_engine::CheckpointTerminalCause,
    ) -> Result<(), SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("selectable lifecycle cannot retain a terminal checkpoint cause"),
        })
    }

    fn exact_checkpoint_ready(&mut self) -> Result<bool, SchedulerError> {
        Ok(self.drives > 0)
    }

    fn drain_pending_selectable_requests(
        &mut self,
    ) -> Result<Vec<crucible_qemu_host::QemuNodeSelectablePendingRequest>, SchedulerError> {
        Ok(self.active_pending.clone())
    }

    fn apply_selectable_reply(
        &mut self,
        parent: &crucible_engine::Configuration,
        decision: crucible_engine::SelectionDecision,
        selected: &crucible_engine::Configuration,
        pending: &crucible_qemu_host::QemuNodeSelectablePendingRequest,
        reply: &crucible_qemu_protocol::SelectionReply,
    ) -> Result<Vec<crucible_engine::SchedulerEventLogEntry>, SchedulerError> {
        if parent != &self.frontier
            || accepted_step(parent, Decision::Selection(decision)) != *selected
        {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("selectable lifecycle rejected an inconsistent transition"),
            });
        }
        self.active_pending.retain(|candidate| candidate != pending);
        self.replies.push(reply.clone());
        self.frontier = selected.clone();
        Ok(self.reply_entries.pop_front().unwrap_or_default())
    }

    fn capture_attempt_checkpoint(
        &mut self,
        _context: &crate::AttemptExecutionContext,
    ) -> Result<crate::CapturedAttemptCheckpoint, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("selectable lifecycle has no checkpoint authority"),
        })
    }

    fn replay_launch_profiles(
        &self,
    ) -> Result<Vec<crate::ProductionVmNodeReplayLaunchProfile>, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("selectable lifecycle has no replay launch profiles"),
        })
    }

    fn fault_evidence_snapshot(
        &self,
    ) -> Result<crate::ProductionFaultEvidenceSnapshot, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("selectable lifecycle has no fault evidence"),
        })
    }

    fn pending_network_output_count(&self) -> usize {
        0
    }

    fn sample_fingerprint(&mut self, _node: NodeId) -> Result<FingerprintSample, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("selectable lifecycle has no execution fingerprint"),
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

fn expect_observation(
    outcome: QemuFreshDriveOutcome<QemuFreshPendingObservation>,
) -> QemuFreshPendingObservation {
    match outcome {
        QemuFreshDriveOutcome::Observation(pending) => pending,
        QemuFreshDriveOutcome::CheckpointRequested(_) => {
            panic!("modeled observation fixture unexpectedly requested a checkpoint")
        }
    }
}

#[test]
fn sticky_checkpoint_request_stops_at_a_safe_boundary_without_driving() {
    let input = input(StopCondition::Terminal);
    let checkpoint_request = ExecutionCheckpointRequest::default();
    checkpoint_request.request_for_test();
    let context = AttemptExecutionContext::new(
        AttemptResourceLimits::new(1, 1, 0, 1).expect("checkpoint resources"),
        ExecutionRetentionIntent::Discard,
        ExecutionCancellation::default(),
        checkpoint_request,
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    );
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::new(),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
    let mut driver = QemuFreshModeledDriver::new();

    let outcome = driver
        .drive(
            &mut lifecycle,
            &input,
            &context,
            QemuFreshStartMaterialization::genesis(),
        )
        .expect("checkpoint request should reach runner ownership");

    assert!(matches!(
        outcome,
        QemuFreshDriveOutcome::CheckpointRequested(_)
    ));
    assert_eq!(owner.drives, 0);
}

#[test]
fn savepoint_capture_ignores_prelatched_checkpoint_until_attempt_stop() {
    let input = input(StopCondition::ExecutionQuanta(2));
    let configuration = starting_configuration(&input);
    let checkpoint_request = ExecutionCheckpointRequest::default();
    checkpoint_request.request_for_test();
    let context = AttemptExecutionContext::new(
        AttemptResourceLimits::new(1, 1, 0, 2).expect("capture resources"),
        ExecutionRetentionIntent::RetainAlways,
        ExecutionCancellation::default(),
        checkpoint_request,
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    )
    .with_start_mode(AttemptStartMode::SavepointCapture {
        request: CampaignFactId::parse(&format!(
            "crucible.campaign.fact@{}",
            ContentId::for_bytes(
                ObjectKind::CampaignFact,
                crucible_campaign::CampaignRecordKind::Fact.schema_version(),
                b"capture-at-stop-request",
            )
        ))
        .expect("capture request ID"),
        configuration: ConfigurationArtifactId::parse(&format!(
            "crucible.campaign.configuration-artifact@{}",
            ContentId::for_bytes(
                ObjectKind::Configuration,
                1,
                b"capture-at-stop-configuration"
            )
        ))
        .expect("configuration artifact ID"),
    });
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([
            Ok(outcome(
                configuration.clone(),
                Vec::new(),
                EventLogOffset::default(),
                1,
            )),
            Ok(outcome(
                configuration,
                Vec::new(),
                EventLogOffset::default(),
                2,
            )),
        ]),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let result = QemuFreshModeledDriver::new()
        .drive(
            &mut lifecycle,
            &input,
            &context,
            QemuFreshStartMaterialization::genesis(),
        )
        .expect("capture reaches its modeled stop");

    assert!(matches!(
        result,
        QemuFreshDriveOutcome::CheckpointRequested(_)
    ));
    assert_eq!(owner.drives, 2);
}

#[test]
fn savepoint_replay_probe_records_the_reached_boundary_before_shutdown() {
    let input = input(StopCondition::ExecutionQuanta(2));
    let configuration = starting_configuration(&input);
    let expected_configuration = configuration.id();
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([
            Ok(outcome(
                configuration.clone(),
                Vec::new(),
                EventLogOffset::default(),
                1,
            )),
            Ok(outcome(
                configuration,
                Vec::new(),
                EventLogOffset::default(),
                2,
            )),
        ]),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
    let (mut probe, receipt) = QemuSavepointReplayProbe::new();

    let outcome = probe
        .drive(
            &mut lifecycle,
            &input,
            &context(),
            QemuFreshStartMaterialization::genesis(),
        )
        .expect("independent replay reaches the attempt stop");
    let proof = receipt.take().expect("replay proof");

    assert!(matches!(outcome, QemuFreshDriveOutcome::Observation(_)));
    assert_eq!(owner.drives, 2);
    assert_eq!(proof.configuration, expected_configuration);
    assert_eq!(proof.completed_quanta, 2);
    assert_eq!(proof.frontier, VirtualTime { ticks: 2 });
    assert_eq!(proof.event_count, 0);
}

#[test]
fn savepoint_replay_proof_rejects_quiet_progress_at_another_coordinate() {
    let configuration = starting_configuration(&input(StopCondition::ExecutionQuanta(200)));
    let earlier = QemuSavepointReplayProof::from_reached_boundary(
        &configuration,
        100,
        VirtualTime { ticks: 100 },
        &[],
    )
    .expect("quiet q100 proof");
    let later = QemuSavepointReplayProof::from_reached_boundary(
        &configuration,
        200,
        VirtualTime { ticks: 200 },
        &[],
    )
    .expect("quiet q200 proof");
    let earlier_frontier = VirtualTime { ticks: 100 };
    let later_frontier = VirtualTime { ticks: 200 };

    assert_ne!(earlier, later);
    assert!(!earlier.matches_boundary(&configuration, 200, earlier_frontier, 0, &[]));
    assert!(!earlier.matches_boundary(&configuration, 100, later_frontier, 0, &[]));
    assert!(later.matches_boundary(&configuration, 200, later_frontier, 0, &[]));
}

#[test]
fn terminal_verdict_wins_over_a_coincident_checkpoint_request() {
    let input = input(StopCondition::Terminal);
    let checkpoint_request = ExecutionCheckpointRequest::default();
    checkpoint_request.request_for_test();
    let context = AttemptExecutionContext::new(
        AttemptResourceLimits::new(1, 1, 0, 1).expect("checkpoint resources"),
        ExecutionRetentionIntent::Discard,
        ExecutionCancellation::default(),
        checkpoint_request,
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    );
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::new(),
        terminal: Some(QuantumTerminalVerdict::Passed),
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
    let mut driver = QemuFreshModeledDriver::new();

    let pending = expect_observation(
        driver
            .drive(
                &mut lifecycle,
                &input,
                &context,
                QemuFreshStartMaterialization::from_test_parts(
                    Vec::new(),
                    VirtualTime::default(),
                    None,
                    Some(QuantumTerminalVerdict::Passed),
                ),
            )
            .expect("terminal verdict should remain authoritative"),
    );

    assert!(matches!(pending.stop, ModeledStop::TerminalPassed));
    assert_eq!(owner.drives, 0);
}

#[test]
fn event_count_seals_final_drain_coverage_into_exact_candidate() {
    let input = input(StopCondition::EventCount(1));
    let configuration = starting_configuration(&input);
    let node = node("node-a");
    let mut log = EventLog::new();
    let prefix = log
        .append_observable_events([ObservableEvent::coverage_marker(
            Icount { retired: 0 },
            node.clone(),
            MarkerId::from_name("prefix-covered"),
        )])
        .expect("replayed prefix event-log segment");
    let first = log
        .append_observable_events([ObservableEvent::guest_marker(
            Icount { retired: 1 },
            node.clone(),
            MarkerId::from_name("first"),
        )])
        .expect("first event-log segment");
    let final_append = log
        .append_observable_events([ObservableEvent::coverage_marker(
            Icount { retired: 2 },
            node,
            MarkerId::from_name("covered"),
        )])
        .expect("final event-log segment");
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([Ok(outcome(
            configuration.clone(),
            first.entries,
            first.offset,
            1,
        ))]),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
    let mut driver = QemuFreshModeledDriver::new();

    let pending = expect_observation(
        driver
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::from_test_parts(
                    prefix.entries.clone(),
                    VirtualTime::default(),
                    None,
                    None,
                ),
            )
            .expect("event-count stop"),
    );
    let product = driver
        .seal(pending, final_append.entries.clone())
        .expect("final coverage projection");
    let candidate = prepared_semantic_observation(product);

    assert_eq!(
        candidate.child().configuration(),
        configuration_id(&configuration)
    );
    assert_eq!(
        candidate.observation().stop(),
        &StopOutcome::Reached(StopCondition::EventCount(1))
    );
    let expected = prefix
        .entries
        .iter()
        .chain(&final_append.entries)
        .flat_map(|entry| {
            crucible_engine::event_log_coverage_projection(std::slice::from_ref(entry))
                .entries()
                .to_vec()
        })
        .map(|entry| CampaignHash::from_bytes(entry.observation.content_hash().bytes))
        .collect::<BTreeSet<_>>();
    assert_eq!(candidate.coverage().identities(), &expected);
    assert_eq!(candidate.measurements().schema_version(), 2);
    assert_eq!(candidate.measurements().schema_version(), 2);
    assert!(candidate.properties().properties().is_empty());
    assert_eq!(owner.drives, 1);
}

#[test]
fn modeled_scheduler_metrics_are_derived_from_the_canonical_log() {
    let fixture = crucible_engine::happy_path_scenario().expect("happy-path fixture");
    let scenario = measured_scenario(&fixture.scenario);
    let input = input_for_scenario(scenario, StopCondition::Terminal);
    let configuration = starting_configuration(&input);
    let mut log = EventLog::new();
    let append = log
        .append_observable_events(fixture.observations().iter().cloned())
        .expect("happy-path event log");
    let mut quantum = outcome(configuration, append.entries, append.offset, 38);
    quantum.scheduler_quiescence = Some(SchedulerQuiescence::default());
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([Ok(quantum)]),
        terminal: Some(QuantumTerminalVerdict::Passed),
        initial_quanta: 0,
        drives: 0,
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
            .expect("terminal modeled stop"),
    );
    let product = driver
        .seal(pending, Vec::new())
        .expect("model-owned measurement projection");
    let candidate = prepared_semantic_observation(product);
    let retained = candidate.measurements().evaluation();
    let payload = std::str::from_utf8(retained.payload()).expect("canonical measurement JSON");
    assert!(payload.contains("\"scheduler-events\""));
    assert!(payload.contains(&format!(
        "\"aggregate\":{{\"kind\":\"unsigned\",\"value\":{}}}",
        fixture.observations().len()
    )));
}

#[test]
fn guest_measurement_messages_normalize_against_the_exact_scenario_contract() {
    let fixture = crucible_engine::happy_path_scenario().expect("happy-path fixture");
    let definitions = guest_measurement_definitions(&fixture.scenario);
    let node = fixture
        .scenario
        .world()
        .vm_nodes()
        .first()
        .expect("happy-path VM")
        .id
        .clone();
    let entries = vec![
        SchedulerEventLogEntry::guest_measurement_observation(
            0,
            Icount { retired: 1 },
            node.clone(),
            GuestMeasurementEvent::Begin {
                measurement: String::from("driver-window"),
                instance: String::from("epoch-7"),
            },
        ),
        SchedulerEventLogEntry::guest_measurement_observation(
            1,
            Icount { retired: 2 },
            node.clone(),
            GuestMeasurementEvent::Sample {
                measurement: String::from("driver-window"),
                instance: String::from("epoch-7"),
                metric: String::from("healthy-peers"),
                value: GuestMeasurementValue::Unsigned(3),
            },
        ),
        SchedulerEventLogEntry::guest_semantic_marker_observation(
            2,
            Icount { retired: 3 },
            node.clone(),
            String::from("routing-converged"),
            String::from("epoch-7"),
            Vec::new(),
        ),
        SchedulerEventLogEntry::guest_measurement_observation(
            3,
            Icount { retired: 4 },
            node,
            GuestMeasurementEvent::End {
                measurement: String::from("driver-window"),
                instance: String::from("epoch-7"),
            },
        ),
    ];

    let publication = evaluate_test_measurements(&definitions, entries)
        .expect("declared guest measurement publication");
    let evaluation = publication.measurement_set().evaluation();
    let payload = std::str::from_utf8(evaluation.payload()).expect("canonical evaluation JSON");

    assert!(payload.contains("\"driver-window\""));
    assert!(payload.contains("\"healthy-peers\""));
    assert!(payload.contains("\"sequence\":1"));
    assert!(payload.contains("\"value\":3"));
}

#[test]
fn fresh_driver_retains_verified_guest_measurement_evaluation() {
    let fixture = crucible_engine::happy_path_scenario().expect("happy-path fixture");
    let scenario = guest_measured_scenario(&fixture.scenario);
    let input = input_for_scenario(scenario, StopCondition::Terminal);
    let configuration = starting_configuration(&input);
    let node = input
        .scenario()
        .world()
        .vm_nodes()
        .first()
        .expect("happy-path VM")
        .id
        .clone();
    let mut observations = fixture.observations().to_vec();
    observations.extend([
        ObservableEvent::guest_measurement(
            Icount { retired: 40 },
            node.clone(),
            GuestMeasurementEvent::Begin {
                measurement: String::from("driver-window"),
                instance: String::from("epoch-7"),
            },
        ),
        ObservableEvent::guest_measurement(
            Icount { retired: 41 },
            node.clone(),
            GuestMeasurementEvent::Sample {
                measurement: String::from("driver-window"),
                instance: String::from("epoch-7"),
                metric: String::from("healthy-peers"),
                value: GuestMeasurementValue::Unsigned(3),
            },
        ),
        ObservableEvent::guest_semantic_marker(
            Icount { retired: 42 },
            node.clone(),
            String::from("routing-converged"),
            String::from("epoch-7"),
            Vec::new(),
        ),
        ObservableEvent::guest_measurement(
            Icount { retired: 43 },
            node,
            GuestMeasurementEvent::End {
                measurement: String::from("driver-window"),
                instance: String::from("epoch-7"),
            },
        ),
    ]);
    let mut log = EventLog::new();
    let append = log
        .append_observable_events(observations)
        .expect("guest measurement event log");
    let mut quantum = outcome(configuration, append.entries, append.offset, 43);
    quantum.scheduler_quiescence = Some(SchedulerQuiescence::default());
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([Ok(quantum)]),
        terminal: Some(QuantumTerminalVerdict::Passed),
        initial_quanta: 0,
        drives: 0,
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
            .expect("terminal guest-measured stop"),
    );
    let product = driver
        .seal(pending, Vec::new())
        .expect("verified guest measurement projection");
    let candidate = prepared_semantic_observation(product);
    let evaluation = candidate.measurements().evaluation();
    let payload = std::str::from_utf8(evaluation.payload()).expect("canonical evaluation JSON");

    assert!(payload.contains("\"driver-window\""));
    assert!(payload.contains("\"healthy-peers\""));
    assert!(payload.contains("\"scheduler-events\""));
    assert!(payload.contains("\"value\":3"));
}

#[test]
fn guest_measurement_messages_fail_closed_on_type_and_lifecycle_mismatch() {
    let fixture = crucible_engine::happy_path_scenario().expect("happy-path fixture");
    let definitions = guest_measurement_definitions(&fixture.scenario);
    let node = fixture
        .scenario
        .world()
        .vm_nodes()
        .first()
        .expect("happy-path VM")
        .id
        .clone();
    let begin = SchedulerEventLogEntry::guest_measurement_observation(
        0,
        Icount { retired: 1 },
        node.clone(),
        GuestMeasurementEvent::Begin {
            measurement: String::from("driver-window"),
            instance: String::from("epoch-7"),
        },
    );
    let wrong_instance = SchedulerEventLogEntry::guest_measurement_observation(
        0,
        Icount { retired: 1 },
        node.clone(),
        GuestMeasurementEvent::Begin {
            measurement: String::from("driver-window"),
            instance: String::from("other-epoch"),
        },
    );
    let wrong_type = SchedulerEventLogEntry::guest_measurement_observation(
        1,
        Icount { retired: 2 },
        node,
        GuestMeasurementEvent::Sample {
            measurement: String::from("driver-window"),
            instance: String::from("epoch-7"),
            metric: String::from("healthy-peers"),
            value: GuestMeasurementValue::Boolean(true),
        },
    );
    let wrong_cohort_marker = SchedulerEventLogEntry::guest_semantic_marker_observation(
        0,
        Icount { retired: 1 },
        fixture
            .scenario
            .world()
            .vm_nodes()
            .get(1)
            .expect("measurement fixture second VM")
            .id
            .clone(),
        String::from("routing-converged"),
        String::from("epoch-7"),
        Vec::new(),
    );

    let error = evaluate_test_measurements(&definitions, vec![begin.clone(), wrong_type])
        .expect_err("declared unsigned metric must reject a boolean");
    assert!(matches!(
        error,
        CrucibleMeasurementError::GuestMeasurementProtocol { sequence: 1, .. }
    ));

    let error = evaluate_test_measurements(&definitions, vec![wrong_instance])
        .expect_err("a guest message must bind the declared exact instance");
    assert!(matches!(
        error,
        CrucibleMeasurementError::GuestMeasurementProtocol { sequence: 0, .. }
    ));

    let error = evaluate_test_measurements(&definitions, vec![wrong_cohort_marker])
        .expect_err("a semantic marker must come from the declared cohort");
    assert!(matches!(
        error,
        CrucibleMeasurementError::GuestMeasurementProtocol { sequence: 0, .. }
    ));

    // Early stops (assertion violations, next-choice boundaries, timeouts) may
    // leave an in-progress guest measurement window open rather than failing
    // measurement projection.
    let open_result = evaluate_test_measurements(&definitions, vec![begin])
        .expect("an open measurement instance should remain representable on early stop");
    let open_payload = std::str::from_utf8(open_result.measurement_set().evaluation().payload())
        .expect("canonical open-window evaluation JSON");
    assert!(open_payload.contains("\"driver-window\""));
}

#[test]
fn named_boundary_requires_the_exact_guest_marker() {
    let input = input(StopCondition::NamedBoundary(String::from("target")));
    let configuration = starting_configuration(&input);
    let node = node("node-a");
    let mut log = EventLog::new();
    let wrong = log
        .append_observable_events([ObservableEvent::guest_marker(
            Icount { retired: 1 },
            node.clone(),
            MarkerId::from_name("other"),
        )])
        .expect("wrong marker segment");
    let target = log
        .append_observable_events([ObservableEvent::guest_marker(
            Icount { retired: 2 },
            node,
            MarkerId::from_name("target"),
        )])
        .expect("target marker segment");
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([
            Ok(outcome(
                configuration.clone(),
                wrong.entries,
                wrong.offset,
                1,
            )),
            Ok(outcome(configuration, target.entries, target.offset, 2)),
        ]),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    QemuFreshModeledDriver::new()
        .drive(
            &mut lifecycle,
            &input,
            &context(),
            QemuFreshStartMaterialization::genesis(),
        )
        .expect("exact named boundary");

    assert_eq!(owner.drives, 2);
}

#[test]
fn virtual_time_boundary_caps_a_quantum_before_a_later_terminal() {
    let deadline = 2_000_000;
    let attempt = input(StopCondition::VirtualTimePicoseconds(deadline));
    let configuration = starting_configuration(&attempt);
    let mut lifecycle = TerminalCrossingLifecycle {
        configuration,
        attempt_stop_frontier: None,
        completed_quanta: 0,
        terminal: false,
    };

    let pending = expect_observation(
        drive_modeled_attempt(
            &mut lifecycle,
            &attempt,
            &context(),
            QemuFreshStartMaterialization::genesis(),
        )
        .expect("virtual-time boundary"),
    );

    assert_eq!(
        lifecycle.attempt_stop_frontier,
        Some(VirtualTime { ticks: deadline })
    );
    assert_eq!(lifecycle.completed_quanta, 1);
    assert!(!lifecycle.terminal);
    assert!(matches!(
        pending.stop,
        ModeledStop::Reached(StopCondition::VirtualTimePicoseconds(value)) if value == deadline
    ));
    assert_eq!(pending.terminal_at.ticks, deadline);

    let continuation = input(StopCondition::ExecutionQuanta(1));
    expect_observation(
        drive_modeled_attempt(
            &mut lifecycle,
            &continuation,
            &context(),
            QemuFreshStartMaterialization::at_quanta(1),
        )
        .expect("non-time continuation"),
    );
    assert_eq!(lifecycle.attempt_stop_frontier, None);
}

#[test]
fn combined_stop_uses_the_first_absolute_bound() {
    let stop = StopCondition::VirtualTimeOrExecutionQuanta {
        virtual_time_picoseconds: 10,
        execution_quanta: 2,
    };
    let input = input(stop.clone());
    let configuration = starting_configuration(&input);
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([
            Ok(outcome(
                configuration.clone(),
                Vec::new(),
                EventLogOffset::default(),
                4,
            )),
            Ok(outcome(
                configuration,
                Vec::new(),
                EventLogOffset::default(),
                8,
            )),
        ]),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let pending = expect_observation(
        QemuFreshModeledDriver::new()
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::genesis(),
            )
            .expect("combined absolute stop"),
    );

    assert_eq!(owner.drives, 2);
    assert!(matches!(pending.stop, ModeledStop::Reached(reached) if reached == stop));
    assert_eq!(pending.terminal_at.ticks, 8);
}

#[test]
fn policy_timeout_prefers_virtual_time_at_a_shared_completed_quantum() {
    let stop = StopCondition::Bounded {
        primary: Box::new(StopCondition::NamedBoundary(String::from("later"))),
        virtual_time_picoseconds: Some(10),
        execution_quanta: Some(2),
    };
    let input = input(StopCondition::Terminal);
    let configuration = starting_configuration(&input);
    let outcome = outcome(configuration, Vec::new(), EventLogOffset::default(), 10);
    let discoveries = BTreeMap::new();
    let evidence = QuantumStopEvidence {
        properties: input.scenario().properties(),
        outcome: &outcome,
        observed_event_count: 0,
        quantum_start_completed_quanta: 1,
        completed_quanta: 2,
        discoveries: &discoveries,
        prior_entries: &[],
    };

    assert!(matches!(
        reached_requested_stop(&stop, &evidence).expect("policy stop"),
        Some(ModeledStop::PolicyTimeout {
            kind: PolicyTimeoutKind::VirtualTime,
            proof,
            ..
        }) if proof.frontier_picoseconds() == 10 && proof.completed_quanta() == 2
    ));
}

#[test]
fn policy_virtual_timeout_seals_a_typed_stop_with_retained_causal_marker() {
    let stop = StopCondition::Bounded {
        primary: Box::new(StopCondition::Terminal),
        virtual_time_picoseconds: Some(1),
        execution_quanta: Some(2),
    };
    let input = input(stop.clone());
    let configuration = starting_configuration(&input);
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([Ok(outcome(
            configuration,
            Vec::new(),
            EventLogOffset::default(),
            1,
        ))]),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
    let mut pending = expect_observation(
        drive_modeled_attempt(
            &mut lifecycle,
            &input,
            &context(),
            QemuFreshStartMaterialization::genesis(),
        )
        .expect("policy timeout"),
    );

    let timeout = retain_modeled_timeout(&mut pending)
        .expect("retained modeled timeout")
        .expect("virtual timeout record");
    assert_eq!(timeout.budget_kind, FailureTimeoutBudgetKind::VirtualTime);
    assert_eq!(timeout.configured_limit, Some(1));
    assert_eq!(timeout.at_virtual_time.ticks, 1);
    assert!(pending.event_log.iter().any(|entry| {
        entry.event_payload().kind() == "execution_budget_exhausted"
            && entry.event_payload().string("budget_kind") == Some("virtual-time")
    }));

    let candidate = prepared_semantic_observation(
        QemuFreshModeledDriver::new()
            .seal(pending, Vec::new())
            .expect("typed timeout candidate"),
    );
    assert!(matches!(
        candidate.observation().stop(),
        StopOutcome::PolicyTimeout {
            stop: reached,
            kind: PolicyTimeoutKind::VirtualTime,
            proof,
        } if *reached == stop && proof.frontier_picoseconds() == 1 && proof.completed_quanta() == 1
    ));
}

#[test]
fn bounded_primary_retains_its_exact_predeadline_coordinate() {
    let stop = StopCondition::Bounded {
        primary: Box::new(StopCondition::VirtualTimePicoseconds(4)),
        virtual_time_picoseconds: Some(10),
        execution_quanta: Some(2),
    };
    let input = input(StopCondition::Terminal);
    let configuration = starting_configuration(&input);
    let outcome = outcome(configuration, Vec::new(), EventLogOffset::default(), 4);
    let discoveries = BTreeMap::new();
    let evidence = QuantumStopEvidence {
        properties: input.scenario().properties(),
        outcome: &outcome,
        observed_event_count: 0,
        quantum_start_completed_quanta: 0,
        completed_quanta: 1,
        discoveries: &discoveries,
        prior_entries: &[],
    };

    assert!(matches!(
        reached_requested_stop(&stop, &evidence).expect("primary stop"),
        Some(ModeledStop::BoundedPrimaryReached { proof, .. })
            if proof.frontier_picoseconds() == 4 && proof.completed_quanta() == 1
    ));
}

#[test]
fn bounded_next_choice_intrinsic_fallback_is_not_a_choice() {
    let stop = StopCondition::Bounded {
        primary: Box::new(StopCondition::NextChoiceOrExecutionQuanta {
            execution_quanta: 1,
        }),
        virtual_time_picoseconds: Some(10),
        execution_quanta: Some(2),
    };
    let input = input(stop.clone());
    let configuration = starting_configuration(&input);
    let outcome = outcome(configuration, Vec::new(), EventLogOffset::default(), 4);
    let discoveries = BTreeMap::new();
    let evidence = QuantumStopEvidence {
        properties: input.scenario().properties(),
        outcome: &outcome,
        observed_event_count: 0,
        quantum_start_completed_quanta: 0,
        completed_quanta: 1,
        discoveries: &discoveries,
        prior_entries: &[],
    };

    assert!(matches!(
        reached_requested_stop(&stop, &evidence).expect("intrinsic fallback"),
        Some(ModeledStop::BoundedPrimaryTimeout { proof, .. })
            if proof.frontier_picoseconds() == 4 && proof.completed_quanta() == 1
    ));
}

#[test]
fn bounded_next_choice_reaches_an_actual_choice_before_intrinsic_fallback() {
    let stop = StopCondition::Bounded {
        primary: Box::new(StopCondition::NextChoiceOrExecutionQuanta {
            execution_quanta: 2,
        }),
        virtual_time_picoseconds: Some(10),
        execution_quanta: Some(3),
    };
    let input = input(stop.clone());
    let configuration = starting_configuration(&input);
    let mut outcome = outcome(configuration, Vec::new(), EventLogOffset::default(), 4);
    outcome
        .discovered_choices
        .push(choice_discovery(input.lineage().scenario()));
    let discoveries = BTreeMap::new();
    let evidence = QuantumStopEvidence {
        properties: input.scenario().properties(),
        outcome: &outcome,
        observed_event_count: 0,
        quantum_start_completed_quanta: 0,
        completed_quanta: 1,
        discoveries: &discoveries,
        prior_entries: &[],
    };

    assert!(matches!(
        reached_requested_stop(&stop, &evidence).expect("actual choice"),
        Some(ModeledStop::BoundedPrimaryReached { proof, .. })
            if proof.frontier_picoseconds() == 4 && proof.completed_quanta() == 1
    ));
}

#[test]
fn bounded_next_choice_reached_accepts_a_live_preselection_handoff() {
    let stop = StopCondition::Bounded {
        primary: Box::new(StopCondition::NextChoice),
        virtual_time_picoseconds: Some(10),
        execution_quanta: Some(3),
    };
    let reached = ModeledStop::BoundedPrimaryReached {
        stop,
        proof: BoundedStopProof::new(4, 1),
    };

    assert!(is_next_choice_stop(&reached));
}

#[test]
fn bounded_next_choice_intrinsic_fallback_wins_a_same_quantum_choice() {
    let stop = StopCondition::Bounded {
        primary: Box::new(StopCondition::NextChoiceOrExecutionQuanta {
            execution_quanta: 2,
        }),
        virtual_time_picoseconds: Some(10),
        execution_quanta: Some(3),
    };
    let input = input(stop.clone());
    let configuration = starting_configuration(&input);
    let mut outcome = outcome(configuration, Vec::new(), EventLogOffset::default(), 4);
    outcome
        .discovered_choices
        .push(choice_discovery(input.lineage().scenario()));
    let discoveries = BTreeMap::new();
    let evidence = QuantumStopEvidence {
        properties: input.scenario().properties(),
        outcome: &outcome,
        observed_event_count: 0,
        quantum_start_completed_quanta: 1,
        completed_quanta: 2,
        discoveries: &discoveries,
        prior_entries: &[],
    };

    assert!(matches!(
        reached_requested_stop(&stop, &evidence).expect("same-quantum fallback"),
        Some(ModeledStop::BoundedPrimaryTimeout { proof, .. })
            if proof.frontier_picoseconds() == 4 && proof.completed_quanta() == 2
    ));
}

#[test]
fn next_choice_ignores_a_discovery_defaulted_in_the_same_quantum() {
    let stop = StopCondition::NextChoice;
    let input = input(stop.clone());
    let parent = starting_configuration(&input);
    let discovery = choice_discovery(input.lineage().scenario());
    let selection = Selection::new(
        discovery.opportunity(),
        discovery.domain(),
        discovery.opportunity().default().clone(),
        SelectionOrigin::Default,
    )
    .expect("default selection");
    let selected = try_step(
        &parent,
        Decision::Selection(SelectionDecision::new(&selection)),
    )
    .expect("selected child");
    let mut outcome = outcome(selected, Vec::new(), EventLogOffset::default(), 4);
    outcome.discovered_choices.push(discovery);
    let discoveries = BTreeMap::new();
    let evidence = QuantumStopEvidence {
        properties: input.scenario().properties(),
        outcome: &outcome,
        observed_event_count: 0,
        quantum_start_completed_quanta: 0,
        completed_quanta: 1,
        discoveries: &discoveries,
        prior_entries: &[],
    };

    assert!(
        reached_requested_stop(&stop, &evidence)
            .expect("defaulted discovery is well formed")
            .is_none()
    );
}

#[test]
fn absolute_stop_at_resume_boundary_does_not_drive_another_quantum() {
    let stop = StopCondition::ExecutionQuanta(3);
    let input = input(stop.clone());
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::new(),
        terminal: None,
        initial_quanta: 3,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let pending = expect_observation(
        QemuFreshModeledDriver::new()
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::at_quanta(3),
            )
            .expect("absolute stop at restored boundary"),
    );

    assert_eq!(owner.drives, 0);
    assert!(matches!(pending.stop, ModeledStop::Reached(reached) if reached == stop));
}

#[test]
fn restored_start_at_intrinsic_choice_fallback_seals_exact_timeout() {
    let stop = StopCondition::Bounded {
        primary: Box::new(StopCondition::NextChoiceOrExecutionQuanta {
            execution_quanta: 7,
        }),
        virtual_time_picoseconds: None,
        execution_quanta: Some(12),
    };
    let input = input(stop);
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::new(),
        terminal: None,
        initial_quanta: 7,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let pending = expect_observation(
        QemuFreshModeledDriver::new()
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::from_resume_parts(
                    input.start().configuration().clone(),
                    Vec::new(),
                    0,
                    7,
                    VirtualTime::default(),
                    SchedulerQuiescence::default(),
                    None,
                ),
            )
            .expect("exact intrinsic fallback at restored start"),
    );

    assert_eq!(owner.drives, 0);
    assert!(matches!(
        pending.stop,
        ModeledStop::BoundedPrimaryTimeout { proof, .. }
            if proof.completed_quanta() == 7
    ));
}

#[test]
fn restored_start_past_intrinsic_choice_fallback_fails_before_sealing() {
    let stop = StopCondition::Bounded {
        primary: Box::new(StopCondition::NextChoiceOrExecutionQuanta {
            execution_quanta: 7,
        }),
        virtual_time_picoseconds: None,
        execution_quanta: Some(12),
    };
    let input = input(stop);
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::new(),
        terminal: None,
        initial_quanta: 10,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let result = QemuFreshModeledDriver::new().drive(
        &mut lifecycle,
        &input,
        &context(),
        QemuFreshStartMaterialization::from_resume_parts(
            input.start().configuration().clone(),
            Vec::new(),
            0,
            10,
            VirtualTime::default(),
            SchedulerQuiescence::default(),
            None,
        ),
    );

    assert!(matches!(
        result,
        Err(AttemptWorkerFailure::Terminal(
            QemuFreshModeledDriverError::SelectedResumeBeyondAttemptStop
        ))
    ));
    assert_eq!(owner.drives, 0);
}

#[test]
fn continued_origin_past_intrinsic_choice_fallback_fails_before_sealing() {
    let stop = StopCondition::Bounded {
        primary: Box::new(StopCondition::NextChoiceOrExecutionQuanta {
            execution_quanta: 7,
        }),
        virtual_time_picoseconds: None,
        execution_quanta: Some(12),
    };
    let input = input(stop);
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::new(),
        terminal: None,
        initial_quanta: 10,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let result = QemuFreshModeledDriver::new().drive(
        &mut lifecycle,
        &input,
        &context(),
        QemuFreshStartMaterialization::from_origin_parts(
            Vec::new(),
            0,
            10,
            VirtualTime::default(),
            Some(SchedulerQuiescence::default()),
        ),
    );

    assert!(matches!(
        result,
        Err(AttemptWorkerFailure::Terminal(
            QemuFreshModeledDriverError::SelectedResumeBeyondAttemptStop
        ))
    ));
    assert_eq!(owner.drives, 0);
}

#[test]
fn reached_policy_deadline_wins_over_overdue_intrinsic_fallback_at_start() {
    let stop = StopCondition::Bounded {
        primary: Box::new(StopCondition::NextChoiceOrExecutionQuanta {
            execution_quanta: 7,
        }),
        virtual_time_picoseconds: None,
        execution_quanta: Some(5),
    };
    let input = input(stop.clone());
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::new(),
        terminal: None,
        initial_quanta: 10,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let pending = expect_observation(
        QemuFreshModeledDriver::new()
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::from_resume_parts(
                    input.start().configuration().clone(),
                    Vec::new(),
                    0,
                    10,
                    VirtualTime::default(),
                    SchedulerQuiescence::default(),
                    None,
                ),
            )
            .expect("policy deadline reached at restored start"),
    );

    assert!(matches!(
        pending.stop,
        ModeledStop::PolicyTimeout {
            stop: reached,
            kind: PolicyTimeoutKind::ExecutionQuanta,
            proof,
        } if reached == stop && proof.completed_quanta() == 10
    ));
    assert_eq!(owner.drives, 0);
}

#[test]
fn restored_terminal_verdict_wins_past_intrinsic_choice_fallback() {
    let stop = StopCondition::Bounded {
        primary: Box::new(StopCondition::NextChoiceOrExecutionQuanta {
            execution_quanta: 7,
        }),
        virtual_time_picoseconds: None,
        execution_quanta: Some(12),
    };
    let input = input(stop);
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::new(),
        terminal: Some(QuantumTerminalVerdict::Passed),
        initial_quanta: 10,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let pending = expect_observation(
        QemuFreshModeledDriver::new()
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::from_resume_parts(
                    input.start().configuration().clone(),
                    Vec::new(),
                    0,
                    10,
                    VirtualTime::default(),
                    SchedulerQuiescence::default(),
                    Some(QuantumTerminalVerdict::Passed),
                ),
            )
            .expect("restored terminal verdict wins"),
    );

    assert!(matches!(pending.stop, ModeledStop::TerminalPassed));
    assert_eq!(owner.drives, 0);
}

#[test]
fn restored_virtual_time_uses_the_scheduler_frontier_when_the_log_tail_is_earlier() {
    let deadline = 8;
    let input = input(StopCondition::VirtualTimePicoseconds(deadline));
    let mut source_log = EventLog::new();
    let prefix = source_log
        .append_observable_events([ObservableEvent::guest_marker(
            Icount { retired: 2 },
            node("node-a"),
            MarkerId::from_name("earlier-than-restored-frontier"),
        )])
        .expect("restored event prefix");
    let prefix_bytes = prefix
        .entries
        .iter()
        .map(SchedulerEventLogEntry::canonical_material_len)
        .sum();
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::new(),
        terminal: None,
        initial_quanta: 3,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let pending = expect_observation(
        QemuFreshModeledDriver::new()
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::from_resume_parts(
                    input.start().configuration().clone(),
                    prefix.entries.clone(),
                    prefix_bytes,
                    3,
                    VirtualTime { ticks: 9 },
                    SchedulerQuiescence::default(),
                    None,
                ),
            )
            .expect("restored virtual-time stop"),
    );

    assert_eq!(owner.drives, 0);
    assert_eq!(pending.event_log, prefix.entries);
    assert_eq!(pending.terminal_at, VirtualTime { ticks: 9 });
    assert!(matches!(
        pending.stop,
        ModeledStop::Reached(StopCondition::VirtualTimePicoseconds(value))
            if value == deadline
    ));
}

#[test]
fn resumed_driver_starts_from_the_actual_restored_configuration() {
    let input = input(StopCondition::ExecutionQuanta(2));
    let original = input.start().configuration().clone();
    let prior_decision = crucible_engine::Decision::RngDraw(crucible_engine::RngDecision::ordinal(
        crucible_engine::RngStreamId::from_name("prior-resumed-decision"),
        0,
        11,
    ));
    let next_decision = crucible_engine::Decision::RngDraw(crucible_engine::RngDecision::ordinal(
        crucible_engine::RngStreamId::from_name("next-resumed-decision"),
        0,
        12,
    ));
    let restored = accepted_step(&original, prior_decision);
    let continued = accepted_step(&restored, next_decision.clone());
    let mut lifecycle = RestoredFrontierLifecycle {
        expected_first: restored.clone(),
        next: Some(QuantumOutcome {
            configuration: continued.clone(),
            frontier: VirtualTime { ticks: 2 },
            advanced_node: None,
            resolved_events: Vec::new(),
            decisions: vec![next_decision],
            discovered_choices: Vec::new(),
            event_log_entries: Vec::new(),
            event_log_segment_bytes: Vec::new(),
            event_log_segment_text: String::new(),
            event_log_segment_hash: None,
            event_log_offset: EventLogOffset::default(),
            scheduler_quiescence: None,
        }),
        completed_quanta: 1,
        observed_first: None,
    };

    let pending = expect_observation(
        drive_modeled_attempt(
            &mut lifecycle,
            &input,
            &context(),
            QemuFreshStartMaterialization::from_resume_parts(
                restored.clone(),
                Vec::new(),
                0,
                1,
                VirtualTime { ticks: 1 },
                SchedulerQuiescence::default(),
                None,
            ),
        )
        .expect("resume from progressed configuration"),
    );

    assert_eq!(lifecycle.observed_first, Some(restored));
    assert_eq!(pending.configuration, continued);
    assert_eq!(pending.configuration.schedule.len(), 2);
}

#[test]
fn modeled_driver_rejects_a_materialized_quantum_coordinate_mismatch() {
    let input = input(StopCondition::ExecutionQuanta(3));
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::new(),
        terminal: None,
        initial_quanta: 4,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let failure = QemuFreshModeledDriver::new()
        .drive(
            &mut lifecycle,
            &input,
            &context(),
            QemuFreshStartMaterialization::at_quanta(3),
        )
        .expect_err("mismatched scheduler coordinate must fail closed");

    assert!(matches!(
        failure,
        AttemptWorkerFailure::Terminal(
            QemuFreshModeledDriverError::StartQuantumCoordinateMismatch {
                materialized: 3,
                authoritative: 4,
            }
        )
    ));
    assert_eq!(owner.drives, 0);
}

#[test]
fn terminal_verdict_precedes_a_coincident_execution_quanta_stop() {
    let input = input(StopCondition::ExecutionQuanta(1));
    let configuration = starting_configuration(&input);
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([Ok(outcome(
            configuration,
            Vec::new(),
            EventLogOffset::default(),
            1,
        ))]),
        terminal: Some(QuantumTerminalVerdict::Passed),
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let pending = expect_observation(
        QemuFreshModeledDriver::new()
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::genesis(),
            )
            .expect("terminal verdict at execution-quanta boundary"),
    );

    assert_eq!(owner.drives, 1);
    assert!(matches!(pending.stop, ModeledStop::TerminalPassed));
}

#[test]
fn execution_quanta_resume_charges_only_the_suffix_and_matches_uninterrupted_evidence() {
    let checkpoint_quanta = 2;
    let stop_quanta = 4;
    let input = input(StopCondition::ExecutionQuanta(stop_quanta));
    let configuration = starting_configuration(&input);
    let mut log = EventLog::new();
    let segments = (1..=stop_quanta)
        .map(|quantum| {
            log.append_observable_events([ObservableEvent::guest_marker(
                Icount { retired: quantum },
                node("node-a"),
                MarkerId::from_name(format!("quantum-{quantum}")),
            )])
            .expect("quantum event-log segment")
        })
        .collect::<Vec<_>>();
    let make_outcome = |index: usize| {
        outcome(
            configuration.clone(),
            segments[index].entries.clone(),
            segments[index].offset,
            u64::try_from(index + 1).expect("quantum frontier"),
        )
    };

    let mut uninterrupted_owner = FakeLifecycle {
        outcomes: (0..usize::try_from(stop_quanta).expect("stop coordinate"))
            .map(|index| Ok(make_outcome(index)))
            .collect(),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
    };
    let uninterrupted = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut uninterrupted_owner);
        let mut driver = QemuFreshModeledDriver::new();
        let pending = expect_observation(
            driver
                .drive(
                    &mut lifecycle,
                    &input,
                    &context(),
                    QemuFreshStartMaterialization::genesis(),
                )
                .expect("uninterrupted execution-quanta stop"),
        );
        driver
            .seal(pending, Vec::new())
            .expect("uninterrupted evidence")
    };

    let prefix = segments
        .iter()
        .take(usize::try_from(checkpoint_quanta).expect("checkpoint coordinate"))
        .flat_map(|segment| segment.entries.iter().cloned())
        .collect::<Vec<_>>();
    let prefix_bytes = prefix
        .iter()
        .map(SchedulerEventLogEntry::canonical_material_len)
        .sum();
    let mut resumed_owner = FakeLifecycle {
        outcomes: (usize::try_from(checkpoint_quanta).expect("checkpoint coordinate")
            ..usize::try_from(stop_quanta).expect("stop coordinate"))
            .map(|index| Ok(make_outcome(index)))
            .collect(),
        terminal: None,
        initial_quanta: checkpoint_quanta,
        drives: 0,
    };
    let resumed = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut resumed_owner);
        let mut driver = QemuFreshModeledDriver::new();
        let pending = expect_observation(
            driver
                .drive(
                    &mut lifecycle,
                    &input,
                    &context(),
                    QemuFreshStartMaterialization::from_resume_parts(
                        input.start().configuration().clone(),
                        prefix,
                        prefix_bytes,
                        checkpoint_quanta,
                        VirtualTime {
                            ticks: checkpoint_quanta,
                        },
                        SchedulerQuiescence::default(),
                        None,
                    ),
                )
                .expect("resumed execution-quanta stop"),
        );
        driver.seal(pending, Vec::new()).expect("resumed evidence")
    };

    let uninterrupted = prepared_semantic_observation(uninterrupted);
    let resumed = prepared_semantic_observation(resumed);
    assert_eq!(uninterrupted_owner.drives, stop_quanta);
    assert_eq!(resumed_owner.drives, stop_quanta - checkpoint_quanta);
    assert_eq!(
        uninterrupted.child().canonical_bytes(),
        resumed.child().canonical_bytes()
    );
    assert_eq!(
        uninterrupted.measurements().canonical_bytes(),
        resumed.measurements().canonical_bytes()
    );
    assert_eq!(
        uninterrupted.properties().canonical_bytes(),
        resumed.properties().canonical_bytes()
    );
    assert_eq!(
        uninterrupted.coverage().canonical_bytes(),
        resumed.coverage().canonical_bytes()
    );
    assert_eq!(
        uninterrupted.observation().canonical_bytes(),
        resumed.observation().canonical_bytes()
    );
}

#[test]
fn event_count_resume_excludes_origin_events_and_counts_the_same_attempt_prefix() {
    let origin_quanta = 2_u64;
    let checkpoint_attempt_events = 2_usize;
    let stop_events = 4_usize;
    let input = input(StopCondition::EventCount(
        u64::try_from(stop_events).expect("event stop"),
    ));
    let configuration = starting_configuration(&input);
    let mut log = EventLog::new();
    let segments = (0..origin_quanta as usize + stop_events)
        .map(|index| {
            log.append_observable_events([ObservableEvent::guest_marker(
                Icount {
                    retired: u64::try_from(index + 1).expect("event frontier"),
                },
                node("node-a"),
                MarkerId::from_name(format!("event-{index}")),
            )])
            .expect("event-log segment")
        })
        .collect::<Vec<_>>();
    let origin_entries = segments[..origin_quanta as usize]
        .iter()
        .flat_map(|segment| segment.entries.iter().cloned())
        .collect::<Vec<_>>();
    let origin_bytes = origin_entries
        .iter()
        .map(SchedulerEventLogEntry::canonical_material_len)
        .sum();
    let attempt_outcome = |attempt_index: usize| {
        let segment = &segments[origin_quanta as usize + attempt_index];
        outcome(
            configuration.clone(),
            segment.entries.clone(),
            segment.offset,
            origin_quanta + u64::try_from(attempt_index + 1).expect("attempt frontier"),
        )
    };

    let mut uninterrupted_owner = FakeLifecycle {
        outcomes: (0..stop_events)
            .map(|index| Ok(attempt_outcome(index)))
            .collect(),
        terminal: None,
        initial_quanta: origin_quanta,
        drives: 0,
    };
    let uninterrupted = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut uninterrupted_owner);
        let mut driver = QemuFreshModeledDriver::new();
        let pending = expect_observation(
            driver
                .drive(
                    &mut lifecycle,
                    &input,
                    &context(),
                    QemuFreshStartMaterialization::from_origin_parts(
                        origin_entries.clone(),
                        origin_bytes,
                        origin_quanta,
                        VirtualTime {
                            ticks: origin_quanta,
                        },
                        None,
                    ),
                )
                .expect("uninterrupted event-count stop"),
        );
        driver
            .seal(pending, Vec::new())
            .expect("uninterrupted evidence")
    };

    let attempt_prefix = segments
        [origin_quanta as usize..origin_quanta as usize + checkpoint_attempt_events]
        .iter()
        .flat_map(|segment| segment.entries.iter().cloned());
    let resumed_entries = origin_entries
        .into_iter()
        .chain(attempt_prefix)
        .collect::<Vec<_>>();
    let resumed_bytes = resumed_entries
        .iter()
        .map(SchedulerEventLogEntry::canonical_material_len)
        .sum();
    let resumed_quanta =
        origin_quanta + u64::try_from(checkpoint_attempt_events).expect("checkpoint event count");
    let mut resumed_owner = FakeLifecycle {
        outcomes: (checkpoint_attempt_events..stop_events)
            .map(|index| Ok(attempt_outcome(index)))
            .collect(),
        terminal: None,
        initial_quanta: resumed_quanta,
        drives: 0,
    };
    let resumed = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut resumed_owner);
        let mut driver = QemuFreshModeledDriver::new();
        let pending = expect_observation(
            driver
                .drive(
                    &mut lifecycle,
                    &input,
                    &context(),
                    QemuFreshStartMaterialization::from_resume_parts(
                        configuration,
                        resumed_entries,
                        resumed_bytes,
                        resumed_quanta,
                        VirtualTime {
                            ticks: resumed_quanta,
                        },
                        SchedulerQuiescence::default(),
                        None,
                    )
                    .with_attempt_event_count(checkpoint_attempt_events),
                )
                .expect("resumed event-count stop"),
        );
        driver.seal(pending, Vec::new()).expect("resumed evidence")
    };

    assert_eq!(uninterrupted_owner.drives, stop_events as u64);
    assert_eq!(
        resumed_owner.drives,
        (stop_events - checkpoint_attempt_events) as u64
    );
    assert_eq!(
        prepared_semantic_observation(uninterrupted)
            .observation()
            .canonical_bytes(),
        prepared_semantic_observation(resumed)
            .observation()
            .canonical_bytes()
    );
}

#[test]
fn scheduler_operational_class_survives_the_concrete_driver() {
    let input = input(StopCondition::Terminal);
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([Err(SchedulerError::OperationalBoundary {
            class: SchedulerOperationalFailureClass::Retryable,
            message: String::from("temporary host pressure"),
        })]),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let error = QemuFreshModeledDriver::new()
        .drive(
            &mut lifecycle,
            &input,
            &context(),
            QemuFreshStartMaterialization::genesis(),
        )
        .expect_err("retryable scheduler boundary");

    assert!(matches!(
        error,
        AttemptWorkerFailure::Retryable(QemuFreshModeledDriverError::Scheduler(
            SchedulerError::OperationalBoundary {
                class: SchedulerOperationalFailureClass::Retryable,
                ..
            }
        ))
    ));
}

#[test]
fn next_choice_retains_the_complete_discovery_bundle() {
    let input = input(StopCondition::NextChoice);
    let configuration = starting_configuration(&input);
    let discovery = choice_discovery(input.lineage().scenario());
    let opportunity = discovery.opportunity().id().expect("opportunity id");
    let mut quantum = outcome(configuration, Vec::new(), EventLogOffset::default(), 1);
    quantum.discovered_choices.push(discovery);
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([Ok(quantum)]),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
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
            .expect("next-choice stop"),
    );
    let product = driver.seal(pending, Vec::new()).expect("choice candidate");
    let candidate = prepared_semantic_observation(product);

    assert_eq!(
        candidate.observation().stop(),
        &StopOutcome::Reached(StopCondition::NextChoice)
    );
    assert_eq!(
        candidate.observation().discovered_choices(),
        &BTreeSet::from([opportunity])
    );
    assert_eq!(candidate.discovered_choices().len(), 1);
}

#[test]
fn next_choice_does_not_republish_a_selection_in_its_authenticated_start() {
    let genesis_input = input(StopCondition::NextChoice);
    let genesis = starting_configuration(&genesis_input);
    let selected_choice = choice_discovery_named(genesis_input.lineage().scenario(), "selected");
    let selection = Selection::new(
        selected_choice.opportunity(),
        selected_choice.domain(),
        ChoiceValue::Boolean(false),
        SelectionOrigin::Default,
    )
    .expect("selected starting choice");
    let selected = accepted_step(
        &genesis,
        Decision::Selection(SelectionDecision::new(&selection)),
    );
    let scenario_artifact =
        encode_crucible_scenario_artifact(genesis_input.scenario()).expect("scenario artifact");
    let selected_artifact =
        encode_crucible_configuration_artifact(&scenario_artifact, &selected.schedule)
            .expect("selected configuration artifact");
    let path = genesis_input.path().clone();
    let attempt = Attempt::new(
        AttemptStart::Discover {
            configuration: selected_artifact.id().expect("selected artifact id"),
        },
        path.id().expect("start path id"),
        StopCondition::NextChoice,
    )
    .expect("selected start attempt");
    let input = CrucibleAttemptExecution::from_test_parts(
        genesis_input.lineage().clone(),
        genesis_input.scenario().clone(),
        attempt,
        path,
        CrucibleResolvedAttemptStart::Discover {
            configuration: selected.clone(),
        },
    );
    let next_choice = choice_discovery_named(input.lineage().scenario(), "next");
    let mut quantum = outcome(selected.clone(), Vec::new(), EventLogOffset::default(), 1);
    quantum.discovered_choices = vec![selected_choice, next_choice.clone()];
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([Ok(quantum)]),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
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
            .expect("next choice after selected start"),
    );
    let candidate = prepared_semantic_observation(
        driver
            .seal(pending, Vec::new())
            .expect("next-choice candidate must not republish prior selection"),
    );

    assert_eq!(
        candidate.child().configuration(),
        configuration_id(&selected)
    );
    assert_eq!(
        candidate.observation().stop(),
        &StopOutcome::Reached(StopCondition::NextChoice)
    );
    assert!(candidate.produced_selections().is_empty());
    assert_eq!(candidate.discovered_choices().len(), 2);
    assert!(
        candidate
            .observation()
            .discovered_choices()
            .contains(&next_choice.opportunity().id().expect("next choice id"))
    );
}

#[test]
fn next_choice_preserves_settled_defaults_before_the_unresolved_choice() {
    let input = input(StopCondition::NextChoice);
    let genesis = starting_configuration(&input);
    let settled_choice = choice_discovery_named(input.lineage().scenario(), "settled");
    let settled_selection = Selection::new(
        settled_choice.opportunity(),
        settled_choice.domain(),
        ChoiceValue::Boolean(false),
        SelectionOrigin::Default,
    )
    .expect("same-boundary default selection");
    let selected = accepted_step(
        &genesis,
        Decision::Selection(SelectionDecision::new(&settled_selection)),
    );
    let unresolved_choice = choice_discovery_named(input.lineage().scenario(), "unresolved");
    let unresolved_opportunity = unresolved_choice
        .opportunity()
        .id()
        .expect("unresolved opportunity");
    let mut quantum = outcome(selected.clone(), Vec::new(), EventLogOffset::default(), 1);
    quantum.discovered_choices = vec![settled_choice, unresolved_choice];
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([Ok(quantum)]),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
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
            .expect("same-boundary selection before next choice"),
    );
    let candidate = prepared_semantic_observation(
        driver
            .seal(pending, Vec::new())
            .expect("next choice with settled default"),
    );

    assert_eq!(
        candidate.child().configuration(),
        configuration_id(&selected)
    );
    assert_eq!(candidate.produced_selections(), &[settled_selection]);
    assert!(
        candidate
            .produced_selections()
            .iter()
            .all(|selection| selection.opportunity() != unresolved_opportunity)
    );
    assert!(
        candidate
            .observation()
            .discovered_choices()
            .contains(&unresolved_opportunity)
    );
}

#[test]
fn produced_selections_are_scoped_to_the_start_schedule_suffix() {
    let input = input(StopCondition::Terminal);
    let genesis = starting_configuration(&input);
    let discovery = choice_discovery(input.lineage().scenario());
    let selection = Selection::new(
        discovery.opportunity(),
        discovery.domain(),
        ChoiceValue::Boolean(false),
        SelectionOrigin::Default,
    )
    .expect("default selection");
    let selected = accepted_step(
        &genesis,
        Decision::Selection(SelectionDecision::new(&selection)),
    );
    let discovered_ids = BTreeSet::from([discovery.opportunity().id().expect("discovery id")]);

    assert_eq!(
        produced_selections_after_start(&genesis, &selected, &discovered_ids)
            .expect("new default selection"),
        vec![selection]
    );

    let parent = ConfigurationId::from_hash(CampaignHash::from_bytes(genesis.id().bytes));
    let branch = Selection::new_campaign_branch(
        discovery.opportunity(),
        discovery.domain(),
        ChoiceValue::Boolean(true),
        discovery.opportunity().branch_point_id(parent),
    )
    .expect("campaign branch selection");
    let selected_branch = accepted_step(
        &genesis,
        Decision::Selection(SelectionDecision::new(&branch)),
    );
    assert!(
        produced_selections_after_start(&genesis, &selected_branch, &discovered_ids)
            .expect("repository-owned campaign branch")
            .is_empty()
    );

    assert!(
        produced_selections_after_start(&selected, &selected, &discovered_ids)
            .expect("already selected start")
            .is_empty()
    );
    assert!(matches!(
        produced_selections_after_start(&selected, &genesis, &discovered_ids),
        Err(QemuFreshModeledDriverError::StartSchedulePrefixMismatch)
    ));
}

#[test]
fn next_choice_publishes_the_live_signal_fault_frontier_at_its_exact_parent() {
    let input = input(StopCondition::NextChoice);
    let configuration = starting_configuration(&input);
    let discovery = signal_fault_choice_discovery(&configuration, 1);
    let opportunity = discovery.opportunity().id().expect("opportunity id");
    let mut quantum = outcome(
        configuration.clone(),
        Vec::new(),
        EventLogOffset::default(),
        1,
    );
    quantum.discovered_choices.push(discovery);
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([Ok(quantum)]),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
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
            .expect("live signal-fault choice stop"),
    );
    let product = driver
        .seal(pending, Vec::new())
        .expect("live signal-fault candidate");
    let candidate = prepared_semantic_observation(product);

    assert_eq!(
        candidate.child().configuration(),
        configuration_id(&configuration)
    );
    assert_eq!(
        candidate.observation().stop(),
        &StopOutcome::Reached(StopCondition::NextChoice)
    );
    assert_eq!(
        candidate.observation().discovered_choices(),
        &BTreeSet::from([opportunity])
    );
    let [discovery] = candidate.discovered_choices() else {
        panic!("exactly one signal-fault choice must be published")
    };
    assert!(matches!(
        discovery.opportunity().source(),
        ChoiceSource::Environment { adapter, .. }
            if adapter == crucible_engine::SIGNAL_FAULT_CAMPAIGN_ADAPTER
    ));
}

#[test]
fn signal_fault_frontier_is_not_published_after_execution_passes_it() {
    let input = input(StopCondition::NamedBoundary(String::from("target")));
    let configuration = starting_configuration(&input);
    let mut first = outcome(
        configuration.clone(),
        Vec::new(),
        EventLogOffset::default(),
        1,
    );
    first
        .discovered_choices
        .push(signal_fault_choice_discovery(&configuration, 1));
    let mut log = EventLog::new();
    let target = log
        .append_observable_events([ObservableEvent::guest_marker(
            Icount { retired: 2 },
            node("node-a"),
            MarkerId::from_name("target"),
        )])
        .expect("target marker segment");
    let second = outcome(configuration, target.entries, target.offset, 2);
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([Ok(first), Ok(second)]),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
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
            .expect("later named boundary"),
    );
    let product = driver
        .seal(pending, Vec::new())
        .expect("non-retrospective candidate");
    let candidate = prepared_semantic_observation(product);

    assert_eq!(owner.drives, 2);
    assert!(candidate.discovered_choices().is_empty());
    assert!(candidate.observation().discovered_choices().is_empty());
}

#[test]
fn pending_guest_choice_diagnostic_sampling_failure_is_nonsemantic() {
    let (input, node) = input_with_guest_selectable(StopCondition::NextChoice);
    let configuration = starting_configuration(&input);
    let diagnostic_config = crate::GuestSelectableBoundaryDiagnosticConfig::new(2)
        .expect("guest-selectable diagnostic policy");
    let (diagnostics, diagnostic_lines) =
        crate::guest_selectable::GuestSelectableBoundaryDiagnosticRecorder::capture(
            diagnostic_config,
        );
    let context = context().with_guest_selectable_boundary_diagnostics(diagnostics);
    let mut owner = PendingSelectableLifecycle {
        frontier: configuration,
        outcomes: VecDeque::new(),
        completed_coordinates: VecDeque::new(),
        pending: VecDeque::new(),
        active_pending: vec![pending_guest_request(node, None)],
        reply_entries: VecDeque::new(),
        replies: Vec::new(),
        completed_quanta: 0,
        drives: 0,
    };

    let pending = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
        expect_observation(
            QemuFreshModeledDriver::new()
                .drive(
                    &mut lifecycle,
                    &input,
                    &context,
                    QemuFreshStartMaterialization::genesis(),
                )
                .expect("choice already pending at continuation start"),
        )
    };

    assert_eq!(owner.drives, 0);
    assert!(owner.replies.is_empty());
    assert_eq!(pending.discoveries.len(), 1);
    assert!(matches!(
        pending.stop,
        ModeledStop::Reached(StopCondition::NextChoice)
    ));
    let diagnostic_lines = diagnostic_lines.lock().expect("boundary diagnostics");
    assert_eq!(diagnostic_lines.len(), 1);
    assert!(diagnostic_lines[0].contains("stage=source-discovery"));
    assert!(diagnostic_lines[0].contains("attempt=crucible.campaign.attempt@"));
    assert!(diagnostic_lines[0].contains("decision_index=0"));
    assert!(diagnostic_lines[0].contains("trap_icount=41 stopped_icount=42 vcpu=0"));
    assert!(diagnostic_lines[0].contains("fingerprint_node=none"));
    assert!(diagnostic_lines[0].contains("fingerprint_at=none fingerprint=none"));
}

#[test]
fn named_boundary_reached_with_checkpoint_request_returns_the_semantic_stop() {
    let boundary = "checkpoint-coincident-boundary";
    let input = input(StopCondition::NamedBoundary(String::from(boundary)));
    let configuration = starting_configuration(&input);
    let mut event_log = EventLog::new();
    let event = event_log
        .append_observable_events([ObservableEvent::guest_marker(
            Icount { retired: 1 },
            node("node-a"),
            MarkerId::from_name(boundary),
        )])
        .expect("named-boundary event");
    let mut owner = PendingSelectableLifecycle {
        frontier: configuration.clone(),
        outcomes: VecDeque::from([outcome(configuration, event.entries, event.offset, 1)]),
        completed_coordinates: VecDeque::from([1]),
        pending: VecDeque::new(),
        active_pending: Vec::new(),
        reply_entries: VecDeque::new(),
        replies: Vec::new(),
        completed_quanta: 0,
        drives: 0,
    };
    let context = context();
    context.checkpoint_request().request_for_test();

    let pending = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
        expect_observation(
            QemuFreshModeledDriver::new()
                .drive(
                    &mut lifecycle,
                    &input,
                    &context,
                    QemuFreshStartMaterialization::genesis(),
                )
                .expect("semantic stop must win over a coincident checkpoint"),
        )
    };

    assert_eq!(owner.drives, 1);
    assert!(matches!(
        pending.stop,
        ModeledStop::Reached(StopCondition::NamedBoundary(name)) if name == boundary
    ));
}

#[test]
fn pending_default_reply_at_start_reaches_event_count_without_an_extra_quantum() {
    let (input, node) = input_with_guest_selectable(StopCondition::EventCount(1));
    let configuration = starting_configuration(&input);
    let mut event_log = EventLog::new();
    let reply_event = event_log
        .append_observable_events([ObservableEvent::guest_marker(
            Icount { retired: 0 },
            node.clone(),
            MarkerId::from_name("selection-reply"),
        )])
        .expect("reply event");
    let mut owner = PendingSelectableLifecycle {
        frontier: configuration,
        outcomes: VecDeque::new(),
        completed_coordinates: VecDeque::new(),
        pending: VecDeque::new(),
        active_pending: vec![pending_guest_request(node.clone(), None)],
        reply_entries: VecDeque::from([reply_event.entries.clone()]),
        replies: Vec::new(),
        completed_quanta: 0,
        drives: 0,
    };

    let pending = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
        expect_observation(
            QemuFreshModeledDriver::new()
                .drive(
                    &mut lifecycle,
                    &input,
                    &context(),
                    QemuFreshStartMaterialization::genesis(),
                )
                .expect("pending default reaches the event-count stop"),
        )
    };

    assert_eq!(owner.drives, 0);
    assert_eq!(owner.replies.len(), 1);
    assert_eq!(pending.event_log.len(), 1);
    assert!(matches!(
        pending.stop,
        ModeledStop::Reached(StopCondition::EventCount(1))
    ));

    let target_proof = QemuSavepointReplayProof::from_reached_boundary(
        &pending.configuration,
        pending.completed_quanta,
        pending.terminal_at,
        &pending.event_log,
    )
    .expect("selected guest boundary proof");
    let target = QemuSelectedResumeBoundary::new(pending.configuration.clone(), target_proof);
    let mut replay_owner = PendingSelectableLifecycle {
        frontier: starting_configuration(&input),
        outcomes: VecDeque::new(),
        completed_coordinates: VecDeque::new(),
        pending: VecDeque::new(),
        active_pending: vec![pending_guest_request(node, None)],
        reply_entries: VecDeque::from([reply_event.entries]),
        replies: Vec::new(),
        completed_quanta: 0,
        drives: 0,
    };
    let replayed = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut replay_owner);
        expect_observation(
            replay_modeled_attempt_to_boundary(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::genesis(),
                &target,
            )
            .expect("guest selection must reproduce the exact private boundary"),
        )
    };
    let replay_proof =
        QemuSavepointReplayProof::from_checkpoint_replay_boundary(replayed, reply_event.offset)
            .expect("selected guest replay has the same segmented offset");

    assert_eq!(
        replay_proof,
        target_proof
            .with_event_log_offset(reply_event.offset)
            .expect("source segmented offset")
    );
    assert_eq!(replay_owner.drives, 0);
    assert_eq!(replay_owner.replies.len(), 1);
}

#[test]
fn checkpoint_replay_matches_the_pre_choice_pending_boundary() {
    let (input, node) = input_with_guest_selectable(StopCondition::ExecutionQuanta(5));
    let configuration = starting_configuration(&input);
    let target = QemuSelectedResumeBoundary::new(
        configuration.clone(),
        QemuSavepointReplayProof::from_reached_boundary(
            &configuration,
            1,
            VirtualTime { ticks: 1 },
            &[],
        )
        .expect("target proof"),
    );
    let mut owner = PendingSelectableLifecycle {
        frontier: configuration.clone(),
        outcomes: VecDeque::from([outcome(
            configuration,
            Vec::new(),
            EventLogOffset::default(),
            1,
        )]),
        completed_coordinates: VecDeque::from([1]),
        pending: VecDeque::from([vec![pending_guest_request(node, None)]]),
        active_pending: Vec::new(),
        reply_entries: VecDeque::new(),
        replies: Vec::new(),
        completed_quanta: 0,
        drives: 0,
    };

    let pending = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
        expect_observation(
            replay_modeled_attempt_to_boundary(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::genesis(),
                &target,
            )
            .expect("replay must stop before applying the pending default"),
        )
    };

    assert_eq!(owner.drives, 1);
    assert!(owner.replies.is_empty());
    assert_eq!(owner.active_pending.len(), 1);
    assert!(matches!(pending.stop, ModeledStop::ReplayBoundary));
}

#[test]
fn pending_guest_choice_stops_without_reply_and_retains_scenario_discovery() {
    let (input, node) = input_with_guest_selectable(StopCondition::NextChoice);
    let configuration = starting_configuration(&input);
    let mut owner = PendingSelectableLifecycle {
        frontier: configuration.clone(),
        outcomes: VecDeque::from([outcome(
            configuration.clone(),
            Vec::new(),
            EventLogOffset::default(),
            2_100,
        )]),
        completed_coordinates: VecDeque::from([0]),
        pending: VecDeque::from([vec![pending_guest_request(node, None)]]),
        active_pending: Vec::new(),
        reply_entries: VecDeque::new(),
        replies: Vec::new(),
        completed_quanta: 0,
        drives: 0,
    };
    let pending = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
        expect_observation(
            QemuFreshModeledDriver::new()
                .drive(
                    &mut lifecycle,
                    &input,
                    &context(),
                    QemuFreshStartMaterialization::genesis(),
                )
                .expect("guest choice discovery"),
        )
    };

    assert_eq!(pending.configuration, configuration);
    assert_eq!(pending.discoveries.len(), 1);
    assert!(owner.replies.is_empty());
}

#[test]
fn pending_guest_choice_waits_for_the_global_frontier() {
    let (input, node) = input_with_guest_selectable(StopCondition::NextChoice);
    let mut configuration = starting_configuration(&input);
    let mut discoveries = RetainedChoiceDiscoveries::default();
    let mut owner = PendingSelectableLifecycle {
        frontier: configuration.clone(),
        outcomes: VecDeque::new(),
        completed_coordinates: VecDeque::new(),
        pending: VecDeque::new(),
        active_pending: vec![pending_guest_request(node, None)],
        reply_entries: VecDeque::new(),
        replies: Vec::new(),
        completed_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let early = resolve_pending_guest_choices_at_configuration(
        &mut lifecycle,
        &input,
        &context(),
        &mut configuration,
        &mut discoveries,
        Some(VirtualTime { ticks: 2_050 }),
    )
    .expect("future choice remains parked");
    assert!(early.is_empty());
    assert!(discoveries.discoveries.is_empty());

    let ready = resolve_pending_guest_choices_at_configuration(
        &mut lifecycle,
        &input,
        &context(),
        &mut configuration,
        &mut discoveries,
        Some(VirtualTime { ticks: 2_100 }),
    )
    .expect("choice becomes visible at its stopped boundary");
    assert!(ready.is_empty());
    assert_eq!(discoveries.discoveries.len(), 1);
    assert_eq!(owner.active_pending.len(), 1);
    assert!(owner.replies.is_empty());
}

#[test]
fn pending_guest_choice_applies_and_replies_with_exact_default() {
    let (input, node) = input_with_guest_selectable(StopCondition::EventCount(1));
    let configuration = starting_configuration(&input);
    let mut event_log = EventLog::new();
    let event = event_log
        .append_observable_events([ObservableEvent::guest_marker(
            Icount { retired: 41 },
            node.clone(),
            MarkerId::from_name("after-choice"),
        )])
        .expect("choice event");
    let mut owner = PendingSelectableLifecycle {
        frontier: configuration.clone(),
        outcomes: VecDeque::from([outcome(configuration, event.entries, event.offset, 2_100)]),
        completed_coordinates: VecDeque::from([0]),
        pending: VecDeque::from([vec![pending_guest_request(node, None)]]),
        active_pending: Vec::new(),
        reply_entries: VecDeque::new(),
        replies: Vec::new(),
        completed_quanta: 0,
        drives: 0,
    };
    let pending = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
        expect_observation(
            QemuFreshModeledDriver::new()
                .drive(
                    &mut lifecycle,
                    &input,
                    &context(),
                    QemuFreshStartMaterialization::genesis(),
                )
                .expect("guest default selection"),
        )
    };

    let decision = pending
        .configuration
        .schedule
        .decisions()
        .last()
        .expect("default selection decision");
    let Decision::Selection(decision) = decision else {
        panic!("guest default must append one typed selection")
    };
    let selection = decision.selection().expect("canonical guest selection");
    assert_eq!(selection.origin(), SelectionOrigin::Default);
    assert_eq!(selection.value(), &ChoiceValue::Boolean(false));
    assert_eq!(pending.discoveries.len(), 1);
    assert_eq!(owner.replies.len(), 1);
    assert_eq!(
        owner.replies[0].status(),
        crucible_qemu_protocol::SelectionReplyStatus::Selected
    );
    assert_eq!(
        owner.replies[0].selected_value(),
        Some(ChoiceValue::Boolean(false).canonical_bytes().as_slice())
    );

    let scenario = encode_crucible_scenario_artifact(input.scenario())
        .expect("guest selectable scenario artifact");
    let candidate =
        encode_crucible_configuration_artifact(&scenario, &input.start().configuration().schedule)
            .expect("candidate before the default guest choice");
    let discovery = pending
        .discoveries
        .values()
        .next()
        .expect("retained guest discovery");
    let locked_selection = Selection::new(
        discovery.opportunity(),
        discovery.domain(),
        selection.value().clone(),
        SelectionOrigin::LockedReplay,
    )
    .expect("same choice with a non-default origin");
    let nondefault_configuration = accepted_step(
        input.start().configuration(),
        Decision::Selection(SelectionDecision::new(&locked_selection)),
    );
    let nondefault = QemuFreshPendingObservation {
        input: pending.input.clone(),
        configuration: nondefault_configuration,
        stop: ModeledStop::Reached(input.attempt().stop().clone()),
        event_log: pending.event_log.clone(),
        event_log_bytes: pending.event_log_bytes,
        discoveries: pending.discoveries.clone(),
        preselection: None,
        terminal_quiescence: pending.terminal_quiescence.clone(),
        terminal_at: pending.terminal_at,
        completed_quanta: pending.completed_quanta,
        attempt_event_count: pending.attempt_event_count,
    };
    let error = build_finding_candidate_boundary_evidence(pending, &candidate, Vec::new(), None)
        .expect_err("a default guest continuation must reject this candidate");
    assert!(matches!(
        error,
        QemuFreshModeledDriverError::FindingCandidateSelectionContinued
    ));

    let error = build_finding_candidate_boundary_evidence(nondefault, &candidate, Vec::new(), None)
        .expect_err("a non-default selection must remain a strict artifact error");
    assert!(matches!(error, QemuFreshModeledDriverError::Artifact(_)));
}

#[test]
fn zero_progress_choice_discovery_does_not_consume_execution_quanta() {
    let (input, node) = input_with_guest_selectable(StopCondition::ExecutionQuanta(1));
    let configuration = starting_configuration(&input);
    let mut owner = PendingSelectableLifecycle {
        frontier: configuration.clone(),
        outcomes: VecDeque::from([
            outcome(
                configuration.clone(),
                Vec::new(),
                EventLogOffset::default(),
                0,
            ),
            outcome(configuration, Vec::new(), EventLogOffset::default(), 2_100),
        ]),
        completed_coordinates: VecDeque::from([0, 1]),
        pending: VecDeque::from([vec![pending_guest_request(node, None)], Vec::new()]),
        active_pending: Vec::new(),
        reply_entries: VecDeque::new(),
        replies: Vec::new(),
        completed_quanta: 0,
        drives: 0,
    };

    let pending = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
        expect_observation(
            QemuFreshModeledDriver::new()
                .drive(
                    &mut lifecycle,
                    &input,
                    &context(),
                    QemuFreshStartMaterialization::genesis(),
                )
                .expect("execution-quanta stop after a zero-progress choice"),
        )
    };

    assert_eq!(owner.drives, 2);
    assert_eq!(owner.completed_quanta, 1);
    assert_eq!(owner.replies.len(), 1);
    assert!(matches!(
        pending.stop,
        ModeledStop::Reached(StopCondition::ExecutionQuanta(1))
    ));
    assert_eq!(pending.configuration.schedule.len(), 1);
}

struct HeldHostStopSelectableLifecycle {
    frontier: crucible_engine::Configuration,
    outcomes: VecDeque<QuantumOutcome>,
    completed_coordinates: VecDeque<u64>,
    pending: VecDeque<Vec<crucible_qemu_host::QemuNodeSelectablePendingRequest>>,
    active_pending: Vec<crucible_qemu_host::QemuNodeSelectablePendingRequest>,
    held_host_stop: bool,
    replies: Vec<crucible_qemu_protocol::SelectionReply>,
    completed_quanta: u64,
    drives: u64,
}

impl QemuFreshAttemptLifecycleOwner for HeldHostStopSelectableLifecycle {
    fn enable_signal_fault_campaign_promotion(&mut self) {}

    fn set_attempt_stop_frontier(
        &mut self,
        _frontier: Option<crucible_engine::VirtualTime>,
    ) -> Result<(), SchedulerError> {
        Ok(())
    }

    fn drive_quantum(&mut self, request: QuantumRequest) -> Result<QuantumOutcome, SchedulerError> {
        if self.held_host_stop {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "held physical RUNs must settle before queued network release",
                ),
            });
        }
        if request.configuration != self.frontier {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "held-stop selectable lifecycle request is not its authoritative frontier",
                ),
            });
        }
        self.drives += 1;
        let mut outcome =
            self.outcomes
                .pop_front()
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: String::from("held-stop lifecycle exhausted its quantum"),
                })?;
        self.completed_quanta = self.completed_coordinates.pop_front().ok_or_else(|| {
            SchedulerError::BoundaryViolation {
                message: String::from("held-stop lifecycle has no quantum coordinate"),
            }
        })?;
        outcome.configuration = request.configuration.clone();
        self.frontier = request.configuration;
        if let Some(new_pending) = self.pending.pop_front()
            && !new_pending.is_empty()
        {
            self.active_pending = new_pending;
            self.held_host_stop = true;
        }
        Ok(outcome)
    }

    fn completed_quanta(&self) -> u64 {
        self.completed_quanta
    }

    fn terminal_verdict_for_stop(&mut self) -> Option<QuantumTerminalVerdict> {
        None
    }

    fn prepare_terminal_checkpoint(
        &mut self,
        _cause: crucible_engine::CheckpointTerminalCause,
    ) -> Result<(), SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("held-stop lifecycle cannot retain a terminal checkpoint cause"),
        })
    }

    fn exact_checkpoint_ready(&mut self) -> Result<bool, SchedulerError> {
        Ok(!self.held_host_stop)
    }

    fn drain_pending_selectable_requests(
        &mut self,
    ) -> Result<Vec<crucible_qemu_host::QemuNodeSelectablePendingRequest>, SchedulerError> {
        Ok(self.active_pending.clone())
    }

    fn has_held_host_stop(&self) -> bool {
        self.held_host_stop
    }

    fn apply_selectable_reply(
        &mut self,
        parent: &crucible_engine::Configuration,
        decision: crucible_engine::SelectionDecision,
        selected: &crucible_engine::Configuration,
        _pending: &crucible_qemu_host::QemuNodeSelectablePendingRequest,
        reply: &crucible_qemu_protocol::SelectionReply,
    ) -> Result<Vec<crucible_engine::SchedulerEventLogEntry>, SchedulerError> {
        if parent != &self.frontier
            || accepted_step(parent, Decision::Selection(decision)) != *selected
        {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("held-stop lifecycle rejected an inconsistent transition"),
            });
        }
        self.frontier = selected.clone();
        self.active_pending.clear();
        self.held_host_stop = false;
        self.replies.push(reply.clone());
        Ok(Vec::new())
    }

    fn capture_attempt_checkpoint(
        &mut self,
        _context: &crate::AttemptExecutionContext,
    ) -> Result<crate::CapturedAttemptCheckpoint, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("held-stop lifecycle has no checkpoint authority"),
        })
    }

    fn replay_launch_profiles(
        &self,
    ) -> Result<Vec<crate::ProductionVmNodeReplayLaunchProfile>, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("held-stop lifecycle has no replay launch profiles"),
        })
    }

    fn fault_evidence_snapshot(
        &self,
    ) -> Result<crate::ProductionFaultEvidenceSnapshot, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("held-stop lifecycle has no fault evidence"),
        })
    }

    fn pending_network_output_count(&self) -> usize {
        0
    }

    fn sample_fingerprint(&mut self, _node: NodeId) -> Result<FingerprintSample, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("held-stop lifecycle has no execution fingerprint"),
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

#[test]
fn held_host_stop_resolves_guest_selectable_ahead_of_held_peer_frontier() {
    // Reproduces the 2-node host-concurrent pause where choice-node commits a
    // GuestSelectable at 553_226_779_750 while choice-peer's caught-up RUN is
    // held at 553_000_000_000, leaving outcome.frontier < boundary.
    let request = SelectionRequest::new(9, "product.recovery", "routing-epoch-7", None, 256)
        .expect("guest selection request");
    let pause_tick = 553_226_779_750_u64;
    let peer_frontier = 553_000_000_000_u64;
    let trap_tick = pause_tick
        - crucible_qemu_protocol::selectable_catalog_plan::SELECTABLE_NATIVE_HANDOFF_TICKS_PS;

    // 1. NextChoice must discover the choice at that boundary instead of
    //    deferring it and calling drive_quantum() while held.
    let (next_choice_input, node) = input_with_guest_selectable(StopCondition::NextChoice);
    let next_choice_config = starting_configuration(&next_choice_input);
    let pending_req = crucible_qemu_host::QemuNodeSelectablePendingRequest::from_test_parts(
        node.clone(),
        SelectablePlanPendingRequest::new(request.clone(), 1, trap_tick, 0, 0x1000),
    );
    let mut next_choice_owner = HeldHostStopSelectableLifecycle {
        frontier: next_choice_config.clone(),
        outcomes: VecDeque::from([outcome(
            next_choice_config,
            Vec::new(),
            EventLogOffset::default(),
            peer_frontier,
        )]),
        completed_coordinates: VecDeque::from([8849]),
        pending: VecDeque::from([vec![pending_req.clone()]]),
        active_pending: Vec::new(),
        held_host_stop: false,
        replies: Vec::new(),
        completed_quanta: 0,
        drives: 0,
    };
    let discovered = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut next_choice_owner);
        expect_observation(
            QemuFreshModeledDriver::new()
                .drive(
                    &mut lifecycle,
                    &next_choice_input,
                    &context(),
                    QemuFreshStartMaterialization::genesis(),
                )
                .expect("held host stop must surface NextChoice instead of stalling"),
        )
    };
    assert_eq!(next_choice_owner.drives, 1);
    assert_eq!(discovered.discoveries.len(), 1);
    assert!(matches!(
        discovered.stop,
        ModeledStop::Reached(StopCondition::NextChoice)
    ));

    // 2. Non-choice-stopping attempts must reply immediately, settling the held
    //    host stop before the subsequent drive_quantum().
    let (quanta_input, _) = input_with_guest_selectable(StopCondition::ExecutionQuanta(2));
    let quanta_config = starting_configuration(&quanta_input);
    let mut quanta_owner = HeldHostStopSelectableLifecycle {
        frontier: quanta_config.clone(),
        outcomes: VecDeque::from([
            outcome(
                quanta_config.clone(),
                Vec::new(),
                EventLogOffset::default(),
                peer_frontier,
            ),
            outcome(
                quanta_config,
                Vec::new(),
                EventLogOffset::default(),
                pause_tick,
            ),
        ]),
        completed_coordinates: VecDeque::from([1, 2]),
        pending: VecDeque::from([vec![pending_req], Vec::new()]),
        active_pending: Vec::new(),
        held_host_stop: false,
        replies: Vec::new(),
        completed_quanta: 0,
        drives: 0,
    };
    let finished = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut quanta_owner);
        expect_observation(
            QemuFreshModeledDriver::new()
                .drive(
                    &mut lifecycle,
                    &quanta_input,
                    &context(),
                    QemuFreshStartMaterialization::genesis(),
                )
                .expect("held host stop must settle via default reply before next quantum"),
        )
    };
    assert_eq!(quanta_owner.drives, 2);
    assert_eq!(quanta_owner.replies.len(), 1);
    assert!(!quanta_owner.held_host_stop);
    assert_eq!(finished.configuration.schedule.len(), 1);
    assert!(matches!(
        finished.stop,
        ModeledStop::Reached(StopCondition::ExecutionQuanta(2))
    ));
}

#[test]
fn assertion_observation_drives_past_nonmatching_quanta_to_a_new_violation() {
    let assertion = AssertionId::from_name("safety");
    let input = input_with_assertions(
        StopCondition::Observation(ObservationCondition::AssertionViolationTransition(
            assertion.name.clone(),
        )),
        ["safety", "another-assertion"],
    );
    let configuration = starting_configuration(&input);
    let mut log = EventLog::new();
    let first_nonmatching = log
        .append_entries(vec![SchedulerEventLogEntry::assertion_state_observation(
            0,
            VirtualTime { ticks: 1 },
            assertion.clone(),
            AssertionPhase::Satisfied,
        )])
        .expect("first nonmatching assertion segment");
    let second_nonmatching = log
        .append_entries(vec![SchedulerEventLogEntry::assertion_state_observation(
            1,
            VirtualTime { ticks: 2 },
            AssertionId::from_name("another-assertion"),
            AssertionPhase::Violated,
        )])
        .expect("second nonmatching assertion segment");
    let matching = log
        .append_entries(vec![SchedulerEventLogEntry::assertion_state_observation(
            2,
            VirtualTime { ticks: 3 },
            assertion,
            AssertionPhase::Violated,
        )])
        .expect("matching assertion segment");
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([
            Ok(outcome(
                configuration.clone(),
                first_nonmatching.entries,
                first_nonmatching.offset,
                1,
            )),
            Ok(outcome(
                configuration.clone(),
                second_nonmatching.entries,
                second_nonmatching.offset,
                2,
            )),
            Ok(outcome(configuration, matching.entries, matching.offset, 3)),
        ]),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let pending = expect_observation(
        QemuFreshModeledDriver::new()
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::genesis(),
            )
            .expect("new violation transition stop"),
    );

    let ModeledStop::ObservationReached { proof, .. } = &pending.stop else {
        panic!("assertion transition must carry an observation proof")
    };
    assert_eq!(owner.drives, 3);
    assert_eq!(proof.boundary().start_completed_quanta(), 2);
    assert_eq!(proof.boundary().completed_quanta(), 3);
    assert_eq!(proof.boundary().start_events(), 2);
    assert_eq!(
        proof
            .assertion_witness()
            .expect("assertion witness")
            .sequence(),
        2
    );
}

#[test]
fn any_assertion_observation_accepts_the_second_declared_assertion() {
    let input = input_with_assertions(
        StopCondition::Observation(ObservationCondition::AnyAssertionViolationTransition),
        ["first-safety", "second-safety"],
    );
    let configuration = starting_configuration(&input);
    let mut log = EventLog::new();
    let matching = log
        .append_entries(vec![SchedulerEventLogEntry::assertion_state_observation(
            0,
            VirtualTime { ticks: 1 },
            AssertionId::from_name("second-safety"),
            AssertionPhase::Violated,
        )])
        .expect("second assertion transition");
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([Ok(outcome(
            configuration,
            matching.entries,
            matching.offset,
            1,
        ))]),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let pending = expect_observation(
        QemuFreshModeledDriver::new()
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::genesis(),
            )
            .expect("any declared assertion transition"),
    );

    let ModeledStop::ObservationReached { proof, .. } = pending.stop else {
        panic!("assertion transition must carry an observation proof")
    };
    assert_eq!(
        proof
            .assertion_witness()
            .expect("assertion witness")
            .assertion(),
        "second-safety"
    );
}

#[test]
fn named_assertion_observation_rejects_an_undeclared_event() {
    let input = input(StopCondition::Observation(
        ObservationCondition::AssertionViolationTransition(String::from("undeclared")),
    ));
    let configuration = starting_configuration(&input);
    let mut log = EventLog::new();
    let matching = log
        .append_entries(vec![SchedulerEventLogEntry::assertion_state_observation(
            0,
            VirtualTime { ticks: 1 },
            AssertionId::from_name("undeclared"),
            AssertionPhase::Violated,
        )])
        .expect("synthetic undeclared transition");
    let quantum = outcome(configuration, matching.entries, matching.offset, 1);

    assert!(
        observation_stop_proof(
            &ObservationCondition::AssertionViolationTransition(String::from("undeclared")),
            input.scenario().properties(),
            &quantum,
            0,
            1,
            &[],
        )
        .expect("structural proof evaluation")
        .is_none()
    );
}

#[test]
fn scheduler_quiescence_observation_is_post_source_and_evidence_backed() {
    let stop = StopCondition::Observation(ObservationCondition::SchedulerQuiescent);
    let input = input(stop.clone());
    let configuration = starting_configuration(&input);
    let empty_event_offset = EventLog::new().offset();
    let first = outcome(configuration.clone(), Vec::new(), empty_event_offset, 1);
    let mut second = outcome(configuration, Vec::new(), empty_event_offset, 2);
    second.scheduler_quiescence = Some(SchedulerQuiescence::default());
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([Ok(first), Ok(second)]),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
    let mut driver = QemuFreshModeledDriver::new();

    let pending = expect_observation(
        driver
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::from_test_parts(
                    Vec::new(),
                    VirtualTime::default(),
                    Some(SchedulerQuiescence::default()),
                    None,
                ),
            )
            .expect("post-source scheduler quiescence"),
    );
    assert_eq!(owner.drives, 2);

    let result = driver
        .seal(pending, Vec::new())
        .expect("authenticated quiescence proof");
    let candidate = prepared_semantic_observation(result);
    assert!(matches!(
        candidate.observation().stop(),
        StopOutcome::ObservationReached(proof)
            if proof.condition() == &ObservationCondition::SchedulerQuiescent
                && proof.boundary().start_completed_quanta() == 1
                && proof.boundary().completed_quanta() == 2
    ));
    assert!(candidate.observation().stop().reaches(&stop));
}

#[test]
fn compound_observation_uses_an_absolute_bound_from_a_nonzero_source() {
    let condition = ObservationCondition::SchedulerQuiescentOrExecutionQuanta {
        execution_quanta: 11,
    };
    let input = input(StopCondition::Observation(condition.clone()));
    let configuration = starting_configuration(&input);
    let offset = EventLog::new().offset();
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([
            Ok(outcome(configuration.clone(), Vec::new(), offset, 1)),
            Ok(outcome(configuration, Vec::new(), offset, 2)),
        ]),
        terminal: None,
        initial_quanta: 9,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let pending = expect_observation(
        QemuFreshModeledDriver::new()
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::at_quanta(9),
            )
            .expect("compound quantum bound"),
    );

    let ModeledStop::ObservationReached { proof, .. } = &pending.stop else {
        panic!("quantum bound must carry an observation proof")
    };
    assert_eq!(owner.drives, 2);
    assert_eq!(proof.condition(), &condition);
    assert_eq!(
        proof.satisfaction(),
        ObservationStopSatisfaction::ExecutionQuanta
    );
    assert_eq!(proof.boundary().start_completed_quanta(), 10);
    assert_eq!(proof.boundary().completed_quanta(), 11);
    QemuFreshModeledDriver::new()
        .seal(pending, Vec::new())
        .expect("authenticated compound quantum boundary");
}

#[test]
fn compound_observation_prefers_quiescence_at_the_exact_bound() {
    let condition = ObservationCondition::SchedulerQuiescentOrExecutionQuanta {
        execution_quanta: 2,
    };
    let input = input(StopCondition::Observation(condition));
    let configuration = starting_configuration(&input);
    let offset = EventLog::new().offset();
    let first = outcome(configuration.clone(), Vec::new(), offset, 1);
    let mut coincident = outcome(configuration, Vec::new(), offset, 2);
    coincident.scheduler_quiescence = Some(SchedulerQuiescence::default());
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([Ok(first), Ok(coincident)]),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let pending = expect_observation(
        QemuFreshModeledDriver::new()
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::genesis(),
            )
            .expect("coincident compound stop"),
    );

    let ModeledStop::ObservationReached { proof, .. } = pending.stop else {
        panic!("quiescence must carry an observation proof")
    };
    assert_eq!(owner.drives, 2);
    assert_eq!(
        proof.satisfaction(),
        ObservationStopSatisfaction::SchedulerQuiescent
    );
}

#[test]
fn restored_violation_does_not_fake_a_new_assertion_transition() {
    let assertion = AssertionId::from_name("safety");
    let input = input_with_assertions(
        StopCondition::Observation(ObservationCondition::AssertionViolationTransition(
            assertion.name.clone(),
        )),
        ["safety", "another-assertion"],
    );
    let configuration = starting_configuration(&input);
    let mut log = EventLog::new();
    let inherited = log
        .append_entries(vec![SchedulerEventLogEntry::assertion_state_observation(
            0,
            VirtualTime { ticks: 1 },
            assertion.clone(),
            AssertionPhase::Violated,
        )])
        .expect("inherited violation segment");
    let nonmatching = log
        .append_entries(vec![SchedulerEventLogEntry::assertion_state_observation(
            1,
            VirtualTime { ticks: 2 },
            assertion.clone(),
            AssertionPhase::Satisfied,
        )])
        .expect("post-source nonmatching segment");
    let matching = log
        .append_entries(vec![SchedulerEventLogEntry::assertion_state_observation(
            2,
            VirtualTime { ticks: 3 },
            assertion,
            AssertionPhase::Violated,
        )])
        .expect("post-source matching segment");
    let inherited_bytes = inherited
        .entries
        .iter()
        .map(SchedulerEventLogEntry::canonical_material_len)
        .sum();
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([
            Ok(outcome(
                configuration.clone(),
                nonmatching.entries,
                nonmatching.offset,
                2,
            )),
            Ok(outcome(
                configuration.clone(),
                matching.entries,
                matching.offset,
                3,
            )),
        ]),
        terminal: None,
        initial_quanta: 3,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let pending = expect_observation(
        QemuFreshModeledDriver::new()
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::from_resume_parts(
                    configuration,
                    inherited.entries,
                    inherited_bytes,
                    3,
                    VirtualTime { ticks: 1 },
                    SchedulerQuiescence::default(),
                    None,
                ),
            )
            .expect("new post-source violation"),
    );

    let ModeledStop::ObservationReached { proof, .. } = pending.stop else {
        panic!("new violation must carry an observation proof")
    };
    assert_eq!(owner.drives, 2);
    assert_eq!(proof.boundary().start_completed_quanta(), 4);
    assert_eq!(proof.boundary().completed_quanta(), 5);
    assert_eq!(proof.boundary().start_events(), 2);
    assert_eq!(
        proof
            .assertion_witness()
            .expect("new assertion witness")
            .sequence(),
        2
    );
}

#[test]
fn terminal_verdict_preempts_a_coincident_assertion_observation() {
    let assertion = AssertionId::from_name("safety");
    let input = input_with_assertions(
        StopCondition::Observation(ObservationCondition::AssertionViolationTransition(
            assertion.name.clone(),
        )),
        ["safety"],
    );
    let configuration = starting_configuration(&input);
    let mut log = EventLog::new();
    let matching = log
        .append_entries(vec![SchedulerEventLogEntry::assertion_state_observation(
            0,
            VirtualTime { ticks: 1 },
            assertion,
            AssertionPhase::Violated,
        )])
        .expect("coincident violation segment");
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([Ok(outcome(
            configuration,
            matching.entries,
            matching.offset,
            1,
        ))]),
        terminal: Some(QuantumTerminalVerdict::Passed),
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let pending = expect_observation(
        QemuFreshModeledDriver::new()
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::genesis(),
            )
            .expect("terminal verdict wins"),
    );

    assert_eq!(owner.drives, 1);
    assert!(matches!(pending.stop, ModeledStop::TerminalPassed));
}

#[test]
fn terminal_only_never_reached_failure_is_not_an_observation_match() {
    let assertion = AssertionId::from_name("must-arrive");
    let node = node("router-a");
    let world = World::from_nodes(vec![WorldNode {
        id: node,
        arch: NodeTemplate::DEFAULT_ARCH,
        memory_mib: NodeTemplate::DEFAULT_MEMORY_MIB,
        cmdline: String::from("never-reached-observation-test"),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 1 },
        },
        white_box: WhiteBoxPolicy::Enabled,
        smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
        kernel: None,
        root_image: None,
        initrd: None,
    }])
    .expect("never-reached world");
    let properties = Properties::from_assertions_for_world(
        &world,
        vec![AssertionDef::guest_reachable(
            assertion.clone(),
            "must arrive",
            ReachableDisposition::Fail,
        )],
    )
    .expect("never-reached property");
    let scenario =
        ScenarioDefForm::from_components(&world, &Plan::empty(), &properties, Seed::from_u64(7))
            .expect("never-reached scenario");
    let input = input_for_scenario(
        scenario,
        StopCondition::Observation(ObservationCondition::AssertionViolationTransition(
            assertion.name.clone(),
        )),
    );
    let configuration = starting_configuration(&input);
    let mut quantum = outcome(configuration, Vec::new(), EventLogOffset::default(), 1);
    quantum.scheduler_quiescence = Some(SchedulerQuiescence::default());
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([Ok(quantum)]),
        terminal: Some(QuantumTerminalVerdict::Passed),
        initial_quanta: 0,
        drives: 0,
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
            .expect("terminal before observation transition"),
    );
    assert!(matches!(pending.stop, ModeledStop::TerminalPassed));
    assert!(
        driver
            .has_terminal_assertion_failure(&pending)
            .expect("checked terminal assertion failure")
    );

    let candidate = prepared_semantic_observation(
        driver
            .seal(pending, Vec::new())
            .expect("terminal never-reached projection"),
    );
    assert_eq!(
        candidate.observation().stop(),
        &StopOutcome::AssertionFailure(assertion.name)
    );
}

#[path = "tests/observation_sealing.rs"]
mod observation_sealing;

fn input(stop: StopCondition) -> CrucibleAttemptExecution {
    let world = World::from_nodes_and_links(Vec::new(), Vec::new()).expect("empty world");
    let scenario = ScenarioDefForm::from_components(
        &world,
        &Plan::empty(),
        &Properties::empty(),
        Seed::from_u64(7),
    )
    .expect("minimal scenario");
    input_for_scenario(scenario, stop)
}

fn input_with_assertions(
    stop: StopCondition,
    assertions: impl IntoIterator<Item = &'static str>,
) -> CrucibleAttemptExecution {
    let world = World::from_nodes_and_links(Vec::new(), Vec::new()).expect("empty world");
    let assertions = assertions
        .into_iter()
        .map(|name| AssertionDef {
            id: AssertionId::from_name(name),
            message: format!("{name} failed"),
            property: Property::Always {
                predicate: Predicate::named(format!("{name}-predicate")),
            },
        })
        .collect();
    let properties =
        Properties::from_assertions_for_world(&world, assertions).expect("test properties");
    let scenario =
        ScenarioDefForm::from_components(&world, &Plan::empty(), &properties, Seed::from_u64(7))
            .expect("scenario with assertions");
    input_for_scenario(scenario, stop)
}

fn input_with_guest_selectable(stop: StopCondition) -> (CrucibleAttemptExecution, NodeId) {
    let node = NodeId {
        name: String::from("router-a"),
    };
    let world = World::from_nodes(vec![WorldNode {
        id: node.clone(),
        arch: NodeTemplate::DEFAULT_ARCH,
        memory_mib: NodeTemplate::DEFAULT_MEMORY_MIB,
        cmdline: String::from("guest-selectable-driver-test"),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 1 },
        },
        white_box: WhiteBoxPolicy::Enabled,
        smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
        kernel: None,
        root_image: None,
        initrd: None,
    }])
    .expect("guest selectable World");
    let declaration = SelectableDeclaration::new(
        "product.recovery",
        ChoiceSource::Guest {
            node: node.name.clone(),
            protocol_version: u32::from(crucible_qemu_protocol::SELECTABLE_PROTOCOL_VERSION),
        },
        ChoiceDomain::Boolean(BooleanDomain::new(1).expect("Boolean domain")),
        ChoiceValue::Boolean(false),
        ChoiceClassContext::new(BTreeSet::new()).expect("choice class"),
        BTreeSet::from([String::from("recovery")]),
        true,
    )
    .expect("guest selectable declaration");
    let selectables = ScenarioSelectables::new(
        &world,
        ScenarioSelectableLimits::new(4, 8, 16, 32).expect("selectable limits"),
        vec![declaration],
    )
    .expect("scenario selectables");
    let scenario = ScenarioDefForm::from_components(
        &world,
        &Plan::empty(),
        &Properties::empty(),
        Seed::from_u64(7),
    )
    .expect("guest selectable scenario")
    .with_selectables(selectables)
    .expect("attach guest selectables");
    (input_for_scenario(scenario, stop), node)
}

fn pending_guest_request(
    node: NodeId,
    narrowed: Option<Vec<u8>>,
) -> crucible_qemu_host::QemuNodeSelectablePendingRequest {
    let request = SelectionRequest::new(9, "product.recovery", "routing-epoch-7", narrowed, 256)
        .expect("guest selection request");
    crucible_qemu_host::QemuNodeSelectablePendingRequest::from_test_parts(
        node,
        SelectablePlanPendingRequest::new(request, 41, (41) * 50, 0, 0x1000),
    )
}

fn input_for_scenario(scenario: ScenarioDefForm, stop: StopCondition) -> CrucibleAttemptExecution {
    let configuration = Configuration::genesis(scenario.scenario_def());
    input_for_configuration(scenario, configuration, stop)
}

fn input_for_configuration(
    scenario: ScenarioDefForm,
    configuration: Configuration,
    stop: StopCondition,
) -> CrucibleAttemptExecution {
    let scenario_artifact =
        encode_crucible_scenario_artifact(&scenario).expect("scenario artifact");
    let scenario_id = ScenarioDefId::from_hash(CampaignHash::from_bytes(scenario.id().bytes));
    let scenario_content = scenario_artifact.id().expect("scenario artifact id");
    let configuration_artifact =
        encode_crucible_configuration_artifact(&scenario_artifact, &configuration.schedule)
            .expect("configuration artifact");
    let configuration_content = configuration_artifact
        .id()
        .expect("configuration artifact id");
    let path = BranchPath::new(Vec::new()).expect("genesis path");
    let attempt = Attempt::new(
        AttemptStart::Discover {
            configuration: configuration_content,
        },
        path.id().expect("path id"),
        stop,
    )
    .expect("attempt");
    let lineage = CampaignLineage::new(
        scenario_id,
        scenario_content,
        configuration_artifact.configuration(),
        configuration_content,
        "crucible-test",
        "qemu-test",
        BTreeMap::from([(String::from("control"), 1)]),
        1,
        1,
    )
    .expect("lineage");
    CrucibleAttemptExecution::from_test_parts(
        lineage,
        scenario,
        attempt,
        path,
        CrucibleResolvedAttemptStart::Discover { configuration },
    )
}

fn measured_scenario(base: &ScenarioDefForm) -> ScenarioDefForm {
    let node = base
        .world()
        .vm_nodes()
        .first()
        .expect("happy-path VM")
        .id
        .clone();
    let measurements = MeasurementDefinitions::new(
        base.world(),
        base.plan(),
        base.properties(),
        vec![MeasurementDefinition {
            id: MeasurementId::parse("driver-window").expect("measurement id"),
            begin: BoundarySelector::ScenarioGenesis,
            end: BoundarySelector::SchedulerQuiescence,
            timeout: None,
            cohort: CohortPolicy::All(vec![node]),
            metrics: vec![MetricDefinition {
                id: MetricId::parse("scheduler-events").expect("metric id"),
                value_type: MetricValueType::UnsignedInteger,
                unit: UnitId::parse("events").expect("unit id"),
                source: MetricSource::SchedulerEventCount,
                aggregation: Aggregation::Count,
            }],
        }],
    )
    .expect("measurement definitions");
    ScenarioDefForm::from_components_with_measurements_and_app_random_draw_cap(
        base.world(),
        base.plan(),
        base.properties(),
        &measurements,
        base.seed(),
        base.app_random_draw_cap(),
    )
    .expect("measured scenario")
}

fn guest_measurement_definitions(base: &ScenarioDefForm) -> MeasurementDefinitions {
    let world = white_box_world(base);
    let node = world.vm_nodes().first().expect("happy-path VM").id.clone();
    MeasurementDefinitions::new(
        &world,
        base.plan(),
        base.properties(),
        vec![MeasurementDefinition {
            id: MeasurementId::parse("driver-window").expect("measurement id"),
            begin: BoundarySelector::ScenarioGenesis,
            end: BoundarySelector::GuestMarker {
                marker: MarkerId::from_name("routing-converged"),
                instance: Some(
                    crucible_engine::model::MeasurementInstanceKey::parse("epoch-7")
                        .expect("measurement instance"),
                ),
            },
            timeout: None,
            cohort: CohortPolicy::All(vec![node]),
            metrics: vec![
                MetricDefinition {
                    id: MetricId::parse("healthy-peers").expect("metric id"),
                    value_type: MetricValueType::UnsignedInteger,
                    unit: UnitId::parse("samples").expect("unit id"),
                    source: MetricSource::Guest,
                    aggregation: Aggregation::Sum,
                },
                MetricDefinition {
                    id: MetricId::parse("scheduler-events").expect("metric id"),
                    value_type: MetricValueType::UnsignedInteger,
                    unit: UnitId::parse("events").expect("unit id"),
                    source: MetricSource::SchedulerEventCount,
                    aggregation: Aggregation::Count,
                },
            ],
        }],
    )
    .expect("guest measurement definitions")
}

fn guest_measured_scenario(base: &ScenarioDefForm) -> ScenarioDefForm {
    let world = white_box_world(base);
    let measurements = guest_measurement_definitions(base);
    ScenarioDefForm::from_components_with_measurements_and_app_random_draw_cap(
        &world,
        base.plan(),
        base.properties(),
        &measurements,
        base.seed(),
        base.app_random_draw_cap(),
    )
    .expect("guest-measured scenario")
}

fn white_box_world(base: &ScenarioDefForm) -> World {
    let nodes = base
        .world()
        .vm_nodes()
        .iter()
        .cloned()
        .map(|mut node| {
            node.white_box = WhiteBoxPolicy::Enabled;
            node
        })
        .collect();
    World::from_nodes_and_links(nodes, base.world().links().to_vec()).expect("white-box test world")
}

fn choice_discovery(scenario: ScenarioDefId) -> ChoiceDiscovery {
    choice_discovery_named(scenario, "fresh-driver-choice")
}

fn choice_discovery_named(scenario: ScenarioDefId, instance: &str) -> ChoiceDiscovery {
    let domain = ChoiceDomain::Boolean(BooleanDomain::new(1).expect("Boolean domain"));
    let declaration = SelectableDeclaration::new(
        "product.test.fresh-driver",
        ChoiceSource::Scheduler {
            producer: String::from("fresh-driver-test"),
        },
        domain.clone(),
        ChoiceValue::Boolean(false),
        ChoiceClassContext::new(BTreeSet::new()).expect("choice class"),
        BTreeSet::new(),
        true,
    )
    .expect("choice declaration");
    let opportunity = ChoiceOpportunity::new(
        scenario,
        &declaration,
        &domain,
        ChoiceCoordinate {
            scheduler: CampaignHash::derive("fresh-driver-test", b"scheduler"),
            producer: CampaignHash::derive("fresh-driver-test", b"producer"),
        },
        instance,
        None,
    )
    .expect("choice opportunity");
    ChoiceDiscovery::new(declaration, domain, opportunity).expect("choice discovery")
}

fn signal_fault_choice_discovery(parent: &Configuration, ticks: u64) -> ChoiceDiscovery {
    let choice = crucible_engine::model::BindingSearchChoice {
        id: crucible_engine::model::SearchChoiceId::from_content_hash(
            crucible_engine::ContentHash::from_bytes(b"fresh-driver-signal-choice"),
        ),
        candidates_digest: crucible_engine::ContentHash::from_bytes(
            b"fresh-driver-signal-candidates",
        ),
        candidate_count: 2,
        candidate_semantics: crucible_engine::model::BindingSearchCandidateSemantics::Outcome,
        selected_index: None,
        overridden: false,
    };
    let frontier = crucible_engine::SignalFaultSelectable::runtime_frontier(
        parent,
        VirtualTime { ticks },
        &choice,
    )
    .expect("typed signal-fault frontier");
    crucible_engine::SignalFaultSelectable::from_frontier(&frontier)
        .and_then(|selectable| selectable.discovery())
        .expect("signal-fault discovery")
}

fn starting_configuration(input: &CrucibleAttemptExecution) -> Configuration {
    let CrucibleResolvedAttemptStart::Discover { configuration } = input.start() else {
        panic!("fresh driver fixture must be discovery")
    };
    configuration.clone()
}

fn configuration_id(configuration: &Configuration) -> ConfigurationId {
    ConfigurationId::from_hash(CampaignHash::from_bytes(configuration.id().bytes))
}

fn node(name: &str) -> NodeId {
    NodeId {
        name: name.to_owned(),
    }
}

fn context() -> AttemptExecutionContext {
    AttemptExecutionContext::new(
        AttemptResourceLimits::new(1, 1024 * 1024, 0, 8).expect("resource limits"),
        ExecutionRetentionIntent::Discard,
        ExecutionCancellation::default(),
        ExecutionCheckpointRequest::default(),
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    )
}

fn outcome(
    configuration: Configuration,
    event_log_entries: Vec<SchedulerEventLogEntry>,
    event_log_offset: EventLogOffset,
    ticks: u64,
) -> QuantumOutcome {
    QuantumOutcome {
        configuration,
        frontier: VirtualTime { ticks },
        advanced_node: None,
        resolved_events: Vec::new(),
        decisions: Vec::new(),
        discovered_choices: Vec::new(),
        event_log_entries,
        event_log_segment_bytes: Vec::new(),
        event_log_segment_text: String::new(),
        event_log_segment_hash: None,
        event_log_offset,
        scheduler_quiescence: None,
    }
}

struct TimeLimitQuiescentLifecycle {
    configuration: Configuration,
    limit_ticks: u64,
    frontier_ticks: u64,
    completed_quanta: u64,
    drives: u64,
}

impl QemuModeledAttemptLifecycle for TimeLimitQuiescentLifecycle {
    fn set_attempt_stop_frontier(
        &mut self,
        _frontier: Option<VirtualTime>,
    ) -> Result<(), SchedulerError> {
        Ok(())
    }

    fn drive_quantum(&mut self, request: QuantumRequest) -> Result<QuantumOutcome, SchedulerError> {
        assert_eq!(request.configuration, self.configuration);
        self.drives += 1;
        if self.frontier_ticks < self.limit_ticks {
            self.frontier_ticks = self.limit_ticks;
            self.completed_quanta += 1;
        }
        Ok(outcome(
            self.configuration.clone(),
            Vec::new(),
            EventLogOffset::default(),
            self.frontier_ticks,
        ))
    }

    fn completed_quanta(&self) -> u64 {
        self.completed_quanta
    }

    fn terminal_verdict_for_stop(&mut self) -> Option<QuantumTerminalVerdict> {
        None
    }

    fn exact_checkpoint_ready(&mut self) -> Result<bool, SchedulerError> {
        Ok(true)
    }

    fn drain_pending_selectable_requests(
        &mut self,
    ) -> Result<Vec<crucible_qemu_host::QemuNodeSelectablePendingRequest>, SchedulerError> {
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
        Err(SchedulerError::BoundaryViolation {
            message: String::from("time-limit fixture has no selectable transport"),
        })
    }

    fn pending_network_output_count(&self) -> usize {
        0
    }

    fn reached_time_limit(&self) -> Result<bool, SchedulerError> {
        Ok(self.frontier_ticks >= self.limit_ticks)
    }

    fn sample_fingerprint(&mut self, _node: NodeId) -> Result<FingerprintSample, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("time-limit fixture has no execution fingerprint"),
        })
    }
}

#[test]
fn time_limit_no_progress_quantum_stops_immediately_instead_of_spinning() {
    let input = input(StopCondition::Terminal);
    let configuration = starting_configuration(&input);
    let mut lifecycle = TimeLimitQuiescentLifecycle {
        configuration,
        limit_ticks: 16_000,
        frontier_ticks: 0,
        completed_quanta: 0,
        drives: 0,
    };
    let large_budget_context = AttemptExecutionContext::new(
        AttemptResourceLimits::new(1, 1024 * 1024, 0, 10_000).expect("resource limits"),
        ExecutionRetentionIntent::Discard,
        ExecutionCancellation::default(),
        ExecutionCheckpointRequest::default(),
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    );

    let pending = expect_observation(
        drive_modeled_attempt(
            &mut lifecycle,
            &input,
            &large_budget_context,
            QemuFreshStartMaterialization::genesis(),
        )
        .expect("time-limit quiescence should stop cleanly without exhausting quantum budget"),
    );

    // Drive 1 advances to `limit_ticks`; drive 2 observes no progress at `time_limit` and stops.
    assert_eq!(lifecycle.drives, 2);
    assert_eq!(pending.completed_quanta, 1);
    assert_eq!(pending.terminal_at.ticks, 16_000);
    assert!(matches!(pending.stop, ModeledStop::TerminalPassed));
}
