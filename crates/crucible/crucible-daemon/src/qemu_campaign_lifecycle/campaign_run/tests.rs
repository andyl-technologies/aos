//! Focused shared-owner regressions for guarded scenario-default runs.

// crucible-lint: allow panic-shortcut -- fixtures use panic shortcuts for failure localization.
#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::io;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use crate::{ProductionFaultEvidenceSnapshot, ProductionVmLifecycleConfig};
use crucible_campaign::{
    AttemptResourceLimits, BooleanDomain, CampaignState, ChoiceClassContext, ChoiceDiscovery,
    ChoiceDomain, ChoiceSource, ChoiceValue, ExactRational, IntegerDomain, IntegerRepresentation,
    IntegerValue, ObservationCondition, PropertyVerdict, SelectableDeclaration, Selection,
    SelectionOrigin, StopOutcome,
};
use crucible_engine::model::{FaultReplayMode, ResolvedEffectTrace};
use crucible_engine::{
    AssertionDef, AssertionId, Checkpoint, CheckpointKind, Configuration, ContentHash, Decision,
    EventLog, ExecutionFingerprint, FingerprintSample, Icount, MarkerId, NodeId, NodeTemplate,
    ObservableEvent, Plan, Properties, QuantumOutcome, QuantumRequest, QuantumTerminalVerdict,
    ReadyPoint, ScenarioDef, ScenarioDefForm, ScenarioSelectableLimits, ScenarioSelectables,
    SchedulerError, SchedulerEventLogEntry, Seed, SelectionDecision, VirtualTime, WhiteBoxPolicy,
    World, WorldNode,
};
use crucible_qemu_protocol::SelectionRequest;
use crucible_qemu_protocol::selectable_catalog_plan::SelectablePlanPendingRequest;
use crucible_store::content_store::{
    BlobHandle, DirectoryBlobBackend, DirectoryRefBackend, ImmutableBlobBackend, MutableRefBackend,
    ObjectKind, StoreGraph, StoreGraphConfig, StoreNodeId, StoreNodeSpec,
};

use super::*;
use crate::{
    AttemptExecutionContext, AttemptWorkerFailure, CapturedAttemptCheckpoint,
    DirectoryAssignmentLedger, DirectoryCampaignGcJournal, QemuFreshAttemptLifecycleFactory,
    QemuFreshAttemptLifecycleOwner, QemuFreshModeledDriver, apply_single_host_campaign_gc,
    decode_crucible_scenario_artifact, plan_single_host_campaign_gc,
};

fn test_effect_trace() -> Vec<u8> {
    ResolvedEffectTrace {
        mode: FaultReplayMode::RecomputedCause,
        work_items: Vec::new(),
        cursor: 0,
    }
    .canonical_bytes()
    .expect("canonical fixture effect trace")
}

type TestGuardedDefaultCampaignRunError = GuardedDefaultCampaignRunError<
    QemuFreshExecutionRunnerError<
        QemuObservedFreshAttemptLifecycleFactoryError<io::Error>,
        QemuFreshModeledDriverError,
    >,
>;

#[test]
fn supplemental_finding_source_round_trips_and_reopens_by_exact_identity() {
    let scenario = ScenarioDefId::from_hash(CampaignHash::derive(
        "test.supplemental-finding-source",
        b"scenario",
    ));
    let source = GuardedCampaignFindingOracleSource::new(
        scenario,
        "application/vnd.andyl.crucible.search-evidence.v1",
        b"canonical supplemental oracle material".to_vec(),
    )
    .expect("supplemental source");
    let decoded =
        GuardedCampaignFindingOracleSource::from_canonical_bytes(&source.canonical_bytes())
            .expect("decode supplemental source");
    assert_eq!(decoded, source);

    let repository = Arc::new(CampaignRepository::new(
        Arc::new(crucible_store::content_store::MemoryBlobBackend::new(
            "supplemental-source-test",
            1024 * 1024,
        )),
        Arc::new(crucible_store::content_store::MemoryRefBackend::new()),
    ));
    let store = CampaignExecutorStore::new(repository);
    let content = source.content_id();
    store
        .publish_executor_trace_leaf(
            content,
            SUPPLEMENTAL_FINDING_SOURCE_SCHEMA,
            &source.canonical_bytes(),
        )
        .expect("publish supplemental source");

    let reopened = GuardedCampaignFindingOracleSource::load(&store, content)
        .expect("reopen supplemental source");
    assert_eq!(reopened, source);
    assert_eq!(reopened.content_id(), content);
    assert_eq!(reopened.identity().as_bytes(), content.digest());
}

#[test]
fn determinism_finding_verification_is_explicitly_opt_in() {
    let (request, _) = request();
    assert!(!request.verifies_determinism_findings());

    let request = request.with_determinism_finding_verification();
    assert!(request.verifies_determinism_findings());
}

struct TerminalLifecycle {
    node: NodeId,
    event_log: EventLog,
    mode: TerminalLifecycleMode,
    replay_target: Option<Schedule>,
    pending: Vec<crucible_qemu_host::QemuNodeSelectablePendingRequest>,
    pending_after_frontier: Option<u64>,
    frontier: VirtualTime,
    completed_quanta: u64,
    configuration: Option<Configuration>,
}

#[derive(Clone, Copy)]
enum TerminalLifecycleMode {
    Terminal,
    VirtualTime {
        quantum_nanoseconds: u64,
    },
    Resume {
        source_frontier: u64,
        terminal_frontier: u64,
    },
    ResumeChoice {
        source_frontier: u64,
        choice_frontier: u64,
        terminal_frontier: u64,
    },
}

impl QemuFreshAttemptLifecycleOwner for TerminalLifecycle {
    fn enable_signal_fault_campaign_promotion(&mut self) {}

    fn set_attempt_stop_frontier(
        &mut self,
        _frontier: Option<crucible_engine::VirtualTime>,
    ) -> Result<(), SchedulerError> {
        Ok(())
    }

    fn drive_quantum(&mut self, request: QuantumRequest) -> Result<QuantumOutcome, SchedulerError> {
        self.completed_quanta = self.completed_quanta.saturating_add(1);
        self.frontier.ticks = match self.mode {
            TerminalLifecycleMode::Terminal => 7,
            TerminalLifecycleMode::VirtualTime {
                quantum_nanoseconds,
            } => self.frontier.ticks.saturating_add(quantum_nanoseconds),
            TerminalLifecycleMode::Resume {
                source_frontier,
                terminal_frontier,
            } => {
                if self.frontier.ticks < source_frontier {
                    source_frontier
                } else if self.frontier.ticks == source_frontier {
                    source_frontier.saturating_add(1)
                } else {
                    terminal_frontier
                }
            }
            TerminalLifecycleMode::ResumeChoice {
                source_frontier,
                choice_frontier,
                terminal_frontier,
            } => {
                if self.frontier.ticks < source_frontier {
                    source_frontier
                } else if self.frontier.ticks == source_frontier {
                    choice_frontier
                } else {
                    terminal_frontier
                }
            }
        };
        let append = self
            .event_log
            .append_observable_events([ObservableEvent::guest_marker(
                Icount {
                    retired: self.frontier.ticks,
                },
                self.node.clone(),
                MarkerId::from_name("guarded-default-run-quantum"),
            )])?;
        let mut configuration = request.configuration;
        if let Some(target) = &self.replay_target
            && configuration.schedule.len() < target.len()
        {
            configuration.schedule =
                target
                    .prefix(configuration.schedule.len() + 1)
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: error.to_string(),
                    })?;
        }
        self.configuration = Some(configuration.clone());
        Ok(QuantumOutcome {
            configuration,
            frontier: self.frontier,
            advanced_node: None,
            resolved_events: Vec::new(),
            decisions: Vec::new(),
            discovered_choices: Vec::new(),
            event_log_entries: append.entries,
            event_log_segment_bytes: append.segment_bytes,
            event_log_segment_text: append.segment_text,
            event_log_segment_hash: append.segment_hash,
            event_log_offset: append.offset,
            scheduler_quiescence: None,
        })
    }

    fn completed_quanta(&self) -> u64 {
        self.completed_quanta
    }

    fn terminal_verdict_for_stop(&mut self) -> Option<QuantumTerminalVerdict> {
        match self.mode {
            TerminalLifecycleMode::Terminal => Some(QuantumTerminalVerdict::Passed),
            TerminalLifecycleMode::VirtualTime { .. } => None,
            TerminalLifecycleMode::Resume {
                terminal_frontier, ..
            }
            | TerminalLifecycleMode::ResumeChoice {
                terminal_frontier, ..
            } => {
                (self.frontier.ticks >= terminal_frontier).then_some(QuantumTerminalVerdict::Passed)
            }
        }
    }

    fn prepare_terminal_checkpoint(
        &mut self,
        _cause: crucible_engine::CheckpointTerminalCause,
    ) -> Result<(), SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("terminal fixture cannot retain a terminal checkpoint cause"),
        })
    }

    fn exact_checkpoint_ready(&mut self) -> Result<bool, SchedulerError> {
        Ok(true)
    }

    fn drain_pending_selectable_requests(
        &mut self,
    ) -> Result<Vec<crucible_qemu_host::QemuNodeSelectablePendingRequest>, SchedulerError> {
        if self
            .pending_after_frontier
            .is_some_and(|frontier| self.frontier.ticks < frontier)
        {
            return Ok(Vec::new());
        }
        Ok(std::mem::take(&mut self.pending))
    }

    fn apply_selectable_reply(
        &mut self,
        _parent: &crucible_engine::Configuration,
        _decision: crucible_engine::SelectionDecision,
        _selected: &crucible_engine::Configuration,
        _pending: &crucible_qemu_host::QemuNodeSelectablePendingRequest,
        _reply: &crucible_qemu_protocol::SelectionReply,
    ) -> Result<Vec<crucible_engine::SchedulerEventLogEntry>, SchedulerError> {
        Ok(Vec::new())
    }

    fn capture_attempt_checkpoint(
        &mut self,
        _context: &AttemptExecutionContext,
    ) -> Result<CapturedAttemptCheckpoint, SchedulerError> {
        let directory = tempfile::tempdir()
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: error.to_string(),
            })?
            .keep();
        let fixture = crate::build_exact_ram_production_checkpoint_codec_fixture(&directory)
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: error.to_string(),
            })?;
        let configuration =
            self.configuration
                .as_ref()
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: String::from(
                        "checkpoint fixture has no executed configuration to authenticate",
                    ),
                })?;
        if fixture.configuration() != configuration {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "authenticated checkpoint fixture configuration {} (def {}, {} decisions) differs from executed {} (def {}, {} decisions)",
                    fixture.configuration().id().to_hex(),
                    fixture.configuration().def.id().to_hex(),
                    fixture.configuration().schedule.len(),
                    configuration.id().to_hex(),
                    configuration.def.id().to_hex(),
                    configuration.schedule.len(),
                ),
            });
        }

        Ok(CapturedAttemptCheckpoint::from_production_closure(
            fixture.closure().clone(),
        ))
    }

    fn replay_launch_profiles(
        &self,
    ) -> Result<Vec<crate::ProductionVmNodeReplayLaunchProfile>, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("terminal fixture has no replay launch profiles"),
        })
    }

    fn fault_evidence_snapshot(&self) -> Result<ProductionFaultEvidenceSnapshot, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("guarded default-run fixture has no fault evidence"),
        })
    }

    fn pending_network_output_count(&self) -> usize {
        0
    }

    fn sample_fingerprint(&mut self, node: NodeId) -> Result<FingerprintSample, SchedulerError> {
        assert_eq!(node, self.node);
        Ok(FingerprintSample {
            node,
            at: self.frontier,
            fingerprint: ExecutionFingerprint {
                hash: ContentHash::from_bytes(b"guarded-default-run-fingerprint"),
            },
        })
    }

    fn prepare_terminal_fingerprints(&mut self) -> Result<(), SchedulerError> {
        Ok(())
    }

    fn resolved_effect_trace(&self) -> Result<Option<Vec<u8>>, SchedulerError> {
        Ok(Some(test_effect_trace()))
    }

    fn shutdown(&mut self) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        let terminal = match self.mode {
            TerminalLifecycleMode::Terminal => true,
            TerminalLifecycleMode::VirtualTime { .. } => false,
            TerminalLifecycleMode::Resume {
                terminal_frontier, ..
            }
            | TerminalLifecycleMode::ResumeChoice {
                terminal_frontier, ..
            } => self.frontier.ticks >= terminal_frontier,
        };
        if !terminal {
            return Ok(Vec::new());
        }
        self.event_log
            .append_observable_events([ObservableEvent::guest_marker(
                Icount {
                    retired: self.frontier.ticks.saturating_add(1),
                },
                self.node.clone(),
                MarkerId::from_name("guarded-default-run-final-drain"),
            )])
            .map(|append| append.entries)
    }
}

struct TerminalLifecycleFactory {
    node: NodeId,
    fail_start: bool,
    mode: TerminalLifecycleMode,
}

struct SelectableLifecycle {
    node: NodeId,
    event_log: EventLog,
    pending: Vec<crucible_qemu_host::QemuNodeSelectablePendingRequest>,
    selection_received: bool,
    terminal_driven: bool,
    frontier: VirtualTime,
    completed_quanta: u64,
    terminal_failure: Option<Vec<String>>,
}

impl QemuFreshAttemptLifecycleOwner for SelectableLifecycle {
    fn enable_signal_fault_campaign_promotion(&mut self) {}

    fn set_attempt_stop_frontier(
        &mut self,
        _frontier: Option<crucible_engine::VirtualTime>,
    ) -> Result<(), SchedulerError> {
        Ok(())
    }

    fn drive_quantum(&mut self, request: QuantumRequest) -> Result<QuantumOutcome, SchedulerError> {
        self.completed_quanta = self.completed_quanta.saturating_add(1);
        self.terminal_driven = self.selection_received;
        self.frontier = VirtualTime {
            ticks: if self.terminal_driven { 7 } else { 1 },
        };
        let marker = if self.terminal_driven {
            "guarded-selected-terminal"
        } else {
            "guarded-selectable-offered"
        };
        let append = self
            .event_log
            .append_observable_events([ObservableEvent::guest_marker(
                Icount {
                    retired: self.frontier.ticks,
                },
                self.node.clone(),
                MarkerId::from_name(marker),
            )])?;

        Ok(QuantumOutcome {
            configuration: request.configuration,
            frontier: self.frontier,
            advanced_node: None,
            resolved_events: Vec::new(),
            decisions: Vec::new(),
            discovered_choices: Vec::new(),
            event_log_entries: append.entries,
            event_log_segment_bytes: append.segment_bytes,
            event_log_segment_text: append.segment_text,
            event_log_segment_hash: append.segment_hash,
            event_log_offset: append.offset,
            scheduler_quiescence: None,
        })
    }

    fn completed_quanta(&self) -> u64 {
        self.completed_quanta
    }

    fn terminal_verdict_for_stop(&mut self) -> Option<QuantumTerminalVerdict> {
        self.terminal_driven.then(|| {
            self.terminal_failure.clone().map_or(
                QuantumTerminalVerdict::Passed,
                QuantumTerminalVerdict::Failed,
            )
        })
    }

    fn prepare_terminal_checkpoint(
        &mut self,
        _cause: crucible_engine::CheckpointTerminalCause,
    ) -> Result<(), SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("selectable fixture cannot retain a terminal checkpoint cause"),
        })
    }

    fn exact_checkpoint_ready(&mut self) -> Result<bool, SchedulerError> {
        Ok(false)
    }

    fn drain_pending_selectable_requests(
        &mut self,
    ) -> Result<Vec<crucible_qemu_host::QemuNodeSelectablePendingRequest>, SchedulerError> {
        Ok(std::mem::take(&mut self.pending))
    }

    fn apply_selectable_reply(
        &mut self,
        _parent: &crucible_engine::Configuration,
        _decision: crucible_engine::SelectionDecision,
        _selected: &crucible_engine::Configuration,
        _pending: &crucible_qemu_host::QemuNodeSelectablePendingRequest,
        reply: &crucible_qemu_protocol::SelectionReply,
    ) -> Result<Vec<crucible_engine::SchedulerEventLogEntry>, SchedulerError> {
        if reply.selected_value().is_none() {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("selectable fixture received a non-selected reply"),
            });
        }
        self.selection_received = true;
        Ok(Vec::new())
    }

    fn capture_attempt_checkpoint(
        &mut self,
        _context: &AttemptExecutionContext,
    ) -> Result<CapturedAttemptCheckpoint, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("guarded selectable fixture has no checkpoint authority"),
        })
    }

    fn replay_launch_profiles(
        &self,
    ) -> Result<Vec<crate::ProductionVmNodeReplayLaunchProfile>, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("selectable fixture has no replay launch profiles"),
        })
    }

    fn fault_evidence_snapshot(&self) -> Result<ProductionFaultEvidenceSnapshot, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("guarded selectable fixture has no fault evidence"),
        })
    }

    fn pending_network_output_count(&self) -> usize {
        0
    }

    fn sample_fingerprint(&mut self, node: NodeId) -> Result<FingerprintSample, SchedulerError> {
        assert_eq!(node, self.node);
        Ok(FingerprintSample {
            node,
            at: self.frontier,
            fingerprint: ExecutionFingerprint {
                hash: ContentHash::from_bytes(b"guarded-selectable-fingerprint"),
            },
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

struct SelectableLifecycleFactory {
    node: NodeId,
    starts: Arc<AtomicUsize>,
    terminal_failure: Option<Vec<String>>,
}

impl QemuFreshAttemptLifecycleFactory for SelectableLifecycleFactory {
    type Lifecycle = SelectableLifecycle;
    type Error = io::Error;

    fn start_fresh_lifecycle(
        &mut self,
        _scenario: &ScenarioDef,
        _source: &ScenarioDefForm,
        _start: &Configuration,
        _signal_fault_replay: &crucible_engine::SignalFaultCampaignReplayPlan,
        _context: &AttemptExecutionContext,
    ) -> Result<Self::Lifecycle, AttemptWorkerFailure<Self::Error>> {
        self.starts.fetch_add(1, Ordering::Relaxed);
        Ok(SelectableLifecycle {
            node: self.node.clone(),
            event_log: EventLog::new(),
            pending: vec![pending_guest_request(self.node.clone())],
            selection_received: false,
            terminal_driven: false,
            frontier: VirtualTime::default(),
            completed_quanta: 0,
            terminal_failure: self.terminal_failure.clone(),
        })
    }
}

impl QemuFreshAttemptLifecycleFactory for TerminalLifecycleFactory {
    type Lifecycle = TerminalLifecycle;
    type Error = io::Error;

    fn start_fresh_lifecycle(
        &mut self,
        _scenario: &ScenarioDef,
        _source: &ScenarioDefForm,
        _start: &Configuration,
        _signal_fault_replay: &crucible_engine::SignalFaultCampaignReplayPlan,
        _context: &AttemptExecutionContext,
    ) -> Result<Self::Lifecycle, AttemptWorkerFailure<Self::Error>> {
        if self.fail_start {
            return Err(AttemptWorkerFailure::Terminal(io::Error::other(
                "injected guarded lifecycle start failure",
            )));
        }
        Ok(TerminalLifecycle {
            node: self.node.clone(),
            event_log: EventLog::new(),
            mode: self.mode,
            replay_target: None,
            pending: Vec::new(),
            pending_after_frontier: None,
            frontier: VirtualTime::default(),
            completed_quanta: 0,
            configuration: None,
        })
    }
}

struct ReplayLifecycleFactory {
    node: NodeId,
    starts: Arc<AtomicUsize>,
    replay_quantum_nanoseconds: u64,
}

impl QemuFreshAttemptLifecycleFactory for ReplayLifecycleFactory {
    type Lifecycle = TerminalLifecycle;
    type Error = io::Error;

    fn start_fresh_lifecycle(
        &mut self,
        _scenario: &ScenarioDef,
        _source: &ScenarioDefForm,
        _start: &Configuration,
        _signal_fault_replay: &crucible_engine::SignalFaultCampaignReplayPlan,
        _context: &AttemptExecutionContext,
    ) -> Result<Self::Lifecycle, AttemptWorkerFailure<Self::Error>> {
        let start = self.starts.fetch_add(1, Ordering::Relaxed);
        Ok(TerminalLifecycle {
            node: self.node.clone(),
            event_log: EventLog::new(),
            mode: TerminalLifecycleMode::VirtualTime {
                quantum_nanoseconds: if start == 0 {
                    1_100_000
                } else {
                    self.replay_quantum_nanoseconds
                },
            },
            replay_target: None,
            pending: Vec::new(),
            pending_after_frontier: None,
            frontier: VirtualTime::default(),
            completed_quanta: 0,
            configuration: None,
        })
    }
}

struct ResumeLifecycleFactory {
    node: NodeId,
    starts: Arc<AtomicUsize>,
    mode: TerminalLifecycleMode,
    offer_continuation_choice: bool,
}

impl QemuFreshAttemptLifecycleFactory for ResumeLifecycleFactory {
    type Lifecycle = TerminalLifecycle;
    type Error = io::Error;

    fn start_fresh_lifecycle(
        &mut self,
        _scenario: &ScenarioDef,
        _source: &ScenarioDefForm,
        start_configuration: &Configuration,
        _signal_fault_replay: &crucible_engine::SignalFaultCampaignReplayPlan,
        _context: &AttemptExecutionContext,
    ) -> Result<Self::Lifecycle, AttemptWorkerFailure<Self::Error>> {
        let incarnation = self.starts.fetch_add(1, Ordering::Relaxed);
        Ok(TerminalLifecycle {
            node: self.node.clone(),
            event_log: EventLog::new(),
            mode: self.mode,
            replay_target: Some(start_configuration.schedule.clone()),
            pending: if self.offer_continuation_choice && incarnation >= 2 {
                vec![pending_guest_request(self.node.clone())]
            } else {
                Vec::new()
            },
            pending_after_frontier: (self.offer_continuation_choice && incarnation >= 2).then_some(
                match self.mode {
                    TerminalLifecycleMode::Resume {
                        source_frontier, ..
                    } => source_frontier.saturating_add(1),
                    TerminalLifecycleMode::ResumeChoice {
                        choice_frontier, ..
                    } => choice_frontier,
                    TerminalLifecycleMode::Terminal | TerminalLifecycleMode::VirtualTime { .. } => {
                        0
                    }
                },
            ),
            frontier: VirtualTime::default(),
            completed_quanta: 0,
            configuration: None,
        })
    }
}

#[test]
fn shared_owner_authenticates_completion_and_retains_terminal_evidence() {
    let (request, node) = request();
    let request = request.with_watch_frames();
    let (factory, evidence) =
        QemuObservedFreshAttemptLifecycleFactory::with_evidence(TerminalLifecycleFactory {
            node: node.clone(),
            fail_start: false,
            mode: TerminalLifecycleMode::Terminal,
        });
    let runner = QemuFreshExecutionRunner::new(factory, QemuFreshModeledDriver);

    let completed = run_guarded_default_campaign_with_runner(request, runner, evidence)
        .expect("shared owner should complete the authenticated attempt");

    assert_eq!(
        completed.state_updates(),
        [
            CampaignState::Created,
            CampaignState::Running,
            CampaignState::Completed,
        ]
    );
    let watch_frames = completed.watch_frames();
    assert_eq!(watch_frames.len(), 4);
    assert_eq!(
        watch_frames
            .iter()
            .map(GuardedDefaultCampaignWatchFrame::state)
            .collect::<Vec<_>>(),
        [
            CampaignState::Created,
            CampaignState::Running,
            CampaignState::Running,
            CampaignState::Completed,
        ]
    );
    assert!(
        watch_frames
            .iter()
            .all(|frame| frame.campaign() == completed.campaign())
    );
    assert_eq!(watch_frames[0].frontier(), VirtualTime::default());
    assert_eq!(watch_frames[0].quanta(), 0);
    assert_eq!(watch_frames[1].frontier(), VirtualTime::default());
    assert_eq!(watch_frames[1].quanta(), 0);
    assert_eq!(watch_frames[2].frontier(), VirtualTime { ticks: 7 });
    assert_eq!(watch_frames[2].quanta(), 1);
    assert_eq!(
        watch_frames[2].observation(),
        Some(completed.terminal().id())
    );
    assert_eq!(watch_frames[3].snapshot(), completed.final_snapshot());
    assert_eq!(watch_frames[3].frontier(), VirtualTime { ticks: 7 });
    assert_eq!(watch_frames[3].quanta(), 1);
    assert_eq!(watch_frames[3].observation(), None);
    assert_eq!(completed.observations().len(), 1);
    assert_eq!(completed.observations()[0].virtual_time_ticks(), 7);
    assert_eq!(completed.branch_request_count(), 0);
    assert_eq!(
        completed.terminal().observation().stop(),
        &StopOutcome::TerminalSuccess
    );
    assert_eq!(
        completed
            .terminal()
            .observation()
            .child()
            .as_hash()
            .as_bytes(),
        completed.terminal_configuration().id().bytes,
    );

    let evidence = completed.evidence();
    assert_eq!(evidence.quanta(), 1);
    assert_eq!(evidence.frontier(), VirtualTime { ticks: 7 });
    assert_eq!(evidence.event_log_entries().len(), 2);
    assert_eq!(
        evidence
            .event_log_entries()
            .iter()
            .map(SchedulerEventLogEntry::sequence)
            .collect::<Vec<_>>(),
        [0, 1]
    );
    assert_eq!(evidence.execution_fingerprints().len(), 2);
    assert!(
        evidence
            .execution_fingerprints()
            .iter()
            .all(|sample| sample.node == node)
    );
    let terminal_fingerprints = evidence
        .terminal_fingerprints()
        .expect("accepted observation must carry terminal fingerprints");
    assert_eq!(terminal_fingerprints.len(), 1);
    assert_eq!(terminal_fingerprints[0].node, node);
    assert_eq!(terminal_fingerprints[0].at, VirtualTime { ticks: 7 });
    assert_eq!(
        evidence.resolved_effect_trace(),
        Some(test_effect_trace().as_slice())
    );
}

#[test]
fn selected_schedule_replays_through_a_fresh_authenticated_repository() {
    let (request, node) = selectable_request();
    let scenario = request.scenario.clone();
    let first_starts = Arc::new(AtomicUsize::new(0));
    let first = run_selectable_campaign(request, node.clone(), Arc::clone(&first_starts));

    assert_eq!(first.branch_request_count(), 1);
    assert_eq!(first.terminal_configuration().schedule.len(), 1);
    assert!(matches!(
        first.terminal_configuration().schedule.decisions(),
        [crucible_engine::Decision::Selection(_)]
    ));
    assert_eq!(first_starts.load(Ordering::Relaxed), 2);

    let closure_bytes = first
        .replay_closure()
        .to_canonical_bytes()
        .expect("selected replay closure");
    let closure = GuardedCampaignReplayClosure::from_canonical_bytes(&closure_bytes)
        .expect("decode selected replay closure");
    closure
        .validate_for_schedule(&scenario, &first.terminal_configuration().schedule)
        .expect("closure must cover the exact selected schedule");

    let (replay_request, replay_node) = selectable_request();
    let replay_request = replay_request.with_initial_replay(
        first.terminal_configuration().schedule.clone(),
        Some(closure),
    );
    let replay_starts = Arc::new(AtomicUsize::new(0));
    let replayed = run_selectable_campaign(replay_request, replay_node, Arc::clone(&replay_starts));

    assert_eq!(replayed.branch_request_count(), 0);
    assert_eq!(
        replayed.terminal_configuration(),
        first.terminal_configuration()
    );
    assert_eq!(
        replayed
            .replay_closure()
            .to_canonical_bytes()
            .expect("replayed closure"),
        closure_bytes
    );
    assert_eq!(replay_starts.load(Ordering::Relaxed), 1);
}

#[test]
fn unpublished_default_selection_survives_root_closure_restart_without_repository_records() {
    let (request, node) = selectable_request();
    let scenario = request.scenario.clone();
    let completed = run_selectable_campaign(request, node.clone(), Arc::new(AtomicUsize::new(0)));
    let branch_schedule = &completed.terminal_configuration().schedule;
    let branch_record = completed
        .replay_closure()
        .selection_for_decision(0, branch_schedule)
        .expect("read selected branch record")
        .expect("branch schedule contains a selection");
    let default = Selection::new(
        branch_record.opportunity(),
        branch_record.domain(),
        branch_record.opportunity().default().clone(),
        SelectionOrigin::Default,
    )
    .expect("default selection uses the offered value");
    let default_schedule =
        Schedule::from_decisions([Decision::Selection(SelectionDecision::new(&default))]);
    let discovery = ChoiceDiscovery::new(
        branch_record.declaration().clone(),
        branch_record.domain().clone(),
        branch_record.opportunity().clone(),
    )
    .expect("self-contained unpublished discovery");
    let discoveries = BTreeMap::from([(
        discovery.opportunity().id().expect("opportunity ID"),
        discovery,
    )]);

    let owned = GuardedCampaignReplayClosure::from_owned_discoveries(
        &scenario,
        &default_schedule,
        &discoveries,
    )
    .expect("checkpoint captures the unpublished default");
    let restarted = GuardedCampaignReplayClosure::from_canonical_bytes(
        &owned.to_canonical_bytes().expect("serialize owned closure"),
    )
    .expect("restart decodes owned closure");
    let repository = Arc::new(CampaignRepository::new(
        Arc::new(crucible_store::content_store::MemoryBlobBackend::new(
            "unpublished-default-restart",
            1024 * 1024,
        )),
        Arc::new(crucible_store::content_store::MemoryRefBackend::new()),
    ));
    let store = CampaignExecutorStore::new(repository);
    let completed = restarted
        .complete_from_repository(&store, &scenario, &default_schedule)
        .expect("root-owned default needs no repository record");
    let record = completed
        .selection_for_decision(0, &default_schedule)
        .expect("read default decision")
        .expect("default decision has a root-owned record");
    assert_eq!(record.selection(), &default);
    assert_eq!(record.guest_owner(), Some(node.name.as_str()));

    assert!(
        GuardedCampaignReplayClosure::empty()
            .selection_for_decision(0, &default_schedule)
            .is_err()
    );
    assert!(
        GuardedCampaignReplayClosure::empty()
            .complete_from_repository(&store, &scenario, &default_schedule)
            .is_err()
    );
    assert!(
        completed
            .validate_for_schedule(&scenario, branch_schedule)
            .is_err()
    );
}

#[test]
fn bounded_exploration_uses_accepted_branch_requests_and_observations() {
    let (request, node) = selectable_request();
    let exploration = GuardedCampaignExploration::new(
        3,
        None,
        false,
        GuardedCampaignExplorationStrategy::BreadthFirst,
    )
    .expect("bounded exploration");
    let request = request.with_exploration(exploration).with_watch_frames();
    let starts = Arc::new(AtomicUsize::new(0));

    let completed = run_selectable_campaign(request, node, Arc::clone(&starts));

    assert_eq!(starts.load(Ordering::Relaxed), 3);
    assert_eq!(completed.observations().len(), 3);
    assert_eq!(completed.branch_request_count(), 1);
    assert_eq!(completed.branch_acceptances().len(), 1);
    assert_eq!(
        completed.branch_acceptances()[0].observation(),
        completed.observations()[0].id()
    );
    assert_eq!(completed.branch_acceptances()[0].maximum_attempts(), 2);
    assert!(completed.branch_acceptances()[0].exhausts_domain());
    assert!(completed.branch_acceptances()[0].snapshot() != completed.final_snapshot());
    assert_eq!(
        completed.exploration_completion(),
        Some(GuardedCampaignExplorationCompletion::Exhausted)
    );
    assert_eq!(
        completed
            .observations()
            .iter()
            .map(|observation| observation.configuration().id())
            .collect::<BTreeSet<_>>()
            .len(),
        3
    );
    assert!(
        completed
            .observations()
            .iter()
            .all(|observation| observation.evidence().frontier().ticks
                == observation.virtual_time_ticks())
    );
    assert!(
        completed
            .watch_frames()
            .iter()
            .filter_map(GuardedDefaultCampaignWatchFrame::observation)
            .eq(completed
                .observations()
                .iter()
                .map(GuardedDefaultCampaignObservation::id))
    );
}

#[test]
fn bounded_exploration_lazily_admits_a_full_width_integer_domain() {
    let integer = IntegerDomain::new(
        1,
        IntegerRepresentation::Unsigned64,
        IntegerValue::Unsigned(0),
        IntegerValue::Unsigned(u64::MAX),
        1,
        None,
        ExactRational::new(1, 1).expect("unit scale"),
        Vec::new(),
    )
    .expect("full-width integer domain");
    let (request, node) = selectable_request_with_domain(
        ChoiceDomain::Integer(integer),
        ChoiceValue::Integer(IntegerValue::Unsigned(0)),
    );
    let exploration = GuardedCampaignExploration::new(
        4,
        None,
        false,
        GuardedCampaignExplorationStrategy::BreadthFirst,
    )
    .expect("bounded exploration");
    let starts = Arc::new(AtomicUsize::new(0));

    let completed = run_selectable_campaign(
        request.with_exploration(exploration),
        node,
        Arc::clone(&starts),
    );

    assert_eq!(starts.load(Ordering::Relaxed), 4);
    assert_eq!(completed.observations().len(), 4);
    assert_eq!(completed.branch_acceptances().len(), 1);
    assert_eq!(completed.branch_acceptances()[0].maximum_attempts(), 4);
    assert!(!completed.branch_acceptances()[0].exhausts_domain());
    assert_eq!(
        completed.exploration_completion(),
        Some(GuardedCampaignExplorationCompletion::AttemptBudget)
    );
}

#[test]
fn bounded_exploration_reports_a_pruned_depth_boundary() {
    let (request, node) = selectable_request();
    let exploration = GuardedCampaignExploration::new(
        3,
        Some(0),
        false,
        GuardedCampaignExplorationStrategy::BreadthFirst,
    )
    .expect("depth-bounded exploration");
    let starts = Arc::new(AtomicUsize::new(0));

    let completed = run_selectable_campaign(
        request.with_exploration(exploration),
        node,
        Arc::clone(&starts),
    );

    assert_eq!(starts.load(Ordering::Relaxed), 1);
    assert_eq!(completed.observations().len(), 1);
    assert!(completed.branch_acceptances().is_empty());
    assert_eq!(
        completed.exploration_completion(),
        Some(GuardedCampaignExplorationCompletion::DepthBound)
    );
}

#[test]
fn bounded_exploration_stops_on_an_accepted_scenario_finding() {
    let (request, node) = selectable_request();
    let exploration = GuardedCampaignExploration::new(
        3,
        None,
        true,
        GuardedCampaignExplorationStrategy::BreadthFirst,
    )
    .expect("finding-bounded exploration");
    let starts = Arc::new(AtomicUsize::new(0));
    let reasons = vec![String::from("selected branch violated invariant")];
    let (factory, evidence) =
        QemuObservedFreshAttemptLifecycleFactory::with_evidence(SelectableLifecycleFactory {
            node,
            starts: Arc::clone(&starts),
            terminal_failure: Some(reasons.clone()),
        });
    let runner = QemuFreshExecutionRunner::new(factory, QemuFreshModeledDriver);

    let completed = run_guarded_default_campaign_with_runner(
        request.with_exploration(exploration),
        runner,
        evidence,
    )
    .expect("scenario finding campaign");

    assert_eq!(starts.load(Ordering::Relaxed), 2);
    assert_eq!(completed.observations().len(), 2);
    assert_eq!(
        completed.terminal().observation().stop(),
        &StopOutcome::ScenarioFailure(reasons)
    );
    assert_eq!(
        completed.exploration_completion(),
        Some(GuardedCampaignExplorationCompletion::Finding)
    );
}

#[test]
fn bounded_exploration_stops_on_an_accepted_property_finding() {
    let property_name = "selected-branch-reports-success";
    let assertion = AssertionDef::guest_sometimes(
        AssertionId::from_name(property_name),
        "the selected branch reports success",
    );
    let (request, node) = selectable_request_with_domain_and_assertion(
        ChoiceDomain::Boolean(BooleanDomain::new(1).expect("boolean domain")),
        ChoiceValue::Boolean(false),
        Some(assertion),
    );
    let exploration = GuardedCampaignExploration::new(
        3,
        None,
        true,
        GuardedCampaignExplorationStrategy::BreadthFirst,
    )
    .expect("finding-bounded exploration");
    let starts = Arc::new(AtomicUsize::new(0));

    let completed = run_selectable_campaign(
        request.with_exploration(exploration),
        node,
        Arc::clone(&starts),
    );

    assert_eq!(starts.load(Ordering::Relaxed), 2);
    assert_eq!(completed.observations().len(), 2);
    assert_eq!(
        completed.terminal().observation().stop(),
        &StopOutcome::AssertionFailure(String::from(property_name))
    );
    assert_eq!(
        completed.terminal().properties().properties()[property_name].verdict(),
        PropertyVerdict::Failed
    );
    assert_eq!(
        completed.exploration_completion(),
        Some(GuardedCampaignExplorationCompletion::Finding)
    );
}

#[test]
fn explicit_terminal_discovery_precedes_supervisor_automatic_discovery() {
    let (request, node) = selectable_request();
    let request = request.with_discovery_stop(StopCondition::Terminal);
    let starts = Arc::new(AtomicUsize::new(0));

    let completed = run_selectable_campaign(request, node, Arc::clone(&starts));

    assert_eq!(starts.load(Ordering::Relaxed), 1);
    assert_eq!(completed.branch_request_count(), 0);
    assert_eq!(completed.terminal_configuration().schedule.len(), 1);
    assert!(matches!(
        completed.terminal_configuration().schedule.decisions(),
        [crucible_engine::Decision::Selection(_)]
    ));
    assert_eq!(
        completed.terminal().observation().stop(),
        &StopOutcome::TerminalSuccess
    );
}

#[test]
fn explicit_virtual_time_discovery_retains_the_first_frontier_crossing_the_deadline() {
    let deadline = 2_000_000;
    let quantum_nanoseconds = 1_100_000;
    let completed_frontier = quantum_nanoseconds * 2;
    let (request, node) = request();
    let request = request.with_discovery_stop(StopCondition::VirtualTimePicoseconds(deadline));
    let (factory, evidence) =
        QemuObservedFreshAttemptLifecycleFactory::with_evidence(TerminalLifecycleFactory {
            node,
            fail_start: false,
            mode: TerminalLifecycleMode::VirtualTime {
                quantum_nanoseconds,
            },
        });
    let runner = QemuFreshExecutionRunner::new(factory, QemuFreshModeledDriver);

    let completed = run_guarded_default_campaign_with_runner(request, runner, evidence)
        .expect("virtual-time campaign should reach the requested deadline");

    assert_eq!(completed.observations().len(), 1);
    assert_eq!(completed.branch_request_count(), 0);
    assert_eq!(completed.evidence().quanta(), 2);
    assert_eq!(completed.evidence().frontier().ticks, completed_frontier);
    assert_eq!(
        completed.terminal().observation().stop(),
        &StopOutcome::Reached(StopCondition::VirtualTimePicoseconds(deadline))
    );
}

#[test]
fn virtual_time_savepoint_capture_replays_and_authenticates_the_same_boundary() {
    let deadline = 2_000_000;
    let checkpoint_directory = tempfile::TempDir::new().expect("checkpoint directory");
    let checkpoints = exact_checkpoint_store(&checkpoint_directory);
    let (request, node) = checkpoint_request();
    let request = request
        .with_discovery_stop(StopCondition::VirtualTimePicoseconds(deadline))
        .with_reached_stop_savepoint_capture(Arc::clone(&checkpoints));
    let starts = Arc::new(AtomicUsize::new(0));
    let (factory, evidence) =
        QemuObservedFreshAttemptLifecycleFactory::with_evidence(ReplayLifecycleFactory {
            node,
            starts: Arc::clone(&starts),
            replay_quantum_nanoseconds: 1_100_000,
        });
    let runner = QemuFreshExecutionRunner::new(factory, QemuFreshModeledDriver);

    let (completed, exact_retention) =
        run_guarded_default_campaign_with_runner_and_retention_source(request, runner, evidence)
            .expect("stable replay should capture the requested savepoint");
    let savepoint = completed.savepoint().expect("authenticated savepoint");
    let loaded = checkpoints
        .load_attempt_checkpoint(savepoint.checkpoint())
        .expect("published exact checkpoint closure");

    assert_eq!(starts.load(Ordering::Relaxed), 2);
    assert_eq!(
        savepoint.attempt(),
        completed.terminal().observation().attempt()
    );
    assert_eq!(
        savepoint.configuration(),
        completed.terminal().observation().child()
    );
    assert_eq!(
        savepoint.stop(),
        &StopCondition::VirtualTimePicoseconds(deadline)
    );
    assert_eq!(savepoint.evidence(), completed.evidence());
    assert_eq!(savepoint.evidence().frontier().ticks, 2_200_000);
    assert_eq!(loaded.root(), savepoint.checkpoint());
    assert_eq!(
        crate::automatic_finding_runner::FindingExactRetentionSource::candidate_checkpoints(
            exact_retention.as_ref(),
            completed.terminal().observation().child(),
            4096,
        )
        .expect("query retained exact-finding inventory"),
        vec![savepoint.checkpoint()],
    );
    assert_eq!(
        loaded.configuration().bytes,
        completed
            .terminal()
            .observation()
            .child()
            .as_hash()
            .as_bytes()
    );
}

fn run_guarded_default_campaign_with_runner_and_retention_source<R>(
    request: GuardedDefaultCampaignRunRequest,
    runner: R,
    execution_evidence: QemuAttemptExecutionEvidence,
) -> Result<
    (
        GuardedDefaultCampaignRun,
        Arc<CampaignRunFindingExactRetentionSource>,
    ),
    GuardedDefaultCampaignRunError<R::Error>,
>
where
    R: CrucibleExecutionRunner,
    R::Error: Error + Send + Sync + 'static,
{
    validate_initial_replay(&request)?;
    validate_resume_source(&request)?;
    let repository = Arc::new(CampaignRepository::new(
        Arc::new(crucible_store::content_store::MemoryBlobBackend::new(
            "guarded-campaign-run-retention-test",
            DEFAULT_RUN_REPOSITORY_BYTES,
        )),
        Arc::new(crucible_store::content_store::MemoryRefBackend::new()),
    ));
    let checkpoints = campaign_run_exact_checkpoint_store(&request)?;
    let exact_retention = Arc::new(CampaignRunFindingExactRetentionSource::new(
        CampaignExecutorStore::new(Arc::clone(&repository)),
        checkpoints,
    ));
    let completed = run_guarded_default_campaign_with_repository(
        request,
        runner,
        execution_evidence,
        repository,
        Arc::clone(&exact_retention),
    )?;

    Ok((completed, exact_retention))
}

#[test]
fn observation_capture_only_stops_before_any_continuation_attempt_or_quantum() {
    let condition = ObservationCondition::SchedulerQuiescentOrExecutionQuanta {
        execution_quanta: 1,
    };
    let (source_request, node) = checkpoint_request();
    let source_request =
        source_request.with_discovery_stop(StopCondition::Observation(condition.clone()));
    let (source_factory, source_evidence) =
        QemuObservedFreshAttemptLifecycleFactory::with_evidence(TerminalLifecycleFactory {
            node: node.clone(),
            fail_start: false,
            mode: TerminalLifecycleMode::VirtualTime {
                quantum_nanoseconds: 5,
            },
        });
    let source_runner = QemuFreshExecutionRunner::new(source_factory, QemuFreshModeledDriver);
    let source =
        run_guarded_default_campaign_with_runner(source_request, source_runner, source_evidence)
            .expect("observation source campaign");
    let StopOutcome::ObservationReached(proof) = source.terminal().observation().stop() else {
        panic!("source terminal must carry its observation proof");
    };
    let evidence = source
        .terminal()
        .observation_evidence()
        .expect("source observation evidence")
        .clone();
    let source_schedule = source.terminal_configuration().schedule.clone();

    let checkpoint_directory = tempfile::TempDir::new().expect("checkpoint directory");
    let checkpoints = exact_checkpoint_store(&checkpoint_directory);
    let (capture_request, capture_node) = checkpoint_request();
    let checkpoint = guarded_resume_checkpoint(
        &capture_request,
        &source_schedule,
        source.evidence().frontier(),
    );
    let capture_request = capture_request.with_observation_resume_source_capture_only(
        source_schedule,
        source.replay_closure().clone(),
        checkpoint,
        GuardedDefaultCampaignObservationSource::new(proof.as_ref().clone(), evidence),
        Arc::clone(&checkpoints),
    );
    let starts = Arc::new(AtomicUsize::new(0));
    let (capture_factory, capture_evidence) =
        QemuObservedFreshAttemptLifecycleFactory::with_evidence(ResumeLifecycleFactory {
            node: capture_node,
            starts: Arc::clone(&starts),
            mode: TerminalLifecycleMode::Resume {
                source_frontier: source.evidence().frontier().ticks,
                terminal_frontier: source.evidence().frontier().ticks.saturating_add(100),
            },
            offer_continuation_choice: true,
        });
    let capture_runner = QemuFreshExecutionRunner::new(capture_factory, QemuFreshModeledDriver);

    let captured =
        run_guarded_default_campaign_with_runner(capture_request, capture_runner, capture_evidence)
            .expect("capture-only source authentication");
    let resume = captured.resume().expect("capture-only resume proof");

    assert_eq!(starts.load(Ordering::Relaxed), 2);
    assert_eq!(captured.observations().len(), 1);
    assert_eq!(captured.terminal().id(), resume.source_observation());
    assert!(resume.source_savepoint().is_some());
    assert!(resume.ready().is_none());
    assert!(resume.selection().is_none());
    assert!(resume.continuation().is_none());
    assert_eq!(captured.evidence().frontier(), source.evidence().frontier());
    assert_eq!(captured.evidence().quanta(), source.evidence().quanta());
}

#[test]
fn selection_free_resume_authenticates_the_exact_source_before_continuing() {
    let source_frontier = VirtualTime { ticks: 5 };
    let schedule = Schedule::empty();
    let checkpoint_directory = tempfile::TempDir::new().expect("checkpoint directory");
    let checkpoints = exact_checkpoint_store(&checkpoint_directory);
    let (request, node) = checkpoint_request();
    let checkpoint = guarded_resume_checkpoint(&request, &schedule, source_frontier);
    let closure = GuardedCampaignReplayClosure::from_canonical_bytes(b"CCRC\0\0\0\x01\0\0\0\0")
        .expect("selection-free replay closure");
    let request = request
        .with_resume_source(
            schedule,
            closure,
            checkpoint.clone(),
            StopCondition::Terminal,
            Arc::clone(&checkpoints),
        )
        .with_watch_frames();
    let starts = Arc::new(AtomicUsize::new(0));
    let (factory, evidence) =
        QemuObservedFreshAttemptLifecycleFactory::with_evidence(ResumeLifecycleFactory {
            node,
            starts: Arc::clone(&starts),
            mode: TerminalLifecycleMode::Resume {
                source_frontier: source_frontier.ticks,
                terminal_frontier: 9,
            },
            offer_continuation_choice: false,
        });
    let runner = QemuFreshExecutionRunner::new(factory, QemuFreshModeledDriver);

    let completed = run_guarded_default_campaign_with_runner(request, runner, evidence)
        .expect("selection-free guarded campaign resume should complete");
    let resume = completed.resume().expect("authenticated resume proof");
    let source_savepoint = resume
        .source_savepoint()
        .expect("resume source exact savepoint");

    assert_eq!(starts.load(Ordering::Relaxed), 3);
    assert_eq!(resume.source_checkpoint(), checkpoint.id);
    assert_eq!(resume.source_frontier(), source_frontier);
    assert_eq!(
        resume.source_configuration(),
        completed.observations()[0].observation().child()
    );
    assert_eq!(
        resume.source_observation(),
        completed.observations()[0].id()
    );
    assert!(resume.ready().is_some());
    assert!(resume.selection().is_some());
    assert!(resume.continuation().is_some());
    assert_eq!(completed.observations().len(), 2);
    assert_eq!(
        completed.observations()[0].observation().stop(),
        &StopOutcome::Reached(StopCondition::VirtualTimePicoseconds(source_frontier.ticks))
    );
    assert_eq!(
        completed.terminal().observation().stop(),
        &StopOutcome::TerminalSuccess
    );
    assert_eq!(completed.evidence().frontier(), VirtualTime { ticks: 9 });
    assert_eq!(source_savepoint.evidence().frontier(), source_frontier);
    assert_eq!(
        source_savepoint.configuration(),
        resume.source_configuration()
    );
    assert_eq!(
        checkpoints
            .load_attempt_checkpoint(source_savepoint.checkpoint())
            .expect("load resume source checkpoint")
            .root(),
        source_savepoint.checkpoint()
    );

    let watched_observations = completed
        .watch_frames()
        .iter()
        .filter_map(GuardedDefaultCampaignWatchFrame::observation)
        .collect::<Vec<_>>();
    assert_eq!(
        watched_observations,
        vec![resume.source_observation(), completed.terminal().id()]
    );
}

#[test]
fn selection_free_resume_terminal_at_source_needs_no_continuation() {
    let source_frontier = VirtualTime { ticks: 7 };
    let checkpoint_directory = tempfile::TempDir::new().expect("checkpoint directory");
    let checkpoints = exact_checkpoint_store(&checkpoint_directory);
    let (request, node) = checkpoint_request();
    let schedule = Schedule::empty();
    let checkpoint = guarded_resume_checkpoint(&request, &schedule, source_frontier);
    let closure = GuardedCampaignReplayClosure::from_canonical_bytes(b"CCRC\0\0\0\x01\0\0\0\0")
        .expect("selection-free replay closure");
    let request = request.with_resume_source(
        schedule,
        closure,
        checkpoint,
        StopCondition::Terminal,
        checkpoints,
    );
    let starts = Arc::new(AtomicUsize::new(0));
    let (factory, evidence) =
        QemuObservedFreshAttemptLifecycleFactory::with_evidence(ResumeLifecycleFactory {
            node,
            starts: Arc::clone(&starts),
            mode: TerminalLifecycleMode::Terminal,
            offer_continuation_choice: false,
        });
    let runner = QemuFreshExecutionRunner::new(factory, QemuFreshModeledDriver);

    let completed = run_guarded_default_campaign_with_runner(request, runner, evidence)
        .expect("terminal source should complete without fabrication");
    let resume = completed.resume().expect("authenticated terminal source");

    assert_eq!(starts.load(Ordering::Relaxed), 1);
    assert!(resume.source_savepoint().is_none());
    assert!(resume.ready().is_none());
    assert!(resume.selection().is_none());
    assert!(resume.continuation().is_none());
    assert_eq!(completed.observations().len(), 1);
    assert_eq!(completed.terminal().id(), resume.source_observation());
}

#[test]
fn selection_free_resume_rejects_terminal_before_the_source_boundary() {
    let source_frontier = VirtualTime { ticks: 8 };
    let checkpoint_directory = tempfile::TempDir::new().expect("checkpoint directory");
    let checkpoints = exact_checkpoint_store(&checkpoint_directory);
    let (request, node) = request();
    let schedule = Schedule::empty();
    let checkpoint = guarded_resume_checkpoint(&request, &schedule, source_frontier);
    let closure = GuardedCampaignReplayClosure::from_canonical_bytes(b"CCRC\0\0\0\x01\0\0\0\0")
        .expect("selection-free replay closure");
    let request = request.with_resume_source(
        schedule,
        closure,
        checkpoint,
        StopCondition::Terminal,
        checkpoints,
    );
    let starts = Arc::new(AtomicUsize::new(0));
    let (factory, evidence) =
        QemuObservedFreshAttemptLifecycleFactory::with_evidence(ResumeLifecycleFactory {
            node,
            starts: Arc::clone(&starts),
            mode: TerminalLifecycleMode::Terminal,
            offer_continuation_choice: false,
        });
    let runner = QemuFreshExecutionRunner::new(factory, QemuFreshModeledDriver);

    let error = run_guarded_default_campaign_with_runner(request, runner, evidence)
        .expect_err("terminal before the source frontier must fail closed");

    assert_eq!(starts.load(Ordering::Relaxed), 1);
    assert!(matches!(
        error,
        GuardedDefaultCampaignRunError::Invariant(
            GuardedDefaultCampaignInvariantError::ResumeSourceBoundaryMismatch
        )
    ));
}

#[test]
fn selection_free_resume_rejects_a_checkpoint_for_another_configuration() {
    let source_frontier = VirtualTime { ticks: 5 };
    let checkpoint_directory = tempfile::TempDir::new().expect("checkpoint directory");
    let checkpoints = exact_checkpoint_store(&checkpoint_directory);
    let (request, node) = request();
    let checkpoint = guarded_resume_checkpoint(&request, &Schedule::empty(), source_frontier);
    let schedule = Schedule::from_decisions([crucible_engine::Decision::DeliveryOrder(
        crucible_engine::DeliveryOrderDecision {
            at: VirtualTime { ticks: 10 },
            order: Vec::new(),
        },
    )]);
    let closure = GuardedCampaignReplayClosure::from_canonical_bytes(b"CCRC\0\0\0\x01\0\0\0\0")
        .expect("selection-free replay closure");
    let request = request.with_resume_source(
        schedule,
        closure,
        checkpoint,
        StopCondition::Terminal,
        checkpoints,
    );
    let starts = Arc::new(AtomicUsize::new(0));
    let (factory, evidence) =
        QemuObservedFreshAttemptLifecycleFactory::with_evidence(ResumeLifecycleFactory {
            node,
            starts: Arc::clone(&starts),
            mode: TerminalLifecycleMode::Resume {
                source_frontier: source_frontier.ticks,
                terminal_frontier: 9,
            },
            offer_continuation_choice: false,
        });
    let runner = QemuFreshExecutionRunner::new(factory, QemuFreshModeledDriver);

    let error = run_guarded_default_campaign_with_runner(request, runner, evidence)
        .expect_err("a checkpoint for another configuration must fail before execution");

    assert_eq!(starts.load(Ordering::Relaxed), 0);
    assert!(matches!(
        error,
        GuardedDefaultCampaignRunError::Invariant(
            GuardedDefaultCampaignInvariantError::ResumeSourceCheckpointMismatch
        )
    ));
}

#[test]
fn portable_resume_rejects_override_before_execution() {
    let schedules = [Schedule::from_decisions([
        crucible_engine::Decision::Override(crucible_engine::OverrideDecision {
            point: crucible_engine::SchedulingPoint {
                key: String::from("portable-resume/override"),
            },
            choice: crucible_engine::ChoiceTag {
                name: String::from("alternate"),
            },
        }),
    ])];

    for schedule in schedules {
        let checkpoint_directory = tempfile::TempDir::new().expect("checkpoint directory");
        let checkpoints = exact_checkpoint_store(&checkpoint_directory);
        let (request, node) = request();
        let checkpoint = guarded_resume_checkpoint(&request, &schedule, VirtualTime::default());
        let closure = GuardedCampaignReplayClosure::from_canonical_bytes(b"CCRC\0\0\0\x01\0\0\0\0")
            .expect("non-selection decisions require no separate choice records");
        let request = request.with_resume_source(
            schedule,
            closure,
            checkpoint,
            StopCondition::Terminal,
            checkpoints,
        );
        let starts = Arc::new(AtomicUsize::new(0));
        let (factory, evidence) =
            QemuObservedFreshAttemptLifecycleFactory::with_evidence(ResumeLifecycleFactory {
                node,
                starts: Arc::clone(&starts),
                mode: TerminalLifecycleMode::Terminal,
                offer_continuation_choice: false,
            });
        let runner = QemuFreshExecutionRunner::new(factory, QemuFreshModeledDriver);

        let error = run_guarded_default_campaign_with_runner(request, runner, evidence)
            .expect_err("unsupported portable decision must fail before execution");

        assert_eq!(starts.load(Ordering::Relaxed), 0);
        assert!(matches!(
            error,
            GuardedDefaultCampaignRunError::Invariant(
                GuardedDefaultCampaignInvariantError::ResumeSourceCheckpointMismatch
            )
        ));
    }
}

#[test]
fn selection_free_resume_applies_an_earlier_final_stop_after_source_admission() {
    let source_frontier = VirtualTime { ticks: 5 };
    let final_stop = StopCondition::VirtualTimePicoseconds(3);
    let checkpoint_directory = tempfile::TempDir::new().expect("checkpoint directory");
    let checkpoints = exact_checkpoint_store(&checkpoint_directory);
    let (request, node) = checkpoint_request();
    let schedule = Schedule::empty();
    let checkpoint = guarded_resume_checkpoint(&request, &schedule, source_frontier);
    let closure = GuardedCampaignReplayClosure::from_canonical_bytes(b"CCRC\0\0\0\x01\0\0\0\0")
        .expect("selection-free replay closure");
    let request = request.with_resume_source(
        schedule,
        closure,
        checkpoint,
        final_stop.clone(),
        checkpoints,
    );
    let starts = Arc::new(AtomicUsize::new(0));
    let (factory, evidence) =
        QemuObservedFreshAttemptLifecycleFactory::with_evidence(ResumeLifecycleFactory {
            node,
            starts: Arc::clone(&starts),
            mode: TerminalLifecycleMode::Resume {
                source_frontier: source_frontier.ticks,
                terminal_frontier: 9,
            },
            offer_continuation_choice: false,
        });
    let runner = QemuFreshExecutionRunner::new(factory, QemuFreshModeledDriver);

    let completed = run_guarded_default_campaign_with_runner(request, runner, evidence)
        .expect("earlier final stop should apply only to the continuation");
    let resume = completed.resume().expect("authenticated resume proof");

    assert_eq!(starts.load(Ordering::Relaxed), 3);
    assert!(resume.source_savepoint().is_some());
    assert!(resume.continuation().is_some());
    assert_eq!(completed.observations().len(), 2);
    assert_eq!(
        completed.observations()[0].virtual_time_ticks(),
        source_frontier.ticks
    );
    assert_eq!(
        completed.terminal().observation().stop(),
        &StopOutcome::Reached(final_stop)
    );
    assert_eq!(completed.evidence().frontier(), source_frontier);
}

#[test]
fn selection_free_resume_completes_at_the_requested_next_choice() {
    // The source precedes the request's 2,050 ps trap. Its 2,100 ps stop
    // becomes visible before the terminal fixture boundary.
    let source_frontier = VirtualTime { ticks: 2_000 };
    let checkpoint_directory = tempfile::TempDir::new().expect("checkpoint directory");
    let checkpoints = exact_checkpoint_store(&checkpoint_directory);
    let (request, node) = checkpoint_request();
    let schedule = Schedule::empty();
    let checkpoint = guarded_resume_checkpoint(&request, &schedule, source_frontier);
    let closure = GuardedCampaignReplayClosure::from_canonical_bytes(b"CCRC\0\0\0\x01\0\0\0\0")
        .expect("selection-free replay closure");
    let request = request.with_resume_source(
        schedule,
        closure,
        checkpoint,
        StopCondition::NextChoice,
        checkpoints,
    );
    let starts = Arc::new(AtomicUsize::new(0));
    let (factory, evidence) =
        QemuObservedFreshAttemptLifecycleFactory::with_evidence(ResumeLifecycleFactory {
            node,
            starts: Arc::clone(&starts),
            mode: TerminalLifecycleMode::ResumeChoice {
                source_frontier: source_frontier.ticks,
                choice_frontier: 2_100,
                terminal_frontier: 2_101,
            },
            offer_continuation_choice: true,
        });
    let runner = QemuFreshExecutionRunner::new(factory, QemuFreshModeledDriver);

    let completed = run_guarded_default_campaign_with_runner(request, runner, evidence)
        .expect("resume should stop at the first continuation choice");
    let resume = completed.resume().expect("authenticated resume proof");

    assert_eq!(starts.load(Ordering::Relaxed), 3);
    assert!(resume.source_savepoint().is_some());
    assert!(resume.continuation().is_some());
    assert_eq!(completed.observations().len(), 2);
    assert_eq!(completed.observations()[1].virtual_time_ticks(), 2_100);
    assert_eq!(completed.branch_request_count(), 0);
    assert_eq!(
        completed.terminal().observation().stop(),
        &StopOutcome::Reached(StopCondition::NextChoice)
    );
}

#[test]
fn savepoint_capture_rejects_a_terminal_outcome_before_the_requested_deadline() {
    let checkpoint_directory = tempfile::TempDir::new().expect("checkpoint directory");
    let checkpoints = exact_checkpoint_store(&checkpoint_directory);
    let (request, node) = checkpoint_request();
    let request = request
        .with_discovery_stop(StopCondition::VirtualTimePicoseconds(2_000_000))
        .with_reached_stop_savepoint_capture(checkpoints);
    let (factory, evidence) =
        QemuObservedFreshAttemptLifecycleFactory::with_evidence(TerminalLifecycleFactory {
            node,
            fail_start: false,
            mode: TerminalLifecycleMode::Terminal,
        });
    let runner = QemuFreshExecutionRunner::new(factory, QemuFreshModeledDriver);

    let error = run_guarded_default_campaign_with_runner(request, runner, evidence)
        .expect_err("early terminal outcome must not become a successful savepoint");

    assert!(matches!(
        error,
        GuardedDefaultCampaignRunError::Invariant(
            GuardedDefaultCampaignInvariantError::SavepointStopNotReached
        )
    ));
    assert_eq!(
        std::fs::read_dir(checkpoint_directory.path())
            .expect("inspect checkpoint directory")
            .count(),
        0
    );
}

#[test]
fn savepoint_capture_rejects_mismatched_replay_evidence() {
    let checkpoint_directory = tempfile::TempDir::new().expect("checkpoint directory");
    let checkpoints = exact_checkpoint_store(&checkpoint_directory);
    let (request, node) = checkpoint_request();
    let request = request
        .with_discovery_stop(StopCondition::VirtualTimePicoseconds(2_000_000))
        .with_reached_stop_savepoint_capture(checkpoints);
    let starts = Arc::new(AtomicUsize::new(0));
    let (factory, evidence) =
        QemuObservedFreshAttemptLifecycleFactory::with_evidence(ReplayLifecycleFactory {
            node,
            starts: Arc::clone(&starts),
            replay_quantum_nanoseconds: 1_200_000,
        });
    let runner = QemuFreshExecutionRunner::new(factory, QemuFreshModeledDriver);

    let error = run_guarded_default_campaign_with_runner(request, runner, evidence)
        .expect_err("a different capture replay must fail closed");

    assert_eq!(starts.load(Ordering::Relaxed), 2);
    assert!(matches!(
        error,
        GuardedDefaultCampaignRunError::Invariant(
            GuardedDefaultCampaignInvariantError::SavepointEvidenceMismatch
        )
    ));
}

#[test]
fn savepoint_default_choice_preserves_the_requested_continuation_stop() {
    let marker = StopCondition::NamedBoundary(String::from("checkpoint-ready"));
    assert_eq!(default_choice_continuation_stop(true, &marker), marker);

    let virtual_time = StopCondition::VirtualTimePicoseconds(2_000_000);
    assert_eq!(
        default_choice_continuation_stop(true, &virtual_time),
        virtual_time
    );
    assert_eq!(
        default_choice_continuation_stop(false, &StopCondition::Terminal),
        StopCondition::NextChoice
    );
}

#[test]
fn explicit_execution_quanta_discovery_stops_at_the_absolute_coordinate() {
    let execution_quanta = 3;
    let quantum_nanoseconds = 11;
    let (request, node) = request();
    let request = request.with_discovery_stop(StopCondition::ExecutionQuanta(execution_quanta));
    let (factory, evidence) =
        QemuObservedFreshAttemptLifecycleFactory::with_evidence(TerminalLifecycleFactory {
            node,
            fail_start: false,
            mode: TerminalLifecycleMode::VirtualTime {
                quantum_nanoseconds,
            },
        });
    let runner = QemuFreshExecutionRunner::new(factory, QemuFreshModeledDriver);

    let completed = run_guarded_default_campaign_with_runner(request, runner, evidence)
        .expect("execution-quanta campaign should reach the requested coordinate");

    assert_eq!(completed.observations().len(), 1);
    assert_eq!(completed.branch_request_count(), 0);
    assert_eq!(completed.evidence().quanta(), execution_quanta);
    assert_eq!(
        completed.evidence().frontier().ticks,
        execution_quanta * quantum_nanoseconds
    );
    assert_eq!(
        completed.terminal().observation().stop(),
        &StopOutcome::Reached(StopCondition::ExecutionQuanta(execution_quanta))
    );
}

#[test]
fn explicit_combined_discovery_stops_at_the_first_reached_bound() {
    let virtual_time_picoseconds = 15;
    let execution_quanta = 3;
    let quantum_nanoseconds = 10;
    let stop = StopCondition::VirtualTimeOrExecutionQuanta {
        virtual_time_picoseconds,
        execution_quanta,
    };
    let (request, node) = request();
    let request = request.with_discovery_stop(stop.clone());
    let (factory, evidence) =
        QemuObservedFreshAttemptLifecycleFactory::with_evidence(TerminalLifecycleFactory {
            node,
            fail_start: false,
            mode: TerminalLifecycleMode::VirtualTime {
                quantum_nanoseconds,
            },
        });
    let runner = QemuFreshExecutionRunner::new(factory, QemuFreshModeledDriver);

    let completed = run_guarded_default_campaign_with_runner(request, runner, evidence)
        .expect("combined campaign should reach its virtual-time member first");

    assert_eq!(completed.observations().len(), 1);
    assert_eq!(completed.branch_request_count(), 0);
    assert_eq!(completed.evidence().quanta(), 2);
    assert_eq!(completed.evidence().frontier().ticks, 20);
    assert_eq!(
        completed.terminal().observation().stop(),
        &StopOutcome::Reached(stop)
    );
}

#[test]
fn terminal_discovery_selection_survives_gc_restart_and_replay() {
    let temp = tempfile::TempDir::new().expect("temporary campaign store");
    let blob_root = temp.path().join("blobs");
    let ref_root = temp.path().join("refs");
    let ledger_root = temp.path().join("ledger");
    let journal_root = temp.path().join("gc-journal");
    let store_node = StoreNodeId::new("guarded-campaign-run-directory").expect("store node");
    let graph_config = || StoreGraphConfig {
        root: store_node.clone(),
        admitted_kinds: campaign_object_kinds(),
        nodes: BTreeMap::from([(
            store_node.clone(),
            StoreNodeSpec::Directory {
                root: blob_root.clone(),
            },
        )]),
    };

    let (graph, admin) = StoreGraph::build_with_admin(graph_config()).expect("campaign graph");
    let graph = Arc::new(graph);
    let refs = Arc::new(DirectoryRefBackend::new(&ref_root));
    let (request, node) = selectable_request();
    let scenario = request.scenario.clone();
    let request = request.with_discovery_stop(StopCondition::Terminal);
    let starts = Arc::new(AtomicUsize::new(0));
    let completed = try_selectable_campaign_with_store(
        request,
        node,
        Arc::clone(&starts),
        graph.clone(),
        refs.clone(),
    )
    .expect("terminal discovery campaign");

    assert_eq!(starts.load(Ordering::Relaxed), 1);
    let campaign = completed.campaign().clone();
    let observation_id = completed.terminal().id();
    let selection_id = completed
        .terminal()
        .observation()
        .produced_selections()
        .iter()
        .next()
        .copied()
        .expect("terminal observation selection");
    let expected_configuration = completed.terminal_configuration().clone();
    let orphan_bytes = b"guarded-campaign-run-unreachable-after-terminal";
    let orphan =
        crucible_store::content_store::ContentId::for_bytes(ObjectKind::Trace, 1, orphan_bytes);
    graph
        .put_if_absent(orphan, &BlobHandle::from_bytes(orphan_bytes.to_vec()))
        .expect("publish GC control object");
    drop(completed);

    let repository = CampaignRepository::new(graph.clone(), refs.clone());
    let mut ledger = DirectoryAssignmentLedger::open(&ledger_root).expect("open assignment ledger");
    let prepared =
        plan_single_host_campaign_gc(&repository, refs.as_ref(), &mut ledger, None, None, &admin)
            .expect("plan campaign GC");
    assert!(
        prepared
            .candidates()
            .iter()
            .any(|candidate| candidate.id() == orphan)
    );
    assert!(
        prepared
            .candidates()
            .iter()
            .all(|candidate| candidate.id() != selection_id.content_id())
    );
    let planned_candidates =
        u64::try_from(prepared.candidates().len()).expect("planned candidate count");
    let (journal, _) = DirectoryCampaignGcJournal::create(&journal_root, &prepared)
        .expect("persist campaign GC plan");
    drop(journal);
    drop(ledger);
    drop(repository);
    drop(refs);
    drop(graph);
    drop(admin);

    let (graph, admin) =
        StoreGraph::build_with_admin(graph_config()).expect("reopen campaign graph");
    let graph = Arc::new(graph);
    let refs = Arc::new(DirectoryRefBackend::new(&ref_root));
    let repository = CampaignRepository::new(graph.clone(), refs.clone());
    let mut ledger =
        DirectoryAssignmentLedger::open(&ledger_root).expect("reopen assignment ledger");
    let mut journal =
        DirectoryCampaignGcJournal::open(&journal_root).expect("reopen campaign GC journal");
    let report = apply_single_host_campaign_gc(
        &mut journal,
        &repository,
        refs.as_ref(),
        &mut ledger,
        None,
        None,
        &admin,
    )
    .expect("apply campaign GC after restart");
    assert_eq!(report.candidates(), planned_candidates);
    assert!(!graph.contains(orphan).expect("orphan placement"));
    assert!(
        graph
            .contains(selection_id.content_id())
            .expect("selection placement")
    );
    drop(journal);
    drop(ledger);
    drop(repository);
    drop(refs);
    drop(graph);
    drop(admin);

    let (graph, _admin) =
        StoreGraph::build_with_admin(graph_config()).expect("reopen collected campaign graph");
    let graph = Arc::new(graph);
    let refs = Arc::new(DirectoryRefBackend::new(&ref_root));
    let repository = CampaignRepository::new(graph.clone(), refs.clone());
    let observation = repository
        .load_observation(observation_id)
        .expect("load terminal observation after GC");
    let head = repository
        .head(campaign.as_str())
        .expect("load campaign head after GC");
    let lineage = repository
        .load_lineage(head.snapshot().lineage())
        .expect("load campaign lineage after GC");
    let scenario_artifact = repository
        .load_scenario_artifact(lineage.scenario_content())
        .expect("load campaign scenario after GC");
    let authenticated_scenario = decode_crucible_scenario_artifact(&scenario_artifact)
        .expect("decode campaign scenario after GC");
    let configuration_artifact = repository
        .load_configuration_artifact(observation.child_content())
        .expect("load terminal configuration after GC");
    let store = CampaignExecutorStore::new(Arc::new(repository));
    let decoded = decode_crucible_configuration_artifact_with_selections(
        &authenticated_scenario,
        &scenario_artifact,
        &configuration_artifact,
        &store,
    )
    .expect("resolve terminal configuration after GC");
    assert_eq!(decoded, expected_configuration);

    let closure = GuardedCampaignReplayClosure::collect(&store, &scenario, &decoded.schedule)
        .expect("collect replay closure after GC");
    let (mut replay_request, replay_node) = selectable_request();
    replay_request.seed = Seed::from_u64(0x7265_706c_6179_6564);
    let replay_request = replay_request
        .with_initial_replay(decoded.schedule.clone(), Some(closure))
        .with_discovery_stop(StopCondition::Terminal);
    let replay_starts = Arc::new(AtomicUsize::new(0));
    let replayed = try_selectable_campaign_with_store(
        replay_request,
        replay_node,
        Arc::clone(&replay_starts),
        graph,
        refs,
    )
    .expect("replay terminal configuration after GC");
    assert_eq!(replay_starts.load(Ordering::Relaxed), 1);
    assert_eq!(replayed.terminal_configuration(), &expected_configuration);
}

#[test]
fn replay_closure_rejects_missing_extra_duplicate_and_tampered_records_before_start() {
    let (request, node) = selectable_request();
    let starts = Arc::new(AtomicUsize::new(0));
    let completed = run_selectable_campaign(request, node, starts);
    let schedule = completed.terminal_configuration().schedule.clone();
    let closure = completed.replay_closure().clone();
    let closure_bytes = closure
        .to_canonical_bytes()
        .expect("selected replay closure");

    let (mut missing_request, missing_node) = selectable_request();
    missing_request.initial_schedule = schedule.clone();
    let missing_starts = Arc::new(AtomicUsize::new(0));
    let missing =
        try_selectable_campaign(missing_request, missing_node, Arc::clone(&missing_starts))
            .expect_err("selected schedule without closure must fail");
    assert!(matches!(
        missing,
        GuardedDefaultCampaignRunError::ReplayClosure(
            GuardedCampaignReplayClosureError::Invalid { .. }
        )
    ));
    assert_eq!(missing_starts.load(Ordering::Relaxed), 0);

    let (extra_request, extra_node) = selectable_request();
    let extra_request = extra_request.with_initial_replay(Schedule::empty(), Some(closure));
    let extra_starts = Arc::new(AtomicUsize::new(0));
    let extra = try_selectable_campaign(extra_request, extra_node, Arc::clone(&extra_starts))
        .expect_err("unused closure selection must fail");
    assert!(matches!(
        extra,
        GuardedDefaultCampaignRunError::ReplayClosure(
            GuardedCampaignReplayClosureError::Invalid { .. }
        )
    ));
    assert_eq!(extra_starts.load(Ordering::Relaxed), 0);

    let wrong_selection = completed
        .replay_closure()
        .with_alternate_boolean_branch_selection()
        .expect("canonical closure with another legal branch selection");
    let (wrong_request, wrong_node) = selectable_request();
    let wrong_request = wrong_request.with_initial_replay(schedule, Some(wrong_selection));
    let wrong_starts = Arc::new(AtomicUsize::new(0));
    let wrong = try_selectable_campaign(wrong_request, wrong_node, Arc::clone(&wrong_starts))
        .expect_err("closure for another legal selection must fail exact replay");
    assert!(matches!(
        wrong,
        GuardedDefaultCampaignRunError::ReplayClosure(
            GuardedCampaignReplayClosureError::Invalid { .. }
        )
    ));
    assert_eq!(wrong_starts.load(Ordering::Relaxed), 0);

    let mut duplicate = Vec::from(&closure_bytes[..8]);
    duplicate.extend_from_slice(&2_u32.to_le_bytes());
    duplicate.extend_from_slice(&closure_bytes[12..]);
    duplicate.extend_from_slice(&closure_bytes[12..]);
    assert!(matches!(
        GuardedCampaignReplayClosure::from_canonical_bytes(&duplicate),
        Err(GuardedCampaignReplayClosureError::Invalid { .. })
    ));

    let mut tampered = closure_bytes;
    let domain_length = u32::from_le_bytes(
        tampered[12..16]
            .try_into()
            .expect("selected closure domain length"),
    );
    tampered[12..16].copy_from_slice(&domain_length.saturating_add(1).to_le_bytes());
    assert!(GuardedCampaignReplayClosure::from_canonical_bytes(&tampered).is_err());
}

#[test]
fn remote_resume_validator_reconstructs_exact_closure_and_rejects_bad_envelopes() {
    let (request, node) = selectable_request();
    let scenario = request.scenario.clone();
    let completed = run_selectable_campaign(request, node, Arc::new(AtomicUsize::new(0)));
    let configuration = completed.terminal_configuration().clone();
    let checkpoint = guarded_resume_checkpoint(
        &selectable_request().0,
        &configuration.schedule,
        VirtualTime { ticks: 7 },
    );
    let closure_bytes = completed
        .replay_closure()
        .to_canonical_bytes()
        .expect("selected replay closure");
    let envelope = crucible_control_api::ResumeReplayClosure::new(
        &scenario,
        &configuration.schedule,
        &checkpoint,
        GuardedCampaignReplayClosure::SCHEMA_VERSION,
        closure_bytes.clone(),
    )
    .expect("bounded remote replay envelope");

    validate_remote_resume_replay_closure(&scenario, &configuration, &checkpoint, &envelope)
        .expect("fresh daemon should reconstruct authenticated replay closure");
    validate_remote_resume_replay_closure(&scenario, &configuration, &checkpoint, &envelope)
        .expect("retry should reconstruct the same authenticated replay closure");

    let unknown_schema = crucible_control_api::ResumeReplayClosure::new(
        &scenario,
        &configuration.schedule,
        &checkpoint,
        99,
        closure_bytes.clone(),
    )
    .expect("bounded unknown-schema envelope");
    assert!(matches!(
        validate_remote_resume_replay_closure(
            &scenario,
            &configuration,
            &checkpoint,
            &unknown_schema,
        ),
        Err(GuardedCampaignReplayClosureError::UnsupportedSchema { .. })
    ));

    let mut tampered_bytes = closure_bytes.clone();
    if let Some(last) = tampered_bytes.last_mut() {
        *last ^= 1;
    }
    let tampered = crucible_control_api::ResumeReplayClosure::new(
        &scenario,
        &configuration.schedule,
        &checkpoint,
        GuardedCampaignReplayClosure::SCHEMA_VERSION,
        tampered_bytes,
    )
    .expect("bounded tampered envelope");
    assert!(
        validate_remote_resume_replay_closure(&scenario, &configuration, &checkpoint, &tampered,)
            .is_err()
    );

    let empty_configuration = Configuration::genesis(scenario.scenario_def());
    let empty_checkpoint = guarded_resume_checkpoint(
        &selectable_request().0,
        &Schedule::empty(),
        VirtualTime::default(),
    );
    let extra = crucible_control_api::ResumeReplayClosure::new(
        &scenario,
        &Schedule::empty(),
        &empty_checkpoint,
        GuardedCampaignReplayClosure::SCHEMA_VERSION,
        closure_bytes,
    )
    .expect("bounded extra-record envelope");
    assert!(
        validate_remote_resume_replay_closure(
            &scenario,
            &empty_configuration,
            &empty_checkpoint,
            &extra,
        )
        .is_err()
    );
}

#[test]
fn shared_owner_preserves_the_terminal_lifecycle_error_source() {
    let (request, node) = request();
    let (factory, evidence) =
        QemuObservedFreshAttemptLifecycleFactory::with_evidence(TerminalLifecycleFactory {
            node,
            fail_start: true,
            mode: TerminalLifecycleMode::Terminal,
        });
    let runner = QemuFreshExecutionRunner::new(factory, QemuFreshModeledDriver);

    let error = run_guarded_default_campaign_with_runner(request, runner, evidence)
        .expect_err("injected lifecycle failure must reach the daemon caller");
    assert!(matches!(
        &error,
        GuardedDefaultCampaignRunError::Supervisor(_)
    ));

    let mut source = Some(&error as &(dyn Error + 'static));
    let mut injected = None;
    while let Some(current) = source {
        if let Some(error) = current.downcast_ref::<io::Error>() {
            injected = Some((error.kind(), error.to_string()));
        }
        source = current.source();
    }

    assert_eq!(
        injected,
        Some((
            io::ErrorKind::Other,
            String::from("injected guarded lifecycle start failure"),
        ))
    );
}

fn request() -> (GuardedDefaultCampaignRunRequest, NodeId) {
    let node = NodeId {
        name: String::from("guarded-node"),
    };
    let world = World::from_nodes(vec![WorldNode {
        id: node.clone(),
        arch: NodeTemplate::DEFAULT_ARCH,
        memory_mib: 128,
        cmdline: String::from("guarded-default-run-test"),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 1 },
        },
        white_box: WhiteBoxPolicy::Disabled,
        smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
        kernel: None,
        root_image: None,
        initrd: None,
    }])
    .expect("guarded test world");
    let seed = Seed::from_u64(0x6c65_6761_6379_7275);
    let scenario =
        ScenarioDefForm::from_components(&world, &Plan::empty(), &Properties::empty(), seed)
            .expect("guarded test scenario");
    let host = LinuxQemuAttemptHostConfig::new(
        "/sys/fs/cgroup/crucible-guarded-test",
        "/tmp/crucible-guarded-test",
        "guarded-test",
        1,
        1,
        65_533,
        65_533,
        16,
        1_024,
        Duration::from_secs(1),
    )
    .expect("guarded host configuration");
    let resources = AttemptResourceLimits::new(1, 256 * 1024 * 1024, 1024 * 1024 * 1024, 10_000)
        .expect("guarded attempt resources");
    let lifecycle =
        ProductionVmLifecycleConfig::new("qemu", "plugin", "kernel", "root", "run-state");

    (
        GuardedDefaultCampaignRunRequest::new(
            scenario,
            seed,
            "guarded-engine-test",
            "guarded-qemu-test",
            lifecycle,
            host,
            resources,
        ),
        node,
    )
}

fn checkpoint_request() -> (GuardedDefaultCampaignRunRequest, NodeId) {
    // Derive the request from the same authenticated fixed fixture used by
    // checkpoint capture. This keeps the fake on the production closure
    // authentication path without exposing a source-parameterized test API.
    let fixture_directory = tempfile::TempDir::new().expect("checkpoint request fixture root");
    let fixture =
        crate::build_exact_ram_production_checkpoint_codec_fixture(fixture_directory.path())
            .expect("authenticated checkpoint request fixture");
    let scenario = fixture.source().clone();
    let seed = scenario.seed();
    let node = scenario
        .world()
        .vm_nodes()
        .first()
        .map(|node| node.id.clone())
        .expect("checkpoint request fixture has one VM node");
    let host = LinuxQemuAttemptHostConfig::new(
        "/sys/fs/cgroup/crucible-guarded-checkpoint-test",
        "/tmp/crucible-guarded-checkpoint-test",
        "guarded-checkpoint-test",
        1,
        1,
        65_532,
        65_532,
        16,
        1_024,
        Duration::from_secs(1),
    )
    .expect("guarded checkpoint host configuration");
    let resources = AttemptResourceLimits::new(1, 256 * 1024 * 1024, 1024 * 1024 * 1024, 10_000)
        .expect("guarded checkpoint resources");
    let lifecycle =
        ProductionVmLifecycleConfig::new("qemu", "plugin", "kernel", "root", "run-state");

    (
        GuardedDefaultCampaignRunRequest::new(
            scenario,
            seed,
            "guarded-checkpoint-engine-test",
            "guarded-checkpoint-qemu-test",
            lifecycle,
            host,
            resources,
        ),
        node,
    )
}

fn exact_checkpoint_store(directory: &tempfile::TempDir) -> Arc<ExactCheckpointStore> {
    let backend: Arc<dyn ImmutableBlobBackend> = Arc::new(DirectoryBlobBackend::new(
        "guarded-campaign-run-savepoint-tests",
        directory.path(),
    ));
    Arc::new(
        ExactCheckpointStore::new(backend, 1024 * 1024).expect("durable exact checkpoint store"),
    )
}

fn guarded_resume_checkpoint(
    request: &GuardedDefaultCampaignRunRequest,
    schedule: &Schedule,
    frontier: VirtualTime,
) -> Checkpoint {
    let configuration = Configuration {
        def: request.scenario.scenario_def(),
        schedule: schedule.clone(),
    };
    let parent = if schedule.is_empty() {
        None
    } else {
        Some(Configuration {
            def: configuration.def.clone(),
            schedule: schedule
                .prefix(schedule.len() - 1)
                .expect("guarded campaign resume parent schedule"),
        })
    };

    Checkpoint::from_recorded_configuration(
        &configuration,
        parent.as_ref(),
        frontier,
        BTreeMap::new(),
        CheckpointKind::Fat,
        BTreeMap::new(),
    )
    .expect("guarded campaign resume logical checkpoint")
}

fn selectable_request() -> (GuardedDefaultCampaignRunRequest, NodeId) {
    selectable_request_with_domain(
        ChoiceDomain::Boolean(BooleanDomain::new(1).expect("boolean domain")),
        ChoiceValue::Boolean(false),
    )
}

fn selectable_request_with_domain(
    domain: ChoiceDomain,
    default: ChoiceValue,
) -> (GuardedDefaultCampaignRunRequest, NodeId) {
    selectable_request_with_domain_and_assertion(domain, default, None)
}

fn selectable_request_with_domain_and_assertion(
    domain: ChoiceDomain,
    default: ChoiceValue,
    assertion: Option<AssertionDef>,
) -> (GuardedDefaultCampaignRunRequest, NodeId) {
    let node = NodeId {
        name: String::from("guarded-choice-node"),
    };
    let world = World::from_nodes(vec![WorldNode {
        id: node.clone(),
        arch: NodeTemplate::DEFAULT_ARCH,
        memory_mib: 128,
        cmdline: String::from("guarded-selectable-run-test"),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 1 },
        },
        white_box: WhiteBoxPolicy::Enabled,
        smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
        kernel: None,
        root_image: None,
        initrd: None,
    }])
    .expect("guarded selectable world");
    let declaration = SelectableDeclaration::new(
        "product.recovery",
        ChoiceSource::Guest {
            node: node.name.clone(),
            protocol_version: u32::from(crucible_qemu_protocol::SELECTABLE_PROTOCOL_VERSION),
        },
        domain,
        default,
        ChoiceClassContext::new(BTreeSet::new()).expect("choice class"),
        BTreeSet::from([String::from("recovery")]),
        true,
    )
    .expect("guarded selectable declaration");
    let selectables = ScenarioSelectables::new(
        &world,
        ScenarioSelectableLimits::new(4, 8, 16, 32).expect("selectable limits"),
        vec![declaration],
    )
    .expect("guarded scenario selectables");
    let seed = Seed::from_u64(0x7365_6c65_6374_6564);
    let properties = Properties::from_assertions_for_world(&world, assertion.into_iter().collect())
        .expect("guarded selectable properties");
    let scenario = ScenarioDefForm::from_components(&world, &Plan::empty(), &properties, seed)
        .expect("guarded selectable scenario")
        .with_selectables(selectables)
        .expect("attach guarded selectables");
    let host = LinuxQemuAttemptHostConfig::new(
        "/sys/fs/cgroup/crucible-guarded-selectable-test",
        "/tmp/crucible-guarded-selectable-test",
        "guarded-selectable-test",
        1,
        1,
        65_531,
        65_531,
        16,
        1_024,
        Duration::from_secs(1),
    )
    .expect("guarded selectable host configuration");
    let resources = AttemptResourceLimits::new(1, 256 * 1024 * 1024, 1024 * 1024 * 1024, 10_000)
        .expect("guarded selectable resources");
    let lifecycle =
        ProductionVmLifecycleConfig::new("qemu", "plugin", "kernel", "root", "run-state");

    (
        GuardedDefaultCampaignRunRequest::new(
            scenario,
            seed,
            "guarded-selectable-engine-test",
            "guarded-selectable-qemu-test",
            lifecycle,
            host,
            resources,
        ),
        node,
    )
}

fn campaign_object_kinds() -> BTreeSet<ObjectKind> {
    BTreeSet::from([
        ObjectKind::CampaignFact,
        ObjectKind::CampaignSnapshot,
        ObjectKind::MerkleNode,
        ObjectKind::Scenario,
        ObjectKind::Configuration,
        ObjectKind::Policy,
        ObjectKind::ExactManifest,
        ObjectKind::RamExtent,
        ObjectKind::DiskExtent,
        ObjectKind::DeviceState,
        ObjectKind::Observation,
        ObjectKind::Finding,
        ObjectKind::Projection,
        ObjectKind::Trace,
    ])
}

fn pending_guest_request(node: NodeId) -> crucible_qemu_host::QemuNodeSelectablePendingRequest {
    let request = SelectionRequest::new(9, "product.recovery", "routing-epoch-7", None, 256)
        .expect("guest selection request");
    crucible_qemu_host::QemuNodeSelectablePendingRequest::from_test_parts(
        node,
        SelectablePlanPendingRequest::new(request, 41, (41) * 50, 0, 0x1000),
    )
}

fn run_selectable_campaign(
    request: GuardedDefaultCampaignRunRequest,
    node: NodeId,
    starts: Arc<AtomicUsize>,
) -> GuardedDefaultCampaignRun {
    try_selectable_campaign(request, node, starts)
        .expect("guarded selectable campaign should complete")
}

fn try_selectable_campaign(
    request: GuardedDefaultCampaignRunRequest,
    node: NodeId,
    starts: Arc<AtomicUsize>,
) -> Result<GuardedDefaultCampaignRun, TestGuardedDefaultCampaignRunError> {
    let (factory, evidence) =
        QemuObservedFreshAttemptLifecycleFactory::with_evidence(SelectableLifecycleFactory {
            node,
            starts,
            terminal_failure: None,
        });
    let runner = QemuFreshExecutionRunner::new(factory, QemuFreshModeledDriver);
    run_guarded_default_campaign_with_runner(request, runner, evidence)
}

fn try_selectable_campaign_with_store(
    request: GuardedDefaultCampaignRunRequest,
    node: NodeId,
    starts: Arc<AtomicUsize>,
    blobs: Arc<dyn ImmutableBlobBackend>,
    refs: Arc<dyn MutableRefBackend>,
) -> Result<GuardedDefaultCampaignRun, TestGuardedDefaultCampaignRunError> {
    let (factory, evidence) =
        QemuObservedFreshAttemptLifecycleFactory::with_evidence(SelectableLifecycleFactory {
            node,
            starts,
            terminal_failure: None,
        });
    let runner = QemuFreshExecutionRunner::new(factory, QemuFreshModeledDriver);
    run_guarded_default_campaign_with_store(request, runner, evidence, blobs, refs)
}

struct TwoStageSelectableLifecycle {
    node: NodeId,
    event_log: EventLog,
    stage: u8,
    selection_pending: bool,
    frontier: VirtualTime,
    completed_quanta: u64,
    terminal_driven: bool,
}

impl TwoStageSelectableLifecycle {
    fn stage_request(&self) -> Option<crucible_qemu_host::QemuNodeSelectablePendingRequest> {
        let (request_id, name, site, tick) = match self.stage {
            0 => (1, "product.stage1", "stage1-epoch", 10),
            1 => (2, "product.stage2", "stage2-epoch", 20),
            _ => return None,
        };
        let request = SelectionRequest::new(request_id, name, site, None, 256)
            .expect("two-stage selection request");
        Some(
            crucible_qemu_host::QemuNodeSelectablePendingRequest::from_test_parts(
                self.node.clone(),
                SelectablePlanPendingRequest::new(request, tick, tick * 50, 0, 0x1000),
            ),
        )
    }
}

impl QemuFreshAttemptLifecycleOwner for TwoStageSelectableLifecycle {
    fn enable_signal_fault_campaign_promotion(&mut self) {}

    fn set_attempt_stop_frontier(
        &mut self,
        _frontier: Option<crucible_engine::VirtualTime>,
    ) -> Result<(), SchedulerError> {
        Ok(())
    }

    fn drive_quantum(&mut self, request: QuantumRequest) -> Result<QuantumOutcome, SchedulerError> {
        self.completed_quanta = self.completed_quanta.saturating_add(1);
        self.frontier = VirtualTime {
            ticks: self.completed_quanta * 10,
        };
        if self.stage < 2 {
            self.selection_pending = true;
        } else {
            self.terminal_driven = true;
        }
        let append = self
            .event_log
            .append_observable_events([ObservableEvent::guest_marker(
                Icount {
                    retired: self.frontier.ticks,
                },
                self.node.clone(),
                MarkerId::from_name(format!("two-stage-q{}", self.completed_quanta)),
            )])?;
        Ok(QuantumOutcome {
            configuration: request.configuration,
            frontier: self.frontier,
            advanced_node: None,
            resolved_events: Vec::new(),
            decisions: Vec::new(),
            discovered_choices: Vec::new(),
            event_log_entries: append.entries,
            event_log_segment_bytes: append.segment_bytes,
            event_log_segment_text: append.segment_text,
            event_log_segment_hash: append.segment_hash,
            event_log_offset: append.offset,
            scheduler_quiescence: None,
        })
    }

    fn completed_quanta(&self) -> u64 {
        self.completed_quanta
    }

    fn terminal_verdict_for_stop(&mut self) -> Option<QuantumTerminalVerdict> {
        self.terminal_driven
            .then_some(QuantumTerminalVerdict::Passed)
    }

    fn prepare_terminal_checkpoint(
        &mut self,
        _cause: crucible_engine::CheckpointTerminalCause,
    ) -> Result<(), SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("two-stage fixture has no terminal checkpoint"),
        })
    }

    fn exact_checkpoint_ready(&mut self) -> Result<bool, SchedulerError> {
        Ok(false)
    }

    fn drain_pending_selectable_requests(
        &mut self,
    ) -> Result<Vec<crucible_qemu_host::QemuNodeSelectablePendingRequest>, SchedulerError> {
        if !self.selection_pending {
            return Ok(Vec::new());
        }
        self.selection_pending = false;
        Ok(self.stage_request().into_iter().collect())
    }

    fn apply_selectable_reply(
        &mut self,
        _parent: &crucible_engine::Configuration,
        _decision: crucible_engine::SelectionDecision,
        _selected: &crucible_engine::Configuration,
        _pending: &crucible_qemu_host::QemuNodeSelectablePendingRequest,
        reply: &crucible_qemu_protocol::SelectionReply,
    ) -> Result<Vec<crucible_engine::SchedulerEventLogEntry>, SchedulerError> {
        if reply.selected_value().is_none() {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("two-stage fixture received empty selection reply"),
            });
        }
        self.stage = self.stage.saturating_add(1);
        Ok(Vec::new())
    }

    fn capture_attempt_checkpoint(
        &mut self,
        _context: &AttemptExecutionContext,
    ) -> Result<CapturedAttemptCheckpoint, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("two-stage fixture has no checkpoint authority"),
        })
    }

    fn replay_launch_profiles(
        &self,
    ) -> Result<Vec<crate::ProductionVmNodeReplayLaunchProfile>, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("two-stage fixture has no replay launch profiles"),
        })
    }

    fn fault_evidence_snapshot(&self) -> Result<ProductionFaultEvidenceSnapshot, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("two-stage fixture has no fault evidence"),
        })
    }

    fn pending_network_output_count(&self) -> usize {
        0
    }

    fn sample_fingerprint(&mut self, node: NodeId) -> Result<FingerprintSample, SchedulerError> {
        assert_eq!(node, self.node);
        Ok(FingerprintSample {
            node,
            at: self.frontier,
            fingerprint: ExecutionFingerprint {
                hash: ContentHash::from_bytes(b"two-stage-selectable-fingerprint"),
            },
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

struct TwoStageSelectableLifecycleFactory {
    node: NodeId,
    starts: Arc<AtomicUsize>,
}

impl QemuFreshAttemptLifecycleFactory for TwoStageSelectableLifecycleFactory {
    type Lifecycle = TwoStageSelectableLifecycle;
    type Error = io::Error;

    fn start_fresh_lifecycle(
        &mut self,
        _scenario: &ScenarioDef,
        _source: &ScenarioDefForm,
        _start: &Configuration,
        _signal_fault_replay: &crucible_engine::SignalFaultCampaignReplayPlan,
        _context: &AttemptExecutionContext,
    ) -> Result<Self::Lifecycle, AttemptWorkerFailure<Self::Error>> {
        self.starts.fetch_add(1, Ordering::Relaxed);
        Ok(TwoStageSelectableLifecycle {
            node: self.node.clone(),
            event_log: EventLog::new(),
            stage: 0,
            selection_pending: false,
            frontier: VirtualTime::default(),
            completed_quanta: 0,
            terminal_driven: false,
        })
    }
}

fn two_stage_selectable_request() -> (GuardedDefaultCampaignRunRequest, NodeId) {
    let node = NodeId {
        name: String::from("guarded-two-stage-node"),
    };
    let world = World::from_nodes(vec![WorldNode {
        id: node.clone(),
        arch: NodeTemplate::DEFAULT_ARCH,
        memory_mib: 128,
        cmdline: String::from("guarded-two-stage-test"),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 1 },
        },
        white_box: WhiteBoxPolicy::Enabled,
        smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
        kernel: None,
        root_image: None,
        initrd: None,
    }])
    .expect("two-stage world");
    let stage1_domain = ChoiceDomain::Integer(
        IntegerDomain::new(
            1,
            IntegerRepresentation::Unsigned64,
            IntegerValue::Unsigned(0),
            IntegerValue::Unsigned(2),
            1,
            None,
            ExactRational::new(1, 1).expect("unit scale"),
            Vec::new(),
        )
        .expect("stage1 integer domain"),
    );
    let stage2_domain =
        ChoiceDomain::Boolean(BooleanDomain::new(1).expect("stage2 boolean domain"));
    let stage1 = SelectableDeclaration::new(
        "product.stage1",
        ChoiceSource::Guest {
            node: node.name.clone(),
            protocol_version: u32::from(crucible_qemu_protocol::SELECTABLE_PROTOCOL_VERSION),
        },
        stage1_domain,
        ChoiceValue::Integer(IntegerValue::Unsigned(0)),
        ChoiceClassContext::new(BTreeSet::new()).expect("stage1 class"),
        BTreeSet::from([String::from("stage1")]),
        true,
    )
    .expect("stage1 declaration");
    let stage2 = SelectableDeclaration::new(
        "product.stage2",
        ChoiceSource::Guest {
            node: node.name.clone(),
            protocol_version: u32::from(crucible_qemu_protocol::SELECTABLE_PROTOCOL_VERSION),
        },
        stage2_domain,
        ChoiceValue::Boolean(false),
        ChoiceClassContext::new(BTreeSet::new()).expect("stage2 class"),
        BTreeSet::from([String::from("stage2")]),
        true,
    )
    .expect("stage2 declaration");
    let selectables = ScenarioSelectables::new(
        &world,
        ScenarioSelectableLimits::new(4, 8, 16, 32).expect("two-stage limits"),
        vec![stage1, stage2],
    )
    .expect("two-stage selectables");
    let seed = Seed::from_u64(0x7477_6f5f_7374_6167);
    let scenario =
        ScenarioDefForm::from_components(&world, &Plan::empty(), &Properties::empty(), seed)
            .expect("two-stage scenario")
            .with_selectables(selectables)
            .expect("attach two-stage selectables");
    let host = LinuxQemuAttemptHostConfig::new(
        "/sys/fs/cgroup/crucible-two-stage-test",
        "/tmp/crucible-two-stage-test",
        "two-stage-test",
        1,
        1,
        65_531,
        65_531,
        16,
        1_024,
        Duration::from_secs(1),
    )
    .expect("two-stage host");
    let resources = AttemptResourceLimits::new(1, 256 * 1024 * 1024, 1024 * 1024 * 1024, 10_000)
        .expect("two-stage resources");
    let lifecycle =
        ProductionVmLifecycleConfig::new("qemu", "plugin", "kernel", "root", "run-state");

    (
        GuardedDefaultCampaignRunRequest::new(
            scenario,
            seed,
            "two-stage-engine-test",
            "two-stage-qemu-test",
            lifecycle,
            host,
            resources,
        ),
        node,
    )
}

fn run_two_stage_campaign(
    request: GuardedDefaultCampaignRunRequest,
    node: NodeId,
) -> GuardedDefaultCampaignRun {
    let starts = Arc::new(AtomicUsize::new(0));
    let (factory, evidence) = QemuObservedFreshAttemptLifecycleFactory::with_evidence(
        TwoStageSelectableLifecycleFactory { node, starts },
    );
    let runner = QemuFreshExecutionRunner::new(factory, QemuFreshModeledDriver);
    run_guarded_default_campaign_with_runner(request, runner, evidence)
        .expect("two-stage guarded campaign should complete")
}

fn stage1_choice_index(configuration: &Configuration) -> Option<u64> {
    let first = configuration.schedule.decisions().first()?;
    let Decision::Selection(decision) = first else {
        return None;
    };
    let decoded = decision.selection().ok()?;
    let ChoiceValue::Integer(IntegerValue::Unsigned(value)) = decoded.value() else {
        return None;
    };
    Some(*value)
}

fn selection_depth(configuration: &Configuration) -> usize {
    configuration
        .schedule
        .decisions()
        .iter()
        .filter(|decision| matches!(decision, Decision::Selection(_)))
        .count()
}

struct ScriptedFormalOracleEvaluator {
    mode: crucible_session::FormalOracleMode,
    dedup_mode: crucible_campaign::AbstractDedupMode,
    violating_stage1_branches: BTreeSet<u64>,
    resets: Arc<AtomicUsize>,
}

impl ScriptedFormalOracleEvaluator {
    fn new(
        mode: crucible_session::FormalOracleMode,
        dedup_mode: crucible_campaign::AbstractDedupMode,
        violating_stage1_branches: BTreeSet<u64>,
    ) -> Self {
        Self {
            mode,
            dedup_mode,
            violating_stage1_branches,
            resets: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl GuardedCampaignFormalOracleEvaluator for ScriptedFormalOracleEvaluator {
    fn lineage_pin(&self) -> Option<crucible_campaign::FormalOracleLineagePin> {
        crucible_campaign::FormalOracleLineagePin::new(
            "blake3:scripted-formal-oracle-test",
            vec![crucible_campaign::ChannelRequirement::channel_only(
                crucible_campaign::TraceChannel::GUEST_MARKERS,
            )],
            self.dedup_mode,
        )
        .ok()
    }

    fn mode(&self) -> crucible_session::FormalOracleMode {
        self.mode
    }

    fn dedup_mode(&self) -> crucible_campaign::AbstractDedupMode {
        self.dedup_mode
    }

    fn clear_trace_sink(&self) {
        self.resets.fetch_add(1, Ordering::Relaxed);
    }

    fn evaluate_attempt(
        &self,
        configuration: &Configuration,
        quantum_index: u64,
    ) -> Result<GuardedCampaignFormalOracleOutcome, GuardedCampaignFormalOracleError> {
        let depth = selection_depth(configuration);
        let branch = stage1_choice_index(configuration);
        let guidance = match (depth, branch) {
            (0, _) => crucible_campaign::OracleGuidance {
                abstract_state_key: String::from("stage=root"),
                transition_kind: String::from("init"),
                margins: BTreeMap::from([(String::from("bdp_headroom"), 1_000)]),
                fork_interest: crucible_campaign::ForkInterest {
                    priority: 100,
                    tags: vec![String::from("root")],
                    recommended_anchor: false,
                },
                causally_relevant_seqs: vec![0],
                suggested_choices: Vec::new(),
            },
            // Branch 1 is close to an invariant cliff (`margin = 2`, high fork priority).
            (1, Some(1)) => crucible_campaign::OracleGuidance {
                abstract_state_key: String::from("stage=d1|state=cliff"),
                transition_kind: String::from("enter_cliff"),
                margins: BTreeMap::from([(String::from("bdp_headroom"), 2)]),
                fork_interest: crucible_campaign::ForkInterest {
                    priority: 950,
                    tags: vec![String::from("near_bdp_cliff")],
                    recommended_anchor: true,
                },
                causally_relevant_seqs: vec![0, 1],
                suggested_choices: Vec::new(),
            },
            // Branches 0 and 2 both collapse to the same idle abstract state key!
            (1, Some(0 | 2)) => crucible_campaign::OracleGuidance {
                abstract_state_key: String::from("stage=d1|state=idle"),
                transition_kind: String::from("idle_wait"),
                margins: BTreeMap::from([(String::from("bdp_headroom"), 5_000)]),
                fork_interest: crucible_campaign::ForkInterest {
                    priority: 10,
                    tags: vec![String::from("idle")],
                    recommended_anchor: false,
                },
                causally_relevant_seqs: vec![0, 1],
                suggested_choices: Vec::new(),
            },
            _ => crucible_campaign::OracleGuidance {
                abstract_state_key: format!("stage=d{depth}|branch={branch:?}"),
                transition_kind: String::from("leaf"),
                margins: BTreeMap::from([(String::from("bdp_headroom"), 500)]),
                fork_interest: crucible_campaign::ForkInterest {
                    priority: 50,
                    tags: Vec::new(),
                    recommended_anchor: false,
                },
                causally_relevant_seqs: vec![0, 1, 2],
                suggested_choices: Vec::new(),
            },
        };

        let mut violations = Vec::new();
        if depth == 1
            && let Some(b) = branch
            && self.violating_stage1_branches.contains(&b)
        {
            violations.push(crucible_session::FormalOracleViolation {
                oracle_id: String::from("test/scripted-workload-oracle"),
                oracle_digest: String::from("blake3:scripted-formal-oracle-test"),
                quantum_index,
                step_index: 1,
                machine: String::from("scripted"),
                invariant: String::from("bdp_safety_bound"),
                failed_guard: format!("branch_{b}_breached_bound"),
                reason: format!("branch {b} violated bdp_safety_bound"),
                causal_event_seqs: vec![0, 1],
                state: serde_json::json!({ "branch": b }),
            });
        }

        Ok(GuardedCampaignFormalOracleOutcome {
            evaluated_events: depth + 1,
            guidance: Some(guidance),
            violations,
        })
    }
}

#[test]
fn formal_guided_exploration_prioritizes_cliff_over_idle_and_soft_dedup_never_prunes() {
    for strategy in [
        GuardedCampaignExplorationStrategy::CoverageGuided,
        GuardedCampaignExplorationStrategy::BreadthFirst,
    ] {
        let (request, node) = two_stage_selectable_request();
        let exploration =
            GuardedCampaignExploration::new(16, None, false, strategy).expect("guided exploration");
        let evaluator = Arc::new(ScriptedFormalOracleEvaluator::new(
            crucible_session::FormalOracleMode::Observe,
            crucible_campaign::AbstractDedupMode::Soft,
            BTreeSet::new(),
        ));
        let request = request
            .with_exploration(exploration)
            .with_formal_oracle_evaluator(evaluator);

        let completed = run_two_stage_campaign(request, node);

        // 1 root + 3 depth-1 + 6 depth-2 = 10 states; Soft dedup must never prune any concrete state.
        assert_eq!(completed.observations().len(), 10);
        assert_eq!(
            completed.exploration_completion(),
            Some(GuardedCampaignExplorationCompletion::Exhausted)
        );
        assert!(
            completed
                .observations()
                .iter()
                .all(|obs| obs.formal_guidance().is_some()),
            "every observation must retain its captured formal guidance snapshot"
        );

        // Inspect the order in which depth-2 children were expanded:
        // Branch 1 (cliff) must be expanded strictly before Branch 0 (novel idle),
        // which must be expanded strictly before Branch 2 (revisited idle under soft dedup).
        let depth2_parent_branches: Vec<u64> = completed
            .observations()
            .iter()
            .filter(|obs| selection_depth(obs.configuration()) == 2)
            .filter_map(|obs| stage1_choice_index(obs.configuration()))
            .collect();
        assert_eq!(depth2_parent_branches.len(), 6);
        let first_cliff = depth2_parent_branches
            .iter()
            .position(|&b| b == 1)
            .expect("cliff branch must be expanded");
        let first_novel_idle = depth2_parent_branches
            .iter()
            .position(|&b| b == 0)
            .expect("novel idle branch must be expanded");
        let first_revisited_idle = depth2_parent_branches
            .iter()
            .position(|&b| b == 2)
            .expect("revisited idle branch must still be expanded under soft dedup");
        assert!(
            first_cliff < first_novel_idle,
            "cliff branch must be expanded before idle branch for {strategy:?}: {depth2_parent_branches:?}"
        );
        assert!(
            first_novel_idle < first_revisited_idle,
            "novel idle branch must be expanded before revisited idle branch under soft dedup for {strategy:?}: {depth2_parent_branches:?}"
        );
    }
}

#[test]
fn formal_guided_exploration_hard_dedup_skips_expanding_revisited_abstract_states() {
    for strategy in [
        GuardedCampaignExplorationStrategy::CoverageGuided,
        GuardedCampaignExplorationStrategy::BreadthFirst,
    ] {
        let (request, node) = two_stage_selectable_request();
        let exploration = GuardedCampaignExploration::new(16, None, false, strategy)
            .expect("hard-dedup exploration");
        let evaluator = Arc::new(ScriptedFormalOracleEvaluator::new(
            crucible_session::FormalOracleMode::Observe,
            crucible_campaign::AbstractDedupMode::Hard,
            BTreeSet::new(),
        ));
        let request = request
            .with_exploration(exploration)
            .with_formal_oracle_evaluator(evaluator);

        let completed = run_two_stage_campaign(request, node);

        // Branch 2 revisits `stage=d1|state=idle`, so hard dedup skips expanding its depth-2 subtree:
        // 1 root + 3 depth-1 + 4 depth-2 (branches 0 & 1 only) = 8 observations, 3 branch acceptances.
        assert_eq!(completed.observations().len(), 8);
        assert_eq!(completed.branch_acceptances().len(), 3);
        assert_eq!(
            completed.exploration_completion(),
            Some(GuardedCampaignExplorationCompletion::Exhausted)
        );

        let depth2_parent_branches: Vec<u64> = completed
            .observations()
            .iter()
            .filter(|obs| selection_depth(obs.configuration()) == 2)
            .filter_map(|obs| stage1_choice_index(obs.configuration()))
            .collect();
        assert_eq!(depth2_parent_branches.len(), 4);
        assert!(
            !depth2_parent_branches.contains(&2),
            "hard dedup must skip expanding revisited branch 2 for {strategy:?}: {depth2_parent_branches:?}"
        );
        assert_eq!(
            depth2_parent_branches[0], 1,
            "cliff branch 1 must still expand first under hard dedup for {strategy:?}: {depth2_parent_branches:?}"
        );
    }
}

#[test]
fn formal_oracle_violations_honor_oracle_mode_and_on_violation_stop_vs_collect() {
    let violating = BTreeSet::from([0_u64, 1_u64]);

    // 1. FailClosed + stop_on_finding = true stops at the first violating observation.
    let (stop_req, stop_node) = two_stage_selectable_request();
    let stop_exploration = GuardedCampaignExploration::new(
        16,
        None,
        true,
        GuardedCampaignExplorationStrategy::CoverageGuided,
    )
    .expect("stop exploration");
    let stop_run = run_two_stage_campaign(
        stop_req
            .with_exploration(stop_exploration)
            .with_formal_oracle_evaluator(Arc::new(ScriptedFormalOracleEvaluator::new(
                crucible_session::FormalOracleMode::FailClosed,
                crucible_campaign::AbstractDedupMode::Soft,
                violating.clone(),
            ))),
        stop_node,
    );
    assert_eq!(
        stop_run.exploration_completion(),
        Some(GuardedCampaignExplorationCompletion::Finding)
    );
    let stop_violation_obs: Vec<_> = stop_run
        .observations()
        .iter()
        .filter(|obs| !obs.formal_oracle_violations().is_empty())
        .collect();
    assert_eq!(stop_violation_obs.len(), 1);
    assert_eq!(
        stop_violation_obs[0].formal_oracle_violations()[0].invariant,
        "bdp_safety_bound"
    );

    // 2. FailClosed + stop_on_finding = false (`collect`) collects both violating observations.
    let (collect_req, collect_node) = two_stage_selectable_request();
    let collect_exploration = GuardedCampaignExploration::new(
        16,
        None,
        false,
        GuardedCampaignExplorationStrategy::CoverageGuided,
    )
    .expect("collect exploration");
    let collect_run = run_two_stage_campaign(
        collect_req
            .with_exploration(collect_exploration)
            .with_formal_oracle_evaluator(Arc::new(ScriptedFormalOracleEvaluator::new(
                crucible_session::FormalOracleMode::FailClosed,
                crucible_campaign::AbstractDedupMode::Soft,
                violating.clone(),
            ))),
        collect_node,
    );
    assert_eq!(
        collect_run.exploration_completion(),
        Some(GuardedCampaignExplorationCompletion::Exhausted)
    );
    let collect_violation_obs: Vec<_> = collect_run
        .observations()
        .iter()
        .filter(|obs| !obs.formal_oracle_violations().is_empty())
        .collect();
    assert_eq!(collect_violation_obs.len(), 2);

    // 3. Observe + stop_on_finding = true records violations without halting early.
    let (observe_req, observe_node) = two_stage_selectable_request();
    let observe_exploration = GuardedCampaignExploration::new(
        16,
        None,
        true,
        GuardedCampaignExplorationStrategy::CoverageGuided,
    )
    .expect("observe exploration");
    let observe_run = run_two_stage_campaign(
        observe_req
            .with_exploration(observe_exploration)
            .with_formal_oracle_evaluator(Arc::new(ScriptedFormalOracleEvaluator::new(
                crucible_session::FormalOracleMode::Observe,
                crucible_campaign::AbstractDedupMode::Soft,
                violating,
            ))),
        observe_node,
    );
    assert_eq!(
        observe_run.exploration_completion(),
        Some(GuardedCampaignExplorationCompletion::Exhausted)
    );
    let observe_violation_obs: Vec<_> = observe_run
        .observations()
        .iter()
        .filter(|obs| !obs.formal_oracle_violations().is_empty())
        .collect();
    assert_eq!(observe_violation_obs.len(), 2);
}

#[test]
fn unguided_exploration_is_bit_identical_without_formal_oracle() {
    for strategy in [
        GuardedCampaignExplorationStrategy::CoverageGuided,
        GuardedCampaignExplorationStrategy::BreadthFirst,
    ] {
        let (req_a, node_a) = two_stage_selectable_request();
        let (req_b, node_b) = two_stage_selectable_request();
        let exploration = GuardedCampaignExploration::new(16, None, false, strategy)
            .expect("unguided exploration");
        let run_a = run_two_stage_campaign(req_a.with_exploration(exploration), node_a);
        let run_b = run_two_stage_campaign(req_b.with_exploration(exploration), node_b);

        assert_eq!(run_a.final_snapshot(), run_b.final_snapshot());
        assert_eq!(run_a.branch_acceptances(), run_b.branch_acceptances());
        let ids_a: Vec<_> = run_a.observations().iter().map(|o| o.id()).collect();
        let ids_b: Vec<_> = run_b.observations().iter().map(|o| o.id()).collect();
        assert_eq!(ids_a, ids_b);
        assert!(
            run_a
                .observations()
                .iter()
                .all(|o| o.formal_guidance().is_none() && o.formal_oracle_violations().is_empty())
        );
    }
}
