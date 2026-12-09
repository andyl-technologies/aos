//! Shared fake lifecycles and assertion helpers for QEMU campaign driver tests.

use super::*;

pub(super) fn accepted_step(
    configuration: &crucible_engine::Configuration,
    decision: crucible_engine::Decision,
) -> crucible_engine::Configuration {
    match crucible_engine::try_step(configuration, decision) {
        Ok(configuration) => configuration,
        Err(error) => panic!("test configuration step should be accepted: {error}"),
    }
}

pub(super) fn prepared_semantic_observation(
    product: AttemptExecutionProduct,
) -> ObservationCandidate {
    let AttemptExecutionProduct::PreparedSemantic(result) = product else {
        panic!("modeled driver must return a prepared semantic result")
    };
    result.into_parts().0
}

pub(super) fn evaluate_test_measurements(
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

pub(super) struct FakeLifecycle {
    pub(super) outcomes: VecDeque<Result<QuantumOutcome, SchedulerError>>,
    pub(super) terminal: Option<QuantumTerminalVerdict>,
    pub(super) initial_quanta: u64,
    pub(super) drives: u64,
}

pub(super) struct RestoredFrontierLifecycle {
    pub(super) expected_first: Configuration,
    pub(super) next: Option<QuantumOutcome>,
    pub(super) completed_quanta: u64,
    pub(super) observed_first: Option<Configuration>,
}

pub(super) struct TerminalCrossingLifecycle {
    pub(super) configuration: Configuration,
    pub(super) attempt_stop_frontier: Option<VirtualTime>,
    pub(super) completed_quanta: u64,
    pub(super) terminal: bool,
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

pub(super) struct PendingSelectableLifecycle {
    pub(super) frontier: crucible_engine::Configuration,
    pub(super) outcomes: VecDeque<QuantumOutcome>,
    pub(super) completed_coordinates: VecDeque<u64>,
    pub(super) pending: VecDeque<Vec<crucible_qemu_host::QemuNodeSelectablePendingRequest>>,
    pub(super) active_pending: Vec<crucible_qemu_host::QemuNodeSelectablePendingRequest>,
    pub(super) reply_entries: VecDeque<Vec<crucible_engine::SchedulerEventLogEntry>>,
    pub(super) replies: Vec<crucible_qemu_protocol::SelectionReply>,
    pub(super) completed_quanta: u64,
    pub(super) drives: u64,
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

pub(super) fn expect_observation(
    outcome: QemuFreshDriveOutcome<QemuFreshPendingObservation>,
) -> QemuFreshPendingObservation {
    match outcome {
        QemuFreshDriveOutcome::Observation(pending) => pending,
        QemuFreshDriveOutcome::CheckpointRequested(_) => {
            panic!("modeled observation fixture unexpectedly requested a checkpoint")
        }
    }
}

pub(super) struct HeldHostStopSelectableLifecycle {
    pub(super) frontier: crucible_engine::Configuration,
    pub(super) outcomes: VecDeque<QuantumOutcome>,
    pub(super) completed_coordinates: VecDeque<u64>,
    pub(super) pending: VecDeque<Vec<crucible_qemu_host::QemuNodeSelectablePendingRequest>>,
    pub(super) active_pending: Vec<crucible_qemu_host::QemuNodeSelectablePendingRequest>,
    pub(super) held_host_stop: bool,
    pub(super) replies: Vec<crucible_qemu_protocol::SelectionReply>,
    pub(super) completed_quanta: u64,
    pub(super) drives: u64,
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

pub(super) struct TimeLimitQuiescentLifecycle {
    pub(super) configuration: Configuration,
    pub(super) limit_ticks: u64,
    pub(super) frontier_ticks: u64,
    pub(super) completed_quanta: u64,
    pub(super) drives: u64,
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

impl FakeLifecycle {
    pub(super) fn idle(initial_quanta: u64) -> Self {
        Self {
            outcomes: VecDeque::new(),
            terminal: None,
            initial_quanta,
            drives: 0,
        }
    }
}
