//! Shared guard, resource factory, and fake fresh-lifecycle doubles for lifecycle tests.

use super::*;

pub(super) fn accepted_step(configuration: &Configuration, decision: Decision) -> Configuration {
    match try_step(configuration, decision) {
        Ok(configuration) => configuration,
        Err(error) => panic!("test configuration step should be accepted: {error}"),
    }
}

#[derive(Debug)]
pub(super) struct OversizedFailure<E> {
    pub(super) source: E,
}

impl<E: fmt::Display> fmt::Display for OversizedFailure<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} trailing=", self.source)?;
        for _ in 0..10_000 {
            formatter.write_str("x")?;
        }
        Ok(())
    }
}

impl<E: Error + 'static> Error for OversizedFailure<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.source)
    }
}

#[derive(Default)]
pub(super) struct GuardCounters {
    pub(super) begins: AtomicUsize,
    pub(super) checks: AtomicUsize,
    pub(super) charges: AtomicUsize,
    pub(super) finishes: AtomicUsize,
    pub(super) quarantines: AtomicUsize,
}

pub(super) struct FakeResourceFactory {
    pub(super) installed_resources: AttemptResourceLimits,
    pub(super) replace_cancellation: bool,
    pub(super) counters: Arc<GuardCounters>,
}

impl QemuAttemptResourceGuardFactory for FakeResourceFactory {
    type Guard = FakeResourceGuard;

    fn begin(
        &mut self,
        _resources: AttemptResourceLimits,
        cancellation: ExecutionCancellation,
        _selected_checkpoint: Option<crate::executor_supervisor::SelectedExactCheckpointRoot>,
    ) -> Result<Self::Guard, crate::crucible_qemu_session::QemuAttemptResourceGuardBeginFailure>
    {
        self.counters.begins.fetch_add(1, Ordering::SeqCst);
        Ok(FakeResourceGuard {
            resources: self.installed_resources,
            cancellation: if self.replace_cancellation {
                ExecutionCancellation::default()
            } else {
                cancellation
            },
            counters: Arc::clone(&self.counters),
            terminal: false,
        })
    }
}

pub(super) struct FakeResourceGuard {
    pub(super) resources: AttemptResourceLimits,
    pub(super) cancellation: ExecutionCancellation,
    pub(super) counters: Arc<GuardCounters>,
    pub(super) terminal: bool,
}

impl QemuAttemptOperationalBoundary for FakeResourceGuard {
    fn resource_limits(&self) -> AttemptResourceLimits {
        self.resources
    }

    fn cancellation(&self) -> &ExecutionCancellation {
        &self.cancellation
    }

    fn check_operational_boundary(&mut self) -> Result<(), QemuVmRealizationError> {
        self.counters.checks.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn charge_execution_quantum(&mut self) -> Result<(), QemuVmRealizationError> {
        self.counters.charges.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

impl QemuAttemptResourceGuard for FakeResourceGuard {
    fn finish(&mut self) -> Result<(), QemuVmRealizationError> {
        if !self.terminal {
            self.counters.finishes.fetch_add(1, Ordering::SeqCst);
            self.terminal = true;
        }
        Ok(())
    }

    fn quarantine(&mut self) {
        if !self.terminal {
            self.counters.quarantines.fetch_add(1, Ordering::SeqCst);
            self.terminal = true;
        }
    }
}

impl QemuAttemptProcessResourceGuard for FakeResourceGuard {
    fn child_process_contract(&self) -> Result<&QemuChildProcessContract, QemuVmRealizationError> {
        Err(fake_guard_error(
            "fake guard does not launch child processes",
        ))
    }

    fn prepare_generation_run_directory(
        &mut self,
        _requirements: QemuLaunchResourceRequirements,
    ) -> Result<QemuPreparedRunDirectory, QemuVmRealizationError> {
        Err(fake_guard_error(
            "fake guard does not provision generation directories",
        ))
    }

    fn retain_failed_launch_child(&mut self, _child: QemuNodeChild) {}
}

pub(super) fn fake_guard_error(message: impl Into<String>) -> QemuVmRealizationError {
    QemuVmRealizationError::Executor {
        operation: "test production lifecycle guard",
        message: message.into(),
    }
}

pub(super) fn resources(quanta: u64) -> AttemptResourceLimits {
    AttemptResourceLimits::new(2, 64 * 1024 * 1024, 128 * 1024 * 1024, quanta)
        .expect("attempt resource fixture")
}

pub(super) fn context(
    resources: AttemptResourceLimits,
    cancellation: ExecutionCancellation,
) -> AttemptExecutionContext {
    AttemptExecutionContext::new(
        resources,
        ExecutionRetentionIntent::Discard,
        cancellation,
        ExecutionCheckpointRequest::default(),
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    )
}

pub(super) fn lifecycle_source_def() -> ScenarioDefForm {
    crucible_engine::crash_restart_scenario()
        .expect("lifecycle scenario fixture")
        .scenario
}

pub(super) fn factory(
    installed_resources: AttemptResourceLimits,
    replace_cancellation: bool,
    counters: Arc<GuardCounters>,
) -> QemuAttemptProductionVmLifecycleFactory<FakeResourceFactory> {
    QemuAttemptProductionVmLifecycleFactory::new(
        ProductionVmLifecycleConfig::new("qemu", "plugin", "kernel", "root", "run-state"),
        FakeResourceFactory {
            installed_resources,
            replace_cancellation,
            counters,
        },
    )
}

pub(super) struct FakeFreshLifecycle {
    pub(super) order: Arc<Mutex<Vec<&'static str>>>,
    pub(super) completed_quanta: u64,
    pub(super) promotion_observations: Option<Arc<Mutex<Vec<bool>>>>,
    pub(super) cleanup_error: bool,
    pub(super) pending: Vec<crucible_qemu_host::QemuNodeSelectablePendingRequest>,
    pub(super) replies: Arc<Mutex<Vec<crucible_qemu_protocol::SelectionReply>>>,
    pub(super) signal_fault_branches: VecDeque<crucible_engine::SignalFaultCampaignBranch>,
    pub(super) terminal_after_replay: bool,
    pub(super) checkpoint_ready: bool,
    pub(super) fingerprint_error: bool,
    pub(super) fingerprint_node_override: Arc<Mutex<Option<crucible_engine::NodeId>>>,
}

impl FakeFreshLifecycle {
    pub(super) fn complete_quantum(
        &mut self,
        outcome: crucible_engine::QuantumOutcome,
    ) -> Result<crucible_engine::QuantumOutcome, crucible_engine::SchedulerError> {
        self.completed_quanta = self.completed_quanta.checked_add(1).ok_or_else(|| {
            crucible_engine::SchedulerError::BoundaryViolation {
                message: String::from("fake lifecycle quantum coordinate overflowed"),
            }
        })?;
        Ok(outcome)
    }
}

impl QemuFreshAttemptLifecycleOwner for FakeFreshLifecycle {
    fn enable_signal_fault_campaign_promotion(&mut self) {
        self.order
            .lock()
            .expect("fresh lifecycle order")
            .push("promotion");
        if let Some(observations) = &self.promotion_observations {
            observations
                .lock()
                .expect("promotion observations")
                .push(true);
        }
    }

    fn set_attempt_stop_frontier(
        &mut self,
        _frontier: Option<crucible_engine::VirtualTime>,
    ) -> Result<(), SchedulerError> {
        Ok(())
    }

    fn drive_quantum(
        &mut self,
        request: crucible_engine::QuantumRequest,
    ) -> Result<crucible_engine::QuantumOutcome, crucible_engine::SchedulerError> {
        self.order
            .lock()
            .expect("fresh lifecycle order")
            .push("replay");
        if let Some(branch) = self.signal_fault_branches.front().cloned()
            && branch.parent() == &request.configuration
        {
            self.signal_fault_branches.pop_front();
            return self.complete_quantum(crucible_engine::QuantumOutcome {
                configuration: branch.selected().clone(),
                frontier: branch.frontier(),
                advanced_node: None,
                resolved_events: Vec::new(),
                decisions: branch.decisions().to_vec(),
                discovered_choices: Vec::new(),
                event_log_entries: Vec::new(),
                event_log_segment_bytes: Vec::new(),
                event_log_segment_text: String::new(),
                event_log_segment_hash: None,
                event_log_offset: crucible_engine::EventLogOffset::default(),
                scheduler_quiescence: None,
            });
        }
        let configuration = accepted_step(
            &request.configuration,
            Decision::RngDraw(RngDecision::ordinal(
                RngStreamId::from_name("fresh-runner-non-genesis"),
                0,
                7,
            )),
        );
        let next_frontier = self.completed_quanta.saturating_add(1);
        self.complete_quantum(crucible_engine::QuantumOutcome {
            configuration,
            frontier: VirtualTime {
                ticks: next_frontier,
            },
            advanced_node: None,
            resolved_events: Vec::new(),
            decisions: Vec::new(),
            discovered_choices: Vec::new(),
            event_log_entries: Vec::new(),
            event_log_segment_bytes: Vec::new(),
            event_log_segment_text: String::new(),
            event_log_segment_hash: None,
            event_log_offset: crucible_engine::EventLogOffset::default(),
            scheduler_quiescence: None,
        })
    }

    fn completed_quanta(&self) -> u64 {
        self.completed_quanta
    }

    fn event_log_offset(&self) -> Result<crucible_engine::EventLogOffset, SchedulerError> {
        Ok(crucible_engine::EventLogOffset::default())
    }

    fn terminal_verdict_for_stop(&mut self) -> Option<crucible_engine::QuantumTerminalVerdict> {
        (self.terminal_after_replay && self.completed_quanta > 0).then(|| {
            crucible_engine::QuantumTerminalVerdict::Failed(vec![String::from(
                "selected property was violated",
            )])
        })
    }

    fn prepare_terminal_checkpoint(
        &mut self,
        cause: crucible_engine::CheckpointTerminalCause,
    ) -> Result<(), crucible_engine::SchedulerError> {
        assert_eq!(
            cause,
            crucible_engine::CheckpointTerminalCause::Failed(vec![String::from(
                "selected property was violated",
            )])
        );
        self.order
            .lock()
            .expect("fresh lifecycle order")
            .push("terminal-cause");
        Ok(())
    }

    fn exact_checkpoint_ready(&mut self) -> Result<bool, crucible_engine::SchedulerError> {
        Ok(self.checkpoint_ready)
    }

    fn drain_pending_selectable_requests(
        &mut self,
    ) -> Result<
        Vec<crucible_qemu_host::QemuNodeSelectablePendingRequest>,
        crucible_engine::SchedulerError,
    > {
        Ok(std::mem::take(&mut self.pending))
    }

    fn apply_selectable_reply(
        &mut self,
        _parent: &crucible_engine::Configuration,
        _decision: crucible_engine::SelectionDecision,
        _selected: &crucible_engine::Configuration,
        _pending: &crucible_qemu_host::QemuNodeSelectablePendingRequest,
        reply: &crucible_qemu_protocol::SelectionReply,
    ) -> Result<Vec<crucible_engine::SchedulerEventLogEntry>, crucible_engine::SchedulerError> {
        self.replies
            .lock()
            .expect("fresh lifecycle replies")
            .push(reply.clone());
        Ok(Vec::new())
    }

    fn capture_attempt_checkpoint(
        &mut self,
        _context: &crate::AttemptExecutionContext,
    ) -> Result<crate::CapturedAttemptCheckpoint, crucible_engine::SchedulerError> {
        self.order
            .lock()
            .expect("fresh lifecycle order")
            .push("capture");
        Ok(test_checkpoint_capture())
    }

    fn replay_launch_profiles(
        &self,
    ) -> Result<Vec<ProductionVmNodeReplayLaunchProfile>, crucible_engine::SchedulerError> {
        Err(crucible_engine::SchedulerError::BoundaryViolation {
            message: String::from("fake fresh lifecycle has no replay launch profiles"),
        })
    }

    fn fault_evidence_snapshot(
        &self,
    ) -> Result<ProductionFaultEvidenceSnapshot, crucible_engine::SchedulerError> {
        Err(crucible_engine::SchedulerError::BoundaryViolation {
            message: String::from("fake lifecycle has no production fault evidence"),
        })
    }

    fn pending_network_output_count(&self) -> usize {
        0
    }

    fn sample_fingerprint(
        &mut self,
        node: crucible_engine::NodeId,
    ) -> Result<crucible_engine::FingerprintSample, crucible_engine::SchedulerError> {
        if self.fingerprint_error {
            return Err(crucible_engine::SchedulerError::BoundaryViolation {
                message: format!("injected missing fingerprint node `{}`", node.name),
            });
        }
        Ok(crucible_engine::FingerprintSample {
            node: self
                .fingerprint_node_override
                .lock()
                .expect("fingerprint node override")
                .clone()
                .unwrap_or(node),
            at: VirtualTime {
                ticks: self.completed_quanta,
            },
            fingerprint: crucible_engine::ExecutionFingerprint {
                hash: crucible_engine::ContentHash::from_bytes(
                    &self.completed_quanta.to_le_bytes(),
                ),
            },
        })
    }

    fn prepare_terminal_fingerprints(&mut self) -> Result<(), crucible_engine::SchedulerError> {
        Ok(())
    }

    fn resolved_effect_trace(&self) -> Result<Option<Vec<u8>>, crucible_engine::SchedulerError> {
        Ok(Some(b"resolved-effect-test".to_vec()))
    }

    fn shutdown(&mut self) -> Result<Vec<SchedulerEventLogEntry>, crucible_engine::SchedulerError> {
        self.order
            .lock()
            .expect("fresh lifecycle order")
            .push("shutdown");
        if self.cleanup_error {
            Err(crucible_engine::SchedulerError::BoundaryViolation {
                message: String::from("injected fresh lifecycle cleanup failure"),
            })
        } else {
            Ok(vec![SchedulerEventLogEntry::execution_budget_exhausted(
                7,
                VirtualTime { ticks: 11 },
                "final-drain-test",
            )])
        }
    }
}
