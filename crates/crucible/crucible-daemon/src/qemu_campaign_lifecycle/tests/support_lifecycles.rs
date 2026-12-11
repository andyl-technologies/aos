//! Shared boundary-capture, driver, resume, and finding-oracle doubles for lifecycle tests.

use super::*;

pub(super) struct FakeFreshLifecycleFactory {
    pub(super) order: Arc<Mutex<Vec<&'static str>>>,
    pub(super) cleanup_error: bool,
    pub(super) terminal_after_replay: bool,
    pub(super) checkpoint_ready: bool,
}

pub(super) struct ContinuationAcceptingFreshLifecycleFactory {
    pub(super) inner: FakeFreshLifecycleFactory,
    pub(super) continuations: Arc<Mutex<Vec<(u64, crucible_engine::ContentHash)>>>,
}

pub(super) struct FingerprintFailingFreshLifecycleFactory {
    pub(super) inner: FakeFreshLifecycleFactory,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CapturedBoundary {
    pub(super) quanta: u64,
    pub(super) configuration: crucible_engine::ContentHash,
    pub(super) events: Vec<SchedulerEventLogEntry>,
}

pub(super) struct BoundaryCaptureLifecycle {
    pub(super) configuration: Configuration,
    pub(super) quanta: u64,
    pub(super) event_log: EventLog,
    pub(super) events: Vec<SchedulerEventLogEntry>,
    pub(super) captured: Arc<Mutex<Vec<CapturedBoundary>>>,
    pub(super) final_events: Vec<SchedulerEventLogEntry>,
    pub(super) replay_decisions: VecDeque<Decision>,
    pub(super) terminal_failure: bool,
    pub(super) terminal_marker: Option<NodeId>,
}

impl QemuFreshAttemptLifecycleOwner for BoundaryCaptureLifecycle {
    fn enable_signal_fault_campaign_promotion(&mut self) {}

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
        let at = VirtualTime {
            ticks: self.quanta + 1,
        };
        let terminal_marker = self.terminal_marker.as_ref().map(|node| {
            ObservableEvent::guest_assertion_marker(
                Icount { retired: at.ticks },
                node.clone(),
                crucible_engine::GuestAssertionMarker::new(
                    crucible_engine::AssertionId::from_name("no-split-brain"),
                    "retained guest failure",
                    crucible_engine::GuestAssertionKind::Unreachable,
                    true,
                    false,
                    Vec::new(),
                    "terminal capture regression",
                ),
            )
        });
        let append = self.event_log.append_observations_at_boundary(
            terminal_marker,
            at,
            SchedulerEvaluationBoundaryKind::Quantum,
        )?;
        self.quanta += 1;
        self.events.extend(append.entries.iter().cloned());
        let mut configuration = request.configuration.clone();
        while let Some(decision) = self.replay_decisions.pop_front() {
            configuration = accepted_step(&configuration, decision);
        }
        Ok(crucible_engine::QuantumOutcome {
            configuration,
            frontier: at,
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
        self.quanta
    }

    fn terminal_verdict_for_stop(&mut self) -> Option<crucible_engine::QuantumTerminalVerdict> {
        if self.quanta == 0 {
            None
        } else if self.terminal_failure {
            Some(crucible_engine::QuantumTerminalVerdict::Failed(vec![
                String::from("retained assertion"),
            ]))
        } else {
            self.terminal_marker
                .as_ref()
                .map(|_| crucible_engine::QuantumTerminalVerdict::Passed)
        }
    }

    fn prepare_terminal_checkpoint(
        &mut self,
        cause: crucible_engine::CheckpointTerminalCause,
    ) -> Result<(), crucible_engine::SchedulerError> {
        if (self.terminal_failure
            && cause
                == crucible_engine::CheckpointTerminalCause::Failed(vec![String::from(
                    "retained assertion",
                )]))
            || (self.terminal_marker.is_some()
                && cause == crucible_engine::CheckpointTerminalCause::Passed)
        {
            return Ok(());
        }
        Err(crucible_engine::SchedulerError::BoundaryViolation {
            message: String::from(
                "boundary capture fixture cannot retain a terminal checkpoint cause",
            ),
        })
    }

    fn exact_checkpoint_ready(&mut self) -> Result<bool, crucible_engine::SchedulerError> {
        Ok(true)
    }

    fn drain_pending_selectable_requests(
        &mut self,
    ) -> Result<
        Vec<crucible_qemu_host::QemuNodeSelectablePendingRequest>,
        crucible_engine::SchedulerError,
    > {
        Ok(Vec::new())
    }

    fn apply_selectable_reply(
        &mut self,
        _parent: &Configuration,
        _decision: SelectionDecision,
        _selected: &Configuration,
        _pending: &crucible_qemu_host::QemuNodeSelectablePendingRequest,
        _reply: &crucible_qemu_protocol::SelectionReply,
    ) -> Result<Vec<SchedulerEventLogEntry>, crucible_engine::SchedulerError> {
        Err(crucible_engine::SchedulerError::BoundaryViolation {
            message: String::from("boundary capture fixture has no selectable requests"),
        })
    }

    fn capture_attempt_checkpoint(
        &mut self,
        _context: &AttemptExecutionContext,
    ) -> Result<CapturedAttemptCheckpoint, crucible_engine::SchedulerError> {
        self.captured
            .lock()
            .expect("captured boundaries")
            .push(CapturedBoundary {
                quanta: self.quanta,
                configuration: self.configuration.id(),
                events: self.events.clone(),
            });
        Ok(test_checkpoint_capture())
    }

    fn replay_launch_profiles(
        &self,
    ) -> Result<Vec<ProductionVmNodeReplayLaunchProfile>, crucible_engine::SchedulerError> {
        Err(crucible_engine::SchedulerError::BoundaryViolation {
            message: String::from("boundary capture fixture has no replay launch profiles"),
        })
    }

    fn fault_evidence_snapshot(
        &self,
    ) -> Result<ProductionFaultEvidenceSnapshot, crucible_engine::SchedulerError> {
        Err(crucible_engine::SchedulerError::BoundaryViolation {
            message: String::from("boundary capture fixture has no fault evidence"),
        })
    }

    fn pending_network_output_count(&self) -> usize {
        0
    }

    fn sample_fingerprint(
        &mut self,
        node: NodeId,
    ) -> Result<crucible_engine::FingerprintSample, crucible_engine::SchedulerError> {
        Ok(crucible_engine::FingerprintSample {
            fingerprint: crucible_engine::ExecutionFingerprint {
                hash: crucible_engine::ContentHash::from_bytes(node.name.as_bytes()),
            },
            node,
            at: VirtualTime { ticks: self.quanta },
        })
    }

    fn prepare_terminal_fingerprints(&mut self) -> Result<(), crucible_engine::SchedulerError> {
        Ok(())
    }

    fn resolved_effect_trace(&self) -> Result<Option<Vec<u8>>, crucible_engine::SchedulerError> {
        Ok(None)
    }

    fn shutdown(&mut self) -> Result<Vec<SchedulerEventLogEntry>, crucible_engine::SchedulerError> {
        Ok(std::mem::take(&mut self.final_events))
    }
}

pub(super) struct BoundaryCaptureLifecycleFactory {
    pub(super) captured: Arc<Mutex<Vec<CapturedBoundary>>>,
    pub(super) final_events: Vec<SchedulerEventLogEntry>,
    pub(super) replay_decisions: VecDeque<Decision>,
    pub(super) terminal_failure: bool,
    pub(super) terminal_marker: Option<NodeId>,
}

pub(super) struct SequencedBoundaryCaptureLifecycleFactory {
    pub(super) captured: Arc<Mutex<Vec<CapturedBoundary>>>,
    pub(super) final_events: VecDeque<Vec<SchedulerEventLogEntry>>,
    pub(super) replay_decisions: VecDeque<Decision>,
}

impl QemuFreshAttemptLifecycleFactory for BoundaryCaptureLifecycleFactory {
    type Lifecycle = BoundaryCaptureLifecycle;
    type Error = Infallible;

    fn start_fresh_lifecycle(
        &mut self,
        _scenario: &ScenarioDef,
        _source: &ScenarioDefForm,
        start: &Configuration,
        _signal_fault_replay: &crucible_engine::SignalFaultCampaignReplayPlan,
        _context: &AttemptExecutionContext,
    ) -> Result<Self::Lifecycle, AttemptWorkerFailure<Self::Error>> {
        Ok(BoundaryCaptureLifecycle {
            configuration: start.clone(),
            quanta: 0,
            event_log: EventLog::new(),
            events: Vec::new(),
            captured: Arc::clone(&self.captured),
            final_events: self.final_events.clone(),
            replay_decisions: self.replay_decisions.clone(),
            terminal_failure: self.terminal_failure,
            terminal_marker: self.terminal_marker.clone(),
        })
    }
}

impl QemuFreshAttemptLifecycleFactory for SequencedBoundaryCaptureLifecycleFactory {
    type Lifecycle = BoundaryCaptureLifecycle;
    type Error = Infallible;

    fn start_fresh_lifecycle(
        &mut self,
        _scenario: &ScenarioDef,
        _source: &ScenarioDefForm,
        start: &Configuration,
        _signal_fault_replay: &crucible_engine::SignalFaultCampaignReplayPlan,
        _context: &AttemptExecutionContext,
    ) -> Result<Self::Lifecycle, AttemptWorkerFailure<Self::Error>> {
        let final_events = self
            .final_events
            .pop_front()
            .expect("sequenced boundary fixture has one event log per replay");
        // A selected candidate needs its decision while reconstructing the
        // start. An empty candidate must not acquire that decision during its
        // subsequent declared-stop quantum.
        let replay_decisions = if start.schedule.is_empty() {
            VecDeque::new()
        } else {
            self.replay_decisions.clone()
        };
        Ok(BoundaryCaptureLifecycle {
            configuration: start.clone(),
            quanta: 0,
            event_log: EventLog::new(),
            events: Vec::new(),
            captured: Arc::clone(&self.captured),
            final_events,
            replay_decisions,
            terminal_failure: false,
            terminal_marker: None,
        })
    }
}

impl QemuFreshAttemptLifecycleFactory for FakeFreshLifecycleFactory {
    type Lifecycle = FakeFreshLifecycle;
    type Error = &'static str;

    fn start_fresh_lifecycle(
        &mut self,
        _scenario: &ScenarioDef,
        _source: &crucible_engine::ScenarioDefForm,
        _start: &Configuration,
        signal_fault_replay: &crucible_engine::SignalFaultCampaignReplayPlan,
        _context: &AttemptExecutionContext,
    ) -> Result<Self::Lifecycle, AttemptWorkerFailure<Self::Error>> {
        self.order
            .lock()
            .expect("fresh lifecycle order")
            .push("begin");
        Ok(FakeFreshLifecycle {
            order: Arc::clone(&self.order),
            completed_quanta: 0,
            promotion_observations: None,
            cleanup_error: self.cleanup_error,
            pending: Vec::new(),
            replies: Arc::new(Mutex::new(Vec::new())),
            signal_fault_branches: signal_fault_replay.branches().iter().cloned().collect(),
            terminal_after_replay: self.terminal_after_replay,
            checkpoint_ready: self.checkpoint_ready,
            fingerprint_error: false,
            fingerprint_node_override: Arc::new(Mutex::new(None)),
        })
    }
}

impl QemuFreshAttemptLifecycleFactory for ContinuationAcceptingFreshLifecycleFactory {
    type Lifecycle = FakeFreshLifecycle;
    type Error = &'static str;

    fn configure_attempt_continuations(
        &mut self,
        continuations: &[crate::QemuAttemptContinuation<'_>],
    ) -> bool {
        self.continuations
            .lock()
            .expect("accepted continuation trace")
            .extend(continuations.iter().map(|continuation| {
                (
                    continuation.input().source_frontier_ticks(),
                    continuation.source().id(),
                )
            }));
        true
    }

    fn start_fresh_lifecycle(
        &mut self,
        scenario: &ScenarioDef,
        source: &crucible_engine::ScenarioDefForm,
        start: &Configuration,
        signal_fault_replay: &crucible_engine::SignalFaultCampaignReplayPlan,
        context: &AttemptExecutionContext,
    ) -> Result<Self::Lifecycle, AttemptWorkerFailure<Self::Error>> {
        self.inner
            .start_fresh_lifecycle(scenario, source, start, signal_fault_replay, context)
    }
}

impl QemuFreshAttemptLifecycleFactory for FingerprintFailingFreshLifecycleFactory {
    type Lifecycle = FakeFreshLifecycle;
    type Error = &'static str;

    fn start_fresh_lifecycle(
        &mut self,
        scenario: &ScenarioDef,
        source: &crucible_engine::ScenarioDefForm,
        start: &Configuration,
        signal_fault_replay: &crucible_engine::SignalFaultCampaignReplayPlan,
        context: &AttemptExecutionContext,
    ) -> Result<Self::Lifecycle, AttemptWorkerFailure<Self::Error>> {
        let mut lifecycle = self.inner.start_fresh_lifecycle(
            scenario,
            source,
            start,
            signal_fault_replay,
            context,
        )?;
        lifecycle.fingerprint_error = true;
        Ok(lifecycle)
    }
}

pub(super) struct PromotionRecordingFreshLifecycleFactory {
    pub(super) order: Arc<Mutex<Vec<&'static str>>>,
    pub(super) observed: Arc<Mutex<Vec<bool>>>,
}

impl QemuFreshAttemptLifecycleFactory for PromotionRecordingFreshLifecycleFactory {
    type Lifecycle = FakeFreshLifecycle;
    type Error = &'static str;

    fn start_fresh_lifecycle(
        &mut self,
        _scenario: &ScenarioDef,
        _source: &crucible_engine::ScenarioDefForm,
        _start: &Configuration,
        signal_fault_replay: &crucible_engine::SignalFaultCampaignReplayPlan,
        _context: &AttemptExecutionContext,
    ) -> Result<Self::Lifecycle, AttemptWorkerFailure<Self::Error>> {
        self.order
            .lock()
            .expect("fresh lifecycle order")
            .push("begin");
        Ok(FakeFreshLifecycle {
            order: Arc::clone(&self.order),
            completed_quanta: 0,
            promotion_observations: Some(Arc::clone(&self.observed)),
            cleanup_error: false,
            pending: Vec::new(),
            replies: Arc::new(Mutex::new(Vec::new())),
            signal_fault_branches: signal_fault_replay.branches().iter().cloned().collect(),
            terminal_after_replay: false,
            checkpoint_ready: true,
            fingerprint_error: false,
            fingerprint_node_override: Arc::new(Mutex::new(None)),
        })
    }
}

#[derive(Clone, Copy)]
pub(super) enum FakeFreshDriverFailure {
    Retryable,
}

pub(super) struct FakeFreshDriver {
    pub(super) order: Arc<Mutex<Vec<&'static str>>>,
    pub(super) failure: Option<FakeFreshDriverFailure>,
}

pub(super) struct UnsolicitedCheckpointDriver;

impl QemuFreshAttemptDriver for UnsolicitedCheckpointDriver {
    type Pending = ();
    type Error = &'static str;

    fn drive(
        &mut self,
        _lifecycle: &mut QemuFreshAttemptLifecycle<'_>,
        input: &CrucibleAttemptExecution,
        _context: &AttemptExecutionContext,
        _materialization: QemuFreshStartMaterialization,
    ) -> Result<QemuFreshDriveOutcome<Self::Pending>, AttemptWorkerFailure<Self::Error>> {
        Ok(QemuFreshDriveOutcome::CheckpointRequested(
            QemuCheckpointChoiceProvenance::new(
                input.start().configuration().clone(),
                BTreeMap::new(),
            ),
        ))
    }

    fn seal(
        &mut self,
        _pending: Self::Pending,
        _final_events: Vec<SchedulerEventLogEntry>,
    ) -> Result<AttemptExecutionProduct, AttemptWorkerFailure<Self::Error>> {
        unreachable!("an unsolicited checkpoint never reaches result sealing")
    }
}

impl QemuFreshAttemptDriver for FakeFreshDriver {
    type Pending = &'static str;
    type Error = &'static str;

    fn drive(
        &mut self,
        lifecycle: &mut QemuFreshAttemptLifecycle<'_>,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
        _materialization: QemuFreshStartMaterialization,
    ) -> Result<QemuFreshDriveOutcome<Self::Pending>, AttemptWorkerFailure<Self::Error>> {
        self.order
            .lock()
            .expect("fresh lifecycle order")
            .push("drive");
        assert_eq!(lifecycle.pending_network_output_count(), 0);
        assert!(
            lifecycle
                .exact_checkpoint_ready()
                .expect("checkpoint ready")
        );
        if context.checkpoint_request().is_requested() {
            return Ok(QemuFreshDriveOutcome::CheckpointRequested(
                QemuCheckpointChoiceProvenance::new(
                    input.start().configuration().clone(),
                    BTreeMap::new(),
                ),
            ));
        }
        match self.failure {
            None => Ok(QemuFreshDriveOutcome::Observation("pending modeled result")),
            Some(FakeFreshDriverFailure::Retryable) => {
                Err(AttemptWorkerFailure::Retryable("driver retry"))
            }
        }
    }

    fn seal(
        &mut self,
        pending: Self::Pending,
        final_events: Vec<SchedulerEventLogEntry>,
    ) -> Result<AttemptExecutionProduct, AttemptWorkerFailure<Self::Error>> {
        assert_eq!(pending, "pending modeled result");
        assert_eq!(final_events.len(), 1);
        assert_eq!(final_events[0].sequence(), 7);
        let mut order = self.order.lock().expect("fresh lifecycle order");
        assert_eq!(order.last(), Some(&"shutdown"));
        order.push("seal");
        Ok(test_checkpoint_product())
    }
}

pub(super) struct AbsentSelectedSourceResume {
    pub(super) authentications: Arc<AtomicUsize>,
    pub(super) authentication_failure: Option<&'static str>,
}

impl CrucibleExecutionRunner for AbsentSelectedSourceResume {
    type Error = &'static str;

    fn execute(
        &mut self,
        _input: &CrucibleAttemptExecution,
        _context: &AttemptExecutionContext,
    ) -> Result<CrucibleExecutionOutcome, AttemptWorkerFailure<Self::Error>> {
        panic!("selected source absence must route to cold execution")
    }
}

impl QemuSelectedOriginResumeRunner for AbsentSelectedSourceResume {
    fn authenticate_selected_resume_boundary(
        &mut self,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
    ) -> Result<
        Option<crate::qemu_campaign_driver::QemuSelectedResumeBoundary>,
        AttemptWorkerFailure<Self::Error>,
    > {
        assert!(matches!(
            input.start(),
            CrucibleResolvedAttemptStart::AfterAttempt { .. }
        ));
        assert!(context.resume_checkpoint().is_some());
        self.authentications.fetch_add(1, Ordering::SeqCst);
        if let Some(error) = self.authentication_failure {
            return Err(AttemptWorkerFailure::Terminal(error));
        }
        Ok(None)
    }

    fn execute_verified_selected_origin(
        &mut self,
        _input: &CrucibleAttemptExecution,
        _context: &AttemptExecutionContext,
        _proof: QemuSavepointReplayProof,
    ) -> Result<CrucibleExecutionOutcome, AttemptWorkerFailure<Self::Error>> {
        panic!("an absent selected source has no physical execution path")
    }
}

impl crate::QemuOrdinaryResumeRunner for AbsentSelectedSourceResume {
    fn execute_verified_attempt_start(
        &mut self,
        _input: &CrucibleAttemptExecution,
        _context: &AttemptExecutionContext,
        _proof: crate::QemuAttemptStartReplayProof,
    ) -> Result<CrucibleExecutionOutcome, AttemptWorkerFailure<Self::Error>> {
        panic!("absent selected-source fixture must not resume an ordinary attempt")
    }
}

pub(super) struct RecordingTerminalRetentionSource {
    pub(super) captures:
        Arc<Mutex<Vec<crate::automatic_finding_runner::FindingTerminalCheckpointIdentity>>>,
    pub(super) reject_capture: bool,
}

impl crucible_campaign::FindingExactCheckpointAuthenticator for RecordingTerminalRetentionSource {
    fn authenticate_finding_exact_checkpoint(
        &self,
        _checkpoint: ExactCheckpointId,
        _scenario: ScenarioDefId,
        _scenario_artifact: crucible_campaign::ScenarioArtifactId,
        _configuration: ConfigurationId,
        _maximum_metadata_bytes: u64,
    ) -> Result<
        crucible_campaign::AuthenticatedFindingExactCheckpoint,
        crucible_campaign::FindingExactCheckpointAuthenticationError,
    > {
        Err(crucible_campaign::FindingExactCheckpointAuthenticationError::AuthenticationFailed)
    }
}

impl crate::automatic_finding_runner::FindingExactRetentionSource
    for RecordingTerminalRetentionSource
{
    fn candidate_checkpoints(
        &self,
        _configuration: ConfigurationId,
        _maximum_candidates: usize,
    ) -> Result<
        Vec<ExactCheckpointId>,
        crate::automatic_finding_runner::FindingExactCandidateInventoryError,
    > {
        Ok(Vec::new())
    }

    fn exact_findings_enabled(
        &self,
        _input: &CrucibleAttemptExecution,
        _context: &AttemptExecutionContext,
    ) -> bool {
        true
    }

    fn retain_terminal_checkpoint(
        &self,
        capture: &CapturedAttemptCheckpoint,
        _context: &AttemptExecutionContext,
        identity: crate::automatic_finding_runner::FindingTerminalCheckpointIdentity,
    ) -> Result<(), crate::automatic_finding_runner::FindingExactCandidateInventoryError> {
        if self.reject_capture {
            return Err(
                crate::automatic_finding_runner::FindingExactCandidateInventoryError::Unavailable,
            );
        }
        assert_eq!(
            ConfigurationId::from_hash(CampaignHash::from_bytes(capture.configuration().bytes)),
            identity.configuration
        );
        self.captures
            .lock()
            .expect("terminal captures")
            .push(identity);
        Ok(())
    }
}

pub(super) struct NamedSupplementalFindingOracle {
    pub(super) scenario: ScenarioDefForm,
    pub(super) source: GuardedCampaignFindingOracleSource,
    pub(super) truths: SearchScheduleNamedPredicateTruths,
}

impl GuardedCampaignFindingOracle for NamedSupplementalFindingOracle {
    fn source(&self) -> &GuardedCampaignFindingOracleSource {
        &self.source
    }

    fn evaluate(
        &self,
        configuration: &Configuration,
    ) -> Result<Option<GuardedCampaignFindingOracleEvaluation>, GuardedCampaignFindingOracleError>
    {
        // This fixture's supplemental source applies after its RNG draw. The
        // empty minimization candidate has no such source-bound finding.
        if configuration.schedule.is_empty() {
            return Ok(None);
        }
        crucible_engine::SearchFailureOracle::evaluate_configuration_with_named_predicates(
            &self.scenario,
            configuration,
            &self.truths,
        )
        .map(|finding| finding.map(GuardedCampaignFindingOracleEvaluation::new))
        .map_err(|error| GuardedCampaignFindingOracleError::new(error.to_string()))
    }
}

pub(super) struct PreparedSemanticResultRunner {
    pub(super) result: Option<PreparedSemanticAttemptResult>,
}

impl CrucibleExecutionRunner for PreparedSemanticResultRunner {
    type Error = Infallible;

    fn execute(
        &mut self,
        _input: &CrucibleAttemptExecution,
        _context: &AttemptExecutionContext,
    ) -> Result<CrucibleExecutionOutcome, AttemptWorkerFailure<Self::Error>> {
        let result = self
            .result
            .take()
            .expect("prepared semantic fixture executes once");
        Ok(CrucibleExecutionOutcome::new(
            AttemptExecutionProduct::PreparedSemantic(Box::new(result)),
            CrucibleMaterializationTier::ThinReplay,
        ))
    }
}
