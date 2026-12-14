//! Terminal finding-retention tests for fresh QEMU campaign lifecycles.

use super::*;

#[test]
fn failed_observation_retains_terminal_boundary_without_replacing_semantic_result() {
    let directory = tempfile::tempdir().expect("terminal checkpoint fixture directory");
    let fixture = crate::build_exact_ram_production_checkpoint_codec_fixture(directory.path())
        .expect("terminal checkpoint fixture");
    let input = modeled_fresh_runner_input_for_scenario(
        fixture.source().clone(),
        StopCondition::ExecutionQuanta(1),
    );
    let captures = Arc::new(Mutex::new(Vec::new()));
    let source = Arc::new(RecordingTerminalRetentionSource {
        captures: Arc::clone(&captures),
        reject_capture: false,
    });
    let context = AttemptExecutionContext::new(
        resources(4),
        ExecutionRetentionIntent::RetainOnFailure,
        ExecutionCancellation::default(),
        ExecutionCheckpointRequest::default(),
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    );
    let mut runner = QemuFreshExecutionRunner::new(
        BoundaryCaptureLifecycleFactory {
            captured: Arc::new(Mutex::new(Vec::new())),
            final_events: Vec::new(),
            replay_decisions: VecDeque::new(),
            terminal_failure: true,
            terminal_marker: None,
        },
        QemuFreshModeledDriver::new(),
    )
    .with_terminal_exact_retention_source(source);

    let outcome = runner
        .execute(&input, &context)
        .expect("failed observation");
    assert!(matches!(
        outcome.product(),
        AttemptExecutionProduct::PreparedSemantic(_)
    ));
    let retained = captures.lock().expect("terminal captures");
    assert_eq!(retained.len(), 1);
    assert_eq!(retained[0].scenario, input.lineage().scenario());
    assert_eq!(
        retained[0].scenario_artifact,
        input.lineage().scenario_content()
    );
    assert_eq!(retained[0].event_count, 1);
    drop(retained);

    let failing_source = Arc::new(RecordingTerminalRetentionSource {
        captures: Arc::clone(&captures),
        reject_capture: true,
    });
    let mut runner = QemuFreshExecutionRunner::new(
        BoundaryCaptureLifecycleFactory {
            captured: Arc::new(Mutex::new(Vec::new())),
            final_events: Vec::new(),
            replay_decisions: VecDeque::new(),
            terminal_failure: true,
            terminal_marker: None,
        },
        QemuFreshModeledDriver::new(),
    )
    .with_terminal_exact_retention_source(failing_source);

    let outcome = runner
        .execute(&input, &context)
        .expect("optional capture failure");
    assert!(matches!(
        outcome.product(),
        AttemptExecutionProduct::PreparedSemantic(_)
    ));
    assert_eq!(captures.lock().expect("terminal captures").len(), 1);
}

#[test]
fn passed_trigger_retains_checker_failed_observation_boundary() {
    let directory = tempfile::tempdir().expect("terminal checkpoint fixture directory");
    let fixture = crate::build_exact_ram_production_checkpoint_codec_fixture(directory.path())
        .expect("terminal checkpoint fixture");
    let node = fixture
        .source()
        .world()
        .vm_nodes()
        .iter()
        .next()
        .expect("checkpoint fixture VM")
        .id
        .clone();
    let input = modeled_fresh_runner_input_for_scenario(
        fixture.source().clone(),
        StopCondition::ExecutionQuanta(1),
    );
    let captured = Arc::new(Mutex::new(Vec::new()));
    let retained = Arc::new(Mutex::new(Vec::new()));
    let source = Arc::new(RecordingTerminalRetentionSource {
        captures: Arc::clone(&retained),
        reject_capture: false,
    });
    let context = AttemptExecutionContext::new(
        resources(4),
        ExecutionRetentionIntent::RetainOnFailure,
        ExecutionCancellation::default(),
        ExecutionCheckpointRequest::default(),
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    );
    let mut runner = QemuFreshExecutionRunner::new(
        BoundaryCaptureLifecycleFactory {
            captured: Arc::clone(&captured),
            final_events: Vec::new(),
            replay_decisions: VecDeque::new(),
            terminal_failure: false,
            terminal_marker: Some(node),
        },
        QemuFreshModeledDriver::new(),
    )
    .with_terminal_exact_retention_source(source);

    let outcome = runner
        .execute(&input, &context)
        .expect("checker-failed observation after a passed trigger");
    let AttemptExecutionProduct::PreparedSemantic(result) = outcome.product() else {
        panic!("checker failure must remain a semantic observation")
    };
    assert_eq!(
        result.observation().observation().stop(),
        &StopOutcome::AssertionFailure(String::from("no-split-brain"))
    );
    let captured = captured.lock().expect("captured terminal boundary");
    let retained = retained.lock().expect("retained terminal identity");
    assert_eq!(captured.len(), 1);
    assert_eq!(retained.len(), 1);
    assert_eq!(captured[0].quanta, 1);
    assert_eq!(
        retained[0].configuration,
        ConfigurationId::from_hash(CampaignHash::from_bytes(captured[0].configuration.bytes))
    );
    assert_eq!(retained[0].event_count, captured[0].events.len() as u64);
}

#[test]
fn auxiliary_terminal_retention_retires_attempt_native_catalog_after_shutdown() {
    let fixture_root = tempfile::tempdir().expect("terminal checkpoint fixture directory");
    let fixture = crate::build_exact_ram_production_checkpoint_codec_fixture(fixture_root.path())
        .expect("terminal checkpoint fixture");
    let scenario_directory = fixture_root.path().join(fixture.source().id().to_hex());
    assert!(
        scenario_directory.is_dir(),
        "fixture should publish its native scenario catalog before the attempt runs"
    );

    let input = modeled_fresh_runner_input_for_scenario(
        fixture.source().clone(),
        StopCondition::ExecutionQuanta(1),
    );
    let captures = Arc::new(Mutex::new(Vec::new()));
    let source = Arc::new(RecordingTerminalRetentionSource {
        captures: Arc::clone(&captures),
        reject_capture: false,
    });
    let context = AttemptExecutionContext::new(
        resources(4),
        ExecutionRetentionIntent::RetainOnFailure,
        ExecutionCancellation::default(),
        ExecutionCheckpointRequest::default(),
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    );

    struct FixedClosureCaptureLifecycle {
        inner: BoundaryCaptureLifecycle,
        closure: crate::ProductionExactCheckpointClosure,
    }

    impl QemuFreshAttemptLifecycleOwner for FixedClosureCaptureLifecycle {
        fn enable_signal_fault_campaign_promotion(&mut self) {
            self.inner.enable_signal_fault_campaign_promotion();
        }

        fn drive_quantum(
            &mut self,
            request: QuantumRequest,
        ) -> Result<QuantumOutcome, crucible_engine::SchedulerError> {
            self.inner.drive_quantum(request)
        }

        fn set_attempt_stop_frontier(
            &mut self,
            frontier: Option<VirtualTime>,
        ) -> Result<(), crucible_engine::SchedulerError> {
            self.inner.set_attempt_stop_frontier(frontier)
        }

        fn completed_quanta(&self) -> u64 {
            self.inner.completed_quanta()
        }

        fn terminal_verdict_for_stop(&mut self) -> Option<QuantumTerminalVerdict> {
            self.inner.terminal_verdict_for_stop()
        }

        fn prepare_terminal_checkpoint(
            &mut self,
            cause: crucible_engine::CheckpointTerminalCause,
        ) -> Result<(), crucible_engine::SchedulerError> {
            self.inner.prepare_terminal_checkpoint(cause)
        }

        fn exact_checkpoint_ready(&mut self) -> Result<bool, crucible_engine::SchedulerError> {
            self.inner.exact_checkpoint_ready()
        }

        fn drain_pending_selectable_requests(
            &mut self,
        ) -> Result<
            Vec<crucible_qemu_host::QemuNodeSelectablePendingRequest>,
            crucible_engine::SchedulerError,
        > {
            self.inner.drain_pending_selectable_requests()
        }

        fn apply_selectable_reply(
            &mut self,
            parent: &Configuration,
            decision: crucible_engine::SelectionDecision,
            selected: &Configuration,
            pending: &crucible_qemu_host::QemuNodeSelectablePendingRequest,
            reply: &crucible_qemu_protocol::SelectionReply,
        ) -> Result<Vec<SchedulerEventLogEntry>, crucible_engine::SchedulerError> {
            self.inner
                .apply_selectable_reply(parent, decision, selected, pending, reply)
        }

        fn capture_attempt_checkpoint(
            &mut self,
            _context: &AttemptExecutionContext,
        ) -> Result<CapturedAttemptCheckpoint, crucible_engine::SchedulerError> {
            Ok(CapturedAttemptCheckpoint::from_production_closure(
                self.closure.clone(),
            ))
        }

        fn replay_launch_profiles(
            &self,
        ) -> Result<Vec<crate::ProductionVmNodeReplayLaunchProfile>, crucible_engine::SchedulerError>
        {
            self.inner.replay_launch_profiles()
        }

        fn fault_evidence_snapshot(
            &self,
        ) -> Result<crate::ProductionFaultEvidenceSnapshot, crucible_engine::SchedulerError>
        {
            self.inner.fault_evidence_snapshot()
        }

        fn pending_network_output_count(&self) -> usize {
            self.inner.pending_network_output_count()
        }

        fn sample_fingerprint(
            &mut self,
            node: NodeId,
        ) -> Result<crucible_engine::FingerprintSample, crucible_engine::SchedulerError> {
            self.inner.sample_fingerprint(node)
        }

        fn prepare_terminal_fingerprints(&mut self) -> Result<(), crucible_engine::SchedulerError> {
            self.inner.prepare_terminal_fingerprints()
        }

        fn resolved_effect_trace(
            &self,
        ) -> Result<Option<Vec<u8>>, crucible_engine::SchedulerError> {
            self.inner.resolved_effect_trace()
        }

        fn shutdown(
            &mut self,
        ) -> Result<Vec<SchedulerEventLogEntry>, crucible_engine::SchedulerError> {
            self.inner.shutdown()
        }
    }

    struct FixedClosureCaptureFactory {
        closure: crate::ProductionExactCheckpointClosure,
    }

    impl QemuFreshAttemptLifecycleFactory for FixedClosureCaptureFactory {
        type Lifecycle = FixedClosureCaptureLifecycle;
        type Error = std::convert::Infallible;

        fn start_fresh_lifecycle(
            &mut self,
            scenario: &ScenarioDef,
            source: &ScenarioDefForm,
            start: &Configuration,
            signal_fault_replay: &crucible_engine::SignalFaultCampaignReplayPlan,
            context: &AttemptExecutionContext,
        ) -> Result<Self::Lifecycle, AttemptWorkerFailure<Self::Error>> {
            let mut inner_factory = BoundaryCaptureLifecycleFactory {
                captured: Arc::new(Mutex::new(Vec::new())),
                final_events: Vec::new(),
                replay_decisions: VecDeque::new(),
                terminal_failure: true,
                terminal_marker: None,
            };
            let inner = inner_factory.start_fresh_lifecycle(
                scenario,
                source,
                start,
                signal_fault_replay,
                context,
            )?;
            Ok(FixedClosureCaptureLifecycle {
                inner,
                closure: self.closure.clone(),
            })
        }
    }

    let mut runner = QemuFreshExecutionRunner::new(
        FixedClosureCaptureFactory {
            closure: fixture.closure().clone(),
        },
        QemuFreshModeledDriver::new(),
    )
    .with_terminal_exact_retention_source(source);

    let outcome = runner
        .execute(&input, &context)
        .expect("failed observation with native retirement");
    assert!(matches!(
        outcome.product(),
        AttemptExecutionProduct::PreparedSemantic(_)
    ));
    assert_eq!(captures.lock().expect("terminal captures").len(), 1);
    assert!(
        !scenario_directory.exists(),
        "attempt-local native checkpoint catalog should be retired after observation shutdown"
    );
}
