//! A savepoint capture whose reached stop is not exact-checkpoint ready.
//!
//! The capture fails closed at its stop, carrying the lifecycle's structured
//! readiness reason in the refusal error.

use super::*;
use crate::ProductionExactCheckpointNotReady;

/// Reaches its single-quantum stop at a boundary the lifecycle refuses.
struct RefusingStopLifecycle {
    configuration: Configuration,
    completed_quanta: u64,
    refusal: Option<QemuExactCheckpointRefusal>,
}

impl QemuModeledAttemptLifecycle for RefusingStopLifecycle {
    fn set_attempt_stop_frontier(
        &mut self,
        _frontier: Option<VirtualTime>,
    ) -> Result<(), SchedulerError> {
        Ok(())
    }

    fn drive_quantum(&mut self, request: QuantumRequest) -> Result<QuantumOutcome, SchedulerError> {
        if request.configuration != self.configuration {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("refusing-stop fixture received another configuration"),
            });
        }
        self.completed_quanta += 1;
        Ok(outcome(
            self.configuration.clone(),
            Vec::new(),
            EventLogOffset::default(),
            self.completed_quanta,
        ))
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

    fn exact_checkpoint_refusal(
        &mut self,
    ) -> Result<Option<QemuExactCheckpointRefusal>, SchedulerError> {
        if let Some(refusal) = &self.refusal {
            return Ok(Some(refusal.clone()));
        }
        Ok((!self.exact_checkpoint_ready()?).then_some(QemuExactCheckpointRefusal::Unnamed))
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
            message: String::from("refusing-stop fixture has no selectable transport"),
        })
    }

    fn pending_network_output_count(&self) -> usize {
        0
    }

    fn sample_fingerprint(&mut self, _node: NodeId) -> Result<FingerprintSample, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("refusing-stop fixture has no execution fingerprint"),
        })
    }
}

/// Reaches its single-quantum stop and only implements boolean readiness.
struct BooleanOnlyNotReadyLifecycle {
    configuration: Configuration,
    completed_quanta: u64,
}

impl QemuModeledAttemptLifecycle for BooleanOnlyNotReadyLifecycle {
    fn set_attempt_stop_frontier(
        &mut self,
        _frontier: Option<VirtualTime>,
    ) -> Result<(), SchedulerError> {
        Ok(())
    }

    fn drive_quantum(&mut self, request: QuantumRequest) -> Result<QuantumOutcome, SchedulerError> {
        if request.configuration != self.configuration {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("boolean-only fixture received another configuration"),
            });
        }
        self.completed_quanta += 1;
        Ok(outcome(
            self.configuration.clone(),
            Vec::new(),
            EventLogOffset::default(),
            self.completed_quanta,
        ))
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
            message: String::from("boolean-only fixture has no selectable transport"),
        })
    }

    fn pending_network_output_count(&self) -> usize {
        0
    }

    fn sample_fingerprint(&mut self, _node: NodeId) -> Result<FingerprintSample, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("boolean-only fixture has no execution fingerprint"),
        })
    }
}

fn savepoint_capture_context() -> AttemptExecutionContext {
    let checkpoint_request = ExecutionCheckpointRequest::default();
    checkpoint_request.request_for_test();
    AttemptExecutionContext::new(
        AttemptResourceLimits::new(1, 1, 0, 1).expect("capture resources"),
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
                b"refused-capture-request",
            )
        ))
        .expect("capture request ID"),
        configuration: ConfigurationArtifactId::parse(&format!(
            "crucible.campaign.configuration-artifact@{}",
            ContentId::for_bytes(
                ObjectKind::Configuration,
                1,
                b"refused-capture-configuration"
            )
        ))
        .expect("configuration artifact ID"),
    })
}

#[test]
fn savepoint_capture_at_a_held_stop_fails_closed_with_the_named_reason() {
    let input = input(StopCondition::ExecutionQuanta(1));
    let expected = QemuExactCheckpointRefusal::Named(
        ProductionExactCheckpointNotReady::UnsettledHostContinuation,
    );
    let mut lifecycle = RefusingStopLifecycle {
        configuration: starting_configuration(&input),
        completed_quanta: 0,
        refusal: Some(expected.clone()),
    };

    let Err(AttemptWorkerFailure::Terminal(
        QemuFreshModeledDriverError::SavepointCaptureNotCheckpointReady { refusal },
    )) = drive_modeled_attempt(
        &mut lifecycle,
        &input,
        &savepoint_capture_context(),
        QemuFreshStartMaterialization::genesis(),
    )
    else {
        panic!("a held stop must fail closed with SavepointCaptureNotCheckpointReady");
    };

    assert_eq!(refusal, expected);
    assert_eq!(refusal.token(), "unsettled-host-continuation");
    assert_eq!(refusal.node(), None);
    let rendered =
        QemuFreshModeledDriverError::SavepointCaptureNotCheckpointReady { refusal }.to_string();
    assert_eq!(
        rendered,
        "savepoint capture stop is not checkpoint ready: \
         physical checkpoint cannot retain held or unpublished host RUN outcomes"
    );
    assert_eq!(lifecycle.completed_quanta, 1);
}

#[test]
fn savepoint_capture_carries_node_scoped_and_unnamed_refusal_reasons() {
    let router = NodeId {
        name: String::from("router-a"),
    };
    let device_refusal =
        QemuExactCheckpointRefusal::Named(ProductionExactCheckpointNotReady::DeviceIo {
            node: router.clone(),
        });
    let input = input(StopCondition::ExecutionQuanta(1));
    let mut node_lifecycle = RefusingStopLifecycle {
        configuration: starting_configuration(&input),
        completed_quanta: 0,
        refusal: Some(device_refusal.clone()),
    };

    let Err(AttemptWorkerFailure::Terminal(
        QemuFreshModeledDriverError::SavepointCaptureNotCheckpointReady { refusal },
    )) = drive_modeled_attempt(
        &mut node_lifecycle,
        &input,
        &savepoint_capture_context(),
        QemuFreshStartMaterialization::genesis(),
    )
    else {
        panic!("a non-quiescent device stop must carry its structured refusal");
    };

    assert_eq!(refusal, device_refusal);
    assert_eq!(refusal.token(), "device-io");
    assert_eq!(refusal.node(), Some(&router));
    assert_eq!(
        refusal.to_string(),
        "device I/O on node router-a is not quiescent"
    );

    let mut boolean_lifecycle = BooleanOnlyNotReadyLifecycle {
        configuration: starting_configuration(&input),
        completed_quanta: 0,
    };
    let Err(AttemptWorkerFailure::Terminal(
        QemuFreshModeledDriverError::SavepointCaptureNotCheckpointReady { refusal },
    )) = drive_modeled_attempt(
        &mut boolean_lifecycle,
        &input,
        &savepoint_capture_context(),
        QemuFreshStartMaterialization::genesis(),
    )
    else {
        panic!("a boolean-only lifecycle must report an unnamed refusal");
    };

    assert_eq!(refusal, QemuExactCheckpointRefusal::Unnamed);
    assert_eq!(refusal.token(), "unnamed");
    assert_eq!(refusal.node(), None);
    assert_eq!(
        refusal.to_string(),
        "the lifecycle named no readiness reason"
    );
}
