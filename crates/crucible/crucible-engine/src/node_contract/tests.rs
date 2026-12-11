//! Unit tests for heterogeneous [`SimulationNode`] capabilities and
//! fail-closed [`WorldActivationBarrier`] rollback behavior.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::error::Error;
use std::rc::Rc;
use std::sync::Arc;

use crucible_node_format::{
    CaptureOwnerId, ExactTiming, ExecutionOwnerId, Id, NodeDescriptor, NodeId as ContractNodeId,
    Position, ProviderKind, QuantizedTiming, QuantumGridSpec, StepStopReason, TimingModel, U64,
    hash,
};

use crate::formal_trace::{
    FormalEventSink, FormalTraceEvent, NoopFormalEventSink, TraceChannel, TraceChannelMask,
    TraceProfile, VecFormalEventSink,
};

use super::*;

type TestResult = Result<(), Box<dyn Error>>;

#[derive(Clone, Debug, Eq, PartialEq)]
enum Event {
    Activate(String),
    Step(String, u64),
    Shutdown(String),
}

struct StubNode {
    caps: NodeCapabilities,
    active: bool,
    position: Position,
    fail_activation: Option<String>,
    checkpoints: BTreeMap<Id, NodeCheckpoint>,
    trace: Rc<RefCell<Vec<Event>>>,
}

impl StubNode {
    fn exact(name: &str, trace: Rc<RefCell<Vec<Event>>>) -> Result<Self, Box<dyn Error>> {
        let descriptor = NodeDescriptor {
            node_id: ContractNodeId::new(name)?,
            execution_owner_id: ExecutionOwnerId::new(format!("exec/{name}"))?,
            capture_owner_id: CaptureOwnerId::new(format!("capture/{name}"))?,
            provider: ProviderKind::QemuSim,
            timing: TimingModel::Exact(ExactTiming::baseline(1_000)),
            supports_checkpoint: true,
            supports_restore: true,
        };
        Ok(Self {
            caps: NodeCapabilities::new(descriptor)?,
            active: false,
            position: Position::ZERO,
            fail_activation: None,
            checkpoints: BTreeMap::new(),
            trace,
        })
    }

    fn quantized(
        name: &str,
        quantum_ps: u64,
        trace: Rc<RefCell<Vec<Event>>>,
    ) -> Result<Self, Box<dyn Error>> {
        let descriptor = NodeDescriptor {
            node_id: ContractNodeId::new(name)?,
            execution_owner_id: ExecutionOwnerId::new(format!("exec/{name}"))?,
            capture_owner_id: CaptureOwnerId::new(format!("capture/{name}"))?,
            provider: ProviderKind::KvmQuantized,
            timing: TimingModel::Quantized(QuantizedTiming {
                grid: QuantumGridSpec {
                    quantum_ps: U64::new(quantum_ps),
                    phase_ps: U64::ZERO,
                },
                stop_budget_ns: U64::new(500_000),
                clock_ratio_num: 1,
                clock_ratio_den: 1,
                admitted_nondeterminism: true,
            }),
            supports_checkpoint: false,
            supports_restore: false,
        };
        Ok(Self {
            caps: NodeCapabilities::new(descriptor)?,
            active: false,
            position: Position::ZERO,
            fail_activation: None,
            checkpoints: BTreeMap::new(),
            trace,
        })
    }

    fn with_activation_failure(mut self, reason: &str) -> Self {
        self.fail_activation = Some(reason.to_owned());
        self
    }
}

impl SimulationNode for StubNode {
    fn node_id(&self) -> &ContractNodeId {
        &self.caps.descriptor().node_id
    }

    fn capabilities(&self) -> &NodeCapabilities {
        &self.caps
    }

    fn activate(
        &mut self,
        _world_id: &Id,
        _barrier_epoch: U64,
        initial_position: Position,
    ) -> Result<Position, NodeContractError> {
        self.trace
            .borrow_mut()
            .push(Event::Activate(self.node_id().as_str().to_owned()));
        if let Some(reason) = &self.fail_activation {
            return Err(NodeContractError::ActivationFailed {
                node_id: self.node_id().clone(),
                reason: reason.clone(),
            });
        }
        self.active = true;
        self.position = initial_position;
        Ok(self.position)
    }

    fn step_to(&mut self, target_ceiling: Position) -> Result<NodeStepOutcome, NodeContractError> {
        if !self.active {
            return Err(NodeContractError::NotActivated {
                node_id: self.node_id().clone(),
            });
        }
        self.trace.borrow_mut().push(Event::Step(
            self.node_id().as_str().to_owned(),
            target_ceiling.time_ps.get(),
        ));
        self.position = target_ceiling;
        let stop_reason = if self.caps.is_exact() {
            StepStopReason::ReachedCeiling
        } else {
            StepStopReason::WindowBudgetExhausted
        };
        Ok(NodeStepOutcome {
            reached: self.position,
            stop_reason,
            steps_executed: U64::new(1),
            state_hash: None,
        })
    }

    fn pause(&mut self) -> Result<Position, NodeContractError> {
        if !self.active {
            return Err(NodeContractError::NotActivated {
                node_id: self.node_id().clone(),
            });
        }
        Ok(self.position)
    }

    fn capture_checkpoint(
        &mut self,
        checkpoint_id: &Id,
    ) -> Result<NodeCheckpoint, NodeContractError> {
        if !self.caps.descriptor().supports_checkpoint {
            return Err(NodeContractError::Checkpoint {
                node_id: self.node_id().clone(),
                reason: "checkpoint unsupported".to_owned(),
            });
        }
        let manifest_hash =
            hash("cnp.stub-ckpt.v1", checkpoint_id.as_str().as_bytes()).map_err(|err| {
                NodeContractError::Checkpoint {
                    node_id: self.node_id().clone(),
                    reason: err.to_string(),
                }
            })?;
        let ckpt = NodeCheckpoint {
            checkpoint_id: checkpoint_id.clone(),
            node_id: self.node_id().clone(),
            position: self.position,
            manifest_hash,
            blob: None,
        };
        self.checkpoints.insert(checkpoint_id.clone(), ckpt.clone());
        Ok(ckpt)
    }

    fn restore_checkpoint(
        &mut self,
        checkpoint: &NodeCheckpoint,
    ) -> Result<Position, NodeContractError> {
        let stored = self
            .checkpoints
            .get(&checkpoint.checkpoint_id)
            .ok_or_else(|| NodeContractError::Checkpoint {
                node_id: self.node_id().clone(),
                reason: "checkpoint not found".to_owned(),
            })?;
        self.position = stored.position;
        Ok(self.position)
    }

    fn shutdown(&mut self) -> Result<(), NodeContractError> {
        self.trace
            .borrow_mut()
            .push(Event::Shutdown(self.node_id().as_str().to_owned()));
        self.active = false;
        Ok(())
    }
}

#[test]
fn heterogeneous_world_activation_barrier_coordinates_exact_and_quantized_nodes() -> TestResult {
    let trace = Rc::new(RefCell::new(Vec::new()));
    let mut barrier = WorldActivationBarrier::new(Id::new("world/hetero")?, U64::new(1));

    let qemu_id = ContractNodeId::new("node-a-qemu")?;
    let kvm_id = ContractNodeId::new("node-b-kvm")?;
    barrier.register_node(Box::new(StubNode::quantized(
        "node-b-kvm",
        1_000_000,
        Rc::clone(&trace),
    )?))?;
    barrier.register_node(Box::new(StubNode::exact("node-a-qemu", Rc::clone(&trace))?))?;

    assert!(matches!(
        barrier.step_node(&qemu_id, Position::at_ps(10_000)),
        Err(NodeContractError::BarrierNotActive { .. })
    ));

    let receipt = barrier.activate_all(Position::ZERO)?;
    assert_eq!(barrier.state(), BarrierState::Active);
    assert!(receipt.timing_summary.is_heterogeneous());
    assert_eq!(receipt.timing_summary.exact_nodes, 1);
    assert_eq!(receipt.timing_summary.quantized_nodes, 1);

    assert_eq!(
        *trace.borrow(),
        vec![
            Event::Activate("node-a-qemu".to_owned()),
            Event::Activate("node-b-kvm".to_owned()),
        ]
    );

    let exact_step = barrier.step_node(&qemu_id, Position::at_ps(123_456))?;
    assert_eq!(exact_step.stop_reason, StepStopReason::ReachedCeiling);

    assert!(matches!(
        barrier.step_node(&kvm_id, Position::at_ps(500_000)),
        Err(NodeContractError::TimingViolation { .. })
    ));
    let kvm_step = barrier.step_node(&kvm_id, Position::at_ps(2_000_000))?;
    assert_eq!(kvm_step.stop_reason, StepStopReason::WindowBudgetExhausted);

    let ckpt = barrier.capture_node_checkpoint(&qemu_id, &Id::new("ckpt/0")?)?;
    barrier.step_node(&qemu_id, Position::at_ps(300_000))?;
    let restored = barrier.restore_node_checkpoint(&ckpt)?;
    assert_eq!(restored.time_ps.get(), 123_456);

    barrier.shutdown_all()?;
    assert_eq!(barrier.state(), BarrierState::ShutDown);
    Ok(())
}

#[test]
fn failed_activation_rolls_back_previously_activated_nodes_in_reverse_order() -> TestResult {
    let trace = Rc::new(RefCell::new(Vec::new()));
    let mut barrier = WorldActivationBarrier::new(Id::new("world/fail")?, U64::new(1));

    barrier.register_node(Box::new(StubNode::exact("node-0", Rc::clone(&trace))?))?;
    barrier.register_node(Box::new(StubNode::quantized(
        "node-1",
        1_000_000,
        Rc::clone(&trace),
    )?))?;
    barrier.register_node(Box::new(
        StubNode::quantized("node-2", 1_000_000, Rc::clone(&trace))?
            .with_activation_failure("host kernel lacks KVM_CAP_CRUCIBLE_CLOCK_V1"),
    ))?;
    barrier.register_node(Box::new(StubNode::exact("node-3", Rc::clone(&trace))?))?;

    let failure = barrier
        .activate_all(Position::ZERO)
        .err()
        .ok_or("expected activation failure")?;
    assert_eq!(barrier.state(), BarrierState::RolledBack);
    assert_eq!(failure.failed_node.as_str(), "node-2");
    assert!(failure.rollback_errors.is_empty());
    assert_eq!(
        failure
            .rolled_back_nodes
            .iter()
            .map(ContractNodeId::as_str)
            .collect::<Vec<_>>(),
        vec!["node-1", "node-0"]
    );

    assert_eq!(
        *trace.borrow(),
        vec![
            Event::Activate("node-0".to_owned()),
            Event::Activate("node-1".to_owned()),
            Event::Activate("node-2".to_owned()),
            Event::Shutdown("node-1".to_owned()),
            Event::Shutdown("node-0".to_owned()),
        ]
    );

    assert!(matches!(
        barrier.step_node(&ContractNodeId::new("node-0")?, Position::at_ps(1_000)),
        Err(NodeContractError::BarrierNotActive { .. })
    ));
    Ok(())
}

#[derive(Debug, Eq, PartialEq)]
struct LifecycleRunSnapshot {
    receipt: WorldActivationReceipt,
    exact_step: NodeStepOutcome,
    kvm_step: NodeStepOutcome,
    paused_pos: Position,
    checkpoint: NodeCheckpoint,
    post_ckpt_step: NodeStepOutcome,
    restored_pos: Position,
    final_state: BarrierState,
    node_trace: Vec<Event>,
}

fn run_successful_lifecycle(
    sink: Option<Arc<dyn FormalEventSink>>,
) -> Result<LifecycleRunSnapshot, Box<dyn Error>> {
    let trace = Rc::new(RefCell::new(Vec::new()));
    let mut barrier = WorldActivationBarrier::new(Id::new("world/formal-ok")?, U64::new(7));
    if let Some(sink) = sink {
        barrier = barrier.with_formal_sink(sink);
    }

    let qemu_id = ContractNodeId::new("node-a-qemu")?;
    let kvm_id = ContractNodeId::new("node-b-kvm")?;
    barrier.register_node(Box::new(StubNode::quantized(
        "node-b-kvm",
        1_000_000,
        Rc::clone(&trace),
    )?))?;
    barrier.register_node(Box::new(StubNode::exact("node-a-qemu", Rc::clone(&trace))?))?;

    let receipt = barrier.activate_all(Position::ZERO)?;
    let exact_step = barrier.step_node(&qemu_id, Position::at_ps(123_456))?;
    let kvm_step = barrier.step_node(&kvm_id, Position::at_ps(2_000_000))?;
    let paused_pos = barrier.pause_node(&qemu_id)?;
    let checkpoint = barrier.capture_node_checkpoint(&qemu_id, &Id::new("ckpt/0")?)?;
    let post_ckpt_step = barrier.step_node(&qemu_id, Position::at_ps(300_000))?;
    let restored_pos = barrier.restore_node_checkpoint(&checkpoint)?;
    barrier.shutdown_all()?;

    let final_state = barrier.state();
    let node_trace = trace.borrow().clone();
    Ok(LifecycleRunSnapshot {
        receipt,
        exact_step,
        kvm_step,
        paused_pos,
        checkpoint,
        post_ckpt_step,
        restored_pos,
        final_state,
        node_trace,
    })
}

#[derive(Debug, Eq, PartialEq)]
struct RollbackRunSnapshot {
    failed_node: ContractNodeId,
    cause: String,
    rolled_back_nodes: Vec<ContractNodeId>,
    rollback_errors: Vec<(ContractNodeId, String)>,
    final_state: BarrierState,
    node_trace: Vec<Event>,
}

fn run_rollback_scenario(
    sink: Option<Arc<dyn FormalEventSink>>,
) -> Result<RollbackRunSnapshot, Box<dyn Error>> {
    let trace = Rc::new(RefCell::new(Vec::new()));
    let mut barrier = WorldActivationBarrier::new(Id::new("world/formal-fail")?, U64::new(3));
    if let Some(sink) = sink {
        barrier = barrier.with_formal_sink(sink);
    }

    barrier.register_node(Box::new(StubNode::exact("node-0", Rc::clone(&trace))?))?;
    barrier.register_node(Box::new(StubNode::quantized(
        "node-1",
        1_000_000,
        Rc::clone(&trace),
    )?))?;
    barrier.register_node(Box::new(
        StubNode::quantized("node-2", 1_000_000, Rc::clone(&trace))?
            .with_activation_failure("host kernel lacks KVM_CAP_CRUCIBLE_CLOCK_V1"),
    ))?;
    barrier.register_node(Box::new(StubNode::exact("node-3", Rc::clone(&trace))?))?;

    let failure = barrier
        .activate_all(Position::ZERO)
        .err()
        .ok_or("expected activation failure")?;

    let node_trace = trace.borrow().clone();
    Ok(RollbackRunSnapshot {
        failed_node: failure.failed_node,
        cause: failure.cause.to_string(),
        rolled_back_nodes: failure.rolled_back_nodes,
        rollback_errors: failure
            .rollback_errors
            .into_iter()
            .map(|(id, err)| (id, err.to_string()))
            .collect(),
        final_state: barrier.state(),
        node_trace,
    })
}

#[test]
fn formal_sink_does_not_perturb_successful_barrier_lifecycle_and_emits_exact_trace() -> TestResult {
    let none_run = run_successful_lifecycle(None)?;
    let noop_run = run_successful_lifecycle(Some(Arc::new(NoopFormalEventSink)))?;
    let vec_sink = Arc::new(VecFormalEventSink::from_profile(TraceProfile::FullDebug));
    let full_run = run_successful_lifecycle(Some(vec_sink.clone()))?;

    assert_eq!(none_run, noop_run);
    assert_eq!(none_run, full_run);

    assert_eq!(
        vec_sink.snapshot(),
        vec![
            FormalTraceEvent::BarrierNodeRegistered {
                world_id: "world/formal-ok".to_owned(),
                barrier_epoch: 7,
                node_id: "node-b-kvm".to_owned(),
                is_exact: false,
            },
            FormalTraceEvent::BarrierNodeRegistered {
                world_id: "world/formal-ok".to_owned(),
                barrier_epoch: 7,
                node_id: "node-a-qemu".to_owned(),
                is_exact: true,
            },
            FormalTraceEvent::BarrierActivationStarted {
                world_id: "world/formal-ok".to_owned(),
                barrier_epoch: 7,
                time_ps: 0,
                node_order: vec!["node-a-qemu".to_owned(), "node-b-kvm".to_owned()],
            },
            FormalTraceEvent::BarrierNodeActivated {
                node_id: "node-a-qemu".to_owned(),
                time_ps: 0,
            },
            FormalTraceEvent::BarrierNodeActivated {
                node_id: "node-b-kvm".to_owned(),
                time_ps: 0,
            },
            FormalTraceEvent::BarrierActivated {
                world_id: "world/formal-ok".to_owned(),
                barrier_epoch: 7,
                node_count: 2,
            },
            FormalTraceEvent::BarrierNodeStepped {
                node_id: "node-a-qemu".to_owned(),
                ceiling_ps: 123_456,
                reached_ps: 123_456,
            },
            FormalTraceEvent::BarrierNodeStepped {
                node_id: "node-b-kvm".to_owned(),
                ceiling_ps: 2_000_000,
                reached_ps: 2_000_000,
            },
            FormalTraceEvent::BarrierNodePaused {
                node_id: "node-a-qemu".to_owned(),
            },
            FormalTraceEvent::BarrierNodeCheckpointCaptured {
                node_id: "node-a-qemu".to_owned(),
            },
            FormalTraceEvent::BarrierNodeStepped {
                node_id: "node-a-qemu".to_owned(),
                ceiling_ps: 300_000,
                reached_ps: 300_000,
            },
            FormalTraceEvent::BarrierNodeCheckpointRestored {
                node_id: "node-a-qemu".to_owned(),
            },
            FormalTraceEvent::BarrierShutDown {
                shutdown_order: vec!["node-b-kvm".to_owned(), "node-a-qemu".to_owned()],
                had_error: false,
            },
        ]
    );
    Ok(())
}

#[test]
fn formal_sink_does_not_perturb_rollback_and_emits_reverse_rollback_trace() -> TestResult {
    let none_run = run_rollback_scenario(None)?;
    let noop_run = run_rollback_scenario(Some(Arc::new(NoopFormalEventSink)))?;
    let vec_sink = Arc::new(VecFormalEventSink::from_profile(TraceProfile::FullDebug));
    let full_run = run_rollback_scenario(Some(vec_sink.clone()))?;

    assert_eq!(none_run, noop_run);
    assert_eq!(none_run, full_run);
    assert_eq!(full_run.final_state, BarrierState::RolledBack);

    assert_eq!(
        vec_sink.snapshot(),
        vec![
            FormalTraceEvent::BarrierNodeRegistered {
                world_id: "world/formal-fail".to_owned(),
                barrier_epoch: 3,
                node_id: "node-0".to_owned(),
                is_exact: true,
            },
            FormalTraceEvent::BarrierNodeRegistered {
                world_id: "world/formal-fail".to_owned(),
                barrier_epoch: 3,
                node_id: "node-1".to_owned(),
                is_exact: false,
            },
            FormalTraceEvent::BarrierNodeRegistered {
                world_id: "world/formal-fail".to_owned(),
                barrier_epoch: 3,
                node_id: "node-2".to_owned(),
                is_exact: false,
            },
            FormalTraceEvent::BarrierNodeRegistered {
                world_id: "world/formal-fail".to_owned(),
                barrier_epoch: 3,
                node_id: "node-3".to_owned(),
                is_exact: true,
            },
            FormalTraceEvent::BarrierActivationStarted {
                world_id: "world/formal-fail".to_owned(),
                barrier_epoch: 3,
                time_ps: 0,
                node_order: vec![
                    "node-0".to_owned(),
                    "node-1".to_owned(),
                    "node-2".to_owned(),
                    "node-3".to_owned(),
                ],
            },
            FormalTraceEvent::BarrierNodeActivated {
                node_id: "node-0".to_owned(),
                time_ps: 0,
            },
            FormalTraceEvent::BarrierNodeActivated {
                node_id: "node-1".to_owned(),
                time_ps: 0,
            },
            FormalTraceEvent::BarrierNodeActivationFailed {
                node_id: "node-2".to_owned(),
                reason: "activation failed on node `node-2`: host kernel lacks KVM_CAP_CRUCIBLE_CLOCK_V1".to_owned(),
            },
            FormalTraceEvent::BarrierRollbackCompleted {
                rolled_back_nodes: vec!["node-1".to_owned(), "node-0".to_owned()],
                error_count: 0,
            },
        ]
    );
    Ok(())
}

struct PanickingFormalSink;

impl FormalEventSink for PanickingFormalSink {
    fn channel_mask(&self) -> TraceChannelMask {
        TraceChannel::BARRIER.mask()
    }

    fn record(&self, _event: FormalTraceEvent) {
        panic!("observer sink panic must not perturb barrier execution");
    }
}

#[test]
fn disabled_channel_skips_emission_and_panicking_sink_is_isolated() -> TestResult {
    let net_only_sink = Arc::new(VecFormalEventSink::from_profile(TraceProfile::WorkloadNet));
    let _ = run_successful_lifecycle(Some(net_only_sink.clone()))?;
    assert!(net_only_sink.is_empty());

    let baseline = run_successful_lifecycle(None)?;
    let panicked = run_successful_lifecycle(Some(Arc::new(PanickingFormalSink)))?;
    assert_eq!(baseline, panicked);

    // Dynamic sink replacement via set_formal_sink works before and after activation.
    let trace = Rc::new(RefCell::new(Vec::new()));
    let mut barrier = WorldActivationBarrier::new(Id::new("world/swap")?, U64::new(1));
    barrier.register_node(Box::new(StubNode::exact("node-a", Rc::clone(&trace))?))?;
    let late_sink = Arc::new(VecFormalEventSink::new(TraceChannel::BARRIER.mask()));
    barrier.set_formal_sink(Some(late_sink.clone()));
    barrier.activate_all(Position::ZERO)?;
    barrier.set_formal_sink(None);
    barrier.shutdown_all()?;

    assert_eq!(
        late_sink.snapshot(),
        vec![
            FormalTraceEvent::BarrierActivationStarted {
                world_id: "world/swap".to_owned(),
                barrier_epoch: 1,
                time_ps: 0,
                node_order: vec!["node-a".to_owned()],
            },
            FormalTraceEvent::BarrierNodeActivated {
                node_id: "node-a".to_owned(),
                time_ps: 0,
            },
            FormalTraceEvent::BarrierActivated {
                world_id: "world/swap".to_owned(),
                barrier_epoch: 1,
                node_count: 1,
            },
        ]
    );
    Ok(())
}
