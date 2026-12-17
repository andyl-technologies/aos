//! Focused unit and integration tests for campaign-scoped hot-forking.

// crucible-lint: allow panic-shortcut -- unit tests use expect for failure localization.
#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crucible_campaign::{
    BooleanDomain, CampaignHash, ChoiceClassContext, ChoiceDomain, ChoiceSource, ChoiceValue,
    ConfigurationId, SelectableDeclaration, StopCondition,
};
use crucible_engine::{
    Configuration, EventLog, ExecutionFingerprint, FingerprintSample, Icount, MarkerId, NodeId,
    NodeTemplate, ObservableEvent, Plan, Properties, QuantumOutcome, QuantumRequest,
    QuantumTerminalVerdict, ReadyPoint, ScenarioDef, ScenarioSelectableLimits, ScenarioSelectables,
    Schedule, SchedulerError, SchedulerEventLogEntry, Seed, SelectionDecision,
    SignalFaultCampaignReplayPlan, VirtualTime, VmArchitecture, WhiteBoxPolicy, World, WorldNode,
};
use crucible_qemu_host::QemuNodeSelectablePendingRequest;
use crucible_qemu_protocol::selectable_catalog_plan::SelectablePlanPendingRequest;
use crucible_qemu_protocol::{SelectionReply, SelectionRequest};
use crucible_store::content_store::{MemoryBlobBackend, MemoryRefBackend};

use super::pool::CampaignRunHotForkFallbackAuthenticationError;
use super::*;
use crate::qemu_campaign_lifecycle::campaign_run::{
    GuardedCampaignExploration, GuardedCampaignExplorationCompletion,
    GuardedCampaignExplorationStrategy, run_guarded_default_campaign_with_runner,
};
use crate::qemu_campaign_lifecycle::{
    QemuDecisionPointPromotion, QemuFreshAttemptLifecycleFactory, QemuFreshAttemptLifecycleOwner,
};
use crate::qemu_hot_fork_world::HotForkAnchorRoot;
use crate::qemu_hot_fork_world_factory::{
    QemuHotForkWorldLifecycleFactory, QemuHotForkWorldLifecycleOwner,
    QemuHotForkWorldLifecycleStart,
};
use crate::vm_lifecycle::StateRootV0;
use crate::{
    AttemptExecutionRuntimeBasis, AttemptHostResourceFactory, CapturedAttemptCheckpoint,
    CrucibleCampaignArtifactStore, CrucibleResolvedAttemptStart, HotCheckpointFallback,
    HotCheckpointFallbackAuthenticator, HotCheckpointPoolKey, ProductionFaultEvidenceSnapshot,
    QemuFreshModeledDriver, QemuFreshStartMaterialization, QemuHotForkSourceWorldBoundary,
    UnprivilegedAttemptHostConfig,
};

fn multi_choice_scenario(memory_mib: u32, node_count: usize) -> (ScenarioDefForm, NodeId) {
    let mut nodes = Vec::with_capacity(node_count);
    for index in 0..node_count {
        nodes.push(WorldNode {
            id: NodeId {
                name: format!("vm-{index}"),
            },
            arch: VmArchitecture::X86_64,
            memory_mib,
            cmdline: String::from("console=ttyS0"),
            kernel: None,
            initrd: None,
            root_image: None,
            smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
            ready_point: ReadyPoint::AgentSignal,
            white_box: WhiteBoxPolicy::Enabled,
        });
    }
    let primary = nodes[0].id.clone();
    let world = World::from_nodes(nodes).expect("valid test world");
    let domain = ChoiceDomain::Boolean(BooleanDomain::new(1).expect("boolean domain"));
    let make_decl = |name: &str| {
        SelectableDeclaration::new(
            name,
            ChoiceSource::Guest {
                node: primary.name.clone(),
                protocol_version: u32::from(crucible_qemu_protocol::SELECTABLE_PROTOCOL_VERSION),
            },
            domain.clone(),
            ChoiceValue::Boolean(false),
            ChoiceClassContext::new(BTreeSet::new()).expect("choice class"),
            BTreeSet::new(),
            true,
        )
        .expect("selectable declaration")
    };
    let selectables = ScenarioSelectables::new(
        &world,
        ScenarioSelectableLimits::new(4, 8, 16, 32).expect("selectable limits"),
        vec![make_decl("choice.depth1"), make_decl("choice.depth2")],
    )
    .expect("scenario selectables");
    let scenario = ScenarioDefForm::from_components(
        &world,
        &Plan::empty(),
        &Properties::empty(),
        Seed::from_u64(0x5ea1_c400_0000_0001),
    )
    .expect("scenario form")
    .with_selectables(selectables)
    .expect("attach selectables");
    (scenario, primary)
}

fn test_run_request(
    scenario: ScenarioDefForm,
    temp: &tempfile::TempDir,
    exploration: Option<GuardedCampaignExploration>,
) -> GuardedDefaultCampaignRunRequest {
    let lifecycle = ProductionVmLifecycleConfig::new(
        PathBuf::from("/nonexistent/qemu-system-x86_64"),
        PathBuf::from("/nonexistent/libcrucible_plugin.so"),
        PathBuf::from("/nonexistent/vmlinuz"),
        PathBuf::from("/nonexistent/root.ext4"),
        temp.path().join("run-state"),
    )
    .with_run_ceiling_ticks(1_000_000)
    .with_quantum_budget(64);
    let host = crate::QemuAttemptHostConfig::Unprivileged(
        UnprivilegedAttemptHostConfig::new(
            temp.path().join("storage"),
            "hot-fork-test",
            Duration::from_secs(1),
        )
        .expect("unprivileged host config"),
    );
    let resources = AttemptResourceLimits::new(4, 2 * 1024 * 1024 * 1024, 512 * 1024 * 1024, 64)
        .expect("attempt resource limits");
    let mut request = GuardedDefaultCampaignRunRequest::new(
        scenario,
        Seed::from_u64(0x5ea1_c400_0000_0001),
        "0.1.0-test",
        String::from("test-qemu-build-id"),
        lifecycle,
        host,
        resources,
    );
    if let Some(exploration) = exploration {
        request = request.with_exploration(exploration);
    }
    request
}

fn pending_request(
    node: &NodeId,
    selectable_name: &str,
    request_id: u64,
    trap_tick_ps: u64,
) -> QemuNodeSelectablePendingRequest {
    let raw = SelectionRequest::new(request_id, selectable_name, selectable_name, None, 256)
        .expect("selection request");
    let plan = SelectablePlanPendingRequest::new(raw, request_id, trap_tick_ps, 0, 0x1000);
    QemuNodeSelectablePendingRequest::from_test_parts(node.clone(), plan)
}

/// Snapshot of a simulated settled VM world stored inside the test anchor pool.
#[derive(Clone)]
struct SimulatedAnchorSnapshot {
    configuration: Configuration,
    event_log: EventLog,
    event_log_entries: Vec<SchedulerEventLogEntry>,
    frontier: VirtualTime,
    completed_quanta: u64,
    stage: SimulatedStage,
    pending: Vec<QemuNodeSelectablePendingRequest>,
    selected_values: Vec<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SimulatedStage {
    Genesis,
    PostBoot,
    Choice1Pending,
    Choice1Selected,
    Choice2Pending,
    Choice2Selected,
    Terminal,
}

/// Deterministic simulated lifecycle modeling Linux boot (`setup_complete`)
/// plus a two-level binary guest-selectable decision tree.
struct SimulatedTreeLifecycle {
    node: NodeId,
    runtime_basis: Option<AttemptExecutionRuntimeBasis>,
    configuration: Configuration,
    event_log: EventLog,
    retained_prefix: Vec<SchedulerEventLogEntry>,
    frontier: VirtualTime,
    completed_quanta: u64,
    stage: SimulatedStage,
    pending: Vec<QemuNodeSelectablePendingRequest>,
    selected_values: Vec<bool>,
    fail_on_both_true: bool,
    decision_points_checkpoint_ready: bool,
}

impl SimulatedTreeLifecycle {
    fn fresh(
        node: NodeId,
        scenario: ScenarioDef,
        fail_on_both_true: bool,
        decision_points_checkpoint_ready: bool,
    ) -> Self {
        Self {
            node,
            runtime_basis: None,
            configuration: Configuration::genesis(scenario),
            event_log: EventLog::new(),
            retained_prefix: Vec::new(),
            frontier: VirtualTime::default(),
            completed_quanta: 0,
            stage: SimulatedStage::Genesis,
            pending: Vec::new(),
            selected_values: Vec::new(),
            fail_on_both_true,
            decision_points_checkpoint_ready,
        }
    }

    fn from_snapshot(
        node: NodeId,
        runtime_basis: AttemptExecutionRuntimeBasis,
        snapshot: &SimulatedAnchorSnapshot,
        fail_on_both_true: bool,
        decision_points_checkpoint_ready: bool,
    ) -> Self {
        Self {
            node,
            runtime_basis: Some(runtime_basis),
            configuration: snapshot.configuration.clone(),
            event_log: snapshot.event_log.clone(),
            retained_prefix: snapshot.event_log_entries.clone(),
            frontier: snapshot.frontier,
            completed_quanta: snapshot.completed_quanta,
            stage: snapshot.stage,
            pending: snapshot.pending.clone(),
            selected_values: snapshot.selected_values.clone(),
            fail_on_both_true,
            decision_points_checkpoint_ready,
        }
    }

    fn snapshot(&self) -> SimulatedAnchorSnapshot {
        SimulatedAnchorSnapshot {
            configuration: self.configuration.clone(),
            event_log: self.event_log.clone(),
            event_log_entries: self.retained_prefix.clone(),
            frontier: self.frontier,
            completed_quanta: self.completed_quanta,
            stage: self.stage,
            pending: self.pending.clone(),
            selected_values: self.selected_values.clone(),
        }
    }
}

impl QemuFreshAttemptLifecycleOwner for SimulatedTreeLifecycle {
    fn enable_signal_fault_campaign_promotion(&mut self) {}

    fn set_attempt_stop_frontier(
        &mut self,
        _frontier: Option<VirtualTime>,
    ) -> Result<(), SchedulerError> {
        Ok(())
    }

    fn drive_quantum(&mut self, request: QuantumRequest) -> Result<QuantumOutcome, SchedulerError> {
        let handoff =
            crucible_qemu_protocol::selectable_catalog_plan::SELECTABLE_NATIVE_HANDOFF_TICKS_PS;
        let step = handoff.saturating_mul(2).max(100);
        self.completed_quanta = self.completed_quanta.saturating_add(1);
        self.frontier.ticks = self.frontier.ticks.saturating_add(step);
        self.configuration = request.configuration.clone();

        let trap_tick_ps = self.frontier.ticks.saturating_sub(handoff);
        let marker_name = match self.stage {
            SimulatedStage::Genesis => {
                self.stage = SimulatedStage::PostBoot;
                "lifecycle.setup_complete"
            }
            SimulatedStage::PostBoot => {
                self.stage = SimulatedStage::Choice1Pending;
                self.pending.push(pending_request(
                    &self.node,
                    "choice.depth1",
                    1,
                    trap_tick_ps,
                ));
                "choice.depth1.ready"
            }
            SimulatedStage::Choice1Selected => {
                self.stage = SimulatedStage::Choice2Pending;
                self.pending.push(pending_request(
                    &self.node,
                    "choice.depth2",
                    2,
                    trap_tick_ps,
                ));
                "choice.depth2.ready"
            }
            SimulatedStage::Choice2Selected => {
                self.stage = SimulatedStage::Terminal;
                "workload.terminal"
            }
            SimulatedStage::Choice1Pending
            | SimulatedStage::Choice2Pending
            | SimulatedStage::Terminal => "idle.quantum",
        };

        let append = self
            .event_log
            .append_observable_events([ObservableEvent::guest_marker(
                Icount {
                    retired: self.frontier.ticks,
                },
                self.node.clone(),
                MarkerId::from_name(marker_name),
            )])?;
        self.retained_prefix.extend(append.entries.clone());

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
        (self.stage == SimulatedStage::Terminal).then(|| {
            if self.fail_on_both_true && self.selected_values.len() == 2 {
                QuantumTerminalVerdict::Failed(vec![String::from("depth2-invariant")])
            } else {
                QuantumTerminalVerdict::Passed
            }
        })
    }

    fn prepare_terminal_checkpoint(
        &mut self,
        _cause: crucible_engine::CheckpointTerminalCause,
    ) -> Result<(), SchedulerError> {
        Ok(())
    }

    fn exact_checkpoint_ready(&mut self) -> Result<bool, SchedulerError> {
        Ok(self.decision_points_checkpoint_ready)
    }

    fn drain_pending_selectable_requests(
        &mut self,
    ) -> Result<Vec<QemuNodeSelectablePendingRequest>, SchedulerError> {
        // Keep pending requests idempotent until replied, matching real QEMU
        // guest-selectable semantics so promoted anchors preserve pending choices.
        Ok(self.pending.clone())
    }

    fn apply_selectable_reply(
        &mut self,
        _parent: &Configuration,
        _decision: SelectionDecision,
        selected: &Configuration,
        _pending: &QemuNodeSelectablePendingRequest,
        reply: &SelectionReply,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        let value_bytes =
            reply
                .selected_value()
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: String::from("expected boolean selection reply"),
                })?;
        let value = value_bytes.first().copied().unwrap_or(0) != 0;
        self.pending.clear();
        self.selected_values.push(value);
        self.configuration = selected.clone();
        self.stage = match self.stage {
            SimulatedStage::Choice1Pending => SimulatedStage::Choice1Selected,
            SimulatedStage::Choice2Pending => SimulatedStage::Choice2Selected,
            other => other,
        };
        Ok(Vec::new())
    }

    fn capture_attempt_checkpoint(
        &mut self,
        _context: &AttemptExecutionContext,
    ) -> Result<CapturedAttemptCheckpoint, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("simulated test lifecycle has no raw checkpoint capture"),
        })
    }

    fn replay_launch_profiles(
        &self,
    ) -> Result<Vec<crate::ProductionVmNodeReplayLaunchProfile>, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("simulated test lifecycle has no launch profiles"),
        })
    }

    fn fault_evidence_snapshot(&self) -> Result<ProductionFaultEvidenceSnapshot, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("simulated test lifecycle has no fault evidence"),
        })
    }

    fn pending_network_output_count(&self) -> usize {
        0
    }

    fn sample_fingerprint(&mut self, node: NodeId) -> Result<FingerprintSample, SchedulerError> {
        Ok(FingerprintSample {
            node,
            at: self.frontier,
            fingerprint: ExecutionFingerprint {
                hash: ContentHash::from_bytes(b"simulated-hot-fork-fingerprint"),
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

impl QemuHotForkWorldLifecycleOwner for SimulatedTreeLifecycle {
    fn runtime_basis(&self) -> AttemptExecutionRuntimeBasis {
        self.runtime_basis.expect("hot-fork runtime basis")
    }

    fn start_materialization(&self) -> Result<QemuFreshStartMaterialization, SchedulerError> {
        let bytes = self
            .retained_prefix
            .iter()
            .map(SchedulerEventLogEntry::canonical_material_len)
            .sum();
        Ok(QemuFreshStartMaterialization::from_resume_parts(
            self.configuration.clone(),
            self.retained_prefix.clone(),
            bytes,
            self.completed_quanta,
            self.frontier,
            crucible_engine::SchedulerQuiescence::default(),
            None,
        ))
    }

    fn reconcile_execution_disposition(
        &mut self,
        _disposition: AttemptExecutionDisposition,
    ) -> Result<AttemptExecutionReconciliationStep, crucible_control_api::LifecycleApiError> {
        Ok(AttemptExecutionReconciliationStep::Complete)
    }
}

/// Simulated bounded anchor store modeling pool retention, eviction, and orderly shutdown.
struct SimulatedAnchorPool {
    anchors: SharedHotForkAnchorCatalog,
    snapshots: Mutex<BTreeMap<ExactCheckpointId, SimulatedAnchorSnapshot>>,
    insertion_order: Mutex<Vec<(ExactCheckpointId, bool)>>,
    max_templates: usize,
    live_sources: Arc<AtomicUsize>,
    decline_hot_fork: Arc<AtomicBool>,
}

impl SimulatedAnchorPool {
    fn new(max_templates: usize) -> Arc<Self> {
        Arc::new(Self {
            anchors: Arc::new(Mutex::new(HotForkAnchorCatalog::new())),
            snapshots: Mutex::new(BTreeMap::new()),
            insertion_order: Mutex::new(Vec::new()),
            max_templates,
            live_sources: Arc::new(AtomicUsize::new(0)),
            decline_hot_fork: Arc::new(AtomicBool::new(false)),
        })
    }

    fn admit(
        &self,
        lineage: CampaignLineageId,
        node: &NodeId,
        snapshot: SimulatedAnchorSnapshot,
        kind: &str,
        pinned: bool,
    ) {
        let scenario = snapshot.configuration.def.id();
        let config_id = snapshot.configuration.id();
        let cp = campaign_anchor_boundary_id(lineage, scenario, config_id, kind)
            .expect("anchor checkpoint id");
        let mut snapshots = self.snapshots.lock().expect("snapshots");
        if snapshots.contains_key(&cp) {
            return;
        }
        if snapshots.len() >= self.max_templates {
            let mut order = self.insertion_order.lock().expect("order");
            if let Some(pos) = order.iter().position(|(_, is_pinned)| !is_pinned) {
                let (victim_cp, _) = order.remove(pos);
                if let Some(victim) = snapshots.remove(&victim_cp) {
                    self.live_sources.fetch_sub(1, Ordering::SeqCst);
                    self.anchors.lock().expect("anchors").remove_if_boundary(
                        lineage,
                        victim.configuration.def.id(),
                        victim.configuration.id(),
                        QemuHotForkSourceWorldBoundary::ExactCheckpoint(victim_cp),
                    );
                }
            } else {
                return;
            }
        }
        let anchor = HotForkAnchorRoot::new(
            lineage,
            snapshot.configuration.clone(),
            QemuHotForkSourceWorldBoundary::ExactCheckpoint(cp),
            StateRootV0::from_hash(config_id),
            vec![node.clone()],
        )
        .expect("anchor root");
        snapshots.insert(cp, snapshot);
        self.insertion_order
            .lock()
            .expect("order")
            .push((cp, pinned));
        self.anchors.lock().expect("anchors").register(anchor);
        self.live_sources.fetch_add(1, Ordering::SeqCst);
    }

    fn orderly_shutdown(&self) {
        let drained = {
            let mut snapshots = self.snapshots.lock().expect("snapshots");
            let count = snapshots.len();
            snapshots.clear();
            count
        };
        self.live_sources.fetch_sub(drained, Ordering::SeqCst);
        self.insertion_order.lock().expect("order").clear();
        self.anchors.lock().expect("anchors").clear();
    }
}

struct SimulatedFreshFactory {
    node: NodeId,
    pool: Option<Arc<SimulatedAnchorPool>>,
    starts: Arc<AtomicUsize>,
    fail_on_both_true: bool,
    decision_points_checkpoint_ready: bool,
    fail_after_starts: Option<usize>,
    staged: Option<(CampaignLineageId, SimulatedAnchorSnapshot)>,
}

impl QemuFreshAttemptLifecycleFactory for SimulatedFreshFactory {
    type Lifecycle = SimulatedTreeLifecycle;
    type Error = io::Error;

    fn start_fresh_lifecycle(
        &mut self,
        scenario: &ScenarioDef,
        _source: &ScenarioDefForm,
        _start: &Configuration,
        _signal_fault_replay: &SignalFaultCampaignReplayPlan,
        _context: &AttemptExecutionContext,
    ) -> Result<Self::Lifecycle, AttemptWorkerFailure<Self::Error>> {
        let current = self.starts.fetch_add(1, Ordering::SeqCst);
        if self.fail_after_starts.is_some_and(|limit| current >= limit) {
            return Err(AttemptWorkerFailure::Terminal(io::Error::other(
                "injected fresh start failure",
            )));
        }
        Ok(SimulatedTreeLifecycle::fresh(
            self.node.clone(),
            scenario.clone(),
            self.fail_on_both_true,
            self.decision_points_checkpoint_ready,
        ))
    }

    fn try_promote_decision_point(
        &mut self,
        lifecycle: Self::Lifecycle,
        input: &CrucibleAttemptExecution,
        _context: &AttemptExecutionContext,
        _configuration: &Configuration,
    ) -> Result<QemuDecisionPointPromotion<Self::Lifecycle>, SchedulerError> {
        let Some(_pool) = &self.pool else {
            return Ok(QemuDecisionPointPromotion::Declined(lifecycle));
        };
        let Ok(lineage) = input.lineage().id() else {
            return Ok(QemuDecisionPointPromotion::Declined(lifecycle));
        };
        self.staged = Some((lineage, lifecycle.snapshot()));
        Ok(QemuDecisionPointPromotion::Promoted)
    }

    fn reconcile_promoted_decision_point(&mut self, disposition: AttemptExecutionDisposition) {
        let Some((lineage, snapshot)) = self.staged.take() else {
            return;
        };
        if matches!(disposition, AttemptExecutionDisposition::Observation(_))
            && let Some(pool) = &self.pool
        {
            pool.admit(lineage, &self.node, snapshot, "decision-point-fresh", true);
        }
    }

    fn quarantine_promoted_decision_point(&mut self) {
        self.staged = None;
    }
}

struct SimulatedHotForkFactory {
    node: NodeId,
    pool: Arc<SimulatedAnchorPool>,
    starts: Arc<AtomicUsize>,
    post_boot_captures: Arc<AtomicUsize>,
    post_boot_captured: bool,
    fail_on_both_true: bool,
    decision_points_checkpoint_ready: bool,
    staged: Option<(CampaignLineageId, SimulatedAnchorSnapshot)>,
}

impl QemuHotForkWorldLifecycleFactory for SimulatedHotForkFactory {
    type Lifecycle = SimulatedTreeLifecycle;
    type Error = io::Error;

    fn try_start(
        &mut self,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
    ) -> Result<QemuHotForkWorldLifecycleStart<Self::Lifecycle>, AttemptWorkerFailure<Self::Error>>
    {
        if self.pool.decline_hot_fork.load(Ordering::SeqCst) {
            return Ok(QemuHotForkWorldLifecycleStart::Declined);
        }
        if let Some(cp) = context.resume_checkpoint() {
            let snapshot = self
                .pool
                .snapshots
                .lock()
                .expect("snapshots")
                .get(&cp)
                .cloned();
            if let Some(snapshot) = snapshot {
                self.starts.fetch_add(1, Ordering::SeqCst);
                return Ok(QemuHotForkWorldLifecycleStart::Started(
                    SimulatedTreeLifecycle::from_snapshot(
                        self.node.clone(),
                        context.runtime_basis().expect("runtime basis"),
                        &snapshot,
                        self.fail_on_both_true,
                        self.decision_points_checkpoint_ready,
                    ),
                ));
            }
            return Ok(QemuHotForkWorldLifecycleStart::Declined);
        }

        // Simulate demand-side one-shot post-boot (`setup_complete`) capture
        // when a branch misses all retained anchors (e.g. non-checkpoint-ready root).
        if matches!(input.start(), CrucibleResolvedAttemptStart::Branch { .. })
            && !self.post_boot_captured
        {
            self.post_boot_captured = true;
            self.post_boot_captures.fetch_add(1, Ordering::SeqCst);
            let lineage = input.lineage().id().expect("lineage");
            let mut boot = SimulatedTreeLifecycle::fresh(
                self.node.clone(),
                input.scenario().scenario_def(),
                self.fail_on_both_true,
                true,
            );
            let _ = boot
                .drive_quantum(QuantumRequest {
                    configuration: Configuration::genesis(input.scenario().scenario_def()),
                    control: Vec::new(),
                })
                .expect("boot quantum reaches setup_complete");
            assert_eq!(boot.stage, SimulatedStage::PostBoot);
            self.pool.admit(
                lineage,
                &self.node,
                boot.snapshot(),
                "post-boot-setup-complete",
                true,
            );
        }

        Ok(QemuHotForkWorldLifecycleStart::Declined)
    }

    fn recover(&mut self, _lifecycle: Self::Lifecycle) -> Result<(), Self::Lifecycle> {
        Ok(())
    }

    fn quarantine(&mut self, _lifecycle: Self::Lifecycle) {}

    fn try_promote_decision_point(
        &mut self,
        lifecycle: Self::Lifecycle,
        input: &CrucibleAttemptExecution,
        _context: &AttemptExecutionContext,
        _configuration: &Configuration,
    ) -> Result<QemuDecisionPointPromotion<Self::Lifecycle>, SchedulerError> {
        let Ok(lineage) = input.lineage().id() else {
            return Ok(QemuDecisionPointPromotion::Declined(lifecycle));
        };
        self.staged = Some((lineage, lifecycle.snapshot()));
        Ok(QemuDecisionPointPromotion::Promoted)
    }

    fn reconcile_promoted_decision_point(&mut self, disposition: AttemptExecutionDisposition) {
        let Some((lineage, snapshot)) = self.staged.take() else {
            return;
        };
        if matches!(disposition, AttemptExecutionDisposition::Observation(_)) {
            self.pool.admit(
                lineage,
                &self.node,
                snapshot,
                "decision-point-descendant",
                false,
            );
        }
    }

    fn quarantine_promoted_decision_point(&mut self) {
        self.staged = None;
    }
}

#[test]
fn exploration_campaign_hot_fork_reuses_promoted_decision_points_with_bit_exact_determinism() {
    let temp = tempfile::TempDir::new().expect("tempdir");
    let (scenario, node) = multi_choice_scenario(256, 1);
    let exploration = GuardedCampaignExploration::new(
        7,
        Some(2),
        false,
        GuardedCampaignExplorationStrategy::BreadthFirst,
    )
    .expect("exploration");

    // 1. Cold fresh baseline.
    let cold_starts = Arc::new(AtomicUsize::new(0));
    let (cold_factory, cold_evidence) =
        QemuObservedFreshAttemptLifecycleFactory::with_evidence(SimulatedFreshFactory {
            node: node.clone(),
            pool: None,
            starts: Arc::clone(&cold_starts),
            fail_on_both_true: false,
            decision_points_checkpoint_ready: true,
            fail_after_starts: None,
            staged: None,
        });
    let cold_runner = QemuFreshExecutionRunner::new(cold_factory, QemuFreshModeledDriver);
    let cold_run = run_guarded_default_campaign_with_runner(
        test_run_request(scenario.clone(), &temp, Some(exploration)),
        cold_runner,
        cold_evidence,
    )
    .expect("cold exploration succeeds");

    // 2. Hot-first routed campaign with decision-point promotion.
    let pool = SimulatedAnchorPool::new(4);
    let fresh_starts = Arc::new(AtomicUsize::new(0));
    let hot_fork_starts = Arc::new(AtomicUsize::new(0));
    let post_boot_captures = Arc::new(AtomicUsize::new(0));
    let shared_evidence = QemuAttemptExecutionEvidence::default();

    let fresh_factory = QemuObservedFreshAttemptLifecycleFactory::with_shared_evidence(
        SimulatedFreshFactory {
            node: node.clone(),
            pool: Some(Arc::clone(&pool)),
            starts: Arc::clone(&fresh_starts),
            fail_on_both_true: false,
            decision_points_checkpoint_ready: true,
            fail_after_starts: None,
            staged: None,
        },
        shared_evidence.clone(),
    );
    let hot_fork_factory = QemuObservedFreshAttemptLifecycleFactory::with_shared_evidence(
        SimulatedHotForkFactory {
            node,
            pool: Arc::clone(&pool),
            starts: Arc::clone(&hot_fork_starts),
            post_boot_captures: Arc::clone(&post_boot_captures),
            post_boot_captured: false,
            fail_on_both_true: false,
            decision_points_checkpoint_ready: true,
            staged: None,
        },
        shared_evidence.clone(),
    );
    let router = QemuHotFirstExecutionRouter::new(
        QemuHotForkWorldExecutionRunner::new(hot_fork_factory, QemuFreshModeledDriver),
        QemuFreshExecutionRunner::new(fresh_factory, QemuFreshModeledDriver),
    )
    .with_anchor_catalog(Arc::clone(&pool.anchors));

    let hot_run = run_guarded_default_campaign_with_runner(
        test_run_request(scenario, &temp, Some(exploration)),
        router,
        shared_evidence,
    )
    .expect("hot-fork exploration succeeds");

    assert_eq!(cold_starts.load(Ordering::SeqCst), 7);
    assert_eq!(
        fresh_starts.load(Ordering::SeqCst),
        1,
        "only root discovery should cold-boot; every branch must hot-fork"
    );
    assert_eq!(
        hot_fork_starts.load(Ordering::SeqCst),
        6,
        "all 6 sibling and nested branches must hot-fork from retained decision points"
    );
    assert_eq!(post_boot_captures.load(Ordering::SeqCst), 0);
    assert_eq!(
        pool.live_sources.load(Ordering::SeqCst),
        3,
        "root decision point plus two depth-1 decision points promoted"
    );

    // Bit-exact determinism assertions across every observation and evidence field.
    assert_eq!(hot_run.observations().len(), cold_run.observations().len());
    assert_eq!(
        hot_run.branch_request_count(),
        cold_run.branch_request_count()
    );
    assert_eq!(
        hot_run.exploration_completion(),
        cold_run.exploration_completion()
    );
    assert_eq!(
        hot_run.exploration_completion(),
        Some(GuardedCampaignExplorationCompletion::Exhausted)
    );
    for (hot_obs, cold_obs) in hot_run.observations().iter().zip(cold_run.observations()) {
        assert_eq!(hot_obs.configuration(), cold_obs.configuration());
        assert_eq!(
            hot_obs.observation().properties(),
            cold_obs.observation().properties()
        );
        assert_eq!(hot_obs.observation().stop(), cold_obs.observation().stop());
    }
    assert_eq!(
        hot_run
            .replay_closure()
            .to_canonical_bytes()
            .expect("hot closure"),
        cold_run
            .replay_closure()
            .to_canonical_bytes()
            .expect("cold closure"),
    );
    assert_eq!(hot_run.evidence().quanta(), cold_run.evidence().quanta());
    assert_eq!(
        hot_run.evidence().frontier(),
        cold_run.evidence().frontier()
    );
    assert_eq!(
        hot_run.evidence().event_log_entries(),
        cold_run.evidence().event_log_entries()
    );

    // Orderly shutdown reaps every retained anchor.
    pool.orderly_shutdown();
    assert_eq!(pool.live_sources.load(Ordering::SeqCst), 0);
    assert!(pool.anchors.lock().expect("anchors").is_empty());
}

#[test]
fn exploration_campaign_reuses_post_boot_ancestor_when_decision_points_not_checkpoint_ready() {
    let temp = tempfile::TempDir::new().expect("tempdir");
    let (scenario, node) = multi_choice_scenario(256, 1);
    let exploration = GuardedCampaignExploration::new(
        7,
        Some(2),
        false,
        GuardedCampaignExplorationStrategy::BreadthFirst,
    )
    .expect("exploration");

    let cold_starts = Arc::new(AtomicUsize::new(0));
    let (cold_factory, cold_evidence) =
        QemuObservedFreshAttemptLifecycleFactory::with_evidence(SimulatedFreshFactory {
            node: node.clone(),
            pool: None,
            starts: Arc::clone(&cold_starts),
            fail_on_both_true: false,
            decision_points_checkpoint_ready: false,
            fail_after_starts: None,
            staged: None,
        });
    let cold_run = run_guarded_default_campaign_with_runner(
        test_run_request(scenario.clone(), &temp, Some(exploration)),
        QemuFreshExecutionRunner::new(cold_factory, QemuFreshModeledDriver),
        cold_evidence,
    )
    .expect("cold exploration succeeds");

    // With `decision_points_checkpoint_ready == false`, no NextChoice boundary
    // can be promoted directly; the one-shot post-boot (`setup_complete`)
    // template is captured once on the first branch and reused for ALL 6 branches!
    let pool = SimulatedAnchorPool::new(4);
    let fresh_starts = Arc::new(AtomicUsize::new(0));
    let hot_fork_starts = Arc::new(AtomicUsize::new(0));
    let post_boot_captures = Arc::new(AtomicUsize::new(0));
    let shared_evidence = QemuAttemptExecutionEvidence::default();

    let fresh_factory = QemuObservedFreshAttemptLifecycleFactory::with_shared_evidence(
        SimulatedFreshFactory {
            node: node.clone(),
            pool: Some(Arc::clone(&pool)),
            starts: Arc::clone(&fresh_starts),
            fail_on_both_true: false,
            decision_points_checkpoint_ready: false,
            fail_after_starts: None,
            staged: None,
        },
        shared_evidence.clone(),
    );
    let hot_fork_factory = QemuObservedFreshAttemptLifecycleFactory::with_shared_evidence(
        SimulatedHotForkFactory {
            node,
            pool: Arc::clone(&pool),
            starts: Arc::clone(&hot_fork_starts),
            post_boot_captures: Arc::clone(&post_boot_captures),
            post_boot_captured: false,
            fail_on_both_true: false,
            decision_points_checkpoint_ready: false,
            staged: None,
        },
        shared_evidence.clone(),
    );
    let router = QemuHotFirstExecutionRouter::new(
        QemuHotForkWorldExecutionRunner::new(hot_fork_factory, QemuFreshModeledDriver),
        QemuFreshExecutionRunner::new(fresh_factory, QemuFreshModeledDriver),
    )
    .with_anchor_catalog(Arc::clone(&pool.anchors));

    let hot_run = run_guarded_default_campaign_with_runner(
        test_run_request(scenario, &temp, Some(exploration)),
        router,
        shared_evidence,
    )
    .expect("post-boot ancestor exploration succeeds");

    assert_eq!(fresh_starts.load(Ordering::SeqCst), 1);
    assert_eq!(
        post_boot_captures.load(Ordering::SeqCst),
        1,
        "post-boot setup-complete template must be captured exactly once"
    );
    assert_eq!(
        hot_fork_starts.load(Ordering::SeqCst),
        6,
        "every branch must hot-fork from the pinned post-boot ancestor"
    );
    for (hot_obs, cold_obs) in hot_run.observations().iter().zip(cold_run.observations()) {
        assert_eq!(hot_obs.configuration(), cold_obs.configuration());
        assert_eq!(
            hot_obs.observation().properties(),
            cold_obs.observation().properties()
        );
        assert_eq!(hot_obs.observation().stop(), cold_obs.observation().stop());
    }
    assert_eq!(hot_run.evidence().quanta(), cold_run.evidence().quanta());
    assert_eq!(
        hot_run.evidence().frontier(),
        cold_run.evidence().frontier()
    );
    assert_eq!(
        hot_run.evidence().event_log_entries(),
        cold_run.evidence().event_log_entries()
    );

    pool.orderly_shutdown();
    assert_eq!(pool.live_sources.load(Ordering::SeqCst), 0);
}

#[test]
fn exploration_campaign_falls_back_cleanly_when_hot_fork_declines() {
    let temp = tempfile::TempDir::new().expect("tempdir");
    let (scenario, node) = multi_choice_scenario(256, 1);
    let exploration = GuardedCampaignExploration::new(
        7,
        Some(2),
        false,
        GuardedCampaignExplorationStrategy::BreadthFirst,
    )
    .expect("exploration");

    let pool = SimulatedAnchorPool::new(4);
    pool.decline_hot_fork.store(true, Ordering::SeqCst);
    let fresh_starts = Arc::new(AtomicUsize::new(0));
    let hot_fork_starts = Arc::new(AtomicUsize::new(0));
    let shared_evidence = QemuAttemptExecutionEvidence::default();

    let fresh_factory = QemuObservedFreshAttemptLifecycleFactory::with_shared_evidence(
        SimulatedFreshFactory {
            node: node.clone(),
            pool: Some(Arc::clone(&pool)),
            starts: Arc::clone(&fresh_starts),
            fail_on_both_true: false,
            decision_points_checkpoint_ready: true,
            fail_after_starts: None,
            staged: None,
        },
        shared_evidence.clone(),
    );
    let hot_fork_factory = QemuObservedFreshAttemptLifecycleFactory::with_shared_evidence(
        SimulatedHotForkFactory {
            node,
            pool: Arc::clone(&pool),
            starts: Arc::clone(&hot_fork_starts),
            post_boot_captures: Arc::new(AtomicUsize::new(0)),
            post_boot_captured: false,
            fail_on_both_true: false,
            decision_points_checkpoint_ready: true,
            staged: None,
        },
        shared_evidence.clone(),
    );
    let router = QemuHotFirstExecutionRouter::new(
        QemuHotForkWorldExecutionRunner::new(hot_fork_factory, QemuFreshModeledDriver),
        QemuFreshExecutionRunner::new(fresh_factory, QemuFreshModeledDriver),
    )
    .with_anchor_catalog(Arc::clone(&pool.anchors));

    let completed = run_guarded_default_campaign_with_runner(
        test_run_request(scenario, &temp, Some(exploration)),
        router,
        shared_evidence,
    )
    .expect("declined hot-fork falls back to fresh replay seamlessly");

    assert_eq!(hot_fork_starts.load(Ordering::SeqCst), 0);
    assert_eq!(fresh_starts.load(Ordering::SeqCst), 7);
    assert_eq!(completed.observations().len(), 7);
    assert_eq!(
        completed.exploration_completion(),
        Some(GuardedCampaignExplorationCompletion::Exhausted)
    );
    pool.orderly_shutdown();
    assert_eq!(pool.live_sources.load(Ordering::SeqCst), 0);
}

#[test]
fn exploration_orderly_shutdown_cleans_up_on_early_finding_stop_and_error() {
    let temp = tempfile::TempDir::new().expect("tempdir");
    let (scenario, node) = multi_choice_scenario(256, 1);

    // 1. Early stop on finding (`stop_on_finding = true`).
    let finding_exploration = GuardedCampaignExploration::new(
        7,
        Some(2),
        true,
        GuardedCampaignExplorationStrategy::BreadthFirst,
    )
    .expect("finding exploration");
    let finding_pool = SimulatedAnchorPool::new(4);
    let finding_evidence = QemuAttemptExecutionEvidence::default();
    let finding_router = QemuHotFirstExecutionRouter::new(
        QemuHotForkWorldExecutionRunner::new(
            QemuObservedFreshAttemptLifecycleFactory::with_shared_evidence(
                SimulatedHotForkFactory {
                    node: node.clone(),
                    pool: Arc::clone(&finding_pool),
                    starts: Arc::new(AtomicUsize::new(0)),
                    post_boot_captures: Arc::new(AtomicUsize::new(0)),
                    post_boot_captured: false,
                    fail_on_both_true: true,
                    decision_points_checkpoint_ready: true,
                    staged: None,
                },
                finding_evidence.clone(),
            ),
            QemuFreshModeledDriver,
        ),
        QemuFreshExecutionRunner::new(
            QemuObservedFreshAttemptLifecycleFactory::with_shared_evidence(
                SimulatedFreshFactory {
                    node: node.clone(),
                    pool: Some(Arc::clone(&finding_pool)),
                    starts: Arc::new(AtomicUsize::new(0)),
                    fail_on_both_true: true,
                    decision_points_checkpoint_ready: true,
                    fail_after_starts: None,
                    staged: None,
                },
                finding_evidence.clone(),
            ),
            QemuFreshModeledDriver,
        ),
    )
    .with_anchor_catalog(Arc::clone(&finding_pool.anchors));

    let finding_run = run_guarded_default_campaign_with_runner(
        test_run_request(scenario.clone(), &temp, Some(finding_exploration)),
        finding_router,
        finding_evidence,
    )
    .expect("early finding stop succeeds");
    assert_eq!(
        finding_run.exploration_completion(),
        Some(GuardedCampaignExplorationCompletion::Finding)
    );
    assert!(finding_pool.live_sources.load(Ordering::SeqCst) > 0);
    finding_pool.orderly_shutdown();
    assert_eq!(finding_pool.live_sources.load(Ordering::SeqCst), 0);
    assert!(finding_pool.anchors.lock().expect("anchors").is_empty());

    // 2. Runner failure exit path still cleans up all retained anchors.
    let error_pool = SimulatedAnchorPool::new(4);
    error_pool.decline_hot_fork.store(true, Ordering::SeqCst);
    let error_evidence = QemuAttemptExecutionEvidence::default();
    let error_router = QemuHotFirstExecutionRouter::new(
        QemuHotForkWorldExecutionRunner::new(
            QemuObservedFreshAttemptLifecycleFactory::with_shared_evidence(
                SimulatedHotForkFactory {
                    node: node.clone(),
                    pool: Arc::clone(&error_pool),
                    starts: Arc::new(AtomicUsize::new(0)),
                    post_boot_captures: Arc::new(AtomicUsize::new(0)),
                    post_boot_captured: false,
                    fail_on_both_true: false,
                    decision_points_checkpoint_ready: true,
                    staged: None,
                },
                error_evidence.clone(),
            ),
            QemuFreshModeledDriver,
        ),
        QemuFreshExecutionRunner::new(
            QemuObservedFreshAttemptLifecycleFactory::with_shared_evidence(
                SimulatedFreshFactory {
                    node,
                    pool: Some(Arc::clone(&error_pool)),
                    starts: Arc::new(AtomicUsize::new(0)),
                    fail_on_both_true: false,
                    decision_points_checkpoint_ready: true,
                    fail_after_starts: Some(1),
                    staged: None,
                },
                error_evidence.clone(),
            ),
            QemuFreshModeledDriver,
        ),
    )
    .with_anchor_catalog(Arc::clone(&error_pool.anchors));

    let err = run_guarded_default_campaign_with_runner(
        test_run_request(scenario, &temp, Some(finding_exploration)),
        error_router,
        error_evidence,
    )
    .expect_err("injected runner failure must surface");
    assert!(matches!(
        err,
        super::super::GuardedDefaultCampaignRunError::Supervisor(_)
    ));
    assert_eq!(error_pool.live_sources.load(Ordering::SeqCst), 1);
    error_pool.orderly_shutdown();
    assert_eq!(error_pool.live_sources.load(Ordering::SeqCst), 0);
    assert!(error_pool.anchors.lock().expect("anchors").is_empty());
}

#[test]
fn build_campaign_main_runner_falls_back_to_fresh_for_non_root_unauthenticated_paths() {
    let temp = tempfile::TempDir::new().expect("tempdir");
    let (scenario, _) = multi_choice_scenario(256, 1);
    let exploration = GuardedCampaignExploration::new(
        4,
        Some(2),
        false,
        GuardedCampaignExplorationStrategy::BreadthFirst,
    )
    .expect("exploration");
    let request = test_run_request(scenario, &temp, Some(exploration));

    let repository = Arc::new(CampaignRepository::new(
        Arc::new(MemoryBlobBackend::new(
            "hot-fork-build-test",
            8 * 1024 * 1024,
        )),
        Arc::new(MemoryRefBackend::new()),
    ));
    let store = CampaignExecutorStore::new(Arc::clone(&repository));
    let checkpoints = Arc::new(
        ExactCheckpointStore::new(
            Arc::new(crucible_store::content_store::DirectoryBlobBackend::new(
                "hot-fork-cp-test",
                temp.path().join("checkpoints"),
            )),
            8 * 1024 * 1024,
        )
        .expect("checkpoint store"),
    );
    let exact_retention = Arc::new(
        crate::automatic_finding_runner::CampaignRunFindingExactRetentionSource::new(
            store.clone(),
            Arc::clone(&checkpoints),
        ),
    );
    let host = SharedQemuAttemptHostResourceFactory::new(
        AttemptHostResourceFactory::open(request.host.clone()).expect("non-root host"),
    );

    let (runner, _evidence, mut teardown) = build_campaign_main_runner(
        &request,
        repository,
        store,
        checkpoints,
        exact_retention,
        host,
        None,
    );
    assert!(matches!(runner, GuardedCampaignMainRunner::Fresh(_)));
    teardown.orderly_shutdown();
}

#[test]
fn campaign_hot_fork_limits_and_fallback_authenticator_enforce_bounds_and_identity() {
    let (small_scenario, _) = multi_choice_scenario(256, 1);
    let (large_scenario, _) = multi_choice_scenario(512, 5);
    let resources = AttemptResourceLimits::new(8, 4 * 1024 * 1024 * 1024, 512 * 1024 * 1024, 64)
        .expect("limits");

    let default_policy = HotForkPoolPolicy::default();
    let (small_max, small_limits) =
        compute_campaign_hot_fork_limits(&small_scenario, resources, default_policy)
            .expect("small limits");
    assert_eq!(small_max, DEFAULT_SEARCH_HOT_FORK_MAX_TEMPLATES);
    // Underlying pool limits reserve +1 provisional staging slot for formal-oracle scoring
    // before `apply_anchor_score_and_trim` restores the steady-state `small_max` bound.
    assert_eq!(
        small_limits.maximum_templates(),
        DEFAULT_SEARCH_HOT_FORK_MAX_TEMPLATES + 1
    );

    let (large_max, large_limits) =
        compute_campaign_hot_fork_limits(&large_scenario, resources, default_policy)
            .expect("large limits");
    assert_eq!(large_max, 4);
    assert_eq!(large_limits.maximum_templates(), 5);

    // Authenticate thin fallback artifact against the campaign repository.
    let repository = Arc::new(CampaignRepository::new(
        Arc::new(MemoryBlobBackend::new(
            "hot-fork-auth-test",
            8 * 1024 * 1024,
        )),
        Arc::new(MemoryRefBackend::new()),
    ));
    let artifacts = CrucibleCampaignArtifactStore::new(Arc::clone(&repository));
    let scenario_content = artifacts
        .import_scenario(&small_scenario)
        .expect("import scenario");
    let genesis_content = artifacts
        .import_configuration(&small_scenario, &Schedule::empty())
        .expect("import genesis");
    let encoded_scenario =
        crate::encode_crucible_scenario_artifact(&small_scenario).expect("encode scenario");
    let genesis_config = Configuration::genesis(small_scenario.scenario_def());
    let lineage = crucible_campaign::CampaignLineage::new(
        encoded_scenario.scenario(),
        scenario_content,
        ConfigurationId::from_hash(CampaignHash::from_bytes(genesis_config.id().bytes)),
        genesis_content,
        String::from("0.1.0-test"),
        String::from("test-qemu"),
        BTreeMap::from([(
            String::from("control"),
            crucible_control_api::CONTROL_PROTOCOL_VERSION,
        )]),
        encoded_scenario.payload_schema(),
        crate::EXACT_CHECKPOINT_ROOT_SCHEMA_VERSION,
    )
    .expect("lineage");
    let temp = tempfile::TempDir::new().expect("auth temp");
    let campaign_name =
        crucible_campaign::CampaignName::new("hot-fork-auth-campaign").expect("campaign name");
    let principal =
        crucible_campaign::CampaignPrincipal::new("local:hot-fork-auth").expect("principal");
    let policy = super::super::local_campaign_policy::<io::Error>(
        &lineage,
        Seed::from_u64(1),
        &StopCondition::NextChoice,
        None,
        None,
    )
    .expect("policy");
    let client =
        crucible_campaign::CampaignClient::new(crucible_campaign::RepositoryCampaignService::new(
            repository.as_ref(),
            super::super::LocalRunAuthorizer {
                principal: principal.clone(),
                campaign: campaign_name.clone(),
            },
        ));
    client
        .create_campaign(
            &crucible_campaign::CreateCampaignRequest::new(
                principal,
                campaign_name,
                lineage.clone(),
                policy,
            )
            .expect("create campaign request"),
        )
        .expect("publish lineage via campaign creation");

    let store = CampaignExecutorStore::new(Arc::clone(&repository));
    let checkpoints = Arc::new(
        ExactCheckpointStore::new(
            Arc::new(crucible_store::content_store::DirectoryBlobBackend::new(
                "hot-fork-auth-cp",
                temp.path().join("auth-checkpoints"),
            )),
            4 * 1024 * 1024,
        )
        .expect("checkpoints"),
    );
    let authenticator = CampaignRunHotForkFallbackAuthenticator { store, checkpoints };
    let lineage_id = lineage.id().expect("lineage id");
    let matching_key = HotCheckpointPoolKey::new(lineage_id, genesis_config.id());
    authenticator
        .authenticate_fallback(matching_key, HotCheckpointFallback::Thin(genesis_content))
        .expect("matching thin configuration must authenticate");

    let wrong_key = HotCheckpointPoolKey::new(lineage_id, ContentHash::from_bytes(b"other"));
    assert!(matches!(
        authenticator
            .authenticate_fallback(wrong_key, HotCheckpointFallback::Thin(genesis_content)),
        Err(CampaignRunHotForkFallbackAuthenticationError::ConfigurationMismatch)
    ));
}

#[test]
fn evidence_seed_prefix_matches_sequential_fresh_recording() {
    let node = NodeId {
        name: String::from("vm-0"),
    };
    let mut log = EventLog::new();
    let q1 = log
        .append_observable_events([ObservableEvent::guest_marker(
            Icount { retired: 10 },
            node.clone(),
            MarkerId::from_name("lifecycle.setup_complete"),
        )])
        .expect("q1");
    let q2 = log
        .append_observable_events([ObservableEvent::guest_marker(
            Icount { retired: 20 },
            node,
            MarkerId::from_name("workload.terminal"),
        )])
        .expect("q2");

    let fresh = QemuAttemptExecutionEvidence::default();
    fresh.reset().expect("reset fresh");
    fresh
        .record(1, VirtualTime { ticks: 10 }, &q1.entries)
        .expect("fresh q1");
    fresh
        .record(2, VirtualTime { ticks: 20 }, &q2.entries)
        .expect("fresh q2");
    fresh.complete(&[], None, None).expect("complete fresh");

    let hot_forked = QemuAttemptExecutionEvidence::default();
    hot_forked.reset().expect("reset hot");
    hot_forked
        .seed_prefix(1, VirtualTime { ticks: 10 }, &q1.entries)
        .expect("seed prefix");
    hot_forked
        .record(2, VirtualTime { ticks: 20 }, &q2.entries)
        .expect("hot q2");
    hot_forked.complete(&[], None, None).expect("complete hot");

    let fresh_snap = fresh.snapshot().expect("fresh snapshot");
    let hot_snap = hot_forked.snapshot().expect("hot snapshot");
    assert_eq!(hot_snap.quanta(), fresh_snap.quanta());
    assert_eq!(hot_snap.frontier(), fresh_snap.frontier());
    assert_eq!(hot_snap.event_log_entries(), fresh_snap.event_log_entries());
}

#[test]
fn stop_condition_sanity_for_test_request() {
    let temp = tempfile::TempDir::new().expect("tempdir");
    let (scenario, _) = multi_choice_scenario(256, 1);
    let req = test_run_request(scenario, &temp, None);
    assert_eq!(req.discovery_stop, StopCondition::NextChoice);
}

#[test]
fn hot_fork_pool_policy_scales_by_ram_budget_supports_explicit_cap_and_validates() {
    let gib = 1024 * 1024 * 1024_u64;
    let default_policy = HotForkPoolPolicy::default();
    assert!(default_policy.validate().is_ok());

    // Default 10 GiB budget clamped to [1, 8]:
    // - 256 MiB world -> 40 -> clamped to 8
    // - 2 GiB world -> 5
    // - 2.5 GiB world (5 x 512 MiB) -> 4
    // - 16 GiB world -> 0 -> clamped to min_templates = 1
    assert_eq!(
        default_policy
            .effective_max_templates(256 * 1024 * 1024)
            .expect("small world"),
        8
    );
    assert_eq!(
        default_policy
            .effective_max_templates(2 * gib)
            .expect("medium world"),
        5
    );
    assert_eq!(
        default_policy
            .effective_max_templates(5 * 512 * 1024 * 1024)
            .expect("five-node world"),
        4
    );
    assert_eq!(
        default_policy
            .effective_max_templates(16 * gib)
            .expect("huge world"),
        1
    );

    // Custom RAM budget and expanded ceiling.
    let expanded = HotForkPoolPolicy::default()
        .with_ram_budget_bytes(32 * gib)
        .with_min_templates(2)
        .with_max_templates(16)
        .with_rate_window_nanos(500_000_000);
    let (large_scenario, _) = multi_choice_scenario(512, 5);
    let resources = AttemptResourceLimits::new(8, 4 * gib, 512 * 1024 * 1024, 64).expect("limits");
    let (expanded_max, expanded_limits) =
        compute_campaign_hot_fork_limits(&large_scenario, resources, expanded)
            .expect("expanded limits");
    assert_eq!(expanded_max, 12);
    // +1 provisional staging slot for pre-scoring promotion before trim.
    assert_eq!(expanded_limits.maximum_templates(), 13);

    // Explicit template override bypasses RAM-budget derivation.
    let explicit = HotForkPoolPolicy::default().with_explicit_max_templates(6);
    let (explicit_max, _) = compute_campaign_hot_fork_limits(&large_scenario, resources, explicit)
        .expect("explicit limits");
    assert_eq!(explicit_max, 6);

    // Fail-closed validation on invalid bounds.
    assert!(
        HotForkPoolPolicy::default()
            .with_ram_budget_bytes(0)
            .validate()
            .is_err()
    );
    assert!(
        HotForkPoolPolicy::default()
            .with_min_templates(0)
            .validate()
            .is_err()
    );
    assert!(
        HotForkPoolPolicy::default()
            .with_max_templates(0)
            .validate()
            .is_err()
    );
    assert!(
        HotForkPoolPolicy::default()
            .with_min_templates(10)
            .with_max_templates(4)
            .validate()
            .is_err()
    );
    assert!(
        HotForkPoolPolicy::default()
            .with_explicit_max_templates(0)
            .validate()
            .is_err()
    );
    assert!(
        HotForkPoolPolicy::default()
            .with_rate_window_nanos(0)
            .validate()
            .is_err()
    );
}

#[test]
fn attempt_hot_fork_eligible_admits_signal_fault_replay_and_declines_app_random() {
    use crucible_campaign::{Attempt, AttemptStart, BranchPath};
    use crucible_engine::model::{
        BindingSearchCandidateSemantics, BindingSearchChoice, SearchChoiceId,
    };
    use crucible_engine::{
        AppRandomSelectable, BackendRngEvidence, Configuration, Decision, NodeId, RngDecision,
        RngStreamId, SelectionDecision, SignalFaultCampaignReplayPlan, SignalFaultSelectable,
        VirtualTime, try_step,
    };

    let (scenario, _) = multi_choice_scenario(256, 1);
    let scenario_def = scenario.scenario_def();
    let genesis = Configuration::genesis(scenario_def.clone());
    let encoded = crate::encode_crucible_scenario_artifact(&scenario).expect("encode scenario");
    let config_artifact =
        crate::encode_crucible_configuration_artifact(&encoded, &genesis.schedule)
            .expect("encode genesis config");
    let lineage = crucible_campaign::CampaignLineage::new(
        encoded.scenario(),
        encoded.id().expect("scenario artifact id"),
        config_artifact.configuration(),
        config_artifact.id().expect("config artifact id"),
        String::from("0.1.0-test"),
        String::from("test-qemu"),
        BTreeMap::from([(
            String::from("control"),
            crucible_control_api::CONTROL_PROTOCOL_VERSION,
        )]),
        encoded.payload_schema(),
        crate::EXACT_CHECKPOINT_ROOT_SCHEMA_VERSION,
    )
    .expect("lineage");
    let root_path = BranchPath::new(Vec::new()).expect("root branch path");
    let attempt = Attempt::new(
        AttemptStart::Discover {
            configuration: config_artifact.id().expect("config artifact id"),
        },
        root_path.id().expect("path id"),
        StopCondition::NextChoice,
    )
    .expect("attempt");

    // 1. Signal-fault replay branch MUST be hot-fork eligible.
    let choice_id = SearchChoiceId::new(
        ContentHash::from_bytes(b"prog"),
        &crucible_engine::model::FaultObjectId::parse("b1").expect("binding id"),
        None,
        ContentHash::from_bytes(b"sample"),
        ContentHash::from_bytes(b"cands"),
    );
    let binding_choice = BindingSearchChoice {
        id: choice_id,
        candidates_digest: ContentHash::from_bytes(b"cands"),
        candidate_count: 2,
        candidate_semantics: BindingSearchCandidateSemantics::Outcome,
        selected_index: Some(0),
        overridden: false,
    };
    let selectable = SignalFaultSelectable::from_binding_choice(
        &genesis,
        VirtualTime { ticks: 100 },
        &binding_choice,
    )
    .expect("signal fault selectable");
    let selected = selectable
        .branch_selection(&genesis, 1)
        .expect("branch selection");
    let branch = selectable
        .resolve_branch(&selected)
        .expect("resolve branch");
    let signal_target = branch.selected().clone();
    let signal_replay = SignalFaultCampaignReplayPlan::new(signal_target.clone(), vec![branch])
        .expect("signal replay plan");
    let signal_execution = CrucibleAttemptExecution::from_test_parts(
        lineage.clone(),
        scenario.clone(),
        attempt.clone(),
        root_path.clone(),
        crate::CrucibleResolvedAttemptStart::Discover {
            configuration: signal_target,
        },
    )
    .with_test_signal_fault_replay(signal_replay);
    assert!(provider::attempt_hot_fork_eligible(&signal_execution));

    // 2. App-random branch replay MUST still decline hot-fork (sealed in cold Setup memfd).
    let stream = RngStreamId::from_name("app-random/node:6:node-0/stream:3:rng");
    let mut seeded = scenario_def
        .seed()
        .decision_rng()
        .fork_in_domain(&stream.domain, &stream.name);
    let raw = seeded.next_u64();
    let chosen = raw ^ 1;
    let live = BackendRngEvidence {
        node: NodeId {
            name: String::from("node-0"),
        },
        stream: stream.clone(),
        request_id: 1,
        width: 64,
        value: chosen,
    };
    let after_draw = try_step(
        &genesis,
        Decision::RngDraw(RngDecision::ordinal(stream, 0, raw)),
    )
    .expect("rng draw step");
    let app_selection = AppRandomSelectable::from_decision(&scenario_def, &live)
        .expect("app-random selectable")
        .branch_selection(&after_draw, chosen)
        .expect("app-random branch selection");
    let app_target = try_step(
        &after_draw,
        Decision::Selection(SelectionDecision::new(&app_selection)),
    )
    .expect("app random selection step");
    let app_execution = CrucibleAttemptExecution::from_test_parts(
        lineage,
        scenario,
        attempt,
        root_path,
        crate::CrucibleResolvedAttemptStart::Discover {
            configuration: app_target,
        },
    );
    assert!(!provider::attempt_hot_fork_eligible(&app_execution));
}

#[test]
fn post_boot_readiness_trigger_request_default_and_fail_closed_validation() {
    use crucible_engine::{
        PostBootReadinessTrigger, PostBootReadinessTriggerError, ReadinessTransportProto,
    };

    let (scenario, primary) = multi_choice_scenario(256, 2);
    let request = crate::qemu_campaign_lifecycle::GuardedDefaultCampaignRunRequest::new(
        scenario.clone(),
        Seed::from_u64(1),
        "engine-v1",
        "qemu-v1",
        ProductionVmLifecycleConfig::new(
            "qemu-system-x86_64",
            "plugin.so",
            "vmlinuz",
            "rootfs.img",
            "/tmp/crucible-readiness-test",
        ),
        UnprivilegedAttemptHostConfig::new(
            PathBuf::from("/tmp/crucible-readiness-test"),
            "readiness-test",
            Duration::from_secs(5),
        )
        .expect("host config"),
        AttemptResourceLimits::new(16, 1_000_000, 1, 1024 * 1024 * 1024).expect("resource limits"),
    );
    assert_eq!(
        request.post_boot_readiness(),
        &PostBootReadinessTrigger::GuestMarker,
        "default post-boot readiness trigger must remain GuestMarker for backward compatibility"
    );

    let custom = PostBootReadinessTrigger::AllOf(vec![
        PostBootReadinessTrigger::ConsolePattern {
            node: Some(primary.clone()),
            pattern: String::from("READY"),
            match_count: 2,
        },
        PostBootReadinessTrigger::NetworkPortReady {
            node: primary.clone(),
            port: 8080,
            proto: ReadinessTransportProto::Tcp,
        },
        PostBootReadinessTrigger::VirtualTimeHorizon { ticks: 5_000 },
    ]);
    let request = request.with_post_boot_readiness(custom.clone());
    assert_eq!(request.post_boot_readiness(), &custom);
    super::super::bootstrap::validate_post_boot_readiness::<
        crate::qemu_campaign_lifecycle::GuardedDefaultCampaignProductionRunnerError,
    >(&custom, &scenario)
    .expect("valid composite post-boot readiness trigger must pass validation");

    // Fail-closed validation checks: empty pattern, zero match_count, zero port,
    // zero ticks, empty AllOf, and unknown scenario VM nodes.
    assert_eq!(
        PostBootReadinessTrigger::ConsolePattern {
            node: None,
            pattern: String::new(),
            match_count: 1,
        }
        .validate(),
        Err(PostBootReadinessTriggerError::EmptyConsolePattern)
    );
    assert_eq!(
        PostBootReadinessTrigger::ConsolePattern {
            node: None,
            pattern: String::from("READY"),
            match_count: 0,
        }
        .validate(),
        Err(PostBootReadinessTriggerError::ZeroMatchCount)
    );
    assert_eq!(
        PostBootReadinessTrigger::NetworkPortReady {
            node: primary.clone(),
            port: 0,
            proto: ReadinessTransportProto::Tcp,
        }
        .validate(),
        Err(PostBootReadinessTriggerError::ZeroPort)
    );
    assert_eq!(
        PostBootReadinessTrigger::VirtualTimeHorizon { ticks: 0 }.validate(),
        Err(PostBootReadinessTriggerError::ZeroVirtualTimeHorizon)
    );
    assert_eq!(
        PostBootReadinessTrigger::AllOf(Vec::new()).validate(),
        Err(PostBootReadinessTriggerError::EmptyAllOf)
    );

    let unknown_console = PostBootReadinessTrigger::ConsolePattern {
        node: Some(NodeId {
            name: String::from("nonexistent-vm"),
        }),
        pattern: String::from("READY"),
        match_count: 1,
    };
    assert!(
        super::super::bootstrap::validate_post_boot_readiness::<
            crate::qemu_campaign_lifecycle::GuardedDefaultCampaignProductionRunnerError,
        >(&unknown_console, &scenario)
        .is_err(),
        "unknown VM node in ConsolePattern must fail closed"
    );

    let unknown_port = PostBootReadinessTrigger::NetworkPortReady {
        node: NodeId {
            name: String::from("nonexistent-vm"),
        },
        port: 5432,
        proto: ReadinessTransportProto::Tcp,
    };
    assert!(
        super::super::bootstrap::validate_post_boot_readiness::<
            crate::qemu_campaign_lifecycle::GuardedDefaultCampaignProductionRunnerError,
        >(&unknown_port, &scenario)
        .is_err(),
        "unknown VM node in NetworkPortReady must fail closed"
    );
}

#[test]
fn post_boot_readiness_evaluator_covers_guest_marker_console_network_horizon_and_all_of() {
    use crucible_engine::{
        PostBootReadinessEvaluator, PostBootReadinessTrigger, ReadinessTransportProto,
    };

    let vm0 = NodeId {
        name: String::from("vm-0"),
    };
    let vm1 = NodeId {
        name: String::from("vm-1"),
    };
    let expected = BTreeSet::from([vm0.clone(), vm1.clone()]);

    // Build a deterministic IPv4/TCP Ethernet frame from vm-0:8080 (non-RST SYN-ACK).
    let mut tcp_frame = vec![0_u8; 14 + 20 + 20];
    let dst_mac = crucible_engine::backend::deterministic_node_mac(&vm1);
    let src_mac = crucible_engine::backend::deterministic_node_mac(&vm0);
    tcp_frame[0..6].copy_from_slice(&dst_mac);
    tcp_frame[6..12].copy_from_slice(&src_mac);
    tcp_frame[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
    tcp_frame[14] = 0x45; // IPv4, IHL=5
    tcp_frame[23] = 6; // TCP
    tcp_frame[34..36].copy_from_slice(&8080_u16.to_be_bytes()); // src port
    tcp_frame[36..38].copy_from_slice(&40000_u16.to_be_bytes()); // dst port
    tcp_frame[47] = 0x12; // SYN | ACK (not RST)

    let trigger = PostBootReadinessTrigger::AllOf(vec![
        PostBootReadinessTrigger::ConsolePattern {
            node: Some(vm0.clone()),
            pattern: String::from("SERVER_UP"),
            match_count: 2,
        },
        PostBootReadinessTrigger::NetworkPortReady {
            node: vm0.clone(),
            port: 8080,
            proto: ReadinessTransportProto::Tcp,
        },
        PostBootReadinessTrigger::VirtualTimeHorizon { ticks: 500 },
    ]);
    let mut evaluator =
        PostBootReadinessEvaluator::new(&trigger, expected).expect("valid evaluator");
    assert!(!evaluator.is_satisfied());

    let mut log = EventLog::new();
    // Quantum 1: chunk-split console bytes ("SER" + "VER_UP") satisfy only 1 of 2 matches.
    let q1 = log
        .append_observable_events([
            ObservableEvent::console_output(
                VirtualTime { ticks: 10 },
                vm0.clone(),
                b"boot SER".to_vec(),
            ),
            ObservableEvent::console_output(
                VirtualTime { ticks: 20 },
                vm0.clone(),
                b"VER_UP\n".to_vec(),
            ),
        ])
        .expect("q1 events")
        .entries;
    evaluator.observe_quantum(VirtualTime { ticks: 200 }, &q1);
    assert!(!evaluator.is_satisfied());

    // Quantum 2: second console match + TCP frame from vm-0:8080, but virtual time still < 500.
    let q2 = log
        .append_observable_events([
            ObservableEvent::console_output(VirtualTime { ticks: 30 }, vm0, b"SERVER_UP".to_vec()),
            ObservableEvent::network_delivered(
                VirtualTime { ticks: 40 },
                Some(crucible_engine::LinkId {
                    name: String::from("lan"),
                }),
                tcp_frame,
            ),
        ])
        .expect("q2 events")
        .entries;
    evaluator.observe_quantum(VirtualTime { ticks: 400 }, &q2);
    assert!(!evaluator.is_satisfied());

    // Quantum 3: virtual time reaches 500 -> AllOf is now satisfied!
    evaluator.observe_quantum(VirtualTime { ticks: 500 }, &[]);
    assert!(evaluator.is_satisfied());
}

#[test]
fn hot_fork_pool_provisional_slot_priority_eviction_and_protected_cliff_tier() {
    use super::pool::HotForkAnchorPriorityTracker;

    let score = |recommended_anchor: bool, priority: u32| crucible_campaign::HotForkAnchorScore {
        priority,
        fork_interest_priority: priority / 1_000,
        recommended_anchor,
        min_margin: Some(10),
        margin_urgency_micros: u64::from(priority),
        is_novel_abstract_state: false,
    };

    // Pool capacity = 4 -> provisional staging cap = 5, protected cliff tier cap = 2.
    let mut tracker = HotForkAnchorPriorityTracker::<u64>::new(4);
    assert_eq!(tracker.max_templates(), 4);
    assert_eq!(tracker.provisional_capacity(), 5);
    assert_eq!(tracker.cliff_tier_cap(), 2);

    let cfg = |n: u8| ContentHash::from_bytes(&[n; 32]);

    // 1. Fill pool to capacity (4): 1 pinned root, 2 recommended cliff anchors, 1 routine anchor.
    tracker.push(1, String::from("root"), cfg(1), true, false, false);
    tracker.push(10, String::from("cliff-high"), cfg(10), false, true, true);
    tracker.update_score(cfg(10), score(true, 950_000));
    tracker.push(11, String::from("cliff-mid"), cfg(11), false, true, true);
    tracker.update_score(cfg(11), score(true, 800_000));
    tracker.push(20, String::from("routine-old"), cfg(20), false, true, true);
    tracker.update_score(cfg(20), score(false, 200));
    assert_eq!(tracker.len(), 4);

    // 2. Provisional admission uses the `+1` staging slot (5/5) without evicting
    // before formal-oracle scoring completes.
    tracker.push(
        30,
        String::from("incoming-cliff"),
        cfg(30),
        false,
        true,
        true,
    );
    assert_eq!(tracker.len(), 5);

    // Score incoming as a routine low-priority template (priority 100 < routine-old 200),
    // then trim back to <= max_templates (4). Minimum (false, 100, seq=4) is evicted,
    // leaving both protected cliff anchors (10, 11) and pinned root (1) intact!
    assert!(tracker.update_score(cfg(30), score(false, 100)));
    let victim_idx = tracker
        .select_eviction_victim(|_| true)
        .expect("victim must exist");
    let victim = tracker.entries()[victim_idx].key;
    assert_eq!(
        victim, 30,
        "lowest priority non-recommended entry is evicted"
    );
    tracker.remove_by_key(&victim);
    assert_eq!(tracker.len(), 4);

    // 3. Admit a new routine anchor with higher priority than routine-old (20) ->
    // routine-old (false, 200, seq=3) is evicted instead of earlier cliff-high (seq=1)!
    tracker.push(
        31,
        String::from("routine-higher"),
        cfg(31),
        false,
        true,
        true,
    );
    assert!(tracker.update_score(cfg(31), score(false, 500)));
    let victim_idx = tracker
        .select_eviction_victim(|_| true)
        .expect("victim must exist");
    let victim = tracker.entries()[victim_idx].key;
    assert_eq!(
        victim, 20,
        "priority eviction must evict routine-old instead of older recommended cliff-high"
    );
    tracker.remove_by_key(&victim);

    // 4. Admit a 3rd recommended cliff anchor (priority 700_000, below top-2 cap of 950k & 800k).
    // Routine anchor (31) is still evicted first because (false, 500) < (true, 700_000).
    tracker.push(12, String::from("cliff-third"), cfg(12), false, true, true);
    assert!(tracker.update_score(cfg(12), score(true, 700_000)));
    let victim_idx = tracker
        .select_eviction_victim(|_| true)
        .expect("victim must exist");
    assert_eq!(tracker.entries()[victim_idx].key, 31);
    tracker.remove_by_key(&31);

    // 5. Pool now holds [pinned root(1), cliff-high(10, 950k), cliff-mid(11, 800k), cliff-third(12, 700k)].
    // Admit a 4th super-high cliff anchor (13, 999k) -> top-2 protected tier is {13 (999k), 10 (950k)};
    // non-protected cliff-third (12, 700k) is evicted while pinned root & protected cliff tier survive!
    tracker.push(13, String::from("cliff-top"), cfg(13), false, true, true);
    assert!(tracker.update_score(cfg(13), score(true, 999_000)));
    let victim_idx = tracker
        .select_eviction_victim(|_| true)
        .expect("victim must exist");
    assert_eq!(tracker.entries()[victim_idx].key, 12);
    tracker.remove_by_key(&12);

    let surviving: BTreeSet<u64> = tracker.entries().iter().map(|entry| entry.key).collect();
    assert_eq!(surviving, BTreeSet::from([1, 10, 11, 13]));
    assert!(tracker.len() <= tracker.max_templates());

    // 6. HotCheckpointHotnessSignals carries both recommended_anchor and anchor_priority.
    let signals = crate::HotCheckpointHotnessSignals::new().with_anchor_score(score(true, 950_000));
    assert!(signals.recommended_anchor());
    assert_eq!(signals.anchor_priority(), 950_000);
}
