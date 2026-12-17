//! Operational limits, cancellation, checkpoint handoff, and quantum budgeting.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use std::time::Duration;

use crucible_campaign::{
    AttemptResourceLimits, AttemptRetentionPolicyDisposition, AttemptStartMode, ExactCheckpointId,
    ExecutionId, ExecutionRetentionIntent,
};
use crucible_engine::{
    ContentHash, KernelConsoleCrashDetectorConfig, VirtualTimeHangDetectorConfig,
};

use crate::executor_supervisor::ExecutionCheckpointHandoff;
use crate::guest_selectable::{
    GuestSelectableBoundaryDiagnosticEvent, GuestSelectableBoundaryDiagnosticRecorder,
};
use crate::supervision::AssignmentHostWatchdog;
use crate::{
    AttemptCheckpointResult, AttemptExecutionOrigin, CapturedAttemptCheckpoint,
    CheckpointHandoffFailure, ExecutionCancellation, ExecutionCheckpointRequest,
};

use super::origin_resolution::AttemptExecutionRuntimeBasis;
use super::worker::AttemptWorkerFailure;

/// Operational limits, control state, and restore root for one guest execution.
///
/// This context is deliberately separate from [`super::AttemptExecutionInput`]. It
/// contains no assignment ID or daemon epoch and must not influence canonical
/// child or observation bytes. The runner uses it only to enforce local
/// resource ceilings, interrupt work, and select the exact durable checkpoint
/// for a resumed incarnation. The packaged QEMU runner also receives an opaque
/// pool-owned handoff that can prepare and durably stage a captured root; it is
/// not exposed as modeled input and cannot affect canonical evidence. A model
/// MUST either restore
/// [`Self::resume_checkpoint`] exactly or fail before beginning guest work; it
/// must never silently restart a resumed attempt from its original
/// configuration.
#[derive(Debug)]
pub struct AttemptExecutionContext {
    runtime_basis: Option<AttemptExecutionRuntimeBasis>,
    start_mode: AttemptStartMode,
    resources: AttemptResourceLimits,
    retention: ExecutionRetentionIntent,
    retention_policy: AttemptRetentionPolicyDisposition,
    cancellation: ExecutionCancellation,
    checkpoint_request: ExecutionCheckpointRequest,
    resume_checkpoint: Option<ExactCheckpointId>,
    hot_fork_source_configuration: Option<ContentHash>,
    checkpoint_scenario: Option<ContentHash>,
    checkpoint_handoff: Option<ExecutionCheckpointHandoff>,
    pub(super) execution_quanta: ExecutionQuantumBudget,
    host_watchdog: Option<AssignmentHostWatchdog>,
    origin: AttemptExecutionOrigin,
    guest_selectable_diagnostics: GuestSelectableBoundaryDiagnosticRecorder,
    selected_checkpoint: Mutex<Option<crate::executor_supervisor::SelectedExactCheckpointRoot>>,
    console_crash_detector: KernelConsoleCrashDetectorConfig,
    hang_detector: VirtualTimeHangDetectorConfig,
}

impl Clone for AttemptExecutionContext {
    fn clone(&self) -> Self {
        Self {
            runtime_basis: self.runtime_basis,
            start_mode: self.start_mode,
            resources: self.resources,
            retention: self.retention,
            retention_policy: self.retention_policy,
            cancellation: self.cancellation.clone(),
            checkpoint_request: self.checkpoint_request.clone(),
            resume_checkpoint: self.resume_checkpoint,
            hot_fork_source_configuration: self.hot_fork_source_configuration,
            checkpoint_scenario: self.checkpoint_scenario,
            checkpoint_handoff: self.checkpoint_handoff.clone(),
            execution_quanta: self.execution_quanta.clone(),
            host_watchdog: self.host_watchdog.clone(),
            origin: self.origin,
            guest_selectable_diagnostics: self.guest_selectable_diagnostics.clone(),
            selected_checkpoint: Mutex::new(None),
            console_crash_detector: self.console_crash_detector.clone(),
            hang_detector: self.hang_detector,
        }
    }
}

/// Clone-shared physical-work budget for one execution incarnation.
#[derive(Clone, Debug)]
pub(super) struct ExecutionQuantumBudget {
    pub(super) consumed: Arc<AtomicU64>,
}

impl ExecutionQuantumBudget {
    fn new() -> Self {
        Self {
            consumed: Arc::new(AtomicU64::new(0)),
        }
    }

    fn consumed(&self) -> u64 {
        self.consumed.load(Ordering::Acquire)
    }

    fn try_charge(&self, maximum: u64) -> Result<(), ExecutionQuantumBudgetError> {
        self.consumed
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |consumed| {
                (consumed < maximum)
                    .then(|| consumed.checked_add(1))
                    .flatten()
            })
            .map(|_| ())
            .map_err(|_| ExecutionQuantumBudgetError)
    }
}

/// The execution has no physical replay or driving quantum remaining.
#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
#[error("execution exhausted its admitted physical quantum budget")]
pub struct ExecutionQuantumBudgetError;

impl AttemptExecutionContext {
    /// Creates an operational context without coordinator assignment identity.
    #[must_use]
    pub fn new(
        resources: AttemptResourceLimits,
        retention: ExecutionRetentionIntent,
        cancellation: ExecutionCancellation,
        checkpoint_request: ExecutionCheckpointRequest,
        retention_policy: AttemptRetentionPolicyDisposition,
    ) -> Self {
        Self {
            runtime_basis: None,
            start_mode: AttemptStartMode::Execute,
            resources,
            retention,
            retention_policy,
            cancellation,
            checkpoint_request,
            resume_checkpoint: None,
            hot_fork_source_configuration: None,
            checkpoint_scenario: None,
            checkpoint_handoff: None,
            execution_quanta: ExecutionQuantumBudget::new(),
            host_watchdog: None,
            origin: AttemptExecutionOrigin::Initial,
            guest_selectable_diagnostics: GuestSelectableBoundaryDiagnosticRecorder::default(),
            selected_checkpoint: Mutex::new(None),
            console_crash_detector: KernelConsoleCrashDetectorConfig::default(),
            hang_detector: VirtualTimeHangDetectorConfig::default(),
        }
    }

    /// Configures host-side console crash detection evaluated at completed
    /// scheduler quantum boundaries.
    #[must_use]
    pub fn with_console_crash_detector(mut self, config: KernelConsoleCrashDetectorConfig) -> Self {
        self.console_crash_detector = config;
        self
    }

    /// Returns the active host-side console crash detector configuration.
    #[must_use]
    pub const fn console_crash_detector(&self) -> &KernelConsoleCrashDetectorConfig {
        &self.console_crash_detector
    }

    /// Configures deterministic virtual-time hang and tight-spin livelock
    /// detection evaluated at completed scheduler quantum boundaries.
    #[must_use]
    pub const fn with_hang_detector(mut self, config: VirtualTimeHangDetectorConfig) -> Self {
        self.hang_detector = config;
        self
    }

    /// Returns the active virtual-time hang and livelock detector configuration.
    #[must_use]
    pub const fn hang_detector(&self) -> VirtualTimeHangDetectorConfig {
        self.hang_detector
    }

    pub(crate) fn install_selected_checkpoint(
        mut self,
        selected: Option<crate::executor_supervisor::SelectedExactCheckpointRoot>,
    ) -> Self {
        self.selected_checkpoint = Mutex::new(selected);
        self
    }

    pub(crate) const fn retention_policy(&self) -> AttemptRetentionPolicyDisposition {
        self.retention_policy
    }

    pub(crate) fn take_selected_checkpoint(
        &self,
    ) -> Option<crate::executor_supervisor::SelectedExactCheckpointRoot> {
        self.selected_checkpoint.lock().ok()?.take()
    }

    pub(crate) fn selected_checkpoint_authorizes(&self, checkpoint: ExactCheckpointId) -> bool {
        self.selected_checkpoint
            .lock()
            .map(|selected| {
                selected
                    .as_ref()
                    .is_some_and(|selected| selected.authorizes(checkpoint))
            })
            .unwrap_or(false)
    }

    pub(crate) fn restore_selected_checkpoint(
        &self,
        selected: crate::executor_supervisor::SelectedExactCheckpointRoot,
    ) {
        if let Ok(mut slot) = self.selected_checkpoint.lock() {
            *slot = Some(selected);
        }
    }

    /// Derives a non-capturing context for mandatory resume-basis replay.
    ///
    /// Cancellation cascades from the parent assignment via a derived child
    /// incarnation so each replay lifecycle owns an independent resource-hook
    /// slot while resource ceilings remain shared with the assignment. A sticky
    /// checkpoint request is deferred until the semantic continuation boundary
    /// has been independently reconstructed. The same context also authenticates
    /// an ordinary EventCount attempt's immutable start prefix.
    pub(crate) fn for_origin_replay(&self) -> Self {
        let mut context = self.clone();
        context.cancellation = self.cancellation.derive_child();
        context.start_mode = AttemptStartMode::Execute;
        context.checkpoint_request = ExecutionCheckpointRequest::default();
        context.resume_checkpoint = None;
        context.checkpoint_handoff = None;
        context
    }

    /// Derives a cold execution context when the preferred selected source is absent.
    ///
    /// Only the physical restore input is cleared and cancellation is derived
    /// into a fresh child incarnation so the fallback lifecycle has its own
    /// resource-hook slot. The immutable selected-source certificate remains
    /// available for provenance and retention, while parent cancellation
    /// cascades and the sticky checkpoint request, handoff, and physical
    /// quantum budget remain shared with the accepted execution.
    pub(crate) fn for_absent_selected_source(&self) -> Self {
        let mut context = self.clone();
        context.cancellation = self.cancellation.derive_child();
        context.resume_checkpoint = None;
        context
    }

    /// Charges one physical scheduler quantum to this execution incarnation.
    pub(crate) fn charge_execution_quantum(&self) -> Result<(), ExecutionQuantumBudgetError> {
        self.execution_quanta
            .try_charge(self.resources.maximum_execution_quanta())
    }

    /// Returns physical work consumed across every lifecycle in this execution.
    #[must_use]
    pub(crate) fn consumed_execution_quanta(&self) -> u64 {
        self.execution_quanta.consumed()
    }

    /// Returns the remaining host budget for this execution incarnation.
    #[must_use]
    pub(crate) fn remaining_host_watchdog(&self) -> Option<Duration> {
        self.host_watchdog
            .as_ref()
            .map(AssignmentHostWatchdog::remaining)
    }

    pub(super) fn with_host_watchdog(mut self, watchdog: AssignmentHostWatchdog) -> Self {
        self.host_watchdog = Some(watchdog);
        self
    }

    /// Returns whether another physical replay can begin within this reservation.
    #[must_use]
    pub(crate) fn has_remaining_execution_quanta(&self) -> bool {
        self.consumed_execution_quanta() < self.resources.maximum_execution_quanta()
    }

    pub(crate) fn record_guest_selectable_boundary_diagnostic(
        &self,
        event: &GuestSelectableBoundaryDiagnosticEvent,
    ) {
        self.guest_selectable_diagnostics.record(event);
    }

    pub(crate) const fn guest_selectable_boundary_diagnostics_enabled(&self) -> bool {
        self.guest_selectable_diagnostics.is_enabled()
    }

    pub(crate) fn guest_selectable_boundary_diagnostic_sample_permitted(&self) -> bool {
        self.guest_selectable_diagnostics.sample_permitted()
    }

    pub(crate) const fn diagnostic_execution_id(&self) -> Option<ExecutionId> {
        match self.runtime_basis {
            Some(basis) => Some(basis.execution()),
            None => None,
        }
    }

    #[must_use]
    pub(crate) fn with_guest_selectable_boundary_diagnostics(
        mut self,
        diagnostics: GuestSelectableBoundaryDiagnosticRecorder,
    ) -> Self {
        self.guest_selectable_diagnostics = diagnostics;
        self
    }

    /// Returns the resource limits available to a newly launched process owner.
    ///
    /// The semantic ceiling remains available through [`Self::resources`]. A
    /// second lifecycle used after independent replay receives only the
    /// unspent quantum allowance.
    pub(crate) fn process_resources(
        &self,
    ) -> Result<AttemptResourceLimits, ExecutionQuantumBudgetError> {
        let remaining_quanta = self
            .resources
            .maximum_execution_quanta()
            .checked_sub(self.consumed_execution_quanta())
            .filter(|remaining| *remaining != 0)
            .ok_or(ExecutionQuantumBudgetError)?;
        AttemptResourceLimits::new(
            self.resources.maximum_vcpus(),
            self.resources.maximum_resident_bytes(),
            self.resources.maximum_disk_bytes(),
            remaining_quanta,
        )
        .map_err(|_| ExecutionQuantumBudgetError)
    }

    /// Attaches the exact process-local reservation owned by this execution.
    #[must_use]
    pub(crate) const fn with_runtime_basis(mut self, basis: AttemptExecutionRuntimeBasis) -> Self {
        self.runtime_basis = Some(basis);
        self
    }

    /// Attaches the authenticated behavior requested at start materialization.
    #[must_use]
    pub(crate) const fn with_start_mode(mut self, start_mode: AttemptStartMode) -> Self {
        self.start_mode = start_mode;
        self
    }

    /// Returns the authenticated behavior requested at start materialization.
    #[must_use]
    pub const fn start_mode(&self) -> AttemptStartMode {
        self.start_mode
    }

    /// Returns the process-local reservation basis when this is worker work.
    ///
    /// Standalone checkpoint preparation contexts intentionally have no
    /// supervisor reservation and therefore return `None`.
    #[must_use]
    pub const fn runtime_basis(&self) -> Option<AttemptExecutionRuntimeBasis> {
        self.runtime_basis
    }

    /// Attaches the exact durable root from which this execution must resume.
    #[must_use]
    pub(crate) const fn with_resume_checkpoint(
        mut self,
        checkpoint: Option<ExactCheckpointId>,
    ) -> Self {
        self.resume_checkpoint = checkpoint;
        self
    }

    /// Selects a retained ancestor source configuration for hot-fork checkout.
    ///
    /// When present, hot-fork lookup checks out this verified prefix anchor
    /// instead of the attempt's direct start configuration, and the runner
    /// deterministically replays only the remaining suffix decisions.
    #[must_use]
    pub(crate) const fn with_hot_fork_source_configuration(
        mut self,
        configuration: Option<ContentHash>,
    ) -> Self {
        self.hot_fork_source_configuration = configuration;
        self
    }

    /// Returns the explicit ancestor configuration selected for hot-fork checkout.
    #[must_use]
    pub(crate) const fn hot_fork_source_configuration(&self) -> Option<ContentHash> {
        self.hot_fork_source_configuration
    }

    /// Attaches the durable initial-source or later-resume certificate.
    #[must_use]
    pub(crate) const fn with_execution_origin(mut self, origin: AttemptExecutionOrigin) -> Self {
        self.resume_checkpoint = origin.checkpoint();
        self.origin = origin;
        self
    }

    /// Returns the durable execution origin for routing and source validation.
    #[must_use]
    pub const fn execution_origin(&self) -> AttemptExecutionOrigin {
        self.origin
    }

    pub(crate) fn with_checkpoint_handoff(
        mut self,
        scenario: ContentHash,
        handoff: Option<ExecutionCheckpointHandoff>,
    ) -> Self {
        self.checkpoint_scenario = Some(scenario);
        self.checkpoint_handoff = handoff;
        self
    }

    /// Returns the hard resource ceilings admitted for this execution.
    #[must_use]
    pub const fn resources(&self) -> AttemptResourceLimits {
        self.resources
    }

    /// Returns the operational artifact-retention intent.
    #[must_use]
    pub const fn retention(&self) -> ExecutionRetentionIntent {
        self.retention
    }

    /// Returns the process-local cancellation signal.
    #[must_use]
    pub const fn cancellation(&self) -> &ExecutionCancellation {
        &self.cancellation
    }

    /// Returns the process-local exact-checkpoint request signal.
    #[must_use]
    pub const fn checkpoint_request(&self) -> &ExecutionCheckpointRequest {
        &self.checkpoint_request
    }

    /// Returns the exact restore root for a resumed execution incarnation.
    #[must_use]
    pub const fn resume_checkpoint(&self) -> Option<ExactCheckpointId> {
        self.resume_checkpoint
    }

    pub(crate) fn prepare_and_stage_checkpoint(
        &self,
        capture: CapturedAttemptCheckpoint,
    ) -> Result<AttemptCheckpointResult, AttemptWorkerFailure<CheckpointHandoffFailure>> {
        if self.cancellation.is_canceled() {
            return Err(AttemptWorkerFailure::Canceled(
                CheckpointHandoffFailure::Canceled,
            ));
        }
        if self
            .checkpoint_scenario
            .is_some_and(|scenario| capture.scenario() != scenario)
        {
            return Err(AttemptWorkerFailure::Terminal(
                CheckpointHandoffFailure::Terminal,
            ));
        }
        let Some(handoff) = &self.checkpoint_handoff else {
            return Ok(capture.into());
        };
        match handoff.prepare_and_stage(&capture) {
            Ok(prepared) => Ok(AttemptCheckpointResult::from_prepared(prepared)),
            Err(CheckpointHandoffFailure::Retryable) => Err(AttemptWorkerFailure::Retryable(
                CheckpointHandoffFailure::Retryable,
            )),
            Err(CheckpointHandoffFailure::Canceled) => Err(AttemptWorkerFailure::Canceled(
                CheckpointHandoffFailure::Canceled,
            )),
            Err(CheckpointHandoffFailure::Terminal) => Err(AttemptWorkerFailure::Terminal(
                CheckpointHandoffFailure::Terminal,
            )),
        }
    }

    /// Returns whether another context names the exact same execution contract.
    #[must_use]
    pub fn matches(&self, other: &Self) -> bool {
        self.runtime_basis == other.runtime_basis
            && self.start_mode == other.start_mode
            && self.resources == other.resources
            && self.retention == other.retention
            && self.resume_checkpoint == other.resume_checkpoint
            && self.consumed_execution_quanta() == other.consumed_execution_quanta()
            && self.origin == other.origin
            && self.checkpoint_scenario == other.checkpoint_scenario
            && self.cancellation.same_incarnation(&other.cancellation)
            && self
                .checkpoint_request
                .same_incarnation(&other.checkpoint_request)
            && match (&self.checkpoint_handoff, &other.checkpoint_handoff) {
                (Some(left), Some(right)) => left.same_incarnation(right),
                (None, None) => true,
                (Some(_), None) | (None, Some(_)) => false,
            }
    }
}
