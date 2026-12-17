//! Shared pre-operation pause coordination for live searchable storage choices.
//!
//! When enabled for a `NextChoice` attempt, [`ProductionBlockFaultCoordinator`]
//! previews each searchable `WRITE` or `FLUSH` opportunity before committing it
//! to the fault runtime or block device. If an un-overridden finite search
//! choice applies at `T_op`, the coordinator records a
//! [`PendingStoragePreselectionCutpoint`] here and pauses cleanly pre-commit so
//! sibling `(OK vs EIO)` branches can be hot-forked or replayed from `T_op`.

use std::sync::{Arc, Mutex};

use crucible_engine::model::{
    BindingSearchChoice, FaultOperation, FaultPhase, ResolvedFaultTarget, SearchChoiceId,
};
use crucible_engine::{NodeId, VirtualTime};

/// Uncommitted searchable storage operation paused at its exact `T_op` cutpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::vm_lifecycle) struct PendingStoragePreselectionCutpoint {
    pub(in crate::vm_lifecycle) node: NodeId,
    pub(in crate::vm_lifecycle) target: ResolvedFaultTarget,
    pub(in crate::vm_lifecycle) operation: FaultOperation,
    pub(in crate::vm_lifecycle) phase: FaultPhase,
    pub(in crate::vm_lifecycle) at: VirtualTime,
    pub(in crate::vm_lifecycle) request_sequence: u64,
    pub(in crate::vm_lifecycle) choice: BindingSearchChoice,
    pub(in crate::vm_lifecycle) handed_off: bool,
}

#[derive(Clone, Debug, Default)]
pub(in crate::vm_lifecycle) struct LiveStorageChoicePauseState {
    enabled: bool,
    pending: Option<PendingStoragePreselectionCutpoint>,
    /// Single-shot bypass allowing default settlement to commit a previously
    /// paused cutpoint without re-triggering the pause on that exact op.
    bypass_once: Option<(NodeId, u64, FaultPhase, SearchChoiceId)>,
}

/// Thread-safe handle shared between [`ProductionVmLifecycleLoop`](crate::vm_lifecycle::ProductionVmLifecycleLoop)
/// and each attached [`ProductionBlockFaultCoordinator`](super::ProductionBlockFaultCoordinator).
#[derive(Clone, Debug, Default)]
pub(in crate::vm_lifecycle) struct SharedLiveStorageChoicePause {
    state: Arc<Mutex<LiveStorageChoicePauseState>>,
}

impl SharedLiveStorageChoicePause {
    /// Creates a new disabled storage choice-pause handle.
    #[must_use]
    pub(in crate::vm_lifecycle) fn new() -> Self {
        Self::default()
    }

    /// Enables or disables pre-operation storage choice pauses.
    pub(in crate::vm_lifecycle) fn set_enabled(&self, enabled: bool) {
        if let Ok(mut guard) = self.state.lock() {
            guard.enabled = enabled;
            if !enabled {
                guard.bypass_once = None;
            }
        }
    }

    /// Reports whether pre-operation storage choice pauses are currently armed.
    #[must_use]
    pub(in crate::vm_lifecycle) fn is_enabled(&self) -> bool {
        self.state.lock().is_ok_and(|guard| guard.enabled)
    }

    /// Returns a clone of the currently paused storage cutpoint, if any.
    #[must_use]
    pub(in crate::vm_lifecycle) fn pending(&self) -> Option<PendingStoragePreselectionCutpoint> {
        self.state
            .lock()
            .ok()
            .and_then(|guard| guard.pending.clone())
    }

    /// Attempts to pause before committing `cutpoint`, returning `true` when the
    /// pause took effect or `false` when a single-shot default-settlement bypass
    /// matched this exact operation.
    pub(in crate::vm_lifecycle) fn record_or_bypass(
        &self,
        cutpoint: PendingStoragePreselectionCutpoint,
    ) -> Result<bool, &'static str> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| "live storage choice-pause lock is poisoned")?;
        if !guard.enabled {
            return Ok(false);
        }
        let key = (
            cutpoint.node.clone(),
            cutpoint.request_sequence,
            cutpoint.phase,
            cutpoint.choice.id,
        );
        if guard.bypass_once.as_ref() == Some(&key) {
            guard.bypass_once = None;
            return Ok(false);
        }
        guard.pending = Some(cutpoint);
        Ok(true)
    }

    /// Marks the currently paused cutpoint as handed off to the campaign driver.
    pub(in crate::vm_lifecycle) fn handoff(
        &self,
        expected_node: &NodeId,
        expected_sequence: u64,
        expected_phase: FaultPhase,
        expected_at: VirtualTime,
        expected_choice: SearchChoiceId,
    ) -> Result<(), &'static str> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| "live storage choice-pause lock is poisoned")?;
        let Some(pending) = guard.pending.as_mut() else {
            return Err("no live-storage preselection can be handed off");
        };
        if pending.handed_off
            || pending.node != *expected_node
            || pending.request_sequence != expected_sequence
            || pending.phase != expected_phase
            || pending.at != expected_at
            || pending.choice.id != expected_choice
        {
            return Err("live-storage preselection handoff disagrees with the exact boundary");
        }
        pending.handed_off = true;
        Ok(())
    }

    /// Consumes the pending cutpoint and arms a single-shot bypass so the next
    /// settlement step commits the operation's default decision cleanly.
    pub(in crate::vm_lifecycle) fn take_for_default_settlement(
        &self,
    ) -> Result<PendingStoragePreselectionCutpoint, &'static str> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| "live storage choice-pause lock is poisoned")?;
        let pending = guard
            .pending
            .take()
            .ok_or("no live-storage preselection is pending")?;
        if pending.handed_off {
            return Err("handed-off live-storage preselection cannot be settled");
        }
        guard.bypass_once = Some((
            pending.node.clone(),
            pending.request_sequence,
            pending.phase,
            pending.choice.id,
        ));
        Ok(pending)
    }

    /// Clears any unconsumed pending cutpoint after an aborted quantum.
    pub(in crate::vm_lifecycle) fn clear_pending(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.pending = None;
            guard.bypass_once = None;
        }
    }
}
