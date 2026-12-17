//! Hot-first execution routing with exact-origin fallback.
//!
//! Eligible `Execute` attempts — both initial starts and demanded
//! `ExactCheckpoint` resumes — attempt a whole-world retained source before
//! delegating an explicit decline to the configured lower-tier runner.
//! Non-`Execute` start modes, continuation-input replays, and `AfterAttempt`
//! starts bypass hot fork, and the selected route retains exclusive semantic
//! reconciliation ownership until completion.

use std::sync::{Arc, Mutex};

use crucible_campaign::AttemptStartMode;

use crate::qemu_hot_fork_world::{HotForkAnchorCatalog, HotForkAnchorSelection};
use crate::qemu_hot_fork_world_factory::AttemptWorkerFailureExt;
use crate::{
    AttemptExecutionContext, AttemptExecutionDisposition, AttemptExecutionReconciliationStep,
    AttemptWorkerFailure, CrucibleAttemptExecution, CrucibleExecutionOutcome,
    CrucibleExecutionRunner, QemuFreshAttemptDriver, QemuHotForkWorldExecutionAttempt,
    QemuHotForkWorldExecutionRunner, QemuHotForkWorldExecutionRunnerError,
    QemuHotForkWorldLifecycleFactory,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QemuHotFirstPendingRoute {
    HotFork,
    Fallback,
}

/// Hot-first execution router with an exact-origin fallback runner.
///
/// Eligible `Execute` attempts try one retained source world — at either
/// canonical genesis (`resume_checkpoint == None`) or a demanded
/// `ExactCheckpoint` (`resume_checkpoint == Some(_)`) — and use `fallback`
/// only when the hot-fork factory explicitly declines or the attempt is
/// outside the hot-fork domain (such as `CaptureMaterializedStart`,
/// `SavepointCapture`, `AfterAttempt`, or continuation-input replay).
pub(crate) struct QemuHotFirstExecutionRouter<F, D, R>
where
    F: QemuHotForkWorldLifecycleFactory,
{
    hot_fork: QemuHotForkWorldExecutionRunner<F, D>,
    fallback: R,
    anchors: Option<Arc<Mutex<HotForkAnchorCatalog>>>,
    pending: Option<QemuHotFirstPendingRoute>,
}

impl<F, D, R> QemuHotFirstExecutionRouter<F, D, R>
where
    F: QemuHotForkWorldLifecycleFactory,
{
    /// Creates a router from a whole-world hot-fork runner and exact-origin fallback.
    #[must_use]
    pub(crate) const fn new(hot_fork: QemuHotForkWorldExecutionRunner<F, D>, fallback: R) -> Self {
        Self {
            hot_fork,
            fallback,
            anchors: None,
            pending: None,
        }
    }

    /// Attaches a retained hot-fork anchor catalog for deepest-ancestor routing.
    #[must_use]
    pub(crate) fn with_anchor_catalog(mut self, anchors: Arc<Mutex<HotForkAnchorCatalog>>) -> Self {
        self.anchors = Some(anchors);
        self
    }

    /// Selects the deepest retained hot-fork anchor matching `input`'s start configuration.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn select_deepest_anchor(
        &self,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
    ) -> Option<HotForkAnchorSelection> {
        if !Self::hot_fork_eligible(input, context) {
            return None;
        }
        let lineage = input.lineage().id().ok()?;
        let anchors = self.anchors.as_ref()?.lock().ok()?;
        let target = input.start().configuration();
        anchors.select_deepest_ancestor(lineage, target)
    }

    /// Selects the deepest retained anchor that is a prefix of the source
    /// configuration checked out by `hot_fork.try_execute` (`configuration`
    /// for `Discover`, `parent` for `Branch`).
    ///
    /// Exact matches require zero prefix replay; strict ancestors (such as a
    /// shallower decision point or a retained post-boot template) let the
    /// hot-fork runner replay only the remaining deterministic suffix instead
    /// of cold-booting from genesis.
    fn select_source_anchor(
        &self,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
    ) -> Option<HotForkAnchorSelection> {
        if !Self::hot_fork_eligible(input, context) {
            return None;
        }
        let source_config = hot_fork_source_configuration(input);
        let lineage = input.lineage().id().ok()?;
        let anchors = self.anchors.as_ref()?.lock().ok()?;
        let signal_fault_replay = input.signal_fault_replay();
        if signal_fault_replay.branches().is_empty() {
            anchors.select_deepest_ancestor(lineage, source_config)
        } else {
            anchors.select_deepest_ancestor_matching(lineage, source_config, |anchor| {
                anchor_compatible_with_signal_fault_replay(anchor, signal_fault_replay)
            })
        }
    }

    /// Prunes a declined speculative anchor matching its exact retained boundary.
    fn prune_stale_anchor(&self, anchor: &crate::qemu_hot_fork_world::HotForkAnchorRoot) {
        if let Some(anchors) = self.anchors.as_ref()
            && let Ok(mut guard) = anchors.lock()
        {
            guard.remove_if_boundary(
                anchor.lineage(),
                anchor.scenario(),
                anchor.configuration_id(),
                anchor.boundary(),
            );
        }
    }

    fn try_execute_selected_anchor(
        &mut self,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
        selected_anchor: &HotForkAnchorSelection,
    ) -> Result<
        Option<CrucibleExecutionOutcome>,
        AttemptWorkerFailure<
            QemuHotFirstExecutionRouterError<
                QemuHotForkWorldExecutionRunnerError<F::Error, D::Error>,
                R::Error,
            >,
        >,
    >
    where
        D: QemuFreshAttemptDriver,
        R: CrucibleExecutionRunner,
    {
        let source_config = hot_fork_source_configuration(input);
        let is_strict_ancestor = selected_anchor.anchor().configuration() != source_config;
        let probe_context = match selected_anchor.anchor().boundary() {
            crate::QemuHotForkSourceWorldBoundary::ExactCheckpoint(checkpoint) => Some(
                context
                    .clone()
                    .with_resume_checkpoint(Some(checkpoint))
                    .with_hot_fork_source_configuration(
                        is_strict_ancestor.then(|| selected_anchor.anchor().configuration_id()),
                    ),
            ),
            crate::QemuHotForkSourceWorldBoundary::CanonicalGenesis if is_strict_ancestor => {
                Some(context.clone().with_hot_fork_source_configuration(Some(
                    selected_anchor.anchor().configuration_id(),
                )))
            }
            crate::QemuHotForkSourceWorldBoundary::CanonicalGenesis => None,
        };
        let Some(anchor_context) = probe_context else {
            return Ok(None);
        };
        match self
            .hot_fork
            .try_execute(input, &anchor_context)
            .map_err(|failure| failure.map(QemuHotFirstExecutionRouterError::HotFork))?
        {
            QemuHotForkWorldExecutionAttempt::Declined => {
                self.prune_stale_anchor(selected_anchor.anchor());
                Ok(None)
            }
            QemuHotForkWorldExecutionAttempt::Executed(outcome) => Ok(Some(outcome)),
        }
    }

    /// Reports whether `input` and `context` may be routed to the hot-fork runner.
    ///
    /// Both canonical-genesis starts and demanded `ExactCheckpoint` resumes are
    /// eligible when executing normally without continuation-input or
    /// `AfterAttempt` replay overrides.
    #[must_use]
    pub(crate) fn hot_fork_eligible(
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
    ) -> bool {
        context.start_mode() == AttemptStartMode::Execute
            && input.attempt().continuation_input().is_none()
            && !matches!(
                input.start(),
                crate::CrucibleResolvedAttemptStart::AfterAttempt { .. }
            )
    }
}

fn anchor_compatible_with_signal_fault_replay(
    anchor: &crate::qemu_hot_fork_world::HotForkAnchorRoot,
    replay: &crucible_engine::SignalFaultCampaignReplayPlan,
) -> bool {
    let anchor_depth = anchor.schedule_depth();
    for branch in replay.branches() {
        let parent_len = branch.parent().schedule.len();
        let selected_len = branch.selected().schedule.len();
        if selected_len <= anchor_depth {
            if anchor
                .frontier()
                .is_some_and(|frontier| branch.frontier() > frontier)
            {
                return false;
            }
        } else if parent_len >= anchor_depth {
            // A future signal-fault override cannot be spliced retroactively
            // into an anchor whose fault runtime already evaluated that frontier.
            if let Some(frontier) = anchor.frontier() {
                if frontier.ticks > 0 && branch.frontier() <= frontier {
                    return false;
                }
            } else if parent_len == anchor_depth {
                return false;
            }
        } else {
            return false;
        }
    }
    true
}

fn hot_fork_source_configuration(
    input: &CrucibleAttemptExecution,
) -> &crucible_engine::Configuration {
    match input.start() {
        crate::CrucibleResolvedAttemptStart::Discover { configuration } => configuration,
        crate::CrucibleResolvedAttemptStart::Branch { parent, .. } => parent,
        crate::CrucibleResolvedAttemptStart::AfterAttempt { .. } => input.start().configuration(),
    }
}

/// Failure from hot-first materialization routing or its selected runner.
#[derive(Debug, thiserror::Error)]
pub(crate) enum QemuHotFirstExecutionRouterError<H, R> {
    /// A previous successful result still owns post-publication authority.
    #[error("hot-first QEMU router still awaits prior semantic reconciliation")]
    PriorReconciliationPending,
    /// Whole-world hot-fork execution failed after exact source selection.
    #[error("whole-world hot-fork execution failed")]
    HotFork(#[source] H),
    /// Exact-origin fallback execution failed.
    #[error("fallback QEMU execution failed")]
    Fallback(#[source] R),
    /// Reconciliation arrived before any successful routed execution.
    #[error("hot-first QEMU router has no pending reconciliation")]
    NoPendingReconciliation,
}

impl<F, D, R> CrucibleExecutionRunner for QemuHotFirstExecutionRouter<F, D, R>
where
    F: QemuHotForkWorldLifecycleFactory,
    D: QemuFreshAttemptDriver,
    R: CrucibleExecutionRunner,
{
    type Error = QemuHotFirstExecutionRouterError<
        QemuHotForkWorldExecutionRunnerError<F::Error, D::Error>,
        R::Error,
    >;

    fn execute(
        &mut self,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
    ) -> Result<CrucibleExecutionOutcome, AttemptWorkerFailure<Self::Error>> {
        if self.pending.is_some() {
            return Err(AttemptWorkerFailure::Terminal(
                QemuHotFirstExecutionRouterError::PriorReconciliationPending,
            ));
        }

        if Self::hot_fork_eligible(input, context) {
            // Preserve explicitly demanded exact checkpoints untouched; only bind
            // a retained catalog anchor when the attempt did not pin one.
            let mut initial_anchor_selected = false;
            if context.resume_checkpoint().is_none()
                && let Some(selected_anchor) = self.select_source_anchor(input, context)
            {
                initial_anchor_selected = true;
                if let Some(outcome) =
                    self.try_execute_selected_anchor(input, context, &selected_anchor)?
                {
                    self.pending = Some(QemuHotFirstPendingRoute::HotFork);
                    return Ok(outcome);
                }
            }

            match self
                .hot_fork
                .try_execute(input, context)
                .map_err(|failure| failure.map(QemuHotFirstExecutionRouterError::HotFork))?
            {
                QemuHotForkWorldExecutionAttempt::Declined => {
                    // A demand-side provider (such as campaign-scoped post-boot
                    // template capture) may have just registered a strict-ancestor
                    // anchor while declining the exact key; re-probe once so this
                    // attempt immediately uses the newly retained template.
                    if !initial_anchor_selected
                        && context.resume_checkpoint().is_none()
                        && let Some(selected_anchor) = self.select_source_anchor(input, context)
                        && let Some(outcome) =
                            self.try_execute_selected_anchor(input, context, &selected_anchor)?
                    {
                        self.pending = Some(QemuHotFirstPendingRoute::HotFork);
                        return Ok(outcome);
                    }
                }
                QemuHotForkWorldExecutionAttempt::Executed(outcome) => {
                    self.pending = Some(QemuHotFirstPendingRoute::HotFork);
                    return Ok(outcome);
                }
            }
        }

        let outcome = self
            .fallback
            .execute(input, context)
            .map_err(|failure| failure.map(QemuHotFirstExecutionRouterError::Fallback))?;
        self.pending = Some(QemuHotFirstPendingRoute::Fallback);
        Ok(outcome)
    }

    fn reconcile_execution(
        &mut self,
        disposition: AttemptExecutionDisposition,
    ) -> Result<AttemptExecutionReconciliationStep, AttemptWorkerFailure<Self::Error>> {
        let route = self.pending.ok_or_else(|| {
            AttemptWorkerFailure::Terminal(
                QemuHotFirstExecutionRouterError::NoPendingReconciliation,
            )
        })?;
        let reconciled = match route {
            QemuHotFirstPendingRoute::HotFork => self
                .hot_fork
                .reconcile_execution(disposition)
                .map_err(|failure| failure.map(QemuHotFirstExecutionRouterError::HotFork)),
            QemuHotFirstPendingRoute::Fallback => self
                .fallback
                .reconcile_execution(disposition)
                .map_err(|failure| failure.map(QemuHotFirstExecutionRouterError::Fallback)),
        };
        match reconciled {
            Ok(AttemptExecutionReconciliationStep::Complete) => {
                self.pending = None;
                Ok(AttemptExecutionReconciliationStep::Complete)
            }
            Ok(AttemptExecutionReconciliationStep::Progressed) => {
                Ok(AttemptExecutionReconciliationStep::Progressed)
            }
            Err(failure @ AttemptWorkerFailure::Retryable(_)) => Err(failure),
            Err(
                failure @ (AttemptWorkerFailure::Canceled(_) | AttemptWorkerFailure::Terminal(_)),
            ) => {
                self.pending = None;
                Err(failure)
            }
        }
    }

    fn quarantine_pending_execution(&mut self) {
        let Some(route) = self.pending.take() else {
            return;
        };
        match route {
            QemuHotFirstPendingRoute::HotFork => {
                self.hot_fork.quarantine_pending_execution();
            }
            QemuHotFirstPendingRoute::Fallback => {
                self.fallback.quarantine_pending_execution();
            }
        }
    }
}

impl<F, D, R> crate::QemuSelectedOriginVerifier for QemuHotFirstExecutionRouter<F, D, R>
where
    F: QemuHotForkWorldLifecycleFactory,
    D: QemuFreshAttemptDriver,
    R: crate::QemuSelectedOriginVerifier,
{
    fn verify_selected_origin(
        &mut self,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
        target: &crate::qemu_campaign_driver::QemuSelectedResumeBoundary,
    ) -> Result<crate::QemuSavepointReplayProof, AttemptWorkerFailure<Self::Error>> {
        if self.pending.is_some() {
            return Err(AttemptWorkerFailure::Terminal(
                QemuHotFirstExecutionRouterError::PriorReconciliationPending,
            ));
        }
        self.fallback
            .verify_selected_origin(input, context, target)
            .map_err(|failure| failure.map(QemuHotFirstExecutionRouterError::Fallback))
    }
}

impl<F, D, R> crate::QemuAttemptStartVerifier for QemuHotFirstExecutionRouter<F, D, R>
where
    F: QemuHotForkWorldLifecycleFactory,
    D: QemuFreshAttemptDriver,
    R: crate::QemuAttemptStartVerifier,
{
    fn verify_attempt_start(
        &mut self,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
    ) -> Result<crate::QemuAttemptStartReplayProof, AttemptWorkerFailure<Self::Error>> {
        if self.pending.is_some() {
            return Err(AttemptWorkerFailure::Terminal(
                QemuHotFirstExecutionRouterError::PriorReconciliationPending,
            ));
        }
        self.fallback
            .verify_attempt_start(input, context)
            .map_err(|failure| failure.map(QemuHotFirstExecutionRouterError::Fallback))
    }
}

#[cfg(test)]
// crucible-lint: allow panic-shortcut -- unit tests use expect for failure localization.
#[allow(clippy::expect_used)]
mod tests;
