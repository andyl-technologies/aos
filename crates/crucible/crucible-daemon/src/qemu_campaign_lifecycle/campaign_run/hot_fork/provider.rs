//! Source-world checkout provider, one-shot post-boot template capture, and decision-point promotion factories.

use std::collections::BTreeSet;
use std::sync::Arc;

use crucible_campaign::{CampaignHash, ConfigurationId, ExecutorCompatibilityProfile};
use crucible_engine::{
    Configuration, ContentHash, Decision, FormalSinkSlot, NodeId, PostBootReadinessEvaluator,
    QuantumRequest, ScenarioDefForm, SchedulerError, SchedulerOperationalFailureClass,
    SignalFaultCampaignReplayPlan,
};
use crucible_qemu_host::{LinuxQemuHotForkChildProcessAuthority, QemuHotForkChildProcessOwner};
use thiserror::Error;

use super::pool::{
    CampaignRunHotForkPoolOwner, ConcreteDescendantSourceRetirer, DescendantSourceRetirer,
    retire_unadmitted_source,
};
use super::{
    CampaignRunHotForkPoolProvider, POST_BOOT_READY_GRACE_QUANTA,
    QemuAttemptProductionVmLifecycleError, QemuAttemptProductionVmLifecycleFactory,
    campaign_anchor_boundary_id,
};
use crate::qemu_campaign_lifecycle::{
    QemuAttemptContinuation, QemuDecisionPointPromotion, QemuFreshAttemptLifecycleFactory,
    QemuFreshAttemptLifecycleOwner, app_random_branch_replay,
};
use crate::qemu_hot_fork_world_factory::{
    QemuHotForkSourceWorldKey, QemuHotForkSourceWorldProvider, QemuHotForkWorldLifecycleFactory,
    QemuHotForkWorldLifecycleStart, QemuProductionHotForkWorldLifecycleFactory,
    source_world_provider_sealed,
};
use crate::qemu_resource_guard::QemuAttemptSelectedHostResourceFactory;
use crate::{
    AttemptExecutionContext, AttemptExecutionDisposition, AttemptWorkerFailure,
    ComposedQemuAttemptResourceGuardFactory, CrucibleAttemptExecution,
    CrucibleCampaignArtifactStore, CrucibleResolvedAttemptStart, ProductionVmHotForkSourceWorld,
    ProductionVmLifecycleLoop, QemuAttemptHostResourceFactory, QemuHotForkSourceWorldLease,
    QemuProductionHotForkWorldLifecycle, SharedQemuAttemptHostResourceFactory,
    SharedQemuHotForkSourceWorldProviderError,
};

/// Reports whether an attempt can safely execute from a hot-forked source world.
///
/// Signal-fault replay branches hot-fork cleanly from compatible anchors by
/// authenticating past consumed overrides and splicing strictly future
/// `SearchOverride` entries into the restored fault runtime. App-random branch
/// plans (`AppRandomBranchPlan`) are currently sealed in the cold `Setup`
/// control-frame memfd (deferred to shmem/protocol ABI v32), so attempts with
/// non-empty app-random overrides decline hot-fork and use the fresh runner for
/// exact fidelity.
pub(super) fn attempt_hot_fork_eligible(input: &CrucibleAttemptExecution) -> bool {
    let target = input.start().configuration();
    match app_random_branch_replay(target) {
        Ok((selections, plans)) => selections.is_empty() && plans.is_empty(),
        Err(_) => false,
    }
}

/// Source-world provider for standalone exploration campaigns.
///
/// Mints a fresh [`crate::SharedQemuHotForkSourceWorldProvider`] session per checkout
/// so promoting a hot-fork child into a descendant template (which retains its
/// parent lease) never blocks subsequent checkouts on the same worker.
pub(super) struct CampaignRunHotForkSourceProvider<H>
where
    H: QemuAttemptHostResourceFactory + QemuAttemptSelectedHostResourceFactory,
    H::Owner: Send + 'static,
{
    owner: Arc<CampaignRunHotForkPoolOwner>,
    post_boot_factory: QemuAttemptProductionVmLifecycleFactory<
        ComposedQemuAttemptResourceGuardFactory<SharedQemuAttemptHostResourceFactory<H>>,
    >,
    active_provider: Option<CampaignRunHotForkPoolProvider>,
    formal_sink: FormalSinkSlot,
}

impl<H> CampaignRunHotForkSourceProvider<H>
where
    H: QemuAttemptHostResourceFactory + QemuAttemptSelectedHostResourceFactory,
    H::Owner: Send + 'static,
{
    pub(super) fn new(
        owner: Arc<CampaignRunHotForkPoolOwner>,
        post_boot_factory: QemuAttemptProductionVmLifecycleFactory<
            ComposedQemuAttemptResourceGuardFactory<SharedQemuAttemptHostResourceFactory<H>>,
        >,
        formal_sink: FormalSinkSlot,
    ) -> Self {
        Self {
            owner,
            post_boot_factory,
            active_provider: None,
            formal_sink,
        }
    }

    fn take_active_provider(&mut self) -> Option<CampaignRunHotForkPoolProvider> {
        self.active_provider.take()
    }

    fn abandon_active_provider(&mut self) {
        if let Some(mut provider) = self.active_provider.take() {
            provider.abandon();
        }
    }

    /// Captures one post-boot (`setup-complete`) template along `parent`'s schedule.
    fn try_capture_post_boot_template(
        &mut self,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
        parent: &Configuration,
    ) -> Option<QemuHotForkSourceWorldKey> {
        let lineage = input.lineage().id().ok()?;
        let scenario_def = input.scenario().scenario_def();
        let scenario_hash = scenario_def.id();
        let profile = ExecutorCompatibilityProfile::from_lineage(input.lineage());
        let genesis = Configuration::genesis(scenario_def.clone());
        let empty_signal_replay = SignalFaultCampaignReplayPlan::empty(genesis.clone());

        // Capture the retained post-boot template under a derived child
        // cancellation so its long-lived resource guard does not occupy the
        // calling attempt's own hook slot when the attempt hot-forks from it.
        let capture_context = AttemptExecutionContext::new(
            context.resources(),
            crucible_campaign::ExecutionRetentionIntent::Discard,
            context.cancellation().derive_child(),
            crate::ExecutionCheckpointRequest::default(),
            crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
        );

        let mut lifecycle = self
            .post_boot_factory
            .start_fresh_lifecycle(
                &scenario_def,
                input.scenario(),
                &genesis,
                &empty_signal_replay,
                &capture_context,
            )
            .ok()?;

        // Match start_materialization's live network-choice pause policy so
        // EvaluationBoundary framing matches cold replay bit-for-bit.
        lifecycle.set_live_network_choice_pause(
            crate::qemu_campaign_lifecycle::scenario_uses_live_network_choice_pause(
                input.scenario(),
            ) && (input.attempt().stop().accepts_next_choice()
                || parent.schedule.decisions().iter().any(|decision| {
                    matches!(decision, Decision::Selection(selection) if selection.is_campaign_branch())
                })),
        );

        let expected_nodes: BTreeSet<NodeId> = input
            .scenario()
            .world()
            .vm_nodes()
            .iter()
            .map(|node| node.id.clone())
            .collect();
        if expected_nodes.is_empty() {
            let _ = lifecycle.shutdown();
            return None;
        }

        let Ok(mut readiness) =
            PostBootReadinessEvaluator::new(&self.owner.post_boot_readiness, expected_nodes)
        else {
            let _ = lifecycle.shutdown();
            return None;
        };
        let mut current = genesis;
        let mut grace_quanta = 0u64;
        let max_quanta = context.resources().maximum_execution_quanta();
        let mut ready_to_capture = false;

        for _ in 0..max_quanta {
            if context.cancellation().is_canceled() {
                let _ = lifecycle.shutdown();
                return None;
            }
            if lifecycle.live_network_preselection().is_some()
                || lifecycle.live_storage_preselection().is_some()
                || lifecycle
                    .drain_pending_selectable_requests()
                    .map_or(true, |pending| !pending.is_empty())
            {
                break;
            }

            let Ok(outcome) = lifecycle.drive_quantum(QuantumRequest {
                configuration: current.clone(),
                control: Vec::new(),
            }) else {
                let _ = lifecycle.shutdown();
                return None;
            };

            let next_decisions = outcome.configuration.schedule.decisions();
            let parent_decisions = parent.schedule.decisions();
            if next_decisions.len() > parent_decisions.len()
                || parent_decisions[..next_decisions.len()] != next_decisions[..]
            {
                let _ = lifecycle.shutdown();
                return None;
            }

            readiness.observe_quantum(outcome.frontier, &outcome.event_log_entries);

            current = outcome.configuration;

            if lifecycle.terminal_verdict_for_stop().is_some() {
                break;
            }
            if lifecycle.live_network_preselection().is_some()
                || lifecycle.live_storage_preselection().is_some()
            {
                // Live preselection boundaries are not checkpoint-ready;
                // stop cleanly so we do not advance past an unresolved choice.
                break;
            }
            if readiness.is_satisfied() {
                if lifecycle.exact_checkpoint_ready().unwrap_or(false) {
                    ready_to_capture = true;
                    break;
                }
                grace_quanta = grace_quanta.saturating_add(1);
                if grace_quanta >= POST_BOOT_READY_GRACE_QUANTA {
                    break;
                }
            }
        }

        if !ready_to_capture
            && !(lifecycle.completed_quanta() > 0
                && lifecycle.exact_checkpoint_ready().unwrap_or(false))
        {
            let _ = lifecycle.shutdown();
            return None;
        }

        let source_world = match lifecycle.prepare_hot_fork_source_world() {
            Ok(source) => source,
            Err(failure) => {
                if let Ok(mut recovered) = failure.into_recovered_lifecycle() {
                    let _ = recovered.shutdown();
                }
                return None;
            }
        };

        let captured_config = source_world.continuation().configuration().clone();
        // Publish the captured post-boot configuration artifact into the
        // campaign repository so thin fallback authentication succeeds.
        let artifacts = CrucibleCampaignArtifactStore::new(Arc::clone(&self.owner.repository));
        let Ok(config_artifact_id) =
            artifacts.import_configuration(input.scenario(), &captured_config.schedule)
        else {
            let _ = source_world.retire();
            return None;
        };

        let Some(anchor_id) = campaign_anchor_boundary_id(
            lineage,
            scenario_hash,
            captured_config.id(),
            "post-boot-setup-complete",
        ) else {
            let _ = source_world.retire();
            return None;
        };
        let key = QemuHotForkSourceWorldKey::new_exact(
            lineage,
            scenario_hash,
            captured_config.id(),
            profile,
            anchor_id,
        );
        let world_id = captured_config.id().to_hex();
        if self.owner.admit_source(
            key.clone(),
            source_world,
            config_artifact_id,
            true,
            false,
            None,
        ) {
            super::super::formal_trace_emitters::emit_hot_fork_phase_transition(
                &self.formal_sink,
                &world_id,
                "post_boot_template_admitted",
                true,
                0,
            );
            Some(key)
        } else {
            super::super::formal_trace_emitters::emit_hot_fork_phase_transition(
                &self.formal_sink,
                &world_id,
                "post_boot_template_admitted",
                false,
                1,
            );
            None
        }
    }
}

impl<H> source_world_provider_sealed::Sealed for CampaignRunHotForkSourceProvider<H>
where
    H: QemuAttemptHostResourceFactory + QemuAttemptSelectedHostResourceFactory,
    H::Owner: Send + 'static,
{
}

#[derive(Debug, Error)]
pub(in super::super) enum CampaignRunHotForkSourceProviderError {
    #[error("shared hot-fork source-world checkout failed")]
    Pool(#[from] SharedQemuHotForkSourceWorldProviderError),
    #[error("mint campaign hot-fork checkout session")]
    ProviderSession(
        #[from] crate::managed_qemu_hot_fork_source_world_pool::SharedQemuHotForkSourceWorldProviderConstructionError,
    ),
}

impl<H> QemuHotForkSourceWorldProvider for CampaignRunHotForkSourceProvider<H>
where
    H: QemuAttemptHostResourceFactory + QemuAttemptSelectedHostResourceFactory,
    H::Owner: Send + 'static,
{
    type Error = CampaignRunHotForkSourceProviderError;

    fn checkout(
        &mut self,
        key: &QemuHotForkSourceWorldKey,
    ) -> Result<Option<QemuHotForkSourceWorldLease>, Self::Error> {
        let mut provider = self.owner.pool.provider()?;
        match provider.checkout(key)? {
            Some(lease) => {
                self.owner.record_fork_parent_anchor(key);
                self.active_provider = Some(provider);
                super::super::formal_trace_emitters::emit_hot_fork_phase_transition(
                    &self.formal_sink,
                    &key.configuration().to_hex(),
                    "checkout",
                    true,
                    0,
                );
                Ok(Some(lease))
            }
            None => Ok(None),
        }
    }

    fn checkout_for_attempt(
        &mut self,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
        key: &QemuHotForkSourceWorldKey,
    ) -> Result<Option<QemuHotForkSourceWorldLease>, Self::Error> {
        if !attempt_hot_fork_eligible(input) {
            return Ok(None);
        }
        if let Some(lease) = self.checkout(key)? {
            return Ok(Some(lease));
        }

        // When a branch attempt misses all retained anchors (for example when
        // the root discovery stopped at a non-checkpoint-ready live-network
        // preselection boundary), capture one pinned post-boot template once.
        if let CrucibleResolvedAttemptStart::Branch { parent, .. } = input.start()
            && self.owner.claim_post_boot_capture()
            && let Some(captured_key) = self.try_capture_post_boot_template(input, context, parent)
            && captured_key.configuration() == key.configuration()
            && captured_key.boundary() == key.boundary()
        {
            return self.checkout(&captured_key);
        }

        Ok(None)
    }

    fn restore(&mut self, source: QemuHotForkSourceWorldLease) {
        if let Some(mut provider) = self.active_provider.take() {
            provider.restore(source);
        } else {
            drop(source);
        }
    }

    fn abandon(&mut self) {
        self.abandon_active_provider();
    }

    fn failure_class(error: &Self::Error) -> SchedulerOperationalFailureClass {
        match error {
            CampaignRunHotForkSourceProviderError::Pool(pool) => {
                CampaignRunHotForkPoolProvider::failure_class(pool)
            }
            CampaignRunHotForkSourceProviderError::ProviderSession(_) => {
                SchedulerOperationalFailureClass::Terminal
            }
        }
    }
}

/// Staged decision-point source world awaiting durable publication reconciliation.
struct StagedDecisionPointPromotion {
    key: QemuHotForkSourceWorldKey,
    source: ProductionVmHotForkSourceWorld,
    descendant_retirer: Option<Box<dyn DescendantSourceRetirer>>,
    configuration_id: ContentHash,
}

impl StagedDecisionPointPromotion {
    fn retire(self) {
        retire_unadmitted_source(self.source, self.descendant_retirer);
    }
}

/// Fresh lifecycle factory decorator that stages settled `NextChoice` anchors.
pub(in super::super) struct CampaignRunFreshPromotingLifecycleFactory<H>
where
    H: QemuAttemptHostResourceFactory + QemuAttemptSelectedHostResourceFactory,
    H::Owner: Send + 'static,
{
    inner: QemuAttemptProductionVmLifecycleFactory<
        ComposedQemuAttemptResourceGuardFactory<SharedQemuAttemptHostResourceFactory<H>>,
    >,
    owner: Arc<CampaignRunHotForkPoolOwner>,
    staged: Option<StagedDecisionPointPromotion>,
    formal_sink: FormalSinkSlot,
}

impl<H> CampaignRunFreshPromotingLifecycleFactory<H>
where
    H: QemuAttemptHostResourceFactory + QemuAttemptSelectedHostResourceFactory,
    H::Owner: Send + 'static,
{
    pub(super) fn new(
        inner: QemuAttemptProductionVmLifecycleFactory<
            ComposedQemuAttemptResourceGuardFactory<SharedQemuAttemptHostResourceFactory<H>>,
        >,
        owner: Arc<CampaignRunHotForkPoolOwner>,
        formal_sink: FormalSinkSlot,
    ) -> Self {
        Self {
            inner,
            owner,
            staged: None,
            formal_sink,
        }
    }
}

impl<H> Drop for CampaignRunFreshPromotingLifecycleFactory<H>
where
    H: QemuAttemptHostResourceFactory + QemuAttemptSelectedHostResourceFactory,
    H::Owner: Send + 'static,
{
    fn drop(&mut self) {
        if let Some(staged) = self.staged.take() {
            staged.retire();
        }
    }
}

impl<H> QemuFreshAttemptLifecycleFactory for CampaignRunFreshPromotingLifecycleFactory<H>
where
    H: QemuAttemptHostResourceFactory + QemuAttemptSelectedHostResourceFactory,
    H::Owner: Send + 'static,
{
    type Lifecycle = ProductionVmLifecycleLoop;
    type Error = QemuAttemptProductionVmLifecycleError;

    fn configure_authenticated_start(&mut self, start: &CrucibleResolvedAttemptStart) {
        self.inner.configure_authenticated_start(start);
    }

    fn configure_attempt_continuations(
        &mut self,
        continuations: &[QemuAttemptContinuation<'_>],
    ) -> bool {
        self.inner.configure_attempt_continuations(continuations)
    }

    fn start_fresh_lifecycle(
        &mut self,
        scenario: &crucible_engine::ScenarioDef,
        source: &ScenarioDefForm,
        start: &Configuration,
        signal_fault_replay: &SignalFaultCampaignReplayPlan,
        context: &AttemptExecutionContext,
    ) -> Result<Self::Lifecycle, AttemptWorkerFailure<Self::Error>> {
        self.inner
            .start_fresh_lifecycle(scenario, source, start, signal_fault_replay, context)
    }

    fn try_promote_decision_point(
        &mut self,
        lifecycle: Self::Lifecycle,
        input: &CrucibleAttemptExecution,
        _context: &AttemptExecutionContext,
        configuration: &Configuration,
    ) -> Result<QemuDecisionPointPromotion<Self::Lifecycle>, SchedulerError> {
        if self.staged.is_some() || !attempt_hot_fork_eligible(input) {
            return Ok(QemuDecisionPointPromotion::Declined(lifecycle));
        }
        let Ok(lineage) = input.lineage().id() else {
            return Ok(QemuDecisionPointPromotion::Declined(lifecycle));
        };
        let scenario = input.scenario().scenario_def().id();
        let config_id = configuration.id();
        if self.owner.has_anchor(lineage, scenario, config_id)
            || !self.owner.has_admission_headroom()
        {
            return Ok(QemuDecisionPointPromotion::Declined(lifecycle));
        }

        match lifecycle.prepare_hot_fork_source_world() {
            Ok(source) => {
                let profile = ExecutorCompatibilityProfile::from_lineage(input.lineage());
                let Some(anchor_id) = campaign_anchor_boundary_id(
                    lineage,
                    scenario,
                    config_id,
                    "decision-point-fresh",
                ) else {
                    let _ = source.retire();
                    return Ok(QemuDecisionPointPromotion::Promoted);
                };
                let key = QemuHotForkSourceWorldKey::new_exact(
                    lineage, scenario, config_id, profile, anchor_id,
                );
                self.staged = Some(StagedDecisionPointPromotion {
                    key,
                    source,
                    descendant_retirer: None,
                    configuration_id: config_id,
                });
                super::super::formal_trace_emitters::emit_hot_fork_phase_transition(
                    &self.formal_sink,
                    &config_id.to_hex(),
                    "promote_fresh_staged",
                    true,
                    0,
                );
                Ok(QemuDecisionPointPromotion::Promoted)
            }
            Err(failure) => {
                super::super::formal_trace_emitters::emit_hot_fork_phase_transition(
                    &self.formal_sink,
                    &config_id.to_hex(),
                    "promote_fresh_staged",
                    false,
                    1,
                );
                match failure.into_recovered_lifecycle() {
                    Ok(recovered) => Ok(QemuDecisionPointPromotion::Declined(recovered)),
                    Err(failure) => Err(SchedulerError::BoundaryViolation {
                        message: format!("prepare fresh decision-point hot-fork anchor: {failure}"),
                    }),
                }
            }
        }
    }

    fn reconcile_promoted_decision_point(&mut self, disposition: AttemptExecutionDisposition) {
        reconcile_staged_promotion(
            &self.owner,
            &self.formal_sink,
            self.staged.take(),
            disposition,
        );
    }

    fn quarantine_promoted_decision_point(&mut self) {
        if let Some(staged) = self.staged.take() {
            let world_id = staged.configuration_id.to_hex();
            staged.retire();
            super::super::formal_trace_emitters::emit_hot_fork_phase_transition(
                &self.formal_sink,
                &world_id,
                "quarantine_promoted",
                false,
                1,
            );
        }
    }
}

/// Hot-fork lifecycle factory decorator that promotes settled `NextChoice` children.
pub(in super::super) struct CampaignRunHotForkLifecycleFactory<H>
where
    H: QemuAttemptHostResourceFactory + QemuAttemptSelectedHostResourceFactory,
    H::Owner: QemuHotForkChildProcessOwner<Authority = LinuxQemuHotForkChildProcessAuthority>
        + Send
        + 'static,
{
    inner: QemuProductionHotForkWorldLifecycleFactory<
        CampaignRunHotForkSourceProvider<H>,
        ComposedQemuAttemptResourceGuardFactory<SharedQemuAttemptHostResourceFactory<H>>,
    >,
    owner: Arc<CampaignRunHotForkPoolOwner>,
    staged: Option<StagedDecisionPointPromotion>,
    formal_sink: FormalSinkSlot,
}

impl<H> CampaignRunHotForkLifecycleFactory<H>
where
    H: QemuAttemptHostResourceFactory + QemuAttemptSelectedHostResourceFactory,
    H::Owner: QemuHotForkChildProcessOwner<Authority = LinuxQemuHotForkChildProcessAuthority>
        + Send
        + 'static,
{
    pub(super) fn new(
        inner: QemuProductionHotForkWorldLifecycleFactory<
            CampaignRunHotForkSourceProvider<H>,
            ComposedQemuAttemptResourceGuardFactory<SharedQemuAttemptHostResourceFactory<H>>,
        >,
        owner: Arc<CampaignRunHotForkPoolOwner>,
        formal_sink: FormalSinkSlot,
    ) -> Self {
        Self {
            inner,
            owner,
            staged: None,
            formal_sink,
        }
    }
}

impl<H> Drop for CampaignRunHotForkLifecycleFactory<H>
where
    H: QemuAttemptHostResourceFactory + QemuAttemptSelectedHostResourceFactory,
    H::Owner: QemuHotForkChildProcessOwner<Authority = LinuxQemuHotForkChildProcessAuthority>
        + Send
        + 'static,
{
    fn drop(&mut self) {
        if let Some(staged) = self.staged.take() {
            staged.retire();
        }
    }
}

impl<H> QemuHotForkWorldLifecycleFactory for CampaignRunHotForkLifecycleFactory<H>
where
    H: QemuAttemptHostResourceFactory + QemuAttemptSelectedHostResourceFactory,
    H::Owner: QemuHotForkChildProcessOwner<Authority = LinuxQemuHotForkChildProcessAuthority>
        + Send
        + 'static,
{
    type Lifecycle = QemuProductionHotForkWorldLifecycle<
        <ComposedQemuAttemptResourceGuardFactory<SharedQemuAttemptHostResourceFactory<H>> as crate::QemuAttemptResourceGuardFactory>::Guard,
    >;
    type Error =
        crate::qemu_hot_fork_world_factory::QemuProductionHotForkWorldLifecycleFactoryError<
            CampaignRunHotForkSourceProviderError,
        >;

    fn try_start(
        &mut self,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
    ) -> Result<QemuHotForkWorldLifecycleStart<Self::Lifecycle>, AttemptWorkerFailure<Self::Error>>
    {
        self.inner.try_start(input, context)
    }

    fn recover(&mut self, lifecycle: Self::Lifecycle) -> Result<(), Self::Lifecycle> {
        self.inner.recover(lifecycle)
    }

    fn quarantine(&mut self, lifecycle: Self::Lifecycle) {
        self.inner.quarantine(lifecycle);
    }

    fn try_promote_decision_point(
        &mut self,
        lifecycle: Self::Lifecycle,
        input: &CrucibleAttemptExecution,
        _context: &AttemptExecutionContext,
        configuration: &Configuration,
    ) -> Result<QemuDecisionPointPromotion<Self::Lifecycle>, SchedulerError> {
        if self.staged.is_some() || !attempt_hot_fork_eligible(input) {
            return Ok(QemuDecisionPointPromotion::Declined(lifecycle));
        }
        let Ok(lineage_id) = input.lineage().id() else {
            return Ok(QemuDecisionPointPromotion::Declined(lifecycle));
        };
        let scenario = input.scenario().scenario_def().id();
        let config_id = configuration.id();
        if self.owner.has_anchor(lineage_id, scenario, config_id)
            || !self.owner.has_admission_headroom()
        {
            return Ok(QemuDecisionPointPromotion::Declined(lifecycle));
        }

        let Some(parent_provider) = self.inner.sources_mut().take_active_provider() else {
            return Ok(QemuDecisionPointPromotion::Declined(lifecycle));
        };

        match lifecycle.promote_into_descendant_template(None) {
            Ok((source, retained_lineage)) => {
                let profile = ExecutorCompatibilityProfile::from_lineage(input.lineage());
                let Some(anchor_id) = campaign_anchor_boundary_id(
                    lineage_id,
                    scenario,
                    config_id,
                    "decision-point-descendant",
                ) else {
                    if let Ok(parent_lease) =
                        retained_lineage.retire_descendant_and_recover_parent_lease(source)
                    {
                        let mut provider = parent_provider;
                        provider.restore(parent_lease);
                    }
                    return Ok(QemuDecisionPointPromotion::Promoted);
                };
                let key = QemuHotForkSourceWorldKey::new_exact(
                    lineage_id, scenario, config_id, profile, anchor_id,
                );
                let retirer: Box<dyn DescendantSourceRetirer> =
                    Box::new(ConcreteDescendantSourceRetirer {
                        lineage: retained_lineage,
                        parent_provider,
                    });
                self.staged = Some(StagedDecisionPointPromotion {
                    key,
                    source,
                    descendant_retirer: Some(retirer),
                    configuration_id: config_id,
                });
                super::super::formal_trace_emitters::emit_hot_fork_phase_transition(
                    &self.formal_sink,
                    &config_id.to_hex(),
                    "promote_descendant_staged",
                    true,
                    0,
                );
                Ok(QemuDecisionPointPromotion::Promoted)
            }
            Err(error) => {
                // `promote_into_descendant_template` already quarantined the
                // child lifecycle and dropped its parent lease; abandon the
                // provider slot so the pool marks the lease abandoned cleanly.
                let mut abandoned = parent_provider;
                abandoned.abandon();
                super::super::formal_trace_emitters::emit_hot_fork_phase_transition(
                    &self.formal_sink,
                    &config_id.to_hex(),
                    "promote_descendant_staged",
                    false,
                    1,
                );
                Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "promote hot-fork child into decision-point descendant anchor: {error}"
                    ),
                })
            }
        }
    }

    fn reconcile_promoted_decision_point(&mut self, disposition: AttemptExecutionDisposition) {
        reconcile_staged_promotion(
            &self.owner,
            &self.formal_sink,
            self.staged.take(),
            disposition,
        );
    }

    fn quarantine_promoted_decision_point(&mut self) {
        if let Some(staged) = self.staged.take() {
            let world_id = staged.configuration_id.to_hex();
            staged.retire();
            super::super::formal_trace_emitters::emit_hot_fork_phase_transition(
                &self.formal_sink,
                &world_id,
                "quarantine_promoted",
                false,
                1,
            );
        }
    }
}

fn reconcile_staged_promotion(
    owner: &CampaignRunHotForkPoolOwner,
    formal_sink: &FormalSinkSlot,
    staged: Option<StagedDecisionPointPromotion>,
    disposition: AttemptExecutionDisposition,
) {
    let Some(staged) = staged else {
        return;
    };
    let world_id = staged.configuration_id.to_hex();
    let AttemptExecutionDisposition::Observation(observation_id) = disposition else {
        staged.retire();
        super::super::formal_trace_emitters::emit_hot_fork_phase_transition(
            formal_sink,
            &world_id,
            "reconcile_admit",
            false,
            1,
        );
        return;
    };
    let Ok(observation) = owner.store.load_observation(observation_id) else {
        staged.retire();
        super::super::formal_trace_emitters::emit_hot_fork_phase_transition(
            formal_sink,
            &world_id,
            "reconcile_admit",
            false,
            1,
        );
        return;
    };
    let expected =
        ConfigurationId::from_hash(CampaignHash::from_bytes(staged.configuration_id.bytes));
    if observation.child() != expected {
        staged.retire();
        super::super::formal_trace_emitters::emit_hot_fork_phase_transition(
            formal_sink,
            &world_id,
            "reconcile_admit",
            false,
            1,
        );
        return;
    }

    // Pin the first root anchor admitted into the campaign (typically the root
    // decision point after Linux boot) so deep branch evictions never force a
    // cold reboot from genesis. Admit into the `+1` provisional staging slot
    // so formal-oracle `HotForkAnchorScore` trimming decides retention after
    // evaluation completes.
    let pinned = staged.descendant_retirer.is_none() && owner.should_pin_first_anchor();
    let admitted = owner.admit_source(
        staged.key,
        staged.source,
        observation.child_content(),
        pinned,
        true,
        staged.descendant_retirer,
    );
    super::super::formal_trace_emitters::emit_hot_fork_phase_transition(
        formal_sink,
        &world_id,
        "reconcile_admit",
        admitted,
        if admitted { 0 } else { 1 },
    );
}
