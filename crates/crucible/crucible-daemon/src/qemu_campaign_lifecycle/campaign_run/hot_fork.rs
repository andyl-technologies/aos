//! Campaign-scoped post-boot and decision-point hot-forking for standalone search.
//!
//! Standalone `crucible search` campaigns execute an exploration tree over one
//! scenario lineage. Without hot-forking, every branch attempt cold-boots Linux
//! from genesis and replays its schedule prefix. This module wires
//! [`QemuHotFirstExecutionRouter`] backed by a campaign-scoped
//! [`crate::ManagedQemuHotForkSourceWorldPool`] and [`HotForkAnchorCatalog`]:
//!
//! 1. **Post-boot (`setup-complete`) template**: when a branch attempt has no
//!    retained ancestor in the anchor catalog, a one-shot fresh lifecycle boots
//!    the scenario until every VM node emits `lifecycle.setup_complete` (stopping
//!    early if a checkpoint-ready boundary precedes it), prepares it as a pinned
//!    hot-fork source world, and registers it in [`HotForkAnchorCatalog`].
//! 2. **Decision-point (`NextChoice`) anchors**: when a fresh or hot-forked
//!    attempt reaches a settled, checkpoint-ready `NextChoice` boundary with
//!    pending discoveries, its live lifecycle is staged as a hot-fork source
//!    world and admitted to the pool once the observation is durably published.
//!    Sibling branches then hot-fork directly from the decision point instead of
//!    replaying from boot.
//! 3. **Bounded memory & deadlock-free teardown**: pool capacity is capped by
//!    world size, evicting the oldest unleased non-pinned leaf before admitting
//!    new anchors. Promoted descendants retain their parent source lease until
//!    retirement and unwind in reverse (LIFO) order during
//!    [`CampaignRunHotForkTeardownGuard::orderly_shutdown`] so zero QEMU
//!    processes or temporary directories leak on any exit path.

use std::error::Error;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crucible_campaign::{
    AttemptResourceLimits, CampaignCodecError, CampaignExecutorStore, CampaignLineageId,
    CampaignRepository, ExactCheckpointId,
};
use crucible_engine::{ContentHash, ScenarioDefForm};
use crucible_qemu_host::{
    LinuxQemuHotForkChildProcessAuthority, QemuAsyncDriverPolicy, QemuHotForkChildProcessOwner,
    QemuLaunchArtifactIdentity, QemuShutdownPolicy,
};
use crucible_store::content_store::{ContentId, ObjectKind};

use super::{
    GuardedCampaignFindingOracle, GuardedDefaultCampaignRunRequest, QemuAttemptExecutionEvidence,
    QemuAttemptProductionVmLifecycleError, QemuAttemptProductionVmLifecycleFactory,
    QemuFreshExecutionRunner, QemuFreshExecutionRunnerError,
    QemuObservedFreshAttemptLifecycleFactory, QemuObservedFreshAttemptLifecycleFactoryError,
};
use crate::qemu_campaign_driver::{
    QemuFreshModeledDriverError, QemuFreshSupplementalModeledDriver,
};
use crate::qemu_hot_first_router::QemuHotFirstExecutionRouter;
use crate::qemu_hot_fork_world::HotForkAnchorCatalog;
use crate::qemu_hot_fork_world_factory::{
    AttemptWorkerFailureExt, QemuHotForkWorldExecutionRunner,
    QemuProductionHotForkWorldLifecycleFactory,
};
use crate::qemu_resource_guard::QemuAttemptSelectedHostResourceFactory;
use crate::{
    AttemptExecutionContext, AttemptExecutionDisposition, AttemptExecutionReconciliationStep,
    AttemptWorkerFailure, AuthenticatedHotCheckpointDemotionSink,
    ComposedQemuAttemptResourceGuardFactory, CrucibleAttemptExecution, CrucibleExecutionOutcome,
    CrucibleExecutionRunner, ExactCheckpointStore, HotCheckpointLimits,
    HotCheckpointResourceProfile, MemoryHotCheckpointFallbackRetentionStore,
    ProductionVmLifecycleConfig, QemuAttemptHostResourceFactory,
    SharedManagedQemuHotForkSourceWorldPool, SharedQemuAttemptHostResourceFactory,
    SharedQemuHotForkSourceWorldProvider,
};

mod pool;
mod provider;

#[cfg(test)]
mod tests;

pub(super) use pool::CampaignRunHotForkPoolOwner;
use pool::{CampaignRunHotForkDemoter, CampaignRunHotForkFallbackAuthenticator};
use provider::{
    CampaignRunFreshPromotingLifecycleFactory, CampaignRunHotForkLifecycleFactory,
    CampaignRunHotForkSourceProvider,
};

const DEFAULT_HOT_FORK_RAM_BUDGET_BYTES: u64 = 10 * 1024 * 1024 * 1024;
const DEFAULT_HOT_FORK_MIN_TEMPLATES: usize = 1;
const DEFAULT_SEARCH_HOT_FORK_MAX_TEMPLATES: usize = 8;
const MIN_WORLD_GUEST_RAM_FLOOR_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_SEARCH_HOT_FORK_RATE_WINDOW_NANOS: u64 = 1_000_000_000;
const POST_BOOT_READY_GRACE_QUANTA: u64 = 16;
const DEFAULT_HOT_FORK_SHUTDOWN_STEP_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_HOT_FORK_HOST_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Validated, RAM-budget-aware capacity policy for a campaign hot-fork pool.
///
/// By default, the retained template count is derived from
/// `ram_budget_bytes / world_guest_ram_bytes`, clamped to
/// `[min_templates, max_templates]` (`[1, 8]` under the default `10 GiB` budget).
/// Callers may narrow or expand the RAM budget, adjust the clamp bounds, or pin
/// an explicit template cap via [`Self::with_explicit_max_templates`].
///
/// Every field is strictly operational and never enters canonical scenario or
/// configuration identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HotForkPoolPolicy {
    /// Total host RAM budget (in bytes) dedicated to retained hot-fork templates.
    pub ram_budget_bytes: u64,
    /// Lower bound on retained templates when deriving capacity from `ram_budget_bytes`.
    pub min_templates: usize,
    /// Upper bound on retained templates when deriving capacity from `ram_budget_bytes`.
    pub max_templates: usize,
    /// Optional explicit template ceiling that overrides RAM-budget derivation.
    pub explicit_max_templates: Option<usize>,
    /// Fork rate-limiting window in nanoseconds.
    pub rate_window_nanos: u64,
}

impl HotForkPoolPolicy {
    /// Returns this policy with a different host RAM budget in bytes.
    #[must_use]
    pub const fn with_ram_budget_bytes(mut self, ram_budget_bytes: u64) -> Self {
        self.ram_budget_bytes = ram_budget_bytes;
        self
    }

    /// Returns this policy with a different minimum template count.
    #[must_use]
    pub const fn with_min_templates(mut self, min_templates: usize) -> Self {
        self.min_templates = min_templates;
        self
    }

    /// Returns this policy with a different maximum template count.
    #[must_use]
    pub const fn with_max_templates(mut self, max_templates: usize) -> Self {
        self.max_templates = max_templates;
        self
    }

    /// Pins an explicit retained template count, bypassing RAM-budget derivation.
    #[must_use]
    pub const fn with_explicit_max_templates(mut self, explicit_max_templates: usize) -> Self {
        self.explicit_max_templates = Some(explicit_max_templates);
        self
    }

    /// Returns this policy with a different fork rate-limiting window in nanoseconds.
    #[must_use]
    pub const fn with_rate_window_nanos(mut self, rate_window_nanos: u64) -> Self {
        self.rate_window_nanos = rate_window_nanos;
        self
    }

    /// Validates that every configured operational bound is nonzero and well-ordered.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError::InvalidValue`] when any bound is zero or
    /// `min_templates > max_templates`.
    pub fn validate(self) -> Result<(), CampaignCodecError> {
        if self.ram_budget_bytes == 0 {
            return Err(CampaignCodecError::InvalidValue {
                reason: "hot-fork pool ram_budget_bytes must be nonzero",
            });
        }
        if self.min_templates == 0 {
            return Err(CampaignCodecError::InvalidValue {
                reason: "hot-fork pool min_templates must be nonzero",
            });
        }
        if self.max_templates == 0 {
            return Err(CampaignCodecError::InvalidValue {
                reason: "hot-fork pool max_templates must be nonzero",
            });
        }
        if self.min_templates > self.max_templates {
            return Err(CampaignCodecError::InvalidValue {
                reason: "hot-fork pool min_templates cannot exceed max_templates",
            });
        }
        if self.explicit_max_templates == Some(0) {
            return Err(CampaignCodecError::InvalidValue {
                reason: "hot-fork pool explicit_max_templates must be nonzero",
            });
        }
        if self.rate_window_nanos == 0 {
            return Err(CampaignCodecError::InvalidValue {
                reason: "hot-fork pool rate_window_nanos must be nonzero",
            });
        }
        Ok(())
    }

    /// Computes the validated template ceiling for one world's guest RAM footprint.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError::InvalidValue`] when the policy fails
    /// [`Self::validate`].
    pub fn effective_max_templates(
        self,
        world_guest_ram_bytes: u64,
    ) -> Result<usize, CampaignCodecError> {
        self.validate()?;
        if let Some(explicit) = self.explicit_max_templates {
            return Ok(explicit);
        }
        let per_world = world_guest_ram_bytes.max(MIN_WORLD_GUEST_RAM_FLOOR_BYTES);
        let budget_fit = usize::try_from(self.ram_budget_bytes / per_world).unwrap_or(usize::MAX);
        Ok(budget_fit.clamp(self.min_templates, self.max_templates))
    }
}

impl Default for HotForkPoolPolicy {
    fn default() -> Self {
        Self {
            ram_budget_bytes: DEFAULT_HOT_FORK_RAM_BUDGET_BYTES,
            min_templates: DEFAULT_HOT_FORK_MIN_TEMPLATES,
            max_templates: DEFAULT_SEARCH_HOT_FORK_MAX_TEMPLATES,
            explicit_max_templates: None,
            rate_window_nanos: DEFAULT_SEARCH_HOT_FORK_RATE_WINDOW_NANOS,
        }
    }
}

type SharedHotForkAnchorCatalog = Arc<Mutex<HotForkAnchorCatalog>>;
type DeferredParentLeaseRestore = Box<dyn FnOnce() + Send>;

type CampaignRunHotForkDemotionSink = AuthenticatedHotCheckpointDemotionSink<
    CampaignRunHotForkFallbackAuthenticator,
    CampaignRunHotForkDemoter,
>;

type CampaignRunHotForkPool = SharedManagedQemuHotForkSourceWorldPool<
    CampaignRunHotForkDemotionSink,
    MemoryHotCheckpointFallbackRetentionStore,
>;

type CampaignRunHotForkPoolProvider = SharedQemuHotForkSourceWorldProvider<
    CampaignRunHotForkDemotionSink,
    MemoryHotCheckpointFallbackRetentionStore,
>;

/// Failure from the main execution runner of a guarded standalone campaign.
#[derive(Debug)]
pub enum GuardedDefaultCampaignMainRunnerError {
    /// Ordinary fresh-QEMU execution failed.
    Fresh(
        QemuFreshExecutionRunnerError<
            QemuObservedFreshAttemptLifecycleFactoryError<QemuAttemptProductionVmLifecycleError>,
            QemuFreshModeledDriverError,
        >,
    ),
    /// Hot-first routed execution or its fallback failed.
    HotFirst(Box<dyn Error + Send + Sync + 'static>),
}

impl fmt::Display for GuardedDefaultCampaignMainRunnerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fresh(error) => error.fmt(formatter),
            Self::HotFirst(error) => error.fmt(formatter),
        }
    }
}

impl Error for GuardedDefaultCampaignMainRunnerError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Fresh(error) => Some(error),
            Self::HotFirst(error) => Some(error.as_ref()),
        }
    }
}

/// Main execution runner for a standalone guarded campaign.
///
/// Non-exploration runs use [`Self::Fresh`] directly; exploration campaigns
/// (`crucible search`) wrap the fresh fallback in [`Self::HotFirst`] when the
/// installed QEMU and plugin artifacts authenticate for hot-forking.
pub(super) enum GuardedCampaignMainRunner<H>
where
    H: QemuAttemptHostResourceFactory + QemuAttemptSelectedHostResourceFactory,
    H::Owner: QemuHotForkChildProcessOwner<Authority = LinuxQemuHotForkChildProcessAuthority>
        + Send
        + 'static,
{
    Fresh(
        QemuFreshExecutionRunner<
            QemuObservedFreshAttemptLifecycleFactory<
                QemuAttemptProductionVmLifecycleFactory<
                    ComposedQemuAttemptResourceGuardFactory<
                        SharedQemuAttemptHostResourceFactory<H>,
                    >,
                >,
            >,
            QemuFreshSupplementalModeledDriver,
        >,
    ),
    HotFirst(
        Box<
            QemuHotFirstExecutionRouter<
                QemuObservedFreshAttemptLifecycleFactory<CampaignRunHotForkLifecycleFactory<H>>,
                QemuFreshSupplementalModeledDriver,
                QemuFreshExecutionRunner<
                    QemuObservedFreshAttemptLifecycleFactory<
                        CampaignRunFreshPromotingLifecycleFactory<H>,
                    >,
                    QemuFreshSupplementalModeledDriver,
                >,
            >,
        >,
    ),
}

impl<H> CrucibleExecutionRunner for GuardedCampaignMainRunner<H>
where
    H: QemuAttemptHostResourceFactory + QemuAttemptSelectedHostResourceFactory,
    H::Owner: QemuHotForkChildProcessOwner<Authority = LinuxQemuHotForkChildProcessAuthority>
        + Send
        + 'static,
{
    type Error = GuardedDefaultCampaignMainRunnerError;

    fn execute(
        &mut self,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
    ) -> Result<CrucibleExecutionOutcome, AttemptWorkerFailure<Self::Error>> {
        match self {
            Self::Fresh(runner) => runner
                .execute(input, context)
                .map_err(|failure| failure.map(GuardedDefaultCampaignMainRunnerError::Fresh)),
            Self::HotFirst(router) => router.execute(input, context).map_err(|failure| {
                failure
                    .map(|error| GuardedDefaultCampaignMainRunnerError::HotFirst(Box::new(error)))
            }),
        }
    }

    fn reconcile_execution(
        &mut self,
        disposition: AttemptExecutionDisposition,
    ) -> Result<AttemptExecutionReconciliationStep, AttemptWorkerFailure<Self::Error>> {
        match self {
            Self::Fresh(runner) => runner
                .reconcile_execution(disposition)
                .map_err(|failure| failure.map(GuardedDefaultCampaignMainRunnerError::Fresh)),
            Self::HotFirst(router) => router.reconcile_execution(disposition).map_err(|failure| {
                failure
                    .map(|error| GuardedDefaultCampaignMainRunnerError::HotFirst(Box::new(error)))
            }),
        }
    }

    fn quarantine_pending_execution(&mut self) {
        match self {
            Self::Fresh(runner) => runner.quarantine_pending_execution(),
            Self::HotFirst(router) => router.quarantine_pending_execution(),
        }
    }
}

/// RAII teardown owner guaranteeing orderly pool shutdown on every exit path.
pub(super) struct CampaignRunHotForkTeardownGuard {
    owner: Option<Arc<CampaignRunHotForkPoolOwner>>,
}

impl CampaignRunHotForkTeardownGuard {
    /// Creates a no-op guard for runs without a campaign hot-fork pool.
    #[must_use]
    pub(super) const fn disabled() -> Self {
        Self { owner: None }
    }

    /// Creates a guard bound to an active campaign hot-fork pool owner.
    #[must_use]
    const fn active(owner: Arc<CampaignRunHotForkPoolOwner>) -> Self {
        Self { owner: Some(owner) }
    }

    /// Returns the shared hot-fork pool coordinator when hot-forking is active.
    #[must_use]
    pub(super) fn pool_owner(&self) -> Option<Arc<CampaignRunHotForkPoolOwner>> {
        self.owner.as_ref().map(Arc::clone)
    }

    /// Explicitly demotes every retained descendant and root source world.
    pub(super) fn orderly_shutdown(&mut self) {
        if let Some(owner) = self.owner.take() {
            owner.orderly_shutdown();
        }
    }
}

impl Drop for CampaignRunHotForkTeardownGuard {
    fn drop(&mut self) {
        self.orderly_shutdown();
    }
}

/// Builds the main execution runner and paired hot-fork teardown guard.
///
/// Exploration campaigns wrap their main runner in [`QemuHotFirstExecutionRouter`]
/// backed by a campaign-scoped pool and anchor catalog whenever the configured
/// QEMU and plugin launch artifacts authenticate for hot-forking. Non-exploration
/// campaigns or environments whose artifacts do not authenticate keep the direct
/// fresh runner with zero extra overhead.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_campaign_main_runner<H>(
    request: &GuardedDefaultCampaignRunRequest,
    repository: Arc<CampaignRepository>,
    store: CampaignExecutorStore,
    checkpoints: Arc<ExactCheckpointStore>,
    exact_retention: Arc<dyn crate::automatic_finding_runner::FindingExactRetentionSource>,
    host: SharedQemuAttemptHostResourceFactory<H>,
    supplemental_oracle: Option<Arc<dyn GuardedCampaignFindingOracle>>,
) -> (
    GuardedCampaignMainRunner<H>,
    QemuAttemptExecutionEvidence,
    CampaignRunHotForkTeardownGuard,
)
where
    H: QemuAttemptHostResourceFactory + QemuAttemptSelectedHostResourceFactory,
    H::Owner: QemuHotForkChildProcessOwner<Authority = LinuxQemuHotForkChildProcessAuthority>
        + Send
        + 'static,
{
    let fresh_only = || {
        let production = QemuAttemptProductionVmLifecycleFactory::new(
            request.lifecycle.clone(),
            ComposedQemuAttemptResourceGuardFactory::new(host.clone()),
        )
        .with_terminal_checkpoints(Arc::clone(&checkpoints));
        let (lifecycle_factory, execution_evidence) =
            QemuObservedFreshAttemptLifecycleFactory::with_evidence(production);
        let main = QemuFreshExecutionRunner::new(
            lifecycle_factory,
            QemuFreshSupplementalModeledDriver::new(supplemental_oracle.clone()),
        )
        .with_terminal_exact_retention_source(Arc::clone(&exact_retention));
        (
            GuardedCampaignMainRunner::Fresh(main),
            execution_evidence,
            CampaignRunHotForkTeardownGuard::disabled(),
        )
    };

    if request.exploration.is_none() {
        return fresh_only();
    }

    // Only activate hot-fork routing when the installed QEMU binary and plugin
    // pass Crucible build-marker authentication; dummy test paths or unpatched
    // binaries fall back cleanly to ordinary fresh execution.
    if QemuLaunchArtifactIdentity::authenticate(
        request.lifecycle.executable(),
        request.lifecycle.plugin(),
    )
    .is_err()
    {
        return fresh_only();
    }

    let Ok(pool_owner) = CampaignRunHotForkPoolOwner::open(
        request,
        Arc::clone(&repository),
        store,
        Arc::clone(&checkpoints),
    ) else {
        return fresh_only();
    };
    let pool_owner = Arc::new(pool_owner);

    let shared_evidence = QemuAttemptExecutionEvidence::default();

    let formal_sink =
        super::formal_trace_emitters::formal_sink_slot_from_option(request.lifecycle.formal_sink());

    let fresh_production = QemuAttemptProductionVmLifecycleFactory::new(
        request.lifecycle.clone(),
        ComposedQemuAttemptResourceGuardFactory::new(host.clone()),
    )
    .with_terminal_checkpoints(Arc::clone(&checkpoints));
    let promoting_fresh = CampaignRunFreshPromotingLifecycleFactory::new(
        fresh_production,
        Arc::clone(&pool_owner),
        formal_sink.clone(),
    );
    let observed_fresh = QemuObservedFreshAttemptLifecycleFactory::with_shared_evidence(
        promoting_fresh,
        shared_evidence.clone(),
    );
    let fallback_runner = QemuFreshExecutionRunner::new(
        observed_fresh,
        QemuFreshSupplementalModeledDriver::new(supplemental_oracle.clone()),
    )
    .with_terminal_exact_retention_source(exact_retention);

    let post_boot_factory = QemuAttemptProductionVmLifecycleFactory::new(
        request.lifecycle.clone(),
        ComposedQemuAttemptResourceGuardFactory::new(host.clone()),
    )
    .with_terminal_checkpoints(Arc::clone(&checkpoints));
    let source_provider = CampaignRunHotForkSourceProvider::new(
        Arc::clone(&pool_owner),
        post_boot_factory,
        formal_sink.clone(),
    );
    let shutdown_policy = hot_fork_shutdown_policy(&request.lifecycle);
    let async_policy = hot_fork_async_policy(&request.lifecycle);
    let production_hot_fork = QemuProductionHotForkWorldLifecycleFactory::new(
        source_provider,
        ComposedQemuAttemptResourceGuardFactory::new(host),
        request.lifecycle.run_state_root(),
        shutdown_policy,
        async_policy,
    )
    .with_terminal_checkpoints(checkpoints);
    let promoting_hot_fork = CampaignRunHotForkLifecycleFactory::new(
        production_hot_fork,
        Arc::clone(&pool_owner),
        formal_sink,
    );
    let observed_hot_fork = QemuObservedFreshAttemptLifecycleFactory::with_shared_evidence(
        promoting_hot_fork,
        shared_evidence.clone(),
    );
    let hot_fork_runner = QemuHotForkWorldExecutionRunner::new(
        observed_hot_fork,
        QemuFreshSupplementalModeledDriver::new(supplemental_oracle),
    );

    let router = QemuHotFirstExecutionRouter::new(hot_fork_runner, fallback_runner)
        .with_anchor_catalog(pool_owner.anchors());

    (
        GuardedCampaignMainRunner::HotFirst(Box::new(router)),
        shared_evidence,
        CampaignRunHotForkTeardownGuard::active(pool_owner),
    )
}

fn hot_fork_shutdown_policy(config: &ProductionVmLifecycleConfig) -> QemuShutdownPolicy {
    let step = if config.completion_timeout().is_zero() {
        DEFAULT_HOT_FORK_SHUTDOWN_STEP_TIMEOUT
    } else {
        config
            .completion_timeout()
            .min(DEFAULT_HOT_FORK_SHUTDOWN_STEP_TIMEOUT)
    };
    QemuShutdownPolicy {
        control_quit_wait: step,
        qmp_quit_wait: step,
        sigterm_wait: step,
        sigkill_wait: step,
        reap_wait: step,
    }
}

fn hot_fork_async_policy(config: &ProductionVmLifecycleConfig) -> QemuAsyncDriverPolicy {
    let timeout = if config.completion_timeout().is_zero() {
        DEFAULT_HOT_FORK_HOST_IO_TIMEOUT
    } else {
        config
            .completion_timeout()
            .max(DEFAULT_HOT_FORK_HOST_IO_TIMEOUT)
    };
    QemuAsyncDriverPolicy::new(timeout, timeout, timeout, timeout)
}

/// Computes bounded template count and resource ceilings for a campaign pool.
fn compute_campaign_hot_fork_limits(
    scenario: &ScenarioDefForm,
    resources: AttemptResourceLimits,
    policy: HotForkPoolPolicy,
) -> Result<(usize, HotCheckpointLimits), Box<dyn Error + Send + Sync>> {
    let vm_nodes = scenario.world().vm_nodes();
    let node_count = u32::try_from(vm_nodes.len().max(1)).unwrap_or(u32::MAX);
    let total_vcpus = vm_nodes.iter().fold(0u32, |acc, node| {
        acc.saturating_add(u32::from(node.smp_vcpus.max(1)))
    });
    let total_guest_ram_bytes = vm_nodes.iter().fold(0u64, |acc, node| {
        acc.saturating_add(u64::from(node.memory_mib).saturating_mul(1024 * 1024))
    });

    let max_templates = policy.effective_max_templates(total_guest_ram_bytes)?;

    // Reserve headroom for retained templates, one `+1` provisional staging
    // slot awaiting formal-oracle `HotForkAnchorScore` trimming, chained
    // descendant parent leases, and one active child execution lease.
    let provisional_max_templates = max_templates.saturating_add(1);
    let slot_budget = u64::try_from(
        provisional_max_templates
            .saturating_mul(2)
            .saturating_add(2),
    )
    .unwrap_or(20);
    let slot_budget_u32 = u32::try_from(slot_budget).unwrap_or(u32::MAX);
    let per_world_ram = resources
        .maximum_resident_bytes()
        .max(total_guest_ram_bytes)
        .max(MIN_WORLD_GUEST_RAM_FLOOR_BYTES);
    let template_bytes = per_world_ram.saturating_mul(slot_budget);
    let expected_private_dirty_bytes = template_bytes;
    let process_count = node_count
        .saturating_mul(4)
        .saturating_mul(slot_budget_u32)
        .max(4);
    let virtual_cpu_count = resources
        .maximum_vcpus()
        .max(total_vcpus)
        .max(1)
        .saturating_mul(slot_budget_u32);
    let descriptor_count = node_count
        .saturating_mul(512)
        .saturating_mul(slot_budget_u32)
        .max(512);
    let overlay_count = node_count
        .saturating_mul(4)
        .saturating_mul(slot_budget_u32)
        .max(4);

    let ceilings = HotCheckpointResourceProfile::new(
        template_bytes,
        expected_private_dirty_bytes,
        process_count,
        virtual_cpu_count,
        descriptor_count,
        overlay_count,
    )?;
    let max_forks_per_window = 1_024u32
        .max(u32::try_from(provisional_max_templates.saturating_add(4)).unwrap_or(u32::MAX));
    let limits = HotCheckpointLimits::new(
        provisional_max_templates,
        ceilings,
        max_forks_per_window,
        policy.rate_window_nanos,
    )?;
    Ok((max_templates, limits))
}

/// Derives a deterministic campaign-local boundary ID for one retained anchor.
fn campaign_anchor_boundary_id(
    lineage: CampaignLineageId,
    scenario: ContentHash,
    configuration: ContentHash,
    kind: &str,
) -> Option<ExactCheckpointId> {
    let material = format!(
        "kind={kind}\nlineage={}\nscenario={}\nconfiguration={}",
        lineage.to_text(),
        scenario.to_hex(),
        configuration.to_hex(),
    );
    let content_id = ContentId::for_bytes(ObjectKind::ExactManifest, 5, material.as_bytes());
    ExactCheckpointId::try_from(content_id).ok()
}
