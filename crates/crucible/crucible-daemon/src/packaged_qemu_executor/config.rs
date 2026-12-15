//! Deployment configuration and storage contracts for the packaged local QEMU executor.
//!
//! This module owns the validated startup contracts that bound a packaged
//! executor pool's campaigns, host-resource ceilings, optional retained
//! hot-fork source policy, and durable repository/checkpoint storage handles.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crucible_campaign::{
    AttemptResourceLimits, CampaignCodecError, CampaignHash, CampaignName, CampaignRepository,
    DaemonEpoch,
};
use crucible_qemu_host::{
    QemuAsyncDriverError, QemuAsyncDriverPolicy, QemuAttemptHostConfig, QemuLaunchArtifactIdentity,
    QemuLaunchArtifactIdentityError, QemuShutdownPolicy,
};
use crucible_store::content_store::ImmutableBlobBackend;

use crate::{
    ExecutorCapacity, ExecutorLoopbackEndpointConfig, ExecutorLoopbackServerConfig,
    GuestSelectableBoundaryDiagnosticConfig, HotCheckpointHotnessSignals, HotCheckpointLimits,
    ProductionVmLifecycleConfig,
};

/// Maximum aggregate canonical bytes in one packaged scenario catalog.
///
/// Startup authenticates and decodes the complete closed catalog before it
/// acquires the shared Linux host-resource owner. This bound therefore limits
/// both hostile immutable-store work and retained decoded scenario state.
pub const MAX_PACKAGED_SCENARIO_CATALOG_BYTES: usize = 128 * 1024 * 1024;

/// Explicit process-wide policy for packaged retained source worlds.
///
/// Absence of this policy keeps hot-fork source capture and capability
/// advertisement disabled. Every retained-resource and fork-rate ceiling is
/// supplied by the deployment owner rather than inferred from attempt limits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackagedQemuHotForkConfig {
    launch: QemuLaunchArtifactIdentity,
    limits: HotCheckpointLimits,
    initial_signals: HotCheckpointHotnessSignals,
    shutdown_policy: QemuShutdownPolicy,
    async_policy: QemuAsyncDriverPolicy,
}

impl PackagedQemuHotForkConfig {
    /// Authenticates one launch pair and creates an explicit retained-source policy.
    ///
    /// # Errors
    ///
    /// Returns [`PackagedQemuHotForkConfigError`] when the selected QEMU and
    /// plugin markers do not authenticate, or a host timeout is zero.
    pub fn authenticate(
        lifecycle: &ProductionVmLifecycleConfig,
        limits: HotCheckpointLimits,
        initial_signals: HotCheckpointHotnessSignals,
        shutdown_step_timeout: std::time::Duration,
        host_io_timeout: std::time::Duration,
    ) -> Result<Self, PackagedQemuHotForkConfigError> {
        if shutdown_step_timeout.is_zero() {
            return Err(PackagedQemuHotForkConfigError::ZeroShutdownTimeout);
        }
        if host_io_timeout.is_zero() {
            return Err(PackagedQemuHotForkConfigError::ZeroHostIoTimeout);
        }
        let launch =
            QemuLaunchArtifactIdentity::authenticate(lifecycle.executable(), lifecycle.plugin())
                .map_err(PackagedQemuHotForkConfigError::Launch)?;
        let shutdown_policy = QemuShutdownPolicy {
            control_quit_wait: shutdown_step_timeout,
            qmp_quit_wait: shutdown_step_timeout,
            sigterm_wait: shutdown_step_timeout,
            sigkill_wait: shutdown_step_timeout,
            reap_wait: shutdown_step_timeout,
        };
        let async_policy = QemuAsyncDriverPolicy::new(
            host_io_timeout,
            host_io_timeout,
            host_io_timeout,
            host_io_timeout,
        );
        async_policy
            .validate()
            .map_err(PackagedQemuHotForkConfigError::HostIo)?;

        Ok(Self::new(
            launch,
            limits,
            initial_signals,
            shutdown_policy,
            async_policy,
        ))
    }

    /// Creates an already-authenticated retained-source policy internally.
    #[must_use]
    pub(crate) fn new(
        launch: QemuLaunchArtifactIdentity,
        limits: HotCheckpointLimits,
        initial_signals: HotCheckpointHotnessSignals,
        shutdown_policy: QemuShutdownPolicy,
        async_policy: QemuAsyncDriverPolicy,
    ) -> Self {
        Self {
            launch,
            limits,
            initial_signals,
            shutdown_policy,
            async_policy,
        }
    }

    /// Returns the marker-authenticated QEMU and plugin launch identity.
    #[must_use]
    pub(crate) const fn launch_identity(&self) -> &QemuLaunchArtifactIdentity {
        &self.launch
    }

    /// Returns the process-wide retained-source and fork-rate ceilings.
    #[must_use]
    pub const fn limits(&self) -> HotCheckpointLimits {
        self.limits
    }

    /// Returns the initial operational ranking signals for packaged sources.
    #[must_use]
    pub const fn initial_signals(&self) -> HotCheckpointHotnessSignals {
        self.initial_signals
    }

    /// Returns the bounded child shutdown policy.
    #[must_use]
    pub(crate) const fn shutdown_policy(&self) -> QemuShutdownPolicy {
        self.shutdown_policy
    }

    /// Returns the bounded hot-child host-I/O policy.
    #[must_use]
    pub(crate) const fn async_policy(&self) -> QemuAsyncDriverPolicy {
        self.async_policy
    }
}

/// Invalid packaged retained-source deployment policy.
#[derive(Debug, thiserror::Error)]
pub enum PackagedQemuHotForkConfigError {
    /// The selected QEMU and plugin markers did not authenticate.
    #[error("authenticate packaged QEMU launch pair: {0}")]
    Launch(#[source] QemuLaunchArtifactIdentityError),
    /// A shutdown escalation rung had no wait budget.
    #[error("packaged hot-fork shutdown timeout is zero")]
    ZeroShutdownTimeout,
    /// A host-I/O wait had no timeout budget.
    #[error("packaged hot-fork host-I/O timeout is zero")]
    ZeroHostIoTimeout,
    /// The derived host-I/O policy was invalid.
    #[error("validate packaged hot-fork host-I/O policy: {0}")]
    HostIo(#[source] QemuAsyncDriverError),
}

/// Complete operational deployment contract for one packaged local QEMU executor pool.
///
/// Exact checkpoint objects are deliberately absent from this configuration:
/// the prepared campaign-service owner supplies its already-authenticated
/// composed immutable store so checkpoints, campaign closure authentication,
/// and stopped-owner GC share one physical graph.
#[derive(Clone, Debug)]
pub struct PackagedQemuExecutorConfig {
    pub(super) campaigns: BTreeSet<CampaignName>,
    pub(super) endpoint: ExecutorLoopbackEndpointConfig,
    pub(super) server: ExecutorLoopbackServerConfig,
    pub(super) ledger_root: PathBuf,
    pub(super) maximum_checkpoint_bytes: u64,
    pub(super) daemon_epoch: DaemonEpoch,
    pub(super) capacity: ExecutorCapacity,
    pub(super) worker_count: usize,
    pub(super) host_architecture: String,
    pub(super) qemu_profile: String,
    pub(super) store_namespace: CampaignHash,
    pub(super) lifecycle: ProductionVmLifecycleConfig,
    pub(super) host: QemuAttemptHostConfig,
    pub(super) hot_fork: Option<PackagedQemuHotForkConfig>,
    pub(super) guest_selectable_boundary_diagnostics:
        Option<GuestSelectableBoundaryDiagnosticConfig>,
    pub(super) verify_determinism_findings: bool,
}

impl PackagedQemuExecutorConfig {
    /// Builds one explicit fresh-QEMU executor deployment contract.
    ///
    /// # Errors
    ///
    /// Returns [`PackagedQemuExecutorConfigError`] when the campaign set or
    /// worker count is empty, the campaign set exceeds the runtime attachment
    /// ceiling, the checkpoint ceiling is zero, or the worker count exceeds the
    /// configured execution-slot ceiling.
    // crucible-lint: allow rust-allow -- the deployment contract keeps every startup-fixed authority and bound explicit.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        campaigns: BTreeSet<CampaignName>,
        endpoint: ExecutorLoopbackEndpointConfig,
        server: ExecutorLoopbackServerConfig,
        ledger_root: impl Into<PathBuf>,
        maximum_checkpoint_bytes: u64,
        daemon_epoch: DaemonEpoch,
        capacity: ExecutorCapacity,
        worker_count: usize,
        host_architecture: impl Into<String>,
        qemu_profile: impl Into<String>,
        store_namespace: CampaignHash,
        lifecycle: ProductionVmLifecycleConfig,
        host: impl Into<QemuAttemptHostConfig>,
    ) -> Result<Self, PackagedQemuExecutorConfigError> {
        if campaigns.is_empty() {
            return Err(PackagedQemuExecutorConfigError::NoCampaigns);
        }
        if campaigns.len() > crate::MAX_ATTACHED_CANONICAL_CAMPAIGN_RUNTIMES {
            return Err(PackagedQemuExecutorConfigError::TooManyCampaigns);
        }
        if worker_count == 0 {
            return Err(PackagedQemuExecutorConfigError::ZeroWorkers);
        }
        if worker_count
            > usize::try_from(capacity.maximum_concurrent_executions()).unwrap_or(usize::MAX)
        {
            return Err(PackagedQemuExecutorConfigError::WorkersExceedSlots);
        }
        if maximum_checkpoint_bytes == 0 {
            return Err(PackagedQemuExecutorConfigError::ZeroCheckpointBytes);
        }
        Ok(Self {
            campaigns,
            endpoint,
            server,
            ledger_root: ledger_root.into(),
            maximum_checkpoint_bytes,
            daemon_epoch,
            capacity,
            worker_count,
            host_architecture: host_architecture.into(),
            qemu_profile: qemu_profile.into(),
            store_namespace,
            lifecycle,
            host: host.into(),
            hot_fork: None,
            guest_selectable_boundary_diagnostics: None,
            verify_determinism_findings: false,
        })
    }

    /// Enables source-world capture under explicit process-wide limits.
    #[must_use]
    pub fn with_hot_fork_sources(mut self, hot_fork: PackagedQemuHotForkConfig) -> Self {
        self.hot_fork = Some(hot_fork);
        self
    }

    /// Enables bounded diagnostics shared by every worker in this executor pool.
    #[must_use]
    pub fn with_guest_selectable_boundary_diagnostics(
        mut self,
        diagnostics: GuestSelectableBoundaryDiagnosticConfig,
    ) -> Self {
        self.guest_selectable_boundary_diagnostics = Some(diagnostics);
        self
    }

    /// Enables paired private replay for automatic determinism findings.
    #[must_use]
    pub const fn with_determinism_finding_verification(mut self) -> Self {
        self.verify_determinism_findings = true;
        self
    }

    /// Returns the campaigns sharing this exact packaged executor pool.
    #[must_use]
    pub const fn campaigns(&self) -> &BTreeSet<CampaignName> {
        &self.campaigns
    }

    /// Returns the managed executor endpoint.
    #[must_use]
    pub const fn endpoint(&self) -> &ExecutorLoopbackEndpointConfig {
        &self.endpoint
    }

    /// Returns the crash-safe assignment-ledger root.
    #[must_use]
    pub fn ledger_root(&self) -> &Path {
        &self.ledger_root
    }

    pub(super) fn exact_pin_materialization_root(&self) -> PathBuf {
        self.ledger_root
            .with_file_name(crate::EXACT_PIN_MATERIALIZATION_DIRECTORY)
    }

    /// Returns the fixed modeled-worker count.
    #[must_use]
    pub const fn worker_count(&self) -> usize {
        self.worker_count
    }

    /// Returns the hard aggregate executor capacity.
    #[must_use]
    pub const fn capacity(&self) -> ExecutorCapacity {
        self.capacity
    }

    /// Returns the validated attempt host configuration for this pool.
    #[must_use]
    pub const fn host(&self) -> &QemuAttemptHostConfig {
        &self.host
    }

    /// Returns the retained-source policy when hot-fork execution is enabled.
    #[must_use]
    pub const fn hot_fork(&self) -> Option<&PackagedQemuHotForkConfig> {
        self.hot_fork.as_ref()
    }

    /// Returns the boundary-diagnostic policy when operational emission is enabled.
    #[must_use]
    pub const fn guest_selectable_boundary_diagnostics(
        &self,
    ) -> Option<GuestSelectableBoundaryDiagnosticConfig> {
        self.guest_selectable_boundary_diagnostics
    }

    /// Returns whether ordinary attempts receive paired determinism verification.
    #[must_use]
    pub const fn verifies_determinism_findings(&self) -> bool {
        self.verify_determinism_findings
    }
}

/// Invalid packaged-executor deployment configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PackagedQemuExecutorConfigError {
    /// No campaign was assigned to the packaged pool.
    #[error("packaged QEMU executor campaign set is empty")]
    NoCampaigns,
    /// More campaigns were assigned than the daemon attachment ceiling.
    #[error("packaged QEMU executor campaign set exceeds the attachment ceiling")]
    TooManyCampaigns,
    /// No semantic worker was configured.
    #[error("packaged QEMU executor worker count is zero")]
    ZeroWorkers,
    /// More semantic workers were requested than execution slots.
    #[error("packaged QEMU executor worker count exceeds its slot ceiling")]
    WorkersExceedSlots,
    /// No exact checkpoint can fit the configured immutable store.
    #[error("packaged QEMU executor checkpoint byte ceiling is zero")]
    ZeroCheckpointBytes,
}

/// Groups durable stores used by one packaged executor.
#[derive(Clone)]
pub(crate) struct PackagedQemuExecutorStorage {
    pub(super) repository: Arc<CampaignRepository>,
    pub(super) checkpoint_backend: Arc<dyn ImmutableBlobBackend>,
}

impl PackagedQemuExecutorStorage {
    /// Groups the authenticated repository and checkpoint store.
    pub(crate) fn new(
        repository: Arc<CampaignRepository>,
        checkpoint_backend: Arc<dyn ImmutableBlobBackend>,
    ) -> Self {
        Self {
            repository,
            checkpoint_backend,
        }
    }
}

pub(super) fn packaged_resource_ceiling(
    config: &PackagedQemuExecutorConfig,
) -> Result<AttemptResourceLimits, CampaignCodecError> {
    AttemptResourceLimits::new(
        config.capacity.maximum_vcpus(),
        config.capacity.maximum_resident_bytes(),
        config.capacity.maximum_disk_bytes(),
        config.capacity.maximum_execution_quanta(),
    )
}
