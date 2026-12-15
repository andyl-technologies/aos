//! Startup and native-catalog recovery error types for the packaged local QEMU executor.

use std::path::PathBuf;

use crucible_campaign::{
    CampaignCodecError, CampaignLineageId, CampaignName, CampaignRepositoryError,
    ScenarioArtifactId,
};
use crucible_qemu_host::QemuVmRealizationError;

use crate::{
    AssignmentLedgerError, AuthenticatedQemuHotForkSourceBasisError, CrucibleArtifactError,
    ExactCheckpointStoreError, ExecutorLoopbackListenerError, HotCheckpointFallbackRetentionError,
    LocalComponentEndpointError, LocalExecutorPoolConfigError,
    ManagedQemuHotForkAuthenticatedAdmissionError, ManagedQemuHotForkSourceWorldAdmissionError,
    ManagedQemuHotForkSourceWorldPoolConstructionError, PreparedResultJournalError,
    ProductionBakedGenesisCaptureError, ProductionBakedGenesisReplayCatalogError,
    ProductionQemuHotForkSourceCaptureError, QemuAttemptProductionVmLifecycleError,
    SharedQemuHotForkSourceWorldProviderConstructionError,
};

use super::authority_journal::RunAuthorityJournalError;
use super::exact_pin_materializer::PackagedExactPinMaterializerError;
use super::hot_fork::{PackagedQemuHotForkDemotionError, PackagedQemuHotForkSourceShutdownError};

/// Failure to acquire or compose one packaged local QEMU executor.
#[derive(Debug, thiserror::Error)]
pub enum PackagedQemuExecutorError {
    /// The internal deployment contract named no campaign.
    #[error("packaged QEMU executor has no campaign")]
    NoCampaigns,
    /// The lineage requests a closure format this concrete executor cannot emit.
    #[error("packaged QEMU executor supports exact closure schema {supported}, not {actual}")]
    UnsupportedExactClosureSchema {
        /// Requested lineage compatibility version.
        actual: u32,
        /// Concrete checkpoint writer's version.
        supported: u32,
    },
    /// A configured campaign does not share the pool's exact compatibility basis.
    #[error(
        "campaign `{}` is incompatible with the packaged QEMU executor pool",
        campaign.as_str()
    )]
    CampaignCompatibilityMismatch {
        /// Incompatible configured campaign.
        campaign: CampaignName,
    },
    /// The selected immutable QEMU artifacts do not match the lineage build.
    #[error("selected QEMU build `{actual}` differs from campaign lineage build `{expected}`")]
    QemuBuildMismatch {
        /// Build identity authenticated by the campaign lineage.
        expected: String,
        /// Build identity authenticated from the selected QEMU and plugin artifacts.
        actual: String,
    },
    /// The authenticated launch receipt names different lifecycle artifacts.
    #[error("packaged hot-fork launch receipt differs from lifecycle QEMU or plugin path")]
    HotForkLaunchPathMismatch,
    /// Initial-runner construction disagreed with the configured hot-fork policy.
    #[error("packaged hot-fork policy and constructed source owner disagree")]
    HotForkCompositionMismatch,
    /// Hot-fork retained sources were requested under an unprivileged attempt host.
    #[error("packaged QEMU hot-fork execution currently requires guarded host isolation")]
    HotForkRequiresGuardedHost,
    /// Campaign or lineage authentication failed.
    #[error(transparent)]
    Repository(#[from] CampaignRepositoryError),
    /// A retained-source basis failed closed authentication.
    #[error(transparent)]
    HotForkSourceBasis(#[from] AuthenticatedQemuHotForkSourceBasisError),
    /// The retained Crucible scenario artifact failed semantic authentication.
    #[error(transparent)]
    Artifact(#[from] CrucibleArtifactError),
    /// The complete native scenario catalog exceeds its startup work bound.
    #[error("packaged QEMU scenario catalog exceeds {maximum} canonical bytes")]
    ScenarioCatalogBytesExceeded {
        /// Maximum admitted aggregate canonical record-body bytes.
        maximum: usize,
    },
    /// Exact baked-genesis capture or complete native admission failed.
    #[error("packaged QEMU baked-genesis capture failed for scenario {scenario:?}")]
    BakedGenesis {
        /// Exact scenario whose native capture failed.
        scenario: ScenarioArtifactId,
        /// Guarded capture or native admission failure.
        #[source]
        source: Box<ProductionBakedGenesisCaptureError<QemuAttemptProductionVmLifecycleError>>,
    },
    /// The durable retained-source fallback catalog could not be opened.
    #[error(transparent)]
    HotForkRetention(#[from] HotCheckpointFallbackRetentionError),
    /// Existing retained-source fallback records could not be authenticated.
    #[error(transparent)]
    HotForkPool(#[from] ManagedQemuHotForkSourceWorldPoolConstructionError),
    /// A canonical source world could not be launched and prepared.
    #[error("capture packaged hot-fork source for lineage {lineage}")]
    HotForkSourceCapture {
        /// Authenticated source lineage.
        lineage: CampaignLineageId,
        /// Guarded launch or source-world preparation failure.
        #[source]
        source: Box<ProductionQemuHotForkSourceCaptureError>,
    },
    /// A prepared source world failed managed admission and entered quarantine.
    #[error("admit packaged hot-fork source for lineage {lineage}")]
    HotForkSourceAdmission {
        /// Authenticated source lineage.
        lineage: CampaignLineageId,
        /// Source-free admission diagnostic after quarantine.
        #[source]
        source:
            Box<ManagedQemuHotForkAuthenticatedAdmissionError<PackagedQemuHotForkDemotionError>>,
    },
    /// A binding-rejected source could not attest complete process/resource cleanup.
    #[error("clean up binding-rejected packaged hot-fork source for lineage {lineage}: {binding}")]
    HotForkSourceBindingCleanup {
        /// Authenticated source lineage.
        lineage: CampaignLineageId,
        /// Original source binding rejection.
        binding: Box<
            crate::managed_qemu_hot_fork_source_world_pool::ManagedQemuHotForkSourceWorldBindingError,
        >,
        /// Complete source-world retirement failure. Its retained lifecycle has
        /// already entered the production quarantine path.
        #[source]
        retirement: Box<crucible_control_api::LifecycleApiError>,
    },
    /// Cold-fallback retention failed while the declined source was also cleaned up.
    #[error("retain fallback and clean up policy-declined hot-fork source for lineage {lineage}")]
    HotForkRejectedSourceCleanup {
        /// Authenticated source lineage.
        lineage: CampaignLineageId,
        /// Durable fallback retention failure.
        #[source]
        retention:
            Box<ManagedQemuHotForkSourceWorldAdmissionError<PackagedQemuHotForkDemotionError>>,
        /// Source retirement failure, when retirement was attempted but did not complete.
        retirement: Option<Box<crucible_control_api::LifecycleApiError>>,
        /// Whether an unavailable managed candidate was retained for the process lifetime.
        candidate_quarantined: bool,
    },
    /// A policy-declined source could not be safely retired after fallback retention.
    #[error("retire policy-declined packaged hot-fork source for lineage {lineage}")]
    HotForkRejectedSourceRetirement {
        /// Authenticated source lineage.
        lineage: CampaignLineageId,
        /// Complete source-world retirement failure.
        #[source]
        source: crucible_control_api::LifecycleApiError,
    },
    /// A fixed worker could not acquire an independent shared-pool session.
    #[error(transparent)]
    HotForkProvider(#[from] SharedQemuHotForkSourceWorldProviderConstructionError),
    /// Source capture failed and one or more earlier sources also failed cleanup.
    #[error("packaged hot-fork startup and retained-source cleanup both failed")]
    HotForkStartupCleanup {
        /// Primary startup failure.
        #[source]
        source: Box<PackagedQemuExecutorError>,
        /// Complete keyed cleanup failure report.
        cleanup: Box<PackagedQemuHotForkSourceShutdownError>,
    },
    /// The complete native scenario catalog was empty or ambiguous.
    #[error(transparent)]
    BakedGenesisCatalog(#[from] ProductionBakedGenesisReplayCatalogError),
    /// Durable assignment-ledger acquisition failed.
    #[error(transparent)]
    Ledger(#[from] AssignmentLedgerError),
    /// Durable prepared-result journal namespace acquisition failed.
    #[error(transparent)]
    PreparedResults(#[from] PreparedResultJournalError),
    /// Pending finding incorporation could not be resumed safely.
    #[error("reconcile pending finding candidates after packaged executor restart")]
    FindingRestart(#[source] crate::FindingCandidateRestartError<AssignmentLedgerError>),
    /// A bounded restart pass left work without releasing any matching root.
    #[error(
        "campaign `{}` finding restart made no progress with {remaining} roots remaining",
        campaign.as_str()
    )]
    FindingRestartNoProgress {
        /// Campaign whose pending finding roots could not advance.
        campaign: CampaignName,
        /// Roots deferred after the stalled pass.
        remaining: usize,
    },
    /// Durable run-authority journal acquisition or startup reclamation failed.
    #[error(transparent)]
    AuthorityJournal(#[from] RunAuthorityJournalError),
    /// Abandoned attempt-local native checkpoint state could not be reconciled.
    #[error(transparent)]
    NativeCatalogRecovery(#[from] PackagedNativeCatalogRecoveryError),
    /// Durable exact-checkpoint store construction failed.
    #[error(transparent)]
    Checkpoints(#[from] ExactCheckpointStoreError),
    /// Exact-pin journal acquisition or startup reconciliation failed.
    #[error(transparent)]
    ExactPinMaterializer(Box<PackagedExactPinMaterializerError>),
    /// Linux process/storage resource ownership could not be acquired.
    #[error(transparent)]
    Host(#[from] QemuVmRealizationError),
    /// An immutable executor capability or resource bound was invalid.
    #[error(transparent)]
    Codec(#[from] CampaignCodecError),
    /// Fixed semantic-worker construction failed.
    #[error(transparent)]
    Pool(#[from] LocalExecutorPoolConfigError),
    /// Internal initial-runner construction did not cover every fixed worker.
    #[error("packaged QEMU initial runner count is {actual}, expected {expected}")]
    InitialRunnerCount {
        /// Fixed semantic-worker count.
        expected: usize,
        /// Constructed initial-runner count.
        actual: usize,
    },
    /// Managed endpoint acquisition failed.
    #[error(transparent)]
    Endpoint(#[from] LocalComponentEndpointError),
    /// Fixed listener construction failed.
    #[error(transparent)]
    Listener(#[from] ExecutorLoopbackListenerError),
}

impl From<PackagedExactPinMaterializerError> for PackagedQemuExecutorError {
    fn from(source: PackagedExactPinMaterializerError) -> Self {
        Self::ExactPinMaterializer(Box::new(source))
    }
}

/// Failure to reconcile abandoned packaged-worker native checkpoint state.
#[derive(Debug, thiserror::Error)]
pub enum PackagedNativeCatalogRecoveryError {
    /// Active and retired generations appeared together under exclusive ownership.
    #[error("packaged native namespace `{namespace}` has conflicting generations")]
    ConflictingGeneration {
        /// Dedicated worker namespace with conflicting generations.
        namespace: &'static str,
    },
    /// A dedicated namespace path was replaced by another filesystem type.
    #[error("packaged native namespace path is not a directory: {path}")]
    InvalidPath {
        /// Path that violated the worker-state namespace contract.
        path: PathBuf,
    },
    /// Durable namespace reconciliation failed.
    #[error("{operation} packaged native namespace {path}: {source}")]
    Io {
        /// Stable filesystem operation label.
        operation: &'static str,
        /// Exact path involved in the failed operation.
        path: PathBuf,
        /// Underlying filesystem failure.
        #[source]
        source: std::io::Error,
    },
}
