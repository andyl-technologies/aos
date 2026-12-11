//! Error types for local campaign service bootstrap, binding, and serving.

use std::io;
use std::path::PathBuf;

use crucible_campaign::{CampaignCodecError, CampaignRepositoryError, CampaignServiceFailure};
use crucible_store::content_store::StoreError;

use crate::{
    CampaignLoopbackListenerError, CanonicalCampaignRuntimeError, CrucibleArtifactError,
    LocalComponentEndpointError, PackagedQemuExecutorError, PackagedQemuExecutorJoinError,
    PackagedQemuExecutorStartError, UnixPeerCampaignPolicyLoadError,
};

/// Failure to authenticate, acquire, or serve one local campaign deployment.
#[derive(Debug, thiserror::Error)]
pub enum CampaignLocalServiceError {
    /// The durable state path was relative, noncanonical, unbounded, or empty.
    #[error("campaign service state path is invalid")]
    InvalidStatePath,
    /// The deployment-policy path was relative, noncanonical, unbounded, or empty.
    #[error("campaign service policy path is invalid")]
    InvalidPolicyPath,
    /// The component-authority path was relative, noncanonical, unbounded, or empty.
    #[error("campaign service component-authority path is invalid")]
    InvalidComponentAuthorityPath,
    /// The state root was not a secure exact-owner directory.
    #[error("campaign service state directory is invalid")]
    InvalidStateDirectory,
    /// Another cooperating daemon owns the durable repository lock.
    #[error("campaign service repository is already in use")]
    StateInUse,
    /// The durable repository lock was not an owner-only regular file.
    #[error("campaign service repository lock is invalid")]
    InvalidStateLock,
    /// The durable repository identity was absent, malformed, or not owner-only.
    #[error("campaign service repository identity is invalid")]
    InvalidStateIdentity,
    /// A required object/ref subdirectory was not a secure exact-owner directory.
    #[error("campaign service repository subdirectory is invalid")]
    InvalidStateSubdirectory,
    /// The supplied immutable repository backend is not durably conditional.
    #[error("campaign service repository store is not durably conditional")]
    InvalidRepositoryStore,
    /// Store maintenance was requested without retained graph administration.
    #[error("campaign service repository store has no maintenance authority")]
    StoreMaintenanceUnavailable,
    /// The canonical durable hot-fallback catalog could not be opened.
    #[error(transparent)]
    HotForkRetention(#[from] crate::HotCheckpointFallbackRetentionError),
    /// The canonical durable archive-transfer journal could not be opened.
    #[error(transparent)]
    CampaignTransfer(#[from] crate::CampaignTransferJournalError),
    /// The durable campaign debug-session inventory could not be opened.
    #[error(transparent)]
    DebugSessionInventory(#[from] crate::CampaignDebugSessionInventoryError),
    /// A durable campaign debug session could not be recovered into the lifecycle registry.
    #[error("campaign debug-session recovery failed: {0}")]
    DebugSessionRecovery(CampaignServiceFailure),
    /// Store maintenance was requested through a read-only service profile.
    #[error("campaign store maintenance is unavailable in read-only mode")]
    StoreMaintenanceReadOnly,
    /// The bounded store-maintenance worker could not be created.
    #[error("campaign store maintenance thread could not be created")]
    StoreMaintenanceSpawn {
        /// Underlying operating-system failure.
        source: io::Error,
    },
    /// One scheduled write-back or unfinished-upload operation failed.
    #[error("campaign store maintenance {operation} failed at {boundary}: {source}")]
    StoreMaintenanceFailed {
        /// Stable maintenance operation category.
        operation: &'static str,
        /// Exact graph boundary or node identifier.
        boundary: String,
        /// Classified storage failure.
        #[source]
        source: StoreError,
    },
    /// The bounded store-maintenance worker escaped through an invariant panic.
    #[error("campaign store maintenance thread panicked")]
    StoreMaintenancePanicked,
    /// The policy was not a secure exact-owner regular file.
    #[error("campaign service policy file is invalid")]
    InvalidPolicyFile,
    /// The component-authority file failed ownership, mode, identity, or body validation.
    #[error("campaign service component-authority file is invalid")]
    InvalidComponentAuthorityFile,
    /// The strict policy body was malformed or violated a policy invariant.
    #[error(transparent)]
    Policy(#[from] UnixPeerCampaignPolicyLoadError),
    /// The managed Unix endpoint could not be acquired.
    #[error(transparent)]
    Endpoint(#[from] LocalComponentEndpointError),
    /// A pre-bind artifact import was attempted in read-only mode.
    #[error("campaign artifact import is unavailable in read-only mode")]
    ArtifactImportReadOnly,
    /// Verifier-backed immutable artifact import failed.
    #[error(transparent)]
    Artifact(#[from] CrucibleArtifactError),
    /// Runtime attachment was requested in read-only service mode.
    #[error("campaign runtime attachment is unavailable in read-only mode")]
    RuntimeReadOnly,
    /// Runtime attachment was requested without a planner authority.
    #[error("campaign runtime attachment requires component authorities")]
    RuntimeAuthorityUnavailable,
    /// A prepared runtime belongs to another repository instance.
    #[error("campaign runtime belongs to another repository instance")]
    RuntimeRepositoryMismatch,
    /// Authenticated campaign-catalog traversal failed during fixed discovery.
    #[error("campaign runtime catalog authentication failed: {0}")]
    CampaignCatalog(#[source] CampaignRepositoryError),
    /// A stored campaign ref could not be represented by the service name grammar.
    #[error("campaign runtime catalog contains an invalid campaign name")]
    CampaignCatalogName(#[source] CampaignCodecError),
    /// A prepared runtime uses another packaged native scenario.
    #[error("campaign runtime scenario is not admitted by the packaged executor")]
    RuntimeScenarioMismatch,
    /// No runtime or more than the fixed attachment ceiling was supplied.
    #[error("campaign runtime attachment count is outside 1..=256")]
    InvalidRuntimeCount,
    /// More than one runtime named the same campaign.
    #[error("campaign runtime attachments contain a duplicate campaign")]
    DuplicateRuntimeCampaign,
    /// Runtime attachment was attempted after the service began shutdown.
    #[error("campaign runtime attachment owner is closed")]
    RuntimeAttachmentClosed,
    /// The exact runtime request is already being prepared.
    #[error("campaign runtime attachment request is already in flight")]
    RuntimeAttachmentInFlight,
    /// A runtime-registry invariant panic poisoned shared operational state.
    #[error("campaign runtime attachment registry is poisoned")]
    RuntimeRegistryPoisoned,
    /// Canonical planner/executor runtime preparation, start, or execution failed.
    #[error(transparent)]
    Runtime(#[from] CanonicalCampaignRuntimeError),
    /// Packaged executor preparation failed before its owner thread started.
    #[error(transparent)]
    PackagedExecutor(#[from] Box<PackagedQemuExecutorError>),
    /// The fixed packaged executor owner thread could not be created.
    #[error(transparent)]
    PackagedExecutorStart(#[from] PackagedQemuExecutorStartError),
    /// The packaged executor listener or semantic workers failed while joined.
    #[error(transparent)]
    PackagedExecutorJoin(#[from] PackagedQemuExecutorJoinError),
    /// The bounded runtime monitor thread could not be created.
    #[error("campaign runtime monitor thread could not be created")]
    RuntimeMonitorSpawn {
        /// Underlying operating-system failure.
        source: io::Error,
    },
    /// The bounded runtime monitor thread escaped through an invariant panic.
    #[error("campaign runtime monitor thread panicked")]
    RuntimeMonitorPanicked,
    /// The packaged-executor completion monitor could not be created.
    #[error("packaged executor monitor thread could not be created")]
    PackagedExecutorMonitorSpawn {
        /// Underlying operating-system failure.
        source: io::Error,
    },
    /// The packaged-executor completion monitor escaped through a panic.
    #[error("packaged executor monitor thread panicked")]
    PackagedExecutorMonitorPanicked,
    /// The fixed listener could not be configured or failed while serving.
    #[error(transparent)]
    Listener(#[from] CampaignLoopbackListenerError),
    /// A deployment filesystem operation failed.
    #[error("campaign service {operation} failed for {}: {source}", path.display())]
    Io {
        /// Stable operation category.
        operation: &'static str,
        /// Exact affected deployment path.
        path: PathBuf,
        /// Underlying I/O failure.
        #[source]
        source: io::Error,
    },
}
