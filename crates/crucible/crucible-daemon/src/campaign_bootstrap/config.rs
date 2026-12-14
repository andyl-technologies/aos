//! Deployment configuration, service mode, and repository-store capability binding.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crucible_campaign::{CampaignRepository, CampaignServiceOperation};
use crucible_store::content_store::{
    DirectoryRefBackend, ImmutableBlobBackend, MutableRefBackend, ObjectKind, RefStoreAdmin,
    StoreGraph, StoreGraphAdmin, StoreGraphConfig, StoreNodeId, StoreNodeSpec,
};

use crate::{CampaignLoopbackEndpointConfig, CampaignLoopbackServerConfig, UnixPeerCampaignPolicy};

use super::PreparedCampaignLocalService;
use super::deployment_files::{
    load_policy, valid_deployment_path, validate_component_authority_file,
};
use super::error::CampaignLocalServiceError;
use super::service::CampaignLocalService;
use super::state_owner::CampaignStateOwner;

pub(super) const OBJECT_DIRECTORY: &str = "objects";
pub(super) const REF_DIRECTORY: &str = "refs";
pub(super) const HOT_FORK_FALLBACK_DIRECTORY: &str = "hot-checkpoint-fallbacks";
const CAMPAIGN_TRANSFER_DIRECTORY: &str = "campaign-transfers";
const CAMPAIGN_REPOSITORY_OBJECT_KINDS: [ObjectKind; 14] = [
    ObjectKind::CampaignFact,
    ObjectKind::CampaignSnapshot,
    ObjectKind::MerkleNode,
    ObjectKind::Scenario,
    ObjectKind::Configuration,
    ObjectKind::Policy,
    ObjectKind::ExactManifest,
    ObjectKind::RamExtent,
    ObjectKind::DiskExtent,
    ObjectKind::DeviceState,
    ObjectKind::Observation,
    ObjectKind::Finding,
    ObjectKind::Projection,
    ObjectKind::Trace,
];

type AuthenticatedCampaignDeployment = (Arc<UnixPeerCampaignPolicy>, bool);

/// Complete deployment contract for one durable local campaign service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CampaignLocalServiceConfig {
    endpoint: CampaignLoopbackEndpointConfig,
    state_directory: PathBuf,
    policy_path: PathBuf,
    component_authority_path: Option<PathBuf>,
    mode: CampaignLocalServiceMode,
    server: CampaignLoopbackServerConfig,
}

/// Mutation policy applied by one local campaign service incarnation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CampaignLocalServiceMode {
    /// Permits every operation granted by the strict deployment policy.
    ReadWrite,
    /// Denies every mutation even when the deployment policy grants it.
    ReadOnly,
}

/// Consumed repository-store capability for one local campaign service.
///
/// This value binds a composed immutable [`StoreGraph`] and its separately
/// returned maintenance authority to the same managed daemon lifecycle without
/// exposing the resulting [`CampaignRepository`]. The mutable-ref
/// implementation remains a separate exact-CAS capability. Production callers
/// must supply a persistent ref backend with the same single-writer and
/// publication-fence semantics as [`DirectoryRefBackend`] or
/// [`S3RefBackend`](crucible_store::content_store::S3RefBackend).
pub struct CampaignLocalRepositoryStore {
    blobs: Arc<dyn ImmutableBlobBackend>,
    refs: Arc<dyn MutableRefBackend>,
    maintenance: Option<CampaignLocalRepositoryMaintenance>,
}

/// Separately retained maintenance authority for one composed repository.
///
/// The authority remains private to the managed daemon lifecycle. Ordinary
/// CampaignService, runtime, planner, and executor capabilities cannot borrow
/// physical inventory/deletion, multipart-cleanup, or ref-inventory access.
pub(super) struct CampaignLocalRepositoryMaintenance {
    pub(super) store: Arc<StoreGraph>,
    pub(super) graph: StoreGraphAdmin,
    pub(super) refs: Arc<dyn RefStoreAdmin>,
}

impl CampaignLocalRepositoryStore {
    /// Binds durable immutable and conditional-ref capabilities.
    ///
    /// The immutable backend must advertise durable conditional creation.
    /// Construction performs no backend I/O; the value is consumed by
    /// [`CampaignLocalServiceConfig::prepare_with_store`].
    ///
    /// # Errors
    ///
    /// Returns [`CampaignLocalServiceError::InvalidRepositoryStore`] when the
    /// immutable backend is not durable or can overwrite existing logical IDs,
    /// or when the mutable-ref backend does not retain successful comparisons
    /// across restart.
    #[cfg(test)]
    pub(super) fn new(
        blobs: Arc<dyn ImmutableBlobBackend>,
        refs: Arc<dyn MutableRefBackend>,
    ) -> Result<Self, CampaignLocalServiceError> {
        let capabilities = blobs.capabilities();
        if !capabilities.durable || !capabilities.conditional_create || !refs.capabilities().durable
        {
            return Err(CampaignLocalServiceError::InvalidRepositoryStore);
        }
        Ok(Self {
            blobs,
            refs,
            maintenance: None,
        })
    }

    /// Binds a composed graph and its exact separately returned maintenance
    /// authority to one managed service lifetime.
    ///
    /// The graph and mutable-ref backend remain the only capabilities lent to
    /// the campaign repository. The daemon retains graph administration and a
    /// second ref-inventory view without exposing either through its public
    /// service, runtime, planner, or executor APIs.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignLocalServiceError::InvalidRepositoryStore`] when the
    /// graph is not durably conditional, the ref backend is not durable, or
    /// the maintenance authority belongs to a different graph configuration.
    pub fn new_with_maintenance<R>(
        graph: Arc<StoreGraph>,
        refs: Arc<R>,
        graph_maintenance: StoreGraphAdmin,
    ) -> Result<Self, CampaignLocalServiceError>
    where
        R: MutableRefBackend + RefStoreAdmin + 'static,
    {
        if graph.configuration_id() != graph_maintenance.configuration_id() {
            return Err(CampaignLocalServiceError::InvalidRepositoryStore);
        }
        let maintenance_store = Arc::clone(&graph);
        let blobs: Arc<dyn ImmutableBlobBackend> = graph;
        let mutable_refs: Arc<dyn MutableRefBackend> = refs.clone();
        let maintenance_refs: Arc<dyn RefStoreAdmin> = refs;
        let capabilities = blobs.capabilities();
        if !capabilities.durable
            || !capabilities.conditional_create
            || !mutable_refs.capabilities().durable
        {
            return Err(CampaignLocalServiceError::InvalidRepositoryStore);
        }
        Ok(Self {
            blobs,
            refs: mutable_refs,
            maintenance: Some(CampaignLocalRepositoryMaintenance {
                store: maintenance_store,
                graph: graph_maintenance,
                refs: maintenance_refs,
            }),
        })
    }

    pub(super) fn into_parts(
        self,
    ) -> (
        Arc<dyn ImmutableBlobBackend>,
        Arc<dyn MutableRefBackend>,
        Option<CampaignLocalRepositoryMaintenance>,
    ) {
        (self.blobs, self.refs, self.maintenance)
    }
}

impl CampaignLocalServiceMode {
    pub(super) const fn permits(self, operation: CampaignServiceOperation) -> bool {
        match self {
            Self::ReadWrite => true,
            Self::ReadOnly => match operation {
                CampaignServiceOperation::CreateCampaign
                | CampaignServiceOperation::DeriveCampaign
                | CampaignServiceOperation::ApplyCampaignCommand
                | CampaignServiceOperation::PinCampaign
                | CampaignServiceOperation::SubmitBranchRequest
                | CampaignServiceOperation::SubmitDiscoveryRequest
                | CampaignServiceOperation::AttachCampaignRuntime => false,
                CampaignServiceOperation::CampaignSavepoint => false,
                CampaignServiceOperation::ListCampaigns
                | CampaignServiceOperation::GetCampaign
                | CampaignServiceOperation::GetCampaignStatus
                | CampaignServiceOperation::GetCampaignSnapshot
                | CampaignServiceOperation::WatchCampaign
                | CampaignServiceOperation::QueryCampaignGraph
                | CampaignServiceOperation::QueryCampaignFindings
                | CampaignServiceOperation::QueryCampaignFindingOccurrences
                | CampaignServiceOperation::GetCampaignFindingOccurrenceObject
                | CampaignServiceOperation::GetCampaignFindingObject
                | CampaignServiceOperation::GetCampaignFindingTriageReplaySegment
                | CampaignServiceOperation::ExplainCampaignAttempt
                | CampaignServiceOperation::GetCampaignTraceChunk
                | CampaignServiceOperation::GetCampaignPlannerRankings
                | CampaignServiceOperation::GetCampaignGraphObject
                | CampaignServiceOperation::QueryCampaignChoices
                | CampaignServiceOperation::QueryCampaignRequestAttempts
                | CampaignServiceOperation::QueryCampaignFrontier
                | CampaignServiceOperation::QueryCampaignReport
                | CampaignServiceOperation::GetCampaignFrontierObject
                | CampaignServiceOperation::GetCampaignChoiceObject
                | CampaignServiceOperation::DebugCampaign => true,
            },
        }
    }
}

impl CampaignLocalServiceConfig {
    /// Builds one exact local service deployment contract.
    ///
    /// The state directory and policy file must already exist. Their exact
    /// owner is inherited from `endpoint`; both paths must be absolute, free of
    /// dot components and NUL, and bounded to 4,095 bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignLocalServiceError::InvalidStatePath`] or
    /// [`CampaignLocalServiceError::InvalidPolicyPath`] when a deployment path
    /// is not structurally admissible.
    pub fn new(
        endpoint: CampaignLoopbackEndpointConfig,
        state_directory: impl Into<PathBuf>,
        policy_path: impl Into<PathBuf>,
        mode: CampaignLocalServiceMode,
        server: CampaignLoopbackServerConfig,
    ) -> Result<Self, CampaignLocalServiceError> {
        let state_directory = state_directory.into();
        if !valid_deployment_path(&state_directory) {
            return Err(CampaignLocalServiceError::InvalidStatePath);
        }
        let policy_path = policy_path.into();
        if !valid_deployment_path(&policy_path) {
            return Err(CampaignLocalServiceError::InvalidPolicyPath);
        }
        Ok(Self {
            endpoint,
            state_directory,
            policy_path,
            component_authority_path: None,
            mode,
            server,
        })
    }

    /// Configures one exact planner/debugger component-authority file.
    ///
    /// The file is a 72-byte version-one binary record containing the eight
    /// bytes `CRUCCA01`, one 32-byte planner key, and one distinct 32-byte
    /// debugger key. It must be an absolute, canonical deployment path. File
    /// ownership, mode, identity, and contents are authenticated during
    /// [`Self::prepare`] before repository state is opened.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignLocalServiceError::InvalidComponentAuthorityPath`]
    /// when the path is relative, noncanonical, empty, contains NUL, or
    /// exceeds 4,095 bytes.
    pub fn with_component_authority_path(
        mut self,
        path: impl Into<PathBuf>,
    ) -> Result<Self, CampaignLocalServiceError> {
        let path = path.into();
        if !valid_deployment_path(&path) {
            return Err(CampaignLocalServiceError::InvalidComponentAuthorityPath);
        }
        self.component_authority_path = Some(path);
        Ok(self)
    }

    /// Returns the managed Unix endpoint contract.
    #[must_use]
    pub const fn endpoint(&self) -> &CampaignLoopbackEndpointConfig {
        &self.endpoint
    }

    /// Returns the exact durable repository root.
    #[must_use]
    pub fn state_directory(&self) -> &Path {
        &self.state_directory
    }

    /// Returns the exact strict deployment-policy path.
    #[must_use]
    pub fn policy_path(&self) -> &Path {
        &self.policy_path
    }

    /// Returns the configured component-authority file, when present.
    #[must_use]
    pub fn component_authority_path(&self) -> Option<&Path> {
        self.component_authority_path.as_deref()
    }

    /// Returns the exact read-only or read-write service mode.
    #[must_use]
    pub const fn mode(&self) -> CampaignLocalServiceMode {
        self.mode
    }

    /// Returns the bounded listener configuration.
    #[must_use]
    pub const fn server(&self) -> CampaignLoopbackServerConfig {
        self.server
    }

    /// Authenticates deployment input and acquires one exclusive repository.
    ///
    /// Policy authentication is read-only and precedes any state-directory or
    /// socket mutation. The returned owner retains the repository lock and has
    /// not yet created or bound the managed endpoint.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignLocalServiceError`] when the policy, state namespace,
    /// durable subdirectories, or repository lock cannot be authenticated and
    /// acquired exactly.
    pub fn prepare(&self) -> Result<PreparedCampaignLocalService, CampaignLocalServiceError> {
        let (policy, component_authorities) = self.authenticate_deployment()?;
        let state = CampaignStateOwner::open(
            &self.state_directory,
            self.endpoint.owner_user_id(),
            self.endpoint.owner_group_id(),
            true,
        )?;
        let object_root = self.state_directory.join(OBJECT_DIRECTORY);
        let root = StoreNodeId::new("campaign-primary")
            .map_err(|_| CampaignLocalServiceError::InvalidRepositoryStore)?;
        let (graph, maintenance) = StoreGraph::build_with_admin(StoreGraphConfig {
            root: root.clone(),
            admitted_kinds: BTreeSet::from(CAMPAIGN_REPOSITORY_OBJECT_KINDS),
            nodes: BTreeMap::from([(root, StoreNodeSpec::Sqlite { root: object_root })]),
        })
        .map_err(|_| CampaignLocalServiceError::InvalidRepositoryStore)?;
        let store = CampaignLocalRepositoryStore::new_with_maintenance(
            Arc::new(graph),
            Arc::new(DirectoryRefBackend::new(
                self.state_directory.join(REF_DIRECTORY),
            )),
            maintenance,
        )?;
        self.prepare_repository(store, state, policy, component_authorities)
    }

    /// Authenticates deployment input and acquires an externally supplied store.
    ///
    /// Policy and component-authority authentication complete before the local
    /// state namespace is locked, and the supplied backends are not accessed by
    /// preparation. The state root retains the same exact-owner lifetime lock
    /// as the built-in profile but does not create `objects` or `refs`
    /// subdirectories. The prepared service retains the consumed store
    /// capability and does not expose its repository through the public API.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignLocalServiceError`] when policy, component authority,
    /// or state-root authentication fails or another daemon owns the state lock.
    pub fn prepare_with_store(
        &self,
        store: CampaignLocalRepositoryStore,
    ) -> Result<PreparedCampaignLocalService, CampaignLocalServiceError> {
        let (policy, component_authorities) = self.authenticate_deployment()?;
        let state = CampaignStateOwner::open(
            &self.state_directory,
            self.endpoint.owner_user_id(),
            self.endpoint.owner_group_id(),
            false,
        )?;
        self.prepare_repository(store, state, policy, component_authorities)
    }

    fn authenticate_deployment(
        &self,
    ) -> Result<AuthenticatedCampaignDeployment, CampaignLocalServiceError> {
        let policy = Arc::new(load_policy(
            &self.policy_path,
            self.endpoint.owner_user_id(),
            self.endpoint.owner_group_id(),
        )?);
        let runtime_authorized = match self.component_authority_path.as_deref() {
            Some(path) => {
                validate_component_authority_file(
                    path,
                    self.endpoint.owner_user_id(),
                    self.endpoint.owner_group_id(),
                )?;
                true
            }
            None => false,
        };
        Ok((policy, runtime_authorized))
    }

    fn prepare_repository(
        &self,
        store: CampaignLocalRepositoryStore,
        state: CampaignStateOwner,
        policy: Arc<UnixPeerCampaignPolicy>,
        runtime_authorized: bool,
    ) -> Result<PreparedCampaignLocalService, CampaignLocalServiceError> {
        let (blobs, refs, maintenance) = store.into_parts();
        let hot_fork_retention =
            Arc::new(crate::DirectoryHotCheckpointFallbackRetentionStore::open(
                self.state_directory.join(HOT_FORK_FALLBACK_DIRECTORY),
            )?);
        let transfer_journal = crate::DirectoryCampaignTransferJournal::open(
            self.state_directory.join(CAMPAIGN_TRANSFER_DIRECTORY),
        )?;
        let transfer_identity = state.transfer_identity().to_owned();
        let repository = Arc::new(CampaignRepository::new(blobs, refs));
        Ok(PreparedCampaignLocalService {
            endpoint: self.endpoint.clone(),
            server: self.server,
            repository,
            runtime_authorized,
            policy,
            mode: self.mode,
            state,
            maintenance,
            maintenance_config: None,
            runtime_control_planner: None,
            campaign_debug_lifecycle: None,
            hot_fork_retention,
            transfer_journal,
            transfer_identity,
        })
    }

    /// Authenticates deployment input and opens one exclusive local service.
    ///
    /// This is equivalent to [`Self::prepare`] followed immediately by
    /// [`PreparedCampaignLocalService::bind`].
    ///
    /// # Errors
    ///
    /// Returns [`CampaignLocalServiceError`] when preparation or managed
    /// endpoint binding fails.
    pub fn open(&self) -> Result<CampaignLocalService, CampaignLocalServiceError> {
        self.prepare()?.bind()
    }
}
