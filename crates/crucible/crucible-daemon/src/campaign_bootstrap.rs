//! Durable single-host bootstrap for the local campaign service.
//!
//! This module composes the managed Unix endpoint, strict peer policy, fixed
//! listener, and SQLite-backed campaign repository behind one lifecycle.
//! The state root is an operator-owned namespace with a lifetime exclusive
//! lock, preventing two cooperating daemon incarnations from claiming the sole
//! writer repository through different socket paths. Startup may install a
//! fixed runtime set; an embedded owner can also retain a weak bounded handle
//! for post-bind attachment without exposing repository or component-authority
//! capabilities.

use std::collections::BTreeSet;
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use crucible_campaign::{
    CampaignAuthorizationError, CampaignName, CampaignPrincipal, CampaignRepository,
    CampaignRepositoryError, CampaignServiceFailure, CandidateGeneratorSpec,
    CandidateGeneratorSpecId, ConfigurationArtifactId,
};
use crucible_engine::{ScenarioDefForm, Schedule};
use crucible_store::content_store::ImmutableBlobBackend;

use crate::{
    AttachedCanonicalCampaignRuntime, AttachedPackagedQemuExecutor, CampaignLoopbackEndpointConfig,
    CampaignLoopbackServer, CampaignLoopbackServerConfig, CampaignLoopbackServerShutdown,
    CanonicalCampaignRuntimeConfig, CanonicalPlannerProcessConfig, CrucibleCampaignArtifactStore,
    ExecutorLoopbackEndpointConfig, MAX_ATTACHED_CANONICAL_CAMPAIGN_RUNTIMES, PackagedQemuExecutor,
    PackagedQemuExecutorConfig, PreparedCanonicalCampaignRuntime, UnixPeerCampaignIdentity,
    UnixPeerCampaignPolicy, prepare_canonical_campaign_runtime,
    prepare_canonical_campaign_runtime_endpoint,
};

mod authority;
mod config;
mod deployment_files;
mod error;
mod maintenance;
mod runtime_registry;
mod service;
mod state_owner;

use authority::CampaignLocalAuthorizer;
pub use authority::{
    CampaignFindingExportAuthorizer, CampaignLocalStoreGcAuthority,
    CampaignLocalStoreMaintenanceAuthority,
};
use config::CampaignLocalRepositoryMaintenance;
pub use config::{
    CampaignLocalRepositoryStore, CampaignLocalServiceConfig, CampaignLocalServiceMode,
};
pub use error::CampaignLocalServiceError;
use maintenance::CampaignStoreMaintenanceOwner;
pub use maintenance::{CampaignStoreMaintenanceConfig, CampaignStoreMaintenanceConfigError};
pub use runtime_registry::CampaignRuntimeAttachmentHandle;
use runtime_registry::{CampaignRuntimeRegistryOwner, CanonicalCampaignRuntimeController};
pub use service::{CampaignLocalService, CampaignLocalServiceReport};
use state_owner::CampaignStateOwner;

#[cfg(test)]
use crate::{MAX_CAMPAIGN_POLICY_BYTES, UnixPeerCampaignPolicyLoadError};
#[cfg(test)]
use config::{HOT_FORK_FALLBACK_DIRECTORY, OBJECT_DIRECTORY, REF_DIRECTORY};
#[cfg(test)]
use crucible_campaign::{CampaignHash, CampaignPrincipalAuthorizer, CampaignServiceOperation};
#[cfg(test)]
use crucible_store::content_store::DirectoryRefBackend;
#[cfg(test)]
use deployment_files::{COMPONENT_AUTHORITY_FILE_BYTES, COMPONENT_AUTHORITY_MAGIC, load_policy};
#[cfg(test)]
use state_owner::{STATE_IDENTITY_FILE, STATE_IDENTITY_STAGING_FILE};
#[cfg(test)]
use std::io::Read;
#[cfg(test)]
use std::path::Path;

/// Exclusive pre-bind owner of one durable campaign repository.
///
/// This type state permits narrow, verifier-backed immutable imports while the
/// repository lock is held and before any service endpoint exists. Binding
/// consumes the owner, so import authority cannot be retained through this API
/// after request serving begins.
pub struct PreparedCampaignLocalService {
    endpoint: CampaignLoopbackEndpointConfig,
    server: CampaignLoopbackServerConfig,
    repository: Arc<CampaignRepository>,
    runtime_authorized: bool,
    policy: Arc<UnixPeerCampaignPolicy>,
    mode: CampaignLocalServiceMode,
    state: CampaignStateOwner,
    maintenance: Option<CampaignLocalRepositoryMaintenance>,
    maintenance_config: Option<CampaignStoreMaintenanceConfig>,
    runtime_control_planner: Option<CanonicalPlannerProcessConfig>,
    campaign_debug_lifecycle: Option<Arc<dyn crate::CampaignDebugLifecycleAdmission>>,
    hot_fork_retention: Arc<crate::DirectoryHotCheckpointFallbackRetentionStore>,
    transfer_journal: crate::DirectoryCampaignTransferJournal,
    transfer_identity: String,
}

impl PreparedCampaignLocalService {
    /// Resolves this process's effective Unix identity through the deployment policy.
    ///
    /// The returned principal is the one a local socket connection from this
    /// process would claim. Callers cannot select a different policy identity.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignAuthorizationError::Unauthorized`] when the effective
    /// user/group pair has no exact binding in the loaded deployment policy.
    pub fn campaign_export_principal(
        &self,
    ) -> Result<CampaignPrincipal, CampaignAuthorizationError> {
        let identity = UnixPeerCampaignIdentity::new(
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
        );
        self.policy.principal_for_identity(identity)
    }

    /// Borrows a typed read service from this stopped repository owner.
    ///
    /// The deployment policy and service mode authorize every request, further
    /// restricted to the current Unix identity and finding-ledger reads. The
    /// borrow keeps the repository namespace lock alive during export.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignAuthorizationError::Unauthorized`] when the current
    /// effective Unix identity has no deployment-policy binding.
    pub fn campaign_read_service(
        &self,
    ) -> Result<
        impl crucible_campaign::CampaignFindingOccurrenceService<
            Error = crucible_campaign::RepositoryCampaignServiceError,
        > + '_,
        CampaignAuthorizationError,
    > {
        let principal = self.campaign_export_principal()?;
        Ok(crucible_campaign::RepositoryCampaignService::new(
            self.repository.as_ref(),
            CampaignFindingExportAuthorizer {
                inner: CampaignLocalAuthorizer {
                    policy: Arc::clone(&self.policy),
                    mode: self.mode,
                },
                principal,
            },
        ))
    }

    /// Builds one authenticated archive plan under this repository owner.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignRepositoryError`] when the snapshot closure, archive
    /// policy, retained roots, or exact-checkpoint selections are invalid.
    pub fn plan_campaign_archive(
        &self,
        snapshot: crucible_campaign::CampaignSnapshotId,
        policy: crucible_campaign::CampaignArchivePolicy,
        retained_roots: impl IntoIterator<Item = crucible_store::content_store::ContentId>,
        checkpoint_resolver: Option<&mut dyn crucible_campaign::CampaignArchiveCheckpointResolver>,
    ) -> Result<crucible_campaign::CampaignArchivePlan, CampaignRepositoryError> {
        self.repository
            .plan_campaign_archive(snapshot, policy, retained_roots, checkpoint_resolver)
    }

    /// Builds an archive plan using this owner's exact-pin materialization catalog.
    ///
    /// # Errors
    ///
    /// Returns [`crate::CampaignArchiveTransferError`] when the source campaign
    /// name, exact-pin catalog, checkpoint closure, or selected archive closure
    /// cannot be authenticated.
    pub fn plan_campaign_archive_with_exact_pins(
        &self,
        campaign: CampaignName,
        snapshot: crucible_campaign::CampaignSnapshotId,
        policy: crucible_campaign::CampaignArchivePolicy,
        retained_roots: impl IntoIterator<Item = crucible_store::content_store::ContentId>,
        checkpoints: &crate::ExactCheckpointStore,
        exact_pins: &mut dyn crate::ExactPinRetentionAdmin,
    ) -> Result<crucible_campaign::CampaignArchivePlan, crate::CampaignArchiveTransferError> {
        let mut resolver = crate::ExactPinCampaignArchiveCheckpointResolver::new(
            self.repository.as_ref(),
            checkpoints,
            campaign,
            exact_pins,
        )?;
        self.repository
            .plan_campaign_archive(snapshot, policy, retained_roots, Some(&mut resolver))
            .map_err(Into::into)
    }

    /// Copies one authenticated archive into a private destination repository.
    ///
    /// This narrow export holds source GC exclusion across metadata staging and
    /// the entire copy. A standalone bundle writer owns the destination and
    /// publishes its directory only after this call and destination inspection
    /// succeed, so it needs no long-lived transfer journal in the source.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignRepositoryError`] if the source plan changes, source
    /// GC exclusion cannot be acquired, or destination placement fails.
    pub fn export_campaign_archive_to_repository(
        &self,
        plan: &crucible_campaign::CampaignArchivePlan,
        destination: &CampaignRepository,
        durability: crucible_store::content_store::DurabilityRequirement,
    ) -> Result<crucible_campaign::CampaignArchiveTransferReport, CampaignRepositoryError> {
        let _source_gc = self.repository.acquire_gc_exclusion_guard()?;
        self.repository.stage_campaign_archive_metadata(plan)?;
        self.repository
            .transfer_campaign_archive_objects(destination, plan, durability)
    }

    /// Authenticates one named archive and its complete direct inventory.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignRepositoryError`] when the archive ref is absent or
    /// its manifest, inventory pages, or selected objects fail authentication.
    pub fn inspect_campaign_archive_ref(
        &self,
        archive_name: &str,
    ) -> Result<crucible_campaign::CampaignArchiveInspection, CampaignRepositoryError> {
        self.repository.inspect_campaign_archive_ref(archive_name)
    }

    /// Borrows this deployment's GC-registered archive-transfer endpoint.
    ///
    /// Every transfer begun through this capability writes the same durable
    /// journal inventoried by [`Self::store_gc_authority`]. The borrow excludes
    /// concurrent GC authority from this prepared owner.
    #[must_use]
    pub fn archive_transfer_endpoint(&mut self) -> crate::CampaignArchiveTransferEndpoint<'_> {
        crate::CampaignArchiveTransferEndpoint::new(
            self.repository.as_ref(),
            &mut self.transfer_journal,
            &self.transfer_identity,
            self.mode == CampaignLocalServiceMode::ReadWrite,
        )
    }

    /// Borrows an endpoint that imports operational exact-pin selections.
    ///
    /// Before an executable campaign ref is published, every selected
    /// production checkpoint is fully authenticated and its snapshot-bound
    /// materialization selection is persisted in `exact_pins`.
    #[must_use]
    pub fn archive_transfer_endpoint_with_operational_checkpoints<'a>(
        &'a mut self,
        checkpoints: &'a crate::ExactCheckpointStore,
        exact_pins: &'a mut crate::DirectoryExactPinMaterializationStore,
    ) -> crate::CampaignArchiveTransferEndpoint<'a> {
        crate::CampaignArchiveTransferEndpoint::new_with_operational_checkpoints(
            self.repository.as_ref(),
            &mut self.transfer_journal,
            &self.transfer_identity,
            self.mode == CampaignLocalServiceMode::ReadWrite,
            checkpoints,
            exact_pins,
        )
    }

    /// Borrows the complete owner-only destructive-store maintenance boundary.
    ///
    /// The returned authority cannot outlive this prepared owner and disappears
    /// when the service endpoint is bound. Ordinary service, runtime, planner,
    /// and executor APIs cannot obtain it.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignLocalServiceError::StoreMaintenanceUnavailable`] when
    /// the repository was not constructed with its exact graph and ref
    /// administration capabilities.
    pub fn store_gc_authority(
        &self,
    ) -> Result<CampaignLocalStoreGcAuthority<'_>, CampaignLocalServiceError> {
        let maintenance = self
            .maintenance
            .as_ref()
            .ok_or(CampaignLocalServiceError::StoreMaintenanceUnavailable)?;
        Ok(CampaignLocalStoreGcAuthority {
            repository: self.repository.as_ref(),
            maintenance,
            hot_fallbacks: self.hot_fork_retention.clone(),
            transfers: &self.transfer_journal,
        })
    }

    /// Borrows the stopped owner's exact store-maintenance boundary.
    ///
    /// The returned authority cannot outlive this prepared owner and disappears
    /// when the service endpoint is bound. It is intended for documented
    /// repair and incomplete-material cleanup commands that must exclude the
    /// running repository owner.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignLocalServiceError::StoreMaintenanceUnavailable`] when
    /// the repository was not constructed with its exact graph administration.
    pub fn store_maintenance_authority(
        &self,
    ) -> Result<CampaignLocalStoreMaintenanceAuthority<'_>, CampaignLocalServiceError> {
        if self.mode == CampaignLocalServiceMode::ReadOnly {
            return Err(CampaignLocalServiceError::StoreMaintenanceReadOnly);
        }
        let maintenance = self
            .maintenance
            .as_ref()
            .ok_or(CampaignLocalServiceError::StoreMaintenanceUnavailable)?;
        Ok(CampaignLocalStoreMaintenanceAuthority {
            graph: &maintenance.graph,
        })
    }

    /// Enables fixed-cadence bounded write-back and unfinished-upload cleanup.
    ///
    /// This operational worker receives neither committed-object deletion nor
    /// campaign mutation authority. Destructive GC remains a separately
    /// authorized generation-bound plan/apply operation.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignLocalServiceError::StoreMaintenanceReadOnly`] in
    /// read-only mode or
    /// [`CampaignLocalServiceError::StoreMaintenanceUnavailable`] when this
    /// prepared service was not built from a composed graph with its separately
    /// returned maintenance authority.
    pub fn with_store_maintenance(
        mut self,
        config: CampaignStoreMaintenanceConfig,
    ) -> Result<Self, CampaignLocalServiceError> {
        if self.mode == CampaignLocalServiceMode::ReadOnly {
            return Err(CampaignLocalServiceError::StoreMaintenanceReadOnly);
        }
        if self.maintenance.is_none() {
            return Err(CampaignLocalServiceError::StoreMaintenanceUnavailable);
        }
        self.maintenance_config = Some(config);
        Ok(self)
    }

    /// Enables authenticated post-bind runtime attachment with one planner.
    ///
    /// The planner process contract is deployment state and is never encoded
    /// in the runtime-control request or campaign semantic state. The public
    /// request selects only the campaign and exact local executor endpoint.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignLocalServiceError::RuntimeReadOnly`] for a read-only
    /// service or [`CampaignLocalServiceError::RuntimeAuthorityUnavailable`]
    /// when component authorities were not configured.
    pub fn with_runtime_control(
        mut self,
        planner_process: CanonicalPlannerProcessConfig,
    ) -> Result<Self, CampaignLocalServiceError> {
        if self.mode == CampaignLocalServiceMode::ReadOnly {
            return Err(CampaignLocalServiceError::RuntimeReadOnly);
        }
        if !self.runtime_authorized {
            return Err(CampaignLocalServiceError::RuntimeAuthorityUnavailable);
        }
        self.runtime_control_planner = Some(planner_process);
        Ok(self)
    }

    /// Enables owner-authenticated campaign debug admission at bind time.
    ///
    /// The exact-checkpoint capability is taken from the packaged executor
    /// during binding. This value carries only admission into the lifecycle
    /// plane already served by the debug relay.
    #[must_use]
    pub fn with_campaign_debug_lifecycle(
        mut self,
        lifecycle: Arc<dyn crate::CampaignDebugLifecycleAdmission>,
    ) -> Self {
        self.campaign_debug_lifecycle = Some(lifecycle);
        self
    }

    /// Prepares one packaged QEMU executor against this exact repository.
    ///
    /// No executor thread is created. The returned owner binds its managed
    /// endpoint and can be started before [`Self::prepare_runtime`] connects to
    /// it, while retaining exact repository-incarnation identity for the final
    /// service composition.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignLocalServiceError::RuntimeReadOnly`] in read-only
    /// mode, [`CampaignLocalServiceError::StoreMaintenanceUnavailable`] when
    /// the owner does not retain the exact composed store, or
    /// [`CampaignLocalServiceError::PackagedExecutor`] when durable,
    /// host-resource, worker, or endpoint preparation fails.
    pub fn prepare_packaged_executor(
        &self,
        config: PackagedQemuExecutorConfig,
    ) -> Result<PackagedQemuExecutor, CampaignLocalServiceError> {
        if self.mode == CampaignLocalServiceMode::ReadOnly {
            return Err(CampaignLocalServiceError::RuntimeReadOnly);
        }
        let maintenance = self
            .maintenance
            .as_ref()
            .ok_or(CampaignLocalServiceError::StoreMaintenanceUnavailable)?;
        let checkpoint_backend: Arc<dyn ImmutableBlobBackend> = maintenance.store.clone();
        let executor = crate::packaged_qemu_executor::prepare_packaged_qemu_executor(
            Arc::clone(&self.repository),
            checkpoint_backend,
            self.hot_fork_retention.as_ref().clone(),
            config,
        )
        .map_err(Box::new)?;
        Ok(executor)
    }

    /// Discovers the complete bounded set of authenticated campaign heads.
    ///
    /// This owner-side operation is intended for fixed packaged-runtime
    /// startup. It reads one stable ref page, validates every returned head,
    /// and rejects rather than truncating when the repository contains more
    /// campaigns than the daemon's runtime ceiling. It exposes no repository
    /// or mutable-ref capability.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignLocalServiceError::InvalidRuntimeCount`] when the
    /// repository is empty or exceeds the 256-runtime ceiling, or a catalog
    /// error when a ref, head closure, or canonical campaign name is invalid.
    pub fn discover_packaged_campaigns(
        &self,
    ) -> Result<BTreeSet<CampaignName>, CampaignLocalServiceError> {
        let page = self
            .repository
            .list_heads(None, MAX_ATTACHED_CANONICAL_CAMPAIGN_RUNTIMES)
            .map_err(CampaignLocalServiceError::CampaignCatalog)?;
        if page.heads().is_empty() || page.next_after().is_some() {
            return Err(CampaignLocalServiceError::InvalidRuntimeCount);
        }
        page.heads()
            .iter()
            .map(|head| {
                CampaignName::new(head.name())
                    .map_err(CampaignLocalServiceError::CampaignCatalogName)
            })
            .collect()
    }

    /// Verifies and imports one exact Crucible scenario and configuration.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignLocalServiceError::ArtifactImportReadOnly`] when the
    /// service was configured read-only, or
    /// [`CampaignLocalServiceError::Artifact`] when verification or immutable
    /// publication fails.
    pub fn import_configuration(
        &self,
        scenario: &ScenarioDefForm,
        schedule: &Schedule,
    ) -> Result<ConfigurationArtifactId, CampaignLocalServiceError> {
        self.require_artifact_import()?;
        CrucibleCampaignArtifactStore::new(Arc::clone(&self.repository))
            .import_configuration(scenario, schedule)
            .map_err(Into::into)
    }

    /// Verifies and imports one closed candidate-generator specification.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignLocalServiceError::ArtifactImportReadOnly`] when the
    /// service was configured read-only, or
    /// [`CampaignLocalServiceError::Artifact`] when verification or immutable
    /// publication fails.
    pub fn import_generator(
        &self,
        generator: &CandidateGeneratorSpec,
    ) -> Result<CandidateGeneratorSpecId, CampaignLocalServiceError> {
        self.require_artifact_import()?;
        CrucibleCampaignArtifactStore::new(Arc::clone(&self.repository))
            .import_generator(generator)
            .map_err(Into::into)
    }

    /// Prepares one named canonical runtime against an authenticated executor.
    ///
    /// The supplied stream must already be connected to and authenticated as
    /// the intended local executor by the deployment owner. Capability and
    /// lineage negotiation complete before the deterministic planner basis is
    /// published. The returned owner has not started a runtime thread.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignLocalServiceError::RuntimeReadOnly`] in read-only
    /// mode, [`CampaignLocalServiceError::RuntimeAuthorityUnavailable`] when
    /// no component-authority file was configured, or
    /// [`CampaignLocalServiceError::Runtime`] for attachment failure.
    pub fn prepare_runtime(
        &self,
        executor_stream: UnixStream,
        config: &CanonicalCampaignRuntimeConfig,
    ) -> Result<PreparedCanonicalCampaignRuntime, CampaignLocalServiceError> {
        if self.mode == CampaignLocalServiceMode::ReadOnly {
            return Err(CampaignLocalServiceError::RuntimeReadOnly);
        }
        if !self.runtime_authorized {
            return Err(CampaignLocalServiceError::RuntimeAuthorityUnavailable);
        }
        prepare_canonical_campaign_runtime(Arc::clone(&self.repository), executor_stream, config)
            .map_err(Into::into)
    }

    /// Prepares one named runtime with a reconnectable executor endpoint.
    ///
    /// The endpoint is authenticated for the initial connection and retained
    /// by the runtime for one bounded transport retry. Immutable executor
    /// identity is negotiated before the runtime can start.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignLocalServiceError::RuntimeReadOnly`] in read-only
    /// mode, [`CampaignLocalServiceError::RuntimeAuthorityUnavailable`] when
    /// no component-authority file was configured, or
    /// [`CampaignLocalServiceError::Runtime`] for endpoint or attachment
    /// failure.
    pub fn prepare_runtime_endpoint(
        &self,
        endpoint: ExecutorLoopbackEndpointConfig,
        config: &CanonicalCampaignRuntimeConfig,
    ) -> Result<PreparedCanonicalCampaignRuntime, CampaignLocalServiceError> {
        if self.mode == CampaignLocalServiceMode::ReadOnly {
            return Err(CampaignLocalServiceError::RuntimeReadOnly);
        }
        if !self.runtime_authorized {
            return Err(CampaignLocalServiceError::RuntimeAuthorityUnavailable);
        }
        prepare_canonical_campaign_runtime_endpoint(Arc::clone(&self.repository), endpoint, config)
            .map_err(Into::into)
    }

    /// Binds the managed endpoint and consumes pre-bind import authority.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignLocalServiceError`] when endpoint acquisition or
    /// listener construction fails.
    pub fn bind(self) -> Result<CampaignLocalService, CampaignLocalServiceError> {
        self.bind_inner(Vec::new(), None)
    }

    /// Binds the managed endpoint and starts multiple prepared runtimes.
    ///
    /// Runtime identities are sorted by canonical campaign name before any
    /// thread starts. Every runtime must belong to this exact repository,
    /// campaign names must be unique, and the fixed attachment ceiling applies
    /// before endpoint binding. A terminal result from any runtime stops the
    /// shared service; shutdown joins every runtime before repository release.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignLocalServiceError`] when the set is empty, exceeds the
    /// attachment ceiling, repeats a campaign, contains another repository's
    /// runtime, endpoint binding fails, or a runtime thread cannot start.
    pub fn bind_with_runtimes(
        self,
        mut runtimes: Vec<PreparedCanonicalCampaignRuntime>,
    ) -> Result<CampaignLocalService, CampaignLocalServiceError> {
        self.validate_and_order_runtimes(&mut runtimes)?;
        self.bind_inner(runtimes, None)
    }

    /// Binds the endpoint with multiple runtimes sharing one packaged executor.
    ///
    /// Runtime identities are validated and sorted before endpoint binding.
    /// Every runtime and the packaged executor must belong to this exact
    /// repository incarnation, and every runtime must use the executor's exact
    /// native baked scenario catalog. The executor's fixed workers and aggregate
    /// resource ceiling are shared across the complete runtime set.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignLocalServiceError`] for an invalid runtime set,
    /// repository or scenario mismatch, endpoint acquisition failure, or fixed
    /// runtime startup failure.
    pub fn bind_with_runtimes_and_executor(
        self,
        mut runtimes: Vec<PreparedCanonicalCampaignRuntime>,
        executor: AttachedPackagedQemuExecutor,
    ) -> Result<CampaignLocalService, CampaignLocalServiceError> {
        self.validate_and_order_runtimes(&mut runtimes)?;
        if !executor.uses_repository(&self.repository) {
            return Err(CampaignLocalServiceError::RuntimeRepositoryMismatch);
        }
        let admitted_scenarios = executor.admitted_scenarios();
        if runtimes
            .iter()
            .any(|runtime| !admitted_scenarios.contains(&runtime.scenario()))
        {
            return Err(CampaignLocalServiceError::RuntimeScenarioMismatch);
        }
        self.bind_inner(runtimes, Some(executor))
    }

    fn bind_inner(
        self,
        runtimes: Vec<PreparedCanonicalCampaignRuntime>,
        mut executor: Option<AttachedPackagedQemuExecutor>,
    ) -> Result<CampaignLocalService, CampaignLocalServiceError> {
        let Self {
            endpoint,
            server: server_config,
            repository,
            runtime_authorized,
            policy,
            mode,
            state,
            maintenance,
            maintenance_config,
            runtime_control_planner,
            campaign_debug_lifecycle,
            hot_fork_retention: _hot_fork_retention,
            transfer_journal,
            transfer_identity: _transfer_identity,
        } = self;
        let endpoint_owner_user_id = endpoint.owner_user_id();
        let endpoint_owner_group_id = endpoint.owner_group_id();
        // Recover durable debug sessions before binding the loopback socket so
        // clients waiting on socket readiness cannot connect and time out while
        // multi-VM checkpoint restoration is still in progress.
        let debug_inventory = Arc::new(
            crate::CampaignDebugSessionInventory::open(state.debug_session_inventory_path())
                .map_err(CampaignLocalServiceError::DebugSessionInventory)?,
        );
        let debug_controller = if let (Some(lifecycle), Some(executor)) =
            (campaign_debug_lifecycle, executor.as_ref())
        {
            Some(Arc::new(
                crate::CanonicalCampaignDebugController::new(
                    Arc::clone(&repository),
                    executor.campaign_debug_capability(),
                    lifecycle,
                    Arc::clone(&debug_inventory),
                )
                .map_err(CampaignLocalServiceError::DebugSessionRecovery)?,
            ))
        } else if !debug_inventory
            .records()
            .map_err(CampaignLocalServiceError::DebugSessionInventory)?
            .is_empty()
        {
            return Err(CampaignLocalServiceError::DebugSessionRecovery(
                CampaignServiceFailure::Unavailable,
            ));
        } else {
            None
        };
        let listener = endpoint.bind()?;
        let mut server = CampaignLoopbackServer::from_managed_listener(
            listener,
            Arc::clone(&repository),
            Arc::clone(&policy),
            Arc::new(CampaignLocalAuthorizer { policy, mode }),
            server_config,
        )?;
        if let Some(operational_status) = executor
            .as_ref()
            .map(AttachedPackagedQemuExecutor::operational_status_provider)
        {
            server = server.with_operational_status(operational_status);
        }
        if let Some(controller) = debug_controller {
            server = server.with_debug_control(controller);
        }
        let packaged_scope = executor.as_ref().map(|executor| {
            (
                executor.endpoint().to_owned(),
                executor.admitted_scenarios().clone(),
            )
        });
        let runtime_registry = CampaignRuntimeRegistryOwner::new(
            repository,
            runtime_authorized,
            mode,
            server.shutdown_handle(),
            state,
            packaged_scope,
        );
        if let Some(executor) = executor.as_ref() {
            executor.set_attempt_completion_wake(Some(runtime_registry.wake_notifier()));
        }
        if let Some(planner_process) = runtime_control_planner {
            let controller = CanonicalCampaignRuntimeController::new(
                runtime_registry.handle(),
                planner_process,
                endpoint_owner_user_id,
                endpoint_owner_group_id,
            );
            server = server.with_runtime_control(Arc::new(controller));
        }
        for runtime in runtimes {
            if let Err(source) = runtime_registry.attach_prepared(runtime) {
                let runtime_result = runtime_registry.close_and_join();
                let executor_result = executor
                    .take()
                    .map(AttachedPackagedQemuExecutor::shutdown_and_join)
                    .transpose()
                    .map(|_| ())
                    .map_err(CampaignLocalServiceError::PackagedExecutorJoin);
                executor_result?;
                runtime_result?;
                return Err(source);
            }
        }
        let maintenance_result = maintenance
            .map(|authority| match maintenance_config {
                Some(config) => CampaignStoreMaintenanceOwner::start(
                    authority,
                    config,
                    server.shutdown_handle(),
                ),
                None => Ok(CampaignStoreMaintenanceOwner::retain(authority)),
            })
            .transpose();
        let maintenance = match maintenance_result {
            Ok(maintenance) => maintenance,
            Err(source) => {
                let runtime_result = runtime_registry.close_and_join();
                let executor_result = executor
                    .take()
                    .map(AttachedPackagedQemuExecutor::shutdown_and_join)
                    .transpose()
                    .map(|_| ())
                    .map_err(CampaignLocalServiceError::PackagedExecutorJoin);
                executor_result?;
                runtime_result?;
                return Err(CampaignLocalServiceError::StoreMaintenanceSpawn { source });
            }
        };
        Ok(CampaignLocalService {
            server,
            executor,
            maintenance,
            _transfer_journal: transfer_journal,
            runtime_registry,
        })
    }

    fn validate_and_order_runtimes(
        &self,
        runtimes: &mut [PreparedCanonicalCampaignRuntime],
    ) -> Result<(), CampaignLocalServiceError> {
        if runtimes.is_empty() || runtimes.len() > MAX_ATTACHED_CANONICAL_CAMPAIGN_RUNTIMES {
            return Err(CampaignLocalServiceError::InvalidRuntimeCount);
        }
        if runtimes
            .iter()
            .any(|runtime| !runtime.uses_repository(&self.repository))
        {
            return Err(CampaignLocalServiceError::RuntimeRepositoryMismatch);
        }

        runtimes.sort_by(|left, right| left.campaign().cmp(right.campaign()));
        if runtimes
            .windows(2)
            .any(|pair| pair[0].campaign() == pair[1].campaign())
        {
            return Err(CampaignLocalServiceError::DuplicateRuntimeCampaign);
        }
        Ok(())
    }

    fn require_artifact_import(&self) -> Result<(), CampaignLocalServiceError> {
        if self.mode == CampaignLocalServiceMode::ReadOnly {
            Err(CampaignLocalServiceError::ArtifactImportReadOnly)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests;
