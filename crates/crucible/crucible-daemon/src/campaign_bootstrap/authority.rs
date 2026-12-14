//! Authorization wrappers and stopped-service store maintenance authorities.

use std::error::Error as StdError;
use std::sync::Arc;

use crucible_campaign::{
    CampaignAuthorizationError, CampaignHash, CampaignName, CampaignPrincipal,
    CampaignPrincipalAuthorizer, CampaignRepository, CampaignServiceOperation,
};
use crucible_store::content_store::{
    GraphViolation, PackedIncompleteCleanupReport, StoreError, StoreGraphAdmin,
    StoreGraphConfigurationId, StoreNodeId, StorePhysicalRepairReceipt,
};

use crate::UnixPeerCampaignPolicy;

use super::config::{CampaignLocalRepositoryMaintenance, CampaignLocalServiceMode};

/// Exact-principal policy restricted to the five finding-ledger read operations.
pub struct CampaignFindingExportAuthorizer<A> {
    pub(super) inner: A,
    pub(super) principal: CampaignPrincipal,
}

impl<A: CampaignPrincipalAuthorizer> CampaignPrincipalAuthorizer
    for CampaignFindingExportAuthorizer<A>
{
    fn authorize(
        &self,
        principal: &CampaignPrincipal,
        operation: CampaignServiceOperation,
        campaign: &CampaignName,
        request_digest: CampaignHash,
    ) -> Result<(), CampaignAuthorizationError> {
        if principal != &self.principal
            || !matches!(
                operation,
                CampaignServiceOperation::QueryCampaignFindings
                    | CampaignServiceOperation::QueryCampaignFindingOccurrences
                    | CampaignServiceOperation::GetCampaignFindingObject
                    | CampaignServiceOperation::GetCampaignFindingOccurrenceObject
                    | CampaignServiceOperation::GetCampaignFindingTriageReplaySegment
            )
        {
            return Err(CampaignAuthorizationError::Unauthorized);
        }
        self.inner
            .authorize(principal, operation, campaign, request_digest)
    }
}

/// Service-mode gate wrapping the loaded Unix peer deployment policy.
pub(super) struct CampaignLocalAuthorizer {
    pub(super) policy: Arc<UnixPeerCampaignPolicy>,
    pub(super) mode: CampaignLocalServiceMode,
}

impl CampaignPrincipalAuthorizer for CampaignLocalAuthorizer {
    fn authorize_all_campaigns(
        &self,
        principal: &CampaignPrincipal,
        operation: CampaignServiceOperation,
        request_digest: CampaignHash,
    ) -> Result<(), CampaignAuthorizationError> {
        if !self.mode.permits(operation) {
            return Err(CampaignAuthorizationError::Unauthorized);
        }
        self.policy
            .authorize_all_campaigns(principal, operation, request_digest)
    }

    fn authorize(
        &self,
        principal: &CampaignPrincipal,
        operation: CampaignServiceOperation,
        campaign: &CampaignName,
        request_digest: CampaignHash,
    ) -> Result<(), CampaignAuthorizationError> {
        if !self.mode.permits(operation) {
            return Err(CampaignAuthorizationError::Unauthorized);
        }
        self.policy
            .authorize(principal, operation, campaign, request_digest)
    }
}

/// Borrowed destructive-maintenance authority for one stopped local service.
///
/// The authority is available only before endpoint binding and while the
/// prepared owner retains the exclusive repository namespace lock. It joins
/// the repository, authoritative ref inventory, write-back roots, and exact
/// graph administration without exposing any of those capabilities directly.
pub struct CampaignLocalStoreGcAuthority<'a> {
    pub(super) repository: &'a CampaignRepository,
    pub(super) maintenance: &'a CampaignLocalRepositoryMaintenance,
    pub(super) hot_fallbacks: Arc<dyn crate::HotCheckpointFallbackRetentionAdmin>,
    pub(super) transfers: &'a crate::DirectoryCampaignTransferJournal,
}

/// Borrowed store-maintenance authority for one stopped local service.
///
/// The authority is available only before endpoint binding and while the
/// prepared owner retains the exclusive repository namespace lock. Its narrow
/// methods admit only one exact-copy repair or incomplete-pack cleanup; they do
/// not expose physical deletion, repack, GC, or S3 cleanup capabilities.
pub struct CampaignLocalStoreMaintenanceAuthority<'a> {
    pub(super) graph: &'a StoreGraphAdmin,
}

impl CampaignLocalStoreMaintenanceAuthority<'_> {
    /// Returns the exact admitted graph configuration.
    #[must_use]
    pub const fn configuration_id(&self) -> StoreGraphConfigurationId {
        self.graph.configuration_id()
    }

    /// Returns the exact packed nodes eligible for incomplete cleanup.
    #[must_use]
    pub fn packed_nodes(&self) -> Vec<StoreNodeId> {
        self.graph
            .packed_repack()
            .into_iter()
            .map(|packed| packed.node().clone())
            .collect()
    }

    /// Repairs one physical copy from an independently authenticated peer.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when either node is absent or aliases the other,
    /// the source is missing or corrupt, an inventory changes, or target
    /// replacement and final authentication fail.
    pub fn repair_physical_copy(
        &self,
        source: &StoreNodeId,
        target: &StoreNodeId,
        content: crucible_store::content_store::ContentId,
        maximum_logical_bytes: u64,
    ) -> Result<StorePhysicalRepairReceipt, StoreError> {
        self.graph
            .repair_physical_copy(source, target, content, maximum_logical_bytes)
    }

    /// Reclaims incomplete material from one exact packed node.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the node is not an admitted packed leaf, the
    /// retained generation does not authenticate, or cleanup cannot complete.
    pub fn cleanup_incomplete_packs(
        &self,
        node: &StoreNodeId,
    ) -> Result<PackedIncompleteCleanupReport, StoreError> {
        let packed = self
            .graph
            .packed_repack()
            .into_iter()
            .find(|packed| packed.node() == node)
            .ok_or_else(|| StoreError::InvalidGraph {
                node: node.as_str().to_owned(),
                violation: GraphViolation::MissingNode,
            })?;
        packed.cleanup_incomplete()
    }
}

impl CampaignLocalStoreGcAuthority<'_> {
    /// Builds one complete non-destructive single-host deletion plan.
    ///
    /// The caller supplies the stopped executor's exact assignment ledger and,
    /// when semantic exact pins exist, its exact-pin materialization store.
    /// Every authority is fenced and reduced to a generation-bound canonical
    /// plan; this method does not delete storage.
    ///
    /// # Errors
    ///
    /// Returns [`crate::CampaignGcPlanningError`] when any root, ledger,
    /// write-back transfer, ref, exact pin, or physical inventory cannot be
    /// authenticated completely and within its fixed bound.
    pub fn plan<L>(
        &self,
        ledger: &mut L,
        exact_pins: Option<&mut dyn crate::ExactPinRetentionAdmin>,
    ) -> Result<crate::CampaignGcPreparedPlan, crate::CampaignGcPlanningError<L::Error>>
    where
        L: crate::AssignmentRetentionAdmin,
        L::Error: StdError + Send + Sync + 'static,
    {
        let roots = match exact_pins {
            Some(exact_pins) => crate::CampaignGcHotCheckpointRoots::with_exact_pins_and_transfers(
                exact_pins,
                self.hot_fallbacks.as_ref(),
                self.transfers,
            ),
            None => crate::CampaignGcHotCheckpointRoots::with_transfers(
                self.hot_fallbacks.as_ref(),
                self.transfers,
            ),
        };
        crate::plan_single_host_campaign_gc_with_hot_checkpoints(
            self.repository,
            self.maintenance.refs.as_ref(),
            ledger,
            Some(self.maintenance.store.as_ref()),
            roots,
            &self.maintenance.graph,
        )
    }

    /// Revalidates and applies one exact durable GC journal.
    ///
    /// Deletion begins only after every logical and physical generation in the
    /// journal has been reproduced under the corresponding exclusive fence.
    /// A journal already in `Applying` remains recovery evidence and is never
    /// resumed by this method.
    ///
    /// # Errors
    ///
    /// Returns [`crate::CampaignGcApplyError`] if any current authority differs
    /// from the journal or if durable journal advancement or planned deletion
    /// fails.
    pub fn apply<L>(
        &self,
        journal: &mut crate::DirectoryCampaignGcJournal,
        ledger: &mut L,
        exact_pins: Option<&mut dyn crate::ExactPinRetentionAdmin>,
    ) -> Result<crate::CampaignGcApplyReport, crate::CampaignGcApplyError<L::Error>>
    where
        L: crate::AssignmentRetentionAdmin,
        L::Error: StdError + Send + Sync + 'static,
    {
        let roots = match exact_pins {
            Some(exact_pins) => crate::CampaignGcHotCheckpointRoots::with_exact_pins_and_transfers(
                exact_pins,
                self.hot_fallbacks.as_ref(),
                self.transfers,
            ),
            None => crate::CampaignGcHotCheckpointRoots::with_transfers(
                self.hot_fallbacks.as_ref(),
                self.transfers,
            ),
        };
        crate::apply_single_host_campaign_gc_with_hot_checkpoints(
            journal,
            self.repository,
            self.maintenance.refs.as_ref(),
            ledger,
            Some(self.maintenance.store.as_ref()),
            roots,
            &self.maintenance.graph,
        )
    }
}
