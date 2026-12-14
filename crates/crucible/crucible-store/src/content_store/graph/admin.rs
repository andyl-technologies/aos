//! Maintenance administration capabilities separated from ordinary store graphs.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::StoreGraph;
use super::config::{StoreGraphConfigurationId, StoreNodeId, invalid_graph};
use crate::content_store::admin::{
    BlobInventorySummary, BlobStoreAdmin, InventoryGeneration, PhysicalRepairAuthority,
    PhysicalStorageIdentity,
};
use crate::content_store::packed::{
    PackedBlobBackend, PackedIncompleteCleanupReport, PackedRepackPlan, PackedRepackReport,
    PackedStorageAccounting,
};
use crate::content_store::physical_quota::StorePhysicalQuotaGuard;
use crate::content_store::s3::S3MultipartCleanupAdmin;
use crate::content_store::{
    BlobHandle, ContentId, GraphViolation, ImmutableBlobBackend, ObjectKind, StoreError,
};

/// Separate maintenance administration returned during graph construction.
///
/// This capability is not retained by [`StoreGraph`]. A campaign repository
/// that receives only the ordinary graph therefore cannot inventory or delete
/// physical placements. The daemon maintenance owner may retain this value and
/// lend individual administrative boundaries to a generation-bound GC
/// operation. A logical-quota boundary owns and replaces its child leaf's
/// otherwise direct capability. An S3 leaf contributes committed-object
/// inventory/deletion only when graph construction receives its separate
/// strong administration capability; bounded unfinished-upload cleanup remains
/// available independently and is not itself a physical GC fence.
pub struct StoreGraphAdmin {
    pub(super) configuration: StoreGraphConfigurationId,
    pub(super) authority_identity: Arc<StoreGraphAuthorityIdentity>,
    pub(super) physical: BTreeMap<StoreNodeId, StoreGraphPhysicalAuthority>,
    pub(super) packed_repack: BTreeMap<StoreNodeId, StoreGraphPackedRepackAuthority>,
    pub(super) s3_multipart_cleanup: BTreeMap<StoreNodeId, Arc<S3MultipartCleanupAdmin>>,
}

pub(super) struct StoreGraphPhysicalAuthority {
    pub(super) backend: Arc<dyn ImmutableBlobBackend>,
    pub(super) admin: Arc<dyn BlobStoreAdmin>,
    pub(super) retention: BTreeMap<ObjectKind, StoreGraphPhysicalRetention>,
}

pub(super) struct StoreGraphPackedRepackAuthority {
    pub(super) backend: Arc<PackedBlobBackend>,
    pub(super) physical_quota: Option<Arc<dyn StorePhysicalQuotaGuard>>,
}

pub(super) struct StoreGraphAuthorityIdentity;

/// Graph-derived retention role for one physical boundary and object kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum StoreGraphPhysicalRetention {
    /// The boundary is reachable only through a reconstructible cache edge.
    ///
    /// This includes read-through caches, non-write tiers, and write-back
    /// staging. Policy-aware GC may remove the placement only after it
    /// authenticates an independent required copy of the same object.
    Cache,
    /// At least one independently authoritative graph path reaches the boundary.
    Required,
}

/// Disposition of one exact physical-copy repair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorePhysicalRepairDisposition {
    /// The target already authenticated the requested object without mutation.
    AlreadyAuthenticated,
    /// A missing target placement was restored from the source.
    ReplacedMissing,
    /// A corrupt target placement was replaced from the source.
    ReplacedCorrupt,
}

/// Terminal evidence for one stopped-owner physical-copy repair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorePhysicalRepairReceipt {
    configuration: StoreGraphConfigurationId,
    content: ContentId,
    source: StoreNodeId,
    source_storage_identity: PhysicalStorageIdentity,
    source_generation: InventoryGeneration,
    target: StoreNodeId,
    target_storage_identity: PhysicalStorageIdentity,
    target_generation: InventoryGeneration,
    logical_length: u64,
    disposition: StorePhysicalRepairDisposition,
}

impl StorePhysicalRepairReceipt {
    /// Returns the exact graph configuration that admitted both boundaries.
    #[must_use]
    pub const fn configuration(&self) -> StoreGraphConfigurationId {
        self.configuration
    }

    /// Returns the authenticated logical object identity.
    #[must_use]
    pub const fn content(&self) -> ContentId {
        self.content
    }

    /// Returns the physical source node.
    #[must_use]
    pub const fn source(&self) -> &StoreNodeId {
        &self.source
    }

    /// Returns the physical namespace authenticated as the repair source.
    #[must_use]
    pub const fn source_storage_identity(&self) -> PhysicalStorageIdentity {
        self.source_storage_identity
    }

    /// Returns the source inventory generation authenticated before repair.
    #[must_use]
    pub const fn source_generation(&self) -> InventoryGeneration {
        self.source_generation
    }

    /// Returns the physical target node.
    #[must_use]
    pub const fn target(&self) -> &StoreNodeId {
        &self.target
    }

    /// Returns the physical namespace authenticated as the repair target.
    #[must_use]
    pub const fn target_storage_identity(&self) -> PhysicalStorageIdentity {
        self.target_storage_identity
    }

    /// Returns the target inventory generation authenticated before repair.
    #[must_use]
    pub const fn target_generation(&self) -> InventoryGeneration {
        self.target_generation
    }

    /// Returns the authenticated logical byte length.
    #[must_use]
    pub const fn logical_length(&self) -> u64 {
        self.logical_length
    }

    /// Returns whether repair mutated the target placement.
    #[must_use]
    pub const fn disposition(&self) -> StorePhysicalRepairDisposition {
        self.disposition
    }
}

impl StoreGraphAdmin {
    /// Returns the exact configuration identity shared with the admitted graph.
    #[must_use]
    pub const fn configuration_id(&self) -> StoreGraphConfigurationId {
        self.configuration
    }

    /// Returns whether this capability was created with the given graph instance.
    ///
    /// Canonical configuration identity alone cannot establish ownership because
    /// independently built graphs may bind different memory or external capabilities.
    #[must_use]
    pub fn is_authority_for(&self, graph: &StoreGraph) -> bool {
        Arc::ptr_eq(&self.authority_identity, &graph.authority_identity)
    }

    /// Returns physical administration boundaries in canonical node-ID order.
    #[must_use]
    pub fn physical(&self) -> Vec<StoreGraphPhysicalAdmin<'_>> {
        self.physical
            .iter()
            .map(|(node, authority)| StoreGraphPhysicalAdmin {
                node,
                backend: authority.backend.as_ref(),
                admin: authority.admin.as_ref(),
                retention: &authority.retention,
            })
            .collect()
    }

    /// Returns packed-leaf repack boundaries in canonical node-ID order.
    ///
    /// Repack authority remains separate from the ordinary graph and from
    /// physical candidate deletion. Each returned boundary can only plan or
    /// apply an exact-generation replacement of its own packed index.
    #[must_use]
    pub fn packed_repack(&self) -> Vec<StoreGraphPackedRepackAdmin<'_>> {
        self.packed_repack
            .iter()
            .map(|(node, authority)| StoreGraphPackedRepackAdmin { node, authority })
            .collect()
    }

    /// Returns bounded S3 multipart-cleanup boundaries in node-ID order.
    ///
    /// These capabilities reclaim unfinished uploads only. They do not expose
    /// committed-object inventory or deletion and are not physical GC fences.
    #[must_use]
    pub fn s3_multipart_cleanup(&self) -> Vec<StoreGraphS3MultipartCleanupAdmin<'_>> {
        self.s3_multipart_cleanup
            .iter()
            .map(|(node, admin)| StoreGraphS3MultipartCleanupAdmin {
                node,
                admin: admin.as_ref(),
            })
            .collect()
    }

    /// Repairs one physical placement from an independently authenticated peer.
    ///
    /// The source and target must be distinct admitted physical namespaces.
    /// The method authenticates the source, inventories both exact generations,
    /// deletes only an absent-or-corrupt target placement, conditionally writes
    /// the source bytes, and authenticates the result. A crash after target
    /// deletion is recoverable by repeating the same immutable operation.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when either node is absent or aliases the other,
    /// the source object is missing or corrupt, the target changes during
    /// validation, or deletion, publication, and final authentication fail.
    pub fn repair_physical_copy(
        &self,
        source: &StoreNodeId,
        target: &StoreNodeId,
        content: ContentId,
        maximum_logical_bytes: u64,
    ) -> Result<StorePhysicalRepairReceipt, StoreError> {
        if source == target {
            return Err(StoreError::Incompatible);
        }

        let source_authority = self
            .physical
            .get(source)
            .ok_or_else(|| invalid_graph(source.as_str(), GraphViolation::MissingNode))?;
        let target_authority = self
            .physical
            .get(target)
            .ok_or_else(|| invalid_graph(target.as_str(), GraphViolation::MissingNode))?;
        let (source_basis, source_present) = inventory_object(source_authority, content)?;
        let (target_basis, target_present) = inventory_object(target_authority, content)?;
        if source_basis.storage_identity() == target_basis.storage_identity() {
            return Err(StoreError::InvalidComposition {
                reason: "physical repair source and target resolve to the same physical storage identity",
            });
        }
        if !source_present {
            return Err(StoreError::NotFound { id: content });
        }

        let source_handle = source_authority.backend.read(content, None)?;
        if source_handle.logical_length() > maximum_logical_bytes {
            return Err(StoreError::InvalidComposition {
                reason: "physical repair source exceeds the admitted byte limit",
            });
        }
        source_handle.copy_to(&mut std::io::sink())?;
        let logical_length = source_handle.logical_length();
        let target_state = authenticate_repair_target(target_authority, content)?;
        if target_state == RepairTargetState::Valid {
            return Ok(StorePhysicalRepairReceipt {
                configuration: self.configuration,
                content,
                source: source.clone(),
                source_storage_identity: source_basis.storage_identity(),
                source_generation: source_basis.generation(),
                target: target.clone(),
                target_storage_identity: target_basis.storage_identity(),
                target_generation: target_basis.generation(),
                logical_length,
                disposition: StorePhysicalRepairDisposition::AlreadyAuthenticated,
            });
        }
        if target_present != (target_state == RepairTargetState::Corrupt) {
            return Err(StoreError::Incompatible);
        }

        let (reproduced_source, reproduced_source_present) =
            inventory_object(source_authority, content)?;
        if reproduced_source.generation() != source_basis.generation() || !reproduced_source_present
        {
            return Err(StoreError::Incompatible);
        }
        let receipt = {
            let mut fence = target_authority.admin.acquire_inventory_fence()?;
            let mut current_present = false;
            let current_basis = fence.visit_inventory(&mut |record| {
                current_present |= record.id() == content;
                Ok(())
            })?;
            if current_basis.generation() != target_basis.generation()
                || current_present != target_present
            {
                return Err(StoreError::Incompatible);
            }
            if current_present {
                fence.delete_candidate(content)?;
            }
            // Reuse the authenticated reopenable handle so this target fence
            // never nests a read lock from another physical backend. Inverse
            // repairs can therefore make progress without a cross-store lock
            // cycle.
            fence.repair_put_if_absent(&PhysicalRepairAuthority::new(), content, &source_handle)?
        };
        if receipt.id != content
            || receipt
                .placements
                .iter()
                .any(|placement| placement.logical_length != logical_length)
        {
            return Err(StoreError::Incompatible);
        }
        let repaired = target_authority.backend.read(content, None)?;
        repaired.copy_to(&mut std::io::sink())?;
        if repaired.logical_length() != logical_length {
            return Err(StoreError::Corrupt { id: content });
        }

        Ok(StorePhysicalRepairReceipt {
            configuration: self.configuration,
            content,
            source: source.clone(),
            source_storage_identity: source_basis.storage_identity(),
            source_generation: source_basis.generation(),
            target: target.clone(),
            target_storage_identity: target_basis.storage_identity(),
            target_generation: target_basis.generation(),
            logical_length,
            disposition: match target_state {
                RepairTargetState::Absent => StorePhysicalRepairDisposition::ReplacedMissing,
                RepairTargetState::Corrupt => StorePhysicalRepairDisposition::ReplacedCorrupt,
                RepairTargetState::Valid => return Err(StoreError::Incompatible),
            },
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RepairTargetState {
    Absent,
    Corrupt,
    Valid,
}

fn authenticate_repair_target(
    authority: &StoreGraphPhysicalAuthority,
    content: ContentId,
) -> Result<RepairTargetState, StoreError> {
    let handle = match authority.backend.read(content, None) {
        Ok(handle) => handle,
        Err(StoreError::NotFound { .. }) => return Ok(RepairTargetState::Absent),
        Err(StoreError::Corrupt { .. }) => return Ok(RepairTargetState::Corrupt),
        Err(error) => return Err(error),
    };
    match handle.copy_to(&mut std::io::sink()) {
        Ok(_) => Ok(RepairTargetState::Valid),
        Err(StoreError::Corrupt { .. }) => Ok(RepairTargetState::Corrupt),
        Err(error) => Err(error),
    }
}

fn inventory_object(
    authority: &StoreGraphPhysicalAuthority,
    content: ContentId,
) -> Result<(BlobInventorySummary, bool), StoreError> {
    let mut present = false;
    let mut fence = authority.admin.acquire_inventory_fence()?;
    let basis = fence.visit_inventory(&mut |record| {
        present |= record.id() == content;
        Ok(())
    })?;
    Ok((basis, present))
}

/// Borrowed generation-bound repack capability for one configured packed leaf.
#[derive(Clone, Copy)]
pub struct StoreGraphPackedRepackAdmin<'a> {
    node: &'a StoreNodeId,
    authority: &'a StoreGraphPackedRepackAuthority,
}

impl<'a> StoreGraphPackedRepackAdmin<'a> {
    /// Returns the exact packed node ID selected by this capability.
    #[must_use]
    pub const fn node(self) -> &'a StoreNodeId {
        self.node
    }

    /// Returns authenticated accounting for the current packed generation.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when a physical-quota guard no longer matches or
    /// the packed index or one of its referenced packs cannot be authenticated.
    pub fn accounting(self) -> Result<PackedStorageAccounting, StoreError> {
        self.verify_physical_quota()?;
        self.authority.backend.accounting()
    }

    /// Plans an exact deterministic replacement of the current packed generation.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when a physical-quota guard no longer matches or
    /// the packed index or one of its referenced packs cannot be authenticated.
    pub fn plan_repack(self) -> Result<PackedRepackPlan, StoreError> {
        self.verify_physical_quota()?;
        self.authority.backend.plan_repack()
    }

    /// Plans a deterministic replacement of the current packed generation.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the quota guard or packed generation cannot
    /// be authenticated completely.
    pub fn plan(self) -> Result<PackedRepackPlan, StoreError> {
        self.plan_repack()
    }

    /// Applies one exact-generation replacement-pack plan.
    ///
    /// Existing readers retain already-open pack inodes across the atomic
    /// generation switch performed by the packed backend.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the quota guard no longer matches, the plan
    /// belongs to another backend incarnation or generation, or replacement
    /// publication and authentication fail.
    pub fn apply_repack(self, plan: &PackedRepackPlan) -> Result<PackedRepackReport, StoreError> {
        self.verify_physical_quota()?;
        self.authority.backend.apply_repack(plan)
    }

    /// Applies one exact-generation packed replacement plan.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the quota guard no longer matches, the plan
    /// is stale, or durable publication fails.
    pub fn apply(self, plan: &PackedRepackPlan) -> Result<PackedRepackReport, StoreError> {
        self.apply_repack(plan)
    }

    /// Reclaims pack material absent from the authenticated current index.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the quota guard, current index, or retained
    /// packs fail authentication, or cleanup cannot be made durable.
    pub fn cleanup_incomplete(self) -> Result<PackedIncompleteCleanupReport, StoreError> {
        self.verify_physical_quota()?;
        self.authority.backend.cleanup_incomplete_packs()
    }

    fn verify_physical_quota(self) -> Result<(), StoreError> {
        self.authority
            .physical_quota
            .as_ref()
            .map(|guard| guard.verify())
            .transpose()
            .map(|_| ())
    }
}

/// Borrowed administration capability for one exact admitted physical boundary.
#[derive(Clone, Copy)]
pub struct StoreGraphPhysicalAdmin<'a> {
    node: &'a StoreNodeId,
    backend: &'a dyn ImmutableBlobBackend,
    admin: &'a dyn BlobStoreAdmin,
    retention: &'a BTreeMap<ObjectKind, StoreGraphPhysicalRetention>,
}

/// Outcome of restoring one exact physical placement from authenticated bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreGraphPhysicalRepairDisposition {
    /// The target already returned a complete authenticated object.
    AlreadyAuthenticated,
    /// The target placement was absent and is now authenticated.
    ReplacedMissing,
    /// The target placement was corrupt and is now authenticated.
    ReplacedCorrupt,
}

impl<'a> StoreGraphPhysicalAdmin<'a> {
    /// Returns the administrative boundary's exact graph node ID.
    #[must_use]
    pub const fn node(self) -> &'a StoreNodeId {
        self.node
    }

    /// Opens one complete logical object from this exact physical boundary.
    ///
    /// Callers performing a whole-placement verification must inventory under
    /// an exclusive fence, release it before streaming reads, then reacquire
    /// and reproduce the inventory generation. This deliberately exposes no
    /// conditional-publication or deletion operation.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the exact physical placement is absent,
    /// unavailable, unauthorized, malformed, or cannot be opened for deferred
    /// whole-object authentication.
    pub fn read(self, id: ContentId) -> Result<BlobHandle, StoreError> {
        self.backend.read(id, None)
    }

    /// Restores one missing or corrupt placement from bounded authenticated bytes.
    ///
    /// The caller must hold exclusive deployment ownership and verify that the
    /// source and target physical storage identities differ. Healthy target
    /// bytes are left untouched. Before changing a missing or corrupt target,
    /// this method reproduces the caller's exact inventory generation under the
    /// target fence. It then recreates the placement conditionally and reads it
    /// to authenticated completion before success is returned.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Corrupt`] when `bytes` do not match `id`, or a
    /// [`StoreError::Incompatible`] when the target inventory changed after
    /// planning, or a backend error when target inspection, fenced deletion,
    /// publication, or final authentication fails.
    pub fn repair_with_authenticated_bytes(
        self,
        id: ContentId,
        bytes: Vec<u8>,
        expected_generation: InventoryGeneration,
    ) -> Result<StoreGraphPhysicalRepairDisposition, StoreError> {
        if !id.authenticates(&bytes) {
            return Err(StoreError::Corrupt { id });
        }

        let disposition = match self.backend.read(id, None) {
            Ok(handle) => match handle.copy_to(&mut std::io::sink()) {
                Ok(_) => return Ok(StoreGraphPhysicalRepairDisposition::AlreadyAuthenticated),
                Err(StoreError::Corrupt { id: corrupt }) if corrupt == id => {
                    StoreGraphPhysicalRepairDisposition::ReplacedCorrupt
                }
                Err(error) => return Err(error),
            },
            Err(StoreError::NotFound { id: missing }) if missing == id => {
                StoreGraphPhysicalRepairDisposition::ReplacedMissing
            }
            Err(StoreError::Corrupt { id: corrupt }) if corrupt == id => {
                StoreGraphPhysicalRepairDisposition::ReplacedCorrupt
            }
            Err(error) => return Err(error),
        };

        let mut fence = self.admin.acquire_inventory_fence()?;
        let observed_generation = fence.visit_inventory(&mut |_| Ok(()))?.generation();
        if observed_generation != expected_generation {
            return Err(StoreError::Incompatible);
        }
        let publication_generation =
            if disposition == StoreGraphPhysicalRepairDisposition::ReplacedCorrupt {
                fence.delete_candidate(id)?;
                fence.visit_inventory(&mut |_| Ok(()))?.generation()
            } else {
                observed_generation
            };
        drop(fence);

        let source = BlobHandle::from_bytes(bytes);
        let authority = crate::content_store::PhysicalRepairAuthority::new();
        self.backend
            .repair_put_if_absent(&authority, id, &source, publication_generation)?;
        self.backend.read(id, None)?.copy_to(&mut std::io::sink())?;
        Ok(disposition)
    }

    /// Returns the separately held physical inventory/delete authority.
    #[must_use]
    pub const fn admin(self) -> &'a dyn BlobStoreAdmin {
        self.admin
    }

    /// Returns this boundary's graph-derived role for one admitted object kind.
    ///
    /// Transparent wrappers preserve their incoming role. Read-through cache,
    /// non-write tier, and write-back staging edges are cache-only, while their
    /// authoritative sources preserve the incoming role. If another path
    /// independently reaches the same node, required retention dominates.
    #[must_use]
    pub fn retention(self, kind: ObjectKind) -> Option<StoreGraphPhysicalRetention> {
        self.retention.get(&kind).copied()
    }
}

/// Borrowed cleanup capability for one exact admitted S3 leaf.
#[derive(Clone, Copy)]
pub struct StoreGraphS3MultipartCleanupAdmin<'a> {
    node: &'a StoreNodeId,
    admin: &'a S3MultipartCleanupAdmin,
}

impl<'a> StoreGraphS3MultipartCleanupAdmin<'a> {
    /// Returns the cleanup boundary's exact graph node ID.
    #[must_use]
    pub const fn node(self) -> &'a StoreNodeId {
        self.node
    }

    /// Returns the separately held bounded multipart cleanup authority.
    #[must_use]
    pub const fn admin(self) -> &'a S3MultipartCleanupAdmin {
        self.admin
    }
}
