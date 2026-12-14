//! Fenced administrative inventory, planned deletion, and physical repair.
//!
//! [`PackedInventoryFence`] holds both the exclusive lifecycle lock and the
//! state lock while walking the authenticated B-tree root, removing unreferenced
//! packs on delete, or publishing fenced repair puts.

use std::io;

use aos_fs::FileLock;

use crate::decode_budget::DecodeBudget;

use super::btree_index::{BTreeRootState, for_each_entry, insert_cow, lookup, remove_cow};
use super::pack_io::remove_temporary;
use super::{MAX_LOGICAL_OBJECTS, PackedBlobBackend, packed_receipt};
use crate::content_store::admin::{
    InventoryCounter, PhysicalRepairAuthority, persistent_inventory_generation,
    physical_storage_identity,
};
use crate::content_store::{
    BlobHandle, BlobInventoryFence, BlobInventoryRecord, BlobInventorySummary, ContentId,
    PlannedDeleteDisposition, PutReceipt, StoreError,
};

pub(super) struct PackedInventoryFence<'a> {
    backend: &'a PackedBlobBackend,
    _lifecycle: FileLock,
    _state_lock: FileLock,
    root: BTreeRootState,
}

impl<'a> PackedInventoryFence<'a> {
    pub(super) const fn new(
        backend: &'a PackedBlobBackend,
        lifecycle: FileLock,
        state_lock: FileLock,
        root: BTreeRootState,
    ) -> Self {
        Self {
            backend,
            _lifecycle: lifecycle,
            _state_lock: state_lock,
            root,
        }
    }
}

impl BlobInventoryFence for PackedInventoryFence<'_> {
    fn visit_inventory(
        &mut self,
        visitor: &mut dyn FnMut(BlobInventoryRecord) -> Result<(), StoreError>,
    ) -> Result<BlobInventorySummary, StoreError> {
        let generation = persistent_inventory_generation(
            &self.backend.name,
            self.root.instance,
            self.root.generation,
        )?;
        let mut inventory =
            InventoryCounter::new(physical_storage_identity(self.root.instance), generation);
        for_each_entry(&self.backend.admin, &self.root, &mut |id, entry| {
            let record = BlobInventoryRecord::new(id, entry.length);
            visitor(record)?;
            inventory.push(record)
        })?;
        Ok(inventory.finish(self.backend.name.clone()))
    }

    fn delete_candidate(&mut self, id: ContentId) -> Result<PlannedDeleteDisposition, StoreError> {
        let Some((removed, next)) = remove_cow(&self.backend.admin, &self.root, id)? else {
            self.backend.cleanup_unreferenced_packs(&self.root)?;
            return Ok(PlannedDeleteDisposition::AlreadyAbsent);
        };
        let next = self.backend.commit_btree_root(next)?;
        self.root = next;
        let mut still_referenced = false;
        for_each_entry(&self.backend.admin, &self.root, &mut |_id, entry| {
            if entry.pack == removed.pack {
                still_referenced = true;
            }
            Ok(())
        })?;
        if !still_referenced {
            self.backend.remove_pack(removed.pack)?;
        }
        Ok(PlannedDeleteDisposition::Deleted)
    }

    fn repair_put_if_absent(
        &mut self,
        _authority: &PhysicalRepairAuthority,
        id: ContentId,
        source: &BlobHandle,
    ) -> Result<PutReceipt, StoreError> {
        let mut budget = DecodeBudget::for_packed_index();
        if let Some(existing) = lookup(&self.backend.admin, &self.root, id, &mut budget)? {
            self.backend
                .open_entry(id, &existing)?
                .copy_to(&mut io::sink())?;
            source.verified_as(id)?;
            return Ok(packed_receipt(
                &self.backend.name,
                id,
                source.logical_length(),
            ));
        }
        if self.root.entry_count >= MAX_LOGICAL_OBJECTS as u64 {
            return Err(StoreError::Quota);
        }

        let candidate = self.backend.build_pack(&[(id, source.clone())])?;
        let result = (|| {
            self.backend.publish_pack(&candidate)?;
            let entry = candidate
                .entries
                .first()
                .ok_or(StoreError::Incompatible)?
                .to_index_entry(candidate.id);
            let next = insert_cow(&self.backend.admin, &self.root, id, entry)?;
            let next = self.backend.commit_btree_root(next)?;
            self.root = next;
            Ok(packed_receipt(
                &self.backend.name,
                id,
                source.logical_length(),
            ))
        })();
        remove_temporary(&candidate.temporary, result.is_ok())?;
        result
    }
}
