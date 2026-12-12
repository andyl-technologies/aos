//! Fenced administrative inventory, planned deletion, and physical repair.
//!
//! [`EncryptedDirectoryInventoryFence`] serializes enumeration, deletion, and
//! repair publication on the directory inventory lock while validating every
//! discovered object header against the pinned key generation and encoding.

use std::fs;

use super::EncryptedDirectoryBlobBackend;
use super::format::open_encrypted_object;
use crate::content_store::admin::{
    InventoryCounter, PhysicalRepairAuthority, persistent_inventory_generation,
    physical_storage_identity,
};
use crate::content_store::directory::{DirectoryInventoryState, visit_directory_objects};
use crate::content_store::{
    BlobHandle, BlobInventoryFence, BlobInventoryRecord, BlobInventorySummary, ContentId,
    ImmutableBlobBackend, PlannedDeleteDisposition, PutReceipt, StoreError,
};

pub(super) struct EncryptedDirectoryInventoryFence<'a> {
    backend: &'a EncryptedDirectoryBlobBackend,
    _lock: aos_fs::FileLock,
    state: DirectoryInventoryState,
}

impl<'a> EncryptedDirectoryInventoryFence<'a> {
    pub(super) const fn new(
        backend: &'a EncryptedDirectoryBlobBackend,
        lock: aos_fs::FileLock,
        state: DirectoryInventoryState,
    ) -> Self {
        Self {
            backend,
            _lock: lock,
            state,
        }
    }
}

impl BlobInventoryFence for EncryptedDirectoryInventoryFence<'_> {
    fn visit_inventory(
        &mut self,
        visitor: &mut dyn FnMut(BlobInventoryRecord) -> Result<(), StoreError>,
    ) -> Result<BlobInventorySummary, StoreError> {
        let generation = persistent_inventory_generation(
            self.backend.name(),
            self.state.instance,
            self.state.generation,
        )?;
        let mut inventory =
            InventoryCounter::new(physical_storage_identity(self.state.instance), generation);
        visit_encrypted_inventory(self.backend, visitor, &mut inventory)?;
        Ok(inventory.finish(self.backend.name().to_owned()))
    }

    fn delete_candidate(&mut self, id: ContentId) -> Result<PlannedDeleteDisposition, StoreError> {
        self.backend
            .directory
            .advance_inventory_state(&mut self.state)?;
        let path = self.backend.directory.object_path(id);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_file() => {}
            Ok(_) => {
                return Err(StoreError::InvalidComposition {
                    reason: "planned encrypted-object candidate is not a regular file",
                });
            }
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                return Ok(PlannedDeleteDisposition::AlreadyAbsent);
            }
            Err(source) => {
                return Err(StoreError::Io {
                    operation: "inspect-encrypted-delete-candidate",
                    path,
                    source,
                });
            }
        }
        fs::remove_file(&path).map_err(|source| StoreError::Io {
            operation: "remove-planned-encrypted-object",
            path: path.clone(),
            source,
        })?;
        let directory = path.parent().ok_or(StoreError::InvalidComposition {
            reason: "planned encrypted-object candidate has no parent directory",
        })?;
        aos_fs::sync_directory(directory)
            .map_err(|error| StoreError::from_fs_error("sync-directory", directory, error))?;
        Ok(PlannedDeleteDisposition::Deleted)
    }

    fn repair_put_if_absent(
        &mut self,
        _authority: &PhysicalRepairAuthority,
        id: ContentId,
        source: &BlobHandle,
    ) -> Result<PutReceipt, StoreError> {
        self.backend
            .put_if_absent_fenced(id, source, &mut self.state)
    }
}

fn visit_encrypted_inventory(
    backend: &EncryptedDirectoryBlobBackend,
    visitor: &mut dyn FnMut(BlobInventoryRecord) -> Result<(), StoreError>,
    inventory: &mut InventoryCounter,
) -> Result<(), StoreError> {
    visit_directory_objects(backend.root(), &mut |path, id| {
        let (_, header) = open_encrypted_object(
            path,
            id,
            backend.maximum_logical_object_bytes,
            backend.key_id_binding,
            backend.encoding,
            backend.key.bytes(),
        )?;
        let record = BlobInventoryRecord::new(id, header.logical_length);
        inventory.push(record)?;
        visitor(record)
    })
}
