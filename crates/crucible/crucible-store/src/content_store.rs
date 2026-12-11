//! Domain-separated streaming content-store contracts for campaigns.
//!
//! The module separates immutable logical objects from mutable named refs. A
//! [`ContentId`] identifies canonical plaintext bytes independently of their
//! directory, pack, compression, encryption, cache, or archival placement.
//! [`ImmutableBlobBackend`] and [`MutableRefBackend`] are deliberately distinct:
//! immutable stores may be tiered and mirrored. Each namespace has one ref backend.
//! Blob removal requires [`BlobStoreAdmin`]; ref inventory requires [`RefStoreAdmin`].
//! S3 unfinished multipart uploads are reclaimed through the weaker,
//! separately held [`S3MultipartCleanupAdmin`]; that capability cannot inspect
//! or delete committed objects and is not a GC fence.
//!
//! Built-in memory, plaintext-directory, compressed-directory, encrypted,
//! compressed-encrypted, SQLite, and packed leaves are public. Composition
//! implementations remain private and can only be assembled through the
//! admitted [`StoreGraph`] configuration algebra.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::sync::Arc;

mod admin;
mod blob;
mod composition;
mod compressed_directory;
mod directory;
mod encrypted_directory;
mod error;
mod graph;
mod memory;
mod namespace;
mod packed;
mod physical_quota;
mod profile;
mod quota;
mod s3;
mod s3_ref;
mod sqlite;
mod sqlite_heap;
mod types;
mod write_back;

#[cfg(any(test, feature = "test-support"))]
pub mod conformance;

pub use admin::{
    BlobInventoryFence, BlobInventoryRecord, BlobInventorySummary, BlobStoreAdmin,
    InventoryGeneration, PhysicalStorageIdentity, PlannedDeleteDisposition, RefInventoryFence,
    RefInventoryGeneration, RefInventoryRecord, RefInventorySummary, RefPublicationGuard,
    RefStoreAdmin,
};
pub use blob::{BlobHandle, BlobSource};
pub(crate) use blob::{
    copy_source, read_handle_all, read_retry, validate_bytes, validate_range, validate_source,
};
pub use compressed_directory::CompressedDirectoryBlobBackend;
pub use directory::{DirectoryBlobBackend, DirectoryRefBackend};
pub use encrypted_directory::{
    EncryptedDirectoryBlobBackend, StoreEncryptionKey, StoreEncryptionKeyId, StoreGraphKeyring,
};
pub use error::{GraphViolation, StoreError};
pub use graph::{
    MAX_STORE_GRAPH_VERIFY_LOGICAL_BYTES, MAX_STORE_GRAPH_VERIFY_PLACEMENTS, StoreGraph,
    StoreGraphAdmin, StoreGraphConfig, StoreGraphConfigurationId, StoreGraphPackedRepackAdmin,
    StoreGraphPhysicalAdmin, StoreGraphPhysicalRepairDisposition, StoreGraphPhysicalRetention,
    StoreGraphPhysicalVerification, StoreGraphS3MultipartCleanupAdmin, StoreGraphVerificationError,
    StoreGraphVerificationLimit, StoreGraphVerificationLimits, StoreGraphVerificationLimitsError,
    StoreGraphVerificationReport, StoreNodeDescription, StoreNodeId, StoreNodeKind,
    StoreNodeMetrics, StoreNodeMetricsDescription, StoreNodeSpec, StorePhysicalRepairDisposition,
    StorePhysicalRepairReceipt, StoreTierPolicy, StoreWriteBackFlushSummary,
};
pub use memory::{MemoryBlobBackend, MemoryRefBackend};
pub use namespace::{
    StoreGraphNamespaceAuthorizers, StoreNamespaceAuthorizer, StoreNamespaceId,
    StoreNamespaceOperation,
};
pub use packed::{
    PackedBlobBackend, PackedCompactionObservation, PackedCompactionObserver,
    PackedIncompleteCleanupReport, PackedRepackPlan, PackedRepackPlanId, PackedRepackReport,
    PackedStorageAccounting,
};
pub use physical_quota::{
    StoreGraphPhysicalQuotaBinders, StorePhysicalQuotaBinder, StorePhysicalQuotaGuard,
    StorePhysicalQuotaPolicyId,
};
pub use profile::{
    ObjectProfile, Reconstructibility, RetentionRole, SensitivityClass, StoreGraphObjectProfilers,
    StoreObjectProfilePolicyId, StoreObjectProfiler,
};
pub use s3::{
    MAX_S3_COMMITTED_OBJECT_VISITS, MAX_S3_MULTIPART_LIST_ITEMS, S3BlobBackend,
    S3BlobBackendConfig, S3MultipartCleanupAdmin, StoreGraphS3Clients, StoreS3BlobAdminClient,
    StoreS3Client, StoreS3ConditionalDeleteOutcome, StoreS3ConditionalPutOutcome,
    StoreS3EndpointId, StoreS3MultipartCleanupPage, StoreS3MultipartListCursor,
    StoreS3MultipartListPage, StoreS3MultipartUpload, StoreS3MultipartUploadRecord,
    StoreS3ObjectDownload, StoreS3UploadedPart,
};
pub use s3_ref::{
    MAX_S3_OBJECT_LIST_ITEMS, MAX_S3_REF_LIST_ITEMS, S3RefBackend, StoreS3ConditionalWriteOutcome,
    StoreS3ObjectListCursor, StoreS3ObjectListPage, StoreS3ObjectScan, StoreS3ObjectVersion,
    StoreS3RefCapability, StoreS3StrongCasClient, StoreS3VersionedObject,
    StoreS3VersionedObjectMetadata,
};
pub use sqlite::SqliteBlobBackend;
pub use sqlite_heap::{
    DEFAULT_SQLITE_CACHE_SIZE_KIB, DEFAULT_SQLITE_HARD_HEAP_LIMIT_BYTES,
    DEFAULT_SQLITE_SOFT_HEAP_LIMIT_BYTES, SqliteHeapPolicy, release_sqlite_heap_memory,
    sqlite_heap_stats,
};
pub use types::{
    BackendCapabilities, ByteRange, ContentId, DurabilityRequirement, MAX_REF_SCAN_PAGE_ITEMS,
    MAX_REF_SCAN_VISITS, ObjectKind, PlacementReceipt, PutReceipt, RefBackendCapabilities,
    RefCasOutcome, RefName, RefScanEntry, RefScanPage,
};
pub(crate) use types::{
    content_hasher, decode_digest, encode_hex, ref_name_is_descendant, validate_ref_scan_basis,
};
pub use write_back::{
    WriteBackRetentionAdmin, WriteBackRetentionFence, WriteBackRetentionGeneration,
    WriteBackRetentionRoot, WriteBackRetentionSummary,
};

#[cfg(test)]
mod tests;

/// Streaming immutable logical-object backend.
pub trait ImmutableBlobBackend: Send + Sync {
    /// Returns the stable operational backend name.
    fn name(&self) -> &str;

    /// Returns capabilities available through this component.
    fn capabilities(&self) -> BackendCapabilities;

    /// Returns whether an authenticated logical object is present.
    ///
    /// # Errors
    ///
    /// Returns a backend error when presence cannot be distinguished safely.
    fn contains(&self, id: ContentId) -> Result<bool, StoreError>;

    /// Returns a handle that authenticates a complete object or bounded range.
    ///
    /// Authentication may complete only when a stream opened from the handle
    /// reaches EOF. A caller must use a complete-read helper or drain the stream
    /// and observe its final result before trusting the bytes.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::NotFound`] for absence, [`StoreError::Corrupt`] for
    /// failed authentication, [`StoreError::InvalidRange`] for an invalid range,
    /// or another backend failure.
    fn read(&self, id: ContentId, range: Option<ByteRange>) -> Result<BlobHandle, StoreError>;

    /// Idempotently places canonical bytes under their expected logical ID.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Corrupt`] when the source does not authenticate as
    /// `id`, or another backend failure when placement cannot complete.
    fn put_if_absent(&self, id: ContentId, source: &BlobHandle) -> Result<PutReceipt, StoreError>;

    /// Places an ordered batch of immutable objects and returns one receipt per input.
    ///
    /// Backends may commit the set together when they can preserve the same
    /// authentication and durable-receipt guarantees as individual puts.
    /// The default preserves ordinary per-object publication semantics.
    ///
    /// # Errors
    ///
    /// Returns a store error if any source fails authentication or placement.
    /// Objects published before an error may remain unreferenced.
    fn put_many_if_absent(
        &self,
        objects: &[(ContentId, BlobHandle)],
    ) -> Result<Vec<PutReceipt>, StoreError> {
        objects
            .iter()
            .map(|(id, source)| self.put_if_absent(*id, source))
            .collect()
    }

    /// Publishes authenticated bytes through an admitted physical repair capability.
    ///
    /// The default uses ordinary conditional publication. Backends whose
    /// observational graph mode suppresses logical writes may override this
    /// method for the separately fenced physical repair capability. Such an
    /// override must recheck `expected_generation` while holding its mutation
    /// fence through publication.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Corrupt`] when the source does not authenticate as
    /// `id`, or another backend failure when fenced placement cannot complete.
    fn repair_put_if_absent(
        &self,
        _authority: &PhysicalRepairAuthority,
        id: ContentId,
        source: &BlobHandle,
        _expected_generation: InventoryGeneration,
    ) -> Result<PutReceipt, StoreError> {
        self.put_if_absent(id, source)
    }
}

impl<T: ImmutableBlobBackend + ?Sized> ImmutableBlobBackend for Arc<T> {
    fn name(&self) -> &str {
        (**self).name()
    }

    fn capabilities(&self) -> BackendCapabilities {
        (**self).capabilities()
    }

    fn contains(&self, id: ContentId) -> Result<bool, StoreError> {
        (**self).contains(id)
    }

    fn read(&self, id: ContentId, range: Option<ByteRange>) -> Result<BlobHandle, StoreError> {
        (**self).read(id, range)
    }

    fn put_if_absent(&self, id: ContentId, source: &BlobHandle) -> Result<PutReceipt, StoreError> {
        (**self).put_if_absent(id, source)
    }

    fn put_many_if_absent(
        &self,
        objects: &[(ContentId, BlobHandle)],
    ) -> Result<Vec<PutReceipt>, StoreError> {
        (**self).put_many_if_absent(objects)
    }

    fn repair_put_if_absent(
        &self,
        authority: &PhysicalRepairAuthority,
        id: ContentId,
        source: &BlobHandle,
        expected_generation: InventoryGeneration,
    ) -> Result<PutReceipt, StoreError> {
        (**self).repair_put_if_absent(authority, id, source, expected_generation)
    }
}

/// Unforgeable authority for graph-owned physical repair publication.
///
/// Only the graph's physical administration surface can construct this
/// authority. Its presence prevents callers from invoking a backend's
/// maintenance publication hook outside graph admission and fencing.
#[doc(hidden)]
pub struct PhysicalRepairAuthority {
    _private: (),
}

impl PhysicalRepairAuthority {
    pub(crate) const fn new() -> Self {
        Self { _private: () }
    }
}

/// Authoritative mutable-reference backend.
pub trait MutableRefBackend: Send + Sync {
    /// Returns capabilities enforced for every successful ref operation.
    fn capabilities(&self) -> RefBackendCapabilities;

    /// Acquires shared authority for one children-before-ref publication.
    ///
    /// The returned guard must remain live from before the transaction's first
    /// immutable child write until its final authoritative ref comparison.
    /// Administrative ref inventory acquires the exclusive side of the same
    /// lifecycle fence.
    ///
    /// # Errors
    ///
    /// Returns a backend error when the publication lifecycle cannot be fenced.
    fn acquire_publication_guard(&self) -> Result<Box<dyn RefPublicationGuard + '_>, StoreError>;

    /// Reads one named ref.
    ///
    /// # Errors
    ///
    /// Returns a backend or record-validation error.
    fn read_ref(&self, name: &RefName) -> Result<Option<ContentId>, StoreError>;

    /// Returns one stable ordered page of descendants below `namespace`.
    ///
    /// The exclusive cursor, when present, must itself be a descendant of the
    /// namespace. Implementations hold the same namespace fence used by
    /// conditional replacement for the complete scan, inspect no more than
    /// [`MAX_REF_SCAN_VISITS`] entries, and return no more than
    /// [`MAX_REF_SCAN_PAGE_ITEMS`] bindings.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] for an invalid cursor or limit, excessive scan
    /// work, malformed namespace state, or backend failure.
    fn scan_refs(
        &self,
        namespace: &RefName,
        after: Option<&RefName>,
        limit: usize,
    ) -> Result<RefScanPage, StoreError>;

    /// Conditionally replaces one named ref.
    ///
    /// # Errors
    ///
    /// Returns a backend or record-validation error. A stale expected value is
    /// reported as [`RefCasOutcome::Conflict`], not an error.
    fn compare_exchange(
        &self,
        name: &RefName,
        expected: Option<ContentId>,
        next: ContentId,
    ) -> Result<RefCasOutcome, StoreError>;
}

/// Reads bytes from `file` at `offset`, retrying on `EINTR`.
pub(crate) fn read_at_retry(file: &File, output: &mut [u8], offset: u64) -> io::Result<usize> {
    loop {
        match file.read_at(output, offset) {
            Err(source) if source.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}
