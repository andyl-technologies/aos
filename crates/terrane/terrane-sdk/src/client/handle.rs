//! Capability-generic [`TerraneClient<M>`] and [`DomainClient<M>`] handles.
//!
//! All read operations are implemented **once** on `impl<M: AccessMode>` so
//! read-only and read-write clients share identical behavior. Mutating
//! operations (`begin_write`, `publish_wal`, `endorse`, `recall`,
//! `recall_global`) exist **exclusively** on `TerraneClient<ReadWrite>` and
//! `DomainClient<ReadWrite>`, enforcing read-only isolation at compile time.
//!
//! # Compile-time read-only enforcement
//!
//! Attempting to call any mutating operation on a [`ReadOnlyClient`] or
//! [`ReadOnlyDomainClient`] is a compile error:
//!
//! ```compile_fail
//! use terrane_sdk::{Domain, ReadOnlyClient};
//!
//! fn try_write(client: &ReadOnlyClient) {
//!     let _ = client.begin_write(&Domain::public());
//! }
//! ```
//!
//! ```compile_fail
//! use terrane_sdk::ReadOnlyDomainClient;
//!
//! fn try_domain_write(domain_client: &ReadOnlyDomainClient) {
//!     let _ = domain_client.begin_write();
//! }
//! ```

use std::fmt;
use std::marker::PhantomData;
use std::sync::Arc;

use crate::client::mode::{AccessMode, ReadOnly, ReadWrite};
use crate::client::transport::{
    CatalogEntry, CatalogScanPage, CatalogVariant, ManifestSummary, ReadTransport, SealedDelta,
    StoreInfo, WalEntrySpec, WalPublishReceipt, WriteTransport,
};
use crate::client::writer::WriteSession;
use crate::error::{Error, ErrorKind, Result};
use crate::io::{BlobChunk, BlobReader};
use crate::types::ids::{BlobId, ObjectDigest, ObjectKind};
use crate::types::naming::{Domain, Namespace, WriterId};
use crate::types::provenance::{AdminCapability, RecallRequest, Selector, SignedEndorsement};

/// Convenience alias for a read-only Terrane client handle.
pub type ReadOnlyClient = TerraneClient<ReadOnly>;

/// Convenience alias for a read-write Terrane client handle.
pub type Client = TerraneClient<ReadWrite>;

/// Convenience alias for a read-only domain-scoped client handle.
pub type ReadOnlyDomainClient = DomainClient<ReadOnly>;

/// Convenience alias for a read-write domain-scoped client handle.
pub type ReadWriteDomainClient = DomainClient<ReadWrite>;

struct ClientInner {
    read: Arc<dyn ReadTransport>,
    write: Option<Arc<dyn WriteTransport>>,
}

/// Capability-parameterized Terrane client handle (`Clone + Send + Sync + 'static`).
///
/// Construct via [`crate::ClientBuilder::connect`] for [`Client`]
/// (`TerraneClient<ReadWrite>`) or [`crate::ClientBuilder::connect_read_only`]
/// for [`ReadOnlyClient`] (`TerraneClient<ReadOnly>`).
pub struct TerraneClient<M: AccessMode = ReadWrite> {
    inner: Arc<ClientInner>,
    _mode: PhantomData<M>,
}

impl<M: AccessMode> Clone for TerraneClient<M> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            _mode: PhantomData,
        }
    }
}

impl<M: AccessMode> fmt::Debug for TerraneClient<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TerraneClient")
            .field("read_write", &M::IS_READ_WRITE)
            .finish()
    }
}

impl TerraneClient<ReadOnly> {
    pub(crate) fn new_read_only(read: Arc<dyn ReadTransport>) -> Self {
        Self {
            inner: Arc::new(ClientInner { read, write: None }),
            _mode: PhantomData,
        }
    }
}

impl TerraneClient<ReadWrite> {
    pub(crate) fn new_read_write(
        read: Arc<dyn ReadTransport>,
        write: Arc<dyn WriteTransport>,
    ) -> Self {
        Self {
            inner: Arc::new(ClientInner {
                read,
                write: Some(write),
            }),
            _mode: PhantomData,
        }
    }
}

impl<M: AccessMode> TerraneClient<M> {
    #[allow(dead_code)]
    pub(crate) fn read_transport(&self) -> &Arc<dyn ReadTransport> {
        &self.inner.read
    }

    /// Returns a handle scoped to `domain`, inheriting this client's
    /// compile-time [`AccessMode`].
    #[must_use]
    pub fn domain(&self, domain: Domain) -> DomainClient<M> {
        DomainClient {
            client: self.clone(),
            domain,
        }
    }

    /// Shorthand for `self.domain(Domain::public())`.
    #[must_use]
    pub fn public(&self) -> DomainClient<M> {
        self.domain(Domain::public())
    }

    /// Downgrades this client to a [`ReadOnlyClient`] with zero I/O or
    /// allocation, dropping access to any write transport.
    #[must_use]
    pub fn read_only(&self) -> ReadOnlyClient {
        TerraneClient::new_read_only(Arc::clone(&self.inner.read))
    }

    /// Fetches the store's `STORE` descriptor metadata (`store_uuid`,
    /// `catalog_id`, and observed `store_now`).
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on transport, missing descriptor, or catalog-ID pin mismatch.
    pub async fn store_info(&self) -> Result<StoreInfo> {
        self.inner.read.store_info().await
    }

    /// Fetches the latest verified L1 [`ManifestSummary`] for `domain`, if the
    /// domain has been compacted at least once.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on transport, freshness, or cryptographic verification failure.
    pub async fn manifest_summary(
        &self,
        domain: &Domain,
        selector: Option<&Selector>,
    ) -> Result<Option<ManifestSummary>> {
        self.inner.read.manifest_summary(domain, selector).await
    }

    /// Fetches and cryptographically verifies a single object `(kind, id)` in
    /// `domain`, returning `Ok(None)` when absent.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on transport, framing, decompression, or digest verification failure.
    pub async fn get_object(
        &self,
        domain: &Domain,
        kind: ObjectKind,
        id: ObjectDigest,
    ) -> Result<Option<BlobChunk>> {
        self.inner.read.get_object(domain, kind, id).await
    }

    /// Batch-checks whether each `(kind, id)` is currently resolvable in
    /// `domain`, returning one boolean per input item in matching order.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on transport or index verification failure.
    pub async fn has_objects(
        &self,
        domain: &Domain,
        items: &[(ObjectKind, ObjectDigest)],
    ) -> Result<Vec<bool>> {
        self.inner.read.has_objects(domain, items).await
    }

    /// Opens a verified streaming [`BlobReader`] for `id` in `domain`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] if the blob or manifest is absent, or
    /// another [`Error`] on transport or integrity failure.
    pub async fn open_blob(&self, domain: &Domain, id: BlobId) -> Result<BlobReader> {
        self.inner.read.open_blob(domain, id).await
    }

    /// Opens a verified streaming [`BlobReader`] covering the inclusive byte
    /// range `[start, end_inclusive]` of `id` in `domain`, fetching only
    /// overlapping chunks.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `start > end_inclusive` or the
    /// range exceeds the blob's length, [`ErrorKind::NotFound`] if absent, or
    /// another [`Error`] on transport or integrity failure.
    pub async fn open_blob_range(
        &self,
        domain: &Domain,
        id: BlobId,
        start: u64,
        end_inclusive: u64,
    ) -> Result<BlobReader> {
        self.inner
            .read
            .open_blob_range(domain, id, start, end_inclusive)
            .await
    }

    /// Streams and verifies `id` into memory provided its total byte size does
    /// not exceed `max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::TooLarge`] if the blob exceeds `max_bytes`,
    /// [`ErrorKind::NotFound`] if absent, or another [`Error`] on transport or
    /// integrity failure.
    pub async fn read_blob_bytes(
        &self,
        domain: &Domain,
        id: BlobId,
        max_bytes: usize,
    ) -> Result<Vec<u8>> {
        self.open_blob(domain, id)
            .await?
            .read_bytes(max_bytes)
            .await
    }

    /// Looks up the single winning catalog variant for `(namespace, key)` in
    /// `domain` under `selector` (or the client's default selector when `None`).
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on transport, freshness, or verification failure.
    pub async fn catalog_get(
        &self,
        domain: &Domain,
        namespace: &Namespace,
        key: &[u8],
        selector: Option<&Selector>,
    ) -> Result<Option<CatalogEntry>> {
        self.inner
            .read
            .catalog_get(domain, namespace, key, selector)
            .await
    }

    /// Looks up all tier-admitted, non-recalled variants for `(namespace, key)`
    /// in `domain` (matching gateway `?all=1` semantics).
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on transport, freshness, or verification failure.
    pub async fn catalog_get_all(
        &self,
        domain: &Domain,
        namespace: &Namespace,
        key: &[u8],
        selector: Option<&Selector>,
    ) -> Result<Vec<CatalogVariant>> {
        self.inner
            .read
            .catalog_get_all(domain, namespace, key, selector)
            .await
    }

    /// Performs one keyset-paginated ascending prefix scan page over
    /// `(namespace, prefix)` starting strictly after `after` (when `Some`).
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on transport, freshness, or verification failure.
    pub async fn catalog_scan_page(
        &self,
        domain: &Domain,
        namespace: &Namespace,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
        selector: Option<&Selector>,
    ) -> Result<CatalogScanPage> {
        self.inner
            .read
            .catalog_scan_page(domain, namespace, prefix, after, limit, selector)
            .await
    }

    /// Reads an immutable WAL segment `(writer, seq)` directly from `domain`
    /// on direct-store and hybrid transports, returning `Ok(None)` when absent.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] on gateway-only transports, or
    /// another [`Error`] on underlying store failure.
    pub async fn read_wal(
        &self,
        domain: &Domain,
        writer: &WriterId,
        seq: u64,
    ) -> Result<Option<BlobChunk>> {
        self.inner.read.read_wal(domain, writer, seq).await
    }

    /// Lists canonical L1 catalog manifest object keys for `domain` directly
    /// from the backing store on direct-store and hybrid transports.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] on gateway-only transports, or
    /// another [`Error`] on underlying store failure.
    pub async fn list_catalog_manifests(&self, domain: &Domain) -> Result<Vec<String>> {
        self.inner.read.list_catalog_manifests(domain).await
    }
}

impl TerraneClient<ReadWrite> {
    pub(crate) fn write_transport(&self, op: &'static str) -> Result<&Arc<dyn WriteTransport>> {
        self.inner.write.as_ref().ok_or_else(|| {
            Error::new(
                ErrorKind::ReadOnly,
                "client does not hold an active write transport",
            )
            .with_operation(op)
        })
    }

    /// Starts a new streaming [`WriteSession`] uploading deduplicated WAL delta
    /// packs into `domain`.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if writer identity selection or session initialization fails.
    pub fn begin_write(&self, domain: &Domain) -> Result<WriteSession> {
        let wt = self.write_transport("begin_write")?;
        let (writer_id, backend) = wt.begin_write(domain)?;
        Ok(WriteSession::new(
            domain.clone(),
            writer_id,
            backend,
            Arc::clone(wt),
        ))
    }

    /// Starts a new streaming [`WriteSession`] targeting an explicit [`WriterId`]
    /// authorized by this client's credentials or [`crate::WriteCapability`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if `writer_id` is not authorized by
    /// the client's write capability or conflicts with a token-bound `writer_id`
    /// claim, or another [`Error`] if session initialization fails.
    pub fn begin_write_as(&self, domain: &Domain, writer_id: WriterId) -> Result<WriteSession> {
        let wt = self.write_transport("begin_write_as")?;
        let (writer_id, backend) = wt.begin_write_as(domain, writer_id)?;
        Ok(WriteSession::new(
            domain.clone(),
            writer_id,
            backend,
            Arc::clone(wt),
        ))
    }

    /// Appends a signed sequential WAL segment binding `entries` and the
    /// uploaded delta packs in `delta`.
    ///
    /// On contested CAS slots, retries automatically while preserving
    /// `delta.packs` unchanged. On ambiguous gateway transport/5xx failures,
    /// fails closed with [`ErrorKind::UncertainCommit`] and
    /// [`crate::RetryAdvice::RereadBeforeRetry`].
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on invalid inputs, CAS exhaustion, uncertain commit,
    /// authorization failure, or transport error.
    pub async fn publish_wal(
        &self,
        domain: &Domain,
        delta: &SealedDelta,
        entries: &[WalEntrySpec],
    ) -> Result<WalPublishReceipt> {
        self.write_transport("publish_wal")?
            .publish_wal(domain, delta, entries)
            .await
    }

    /// Submits a signed positive provenance endorsement into `domain`,
    /// returning the observed store clock in Unix seconds.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on domain mismatch, authorization failure, or transport error.
    pub async fn endorse(&self, domain: &Domain, endorsement: &SignedEndorsement) -> Result<u64> {
        self.write_transport("endorse")?
            .endorse(domain, endorsement)
            .await
    }

    /// Submits a permanent domain-scoped recall into `domain`, explicitly gated
    /// on an [`AdminCapability`].
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on authorization failure or transport error.
    pub async fn recall(
        &self,
        domain: &Domain,
        admin: &AdminCapability,
        recall: &RecallRequest,
    ) -> Result<u64> {
        self.write_transport("recall")?
            .recall(domain, admin, recall)
            .await
    }

    /// Submits a store-wide permanent global recall, explicitly gated on an
    /// [`AdminCapability`].
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on authorization failure or transport error.
    pub async fn recall_global(
        &self,
        admin: &AdminCapability,
        recall: &RecallRequest,
    ) -> Result<u64> {
        self.write_transport("recall_global")?
            .recall_global(admin, recall)
            .await
    }
}

/// Domain-scoped Terrane client handle (`Clone + Send + Sync + 'static`).
pub struct DomainClient<M: AccessMode = ReadWrite> {
    client: TerraneClient<M>,
    domain: Domain,
}

impl<M: AccessMode> Clone for DomainClient<M> {
    fn clone(&self) -> Self {
        Self {
            client: self.client.clone(),
            domain: self.domain.clone(),
        }
    }
}

impl<M: AccessMode> fmt::Debug for DomainClient<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomainClient")
            .field("domain", &self.domain)
            .field("read_write", &M::IS_READ_WRITE)
            .finish()
    }
}

impl<M: AccessMode> DomainClient<M> {
    /// Returns the disclosure [`Domain`] bound to this handle.
    #[must_use]
    pub const fn domain(&self) -> &Domain {
        &self.domain
    }

    /// Returns a shared reference to the parent [`TerraneClient<M>`].
    #[must_use]
    pub const fn client(&self) -> &TerraneClient<M> {
        &self.client
    }

    /// Downgrades this domain handle to a [`ReadOnlyDomainClient`].
    #[must_use]
    pub fn read_only(&self) -> ReadOnlyDomainClient {
        self.client.read_only().domain(self.domain.clone())
    }

    /// Fetches the store's `STORE` descriptor metadata.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on transport, missing descriptor, or catalog-ID pin mismatch.
    pub async fn store_info(&self) -> Result<StoreInfo> {
        self.client.store_info().await
    }

    /// Fetches the latest verified L1 [`ManifestSummary`] for this domain.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on transport, freshness, or verification failure.
    pub async fn manifest_summary(
        &self,
        selector: Option<&Selector>,
    ) -> Result<Option<ManifestSummary>> {
        self.client.manifest_summary(&self.domain, selector).await
    }

    /// Fetches and verifies a single object `(kind, id)` in this domain.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on transport, framing, decompression, or digest failure.
    pub async fn get_object(
        &self,
        kind: ObjectKind,
        id: ObjectDigest,
    ) -> Result<Option<BlobChunk>> {
        self.client.get_object(&self.domain, kind, id).await
    }

    /// Batch-checks resolvability of `items` in this domain.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on transport or verification failure.
    pub async fn has_objects(&self, items: &[(ObjectKind, ObjectDigest)]) -> Result<Vec<bool>> {
        self.client.has_objects(&self.domain, items).await
    }

    /// Opens a verified streaming [`BlobReader`] for `id` in this domain.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] if absent, or another [`Error`] on failure.
    pub async fn open_blob(&self, id: BlobId) -> Result<BlobReader> {
        self.client.open_blob(&self.domain, id).await
    }

    /// Opens a verified streaming [`BlobReader`] covering `[start, end_inclusive]`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] on invalid/out-of-bounds range,
    /// [`ErrorKind::NotFound`] if absent, or another [`Error`] on failure.
    pub async fn open_blob_range(
        &self,
        id: BlobId,
        start: u64,
        end_inclusive: u64,
    ) -> Result<BlobReader> {
        self.client
            .open_blob_range(&self.domain, id, start, end_inclusive)
            .await
    }

    /// Reads and verifies `id` into memory up to `max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::TooLarge`] if `id` exceeds `max_bytes`, or another
    /// [`Error`] on failure.
    pub async fn read_blob_bytes(&self, id: BlobId, max_bytes: usize) -> Result<Vec<u8>> {
        self.client
            .read_blob_bytes(&self.domain, id, max_bytes)
            .await
    }

    /// Looks up the winning catalog entry for `(namespace, key)` in this domain.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on transport, freshness, or verification failure.
    pub async fn catalog_get(
        &self,
        namespace: &Namespace,
        key: &[u8],
        selector: Option<&Selector>,
    ) -> Result<Option<CatalogEntry>> {
        self.client
            .catalog_get(&self.domain, namespace, key, selector)
            .await
    }

    /// Looks up all tier-admitted non-recalled variants for `(namespace, key)`.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on transport, freshness, or verification failure.
    pub async fn catalog_get_all(
        &self,
        namespace: &Namespace,
        key: &[u8],
        selector: Option<&Selector>,
    ) -> Result<Vec<CatalogVariant>> {
        self.client
            .catalog_get_all(&self.domain, namespace, key, selector)
            .await
    }

    /// Performs one keyset-paginated prefix scan page in this domain.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on transport, freshness, or verification failure.
    pub async fn catalog_scan_page(
        &self,
        namespace: &Namespace,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
        selector: Option<&Selector>,
    ) -> Result<CatalogScanPage> {
        self.client
            .catalog_scan_page(&self.domain, namespace, prefix, after, limit, selector)
            .await
    }

    /// Reads an immutable WAL segment `(writer, seq)` directly from this domain
    /// on direct-store and hybrid transports, returning `Ok(None)` when absent.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] on gateway-only transports, or
    /// another [`Error`] on underlying store failure.
    pub async fn read_wal(&self, writer: &WriterId, seq: u64) -> Result<Option<BlobChunk>> {
        self.client.read_wal(&self.domain, writer, seq).await
    }

    /// Lists canonical L1 catalog manifest object keys in this domain directly
    /// from the backing store on direct-store and hybrid transports.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] on gateway-only transports, or
    /// another [`Error`] on underlying store failure.
    pub async fn list_catalog_manifests(&self) -> Result<Vec<String>> {
        self.client.list_catalog_manifests(&self.domain).await
    }
}

impl DomainClient<ReadWrite> {
    /// Starts a new streaming [`WriteSession`] in this domain.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if writer setup fails.
    pub fn begin_write(&self) -> Result<WriteSession> {
        self.client.begin_write(&self.domain)
    }

    /// Starts a new streaming [`WriteSession`] in this domain targeting an
    /// explicit authorized [`WriterId`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if `writer_id` is not authorized by
    /// this client's write capability or token claims, or another [`Error`] if
    /// session initialization fails.
    pub fn begin_write_as(&self, writer_id: WriterId) -> Result<WriteSession> {
        self.client.begin_write_as(&self.domain, writer_id)
    }

    /// Publishes a signed WAL segment referencing `delta` and `entries` into this domain.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on validation, CAS exhaustion, uncertain commit, or transport failure.
    pub async fn publish_wal(
        &self,
        delta: &SealedDelta,
        entries: &[WalEntrySpec],
    ) -> Result<WalPublishReceipt> {
        self.client.publish_wal(&self.domain, delta, entries).await
    }

    /// Submits a signed positive endorsement into this domain.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on domain mismatch, authorization failure, or transport error.
    pub async fn endorse(&self, endorsement: &SignedEndorsement) -> Result<u64> {
        self.client.endorse(&self.domain, endorsement).await
    }

    /// Submits a permanent domain-scoped recall into this domain (gated on [`AdminCapability`]).
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on authorization failure or transport error.
    pub async fn recall(&self, admin: &AdminCapability, recall: &RecallRequest) -> Result<u64> {
        self.client.recall(&self.domain, admin, recall).await
    }

    /// Submits a store-wide permanent global recall (gated on [`AdminCapability`]).
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on authorization failure or transport error.
    pub async fn recall_global(
        &self,
        admin: &AdminCapability,
        recall: &RecallRequest,
    ) -> Result<u64> {
        self.client.recall_global(admin, recall).await
    }
}
