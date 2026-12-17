//! Typed catalog surface facades: [`CustomCache`] (`TRNCACHE1` v1) plus
//! built-in [`nix`], [`reapi`], [`oci`], and [`actions`] helpers.
//!
//! [`CustomCache`] gives applications first-class streaming read/write access
//! to custom catalog namespaces (validated via [`CacheNamespace`] so they can
//! never collide with built-in Terrane protocol namespaces) with exact quota
//! size tracking, eviction priority, opaque user metadata (`<= 64 KiB`), and
//! live cross-entry protection references (`verify_refs_exist` default `true`).

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
use std::collections::BTreeSet;
use std::fmt;

use terrane_surfaces::{
    GenericCacheMeta, GenericCacheMetaError, MAX_GENERIC_REFS, MAX_GENERIC_USER_METADATA_BYTES,
};
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
use tokio::io::AsyncRead;

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
use crate::client::{
    AccessMode, CatalogEntry, DomainClient, ReadOnlyDomainClient, ReadWrite, WalEntrySpec,
    WalPublishReceipt,
};
use crate::error::{Error, ErrorKind, Result};
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
use crate::io::BlobReader;
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
use crate::types::ids::{BlobId, ObjectDigest};
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
use crate::types::naming::CacheNamespace;
use crate::types::naming::Namespace;
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
use crate::types::provenance::Selector;

pub mod actions;
pub mod nix;
pub mod oci;
pub mod reapi;

/// Maximum opaque `user_metadata` length accepted by [`CustomCache`] (`64 KiB`).
pub const MAX_CUSTOM_USER_METADATA_BYTES: usize = MAX_GENERIC_USER_METADATA_BYTES;

/// Maximum number of cross-entry protection references accepted per
/// [`CustomCache`] entry (`4_096`).
pub const MAX_CUSTOM_CACHE_REFS: usize = MAX_GENERIC_REFS;

/// Cross-entry catalog reference `(namespace, key)` protected from compaction
/// eviction while the referencing [`CustomCache`] entry remains live.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct CacheKeyRef {
    /// Target catalog namespace.
    pub namespace: Namespace,
    /// Target non-empty key bytes inside `namespace`.
    pub key: Vec<u8>,
}

impl CacheKeyRef {
    /// Constructs a validated [`CacheKeyRef`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `key` is empty.
    pub fn new(namespace: Namespace, key: impl Into<Vec<u8>>) -> Result<Self> {
        let key = key.into();
        if key.is_empty() {
            return Err(Error::invalid_input(
                "CacheKeyRef key bytes must be non-empty",
            ));
        }
        Ok(Self { namespace, key })
    }
}

/// Options controlling [`CustomCache::put_stream`] and [`CustomCache::put_bytes`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CachePutOptions {
    /// Cross-entry `(namespace, key)` references protected from eviction while
    /// this entry is live (up to [`MAX_CUSTOM_CACHE_REFS`]).
    pub refs: Vec<CacheKeyRef>,
    /// Eviction retention priority (`0` evicts first, `255` evicts last).
    pub eviction_priority: u8,
    /// Opaque application metadata stored inline (up to [`MAX_CUSTOM_USER_METADATA_BYTES`]).
    pub user_metadata: Vec<u8>,
    /// When `true` (the default), verifies that every referenced `(namespace, key)`
    /// already resolves in this domain before publishing the WAL entry.
    pub verify_refs_exist: bool,
}

impl Default for CachePutOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl CachePutOptions {
    /// Creates default [`CachePutOptions`] (`verify_refs_exist = true`,
    /// `eviction_priority = 0`, empty refs and metadata).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            refs: Vec::new(),
            eviction_priority: 0,
            user_metadata: Vec::new(),
            verify_refs_exist: true,
        }
    }

    /// Appends one cross-entry protection reference.
    #[must_use]
    pub fn with_ref(mut self, key_ref: CacheKeyRef) -> Self {
        self.refs.push(key_ref);
        self
    }

    /// Sets all cross-entry protection references.
    #[must_use]
    pub fn with_refs(mut self, refs: Vec<CacheKeyRef>) -> Self {
        self.refs = refs;
        self
    }

    /// Sets eviction retention priority (`0..=255`, higher evicts later).
    #[must_use]
    pub const fn with_eviction_priority(mut self, priority: u8) -> Self {
        self.eviction_priority = priority;
        self
    }

    /// Attaches opaque caller metadata bytes (`<= 64 KiB`).
    #[must_use]
    pub fn with_user_metadata(mut self, metadata: impl Into<Vec<u8>>) -> Self {
        self.user_metadata = metadata.into();
        self
    }

    /// Configures whether referenced entries must already exist prior to publish.
    #[must_use]
    pub const fn with_verify_refs_exist(mut self, verify: bool) -> Self {
        self.verify_refs_exist = verify;
        self
    }
}

/// Receipt returned by [`CustomCache::put_stream`] and [`CustomCache::put_bytes`].
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CachePutReceipt {
    /// Stored content blob reference.
    pub blob_id: BlobId,
    /// Exact logical uncompressed payload byte length.
    pub size_bytes: u64,
    /// Underlying WAL segment publication receipt.
    pub wal: WalPublishReceipt,
}

/// Decoded `TRNCACHE1` custom-cache entry returned by [`CustomCache::get`] and
/// [`CustomCache::scan_page`].
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
#[derive(Clone)]
pub struct CacheEntry {
    key: Vec<u8>,
    variant_id: ObjectDigest,
    content_id: ObjectDigest,
    blob_id: BlobId,
    size: u64,
    eviction_priority: u8,
    refs: Vec<CacheKeyRef>,
    user_metadata: Vec<u8>,
    domain: ReadOnlyDomainClient,
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
impl CacheEntry {
    fn from_catalog_entry(entry: CatalogEntry, domain: ReadOnlyDomainClient) -> Result<Self> {
        let meta = GenericCacheMeta::decode(&entry.metadata).map_err(map_generic_meta_error)?;
        let mut refs = Vec::with_capacity(meta.refs.len());
        for (ns_bytes, key_bytes) in meta.refs {
            let ns_str = std::str::from_utf8(&ns_bytes).map_err(|_| {
                Error::new(
                    ErrorKind::IntegrityViolation,
                    "TRNCACHE1 reference namespace is not valid UTF-8",
                )
                .with_operation("custom_cache_decode")
            })?;
            let ns = Namespace::parse(ns_str)?;
            refs.push(CacheKeyRef::new(ns, key_bytes)?);
        }

        Ok(Self {
            key: entry.key,
            variant_id: entry.variant_id,
            content_id: entry.content_id,
            blob_id: BlobId::from_core(meta.content_ref),
            size: meta.payload_size_bytes,
            eviction_priority: meta.eviction_priority,
            refs,
            user_metadata: meta.user_metadata,
            domain,
        })
    }

    /// Returns the namespace-scoped entry key bytes.
    #[must_use]
    pub fn key(&self) -> &[u8] {
        &self.key
    }

    /// Returns the deterministic catalog variant identifier.
    #[must_use]
    pub const fn variant_id(&self) -> ObjectDigest {
        self.variant_id
    }

    /// Returns the catalog content digest.
    #[must_use]
    pub const fn content_id(&self) -> ObjectDigest {
        self.content_id
    }

    /// Returns the opaque [`BlobId`] storing this entry's payload.
    #[must_use]
    pub const fn blob_id(&self) -> BlobId {
        self.blob_id
    }

    /// Returns the exact logical uncompressed payload size in bytes.
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// Returns the entry's eviction retention priority (`0..=255`).
    #[must_use]
    pub const fn eviction_priority(&self) -> u8 {
        self.eviction_priority
    }

    /// Returns the canonical sorted cross-entry protection references.
    #[must_use]
    pub fn refs(&self) -> &[CacheKeyRef] {
        &self.refs
    }

    /// Returns the opaque caller metadata bytes attached to this entry.
    #[must_use]
    pub fn user_metadata(&self) -> &[u8] {
        &self.user_metadata
    }

    /// Opens a verified streaming [`BlobReader`] for this entry's payload.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if the blob is absent or fails verification.
    pub async fn open_stream(&self) -> Result<BlobReader> {
        self.domain.open_blob(self.blob_id).await
    }

    /// Reads this entry's payload into memory provided it does not exceed
    /// `max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::TooLarge`] if the payload exceeds `max_bytes`, or
    /// another [`Error`] on transport or integrity failure.
    pub async fn read_bytes(&self, max_bytes: usize) -> Result<Vec<u8>> {
        self.domain.read_blob_bytes(self.blob_id, max_bytes).await
    }
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
impl fmt::Debug for CacheEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CacheEntry")
            .field("key_len", &self.key.len())
            .field("blob_id", &self.blob_id)
            .field("size", &self.size)
            .field("eviction_priority", &self.eviction_priority)
            .field("refs", &self.refs.len())
            .field("user_metadata_len", &self.user_metadata.len())
            .finish()
    }
}

/// One keyset-paginated page returned by [`CustomCache::scan_page`].
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CacheScanPage {
    /// Decoded `TRNCACHE1` entries in ascending key order.
    pub entries: Vec<CacheEntry>,
    /// Exclusive continuation cursor to pass as `after` for the next page.
    pub next_after: Option<Vec<u8>>,
}

/// Capability-parameterized custom application cache scoped to one validated
/// [`CacheNamespace`] inside a disclosure domain.
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
pub struct CustomCache<M: AccessMode = ReadWrite> {
    domain: DomainClient<M>,
    namespace: CacheNamespace,
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
impl<M: AccessMode> Clone for CustomCache<M> {
    fn clone(&self) -> Self {
        Self {
            domain: self.domain.clone(),
            namespace: self.namespace.clone(),
        }
    }
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
impl<M: AccessMode> fmt::Debug for CustomCache<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomCache")
            .field("domain", self.domain.domain())
            .field("namespace", &self.namespace)
            .finish()
    }
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
impl<M: AccessMode> DomainClient<M> {
    /// Returns a [`CustomCache`] handle scoped to `namespace` within this
    /// domain, inheriting this client's compile-time [`AccessMode`].
    #[must_use]
    pub fn cache(&self, namespace: CacheNamespace) -> CustomCache<M> {
        CustomCache {
            domain: self.clone(),
            namespace,
        }
    }
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
impl<M: AccessMode> CustomCache<M> {
    /// Returns the custom [`CacheNamespace`] bound to this handle.
    #[must_use]
    pub const fn namespace(&self) -> &CacheNamespace {
        &self.namespace
    }

    /// Looks up the winning live `TRNCACHE1` entry for `key`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `key` is empty,
    /// [`ErrorKind::IntegrityViolation`] if the stored metadata is not valid
    /// `TRNCACHE1`, or another [`Error`] on transport/freshness failure.
    pub async fn get(&self, key: &[u8], selector: Option<&Selector>) -> Result<Option<CacheEntry>> {
        if key.is_empty() {
            return Err(Error::invalid_input("custom cache key must be non-empty")
                .with_operation("custom_cache_get"));
        }
        let Some(entry) = self
            .domain
            .catalog_get(self.namespace.as_namespace(), key, selector)
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(CacheEntry::from_catalog_entry(
            entry,
            self.domain.read_only(),
        )?))
    }

    /// Performs one keyset-paginated ascending prefix scan over `prefix`,
    /// decoding each winning `TRNCACHE1` entry.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on transport, freshness, or `TRNCACHE1` decode failure.
    pub async fn scan_page(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
        selector: Option<&Selector>,
    ) -> Result<CacheScanPage> {
        let page = self
            .domain
            .catalog_scan_page(
                self.namespace.as_namespace(),
                prefix,
                after,
                limit,
                selector,
            )
            .await?;
        let ro = self.domain.read_only();
        let mut entries = Vec::with_capacity(page.entries.len());
        for raw in page.entries {
            entries.push(CacheEntry::from_catalog_entry(raw, ro.clone())?);
        }
        Ok(CacheScanPage {
            entries,
            next_after: page.next_after,
        })
    }
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
impl CustomCache<ReadWrite> {
    /// Streams `reader` into a deduplicated [`crate::WriteSession`], measures
    /// its exact `payload_size_bytes`, validates `options.refs` (failing closed
    /// with [`ErrorKind::NotFound`] when `options.verify_refs_exist` is `true`
    /// and any referenced entry is absent), encodes `TRNCACHE1` metadata, and
    /// publishes atomically via WAL.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `key` is empty or any reference
    /// is empty, [`ErrorKind::TooLarge`] if `user_metadata` exceeds `64 KiB` or
    /// `refs` exceeds `4_096`, [`ErrorKind::NotFound`] if `verify_refs_exist`
    /// finds a missing reference, or another [`Error`] on upload/WAL failure.
    pub async fn put_stream<R>(
        &self,
        key: &[u8],
        reader: R,
        options: CachePutOptions,
    ) -> Result<CachePutReceipt>
    where
        R: AsyncRead + Unpin + Send,
    {
        if key.is_empty() {
            return Err(Error::invalid_input("custom cache key must be non-empty")
                .with_operation("custom_cache_put"));
        }
        if options.user_metadata.len() > MAX_CUSTOM_USER_METADATA_BYTES {
            return Err(Error::new(
                ErrorKind::TooLarge,
                format!(
                    "custom cache user_metadata length {} exceeds limit {MAX_CUSTOM_USER_METADATA_BYTES}",
                    options.user_metadata.len()
                ),
            )
            .with_operation("custom_cache_put"));
        }
        if options.refs.len() > MAX_CUSTOM_CACHE_REFS {
            return Err(Error::new(
                ErrorKind::TooLarge,
                format!(
                    "custom cache ref count {} exceeds limit {MAX_CUSTOM_CACHE_REFS}",
                    options.refs.len()
                ),
            )
            .with_operation("custom_cache_put"));
        }

        // Deduplicate & validate references before streaming payload bytes.
        let mut unique_refs: BTreeSet<(Namespace, Vec<u8>)> = BTreeSet::new();
        for key_ref in options.refs {
            if key_ref.key.is_empty() {
                return Err(
                    Error::invalid_input("custom cache reference key must be non-empty")
                        .with_operation("custom_cache_put"),
                );
            }
            unique_refs.insert((key_ref.namespace, key_ref.key));
        }

        if options.verify_refs_exist {
            for (ref_ns, ref_key) in &unique_refs {
                let exists = self.domain.catalog_get(ref_ns, ref_key, None).await?;
                if exists.is_none() {
                    return Err(Error::new(
                        ErrorKind::NotFound,
                        format!(
                            "referenced cache entry `{ref_ns}/{}` does not exist",
                            String::from_utf8_lossy(ref_key)
                        ),
                    )
                    .with_operation("custom_cache_put")
                    .with_subject(ref_ns.to_string()));
                }
            }
        }

        let mut session = self.domain.begin_write()?;
        let receipt = session.put_stream(reader).await?;
        let delta = session.finish().await?;

        let raw_refs: Vec<(Vec<u8>, Vec<u8>)> = unique_refs
            .into_iter()
            .map(|(ns, k)| (ns.as_bytes().to_vec(), k))
            .collect();
        let meta = GenericCacheMeta {
            content_ref: receipt.blob_id.to_core(),
            payload_size_bytes: receipt.size_bytes,
            eviction_priority: options.eviction_priority,
            refs: raw_refs,
            user_metadata: options.user_metadata,
        };
        let encoded_meta = meta.encode().map_err(map_generic_meta_error)?;

        let entry = WalEntrySpec::live(
            self.namespace.as_namespace().clone(),
            key.to_vec(),
            receipt.blob_id.digest(),
            encoded_meta,
        );
        let wal = self.domain.publish_wal(&delta, &[entry]).await?;

        Ok(CachePutReceipt {
            blob_id: receipt.blob_id,
            size_bytes: receipt.size_bytes,
            wal,
        })
    }

    /// Convenience wrapper over [`Self::put_stream`] for an in-memory payload.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on validation, reference-existence check, upload, or
    /// WAL publication failure.
    pub async fn put_bytes(
        &self,
        key: &[u8],
        bytes: &[u8],
        options: CachePutOptions,
    ) -> Result<CachePutReceipt> {
        self.put_stream(key, std::io::Cursor::new(bytes), options)
            .await
    }

    /// Publishes a deletion tombstone for `key` in this custom cache namespace.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `key` is empty, or another
    /// [`Error`] on WAL publication failure.
    pub async fn delete(&self, key: &[u8]) -> Result<WalPublishReceipt> {
        if key.is_empty() {
            return Err(Error::invalid_input("custom cache key must be non-empty")
                .with_operation("custom_cache_delete"));
        }
        let delta = self.domain.begin_write()?.finish().await?;
        let tomb = WalEntrySpec::tombstone(
            self.namespace.as_namespace().clone(),
            key.to_vec(),
            Vec::new(),
        );
        self.domain.publish_wal(&delta, &[tomb]).await
    }
}

fn map_generic_meta_error(err: GenericCacheMetaError) -> Error {
    let kind = match &err {
        GenericCacheMetaError::TooManyRefs { .. }
        | GenericCacheMetaError::UserMetadataTooLarge { .. } => ErrorKind::TooLarge,
        GenericCacheMetaError::EmptyRefComponent | GenericCacheMetaError::PriorityOutOfRange(_) => {
            ErrorKind::InvalidInput
        }
        GenericCacheMetaError::Cbor(_)
        | GenericCacheMetaError::InvalidLayout(_)
        | GenericCacheMetaError::NonCanonicalRefs => ErrorKind::IntegrityViolation,
    };
    Error::new(kind, err.to_string())
        .with_operation("custom_cache_meta")
        .with_source(err)
}
