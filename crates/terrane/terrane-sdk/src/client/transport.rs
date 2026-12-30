//! Private transport abstractions (`ReadTransport`, `WriteTransport`) and
//! public transport-agnostic DTOs.
//!
//! Completely hides `CatalogClient`, `DemandPackReader`, `HttpGatewayClient`,
//! `ScopedStore`, `StreamingPackWriter`, and `WalPublisher` behind dynamic
//! trait objects so no internal store or HTTP client type ever appears in
//! `terrane-sdk`'s public API.

#[cfg(feature = "gateway")]
use std::collections::{BTreeMap, BTreeSet};
#[cfg(feature = "gateway")]
use std::io::{Read as _, Seek as _, SeekFrom};
#[cfg(feature = "gateway")]
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(feature = "gateway")]
use std::sync::Mutex;
#[cfg(feature = "gateway")]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "gateway")]
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::StreamExt as _;
#[cfg(feature = "gateway")]
use futures_util::stream;
use terrane_catalog::WalEntry;
use terrane_catalog::provenance::{
    Selector as CatalogSelector, Tier as CatalogTier, Variant as CatalogVariantRaw,
};
use terrane_catalog::recall::RecallSet;
use terrane_catalog::wal::EntryKind;
#[cfg(feature = "gateway")]
use terrane_catalog::wal::{
    SegmentHeader, WalSegment, dedup_delta_packs, merkle_root, segment_hash, segment_preimage,
};
use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::chunker::ChunkerProfile;
use terrane_core::content::{CborManifestCodec, ManifestCodec as _};
#[cfg(feature = "gateway")]
use terrane_core::ident::{format_digest, hex_decode, hex_encode, object_id, parse_digest};
use terrane_core::refs::{RefOp, encode_ref_op};
use terrane_format::commit::{
    Ed25519StrictScheme, SignatureScheme as _, StoredCommit, commit_id, encode_commit, sign_commit,
};
use terrane_format::domain::Domain as FormatDomain;
use terrane_format::key_listing::ListPrefix;
use terrane_format::keys::{CatalogKey, StoreKey};
use terrane_format::records::StoreRecord;
use terrane_format::wal_keys::WalKey;
#[cfg(feature = "gateway")]
use terrane_pack::{
    FRAME_HEADER_SIZE, HardenedZstdCodec, PackCodec, PackIndex, ZstdCodec as _, decode_index,
    extract_frame, index_of, max_decompressed,
};
#[cfg(feature = "gateway")]
use terrane_store::{ByteBudgetLru, HttpGatewayClient, WalAppendOutcome, WalPackPutOutcome};
use terrane_store::{
    CatalogClient, Clock, CreateOutcome, DemandPackReader, NonceSource, ObjectExistsCheck,
    ObjectStore, StoreError, StreamingPackWriter, WalPublisher,
};
#[cfg(feature = "gateway")]
use terrane_wire::ByteRange;
#[cfg(feature = "gateway")]
use tokio::sync::OnceCell;

use crate::error::{Error, ErrorKind, Result, RetryAdvice};
use crate::io::{BlobChunk, BlobReader, ChunkStream};
use crate::types::crypto::Credentials;
use crate::types::ids::{BlobId, CatalogId, CommitId, ObjectDigest, ObjectKind, PackId, TreeId};
use crate::types::naming::{Domain, Namespace, RefName, WriterId};
use crate::types::provenance::{
    AdminCapability, RecallRequest, ScopedLabel, Selector, SignedEndorsement, WriteCapability,
};

/// Maximum `202 Pending` retry polls on `PUT /v1/<domain>/wal/<writer>/packs/<id>`.
#[cfg(feature = "gateway")]
const MAX_WAL_PACK_PENDING_POLLS: usize = 8;

/// Store descriptor metadata returned by [`crate::TerraneClient::store_info`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StoreInfo {
    /// 16-byte instance UUID of the physical store.
    pub store_uuid: [u8; 16],
    /// 16-byte logical catalog identity preserved across disaster-recovery restores.
    pub catalog_id: CatalogId,
    /// Observed object-store server clock in Unix seconds.
    pub store_now: u64,
}

/// Summary of the latest verified L1 catalog manifest for a domain.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ManifestSummary {
    /// Compactor fencing epoch of the active L1 manifest.
    pub epoch: u64,
    /// Monotonic sequence number of the active L1 manifest.
    pub seq: u64,
    /// BLAKE3 digest of the authenticated L1 hotcache.
    pub hotcache_digest: ObjectDigest,
    /// Sequence number authenticated by the active signed `Snapshot`.
    pub snapshot_seq: u64,
    /// Verified `Timestamp.issued_at` Unix seconds, if a fresh signed timestamp is present.
    pub timestamp_now: Option<u64>,
}

/// Winning catalog entry returned by point lookup or prefix scan.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CatalogEntry {
    /// Namespace-scoped key bytes.
    pub key: Vec<u8>,
    /// Content-addressed payload digest.
    pub content_id: ObjectDigest,
    /// Deterministic variant identifier.
    pub variant_id: ObjectDigest,
    /// Opaque surface metadata bytes.
    pub metadata: Vec<u8>,
}

/// Lifecycle kind of a catalog WAL or L1 variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[non_exhaustive]
pub enum CatalogVariantKind {
    /// Active live catalog binding.
    Live,
    /// Deletion tombstone.
    Tombstone,
}

impl CatalogVariantKind {
    pub(crate) const fn to_catalog(self) -> EntryKind {
        match self {
            Self::Live => EntryKind::Live,
            Self::Tombstone => EntryKind::Tombstone,
        }
    }

    pub(crate) const fn from_catalog(kind: EntryKind) -> Self {
        match kind {
            EntryKind::Live => Self::Live,
            EntryKind::Tombstone => Self::Tombstone,
        }
    }
}

/// One admitted, non-recalled variant returned by `catalog_get_all`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CatalogVariant {
    /// Deterministic 32-byte variant identifier.
    pub variant_id: ObjectDigest,
    /// Content-addressed payload digest.
    pub content_id: ObjectDigest,
    /// Whether this variant is live or a tombstone.
    pub kind: CatalogVariantKind,
    /// Bounded effective attestation timestamp in Unix seconds.
    pub attested_at: u64,
    /// Surface-specific metadata bytes.
    pub metadata: Vec<u8>,
    /// Effective scoped provenance labels derived for this variant.
    pub labels: Vec<ScopedLabel>,
}

/// One keyset-paginated page returned by `catalog_scan_page`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CatalogScanPage {
    /// Winning catalog entries in ascending key order.
    pub entries: Vec<CatalogEntry>,
    /// Exclusive continuation cursor to pass as `after` for the next page, if more keys remain.
    pub next_after: Option<Vec<u8>>,
}

/// Catalog WAL entry staged for [`crate::TerraneClient::publish_wal`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct WalEntrySpec {
    /// Target catalog namespace.
    pub namespace: Namespace,
    /// Namespace-scoped catalog key bytes.
    pub key: Vec<u8>,
    /// Content-addressed payload digest referenced by this entry.
    pub content_id: ObjectDigest,
    /// Opaque surface metadata bytes.
    pub metadata: Vec<u8>,
    /// Entry kind (`Live` or `Tombstone`).
    pub kind: CatalogVariantKind,
    /// Optional explicit writer attestation timestamp (defaults to client clock).
    pub attested_at: Option<u64>,
}

impl WalEntrySpec {
    /// Creates a new live [`WalEntrySpec`].
    #[must_use]
    pub fn live(
        namespace: Namespace,
        key: impl Into<Vec<u8>>,
        content_id: ObjectDigest,
        metadata: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            namespace,
            key: key.into(),
            content_id,
            metadata: metadata.into(),
            kind: CatalogVariantKind::Live,
            attested_at: None,
        }
    }

    /// Creates a new tombstone [`WalEntrySpec`].
    #[must_use]
    pub fn tombstone(
        namespace: Namespace,
        key: impl Into<Vec<u8>>,
        metadata: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            namespace,
            key: key.into(),
            content_id: ObjectDigest::ZERO,
            metadata: metadata.into(),
            kind: CatalogVariantKind::Tombstone,
            attested_at: None,
        }
    }

    /// Sets an explicit writer attestation Unix timestamp.
    #[must_use]
    pub const fn with_attested_at(mut self, unix_secs: u64) -> Self {
        self.attested_at = Some(unix_secs);
        self
    }

    /// Constructs a canonical `ns = "refs"` WAL entry advancing `ref_name` to
    /// `commit_id` with ancestry `parents`.
    ///
    /// Useful when atomically combining a ref advance with custom namespace
    /// entries (for example, `ns = "jobs"` shard checkpoints) inside a single
    /// [`crate::DomainClient::publish_wal`] call.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Internal`] if encoding the canonical ref operation fails.
    pub fn ref_advance(
        ref_name: &RefName,
        commit_id: CommitId,
        parents: &[CommitId],
    ) -> Result<Self> {
        let op = RefOp::Advance {
            commit_id: commit_id.to_core(),
            parents: parents.iter().copied().map(CommitId::to_core).collect(),
        };
        let meta = encode_ref_op(&op).map_err(|err| {
            Error::new(ErrorKind::Internal, format!("encode ref advance op: {err}"))
                .with_operation("ref_advance")
        })?;
        let refs_ns = Namespace::parse("refs")?;
        Ok(Self::live(
            refs_ns,
            ref_name.as_str().as_bytes().to_vec(),
            ObjectDigest::from_bytes(commit_id.into_bytes()),
            meta,
        ))
    }

    pub(crate) fn to_catalog_entry(&self, default_now: u64) -> Result<WalEntry> {
        if self.key.is_empty() {
            return Err(Error::invalid_input("WAL entry key must be non-empty"));
        }
        Ok(WalEntry {
            ns: self.namespace.as_bytes().to_vec(),
            key: self.key.clone(),
            content_id: self.content_id.to_core(),
            metadata: self.metadata.clone(),
            attested_at: self.attested_at.unwrap_or(default_now),
            kind: self.kind.to_catalog(),
        })
    }
}

/// Receipt returned after streaming or writing a blob into a [`crate::WriteSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct BlobReceipt {
    /// Opaque content reference (`Inline` or `Chunked`) for reading the blob back.
    pub blob_id: BlobId,
    /// Total logical uncompressed byte length written.
    pub size_bytes: u64,
}

/// Reference to one uploaded immutable WAL delta pack.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UploadedPackRef {
    /// Content-addressed pack identifier.
    pub pack_id: PackId,
    /// 16-byte per-upload random nonce.
    pub nonce: [u8; 16],
    /// Encoded `.pack` byte length.
    pub pack_bytes: u64,
}

/// Sealed set of uploaded WAL delta packs produced by [`crate::WriteSession::finish`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SealedDelta {
    /// Disclosure domain into which the delta packs were uploaded.
    pub domain: Domain,
    /// WAL writer identity owning the uploaded delta packs.
    pub writer_id: WriterId,
    /// Uploaded immutable delta pack references to bind into a WAL segment.
    pub packs: Vec<UploadedPackRef>,
}

/// Receipt returned after durably publishing a signed sequential WAL segment.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct WalPublishReceipt {
    /// WAL writer identity whose chain advanced.
    pub writer_id: WriterId,
    /// Assigned 1-based WAL sequence number.
    pub seq: u64,
    /// Content digest (`segment_hash`) of the published WAL segment.
    pub segment_hash: ObjectDigest,
    /// Observed store clock on creation in Unix seconds.
    pub store_now: u64,
    /// Number of CAS retries needed to claim the next sequence slot.
    pub retries: usize,
}

/// Read-consistency policy for [`crate::ClientBuilder::hybrid_zonal`] clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ReadConsistency {
    /// Serve reads directly from the local `ReadOnly` zonal bucket (lowest
    /// latency; subject to zonal replication lag).
    #[default]
    EventualDirect,
    /// Route catalog/metadata reads through the authoritative write gateway for
    /// read-after-write consistency while serving verified immutable objects and
    /// blobs from the local zonal bucket with gateway fallback on miss.
    StrongViaGateway,
}

// ---------------------------------------------------------------------------
// Private transport traits
// ---------------------------------------------------------------------------

#[async_trait]
pub(crate) trait ReadTransport: Send + Sync {
    async fn store_info(&self) -> Result<StoreInfo>;

    async fn manifest_summary(
        &self,
        domain: &Domain,
        selector: Option<&Selector>,
    ) -> Result<Option<ManifestSummary>>;

    async fn get_object(
        &self,
        domain: &Domain,
        kind: ObjectKind,
        id: ObjectDigest,
    ) -> Result<Option<BlobChunk>>;

    async fn has_objects(
        &self,
        domain: &Domain,
        items: &[(ObjectKind, ObjectDigest)],
    ) -> Result<Vec<bool>>;

    async fn open_blob(&self, domain: &Domain, id: BlobId) -> Result<BlobReader>;

    async fn open_blob_range(
        &self,
        domain: &Domain,
        id: BlobId,
        start: u64,
        end_inclusive: u64,
    ) -> Result<BlobReader>;

    async fn catalog_get(
        &self,
        domain: &Domain,
        namespace: &Namespace,
        key: &[u8],
        selector: Option<&Selector>,
    ) -> Result<Option<CatalogEntry>>;

    async fn catalog_get_all(
        &self,
        domain: &Domain,
        namespace: &Namespace,
        key: &[u8],
        selector: Option<&Selector>,
    ) -> Result<Vec<CatalogVariant>>;

    async fn catalog_scan_page(
        &self,
        domain: &Domain,
        namespace: &Namespace,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
        selector: Option<&Selector>,
    ) -> Result<CatalogScanPage>;

    #[allow(dead_code)]
    fn effective_catalog_selector(&self, selector: Option<&Selector>) -> CatalogSelector;

    #[allow(dead_code)]
    async fn load_raw_catalog_variants(
        &self,
        domain: &Domain,
        namespace: &[u8],
        key: &[u8],
        selector: Option<&Selector>,
    ) -> Result<(Vec<CatalogVariantRaw>, RecallSet)>;

    #[allow(dead_code)]
    async fn load_recall_set(&self, domain: &Domain) -> Result<RecallSet>;

    async fn read_wal(
        &self,
        domain: &Domain,
        writer: &WriterId,
        seq: u64,
    ) -> Result<Option<BlobChunk>>;

    async fn list_catalog_manifests(&self, domain: &Domain) -> Result<Vec<String>>;
}

pub(crate) enum WriteSessionBackend {
    Direct {
        writer: StreamingPackWriter<dyn ObjectStore>,
    },
    #[cfg(feature = "gateway")]
    Gateway {
        transport: Arc<GatewayWriteTransport>,
        seal_at: usize,
        seen: std::collections::BTreeSet<(Kind, Digest)>,
        data_bodies: Vec<terrane_pack::PackBody>,
        data_bytes: usize,
        meta_bodies: Vec<terrane_pack::PackBody>,
        meta_bytes: usize,
        uploaded: Vec<UploadedPackRef>,
        codec: HardenedZstdCodec,
    },
}

#[async_trait]
pub(crate) trait WriteTransport: Send + Sync {
    fn begin_write(&self, domain: &Domain) -> Result<(WriterId, WriteSessionBackend)>;

    fn begin_write_as(
        &self,
        domain: &Domain,
        writer_id: WriterId,
    ) -> Result<(WriterId, WriteSessionBackend)>;

    async fn publish_wal(
        &self,
        domain: &Domain,
        delta: &SealedDelta,
        entries: &[WalEntrySpec],
    ) -> Result<WalPublishReceipt>;

    async fn endorse(&self, domain: &Domain, endorsement: &SignedEndorsement) -> Result<u64>;

    async fn recall(
        &self,
        domain: &Domain,
        admin: &AdminCapability,
        recall: &RecallRequest,
    ) -> Result<u64>;

    async fn recall_global(&self, admin: &AdminCapability, recall: &RecallRequest) -> Result<u64>;

    #[allow(dead_code)]
    fn build_signed_commit(
        &self,
        writer_id: &WriterId,
        tree_id: TreeId,
        parents: Vec<CommitId>,
        author: &str,
        message: &str,
        time: Option<u64>,
    ) -> Result<(CommitId, Vec<u8>)>;
}

#[allow(dead_code)]
pub(crate) fn build_signed_commit_with_credentials(
    creds: &Credentials,
    tree_id: TreeId,
    parents: Vec<CommitId>,
    author: &str,
    message: &str,
    time: u64,
) -> Result<(CommitId, Vec<u8>)> {
    let token_id = creds.token_id()?;
    let unsigned = StoredCommit {
        tree: tree_id.to_core(),
        parents: parents.into_iter().map(CommitId::to_core).collect(),
        author: author.to_owned(),
        time,
        message: message.to_owned(),
        token: token_id.to_core(),
        signer: Vec::new(),
        signature: Vec::new(),
    };
    let secret = creds.holder_key().as_dalek().to_bytes();
    let signed = sign_commit(&Ed25519StrictScheme, &secret, &unsigned).map_err(|err| {
        Error::new(ErrorKind::Internal, format!("sign commit: {err}"))
            .with_operation("stage_signed_commit")
    })?;
    let cid = commit_id(&signed).map_err(|err| {
        Error::new(ErrorKind::Internal, format!("compute commit ID: {err}"))
            .with_operation("stage_signed_commit")
    })?;
    let encoded = encode_commit(&signed).map_err(|err| {
        Error::new(ErrorKind::Internal, format!("encode commit: {err}"))
            .with_operation("stage_signed_commit")
    })?;
    Ok((CommitId::from_core(cid), encoded))
}

#[cfg(feature = "gateway")]
#[allow(dead_code)]
fn permissive_catalog_selector() -> CatalogSelector {
    CatalogSelector {
        required_local: Vec::new(),
        tiers: vec![CatalogTier {
            name: b"default".to_vec(),
            priority: 1,
            required_labels: Vec::new(),
            allow_fallback_on_miss: false,
            allow_fallback_on_recall: false,
        }],
        freshness: terrane_catalog::recall::FreshnessMode::Monotonic,
        local_floor_seq: 0,
    }
}

// ---------------------------------------------------------------------------
// Direct ObjectStore read & write transports
// ---------------------------------------------------------------------------

pub(crate) struct DirectReadTransport {
    store: Arc<dyn ObjectStore>,
    catalog: Arc<CatalogClient<dyn ObjectStore>>,
    reader: Arc<DemandPackReader<dyn ObjectStore>>,
    pinned_catalog_id: Option<CatalogId>,
    default_selector: Selector,
}

impl DirectReadTransport {
    pub(crate) fn new(
        store: Arc<dyn ObjectStore>,
        catalog: Arc<CatalogClient<dyn ObjectStore>>,
        decoded_object_cache_bytes: usize,
        pinned_catalog_id: Option<CatalogId>,
        default_selector: Selector,
    ) -> Self {
        let reader = Arc::new(DemandPackReader::new(
            Arc::clone(&catalog),
            decoded_object_cache_bytes,
        ));
        Self {
            store,
            catalog,
            reader,
            pinned_catalog_id,
            default_selector,
        }
    }

    fn verify_catalog_id_pin(&self, observed: &[u8], op: &'static str) -> Result<()> {
        if let Some(expected) = self.pinned_catalog_id
            && observed != expected.as_bytes()
        {
            return Err(Error::new(
                ErrorKind::IntegrityViolation,
                format!(
                    "store catalog_id does not match pinned TrustPolicy catalog_id `{expected}`"
                ),
            )
            .with_operation(op));
        }
        Ok(())
    }

    async fn resolve_verified(
        &self,
        domain: &Domain,
        op: &'static str,
    ) -> Result<terrane_store::ResolvedDomainCatalog> {
        let fmt_dom = domain.to_format();
        let state = self
            .catalog
            .resolve_domain(&fmt_dom)
            .await
            .map_err(|err| Error::from_store_error(op, Some(domain.to_string()), err))?;
        self.verify_catalog_id_pin(&state.catalog_id, op)?;
        Ok(state)
    }

    fn effective_selector<'a>(&'a self, selector: Option<&'a Selector>) -> &'a Selector {
        selector.unwrap_or(&self.default_selector)
    }
}

#[async_trait]
impl ReadTransport for DirectReadTransport {
    async fn store_info(&self) -> Result<StoreInfo> {
        let key = StoreKey::Store
            .render()
            .map_err(|err| Error::new(ErrorKind::Internal, err.to_string()).with_source(err))?;
        let got = self
            .store
            .get(&key)
            .await
            .map_err(|err| Error::from_store_error("store_info", Some(key.clone()), err))?
            .ok_or_else(|| {
                Error::new(ErrorKind::NotFound, "STORE descriptor is absent")
                    .with_operation("store_info")
            })?;
        let rec = StoreRecord::decode(&got.value).map_err(|err| {
            Error::new(
                ErrorKind::IntegrityViolation,
                format!("invalid STORE record: {err}"),
            )
            .with_operation("store_info")
            .with_source(err)
        })?;
        let cid = CatalogId::from_bytes(rec.catalog_id());
        self.verify_catalog_id_pin(cid.as_bytes(), "store_info")?;
        Ok(StoreInfo {
            store_uuid: rec.uuid,
            catalog_id: cid,
            store_now: got.store_now,
        })
    }

    async fn manifest_summary(
        &self,
        domain: &Domain,
        selector: Option<&Selector>,
    ) -> Result<Option<ManifestSummary>> {
        let state = self.resolve_verified(domain, "manifest_summary").await?;
        let sel = self.effective_selector(selector).to_catalog();
        let manifest = self
            .catalog
            .get_manifest_in_state(&state, &sel)
            .map_err(|err| {
                Error::from_store_error("manifest_summary", Some(domain.to_string()), err)
            })?;
        Ok(manifest.map(|m| ManifestSummary {
            epoch: m.compactor_epoch,
            seq: m.seq,
            hotcache_digest: ObjectDigest::from_core(m.hotcache_hash),
            snapshot_seq: state.snapshot.as_ref().map_or(0, |s| s.manifest_seq),
            timestamp_now: state.timestamp.as_ref().map(|t| t.issued_at),
        }))
    }

    async fn get_object(
        &self,
        domain: &Domain,
        kind: ObjectKind,
        id: ObjectDigest,
    ) -> Result<Option<BlobChunk>> {
        let state = self.resolve_verified(domain, "get_object").await?;
        let bytes = self
            .reader
            .get_object_in_state(&state, kind.to_core(), id.to_core())
            .await
            .map_err(|err| Error::from_store_error("get_object", Some(id.to_string()), err))?;
        Ok(bytes.map(BlobChunk::from_bytes))
    }

    async fn has_objects(
        &self,
        domain: &Domain,
        items: &[(ObjectKind, ObjectDigest)],
    ) -> Result<Vec<bool>> {
        let state = self.resolve_verified(domain, "has_objects").await?;
        let raw: Vec<(Kind, Digest)> = items
            .iter()
            .map(|(k, d)| (k.to_core(), d.to_core()))
            .collect();
        self.catalog
            .has_objects_in_state(&state, &raw)
            .await
            .map_err(|err| Error::from_store_error("has_objects", Some(domain.to_string()), err))
    }

    async fn open_blob(&self, domain: &Domain, id: BlobId) -> Result<BlobReader> {
        let state = Arc::new(self.resolve_verified(domain, "open_blob").await?);
        let content_ref = id.to_core();

        // Determine verified total length up front so BlobReader::content_length()
        // is always populated (manifest/chunk is cached in DemandPackReader's LRU).
        let content_length = match content_ref {
            ContentRef::Inline(chunk_id) => {
                let bytes = self
                    .reader
                    .get_object_in_state(&state, Kind::Chunk, chunk_id)
                    .await
                    .map_err(|err| Error::from_store_error("open_blob", Some(id.to_string()), err))?
                    .ok_or_else(|| {
                        Error::new(ErrorKind::NotFound, format!("inline blob `{id}` not found"))
                            .with_operation("open_blob")
                            .with_subject(id.to_string())
                    })?;
                if bytes.len() > ChunkerProfile::production_ref().min() {
                    return Err(Error::new(
                        ErrorKind::IntegrityViolation,
                        "inline chunk exceeds production chunker min",
                    )
                    .with_operation("open_blob")
                    .with_subject(id.to_string()));
                }
                return Ok(BlobReader::from_single_chunk(BlobChunk::from_bytes(bytes)));
            }
            ContentRef::Chunked(manifest_id) => {
                let manifest_bytes = self
                    .reader
                    .get_object_in_state(&state, Kind::Manifest, manifest_id)
                    .await
                    .map_err(|err| Error::from_store_error("open_blob", Some(id.to_string()), err))?
                    .ok_or_else(|| {
                        Error::new(
                            ErrorKind::NotFound,
                            format!("blob manifest `{id}` not found"),
                        )
                        .with_operation("open_blob")
                        .with_subject(id.to_string())
                    })?;
                let manifest = CborManifestCodec.decode(&manifest_bytes).map_err(|err| {
                    Error::new(
                        ErrorKind::IntegrityViolation,
                        format!("invalid blob manifest: {err}"),
                    )
                    .with_operation("open_blob")
                    .with_subject(id.to_string())
                })?;
                if !manifest.shaped(ChunkerProfile::production_ref()) {
                    return Err(Error::new(
                        ErrorKind::IntegrityViolation,
                        "blob manifest failed FastCDC shape validation",
                    )
                    .with_operation("open_blob")
                    .with_subject(id.to_string()));
                }
                Some(manifest.size)
            }
        };

        let raw_stream = self
            .reader
            .read_content_stream_in_state(state, content_ref)
            .await
            .map_err(|err| Error::from_store_error("open_blob", Some(id.to_string()), err))?;

        let subject = id.to_string();
        let mapped: ChunkStream = Box::pin(raw_stream.map(move |item| match item {
            Ok(bytes) => Ok(BlobChunk::from_bytes(bytes)),
            Err(err) => Err(Error::from_store_error(
                "open_blob",
                Some(subject.clone()),
                err,
            )),
        }));
        Ok(BlobReader::new(mapped, content_length))
    }

    async fn open_blob_range(
        &self,
        domain: &Domain,
        id: BlobId,
        start: u64,
        end_inclusive: u64,
    ) -> Result<BlobReader> {
        if start > end_inclusive {
            return Err(Error::invalid_input(format!(
                "invalid byte range {start}..={end_inclusive}"
            ))
            .with_operation("open_blob_range"));
        }

        let state = Arc::new(self.resolve_verified(domain, "open_blob_range").await?);
        let (_total_len, raw_stream) = self
            .reader
            .read_content_range_stream_in_state(state, id.to_core(), start, end_inclusive)
            .await
            .map_err(|err| {
                let mut mapped =
                    Error::from_store_error("open_blob_range", Some(id.to_string()), err);
                if mapped.message().contains("exceeds content length")
                    || mapped.message().contains("invalid byte range")
                {
                    mapped = Error::invalid_input(mapped.message().to_owned())
                        .with_operation("open_blob_range")
                        .with_subject(id.to_string());
                }
                mapped
            })?;

        let range_len = end_inclusive
            .saturating_sub(start)
            .checked_add(1)
            .ok_or_else(|| Error::invalid_input("byte range length overflowed u64"))?;
        let subject = id.to_string();
        let mapped: ChunkStream = Box::pin(raw_stream.map(move |item| match item {
            Ok(bytes) => Ok(BlobChunk::from_bytes(bytes)),
            Err(err) => Err(Error::from_store_error(
                "open_blob_range",
                Some(subject.clone()),
                err,
            )),
        }));
        Ok(BlobReader::new(mapped, Some(range_len)))
    }

    async fn catalog_get(
        &self,
        domain: &Domain,
        namespace: &Namespace,
        key: &[u8],
        selector: Option<&Selector>,
    ) -> Result<Option<CatalogEntry>> {
        let state = self.resolve_verified(domain, "catalog_get").await?;
        let sel = self.effective_selector(selector).to_catalog();
        let variant = self
            .catalog
            .get_record_in_state(&state, namespace.as_bytes(), key, &sel)
            .await
            .map_err(|err| {
                Error::from_store_error("catalog_get", Some(namespace.to_string()), err)
            })?;
        Ok(variant.map(|v| CatalogEntry {
            key: v.key,
            content_id: ObjectDigest::from_core(v.content_id),
            variant_id: ObjectDigest::from_core(v.variant_id),
            metadata: v.metadata,
        }))
    }

    async fn catalog_get_all(
        &self,
        domain: &Domain,
        namespace: &Namespace,
        key: &[u8],
        selector: Option<&Selector>,
    ) -> Result<Vec<CatalogVariant>> {
        let state = self.resolve_verified(domain, "catalog_get_all").await?;
        let sel = self.effective_selector(selector).to_catalog();
        let variants = self
            .catalog
            .get_filtered_variants_in_state(&state, namespace.as_bytes(), key, &sel)
            .await
            .map_err(|err| {
                Error::from_store_error("catalog_get_all", Some(namespace.to_string()), err)
            })?;
        variants
            .into_iter()
            .map(|v| {
                let labels = v
                    .labels
                    .iter()
                    .map(ScopedLabel::from_catalog)
                    .collect::<Result<Vec<_>>>()?;
                Ok(CatalogVariant {
                    variant_id: ObjectDigest::from_core(v.variant_id),
                    content_id: ObjectDigest::from_core(v.content_id),
                    kind: CatalogVariantKind::from_catalog(v.kind),
                    attested_at: v.attested_at,
                    metadata: v.metadata,
                    labels,
                })
            })
            .collect()
    }

    async fn catalog_scan_page(
        &self,
        domain: &Domain,
        namespace: &Namespace,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
        selector: Option<&Selector>,
    ) -> Result<CatalogScanPage> {
        let state = self.resolve_verified(domain, "catalog_scan_page").await?;
        let sel = self.effective_selector(selector).to_catalog();
        let (variants, next_after) = self
            .catalog
            .prefix_scan_page_in_state(&state, namespace.as_bytes(), prefix, &sel, after, limit)
            .await
            .map_err(|err| {
                Error::from_store_error("catalog_scan_page", Some(namespace.to_string()), err)
            })?;
        let entries = variants
            .into_iter()
            .map(|v| CatalogEntry {
                key: v.key,
                content_id: ObjectDigest::from_core(v.content_id),
                variant_id: ObjectDigest::from_core(v.variant_id),
                metadata: v.metadata,
            })
            .collect();
        Ok(CatalogScanPage {
            entries,
            next_after,
        })
    }

    fn effective_catalog_selector(&self, selector: Option<&Selector>) -> CatalogSelector {
        self.effective_selector(selector).to_catalog()
    }

    async fn load_raw_catalog_variants(
        &self,
        domain: &Domain,
        namespace: &[u8],
        key: &[u8],
        selector: Option<&Selector>,
    ) -> Result<(Vec<CatalogVariantRaw>, RecallSet)> {
        let state = self.resolve_verified(domain, "resolve_ref").await?;
        let sel = self.effective_selector(selector).to_catalog();
        // Enforce selector freshness policy before reading raw records.
        let _ = self
            .catalog
            .get_filtered_variants_in_state(&state, namespace, key, &sel)
            .await
            .map_err(|err| Error::from_store_error("resolve_ref", Some(domain.to_string()), err))?;
        let records = self
            .catalog
            .get_all_records_in_state(&state, namespace, key)
            .await
            .map_err(|err| Error::from_store_error("resolve_ref", Some(domain.to_string()), err))?;
        let variants = records
            .iter()
            .map(|rec| {
                let ev = &rec.val;
                let labels = ev
                    .origin_claims
                    .iter()
                    .map(|(k, v)| terrane_catalog::provenance::ScopedLabel {
                        scope: terrane_catalog::provenance::TrustScope::Origin,
                        key: k.clone(),
                        value: v.clone(),
                    })
                    .collect();
                CatalogVariantRaw {
                    ns: rec.rkey.ns.clone(),
                    key: rec.rkey.key.clone(),
                    variant_id: rec.rkey.variant_id,
                    content_id: ev.content_id,
                    unsigned_payload_hash: ev.unsigned_payload_hash,
                    writer_token_id: ev.writer_token_id,
                    raw_signature: Vec::new(),
                    labels,
                    attested_at: ev.attested_at,
                    metadata: ev.metadata.clone(),
                    kind: ev.kind,
                }
            })
            .collect();
        Ok((variants, state.recalls))
    }

    async fn load_recall_set(&self, domain: &Domain) -> Result<RecallSet> {
        let state = self.resolve_verified(domain, "load_recalls").await?;
        Ok(state.recalls)
    }

    async fn read_wal(
        &self,
        domain: &Domain,
        writer: &WriterId,
        seq: u64,
    ) -> Result<Option<BlobChunk>> {
        let key = WalKey::Segment {
            domain: domain.to_format(),
            writer: writer.as_bytes().to_vec(),
            seq,
        }
        .render()
        .map_err(|err| {
            Error::new(ErrorKind::InvalidInput, err.to_string())
                .with_operation("read_wal")
                .with_source(err)
        })?;
        let got = self
            .store
            .get(&key)
            .await
            .map_err(|err| Error::from_store_error("read_wal", Some(key), err))?;
        Ok(got.map(|g| BlobChunk::from_bytes(g.value)))
    }

    async fn list_catalog_manifests(&self, domain: &Domain) -> Result<Vec<String>> {
        let prefix = ListPrefix::Manifests(domain.to_format())
            .prefix()
            .map_err(|err| {
                Error::new(ErrorKind::InvalidInput, err.to_string())
                    .with_operation("list_catalog_manifests")
                    .with_source(err)
            })?;
        let entries =
            self.store.list_prefix(&prefix).await.map_err(|err| {
                Error::from_store_error("list_catalog_manifests", Some(prefix), err)
            })?;
        Ok(entries.into_iter().map(|e| e.key).collect())
    }
}

struct DirectDedupCheck {
    catalog: Arc<CatalogClient<dyn ObjectStore>>,
    domain: FormatDomain,
}

#[async_trait]
impl ObjectExistsCheck for DirectDedupCheck {
    async fn exists(&self, kind: Kind, id: Digest) -> std::result::Result<bool, StoreError> {
        let out = self
            .catalog
            .has_objects(&self.domain, &[(kind, id)])
            .await?;
        Ok(out.first().copied().unwrap_or(false))
    }

    async fn has_batch(
        &self,
        items: &[(Kind, Digest)],
    ) -> std::result::Result<Vec<bool>, StoreError> {
        self.catalog.has_objects(&self.domain, items).await
    }
}

pub(crate) struct DirectWriteTransport {
    store: Arc<dyn ObjectStore>,
    catalog: Arc<CatalogClient<dyn ObjectStore>>,
    write_cap: WriteCapability,
    clock: Arc<dyn Clock>,
    nonces: Arc<dyn NonceSource>,
    seal_at: usize,
    max_wal_publish_retries: usize,
}

impl DirectWriteTransport {
    pub(crate) fn new(
        store: Arc<dyn ObjectStore>,
        catalog: Arc<CatalogClient<dyn ObjectStore>>,
        write_cap: WriteCapability,
        clock: Arc<dyn Clock>,
        nonces: Arc<dyn NonceSource>,
        seal_at: usize,
        max_wal_publish_retries: usize,
    ) -> Self {
        Self {
            store,
            catalog,
            write_cap,
            clock,
            nonces,
            seal_at,
            max_wal_publish_retries,
        }
    }

    fn begin_write_for_writer(
        &self,
        domain: &Domain,
        writer_id: WriterId,
    ) -> Result<(WriterId, WriteSessionBackend)> {
        let fmt_dom = domain.to_format();
        let dedup = Arc::new(DirectDedupCheck {
            catalog: Arc::clone(&self.catalog),
            domain: fmt_dom.clone(),
        });
        let writer = StreamingPackWriter::new(
            Arc::clone(&self.store),
            Arc::clone(&self.nonces),
            fmt_dom,
            writer_id.as_bytes().to_vec(),
        )
        .with_dedup(dedup)
        .with_seal_at(self.seal_at);
        Ok((writer_id, WriteSessionBackend::Direct { writer }))
    }
}

#[async_trait]
impl WriteTransport for DirectWriteTransport {
    fn begin_write(&self, domain: &Domain) -> Result<(WriterId, WriteSessionBackend)> {
        let writer_id = self.write_cap.select_writer();
        self.begin_write_for_writer(domain, writer_id)
    }

    fn begin_write_as(
        &self,
        domain: &Domain,
        writer_id: WriterId,
    ) -> Result<(WriterId, WriteSessionBackend)> {
        if !self.write_cap.writer_ids().contains(&writer_id) {
            return Err(Error::invalid_config(format!(
                "writer_id `{writer_id}` is not authorized by this client's WriteCapability"
            ))
            .with_operation("begin_write_as")
            .with_subject(writer_id.to_string()));
        }
        self.begin_write_for_writer(domain, writer_id)
    }

    async fn publish_wal(
        &self,
        domain: &Domain,
        delta: &SealedDelta,
        entries: &[WalEntrySpec],
    ) -> Result<WalPublishReceipt> {
        if entries.is_empty() {
            return Err(
                Error::invalid_input("publish_wal requires at least one WAL entry")
                    .with_operation("publish_wal"),
            );
        }
        if &delta.domain != domain {
            return Err(Error::invalid_input(format!(
                "SealedDelta domain `{}` does not match target domain `{domain}`",
                delta.domain
            ))
            .with_operation("publish_wal"));
        }

        let now = self.clock.realtime_secs();
        let wal_entries: Vec<WalEntry> = entries
            .iter()
            .map(|spec| spec.to_catalog_entry(now))
            .collect::<Result<Vec<_>>>()?;
        let delta_refs: Vec<(Digest, [u8; 16])> = delta
            .packs
            .iter()
            .map(|p| (p.pack_id.to_core(), p.nonce))
            .collect();

        let creds = self.write_cap.credentials_for(&delta.writer_id);
        let publisher = WalPublisher::new(
            Arc::clone(&self.store),
            domain.to_format(),
            delta.writer_id.as_bytes().to_vec(),
            creds.token().clone(),
            creds.holder_key().as_dalek(),
            Arc::clone(&self.clock),
        )
        .with_max_retries(self.max_wal_publish_retries);

        let published = publisher
            .publish(wal_entries, &delta_refs)
            .await
            .map_err(|err| {
                Error::from_store_error(
                    "publish_wal",
                    Some(format!("{domain}/wal/{}", delta.writer_id)),
                    err,
                )
            })?;

        Ok(WalPublishReceipt {
            writer_id: delta.writer_id.clone(),
            seq: published.seq,
            segment_hash: ObjectDigest::from_core(published.segment_hash),
            store_now: published.store_now,
            retries: published.retries,
        })
    }

    async fn endorse(&self, domain: &Domain, endorsement: &SignedEndorsement) -> Result<u64> {
        if &endorsement.target().domain != domain {
            return Err(Error::invalid_input(format!(
                "endorsement target domain `{}` does not match target domain `{domain}`",
                endorsement.target().domain
            ))
            .with_operation("endorse"));
        }
        let cat_end = endorsement.as_catalog();
        let bytes = cat_end.encode().map_err(|err| {
            Error::new(
                ErrorKind::InvalidInput,
                format!("encode endorsement: {err}"),
            )
            .with_operation("endorse")
            .with_source(err)
        })?;
        let id = Digest::new(*blake3::hash(&bytes).as_bytes());
        let key = (CatalogKey::Endorsement {
            domain: domain.to_format(),
            target_digest: cat_end.target.content_id,
            id,
        })
        .render()
        .map_err(|err| {
            Error::new(ErrorKind::InvalidInput, err.to_string())
                .with_operation("endorse")
                .with_source(err)
        })?;

        match self
            .store
            .create(&key, Bytes::from(bytes))
            .await
            .map_err(|err| Error::from_store_error("endorse", Some(key.clone()), err))?
        {
            CreateOutcome::Created { store_now, .. } => Ok(store_now),
            CreateOutcome::Taken => Ok(self.clock.realtime_secs()),
        }
    }

    async fn recall(
        &self,
        domain: &Domain,
        admin: &AdminCapability,
        recall: &RecallRequest,
    ) -> Result<u64> {
        let _ = admin.credentials();
        let entry = recall.to_catalog_entry(self.clock.realtime_secs());
        let bytes = entry.encode().map_err(|err| {
            Error::new(ErrorKind::InvalidInput, format!("encode recall: {err}"))
                .with_operation("recall")
                .with_source(err)
        })?;
        let id = Digest::new(*blake3::hash(&bytes).as_bytes());
        let key = (CatalogKey::Recall {
            domain: domain.to_format(),
            id,
        })
        .render()
        .map_err(|err| {
            Error::new(ErrorKind::InvalidInput, err.to_string())
                .with_operation("recall")
                .with_source(err)
        })?;

        match self
            .store
            .create(&key, Bytes::from(bytes))
            .await
            .map_err(|err| Error::from_store_error("recall", Some(key.clone()), err))?
        {
            CreateOutcome::Created { store_now, .. } => Ok(store_now),
            CreateOutcome::Taken => Ok(self.clock.realtime_secs()),
        }
    }

    async fn recall_global(&self, admin: &AdminCapability, recall: &RecallRequest) -> Result<u64> {
        let _ = admin.credentials();
        let entry = recall.to_catalog_entry(self.clock.realtime_secs());
        let bytes = entry.encode().map_err(|err| {
            Error::new(
                ErrorKind::InvalidInput,
                format!("encode global recall: {err}"),
            )
            .with_operation("recall_global")
            .with_source(err)
        })?;
        let id = Digest::new(*blake3::hash(&bytes).as_bytes());
        let key = (CatalogKey::GlobalRecall { id }).render().map_err(|err| {
            Error::new(ErrorKind::InvalidInput, err.to_string())
                .with_operation("recall_global")
                .with_source(err)
        })?;

        match self
            .store
            .create(&key, Bytes::from(bytes))
            .await
            .map_err(|err| Error::from_store_error("recall_global", Some(key.clone()), err))?
        {
            CreateOutcome::Created { store_now, .. } => Ok(store_now),
            CreateOutcome::Taken => Ok(self.clock.realtime_secs()),
        }
    }

    fn build_signed_commit(
        &self,
        writer_id: &WriterId,
        tree_id: TreeId,
        parents: Vec<CommitId>,
        author: &str,
        message: &str,
        time: Option<u64>,
    ) -> Result<(CommitId, Vec<u8>)> {
        let creds = self.write_cap.credentials_for(writer_id);
        let ts = time.unwrap_or_else(|| self.clock.realtime_secs());
        build_signed_commit_with_credentials(creds, tree_id, parents, author, message, ts)
    }
}

// ---------------------------------------------------------------------------
// Gateway HTTP read & write transports
// ---------------------------------------------------------------------------

#[cfg(feature = "gateway")]
static DISK_CACHE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "gateway")]
fn disk_cache_atomic_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let seq = DISK_CACHE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let leaf = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("terrane");
    let tmp_path = parent.join(format!(".{leaf}.{}.{seq}.tmp", std::process::id()));
    if let Err(err) = std::fs::write(&tmp_path, bytes) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

#[cfg(feature = "gateway")]
fn parse_cached_pack_digest(raw: &str) -> Option<Digest> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(d) = parse_digest(trimmed) {
        return Some(d);
    }
    if trimmed.len() == 64
        && let Ok(bytes) = hex_decode(trimmed)
    {
        return Digest::try_from(bytes.as_slice()).ok();
    }
    None
}

#[cfg(feature = "gateway")]
fn domain_pack_cache_dir(root: &Path, domain: &Domain) -> PathBuf {
    root.join(domain.to_string())
}

#[cfg(feature = "gateway")]
fn record_disk_cached_pack(
    root: &Path,
    domain: &Domain,
    pack_id: Digest,
    pack_bytes: &[u8],
    idx: &PackIndex,
) {
    let domain_dir = domain_pack_cache_dir(root, domain);
    if std::fs::create_dir_all(&domain_dir).is_err() {
        return;
    }

    let hex_id = hex_encode(pack_id.as_bytes());
    let pack_path = domain_dir.join(format!("{hex_id}.pack"));
    let already_valid =
        std::fs::read(&pack_path).is_ok_and(|b| object_id(Kind::Pack, &b) == pack_id);
    if !already_valid {
        let _ = disk_cache_atomic_write(&pack_path, pack_bytes);
    }

    if let Ok(encoded_idx) = terrane_pack::encode_index(idx) {
        let idx_path = domain_dir.join(format!("{hex_id}.idx"));
        let _ = disk_cache_atomic_write(&idx_path, &encoded_idx);
    }

    let lock_path = domain_dir.join(".index.lock");
    let lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .ok();
    if let Some(ref lf) = lock_file {
        let _ = lf.lock();
    }

    let index_path = domain_dir.join("index.txt");
    let mut ids = BTreeSet::new();
    if let Ok(existing) = std::fs::read_to_string(&index_path) {
        for line in existing.lines() {
            if let Some(d) = parse_cached_pack_digest(line) {
                ids.insert(d);
            }
        }
    }
    if ids.insert(pack_id) {
        let mut rendered = String::new();
        for id in &ids {
            rendered.push_str(&format_digest(id));
            rendered.push('\n');
        }
        let _ = disk_cache_atomic_write(&index_path, rendered.as_bytes());
    }

    if let Some(lf) = lock_file {
        let _ = lf.unlock();
    }
}

#[cfg(feature = "gateway")]
pub(crate) struct GatewayReadTransport {
    http: HttpGatewayClient,
    default_selector: Option<Selector>,
    pack_lists: Mutex<BTreeMap<Domain, Vec<Digest>>>,
    pack_indexes: Mutex<ByteBudgetLru<(Domain, Digest), PackIndex>>,
    decoded_objects: Mutex<ByteBudgetLru<(Domain, Kind, Digest), Bytes>>,
    local_pack_cache_dir: Option<PathBuf>,
    extra_pack_ids: Vec<Digest>,
    codec: HardenedZstdCodec,
}

#[cfg(feature = "gateway")]
impl GatewayReadTransport {
    pub(crate) fn new(
        http: HttpGatewayClient,
        default_selector: Option<Selector>,
        index_cache_bytes: usize,
        decoded_object_cache_bytes: usize,
        local_pack_cache_dir: Option<PathBuf>,
        extra_pack_ids: Vec<PackId>,
    ) -> Self {
        Self {
            http,
            default_selector,
            pack_lists: Mutex::new(BTreeMap::new()),
            pack_indexes: Mutex::new(ByteBudgetLru::new(index_cache_bytes)),
            decoded_objects: Mutex::new(ByteBudgetLru::new(decoded_object_cache_bytes)),
            local_pack_cache_dir,
            extra_pack_ids: extra_pack_ids.into_iter().map(PackId::to_core).collect(),
            codec: HardenedZstdCodec::default(),
        }
    }

    fn effective_selector(&self, selector: Option<&Selector>) -> Option<terrane_catalog::Selector> {
        selector
            .or(self.default_selector.as_ref())
            .map(Selector::to_catalog)
    }

    fn known_disk_pack_ids(&self, domain: &Domain) -> BTreeSet<Digest> {
        let mut ids: BTreeSet<Digest> = self.extra_pack_ids.iter().copied().collect();
        let Some(ref root) = self.local_pack_cache_dir else {
            return ids;
        };
        let domain_dir = domain_pack_cache_dir(root, domain);
        if let Ok(contents) = std::fs::read_to_string(domain_dir.join("index.txt")) {
            for line in contents.lines() {
                if let Some(d) = parse_cached_pack_digest(line) {
                    ids.insert(d);
                }
            }
        }
        if let Ok(entries) = std::fs::read_dir(&domain_dir) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str()
                    && let Some(hex_stem) = name.strip_suffix(".pack")
                    && let Some(d) = parse_cached_pack_digest(hex_stem)
                {
                    ids.insert(d);
                }
            }
        }
        ids
    }

    fn read_disk_cached_index(&self, domain: &Domain, pack_id: Digest) -> Option<PackIndex> {
        let dir = self.local_pack_cache_dir.as_ref()?;
        let hex_id = hex_encode(pack_id.as_bytes());
        let domain_dir = domain_pack_cache_dir(dir, domain);
        let idx_path = domain_dir.join(format!("{hex_id}.idx"));
        if let Ok(bytes) = std::fs::read(&idx_path)
            && let Ok(idx) = decode_index(&bytes)
            && idx.pack == pack_id
        {
            return Some(idx);
        }

        // Fall back to indexing an already-cached verified `.pack` file on disk.
        let pack_path = domain_dir.join(format!("{hex_id}.pack"));
        if let Ok(pack_bytes) = std::fs::read(&pack_path)
            && object_id(Kind::Pack, &pack_bytes) == pack_id
            && let Ok(idx) = index_of(&pack_bytes)
        {
            self.write_disk_cached_index(domain, pack_id, &idx);
            return Some(idx);
        }
        None
    }

    fn write_disk_cached_index(&self, domain: &Domain, pack_id: Digest, idx: &PackIndex) {
        let Some(ref dir) = self.local_pack_cache_dir else {
            return;
        };
        let Ok(encoded) = terrane_pack::encode_index(idx) else {
            return;
        };
        let domain_dir = domain_pack_cache_dir(dir, domain);
        let dst = domain_dir.join(format!("{}.idx", hex_encode(pack_id.as_bytes())));
        let _ = disk_cache_atomic_write(&dst, &encoded);
    }

    fn read_disk_cached_pack_frame(
        &self,
        domain: &Domain,
        pack_id: Digest,
        offset: u64,
        frame_len: u64,
    ) -> Option<Bytes> {
        let dir = self.local_pack_cache_dir.as_ref()?;
        let len_usize = usize::try_from(frame_len).ok()?;
        let pack_path = domain_pack_cache_dir(dir, domain)
            .join(format!("{}.pack", hex_encode(pack_id.as_bytes())));
        let mut file = std::fs::File::open(pack_path).ok()?;
        file.seek(SeekFrom::Start(offset)).ok()?;
        let mut buf = vec![0u8; len_usize];
        file.read_exact(&mut buf).ok()?;
        Some(Bytes::from(buf))
    }

    async fn fetch_index(&self, domain: &Domain, pack_id: Digest) -> Result<Option<PackIndex>> {
        let cache_key = (domain.clone(), pack_id);
        if let Ok(mut guard) = self.pack_indexes.lock()
            && let Some(idx) = guard.get_cloned(&cache_key)
        {
            return Ok(Some(idx));
        }

        if let Some(idx) = self.read_disk_cached_index(domain, pack_id) {
            let cost = idx.rows.len().saturating_mul(56).max(64);
            if let Ok(mut guard) = self.pack_indexes.lock() {
                guard.insert(cache_key, idx.clone(), cost);
            }
            return Ok(Some(idx));
        }

        let fmt_dom = domain.to_format();
        if let Some((idx, _)) = self
            .http
            .get_index(&fmt_dom, pack_id)
            .await
            .map_err(|err| {
                Error::from_store_error(
                    "get_object",
                    Some(ObjectDigest::from_core(pack_id).to_string()),
                    err,
                )
            })?
        {
            self.write_disk_cached_index(domain, pack_id, &idx);
            let cost = idx.rows.len().saturating_mul(56).max(64);
            if let Ok(mut guard) = self.pack_indexes.lock() {
                guard.insert(cache_key, idx.clone(), cost);
            }
            return Ok(Some(idx));
        }

        // Gateway does not serve `.idx` for this pack; fall back to fetching
        // the full pack, verifying its BLAKE3 pack digest, and caching it on
        // disk so subsequent frame reads require zero network round-trips.
        let Some((pack_bytes, _)) =
            self.http
                .get_pack(&fmt_dom, pack_id, None)
                .await
                .map_err(|err| {
                    Error::from_store_error(
                        "get_object",
                        Some(ObjectDigest::from_core(pack_id).to_string()),
                        err,
                    )
                })?
        else {
            return Ok(None);
        };

        if object_id(Kind::Pack, &pack_bytes) != pack_id {
            return Err(Error::new(
                ErrorKind::IntegrityViolation,
                format!(
                    "fetched gateway pack {} failed digest verification",
                    PackId::from_core(pack_id)
                ),
            )
            .with_operation("get_object"));
        }
        let idx = index_of(&pack_bytes).map_err(|err| {
            Error::new(
                ErrorKind::IntegrityViolation,
                format!("invalid TRNPACK received from gateway: {err}"),
            )
            .with_operation("get_object")
        })?;
        if let Some(ref root) = self.local_pack_cache_dir {
            record_disk_cached_pack(root, domain, pack_id, &pack_bytes, &idx);
        }
        let cost = idx.rows.len().saturating_mul(56).max(64);
        if let Ok(mut guard) = self.pack_indexes.lock() {
            guard.insert(cache_key, idx.clone(), cost);
        }
        Ok(Some(idx))
    }

    async fn locate_in_gateway(
        &self,
        domain: &Domain,
        kind: Kind,
        id: Digest,
    ) -> Result<Option<(Digest, u64, u64, PackCodec)>> {
        // 1. Check in-memory cached pack list + local disk cache / configured known pack IDs.
        let cached_packs = self
            .pack_lists
            .lock()
            .ok()
            .and_then(|g| g.get(domain).cloned())
            .unwrap_or_default();
        let disk_packs = self.known_disk_pack_ids(domain);

        let mut checked = BTreeSet::new();
        for pack_id in cached_packs.into_iter().chain(disk_packs) {
            if !checked.insert(pack_id) {
                continue;
            }
            if let Some(idx) = self.fetch_index(domain, pack_id).await?
                && let Some(row) = idx.lookup(kind, &id)
            {
                return Ok(Some((pack_id, row.offset, row.length, row.codec)));
            }
        }

        // 2. Refresh pack list from gateway on miss (tolerating 404 on minimal gateways).
        let fmt_dom = domain.to_format();
        let fresh_packs = match self.http.list_packs(&fmt_dom).await {
            Ok((packs, _)) => packs,
            Err(err) => {
                let mapped = Error::from_store_error("get_object", Some(domain.to_string()), err);
                if mapped.is_not_found() {
                    return Ok(None);
                }
                return Err(mapped);
            }
        };
        if let Ok(mut guard) = self.pack_lists.lock() {
            guard.insert(domain.clone(), fresh_packs.clone());
        }

        for pack_id in fresh_packs {
            if !checked.insert(pack_id) {
                continue;
            }
            if let Some(idx) = self.fetch_index(domain, pack_id).await?
                && let Some(row) = idx.lookup(kind, &id)
            {
                return Ok(Some((pack_id, row.offset, row.length, row.codec)));
            }
        }

        Ok(None)
    }

    fn decode_and_verify_frame(
        &self,
        frame_bytes: &[u8],
        kind: Kind,
        id: Digest,
        expected_codec: PackCodec,
    ) -> Result<Bytes> {
        let frame = extract_frame(frame_bytes).ok_or_else(|| {
            Error::new(
                ErrorKind::IntegrityViolation,
                "invalid TRNPACK frame received from gateway",
            )
            .with_operation("get_object")
        })?;
        if frame.kind != kind || frame.id != id || frame.codec != expected_codec {
            return Err(Error::new(
                ErrorKind::IntegrityViolation,
                "TRNPACK frame header disagrees with pack index entry",
            )
            .with_operation("get_object"));
        }

        let max_len = max_decompressed(kind);
        let decoded = match frame.codec {
            PackCodec::Raw => {
                if frame.stored.len() > max_len {
                    return Err(Error::new(
                        ErrorKind::IntegrityViolation,
                        "raw pack frame exceeds kind decompressed limit",
                    )
                    .with_operation("get_object"));
                }
                Bytes::from(frame.stored)
            }
            PackCodec::Zstd => {
                let raw = self
                    .codec
                    .decompress_bounded(&frame.stored, max_len)
                    .map_err(|err| {
                        Error::new(
                            ErrorKind::IntegrityViolation,
                            format!("hardened zstd decompression failed: {err}"),
                        )
                        .with_operation("get_object")
                    })?;
                Bytes::from(raw)
            }
        };

        if object_id(kind, &decoded) != id {
            return Err(Error::new(
                ErrorKind::IntegrityViolation,
                format!(
                    "decoded object digest mismatch for {kind:?} {}",
                    ObjectDigest::from_core(id)
                ),
            )
            .with_operation("get_object"));
        }
        Ok(decoded)
    }

    pub(crate) async fn get_object_raw(
        &self,
        domain: &Domain,
        kind: Kind,
        id: Digest,
    ) -> Result<Option<Bytes>> {
        let cache_key = (domain.clone(), kind, id);
        if let Ok(mut guard) = self.decoded_objects.lock()
            && let Some(cached) = guard.get_cloned(&cache_key)
        {
            return Ok(Some(cached));
        }

        let Some((pack_id, offset, length, expected_codec)) =
            self.locate_in_gateway(domain, kind, id).await?
        else {
            return Ok(None);
        };

        let frame_len = length
            .checked_add(FRAME_HEADER_SIZE as u64)
            .ok_or_else(|| {
                Error::new(ErrorKind::IntegrityViolation, "pack frame length overflow")
                    .with_operation("get_object")
            })?;

        // Serve directly from a verified local `.pack` file when cached on disk.
        if let Some(local_frame) =
            self.read_disk_cached_pack_frame(domain, pack_id, offset, frame_len)
            && let Ok(decoded) =
                self.decode_and_verify_frame(&local_frame, kind, id, expected_codec)
        {
            if let Ok(mut guard) = self.decoded_objects.lock() {
                guard.insert(cache_key, decoded.clone(), decoded.len());
            }
            return Ok(Some(decoded));
        }

        let fmt_dom = domain.to_format();
        let Some((frame_bytes, _)) = self
            .http
            .get_pack(
                &fmt_dom,
                pack_id,
                Some(ByteRange {
                    offset,
                    length: frame_len,
                }),
            )
            .await
            .map_err(|err| {
                Error::from_store_error(
                    "get_object",
                    Some(ObjectDigest::from_core(id).to_string()),
                    err,
                )
            })?
        else {
            return Ok(None);
        };

        let decoded = self.decode_and_verify_frame(&frame_bytes, kind, id, expected_codec)?;
        if let Ok(mut guard) = self.decoded_objects.lock() {
            guard.insert(cache_key, decoded.clone(), decoded.len());
        }
        Ok(Some(decoded))
    }
}

#[cfg(feature = "gateway")]
#[async_trait]
impl ReadTransport for Arc<GatewayReadTransport> {
    async fn store_info(&self) -> Result<StoreInfo> {
        let (rec, store_now) = self
            .http
            .get_store()
            .await
            .map_err(|err| Error::from_store_error("store_info", None, err))?;
        Ok(StoreInfo {
            store_uuid: rec.uuid,
            catalog_id: CatalogId::from_bytes(rec.catalog_id()),
            store_now,
        })
    }

    async fn manifest_summary(
        &self,
        domain: &Domain,
        selector: Option<&Selector>,
    ) -> Result<Option<ManifestSummary>> {
        let sel = self.effective_selector(selector);
        let fmt_dom = domain.to_format();
        let res = self
            .http
            .catalog_manifest(&fmt_dom, sel.as_ref())
            .await
            .map_err(|err| {
                Error::from_store_error("manifest_summary", Some(domain.to_string()), err)
            })?;
        Ok(res.map(|(s, _)| ManifestSummary {
            epoch: s.epoch,
            seq: s.seq,
            hotcache_digest: ObjectDigest::from_core(s.hotcache_digest),
            snapshot_seq: s.snapshot_seq,
            timestamp_now: s.timestamp_now,
        }))
    }

    async fn get_object(
        &self,
        domain: &Domain,
        kind: ObjectKind,
        id: ObjectDigest,
    ) -> Result<Option<BlobChunk>> {
        let bytes = self
            .get_object_raw(domain, kind.to_core(), id.to_core())
            .await?;
        Ok(bytes.map(BlobChunk::from_bytes))
    }

    async fn has_objects(
        &self,
        domain: &Domain,
        items: &[(ObjectKind, ObjectDigest)],
    ) -> Result<Vec<bool>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<Digest> = items.iter().map(|(_, d)| d.to_core()).collect();
        let fmt_dom = domain.to_format();
        let (bits, _) =
            self.http.has(&fmt_dom, &ids).await.map_err(|err| {
                Error::from_store_error("has_objects", Some(domain.to_string()), err)
            })?;
        Ok(bits)
    }

    async fn open_blob(&self, domain: &Domain, id: BlobId) -> Result<BlobReader> {
        match id.to_core() {
            ContentRef::Inline(chunk_id) => {
                let bytes = self
                    .get_object_raw(domain, Kind::Chunk, chunk_id)
                    .await?
                    .ok_or_else(|| {
                        Error::new(ErrorKind::NotFound, format!("inline blob `{id}` not found"))
                            .with_operation("open_blob")
                            .with_subject(id.to_string())
                    })?;
                if bytes.len() > ChunkerProfile::production_ref().min() {
                    return Err(Error::new(
                        ErrorKind::IntegrityViolation,
                        "inline chunk exceeds production chunker min",
                    )
                    .with_operation("open_blob"));
                }
                Ok(BlobReader::from_single_chunk(BlobChunk::from_bytes(bytes)))
            }
            ContentRef::Chunked(manifest_id) => {
                let manifest_bytes = self
                    .get_object_raw(domain, Kind::Manifest, manifest_id)
                    .await?
                    .ok_or_else(|| {
                        Error::new(
                            ErrorKind::NotFound,
                            format!("blob manifest `{id}` not found"),
                        )
                        .with_operation("open_blob")
                        .with_subject(id.to_string())
                    })?;
                let manifest = CborManifestCodec.decode(&manifest_bytes).map_err(|err| {
                    Error::new(
                        ErrorKind::IntegrityViolation,
                        format!("invalid blob manifest: {err}"),
                    )
                    .with_operation("open_blob")
                })?;
                if !manifest.shaped(ChunkerProfile::production_ref()) {
                    return Err(Error::new(
                        ErrorKind::IntegrityViolation,
                        "blob manifest failed FastCDC shape validation",
                    )
                    .with_operation("open_blob"));
                }

                let total_size = manifest.size;
                let chunks = manifest.chunks;
                let transport = Arc::clone(self);
                let dom = domain.clone();
                let chunk_stream: ChunkStream = Box::pin(stream::unfold(
                    (transport, dom, chunks.into_iter()),
                    |(transport, dom, mut iter)| async move {
                        let (chunk_id, expected_len) = iter.next()?;
                        let item = match transport.get_object_raw(&dom, Kind::Chunk, chunk_id).await
                        {
                            Ok(Some(bytes)) => {
                                if bytes.len() as u64 != expected_len {
                                    Err(Error::new(
                                        ErrorKind::IntegrityViolation,
                                        format!(
                                            "chunk {} length {} != manifest length {expected_len}",
                                            ObjectDigest::from_core(chunk_id),
                                            bytes.len()
                                        ),
                                    )
                                    .with_operation("open_blob"))
                                } else {
                                    Ok(BlobChunk::from_bytes(bytes))
                                }
                            }
                            Ok(None) => Err(Error::new(
                                ErrorKind::NotFound,
                                format!("missing chunk {}", ObjectDigest::from_core(chunk_id)),
                            )
                            .with_operation("open_blob")),
                            Err(err) => Err(err),
                        };
                        Some((item, (transport, dom, iter)))
                    },
                ));
                Ok(BlobReader::new(chunk_stream, Some(total_size)))
            }
        }
    }

    async fn open_blob_range(
        &self,
        domain: &Domain,
        id: BlobId,
        start: u64,
        end_inclusive: u64,
    ) -> Result<BlobReader> {
        if start > end_inclusive {
            return Err(Error::invalid_input(format!(
                "invalid byte range {start}..={end_inclusive}"
            ))
            .with_operation("open_blob_range"));
        }

        let range_len = end_inclusive
            .saturating_sub(start)
            .checked_add(1)
            .ok_or_else(|| Error::invalid_input("byte range length overflowed u64"))?;

        match id.to_core() {
            ContentRef::Inline(chunk_id) => {
                let bytes = self
                    .get_object_raw(domain, Kind::Chunk, chunk_id)
                    .await?
                    .ok_or_else(|| {
                        Error::new(ErrorKind::NotFound, format!("inline blob `{id}` not found"))
                            .with_operation("open_blob_range")
                    })?;
                if end_inclusive >= bytes.len() as u64 {
                    return Err(Error::invalid_input(format!(
                        "byte range {start}..={end_inclusive} exceeds blob length {}",
                        bytes.len()
                    ))
                    .with_operation("open_blob_range"));
                }
                let s = usize::try_from(start)
                    .map_err(|_| Error::invalid_input("range start exceeds usize"))?;
                let e = usize::try_from(end_inclusive.saturating_add(1))
                    .map_err(|_| Error::invalid_input("range end exceeds usize"))?;
                Ok(BlobReader::from_single_chunk(BlobChunk::from_bytes(
                    bytes.slice(s..e),
                )))
            }
            ContentRef::Chunked(manifest_id) => {
                let manifest_bytes = self
                    .get_object_raw(domain, Kind::Manifest, manifest_id)
                    .await?
                    .ok_or_else(|| {
                        Error::new(
                            ErrorKind::NotFound,
                            format!("blob manifest `{id}` not found"),
                        )
                        .with_operation("open_blob_range")
                    })?;
                let manifest = CborManifestCodec.decode(&manifest_bytes).map_err(|err| {
                    Error::new(
                        ErrorKind::IntegrityViolation,
                        format!("invalid blob manifest: {err}"),
                    )
                    .with_operation("open_blob_range")
                })?;
                if !manifest.shaped(ChunkerProfile::production_ref()) {
                    return Err(Error::new(
                        ErrorKind::IntegrityViolation,
                        "blob manifest failed FastCDC shape validation",
                    )
                    .with_operation("open_blob_range"));
                }
                if end_inclusive >= manifest.size {
                    return Err(Error::invalid_input(format!(
                        "byte range {start}..={end_inclusive} exceeds blob length {}",
                        manifest.size
                    ))
                    .with_operation("open_blob_range"));
                }

                // Collect only chunks overlapping [start, end_inclusive].
                let mut slices: Vec<(Digest, u64, usize, usize)> = Vec::new();
                let mut cursor = 0u64;
                for (chunk_id, chunk_len) in manifest.chunks {
                    let chunk_end_excl = cursor.saturating_add(chunk_len);
                    if chunk_end_excl > start && cursor <= end_inclusive {
                        let local_start = start.saturating_sub(cursor);
                        let local_end_excl = end_inclusive
                            .saturating_add(1)
                            .min(chunk_end_excl)
                            .saturating_sub(cursor);
                        let s = usize::try_from(local_start)
                            .map_err(|_| Error::invalid_input("chunk range start overflow"))?;
                        let e = usize::try_from(local_end_excl)
                            .map_err(|_| Error::invalid_input("chunk range end overflow"))?;
                        slices.push((chunk_id, chunk_len, s, e));
                    }
                    cursor = chunk_end_excl;
                    if cursor > end_inclusive {
                        break;
                    }
                }

                let transport = Arc::clone(self);
                let dom = domain.clone();
                let chunk_stream: ChunkStream = Box::pin(stream::unfold(
                    (transport, dom, slices.into_iter()),
                    |(transport, dom, mut iter)| async move {
                        let (chunk_id, expected_len, s, e) = iter.next()?;
                        let item = match transport.get_object_raw(&dom, Kind::Chunk, chunk_id).await
                        {
                            Ok(Some(bytes)) => {
                                if bytes.len() as u64 != expected_len {
                                    Err(Error::new(
                                        ErrorKind::IntegrityViolation,
                                        format!(
                                            "chunk {} length {} != manifest length {expected_len}",
                                            ObjectDigest::from_core(chunk_id),
                                            bytes.len()
                                        ),
                                    )
                                    .with_operation("open_blob_range"))
                                } else {
                                    Ok(BlobChunk::from_bytes(bytes.slice(s..e)))
                                }
                            }
                            Ok(None) => Err(Error::new(
                                ErrorKind::NotFound,
                                format!("missing chunk {}", ObjectDigest::from_core(chunk_id)),
                            )
                            .with_operation("open_blob_range")),
                            Err(err) => Err(err),
                        };
                        Some((item, (transport, dom, iter)))
                    },
                ));
                Ok(BlobReader::new(chunk_stream, Some(range_len)))
            }
        }
    }

    async fn catalog_get(
        &self,
        domain: &Domain,
        namespace: &Namespace,
        key: &[u8],
        selector: Option<&Selector>,
    ) -> Result<Option<CatalogEntry>> {
        let sel = self.effective_selector(selector);
        let fmt_dom = domain.to_format();
        let res = self
            .http
            .catalog_get(&fmt_dom, namespace.as_bytes(), key, sel.as_ref())
            .await
            .map_err(|err| {
                Error::from_store_error("catalog_get", Some(namespace.to_string()), err)
            })?;
        Ok(res.map(|(row, _)| CatalogEntry {
            key: row.key,
            content_id: ObjectDigest::from_core(row.content_id),
            variant_id: ObjectDigest::from_core(row.variant_id),
            metadata: row.metadata,
        }))
    }

    async fn catalog_get_all(
        &self,
        domain: &Domain,
        namespace: &Namespace,
        key: &[u8],
        selector: Option<&Selector>,
    ) -> Result<Vec<CatalogVariant>> {
        let sel = self.effective_selector(selector);
        let fmt_dom = domain.to_format();
        let Some((rows, _)) = self
            .http
            .catalog_get_all(&fmt_dom, namespace.as_bytes(), key, sel.as_ref())
            .await
            .map_err(|err| {
                Error::from_store_error("catalog_get_all", Some(namespace.to_string()), err)
            })?
        else {
            return Ok(Vec::new());
        };
        rows.into_iter()
            .map(|r| {
                let labels = r
                    .labels
                    .iter()
                    .map(ScopedLabel::from_catalog)
                    .collect::<Result<Vec<_>>>()?;
                Ok(CatalogVariant {
                    variant_id: ObjectDigest::from_core(r.variant_id),
                    content_id: ObjectDigest::from_core(r.content_id),
                    kind: CatalogVariantKind::from_catalog(r.kind),
                    attested_at: r.attested_at,
                    metadata: r.metadata,
                    labels,
                })
            })
            .collect()
    }

    async fn catalog_scan_page(
        &self,
        domain: &Domain,
        namespace: &Namespace,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
        selector: Option<&Selector>,
    ) -> Result<CatalogScanPage> {
        let sel = self.effective_selector(selector);
        let fmt_dom = domain.to_format();
        let (rows, next_after, _) = self
            .http
            .catalog_scan(
                &fmt_dom,
                namespace.as_bytes(),
                prefix,
                limit as u64,
                after,
                sel.as_ref(),
            )
            .await
            .map_err(|err| {
                Error::from_store_error("catalog_scan_page", Some(namespace.to_string()), err)
            })?;
        let entries = rows
            .into_iter()
            .map(|r| CatalogEntry {
                key: r.key,
                content_id: ObjectDigest::from_core(r.content_id),
                variant_id: ObjectDigest::from_core(r.variant_id),
                metadata: r.metadata,
            })
            .collect();
        Ok(CatalogScanPage {
            entries,
            next_after,
        })
    }

    fn effective_catalog_selector(&self, selector: Option<&Selector>) -> CatalogSelector {
        self.effective_selector(selector)
            .unwrap_or_else(permissive_catalog_selector)
    }

    async fn load_raw_catalog_variants(
        &self,
        domain: &Domain,
        namespace: &[u8],
        key: &[u8],
        selector: Option<&Selector>,
    ) -> Result<(Vec<CatalogVariantRaw>, RecallSet)> {
        let sel = self.effective_selector(selector);
        let fmt_dom = domain.to_format();
        let Some((rows, _)) = self
            .http
            .catalog_get_all(&fmt_dom, namespace, key, sel.as_ref())
            .await
            .map_err(|err| Error::from_store_error("resolve_ref", Some(domain.to_string()), err))?
        else {
            return Ok((Vec::new(), RecallSet::empty()));
        };
        let variants = rows
            .into_iter()
            .map(|row| CatalogVariantRaw {
                ns: namespace.to_vec(),
                key: key.to_vec(),
                variant_id: row.variant_id,
                content_id: row.content_id,
                unsigned_payload_hash: Digest::ZERO,
                writer_token_id: Digest::ZERO,
                raw_signature: Vec::new(),
                labels: row.labels,
                attested_at: row.attested_at,
                metadata: row.metadata,
                kind: row.kind,
            })
            .collect();
        Ok((variants, RecallSet::empty()))
    }

    async fn load_recall_set(&self, _domain: &Domain) -> Result<RecallSet> {
        Ok(RecallSet::empty())
    }

    async fn read_wal(
        &self,
        _domain: &Domain,
        _writer: &WriterId,
        _seq: u64,
    ) -> Result<Option<BlobChunk>> {
        Err(Error::new(
            ErrorKind::InvalidConfig,
            "raw WAL segment reads are only supported on direct store transports",
        )
        .with_operation("read_wal"))
    }

    async fn list_catalog_manifests(&self, _domain: &Domain) -> Result<Vec<String>> {
        Err(Error::new(
            ErrorKind::InvalidConfig,
            "raw catalog manifest listing is only supported on direct store transports",
        )
        .with_operation("list_catalog_manifests"))
    }
}

#[cfg(feature = "gateway")]
pub(crate) struct GatewayWriteTransport {
    http: HttpGatewayClient,
    base_url: url::Url,
    allowed_homes: Vec<url::Url>,
    connect_timeout: Duration,
    request_timeout: Duration,
    credentials: Credentials,
    write_cap: Option<WriteCapability>,
    clock: Arc<dyn Clock>,
    nonces: Arc<dyn NonceSource>,
    max_retries: usize,
    catalog_id: OnceCell<[u8; 16]>,
    seal_at: usize,
    max_wal_publish_retries: usize,
    local_pack_cache_dir: Option<PathBuf>,
}

#[cfg(feature = "gateway")]
impl GatewayWriteTransport {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        http: HttpGatewayClient,
        base_url: url::Url,
        allowed_homes: Vec<url::Url>,
        connect_timeout: Duration,
        request_timeout: Duration,
        credentials: Credentials,
        write_cap: Option<WriteCapability>,
        clock: Arc<dyn Clock>,
        nonces: Arc<dyn NonceSource>,
        max_retries: usize,
        seal_at: usize,
        max_wal_publish_retries: usize,
        local_pack_cache_dir: Option<PathBuf>,
    ) -> Self {
        Self {
            http,
            base_url,
            allowed_homes,
            connect_timeout,
            request_timeout,
            credentials,
            write_cap,
            clock,
            nonces,
            max_retries,
            catalog_id: OnceCell::new(),
            seal_at,
            max_wal_publish_retries,
            local_pack_cache_dir,
        }
    }

    fn http_for_admin(&self, admin: &AdminCapability) -> Result<HttpGatewayClient> {
        let creds = admin.credentials();
        if creds.token() == self.credentials.token() {
            return Ok(self.http.clone());
        }
        let builder = terrane_store::reqwest::Client::builder()
            .connect_timeout(self.connect_timeout)
            .timeout(self.request_timeout);
        let client = HttpGatewayClient::with_client_builder(
            builder,
            self.base_url.clone(),
            creds.token().clone(),
            creds.holder_key().clone_dalek(),
            Arc::clone(&self.clock),
            Arc::clone(&self.nonces),
            self.max_retries,
        )
        .map_err(|err| Error::from_store_error("recall", None, err))?
        .with_allowed_homes(self.allowed_homes.clone());
        Ok(client)
    }

    fn select_writer(&self) -> Result<WriterId> {
        if let Some(ref cap) = self.write_cap {
            return Ok(cap.select_writer());
        }
        self.credentials.writer_id().ok_or_else(|| {
            Error::invalid_config(
                "gateway credentials lack a `writer_id` claim; configure \
                 ClientBuilder::write_capability or use a token carrying `writer_id`",
            )
            .with_operation("begin_write")
        })
    }

    async fn resolve_catalog_id(&self) -> Result<[u8; 16]> {
        let cid = self
            .catalog_id
            .get_or_try_init(|| async {
                let (rec, _) = self
                    .http
                    .get_store()
                    .await
                    .map_err(|err| Error::from_store_error("publish_wal", None, err))?;
                Ok::<[u8; 16], Error>(rec.catalog_id())
            })
            .await?;
        Ok(*cid)
    }

    pub(crate) async fn has_batch_raw(&self, domain: &Domain, ids: &[Digest]) -> Result<Vec<bool>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let fmt_dom = domain.to_format();
        let (bits, _) =
            self.http.has(&fmt_dom, ids).await.map_err(|err| {
                Error::from_store_error("has_objects", Some(domain.to_string()), err)
            })?;
        Ok(bits)
    }

    pub(crate) async fn upload_wal_pack(
        &self,
        domain: &Domain,
        writer_id: &WriterId,
        pack_bytes: Vec<u8>,
    ) -> Result<UploadedPackRef> {
        let idx = index_of(&pack_bytes).map_err(|err| {
            Error::new(ErrorKind::Internal, format!("index delta pack: {err}"))
                .with_operation("upload_wal_pack")
        })?;
        let pack_id = idx.pack;
        let pack_len = pack_bytes.len() as u64;
        let body = Bytes::from(pack_bytes);
        let fmt_dom = domain.to_format();

        for attempt in 0..MAX_WAL_PACK_PENDING_POLLS {
            match self
                .http
                .put_wal_pack(&fmt_dom, writer_id.as_bytes(), pack_id, body.clone())
                .await
                .map_err(|err| {
                    Error::from_store_error(
                        "upload_wal_pack",
                        Some(PackId::from_core(pack_id).to_string()),
                        err,
                    )
                })? {
                WalPackPutOutcome::Stored { nonce, .. } => {
                    if let Some(ref root) = self.local_pack_cache_dir {
                        record_disk_cached_pack(root, domain, pack_id, &body, &idx);
                    }
                    return Ok(UploadedPackRef {
                        pack_id: PackId::from_core(pack_id),
                        nonce,
                        pack_bytes: pack_len,
                    });
                }
                WalPackPutOutcome::Pending { .. } => {
                    let delay_ms = (25u64 << attempt.min(5)).min(1_000);
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
            }
        }

        Err(Error::new(
            ErrorKind::Unavailable,
            format!(
                "gateway returned 202 Pending for delta pack {} across {MAX_WAL_PACK_PENDING_POLLS} attempts",
                PackId::from_core(pack_id)
            ),
        )
        .with_operation("upload_wal_pack")
        .with_http_status(202)
        .with_retry(RetryAdvice::Retry {
            after: Some(Duration::from_secs(1)),
        }))
    }
}

#[cfg(feature = "gateway")]
#[async_trait]
impl WriteTransport for Arc<GatewayWriteTransport> {
    fn begin_write(&self, _domain: &Domain) -> Result<(WriterId, WriteSessionBackend)> {
        let writer_id = self.select_writer()?;
        Ok((
            writer_id,
            WriteSessionBackend::Gateway {
                transport: Arc::clone(self),
                seal_at: self.seal_at,
                seen: std::collections::BTreeSet::new(),
                data_bodies: Vec::new(),
                data_bytes: 0,
                meta_bodies: Vec::new(),
                meta_bytes: 0,
                uploaded: Vec::new(),
                codec: HardenedZstdCodec::default(),
            },
        ))
    }

    fn begin_write_as(
        &self,
        _domain: &Domain,
        writer_id: WriterId,
    ) -> Result<(WriterId, WriteSessionBackend)> {
        if let Some(ref cap) = self.write_cap
            && !cap.writer_ids().contains(&writer_id)
        {
            return Err(Error::invalid_config(format!(
                "writer_id `{writer_id}` is not authorized by this client's WriteCapability"
            ))
            .with_operation("begin_write_as")
            .with_subject(writer_id.to_string()));
        }
        if let Some(bound) = self.credentials.writer_id()
            && bound != writer_id
        {
            return Err(Error::invalid_config(format!(
                "writer_id `{writer_id}` conflicts with token-bound writer_id `{bound}`"
            ))
            .with_operation("begin_write_as")
            .with_subject(writer_id.to_string()));
        }
        Ok((
            writer_id,
            WriteSessionBackend::Gateway {
                transport: Arc::clone(self),
                seal_at: self.seal_at,
                seen: std::collections::BTreeSet::new(),
                data_bodies: Vec::new(),
                data_bytes: 0,
                meta_bodies: Vec::new(),
                meta_bytes: 0,
                uploaded: Vec::new(),
                codec: HardenedZstdCodec::default(),
            },
        ))
    }

    async fn publish_wal(
        &self,
        domain: &Domain,
        delta: &SealedDelta,
        entries: &[WalEntrySpec],
    ) -> Result<WalPublishReceipt> {
        if entries.is_empty() {
            return Err(
                Error::invalid_input("publish_wal requires at least one WAL entry")
                    .with_operation("publish_wal"),
            );
        }
        if &delta.domain != domain {
            return Err(Error::invalid_input(format!(
                "SealedDelta domain `{}` does not match target domain `{domain}`",
                delta.domain
            ))
            .with_operation("publish_wal"));
        }

        let catalog_id = self.resolve_catalog_id().await?;
        let now = self.clock.realtime_secs();
        let wal_entries: Vec<WalEntry> = entries
            .iter()
            .map(|spec| spec.to_catalog_entry(now))
            .collect::<Result<Vec<_>>>()?;

        let raw_packs: Vec<(Digest, Vec<u8>)> = delta
            .packs
            .iter()
            .map(|p| (p.pack_id.to_core(), p.nonce.to_vec()))
            .collect();
        let deduped_packs = dedup_delta_packs(&raw_packs);
        let root = merkle_root(&wal_entries).map_err(|err| {
            Error::new(
                ErrorKind::Internal,
                format!("compute WAL merkle root: {err}"),
            )
            .with_operation("publish_wal")
            .with_source(err)
        })?;

        let sig_scheme = Ed25519StrictScheme;
        let holder_seed = self.credentials.holder_key().as_dalek().to_bytes();
        let signer = sig_scheme.public_key(&holder_seed).map_err(|err| {
            Error::new(ErrorKind::Internal, format!("derive signer key: {err}"))
                .with_operation("publish_wal")
                .with_source(err)
        })?;

        let fmt_dom = domain.to_format();
        let mut retries = 0usize;

        loop {
            let (next_seq, prev_wal_hash, _) = self
                .http
                .get_wal_head(&fmt_dom, delta.writer_id.as_bytes())
                .await
                .map_err(|err| {
                    Error::from_store_error(
                        "publish_wal",
                        Some(format!("{domain}/wal/{}", delta.writer_id)),
                        err,
                    )
                })?;

            let mut header = SegmentHeader {
                catalog_id: catalog_id.to_vec(),
                domain: fmt_dom.clone(),
                writer_id: delta.writer_id.as_bytes().to_vec(),
                seq: next_seq,
                prev_wal_hash,
                base_l1_epoch: 0,
                delta_packs: deduped_packs.clone(),
                token: self.credentials.token().clone(),
                segment_merkle_root: root,
                filter_summary: Vec::new(),
                signer: signer.clone(),
                caller_token: None,
                signature: Vec::new(),
            };
            let preimage = segment_preimage(&header).map_err(|err| {
                Error::new(ErrorKind::Internal, format!("encode WAL preimage: {err}"))
                    .with_operation("publish_wal")
                    .with_source(err)
            })?;
            header.signature = sig_scheme.sign(&holder_seed, &preimage).map_err(|err| {
                Error::new(ErrorKind::Internal, format!("sign WAL header: {err}"))
                    .with_operation("publish_wal")
                    .with_source(err)
            })?;

            let segment = WalSegment {
                header,
                entries: wal_entries.clone(),
            };
            let seg_hash = segment_hash(&segment).map_err(|err| {
                Error::new(ErrorKind::Internal, format!("hash WAL segment: {err}"))
                    .with_operation("publish_wal")
                    .with_source(err)
            })?;
            let encoded = segment.encode().map_err(|err| {
                Error::new(ErrorKind::Internal, format!("encode WAL segment: {err}"))
                    .with_operation("publish_wal")
                    .with_source(err)
            })?;

            match self
                .http
                .append_wal(&fmt_dom, delta.writer_id.as_bytes(), Bytes::from(encoded))
                .await
            {
                Ok(WalAppendOutcome::Created { store_now }) => {
                    return Ok(WalPublishReceipt {
                        writer_id: delta.writer_id.clone(),
                        seq: next_seq,
                        segment_hash: ObjectDigest::from_core(seg_hash),
                        store_now,
                        retries,
                    });
                }
                Ok(WalAppendOutcome::Conflict { .. }) => {
                    if retries >= self.max_wal_publish_retries {
                        return Err(Error::new(
                            ErrorKind::Conflict,
                            format!(
                                "gateway WAL append exhausted {} CAS retries for writer `{}`",
                                self.max_wal_publish_retries, delta.writer_id
                            ),
                        )
                        .with_operation("publish_wal")
                        .with_subject(format!("{domain}/wal/{}", delta.writer_id))
                        .with_http_status(412)
                        .with_retry(RetryAdvice::RereadBeforeRetry { after: None }));
                    }
                    retries += 1;
                }
                Err(err) => {
                    // `WalWriteReread` maps strictly to `ErrorKind::UncertainCommit`
                    // with `RetryAdvice::RereadBeforeRetry` and is NEVER retried blindly.
                    return Err(Error::from_store_error(
                        "publish_wal",
                        Some(format!("{domain}/wal/{}", delta.writer_id)),
                        err,
                    ));
                }
            }
        }
    }

    async fn endorse(&self, domain: &Domain, endorsement: &SignedEndorsement) -> Result<u64> {
        let fmt_dom = domain.to_format();
        self.http
            .endorse(&fmt_dom, endorsement.as_catalog())
            .await
            .map_err(|err| Error::from_store_error("endorse", Some(domain.to_string()), err))
    }

    async fn recall(
        &self,
        domain: &Domain,
        admin: &AdminCapability,
        recall: &RecallRequest,
    ) -> Result<u64> {
        let http = self.http_for_admin(admin)?;
        let entry = recall.to_catalog_entry(self.clock.realtime_secs());
        let fmt_dom = domain.to_format();
        http.recall(&fmt_dom, &entry, recall.root_block())
            .await
            .map_err(|err| Error::from_store_error("recall", Some(domain.to_string()), err))
    }

    async fn recall_global(&self, admin: &AdminCapability, recall: &RecallRequest) -> Result<u64> {
        let http = self.http_for_admin(admin)?;
        let entry = recall.to_catalog_entry(self.clock.realtime_secs());
        http.global_recall(&entry, recall.root_block())
            .await
            .map_err(|err| Error::from_store_error("recall_global", None, err))
    }

    fn build_signed_commit(
        &self,
        writer_id: &WriterId,
        tree_id: TreeId,
        parents: Vec<CommitId>,
        author: &str,
        message: &str,
        time: Option<u64>,
    ) -> Result<(CommitId, Vec<u8>)> {
        let creds = match &self.write_cap {
            Some(cap) => cap.credentials_for(writer_id),
            None => &self.credentials,
        };
        let ts = time.unwrap_or_else(|| self.clock.realtime_secs());
        build_signed_commit_with_credentials(creds, tree_id, parents, author, message, ts)
    }
}

// ---------------------------------------------------------------------------
// HybridZonal read transport (direct ReadOnly zonal bucket + optional gateway)
// ---------------------------------------------------------------------------

#[cfg(feature = "gateway")]
pub(crate) struct HybridReadTransport {
    direct: Arc<DirectReadTransport>,
    gateway: Arc<GatewayReadTransport>,
    consistency: ReadConsistency,
}

#[cfg(feature = "gateway")]
impl HybridReadTransport {
    pub(crate) fn new(
        direct: Arc<DirectReadTransport>,
        gateway: Arc<GatewayReadTransport>,
        consistency: ReadConsistency,
    ) -> Self {
        Self {
            direct,
            gateway,
            consistency,
        }
    }
}

#[cfg(feature = "gateway")]
#[async_trait]
impl ReadTransport for HybridReadTransport {
    async fn store_info(&self) -> Result<StoreInfo> {
        match self.consistency {
            ReadConsistency::EventualDirect => self.direct.store_info().await,
            ReadConsistency::StrongViaGateway => self.gateway.store_info().await,
        }
    }

    async fn manifest_summary(
        &self,
        domain: &Domain,
        selector: Option<&Selector>,
    ) -> Result<Option<ManifestSummary>> {
        match self.consistency {
            ReadConsistency::EventualDirect => self.direct.manifest_summary(domain, selector).await,
            ReadConsistency::StrongViaGateway => {
                self.gateway.manifest_summary(domain, selector).await
            }
        }
    }

    async fn get_object(
        &self,
        domain: &Domain,
        kind: ObjectKind,
        id: ObjectDigest,
    ) -> Result<Option<BlobChunk>> {
        match self.direct.get_object(domain, kind, id).await? {
            Some(chunk) => Ok(Some(chunk)),
            None if self.consistency == ReadConsistency::StrongViaGateway => {
                self.gateway.get_object(domain, kind, id).await
            }
            None => Ok(None),
        }
    }

    async fn has_objects(
        &self,
        domain: &Domain,
        items: &[(ObjectKind, ObjectDigest)],
    ) -> Result<Vec<bool>> {
        match self.consistency {
            ReadConsistency::EventualDirect => self.direct.has_objects(domain, items).await,
            ReadConsistency::StrongViaGateway => self.gateway.has_objects(domain, items).await,
        }
    }

    async fn open_blob(&self, domain: &Domain, id: BlobId) -> Result<BlobReader> {
        match self.direct.open_blob(domain, id).await {
            Ok(reader) => Ok(reader),
            Err(err)
                if err.is_not_found() && self.consistency == ReadConsistency::StrongViaGateway =>
            {
                self.gateway.open_blob(domain, id).await
            }
            Err(err) => Err(err),
        }
    }

    async fn open_blob_range(
        &self,
        domain: &Domain,
        id: BlobId,
        start: u64,
        end_inclusive: u64,
    ) -> Result<BlobReader> {
        match self
            .direct
            .open_blob_range(domain, id, start, end_inclusive)
            .await
        {
            Ok(reader) => Ok(reader),
            Err(err)
                if err.is_not_found() && self.consistency == ReadConsistency::StrongViaGateway =>
            {
                self.gateway
                    .open_blob_range(domain, id, start, end_inclusive)
                    .await
            }
            Err(err) => Err(err),
        }
    }

    async fn catalog_get(
        &self,
        domain: &Domain,
        namespace: &Namespace,
        key: &[u8],
        selector: Option<&Selector>,
    ) -> Result<Option<CatalogEntry>> {
        match self.consistency {
            ReadConsistency::EventualDirect => {
                self.direct
                    .catalog_get(domain, namespace, key, selector)
                    .await
            }
            ReadConsistency::StrongViaGateway => {
                self.gateway
                    .catalog_get(domain, namespace, key, selector)
                    .await
            }
        }
    }

    async fn catalog_get_all(
        &self,
        domain: &Domain,
        namespace: &Namespace,
        key: &[u8],
        selector: Option<&Selector>,
    ) -> Result<Vec<CatalogVariant>> {
        match self.consistency {
            ReadConsistency::EventualDirect => {
                self.direct
                    .catalog_get_all(domain, namespace, key, selector)
                    .await
            }
            ReadConsistency::StrongViaGateway => {
                self.gateway
                    .catalog_get_all(domain, namespace, key, selector)
                    .await
            }
        }
    }

    async fn catalog_scan_page(
        &self,
        domain: &Domain,
        namespace: &Namespace,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
        selector: Option<&Selector>,
    ) -> Result<CatalogScanPage> {
        match self.consistency {
            ReadConsistency::EventualDirect => {
                self.direct
                    .catalog_scan_page(domain, namespace, prefix, after, limit, selector)
                    .await
            }
            ReadConsistency::StrongViaGateway => {
                self.gateway
                    .catalog_scan_page(domain, namespace, prefix, after, limit, selector)
                    .await
            }
        }
    }

    fn effective_catalog_selector(&self, selector: Option<&Selector>) -> CatalogSelector {
        match self.consistency {
            ReadConsistency::EventualDirect => self.direct.effective_catalog_selector(selector),
            ReadConsistency::StrongViaGateway => self.gateway.effective_catalog_selector(selector),
        }
    }

    async fn load_raw_catalog_variants(
        &self,
        domain: &Domain,
        namespace: &[u8],
        key: &[u8],
        selector: Option<&Selector>,
    ) -> Result<(Vec<CatalogVariantRaw>, RecallSet)> {
        match self.consistency {
            ReadConsistency::EventualDirect => {
                self.direct
                    .load_raw_catalog_variants(domain, namespace, key, selector)
                    .await
            }
            ReadConsistency::StrongViaGateway => {
                self.gateway
                    .load_raw_catalog_variants(domain, namespace, key, selector)
                    .await
            }
        }
    }

    async fn load_recall_set(&self, domain: &Domain) -> Result<RecallSet> {
        match self.consistency {
            ReadConsistency::EventualDirect => self.direct.load_recall_set(domain).await,
            ReadConsistency::StrongViaGateway => self.gateway.load_recall_set(domain).await,
        }
    }

    async fn read_wal(
        &self,
        domain: &Domain,
        writer: &WriterId,
        seq: u64,
    ) -> Result<Option<BlobChunk>> {
        self.direct.read_wal(domain, writer, seq).await
    }

    async fn list_catalog_manifests(&self, domain: &Domain) -> Result<Vec<String>> {
        self.direct.list_catalog_manifests(domain).await
    }
}
