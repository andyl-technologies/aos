//! Streaming delta-pack writer ([`StreamingPackWriter`]) and CAS-retrying
//! signed WAL publisher ([`WalPublisher`]).
//!
//! Together with [`crate::client::CatalogClient`] and
//! [`crate::client::DemandPackReader`], these provide a single shared
//! end-to-end streaming object/WAL pipeline for `terrane`, `terraned`,
//! `terrane-jobs`, and surface ingestors:
//!
//! - [`StreamingPackWriter`] streams an [`tokio::io::AsyncRead`] through
//!   [`StreamingChunker`], deduplicates against an optional `Has` check,
//!   compresses frames with [`HardenedZstdCodec`], seals separate `Data` and
//!   `Metadata` `TRNPACK` packs at [`SEAL_AT`] (32 MiB), and uploads each
//!   immutable `.pack` + `.idx` pair under `<domain>/wal/<writer>/packs/`.
//! - [`WalPublisher`] appends signed sequential [`WalSegment`]s via
//!   create-if-absent (`If-None-Match: *`) with a CAS [`CreateOutcome::Taken`]
//!   retry loop that **preserves already-uploaded `delta_packs`** across
//!   retries without re-uploading any pack.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use ed25519_dalek::SigningKey;
use terrane_authz::Token;
use terrane_catalog::multimap::Manifest as CatalogManifest;
use terrane_catalog::wal::{
    GENESIS_HASH, SegmentHeader, WalEntry, WalSegment, dedup_delta_packs, merkle_root,
    segment_hash, segment_preimage,
};
use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::chunker::{ChunkerProfile, StreamingChunker};
use terrane_core::content::{CborManifestCodec, Manifest, ManifestCodec as _};
use terrane_core::ident::object_id;
use terrane_format::commit::{Ed25519StrictScheme, SignatureScheme as _};
use terrane_format::domain::Domain;
use terrane_format::keys::{CatalogKey, NONCE_BYTES, StoreKey, valid_writer_name};
use terrane_format::records::StoreRecord;
use terrane_format::wal_keys::WalKey;
use terrane_pack::{
    HardenedZstdCodec, PackBody, PackCodec, PackFlag, SEAL_AT, ZstdCodec as _, close_pack,
    encode_index, index_of,
};
use tokio::io::{AsyncRead, AsyncReadExt as _};
use zeroize::Zeroize;

use crate::backend::ObjectStore;
use crate::clock::{Clock, NonceSource};
use crate::error::StoreError;
use crate::model::CreateOutcome;

/// Default maximum CAS retry attempts when appending a sequential WAL segment.
pub const MAX_WAL_PUBLISH_RETRIES: usize = 16;

/// Default number of writer slots in a [`BoundedWriterPool`].
pub const DEFAULT_WRITER_POOL_SIZE: usize = 64;

/// Maximum permitted writer slots in a [`BoundedWriterPool`] to keep
/// `Manifest.watermarks` strictly bounded even under high ephemeral CI churn.
pub const MAX_WRITER_POOL_SIZE: usize = 4096;

/// Bounded writer-ID pool (`<prefix>-00`..`<prefix>-{N-1}`) for ephemeral CI
/// runners and gateway tasks sharing a fixed set of WAL writer slots.
///
/// Prevents unbounded `Manifest.watermarks` growth when thousands of short-lived
/// CI jobs publish artifacts without dedicated long-lived writer identities.
/// Supports three selection modes:
///
/// - [`Self::next_slot`]: lock-free round-robin slot selection.
/// - [`Self::slot_for_key`]: deterministic BLAKE3 affinity mapping so repeated
///   publishes from the same runner/job stick to one slot.
/// - [`Self::lease_slot`]: RAII least-loaded slot lease minimizing concurrent
///   WAL CAS `CreateOutcome::Taken` retries across parallel tasks.
#[derive(Debug)]
pub struct BoundedWriterPool {
    prefix: String,
    slots: Vec<Vec<u8>>,
    in_flight: Vec<AtomicUsize>,
    cursor: AtomicUsize,
}

/// Active RAII lease over one writer slot returned by
/// [`BoundedWriterPool::lease_slot`].
#[derive(Debug)]
pub struct WriterSlotLease<'a> {
    pool: &'a BoundedWriterPool,
    index: usize,
}

impl WriterSlotLease<'_> {
    /// Returns the zero-based slot index within the pool.
    #[must_use]
    pub const fn index(&self) -> usize {
        self.index
    }

    /// Returns the canonical UTF-8 writer identifier bytes for this slot.
    #[must_use]
    pub fn writer_id(&self) -> &[u8] {
        &self.pool.slots[self.index]
    }
}

impl Drop for WriterSlotLease<'_> {
    fn drop(&mut self) {
        self.pool.in_flight[self.index].fetch_sub(1, Ordering::AcqRel);
    }
}

impl BoundedWriterPool {
    /// Creates a [`BoundedWriterPool`] with `pool_size` slots named
    /// `<prefix>-00`..`<prefix>-{pool_size - 1}` (zero-padded to at least 2
    /// decimal digits).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidBackendKey`] if `pool_size` is `0` or
    /// exceeds [`MAX_WRITER_POOL_SIZE`], or if `prefix` yields invalid WAL
    /// writer names.
    pub fn new(prefix: impl Into<String>, pool_size: usize) -> Result<Self, StoreError> {
        let prefix = prefix.into();
        if pool_size == 0 || pool_size > MAX_WRITER_POOL_SIZE {
            return Err(StoreError::InvalidBackendKey {
                key: prefix,
                reason: "writer pool size must be in 1..=4096",
            });
        }
        if prefix.is_empty() {
            return Err(StoreError::InvalidBackendKey {
                key: prefix,
                reason: "writer pool prefix must be non-empty",
            });
        }
        let max_index = pool_size - 1;
        let width = max_index.to_string().len().max(2);
        let mut slots = Vec::with_capacity(pool_size);
        let mut in_flight = Vec::with_capacity(pool_size);
        for idx in 0..pool_size {
            let name = format!("{prefix}-{idx:0width$}");
            if !valid_writer_name(name.as_bytes()) {
                return Err(StoreError::InvalidBackendKey {
                    key: name,
                    reason: "writer pool prefix produces invalid WAL writer identifier",
                });
            }
            slots.push(name.into_bytes());
            in_flight.push(AtomicUsize::new(0));
        }
        Ok(Self {
            prefix,
            slots,
            in_flight,
            cursor: AtomicUsize::new(0),
        })
    }

    /// Creates a [`BoundedWriterPool`] using the default `"writer"` prefix
    /// (`writer-00`..`writer-{pool_size - 1}`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidBackendKey`] if `pool_size` is out of range.
    pub fn with_default_prefix(pool_size: usize) -> Result<Self, StoreError> {
        Self::new("writer", pool_size)
    }

    /// Returns the configured slot prefix.
    #[must_use]
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Returns the fixed number of writer slots in this pool.
    #[must_use]
    pub fn pool_size(&self) -> usize {
        self.slots.len()
    }

    /// Returns all canonical writer slot identifiers in ascending order.
    #[must_use]
    pub fn all_slots(&self) -> &[Vec<u8>] {
        &self.slots
    }

    /// Returns the writer slot identifier at `index % self.pool_size()`.
    #[must_use]
    pub fn slot_name(&self, index: usize) -> &[u8] {
        &self.slots[index % self.slots.len()]
    }

    /// Selects the next writer slot in lock-free round-robin order.
    #[must_use]
    pub fn next_slot(&self) -> Vec<u8> {
        let idx = self.cursor.fetch_add(1, Ordering::Relaxed) % self.slots.len();
        self.slots[idx].clone()
    }

    /// Maps an arbitrary affinity key (e.g., CI runner hostname or token
    /// subject) deterministically to one bounded writer slot via BLAKE3.
    #[must_use]
    pub fn slot_for_key(&self, affinity_key: &[u8]) -> Vec<u8> {
        let digest = blake3::hash(affinity_key);
        let b = digest.as_bytes();
        let raw = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        let idx = (raw % (self.slots.len() as u64)) as usize;
        self.slots[idx].clone()
    }

    /// Acquires an RAII lease on the least-loaded writer slot (breaking ties
    /// round-robin) to minimize concurrent WAL sequence CAS contention.
    #[must_use]
    pub fn lease_slot(&self) -> WriterSlotLease<'_> {
        let n = self.slots.len();
        let start = self.cursor.fetch_add(1, Ordering::Relaxed) % n;
        let mut best_idx = start;
        let mut best_load = self.in_flight[start].load(Ordering::Acquire);

        if best_load > 0 {
            for offset in 1..n {
                let cand = (start + offset) % n;
                let load = self.in_flight[cand].load(Ordering::Acquire);
                if load < best_load {
                    best_load = load;
                    best_idx = cand;
                    if load == 0 {
                        break;
                    }
                }
            }
        }

        self.in_flight[best_idx].fetch_add(1, Ordering::AcqRel);
        WriterSlotLease {
            pool: self,
            index: best_idx,
        }
    }
}

/// Read buffer size (64 KiB) used by [`StreamingPackWriter::write_content_stream`].
const STREAM_CHUNK_READ_BUF: usize = 64 * 1024;

/// Metadata describing one uploaded delta pack `(pack_id, nonce)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadedDeltaPack {
    /// Content-addressed 32-byte pack identifier.
    pub pack_id: Digest,
    /// Per-upload 16-byte random nonce.
    pub nonce: [u8; NONCE_BYTES],
    /// Rendered object-store key of the `.pack` file.
    pub pack_key: String,
    /// Rendered object-store key of the sibling `.idx` file.
    pub index_key: String,
    /// Total encoded `.pack` byte size.
    pub pack_bytes: u64,
}

/// Optional async deduplication predicate queried before adding objects into a
/// new delta pack (returns `true` if `(kind, id)` already exists in the store).
#[async_trait::async_trait]
pub trait ObjectExistsCheck: Send + Sync {
    /// Returns `true` if object `(kind, id)` is already resolvable in the target domain.
    async fn exists(&self, kind: Kind, id: Digest) -> Result<bool, StoreError>;

    /// Batch-checks whether each `(kind, id)` in `items` is already resolvable
    /// in the target domain, returning one boolean per input item in order.
    ///
    /// The default implementation delegates element-by-element to
    /// [`Self::exists`]. Backends that support batched membership queries
    /// (such as HTTP gateways via `/v1/<domain>/has` or direct
    /// [`crate::client::CatalogClient::has_objects_in_state`]) should override
    /// this method to avoid one round-trip per object.
    async fn has_batch(&self, items: &[(Kind, Digest)]) -> Result<Vec<bool>, StoreError> {
        let mut out = Vec::with_capacity(items.len());
        for &(kind, id) in items {
            out.push(self.exists(kind, id).await?);
        }
        Ok(out)
    }
}

enum PackDestination {
    WalDelta { writer: Vec<u8> },
    MainPacks,
}

/// Streaming pack writer sealing `TRNPACK` + `.idx` pairs at [`SEAL_AT`]
/// (32 MiB) into either a writer's WAL inbox (`<domain>/wal/<writer>/packs/`)
/// or main domain packs (`<domain>/packs/`).
pub struct StreamingPackWriter<B: ?Sized> {
    store: Arc<B>,
    nonces: Arc<dyn NonceSource>,
    domain: Domain,
    destination: PackDestination,
    seal_at: usize,
    codec: HardenedZstdCodec,
    dedup: Option<Arc<dyn ObjectExistsCheck>>,
    seen_in_session: BTreeSet<(Kind, Digest)>,
    data_bodies: Vec<PackBody>,
    data_bytes: usize,
    meta_bodies: Vec<PackBody>,
    meta_bytes: usize,
    uploaded: Vec<UploadedDeltaPack>,
    uploaded_indexes: Vec<terrane_pack::PackIndex>,
}

impl<B: ?Sized> std::fmt::Debug for StreamingPackWriter<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamingPackWriter")
            .field("domain", &self.domain)
            .field("seal_at", &self.seal_at)
            .field("uploaded_packs", &self.uploaded.len())
            .finish()
    }
}

impl<B: ObjectStore + ?Sized> StreamingPackWriter<B> {
    /// Creates a [`StreamingPackWriter`] sealing WAL delta packs at [`SEAL_AT`]
    /// (32 MiB) into `<domain>/wal/<writer>/packs/`.
    #[must_use]
    pub fn new(
        store: Arc<B>,
        nonces: Arc<dyn NonceSource>,
        domain: Domain,
        writer: Vec<u8>,
    ) -> Self {
        Self::with_destination(store, nonces, domain, PackDestination::WalDelta { writer })
    }

    /// Creates a [`StreamingPackWriter`] sealing main domain packs at
    /// [`SEAL_AT`] (32 MiB) into `<domain>/packs/` in crash-safe `.pack` -> `.idx`
    /// publication order.
    #[must_use]
    pub fn for_main_packs(store: Arc<B>, nonces: Arc<dyn NonceSource>, domain: Domain) -> Self {
        Self::with_destination(store, nonces, domain, PackDestination::MainPacks)
    }

    fn with_destination(
        store: Arc<B>,
        nonces: Arc<dyn NonceSource>,
        domain: Domain,
        destination: PackDestination,
    ) -> Self {
        Self {
            store,
            nonces,
            domain,
            destination,
            seal_at: usize::try_from(SEAL_AT).unwrap_or(32 * 1024 * 1024),
            codec: HardenedZstdCodec::default(),
            dedup: None,
            seen_in_session: BTreeSet::new(),
            data_bodies: Vec::new(),
            data_bytes: 0,
            meta_bodies: Vec::new(),
            meta_bytes: 0,
            uploaded: Vec::new(),
            uploaded_indexes: Vec::new(),
        }
    }

    /// Configures an optional `Has` deduplication predicate to skip uploading
    /// chunks or metadata objects already present in the target domain.
    #[must_use]
    pub fn with_dedup(mut self, dedup: Arc<dyn ObjectExistsCheck>) -> Self {
        self.dedup = Some(dedup);
        self
    }

    /// Overrides the pack sealing threshold in bytes (defaults to [`SEAL_AT`] = 32 MiB).
    #[must_use]
    pub fn with_seal_at(mut self, seal_at: usize) -> Self {
        self.seal_at = seal_at.max(1);
        self
    }

    /// Returns the delta packs uploaded so far.
    #[must_use]
    pub fn uploaded_packs(&self) -> &[UploadedDeltaPack] {
        &self.uploaded
    }

    /// Compresses (with [`HardenedZstdCodec`]) and buffers one object `(kind, raw_payload)`,
    /// automatically sealing and uploading a `TRNPACK` + `.idx` pair if the
    /// lane reaches `seal_at`. Returns the object's canonical [`Digest`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on deduplication check, pack sealing, or upload failure.
    pub async fn add_object(
        &mut self,
        kind: Kind,
        raw_payload: &[u8],
    ) -> Result<Digest, StoreError> {
        let id = object_id(kind, raw_payload);
        if !self.seen_in_session.insert((kind, id)) {
            return Ok(id);
        }

        let (codec, stored_payload) = match self.codec.compress(raw_payload) {
            Ok(compressed) if compressed.len() < raw_payload.len() => (PackCodec::Zstd, compressed),
            _ => (PackCodec::Raw, raw_payload.to_vec()),
        };

        let approx_frame = 38usize.saturating_add(stored_payload.len());
        let body = PackBody {
            kind,
            id,
            codec,
            stored: stored_payload,
        };

        match PackFlag::of_kind(kind) {
            PackFlag::Data => {
                self.data_bodies.push(body);
                self.data_bytes = self.data_bytes.saturating_add(approx_frame);
                if self.data_bytes >= self.seal_at {
                    self.flush_lane(PackFlag::Data).await?;
                }
            }
            PackFlag::Metadata => {
                self.meta_bodies.push(body);
                self.meta_bytes = self.meta_bytes.saturating_add(approx_frame);
                if self.meta_bytes >= self.seal_at {
                    self.flush_lane(PackFlag::Metadata).await?;
                }
            }
        }

        Ok(id)
    }

    /// Streams bytes from `reader` through [`StreamingChunker`] using the
    /// canonical production FastCDC profile, writing chunks and (when larger
    /// than `profile.min()`) the CBOR file [`Manifest`] into sealed delta packs
    /// without buffering the entire input stream in RAM.
    ///
    /// Returns `(content_ref, total_bytes)`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on stream read, manifest encoding, or pack upload failure.
    pub async fn write_content_stream<R>(
        &mut self,
        reader: R,
    ) -> Result<(ContentRef, u64), StoreError>
    where
        R: AsyncRead + Unpin + Send,
    {
        self.write_content_stream_with_profile(reader, ChunkerProfile::production_ref())
            .await
    }

    /// Like [`Self::write_content_stream`], parameterized over an explicit
    /// [`ChunkerProfile`] (useful for tests with small chunk bounds).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on stream read, manifest encoding, or pack upload failure.
    pub async fn write_content_stream_with_profile<R>(
        &mut self,
        mut reader: R,
        profile: &ChunkerProfile,
    ) -> Result<(ContentRef, u64), StoreError>
    where
        R: AsyncRead + Unpin + Send,
    {
        let mut chunker = StreamingChunker::new(profile);
        let mut scratch = vec![0u8; STREAM_CHUNK_READ_BUF];
        let mut entries: Vec<(Digest, u64)> = Vec::new();
        let mut total_size = 0u64;

        loop {
            let n = reader.read(&mut scratch).await?;
            if n == 0 {
                break;
            }
            let mut ready_chunks: Vec<Vec<u8>> = Vec::new();
            chunker.push(&scratch[..n], |chunk| ready_chunks.push(chunk));
            for chunk in ready_chunks {
                let len = chunk.len() as u64;
                total_size =
                    total_size
                        .checked_add(len)
                        .ok_or_else(|| StoreError::InvalidResponse {
                            message: "content stream size overflowed u64".to_owned(),
                        })?;
                let id = self.add_object(Kind::Chunk, &chunk).await?;
                entries.push((id, len));
            }
        }

        let mut trailing: Vec<Vec<u8>> = Vec::new();
        chunker.finish(|chunk| trailing.push(chunk));
        for chunk in trailing {
            let len = chunk.len() as u64;
            total_size =
                total_size
                    .checked_add(len)
                    .ok_or_else(|| StoreError::InvalidResponse {
                        message: "content stream size overflowed u64".to_owned(),
                    })?;
            let id = self.add_object(Kind::Chunk, &chunk).await?;
            entries.push((id, len));
        }

        let min_u64 = profile.min() as u64;
        if entries.len() == 1 && total_size <= min_u64 {
            let (id, _) = entries.pop().ok_or_else(|| StoreError::InvalidResponse {
                message: "missing inline chunk entry".to_owned(),
            })?;
            return Ok((ContentRef::Inline(id), total_size));
        }

        let manifest = Manifest {
            size: total_size,
            chunks: entries,
        };
        let manifest_bytes =
            CborManifestCodec
                .encode(&manifest)
                .map_err(|err| StoreError::InvalidResponse {
                    message: format!("manifest encode failed: {err}"),
                })?;
        let manifest_id = self.add_object(Kind::Manifest, &manifest_bytes).await?;
        Ok((ContentRef::Chunked(manifest_id), total_size))
    }

    async fn flush_lane(&mut self, lane: PackFlag) -> Result<(), StoreError> {
        let mut bodies = match lane {
            PackFlag::Data => {
                self.data_bytes = 0;
                std::mem::take(&mut self.data_bodies)
            }
            PackFlag::Metadata => {
                self.meta_bytes = 0;
                std::mem::take(&mut self.meta_bodies)
            }
        };
        if bodies.is_empty() {
            return Ok(());
        }

        if let Some(ref dedup) = self.dedup {
            let keys: Vec<(Kind, Digest)> = bodies.iter().map(|b| (b.kind, b.id)).collect();
            let present = dedup.has_batch(&keys).await?;
            if present.len() != bodies.len() {
                return Err(StoreError::InvalidResponse {
                    message: format!(
                        "ObjectExistsCheck::has_batch returned {} entries for {} items",
                        present.len(),
                        bodies.len()
                    ),
                });
            }
            bodies = bodies
                .into_iter()
                .zip(present)
                .filter_map(|(body, exists)| (!exists).then_some(body))
                .collect();
            if bodies.is_empty() {
                return Ok(());
            }
        }

        let pack_bytes = close_pack(bodies).ok_or_else(|| StoreError::InvalidResponse {
            message: "failed to seal TRNPACK delta pack".to_owned(),
        })?;
        let idx = index_of(&pack_bytes).map_err(|err| StoreError::InvalidResponse {
            message: format!("failed to build pack index: {err}"),
        })?;
        let pack_id = idx.pack;
        let idx_bytes = encode_index(&idx).map_err(|err| StoreError::InvalidResponse {
            message: format!("failed to encode pack index: {err}"),
        })?;

        let nonce = self.nonces.next_nonce()?;
        let (pack_key, index_key) = match &self.destination {
            PackDestination::WalDelta { writer } => (
                (WalKey::DeltaPack {
                    domain: self.domain.clone(),
                    writer: writer.clone(),
                    id: pack_id,
                    nonce,
                })
                .render()?,
                (WalKey::DeltaIndex {
                    domain: self.domain.clone(),
                    writer: writer.clone(),
                    id: pack_id,
                    nonce,
                })
                .render()?,
            ),
            PackDestination::MainPacks => (
                (StoreKey::Pack {
                    domain: self.domain.clone(),
                    id: pack_id,
                    nonce,
                })
                .render()?,
                (StoreKey::Index {
                    domain: self.domain.clone(),
                    id: pack_id,
                    nonce,
                })
                .render()?,
            ),
        };

        let pack_len = pack_bytes.len() as u64;
        // Upload `.pack` BEFORE `.idx` (create-before-reference).
        let pack_out = self
            .store
            .create(&pack_key, Bytes::from(pack_bytes))
            .await?;
        if !matches!(pack_out, CreateOutcome::Created { .. }) {
            return Err(StoreError::InvalidResponse {
                message: format!("delta pack `{pack_key}` collided on fresh nonce"),
            });
        }
        let idx_out = self
            .store
            .create(&index_key, Bytes::from(idx_bytes))
            .await?;
        if !matches!(idx_out, CreateOutcome::Created { .. }) {
            return Err(StoreError::InvalidResponse {
                message: format!("delta index `{index_key}` collided on fresh nonce"),
            });
        }

        self.uploaded.push(UploadedDeltaPack {
            pack_id,
            nonce,
            pack_key,
            index_key,
            pack_bytes: pack_len,
        });
        self.uploaded_indexes.push(idx);
        Ok(())
    }

    /// Flushes all remaining buffered `Data` and `Metadata` objects into final
    /// sealed delta packs and returns the complete list of uploaded delta packs
    /// formatted for [`WalPublisher::publish`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if sealing or uploading any remaining pack fails.
    pub async fn finish(mut self) -> Result<Vec<UploadedDeltaPack>, StoreError> {
        self.flush_lane(PackFlag::Data).await?;
        self.flush_lane(PackFlag::Metadata).await?;
        Ok(self.uploaded)
    }

    /// Like [`Self::finish`], returning each uploaded delta pack paired with
    /// its in-memory [`terrane_pack::PackIndex`] so callers such as `terraned`
    /// can update live in-memory indexes without re-reading `.idx` from storage.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if sealing or uploading any remaining pack fails.
    pub async fn finish_with_indexes(
        mut self,
    ) -> Result<Vec<(UploadedDeltaPack, terrane_pack::PackIndex)>, StoreError> {
        self.flush_lane(PackFlag::Data).await?;
        self.flush_lane(PackFlag::Metadata).await?;
        Ok(self
            .uploaded
            .into_iter()
            .zip(self.uploaded_indexes)
            .collect())
    }
}

/// Summary returned by [`WalPublisher::publish`] after durably appending a
/// signed WAL segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedWalSegment {
    /// Assigned 1-based WAL sequence number.
    pub seq: u64,
    /// Content hash of the published segment (`segment_hash`).
    pub segment_hash: Digest,
    /// Rendered object-store key (`<domain>/wal/<writer>/<seq20>.wal`).
    pub wal_key: String,
    /// Entity tag assigned by the store on creation.
    pub etag: String,
    /// Store clock observed on creation.
    pub store_now: u64,
    /// Number of CAS retries required due to concurrent `CreateOutcome::Taken`.
    pub retries: usize,
}

/// Signed sequential WAL segment publisher with CAS [`CreateOutcome::Taken`]
/// retry loop that preserves already-uploaded `delta_packs` across retries.
pub struct WalPublisher<B: ?Sized> {
    store: Arc<B>,
    domain: Domain,
    writer: Vec<u8>,
    token: Token,
    holder_seed: [u8; 32],
    clock: Arc<dyn Clock>,
    max_retries: usize,
}

impl<B: ?Sized> std::fmt::Debug for WalPublisher<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalPublisher")
            .field("domain", &self.domain)
            .field("writer", &String::from_utf8_lossy(&self.writer))
            .field("holder_seed", &"[REDACTED]")
            .field("max_retries", &self.max_retries)
            .finish()
    }
}

impl<B: ?Sized> Drop for WalPublisher<B> {
    fn drop(&mut self) {
        self.holder_seed.zeroize();
    }
}

impl<B: ObjectStore + ?Sized> WalPublisher<B> {
    /// Creates a [`WalPublisher`] targeting `<domain>/wal/<writer>/`.
    #[must_use]
    pub fn new(
        store: Arc<B>,
        domain: Domain,
        writer: Vec<u8>,
        token: Token,
        holder_key: &SigningKey,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            store,
            domain,
            writer,
            token,
            holder_seed: holder_key.to_bytes(),
            clock,
            max_retries: MAX_WAL_PUBLISH_RETRIES,
        }
    }

    /// Overrides the maximum number of CAS `Taken` retries.
    #[must_use]
    pub const fn with_max_retries(mut self, max_retries: usize) -> Self {
        self.max_retries = max_retries;
        self
    }

    async fn discover_writer_head(&self) -> Result<(u64, Digest), StoreError> {
        let dom_str = self.domain.render()?;
        let writer_str =
            std::str::from_utf8(&self.writer).map_err(|_| StoreError::InvalidBackendKey {
                key: String::from_utf8_lossy(&self.writer).into_owned(),
                reason: "writer name must be valid UTF-8",
            })?;
        let prefix = format!("{dom_str}/wal/{writer_str}/");

        let mut max_slot: Option<(u64, String)> = None;
        let mut cursor: Option<String> = None;
        loop {
            let page = self
                .store
                .list_prefix_page(&prefix, cursor.as_deref(), 512)
                .await?;
            for entry in page.entries {
                if let Ok(WalKey::Segment {
                    domain: d,
                    writer: w,
                    seq,
                }) = WalKey::parse(&entry.key)
                    && d == self.domain
                    && w == self.writer
                    && max_slot.as_ref().is_none_or(|(best, _)| seq > *best)
                {
                    max_slot = Some((seq, entry.key));
                }
            }
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }

        let latest_key = (CatalogKey::ManifestLatest {
            domain: self.domain.clone(),
        })
        .render()?;
        let wm = match self.store.get(&latest_key).await? {
            Some(got) => CatalogManifest::decode(&got.value)
                .ok()
                .filter(|m| m.domain == self.domain && m.is_well_formed())
                .map_or(terrane_catalog::Watermark::EMPTY, |m| {
                    m.watermark_of(&self.writer)
                }),
            None => terrane_catalog::Watermark::EMPTY,
        };

        if let Some((seq, key)) = max_slot
            && seq >= wm.seq
            && let Some(got) = self.store.get(&key).await?
        {
            let seg = WalSegment::decode(&got.value)?;
            let hash = segment_hash(&seg)?;
            return Ok((seq, hash));
        }

        if wm.seq > 0 {
            return Ok((wm.seq, wm.wal_hash));
        }
        Ok((0, GENESIS_HASH))
    }

    /// Publishes `entries` referencing `delta_packs` as the next sequential
    /// signed [`WalSegment`] for this writer.
    ///
    /// On [`CreateOutcome::Taken`] (another concurrent writer process claimed
    /// `seq`), re-reads the writer's head, bumps `(seq, prev_wal_hash)`,
    /// re-signs the header, and retries while **preserving `delta_packs`
    /// unchanged** so no packs are ever re-uploaded.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if `STORE` is missing/corrupt, signing fails,
    /// `max_retries` is exhausted, or store I/O fails.
    pub async fn publish(
        &self,
        entries: Vec<WalEntry>,
        delta_packs: &[(Digest, [u8; NONCE_BYTES])],
    ) -> Result<PublishedWalSegment, StoreError> {
        let catalog_id = match self.store.get(&StoreKey::Store.render()?).await? {
            Some(got) => StoreRecord::decode(&got.value)?.catalog_id().to_vec(),
            None => vec![0u8; 16],
        };

        let raw_delta_packs: Vec<(Digest, Vec<u8>)> = delta_packs
            .iter()
            .map(|(id, nonce)| (*id, nonce.to_vec()))
            .collect();
        let deduped_packs = dedup_delta_packs(&raw_delta_packs);
        let root = merkle_root(&entries)?;
        let sig_scheme = Ed25519StrictScheme;
        let signer = sig_scheme.public_key(&self.holder_seed)?;

        let mut retries = 0usize;
        loop {
            let (prev_seq, prev_wal_hash) = self.discover_writer_head().await?;
            let seq = prev_seq
                .checked_add(1)
                .ok_or_else(|| StoreError::InvalidResponse {
                    message: "WAL sequence number overflowed u64".to_owned(),
                })?;

            let mut header = SegmentHeader {
                catalog_id: catalog_id.clone(),
                domain: self.domain.clone(),
                writer_id: self.writer.clone(),
                seq,
                prev_wal_hash,
                base_l1_epoch: 0,
                delta_packs: deduped_packs.clone(),
                token: self.token.clone(),
                segment_merkle_root: root,
                filter_summary: Vec::new(),
                signer: signer.clone(),
                caller_token: None,
                signature: Vec::new(),
            };
            let preimage = segment_preimage(&header)?;
            header.signature = sig_scheme.sign(&self.holder_seed, &preimage)?;

            let segment = WalSegment {
                header,
                entries: entries.clone(),
            };
            let seg_hash = segment_hash(&segment)?;
            let encoded = segment.encode()?;
            let wal_key = (WalKey::Segment {
                domain: self.domain.clone(),
                writer: self.writer.clone(),
                seq,
            })
            .render()?;

            match self.store.create(&wal_key, Bytes::from(encoded)).await? {
                CreateOutcome::Created { etag, store_now } => {
                    return Ok(PublishedWalSegment {
                        seq,
                        segment_hash: seg_hash,
                        wal_key,
                        etag,
                        store_now,
                        retries,
                    });
                }
                CreateOutcome::Taken => {
                    if retries >= self.max_retries {
                        return Err(StoreError::InvalidResponse {
                            message: format!(
                                "WAL publish exhausted {} CAS retries for writer `{}`",
                                self.max_retries,
                                String::from_utf8_lossy(&self.writer)
                            ),
                        });
                    }
                    retries += 1;
                    let _ = self.clock.boottime_secs();
                }
            }
        }
    }
}

#[cfg(all(test, feature = "memory"))]
mod tests {
    use futures_util::StreamExt as _;
    use terrane_authz::{
        Grant, Pattern, RootBlock, Verb, WRITER_ID_CLAIM_KEY, issue_token_ed25519,
    };
    use terrane_catalog::provenance::{Selector, Tier};
    use terrane_catalog::recall::FreshnessMode;
    use terrane_catalog::wal::EntryKind;
    use terrane_core::chunker::production_gear_table;

    use super::*;
    use crate::client::{
        CatalogClient, CatalogClientConfig, DEFAULT_OBJECT_CACHE_BYTES, DemandPackReader,
    };
    use crate::clock::{CounterNonceSource, ManualClock};
    use crate::memory::MemoryBucket;

    fn make_writer_token(issuer: &SigningKey, holder: &SigningKey, writer: &[u8]) -> Token {
        let Some(pat) = Pattern::parse(b"**") else {
            panic!("pattern");
        };
        let root = RootBlock {
            subject: b"writer-test".to_vec(),
            grants: vec![Grant {
                domain: Domain::Public,
                pattern: pat,
                verbs: vec![Verb::Read, Verb::Commit, Verb::Tag],
            }],
            expiry: 2_000_000_000,
            holder: holder.verifying_key().to_bytes().to_vec(),
            claims: vec![(WRITER_ID_CLAIM_KEY.to_vec(), writer.to_vec())],
        };
        match issue_token_ed25519(issuer, root) {
            Ok(tok) => tok,
            Err(err) => panic!("issue token: {err}"),
        }
    }

    #[tokio::test]
    async fn streaming_pack_writer_wal_publisher_cas_retry_catalog_client_and_demand_reader() {
        let clock = Arc::new(ManualClock::new(1_700_000_000, 10));
        let store = Arc::new(MemoryBucket::with_clock(1_700_000_000, 0));
        let nonces = Arc::new(CounterNonceSource::default());

        // Initialize STORE record.
        let store_rec = StoreRecord::new([0x55; 16]);
        let Ok(store_bytes) = store_rec.encode() else {
            panic!("encode store");
        };
        assert!(matches!(
            store.create("STORE", Bytes::from(store_bytes)).await,
            Ok(CreateOutcome::Created { .. })
        ));

        let issuer = SigningKey::from_bytes(&[0x11; 32]);
        let holder = SigningKey::from_bytes(&[0x22; 32]);
        let writer_name = b"writer-alpha".to_vec();
        let token = make_writer_token(&issuer, &holder, &writer_name);

        // 1. Stream a multi-chunk file into StreamingPackWriter (small seal_at forces multiple packs!).
        let payload: Vec<u8> = (0..600_000usize)
            .map(|i| ((i.wrapping_mul(131).wrapping_add(17)) & 0xff) as u8)
            .collect();
        let mut pack_writer = StreamingPackWriter::new(
            Arc::clone(&store),
            Arc::clone(&nonces) as Arc<dyn NonceSource>,
            Domain::Public,
            writer_name.clone(),
        )
        .with_seal_at(200_000);

        let Ok((content_ref, total_len)) = pack_writer
            .write_content_stream(std::io::Cursor::new(payload.as_slice()))
            .await
        else {
            panic!("write_content_stream");
        };
        assert_eq!(total_len, payload.len() as u64);
        assert!(matches!(content_ref, ContentRef::Chunked(_)));

        let Ok(uploaded_packs) = pack_writer.finish().await else {
            panic!("finish packs");
        };
        assert!(
            uploaded_packs.len() >= 2,
            "expected >=2 packs (data + metadata), got {}",
            uploaded_packs.len()
        );
        let delta_refs: Vec<(Digest, [u8; NONCE_BYTES])> = uploaded_packs
            .iter()
            .map(|p| (p.pack_id, p.nonce))
            .collect();

        // 2. Publish seq=1 first, then publish seq=2 while verifying CAS retry preserves delta_packs.
        let publisher = WalPublisher::new(
            Arc::clone(&store),
            Domain::Public,
            writer_name.clone(),
            token.clone(),
            &holder,
            Arc::clone(&clock) as Arc<dyn Clock>,
        );

        let first_entry = WalEntry {
            ns: b"artifacts".to_vec(),
            key: b"item/1".to_vec(),
            content_id: match content_ref {
                ContentRef::Inline(id) | ContentRef::Chunked(id) => id,
            },
            metadata: b"meta-v1".to_vec(),
            attested_at: 1_700_000_000,
            kind: EntryKind::Live,
        };
        let Ok(pub1) = publisher.publish(vec![first_entry], &delta_refs).await else {
            panic!("publish seq=1");
        };
        assert_eq!(pub1.seq, 1);

        // Publish seq=2 referencing the same delta_packs and verify chaining.
        let second_entry = WalEntry {
            ns: b"artifacts".to_vec(),
            key: b"item/2".to_vec(),
            content_id: match content_ref {
                ContentRef::Inline(id) | ContentRef::Chunked(id) => id,
            },
            metadata: b"meta-v2".to_vec(),
            attested_at: 1_700_000_000,
            kind: EntryKind::Live,
        };
        let Ok(pub2) = publisher.publish(vec![second_entry], &delta_refs).await else {
            panic!("publish seq=2");
        };
        assert_eq!(pub2.seq, 2);

        // Verify stored seq=2 WAL segment preserved every uploaded delta pack.
        let Ok(Some(seg2_raw)) = store.get(&pub2.wal_key).await else {
            panic!("get seq=2 wal");
        };
        let Ok(seg2) = WalSegment::decode(&seg2_raw.value) else {
            panic!("decode seq=2 wal");
        };
        assert_eq!(seg2.header.prev_wal_hash, pub1.segment_hash);
        assert_eq!(seg2.header.delta_packs.len(), delta_refs.len());

        // 3. Resolve via demand-driven CatalogClient: point lookup + prefix scan + DemandPackReader!
        let cfg = CatalogClientConfig {
            issuer_keys: vec![issuer.verifying_key().to_bytes().to_vec()],
            ..CatalogClientConfig::default()
        };
        let client = Arc::new(CatalogClient::new(Arc::clone(&store), cfg));
        let sel = Selector {
            tiers: vec![Tier {
                name: b"default".to_vec(),
                required_labels: Vec::new(),
                priority: 0,
                allow_fallback_on_miss: true,
                allow_fallback_on_recall: false,
            }],
            required_local: Vec::new(),
            freshness: FreshnessMode::Monotonic,
            local_floor_seq: 0,
        };

        let Ok(Some(got_var)) = client
            .get_record(&Domain::Public, b"artifacts", b"item/1", &sel)
            .await
        else {
            panic!("get_record item/1");
        };
        assert_eq!(got_var.metadata, b"meta-v1");

        let Ok(scanned) = client
            .prefix_scan(&Domain::Public, b"artifacts", b"item/", &sel, 10)
            .await
        else {
            panic!("prefix_scan");
        };
        assert_eq!(scanned.len(), 2);
        assert_eq!(scanned[0].0, b"item/1");
        assert_eq!(scanned[1].0, b"item/2");

        // 4. Stream the multi-chunk file back via DemandPackReader::read_content_stream!
        let reader = Arc::new(DemandPackReader::new(
            Arc::clone(&client),
            DEFAULT_OBJECT_CACHE_BYTES,
        ));
        let Ok(mut stream) = reader
            .read_content_stream(&Domain::Public, content_ref)
            .await
        else {
            panic!("read_content_stream");
        };
        let mut restored = Vec::new();
        while let Some(part) = stream.next().await {
            let Ok(chunk) = part else {
                panic!("stream chunk");
            };
            restored.extend_from_slice(&chunk);
        }
        assert_eq!(restored, payload);

        // Also test small-profile streaming chunker parity inside writer.
        let Ok(small_prof) =
            ChunkerProfile::new(16, 32, 64, 0x0007, 0x0003, production_gear_table())
        else {
            panic!("small profile");
        };
        let mut w2 = StreamingPackWriter::new(
            Arc::clone(&store),
            nonces as Arc<dyn NonceSource>,
            Domain::Public,
            writer_name,
        );
        let Ok((inline_ref, inline_len)) = w2
            .write_content_stream_with_profile(
                std::io::Cursor::new(b"tiny".as_slice()),
                &small_prof,
            )
            .await
        else {
            panic!("write tiny");
        };
        assert_eq!(inline_len, 4);
        assert!(matches!(inline_ref, ContentRef::Inline(_)));
        assert!(w2.finish().await.is_ok());
    }

    #[tokio::test]
    async fn wal_publisher_cas_taken_retry_preserves_delta_packs() {
        use std::sync::atomic::{AtomicBool, Ordering};

        use crate::model::{GetResult, HeadResult, ListEntry, SwapOutcome};

        struct RacingWalStore {
            inner: Arc<MemoryBucket>,
            injected: AtomicBool,
            race_key: String,
            race_value: Bytes,
        }

        #[async_trait::async_trait]
        impl ObjectStore for RacingWalStore {
            async fn get(&self, key: &str) -> Result<Option<GetResult>, StoreError> {
                self.inner.get(key).await
            }
            async fn head(&self, key: &str) -> Result<Option<HeadResult>, StoreError> {
                self.inner.head(key).await
            }
            async fn create(&self, key: &str, value: Bytes) -> Result<CreateOutcome, StoreError> {
                // On the very first WAL create, simulate a concurrent writer winning seq=1.
                if key == self.race_key && !self.injected.swap(true, Ordering::SeqCst) {
                    let _ = self
                        .inner
                        .create(&self.race_key, self.race_value.clone())
                        .await?;
                }
                self.inner.create(key, value).await
            }
            async fn swap(
                &self,
                key: &str,
                expected_etag: &str,
                value: Bytes,
            ) -> Result<SwapOutcome, StoreError> {
                self.inner.swap(key, expected_etag, value).await
            }
            async fn delete(&self, key: &str) -> Result<u64, StoreError> {
                self.inner.delete(key).await
            }
            async fn list_prefix(&self, prefix: &str) -> Result<Vec<ListEntry>, StoreError> {
                self.inner.list_prefix(prefix).await
            }
        }

        let clock = Arc::new(ManualClock::new(1_700_000_000, 10));
        let inner = Arc::new(MemoryBucket::with_clock(1_700_000_000, 0));
        let store_rec = StoreRecord::new([0x77; 16]);
        let Ok(store_bytes) = store_rec.encode() else {
            panic!("encode STORE");
        };
        assert!(matches!(
            inner.create("STORE", Bytes::from(store_bytes)).await,
            Ok(CreateOutcome::Created { .. })
        ));

        let issuer = SigningKey::from_bytes(&[0x31; 32]);
        let holder = SigningKey::from_bytes(&[0x32; 32]);
        let writer = b"writer-race".to_vec();
        let token = make_writer_token(&issuer, &holder, &writer);

        // Pre-build a valid concurrent seq=1 segment that will race and win seq=1.
        let competing_pub = WalPublisher::new(
            Arc::new(MemoryBucket::with_clock(1_700_000_000, 0)),
            Domain::Public,
            writer.clone(),
            token.clone(),
            &holder,
            Arc::clone(&clock) as Arc<dyn Clock>,
        );
        let Ok(comp_store_bytes) = store_rec.encode() else {
            panic!("encode STORE");
        };
        let _ = competing_pub
            .store
            .create("STORE", Bytes::from(comp_store_bytes))
            .await;
        let Ok(comp_res) = competing_pub
            .publish(
                vec![WalEntry {
                    ns: b"refs".to_vec(),
                    key: b"heads/other".to_vec(),
                    content_id: Digest::new([0xAA; 32]),
                    metadata: Vec::new(),
                    attested_at: 1_700_000_000,
                    kind: EntryKind::Live,
                }],
                &[],
            )
            .await
        else {
            panic!("build racing seq=1");
        };
        let Ok(Some(race_got)) = competing_pub.store.get(&comp_res.wal_key).await else {
            panic!("get racing seq=1");
        };

        let racing_store = Arc::new(RacingWalStore {
            inner: Arc::clone(&inner),
            injected: AtomicBool::new(false),
            race_key: comp_res.wal_key.clone(),
            race_value: race_got.value,
        });

        let publisher = WalPublisher::new(
            Arc::clone(&racing_store),
            Domain::Public,
            writer,
            token,
            &holder,
            clock as Arc<dyn Clock>,
        );

        let preserved_delta = vec![(Digest::new([0xDE; 32]), [0x42u8; NONCE_BYTES])];
        let Ok(published) = publisher
            .publish(
                vec![WalEntry {
                    ns: b"refs".to_vec(),
                    key: b"heads/main".to_vec(),
                    content_id: Digest::new([0xBB; 32]),
                    metadata: Vec::new(),
                    attested_at: 1_700_000_000,
                    kind: EntryKind::Live,
                }],
                &preserved_delta,
            )
            .await
        else {
            panic!("publish across CAS race");
        };

        assert_eq!(published.retries, 1);
        assert_eq!(published.seq, 2);

        let Ok(Some(got_seg2)) = inner.get(&published.wal_key).await else {
            panic!("read seq=2");
        };
        let Ok(seg2) = WalSegment::decode(&got_seg2.value) else {
            panic!("decode seq=2");
        };
        assert_eq!(seg2.header.prev_wal_hash, comp_res.segment_hash);
        assert_eq!(
            seg2.header.delta_packs,
            vec![(Digest::new([0xDE; 32]), [0x42u8; NONCE_BYTES].to_vec())]
        );
    }

    #[test]
    fn bounded_writer_pool_bounds_slots_and_balances_leases() {
        assert!(BoundedWriterPool::with_default_prefix(0).is_err());
        assert!(BoundedWriterPool::with_default_prefix(MAX_WRITER_POOL_SIZE + 1).is_err());
        assert!(BoundedWriterPool::new("", 4).is_err());
        assert!(BoundedWriterPool::new("bad/prefix", 4).is_err());

        let Ok(pool) = BoundedWriterPool::with_default_prefix(4) else {
            panic!("construct pool");
        };
        assert_eq!(pool.pool_size(), 4);
        assert_eq!(
            pool.all_slots(),
            &[
                b"writer-00".to_vec(),
                b"writer-01".to_vec(),
                b"writer-02".to_vec(),
                b"writer-03".to_vec(),
            ]
        );

        // Round-robin cycles through bounded slots.
        assert_eq!(pool.next_slot(), b"writer-00");
        assert_eq!(pool.next_slot(), b"writer-01");
        assert_eq!(pool.next_slot(), b"writer-02");
        assert_eq!(pool.next_slot(), b"writer-03");
        assert_eq!(pool.next_slot(), b"writer-00");

        // Affinity mapping is deterministic and stays strictly within the pool.
        let mut seen = BTreeSet::new();
        for runner in 0..500u32 {
            let key = format!("ephemeral-ci-runner-{runner}");
            let slot = pool.slot_for_key(key.as_bytes());
            assert_eq!(slot, pool.slot_for_key(key.as_bytes()));
            assert!(pool.all_slots().contains(&slot));
            seen.insert(slot);
        }
        assert_eq!(seen.len(), 4);

        // Least-loaded leases avoid busy slots and release on drop.
        let l0 = pool.lease_slot();
        let l1 = pool.lease_slot();
        let l2 = pool.lease_slot();
        let l3 = pool.lease_slot();
        let active: BTreeSet<Vec<u8>> = [
            l0.writer_id().to_vec(),
            l1.writer_id().to_vec(),
            l2.writer_id().to_vec(),
            l3.writer_id().to_vec(),
        ]
        .into_iter()
        .collect();
        assert_eq!(active.len(), 4);
        let freed = l1.writer_id().to_vec();
        drop(l1);
        let l4 = pool.lease_slot();
        assert_eq!(l4.writer_id(), freed.as_slice());
        drop((l0, l2, l3, l4));
    }

    #[tokio::test]
    async fn streaming_pack_writer_uses_batched_has_dedup_and_accepts_dyn_object_store() {
        struct CountingBatchDedup {
            present: BTreeSet<(Kind, Digest)>,
            exists_calls: AtomicUsize,
            batch_calls: AtomicUsize,
            last_batch_len: AtomicUsize,
        }

        #[async_trait::async_trait]
        impl ObjectExistsCheck for CountingBatchDedup {
            async fn exists(&self, kind: Kind, id: Digest) -> Result<bool, StoreError> {
                self.exists_calls.fetch_add(1, Ordering::SeqCst);
                Ok(self.present.contains(&(kind, id)))
            }

            async fn has_batch(&self, items: &[(Kind, Digest)]) -> Result<Vec<bool>, StoreError> {
                self.batch_calls.fetch_add(1, Ordering::SeqCst);
                self.last_batch_len.store(items.len(), Ordering::SeqCst);
                Ok(items.iter().map(|it| self.present.contains(it)).collect())
            }
        }

        let bucket: Arc<dyn ObjectStore> = Arc::new(MemoryBucket::new());
        let nonces = Arc::new(CounterNonceSource::new([0x77; 8], 1));

        let existing_a = b"already-stored-chunk-a";
        let existing_b = b"already-stored-chunk-b";
        let fresh_c = b"brand-new-chunk-c";
        let id_a = object_id(Kind::Chunk, existing_a);
        let id_b = object_id(Kind::Chunk, existing_b);
        let id_c = object_id(Kind::Chunk, fresh_c);

        let dedup = Arc::new(CountingBatchDedup {
            present: BTreeSet::from([(Kind::Chunk, id_a), (Kind::Chunk, id_b)]),
            exists_calls: AtomicUsize::new(0),
            batch_calls: AtomicUsize::new(0),
            last_batch_len: AtomicUsize::new(0),
        });

        // 1. Mix of 2 existing + 1 new chunk -> single `has_batch` call (0 per-object `exists` calls!)
        //    and only `fresh_c` is sealed into the uploaded pack.
        let mut pw = StreamingPackWriter::new(
            Arc::clone(&bucket),
            Arc::clone(&nonces) as Arc<dyn NonceSource>,
            Domain::Public,
            b"batch-w".to_vec(),
        )
        .with_dedup(Arc::clone(&dedup) as Arc<dyn ObjectExistsCheck>);

        assert_eq!(
            pw.add_object(Kind::Chunk, existing_a).await.ok(),
            Some(id_a)
        );
        assert_eq!(
            pw.add_object(Kind::Chunk, existing_b).await.ok(),
            Some(id_b)
        );
        assert_eq!(pw.add_object(Kind::Chunk, fresh_c).await.ok(), Some(id_c));
        assert_eq!(dedup.batch_calls.load(Ordering::SeqCst), 0);

        let Ok(uploaded) = pw.finish_with_indexes().await else {
            panic!("finish_with_indexes");
        };
        assert_eq!(dedup.exists_calls.load(Ordering::SeqCst), 0);
        assert_eq!(dedup.batch_calls.load(Ordering::SeqCst), 1);
        assert_eq!(dedup.last_batch_len.load(Ordering::SeqCst), 3);
        assert_eq!(uploaded.len(), 1);
        assert_eq!(uploaded[0].1.rows.len(), 1);
        assert_eq!(uploaded[0].1.rows[0].id, id_c);

        // 2. When ALL objects are already present, `finish` uploads ZERO packs.
        let mut pw_all_dup = StreamingPackWriter::new(
            Arc::clone(&bucket),
            nonces as Arc<dyn NonceSource>,
            Domain::Public,
            b"batch-w".to_vec(),
        )
        .with_dedup(dedup as Arc<dyn ObjectExistsCheck>);
        assert_eq!(
            pw_all_dup.add_object(Kind::Chunk, existing_a).await.ok(),
            Some(id_a)
        );
        assert_eq!(
            pw_all_dup.add_object(Kind::Chunk, existing_b).await.ok(),
            Some(id_b)
        );
        let Ok(empty_uploads) = pw_all_dup.finish().await else {
            panic!("finish all dup");
        };
        assert!(empty_uploads.is_empty());
    }
}
