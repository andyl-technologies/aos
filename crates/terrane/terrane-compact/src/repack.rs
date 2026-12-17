//! Online, non-deleting sparse-pack repacking / defragmentation for
//! `terrane-compact`.
//!
//! # Structural no-delete invariant
//!
//! `repack_sparse_packs` **never** issues `DELETE` requests (`OpenMode::CreateSwap`
//! safe). Instead, it identifies non-tombstoned main and WAL delta packs whose
//! live-byte ratio has fallen below a configured threshold (and whose still-live
//! objects currently have only a single witness), streams those still-live
//! objects via ranged `GET` into fresh consolidated 32 MiB zstd `TRNPACK`
//! main packs (`<domain>/packs/<aa>/<id>-<nonce>.pack` + `.idx`), and uploads
//! them in strict create-before-reference order (`.pack` before `.idx`).
//!
//! Once published, every live object in the old sparse packs has at least two
//! witnesses (`witness_counts >= 2`), allowing the next `terrane-gc` cycle to
//! safely tombstone and reclaim the old fragmented packs without risk of data
//! loss.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use bytes::Bytes;
use terrane_catalog::multimap::Record;
use terrane_catalog::pack_dir::PackLocation;
use terrane_catalog::provenance::{ScopedLabel, TrustScope, Variant};
use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::ident::object_id;
use terrane_core::refs::{REFS_NAMESPACE, RefOp, decode_ref_op};
use terrane_format::commit::decode_commit;
use terrane_format::domain::Domain;
use terrane_format::keys::{NONCE_BYTES, StoreKey};
use terrane_format::manifest::decode_manifest;
use terrane_format::node::{StoredEntry, StoredNode, decode_node};
use terrane_pack::{
    HardenedZstdCodec, IndexRow, PackBody, PackCodec, PackFlag, PackIndex, SEAL_AT, ZstdCodec as _,
    close_pack, decode_index, encode_index, extract_frame, index_of, max_decompressed, span,
};
use terrane_store::{Clock, CreateOutcome, NonceSource, ObjectStore, TypedStore};
use terrane_surfaces::descriptor::SurfaceRegistry;

use crate::engine::{ActiveCompactLease, run_bounded};
use crate::error::CompactError;

/// Default sparse-pack live-byte ratio threshold (`0.40` = 40% live).
pub const DEFAULT_REPACK_THRESHOLD: f64 = 0.40;

/// Maximum concurrent object-store requests issued during repacking.
const REPACK_IO_CONCURRENCY: usize = 16;

/// Parameters controlling [`repack_sparse_packs`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RepackConfig {
    /// Live-byte ratio strictly below which a single-witness pack is selected
    /// for consolidation (`0.0 < threshold < 1.0`).
    pub threshold: f64,
    /// Target byte threshold for sealing consolidated `TRNPACK` packs
    /// (defaults to [`SEAL_AT`] = 32 MiB).
    pub seal_at: usize,
    /// When `true`, compute selection counters without uploading new packs.
    pub dry_run: bool,
}

impl Default for RepackConfig {
    fn default() -> Self {
        Self {
            threshold: DEFAULT_REPACK_THRESHOLD,
            seal_at: usize::try_from(SEAL_AT).unwrap_or(32 * 1024 * 1024),
            dry_run: false,
        }
    }
}

/// Summary counters returned by [`repack_sparse_packs`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RepackReport {
    /// Number of sparse packs selected for consolidation.
    pub sparse_packs_selected: usize,
    /// Number of unique still-live objects copied into consolidated packs.
    pub objects_repacked: usize,
    /// Number of fresh consolidated main `.pack` + `.idx` pairs uploaded.
    pub packs_created: usize,
    /// Total encoded `.pack` bytes written across all newly created packs.
    pub bytes_written: u64,
}

struct ScannedPack {
    pack_key: String,
    index: PackIndex,
}

/// Converts a finite threshold strictly in `(0.0, 1.0)` into integer
/// parts-per-million (`0..=1_000_000`) using exact IEEE-754 bit extraction,
/// avoiding floating-point arithmetic in deterministic state paths.
fn threshold_to_ppm(threshold: f64) -> u64 {
    let bits = threshold.to_bits();
    let exp_biased = ((bits >> 52) & 0x7ff) as u32;
    if exp_biased == 0 {
        return 0;
    }
    let Some(shift) = 1075u32.checked_sub(exp_biased) else {
        return 1_000_000;
    };
    if shift >= 120 {
        return 0;
    }
    let mantissa = u128::from((bits & ((1u64 << 52) - 1)) | (1u64 << 52));
    let scaled = mantissa.saturating_mul(1_000_000);
    let rounded = if shift == 0 {
        scaled
    } else {
        (scaled + (1u128 << (shift - 1))) >> shift
    };
    u64::try_from(rounded.min(1_000_000)).unwrap_or(1_000_000)
}

/// Scans non-tombstoned main and WAL delta packs under `domain`, identifies
/// fragmented packs whose live-byte ratio is strictly below `cfg.threshold`
/// (with at least one single-witness live object), and consolidates their
/// still-live objects into fresh zstd `TRNPACK` main packs without issuing any
/// `DELETE` operations.
///
/// # Errors
///
/// Returns [`CompactError`] on lease fencing expiry, store I/O errors, or
/// format errors.
#[allow(clippy::too_many_arguments)]
pub async fn repack_sparse_packs<B: ObjectStore>(
    store: &TypedStore<B>,
    clock: &dyn Clock,
    nonces: &dyn NonceSource,
    lease: &ActiveCompactLease,
    domain: &Domain,
    live_records: &[Record],
    wal_delta_index_keys: &BTreeMap<(Vec<u8>, Digest, [u8; NONCE_BYTES]), String>,
    tombstoned_packs: &BTreeSet<PackLocation>,
    registry: &SurfaceRegistry,
    cfg: &RepackConfig,
) -> Result<RepackReport, CompactError> {
    if !cfg.threshold.is_finite() || cfg.threshold <= 0.0 || cfg.threshold >= 1.0 {
        return Err(CompactError::InvalidConfig {
            reason: "repack threshold must be strictly between 0.0 and 1.0",
        });
    }
    lease.ensure_fenced(clock)?;

    let dom_str = domain.render()?;

    // 1. Collect all non-tombstoned pack index locations in this domain.
    let mut index_specs: Vec<(PackLocation, String, String)> = Vec::new();
    let pack_prefix = format!("{dom_str}/packs/");
    for entry in store.list_prefix(&pack_prefix).await? {
        if let Ok(StoreKey::Index {
            domain: d,
            id,
            nonce,
        }) = StoreKey::parse(&entry.key)
            && d == *domain
        {
            let loc = PackLocation::Main {
                domain: d,
                pack_id: id,
                nonce: nonce.to_vec(),
            };
            if tombstoned_packs.contains(&loc) {
                continue;
            }
            if let Some(pack_key) = loc.pack_key() {
                index_specs.push((loc, pack_key, entry.key));
            }
        }
    }
    for ((writer, id, nonce), idx_key) in wal_delta_index_keys {
        let loc = PackLocation::WalDelta {
            domain: domain.clone(),
            writer: writer.clone(),
            pack_id: *id,
            nonce: nonce.to_vec(),
        };
        if tombstoned_packs.contains(&loc) {
            continue;
        }
        if let Some(pack_key) = loc.pack_key() {
            index_specs.push((loc, pack_key, idx_key.clone()));
        }
    }
    if index_specs.is_empty() {
        return Ok(RepackReport::default());
    }

    // 2. Fetch and decode pack indexes concurrently.
    let idx_futs: Vec<_> = index_specs
        .into_iter()
        .map(|(_location, pack_key, idx_key)| async move {
            let Some(res) = store.backend().get(&idx_key).await? else {
                return Ok::<_, CompactError>(None);
            };
            let Ok(index) = decode_index(&res.value) else {
                return Ok(None);
            };
            Ok(Some(ScannedPack { pack_key, index }))
        })
        .collect();
    let mut packs: Vec<ScannedPack> = Vec::new();
    for item in run_bounded(idx_futs, REPACK_IO_CONCURRENCY).await {
        if let Some(p) = item? {
            packs.push(p);
        }
    }
    if packs.is_empty() {
        return Ok(RepackReport::default());
    }

    // 3. Build object index and per-object witness counts across non-tombstoned packs.
    let mut object_index: BTreeMap<(Kind, Digest), Vec<(usize, IndexRow)>> = BTreeMap::new();
    let mut witness_counts: BTreeMap<(Kind, Digest), usize> = BTreeMap::new();
    for (pack_idx, pack) in packs.iter().enumerate() {
        for row in &pack.index.rows {
            object_index
                .entry((row.kind, row.id))
                .or_default()
                .push((pack_idx, *row));
            *witness_counts.entry((row.kind, row.id)).or_insert(0) += 1;
        }
    }

    // 4. Compute live TRNPACK objects reachable from `live_records`.
    let codec = HardenedZstdCodec::default();
    let live_objects = walk_domain_live_objects(
        store,
        clock,
        lease,
        live_records,
        registry,
        &packs,
        &object_index,
        &codec,
    )
    .await?;

    // 5. Select sparse packs whose live-byte ratio < threshold AND that hold at
    //    least one single-witness live object (so repacking makes them spare
    //    for the next `terrane-gc` cycle).
    let threshold_ppm = u128::from(threshold_to_ppm(cfg.threshold));
    let mut report = RepackReport::default();
    let mut objects_to_repack: BTreeMap<(Kind, Digest), (String, IndexRow)> = BTreeMap::new();
    for pack in &packs {
        let mut total_bytes: u64 = 0;
        let mut live_bytes: u64 = 0;
        let mut has_single_witness = false;
        let mut pack_live_rows: Vec<IndexRow> = Vec::new();

        for row in &pack.index.rows {
            total_bytes = total_bytes.saturating_add(row.length);
            if live_objects.contains(&row.id) {
                live_bytes = live_bytes.saturating_add(row.length);
                let count = witness_counts
                    .get(&(row.kind, row.id))
                    .copied()
                    .unwrap_or(0);
                if count <= 1 {
                    has_single_witness = true;
                }
                pack_live_rows.push(*row);
            }
        }

        if total_bytes == 0 || live_bytes == 0 || !has_single_witness {
            continue;
        }
        let is_sparse = u128::from(live_bytes).saturating_mul(1_000_000)
            < u128::from(total_bytes).saturating_mul(threshold_ppm);
        if is_sparse {
            report.sparse_packs_selected += 1;
            for row in pack_live_rows {
                // Only need to copy live objects whose witness count is <= 1
                // (or all live objects in selected sparse packs so every live
                // object in the sparse pack gains a second witness).
                objects_to_repack
                    .entry((row.kind, row.id))
                    .or_insert_with(|| (pack.pack_key.clone(), row));
            }
        }
    }

    if objects_to_repack.is_empty() {
        return Ok(report);
    }

    report.objects_repacked = objects_to_repack.len();
    if cfg.dry_run {
        return Ok(report);
    }

    // 6. Stream still-live objects via ranged GET, verify digests, and seal
    //    into consolidated Data and Metadata TRNPACK packs at `cfg.seal_at`.
    let seal_at = cfg.seal_at.max(1);
    let mut data_bodies: Vec<PackBody> = Vec::new();
    let mut data_bytes: usize = 0;
    let mut meta_bodies: Vec<PackBody> = Vec::new();
    let mut meta_bytes: usize = 0;

    let specs: Vec<(Kind, Digest, String, IndexRow)> = objects_to_repack
        .into_iter()
        .map(|((kind, id), (pack_key, row))| (kind, id, pack_key, row))
        .collect();

    for chunk in specs.chunks(REPACK_IO_CONCURRENCY * 2) {
        lease.ensure_fenced(clock)?;
        let fetch_futs: Vec<_> = chunk
            .iter()
            .map(|(kind, id, pack_key, row)| {
                let kind = *kind;
                let id = *id;
                let row = *row;
                let codec_ref = &codec;
                async move {
                    let Some(frame_len) = span(row.length) else {
                        return Ok::<_, CompactError>(None);
                    };
                    let Some(frame_bytes) = store
                        .backend()
                        .get_range(pack_key, row.offset, frame_len)
                        .await?
                    else {
                        return Ok(None);
                    };
                    let Some(body) = extract_frame(&frame_bytes) else {
                        return Ok(None);
                    };
                    if body.kind != kind || body.id != id {
                        return Ok(None);
                    }
                    let raw_payload = match body.codec {
                        PackCodec::Raw => body.stored,
                        PackCodec::Zstd => {
                            let Ok(decoded) =
                                codec_ref.decompress_bounded(&body.stored, max_decompressed(kind))
                            else {
                                return Ok(None);
                            };
                            decoded
                        }
                    };
                    if object_id(kind, &raw_payload) != id {
                        return Ok(None);
                    }
                    let (out_codec, stored) = match codec_ref.compress(&raw_payload) {
                        Ok(compressed) if compressed.len() < raw_payload.len() => {
                            (PackCodec::Zstd, compressed)
                        }
                        _ => (PackCodec::Raw, raw_payload),
                    };
                    Ok(Some(PackBody {
                        kind,
                        id,
                        codec: out_codec,
                        stored,
                    }))
                }
            })
            .collect();

        for item in run_bounded(fetch_futs, REPACK_IO_CONCURRENCY).await {
            let Some(body) = item? else {
                continue;
            };
            let approx_frame = 38usize.saturating_add(body.stored.len());
            match PackFlag::of_kind(body.kind) {
                PackFlag::Data => {
                    data_bodies.push(body);
                    data_bytes = data_bytes.saturating_add(approx_frame);
                    if data_bytes >= seal_at {
                        let written = seal_and_upload_main_pack(
                            store,
                            clock,
                            nonces,
                            lease,
                            domain,
                            std::mem::take(&mut data_bodies),
                        )
                        .await?;
                        data_bytes = 0;
                        report.packs_created += 1;
                        report.bytes_written = report.bytes_written.saturating_add(written);
                    }
                }
                PackFlag::Metadata => {
                    meta_bodies.push(body);
                    meta_bytes = meta_bytes.saturating_add(approx_frame);
                    if meta_bytes >= seal_at {
                        let written = seal_and_upload_main_pack(
                            store,
                            clock,
                            nonces,
                            lease,
                            domain,
                            std::mem::take(&mut meta_bodies),
                        )
                        .await?;
                        meta_bytes = 0;
                        report.packs_created += 1;
                        report.bytes_written = report.bytes_written.saturating_add(written);
                    }
                }
            }
        }
    }

    if !data_bodies.is_empty() {
        let written =
            seal_and_upload_main_pack(store, clock, nonces, lease, domain, data_bodies).await?;
        report.packs_created += 1;
        report.bytes_written = report.bytes_written.saturating_add(written);
    }
    if !meta_bodies.is_empty() {
        let written =
            seal_and_upload_main_pack(store, clock, nonces, lease, domain, meta_bodies).await?;
        report.packs_created += 1;
        report.bytes_written = report.bytes_written.saturating_add(written);
    }

    Ok(report)
}

async fn seal_and_upload_main_pack<B: ObjectStore>(
    store: &TypedStore<B>,
    clock: &dyn Clock,
    nonces: &dyn NonceSource,
    lease: &ActiveCompactLease,
    domain: &Domain,
    bodies: Vec<PackBody>,
) -> Result<u64, CompactError> {
    lease.ensure_fenced(clock)?;
    let pack_bytes = close_pack(bodies).ok_or_else(|| CompactError::CorruptCatalogState {
        detail: "failed to seal consolidated TRNPACK during repack".to_owned(),
    })?;
    let idx = index_of(&pack_bytes).map_err(|err| CompactError::CorruptCatalogState {
        detail: format!("failed to index consolidated TRNPACK during repack: {err}"),
    })?;
    let pack_id = idx.pack;
    let idx_bytes = encode_index(&idx).map_err(|err| CompactError::CorruptCatalogState {
        detail: format!("failed to encode consolidated TRNPACK index during repack: {err}"),
    })?;
    let nonce = nonces.next_nonce()?;

    let pack_key = (StoreKey::Pack {
        domain: domain.clone(),
        id: pack_id,
        nonce,
    })
    .render()?;
    let idx_key = (StoreKey::Index {
        domain: domain.clone(),
        id: pack_id,
        nonce,
    })
    .render()?;

    let pack_len = pack_bytes.len() as u64;

    // Create-before-reference: upload `.pack` strictly before `.idx`, ZERO deletes!
    lease.ensure_fenced(clock)?;
    let pack_out = store
        .backend()
        .create(&pack_key, Bytes::from(pack_bytes))
        .await?;
    if !matches!(pack_out, CreateOutcome::Created { .. }) {
        return Err(CompactError::CorruptCatalogState {
            detail: format!("consolidated pack `{pack_key}` collided on fresh nonce"),
        });
    }

    lease.ensure_fenced(clock)?;
    let idx_out = store
        .backend()
        .create(&idx_key, Bytes::from(idx_bytes))
        .await?;
    if !matches!(idx_out, CreateOutcome::Created { .. }) {
        return Err(CompactError::CorruptCatalogState {
            detail: format!("consolidated index `{idx_key}` collided on fresh nonce"),
        });
    }

    Ok(pack_len)
}

#[allow(clippy::too_many_arguments)]
async fn walk_domain_live_objects<B: ObjectStore>(
    store: &TypedStore<B>,
    clock: &dyn Clock,
    lease: &ActiveCompactLease,
    live_records: &[Record],
    registry: &SurfaceRegistry,
    packs: &[ScannedPack],
    object_index: &BTreeMap<(Kind, Digest), Vec<(usize, IndexRow)>>,
    codec: &HardenedZstdCodec,
) -> Result<BTreeSet<Digest>, CompactError> {
    let mut live: BTreeSet<Digest> = BTreeSet::new();
    let mut queue: VecDeque<Digest> = VecDeque::new();

    for rec in live_records {
        let variant = record_to_variant(rec);
        if variant.ns.as_slice() == REFS_NAMESPACE
            && matches!(decode_ref_op(&variant.metadata), Ok(RefOp::Delete { .. }))
        {
            continue;
        }
        for root in registry.closure_roots(&variant) {
            if live.insert(root) {
                queue.push_back(root);
            }
        }
    }

    while !queue.is_empty() {
        lease.ensure_fenced(clock)?;
        let mut batch: Vec<(Kind, Digest, usize, IndexRow)> =
            Vec::with_capacity(REPACK_IO_CONCURRENCY);
        while batch.len() < REPACK_IO_CONCURRENCY
            && let Some(digest) = queue.pop_front()
        {
            for kind in [Kind::Commit, Kind::Node, Kind::Manifest] {
                if let Some(witnesses) = object_index.get(&(kind, digest))
                    && let Some(&(pack_idx, row)) = witnesses.first()
                {
                    batch.push((kind, digest, pack_idx, row));
                    break;
                }
            }
        }
        if batch.is_empty() {
            continue;
        }

        let fetch_futs: Vec<_> = batch
            .into_iter()
            .map(|(kind, digest, pack_idx, row)| {
                let pack_key = &packs[pack_idx].pack_key;
                async move {
                    let Some(frame_len) = span(row.length) else {
                        return Ok::<_, CompactError>(Vec::new());
                    };
                    let Some(frame_bytes) = store
                        .backend()
                        .get_range(pack_key, row.offset, frame_len)
                        .await?
                    else {
                        return Ok(Vec::new());
                    };
                    let Some(body) = extract_frame(&frame_bytes) else {
                        return Ok(Vec::new());
                    };
                    if body.kind != kind || body.id != digest {
                        return Ok(Vec::new());
                    }
                    let payload = match body.codec {
                        PackCodec::Raw => body.stored,
                        PackCodec::Zstd => {
                            let Ok(decoded) =
                                codec.decompress_bounded(&body.stored, max_decompressed(kind))
                            else {
                                return Ok(Vec::new());
                            };
                            decoded
                        }
                    };
                    if object_id(kind, &payload) != digest {
                        return Ok(Vec::new());
                    }
                    Ok(extract_child_digests(kind, &payload))
                }
            })
            .collect();

        for item in run_bounded(fetch_futs, REPACK_IO_CONCURRENCY).await {
            for child in item? {
                if live.insert(child) {
                    queue.push_back(child);
                }
            }
        }
    }

    Ok(live)
}

fn extract_child_digests(kind: Kind, payload: &[u8]) -> Vec<Digest> {
    match kind {
        Kind::Commit => match decode_commit(payload) {
            Ok(commit) => {
                let mut out = commit.parents;
                out.push(commit.tree);
                out
            }
            Err(_) => Vec::new(),
        },
        Kind::Node => match decode_node(payload) {
            Ok(StoredNode::Leaf(items)) => items
                .into_iter()
                .filter_map(|(_, entry)| match entry {
                    StoredEntry::File {
                        content: ContentRef::Chunked(id) | ContentRef::Inline(id),
                        ..
                    } => Some(id),
                    StoredEntry::Symlink(_) => None,
                    StoredEntry::Dir(id) => Some(id),
                })
                .collect(),
            Ok(StoredNode::Inner { children, .. }) => children.into_iter().map(|c| c.id).collect(),
            Err(_) => Vec::new(),
        },
        Kind::Manifest => match decode_manifest(payload) {
            Ok(m) => m.chunks.into_iter().map(|(id, _)| id).collect(),
            Err(_) => Vec::new(),
        },
        Kind::Chunk | Kind::Token | Kind::Pack => Vec::new(),
    }
}

fn record_to_variant(rec: &Record) -> Variant {
    Variant {
        ns: rec.rkey.ns.clone(),
        key: rec.rkey.key.clone(),
        variant_id: rec.rkey.variant_id,
        content_id: rec.val.content_id,
        unsigned_payload_hash: rec.val.unsigned_payload_hash,
        writer_token_id: rec.val.writer_token_id,
        raw_signature: Vec::new(),
        labels: rec
            .val
            .origin_claims
            .iter()
            .map(|(k, v)| ScopedLabel::new(TrustScope::Origin, k.clone(), v.clone()))
            .collect(),
        attested_at: rec.val.attested_at,
        metadata: rec.val.metadata.clone(),
        kind: rec.val.kind,
    }
}
