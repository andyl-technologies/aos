//! In-memory gateway metadata state, bounded object graph index, incremental
//! live-object location index, wire adapter, exposure policy binding, and
//! zero-hydration on-demand catalog/object serving for `terraned`.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;

use axum::body::Bytes;
use futures_util::stream;
use lru::LruCache;
use terrane_authz::{Envelope, Proof, TokenBundle, WireScheme, verify_ed25519_strict};
use terrane_catalog::{
    Budget, DEFAULT_MAX_CLOCK_SKEW_SECS, EntryKind, FreshnessMode, OverlayResult, PulledSlot,
    QuorumPolicy, RecallSet, Record, RouterEnv, ScopedLabel, Selector, TrustScope, Variant,
    WalSegment, check_freshness, check_freshness_with_skew, is_recalled, lookup_records,
    merge_records, normalize_records, prefix_scan, record_of_attributed, scan_writer_slots,
    segment_hash, select_from_tiers, sort_tiers_desc, validate_segment, variant_of_record,
};
use terrane_config::{
    Exposure, Rev, SurfaceKind, parse_freshness, parse_selector_spec, parse_view,
};
use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::ident::object_id;
use terrane_edge::sigv4::presign_get_url;
use terrane_format::commit::{Ed25519StrictScheme, decode_commit};
use terrane_format::domain::Domain;
use terrane_format::keys::{NONCE_BYTES, StoreKey};
use terrane_format::manifest::decode_manifest;
use terrane_format::node::{StoredEntry, StoredNode, decode_node};
use terrane_format::wal_keys::WalKey;
use terrane_pack::verify::decode_and_verify_body;
use terrane_pack::{
    FRAME_HEADER_SIZE, HardenedZstdCodec, PackCodec, PackIndex, PackScanner, ZstdCodec, extract,
    extract_frame, max_decompressed,
};
use terrane_store::backend::{ByteStream, ObjectStore as _};
use terrane_store::error::StoreError;
use terrane_wire::gateway::{GatewayConfig, GatewayReader, GatewayState, GatewayStore};

use crate::surfaces::{SurfaceExposurePolicy, SurfaceId, SurfaceRegistry};

use super::{TerranedConfig, TerranedError, TerranedService};

/// Default maximum total raw pack bytes held in the bounded LRU pack cache
/// (64 MiB). Requests for evicted ranges fall through to `ObjectStore::get_range`
/// or `ObjectStore::get_range_stream`.
pub(super) const DEFAULT_PACK_CACHE_BYTES: usize = 64 * 1024 * 1024;

/// Maximum number of object-dependency entries retained in the bounded
/// [`ObjectIndex`] LRU (prevents unbounded growth across GC cycles).
const MAX_OBJECT_INDEX_ENTRIES: usize = 65_536;

/// Payload threshold above which synchronous zstd decompression is offloaded
/// to Tokio's blocking thread pool via [`tokio::task::spawn_blocking`].
const SPAWN_BLOCKING_DECOMPRESS_THRESHOLD: usize = 64 * 1024;

/// Bounded LRU object-child dependency graph index used by `Route::WalAppend`
/// closure checks.
///
/// Populated lazily via ranged pack reads for `Commit`, `Node`, and `Manifest`
/// frames (never downloading `Chunk` payloads or whole packs) and evicted on GC.
#[derive(Debug)]
pub(super) struct ObjectIndex {
    children: LruCache<Digest, Vec<Digest>>,
}

impl Default for ObjectIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl ObjectIndex {
    pub(super) fn new() -> Self {
        let cap = NonZeroUsize::new(MAX_OBJECT_INDEX_ENTRIES).unwrap_or(NonZeroUsize::MIN);
        Self {
            children: LruCache::new(cap),
        }
    }

    pub(super) fn get_children(&self, id: &Digest) -> Option<Vec<Digest>> {
        self.children.peek(id).cloned()
    }

    pub(super) fn remove(&mut self, id: &Digest) {
        let _ = self.children.pop(id);
    }

    pub(super) fn index_decoded_object(&mut self, kind: Kind, id: Digest, decoded_bytes: &[u8]) {
        match kind {
            Kind::Commit => {
                if let Ok(commit) = decode_commit(decoded_bytes) {
                    let mut kids = Vec::with_capacity(1 + commit.parents.len());
                    kids.push(commit.tree);
                    kids.extend_from_slice(&commit.parents);
                    self.children.put(id, kids);
                }
            }
            Kind::Node => {
                if let Ok(node) = decode_node(decoded_bytes) {
                    let mut kids = Vec::new();
                    match node {
                        StoredNode::Inner { children, .. } => {
                            for child in children {
                                kids.push(child.id);
                            }
                        }
                        StoredNode::Leaf(entries) => {
                            for (_name, entry) in entries {
                                match entry {
                                    StoredEntry::File {
                                        content: ContentRef::Inline(d) | ContentRef::Chunked(d),
                                        ..
                                    }
                                    | StoredEntry::Dir(d) => kids.push(d),
                                    StoredEntry::Symlink(_) => {}
                                }
                            }
                        }
                    }
                    self.children.put(id, kids);
                }
            }
            Kind::Manifest => {
                if let Ok(manifest) = decode_manifest(decoded_bytes) {
                    let kids: Vec<Digest> = manifest.chunks.iter().map(|c| c.0).collect();
                    self.children.put(id, kids);
                }
            }
            Kind::Chunk | Kind::Pack | Kind::Token => {}
        }
    }

    pub(super) fn index_pack_bytes(&mut self, pack_bytes: &[u8], codec: &HardenedZstdCodec) {
        let Ok(frames) = PackScanner::scan_borrowed(pack_bytes) else {
            return;
        };
        for frame in frames {
            if !matches!(frame.kind, Kind::Commit | Kind::Node | Kind::Manifest) {
                continue;
            }
            let owned_buf;
            let decoded_bytes: &[u8] = match frame.codec {
                PackCodec::Raw => frame.stored,
                PackCodec::Zstd => {
                    let limit = max_decompressed(frame.kind);
                    let Ok(bytes) = codec.decompress_bounded(frame.stored, limit) else {
                        continue;
                    };
                    owned_buf = bytes;
                    &owned_buf
                }
            };
            let id = object_id(frame.kind, decoded_bytes);
            self.index_decoded_object(frame.kind, id, decoded_bytes);
        }
    }
}

/// Exact byte-range location of one verified object frame inside a backing
/// main-store or L0 WAL delta `.pack` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ObjectFrameLoc {
    pub(super) pack_id: Digest,
    pub(super) store_key: String,
    pub(super) offset: u64,
    pub(super) length: u64,
    pub(super) codec: PackCodec,
}

/// Deterministic bounded-memory LRU cache of verified raw `.pack` payloads
/// keyed by `(Domain, Digest)` using zero-copy [`Bytes`].
#[derive(Debug, Clone)]
pub(super) struct PackLruCache {
    max_bytes: usize,
    total_bytes: usize,
    tick: u64,
    entries: BTreeMap<(Domain, Digest), (Bytes, u64)>,
    order: BTreeMap<u64, (Domain, Digest)>,
}

impl Default for PackLruCache {
    fn default() -> Self {
        Self::new(DEFAULT_PACK_CACHE_BYTES)
    }
}

impl PackLruCache {
    pub(super) const fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            total_bytes: 0,
            tick: 0,
            entries: BTreeMap::new(),
            order: BTreeMap::new(),
        }
    }

    pub(super) const fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    #[cfg(test)]
    pub(super) fn peek(&self, key: &(Domain, Digest)) -> Option<&[u8]> {
        self.entries.get(key).map(|(b, _)| b.as_ref())
    }

    pub(super) fn get(&mut self, key: &(Domain, Digest)) -> Option<Bytes> {
        let (bytes, old_tick) = self.entries.get(key)?;
        let out = bytes.clone();
        let old = *old_tick;
        self.order.remove(&old);
        self.tick = self.tick.saturating_add(1);
        let new_tick = self.tick;
        if let Some((_, t)) = self.entries.get_mut(key) {
            *t = new_tick;
        }
        self.order.insert(new_tick, key.clone());
        Some(out)
    }

    pub(super) fn insert(&mut self, key: (Domain, Digest), bytes: Bytes) {
        if let Some((old_bytes, old_tick)) = self.entries.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(old_bytes.len());
            self.order.remove(&old_tick);
        }
        if bytes.len() > self.max_bytes {
            return;
        }
        while self.total_bytes.saturating_add(bytes.len()) > self.max_bytes {
            let Some((&oldest_tick, _)) = self.order.first_key_value() else {
                break;
            };
            if let Some(evict_key) = self.order.remove(&oldest_tick)
                && let Some((evicted, _)) = self.entries.remove(&evict_key)
            {
                self.total_bytes = self.total_bytes.saturating_sub(evicted.len());
            }
        }
        self.tick = self.tick.saturating_add(1);
        let t = self.tick;
        self.total_bytes = self.total_bytes.saturating_add(bytes.len());
        self.order.insert(t, key.clone());
        self.entries.insert(key, (bytes, t));
    }

    pub(super) fn retain(&mut self, mut keep: impl FnMut(&(Domain, Digest)) -> bool) {
        let doomed: Vec<(Domain, Digest)> =
            self.entries.keys().filter(|k| !keep(k)).cloned().collect();
        for key in doomed {
            if let Some((old_bytes, old_tick)) = self.entries.remove(&key) {
                self.total_bytes = self.total_bytes.saturating_sub(old_bytes.len());
                self.order.remove(&old_tick);
            }
        }
    }
}

/// Cache key for pre-verified L0 WAL segment validation:
/// `(domain, writer, key_seq, segment_hash, server_created_at)`.
pub(super) type VerifiedWalKey = (Domain, Vec<u8>, u64, Digest, u64);

/// Cached result of cryptographically validating one L0 WAL segment under the
/// gateway's immutable issuer set and catalog ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum VerifiedWalSlot {
    /// Segment passed `validate_segment`.
    Valid,
    /// Segment failed `validate_segment` (cached so corrupt slots are not
    /// re-verified on every lookup or refresh).
    Invalid,
}

/// Result of a point lookup in a surface's effective live catalog view,
/// distinguishing live records from tombstones (needed for Nix `effectivePutAt`).
#[derive(Debug, Clone)]
pub(crate) enum SurfaceKeyLookup {
    /// Live winning record paired with all live co-signer token IDs for that winner.
    Live(Box<Record>, Vec<Digest>),
    /// Key was explicitly deleted by a live tombstone at `attested_at`.
    Tombstone { attested_at: u64 },
    /// Key has no live or tombstone record (or freshness/recall filtered it out).
    Absent,
}

/// Mutable gateway metadata state guarded by an async `RwLock` inside
/// [`super::TerranedService`].
///
/// Holds ONLY lightweight catalog metadata, pack indexes, and frame locations —
/// NEVER full `.pack` payloads or full-surface in-RAM payload maps.
#[derive(Debug, Clone, Default)]
pub struct TerranedState {
    /// Pure gateway shelves (pack indexes, WAL delta pack indexes, L1/L0 catalogs,
    /// tombstones).
    pub gateway: GatewayState,
    /// Store-wide permanent recalls loaded from `provenance/recalls/`.
    pub global_recalls: RecallSet,
    /// Authoritative backing object-store keys and byte lengths for each known
    /// main or WAL delta pack `(domain, pack_id) -> { store_key -> total_bytes }`.
    pub(super) pack_locations: BTreeMap<(Domain, Digest), BTreeMap<String, u64>>,
    /// Incremental live object frame locations per domain, built strictly from
    /// `.idx` metadata so object reads issue targeted `get_range` calls without
    /// downloading enclosing `.pack` files.
    pub(super) live_objects: BTreeMap<Domain, BTreeMap<(Kind, Digest), ObjectFrameLoc>>,
    /// Incremental set of live object digests per domain powering O(|ids| log N)
    /// `POST /v1/<d>/has` membership checks and `StreamingPackWriter` dedup.
    pub(super) live_object_ids: BTreeMap<Domain, BTreeSet<Digest>>,
    /// Mounted protocol surface policies and configuration (zero payload maps).
    pub surfaces: SurfaceRegistry,
    /// All disclosure domains observed in shelves, packs, catalogs, or exposures.
    pub(crate) known_domains: BTreeSet<Domain>,
    /// Monotonic counter incremented on every local write so a concurrent
    /// `refresh_from_store` never evicts newly written packs or WAL segments.
    pub(super) local_write_epoch: u64,
    /// Monotonic counter incremented whenever `merge_store_delta` finishes.
    pub(super) store_refresh_epoch: u64,
    /// Local main-pack uploads keyed by `(domain, pack_id) -> epoch`.
    pub(super) local_added_packs: BTreeMap<(Domain, Digest), u64>,
    /// Local WAL delta-pack uploads keyed by `(domain, writer, pack_id) -> epoch`.
    pub(super) local_added_wal_packs: BTreeMap<(Domain, Vec<u8>, Digest), u64>,
    /// Local exact pack store keys written since the last refresh (`store_key -> epoch`).
    pub(super) local_added_pack_keys: BTreeMap<String, u64>,
    /// Local WAL segments appended keyed by `(domain, writer, seq) -> epoch`.
    pub(super) local_added_wals: BTreeMap<(Domain, Vec<u8>, u64), u64>,
}

fn active_recalls_for_parts(
    gateway_store: &GatewayStore,
    global_recalls: &RecallSet,
    domain: &Domain,
    config: &TerranedConfig,
) -> RecallSet {
    let mut entries = global_recalls.entries.clone();
    if let Some(shelf) = gateway_store.get_shelf(domain) {
        if let Some(snap) = &shelf.catalog.snapshot
            && check_freshness(
                &Ed25519StrictScheme,
                &config.snapshot_keys,
                &[],
                &config.catalog_id(),
                domain,
                FreshnessMode::Monotonic,
                0,
                0,
                snap,
                None,
            )
        {
            entries.extend_from_slice(&snap.recalls.entries);
        }
        entries.extend_from_slice(&shelf.catalog.recalls.entries);
    }
    RecallSet::new(entries)
}

impl TerranedState {
    /// Registers one backing store key and byte length for `(domain, id)`.
    pub(super) fn insert_pack_location(
        &mut self,
        domain: Domain,
        id: Digest,
        store_key: String,
        len: u64,
    ) {
        self.pack_locations
            .entry((domain, id))
            .or_default()
            .insert(store_key, len);
    }

    /// Incrementally adds every row of a newly created live pack into
    /// `self.live_objects` and `self.live_object_ids` in `O(rows log N)`.
    pub(super) fn index_live_pack_rows(
        &mut self,
        domain: &Domain,
        pack_id: Digest,
        store_key: &str,
        index: &PackIndex,
    ) {
        let obj_map = self.live_objects.entry(domain.clone()).or_default();
        let id_set = self.live_object_ids.entry(domain.clone()).or_default();
        for row in &index.rows {
            obj_map.insert(
                (row.kind, row.id),
                ObjectFrameLoc {
                    pack_id,
                    store_key: store_key.to_owned(),
                    offset: row.offset,
                    length: row.length,
                    codec: row.codec,
                },
            );
            id_set.insert(row.id);
        }
    }

    /// Rebuilds `self.live_objects[domain]` and `self.live_object_ids[domain]`
    /// from the domain's live non-tombstoned pack indexes in `O((P + T) log T + R)`.
    pub(super) fn rebuild_domain_live_objects(&mut self, domain: &Domain) {
        let Some(shelf) = self.gateway.store.get_shelf(domain) else {
            self.live_objects.remove(domain);
            self.live_object_ids.remove(domain);
            return;
        };

        let dead_main: BTreeSet<(Digest, [u8; NONCE_BYTES])> = shelf
            .tombstones
            .iter()
            .map(|((id, nonce), _, _)| (*id, *nonce))
            .collect();
        let dead_wal: BTreeSet<(&[u8], Digest, [u8; NONCE_BYTES])> = shelf
            .wal_tombstones
            .iter()
            .map(|(w, id, nonce, _)| (w.as_slice(), *id, *nonce))
            .collect();

        let mut obj_map = BTreeMap::new();
        let mut id_set = BTreeSet::new();

        for ((pack_id, nonce), index) in &shelf.packs {
            if dead_main.contains(&(*pack_id, *nonce)) {
                continue;
            }
            let Ok(store_key) = (StoreKey::Pack {
                domain: domain.clone(),
                id: *pack_id,
                nonce: *nonce,
            })
            .render() else {
                continue;
            };
            for row in &index.rows {
                obj_map.insert(
                    (row.kind, row.id),
                    ObjectFrameLoc {
                        pack_id: *pack_id,
                        store_key: store_key.clone(),
                        offset: row.offset,
                        length: row.length,
                        codec: row.codec,
                    },
                );
                id_set.insert(row.id);
            }
        }

        for ((writer, pack_id, nonce), index) in &shelf.wal_packs {
            if dead_wal.contains(&(writer.as_slice(), *pack_id, *nonce)) {
                continue;
            }
            let Ok(store_key) = (WalKey::DeltaPack {
                domain: domain.clone(),
                writer: writer.clone(),
                id: *pack_id,
                nonce: *nonce,
            })
            .render() else {
                continue;
            };
            for row in &index.rows {
                obj_map.insert(
                    (row.kind, row.id),
                    ObjectFrameLoc {
                        pack_id: *pack_id,
                        store_key: store_key.clone(),
                        offset: row.offset,
                        length: row.length,
                        codec: row.codec,
                    },
                );
                id_set.insert(row.id);
            }
        }

        if obj_map.is_empty() {
            self.live_objects.remove(domain);
            self.live_object_ids.remove(domain);
        } else {
            self.live_objects.insert(domain.clone(), obj_map);
            self.live_object_ids.insert(domain.clone(), id_set);
        }
    }

    /// Returns any currently live `(store_key, total_bytes)` backing `(domain, id)`.
    pub(super) fn any_pack_location(&self, domain: &Domain, id: &Digest) -> Option<(String, u64)> {
        self.pack_locations
            .get(&(domain.clone(), *id))
            .and_then(|keys| keys.iter().next().map(|(k, &len)| (k.clone(), len)))
    }

    /// Looks up `(kind, id)` in `domain`, falling back to [`Domain::Public`].
    pub(super) fn find_object_loc(
        &self,
        domain: &Domain,
        kind: Kind,
        id: &Digest,
    ) -> Option<(Domain, ObjectFrameLoc)> {
        if let Some(loc) = self
            .live_objects
            .get(domain)
            .and_then(|m| m.get(&(kind, *id)))
        {
            return Some((domain.clone(), loc.clone()));
        }
        if *domain != Domain::Public
            && let Some(loc) = self
                .live_objects
                .get(&Domain::Public)
                .and_then(|m| m.get(&(kind, *id)))
        {
            return Some((Domain::Public, loc.clone()));
        }
        None
    }

    /// Returns whether `id` is already present in `domain`'s live object set.
    #[must_use]
    pub fn domain_has_object(&self, domain: &Domain, id: &Digest) -> bool {
        self.live_object_ids
            .get(domain)
            .is_some_and(|set| set.contains(id))
    }

    /// Returns the combined active recall set (global + domain + verified
    /// snapshot) for `domain`. Snapshot recalls are included only when the
    /// snapshot passes cryptographic `check_freshness` under `config.snapshot_keys`.
    #[must_use]
    pub fn active_recalls_for(&self, domain: &Domain, config: &TerranedConfig) -> RecallSet {
        active_recalls_for_parts(&self.gateway.store, &self.global_recalls, domain, config)
    }

    pub(super) fn apply_exposure_policies(
        &mut self,
        exposures: &[Exposure],
        staging_age: u64,
        max_pack: usize,
        bundle_overrides: &BTreeMap<SurfaceId, TokenBundle>,
        reapi_domain_bundles: &BTreeMap<Domain, TokenBundle>,
    ) -> Result<(), TerranedError> {
        self.known_domains.insert(Domain::Public);
        self.surfaces.staging_age = staging_age;
        self.surfaces.max_pack = max_pack;
        self.surfaces.nix_config.allow_dangling = false;
        self.surfaces.nix_policy = SurfaceExposurePolicy::default();
        self.surfaces.reapi_policy = SurfaceExposurePolicy::default();
        self.surfaces.oci_policy = SurfaceExposurePolicy::default();
        self.surfaces.actions_policy = SurfaceExposurePolicy::default();
        self.surfaces.exposure_bundles.clear();
        self.surfaces.reapi_domain_bundles = reapi_domain_bundles.clone();
        for domain in reapi_domain_bundles.keys() {
            self.known_domains.insert(domain.clone());
        }

        let mut seen_protocol_surfaces: BTreeSet<SurfaceKind> = BTreeSet::new();

        for exposure in exposures {
            let maybe_id = match exposure.surface {
                SurfaceKind::Nix => Some(SurfaceId::Nix),
                SurfaceKind::Reapi => Some(SurfaceId::Reapi),
                SurfaceKind::Oci => Some(SurfaceId::Oci),
                SurfaceKind::Actions => Some(SurfaceId::Actions),
                SurfaceKind::Mount | SurfaceKind::Image => None,
            };
            if maybe_id.is_some() && !seen_protocol_surfaces.insert(exposure.surface) {
                tracing::warn!(
                    surface = ?exposure.surface,
                    "duplicate exposure configured for the same protocol surface"
                );
                return Err(TerranedError::DuplicateSurfaceExposure(exposure.surface));
            }

            self.known_domains.insert(exposure.domain.clone());
            let ref_path = parse_view(&exposure.view).and_then(|v| match v.rev {
                Rev::Ref(name) => Some(
                    name.render()
                        .split('/')
                        .map(|s| s.as_bytes().to_vec())
                        .collect(),
                ),
                Rev::Commit(_) => None,
            });
            let selector = exposure.selector.as_deref().and_then(parse_selector_spec);
            let freshness = exposure.freshness.as_deref().and_then(parse_freshness);
            let policy = SurfaceExposurePolicy {
                enabled: true,
                domain: exposure.domain.clone(),
                ref_path,
                public_read: exposure.domain == Domain::Public,
                writable: exposure.writer.is_some(),
                retention: exposure.retention,
                token_file: exposure.token_file.clone(),
                selector,
                freshness,
                quota_bytes: exposure.quota_bytes,
                hide_existence: matches!(exposure.domain, Domain::Private(_)),
            };
            if let Some(surface_id) = maybe_id {
                match surface_id {
                    SurfaceId::Nix => {
                        self.surfaces.nix_policy = policy;
                        self.surfaces.nix_config.allow_dangling = exposure.allow_dangling;
                    }
                    SurfaceId::Reapi => self.surfaces.reapi_policy = policy,
                    SurfaceId::Oci => self.surfaces.oci_policy = policy,
                    SurfaceId::Actions => self.surfaces.actions_policy = policy,
                }
                if let Some(bundle) = bundle_overrides.get(&surface_id) {
                    self.surfaces
                        .exposure_bundles
                        .insert(surface_id, bundle.clone());
                } else if !exposure.token_file.is_empty()
                    && let Ok(raw) = std::fs::read(&exposure.token_file)
                    && let Ok(bundle) = TokenBundle::decode(&raw)
                {
                    self.surfaces.exposure_bundles.insert(surface_id, bundle);
                }
            }
        }
        Ok(())
    }

    pub(super) fn domain_pack_count(&self, domain: &Domain) -> u64 {
        let count = self
            .pack_locations
            .keys()
            .filter(|(d, _)| d == domain)
            .count();
        u64::try_from(count).unwrap_or(u64::MAX)
    }

    pub(super) fn domain_wal_count(&self, domain: &Domain) -> u64 {
        let count: usize = self.gateway.store.get_shelf(domain).map_or(0, |shelf| {
            shelf.catalog.wals.iter().map(|(_, objs)| objs.len()).sum()
        });
        u64::try_from(count).unwrap_or(u64::MAX)
    }

    pub(super) fn public_pack_count(&self) -> u64 {
        self.domain_pack_count(&Domain::Public)
    }

    pub(super) fn public_wal_count(&self) -> u64 {
        self.domain_wal_count(&Domain::Public)
    }
}

pub(super) struct WireAdapter<'a> {
    pub(super) config: &'a TerranedConfig,
    pub(super) catalog_id: &'a [u8],
    pub(super) global_recalls: &'a RecallSet,
    pub(super) object_index: &'a std::sync::Mutex<ObjectIndex>,
    pub(super) live_object_ids: &'a BTreeMap<Domain, BTreeSet<Digest>>,
    pub(super) codec: HardenedZstdCodec,
    pub(super) nonce: [u8; NONCE_BYTES],
    pub(super) now: u64,
}

impl WireAdapter<'_> {
    fn presign_rendered_key(&self, rendered: &str, expires: u64) -> Vec<u8> {
        let Some(sigv4) = &self.config.sigv4 else {
            return Vec::new();
        };
        let full_key = if self.config.sigv4_prefix.is_empty() {
            rendered.to_owned()
        } else {
            let prefix = self.config.sigv4_prefix.trim_end_matches('/');
            format!("{prefix}/{rendered}")
        };
        let lifetime = expires
            .saturating_sub(self.now)
            .clamp(1, self.config.presign_lifetime_secs);
        match presign_get_url(sigv4, &full_key, self.now, lifetime) {
            Ok(url) => url.into_bytes(),
            Err(_) => Vec::new(),
        }
    }
}

impl GatewayReader for WireAdapter<'_> {
    fn catalog_id(&self) -> &[u8] {
        self.catalog_id
    }

    fn verify_signature(&self, key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        verify_ed25519_strict(key, message, signature)
    }

    fn issuers(&self) -> &[Vec<u8>] {
        &self.config.issuers
    }

    fn snapshot_keys(&self) -> &[Vec<u8>] {
        &self.config.snapshot_keys
    }

    fn ts_keys(&self) -> &[Vec<u8>] {
        &self.config.ts_keys
    }

    fn children(&self, id: &Digest) -> Vec<Digest> {
        self.object_index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_children(id)
            .unwrap_or_default()
    }

    fn sign_url(&self, key: &StoreKey, expires: u64) -> Vec<u8> {
        let Ok(rendered) = key.render() else {
            return Vec::new();
        };
        self.presign_rendered_key(&rendered, expires)
    }

    fn sign_wal_url(&self, key: &WalKey, expires: u64) -> Vec<u8> {
        let Ok(rendered) = key.render() else {
            return Vec::new();
        };
        self.presign_rendered_key(&rendered, expires)
    }

    fn presign_lifetime_secs(&self) -> u64 {
        self.config.presign_lifetime_secs
    }

    fn store_info(&self) -> &[u8] {
        &self.config.store_info
    }

    fn policies(&self) -> &[QuorumPolicy] {
        &self.config.policies
    }

    fn publish_root_of(&self, record: &Record) -> Option<Digest> {
        record_closure_of(record)
    }

    fn default_selector(&self) -> Selector {
        self.config.default_selector.clone()
    }

    fn min_freshness(&self) -> Option<u64> {
        self.config.min_freshness
    }

    fn global_recalls(&self) -> RecallSet {
        self.global_recalls.clone()
    }

    fn max_scan_limit(&self) -> u64 {
        u64::try_from(self.config.max_scan_limit).unwrap_or(u64::MAX)
    }

    fn max_freshness_clock_skew_secs(&self) -> u64 {
        DEFAULT_MAX_CLOCK_SKEW_SECS
    }

    fn has_objects(&self, domain: &Domain, ids: &[Option<Digest>]) -> Option<Vec<bool>> {
        let Some(set) = self.live_object_ids.get(domain) else {
            return Some(vec![false; ids.len()]);
        };
        Some(
            ids.iter()
                .map(|slot| slot.is_some_and(|id| set.contains(&id)))
                .collect(),
        )
    }
}

impl GatewayConfig for WireAdapter<'_> {
    type Codec = HardenedZstdCodec;

    fn codec(&self) -> &Self::Codec {
        &self.codec
    }

    fn writable(&self) -> bool {
        self.config.writable
    }

    fn max_pack(&self) -> usize {
        self.config.max_pack
    }

    fn room(&self) -> usize {
        self.config.room
    }

    fn pack_nonce(&self) -> [u8; NONCE_BYTES] {
        self.nonce
    }
}

fn record_to_basic_variant(rec: &Record) -> Variant {
    let labels = rec
        .val
        .origin_claims
        .iter()
        .map(|(k, v)| ScopedLabel {
            scope: TrustScope::Origin,
            key: k.clone(),
            value: v.clone(),
        })
        .collect();
    Variant {
        ns: rec.rkey.ns.clone(),
        key: rec.rkey.key.clone(),
        variant_id: rec.rkey.variant_id,
        content_id: rec.val.content_id,
        unsigned_payload_hash: rec.val.unsigned_payload_hash,
        writer_token_id: rec.val.writer_token_id,
        raw_signature: Vec::new(),
        labels,
        attested_at: rec.val.attested_at,
        metadata: rec.val.metadata.clone(),
        kind: rec.val.kind,
    }
}

/// Extracts the root content-addressed object digest referenced by `record`
/// (matching `terrane_surfaces::catalog_variant_objects`) for `Domains.Sound`
/// publish closure checks and `EndorsementTarget::Closure` binding.
fn record_closure_of(record: &Record) -> Option<Digest> {
    if record.val.kind != EntryKind::Live {
        return None;
    }
    let variant = record_to_basic_variant(record);
    terrane_surfaces::catalog_variant_objects(&variant)
        .into_iter()
        .next()
}

const fn strictest_freshness(a: FreshnessMode, b: FreshnessMode) -> FreshnessMode {
    match (a, b) {
        (FreshnessMode::Monotonic, other) | (other, FreshnessMode::Monotonic) => other,
        (FreshnessMode::Strict { max_age: ma }, FreshnessMode::Strict { max_age: mb }) => {
            FreshnessMode::Strict {
                max_age: if ma < mb { ma } else { mb },
            }
        }
    }
}

/// Checks freshness floor & Snapshot signature for a surface read in `domain`.
#[allow(clippy::too_many_arguments)]
fn check_surface_freshness(
    shelf: &terrane_wire::gateway::GatewayShelf,
    config: &TerranedConfig,
    catalog_id: &[u8],
    domain: &Domain,
    exposure_selector: Option<&Selector>,
    requested_selector: Option<&Selector>,
    exposure_freshness: Option<FreshnessMode>,
    now: u64,
) -> bool {
    let policy_selector = exposure_selector.unwrap_or(&config.default_selector);
    let policy_freshness = exposure_freshness.unwrap_or(policy_selector.freshness);
    let (base_freshness, local_floor_seq) = match requested_selector {
        Some(req_sel) => {
            if let Some(floor) = config.min_freshness
                && let FreshnessMode::Strict { max_age } = req_sel.freshness
                && max_age > floor
            {
                return false;
            }
            (
                strictest_freshness(policy_freshness, req_sel.freshness),
                policy_selector.local_floor_seq.max(req_sel.local_floor_seq),
            )
        }
        None => (policy_freshness, policy_selector.local_floor_seq),
    };
    let effective_freshness = match (base_freshness, config.min_freshness) {
        (FreshnessMode::Strict { max_age }, Some(floor)) => FreshnessMode::Strict {
            max_age: max_age.min(floor),
        },
        (FreshnessMode::Monotonic, Some(floor)) => FreshnessMode::Strict { max_age: floor },
        (mode, None) => mode,
    };

    let requires_freshness_check = exposure_freshness.is_some()
        || matches!(effective_freshness, FreshnessMode::Strict { .. })
        || local_floor_seq > 0;
    if requires_freshness_check {
        shelf.catalog.snapshot.as_ref().is_some_and(|snap| {
            check_freshness_with_skew(
                &Ed25519StrictScheme,
                &config.snapshot_keys,
                &config.ts_keys,
                catalog_id,
                domain,
                effective_freshness,
                local_floor_seq,
                now,
                DEFAULT_MAX_CLOCK_SKEW_SECS,
                snap,
                shelf.catalog.timestamp.as_ref(),
            )
        })
    } else if !config.snapshot_keys.is_empty()
        && let Some(snap) = shelf.catalog.snapshot.as_ref()
    {
        check_freshness_with_skew(
            &Ed25519StrictScheme,
            &config.snapshot_keys,
            &config.ts_keys,
            catalog_id,
            domain,
            FreshnessMode::Monotonic,
            local_floor_seq,
            now,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
            snap,
            shelf.catalog.timestamp.as_ref(),
        )
    } else {
        true
    }
}

/// Validates uncompacted L0 WAL slots for `domain` using the bounded
/// `verified_wal_cache` (requiring ONLY `&TerranedState`, never `&mut`!),
/// returning only L0 records matching `filter`.
fn collect_l0_records_filtered(
    shelf: &terrane_wire::gateway::GatewayShelf,
    wal_cache: &std::sync::Mutex<LruCache<VerifiedWalKey, VerifiedWalSlot>>,
    config: &TerranedConfig,
    catalog_id: &[u8],
    domain: &Domain,
    mut filter: impl FnMut(&Record) -> bool,
) -> Vec<Record> {
    let stub_proof = Proof {
        timestamp: 0,
        nonce: Vec::new(),
        signature: Vec::new(),
    };
    let stub_env = Envelope::of(b"", b"", b"", &stub_proof);
    let auth_scheme = WireScheme::new(verify_ed25519_strict, &stub_env);
    let budget = Budget::standard();

    let mut l0_records = Vec::new();
    for (writer, objs) in &shelf.catalog.wals {
        let wm = shelf.catalog.writer_watermark_entry(writer);
        let mut slots = Vec::new();
        for item in objs {
            if item.key_seq < wm.seq {
                continue;
            }
            match &item.parsed {
                None => slots.push(PulledSlot::Corrupt(item.key_seq)),
                Some(ps) => {
                    if ps.key_seq != item.key_seq || ps.segment.header.writer_id != *writer {
                        slots.push(PulledSlot::Corrupt(item.key_seq));
                        continue;
                    }
                    let Ok(sh) = segment_hash(&ps.segment) else {
                        slots.push(PulledSlot::Corrupt(item.key_seq));
                        continue;
                    };
                    let cache_key = (
                        domain.clone(),
                        writer.clone(),
                        ps.key_seq,
                        sh,
                        ps.server_created_at,
                    );
                    let cached = {
                        let mut guard = wal_cache
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        guard.get(&cache_key).cloned()
                    };
                    let is_valid = match cached {
                        Some(VerifiedWalSlot::Valid) => true,
                        Some(VerifiedWalSlot::Invalid) => false,
                        None => {
                            let ok = validate_segment(
                                &Ed25519StrictScheme,
                                &auth_scheme,
                                &config.issuers,
                                budget,
                                catalog_id,
                                domain,
                                ps,
                            );
                            let slot = if ok {
                                VerifiedWalSlot::Valid
                            } else {
                                VerifiedWalSlot::Invalid
                            };
                            let mut guard = wal_cache
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            guard.put(cache_key, slot);
                            ok
                        }
                    };
                    if is_valid {
                        slots.push(PulledSlot::Valid(Box::new(ps.clone())));
                    } else {
                        slots.push(PulledSlot::Corrupt(item.key_seq));
                    }
                }
            }
        }
        let OverlayResult::Ok { entries, .. } = scan_writer_slots(writer, wm, &slots) else {
            continue;
        };
        for ae in &entries {
            if let Ok(rec) = record_of_attributed(&auth_scheme, ae)
                && filter(&rec)
            {
                l0_records.push(rec);
            }
        }
    }
    l0_records
}

/// Selects the winning variant for a single key given an optional configured
/// exposure selector and an optional per-request `Terrane-Selector`,
/// intersecting them when both are present.
fn select_with_optional_request_selector(
    active_recalls: &RecallSet,
    all_variants: &[Variant],
    default_selector: &Selector,
    exposure_selector: Option<&Selector>,
    requested_selector: Option<&Selector>,
) -> Option<Variant> {
    match (exposure_selector, requested_selector) {
        (None, None) => {
            let sorted_tiers = sort_tiers_desc(&default_selector.tiers);
            select_from_tiers(
                &default_selector.required_local,
                active_recalls,
                all_variants,
                &sorted_tiers,
            )
        }
        (Some(exp_sel), None) => {
            let sorted_tiers = sort_tiers_desc(&exp_sel.tiers);
            select_from_tiers(
                &exp_sel.required_local,
                active_recalls,
                all_variants,
                &sorted_tiers,
            )
        }
        (None, Some(req_sel)) => {
            let sorted_tiers = sort_tiers_desc(&req_sel.tiers);
            select_from_tiers(
                &req_sel.required_local,
                active_recalls,
                all_variants,
                &sorted_tiers,
            )
        }
        (Some(exp_sel), Some(req_sel)) => {
            if exp_sel.tiers.is_empty() || req_sel.tiers.is_empty() {
                return None;
            }
            let mut combined_local = exp_sel.required_local.clone();
            for label in &req_sel.required_local {
                if !combined_local.contains(label) {
                    combined_local.push(label.clone());
                }
            }
            let req_sorted = sort_tiers_desc(&req_sel.tiers);
            if exp_sel.tiers.len() == 1 {
                let exp_labels = &exp_sel.tiers[0].required_labels;
                let intersected_tiers: Vec<terrane_catalog::Tier> = req_sorted
                    .into_iter()
                    .map(|mut tier| {
                        for label in exp_labels {
                            if !tier.required_labels.contains(label) {
                                tier.required_labels.push(label.clone());
                            }
                        }
                        tier
                    })
                    .collect();
                select_from_tiers(
                    &combined_local,
                    active_recalls,
                    all_variants,
                    &intersected_tiers,
                )
            } else {
                let exp_sorted = sort_tiers_desc(&exp_sel.tiers);
                // Enforce the exposure selector's own recall/tombstone barriers first.
                select_from_tiers(
                    &exp_sel.required_local,
                    active_recalls,
                    all_variants,
                    &exp_sorted,
                )?;
                let admitted_by_exp: Vec<Variant> = all_variants
                    .iter()
                    .filter(|v| {
                        exp_sel
                            .tiers
                            .iter()
                            .any(|t| v.satisfies_tier(&exp_sel.required_local, t))
                    })
                    .cloned()
                    .collect();
                select_from_tiers(
                    &combined_local,
                    active_recalls,
                    &admitted_by_exp,
                    &req_sorted,
                )
            }
        }
    }
}

/// Evaluates `candidates` for a single `(ns, key)` under provenance tiers,
/// tombstones, and active recalls.
#[allow(clippy::too_many_arguments)]
fn resolve_single_key(
    candidates: Vec<Record>,
    active_recalls: &RecallSet,
    endorsements: &[terrane_catalog::Endorsement],
    config: &TerranedConfig,
    catalog_id: &[u8],
    domain: &Domain,
    exposure_selector: Option<&Selector>,
    requested_selector: Option<&Selector>,
    now: u64,
) -> SurfaceKeyLookup {
    if candidates.is_empty() {
        return SurfaceKeyLookup::Absent;
    }
    let merged = normalize_records(&candidates);

    let stub_proof = Proof {
        timestamp: 0,
        nonce: Vec::new(),
        signature: Vec::new(),
    };
    let stub_env = Envelope::of(b"", b"", b"", &stub_proof);
    let auth_scheme = WireScheme::new(verify_ed25519_strict, &stub_env);
    let env = RouterEnv {
        catalog_id,
        domain: domain.clone(),
        sig_scheme: &Ed25519StrictScheme,
        auth_scheme: &auth_scheme,
        issuers: &config.issuers,
        snapshot_keys: &config.snapshot_keys,
        ts_keys: &config.ts_keys,
        now,
        min_freshness: config.min_freshness,
    };
    let all_variants: Vec<Variant> = merged
        .iter()
        .map(|rec| {
            variant_of_record(
                &env,
                &config.policies,
                |_| Vec::new(),
                endorsements,
                |_| None,
                rec,
            )
        })
        .collect();

    let max_tombstone_at = all_variants
        .iter()
        .filter(|v| v.kind == EntryKind::Tombstone && !is_recalled(active_recalls, v))
        .map(|v| v.attested_at)
        .max();

    let Some(winner_variant) = select_with_optional_request_selector(
        active_recalls,
        &all_variants,
        &config.default_selector,
        exposure_selector,
        requested_selector,
    ) else {
        return match max_tombstone_at {
            Some(attested_at) => SurfaceKeyLookup::Tombstone { attested_at },
            None => SurfaceKeyLookup::Absent,
        };
    };

    let Some(winner_rec) = merged
        .iter()
        .find(|r| r.rkey.variant_id == winner_variant.variant_id)
    else {
        return SurfaceKeyLookup::Absent;
    };

    let mut cosigners: Vec<Digest> = Vec::new();
    for v in &all_variants {
        if v.kind == EntryKind::Live
            && v.content_id == winner_rec.val.content_id
            && !is_recalled(active_recalls, v)
            && v.writer_token_id != winner_rec.val.writer_token_id
            && !cosigners.contains(&v.writer_token_id)
        {
            cosigners.push(v.writer_token_id);
        }
    }
    SurfaceKeyLookup::Live(Box::new(winner_rec.clone()), cosigners)
}

impl TerranedService {
    /// On-demand point lookup for `(ns, key)` in `domain` honoring an optional
    /// per-request `Terrane-Selector` intersected with the exposure policy,
    /// acquiring ONLY a shared `state.read().await` lock.
    pub(crate) async fn lookup_surface_record_with_tombstone_and_selector(
        &self,
        domain: &Domain,
        policy: &SurfaceExposurePolicy,
        requested_selector: Option<&Selector>,
        ns: &[u8],
        key: &[u8],
        now: u64,
    ) -> SurfaceKeyLookup {
        let state = self.inner.state.read().await;
        let Some(shelf) = state.gateway.store.get_shelf(domain) else {
            return SurfaceKeyLookup::Absent;
        };
        let catalog_id = self.inner.config.catalog_id();
        if !check_surface_freshness(
            shelf,
            &self.inner.config,
            &catalog_id,
            domain,
            policy.selector.as_ref(),
            requested_selector,
            policy.freshness,
            now,
        ) {
            return SurfaceKeyLookup::Absent;
        }
        let active_recalls = state.active_recalls_for(domain, &self.inner.config);

        let l1_hits = match (&shelf.catalog.manifest, &shelf.catalog.verified_hotcache) {
            (Some(manifest), Some(vhc)) => vhc.lookup(manifest, ns, key).unwrap_or_default(),
            _ => lookup_records(&shelf.catalog.l1, ns, key),
        };
        let l0_hits = collect_l0_records_filtered(
            shelf,
            &self.inner.verified_wal_cache,
            &self.inner.config,
            &catalog_id,
            domain,
            |r| r.rkey.ns.as_slice() == ns && r.rkey.key.as_slice() == key,
        );
        let merged = merge_records(&l1_hits, &l0_hits);
        resolve_single_key(
            merged,
            &active_recalls,
            &shelf.catalog.endorsements,
            &self.inner.config,
            &catalog_id,
            domain,
            policy.selector.as_ref(),
            requested_selector,
            now,
        )
    }

    /// On-demand point lookup for `(ns, key)` in `domain`, acquiring ONLY a
    /// shared `state.read().await` lock (zero exclusive write lock, zero
    /// full-surface RAM hydration).
    pub(crate) async fn lookup_surface_record_with_tombstone(
        &self,
        domain: &Domain,
        policy: &SurfaceExposurePolicy,
        ns: &[u8],
        key: &[u8],
        now: u64,
    ) -> SurfaceKeyLookup {
        self.lookup_surface_record_with_tombstone_and_selector(domain, policy, None, ns, key, now)
            .await
    }

    /// On-demand point lookup returning only live winning `(Record, cosigners)`
    /// for `(ns, key)` in `domain`, honoring an optional per-request
    /// `Terrane-Selector`.
    pub(crate) async fn lookup_surface_record_with_selector(
        &self,
        domain: &Domain,
        policy: &SurfaceExposurePolicy,
        requested_selector: Option<&Selector>,
        ns: &[u8],
        key: &[u8],
        now: u64,
    ) -> Option<(Record, Vec<Digest>)> {
        match self
            .lookup_surface_record_with_tombstone_and_selector(
                domain,
                policy,
                requested_selector,
                ns,
                key,
                now,
            )
            .await
        {
            SurfaceKeyLookup::Live(rec, cosigners) => Some((*rec, cosigners)),
            SurfaceKeyLookup::Tombstone { .. } | SurfaceKeyLookup::Absent => None,
        }
    }

    /// On-demand point lookup returning only live winning `(Record, cosigners)`
    /// for `(ns, key)` in `domain` under a shared `state.read().await` lock.
    pub(crate) async fn lookup_surface_record(
        &self,
        domain: &Domain,
        policy: &SurfaceExposurePolicy,
        ns: &[u8],
        key: &[u8],
        now: u64,
    ) -> Option<(Record, Vec<Digest>)> {
        self.lookup_surface_record_with_selector(domain, policy, None, ns, key, now)
            .await
    }

    /// On-demand prefix scan for `(ns, key_prefix)` in `domain`, acquiring ONLY
    /// a shared `state.read().await` lock (zero exclusive write lock, zero
    /// full-surface RAM hydration).
    pub(crate) async fn scan_surface_records(
        &self,
        domain: &Domain,
        policy: &SurfaceExposurePolicy,
        ns: &[u8],
        key_prefix: &[u8],
        now: u64,
    ) -> Vec<(Record, Vec<Digest>)> {
        let state = self.inner.state.read().await;
        let Some(shelf) = state.gateway.store.get_shelf(domain) else {
            return Vec::new();
        };
        let catalog_id = self.inner.config.catalog_id();
        if !check_surface_freshness(
            shelf,
            &self.inner.config,
            &catalog_id,
            domain,
            policy.selector.as_ref(),
            None,
            policy.freshness,
            now,
        ) {
            return Vec::new();
        }
        let active_recalls = state.active_recalls_for(domain, &self.inner.config);

        let l1_hits = match (&shelf.catalog.manifest, &shelf.catalog.verified_hotcache) {
            (Some(manifest), Some(vhc)) => vhc
                .prefix_scan(manifest, ns, key_prefix)
                .unwrap_or_default(),
            _ => prefix_scan(&shelf.catalog.l1, ns, key_prefix),
        };
        let l0_hits = collect_l0_records_filtered(
            shelf,
            &self.inner.verified_wal_cache,
            &self.inner.config,
            &catalog_id,
            domain,
            |r| r.rkey.ns.as_slice() == ns && r.rkey.key.starts_with(key_prefix),
        );
        let merged = merge_records(&l1_hits, &l0_hits);
        if merged.is_empty() {
            return Vec::new();
        }

        let mut grouped: BTreeMap<Vec<u8>, Vec<Record>> = BTreeMap::new();
        for rec in merged {
            grouped.entry(rec.rkey.key.clone()).or_default().push(rec);
        }

        let mut winners = Vec::with_capacity(grouped.len());
        for (_, group) in grouped {
            if let SurfaceKeyLookup::Live(rec, cosigners) = resolve_single_key(
                group,
                &active_recalls,
                &shelf.catalog.endorsements,
                &self.inner.config,
                &catalog_id,
                domain,
                policy.selector.as_ref(),
                None,
                now,
            ) {
                winners.push((*rec, cosigners));
            }
        }
        winners
    }

    /// Fetches, decompresses, and cryptographically verifies one `TRNPACK`
    /// object `(kind, id)` on demand via bounded LRU caches and ranged
    /// `ObjectStore::get_range` I/O — NEVER downloading whole `.pack` files and
    /// NEVER taking an exclusive `state.write()` lock!
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on object-store I/O or verification failure.
    pub(crate) async fn read_object_on_demand(
        &self,
        domain: &Domain,
        kind: Kind,
        id: &Digest,
    ) -> Result<Option<Bytes>, StoreError> {
        // 1. Check bounded decoded-object LRU cache (domain, then public).
        {
            let mut cache = self
                .inner
                .object_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(hit) = cache.get_cloned(&(domain.clone(), kind, *id)) {
                self.inner.metrics.inc_pack_cache_hit();
                return Ok(Some(hit));
            }
            if *domain != Domain::Public
                && let Some(hit) = cache.get_cloned(&(Domain::Public, kind, *id))
            {
                self.inner.metrics.inc_pack_cache_hit();
                return Ok(Some(hit));
            }
        }

        // 2. Resolve exact `(store_key, offset, length)` under a brief `state.read()`.
        let loc_opt = {
            let state = self.inner.state.read().await;
            state.find_object_loc(domain, kind, id)
        };
        let Some((loc_domain, loc)) = loc_opt else {
            return Ok(None);
        };

        // 3. Fast path: extract frame from in-memory `pack_cache` if resident.
        let cached_pack = {
            let mut cache = self
                .inner
                .pack_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cache.get(&(loc_domain.clone(), loc.pack_id))
        };

        let decoded_bytes: Vec<u8> = if let Some(pack_bytes) = cached_pack {
            self.inner.metrics.inc_pack_cache_hit();
            let Some(body) = extract(&pack_bytes, loc.offset, loc.length) else {
                return Ok(None);
            };
            if body.kind != kind || body.id != *id {
                tracing::warn!(
                    ?kind,
                    ?id,
                    actual_kind = ?body.kind,
                    actual_id = ?body.id,
                    "pack index entry mismatched cached pack frame header; failing closed"
                );
                return Ok(None);
            }
            let Some(decoded) = decode_verified_body_offloaded(body).await else {
                return Ok(None);
            };
            decoded
        } else {
            // 4. Cache miss: fetch ONLY the single object frame via `get_range`!
            self.inner.metrics.inc_pack_cache_miss();
            let frame_len = loc
                .length
                .checked_add(FRAME_HEADER_SIZE as u64)
                .ok_or_else(|| StoreError::InvalidResponse {
                    message: "pack frame length overflow".to_owned(),
                })?;
            let Some(frame_bytes) = self
                .inner
                .store
                .backend()
                .get_range(&loc.store_key, loc.offset, frame_len)
                .await?
            else {
                return Ok(None);
            };
            let Some(frame) = extract_frame(&frame_bytes) else {
                tracing::warn!(
                    store_key = %loc.store_key,
                    offset = loc.offset,
                    "invalid pack frame returned by ranged read; failing closed"
                );
                return Ok(None);
            };
            if frame.kind != kind || frame.id != *id || frame.codec != loc.codec {
                tracing::warn!(
                    store_key = %loc.store_key,
                    ?kind,
                    ?id,
                    actual_kind = ?frame.kind,
                    actual_id = ?frame.id,
                    "ranged pack frame header mismatched index metadata; failing closed"
                );
                return Ok(None);
            }
            let body = terrane_pack::PackBody {
                kind: frame.kind,
                id: frame.id,
                codec: frame.codec,
                stored: frame.stored.to_vec(),
            };
            let Some(decoded) = decode_verified_body_offloaded(body).await else {
                return Ok(None);
            };
            decoded
        };

        let bytes = Bytes::from(decoded_bytes);
        {
            let mut cache = self
                .inner
                .object_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cache.insert((loc_domain, kind, *id), bytes.clone(), bytes.len());
        }
        Ok(Some(bytes))
    }

    /// Reads and cryptographically verifies all bytes of a [`ContentRef`]
    /// (inline chunk or chunked manifest) on demand via ranged pack reads.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on object-store I/O or verification failure.
    pub(crate) async fn read_content_bytes_on_demand(
        &self,
        domain: &Domain,
        cref: &ContentRef,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        match cref {
            ContentRef::Inline(chunk_id) => Ok(self
                .read_object_on_demand(domain, Kind::Chunk, chunk_id)
                .await?
                .map(|b| b.to_vec())),
            ContentRef::Chunked(manifest_id) => {
                let Some(manifest_bytes) = self
                    .read_object_on_demand(domain, Kind::Manifest, manifest_id)
                    .await?
                else {
                    return Ok(None);
                };
                let Ok(manifest) = decode_manifest(&manifest_bytes) else {
                    return Ok(None);
                };
                let total_usize = usize::try_from(manifest.size).unwrap_or(0);
                let mut out = Vec::with_capacity(total_usize);
                for (chunk_id, expected_len) in manifest.chunks {
                    let Some(chunk) = self
                        .read_object_on_demand(domain, Kind::Chunk, &chunk_id)
                        .await?
                    else {
                        return Ok(None);
                    };
                    if chunk.len() as u64 != expected_len {
                        return Ok(None);
                    }
                    out.extend_from_slice(&chunk);
                }
                if out.len() as u64 != manifest.size {
                    return Ok(None);
                }
                Ok(Some(out))
            }
        }
    }

    /// Returns `(total_byte_len, ByteStream)` streaming a [`ContentRef`] one
    /// verified chunk at a time without buffering the full blob in RAM.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on object-store I/O or manifest decode failure.
    pub(crate) async fn read_content_stream_on_demand(
        &self,
        domain: &Domain,
        cref: &ContentRef,
    ) -> Result<Option<(u64, ByteStream)>, StoreError> {
        match cref {
            ContentRef::Inline(chunk_id) => {
                let Some(bytes) = self
                    .read_object_on_demand(domain, Kind::Chunk, chunk_id)
                    .await?
                else {
                    return Ok(None);
                };
                let len = bytes.len() as u64;
                let s: ByteStream = Box::pin(stream::once(async move { Ok(bytes) }));
                Ok(Some((len, s)))
            }
            ContentRef::Chunked(manifest_id) => {
                let Some(manifest_bytes) = self
                    .read_object_on_demand(domain, Kind::Manifest, manifest_id)
                    .await?
                else {
                    return Ok(None);
                };
                let Ok(manifest) = decode_manifest(&manifest_bytes) else {
                    return Ok(None);
                };
                let total_len = manifest.size;
                let chunks = manifest.chunks;
                let svc = self.clone();
                let dom = domain.clone();
                let s: ByteStream = Box::pin(stream::unfold(
                    (svc, dom, chunks, 0usize),
                    |(svc, dom, chunks, idx)| async move {
                        if idx >= chunks.len() {
                            return None;
                        }
                        let (chunk_id, expected_len) = chunks[idx];
                        let end = chunks.len();
                        match svc
                            .read_object_on_demand(&dom, Kind::Chunk, &chunk_id)
                            .await
                        {
                            Ok(Some(bytes)) if bytes.len() as u64 == expected_len => {
                                Some((Ok(bytes), (svc, dom, chunks, idx + 1)))
                            }
                            Ok(_) => Some((
                                Err(StoreError::InvalidResponse {
                                    message:
                                        "missing or length-mismatched chunk during streaming read"
                                            .to_owned(),
                                }),
                                (svc, dom, chunks, end),
                            )),
                            Err(err) => Some((Err(err), (svc, dom, chunks, end))),
                        }
                    },
                ));
                Ok(Some((total_len, s)))
            }
        }
    }

    /// Streams verified bytes for the inclusive byte range `[start, end_inclusive]`
    /// of a [`ContentRef`], reading ONLY the chunks overlapping that range and
    /// returning `(total_len, ByteStream)`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on object-store I/O or manifest decode failure.
    pub(crate) async fn read_content_range_stream_on_demand(
        &self,
        domain: &Domain,
        cref: &ContentRef,
        start: u64,
        end_inclusive: u64,
    ) -> Result<Option<(u64, ByteStream)>, StoreError> {
        if start > end_inclusive {
            return Ok(None);
        }
        match cref {
            ContentRef::Inline(chunk_id) => {
                let Some(bytes) = self
                    .read_object_on_demand(domain, Kind::Chunk, chunk_id)
                    .await?
                else {
                    return Ok(None);
                };
                let total_len = bytes.len() as u64;
                if end_inclusive >= total_len {
                    return Ok(None);
                }
                let Ok(s_idx) = usize::try_from(start) else {
                    return Ok(None);
                };
                let Ok(e_excl) = usize::try_from(end_inclusive.saturating_add(1)) else {
                    return Ok(None);
                };
                let slice = bytes.slice(s_idx..e_excl);
                let s: ByteStream = Box::pin(stream::once(async move { Ok(slice) }));
                Ok(Some((total_len, s)))
            }
            ContentRef::Chunked(manifest_id) => {
                let Some(manifest_bytes) = self
                    .read_object_on_demand(domain, Kind::Manifest, manifest_id)
                    .await?
                else {
                    return Ok(None);
                };
                let Ok(manifest) = decode_manifest(&manifest_bytes) else {
                    return Ok(None);
                };
                let total_len = manifest.size;
                if end_inclusive >= total_len {
                    return Ok(None);
                }
                let req_end_excl = end_inclusive.saturating_add(1);
                let mut scheduled: Vec<(Digest, u64, usize, usize)> = Vec::new();
                let mut cursor: u64 = 0;
                for (chunk_id, chunk_len) in manifest.chunks {
                    let chunk_end = cursor.saturating_add(chunk_len);
                    if chunk_end > start && cursor < req_end_excl {
                        let rel_start = start.saturating_sub(cursor);
                        let rel_end = req_end_excl.min(chunk_end).saturating_sub(cursor);
                        let Ok(s_idx) = usize::try_from(rel_start) else {
                            return Ok(None);
                        };
                        let Ok(e_idx) = usize::try_from(rel_end) else {
                            return Ok(None);
                        };
                        scheduled.push((chunk_id, chunk_len, s_idx, e_idx));
                    }
                    cursor = chunk_end;
                    if cursor >= req_end_excl {
                        break;
                    }
                }
                let svc = self.clone();
                let dom = domain.clone();
                let s: ByteStream = Box::pin(stream::unfold(
                    (svc, dom, scheduled, 0usize),
                    |(svc, dom, scheduled, idx)| async move {
                        if idx >= scheduled.len() {
                            return None;
                        }
                        let (chunk_id, expected_len, s_idx, e_idx) = scheduled[idx];
                        let end = scheduled.len();
                        match svc
                            .read_object_on_demand(&dom, Kind::Chunk, &chunk_id)
                            .await
                        {
                            Ok(Some(bytes)) if bytes.len() as u64 == expected_len => Some((
                                Ok(bytes.slice(s_idx..e_idx)),
                                (svc, dom, scheduled, idx + 1),
                            )),
                            Ok(_) => Some((
                                Err(StoreError::InvalidResponse {
                                    message:
                                        "missing or length-mismatched chunk during ranged read"
                                            .to_owned(),
                                }),
                                (svc, dom, scheduled, end),
                            )),
                            Err(err) => Some((Err(err), (svc, dom, scheduled, end))),
                        }
                    },
                ));
                Ok(Some((total_len, s)))
            }
        }
    }

    /// Returns the total byte length of a [`ContentRef`] by inspecting only
    /// its inline chunk or chunked [`Manifest`] (never reading all chunks).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on object-store I/O failure.
    pub(crate) async fn content_len_on_demand(
        &self,
        domain: &Domain,
        cref: &ContentRef,
    ) -> Result<Option<u64>, StoreError> {
        match cref {
            ContentRef::Inline(chunk_id) => Ok(self
                .read_object_on_demand(domain, Kind::Chunk, chunk_id)
                .await?
                .map(|b| b.len() as u64)),
            ContentRef::Chunked(manifest_id) => {
                let Some(manifest_bytes) = self
                    .read_object_on_demand(domain, Kind::Manifest, manifest_id)
                    .await?
                else {
                    return Ok(None);
                };
                Ok(decode_manifest(&manifest_bytes).ok().map(|m| m.size))
            }
        }
    }

    /// Lazily warms the bounded [`ObjectIndex`] for every `Commit`, `Node`, and
    /// `Manifest` reachable from `segment`'s live entries via ranged pack reads
    /// (never fetching `Chunk` bytes!) so `serve_wal_append` closure checking
    /// succeeds even on packs that were never eagerly downloaded into RAM.
    pub(super) async fn warm_object_index_for_wal_append(
        &self,
        domain: &Domain,
        segment: &WalSegment,
    ) {
        let mut queue: Vec<Digest> = Vec::new();
        for entry in &segment.entries {
            if entry.kind != EntryKind::Live {
                continue;
            }
            let stub_rec = Record {
                rkey: terrane_catalog::RecordKey {
                    ns: entry.ns.clone(),
                    key: entry.key.clone(),
                    variant_id: Digest::ZERO,
                },
                val: terrane_catalog::EntryValue {
                    content_id: entry.content_id,
                    metadata: entry.metadata.clone(),
                    attested_at: entry.attested_at,
                    kind: entry.kind,
                    origin_claims: Vec::new(),
                    unsigned_payload_hash: Digest::ZERO,
                    writer_token_id: Digest::ZERO,
                },
            };
            let roots =
                terrane_surfaces::catalog_variant_objects(&record_to_basic_variant(&stub_rec));
            queue.extend(roots);
        }

        let mut visited: BTreeSet<Digest> = BTreeSet::new();
        while let Some(id) = queue.pop() {
            if !visited.insert(id) {
                continue;
            }
            let already_indexed = {
                let guard = self
                    .inner
                    .object_index
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.get_children(&id)
            };
            if let Some(kids) = already_indexed {
                queue.extend(kids);
                continue;
            }

            // Probe ONLY graph-bearing object kinds (`Commit`, `Node`, `Manifest`) —
            // `Chunk` objects are leaves and have zero children.
            let found_kind = {
                let state = self.inner.state.read().await;
                [Kind::Commit, Kind::Node, Kind::Manifest]
                    .into_iter()
                    .find(|&k| state.find_object_loc(domain, k, &id).is_some())
            };
            let Some(kind) = found_kind else {
                continue;
            };
            if let Ok(Some(decoded)) = self.read_object_on_demand(domain, kind, &id).await {
                let kids = {
                    let mut guard = self
                        .inner
                        .object_index
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.index_decoded_object(kind, id, &decoded);
                    guard.get_children(&id).unwrap_or_default()
                };
                queue.extend(kids);
            }
        }
    }
}

/// Decodes and cryptographically verifies a [`terrane_pack::PackBody`],
/// offloading large Zstd decompression onto Tokio's blocking pool so async
/// worker threads never stall on CPU-bound decompression.
async fn decode_verified_body_offloaded(body: terrane_pack::PackBody) -> Option<Vec<u8>> {
    if body.codec == PackCodec::Zstd && body.stored.len() >= SPAWN_BLOCKING_DECOMPRESS_THRESHOLD {
        tokio::task::spawn_blocking(move || {
            let codec = HardenedZstdCodec::default();
            decode_and_verify_body(&body, &codec).ok()
        })
        .await
        .ok()
        .flatten()
    } else {
        let codec = HardenedZstdCodec::default();
        decode_and_verify_body(&body, &codec).ok()
    }
}
