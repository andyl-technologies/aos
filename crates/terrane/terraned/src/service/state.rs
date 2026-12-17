//! In-memory gateway state, object graph index, wire adapter, exposure policy
//! binding, and unified WAL/L1 protocol-surface hydration for `terraned`.

use std::collections::{BTreeMap, BTreeSet};

use axum::body::Bytes;
use terrane_authz::{Envelope, Proof, TokenBundle, WireScheme, verify_ed25519_strict};
use terrane_catalog::{
    Budget, DEFAULT_MAX_CLOCK_SKEW_SECS, EntryKind, FreshnessMode, GENESIS_HASH, OverlayResult,
    PulledSlot, QuorumPolicy, RecallSet, Record, RouterEnv, ScopedLabel, Selector, TrustScope,
    Variant, check_freshness, check_freshness_with_skew, is_recalled, merge_records,
    normalize_records, record_of_attributed, scan_writer_slots, segment_hash, select_from_tiers,
    sort_tiers_desc, tombstone_supersedes, validate_segment, variant_of_record,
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
use terrane_format::manifest::{decode_manifest, read_file};
use terrane_format::node::{StoredEntry, StoredNode, decode_node};
use terrane_format::wal_keys::WalKey;
use terrane_pack::verify::decode_and_verify_body;
use terrane_pack::{
    HardenedZstdCodec, PackCodec, PackScanner, ZstdCodec, extract, max_decompressed,
};
use terrane_surfaces::actions::{
    ACTIONS_NAMESPACE, CatalogState as ActionsCatalogState, decode_actions_key, decode_actions_meta,
};
use terrane_surfaces::nix::{
    CatalogEntry as NixCatalogEntry, NIX_NAMESPACE, NixBindingPayload, NixBindingWalMeta,
    ServeState as NixServeState,
};
use terrane_surfaces::oci::{
    CatalogState as OciCatalogState, OCI_NAMESPACE, OciKey, decode_blob_meta, decode_manifest_meta,
    decode_referrer_meta, decode_tag_meta,
};
use terrane_surfaces::reapi::{
    CatalogState as ReapiCatalogState, REAPI_AC_NAMESPACE, REAPI_CAS_NAMESPACE,
    decode_reapi_action_meta, decode_reapi_blob_meta, parse_action_key,
};
use terrane_wire::gateway::{GatewayConfig, GatewayReader, GatewayState, GatewayStore};

use crate::surfaces::{SurfaceExposurePolicy, SurfaceId, SurfaceRegistry};

use super::{TerranedConfig, TerranedError};

/// Split object-child graph index kept separate from [`GatewayState`] so
/// [`WireAdapter`] can borrow it immutably while
/// [`terrane_wire::gateway::handle_mut`] mutates [`GatewayState::replay`] in
/// place.
#[derive(Debug, Clone, Default)]
pub(super) struct ObjectIndex {
    children: BTreeMap<Digest, Vec<Digest>>,
}

impl ObjectIndex {
    pub(super) fn index_pack_bytes(&mut self, pack_bytes: &[u8], codec: &HardenedZstdCodec) {
        let Ok(frames) = PackScanner::scan_borrowed(pack_bytes) else {
            return;
        };
        for frame in frames {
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
            match frame.kind {
                Kind::Commit => {
                    if let Ok(commit) = decode_commit(decoded_bytes) {
                        let mut kids = Vec::with_capacity(1 + commit.parents.len());
                        kids.push(commit.tree);
                        kids.extend_from_slice(&commit.parents);
                        self.children.insert(id, kids);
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
                        self.children.insert(id, kids);
                    }
                }
                Kind::Manifest => {
                    if let Ok(manifest) = decode_manifest(decoded_bytes) {
                        let kids: Vec<Digest> = manifest.chunks.iter().map(|c| c.0).collect();
                        self.children.insert(id, kids);
                    }
                }
                Kind::Chunk | Kind::Pack | Kind::Token => {
                    self.children.entry(id).or_default();
                }
            }
        }
    }
}

/// Default maximum total raw pack bytes held in the bounded LRU pack cache
/// (64 MiB). Requests for evicted ranges fall through to `ObjectStore::get_range`.
pub(super) const DEFAULT_PACK_CACHE_BYTES: usize = 64 * 1024 * 1024;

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
#[derive(Debug, Clone)]
pub(super) enum VerifiedWalSlot {
    /// Segment passed `validate_segment`; holds its pre-derived [`Record`]s.
    Valid(Vec<Record>),
    /// Segment failed `validate_segment` (cached so corrupt slots are not
    /// re-verified on every refresh or hydration).
    Invalid,
}

/// Tracks which domains and catalog namespaces changed during a write batch or
/// store refresh so surface hydration only rebuilds affected surfaces.
#[derive(Debug, Clone, Default)]
pub(super) struct DirtySurfaces {
    /// Global change (e.g., global recall or initial startup): hydrate all surfaces.
    pub(super) all: bool,
    /// Domain-wide change (e.g., new L1 manifest, endorsement, or domain recall).
    pub(super) domains_all: BTreeSet<Domain>,
    /// Specific `(domain, namespace)` pairs touched by new L0 WAL entries.
    pub(super) namespaces: BTreeSet<(Domain, Vec<u8>)>,
}

impl DirtySurfaces {
    pub(super) fn all() -> Self {
        Self {
            all: true,
            ..Self::default()
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        !self.all && self.domains_all.is_empty() && self.namespaces.is_empty()
    }

    pub(super) fn affects_surface(&self, surface: SurfaceId, domain: &Domain) -> bool {
        if self.all || self.domains_all.contains(domain) {
            return true;
        }
        match surface {
            SurfaceId::Nix => self
                .namespaces
                .contains(&(domain.clone(), NIX_NAMESPACE.to_vec())),
            SurfaceId::Reapi => {
                self.namespaces
                    .contains(&(domain.clone(), REAPI_CAS_NAMESPACE.to_vec()))
                    || self
                        .namespaces
                        .contains(&(domain.clone(), REAPI_AC_NAMESPACE.to_vec()))
            }
            SurfaceId::Oci => self
                .namespaces
                .contains(&(domain.clone(), OCI_NAMESPACE.to_vec())),
            SurfaceId::Actions => self
                .namespaces
                .contains(&(domain.clone(), ACTIONS_NAMESPACE.to_vec())),
        }
    }
}

/// Mutable gateway state guarded by an async lock inside
/// [`super::TerranedService`].
#[derive(Debug, Clone, Default)]
pub struct TerranedState {
    /// Pure gateway shelves (packs, WAL delta packs, L1/L0 catalogs, tombstones)
    /// and monotonic replay cache.
    pub gateway: GatewayState,
    /// Store-wide permanent recalls loaded from `provenance/recalls/`.
    pub global_recalls: RecallSet,
    /// Authoritative backing object-store keys and byte lengths for each known
    /// main or WAL delta pack `(domain, pack_id) -> { store_key -> total_bytes }`.
    ///
    /// Multiple store keys (distinct nonces or main vs WAL copies) can back the
    /// same content-addressed pack digest simultaneously; keying per store key
    /// ensures GC of one copy leaves surviving copies readable.
    pub(super) pack_locations: BTreeMap<(Domain, Digest), BTreeMap<String, u64>>,
    /// Object dependency graph index.
    pub(super) index: ObjectIndex,
    /// Mounted protocol surfaces (Nix, REAPI, OCI, Actions).
    pub surfaces: SurfaceRegistry,
    /// All disclosure domains observed in shelves, packs, catalogs, or exposures.
    pub(super) known_domains: BTreeSet<Domain>,
    /// Monotonic counter incremented on every local write so a concurrent
    /// `refresh_from_store` never evicts newly written packs or WAL segments.
    pub(super) local_write_epoch: u64,
    /// Monotonic counter incremented whenever `merge_store_delta` finishes so
    /// surface persistence knows when a concurrent refresh merged remote state.
    pub(super) store_refresh_epoch: u64,
    /// Local main-pack uploads keyed by `(domain, pack_id) -> epoch`.
    pub(super) local_added_packs: BTreeMap<(Domain, Digest), u64>,
    /// Local WAL delta-pack uploads keyed by `(domain, writer, pack_id) -> epoch`.
    pub(super) local_added_wal_packs: BTreeMap<(Domain, Vec<u8>, Digest), u64>,
    /// Local exact pack store keys written since the last refresh (`store_key -> epoch`).
    pub(super) local_added_pack_keys: BTreeMap<String, u64>,
    /// Local WAL segments appended keyed by `(domain, writer, seq) -> epoch`.
    pub(super) local_added_wals: BTreeMap<(Domain, Vec<u8>, u64), u64>,
    /// Pre-verified L0 WAL segment validation cache avoiding repeated Ed25519
    /// signature checks across surface hydrations and store refreshes.
    pub(super) verified_wal_cache: BTreeMap<VerifiedWalKey, VerifiedWalSlot>,
    /// Non-default REAPI disclosure domain keys (e.g. `"private/team-a"`)
    /// whose L1/L0 catalog state has been lazily hydrated into
    /// `surfaces.reapi_domain_states` so repeated reads avoid re-scanning
    /// while [`hydrate_dirty_surfaces`] refreshes changed WAL/L1 heads.
    pub hydrated_reapi_domains: BTreeSet<String>,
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

    /// Returns any currently live `(store_key, total_bytes)` backing `(domain, id)`.
    pub(super) fn any_pack_location(&self, domain: &Domain, id: &Digest) -> Option<(String, u64)> {
        self.pack_locations
            .get(&(domain.clone(), *id))
            .and_then(|keys| keys.iter().next().map(|(k, &len)| (k.clone(), len)))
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
                    SurfaceId::Nix => self.surfaces.nix_policy = policy,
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

    pub(super) fn public_pack_count(&self) -> u64 {
        let count = self
            .pack_locations
            .keys()
            .filter(|(domain, _)| *domain == Domain::Public)
            .count();
        u64::try_from(count).unwrap_or(u64::MAX)
    }

    pub(super) fn public_wal_count(&self) -> u64 {
        let count: usize = self
            .gateway
            .store
            .get_shelf(&Domain::Public)
            .map_or(0, |shelf| {
                shelf.catalog.wals.iter().map(|(_, objs)| objs.len()).sum()
            });
        u64::try_from(count).unwrap_or(u64::MAX)
    }
}

pub(super) struct WireAdapter<'a> {
    pub(super) config: &'a TerranedConfig,
    pub(super) catalog_id: &'a [u8],
    pub(super) global_recalls: &'a RecallSet,
    pub(super) index: &'a ObjectIndex,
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
        self.index.children.get(id).cloned().unwrap_or_default()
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

    fn closure_of(&self, record: &Record) -> Option<Digest> {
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

/// Extracts and cryptographically verifies an object matching `(kind, id)` from
/// the loaded main or WAL delta pack bytes in `domain` (falling back to
/// [`Domain::Public`]).
///
/// Fails closed with `None` if an index entry resolves to a pack frame whose
/// header `(body.kind, body.id)` does not match the requested lookup key.
pub(super) fn read_verified_object(
    packs: &PackLruCache,
    store: &GatewayStore,
    domain: &Domain,
    kind: Kind,
    id: &Digest,
    codec: &HardenedZstdCodec,
) -> Option<Vec<u8>> {
    let search_domains: [&Domain; 2] = [domain, &Domain::Public];
    let domain_count = if *domain == Domain::Public { 1 } else { 2 };
    for &dom in &search_domains[..domain_count] {
        let Some(shelf) = store.get_shelf(dom) else {
            continue;
        };
        for ((pack_id, _nonce), index) in &shelf.packs {
            if let Some(row) = index.lookup(kind, id)
                && let Some(pack_bytes) = packs.peek(&(dom.clone(), *pack_id))
                && let Some(body) = extract(pack_bytes, row.offset, row.length)
            {
                if body.kind != kind || body.id != *id {
                    tracing::warn!(
                        ?kind,
                        ?id,
                        actual_kind = ?body.kind,
                        actual_id = ?body.id,
                        "pack index entry mismatched extracted object header; failing closed"
                    );
                    return None;
                }
                if let Ok(decoded) = decode_and_verify_body(&body, codec) {
                    return Some(decoded);
                }
            }
        }
        for ((_writer, pack_id, _nonce), index) in &shelf.wal_packs {
            if let Some(row) = index.lookup(kind, id)
                && let Some(pack_bytes) = packs.peek(&(dom.clone(), *pack_id))
                && let Some(body) = extract(pack_bytes, row.offset, row.length)
            {
                if body.kind != kind || body.id != *id {
                    tracing::warn!(
                        ?kind,
                        ?id,
                        actual_kind = ?body.kind,
                        actual_id = ?body.id,
                        "wal pack index entry mismatched extracted object header; failing closed"
                    );
                    return None;
                }
                if let Ok(decoded) = decode_and_verify_body(&body, codec) {
                    return Some(decoded);
                }
            }
        }
    }
    None
}

fn read_content_ref(
    packs: &PackLruCache,
    store: &GatewayStore,
    domain: &Domain,
    cref: &ContentRef,
    codec: &HardenedZstdCodec,
) -> Option<Vec<u8>> {
    match cref {
        ContentRef::Inline(chunk_id) => {
            read_verified_object(packs, store, domain, Kind::Chunk, chunk_id, codec)
        }
        ContentRef::Chunked(manifest_id) => read_file(
            |obj_id| {
                let kind = if obj_id == manifest_id {
                    Kind::Manifest
                } else {
                    Kind::Chunk
                };
                read_verified_object(packs, store, domain, kind, obj_id, codec)
            },
            cref,
        )
        .ok(),
    }
}

fn parse_nar_hash_from_narinfo(narinfo: &[u8]) -> Option<Vec<u8>> {
    for line in narinfo.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if let Some(rest) = line.strip_prefix(b"NarHash: sha256:")
            && !rest.is_empty()
        {
            return Some(rest.to_vec());
        }
    }
    None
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

/// Computes the effective live catalog records for `domain` under an optional
/// per-exposure provenance [`Selector`] and [`FreshnessMode`], overlaying
/// cryptographically validated L0 WAL segments onto L1 records, filtering
/// recalled tombstones, superseded entries, and active recalls, and returning
/// `(winner, all_live_cosigners_for_winner)` per `(ns, key)`.
#[allow(clippy::too_many_arguments)]
fn effective_live_records_from_parts(
    gateway_store: &GatewayStore,
    global_recalls: &RecallSet,
    wal_cache: &mut BTreeMap<VerifiedWalKey, VerifiedWalSlot>,
    config: &TerranedConfig,
    domain: &Domain,
    exposure_selector: Option<&Selector>,
    exposure_freshness: Option<FreshnessMode>,
    now: u64,
) -> Vec<(Record, Vec<Digest>)> {
    let active_recalls = active_recalls_for_parts(gateway_store, global_recalls, domain, config);
    let Some(shelf) = gateway_store.get_shelf(domain) else {
        return Vec::new();
    };
    let catalog_id = config.catalog_id();

    let effective_selector = exposure_selector.unwrap_or(&config.default_selector);
    let base_freshness = exposure_freshness.unwrap_or(effective_selector.freshness);
    let effective_freshness = match (base_freshness, config.min_freshness) {
        (FreshnessMode::Strict { max_age }, Some(floor)) => FreshnessMode::Strict {
            max_age: max_age.min(floor),
        },
        (FreshnessMode::Monotonic, Some(floor)) => FreshnessMode::Strict { max_age: floor },
        (mode, None) => mode,
    };

    // Enforce exposure / config freshness floor and verify any loaded L1
    // Snapshot signature whenever `config.snapshot_keys` is configured.
    let requires_freshness_check =
        exposure_freshness.is_some() || matches!(effective_freshness, FreshnessMode::Strict { .. });
    if requires_freshness_check {
        let fresh_ok = shelf.catalog.snapshot.as_ref().is_some_and(|snap| {
            check_freshness_with_skew(
                &Ed25519StrictScheme,
                &config.snapshot_keys,
                &config.ts_keys,
                &catalog_id,
                domain,
                effective_freshness,
                0,
                now,
                DEFAULT_MAX_CLOCK_SKEW_SECS,
                snap,
                shelf.catalog.timestamp.as_ref(),
            )
        });
        if !fresh_ok {
            return Vec::new();
        }
    } else if !config.snapshot_keys.is_empty()
        && let Some(snap) = shelf.catalog.snapshot.as_ref()
        && !check_freshness_with_skew(
            &Ed25519StrictScheme,
            &config.snapshot_keys,
            &config.ts_keys,
            &catalog_id,
            domain,
            FreshnessMode::Monotonic,
            0,
            now,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
            snap,
            shelf.catalog.timestamp.as_ref(),
        )
    {
        return Vec::new();
    }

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
                    let is_valid = match wal_cache.get(&cache_key) {
                        Some(VerifiedWalSlot::Valid(_)) => true,
                        Some(VerifiedWalSlot::Invalid) => false,
                        None => {
                            let ok = validate_segment(
                                &Ed25519StrictScheme,
                                &auth_scheme,
                                &config.issuers,
                                budget,
                                &catalog_id,
                                domain,
                                ps,
                            );
                            if ok {
                                let derived: Vec<Record> = terrane_catalog::attribute_segment(ps)
                                    .iter()
                                    .filter_map(|ae| record_of_attributed(&auth_scheme, ae).ok())
                                    .collect();
                                wal_cache.insert(cache_key, VerifiedWalSlot::Valid(derived));
                            } else {
                                wal_cache.insert(cache_key, VerifiedWalSlot::Invalid);
                            }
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
        if let OverlayResult::Ok { entries, .. } = scan_writer_slots(writer, wm, &slots) {
            let mut seen_segs: BTreeSet<(u64, Digest, u64)> = BTreeSet::new();
            for item in &entries {
                if !seen_segs.insert((item.seq, item.segment_hash, item.server_created_at)) {
                    continue;
                }
                let cache_key = (
                    domain.clone(),
                    writer.clone(),
                    item.seq,
                    item.segment_hash,
                    item.server_created_at,
                );
                if let Some(VerifiedWalSlot::Valid(recs)) = wal_cache.get(&cache_key) {
                    l0_records.extend(recs.iter().cloned());
                } else if let Ok(rec) = record_of_attributed(&auth_scheme, item) {
                    l0_records.push(rec);
                }
            }
        }
    }

    let l0_norm = normalize_records(&l0_records);
    let merged = merge_records(&shelf.catalog.l1, &l0_norm);

    // Group by `(ns, key)`, drop recalled tombstones, derive endorsement labels
    // under `config.policies`, and apply either the exposure's `Selector` or
    // default latest-live winner while preserving distinct co-signer token IDs.
    let mut by_key: BTreeMap<(Vec<u8>, Vec<u8>), Vec<Record>> = BTreeMap::new();
    for rec in merged {
        by_key
            .entry((rec.rkey.ns.clone(), rec.rkey.key.clone()))
            .or_default()
            .push(rec);
    }

    let router_env = RouterEnv {
        sig_scheme: &Ed25519StrictScheme,
        auth_scheme: &auth_scheme,
        issuers: &config.issuers,
        snapshot_keys: &config.snapshot_keys,
        ts_keys: &config.ts_keys,
        catalog_id: &catalog_id,
        domain: domain.clone(),
        min_freshness: config.min_freshness,
        now,
    };

    let mut live_out = Vec::new();
    for (_nk, recs) in by_key {
        let mut all_variants: Vec<(&Record, Variant)> = Vec::with_capacity(recs.len());
        for r in &recs {
            let v = if !config.policies.is_empty() && !shelf.catalog.endorsements.is_empty() {
                variant_of_record(
                    &router_env,
                    &config.policies,
                    |_| Vec::new(),
                    &shelf.catalog.endorsements,
                    record_closure_of,
                    r,
                )
            } else {
                record_to_basic_variant(r)
            };
            all_variants.push((r, v));
        }

        let tomb_variants: Vec<&Variant> = all_variants
            .iter()
            .filter(|(r, v)| r.val.kind == EntryKind::Tombstone && !is_recalled(&active_recalls, v))
            .map(|(_, v)| v)
            .collect();

        let mut candidate_pairs: Vec<(&Record, &Variant)> = Vec::new();
        for (r, v) in &all_variants {
            if r.val.kind != EntryKind::Live {
                continue;
            }
            if is_recalled(&active_recalls, v) {
                continue;
            }
            if tomb_variants.iter().any(|t| tombstone_supersedes(t, v)) {
                continue;
            }
            candidate_pairs.push((*r, v));
        }

        if candidate_pairs.is_empty() {
            continue;
        }

        let winner_rec: Option<&Record> = {
            let key_variants: Vec<Variant> = all_variants.iter().map(|(_, v)| v.clone()).collect();
            let ordered = sort_tiers_desc(&effective_selector.tiers);
            select_from_tiers(
                &effective_selector.required_local,
                &active_recalls,
                &key_variants,
                &ordered,
            )
            .and_then(|chosen| {
                candidate_pairs
                    .iter()
                    .find(|(r, _)| r.rkey.variant_id == chosen.variant_id)
                    .map(|(r, _)| *r)
            })
        };

        if let Some(winner) = winner_rec {
            let mut cosigners: Vec<Digest> = Vec::new();
            for (r, _) in &candidate_pairs {
                if r.val.content_id == winner.val.content_id
                    && r.val.writer_token_id != winner.val.writer_token_id
                    && !cosigners.contains(&r.val.writer_token_id)
                {
                    cosigners.push(r.val.writer_token_id);
                }
            }
            live_out.push((winner.clone(), cosigners));
        }
    }

    live_out
}

fn parse_reapi_domain_key(key: &str) -> Option<Domain> {
    if key == "public" {
        Some(Domain::Public)
    } else if let Some(priv_name) = key.strip_prefix("private/") {
        Domain::private_from_str(priv_name).ok()
    } else {
        None
    }
}

fn build_reapi_catalog_state(
    records: &[(Record, Vec<Digest>)],
    packs: &PackLruCache,
    gateway_store: &GatewayStore,
    domain: &Domain,
    codec: &HardenedZstdCodec,
    now: u64,
) -> ReapiCatalogState {
    let mut next = ReapiCatalogState {
        now,
        ..ReapiCatalogState::default()
    };
    for (rec, _) in records {
        if rec.rkey.ns == REAPI_CAS_NAMESPACE {
            if let Some(bd) = parse_action_key(&rec.rkey.key)
                && let Some(cref) = decode_reapi_blob_meta(&rec.val.metadata)
                && let Some(raw) = read_content_ref(packs, gateway_store, domain, &cref, codec)
            {
                next.cas_blobs.insert((bd.alg, bd.hash), raw);
            }
        } else if rec.rkey.ns == REAPI_AC_NAMESPACE
            && let Some(bd) = parse_action_key(&rec.rkey.key)
            && let Some(cref) = decode_reapi_action_meta(&rec.val.metadata)
            && let Some(raw) = read_content_ref(packs, gateway_store, domain, &cref, codec)
        {
            next.ac_results.insert((bd.alg, bd.hash, bd.size), raw);
        }
    }
    next
}

/// Lazily hydrates a single non-default REAPI disclosure domain (`domain` !=
/// `reapi_policy.domain`) from L1 manifest/shards + L0 WAL segments cached in
/// `gateway_store` and pack bytes in `packs`.
///
/// Preserves DoS protection (H8): if the store contains no live REAPI CAS or
/// ActionCache records for `domain`, returns `None` without inserting into
/// `hydrated_reapi_domains`, so read-only probes for non-existent
/// `private/<random>` domains never grow memory unboundedly.
#[allow(clippy::too_many_arguments)]
pub(super) fn hydrate_reapi_domain_from_parts(
    gateway_store: &GatewayStore,
    global_recalls: &RecallSet,
    wal_cache: &mut BTreeMap<VerifiedWalKey, VerifiedWalSlot>,
    hydrated_reapi_domains: &mut BTreeSet<String>,
    policy: &SurfaceExposurePolicy,
    packs: &PackLruCache,
    config: &TerranedConfig,
    domain: &Domain,
    domain_key: &str,
    now: u64,
) -> Option<ReapiCatalogState> {
    if !policy.enabled || hydrated_reapi_domains.contains(domain_key) {
        return None;
    }
    gateway_store.get_shelf(domain)?;
    let records = effective_live_records_from_parts(
        gateway_store,
        global_recalls,
        wal_cache,
        config,
        domain,
        policy.selector.as_ref(),
        policy.freshness,
        now,
    );
    let codec = HardenedZstdCodec::default();
    let next = build_reapi_catalog_state(&records, packs, gateway_store, domain, &codec, now);
    if next.cas_blobs.is_empty() && next.ac_results.is_empty() {
        return None;
    }
    hydrated_reapi_domains.insert(domain_key.to_owned());
    Some(next)
}

/// Hydrates all enabled protocol surfaces directly from the unified L1/L0
/// catalog records and verified pack blobs in `state`.
pub(super) fn hydrate_all_surfaces(
    state: &mut TerranedState,
    packs: &PackLruCache,
    config: &TerranedConfig,
    now: u64,
) {
    hydrate_dirty_surfaces(state, packs, config, now, &DirtySurfaces::all());
}

/// Incrementally hydrates only the enabled protocol surfaces whose `(domain,
/// namespace)` slice was touched in `dirty`.
pub(super) fn hydrate_dirty_surfaces(
    state: &mut TerranedState,
    packs: &PackLruCache,
    config: &TerranedConfig,
    now: u64,
    dirty: &DirtySurfaces,
) {
    if dirty.is_empty() {
        return;
    }
    let codec = HardenedZstdCodec::default();

    for surface in SurfaceId::ALL {
        let policy = state.surfaces.policy(surface).clone();
        if !policy.enabled || !dirty.affects_surface(surface, &policy.domain) {
            continue;
        }
        let records = effective_live_records_from_parts(
            &state.gateway.store,
            &state.global_recalls,
            &mut state.verified_wal_cache,
            config,
            &policy.domain,
            policy.selector.as_ref(),
            policy.freshness,
            now,
        );
        let active_recalls = state.active_recalls_for(&policy.domain, config);

        match surface {
            SurfaceId::Nix => {
                let prev_nars = std::mem::take(&mut state.surfaces.nix_state.nars);
                let prev_infos = std::mem::take(&mut state.surfaces.nix_state.infos);
                let mut next = NixServeState::empty(256, 256 * 1024, policy.domain.clone());
                next.now = now;
                next.recalls = active_recalls.entries;
                for (rec, cosigners) in records.iter().filter(|(r, _)| r.rkey.ns == NIX_NAMESPACE) {
                    let Some(wal_meta) = NixBindingWalMeta::decode(&rec.val.metadata) else {
                        continue;
                    };
                    let Some(payload_bytes) = read_content_ref(
                        packs,
                        &state.gateway.store,
                        &policy.domain,
                        &wal_meta.payload_content_ref,
                        &codec,
                    ) else {
                        continue;
                    };
                    let Some(payload) = NixBindingPayload::decode(&payload_bytes) else {
                        continue;
                    };
                    let Some(nar_bytes) = read_content_ref(
                        packs,
                        &state.gateway.store,
                        &policy.domain,
                        &payload.nar_content_ref,
                        &codec,
                    ) else {
                        continue;
                    };
                    let Some(nar_hash) = parse_nar_hash_from_narinfo(&payload.narinfo) else {
                        continue;
                    };
                    let nar_size = nar_bytes.len() as u64;
                    if !next
                        .nars_by_content
                        .iter()
                        .any(|(cid, _)| *cid == rec.val.content_id)
                    {
                        next.nars_by_content.push((rec.val.content_id, nar_bytes));
                    }
                    next.entries.push(NixCatalogEntry {
                        store_path: payload.store_path,
                        narinfo: payload.narinfo,
                        content_id: rec.val.content_id,
                        nar_content_ref: payload.nar_content_ref,
                        nar_hash,
                        nar_size,
                        refs: payload.refs,
                        payload_hashes: vec![rec.val.unsigned_payload_hash],
                        writer_token_id: rec.val.writer_token_id,
                        cosigner_token_ids: cosigners.clone(),
                        deleted: false,
                        deleted_at: None,
                    });
                }
                next.nars = prev_nars;
                next.infos = prev_infos;
                state.surfaces.nix_state = next;
            }
            SurfaceId::Reapi => {
                state.surfaces.reapi_state = build_reapi_catalog_state(
                    &records,
                    packs,
                    &state.gateway.store,
                    &policy.domain,
                    &codec,
                    now,
                );
            }
            SurfaceId::Oci => {
                let mut next = OciCatalogState::empty();
                next.domain = policy.domain.clone();
                next.now = now;
                next.recalls = active_recalls;
                for (rec, _) in records.iter().filter(|(r, _)| r.rkey.ns == OCI_NAMESPACE) {
                    let Some(oci_key) = OciKey::decode(&rec.rkey.key) else {
                        continue;
                    };
                    match oci_key {
                        OciKey::Blob(hash) => {
                            if let Some(meta) = decode_blob_meta(&rec.val.metadata)
                                && let Some(raw) = read_content_ref(
                                    packs,
                                    &state.gateway.store,
                                    &policy.domain,
                                    &meta.content_ref,
                                    &codec,
                                )
                            {
                                next.blobs.insert(hash, raw);
                            }
                        }
                        OciKey::Manifest { repo, digest } => {
                            if let Some(meta) = decode_manifest_meta(&rec.val.metadata)
                                && let Some(raw) = read_content_ref(
                                    packs,
                                    &state.gateway.store,
                                    &policy.domain,
                                    &meta.content_ref,
                                    &codec,
                                )
                            {
                                next.manifests.insert((repo, digest), (raw, meta));
                            }
                        }
                        OciKey::Tag { repo, name } => {
                            if let Some(digest) = decode_tag_meta(&rec.val.metadata) {
                                next.tags.insert((repo, name), digest);
                            }
                        }
                        OciKey::Referrer {
                            repo,
                            subject,
                            referrer,
                        } => {
                            if let Some(rm) = decode_referrer_meta(&rec.val.metadata) {
                                next.referrers.insert((repo, subject, referrer), rm);
                            }
                        }
                    }
                }
                state.surfaces.oci_state = next;
            }
            SurfaceId::Actions => {
                let mut next = ActionsCatalogState::empty();
                next.domain = policy.domain.clone();
                next.recalls = active_recalls;
                for (rec, _) in records
                    .iter()
                    .filter(|(r, _)| r.rkey.ns == ACTIONS_NAMESPACE)
                {
                    if let Some((version, norm_key)) = decode_actions_key(&rec.rkey.key)
                        && let Some(cref) = decode_actions_meta(&rec.val.metadata)
                        && let Some(archive) = read_content_ref(
                            packs,
                            &state.gateway.store,
                            &policy.domain,
                            &cref,
                            &codec,
                        )
                    {
                        next.entries
                            .insert((version, norm_key), (archive, rec.val.attested_at));
                    }
                }
                state.surfaces.actions_state = next;
            }
        }
    }

    // Refresh any already-hydrated non-default REAPI domains whose WAL/L1 heads
    // changed during this refresh or gateway write batch. Unaccessed domains
    // stay lazy until their first authorized request.
    if state.surfaces.reapi_policy.enabled && !state.hydrated_reapi_domains.is_empty() {
        let policy = state.surfaces.reapi_policy.clone();
        let tracked: Vec<String> = state.hydrated_reapi_domains.iter().cloned().collect();
        for domain_key in tracked {
            let Some(domain) = parse_reapi_domain_key(&domain_key) else {
                state.hydrated_reapi_domains.remove(&domain_key);
                state.surfaces.reapi_domain_states.remove(&domain_key);
                continue;
            };
            if domain == policy.domain {
                state.hydrated_reapi_domains.remove(&domain_key);
                state.surfaces.reapi_domain_states.remove(&domain_key);
                continue;
            }
            if !dirty.affects_surface(SurfaceId::Reapi, &domain) {
                continue;
            }
            let records = effective_live_records_from_parts(
                &state.gateway.store,
                &state.global_recalls,
                &mut state.verified_wal_cache,
                config,
                &domain,
                policy.selector.as_ref(),
                policy.freshness,
                now,
            );
            let next = build_reapi_catalog_state(
                &records,
                packs,
                &state.gateway.store,
                &domain,
                &codec,
                now,
            );
            if next.cas_blobs.is_empty() && next.ac_results.is_empty() {
                state.surfaces.reapi_domain_states.remove(&domain_key);
                state.hydrated_reapi_domains.remove(&domain_key);
            } else {
                state.surfaces.reapi_domain_states.insert(domain_key, next);
            }
        }
    }

    let _ = GENESIS_HASH;
}

#[cfg(test)]
mod tests {
    use terrane_config::{ReaderMode, WriterMode};
    use terrane_pack::PackVerifier;
    use terrane_wire::gateway::GatewayShelf;

    use super::*;
    use crate::service::build_single_object_pack;

    #[test]
    fn read_verified_object_fails_closed_on_kind_or_id_mismatch() {
        let codec = HardenedZstdCodec::default();
        let payload = b"authentic chunk payload".to_vec();
        let actual_id = object_id(Kind::Chunk, &payload);
        let Some((pack_id, pack_bytes)) = build_single_object_pack(Kind::Chunk, payload.clone())
        else {
            panic!("pack build must succeed");
        };
        let Ok(valid_index) = PackVerifier::verify(pack_id, &pack_bytes, &codec) else {
            panic!("pack verify must succeed");
        };

        let mut packs = PackLruCache::default();
        packs.insert((Domain::Public, pack_id), Bytes::from(pack_bytes));

        let forged_id = object_id(Kind::Node, b"other");
        let mut tampered_index = valid_index.clone();
        tampered_index.rows[0].kind = Kind::Node;
        tampered_index.rows[0].id = forged_id;

        let mut store = GatewayStore::empty();
        let mut shelf = GatewayShelf::empty();
        shelf.packs.push(((pack_id, [0u8; 16]), tampered_index));
        store.insert_shelf(Domain::Public, shelf);

        assert_eq!(
            read_verified_object(
                &packs,
                &store,
                &Domain::Public,
                Kind::Node,
                &forged_id,
                &codec,
            ),
            None,
            "mismatched kind/id between index and extracted pack body must fail closed"
        );

        let mut good_store = GatewayStore::empty();
        let mut good_shelf = GatewayShelf::empty();
        good_shelf.packs.push(((pack_id, [0u8; 16]), valid_index));
        good_store.insert_shelf(Domain::Public, good_shelf);
        assert_eq!(
            read_verified_object(
                &packs,
                &good_store,
                &Domain::Public,
                Kind::Chunk,
                &actual_id,
                &codec,
            ),
            Some(payload)
        );
    }

    #[test]
    fn apply_exposure_policies_rejects_duplicate_protocol_surface_and_applies_retention() {
        let mut state = TerranedState::default();
        let first = Exposure {
            view: "heads/surface/reapi".to_owned(),
            surface: SurfaceKind::Reapi,
            endpoint: "127.0.0.1:8443".to_owned(),
            reader: ReaderMode::Following,
            writer: Some(WriterMode::OnFsync),
            token_file: "/tmp/token".to_owned(),
            retention: Some(120),
            domain: Domain::Public,
            selector: None,
            freshness: None,
            quota_bytes: None,
        };
        let second_dup = Exposure {
            view: "heads/surface/reapi-other".to_owned(),
            surface: SurfaceKind::Reapi,
            endpoint: "127.0.0.1:8444".to_owned(),
            reader: ReaderMode::Following,
            writer: None,
            token_file: "/tmp/token2".to_owned(),
            retention: Some(300),
            domain: Domain::Public,
            selector: None,
            freshness: None,
            quota_bytes: None,
        };

        assert!(
            state
                .apply_exposure_policies(
                    std::slice::from_ref(&first),
                    3600,
                    1024,
                    &BTreeMap::new(),
                    &BTreeMap::new(),
                )
                .is_ok()
        );
        assert_eq!(state.surfaces.reapi_policy.retention, Some(120));
        assert_eq!(state.surfaces.effective_staging_age(SurfaceId::Reapi), 120);
        assert_eq!(state.surfaces.effective_staging_age(SurfaceId::Oci), 3600);

        let err = state.apply_exposure_policies(
            &[first, second_dup],
            3600,
            1024,
            &BTreeMap::new(),
            &BTreeMap::new(),
        );
        assert!(matches!(
            err,
            Err(TerranedError::DuplicateSurfaceExposure(SurfaceKind::Reapi))
        ));
    }
}
