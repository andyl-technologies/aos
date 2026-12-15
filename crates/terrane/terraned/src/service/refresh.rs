//! Three-phase background and on-conflict object-store synchronization for
//! [`TerranedService`].
//!
//! Snapshots known immutable keys and local write epochs under a short read
//! lock (Phase 1), performs all remote store listings and object fetches across
//! main packs/tombstones, WAL delta packs/tombstones, L0 WAL segments, L1
//! manifests/snapshots/timestamps/hotcaches/shards, endorsements, and global +
//! domain recalls with no state lock held (Phase 2), and merges deltas under a
//! brief write lock without touching the monotonic replay cache (Phase 3).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::body::Bytes;
use terrane_catalog::{
    Endorsement, Hotcache, ListedWalObject, Manifest, PulledSegment, RecallEntry, Record, Snapshot,
    Timestamp, VerifiedHotcache, WalSegment, decode_shard, normalize_records,
    resolve_latest_manifest_keyed,
};
use terrane_core::base::{Digest, Kind};
use terrane_core::ident::object_id;
use terrane_format::domain::Domain;
use terrane_format::keys::{CatalogKey, NONCE_BYTES, StoreKey};
use terrane_format::records::Tombstone;
use terrane_format::wal_keys::WalKey;
use terrane_pack::{HardenedZstdCodec, PackIndex, decode_index};
use terrane_store::backend::{ObjectStore as _, TypedStore};
use terrane_wire::gateway::GatewayShelf;

use super::state::{DirtySurfaces, PackLruCache, hydrate_dirty_surfaces};
use super::{DynStore, TerranedConfig, TerranedError, TerranedService, TerranedState};

/// Snapshot of immutable object keys already cached in memory before Phase 2.
#[derive(Default)]
pub(super) struct KnownStoreKeys {
    pub(super) packs: BTreeSet<(Domain, Digest)>,
    pub(super) indexes: BTreeSet<(Domain, Digest, [u8; NONCE_BYTES])>,
    pub(super) wal_packs: BTreeSet<(Domain, Vec<u8>, Digest)>,
    pub(super) wal_indexes: BTreeSet<(Domain, Vec<u8>, Digest, [u8; NONCE_BYTES])>,
    pub(super) wals: BTreeSet<(Domain, Vec<u8>, u64)>,
    pub(super) shards: BTreeMap<(Domain, Digest), Vec<Record>>,
    pub(super) start_write_epoch: u64,
}

type ScannedWalPack = (Domain, Vec<u8>, Digest, [u8; NONCE_BYTES], Vec<u8>);
type ScannedWalIndex = (Domain, Vec<u8>, Digest, [u8; NONCE_BYTES], PackIndex);
type MainTombstoneEntry = ((Digest, [u8; NONCE_BYTES]), Tombstone, u64);
type WalTombstoneEntry = (Vec<u8>, Digest, [u8; NONCE_BYTES], u64);

/// Complete delta fetched from the backing object store during Phase 2 with
/// no state lock held.
pub(super) struct ScannedStoreDelta {
    live_main_packs: BTreeSet<(Domain, Digest, [u8; NONCE_BYTES])>,
    live_wal_packs: BTreeSet<(Domain, Vec<u8>, Digest, [u8; NONCE_BYTES])>,
    live_wals: BTreeSet<(Domain, Vec<u8>, u64)>,
    new_packs: Vec<(Domain, Digest, [u8; NONCE_BYTES], Vec<u8>)>,
    new_indexes: Vec<(Domain, Digest, [u8; NONCE_BYTES], PackIndex)>,
    new_wal_packs: Vec<ScannedWalPack>,
    new_wal_indexes: Vec<ScannedWalIndex>,
    scanned_tombstones: BTreeMap<Domain, Vec<MainTombstoneEntry>>,
    scanned_wal_tombstones: BTreeMap<Domain, Vec<WalTombstoneEntry>>,
    new_wals: BTreeMap<(Domain, Vec<u8>), Vec<ListedWalObject>>,
    manifests_listed: BTreeMap<Domain, Vec<(Vec<u8>, Manifest)>>,
    manifests_latest: BTreeMap<Domain, Manifest>,
    snapshots: BTreeMap<(Domain, u64, u64), Snapshot>,
    timestamps: BTreeMap<Domain, Timestamp>,
    hotcaches: BTreeMap<(Domain, Digest), Hotcache>,
    shards: BTreeMap<(Domain, Digest), Vec<Record>>,
    endorsements: BTreeMap<Domain, Vec<Endorsement>>,
    domain_recalls: BTreeMap<Domain, Vec<RecallEntry>>,
    global_recalls: Vec<RecallEntry>,
}

/// Scans `store` with NO state lock held, fetching all objects not already
/// present in `known`.
pub(super) async fn scan_store_delta(
    store: &TypedStore<DynStore>,
    known: &KnownStoreKeys,
) -> Result<ScannedStoreDelta, TerranedError> {
    let entries = store.list_prefix("").await?;
    let backend = store.backend();

    let indexed_main_pairs: BTreeSet<(Domain, Digest, [u8; NONCE_BYTES])> = entries
        .iter()
        .filter_map(|e| match StoreKey::parse(&e.key) {
            Ok(StoreKey::Index { domain, id, nonce }) => Some((domain, id, nonce)),
            _ => None,
        })
        .collect();

    let indexed_wal_pairs: BTreeSet<(Domain, Vec<u8>, Digest, [u8; NONCE_BYTES])> = entries
        .iter()
        .filter_map(|e| match WalKey::parse(&e.key) {
            Ok(WalKey::DeltaIndex {
                domain,
                writer,
                id,
                nonce,
            }) => Some((domain, writer, id, nonce)),
            _ => None,
        })
        .collect();

    let mut delta = ScannedStoreDelta {
        live_main_packs: indexed_main_pairs.clone(),
        live_wal_packs: indexed_wal_pairs.clone(),
        live_wals: BTreeSet::new(),
        new_packs: Vec::new(),
        new_indexes: Vec::new(),
        new_wal_packs: Vec::new(),
        new_wal_indexes: Vec::new(),
        scanned_tombstones: BTreeMap::new(),
        scanned_wal_tombstones: BTreeMap::new(),
        new_wals: BTreeMap::new(),
        manifests_listed: BTreeMap::new(),
        manifests_latest: BTreeMap::new(),
        snapshots: BTreeMap::new(),
        timestamps: BTreeMap::new(),
        hotcaches: BTreeMap::new(),
        shards: known.shards.clone(),
        endorsements: BTreeMap::new(),
        domain_recalls: BTreeMap::new(),
        global_recalls: Vec::new(),
    };

    for entry in entries {
        if let Ok(key) = StoreKey::parse(&entry.key) {
            match key {
                StoreKey::Pack { domain, id, nonce } => {
                    if !indexed_main_pairs.contains(&(domain.clone(), id, nonce)) {
                        continue;
                    }
                    if !known.packs.contains(&(domain.clone(), id))
                        && let Some(res) = store
                            .get(&StoreKey::Pack {
                                domain: domain.clone(),
                                id,
                                nonce,
                            })
                            .await?
                    {
                        let raw = res.value.to_vec();
                        if object_id(Kind::Pack, &raw) != id {
                            tracing::warn!(
                                "skipping corrupt main pack {} during scan (digest mismatch)",
                                entry.key
                            );
                            continue;
                        }
                        delta.new_packs.push((domain, id, nonce, raw));
                    }
                }
                StoreKey::Index { domain, id, nonce } => {
                    if !known.indexes.contains(&(domain.clone(), id, nonce))
                        && let Some(res) = store
                            .get(&StoreKey::Index {
                                domain: domain.clone(),
                                id,
                                nonce,
                            })
                            .await?
                        && let Ok(index) = decode_index(&res.value)
                    {
                        delta.new_indexes.push((domain, id, nonce, index));
                    }
                }
                StoreKey::Tombstone { domain, id, nonce } => {
                    if let Some(res) = store
                        .get(&StoreKey::Tombstone {
                            domain: domain.clone(),
                            id,
                            nonce,
                        })
                        .await?
                        && let Ok(tomb) = Tombstone::decode(&res.value)
                    {
                        delta.scanned_tombstones.entry(domain).or_default().push((
                            (id, nonce),
                            tomb,
                            res.modified,
                        ));
                    }
                }
                StoreKey::WalTombstone {
                    domain,
                    writer,
                    id,
                    nonce,
                } => {
                    if let Some(res) = store
                        .get(&StoreKey::WalTombstone {
                            domain: domain.clone(),
                            writer: writer.clone(),
                            id,
                            nonce,
                        })
                        .await?
                        && Tombstone::decode(&res.value).is_ok()
                    {
                        delta
                            .scanned_wal_tombstones
                            .entry(domain)
                            .or_default()
                            .push((writer, id, nonce, res.modified));
                    }
                }
                _ => {}
            }
            continue;
        }

        if let Ok(wal_key) = WalKey::parse(&entry.key) {
            match wal_key {
                WalKey::DeltaPack {
                    domain,
                    writer,
                    id,
                    nonce,
                } => {
                    if !indexed_wal_pairs.contains(&(domain.clone(), writer.clone(), id, nonce)) {
                        continue;
                    }
                    if !known
                        .wal_packs
                        .contains(&(domain.clone(), writer.clone(), id))
                        && let Some(res) = backend.get(&entry.key).await?
                    {
                        let raw = res.value.to_vec();
                        if object_id(Kind::Pack, &raw) != id {
                            tracing::warn!(
                                "skipping corrupt WAL delta pack {} during scan (digest mismatch)",
                                entry.key
                            );
                            continue;
                        }
                        delta.new_wal_packs.push((domain, writer, id, nonce, raw));
                    }
                }
                WalKey::DeltaIndex {
                    domain,
                    writer,
                    id,
                    nonce,
                } => {
                    if !known
                        .wal_indexes
                        .contains(&(domain.clone(), writer.clone(), id, nonce))
                        && let Some(res) = backend.get(&entry.key).await?
                        && let Ok(index) = decode_index(&res.value)
                    {
                        delta
                            .new_wal_indexes
                            .push((domain, writer, id, nonce, index));
                    }
                }
                WalKey::Segment {
                    domain,
                    writer,
                    seq,
                } => {
                    delta
                        .live_wals
                        .insert((domain.clone(), writer.clone(), seq));
                    if !known.wals.contains(&(domain.clone(), writer.clone(), seq))
                        && let Some(res) = backend.get(&entry.key).await?
                    {
                        let parsed =
                            WalSegment::decode(&res.value)
                                .ok()
                                .map(|segment| PulledSegment {
                                    segment,
                                    key_seq: seq,
                                    server_created_at: res.modified,
                                });
                        delta
                            .new_wals
                            .entry((domain, writer))
                            .or_default()
                            .push(ListedWalObject {
                                key_seq: seq,
                                parsed,
                            });
                    }
                }
                WalKey::Probe { .. } => {}
            }
            continue;
        }

        if let Ok(cat_key) = CatalogKey::parse(&entry.key) {
            match cat_key {
                CatalogKey::Manifest { domain, .. } => {
                    if let Some(res) = backend.get(&entry.key).await?
                        && let Ok(manifest) = Manifest::decode(&res.value)
                    {
                        delta
                            .manifests_listed
                            .entry(domain)
                            .or_default()
                            .push((entry.key.into_bytes(), manifest));
                    }
                }
                CatalogKey::ManifestLatest { domain } => {
                    if let Some(res) = backend.get(&entry.key).await?
                        && let Ok(manifest) = Manifest::decode(&res.value)
                    {
                        delta.manifests_latest.insert(domain, manifest);
                    }
                }
                CatalogKey::Snapshot { domain, epoch, seq } => {
                    if let Some(res) = backend.get(&entry.key).await?
                        && let Ok(snap) = Snapshot::decode(&res.value)
                    {
                        delta.snapshots.insert((domain, epoch, seq), snap);
                    }
                }
                CatalogKey::Timestamp { domain } => {
                    if let Some(res) = backend.get(&entry.key).await?
                        && let Ok(ts) = Timestamp::decode(&res.value)
                    {
                        delta.timestamps.insert(domain, ts);
                    }
                }
                CatalogKey::Hotcache { domain, digest } => {
                    if let Some(res) = backend.get(&entry.key).await?
                        && let Ok(hc) = Hotcache::decode(&res.value)
                    {
                        delta.hotcaches.insert((domain, digest), hc);
                    }
                }
                CatalogKey::HotcacheShard { domain, node_id } => {
                    if !delta.shards.contains_key(&(domain.clone(), node_id))
                        && let Some(res) = backend.get(&entry.key).await?
                        && let Ok(records) = decode_shard(&res.value)
                    {
                        delta.shards.insert((domain, node_id), records);
                    }
                }
                CatalogKey::Endorsement { domain, .. } => {
                    if let Some(res) = backend.get(&entry.key).await?
                        && let Ok(endorsement) = Endorsement::decode(&res.value)
                    {
                        delta
                            .endorsements
                            .entry(domain)
                            .or_default()
                            .push(endorsement);
                    }
                }
                CatalogKey::Recall { domain, .. } => {
                    if let Some(res) = backend.get(&entry.key).await?
                        && let Ok(recall) = RecallEntry::decode(&res.value)
                    {
                        delta.domain_recalls.entry(domain).or_default().push(recall);
                    }
                }
                CatalogKey::GlobalRecall { .. } => {
                    if let Some(res) = backend.get(&entry.key).await?
                        && let Ok(recall) = RecallEntry::decode(&res.value)
                    {
                        delta.global_recalls.push(recall);
                    }
                }
                CatalogKey::PackDir { .. } | CatalogKey::CompactLease { .. } => {}
            }
        }
    }

    Ok(delta)
}

/// Applies `delta` into `state` and `pack_cache` without touching the replay
/// cache, preserving any locally persisted writes newer than `start_write_epoch`.
pub(super) fn merge_store_delta(
    state: &mut TerranedState,
    pack_cache: &mut PackLruCache,
    config: &TerranedConfig,
    delta: ScannedStoreDelta,
    start_write_epoch: u64,
    now: u64,
) {
    let codec = HardenedZstdCodec::default();
    let catalog_id = config.catalog_id();
    let mut dirty_surfaces = if state.store_refresh_epoch == 0 {
        DirtySurfaces::all()
    } else {
        DirtySurfaces::default()
    };

    let mut dirty_domains: BTreeSet<Domain> = state.known_domains.clone();
    for (domain, _, _, _) in &delta.new_packs {
        dirty_domains.insert(domain.clone());
    }
    for (domain, _, _, _) in &delta.new_indexes {
        dirty_domains.insert(domain.clone());
    }
    for (domain, _, _, _, _) in &delta.new_wal_packs {
        dirty_domains.insert(domain.clone());
    }
    for (domain, _, _, _, _) in &delta.new_wal_indexes {
        dirty_domains.insert(domain.clone());
    }
    for (domain, _) in delta.new_wals.keys() {
        dirty_domains.insert(domain.clone());
    }
    for domain in delta
        .scanned_tombstones
        .keys()
        .chain(delta.scanned_wal_tombstones.keys())
        .chain(delta.manifests_listed.keys())
        .chain(delta.manifests_latest.keys())
        .chain(delta.endorsements.keys())
        .chain(delta.domain_recalls.keys())
    {
        dirty_domains.insert(domain.clone());
    }
    for domain in &dirty_domains {
        state.known_domains.insert(domain.clone());
    }

    let mut shelves: BTreeMap<Domain, GatewayShelf> = dirty_domains
        .into_iter()
        .map(|domain| {
            let shelf = state.gateway.store.shelf(&domain);
            (domain, shelf)
        })
        .collect();

    // Evict packs/WALs removed by GC, keeping anything written locally after
    // Phase 1 snapshotted `start_write_epoch`.
    let local_packs = &state.local_added_packs;
    let local_wal_packs = &state.local_added_wal_packs;
    let local_wals = &state.local_added_wals;

    state.pack_locations.retain(|(domain, pack_id), _| {
        let in_main = delta
            .live_main_packs
            .iter()
            .any(|(d, pid, _)| d == domain && pid == pack_id)
            || local_packs
                .get(&(domain.clone(), *pack_id))
                .is_some_and(|&ep| ep > start_write_epoch);
        let in_wal = delta
            .live_wal_packs
            .iter()
            .any(|(d, _, pid, _)| d == domain && pid == pack_id)
            || local_wal_packs
                .iter()
                .any(|((d, _, pid), &ep)| d == domain && pid == pack_id && ep > start_write_epoch);
        in_main || in_wal
    });
    let live_locations = &state.pack_locations;
    pack_cache.retain(|k| live_locations.contains_key(k));

    for (domain, shelf) in &mut shelves {
        let prev_pack_len = shelf.packs.len();
        shelf.packs.retain(|((pack_id, nonce), _)| {
            delta
                .live_main_packs
                .contains(&(domain.clone(), *pack_id, *nonce))
                || local_packs
                    .get(&(domain.clone(), *pack_id))
                    .is_some_and(|&ep| ep > start_write_epoch)
        });
        let prev_wal_pack_len = shelf.wal_packs.len();
        shelf.wal_packs.retain(|((writer, pack_id, nonce), _)| {
            delta
                .live_wal_packs
                .contains(&(domain.clone(), writer.clone(), *pack_id, *nonce))
                || local_wal_packs
                    .get(&(domain.clone(), writer.clone(), *pack_id))
                    .is_some_and(|&ep| ep > start_write_epoch)
        });
        let mut wal_evicted = false;
        for (writer, objs) in &mut shelf.catalog.wals {
            let before = objs.len();
            objs.retain(|o| {
                let key = (domain.clone(), writer.clone(), o.key_seq);
                delta.live_wals.contains(&key)
                    || local_wals
                        .get(&key)
                        .is_some_and(|&ep| ep > start_write_epoch)
            });
            if objs.len() != before {
                wal_evicted = true;
            }
        }
        shelf.catalog.wals.retain(|(_, objs)| !objs.is_empty());
        if shelf.packs.len() != prev_pack_len
            || shelf.wal_packs.len() != prev_wal_pack_len
            || wal_evicted
        {
            dirty_surfaces.domains_all.insert(domain.clone());
        }
    }
    state.verified_wal_cache.retain(|(d, w, seq, _, _), _| {
        let key = (d.clone(), w.clone(), *seq);
        delta.live_wals.contains(&key)
            || local_wals
                .get(&key)
                .is_some_and(|&ep| ep > start_write_epoch)
    });

    for (domain, id, nonce, raw) in delta.new_packs {
        state.index.index_pack_bytes(&raw, &codec);
        if let Ok(key) = (StoreKey::Pack {
            domain: domain.clone(),
            id,
            nonce,
        })
        .render()
        {
            state
                .pack_locations
                .insert((domain.clone(), id), (key, raw.len() as u64));
        }
        pack_cache.insert((domain, id), Bytes::from(raw));
    }
    for (domain, id, nonce, index) in delta.new_indexes {
        let shelf = shelves.entry(domain).or_default();
        if !shelf
            .packs
            .iter()
            .any(|((pid, n), _)| *pid == id && *n == nonce)
        {
            shelf.packs.push(((id, nonce), index));
        }
    }

    for (domain, writer, id, nonce, raw) in delta.new_wal_packs {
        state.index.index_pack_bytes(&raw, &codec);
        if let Ok(key) = (WalKey::DeltaPack {
            domain: domain.clone(),
            writer,
            id,
            nonce,
        })
        .render()
        {
            state
                .pack_locations
                .insert((domain.clone(), id), (key, raw.len() as u64));
        }
        pack_cache.insert((domain, id), Bytes::from(raw));
    }
    for (domain, writer, id, nonce, index) in delta.new_wal_indexes {
        let shelf = shelves.entry(domain).or_default();
        if !shelf
            .wal_packs
            .iter()
            .any(|((w, pid, n), _)| w == &writer && *pid == id && *n == nonce)
        {
            shelf.wal_packs.push(((writer, id, nonce), index));
        }
    }

    for (domain, shelf) in &mut shelves {
        shelf.tombstones = delta
            .scanned_tombstones
            .get(domain)
            .cloned()
            .unwrap_or_default();
        shelf.wal_tombstones = delta
            .scanned_wal_tombstones
            .get(domain)
            .cloned()
            .unwrap_or_default();
    }

    for ((domain, writer), objs) in delta.new_wals {
        let shelf = shelves.entry(domain.clone()).or_default();
        let writer_entry = match shelf.catalog.wals.iter_mut().find(|(w, _)| w == &writer) {
            Some((_, existing)) => existing,
            None => {
                shelf.catalog.wals.push((writer, Vec::new()));
                let last_idx = shelf.catalog.wals.len() - 1;
                &mut shelf.catalog.wals[last_idx].1
            }
        };
        for obj in objs {
            if !writer_entry.iter().any(|e| e.key_seq == obj.key_seq) {
                if let Some(ps) = &obj.parsed {
                    for entry in &ps.segment.entries {
                        dirty_surfaces
                            .namespaces
                            .insert((domain.clone(), entry.ns.clone()));
                    }
                } else {
                    dirty_surfaces.domains_all.insert(domain.clone());
                }
                writer_entry.push(obj);
            }
        }
        writer_entry.sort_by_key(|o| o.key_seq);
    }

    // Merge endorsements and recalls (monotone union so concurrent local writes survive).
    for (domain, mut listed_ends) in delta.endorsements {
        let shelf = shelves.entry(domain.clone()).or_default();
        let mut added = false;
        for end in listed_ends.drain(..) {
            if !shelf.catalog.endorsements.contains(&end) {
                shelf.catalog.endorsements.push(end);
                added = true;
            }
        }
        if added {
            dirty_surfaces.domains_all.insert(domain);
        }
    }
    for (domain, listed_recalls) in delta.domain_recalls {
        let shelf = shelves.entry(domain.clone()).or_default();
        let mut added = false;
        for r in listed_recalls {
            if !shelf.catalog.recalls.entries.contains(&r) {
                shelf.catalog.recalls.entries.push(r);
                added = true;
            }
        }
        if added {
            dirty_surfaces.domains_all.insert(domain);
        }
    }
    for r in delta.global_recalls {
        if !state.global_recalls.entries.contains(&r) {
            state.global_recalls.entries.push(r);
            dirty_surfaces.all = true;
        }
    }

    // Resolve latest L1 manifest, snapshot, timestamp, hotcache, and L1 records
    // per domain. Require a companion Snapshot and cryptographically verify
    // hotcache, shard tree root, and every shard digest before advancing L1!
    for (domain, shelf) in &mut shelves {
        let listed = delta
            .manifests_listed
            .get(domain)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let latest_hint = delta.manifests_latest.get(domain);
        if let Some(latest) = resolve_latest_manifest_keyed(
            &catalog_id,
            domain,
            |m| {
                delta
                    .snapshots
                    .contains_key(&(domain.clone(), m.compactor_epoch, m.seq))
            },
            latest_hint,
            listed,
        ) {
            let next_snap = delta
                .snapshots
                .get(&(domain.clone(), latest.compactor_epoch, latest.seq))
                .cloned();
            let next_ts = delta.timestamps.get(domain).cloned();

            // Reuse existing pre-verified L1 snapshot when manifest `(tree_root,
            // hotcache_hash)` has not changed, updating only fresh timestamp/snapshot.
            let already_verified = shelf.catalog.manifest.as_ref() == Some(&latest)
                && shelf.catalog.verified_hotcache.as_ref().is_some_and(|vhc| {
                    vhc.manifest_tree_root() == latest.tree_root
                        && vhc.manifest_hotcache_hash() == latest.hotcache_hash
                });
            if already_verified {
                if shelf.catalog.snapshot != next_snap || shelf.catalog.timestamp != next_ts {
                    shelf.catalog.snapshot = next_snap;
                    shelf.catalog.timestamp = next_ts;
                    dirty_surfaces.domains_all.insert(domain.clone());
                }
            } else if let Some(hc) = delta
                .hotcaches
                .get(&(domain.clone(), latest.hotcache_hash))
                .cloned()
            {
                let mut shard_pairs = Vec::with_capacity(hc.shards.len());
                let mut all_records = Vec::new();
                let mut all_present = true;
                for meta in &hc.shards {
                    if let Some(recs) = delta.shards.get(&(domain.clone(), meta.node_id)) {
                        shard_pairs.push((meta.node_id, recs.clone()));
                        all_records.extend(recs.iter().cloned());
                    } else {
                        all_present = false;
                        break;
                    }
                }
                if all_present
                    && let Some(vhc) =
                        VerifiedHotcache::verify(&latest, hc.clone(), shard_pairs.clone())
                {
                    shelf.catalog.snapshot = next_snap;
                    shelf.catalog.timestamp = next_ts;
                    shelf.catalog.l1 = normalize_records(&all_records);
                    shelf.catalog.hotcache = Some((hc, shard_pairs));
                    shelf.catalog.verified_hotcache = Some(Arc::new(vhc));
                    shelf.catalog.manifest = Some(latest);
                    dirty_surfaces.domains_all.insert(domain.clone());
                }
            }
        }
        shelf.catalog.cache_fresh = true;
    }

    state
        .local_added_packs
        .retain(|_, ep| *ep > start_write_epoch);
    state
        .local_added_wal_packs
        .retain(|_, ep| *ep > start_write_epoch);
    state
        .local_added_wals
        .retain(|_, ep| *ep > start_write_epoch);

    for (domain, shelf) in shelves {
        state.gateway.store.insert_shelf(domain, shelf);
    }

    state.store_refresh_epoch = state.store_refresh_epoch.saturating_add(1);
    hydrate_dirty_surfaces(state, pack_cache, config, now, &dirty_surfaces);
}

impl TerranedService {
    /// Rescans the backing [`TypedStore`] for newly created main packs, WAL
    /// delta packs, tombstones, L0 WAL segments, L1 manifests/snapshots/
    /// timestamps/hotcaches/shards, endorsements, and global + domain recalls,
    /// merging them into in-memory gateway shelves and re-hydrating all mounted
    /// protocol surfaces without discarding replay-cache entries.
    ///
    /// # Errors
    ///
    /// Returns [`TerranedError::Store`] if listing or reading objects from the
    /// backing store fails.
    pub async fn refresh_from_store(&self) -> Result<(), TerranedError> {
        let known = {
            let state = self.inner.state.read().await;
            let mut known = KnownStoreKeys {
                packs: state.pack_locations.keys().cloned().collect(),
                start_write_epoch: state.local_write_epoch,
                ..KnownStoreKeys::default()
            };
            for domain in &state.known_domains {
                if let Some(shelf) = state.gateway.store.get_shelf(domain) {
                    for ((pack_id, nonce), _) in &shelf.packs {
                        known.indexes.insert((domain.clone(), *pack_id, *nonce));
                    }
                    for ((writer, pack_id, nonce), _) in &shelf.wal_packs {
                        known
                            .wal_packs
                            .insert((domain.clone(), writer.clone(), *pack_id));
                        known.wal_indexes.insert((
                            domain.clone(),
                            writer.clone(),
                            *pack_id,
                            *nonce,
                        ));
                    }
                    for (writer, objs) in &shelf.catalog.wals {
                        for obj in objs {
                            known
                                .wals
                                .insert((domain.clone(), writer.clone(), obj.key_seq));
                        }
                    }
                    if let Some((_, shard_pairs)) = &shelf.catalog.hotcache {
                        for (node_id, recs) in shard_pairs {
                            known
                                .shards
                                .insert((domain.clone(), *node_id), recs.clone());
                        }
                    }
                }
            }
            known
        };

        let delta = scan_store_delta(&self.inner.store, &known).await?;

        let now = self.inner.clock.realtime_secs();
        let mut state_guard = self.inner.state.write().await;
        let mut pack_cache = self
            .inner
            .pack_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        merge_store_delta(
            &mut state_guard,
            &mut pack_cache,
            &self.inner.config,
            delta,
            known.start_write_epoch,
            now,
        );
        self.inner.metrics.sync_public_gauges(&state_guard);
        self.inner.metrics.inc_store_refresh();
        Ok(())
    }
}
