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
    DEFAULT_MAX_CLOCK_SKEW_SECS, Endorsement, FreshnessMode, Hotcache, ListedWalObject, Manifest,
    PulledSegment, RecallEntry, Record, Snapshot, Timestamp, VerifiedHotcache, WalSegment,
    check_freshness_with_skew, decode_shard, manifest_hash, normalize_records,
    resolve_latest_manifest_keyed,
};
use terrane_core::base::{Digest, Kind};
use terrane_core::ident::object_id;
use terrane_format::commit::Ed25519StrictScheme;
use terrane_format::domain::Domain;
use terrane_format::keys::{CatalogKey, NONCE_BYTES, StoreKey};
use terrane_format::records::Tombstone;
use terrane_format::wal_keys::WalKey;
use terrane_pack::{HardenedZstdCodec, PackIndex, decode_index};
use terrane_store::backend::{ObjectStore as _, TypedStore};
use terrane_store::error::StoreError;
use terrane_wire::gateway::GatewayShelf;

use super::state::{DirtySurfaces, PackLruCache, hydrate_dirty_surfaces};
use super::{DynStore, TerranedConfig, TerranedError, TerranedService, TerranedState};

/// Snapshot of immutable object keys already cached in memory before Phase 2.
#[derive(Default)]
pub(super) struct KnownStoreKeys {
    pub(super) pack_keys: BTreeSet<String>,
    pub(super) indexes: BTreeSet<(Domain, Digest, [u8; NONCE_BYTES])>,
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

    let present_main_packs: BTreeSet<(Domain, Digest, [u8; NONCE_BYTES])> = entries
        .iter()
        .filter_map(|e| match StoreKey::parse(&e.key) {
            Ok(StoreKey::Pack { domain, id, nonce }) => Some((domain, id, nonce)),
            _ => None,
        })
        .collect();

    let indexed_main_pairs: BTreeSet<(Domain, Digest, [u8; NONCE_BYTES])> = entries
        .iter()
        .filter_map(|e| match StoreKey::parse(&e.key) {
            Ok(StoreKey::Index { domain, id, nonce })
                if present_main_packs.contains(&(domain.clone(), id, nonce)) =>
            {
                Some((domain, id, nonce))
            }
            _ => None,
        })
        .collect();

    let present_wal_packs: BTreeSet<(Domain, Vec<u8>, Digest, [u8; NONCE_BYTES])> = entries
        .iter()
        .filter_map(|e| match WalKey::parse(&e.key) {
            Ok(WalKey::DeltaPack {
                domain,
                writer,
                id,
                nonce,
            }) => Some((domain, writer, id, nonce)),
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
            }) if present_wal_packs.contains(&(domain.clone(), writer.clone(), id, nonce)) => {
                Some((domain, writer, id, nonce))
            }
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
                    let pack_tuple = (domain.clone(), id, nonce);
                    if !indexed_main_pairs.contains(&pack_tuple) {
                        continue;
                    }
                    if !known.pack_keys.contains(&entry.key)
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
                            delta.live_main_packs.remove(&pack_tuple);
                            continue;
                        }
                        delta.new_packs.push((domain, id, nonce, raw));
                    }
                }
                StoreKey::Index { domain, id, nonce } => {
                    if !indexed_main_pairs.contains(&(domain.clone(), id, nonce)) {
                        continue;
                    }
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
                    {
                        let tomb = Tombstone::decode(&res.value).map_err(|err| {
                            tracing::error!(
                                key = %entry.key,
                                error = ?err,
                                "corrupt main pack tombstone encountered during store scan; failing closed"
                            );
                            TerranedError::Store(StoreError::Io(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                format!("corrupt tombstone {}: {err}", entry.key),
                            )))
                        })?;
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
                    {
                        let _ = Tombstone::decode(&res.value).map_err(|err| {
                            tracing::error!(
                                key = %entry.key,
                                error = ?err,
                                "corrupt WAL delta pack tombstone encountered during store scan; failing closed"
                            );
                            TerranedError::Store(StoreError::Io(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                format!("corrupt WAL tombstone {}: {err}", entry.key),
                            )))
                        })?;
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
                    let pack_tuple = (domain.clone(), writer.clone(), id, nonce);
                    if !indexed_wal_pairs.contains(&pack_tuple) {
                        continue;
                    }
                    if !known.pack_keys.contains(&entry.key)
                        && let Some(res) = backend.get(&entry.key).await?
                    {
                        let raw = res.value.to_vec();
                        if object_id(Kind::Pack, &raw) != id {
                            tracing::warn!(
                                "skipping corrupt WAL delta pack {} during scan (digest mismatch)",
                                entry.key
                            );
                            delta.live_wal_packs.remove(&pack_tuple);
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
                    if !indexed_wal_pairs.contains(&(domain.clone(), writer.clone(), id, nonce)) {
                        continue;
                    }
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
                    if let Some(res) = backend.get(&entry.key).await? {
                        let recall = RecallEntry::decode(&res.value).map_err(|err| {
                            tracing::error!(
                                key = %entry.key,
                                error = ?err,
                                "corrupt domain recall encountered during store scan; failing closed"
                            );
                            TerranedError::Store(StoreError::Io(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                format!("corrupt domain recall {}: {err}", entry.key),
                            )))
                        })?;
                        delta.domain_recalls.entry(domain).or_default().push(recall);
                    }
                }
                CatalogKey::GlobalRecall { .. } => {
                    if let Some(res) = backend.get(&entry.key).await? {
                        let recall = RecallEntry::decode(&res.value).map_err(|err| {
                            tracing::error!(
                                key = %entry.key,
                                error = ?err,
                                "corrupt global recall encountered during store scan; failing closed"
                            );
                            TerranedError::Store(StoreError::Io(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                format!("corrupt global recall {}: {err}", entry.key),
                            )))
                        })?;
                        delta.global_recalls.push(recall);
                    }
                }
                CatalogKey::PackDir { .. } | CatalogKey::CompactLease { .. } => {}
            }
        }
    }

    // Never register an `.idx` whose backing `.pack` was missing or failed
    // content-hash verification during this scan.
    delta
        .new_indexes
        .retain(|(d, id, nonce, _)| delta.live_main_packs.contains(&(d.clone(), *id, *nonce)));
    delta.new_wal_indexes.retain(|(d, w, id, nonce, _)| {
        delta
            .live_wal_packs
            .contains(&(d.clone(), w.clone(), *id, *nonce))
    });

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
    // Phase 1 snapshotted `start_write_epoch`. Key `pack_locations` per exact
    // store key so GC of one nonce/WAL copy never drops surviving copies.
    let mut live_pack_store_keys: BTreeSet<String> = BTreeSet::new();
    for (domain, id, nonce) in &delta.live_main_packs {
        if let Ok(key) = (StoreKey::Pack {
            domain: domain.clone(),
            id: *id,
            nonce: *nonce,
        })
        .render()
        {
            live_pack_store_keys.insert(key);
        }
    }
    for (domain, writer, id, nonce) in &delta.live_wal_packs {
        if let Ok(key) = (WalKey::DeltaPack {
            domain: domain.clone(),
            writer: writer.clone(),
            id: *id,
            nonce: *nonce,
        })
        .render()
        {
            live_pack_store_keys.insert(key);
        }
    }

    let local_packs = &state.local_added_packs;
    let local_wal_packs = &state.local_added_wal_packs;
    let local_pack_keys = &state.local_added_pack_keys;
    let local_wals = &state.local_added_wals;

    state.pack_locations.retain(|_, keys| {
        keys.retain(|store_key, _| {
            live_pack_store_keys.contains(store_key)
                || local_pack_keys
                    .get(store_key)
                    .is_some_and(|&ep| ep > start_write_epoch)
        });
        !keys.is_empty()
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
            state.insert_pack_location(domain.clone(), id, key, raw.len() as u64);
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
            state.insert_pack_location(domain.clone(), id, key, raw.len() as u64);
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
                let Some(snap) = delta
                    .snapshots
                    .get(&(domain.clone(), m.compactor_epoch, m.seq))
                else {
                    return false;
                };
                if config.snapshot_keys.is_empty() {
                    return true;
                }
                snap.manifest_seq == m.seq
                    && manifest_hash(m).ok() == Some(snap.manifest_hash)
                    && check_freshness_with_skew(
                        &Ed25519StrictScheme,
                        &config.snapshot_keys,
                        &[],
                        &catalog_id,
                        domain,
                        FreshnessMode::Monotonic,
                        0,
                        now,
                        DEFAULT_MAX_CLOCK_SKEW_SECS,
                        snap,
                        None,
                    )
            },
            latest_hint,
            listed,
        ) {
            if shelf.catalog.manifest.as_ref().is_some_and(|cur| {
                (latest.compactor_epoch, latest.seq) < (cur.compactor_epoch, cur.seq)
            }) {
                shelf.catalog.cache_fresh = true;
                continue;
            }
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
        .local_added_pack_keys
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
        let _refresh_guard = self.inner.refresh_mutex.lock().await;
        let known = {
            let state = self.inner.state.read().await;
            let mut known = KnownStoreKeys {
                pack_keys: state
                    .pack_locations
                    .values()
                    .flat_map(|keys| keys.keys().cloned())
                    .collect(),
                start_write_epoch: state.local_write_epoch,
                ..KnownStoreKeys::default()
            };
            for domain in &state.known_domains {
                if let Some(shelf) = state.gateway.store.get_shelf(domain) {
                    for ((pack_id, nonce), _) in &shelf.packs {
                        known.indexes.insert((domain.clone(), *pack_id, *nonce));
                    }
                    for ((writer, pack_id, nonce), _) in &shelf.wal_packs {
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

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer as _, SigningKey};
    use terrane_catalog::{
        GENESIS_HASH, RecallSet, build_hotcache_with_shards, encode_shard, hotcache_digest,
        multimap_root,
    };
    use terrane_format::records::StoreRecord;
    use terrane_pack::{PackVerifier, encode_index};
    use terrane_store::clock::{CounterNonceSource, ManualClock};
    use terrane_store::memory::MemoryBucket;
    use terrane_store::model::OpenMode;

    use super::*;
    use crate::service::build_single_object_pack;

    fn make_memory_store() -> (Arc<MemoryBucket>, TypedStore<DynStore>) {
        let bucket = Arc::new(MemoryBucket::new());
        let store = TypedStore::from_parts(DynStore(bucket.clone()), OpenMode::CreateOnly);
        (bucket, store)
    }

    #[tokio::test]
    async fn pack_locations_survives_gc_of_one_nonce_copy_when_another_copy_remains_live() {
        let (bucket, store) = make_memory_store();
        let store_bytes = StoreRecord::new([0x11; 16])
            .encode()
            .unwrap_or_else(|e| panic!("encode store: {e}"));
        let cfg = TerranedConfig::new(store_bytes, Vec::new());
        let svc = TerranedService::open(
            cfg,
            store,
            Arc::new(ManualClock::new(1000, 1000)),
            Arc::new(CounterNonceSource::new([1u8; 8], 1)),
        )
        .await
        .unwrap_or_else(|e| panic!("open: {e}"));

        let codec = HardenedZstdCodec::default();
        let (pack_id, pack_bytes) =
            build_single_object_pack(Kind::Chunk, b"multi-nonce-pack".to_vec())
                .unwrap_or_else(|| panic!("build pack"));
        let idx = PackVerifier::verify(pack_id, &pack_bytes, &codec)
            .unwrap_or_else(|e| panic!("verify pack: {e}"));
        let idx_bytes = encode_index(&idx).unwrap_or_else(|e| panic!("encode index: {e}"));

        let n1 = [0xAA; NONCE_BYTES];
        let n2 = [0xBB; NONCE_BYTES];
        let k1_pack = StoreKey::Pack {
            domain: Domain::Public,
            id: pack_id,
            nonce: n1,
        }
        .render()
        .unwrap_or_else(|e| panic!("render k1: {e}"));
        let k1_idx = StoreKey::Index {
            domain: Domain::Public,
            id: pack_id,
            nonce: n1,
        }
        .render()
        .unwrap_or_else(|e| panic!("render k1 idx: {e}"));
        let k2_pack = StoreKey::Pack {
            domain: Domain::Public,
            id: pack_id,
            nonce: n2,
        }
        .render()
        .unwrap_or_else(|e| panic!("render k2: {e}"));
        let k2_idx = StoreKey::Index {
            domain: Domain::Public,
            id: pack_id,
            nonce: n2,
        }
        .render()
        .unwrap_or_else(|e| panic!("render k2 idx: {e}"));

        for (k, v) in [
            (&k1_pack, pack_bytes.clone()),
            (&k1_idx, idx_bytes.clone()),
            (&k2_pack, pack_bytes),
            (&k2_idx, idx_bytes),
        ] {
            let _ = bucket
                .create(k, Bytes::from(v))
                .await
                .unwrap_or_else(|e| panic!("create {k}: {e}"));
        }

        svc.refresh_from_store()
            .await
            .unwrap_or_else(|e| panic!("refresh 1: {e}"));
        let loc_count = svc
            .with_state_mut(|s| {
                s.pack_locations
                    .get(&(Domain::Public, pack_id))
                    .map_or(0, BTreeMap::len)
            })
            .await;
        assert_eq!(
            loc_count, 2,
            "both live nonce copies must be registered in pack_locations"
        );

        // GC deletes the first nonce copy (`n1`), leaving `n2` live.
        let _ = bucket.delete(&k1_pack).await;
        let _ = bucket.delete(&k1_idx).await;

        svc.refresh_from_store()
            .await
            .unwrap_or_else(|e| panic!("refresh 2: {e}"));
        let surviving = svc
            .with_state_mut(|s| s.any_pack_location(&Domain::Public, &pack_id))
            .await;
        assert_eq!(
            surviving.as_ref().map(|(k, _)| k.as_str()),
            Some(k2_pack.as_str()),
            "surviving nonce copy n2 must remain addressable after n1 is GC'd"
        );
    }

    #[tokio::test]
    async fn scan_excludes_corrupt_pack_index_and_fails_closed_on_corrupt_recall_or_tombstone() {
        let (bucket, store) = make_memory_store();
        let store_bytes = StoreRecord::new([0x22; 16])
            .encode()
            .unwrap_or_else(|e| panic!("encode store: {e}"));
        let cfg = TerranedConfig::new(store_bytes, Vec::new());
        let svc = TerranedService::open(
            cfg,
            store,
            Arc::new(ManualClock::new(1000, 1000)),
            Arc::new(CounterNonceSource::new([2u8; 8], 1)),
        )
        .await
        .unwrap_or_else(|e| panic!("open: {e}"));

        // 1. Corrupt `.pack` paired with a syntactically valid `.idx` must NOT
        //    register the `.idx` into `shelf.packs`.
        let codec = HardenedZstdCodec::default();
        let (pack_id, valid_pack) = build_single_object_pack(Kind::Chunk, b"honest".to_vec())
            .unwrap_or_else(|| panic!("build pack"));
        let idx = PackVerifier::verify(pack_id, &valid_pack, &codec)
            .unwrap_or_else(|e| panic!("verify: {e}"));
        let n = [0xCC; NONCE_BYTES];
        let k_pack = StoreKey::Pack {
            domain: Domain::Public,
            id: pack_id,
            nonce: n,
        }
        .render()
        .unwrap_or_else(|e| panic!("render pack: {e}"));
        let k_idx = StoreKey::Index {
            domain: Domain::Public,
            id: pack_id,
            nonce: n,
        }
        .render()
        .unwrap_or_else(|e| panic!("render idx: {e}"));

        let _ = bucket
            .create(&k_pack, Bytes::from_static(b"corrupted-pack-bytes"))
            .await;
        let idx_bytes = encode_index(&idx).unwrap_or_else(|e| panic!("encode idx: {e}"));
        let _ = bucket.create(&k_idx, Bytes::from(idx_bytes)).await;

        svc.refresh_from_store()
            .await
            .unwrap_or_else(|e| panic!("refresh corrupt pack: {e}"));
        let (shelf_packs, has_loc) = svc
            .with_state_mut(|s| {
                let packs = s
                    .gateway
                    .store
                    .get_shelf(&Domain::Public)
                    .map_or(0, |sh| sh.packs.len());
                (
                    packs,
                    s.any_pack_location(&Domain::Public, &pack_id).is_some(),
                )
            })
            .await;
        assert_eq!(
            shelf_packs, 0,
            "corrupt .pack must not register its .idx into shelf.packs"
        );
        assert!(
            !has_loc,
            "corrupt .pack must not register in pack_locations"
        );

        // 2. Corrupt domain recall MUST fail closed with an error.
        let bad_recall_key = CatalogKey::Recall {
            domain: Domain::Public,
            id: object_id(Kind::Chunk, b"bad-recall"),
        }
        .render()
        .unwrap_or_else(|e| panic!("render recall: {e}"));
        let _ = bucket
            .create(&bad_recall_key, Bytes::from_static(b"not-valid-cbor"))
            .await;
        assert!(
            svc.refresh_from_store().await.is_err(),
            "corrupt domain recall must fail closed"
        );
        let _ = bucket.delete(&bad_recall_key).await;

        // 3. Corrupt tombstone MUST fail closed with an error.
        let bad_tomb_key = StoreKey::Tombstone {
            domain: Domain::Public,
            id: pack_id,
            nonce: n,
        }
        .render()
        .unwrap_or_else(|e| panic!("render tomb: {e}"));
        let _ = bucket
            .create(&bad_tomb_key, Bytes::from_static(b"not-valid-cbor"))
            .await;
        assert!(
            svc.refresh_from_store().await.is_err(),
            "corrupt tombstone must fail closed"
        );
    }

    #[tokio::test]
    async fn refresh_rejects_unsigned_higher_seq_snapshot_when_snapshot_keys_configured() {
        let (bucket, store) = make_memory_store();
        let catalog_uuid = [0x33; 16];
        let store_bytes = StoreRecord::new(catalog_uuid)
            .encode()
            .unwrap_or_else(|e| panic!("encode store: {e}"));

        let snap_key = SigningKey::from_bytes(&[0x44; 32]);
        let forged_key = SigningKey::from_bytes(&[0x55; 32]);
        let snap_pub = snap_key.verifying_key().to_bytes().to_vec();

        let mut cfg = TerranedConfig::new(store_bytes, Vec::new());
        cfg.snapshot_keys = vec![snap_pub.clone()];

        let svc = TerranedService::open(
            cfg,
            store,
            Arc::new(ManualClock::new(2000, 2000)),
            Arc::new(CounterNonceSource::new([3u8; 8], 1)),
        )
        .await
        .unwrap_or_else(|e| panic!("open: {e}"));

        let empty_tree_root = multimap_root(&[]).unwrap_or_else(|e| panic!("tree root: {e}"));
        let (hc, shards) = build_hotcache_with_shards(&[], 1).unwrap_or_else(|e| panic!("hc: {e}"));
        let hc_hash = hotcache_digest(&hc).unwrap_or_else(|e| panic!("hc hash: {e}"));
        let recall_root = RecallSet::empty().root();

        let hc_key = CatalogKey::Hotcache {
            domain: Domain::Public,
            digest: hc_hash,
        }
        .render()
        .unwrap_or_else(|e| panic!("hc key: {e}"));
        let _ = bucket
            .create(
                &hc_key,
                Bytes::from(hc.encode().unwrap_or_else(|e| panic!("hc enc: {e}"))),
            )
            .await;
        for (node_id, recs) in &shards {
            let sk = CatalogKey::HotcacheShard {
                domain: Domain::Public,
                node_id: *node_id,
            }
            .render()
            .unwrap_or_else(|e| panic!("shard key: {e}"));
            let shard_bytes = encode_shard(recs).unwrap_or_else(|e| panic!("encode shard: {e}"));
            let _ = bucket.create(&sk, Bytes::from(shard_bytes)).await;
        }

        // Publish valid signed L1 manifest seq = 1.
        let m1 = Manifest {
            catalog_id: catalog_uuid.to_vec(),
            domain: Domain::Public,
            seq: 1,
            prev_seq: 0,
            prev_manifest_hash: GENESIS_HASH,
            tree_root: empty_tree_root,
            hotcache_hash: hc_hash,
            pack_dir_root: GENESIS_HASH,
            watermarks: Vec::new(),
            recall_root,
            compactor_epoch: 1,
            created_at: 1990,
        };
        let m1_hash = manifest_hash(&m1).unwrap_or_else(|e| panic!("m1 hash: {e}"));
        let mut s1 = Snapshot {
            catalog_id: catalog_uuid.to_vec(),
            domain: Domain::Public,
            manifest_seq: 1,
            manifest_hash: m1_hash,
            catalog_root: empty_tree_root,
            recall_root,
            recalls: RecallSet::empty(),
            signer: snap_pub,
            signature: Vec::new(),
        };
        let s1_pre = s1.preimage().unwrap_or_else(|e| panic!("s1 pre: {e}"));
        s1.signature = snap_key.sign(&s1_pre).to_bytes().to_vec();

        let _ = bucket
            .create(
                &CatalogKey::Manifest {
                    domain: Domain::Public,
                    epoch: 1,
                    seq: 1,
                }
                .render()
                .unwrap_or_else(|e| panic!("m1 key: {e}")),
                Bytes::from(m1.encode().unwrap_or_else(|e| panic!("m1 enc: {e}"))),
            )
            .await;
        let _ = bucket
            .create(
                &CatalogKey::Snapshot {
                    domain: Domain::Public,
                    epoch: 1,
                    seq: 1,
                }
                .render()
                .unwrap_or_else(|e| panic!("s1 key: {e}")),
                Bytes::from(s1.encode().unwrap_or_else(|e| panic!("s1 enc: {e}"))),
            )
            .await;

        svc.refresh_from_store()
            .await
            .unwrap_or_else(|e| panic!("refresh m1: {e}"));
        let active_seq = svc
            .with_state_mut(|s| {
                s.gateway
                    .store
                    .get_shelf(&Domain::Public)
                    .and_then(|sh| sh.catalog.manifest.as_ref().map(|m| m.seq))
            })
            .await;
        assert_eq!(active_seq, Some(1));

        // Now inject a higher-seq (seq = 2) manifest + FORGED snapshot signed by an unauthorized key.
        let m2 = Manifest {
            catalog_id: catalog_uuid.to_vec(),
            domain: Domain::Public,
            seq: 2,
            prev_seq: 1,
            prev_manifest_hash: m1_hash,
            tree_root: empty_tree_root,
            hotcache_hash: hc_hash,
            pack_dir_root: GENESIS_HASH,
            watermarks: Vec::new(),
            recall_root,
            compactor_epoch: 1,
            created_at: 1998,
        };
        let m2_hash = manifest_hash(&m2).unwrap_or_else(|e| panic!("m2 hash: {e}"));
        let mut s2_forged = Snapshot {
            catalog_id: catalog_uuid.to_vec(),
            domain: Domain::Public,
            manifest_seq: 2,
            manifest_hash: m2_hash,
            catalog_root: empty_tree_root,
            recall_root,
            recalls: RecallSet::empty(),
            signer: forged_key.verifying_key().to_bytes().to_vec(),
            signature: Vec::new(),
        };
        let s2_pre = s2_forged
            .preimage()
            .unwrap_or_else(|e| panic!("s2 pre: {e}"));
        s2_forged.signature = forged_key.sign(&s2_pre).to_bytes().to_vec();

        let _ = bucket
            .create(
                &CatalogKey::Manifest {
                    domain: Domain::Public,
                    epoch: 1,
                    seq: 2,
                }
                .render()
                .unwrap_or_else(|e| panic!("m2 key: {e}")),
                Bytes::from(m2.encode().unwrap_or_else(|e| panic!("m2 enc: {e}"))),
            )
            .await;
        let _ = bucket
            .create(
                &CatalogKey::Snapshot {
                    domain: Domain::Public,
                    epoch: 1,
                    seq: 2,
                }
                .render()
                .unwrap_or_else(|e| panic!("s2 key: {e}")),
                Bytes::from(s2_forged.encode().unwrap_or_else(|e| panic!("s2 enc: {e}"))),
            )
            .await;

        svc.refresh_from_store()
            .await
            .unwrap_or_else(|e| panic!("refresh m2: {e}"));
        let active_seq_after = svc
            .with_state_mut(|s| {
                s.gateway
                    .store
                    .get_shelf(&Domain::Public)
                    .and_then(|sh| sh.catalog.manifest.as_ref().map(|m| m.seq))
            })
            .await;
        assert_eq!(
            active_seq_after,
            Some(1),
            "forged higher-seq Snapshot must NOT displace validly signed seq 1 manifest"
        );
    }
}
