//! Zero-hydration three-phase background, on-conflict, and per-domain lazy
//! object-store synchronization for [`TerranedService`].
//!
//! Never calls `list_prefix("")` and never eagerly downloads raw `.pack`
//! payloads into RAM:
//! - Phase 1 snapshots known immutable metadata keys (`.idx`, `.wal`, L1 shards)
//!   and `local_write_epoch` under a brief shared read lock.
//! - Phase 2 scans strictly scoped global recall and per-domain metadata
//!   prefixes via paginated `list_prefix_page` + targeted direct `get` calls
//!   with no state lock held, verifying pack byte lengths against `.idx`
//!   metadata without downloading `.pack` bytes.
//! - Phase 3 merges metadata deltas under a brief write lock, updates the
//!   incremental `live_objects` / `live_object_ids` indexes, and evicts GC'd
//!   packs from `pack_cache`, `object_cache`, and `object_index`.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;
use std::sync::Arc;

use axum::body::Bytes;
use lru::LruCache;
use terrane_catalog::{
    DEFAULT_MAX_CLOCK_SKEW_SECS, Endorsement, FreshnessMode, Hotcache, ListedWalObject, Manifest,
    PulledSegment, RecallEntry, Record, Snapshot, Timestamp, VerifiedHotcache, WalSegment,
    check_freshness_with_skew, decode_shard, manifest_hash, normalize_records,
    resolve_latest_manifest_keyed,
};
use terrane_core::base::Digest;
use terrane_format::commit::Ed25519StrictScheme;
use terrane_format::domain::Domain;
use terrane_format::keys::{CatalogKey, NONCE_BYTES, StoreKey};
use terrane_format::records::Tombstone;
use terrane_format::wal_keys::WalKey;
use terrane_pack::{PackIndex, decode_index};
use terrane_store::backend::{ObjectStore as _, TypedStore};
use terrane_store::client::ByteBudgetLru;
use terrane_store::error::StoreError;
use terrane_store::model::ListEntry;
use terrane_wire::gateway::{GatewayShelf, pack_size_of};

use super::state::{ObjectIndex, PackLruCache, VerifiedWalKey, VerifiedWalSlot};
use super::{DynStore, TerranedConfig, TerranedError, TerranedService, TerranedState};

/// Page size used for paginated object-store listings.
const LIST_PAGE_SIZE: usize = 1000;

/// Maximum number of historical manifest keys downloaded when `_latest` is
/// absent or fails verification (newest `(epoch, seq)` descending).
const MAX_MANIFEST_FALLBACK_SCAN: usize = 64;

/// Snapshot of immutable metadata keys already cached in memory before Phase 2.
#[derive(Default)]
pub(super) struct KnownStoreKeys {
    pub(super) indexes: BTreeMap<(Domain, Digest, [u8; NONCE_BYTES]), u64>,
    pub(super) wal_indexes: BTreeMap<(Domain, Vec<u8>, Digest, [u8; NONCE_BYTES]), u64>,
    pub(super) wals: BTreeSet<(Domain, Vec<u8>, u64)>,
    pub(super) hotcache_digests: BTreeMap<Domain, Digest>,
    pub(super) shards: BTreeMap<(Domain, Digest), Vec<Record>>,
    pub(super) start_write_epoch: u64,
}

type ScannedWalIndex = (Domain, Vec<u8>, Digest, [u8; NONCE_BYTES], PackIndex);
type MainTombstoneEntry = ((Digest, [u8; NONCE_BYTES]), Tombstone, u64);
type WalTombstoneEntry = (Vec<u8>, Digest, [u8; NONCE_BYTES], u64);
type LiveWalPackKey = (Domain, Vec<u8>, Digest, [u8; NONCE_BYTES]);
type DomainWalPackKey = (Vec<u8>, Digest, [u8; NONCE_BYTES]);
type PackStoreEntry = (String, u64);

/// Complete metadata-only delta fetched from the backing object store during
/// Phase 2 with no state lock held (zero raw `.pack` payloads!).
pub(super) struct ScannedStoreDelta {
    /// Domains scanned during this pass (eviction applies ONLY to these domains).
    scanned_domains: BTreeSet<Domain>,
    /// Domains where at least one object existed in the backing store.
    non_empty_domains: BTreeSet<Domain>,
    /// Live main-store pack pairs mapped to `(store_key, byte_size)`.
    live_main_packs: BTreeMap<(Domain, Digest, [u8; NONCE_BYTES]), PackStoreEntry>,
    /// Live WAL delta pack pairs mapped to `(store_key, byte_size)`.
    live_wal_packs: BTreeMap<LiveWalPackKey, PackStoreEntry>,
    live_wals: BTreeSet<(Domain, Vec<u8>, u64)>,
    new_indexes: Vec<(Domain, Digest, [u8; NONCE_BYTES], PackIndex)>,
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
    include_global_recalls: bool,
}

async fn list_all_paginated(
    store: &TypedStore<DynStore>,
    prefix: &str,
) -> Result<Vec<ListEntry>, StoreError> {
    let backend = store.backend();
    let mut out = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let page = backend
            .list_prefix_page(prefix, cursor.as_deref(), LIST_PAGE_SIZE)
            .await?;
        out.extend(page.entries);
        match page.next_cursor {
            Some(next) if cursor.as_deref() != Some(next.as_str()) => cursor = Some(next),
            Some(_) => {
                return Err(StoreError::InvalidResponse {
                    message: format!("repeated pagination cursor while listing `{prefix}`"),
                });
            }
            None => break,
        }
    }
    Ok(out)
}

/// Scans global recalls and each domain in `domains` using targeted metadata
/// prefixes only — NEVER calling `list_prefix("")` and NEVER fetching `.pack`
/// payloads into RAM.
pub(super) async fn scan_store_delta(
    store: &TypedStore<DynStore>,
    domains: &[Domain],
    known: &KnownStoreKeys,
) -> Result<ScannedStoreDelta, TerranedError> {
    scan_store_delta_inner(store, domains, known, true).await
}

async fn scan_store_delta_inner(
    store: &TypedStore<DynStore>,
    domains: &[Domain],
    known: &KnownStoreKeys,
    include_global_recalls: bool,
) -> Result<ScannedStoreDelta, TerranedError> {
    let backend = store.backend();

    let mut delta = ScannedStoreDelta {
        scanned_domains: domains.iter().cloned().collect(),
        non_empty_domains: BTreeSet::new(),
        live_main_packs: BTreeMap::new(),
        live_wal_packs: BTreeMap::new(),
        live_wals: BTreeSet::new(),
        new_indexes: Vec::new(),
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
        include_global_recalls,
    };

    // 1. Global recalls (`provenance/recalls/`), failing closed on corruption.
    if include_global_recalls {
        let global_recall_entries = list_all_paginated(store, "provenance/recalls/").await?;
        for entry in global_recall_entries {
            if matches!(
                CatalogKey::parse(&entry.key),
                Ok(CatalogKey::GlobalRecall { .. })
            ) && let Some(res) = backend.get(&entry.key).await?
            {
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
    }

    // 2. Scan each target domain's scoped metadata prefixes.
    for domain in domains {
        let Ok(dom_str) = domain.render() else {
            continue;
        };

        // 2a. Main-store packs & `.idx` files (`<dom>/packs/`).
        let packs_prefix = format!("{dom_str}/packs/");
        let pack_entries = list_all_paginated(store, &packs_prefix).await?;
        if !pack_entries.is_empty() {
            delta.non_empty_domains.insert(domain.clone());
        }
        let mut present_main_packs: BTreeMap<(Digest, [u8; NONCE_BYTES]), (String, u64)> =
            BTreeMap::new();
        let mut present_main_indexes: Vec<(Digest, [u8; NONCE_BYTES], String)> = Vec::new();
        for entry in pack_entries {
            if let Ok(key) = StoreKey::parse(&entry.key) {
                match key {
                    StoreKey::Pack {
                        domain: d,
                        id,
                        nonce,
                    } if d == *domain => {
                        present_main_packs.insert((id, nonce), (entry.key, entry.size));
                    }
                    StoreKey::Index {
                        domain: d,
                        id,
                        nonce,
                    } if d == *domain => {
                        present_main_indexes.push((id, nonce, entry.key));
                    }
                    _ => {}
                }
            }
        }
        for (id, nonce, idx_key) in present_main_indexes {
            let Some((pack_key, pack_size)) = present_main_packs.get(&(id, nonce)) else {
                continue;
            };
            let tuple = (domain.clone(), id, nonce);
            if let Some(&known_size) = known.indexes.get(&tuple) {
                if known_size == *pack_size {
                    delta
                        .live_main_packs
                        .insert(tuple, (pack_key.clone(), *pack_size));
                } else {
                    tracing::warn!(
                        key = %pack_key,
                        listed_size = *pack_size,
                        expected_size = known_size,
                        "skipping main pack whose listed size disagrees with cached .idx"
                    );
                }
                continue;
            }
            if let Some(res) = backend.get(&idx_key).await?
                && let Ok(index) = decode_index(&res.value)
            {
                let expected_size = pack_size_of(&index);
                if *pack_size != expected_size {
                    tracing::warn!(
                        key = %pack_key,
                        listed_size = *pack_size,
                        expected_size,
                        "skipping corrupt main pack during scan (byte size disagrees with .idx)"
                    );
                    continue;
                }
                delta
                    .live_main_packs
                    .insert(tuple, (pack_key.clone(), *pack_size));
                delta.new_indexes.push((domain.clone(), id, nonce, index));
            }
        }

        // 2b. L0 WAL segments and writer-scoped delta packs/indexes (`<dom>/wal/`).
        let wal_prefix = format!("{dom_str}/wal/");
        let wal_entries = list_all_paginated(store, &wal_prefix).await?;
        if !wal_entries.is_empty() {
            delta.non_empty_domains.insert(domain.clone());
        }
        let mut present_wal_packs: BTreeMap<DomainWalPackKey, PackStoreEntry> = BTreeMap::new();
        let mut present_wal_indexes: Vec<(Vec<u8>, Digest, [u8; NONCE_BYTES], String)> = Vec::new();
        let mut present_wal_segs: Vec<(Vec<u8>, u64, String)> = Vec::new();
        for entry in wal_entries {
            if let Ok(wal_key) = WalKey::parse(&entry.key) {
                match wal_key {
                    WalKey::DeltaPack {
                        domain: d,
                        writer,
                        id,
                        nonce,
                    } if d == *domain => {
                        present_wal_packs.insert((writer, id, nonce), (entry.key, entry.size));
                    }
                    WalKey::DeltaIndex {
                        domain: d,
                        writer,
                        id,
                        nonce,
                    } if d == *domain => {
                        present_wal_indexes.push((writer, id, nonce, entry.key));
                    }
                    WalKey::Segment {
                        domain: d,
                        writer,
                        seq,
                    } if d == *domain => {
                        present_wal_segs.push((writer, seq, entry.key));
                    }
                    _ => {}
                }
            }
        }
        for (writer, id, nonce, idx_key) in present_wal_indexes {
            let Some((pack_key, pack_size)) = present_wal_packs.get(&(writer.clone(), id, nonce))
            else {
                continue;
            };
            let tuple = (domain.clone(), writer.clone(), id, nonce);
            if let Some(&known_size) = known.wal_indexes.get(&tuple) {
                if known_size == *pack_size {
                    delta
                        .live_wal_packs
                        .insert(tuple, (pack_key.clone(), *pack_size));
                } else {
                    tracing::warn!(
                        key = %pack_key,
                        listed_size = *pack_size,
                        expected_size = known_size,
                        "skipping WAL delta pack whose listed size disagrees with cached .idx"
                    );
                }
                continue;
            }
            if let Some(res) = backend.get(&idx_key).await?
                && let Ok(index) = decode_index(&res.value)
            {
                let expected_size = pack_size_of(&index);
                if *pack_size != expected_size {
                    tracing::warn!(
                        key = %pack_key,
                        listed_size = *pack_size,
                        expected_size,
                        "skipping corrupt WAL delta pack during scan (byte size disagrees with .idx)"
                    );
                    continue;
                }
                delta
                    .live_wal_packs
                    .insert(tuple, (pack_key.clone(), *pack_size));
                delta
                    .new_wal_indexes
                    .push((domain.clone(), writer, id, nonce, index));
            }
        }
        for (writer, seq, seg_key) in present_wal_segs {
            delta
                .live_wals
                .insert((domain.clone(), writer.clone(), seq));
            if !known.wals.contains(&(domain.clone(), writer.clone(), seq))
                && let Some(res) = backend.get(&seg_key).await?
            {
                let parsed = WalSegment::decode(&res.value)
                    .ok()
                    .map(|segment| PulledSegment {
                        segment,
                        key_seq: seq,
                        server_created_at: res.modified,
                    });
                delta
                    .new_wals
                    .entry((domain.clone(), writer))
                    .or_default()
                    .push(ListedWalObject {
                        key_seq: seq,
                        parsed,
                    });
            }
        }

        // 2c. Main & WAL pack tombstones (`gc/trash/<dom>/`, `gc/trash-wal/<dom>/`), failing closed on corruption.
        let trash_prefix = format!("gc/trash/{dom_str}/");
        for entry in list_all_paginated(store, &trash_prefix).await? {
            if let Ok(StoreKey::Tombstone {
                domain: d,
                id,
                nonce,
            }) = StoreKey::parse(&entry.key)
                && d == *domain
                && let Some(res) = backend.get(&entry.key).await?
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
                delta.non_empty_domains.insert(domain.clone());
                delta.scanned_tombstones.entry(d).or_default().push((
                    (id, nonce),
                    tomb,
                    res.modified,
                ));
            }
        }

        let wal_trash_prefix = format!("gc/trash-wal/{dom_str}/");
        for entry in list_all_paginated(store, &wal_trash_prefix).await? {
            if let Ok(StoreKey::WalTombstone {
                domain: d,
                writer,
                id,
                nonce,
            }) = StoreKey::parse(&entry.key)
                && d == *domain
                && let Some(res) = backend.get(&entry.key).await?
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
                delta.non_empty_domains.insert(domain.clone());
                delta.scanned_wal_tombstones.entry(d).or_default().push((
                    writer,
                    id,
                    nonce,
                    res.modified,
                ));
            }
        }

        // 2d. Domain recalls (`<dom>/provenance/recalls/`) & endorsements (`<dom>/provenance/endorsements/`).
        let recalls_prefix = format!("{dom_str}/provenance/recalls/");
        for entry in list_all_paginated(store, &recalls_prefix).await? {
            if let Ok(CatalogKey::Recall { domain: d, .. }) = CatalogKey::parse(&entry.key)
                && d == *domain
                && let Some(res) = backend.get(&entry.key).await?
            {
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
                delta.non_empty_domains.insert(domain.clone());
                delta.domain_recalls.entry(d).or_default().push(recall);
            }
        }

        let end_prefix = format!("{dom_str}/provenance/endorsements/");
        for entry in list_all_paginated(store, &end_prefix).await? {
            if let Ok(CatalogKey::Endorsement { domain: d, .. }) = CatalogKey::parse(&entry.key)
                && d == *domain
                && let Some(res) = backend.get(&entry.key).await?
                && let Ok(endorsement) = Endorsement::decode(&res.value)
            {
                delta.non_empty_domains.insert(domain.clone());
                delta.endorsements.entry(d).or_default().push(endorsement);
            }
        }

        // 2e. L1 Manifest, Snapshot, Timestamp, and demand-fetched Hotcache/shards.
        let ts_key = (CatalogKey::Timestamp {
            domain: domain.clone(),
        })
        .render();
        let mut parsed_ts: Option<Timestamp> = None;
        if let Ok(k) = ts_key
            && let Some(res) = backend.get(&k).await?
            && let Ok(ts) = Timestamp::decode(&res.value)
        {
            delta.non_empty_domains.insert(domain.clone());
            parsed_ts = Some(ts.clone());
            delta.timestamps.insert(domain.clone(), ts);
        }

        // Fast path: `_latest` + companion Snapshot.
        let mut fast_path_ok = false;
        let mut hotcache_candidates: BTreeSet<Digest> = BTreeSet::new();
        if let Ok(latest_key) = (CatalogKey::ManifestLatest {
            domain: domain.clone(),
        })
        .render()
            && let Some(res) = backend.get(&latest_key).await?
            && let Ok(hint) = Manifest::decode(&res.value)
        {
            delta.non_empty_domains.insert(domain.clone());
            if let Ok(snap_key) = (CatalogKey::Snapshot {
                domain: domain.clone(),
                epoch: hint.compactor_epoch,
                seq: hint.seq,
            })
            .render()
                && let Some(sres) = backend.get(&snap_key).await?
                && let Ok(snap) = Snapshot::decode(&sres.value)
            {
                let ts_matches = parsed_ts
                    .as_ref()
                    .is_none_or(|t| t.snapshot_seq <= hint.seq);
                if ts_matches {
                    fast_path_ok = true;
                }
                delta
                    .snapshots
                    .insert((domain.clone(), hint.compactor_epoch, hint.seq), snap);
            }
            hotcache_candidates.insert(hint.hotcache_hash);
            delta.manifests_latest.insert(domain.clone(), hint);
        }

        // Bounded fallback: list `<dom>/manifests/` and fetch only the newest
        // `MAX_MANIFEST_FALLBACK_SCAN` manifests + their companion snapshots.
        if !fast_path_ok {
            let manifests_prefix = format!("{dom_str}/manifests/");
            let listed_entries = list_all_paginated(store, &manifests_prefix).await?;
            let mut ranked: Vec<(u64, u64, String)> = listed_entries
                .into_iter()
                .filter_map(|e| match CatalogKey::parse(&e.key) {
                    Ok(CatalogKey::Manifest {
                        domain: d,
                        epoch,
                        seq,
                    }) if d == *domain => Some((epoch, seq, e.key)),
                    _ => None,
                })
                .collect();
            ranked.sort_by_key(|a| std::cmp::Reverse((a.0, a.1)));
            ranked.truncate(MAX_MANIFEST_FALLBACK_SCAN);

            for (epoch, seq, mkey) in ranked {
                if let Some(res) = backend.get(&mkey).await?
                    && let Ok(manifest) = Manifest::decode(&res.value)
                {
                    delta.non_empty_domains.insert(domain.clone());
                    hotcache_candidates.insert(manifest.hotcache_hash);
                    let snap_tuple = (domain.clone(), epoch, seq);
                    if !delta.snapshots.contains_key(&snap_tuple)
                        && let Ok(skey) = (CatalogKey::Snapshot {
                            domain: domain.clone(),
                            epoch,
                            seq,
                        })
                        .render()
                        && let Some(sres) = backend.get(&skey).await?
                        && let Ok(snap) = Snapshot::decode(&sres.value)
                    {
                        delta.snapshots.insert(snap_tuple, snap);
                    }
                    delta
                        .manifests_listed
                        .entry(domain.clone())
                        .or_default()
                        .push((mkey.into_bytes(), manifest));
                }
            }
        }

        // Fetch Hotcache + any missing external shards ONLY for changed `hotcache_hash`.
        let known_hc = known.hotcache_digests.get(domain).copied();
        for hc_digest in hotcache_candidates {
            if known_hc == Some(hc_digest) {
                continue;
            }
            if let Ok(hc_key) = (CatalogKey::Hotcache {
                domain: domain.clone(),
                digest: hc_digest,
            })
            .render()
                && let Some(res) = backend.get(&hc_key).await?
                && let Ok(hc) = Hotcache::decode(&res.value)
            {
                for meta in &hc.shards {
                    let shard_key_tuple = (domain.clone(), meta.node_id);
                    if !delta.shards.contains_key(&shard_key_tuple)
                        && let Ok(sk) = (CatalogKey::HotcacheShard {
                            domain: domain.clone(),
                            node_id: meta.node_id,
                        })
                        .render()
                        && let Some(sres) = backend.get(&sk).await?
                        && let Ok(records) = decode_shard(&sres.value)
                    {
                        delta.shards.insert(shard_key_tuple, records);
                    }
                }
                delta.hotcaches.insert((domain.clone(), hc_digest), hc);
            }
        }
    }

    Ok(delta)
}

/// Applies metadata `delta` into `state` and bounded LRU caches without
/// touching the replay cache, preserving any locally persisted writes newer
/// than `start_write_epoch`.
#[allow(clippy::too_many_arguments)]
pub(super) fn merge_store_delta(
    state: &mut TerranedState,
    pack_cache: &mut PackLruCache,
    object_cache: &mut ByteBudgetLru<(Domain, terrane_core::base::Kind, Digest), Bytes>,
    object_index: &mut ObjectIndex,
    verified_wal_cache: &mut LruCache<VerifiedWalKey, VerifiedWalSlot>,
    config: &TerranedConfig,
    delta: ScannedStoreDelta,
    start_write_epoch: u64,
    now: u64,
) {
    let catalog_id = config.catalog_id();

    let mut dirty_domains: BTreeSet<Domain> = BTreeSet::new();
    for domain in &delta.scanned_domains {
        if state.known_domains.contains(domain) || delta.non_empty_domains.contains(domain) {
            dirty_domains.insert(domain.clone());
            state.known_domains.insert(domain.clone());
        }
    }

    let mut shelves: BTreeMap<Domain, GatewayShelf> = dirty_domains
        .iter()
        .map(|domain| {
            let shelf = state.gateway.store.shelf(domain);
            (domain.clone(), shelf)
        })
        .collect();

    // Collect surviving pack store keys across scanned domains.
    let mut live_pack_store_keys: BTreeSet<String> = BTreeSet::new();
    for (store_key, _) in delta.live_main_packs.values() {
        live_pack_store_keys.insert(store_key.clone());
    }
    for (store_key, _) in delta.live_wal_packs.values() {
        live_pack_store_keys.insert(store_key.clone());
    }

    let scanned_domains = &delta.scanned_domains;

    // Evict packs removed by GC ONLY within `scanned_domains`, keeping any
    // locally persisted writes newer than `start_write_epoch`.
    {
        let local_pack_keys = &state.local_added_pack_keys;
        state.pack_locations.retain(|(dom, _), keys| {
            if !scanned_domains.contains(dom) {
                return true;
            }
            keys.retain(|store_key, _| {
                live_pack_store_keys.contains(store_key)
                    || local_pack_keys
                        .get(store_key)
                        .is_some_and(|&ep| ep > start_write_epoch)
            });
            !keys.is_empty()
        });
    }

    // Register all newly discovered or still-live pack locations from `ListEntry.size`.
    for ((domain, id, _nonce), (store_key, len)) in &delta.live_main_packs {
        state.insert_pack_location(domain.clone(), *id, store_key.clone(), *len);
    }
    for ((domain, _writer, id, _nonce), (store_key, len)) in &delta.live_wal_packs {
        state.insert_pack_location(domain.clone(), *id, store_key.clone(), *len);
    }

    let local_packs = &state.local_added_packs;
    let local_wal_packs = &state.local_added_wal_packs;
    let local_wals = &state.local_added_wals;
    let live_locations = &state.pack_locations;
    pack_cache.retain(|k| live_locations.contains_key(k));

    let mut evicted_object_ids: Vec<Digest> = Vec::new();
    let mut domains_needing_obj_rebuild: BTreeSet<Domain> = BTreeSet::new();

    for (domain, shelf) in &mut shelves {
        let prev_pack_len = shelf.packs.len();
        shelf.packs.retain(|((pack_id, nonce), idx)| {
            let keep = delta
                .live_main_packs
                .contains_key(&(domain.clone(), *pack_id, *nonce))
                || local_packs
                    .get(&(domain.clone(), *pack_id))
                    .is_some_and(|&ep| ep > start_write_epoch);
            if !keep {
                for row in &idx.rows {
                    evicted_object_ids.push(row.id);
                }
            }
            keep
        });
        let prev_wal_pack_len = shelf.wal_packs.len();
        shelf.wal_packs.retain(|((writer, pack_id, nonce), idx)| {
            let keep = delta.live_wal_packs.contains_key(&(
                domain.clone(),
                writer.clone(),
                *pack_id,
                *nonce,
            )) || local_wal_packs
                .get(&(domain.clone(), writer.clone(), *pack_id))
                .is_some_and(|&ep| ep > start_write_epoch);
            if !keep {
                for row in &idx.rows {
                    evicted_object_ids.push(row.id);
                }
            }
            keep
        });
        if shelf.packs.len() != prev_pack_len || shelf.wal_packs.len() != prev_wal_pack_len {
            domains_needing_obj_rebuild.insert(domain.clone());
        }

        for (writer, objs) in &mut shelf.catalog.wals {
            objs.retain(|o| {
                let key = (domain.clone(), writer.clone(), o.key_seq);
                delta.live_wals.contains(&key)
                    || local_wals
                        .get(&key)
                        .is_some_and(|&ep| ep > start_write_epoch)
            });
        }
        shelf.catalog.wals.retain(|(_, objs)| !objs.is_empty());
    }

    // Evict removed WAL slots from `verified_wal_cache`.
    let doomed_wal_keys: Vec<VerifiedWalKey> = verified_wal_cache
        .iter()
        .filter_map(|(k, _)| {
            if !scanned_domains.contains(&k.0) {
                return None;
            }
            let key = (k.0.clone(), k.1.clone(), k.2);
            let live = delta.live_wals.contains(&key)
                || local_wals
                    .get(&key)
                    .is_some_and(|&ep| ep > start_write_epoch);
            if live { None } else { Some(k.clone()) }
        })
        .collect();
    for k in doomed_wal_keys {
        let _ = verified_wal_cache.pop(&k);
    }

    for (domain, id, nonce, index) in delta.new_indexes {
        let shelf = shelves.entry(domain.clone()).or_default();
        if !shelf
            .packs
            .iter()
            .any(|((pid, n), _)| *pid == id && *n == nonce)
        {
            shelf.packs.push(((id, nonce), index));
            domains_needing_obj_rebuild.insert(domain);
        }
    }

    for (domain, writer, id, nonce, index) in delta.new_wal_indexes {
        let shelf = shelves.entry(domain.clone()).or_default();
        if !shelf
            .wal_packs
            .iter()
            .any(|((w, pid, n), _)| w == &writer && *pid == id && *n == nonce)
        {
            shelf.wal_packs.push(((writer, id, nonce), index));
            domains_needing_obj_rebuild.insert(domain);
        }
    }

    for (domain, shelf) in &mut shelves {
        let next_tombstones = delta
            .scanned_tombstones
            .get(domain)
            .cloned()
            .unwrap_or_default();
        let next_wal_tombstones = delta
            .scanned_wal_tombstones
            .get(domain)
            .cloned()
            .unwrap_or_default();
        if shelf.tombstones != next_tombstones || shelf.wal_tombstones != next_wal_tombstones {
            shelf.tombstones = next_tombstones;
            shelf.wal_tombstones = next_wal_tombstones;
            domains_needing_obj_rebuild.insert(domain.clone());
        }
    }

    for ((domain, writer), objs) in delta.new_wals {
        let shelf = shelves.entry(domain).or_default();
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
                writer_entry.push(obj);
            }
        }
        writer_entry.sort_by_key(|o| o.key_seq);
    }

    // Merge endorsements and recalls (monotone union so concurrent local writes survive).
    for (domain, mut listed_ends) in delta.endorsements {
        let shelf = shelves.entry(domain).or_default();
        for end in listed_ends.drain(..) {
            if !shelf.catalog.endorsements.contains(&end) {
                shelf.catalog.endorsements.push(end);
            }
        }
    }
    for (domain, listed_recalls) in delta.domain_recalls {
        let shelf = shelves.entry(domain).or_default();
        for r in listed_recalls {
            if !shelf.catalog.recalls.entries.contains(&r) {
                shelf.catalog.recalls.entries.push(r);
            }
        }
    }
    if delta.include_global_recalls {
        for r in delta.global_recalls {
            if !state.global_recalls.entries.contains(&r) {
                state.global_recalls.entries.push(r);
            }
        }
    }

    // Resolve latest L1 manifest, snapshot, timestamp, hotcache, and L1 records.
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

            let already_verified = shelf.catalog.manifest.as_ref() == Some(&latest)
                && shelf.catalog.verified_hotcache.as_ref().is_some_and(|vhc| {
                    vhc.manifest_tree_root() == latest.tree_root
                        && vhc.manifest_hotcache_hash() == latest.hotcache_hash
                });
            if already_verified {
                shelf.catalog.snapshot = next_snap;
                shelf.catalog.timestamp = next_ts;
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
                }
            }
        }
        shelf.catalog.cache_fresh = true;
    }

    if delta.include_global_recalls {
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
    }

    for (domain, shelf) in shelves {
        state.gateway.store.insert_shelf(domain, shelf);
    }

    for domain in &domains_needing_obj_rebuild {
        state.rebuild_domain_live_objects(domain);
    }

    // Evict GC'd objects from `object_index` and `object_cache` (preventing leaks).
    if !evicted_object_ids.is_empty() {
        for id in &evicted_object_ids {
            let still_live = state.live_object_ids.values().any(|set| set.contains(id));
            if !still_live {
                object_index.remove(id);
            }
        }
        if !domains_needing_obj_rebuild.is_empty() {
            // Clear decoded-object cache entries whose objects were removed by GC.
            let budget = object_cache.max_bytes();
            let _ = NonZeroUsize::new(budget);
            object_cache.clear();
        }
    }

    state.store_refresh_epoch = state.store_refresh_epoch.saturating_add(1);
}

fn snapshot_known_keys(state: &TerranedState, domains: &[Domain]) -> KnownStoreKeys {
    let mut known = KnownStoreKeys {
        start_write_epoch: state.local_write_epoch,
        ..KnownStoreKeys::default()
    };
    for domain in domains {
        if let Some(shelf) = state.gateway.store.get_shelf(domain) {
            for ((pack_id, nonce), idx) in &shelf.packs {
                known
                    .indexes
                    .insert((domain.clone(), *pack_id, *nonce), pack_size_of(idx));
            }
            for ((writer, pack_id, nonce), idx) in &shelf.wal_packs {
                known.wal_indexes.insert(
                    (domain.clone(), writer.clone(), *pack_id, *nonce),
                    pack_size_of(idx),
                );
            }
            for (writer, objs) in &shelf.catalog.wals {
                for obj in objs {
                    known
                        .wals
                        .insert((domain.clone(), writer.clone(), obj.key_seq));
                }
            }
            if let Some(m) = &shelf.catalog.manifest
                && shelf.catalog.verified_hotcache.is_some()
            {
                known
                    .hotcache_digests
                    .insert(domain.clone(), m.hotcache_hash);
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
}

impl TerranedService {
    /// Lazily loads metadata for a single previously unseen [`Domain::Private`]
    /// on first authorized access after restart.
    ///
    /// Inserts a shelf into `state.gateway.store` ONLY if persisted objects
    /// actually exist in the backing store (preserving H8 DoS protection against
    /// arbitrary empty private tenant probes).
    pub(crate) async fn ensure_domain_loaded(&self, domain: &Domain) -> Result<(), TerranedError> {
        {
            let state = self.inner.state.read().await;
            if state.known_domains.contains(domain)
                || state.gateway.store.get_shelf(domain).is_some()
            {
                return Ok(());
            }
        }
        let _refresh_guard = self.inner.refresh_mutex.lock().await;
        let known = {
            let state = self.inner.state.read().await;
            if state.known_domains.contains(domain)
                || state.gateway.store.get_shelf(domain).is_some()
            {
                return Ok(());
            }
            snapshot_known_keys(&state, std::slice::from_ref(domain))
        };

        let delta = scan_store_delta_inner(
            &self.inner.store,
            std::slice::from_ref(domain),
            &known,
            false,
        )
        .await?;
        if delta.non_empty_domains.is_empty() {
            return Ok(());
        }

        let now = self.inner.clock.realtime_secs();
        let mut state_guard = self.inner.state.write().await;
        let mut pack_cache = self
            .inner
            .pack_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut object_cache = self
            .inner
            .object_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut object_index = self
            .inner
            .object_index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut verified_wal_cache = self
            .inner
            .verified_wal_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        merge_store_delta(
            &mut state_guard,
            &mut pack_cache,
            &mut object_cache,
            &mut object_index,
            &mut verified_wal_cache,
            &self.inner.config,
            delta,
            known.start_write_epoch,
            now,
        );
        self.inner.metrics.sync_public_gauges(&state_guard);
        self.inner
            .metrics
            .set_pack_cache_bytes(pack_cache.total_bytes());
        Ok(())
    }

    /// Rescans known domains in the backing [`TypedStore`] for newly created
    /// pack indexes, tombstones, L0 WAL segments, L1 manifests/snapshots/
    /// timestamps/hotcaches/shards, endorsements, and global + domain recalls
    /// without eagerly downloading raw `.pack` payloads or discarding
    /// replay-cache entries.
    ///
    /// # Errors
    ///
    /// Returns [`TerranedError::Store`] if listing or reading metadata objects
    /// from the backing store fails.
    pub async fn refresh_from_store(&self) -> Result<(), TerranedError> {
        let _refresh_guard = self.inner.refresh_mutex.lock().await;
        let (domains, known) = {
            let state = self.inner.state.read().await;
            let domains: Vec<Domain> = state.known_domains.iter().cloned().collect();
            let known = snapshot_known_keys(&state, &domains);
            (domains, known)
        };

        let delta = match scan_store_delta(&self.inner.store, &domains, &known).await {
            Ok(delta) => delta,
            Err(err) => {
                self.inner.metrics.inc_store_refresh_error();
                tracing::warn!(error = %err, "store refresh scan failed");
                return Err(err);
            }
        };

        let now = self.inner.clock.realtime_secs();
        let mut state_guard = self.inner.state.write().await;
        let mut pack_cache = self
            .inner
            .pack_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut object_cache = self
            .inner
            .object_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut object_index = self
            .inner
            .object_index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut verified_wal_cache = self
            .inner
            .verified_wal_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        merge_store_delta(
            &mut state_guard,
            &mut pack_cache,
            &mut object_cache,
            &mut object_index,
            &mut verified_wal_cache,
            &self.inner.config,
            delta,
            known.start_write_epoch,
            now,
        );
        self.inner.metrics.sync_public_gauges(&state_guard);
        self.inner
            .metrics
            .set_pack_cache_bytes(pack_cache.total_bytes());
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
    use terrane_core::base::Kind;
    use terrane_core::ident::object_id;
    use terrane_format::records::StoreRecord;
    use terrane_pack::{HardenedZstdCodec, PackVerifier, encode_index};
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
        // Zero-hydration check: refresh must NOT have downloaded `.pack` bytes into `pack_cache`!
        assert_eq!(
            svc.pack_cache_bytes(),
            0,
            "refresh_from_store must not eagerly download raw .pack bytes into RAM"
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
