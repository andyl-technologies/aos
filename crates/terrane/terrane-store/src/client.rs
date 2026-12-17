//! Demand-driven catalog resolution ([`CatalogClient`]), bounded byte-budgeted
//! LRU caches ([`ByteBudgetLru`]), and ranged verified pack reading
//! ([`DemandPackReader`]).
//!
//! Designed so CLI tools, gateways, and host caches never call
//! `list_prefix("")` and never eagerly download entire packs:
//!
//! - [`CatalogClient::resolve_domain`] resolves the latest L1 [`Manifest`],
//!   signed [`Snapshot`], and short-TTL [`Timestamp`] via the `_latest` fast
//!   path (falling back to paginated `list_prefix_page`), loads global +
//!   domain recalls fail-closed, and scans only uncompacted L0 WAL segments.
//! - [`CatalogClient::get_record`] and [`CatalogClient::prefix_scan`] fetch
//!   only the Hotcache leaf shards matching the requested key/prefix, verifying
//!   shard digests and caching them in a byte-budgeted LRU.
//! - [`CatalogClient::locate_object`] resolves `(kind, id)` via live WAL `.idx`
//!   files and demand-fetched `pack-dir` Prolly shards.
//! - [`DemandPackReader::get_object`] and [`DemandPackReader::read_content_stream`]
//!   fetch exact pack frame byte ranges, decompress with [`HardenedZstdCodec`],
//!   verify `object_id(kind, &payload) == id`, and stream chunked files with
//!   bounded `O(1 chunk)` memory.

use std::collections::{BTreeMap, BTreeSet};
use std::hash::Hash;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures_util::stream;
use lru::LruCache;
use terrane_authz::Ed25519TokenScheme;
use terrane_catalog::hotcache::{Hotcache, bloom_test, hotcache_digest, shard_overlaps_prefix};
use terrane_catalog::multimap::{
    Manifest, Record, composite_key, decode_shard, manifest_hash, merge_records, normalize_records,
    record_of_attributed, resolve_latest_manifest_keyed, shard_digest,
};
use terrane_catalog::pack_dir::{
    PackDirShard, PackLocation, decode_pack_dir_index, decode_pack_dir_shard,
    pack_dir_shard_digest, pack_dir_tree_root,
};
use terrane_catalog::provenance::{
    QuorumPolicy, RouterEnv, Selector, Variant, select_from_tiers, sort_tiers_desc,
    variant_of_record,
};
use terrane_catalog::recall::{
    RecallEntry, RecallSet, Snapshot, Timestamp, canonicalize_recalls, effective_recalls,
};
use terrane_catalog::wal::{
    Budget, OverlayResult, PulledSegment, PulledSlot, WalSegment, merkle_root, scan_writer_slots,
    segment_preimage, validate_segment,
};
use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::chunker::ChunkerProfile;
use terrane_core::content::{CborManifestCodec, ManifestCodec as _};
use terrane_core::ident::{hex_encode, object_id};
use terrane_format::commit::{Ed25519StrictScheme, SignatureScheme as _};
use terrane_format::domain::Domain;
use terrane_format::keys::{CatalogKey, NONCE_BYTES, StoreKey};
use terrane_format::records::StoreRecord;
use terrane_format::wal_keys::WalKey;
use terrane_pack::{
    FRAME_HEADER_SIZE, HardenedZstdCodec, PackCodec, PackIndex, ZstdCodec as _, decode_index,
    extract_frame, max_decompressed,
};

use crate::backend::{ByteStream, ObjectStore};
use crate::error::StoreError;

/// Default byte budget for cached verified Hotcache leaf shards (16 MiB).
pub const DEFAULT_HOTCACHE_SHARD_CACHE_BYTES: usize = 16 * 1024 * 1024;

/// Default byte budget for cached verified `pack-dir` shards (16 MiB).
pub const DEFAULT_PACK_DIR_SHARD_CACHE_BYTES: usize = 16 * 1024 * 1024;

/// Default byte budget for cached verified `.idx` pack indexes (16 MiB).
pub const DEFAULT_INDEX_CACHE_BYTES: usize = 16 * 1024 * 1024;

/// Default byte budget for cached verified raw pack byte ranges (32 MiB).
pub const DEFAULT_PACK_RANGE_CACHE_BYTES: usize = 32 * 1024 * 1024;

/// Default byte budget for cached verified decoded objects (32 MiB).
pub const DEFAULT_OBJECT_CACHE_BYTES: usize = 32 * 1024 * 1024;

/// Page size used for bounded `list_prefix_page` calls inside [`CatalogClient`].
const LIST_PAGE_SIZE: usize = 512;

/// Bounded byte-budgeted LRU cache evicting least-recently-used entries
/// whenever inserting a new entry would exceed `max_bytes`.
#[derive(Debug)]
pub struct ByteBudgetLru<K: Eq + Hash, V> {
    inner: LruCache<K, (V, usize)>,
    current_bytes: usize,
    max_bytes: usize,
}

impl<K: Eq + Hash, V> ByteBudgetLru<K, V> {
    /// Creates an empty byte-budgeted LRU cache capped at `max_bytes`.
    #[must_use]
    pub fn new(max_bytes: usize) -> Self {
        let cap =
            NonZeroUsize::new((max_bytes / 64).clamp(16, 65_536)).unwrap_or(NonZeroUsize::MIN);
        Self {
            inner: LruCache::new(cap),
            current_bytes: 0,
            max_bytes,
        }
    }

    /// Returns a cloned value for `key` if cached, promoting it to MRU.
    pub fn get_cloned(&mut self, key: &K) -> Option<V>
    where
        V: Clone,
    {
        self.inner.get(key).map(|(v, _)| v.clone())
    }

    /// Inserts `(key, value)` accounting `byte_cost` bytes, evicting LRU
    /// entries until `current_bytes + byte_cost <= max_bytes`.
    ///
    /// Entries larger than `max_bytes` are not cached (returning without
    /// evicting existing working set).
    pub fn insert(&mut self, key: K, value: V, byte_cost: usize) {
        let cost = byte_cost.max(1);
        if self.max_bytes == 0 || cost > self.max_bytes {
            return;
        }
        if let Some((_, old_cost)) = self.inner.pop(&key) {
            self.current_bytes = self.current_bytes.saturating_sub(old_cost);
        }
        while self.current_bytes.saturating_add(cost) > self.max_bytes {
            let Some((_, (_, evicted_cost))) = self.inner.pop_lru() else {
                break;
            };
            self.current_bytes = self.current_bytes.saturating_sub(evicted_cost);
        }
        if let Some((_, (_, displaced_cost))) = self.inner.push(key, (value, cost)) {
            self.current_bytes = self.current_bytes.saturating_sub(displaced_cost);
        }
        self.current_bytes = self.current_bytes.saturating_add(cost);
    }

    /// Returns the total byte weight currently resident in the cache.
    #[must_use]
    pub const fn current_bytes(&self) -> usize {
        self.current_bytes
    }

    /// Returns the configured maximum byte budget for the cache.
    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Removes all cached entries and resets the resident byte counter to zero.
    pub fn clear(&mut self) {
        self.inner.clear();
        self.current_bytes = 0;
    }

    /// Returns the number of cached entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns whether the cache is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

/// Configuration for [`CatalogClient`] trust roots and bounded LRU caches.
#[derive(Debug, Clone)]
pub struct CatalogClientConfig {
    /// Trusted 32-byte Ed25519 token issuer public keys for validating WAL segments.
    pub issuer_keys: Vec<Vec<u8>>,
    /// Trusted 32-byte Ed25519 Snapshot authority public keys (verified when non-empty).
    pub snapshot_keys: Vec<Vec<u8>>,
    /// Trusted 32-byte Ed25519 Timestamp authority public keys (verified when non-empty).
    pub ts_keys: Vec<Vec<u8>>,
    /// Positive endorsement quorum policies evaluated during selection.
    pub policies: Vec<QuorumPolicy>,
    /// WAL segment validation budget.
    pub wal_budget: Budget,
    /// Byte budget for cached verified Hotcache leaf shards.
    pub hotcache_shard_cache_bytes: usize,
    /// Byte budget for cached verified `pack-dir` Prolly shards.
    pub pack_dir_shard_cache_bytes: usize,
    /// Byte budget for cached verified `.idx` pack indexes.
    pub index_cache_bytes: usize,
    /// Byte budget for cached verified pack byte ranges.
    pub pack_range_cache_bytes: usize,
}

impl Default for CatalogClientConfig {
    fn default() -> Self {
        Self {
            issuer_keys: Vec::new(),
            snapshot_keys: Vec::new(),
            ts_keys: Vec::new(),
            policies: Vec::new(),
            wal_budget: Budget::standard(),
            hotcache_shard_cache_bytes: DEFAULT_HOTCACHE_SHARD_CACHE_BYTES,
            pack_dir_shard_cache_bytes: DEFAULT_PACK_DIR_SHARD_CACHE_BYTES,
            index_cache_bytes: DEFAULT_INDEX_CACHE_BYTES,
            pack_range_cache_bytes: DEFAULT_PACK_RANGE_CACHE_BYTES,
        }
    }
}

/// Resolved pack location and frame bounds for one verified content-addressed object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocatedObject {
    /// Canonical object-store key of the pack containing the object frame.
    pub pack_key: String,
    /// Byte offset of the 38-byte frame header within the pack.
    pub offset: u64,
    /// Byte length of the stored payload (total frame length is `38 + length`).
    pub length: u64,
    /// Wire codec of the stored frame payload (`Raw` or `Zstd`).
    pub codec: PackCodec,
    /// Storable object kind.
    pub kind: Kind,
    /// Object identifier.
    pub id: Digest,
}

/// Resolved per-domain catalog state combining verified L1 metadata, active
/// recalls, and uncompacted L0 WAL overlay records.
#[derive(Debug, Clone)]
pub struct ResolvedDomainCatalog {
    /// 16-byte catalog identity from `STORE` (empty if `STORE` is absent).
    pub catalog_id: Vec<u8>,
    /// Domain that was resolved.
    pub domain: Domain,
    /// Verified L1 manifest (if the domain has been compacted at least once).
    pub manifest: Option<Manifest>,
    /// Verified signed Snapshot matching `manifest`, when present.
    pub snapshot: Option<Snapshot>,
    /// Verified signed short-TTL Timestamp, when present.
    pub timestamp: Option<Timestamp>,
    /// Verified Hotcache directory matching `manifest.hotcache_hash`, when present.
    pub hotcache: Option<Hotcache>,
    /// Normalized uncompacted L0 WAL records overlaid above `manifest.watermarks`.
    pub wal_records: Vec<Record>,
    /// Live writer-scoped WAL delta packs referenced by validated uncompacted WAL segments.
    pub wal_delta_packs: Vec<(Vec<u8>, Digest, [u8; NONCE_BYTES])>,
    /// Effective merged global + domain recalls (loaded fail-closed).
    pub recalls: RecallSet,
    /// Observed store clock timestamp.
    pub store_now: u64,
}

/// Demand-driven catalog client backed by any [`ObjectStore`].
pub struct CatalogClient<B> {
    store: Arc<B>,
    config: CatalogClientConfig,
    hotcache_shards: Mutex<ByteBudgetLru<(Domain, Digest), Vec<Record>>>,
    pack_dir_shards: Mutex<ByteBudgetLru<(Domain, Digest), PackDirShard>>,
    indexes: Mutex<ByteBudgetLru<String, PackIndex>>,
    pack_ranges: Mutex<ByteBudgetLru<(String, u64, u64), Bytes>>,
}

impl<B> std::fmt::Debug for CatalogClient<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CatalogClient")
            .field("issuer_keys_count", &self.config.issuer_keys.len())
            .field("snapshot_keys_count", &self.config.snapshot_keys.len())
            .field("ts_keys_count", &self.config.ts_keys.len())
            .finish()
    }
}

impl<B: ObjectStore> CatalogClient<B> {
    /// Constructs a new demand-driven [`CatalogClient`] over `store`.
    #[must_use]
    pub fn new(store: Arc<B>, config: CatalogClientConfig) -> Self {
        let hotcache_shards = Mutex::new(ByteBudgetLru::new(config.hotcache_shard_cache_bytes));
        let pack_dir_shards = Mutex::new(ByteBudgetLru::new(config.pack_dir_shard_cache_bytes));
        let indexes = Mutex::new(ByteBudgetLru::new(config.index_cache_bytes));
        let pack_ranges = Mutex::new(ByteBudgetLru::new(config.pack_range_cache_bytes));
        Self {
            store,
            config,
            hotcache_shards,
            pack_dir_shards,
            indexes,
            pack_ranges,
        }
    }

    /// Returns a shared handle to the underlying object store.
    #[must_use]
    pub fn store(&self) -> Arc<B> {
        Arc::clone(&self.store)
    }

    /// Returns the client configuration.
    #[must_use]
    pub const fn config(&self) -> &CatalogClientConfig {
        &self.config
    }

    async fn list_all_paginated(
        &self,
        prefix: &str,
    ) -> Result<Vec<crate::model::ListEntry>, StoreError> {
        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let page = self
                .store
                .list_prefix_page(prefix, cursor.as_deref(), LIST_PAGE_SIZE)
                .await?;
            all.extend(page.entries);
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        Ok(all)
    }

    async fn load_recalls_for_domain(&self, domain: &Domain) -> Result<RecallSet, StoreError> {
        let dom_str = domain.render()?;
        let global_prefix = "provenance/recalls/";
        let domain_prefix = format!("{dom_str}/provenance/recalls/");

        let (global_entries, domain_entries) = tokio::try_join!(
            self.list_all_paginated(global_prefix),
            self.list_all_paginated(&domain_prefix),
        )?;

        let mut entries: Vec<RecallEntry> = Vec::new();
        for list_entry in global_entries.into_iter().chain(domain_entries) {
            let Some(got) = self.store.get(&list_entry.key).await? else {
                continue;
            };
            // Fail closed on any corrupt recall object rather than silently ignoring it.
            let recall = RecallEntry::decode(&got.value)?;
            entries.push(recall);
        }

        Ok(RecallSet {
            entries: canonicalize_recalls(&entries),
        })
    }

    fn verify_snapshot(
        &self,
        snap: &Snapshot,
        manifest: &Manifest,
        catalog_id: &[u8],
    ) -> Result<(), StoreError> {
        let expected_mh = manifest_hash(manifest)?;
        if !snap.is_well_formed()
            || snap.manifest_hash != expected_mh
            || snap.manifest_seq != manifest.seq
            || snap.domain != manifest.domain
            || snap.catalog_root != manifest.tree_root
            || snap.recall_root != snap.recalls.root()
            || (!catalog_id.is_empty() && snap.catalog_id != catalog_id)
        {
            return Err(StoreError::InvalidResponse {
                message: "Snapshot does not match companion L1 Manifest".to_owned(),
            });
        }
        if !self.config.snapshot_keys.is_empty() {
            let sig_scheme = Ed25519StrictScheme;
            let preimage = snap.preimage()?;
            let trusted_signer = self.config.snapshot_keys.iter().any(|k| k == &snap.signer);
            if !trusted_signer || !sig_scheme.verify(&snap.signer, &preimage, &snap.signature) {
                return Err(StoreError::InvalidResponse {
                    message: "Snapshot Ed25519 signature verification failed".to_owned(),
                });
            }
        }
        Ok(())
    }

    fn verify_timestamp(
        &self,
        ts: &Timestamp,
        snap: Option<&Snapshot>,
        catalog_id: &[u8],
    ) -> Result<(), StoreError> {
        if !ts.is_well_formed() || (!catalog_id.is_empty() && ts.catalog_id != catalog_id) {
            return Err(StoreError::InvalidResponse {
                message: "Timestamp is malformed or does not match STORE catalog_id".to_owned(),
            });
        }
        if !self.config.ts_keys.is_empty() {
            let sig_scheme = Ed25519StrictScheme;
            let preimage = ts.preimage()?;
            let trusted_signer = self.config.ts_keys.iter().any(|k| k == &ts.signer);
            if !trusted_signer || !sig_scheme.verify(&ts.signer, &preimage, &ts.signature) {
                return Err(StoreError::InvalidResponse {
                    message: "Timestamp Ed25519 signature verification failed".to_owned(),
                });
            }
        }
        if let Some(s) = snap {
            let snap_digest = s.digest()?;
            if ts.snapshot_seq == s.manifest_seq && ts.snapshot_hash != snap_digest {
                return Err(StoreError::InvalidResponse {
                    message: "Timestamp snapshot_hash disagrees with Snapshot digest".to_owned(),
                });
            }
        }
        Ok(())
    }

    /// Resolves the latest verified L1 manifest, Snapshot, Timestamp, Hotcache,
    /// global + domain recalls, and incremental uncompacted L0 WAL overlay for
    /// `domain` without ever listing the bucket root or downloading full packs.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on store I/O failure, corrupt recalls, or invalid
    /// Snapshot/Timestamp/Hotcache verification.
    pub async fn resolve_domain(
        &self,
        domain: &Domain,
    ) -> Result<ResolvedDomainCatalog, StoreError> {
        let mut store_now: u64 = 0;

        // Read optional STORE catalog_id for WAL validation.
        let catalog_id = match self.store.get(&StoreKey::Store.render()?).await? {
            Some(got) => {
                store_now = store_now.max(got.store_now);
                StoreRecord::decode(&got.value)?.catalog_id().to_vec()
            }
            None => Vec::new(),
        };

        // 1. Fetch optional signed Timestamp.
        let ts_key = (CatalogKey::Timestamp {
            domain: domain.clone(),
        })
        .render()?;
        let timestamp = match self.store.get(&ts_key).await? {
            Some(got) => {
                store_now = store_now.max(got.store_now);
                let ts = Timestamp::decode(&got.value)?;
                self.verify_timestamp(&ts, None, &catalog_id)?;
                Some(ts)
            }
            None => None,
        };

        // 2. Fast path: fetch `_latest` hint + companion Snapshot and validate
        //    against Timestamp & `snapshot_keys`. Fall back to bounded
        //    paginated manifest listing if `_latest` is absent or stale.
        let latest_key = (CatalogKey::ManifestLatest {
            domain: domain.clone(),
        })
        .render()?;
        let mut resolved_manifest: Option<Manifest> = None;
        let mut resolved_snapshot: Option<Snapshot> = None;

        if let Some(got_latest) = self.store.get(&latest_key).await? {
            store_now = store_now.max(got_latest.store_now);
            if let Ok(manifest) = Manifest::decode(&got_latest.value)
                && manifest.domain == *domain
                && manifest.is_well_formed()
            {
                let stale_vs_ts = timestamp
                    .as_ref()
                    .is_some_and(|ts| ts.snapshot_seq > manifest.seq);
                if !stale_vs_ts {
                    let snap_key = (CatalogKey::Snapshot {
                        domain: domain.clone(),
                        epoch: manifest.compactor_epoch,
                        seq: manifest.seq,
                    })
                    .render()?;
                    if let Some(got_snap) = self.store.get(&snap_key).await? {
                        store_now = store_now.max(got_snap.store_now);
                        let snap = Snapshot::decode(&got_snap.value)?;
                        self.verify_snapshot(&snap, &manifest, &catalog_id)?;
                        if let Some(ref ts) = timestamp {
                            self.verify_timestamp(ts, Some(&snap), &catalog_id)?;
                        }
                        resolved_manifest = Some(manifest);
                        resolved_snapshot = Some(snap);
                    } else if self.config.snapshot_keys.is_empty() {
                        resolved_manifest = Some(manifest);
                    }
                }
            }
        }

        if resolved_manifest.is_none() {
            let dom_str = domain.render()?;
            let manifest_prefix = format!("{dom_str}/manifests/");
            let snapshot_prefix = format!("{dom_str}/provenance/snapshots/");
            let (manifest_list, snapshot_list) = tokio::try_join!(
                self.list_all_paginated(&manifest_prefix),
                self.list_all_paginated(&snapshot_prefix),
            )?;

            let mut snap_slots: BTreeSet<(u64, u64)> = BTreeSet::new();
            for e in snapshot_list {
                if let Ok(CatalogKey::Snapshot {
                    domain: d,
                    epoch,
                    seq,
                }) = CatalogKey::parse(&e.key)
                    && d == *domain
                {
                    snap_slots.insert((epoch, seq));
                }
            }

            let mut listed: Vec<(Vec<u8>, Manifest)> = Vec::new();
            for e in manifest_list {
                if let Ok(CatalogKey::Manifest {
                    domain: d,
                    epoch,
                    seq,
                }) = CatalogKey::parse(&e.key)
                    && d == *domain
                    && let Some(got) = self.store.get(&e.key).await?
                {
                    store_now = store_now.max(got.store_now);
                    if let Ok(m) = Manifest::decode(&got.value)
                        && m.is_well_formed()
                        && (self.config.snapshot_keys.is_empty()
                            || snap_slots.contains(&(epoch, seq)))
                    {
                        listed.push((e.key.into_bytes(), m));
                    }
                }
            }

            let expected_cid = if !catalog_id.is_empty() {
                catalog_id.as_slice()
            } else {
                listed
                    .first()
                    .map_or(&[][..], |(_, m)| m.catalog_id.as_slice())
            };
            let snap_keys_required = !self.config.snapshot_keys.is_empty();
            if let Some(best) = resolve_latest_manifest_keyed(
                expected_cid,
                domain,
                |m| !snap_keys_required || snap_slots.contains(&(m.compactor_epoch, m.seq)),
                None,
                &listed,
            ) {
                let snap_key = (CatalogKey::Snapshot {
                    domain: domain.clone(),
                    epoch: best.compactor_epoch,
                    seq: best.seq,
                })
                .render()?;
                if let Some(got_snap) = self.store.get(&snap_key).await? {
                    store_now = store_now.max(got_snap.store_now);
                    let snap = Snapshot::decode(&got_snap.value)?;
                    self.verify_snapshot(&snap, &best, &catalog_id)?;
                    if let Some(ref ts) = timestamp {
                        self.verify_timestamp(ts, Some(&snap), &catalog_id)?;
                    }
                    resolved_snapshot = Some(snap);
                } else if !self.config.snapshot_keys.is_empty() {
                    return Err(StoreError::InvalidResponse {
                        message: "latest manifest missing required signed Snapshot".to_owned(),
                    });
                }
                resolved_manifest = Some(best);
            }
        }

        // 3. Load and verify companion Hotcache when manifest is present.
        let hotcache = if let Some(ref manifest) = resolved_manifest {
            let hc_key = (CatalogKey::Hotcache {
                domain: domain.clone(),
                digest: manifest.hotcache_hash,
            })
            .render()?;
            if let Some(got_hc) = self.store.get(&hc_key).await? {
                store_now = store_now.max(got_hc.store_now);
                let hc = Hotcache::decode(&got_hc.value)?;
                if hotcache_digest(&hc)? != manifest.hotcache_hash || hc.root != manifest.tree_root
                {
                    return Err(StoreError::InvalidResponse {
                        message: "Hotcache digest or root does not match Manifest".to_owned(),
                    });
                }
                Some(hc)
            } else {
                None
            }
        } else {
            None
        };

        // 4. Load active global + domain recalls (fail-closed) and merge any
        //    recalls committed into the verified Snapshot.
        let extra_recalls = self.load_recalls_for_domain(domain).await?;
        let recalls = match resolved_snapshot.as_ref() {
            Some(snap) => effective_recalls(snap, &extra_recalls),
            None => extra_recalls,
        };

        // 5. Incrementally scan uncompacted L0 WAL segments above manifest watermarks.
        let dom_str = domain.render()?;
        let wal_prefix = format!("{dom_str}/wal/");
        let wal_list = self.list_all_paginated(&wal_prefix).await?;

        let mut slots_by_writer: BTreeMap<Vec<u8>, Vec<(u64, String, u64)>> = BTreeMap::new();
        for entry in wal_list {
            if let Ok(WalKey::Segment {
                domain: d,
                writer,
                seq,
            }) = WalKey::parse(&entry.key)
                && d == *domain
            {
                let wm_seq = resolved_manifest
                    .as_ref()
                    .map_or(0, |m| m.watermark_of(&writer).seq);
                if seq > wm_seq {
                    slots_by_writer.entry(writer).or_default().push((
                        seq,
                        entry.key,
                        entry.modified,
                    ));
                }
            }
        }

        let mut wal_records: Vec<Record> = Vec::new();
        let mut wal_delta_packs: Vec<(Vec<u8>, Digest, [u8; NONCE_BYTES])> = Vec::new();
        let mut seen_delta: BTreeSet<(Vec<u8>, Digest, [u8; NONCE_BYTES])> = BTreeSet::new();
        let sig_scheme = Ed25519StrictScheme;
        let empty_env = terrane_authz::Envelope {
            method: Vec::new(),
            target: Vec::new(),
            body_hash: Vec::new(),
            timestamp: 0,
            nonce: Vec::new(),
            selector_hash: Vec::new(),
        };
        let tok_scheme = Ed25519TokenScheme::new(&empty_env);

        for (writer, mut slots) in slots_by_writer {
            slots.sort_by_key(|(seq, _, _)| *seq);
            let wm = resolved_manifest
                .as_ref()
                .map_or(terrane_catalog::Watermark::EMPTY, |m| {
                    m.watermark_of(&writer)
                });
            let mut pulled_slots: Vec<PulledSlot> = Vec::with_capacity(slots.len());
            let mut valid_delta_by_seq: BTreeMap<u64, Vec<(Digest, [u8; NONCE_BYTES])>> =
                BTreeMap::new();

            for (seq, key, _modified) in slots {
                let Some(got) = self.store.get(&key).await? else {
                    continue;
                };
                store_now = store_now.max(got.store_now);
                if got.value.len() > self.config.wal_budget.max_segment_bytes {
                    pulled_slots.push(PulledSlot::Corrupt(seq));
                    continue;
                }
                let Ok(seg) = WalSegment::decode(&got.value) else {
                    pulled_slots.push(PulledSlot::Corrupt(seq));
                    continue;
                };
                if seg.header.writer_id != writer || seg.header.seq != seq {
                    pulled_slots.push(PulledSlot::Corrupt(seq));
                    continue;
                }
                let ps = PulledSegment {
                    segment: seg,
                    key_seq: seq,
                    server_created_at: got.created,
                };
                let valid = if !self.config.issuer_keys.is_empty() {
                    validate_segment(
                        &sig_scheme,
                        &tok_scheme,
                        &self.config.issuer_keys,
                        self.config.wal_budget,
                        &catalog_id,
                        domain,
                        &ps,
                    )
                } else {
                    (catalog_id.is_empty() || ps.segment.header.catalog_id == catalog_id)
                        && ps.segment.header.domain == *domain
                        && merkle_root(&ps.segment.entries).ok()
                            == Some(ps.segment.header.segment_merkle_root)
                        && segment_preimage(&ps.segment.header).is_ok_and(|pre| {
                            sig_scheme.verify(
                                &ps.segment.header.signer,
                                &pre,
                                &ps.segment.header.signature,
                            )
                        })
                };

                if valid {
                    let mut dps = Vec::new();
                    for (pid, nonce) in &ps.segment.header.delta_packs {
                        if let Ok(nonce_arr) = <[u8; NONCE_BYTES]>::try_from(nonce.as_slice()) {
                            dps.push((*pid, nonce_arr));
                        }
                    }
                    valid_delta_by_seq.insert(seq, dps);
                    pulled_slots.push(PulledSlot::Valid(Box::new(ps)));
                } else {
                    pulled_slots.push(PulledSlot::Corrupt(seq));
                }
            }

            if let OverlayResult::Ok { entries, tip } =
                scan_writer_slots(&writer, wm, &pulled_slots)
            {
                for (seq, dps) in valid_delta_by_seq {
                    if seq <= tip.seq {
                        for (pid, nonce_arr) in dps {
                            let tuple = (writer.clone(), pid, nonce_arr);
                            if seen_delta.insert(tuple.clone()) {
                                wal_delta_packs.push(tuple);
                            }
                        }
                    }
                }
                for attr in entries {
                    wal_records.push(record_of_attributed(&tok_scheme, &attr)?);
                }
            }
        }

        let wal_records = normalize_records(&wal_records);

        Ok(ResolvedDomainCatalog {
            catalog_id,
            domain: domain.clone(),
            manifest: resolved_manifest,
            snapshot: resolved_snapshot,
            timestamp,
            hotcache,
            wal_records,
            wal_delta_packs,
            recalls,
            store_now,
        })
    }

    async fn fetch_hotcache_shard(
        &self,
        domain: &Domain,
        node_id: Digest,
    ) -> Result<Vec<Record>, StoreError> {
        let cache_key = (domain.clone(), node_id);
        if let Ok(mut guard) = self.hotcache_shards.lock()
            && let Some(records) = guard.get_cloned(&cache_key)
        {
            return Ok(records);
        }

        let key = (CatalogKey::HotcacheShard {
            domain: domain.clone(),
            node_id,
        })
        .render()?;
        let Some(got) = self.store.get(&key).await? else {
            return Err(StoreError::InvalidResponse {
                message: format!("missing referenced Hotcache shard `{key}`"),
            });
        };
        let records = decode_shard(&got.value)?;
        if shard_digest(&records)? != node_id {
            return Err(StoreError::InvalidResponse {
                message: format!("Hotcache shard `{key}` failed digest verification"),
            });
        }

        if let Ok(mut guard) = self.hotcache_shards.lock() {
            guard.insert(cache_key, records.clone(), got.value.len());
        }
        Ok(records)
    }

    /// Performs a demand-driven point lookup for `(domain, ns, key)` under
    /// `selector`, fetching at most ONE Hotcache leaf shard when needed and
    /// overlaying validated uncompacted WAL segments + active recalls.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on store I/O or cryptographic verification failure.
    pub async fn get_record(
        &self,
        domain: &Domain,
        ns: &[u8],
        key: &[u8],
        selector: &Selector,
    ) -> Result<Option<Variant>, StoreError> {
        let state = self.resolve_domain(domain).await?;
        self.get_record_in_state(&state, ns, key, selector).await
    }

    fn record_to_variant(&self, state: &ResolvedDomainCatalog, rec: &Record) -> Variant {
        let sig_scheme = Ed25519StrictScheme;
        let empty_env = terrane_authz::Envelope {
            method: Vec::new(),
            target: Vec::new(),
            body_hash: Vec::new(),
            timestamp: 0,
            nonce: Vec::new(),
            selector_hash: Vec::new(),
        };
        let tok_scheme = Ed25519TokenScheme::new(&empty_env);
        let router_env = RouterEnv {
            catalog_id: &state.catalog_id,
            domain: state.domain.clone(),
            sig_scheme: &sig_scheme,
            auth_scheme: &tok_scheme,
            issuers: &self.config.issuer_keys,
            snapshot_keys: &self.config.snapshot_keys,
            ts_keys: &self.config.ts_keys,
            now: state.store_now,
            min_freshness: None,
        };
        variant_of_record(
            &router_env,
            &self.config.policies,
            |_| Vec::new(),
            &[],
            |_| None,
            rec,
        )
    }

    /// Fetches all merged normalized L1 + L0 [`Record`]s for exact `(ns, key)`
    /// reusing an already-resolved [`ResolvedDomainCatalog`], downloading at
    /// most ONE Hotcache leaf shard when needed.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on shard fetch or digest verification failure.
    pub async fn get_all_records_in_state(
        &self,
        state: &ResolvedDomainCatalog,
        ns: &[u8],
        key: &[u8],
    ) -> Result<Vec<Record>, StoreError> {
        let mut l1_matching: Vec<Record> = Vec::new();

        if let Some(ref hc) = state.hotcache
            && bloom_test(hc.bloom_bits, &hc.bloom, ns, key)
        {
            let target = composite_key(ns, key);
            if let Some(meta) = hc.shards.iter().find(|s| s.contains(&target)) {
                let shard_records = self
                    .fetch_hotcache_shard(&state.domain, meta.node_id)
                    .await?;
                for rec in shard_records {
                    if rec.rkey.ns.as_slice() == ns && rec.rkey.key.as_slice() == key {
                        l1_matching.push(rec);
                    }
                }
            }
        }

        let wal_matching: Vec<Record> = state
            .wal_records
            .iter()
            .filter(|rec| rec.rkey.ns.as_slice() == ns && rec.rkey.key.as_slice() == key)
            .cloned()
            .collect();

        Ok(merge_records(&l1_matching, &wal_matching))
    }

    /// Fetches all merged normalized L1 + L0 [`Record`]s matching `(ns, prefix)`
    /// reusing an already-resolved [`ResolvedDomainCatalog`], downloading ONLY
    /// Hotcache leaf shards overlapping `(ns, prefix)`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on shard fetch or digest verification failure.
    pub async fn prefix_scan_all_records_in_state(
        &self,
        state: &ResolvedDomainCatalog,
        ns: &[u8],
        prefix: &[u8],
    ) -> Result<Vec<Record>, StoreError> {
        let mut l1_matching: Vec<Record> = Vec::new();
        if let Some(ref hc) = state.hotcache {
            for meta in &hc.shards {
                if shard_overlaps_prefix(meta, ns, prefix) {
                    let shard_records = self
                        .fetch_hotcache_shard(&state.domain, meta.node_id)
                        .await?;
                    for rec in shard_records {
                        if rec.rkey.ns.as_slice() == ns && rec.rkey.key.starts_with(prefix) {
                            l1_matching.push(rec);
                        }
                    }
                }
            }
        }

        let wal_matching: Vec<Record> = state
            .wal_records
            .iter()
            .filter(|rec| rec.rkey.ns.as_slice() == ns && rec.rkey.key.starts_with(prefix))
            .cloned()
            .collect();

        Ok(merge_records(&l1_matching, &wal_matching))
    }

    /// Demand-driven point lookup reusing an already-resolved
    /// [`ResolvedDomainCatalog`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on shard fetch or verification failure.
    pub async fn get_record_in_state(
        &self,
        state: &ResolvedDomainCatalog,
        ns: &[u8],
        key: &[u8],
        selector: &Selector,
    ) -> Result<Option<Variant>, StoreError> {
        let merged = self.get_all_records_in_state(state, ns, key).await?;
        let variants: Vec<Variant> = merged
            .iter()
            .map(|rec| self.record_to_variant(state, rec))
            .collect();
        let ordered_tiers = sort_tiers_desc(&selector.tiers);
        Ok(select_from_tiers(
            &selector.required_local,
            &state.recalls,
            &variants,
            &ordered_tiers,
        ))
    }

    /// Performs a demand-driven prefix scan over `(domain, ns, prefix)` under
    /// `selector`, fetching ONLY the Hotcache leaf shards overlapping the
    /// requested prefix and returning at most `limit` winning `(key, Variant)`
    /// pairs in ascending key order.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on store I/O or verification failure.
    pub async fn prefix_scan(
        &self,
        domain: &Domain,
        ns: &[u8],
        prefix: &[u8],
        selector: &Selector,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Variant)>, StoreError> {
        let state = self.resolve_domain(domain).await?;
        self.prefix_scan_in_state(&state, ns, prefix, selector, limit)
            .await
    }

    /// Demand-driven prefix scan reusing an already-resolved
    /// [`ResolvedDomainCatalog`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on shard fetch or verification failure.
    pub async fn prefix_scan_in_state(
        &self,
        state: &ResolvedDomainCatalog,
        ns: &[u8],
        prefix: &[u8],
        selector: &Selector,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Variant)>, StoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }

        let merged = self
            .prefix_scan_all_records_in_state(state, ns, prefix)
            .await?;
        let mut by_key: BTreeMap<Vec<u8>, Vec<Variant>> = BTreeMap::new();
        for rec in &merged {
            by_key
                .entry(rec.rkey.key.clone())
                .or_default()
                .push(self.record_to_variant(state, rec));
        }

        let ordered_tiers = sort_tiers_desc(&selector.tiers);
        let mut out = Vec::new();
        for (k, variants) in by_key {
            if let Some(winner) = select_from_tiers(
                &selector.required_local,
                &state.recalls,
                &variants,
                &ordered_tiers,
            ) {
                out.push((k, winner));
                if out.len() >= limit {
                    break;
                }
            }
        }
        Ok(out)
    }

    async fn fetch_pack_index(&self, idx_key: &str) -> Result<Option<PackIndex>, StoreError> {
        if let Ok(mut guard) = self.indexes.lock()
            && let Some(idx) = guard.get_cloned(&idx_key.to_owned())
        {
            return Ok(Some(idx));
        }
        let Some(got) = self.store.get(idx_key).await? else {
            return Ok(None);
        };
        let idx = decode_index(&got.value).map_err(|err| StoreError::InvalidResponse {
            message: format!("invalid pack index `{idx_key}`: {err}"),
        })?;
        if let Ok(mut guard) = self.indexes.lock() {
            guard.insert(idx_key.to_owned(), idx.clone(), got.value.len());
        }
        Ok(Some(idx))
    }

    async fn fetch_pack_dir_shard(
        &self,
        domain: &Domain,
        node_id: Digest,
    ) -> Result<PackDirShard, StoreError> {
        let cache_key = (domain.clone(), node_id);
        if let Ok(mut guard) = self.pack_dir_shards.lock()
            && let Some(shard) = guard.get_cloned(&cache_key)
        {
            return Ok(shard);
        }
        let key = (CatalogKey::PackDir {
            domain: domain.clone(),
            node_id,
        })
        .render()?;
        let Some(got) = self.store.get(&key).await? else {
            return Err(StoreError::InvalidResponse {
                message: format!("missing referenced pack-dir shard `{key}`"),
            });
        };
        let shard = decode_pack_dir_shard(&got.value)?;
        if pack_dir_shard_digest(&shard)? != node_id {
            return Err(StoreError::InvalidResponse {
                message: format!("pack-dir shard `{key}` failed digest verification"),
            });
        }
        if let Ok(mut guard) = self.pack_dir_shards.lock() {
            guard.insert(cache_key, shard.clone(), got.value.len());
        }
        Ok(shard)
    }

    /// Locates `(kind, id)` within `domain` via live uncompacted WAL delta pack
    /// `.idx` files first and demand-fetched L1 `pack-dir` shards second —
    /// never downloading any `.pack` file or listing the bucket root.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on store I/O or index/shard verification failure.
    pub async fn locate_object(
        &self,
        domain: &Domain,
        kind: Kind,
        id: Digest,
    ) -> Result<Option<LocatedObject>, StoreError> {
        let state = self.resolve_domain(domain).await?;
        self.locate_object_in_state(&state, kind, id).await
    }

    /// Demand-driven object location reusing an already-resolved
    /// [`ResolvedDomainCatalog`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on store I/O or verification failure.
    pub async fn locate_object_in_state(
        &self,
        state: &ResolvedDomainCatalog,
        kind: Kind,
        id: Digest,
    ) -> Result<Option<LocatedObject>, StoreError> {
        // 1. Check live uncompacted WAL delta pack indexes.
        for (writer, pack_id, nonce) in &state.wal_delta_packs {
            let idx_key = (WalKey::DeltaIndex {
                domain: state.domain.clone(),
                writer: writer.clone(),
                id: *pack_id,
                nonce: *nonce,
            })
            .render()?;
            if let Some(idx) = self.fetch_pack_index(&idx_key).await?
                && let Some(row) = idx.lookup(kind, &id)
            {
                let pack_key = (WalKey::DeltaPack {
                    domain: state.domain.clone(),
                    writer: writer.clone(),
                    id: *pack_id,
                    nonce: *nonce,
                })
                .render()?;
                return Ok(Some(LocatedObject {
                    pack_key,
                    offset: row.offset,
                    length: row.length,
                    codec: row.codec,
                    kind,
                    id,
                }));
            }
        }

        // 2. Check L1 `pack-dir` index + single matching `pack-dir` shard.
        let Some(ref manifest) = state.manifest else {
            return Ok(None);
        };
        if manifest.pack_dir_root == Digest::ZERO {
            return Ok(None);
        }
        let pd_root_key = (CatalogKey::PackDir {
            domain: state.domain.clone(),
            node_id: manifest.pack_dir_root,
        })
        .render()?;
        let Some(got_root) = self.store.get(&pd_root_key).await? else {
            return Ok(None);
        };
        let shard_metas = decode_pack_dir_index(&got_root.value)?;
        if pack_dir_tree_root(&shard_metas)? != manifest.pack_dir_root {
            return Err(StoreError::InvalidResponse {
                message: "pack-dir root index failed digest verification".to_owned(),
            });
        }
        let Some(meta) = shard_metas
            .iter()
            .find(|m| id >= m.min_id && id <= m.max_id)
        else {
            return Ok(None);
        };

        let shard = self
            .fetch_pack_dir_shard(&state.domain, meta.node_id)
            .await?;
        let Some(entry) = shard
            .binary_search_by_key(&id, |(d, _)| *d)
            .ok()
            .map(|idx| &shard[idx].1)
        else {
            return Ok(None);
        };
        if entry.location.domain() != &state.domain {
            return Err(StoreError::InvalidResponse {
                message: "pack-dir entry crosses disclosure domain boundary".to_owned(),
            });
        }
        let Some(pack_key) = entry.location.pack_key() else {
            return Err(StoreError::InvalidResponse {
                message: "pack-dir entry contains invalid pack location".to_owned(),
            });
        };
        let idx_key = match &entry.location {
            PackLocation::Main {
                domain,
                pack_id,
                nonce,
            } => {
                let nonce_arr: [u8; NONCE_BYTES] =
                    nonce
                        .as_slice()
                        .try_into()
                        .map_err(|_| StoreError::InvalidResponse {
                            message: "invalid nonce length in pack-dir Main location".to_owned(),
                        })?;
                (StoreKey::Index {
                    domain: domain.clone(),
                    id: *pack_id,
                    nonce: nonce_arr,
                })
                .render()?
            }
            PackLocation::WalDelta {
                domain,
                writer,
                pack_id,
                nonce,
            } => {
                let nonce_arr: [u8; NONCE_BYTES] =
                    nonce
                        .as_slice()
                        .try_into()
                        .map_err(|_| StoreError::InvalidResponse {
                            message: "invalid nonce length in pack-dir WalDelta location"
                                .to_owned(),
                        })?;
                (WalKey::DeltaIndex {
                    domain: domain.clone(),
                    writer: writer.clone(),
                    id: *pack_id,
                    nonce: nonce_arr,
                })
                .render()?
            }
        };

        if let Some(idx) = self.fetch_pack_index(&idx_key).await?
            && let Some(row) = idx.lookup(kind, &id)
        {
            return Ok(Some(LocatedObject {
                pack_key,
                offset: row.offset,
                length: row.length,
                codec: row.codec,
                kind,
                id,
            }));
        }

        Ok(None)
    }

    async fn fetch_pack_range(
        &self,
        pack_key: &str,
        offset: u64,
        len: u64,
    ) -> Result<Option<Bytes>, StoreError> {
        let cache_key = (pack_key.to_owned(), offset, len);
        if let Ok(mut guard) = self.pack_ranges.lock()
            && let Some(bytes) = guard.get_cloned(&cache_key)
        {
            return Ok(Some(bytes));
        }

        let Some(bytes) = self.store.get_range(pack_key, offset, len).await? else {
            return Ok(None);
        };
        if bytes.len() as u64 != len {
            return Err(StoreError::InvalidResponse {
                message: format!(
                    "ranged pack read for `{pack_key}` returned {} bytes, expected {len}",
                    bytes.len()
                ),
            });
        }
        if let Ok(mut guard) = self.pack_ranges.lock() {
            guard.insert(cache_key, bytes.clone(), bytes.len());
        }
        Ok(Some(bytes))
    }
}

/// Demand-driven verified object and streaming file reader over
/// [`CatalogClient`] and [`ObjectStore::get_range`].
pub struct DemandPackReader<B> {
    catalog: Arc<CatalogClient<B>>,
    decoded_objects: Mutex<ByteBudgetLru<(Domain, Kind, Digest), Bytes>>,
    codec: HardenedZstdCodec,
}

impl<B> std::fmt::Debug for DemandPackReader<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DemandPackReader").finish()
    }
}

impl<B: ObjectStore + 'static> DemandPackReader<B> {
    /// Creates a [`DemandPackReader`] backed by `catalog` with a bounded
    /// `decoded_cache_bytes` LRU cache.
    #[must_use]
    pub fn new(catalog: Arc<CatalogClient<B>>, decoded_cache_bytes: usize) -> Self {
        Self {
            catalog,
            decoded_objects: Mutex::new(ByteBudgetLru::new(decoded_cache_bytes)),
            codec: HardenedZstdCodec::default(),
        }
    }

    /// Fetches, decompresses (via [`HardenedZstdCodec`]), and cryptographically
    /// verifies (`object_id(kind, &payload) == id`) one individual object via
    /// ranged pack I/O without downloading the enclosing pack.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on store I/O, framing, decompression, or digest
    /// mismatch failure.
    pub async fn get_object(
        &self,
        domain: &Domain,
        kind: Kind,
        id: Digest,
    ) -> Result<Option<Bytes>, StoreError> {
        let state = self.catalog.resolve_domain(domain).await?;
        self.get_object_in_state(&state, kind, id).await
    }

    /// Fetches and verifies one object reusing an already-resolved
    /// [`ResolvedDomainCatalog`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on I/O, framing, decompression, or digest failure.
    pub async fn get_object_in_state(
        &self,
        state: &ResolvedDomainCatalog,
        kind: Kind,
        id: Digest,
    ) -> Result<Option<Bytes>, StoreError> {
        let cache_key = (state.domain.clone(), kind, id);
        if let Ok(mut guard) = self.decoded_objects.lock()
            && let Some(cached) = guard.get_cloned(&cache_key)
        {
            return Ok(Some(cached));
        }

        let Some(loc) = self.catalog.locate_object_in_state(state, kind, id).await? else {
            return Ok(None);
        };
        let frame_len = loc
            .length
            .checked_add(FRAME_HEADER_SIZE as u64)
            .ok_or_else(|| StoreError::InvalidResponse {
                message: "pack frame length overflow".to_owned(),
            })?;
        let Some(frame_bytes) = self
            .catalog
            .fetch_pack_range(&loc.pack_key, loc.offset, frame_len)
            .await?
        else {
            return Ok(None);
        };

        let frame = extract_frame(&frame_bytes).ok_or_else(|| StoreError::InvalidResponse {
            message: format!("invalid pack frame in `{}`", loc.pack_key),
        })?;
        if frame.kind != kind || frame.id != id {
            return Err(StoreError::InvalidResponse {
                message: format!("pack frame identity mismatch in `{}`", loc.pack_key),
            });
        }
        if frame.codec != loc.codec {
            return Err(StoreError::InvalidResponse {
                message: format!(
                    "pack frame codec {:?} disagrees with index codec {:?}",
                    frame.codec, loc.codec
                ),
            });
        }

        let max_len = max_decompressed(kind);
        let decoded = match frame.codec {
            PackCodec::Raw => {
                if frame.stored.len() > max_len {
                    return Err(StoreError::InvalidResponse {
                        message: "raw pack frame exceeds kind decompressed size cap".to_owned(),
                    });
                }
                Bytes::from(frame.stored)
            }
            PackCodec::Zstd => {
                let raw = self
                    .codec
                    .decompress_bounded(&frame.stored, max_len)
                    .map_err(|err| StoreError::InvalidResponse {
                        message: format!("hardened zstd decompression failed: {err}"),
                    })?;
                Bytes::from(raw)
            }
        };

        if object_id(kind, &decoded) != id {
            return Err(StoreError::InvalidResponse {
                message: format!(
                    "decoded object digest mismatch for {kind:?} {}",
                    hex_encode(id.as_bytes())
                ),
            });
        }

        if let Ok(mut guard) = self.decoded_objects.lock() {
            guard.insert(cache_key, decoded.clone(), decoded.len());
        }
        Ok(Some(decoded))
    }

    /// Streams verified file bytes for `content_ref` chunk-by-chunk as a
    /// [`ByteStream`], keeping memory usage bounded to `O(1 chunk)` even for
    /// multi-GiB chunked files.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the manifest is missing, malformed, or fails
    /// shape validation.
    pub async fn read_content_stream(
        self: &Arc<Self>,
        domain: &Domain,
        content_ref: ContentRef,
    ) -> Result<ByteStream, StoreError> {
        let state = Arc::new(self.catalog.resolve_domain(domain).await?);
        self.read_content_stream_in_state(state, content_ref).await
    }

    /// Streams verified file bytes for `content_ref` reusing an already-resolved
    /// [`ResolvedDomainCatalog`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the inline chunk or manifest is missing or
    /// fails validation.
    pub async fn read_content_stream_in_state(
        self: &Arc<Self>,
        state: Arc<ResolvedDomainCatalog>,
        content_ref: ContentRef,
    ) -> Result<ByteStream, StoreError> {
        match content_ref {
            ContentRef::Inline(id) => {
                let Some(bytes) = self.get_object_in_state(&state, Kind::Chunk, id).await? else {
                    return Err(StoreError::InvalidResponse {
                        message: format!("inline chunk {} not found", hex_encode(id.as_bytes())),
                    });
                };
                if bytes.len() > ChunkerProfile::production_ref().min() {
                    return Err(StoreError::InvalidResponse {
                        message: "inline chunk exceeds production chunker min".to_owned(),
                    });
                }
                Ok(Box::pin(stream::once(async move { Ok(bytes) })))
            }
            ContentRef::Chunked(manifest_id) => {
                let Some(manifest_bytes) = self
                    .get_object_in_state(&state, Kind::Manifest, manifest_id)
                    .await?
                else {
                    return Err(StoreError::InvalidResponse {
                        message: format!(
                            "manifest {} not found",
                            hex_encode(manifest_id.as_bytes())
                        ),
                    });
                };
                let manifest = CborManifestCodec.decode(&manifest_bytes).map_err(|err| {
                    StoreError::InvalidResponse {
                        message: format!("invalid content manifest: {err}"),
                    }
                })?;
                if !manifest.shaped(ChunkerProfile::production_ref()) {
                    return Err(StoreError::InvalidResponse {
                        message: "content manifest failed shape validation".to_owned(),
                    });
                }

                let reader = Arc::clone(self);
                let chunks = manifest.chunks;
                let byte_stream = stream::unfold(
                    (reader, state, chunks.into_iter()),
                    |(reader, state, mut iter)| async move {
                        let (chunk_id, expected_len) = iter.next()?;
                        let item = match reader
                            .get_object_in_state(&state, Kind::Chunk, chunk_id)
                            .await
                        {
                            Ok(Some(bytes)) => {
                                if bytes.len() as u64 != expected_len {
                                    Err(StoreError::InvalidResponse {
                                        message: format!(
                                            "chunk {} length {} != manifest length {expected_len}",
                                            hex_encode(chunk_id.as_bytes()),
                                            bytes.len()
                                        ),
                                    })
                                } else {
                                    Ok(bytes)
                                }
                            }
                            Ok(None) => Err(StoreError::InvalidResponse {
                                message: format!(
                                    "missing chunk {}",
                                    hex_encode(chunk_id.as_bytes())
                                ),
                            }),
                            Err(err) => Err(err),
                        };
                        Some((item, (reader, state, iter)))
                    },
                );
                Ok(Box::pin(byte_stream))
            }
        }
    }

    /// Streams verified bytes for the inclusive byte range `[start, end_inclusive]`
    /// of `content_ref`, fetching only chunks overlapping that range and returning
    /// `(total_len, ByteStream)`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the range is invalid (`start > end_inclusive` or
    /// `end_inclusive >= total_len`) or if any referenced chunk or manifest is
    /// missing or malformed.
    pub async fn read_content_range_stream(
        self: &Arc<Self>,
        domain: &Domain,
        content_ref: ContentRef,
        start: u64,
        end_inclusive: u64,
    ) -> Result<(u64, ByteStream), StoreError> {
        let state = Arc::new(self.catalog.resolve_domain(domain).await?);
        self.read_content_range_stream_in_state(state, content_ref, start, end_inclusive)
            .await
    }

    /// Streams verified bytes for `[start, end_inclusive]` reusing an
    /// already-resolved [`ResolvedDomainCatalog`], returning `(total_len, ByteStream)`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the range is out of bounds or if any
    /// overlapping chunk or manifest fails verification.
    pub async fn read_content_range_stream_in_state(
        self: &Arc<Self>,
        state: Arc<ResolvedDomainCatalog>,
        content_ref: ContentRef,
        start: u64,
        end_inclusive: u64,
    ) -> Result<(u64, ByteStream), StoreError> {
        if start > end_inclusive {
            return Err(StoreError::InvalidResponse {
                message: format!("invalid byte range {start}..={end_inclusive}"),
            });
        }
        match content_ref {
            ContentRef::Inline(id) => {
                let Some(bytes) = self.get_object_in_state(&state, Kind::Chunk, id).await? else {
                    return Err(StoreError::InvalidResponse {
                        message: format!("inline chunk {} not found", hex_encode(id.as_bytes())),
                    });
                };
                if bytes.len() > ChunkerProfile::production_ref().min() {
                    return Err(StoreError::InvalidResponse {
                        message: "inline chunk exceeds production chunker min".to_owned(),
                    });
                }
                let total_len = bytes.len() as u64;
                if end_inclusive >= total_len {
                    return Err(StoreError::InvalidResponse {
                        message: format!(
                            "byte range {start}..={end_inclusive} exceeds content length {total_len}"
                        ),
                    });
                }
                let s_idx = usize::try_from(start).map_err(|_| StoreError::InvalidResponse {
                    message: "range start overflow".to_owned(),
                })?;
                let e_excl = usize::try_from(end_inclusive.saturating_add(1)).map_err(|_| {
                    StoreError::InvalidResponse {
                        message: "range end overflow".to_owned(),
                    }
                })?;
                let slice = bytes.slice(s_idx..e_excl);
                Ok((total_len, Box::pin(stream::once(async move { Ok(slice) }))))
            }
            ContentRef::Chunked(manifest_id) => {
                let Some(manifest_bytes) = self
                    .get_object_in_state(&state, Kind::Manifest, manifest_id)
                    .await?
                else {
                    return Err(StoreError::InvalidResponse {
                        message: format!(
                            "manifest {} not found",
                            hex_encode(manifest_id.as_bytes())
                        ),
                    });
                };
                let manifest = CborManifestCodec.decode(&manifest_bytes).map_err(|err| {
                    StoreError::InvalidResponse {
                        message: format!("invalid content manifest: {err}"),
                    }
                })?;
                if !manifest.shaped(ChunkerProfile::production_ref()) {
                    return Err(StoreError::InvalidResponse {
                        message: "content manifest failed shape validation".to_owned(),
                    });
                }
                let total_len = manifest.size;
                if end_inclusive >= total_len {
                    return Err(StoreError::InvalidResponse {
                        message: format!(
                            "byte range {start}..={end_inclusive} exceeds content length {total_len}"
                        ),
                    });
                }
                let req_end_excl = end_inclusive.saturating_add(1);
                let mut scheduled: Vec<(Digest, u64, usize, usize)> = Vec::new();
                let mut cursor: u64 = 0;
                for (chunk_id, chunk_len) in manifest.chunks {
                    let chunk_end = cursor.saturating_add(chunk_len);
                    if chunk_end > start && cursor < req_end_excl {
                        let rel_start = start.saturating_sub(cursor);
                        let rel_end = req_end_excl.min(chunk_end).saturating_sub(cursor);
                        let s_idx = usize::try_from(rel_start).map_err(|_| {
                            StoreError::InvalidResponse {
                                message: "chunk slice start overflow".to_owned(),
                            }
                        })?;
                        let e_idx =
                            usize::try_from(rel_end).map_err(|_| StoreError::InvalidResponse {
                                message: "chunk slice end overflow".to_owned(),
                            })?;
                        scheduled.push((chunk_id, chunk_len, s_idx, e_idx));
                    }
                    cursor = chunk_end;
                    if cursor >= req_end_excl {
                        break;
                    }
                }

                let reader = Arc::clone(self);
                let byte_stream = stream::unfold(
                    (reader, state, scheduled.into_iter()),
                    |(reader, state, mut iter)| async move {
                        let (chunk_id, expected_len, s_idx, e_idx) = iter.next()?;
                        let item = match reader
                            .get_object_in_state(&state, Kind::Chunk, chunk_id)
                            .await
                        {
                            Ok(Some(bytes)) => {
                                if bytes.len() as u64 != expected_len {
                                    Err(StoreError::InvalidResponse {
                                        message: format!(
                                            "chunk {} length {} != manifest length {expected_len}",
                                            hex_encode(chunk_id.as_bytes()),
                                            bytes.len()
                                        ),
                                    })
                                } else {
                                    Ok(bytes.slice(s_idx..e_idx))
                                }
                            }
                            Ok(None) => Err(StoreError::InvalidResponse {
                                message: format!(
                                    "missing chunk {}",
                                    hex_encode(chunk_id.as_bytes())
                                ),
                            }),
                            Err(err) => Err(err),
                        };
                        Some((item, (reader, state, iter)))
                    },
                );
                Ok((total_len, Box::pin(byte_stream)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use terrane_catalog::hotcache::build_hotcache_with_shards;
    use terrane_catalog::multimap::{EntryValue, RecordKey, encode_shard};
    use terrane_catalog::pack_dir::{
        PackDirEntry, encode_pack_dir_index, encode_pack_dir_shard, prolly_pack_dir_shards,
    };
    use terrane_catalog::provenance::Tier;
    use terrane_catalog::recall::{FreshnessMode, RecallTarget};
    use terrane_catalog::wal::{EntryKind, GENESIS_HASH};
    use terrane_pack::{PackBody, close_pack, encode_index, index_of};

    use super::*;
    use crate::memory::MemoryBucket;
    use crate::model::CreateOutcome;

    #[test]
    fn byte_budget_lru_enforces_budget_evicts_lru_and_skips_oversize() {
        let mut lru: ByteBudgetLru<u32, Vec<u8>> = ByteBudgetLru::new(100);
        assert!(lru.is_empty());

        lru.insert(1, vec![1u8; 40], 40);
        lru.insert(2, vec![2u8; 40], 40);
        assert_eq!(lru.current_bytes(), 80);
        assert_eq!(lru.len(), 2);

        // Promote key 1 to MRU; inserting key 3 (40B) must evict LRU key 2.
        assert_eq!(lru.get_cloned(&1).map(|v| v.len()), Some(40));
        lru.insert(3, vec![3u8; 40], 40);
        assert_eq!(lru.current_bytes(), 80);
        assert!(lru.get_cloned(&2).is_none());
        assert!(lru.get_cloned(&1).is_some());
        assert!(lru.get_cloned(&3).is_some());

        // Oversize entry (> max_bytes) is ignored without disturbing existing entries.
        lru.insert(99, vec![9u8; 150], 150);
        assert!(lru.get_cloned(&99).is_none());
        assert_eq!(lru.current_bytes(), 80);
        assert_eq!(lru.len(), 2);
    }

    #[tokio::test]
    async fn catalog_client_l1_fast_path_signed_snapshot_timestamp_pack_dir_and_recalls() {
        let store = Arc::new(MemoryBucket::with_clock(1_700_000_100, 0));
        let store_rec = StoreRecord::new([0x33; 16]);
        let Ok(store_bytes) = store_rec.encode() else {
            panic!("encode STORE");
        };
        assert!(matches!(
            store.create("STORE", Bytes::from(store_bytes)).await,
            Ok(CreateOutcome::Created { .. })
        ));

        // 1. Create a compacted Main pack containing one Chunk object.
        let chunk_payload = b"hello from L1 compacted pack-dir range read".to_vec();
        let chunk_id = object_id(Kind::Chunk, &chunk_payload);
        let body = PackBody {
            kind: Kind::Chunk,
            id: chunk_id,
            codec: PackCodec::Raw,
            stored: chunk_payload.clone(),
        };
        let Some(pack_bytes) = close_pack(vec![body]) else {
            panic!("close_pack");
        };
        let Ok(pack_idx) = index_of(&pack_bytes) else {
            panic!("index_of");
        };
        let pack_id = pack_idx.pack;
        let Ok(idx_bytes) = encode_index(&pack_idx) else {
            panic!("encode_index");
        };
        let nonce = [0xABu8; NONCE_BYTES];
        let Ok(pack_key) = (StoreKey::Pack {
            domain: Domain::Public,
            id: pack_id,
            nonce,
        })
        .render() else {
            panic!("pack key");
        };
        let Ok(idx_key) = (StoreKey::Index {
            domain: Domain::Public,
            id: pack_id,
            nonce,
        })
        .render() else {
            panic!("idx key");
        };
        assert!(matches!(
            store.create(&pack_key, Bytes::from(pack_bytes)).await,
            Ok(CreateOutcome::Created { .. })
        ));
        assert!(matches!(
            store.create(&idx_key, Bytes::from(idx_bytes)).await,
            Ok(CreateOutcome::Created { .. })
        ));

        // 2. Build L1 pack-dir index + shard pointing to the Main pack.
        let Some(row) = pack_idx.lookup(Kind::Chunk, &chunk_id) else {
            panic!("lookup row");
        };
        let pd_entry = PackDirEntry {
            location: PackLocation::Main {
                domain: Domain::Public,
                pack_id,
                nonce: nonce.to_vec(),
            },
            offset: row.offset,
            len: row.length,
        };
        let Ok(pd_shards) = prolly_pack_dir_shards(&[(chunk_id, pd_entry)]) else {
            panic!("prolly_pack_dir_shards");
        };
        let pd_metas: Vec<_> = pd_shards.iter().map(|(m, _)| m.clone()).collect();
        let Ok(pack_dir_root) = pack_dir_tree_root(&pd_metas) else {
            panic!("pack_dir_tree_root");
        };
        let Ok(pd_index_bytes) = encode_pack_dir_index(&pd_metas) else {
            panic!("encode_pack_dir_index");
        };
        let Ok(pd_root_key) = (CatalogKey::PackDir {
            domain: Domain::Public,
            node_id: pack_dir_root,
        })
        .render() else {
            panic!("pd root key");
        };
        assert!(matches!(
            store
                .create(&pd_root_key, Bytes::from(pd_index_bytes))
                .await,
            Ok(CreateOutcome::Created { .. })
        ));
        for (meta, shard) in &pd_shards {
            let Ok(shard_bytes) = encode_pack_dir_shard(shard) else {
                panic!("encode pack-dir shard");
            };
            let Ok(shard_key) = (CatalogKey::PackDir {
                domain: Domain::Public,
                node_id: meta.node_id,
            })
            .render() else {
                panic!("pd shard key");
            };
            assert!(matches!(
                store.create(&shard_key, Bytes::from(shard_bytes)).await,
                Ok(CreateOutcome::Created { .. })
            ));
        }

        // 3. Build L1 Hotcache + external shard with two records (one will be recalled).
        let recalled_content = Digest::new([0xEE; 32]);
        let records = normalize_records(&[
            Record {
                rkey: RecordKey {
                    ns: b"artifacts".to_vec(),
                    key: b"good/item".to_vec(),
                    variant_id: Digest::new([0x01; 32]),
                },
                val: EntryValue {
                    content_id: chunk_id,
                    unsigned_payload_hash: Digest::new([0x02; 32]),
                    writer_token_id: Digest::new([0x03; 32]),
                    metadata: b"good-meta".to_vec(),
                    origin_claims: Vec::new(),
                    attested_at: 1_700_000_000,
                    kind: EntryKind::Live,
                },
            },
            Record {
                rkey: RecordKey {
                    ns: b"artifacts".to_vec(),
                    key: b"bad/item".to_vec(),
                    variant_id: Digest::new([0x04; 32]),
                },
                val: EntryValue {
                    content_id: recalled_content,
                    unsigned_payload_hash: Digest::new([0x05; 32]),
                    writer_token_id: Digest::new([0x06; 32]),
                    metadata: b"bad-meta".to_vec(),
                    origin_claims: Vec::new(),
                    attested_at: 1_700_000_000,
                    kind: EntryKind::Live,
                },
            },
        ]);
        let Ok((hc, hc_shards)) = build_hotcache_with_shards(&records, 1024) else {
            panic!("build_hotcache_with_shards");
        };
        let Ok(hc_hash) = hotcache_digest(&hc) else {
            panic!("hotcache_digest");
        };
        let Ok(hc_bytes) = hc.encode() else {
            panic!("encode hotcache");
        };
        let Ok(hc_key) = (CatalogKey::Hotcache {
            domain: Domain::Public,
            digest: hc_hash,
        })
        .render() else {
            panic!("hc key");
        };
        assert!(matches!(
            store.create(&hc_key, Bytes::from(hc_bytes)).await,
            Ok(CreateOutcome::Created { .. })
        ));
        for (node_id, shard_recs) in &hc_shards {
            let Ok(shard_bytes) = encode_shard(shard_recs) else {
                panic!("encode_shard");
            };
            let Ok(shard_key) = (CatalogKey::HotcacheShard {
                domain: Domain::Public,
                node_id: *node_id,
            })
            .render() else {
                panic!("hc shard key");
            };
            assert!(matches!(
                store.create(&shard_key, Bytes::from(shard_bytes)).await,
                Ok(CreateOutcome::Created { .. })
            ));
        }

        // 4. Write Manifest + `_latest`, Ed25519-signed Snapshot (committing recall), and Timestamp.
        let recalls = RecallSet::new(canonicalize_recalls(&[RecallEntry {
            target: RecallTarget::ContentDigest(recalled_content),
            reason: b"compromised".to_vec(),
            recalled_at: 1_700_000_050,
        }]));
        let manifest = Manifest {
            catalog_id: store_rec.catalog_id().to_vec(),
            domain: Domain::Public,
            seq: 1,
            prev_seq: 0,
            prev_manifest_hash: GENESIS_HASH,
            tree_root: hc.root,
            pack_dir_root,
            watermarks: Vec::new(),
            recall_root: recalls.root(),
            hotcache_hash: hc_hash,
            compactor_epoch: 1,
            created_at: 1_700_000_060,
        };
        let Ok(manifest_bytes) = manifest.encode() else {
            panic!("encode manifest");
        };
        let Ok(m_key) = (CatalogKey::Manifest {
            domain: Domain::Public,
            epoch: 1,
            seq: 1,
        })
        .render() else {
            panic!("manifest key");
        };
        let Ok(latest_key) = (CatalogKey::ManifestLatest {
            domain: Domain::Public,
        })
        .render() else {
            panic!("latest key");
        };
        assert!(matches!(
            store
                .create(&m_key, Bytes::from(manifest_bytes.clone()))
                .await,
            Ok(CreateOutcome::Created { .. })
        ));
        assert!(matches!(
            store.create(&latest_key, Bytes::from(manifest_bytes)).await,
            Ok(CreateOutcome::Created { .. })
        ));

        let snap_sk = SigningKey::from_bytes(&[0x41; 32]);
        let ts_sk = SigningKey::from_bytes(&[0x42; 32]);
        let sig_scheme = Ed25519StrictScheme;
        let Ok(mut snap) = Snapshot::of_manifest(&manifest, recalls, Vec::new(), Vec::new()) else {
            panic!("Snapshot::of_manifest");
        };
        assert!(snap.sign(&sig_scheme, snap_sk.as_bytes()).is_ok());
        let Ok(snap_digest) = snap.digest() else {
            panic!("snap digest");
        };
        let Ok(snap_bytes) = snap.encode() else {
            panic!("encode snap");
        };
        let Ok(snap_key) = (CatalogKey::Snapshot {
            domain: Domain::Public,
            epoch: 1,
            seq: 1,
        })
        .render() else {
            panic!("snap key");
        };
        assert!(matches!(
            store.create(&snap_key, Bytes::from(snap_bytes)).await,
            Ok(CreateOutcome::Created { .. })
        ));

        let mut ts = Timestamp {
            catalog_id: store_rec.catalog_id().to_vec(),
            domain: Domain::Public,
            snapshot_seq: 1,
            snapshot_hash: snap_digest,
            issued_at: 1_700_000_090,
            expires_at: 1_700_000_200,
            signer: Vec::new(),
            signature: Vec::new(),
        };
        assert!(ts.sign(&sig_scheme, ts_sk.as_bytes()).is_ok());
        let Ok(ts_bytes) = ts.encode() else {
            panic!("encode ts");
        };
        let Ok(ts_key) = (CatalogKey::Timestamp {
            domain: Domain::Public,
        })
        .render() else {
            panic!("ts key");
        };
        assert!(matches!(
            store.create(&ts_key, Bytes::from(ts_bytes)).await,
            Ok(CreateOutcome::Created { .. })
        ));

        // 5. Verify trusted CatalogClient resolves via `_latest` fast path,
        //    returns non-recalled item, blocks recalled item, and DemandPackReader
        //    fetches the chunk via pack-dir + ranged GET.
        let trusted_cfg = CatalogClientConfig {
            snapshot_keys: vec![snap_sk.verifying_key().to_bytes().to_vec()],
            ts_keys: vec![ts_sk.verifying_key().to_bytes().to_vec()],
            ..CatalogClientConfig::default()
        };
        let client = Arc::new(CatalogClient::new(Arc::clone(&store), trusted_cfg));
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

        let Ok(Some(good)) = client
            .get_record(&Domain::Public, b"artifacts", b"good/item", &sel)
            .await
        else {
            panic!("expected good/item");
        };
        assert_eq!(good.metadata, b"good-meta");
        assert_eq!(good.content_id, chunk_id);

        // Recalled item committed in Snapshot MUST be blocked!
        let Ok(recalled_res) = client
            .get_record(&Domain::Public, b"artifacts", b"bad/item", &sel)
            .await
        else {
            panic!("get_record bad/item");
        };
        assert!(recalled_res.is_none(), "recalled variant must be excluded");

        let reader = Arc::new(DemandPackReader::new(
            Arc::clone(&client),
            DEFAULT_OBJECT_CACHE_BYTES,
        ));
        let Ok(Some(fetched)) = reader
            .get_object(&Domain::Public, Kind::Chunk, chunk_id)
            .await
        else {
            panic!("DemandPackReader get_object via pack-dir");
        };
        assert_eq!(fetched.as_ref(), chunk_payload.as_slice());

        // 6. Verify untrusted snapshot_keys fails closed!
        let wrong_sk = SigningKey::from_bytes(&[0x99; 32]);
        let untrusted_cfg = CatalogClientConfig {
            snapshot_keys: vec![wrong_sk.verifying_key().to_bytes().to_vec()],
            ts_keys: vec![ts_sk.verifying_key().to_bytes().to_vec()],
            ..CatalogClientConfig::default()
        };
        let untrusted_client = CatalogClient::new(Arc::clone(&store), untrusted_cfg);
        assert!(
            untrusted_client
                .resolve_domain(&Domain::Public)
                .await
                .is_err(),
            "Snapshot signed by untrusted key must fail closed"
        );
    }

    #[tokio::test]
    async fn demand_pack_reader_read_content_range_stream_slices_multi_chunk_payloads() {
        use crate::clock::CounterNonceSource;
        use crate::writer::StreamingPackWriter;
        use futures_util::StreamExt as _;

        let store = Arc::new(MemoryBucket::new());
        let nonces = Arc::new(CounterNonceSource::new([0x5A; 8], 1));
        let domain = Domain::Public;
        let writer_id = b"range-writer".to_vec();

        // Build a deterministic 320 KiB payload spanning multiple CDC chunks.
        let payload: Vec<u8> = (0..(320 * 1024))
            .map(|i| ((i * 31 + (i >> 7) * 17) & 0xff) as u8)
            .collect();

        let mut pw = StreamingPackWriter::new(
            Arc::clone(&store),
            nonces,
            domain.clone(),
            writer_id.clone(),
        )
        .with_seal_at(1024 * 1024);
        let (cref, total_len) = pw
            .write_content_stream(std::io::Cursor::new(&payload))
            .await
            .unwrap_or_else(|e| panic!("write content: {e}"));
        assert_eq!(total_len, payload.len() as u64);
        let uploaded = pw
            .finish_with_indexes()
            .await
            .unwrap_or_else(|e| panic!("finish: {e}"));
        assert!(!uploaded.is_empty());

        let wal_delta_packs = uploaded
            .iter()
            .map(|(up, _)| (writer_id.clone(), up.pack_id, up.nonce))
            .collect();
        let state = Arc::new(ResolvedDomainCatalog {
            catalog_id: Vec::new(),
            domain,
            manifest: None,
            snapshot: None,
            timestamp: None,
            hotcache: None,
            wal_records: Vec::new(),
            wal_delta_packs,
            recalls: RecallSet::new(Vec::new()),
            store_now: 0,
        });

        let client = Arc::new(CatalogClient::new(
            Arc::clone(&store),
            CatalogClientConfig::default(),
        ));
        let reader = Arc::new(DemandPackReader::new(
            Arc::clone(&client),
            DEFAULT_OBJECT_CACHE_BYTES,
        ));

        for (start, end) in [
            (0u64, 0u64),
            (17u64, 8191u64),
            (65_500u64, 196_700u64),
            (total_len - 129, total_len - 1),
            (0u64, total_len - 1),
        ] {
            let (reported_total, mut stream) = reader
                .read_content_range_stream_in_state(Arc::clone(&state), cref, start, end)
                .await
                .unwrap_or_else(|e| panic!("range stream: {e}"));
            assert_eq!(reported_total, total_len);
            let mut got = Vec::new();
            while let Some(chunk) = stream.next().await {
                got.extend_from_slice(&chunk.unwrap_or_else(|e| panic!("chunk: {e}")));
            }
            assert_eq!(
                got.as_slice(),
                &payload[start as usize..=(end as usize)],
                "range {start}..={end} mismatch"
            );
        }

        // Inverted or out-of-bounds ranges must fail cleanly.
        assert!(
            reader
                .read_content_range_stream_in_state(Arc::clone(&state), cref, 100, 50)
                .await
                .is_err()
        );
        assert!(
            reader
                .read_content_range_stream_in_state(Arc::clone(&state), cref, 0, total_len)
                .await
                .is_err()
        );
    }
}
