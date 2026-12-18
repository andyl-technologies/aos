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
    Endorsement, QuorumPolicy, RouterEnv, Selector, Variant, select_all_from_tiers,
    select_from_tiers, sort_tiers_desc, variant_of_record,
};
use terrane_catalog::recall::{
    DEFAULT_MAX_CLOCK_SKEW_SECS, FreshnessMode, RecallEntry, RecallSet, Snapshot, Timestamp,
    canonicalize_recalls, check_freshness_with_skew, effective_recalls,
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
/// whenever inserting a new entry would exceed `max_bytes` or `max_entries`.
///
/// Uses a lazily grown [`LruCache::unbounded`] table rather than eagerly
/// pre-allocating `max_entries` hash buckets so short-lived clients (such as
/// one-shot CLI invocations) pay `O(resident)` memory instead of reserving
/// megabytes of empty buckets up front.
#[derive(Debug)]
pub struct ByteBudgetLru<K: Eq + Hash, V> {
    inner: LruCache<K, (V, usize)>,
    current_bytes: usize,
    max_bytes: usize,
    max_entries: usize,
}

impl<K: Eq + Hash, V> ByteBudgetLru<K, V> {
    /// Creates an empty byte-budgeted LRU cache capped at `max_bytes`.
    #[must_use]
    pub fn new(max_bytes: usize) -> Self {
        let max_entries = (max_bytes / 64).clamp(16, 65_536);
        Self {
            inner: LruCache::unbounded(),
            current_bytes: 0,
            max_bytes,
            max_entries,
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
        while self.current_bytes.saturating_add(cost) > self.max_bytes
            || self.inner.len() >= self.max_entries
        {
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
    /// Trusted 32-byte Ed25519 Snapshot authority public keys (verified when non-empty
    /// or when `require_signed_snapshots` is `true`).
    pub snapshot_keys: Vec<Vec<u8>>,
    /// Trusted 32-byte Ed25519 Timestamp authority public keys (verified when non-empty
    /// or when `require_signed_timestamps` is `true`).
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
    /// When `true`, `resolve_domain` fails closed if the `STORE` descriptor is absent.
    pub require_store_record: bool,
    /// When `true`, `resolve_domain` fails closed if `issuer_keys` is empty and
    /// strictly requires every admitted WAL segment to validate against `issuer_keys`.
    pub require_trusted_issuers: bool,
    /// When `true`, `resolve_domain` fails closed if `snapshot_keys` is empty or
    /// if a verified Ed25519-signed `Snapshot` is missing or invalid.
    pub require_signed_snapshots: bool,
    /// When `true`, `resolve_domain` fails closed if `ts_keys` is empty or if a
    /// verified Ed25519-signed `Timestamp` is missing or invalid.
    pub require_signed_timestamps: bool,
    /// Maximum tolerated forward clock skew (in seconds) between the store clock
    /// and a signed [`Timestamp::issued_at`] during `FreshnessMode::Strict`
    /// verification. Defaults to [`DEFAULT_MAX_CLOCK_SKEW_SECS`].
    pub max_freshness_clock_skew_secs: u64,
    /// When `true`, `resolve_domain` loads `<domain>/provenance/endorsements/`
    /// even if `policies` is empty. Endorsements are always loaded whenever
    /// `policies` is non-empty.
    pub load_endorsements: bool,
}

impl CatalogClientConfig {
    /// Builds a fail-closed production [`CatalogClientConfig`] requiring a
    /// valid `STORE` record, non-empty trusted `issuer_keys`/`snapshot_keys`/`ts_keys`,
    /// verified signed Snapshots and Timestamps, endorsement loading, and
    /// bounded [`DEFAULT_MAX_CLOCK_SKEW_SECS`] clock-skew tolerance.
    #[must_use]
    pub fn strict(
        issuer_keys: Vec<Vec<u8>>,
        snapshot_keys: Vec<Vec<u8>>,
        ts_keys: Vec<Vec<u8>>,
    ) -> Self {
        Self {
            issuer_keys,
            snapshot_keys,
            ts_keys,
            policies: Vec::new(),
            wal_budget: Budget::standard(),
            hotcache_shard_cache_bytes: DEFAULT_HOTCACHE_SHARD_CACHE_BYTES,
            pack_dir_shard_cache_bytes: DEFAULT_PACK_DIR_SHARD_CACHE_BYTES,
            index_cache_bytes: DEFAULT_INDEX_CACHE_BYTES,
            pack_range_cache_bytes: DEFAULT_PACK_RANGE_CACHE_BYTES,
            require_store_record: true,
            require_trusted_issuers: true,
            require_signed_snapshots: true,
            require_signed_timestamps: true,
            max_freshness_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            load_endorsements: true,
        }
    }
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
            require_store_record: false,
            require_trusted_issuers: false,
            require_signed_snapshots: false,
            require_signed_timestamps: false,
            max_freshness_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            load_endorsements: false,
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
    /// Loaded positive endorsements from `<domain>/provenance/endorsements/`.
    pub endorsements: Vec<Endorsement>,
    /// Observed store clock timestamp.
    pub store_now: u64,
}

/// Pack identifier and per-upload nonce pair for an uncompacted main pack.
type MainPackRef = (Digest, [u8; NONCE_BYTES]);

/// Demand-driven catalog client backed by any [`ObjectStore`].
pub struct CatalogClient<B: ?Sized> {
    store: Arc<B>,
    config: CatalogClientConfig,
    hotcache_shards: Mutex<ByteBudgetLru<(Domain, Digest), Vec<Record>>>,
    pack_dir_shards: Mutex<ByteBudgetLru<(Domain, Digest), PackDirShard>>,
    indexes: Mutex<ByteBudgetLru<String, PackIndex>>,
    pack_ranges: Mutex<ByteBudgetLru<(String, u64, u64), Bytes>>,
    main_pack_listings: Mutex<ByteBudgetLru<Domain, Vec<MainPackRef>>>,
}

impl<B: ?Sized> std::fmt::Debug for CatalogClient<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CatalogClient")
            .field("issuer_keys_count", &self.config.issuer_keys.len())
            .field("snapshot_keys_count", &self.config.snapshot_keys.len())
            .field("ts_keys_count", &self.config.ts_keys.len())
            .finish()
    }
}

impl<B: ObjectStore + ?Sized> CatalogClient<B> {
    /// Constructs a new demand-driven [`CatalogClient`] over `store`.
    #[must_use]
    pub fn new(store: Arc<B>, config: CatalogClientConfig) -> Self {
        let hotcache_shards = Mutex::new(ByteBudgetLru::new(config.hotcache_shard_cache_bytes));
        let pack_dir_shards = Mutex::new(ByteBudgetLru::new(config.pack_dir_shard_cache_bytes));
        let indexes = Mutex::new(ByteBudgetLru::new(config.index_cache_bytes));
        let pack_ranges = Mutex::new(ByteBudgetLru::new(config.pack_range_cache_bytes));
        let main_pack_budget = config.index_cache_bytes.clamp(64 * 1024, 4 * 1024 * 1024);
        let main_pack_listings = Mutex::new(ByteBudgetLru::new(main_pack_budget));
        Self {
            store,
            config,
            hotcache_shards,
            pack_dir_shards,
            indexes,
            pack_ranges,
            main_pack_listings,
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

    async fn load_endorsements_for_domain(
        &self,
        domain: &Domain,
        store_now: &mut u64,
    ) -> Result<Vec<Endorsement>, StoreError> {
        let dom_str = domain.render()?;
        let prefix = format!("{dom_str}/provenance/endorsements/");
        let listed = self.list_all_paginated(&prefix).await?;

        let mut endorsements = Vec::new();
        for entry in listed {
            if let Ok(CatalogKey::Endorsement { domain: d, .. }) = CatalogKey::parse(&entry.key)
                && d == *domain
                && let Some(got) = self.store.get(&entry.key).await?
            {
                *store_now = (*store_now).max(got.store_now);
                // Ignore malformed positive endorsements (fail-closed: they grant no label).
                if let Ok(endorsement) = Endorsement::decode(&got.value) {
                    endorsements.push(endorsement);
                }
            }
        }
        Ok(endorsements)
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
        let require_sig =
            self.config.require_signed_snapshots || !self.config.snapshot_keys.is_empty();
        if require_sig {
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
        domain: &Domain,
        ts: &Timestamp,
        snap: Option<&Snapshot>,
        catalog_id: &[u8],
    ) -> Result<(), StoreError> {
        if !ts.is_well_formed()
            || ts.domain != *domain
            || (!catalog_id.is_empty() && ts.catalog_id != catalog_id)
        {
            return Err(StoreError::InvalidResponse {
                message: "Timestamp is malformed or does not match STORE catalog_id/domain"
                    .to_owned(),
            });
        }
        let require_sig = self.config.require_signed_timestamps || !self.config.ts_keys.is_empty();
        if require_sig {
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
    /// global + domain recalls, optional positive endorsements, and incremental
    /// uncompacted L0 WAL overlay for `domain` without ever listing the bucket
    /// root or downloading full packs.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on store I/O failure, missing required trust
    /// roots or `STORE` record (under strict configuration), corrupt recalls,
    /// or invalid Snapshot/Timestamp/Hotcache verification.
    pub async fn resolve_domain(
        &self,
        domain: &Domain,
    ) -> Result<ResolvedDomainCatalog, StoreError> {
        if self.config.require_trusted_issuers && self.config.issuer_keys.is_empty() {
            return Err(StoreError::InvalidResponse {
                message: "CatalogClient requires non-empty trusted issuer_keys".to_owned(),
            });
        }
        if self.config.require_signed_snapshots && self.config.snapshot_keys.is_empty() {
            return Err(StoreError::InvalidResponse {
                message: "CatalogClient requires non-empty trusted snapshot_keys".to_owned(),
            });
        }
        if self.config.require_signed_timestamps && self.config.ts_keys.is_empty() {
            return Err(StoreError::InvalidResponse {
                message: "CatalogClient requires non-empty trusted ts_keys".to_owned(),
            });
        }

        let mut store_now: u64 = 0;

        // Read STORE catalog_id for WAL, Snapshot, and Timestamp validation.
        let catalog_id = match self.store.get(&StoreKey::Store.render()?).await? {
            Some(got) => {
                store_now = store_now.max(got.store_now);
                StoreRecord::decode(&got.value)?.catalog_id().to_vec()
            }
            None => {
                if self.config.require_store_record {
                    return Err(StoreError::InvalidResponse {
                        message: "required STORE record is missing".to_owned(),
                    });
                }
                Vec::new()
            }
        };

        // 1. Fetch signed Timestamp (mandatory when `require_signed_timestamps`).
        let ts_key = (CatalogKey::Timestamp {
            domain: domain.clone(),
        })
        .render()?;
        let timestamp = match self.store.get(&ts_key).await? {
            Some(got) => {
                store_now = store_now.max(got.store_now);
                let ts = Timestamp::decode(&got.value)?;
                self.verify_timestamp(domain, &ts, None, &catalog_id)?;
                Some(ts)
            }
            None => {
                if self.config.require_signed_timestamps {
                    return Err(StoreError::InvalidResponse {
                        message: format!("domain `{domain:?}` missing required signed Timestamp"),
                    });
                }
                None
            }
        };

        // 2. Fast path: fetch `_latest` hint + companion Snapshot and validate
        //    against Timestamp & `snapshot_keys`. Fall back to bounded
        //    paginated manifest listing if `_latest` is absent or stale.
        let snap_keys_required =
            self.config.require_signed_snapshots || !self.config.snapshot_keys.is_empty();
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
                            self.verify_timestamp(domain, ts, Some(&snap), &catalog_id)?;
                        }
                        resolved_manifest = Some(manifest);
                        resolved_snapshot = Some(snap);
                    } else if !snap_keys_required {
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
                        && (!snap_keys_required || snap_slots.contains(&(epoch, seq)))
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
                        self.verify_timestamp(domain, ts, Some(&snap), &catalog_id)?;
                    }
                    resolved_snapshot = Some(snap);
                } else if snap_keys_required {
                    return Err(StoreError::InvalidResponse {
                        message: "latest manifest missing required signed Snapshot".to_owned(),
                    });
                }
                resolved_manifest = Some(best);
            }
        }

        if self.config.require_signed_snapshots && resolved_snapshot.is_none() {
            return Err(StoreError::InvalidResponse {
                message: format!("domain `{domain:?}` missing required verified signed Snapshot"),
            });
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

        // 4b. Load positive endorsements when configured or when quorum policies are present.
        let endorsements = if self.config.load_endorsements || !self.config.policies.is_empty() {
            self.load_endorsements_for_domain(domain, &mut store_now)
                .await?
        } else {
            Vec::new()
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
                let valid =
                    if self.config.require_trusted_issuers || !self.config.issuer_keys.is_empty() {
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
            endorsements,
            store_now,
        })
    }

    fn check_selector_freshness(
        &self,
        state: &ResolvedDomainCatalog,
        selector: &Selector,
    ) -> Result<(), StoreError> {
        let sig_scheme = Ed25519StrictScheme;
        match selector.freshness {
            FreshnessMode::Strict { max_age } => {
                let Some(ref snap) = state.snapshot else {
                    return Err(StoreError::InvalidResponse {
                        message: format!(
                            "domain `{:?}` missing signed Snapshot required by FreshnessMode::Strict",
                            state.domain
                        ),
                    });
                };
                if state.timestamp.is_none() {
                    return Err(StoreError::InvalidResponse {
                        message: format!(
                            "domain `{:?}` missing signed Timestamp required by FreshnessMode::Strict",
                            state.domain
                        ),
                    });
                }
                let expected_cid =
                    if !state.catalog_id.is_empty() || self.config.require_store_record {
                        state.catalog_id.as_slice()
                    } else {
                        snap.catalog_id.as_slice()
                    };
                if !check_freshness_with_skew(
                    &sig_scheme,
                    &self.config.snapshot_keys,
                    &self.config.ts_keys,
                    expected_cid,
                    &state.domain,
                    FreshnessMode::Strict { max_age },
                    selector.local_floor_seq,
                    state.store_now,
                    self.config.max_freshness_clock_skew_secs,
                    snap,
                    state.timestamp.as_ref(),
                ) {
                    return Err(StoreError::InvalidResponse {
                        message: format!(
                            "domain `{:?}` failed Strict freshness check (max_age={max_age}s, floor={}, now={})",
                            state.domain, selector.local_floor_seq, state.store_now
                        ),
                    });
                }
                Ok(())
            }
            FreshnessMode::Monotonic => {
                if let Some(ref snap) = state.snapshot {
                    let check_sig = self.config.require_signed_snapshots
                        || !self.config.snapshot_keys.is_empty();
                    if check_sig {
                        let expected_cid =
                            if !state.catalog_id.is_empty() || self.config.require_store_record {
                                state.catalog_id.as_slice()
                            } else {
                                snap.catalog_id.as_slice()
                            };
                        if !check_freshness_with_skew(
                            &sig_scheme,
                            &self.config.snapshot_keys,
                            &self.config.ts_keys,
                            expected_cid,
                            &state.domain,
                            FreshnessMode::Monotonic,
                            selector.local_floor_seq,
                            state.store_now,
                            self.config.max_freshness_clock_skew_secs,
                            snap,
                            state.timestamp.as_ref(),
                        ) {
                            return Err(StoreError::InvalidResponse {
                                message: format!(
                                    "domain `{:?}` failed Monotonic freshness/floor check (floor={})",
                                    state.domain, selector.local_floor_seq
                                ),
                            });
                        }
                    } else if snap.manifest_seq < selector.local_floor_seq {
                        return Err(StoreError::InvalidResponse {
                            message: format!(
                                "domain `{:?}` snapshot seq {} is below local_floor_seq {}",
                                state.domain, snap.manifest_seq, selector.local_floor_seq
                            ),
                        });
                    }
                } else if selector.local_floor_seq > 0 {
                    let observed_seq = state.manifest.as_ref().map_or(0, |m| m.seq);
                    if observed_seq < selector.local_floor_seq {
                        return Err(StoreError::InvalidResponse {
                            message: format!(
                                "domain `{:?}` manifest seq {observed_seq} is below local_floor_seq {}",
                                state.domain, selector.local_floor_seq
                            ),
                        });
                    }
                }
                Ok(())
            }
        }
    }

    /// Resolves `domain` and returns its latest verified L1 [`Manifest`] after
    /// enforcing `selector`'s freshness and rollback-floor requirements.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on store I/O, trust-root, or freshness failure.
    pub async fn get_manifest(
        &self,
        domain: &Domain,
        selector: &Selector,
    ) -> Result<Option<Manifest>, StoreError> {
        let state = self.resolve_domain(domain).await?;
        self.get_manifest_in_state(&state, selector)
            .map(|m| m.cloned())
    }

    /// Enforces `selector`'s freshness and rollback-floor requirements on
    /// `state` and returns its verified L1 [`Manifest`], if any.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if `state` fails freshness or rollback-floor checks.
    pub fn get_manifest_in_state<'a>(
        &self,
        state: &'a ResolvedDomainCatalog,
        selector: &Selector,
    ) -> Result<Option<&'a Manifest>, StoreError> {
        self.check_selector_freshness(state, selector)?;
        Ok(state.manifest.as_ref())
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
            &state.endorsements,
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
    /// [`ResolvedDomainCatalog`], enforcing `selector` freshness and
    /// rollback-floor requirements.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on freshness, shard fetch, or verification failure.
    pub async fn get_record_in_state(
        &self,
        state: &ResolvedDomainCatalog,
        ns: &[u8],
        key: &[u8],
        selector: &Selector,
    ) -> Result<Option<Variant>, StoreError> {
        self.check_selector_freshness(state, selector)?;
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

    /// Resolves `domain` and returns all tier-admitted, non-recalled variants
    /// for `(ns, key)` matching gateway `?all=1` semantics.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on store I/O, freshness, or verification failure.
    pub async fn get_filtered_variants(
        &self,
        domain: &Domain,
        ns: &[u8],
        key: &[u8],
        selector: &Selector,
    ) -> Result<Vec<Variant>, StoreError> {
        let state = self.resolve_domain(domain).await?;
        self.get_filtered_variants_in_state(&state, ns, key, selector)
            .await
    }

    /// Returns all tier-admitted, non-recalled variants for `(ns, key)` reusing
    /// an already-resolved [`ResolvedDomainCatalog`], matching gateway `?all=1`
    /// (`select_all_from_tiers`) semantics and enforcing `selector` freshness.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on freshness, shard fetch, or verification failure.
    pub async fn get_filtered_variants_in_state(
        &self,
        state: &ResolvedDomainCatalog,
        ns: &[u8],
        key: &[u8],
        selector: &Selector,
    ) -> Result<Vec<Variant>, StoreError> {
        self.check_selector_freshness(state, selector)?;
        let merged = self.get_all_records_in_state(state, ns, key).await?;
        let variants: Vec<Variant> = merged
            .iter()
            .map(|rec| self.record_to_variant(state, rec))
            .collect();
        let ordered_tiers = sort_tiers_desc(&selector.tiers);
        Ok(select_all_from_tiers(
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
    /// Returns [`StoreError`] on store I/O, freshness, or verification failure.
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
    /// Returns [`StoreError`] on freshness, shard fetch, or verification failure.
    pub async fn prefix_scan_in_state(
        &self,
        state: &ResolvedDomainCatalog,
        ns: &[u8],
        prefix: &[u8],
        selector: &Selector,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Variant)>, StoreError> {
        let (page, _) = self
            .prefix_scan_page_in_state(state, ns, prefix, selector, None, limit)
            .await?;
        Ok(page.into_iter().map(|v| (v.key.clone(), v)).collect())
    }

    /// Resolves `domain` and executes one keyset-paginated prefix scan page
    /// returning `(variants, next_after_cursor)`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on store I/O, freshness, or verification failure.
    pub async fn prefix_scan_page(
        &self,
        domain: &Domain,
        ns: &[u8],
        prefix: &[u8],
        sel: &Selector,
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<(Vec<Variant>, Option<Vec<u8>>), StoreError> {
        let state = self.resolve_domain(domain).await?;
        self.prefix_scan_page_in_state(&state, ns, prefix, sel, after, limit)
            .await
    }

    /// Keyset-paginated demand-driven prefix scan reusing an already-resolved
    /// [`ResolvedDomainCatalog`], returning at most `limit` winning [`Variant`]s
    /// with keys strictly greater than `after` (when `Some`) in ascending key
    /// order alongside the optional exclusive continuation cursor for the next
    /// page.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on freshness, shard fetch, or verification failure.
    pub async fn prefix_scan_page_in_state(
        &self,
        state: &ResolvedDomainCatalog,
        ns: &[u8],
        prefix: &[u8],
        sel: &Selector,
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<(Vec<Variant>, Option<Vec<u8>>), StoreError> {
        self.check_selector_freshness(state, sel)?;
        if limit == 0 {
            return Ok((Vec::new(), None));
        }

        let merged = self
            .prefix_scan_all_records_in_state(state, ns, prefix)
            .await?;
        let mut by_key: BTreeMap<Vec<u8>, Vec<Variant>> = BTreeMap::new();
        for rec in &merged {
            if let Some(cursor) = after
                && rec.rkey.key.as_slice() <= cursor
            {
                continue;
            }
            by_key
                .entry(rec.rkey.key.clone())
                .or_default()
                .push(self.record_to_variant(state, rec));
        }

        let ordered_tiers = sort_tiers_desc(&sel.tiers);
        let mut out = Vec::with_capacity(limit.min(by_key.len()));
        let mut has_more = false;
        for (_, variants) in by_key {
            if let Some(winner) = select_from_tiers(
                &sel.required_local,
                &state.recalls,
                &variants,
                &ordered_tiers,
            ) {
                if out.len() < limit {
                    out.push(winner);
                } else {
                    has_more = true;
                    break;
                }
            }
        }
        let next_after = if has_more {
            out.last().map(|v| v.key.clone())
        } else {
            None
        };
        Ok((out, next_after))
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

    async fn list_tombstoned_pack_keys(
        &self,
        domain: &Domain,
    ) -> Result<BTreeSet<String>, StoreError> {
        let dom_str = domain.render()?;
        let entries = self
            .list_all_paginated(&format!("gc/trash/{dom_str}/"))
            .await?;
        let mut tombstoned = BTreeSet::new();
        for entry in entries {
            match StoreKey::parse(&entry.key) {
                Ok(StoreKey::Tombstone { domain, id, nonce }) => {
                    if let Ok(pack_key) = (StoreKey::Pack { domain, id, nonce }).render() {
                        tombstoned.insert(pack_key);
                    }
                }
                Ok(StoreKey::WalTombstone {
                    domain,
                    writer,
                    id,
                    nonce,
                }) => {
                    if let Ok(pack_key) = (WalKey::DeltaPack {
                        domain,
                        writer,
                        id,
                        nonce,
                    })
                    .render()
                    {
                        tombstoned.insert(pack_key);
                    }
                }
                _ => {}
            }
        }
        Ok(tombstoned)
    }

    async fn refresh_complete_main_packs(
        &self,
        domain: &Domain,
    ) -> Result<Vec<(Digest, [u8; NONCE_BYTES])>, StoreError> {
        let dom_str = domain.render()?;
        let entries = self
            .list_all_paginated(&format!("{dom_str}/packs/"))
            .await?;

        let mut packs: BTreeSet<(Digest, [u8; NONCE_BYTES])> = BTreeSet::new();
        let mut indexes: BTreeSet<(Digest, [u8; NONCE_BYTES])> = BTreeSet::new();
        for entry in entries {
            match StoreKey::parse(&entry.key) {
                Ok(StoreKey::Pack {
                    domain: d,
                    id,
                    nonce,
                }) if d == *domain => {
                    packs.insert((id, nonce));
                }
                Ok(StoreKey::Index {
                    domain: d,
                    id,
                    nonce,
                }) if d == *domain => {
                    indexes.insert((id, nonce));
                }
                _ => {}
            }
        }

        let complete: Vec<(Digest, [u8; NONCE_BYTES])> = indexes
            .into_iter()
            .filter(|pair| packs.contains(pair))
            .collect();
        let byte_cost = complete
            .len()
            .saturating_mul(std::mem::size_of::<(Digest, [u8; NONCE_BYTES])>())
            .max(1);
        if let Ok(mut guard) = self.main_pack_listings.lock() {
            guard.insert(domain.clone(), complete.clone(), byte_cost);
        }
        Ok(complete)
    }

    async fn locate_in_main_packs(
        &self,
        domain: &Domain,
        kind: Kind,
        id: Digest,
    ) -> Result<Option<LocatedObject>, StoreError> {
        let mut checked: BTreeSet<(Digest, [u8; NONCE_BYTES])> = BTreeSet::new();

        // Check cached per-domain main-pack listing first to avoid redundant listing RPCs.
        let cached_packs = self
            .main_pack_listings
            .lock()
            .ok()
            .and_then(|mut guard| guard.get_cloned(domain));
        if let Some(packs) = cached_packs {
            for (pack_id, nonce) in packs {
                checked.insert((pack_id, nonce));
                let idx_key = (StoreKey::Index {
                    domain: domain.clone(),
                    id: pack_id,
                    nonce,
                })
                .render()?;
                if let Some(idx) = self.fetch_pack_index(&idx_key).await?
                    && let Some(row) = idx.lookup(kind, &id)
                {
                    let pack_key = (StoreKey::Pack {
                        domain: domain.clone(),
                        id: pack_id,
                        nonce,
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
        }

        // Refresh `<domain>/packs/` via bounded paginated `list_prefix_page` on miss.
        let fresh = self.refresh_complete_main_packs(domain).await?;
        for (pack_id, nonce) in fresh {
            if !checked.insert((pack_id, nonce)) {
                continue;
            }
            let idx_key = (StoreKey::Index {
                domain: domain.clone(),
                id: pack_id,
                nonce,
            })
            .render()?;
            if let Some(idx) = self.fetch_pack_index(&idx_key).await?
                && let Some(row) = idx.lookup(kind, &id)
            {
                let pack_key = (StoreKey::Pack {
                    domain: domain.clone(),
                    id: pack_id,
                    nonce,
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

        Ok(None)
    }

    /// Locates `(kind, id)` within `domain` via live uncompacted WAL delta pack
    /// `.idx` files first, demand-fetched L1 `pack-dir` shards second, and
    /// bounded-LRU uncompacted `<domain>/packs/*.idx` fallback third — never
    /// downloading any `.pack` file or listing the bucket root.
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
        if let Some(ref manifest) = state.manifest
            && manifest.pack_dir_root != Digest::ZERO
        {
            let pd_root_key = (CatalogKey::PackDir {
                domain: state.domain.clone(),
                node_id: manifest.pack_dir_root,
            })
            .render()?;
            if let Some(got_root) = self.store.get(&pd_root_key).await? {
                let shard_metas = decode_pack_dir_index(&got_root.value)?;
                if pack_dir_tree_root(&shard_metas)? != manifest.pack_dir_root {
                    return Err(StoreError::InvalidResponse {
                        message: "pack-dir root index failed digest verification".to_owned(),
                    });
                }
                if let Some(meta) = shard_metas
                    .iter()
                    .find(|m| id >= m.min_id && id <= m.max_id)
                {
                    let shard = self
                        .fetch_pack_dir_shard(&state.domain, meta.node_id)
                        .await?;
                    if let Some(entry) = shard
                        .binary_search_by_key(&id, |(d, _)| *d)
                        .ok()
                        .map(|idx| &shard[idx].1)
                    {
                        if entry.location.domain() != &state.domain {
                            return Err(StoreError::InvalidResponse {
                                message: "pack-dir entry crosses disclosure domain boundary"
                                    .to_owned(),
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
                                let nonce_arr: [u8; NONCE_BYTES] = nonce
                                    .as_slice()
                                    .try_into()
                                    .map_err(|_| StoreError::InvalidResponse {
                                        message: "invalid nonce length in pack-dir Main location"
                                            .to_owned(),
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
                                let nonce_arr: [u8; NONCE_BYTES] = nonce
                                    .as_slice()
                                    .try_into()
                                    .map_err(|_| StoreError::InvalidResponse {
                                        message:
                                            "invalid nonce length in pack-dir WalDelta location"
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
                    }
                }
            }
        }

        // 3. Fallback for uncompacted main packs under `<domain>/packs/` using
        //    paginated `list_prefix_page` and bounded-LRU cached `.idx` files.
        self.locate_in_main_packs(&state.domain, kind, id).await
    }

    /// Resolves `domain` and batch-checks resolvability for `items`, excluding
    /// tombstoned packs.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on store I/O or verification failure.
    pub async fn has_objects(
        &self,
        domain: &Domain,
        items: &[(Kind, Digest)],
    ) -> Result<Vec<bool>, StoreError> {
        let state = self.resolve_domain(domain).await?;
        self.has_objects_in_state(&state, items).await
    }

    /// Batch-checks whether each `(Kind, Digest)` in `items` is resolvable in
    /// `state` (across live WAL delta packs, L1 `pack-dir`, and uncompacted
    /// main packs under `<domain>/packs/`), excluding any pack carrying a GC
    /// tombstone under `gc/trash/<domain>/`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on store I/O or index/shard verification failure.
    pub async fn has_objects_in_state(
        &self,
        state: &ResolvedDomainCatalog,
        items: &[(Kind, Digest)],
    ) -> Result<Vec<bool>, StoreError> {
        if items.is_empty() {
            return Ok(Vec::new());
        }

        let tombstoned = self.list_tombstoned_pack_keys(&state.domain).await?;
        let wanted: BTreeSet<(Kind, Digest)> = items.iter().copied().collect();
        let mut present: BTreeSet<(Kind, Digest)> = BTreeSet::new();

        // 1. Check live uncompacted WAL delta pack indexes (excluding tombstoned).
        for (writer, pack_id, nonce) in &state.wal_delta_packs {
            let pack_key = (WalKey::DeltaPack {
                domain: state.domain.clone(),
                writer: writer.clone(),
                id: *pack_id,
                nonce: *nonce,
            })
            .render()?;
            if tombstoned.contains(&pack_key) {
                continue;
            }
            let idx_key = (WalKey::DeltaIndex {
                domain: state.domain.clone(),
                writer: writer.clone(),
                id: *pack_id,
                nonce: *nonce,
            })
            .render()?;
            if let Some(idx) = self.fetch_pack_index(&idx_key).await? {
                for &(kind, id) in &wanted {
                    if !present.contains(&(kind, id)) && idx.lookup(kind, &id).is_some() {
                        present.insert((kind, id));
                    }
                }
                if present.len() == wanted.len() {
                    return Ok(items.iter().map(|item| present.contains(item)).collect());
                }
            }
        }

        // 2. Check L1 `pack-dir` index + only shards covering remaining wanted digests.
        if let Some(ref manifest) = state.manifest
            && manifest.pack_dir_root != Digest::ZERO
        {
            let pd_root_key = (CatalogKey::PackDir {
                domain: state.domain.clone(),
                node_id: manifest.pack_dir_root,
            })
            .render()?;
            if let Some(got_root) = self.store.get(&pd_root_key).await? {
                let shard_metas = decode_pack_dir_index(&got_root.value)?;
                if pack_dir_tree_root(&shard_metas)? != manifest.pack_dir_root {
                    return Err(StoreError::InvalidResponse {
                        message: "pack-dir root index failed digest verification".to_owned(),
                    });
                }

                let mut by_shard: BTreeMap<Digest, Vec<(Kind, Digest)>> = BTreeMap::new();
                for &(kind, id) in wanted.difference(&present) {
                    if let Some(meta) = shard_metas
                        .iter()
                        .find(|m| id >= m.min_id && id <= m.max_id)
                    {
                        by_shard.entry(meta.node_id).or_default().push((kind, id));
                    }
                }

                for (node_id, shard_items) in by_shard {
                    let shard = self.fetch_pack_dir_shard(&state.domain, node_id).await?;
                    for (kind, id) in shard_items {
                        let Some(entry) = shard
                            .binary_search_by_key(&id, |(d, _)| *d)
                            .ok()
                            .map(|idx| &shard[idx].1)
                        else {
                            continue;
                        };
                        if entry.location.domain() != &state.domain {
                            return Err(StoreError::InvalidResponse {
                                message: "pack-dir entry crosses disclosure domain boundary"
                                    .to_owned(),
                            });
                        }
                        let Some(pack_key) = entry.location.pack_key() else {
                            return Err(StoreError::InvalidResponse {
                                message: "pack-dir entry contains invalid pack location".to_owned(),
                            });
                        };
                        if tombstoned.contains(&pack_key) {
                            continue;
                        }
                        let idx_key = match &entry.location {
                            PackLocation::Main {
                                domain,
                                pack_id,
                                nonce,
                            } => {
                                let nonce_arr: [u8; NONCE_BYTES] = nonce
                                    .as_slice()
                                    .try_into()
                                    .map_err(|_| StoreError::InvalidResponse {
                                        message: "invalid nonce length in pack-dir Main location"
                                            .to_owned(),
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
                                let nonce_arr: [u8; NONCE_BYTES] = nonce
                                    .as_slice()
                                    .try_into()
                                    .map_err(|_| StoreError::InvalidResponse {
                                        message:
                                            "invalid nonce length in pack-dir WalDelta location"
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
                            && idx.lookup(kind, &id).is_some()
                        {
                            present.insert((kind, id));
                        }
                    }
                }
                if present.len() == wanted.len() {
                    return Ok(items.iter().map(|item| present.contains(item)).collect());
                }
            }
        }

        // 3. Fallback for uncompacted main packs under `<domain>/packs/` (excluding tombstoned).
        let main_packs = self.refresh_complete_main_packs(&state.domain).await?;
        for (pack_id, nonce) in main_packs {
            let pack_key = (StoreKey::Pack {
                domain: state.domain.clone(),
                id: pack_id,
                nonce,
            })
            .render()?;
            if tombstoned.contains(&pack_key) {
                continue;
            }
            let idx_key = (StoreKey::Index {
                domain: state.domain.clone(),
                id: pack_id,
                nonce,
            })
            .render()?;
            if let Some(idx) = self.fetch_pack_index(&idx_key).await? {
                for &(kind, id) in &wanted {
                    if !present.contains(&(kind, id)) && idx.lookup(kind, &id).is_some() {
                        present.insert((kind, id));
                    }
                }
                if present.len() == wanted.len() {
                    break;
                }
            }
        }

        Ok(items.iter().map(|item| present.contains(item)).collect())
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
pub struct DemandPackReader<B: ?Sized> {
    catalog: Arc<CatalogClient<B>>,
    decoded_objects: Mutex<ByteBudgetLru<(Domain, Kind, Digest), Bytes>>,
    codec: HardenedZstdCodec,
}

impl<B: ?Sized> std::fmt::Debug for DemandPackReader<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DemandPackReader").finish()
    }
}

impl<B: ObjectStore + ?Sized + 'static> DemandPackReader<B> {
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

#[cfg(all(test, feature = "memory"))]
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
            endorsements: Vec::new(),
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

    #[tokio::test]
    async fn catalog_client_strict_trust_freshness_endorsements_pagination_variants_and_main_pack_fallback()
     {
        use terrane_authz::{
            Grant, Pattern, RootBlock, Verb, WRITER_ID_CLAIM_KEY, issue_token_ed25519,
        };
        use terrane_catalog::provenance::{DigestTarget, Endorsement, ScopedLabel, TrustScope};
        use terrane_format::records::Tombstone;

        let store = Arc::new(MemoryBucket::with_clock(1_700_000_100, 0));
        let dyn_store: Arc<dyn ObjectStore> = store.clone();

        let issuer_sk = SigningKey::from_bytes(&[0x11; 32]);
        let holder_sk = SigningKey::from_bytes(&[0x12; 32]);
        let snap_sk = SigningKey::from_bytes(&[0x13; 32]);
        let ts_sk = SigningKey::from_bytes(&[0x14; 32]);
        let endorser_sk = SigningKey::from_bytes(&[0x15; 32]);
        let sig_scheme = Ed25519StrictScheme;

        let issuer_pk = issuer_sk.verifying_key().to_bytes().to_vec();
        let snap_pk = snap_sk.verifying_key().to_bytes().to_vec();
        let ts_pk = ts_sk.verifying_key().to_bytes().to_vec();
        let endorser_pk = endorser_sk.verifying_key().to_bytes().to_vec();

        // 1. Strict config fails closed on empty trust keys and missing STORE/Snapshot/Timestamp.
        let bad_empty_keys = CatalogClient::new(
            Arc::clone(&dyn_store),
            CatalogClientConfig::strict(Vec::new(), vec![snap_pk.clone()], vec![ts_pk.clone()]),
        );
        assert!(
            bad_empty_keys
                .resolve_domain(&Domain::Public)
                .await
                .is_err()
        );

        let strict_cfg = CatalogClientConfig::strict(
            vec![issuer_pk.clone()],
            vec![snap_pk.clone()],
            vec![ts_pk.clone()],
        );
        let strict_client = CatalogClient::new(Arc::clone(&dyn_store), strict_cfg.clone());
        // Missing STORE fails closed!
        assert!(strict_client.resolve_domain(&Domain::Public).await.is_err());

        // Write STORE -> missing Timestamp still fails closed!
        let store_rec = StoreRecord::new([0x88; 16]);
        let Ok(store_bytes) = store_rec.encode() else {
            panic!("encode STORE");
        };
        assert!(matches!(
            store.create("STORE", Bytes::from(store_bytes)).await,
            Ok(CreateOutcome::Created { .. })
        ));
        assert!(strict_client.resolve_domain(&Domain::Public).await.is_err());

        // 2. Upload TWO uncompacted main packs under `public/packs/` (NOT in pack-dir!).
        let live_payload = b"uncompacted-main-pack-chunk-live".to_vec();
        let live_id = object_id(Kind::Chunk, &live_payload);
        let Some(live_pack) = close_pack(vec![PackBody {
            kind: Kind::Chunk,
            id: live_id,
            codec: PackCodec::Raw,
            stored: live_payload.clone(),
        }]) else {
            panic!("close live pack");
        };
        let Ok(live_idx) = index_of(&live_pack) else {
            panic!("live index_of");
        };
        let live_nonce = [0xA1u8; NONCE_BYTES];
        let Ok(live_pack_key) = (StoreKey::Pack {
            domain: Domain::Public,
            id: live_idx.pack,
            nonce: live_nonce,
        })
        .render() else {
            panic!("live pack key");
        };
        let Ok(live_idx_key) = (StoreKey::Index {
            domain: Domain::Public,
            id: live_idx.pack,
            nonce: live_nonce,
        })
        .render() else {
            panic!("live idx key");
        };
        let Ok(live_idx_bytes) = encode_index(&live_idx) else {
            panic!("encode live idx");
        };
        assert!(matches!(
            store.create(&live_pack_key, Bytes::from(live_pack)).await,
            Ok(CreateOutcome::Created { .. })
        ));
        assert!(matches!(
            store
                .create(&live_idx_key, Bytes::from(live_idx_bytes))
                .await,
            Ok(CreateOutcome::Created { .. })
        ));

        let tomb_payload = b"uncompacted-main-pack-chunk-tombstoned".to_vec();
        let tomb_id = object_id(Kind::Chunk, &tomb_payload);
        let Some(tomb_pack) = close_pack(vec![PackBody {
            kind: Kind::Chunk,
            id: tomb_id,
            codec: PackCodec::Raw,
            stored: tomb_payload.clone(),
        }]) else {
            panic!("close tomb pack");
        };
        let Ok(tomb_idx) = index_of(&tomb_pack) else {
            panic!("tomb index_of");
        };
        let tomb_nonce = [0xA2u8; NONCE_BYTES];
        let Ok(tomb_pack_key) = (StoreKey::Pack {
            domain: Domain::Public,
            id: tomb_idx.pack,
            nonce: tomb_nonce,
        })
        .render() else {
            panic!("tomb pack key");
        };
        let Ok(tomb_idx_key) = (StoreKey::Index {
            domain: Domain::Public,
            id: tomb_idx.pack,
            nonce: tomb_nonce,
        })
        .render() else {
            panic!("tomb idx key");
        };
        let Ok(tomb_idx_bytes) = encode_index(&tomb_idx) else {
            panic!("encode tomb idx");
        };
        assert!(matches!(
            store.create(&tomb_pack_key, Bytes::from(tomb_pack)).await,
            Ok(CreateOutcome::Created { .. })
        ));
        assert!(matches!(
            store
                .create(&tomb_idx_key, Bytes::from(tomb_idx_bytes))
                .await,
            Ok(CreateOutcome::Created { .. })
        ));
        // Tombstone the second pack under `gc/trash/public/...`.
        let Ok(tomb_key) = (StoreKey::Tombstone {
            domain: Domain::Public,
            id: tomb_idx.pack,
            nonce: tomb_nonce,
        })
        .render() else {
            panic!("tomb key");
        };
        let Ok(tomb_bytes) = (Tombstone {
            epoch: 1,
            written: 1_700_000_050,
        })
        .encode() else {
            panic!("encode tomb");
        };
        assert!(matches!(
            store.create(&tomb_key, Bytes::from(tomb_bytes)).await,
            Ok(CreateOutcome::Created { .. })
        ));

        // 3. Build L1 Hotcache with 3 paginated keys + 2 variants on `item/a` (one endorsed, one recalled).
        let recalled_id = Digest::new([0xDD; 32]);
        let records = normalize_records(&[
            Record {
                rkey: RecordKey {
                    ns: b"artifacts".to_vec(),
                    key: b"item/a".to_vec(),
                    variant_id: Digest::new([0x01; 32]),
                },
                val: EntryValue {
                    content_id: live_id,
                    unsigned_payload_hash: Digest::new([0x21; 32]),
                    writer_token_id: Digest::new([0x31; 32]),
                    metadata: b"endorsed-a".to_vec(),
                    origin_claims: Vec::new(),
                    attested_at: 1_700_000_010,
                    kind: EntryKind::Live,
                },
            },
            Record {
                rkey: RecordKey {
                    ns: b"artifacts".to_vec(),
                    key: b"item/a".to_vec(),
                    variant_id: Digest::new([0x02; 32]),
                },
                val: EntryValue {
                    content_id: tomb_id,
                    unsigned_payload_hash: Digest::new([0x22; 32]),
                    writer_token_id: Digest::new([0x32; 32]),
                    metadata: b"unendorsed-a".to_vec(),
                    origin_claims: Vec::new(),
                    attested_at: 1_700_000_020,
                    kind: EntryKind::Live,
                },
            },
            Record {
                rkey: RecordKey {
                    ns: b"artifacts".to_vec(),
                    key: b"item/a".to_vec(),
                    variant_id: Digest::new([0x03; 32]),
                },
                val: EntryValue {
                    content_id: recalled_id,
                    unsigned_payload_hash: Digest::new([0x23; 32]),
                    writer_token_id: Digest::new([0x33; 32]),
                    metadata: b"recalled-a".to_vec(),
                    origin_claims: Vec::new(),
                    attested_at: 1_700_000_030,
                    kind: EntryKind::Live,
                },
            },
            Record {
                rkey: RecordKey {
                    ns: b"artifacts".to_vec(),
                    key: b"item/b".to_vec(),
                    variant_id: Digest::new([0x04; 32]),
                },
                val: EntryValue {
                    content_id: live_id,
                    unsigned_payload_hash: Digest::new([0x24; 32]),
                    writer_token_id: Digest::new([0x34; 32]),
                    metadata: b"meta-b".to_vec(),
                    origin_claims: Vec::new(),
                    attested_at: 1_700_000_010,
                    kind: EntryKind::Live,
                },
            },
            Record {
                rkey: RecordKey {
                    ns: b"artifacts".to_vec(),
                    key: b"item/c".to_vec(),
                    variant_id: Digest::new([0x05; 32]),
                },
                val: EntryValue {
                    content_id: live_id,
                    unsigned_payload_hash: Digest::new([0x25; 32]),
                    writer_token_id: Digest::new([0x35; 32]),
                    metadata: b"meta-c".to_vec(),
                    origin_claims: Vec::new(),
                    attested_at: 1_700_000_010,
                    kind: EntryKind::Live,
                },
            },
        ]);

        let Ok((hc, hc_shards)) = build_hotcache_with_shards(&records, 1024) else {
            panic!("hotcache");
        };
        let Ok(hc_hash) = hotcache_digest(&hc) else {
            panic!("hc_hash");
        };
        let Ok(hc_key) = (CatalogKey::Hotcache {
            domain: Domain::Public,
            digest: hc_hash,
        })
        .render() else {
            panic!("hc_key");
        };
        let Ok(hc_bytes) = hc.encode() else {
            panic!("hc encode");
        };
        assert!(matches!(
            store.create(&hc_key, Bytes::from(hc_bytes)).await,
            Ok(CreateOutcome::Created { .. })
        ));
        for (node_id, shard_recs) in &hc_shards {
            let Ok(sb) = encode_shard(shard_recs) else {
                panic!("encode shard");
            };
            let Ok(sk) = (CatalogKey::HotcacheShard {
                domain: Domain::Public,
                node_id: *node_id,
            })
            .render() else {
                panic!("shard key");
            };
            assert!(matches!(
                store.create(&sk, Bytes::from(sb)).await,
                Ok(CreateOutcome::Created { .. })
            ));
        }

        // 4. Write Manifest(seq=2), signed Snapshot, and signed Timestamp (`issued_at = 1_700_000_103`,
        //    which is 3s ahead of store_now = 1_700_000_100 -> allowed under DEFAULT_MAX_CLOCK_SKEW_SECS = 5).
        let recalls = RecallSet::new(canonicalize_recalls(&[RecallEntry {
            target: RecallTarget::ContentDigest(recalled_id),
            reason: b"bad".to_vec(),
            recalled_at: 1_700_000_040,
        }]));
        let manifest = Manifest {
            catalog_id: store_rec.catalog_id().to_vec(),
            domain: Domain::Public,
            seq: 2,
            prev_seq: 1,
            prev_manifest_hash: GENESIS_HASH,
            tree_root: hc.root,
            pack_dir_root: Digest::ZERO,
            watermarks: Vec::new(),
            recall_root: recalls.root(),
            hotcache_hash: hc_hash,
            compactor_epoch: 1,
            created_at: 1_700_000_060,
        };
        let Ok(m_bytes) = manifest.encode() else {
            panic!("manifest encode");
        };
        let Ok(m_key) = (CatalogKey::Manifest {
            domain: Domain::Public,
            epoch: 1,
            seq: 2,
        })
        .render() else {
            panic!("m_key");
        };
        let Ok(latest_key) = (CatalogKey::ManifestLatest {
            domain: Domain::Public,
        })
        .render() else {
            panic!("latest_key");
        };
        assert!(matches!(
            store.create(&m_key, Bytes::from(m_bytes.clone())).await,
            Ok(CreateOutcome::Created { .. })
        ));
        assert!(matches!(
            store.create(&latest_key, Bytes::from(m_bytes)).await,
            Ok(CreateOutcome::Created { .. })
        ));

        let Ok(mut snap) = Snapshot::of_manifest(&manifest, recalls, Vec::new(), Vec::new()) else {
            panic!("snap");
        };
        assert!(snap.sign(&sig_scheme, snap_sk.as_bytes()).is_ok());
        let Ok(snap_digest) = snap.digest() else {
            panic!("snap digest");
        };
        let Ok(snap_bytes) = snap.encode() else {
            panic!("snap encode");
        };
        let Ok(snap_key) = (CatalogKey::Snapshot {
            domain: Domain::Public,
            epoch: 1,
            seq: 2,
        })
        .render() else {
            panic!("snap_key");
        };
        assert!(matches!(
            store.create(&snap_key, Bytes::from(snap_bytes)).await,
            Ok(CreateOutcome::Created { .. })
        ));

        let mut ts = Timestamp {
            catalog_id: store_rec.catalog_id().to_vec(),
            domain: Domain::Public,
            snapshot_seq: 2,
            snapshot_hash: snap_digest,
            issued_at: 1_700_000_103,
            expires_at: 1_700_000_200,
            signer: Vec::new(),
            signature: Vec::new(),
        };
        assert!(ts.sign(&sig_scheme, ts_sk.as_bytes()).is_ok());
        let Ok(ts_bytes) = ts.encode() else {
            panic!("ts encode");
        };
        let Ok(ts_key) = (CatalogKey::Timestamp {
            domain: Domain::Public,
        })
        .render() else {
            panic!("ts_key");
        };
        assert!(matches!(
            store.create(&ts_key, Bytes::from(ts_bytes)).await,
            Ok(CreateOutcome::Created { .. })
        ));

        // 5. Write a signed positive Endorsement (`qa=passed`) targeting `item/a` -> `live_id`.
        let mut endorsement = Endorsement {
            target: DigestTarget {
                catalog_id: store_rec.catalog_id().to_vec(),
                domain: Domain::Public,
                ns: b"artifacts".to_vec(),
                key: b"item/a".to_vec(),
                content_id: live_id,
                closure_digest: None,
            },
            label_key: b"qa".to_vec(),
            label_value: b"passed".to_vec(),
            expires_at: Some(1_700_000_500),
            endorser: Vec::new(),
            signature: Vec::new(),
        };
        assert!(
            endorsement
                .sign(&sig_scheme, endorser_sk.as_bytes())
                .is_ok()
        );
        let Ok(e_bytes) = endorsement.encode() else {
            panic!("encode endorsement");
        };
        let e_id = blake3::hash(&e_bytes);
        let Ok(e_key) = (CatalogKey::Endorsement {
            domain: Domain::Public,
            target_digest: live_id,
            id: Digest::new(*e_id.as_bytes()),
        })
        .render() else {
            panic!("endorsement key");
        };
        assert!(matches!(
            store.create(&e_key, Bytes::from(e_bytes)).await,
            Ok(CreateOutcome::Created { .. })
        ));

        // Also exercise WalPublisher<dyn ObjectStore> directly over `Arc<dyn ObjectStore>`!
        let Some(pat) = Pattern::parse(b"**") else {
            panic!("pattern");
        };
        let tok_root = RootBlock {
            subject: b"dyn-writer".to_vec(),
            grants: vec![Grant {
                domain: Domain::Public,
                pattern: pat,
                verbs: vec![Verb::Read, Verb::Commit],
            }],
            expiry: 2_000_000_000,
            holder: holder_sk.verifying_key().to_bytes().to_vec(),
            claims: vec![(WRITER_ID_CLAIM_KEY.to_vec(), b"dyn-w".to_vec())],
        };
        let Ok(token) = issue_token_ed25519(&issuer_sk, tok_root) else {
            panic!("issue token");
        };
        let pub_dyn = crate::writer::WalPublisher::new(
            Arc::clone(&dyn_store),
            Domain::Public,
            b"dyn-w".to_vec(),
            token,
            &holder_sk,
            Arc::new(crate::clock::ManualClock::new(100, 1_700_000_100)),
        );
        assert!(pub_dyn.publish(Vec::new(), &[]).await.is_ok());

        // 6. Strict client with positive quorum policy selects ONLY the endorsed variant!
        let mut policy_cfg = strict_cfg;
        policy_cfg.policies.push(QuorumPolicy {
            label_key: b"qa".to_vec(),
            label_value: b"passed".to_vec(),
            authorized_endorsers: vec![endorser_pk],
            threshold: 1,
        });
        let client = Arc::new(CatalogClient::new(Arc::clone(&dyn_store), policy_cfg));
        let Ok(state) = client.resolve_domain(&Domain::Public).await else {
            panic!("strict resolve_domain");
        };
        assert_eq!(state.endorsements.len(), 1);

        let endorsed_tier = Tier {
            name: b"qa-tier".to_vec(),
            required_labels: vec![ScopedLabel::new(
                TrustScope::Endorsed,
                b"qa".to_vec(),
                b"passed".to_vec(),
            )],
            priority: 10,
            allow_fallback_on_miss: false,
            allow_fallback_on_recall: false,
        };
        let open_tier = Tier {
            name: b"open".to_vec(),
            required_labels: Vec::new(),
            priority: 1,
            allow_fallback_on_miss: true,
            allow_fallback_on_recall: false,
        };

        // Strict freshness with 3s forward skew passes under DEFAULT_MAX_CLOCK_SKEW_SECS (5s).
        let strict_sel = Selector {
            tiers: vec![endorsed_tier.clone()],
            required_local: Vec::new(),
            freshness: FreshnessMode::Strict { max_age: 60 },
            local_floor_seq: 2,
        };
        let Ok(Some(winner)) = client
            .get_record_in_state(&state, b"artifacts", b"item/a", &strict_sel)
            .await
        else {
            panic!("expected endorsed winner");
        };
        assert_eq!(winner.metadata, b"endorsed-a");
        assert!(client.get_manifest_in_state(&state, &strict_sel).is_ok());

        // Rollback floor > 2 fails closed across get_record / get_filtered_variants / scan / manifest!
        let rolled_back_sel = Selector {
            local_floor_seq: 3,
            ..strict_sel.clone()
        };
        assert!(
            client
                .get_record_in_state(&state, b"artifacts", b"item/a", &rolled_back_sel)
                .await
                .is_err()
        );
        assert!(
            client
                .get_filtered_variants_in_state(&state, b"artifacts", b"item/a", &rolled_back_sel)
                .await
                .is_err()
        );
        assert!(
            client
                .prefix_scan_page_in_state(
                    &state,
                    b"artifacts",
                    b"item/",
                    &rolled_back_sel,
                    None,
                    10
                )
                .await
                .is_err()
        );
        assert!(
            client
                .get_manifest_in_state(&state, &rolled_back_sel)
                .is_err()
        );

        // Strict freshness past expiry fails closed!
        let mut stale_state = state.clone();
        stale_state.store_now = 1_700_000_250;
        assert!(
            client
                .get_record_in_state(&stale_state, b"artifacts", b"item/a", &strict_sel)
                .await
                .is_err()
        );

        // 7. `get_filtered_variants_in_state` matches gateway `?all=1` semantics:
        //    returns all non-recalled variants in winning tier (2 live variants, excluding recalled!).
        let open_sel = Selector {
            tiers: vec![open_tier],
            required_local: Vec::new(),
            freshness: FreshnessMode::Strict { max_age: 60 },
            local_floor_seq: 2,
        };
        let Ok(all_variants) = client
            .get_filtered_variants_in_state(&state, b"artifacts", b"item/a", &open_sel)
            .await
        else {
            panic!("get_filtered_variants_in_state");
        };
        assert_eq!(all_variants.len(), 2);
        assert!(all_variants.iter().all(|v| v.content_id != recalled_id));

        // 8. Keyset-paginated `prefix_scan_page_in_state` walks all 3 keys across 2 pages!
        let Ok((page1, cursor1)) = client
            .prefix_scan_page_in_state(&state, b"artifacts", b"item/", &open_sel, None, 2)
            .await
        else {
            panic!("scan page 1");
        };
        assert_eq!(page1.len(), 2);
        assert_eq!(page1[0].key, b"item/a");
        assert_eq!(page1[1].key, b"item/b");
        assert_eq!(cursor1.as_deref(), Some(b"item/b".as_slice()));

        let Ok((page2, cursor2)) = client
            .prefix_scan_page_in_state(
                &state,
                b"artifacts",
                b"item/",
                &open_sel,
                cursor1.as_deref(),
                2,
            )
            .await
        else {
            panic!("scan page 2");
        };
        assert_eq!(page2.len(), 1);
        assert_eq!(page2[0].key, b"item/c");
        assert_eq!(cursor2, None);

        // 9. Uncompacted main-pack fallback locates `live_id` AND `tomb_id` for reads via
        //    DemandPackReader<dyn ObjectStore>, while `has_objects_in_state` excludes tombstoned packs!
        let reader = Arc::new(DemandPackReader::new(
            Arc::clone(&client),
            DEFAULT_OBJECT_CACHE_BYTES,
        ));
        let Ok(Some(got_live)) = reader
            .get_object_in_state(&state, Kind::Chunk, live_id)
            .await
        else {
            panic!("read uncompacted main pack live_id");
        };
        assert_eq!(got_live.as_ref(), live_payload.as_slice());

        let Ok(Some(got_tomb)) = reader
            .get_object_in_state(&state, Kind::Chunk, tomb_id)
            .await
        else {
            panic!("read tombstoned main pack tomb_id");
        };
        assert_eq!(got_tomb.as_ref(), tomb_payload.as_slice());

        let missing_id = Digest::new([0xFF; 32]);
        let Ok(has_bits) = client
            .has_objects_in_state(
                &state,
                &[
                    (Kind::Chunk, live_id),
                    (Kind::Chunk, tomb_id),
                    (Kind::Manifest, live_id),
                    (Kind::Chunk, missing_id),
                ],
            )
            .await
        else {
            panic!("has_objects_in_state");
        };
        assert_eq!(has_bits, vec![true, false, false, false]);
    }
}
