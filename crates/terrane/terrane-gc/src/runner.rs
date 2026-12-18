//! Production unified two-mark catalog garbage collector engine (`Collector`).
//!
//! Implements the complete operational lifecycle specified in
//! `Terrane.Collect.Catalog`:
//!
//! 1. **Lease fencing** on `gc/lease` with monotonic `CLOCK_BOOTTIME` deadlines
//!    (`expiry - safety_margin_secs`), ensuring no destructive operation is ever
//!    issued past the fencing deadline.
//! 2. **Orphan tombstone sweep** across `gc/trash/` (main packs) and
//!    `gc/trash-wal/` (WAL delta packs) when the `.idx` is already absent.
//! 3. **Two-phase Mark** (`markStart` → Phase 1 root snapshot strictly under
//!    `CatalogTiming::mark_budget` → Phase 2 bounded TRNPACK object-graph walk
//!    with lease renewal → `markEnd`).
//! 4. **Two-phase Pack GC** (`gc/trash/` and `gc/trash-wal/`): restore needed
//!    tombstoned packs, delete doomed waited packs in strict
//!    **`.idx` → `.pack` → tombstone** order, reclaim unpaired orphan files, and
//!    sequentially tombstone spare packs.
//! 5. **Two-phase `StoredMeta` GC** (`gc/trash-meta/`): restore live metadata
//!    artifacts, delete doomed waited artifacts (`target` → `gc/trash-meta/`),
//!    and tombstone unreferenced immutable hotcaches, shards, pack-dir nodes,
//!    and snapshots.
//! 6. **WAL deletion and evidence-based quarantine** (`gc/quarantine-wal/`):
//!    delete compacted WAL segments past `grace`, quarantine stuck WAL segments
//!    only with concrete evidence (`corrupt`, `gap`, or `chain_broken`) and
//!    `w.created_at + list_lag < latest_manifest.created_at`, and delete
//!    quarantined WALs after `grace`.
//! 7. **Superseded manifest deletion** (`deleteManifest`) once unpinned and
//!    past `grace`.
//! 8. **Safe recall draining** (`pruneRecall`): drains expired `TokenId`
//!    recalls only after all referencing L1/WAL variants are gone past
//!    `list_lag + grace`; never auto-prunes `ContentDigest` or
//!    `UnsignedPayload` recalls.
//! 9. **Stale probe sweep** (`deleteProbe`) for `PROBE/` keys older than
//!    `grace`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use bytes::Bytes;
use terrane_authz::{Ed25519TokenScheme, Envelope, well_formed};
use terrane_catalog::hotcache::{Hotcache, hotcache_digest};
use terrane_catalog::multimap::{
    Manifest, Record, decode_shard, manifest_hash, record_of_attributed,
    resolve_latest_manifest_keyed, shard_digest, shard_tree_root,
};
use terrane_catalog::pack_dir::{decode_pack_dir_index, pack_dir_tree_root};
use terrane_catalog::provenance::{ScopedLabel, TrustScope, Variant};
use terrane_catalog::recall::{
    DrainState, FreshnessMode, RecallEntry, RecallTarget, Snapshot, check_freshness,
    may_prune_tombstone,
};
use terrane_catalog::wal::{
    Budget, GENESIS_HASH, PulledSegment, WalSegment, attribute_segment, merkle_root,
    validate_segment, within_budget,
};
use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::ident::{hex_encode, object_id};
use terrane_core::refs::{REFS_NAMESPACE, RefOp, decode_ref_op};
use terrane_format::commit::{Ed25519StrictScheme, decode_commit};
use terrane_format::domain::Domain;
use terrane_format::keys::{CatalogKey, NONCE_BYTES, StoreKey};
use terrane_format::manifest::decode_manifest;
use terrane_format::node::{StoredEntry, StoredNode, decode_node};
use terrane_format::records::{
    Lease, MetaTombstone, StoreRecord, Tombstone, WalQuarantine, lease_takeover, lease_vacant,
};
use terrane_format::wal_keys::WalKey;
use terrane_pack::{
    HardenedZstdCodec, IndexRow, PackCodec, PackIndex, ZstdCodec, decode_index, extract_frame,
    max_decompressed, span,
};
use terrane_store::{
    Clock, CreateOutcome, LeaseTiming, NonceSource, ObjectStore, OpenMode, SwapOutcome, TypedStore,
};

use crate::error::GcError;
use crate::protocol::{CatalogTiming, catalog_variant_objects};

/// Configuration for [`Collector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcConfig {
    /// Operator-facing holder identity written into `gc/lease`.
    pub holder: String,
    /// Unified catalog GC timing parameters (`CatalogTiming::standard()` by default).
    pub timing: CatalogTiming,
    /// Lease duration in seconds per acquisition or renewal.
    pub lease_term_secs: u64,
    /// Monotonic `CLOCK_BOOTTIME` safety margin subtracted from `lease_term_secs`
    /// to form the hard fencing deadline before lease expiry.
    pub safety_margin_secs: u64,
    /// Trusted 32-byte Ed25519 token issuer public keys used to cryptographically
    /// validate WAL segment capability tokens and signatures. When empty,
    /// structural header, catalog-binding, Merkle-root, and budget checks are
    /// still enforced.
    pub issuer_keys: Vec<Vec<u8>>,
    /// Optional trusted 32-byte Ed25519 Snapshot authority public keys used to
    /// verify companion L1 `Snapshot` signatures before treating a manifest as
    /// accepted.
    pub snapshot_keys: Vec<Vec<u8>>,
    /// When `true`, compute the plan without mutating or deleting store objects.
    pub dry_run: bool,
}

impl Default for GcConfig {
    fn default() -> Self {
        Self {
            holder: "terrane-gc".to_owned(),
            timing: CatalogTiming::standard(),
            lease_term_secs: 300,
            safety_margin_secs: Lease::DEFAULT_LEASE_MARGIN,
            issuer_keys: Vec::new(),
            snapshot_keys: Vec::new(),
            dry_run: false,
        }
    }
}

impl GcConfig {
    /// Validates timing and lease safety bounds.
    ///
    /// # Errors
    ///
    /// Returns [`GcError::InvalidTiming`] or [`GcError::InvalidConfig`] on
    /// invalid settings.
    pub fn validate(&self) -> Result<(), GcError> {
        if !self.timing.is_valid() {
            return Err(GcError::InvalidTiming);
        }
        if self.holder.is_empty() {
            return Err(GcError::InvalidConfig {
                reason: "holder name must be non-empty",
            });
        }
        if self.lease_term_secs == 0 || self.safety_margin_secs >= self.lease_term_secs {
            return Err(GcError::InvalidConfig {
                reason: "safety_margin_secs must be strictly less than lease_term_secs",
            });
        }
        if self.issuer_keys.iter().any(|k| k.len() != 32) {
            return Err(GcError::InvalidConfig {
                reason: "issuer_keys entries must each be 32-byte Ed25519 public keys",
            });
        }
        if self.snapshot_keys.iter().any(|k| k.len() != 32) {
            return Err(GcError::InvalidConfig {
                reason: "snapshot_keys entries must each be 32-byte Ed25519 public keys",
            });
        }
        Ok(())
    }
}

/// Active lease held by a running [`Collector`], bounded by a monotonic
/// `CLOCK_BOOTTIME` fencing deadline.
#[derive(Debug, Clone)]
pub struct ActiveLease {
    /// Store identity read from `STORE`.
    pub store_record: StoreRecord,
    /// Current lease record stored at `gc/lease`.
    pub lease: Lease,
    /// Current entity tag of `gc/lease`.
    pub etag: String,
    /// Hard `CLOCK_BOOTTIME` deadline after which no destructive request may be issued.
    pub fencing_deadline_boottime: u64,
    /// Most recent store clock observed while acquiring or renewing the lease.
    pub store_now: u64,
}

impl ActiveLease {
    /// Returns `Ok(())` only if `clock.boottime_secs() < self.fencing_deadline_boottime`.
    ///
    /// # Errors
    ///
    /// Returns [`GcError::LeaseFencingExpired`] once the monotonic fencing
    /// deadline is reached.
    pub fn ensure_fenced(&self, clock: &dyn Clock) -> Result<(), GcError> {
        if clock.boottime_secs() >= self.fencing_deadline_boottime {
            return Err(GcError::LeaseFencingExpired);
        }
        Ok(())
    }
}

/// Summary counters returned by [`Collector::run_cycle`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GcReport {
    /// Lease epoch held during this cycle.
    pub lease_epoch: u64,
    /// Number of domains discovered during Phase 1 mark.
    pub domains_scanned: usize,
    /// Number of L1 manifests inspected during Phase 1 mark.
    pub manifests_scanned: usize,
    /// Number of L0 WAL segments inspected during Phase 1 mark.
    pub wals_scanned: usize,
    /// Total live content-addressed objects discovered during Phase 2 mark.
    pub live_objects: usize,
    /// Number of orphan pack tombstones swept (absent `.idx`).
    pub orphan_tombstones_swept: usize,
    /// Number of unpaired orphan `.pack` or `.idx` files reclaimed after `grace`.
    pub orphan_files_reclaimed: usize,
    /// Number of spare packs newly tombstoned (`gc/trash/` or `gc/trash-wal/`).
    pub packs_tombstoned: usize,
    /// Number of tombstoned packs restored because a live object or WAL needed them.
    pub packs_restored: usize,
    /// Number of doomed packs deleted in `.idx -> .pack -> tombstone` order.
    pub packs_deleted: usize,
    /// Number of unreferenced `StoredMeta` artifacts tombstoned under `gc/trash-meta/`.
    pub meta_tombstoned: usize,
    /// Number of tombstoned `StoredMeta` artifacts restored.
    pub meta_restored: usize,
    /// Number of doomed `StoredMeta` artifacts deleted (`target -> gc/trash-meta/`).
    pub meta_deleted: usize,
    /// Number of drained L0 WAL segments deleted normally.
    pub wals_deleted: usize,
    /// Number of stuck/corrupt/gapped WAL segments newly quarantined under `gc/quarantine-wal/`.
    pub wals_quarantined: usize,
    /// Number of quarantined WAL segments deleted after `grace`.
    pub quarantined_wals_deleted: usize,
    /// Number of expired superseded L1 manifests deleted.
    pub manifests_deleted: usize,
    /// Number of drained expired `TokenId` recall records pruned.
    pub recalls_pruned: usize,
    /// Number of stale `PROBE/` keys deleted.
    pub probes_deleted: usize,
}

/// Distinguishes a main-store pack from a writer-scoped WAL delta pack.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum PackIdent {
    Main {
        domain: Domain,
        id: Digest,
        nonce: [u8; NONCE_BYTES],
    },
    WalDelta {
        domain: Domain,
        writer: Vec<u8>,
        id: Digest,
        nonce: [u8; NONCE_BYTES],
    },
}

impl PackIdent {
    fn domain(&self) -> &Domain {
        match self {
            Self::Main { domain, .. } | Self::WalDelta { domain, .. } => domain,
        }
    }

    fn pack_key(&self) -> Result<String, GcError> {
        match self {
            Self::Main { domain, id, nonce } => Ok(StoreKey::Pack {
                domain: domain.clone(),
                id: *id,
                nonce: *nonce,
            }
            .render()?),
            Self::WalDelta {
                domain,
                writer,
                id,
                nonce,
            } => Ok(WalKey::DeltaPack {
                domain: domain.clone(),
                writer: writer.clone(),
                id: *id,
                nonce: *nonce,
            }
            .render()?),
        }
    }

    fn index_key(&self) -> Result<String, GcError> {
        match self {
            Self::Main { domain, id, nonce } => Ok(StoreKey::Index {
                domain: domain.clone(),
                id: *id,
                nonce: *nonce,
            }
            .render()?),
            Self::WalDelta {
                domain,
                writer,
                id,
                nonce,
            } => Ok(WalKey::DeltaIndex {
                domain: domain.clone(),
                writer: writer.clone(),
                id: *id,
                nonce: *nonce,
            }
            .render()?),
        }
    }

    fn tombstone_key(&self) -> Result<StoreKey, GcError> {
        match self {
            Self::Main { domain, id, nonce } => Ok(StoreKey::Tombstone {
                domain: domain.clone(),
                id: *id,
                nonce: *nonce,
            }),
            Self::WalDelta {
                domain,
                writer,
                id,
                nonce,
            } => Ok(StoreKey::WalTombstone {
                domain: domain.clone(),
                writer: writer.clone(),
                id: *id,
                nonce: *nonce,
            }),
        }
    }
}

#[derive(Debug, Clone)]
struct LivePack {
    ident: PackIdent,
    index: PackIndex,
    born: u64,
    tombstone_since: Option<u64>,
}

#[derive(Debug, Clone)]
struct LoadedManifest {
    key: String,
    domain: Domain,
    epoch: u64,
    seq: u64,
    manifest: Manifest,
    created_at: u64,
    has_verified_snapshot: bool,
    key_and_catalog_valid: bool,
    meta_artifacts: Vec<String>,
    shard_keys: Vec<String>,
}

/// Compact per-unique-shard summary retained during a GC cycle instead of
/// cloning full `Vec<Variant>` allocations into every historical manifest.
#[derive(Debug, Default)]
struct ShardSummary {
    roots: Vec<Digest>,
    matched_recalled_tokens: BTreeSet<Digest>,
}

#[derive(Debug, Clone)]
struct LoadedWal {
    key: String,
    domain: Domain,
    writer: Vec<u8>,
    seq: u64,
    created_at: u64,
    segment: Option<WalSegment>,
    corrupt: bool,
    quarantined_at: Option<u64>,
    quarantine_key: Option<StoreKey>,
    root_digests: Vec<Digest>,
    matched_recalled_tokens: BTreeSet<Digest>,
}

#[derive(Debug, Clone)]
struct LoadedMeta {
    domain: Domain,
    key: String,
    born: u64,
}

#[derive(Debug, Clone)]
struct LoadedMetaTombstone {
    tombstone_key: StoreKey,
    target_key: String,
    since: u64,
}

#[derive(Debug, Clone)]
struct LoadedRecall {
    key: String,
    domain: Option<Domain>,
    entry: RecallEntry,
}

type ObjectIndex = BTreeMap<(Domain, Kind, Digest), Vec<(PackIdent, IndexRow)>>;

/// Maximum number of concurrent object-store `GET`/`get_range`/`DELETE` calls
/// issued in flight during GC mark and sweep phases.
const GC_IO_CONCURRENCY: usize = 16;

/// Number of store operations per chunk between proactive lease-renewal checks.
const GC_LEASE_RENEW_BATCH: usize = GC_IO_CONCURRENCY * 4;

/// Executes `futs` concurrently with at most `concurrency` futures in flight,
/// preserving deterministic input order without requiring `'static`.
async fn run_bounded<T, F>(futs: Vec<F>, concurrency: usize) -> Vec<T>
where
    F: std::future::Future<Output = T>,
{
    let limit = concurrency.max(1);
    let mut results: Vec<Option<T>> = (0..futs.len()).map(|_| None).collect();
    let mut iter = futs.into_iter().enumerate();
    let mut active: Vec<(usize, std::pin::Pin<Box<F>>)> = Vec::with_capacity(limit);

    for _ in 0..limit {
        let Some((idx, fut)) = iter.next() else {
            break;
        };
        active.push((idx, Box::pin(fut)));
    }

    std::future::poll_fn(|cx| {
        let mut i = 0;
        while i < active.len() {
            match active[i].1.as_mut().poll(cx) {
                std::task::Poll::Ready(val) => {
                    let (idx, _) = active.swap_remove(i);
                    results[idx] = Some(val);
                    if let Some((next_idx, next_fut)) = iter.next() {
                        active.push((next_idx, Box::pin(next_fut)));
                    }
                }
                std::task::Poll::Pending => {
                    i += 1;
                }
            }
        }
        if active.is_empty() {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;

    results.into_iter().flatten().collect()
}

/// Production unified two-mark catalog garbage collector over a [`TypedStore`].
pub struct Collector<B: ObjectStore> {
    store: TypedStore<B>,
    clock: Arc<dyn Clock>,
    nonces: Arc<dyn NonceSource>,
    codec: Arc<dyn ZstdCodec + Send + Sync>,
    config: GcConfig,
}

impl<B: ObjectStore> Collector<B> {
    /// Creates a new [`Collector`] using [`HardenedZstdCodec`].
    #[must_use]
    pub fn new(
        store: TypedStore<B>,
        clock: Arc<dyn Clock>,
        nonces: Arc<dyn NonceSource>,
        config: GcConfig,
    ) -> Self {
        Self::with_codec(
            store,
            clock,
            nonces,
            Arc::new(HardenedZstdCodec::default()),
            config,
        )
    }

    /// Creates a new [`Collector`] with an explicit [`ZstdCodec`] implementation.
    #[must_use]
    pub fn with_codec(
        store: TypedStore<B>,
        clock: Arc<dyn Clock>,
        nonces: Arc<dyn NonceSource>,
        codec: Arc<dyn ZstdCodec + Send + Sync>,
        config: GcConfig,
    ) -> Self {
        Self {
            store,
            clock,
            nonces,
            codec,
            config,
        }
    }

    /// Returns a shared reference to the underlying [`TypedStore`].
    #[must_use]
    pub const fn store(&self) -> &TypedStore<B> {
        &self.store
    }

    /// Returns the configured [`NonceSource`].
    #[must_use]
    pub fn nonces(&self) -> &dyn NonceSource {
        self.nonces.as_ref()
    }

    fn compute_fencing_deadline(&self, boot_before: u64) -> u64 {
        boot_before.saturating_add(
            self.config
                .lease_term_secs
                .saturating_sub(self.config.safety_margin_secs),
        )
    }

    /// Acquires or takes over `gc/lease` and establishes the monotonic
    /// `CLOCK_BOOTTIME` fencing deadline.
    ///
    /// Strictly refuses to steal any unexpired lease so a second process can
    /// never hijack an active collector's lease without an epoch bump.
    ///
    /// # Errors
    ///
    /// Returns [`GcError`] on read-only stores, invalid configuration, missing
    /// `STORE`, active lease contention, or store I/O failures.
    pub async fn acquire_lease(&self) -> Result<ActiveLease, GcError> {
        self.config.validate()?;
        if self.store.mode() != OpenMode::ReadWrite {
            return Err(GcError::ReadOnlyStore);
        }

        // Sample monotonic boottime strictly BEFORE `GET STORE` whose
        // `store_now` stamps the initial lease expiry.
        let boot_before = self.clock.boottime_secs();
        let Some(store_res) = self.store.get(&StoreKey::Store).await? else {
            return Err(GcError::MissingStoreRecord);
        };
        let store_record = StoreRecord::decode(&store_res.value)?;

        let existing = self.store.get(&StoreKey::Lease).await?;

        match existing {
            None => {
                let store_now = store_res.store_now;
                let lease = lease_takeover(
                    &store_record,
                    self.config.holder.clone(),
                    store_now,
                    self.config.lease_term_secs,
                    None,
                )?;
                let encoded = Bytes::from(lease.encode()?);
                match self.store.create(&StoreKey::Lease, encoded).await? {
                    CreateOutcome::Created { etag, store_now } => Ok(ActiveLease {
                        store_record,
                        lease,
                        etag,
                        fencing_deadline_boottime: self.compute_fencing_deadline(boot_before),
                        store_now,
                    }),
                    CreateOutcome::Taken => Err(GcError::LeaseLost),
                }
            }
            Some(existing_res) => {
                let current = Lease::decode(&existing_res.value)?;
                let store_now = existing_res.store_now;
                if !lease_vacant(&store_record, store_now, Some(&current)) {
                    return Err(GcError::LeaseHeldByOther {
                        holder: current.holder,
                        expiry: current.expiry,
                    });
                }
                let next_lease = lease_takeover(
                    &store_record,
                    self.config.holder.clone(),
                    store_now,
                    self.config.lease_term_secs,
                    Some(&current),
                )?;
                let encoded = Bytes::from(next_lease.encode()?);
                match self
                    .store
                    .swap(&StoreKey::Lease, &existing_res.etag, encoded)
                    .await?
                {
                    SwapOutcome::Swapped { etag, store_now } => Ok(ActiveLease {
                        store_record,
                        lease: next_lease,
                        etag,
                        fencing_deadline_boottime: self.compute_fencing_deadline(boot_before),
                        store_now,
                    }),
                    SwapOutcome::Mismatch => Err(GcError::LeaseLost),
                }
            }
        }
    }

    /// Renews an already-held [`ActiveLease`] in place without bumping its epoch.
    ///
    /// # Errors
    ///
    /// Returns [`GcError::LeaseFencingExpired`] if the fencing deadline has
    /// already passed, [`GcError::LeaseLost`] if the `gc/lease` CAS failed or
    /// `STORE` rotated, or any store/format error.
    pub async fn renew_lease(&self, active: &mut ActiveLease) -> Result<(), GcError> {
        active.ensure_fenced(self.clock.as_ref())?;
        // Sample monotonic boottime strictly BEFORE `GET STORE` whose
        // `store_now` sets the renewed lease expiry.
        let boot_before = self.clock.boottime_secs();
        let store_now = self.verify_store_uuid(active).await?;

        let mine = active.lease.holding();
        if !active.lease.permits_with_margin(
            &active.store_record,
            &mine,
            store_now,
            self.config.safety_margin_secs,
        ) {
            return Err(GcError::LeaseFencingExpired);
        }

        let renewed = active.lease.renew(store_now, self.config.lease_term_secs)?;
        let encoded = Bytes::from(renewed.encode()?);
        match self
            .store
            .swap(&StoreKey::Lease, &active.etag, encoded)
            .await?
        {
            SwapOutcome::Swapped { etag, store_now } => {
                active.lease = renewed;
                active.etag = etag;
                active.store_now = store_now;
                active.fencing_deadline_boottime = self.compute_fencing_deadline(boot_before);
                Ok(())
            }
            SwapOutcome::Mismatch => Err(GcError::LeaseLost),
        }
    }

    /// Re-reads `STORE` and verifies that both the monotonic fencing deadline
    /// has not passed and `STORE` UUID has not rotated (e.g. via DR `restore`).
    async fn verify_store_uuid(&self, active: &ActiveLease) -> Result<u64, GcError> {
        active.ensure_fenced(self.clock.as_ref())?;
        let Some(store_res) = self.store.get(&StoreKey::Store).await? else {
            return Err(GcError::MissingStoreRecord);
        };
        let current_store = StoreRecord::decode(&store_res.value)?;
        if current_store.uuid != active.store_record.uuid {
            return Err(GcError::LeaseLost);
        }
        Ok(store_res.store_now)
    }

    /// Renews `active` if half of its safe `CLOCK_BOOTTIME` fencing window has
    /// elapsed (matching [`terrane_store::FencedLease`]).
    async fn maybe_renew_lease(&self, active: &mut ActiveLease) -> Result<(), GcError> {
        let now_boot = self.clock.boottime_secs();
        if now_boot >= active.fencing_deadline_boottime {
            return Err(GcError::LeaseFencingExpired);
        }
        let Ok(timing) = LeaseTiming::new(
            self.config.lease_term_secs,
            self.config.safety_margin_secs.max(1),
        ) else {
            return Ok(());
        };
        if active.fencing_deadline_boottime.saturating_sub(now_boot) <= timing.renewal_lead_secs() {
            self.renew_lease(active).await?;
        }
        Ok(())
    }

    /// Runs a single collection cycle, acquiring a fresh lease first.
    ///
    /// # Errors
    ///
    /// Returns [`GcError`] on lease, budget, verification, or store failure.
    pub async fn run_cycle(&self) -> Result<GcReport, GcError> {
        let mut lease = None;
        self.run_cycle_with_lease(&mut lease).await
    }

    /// Runs a single collection cycle reusing `held_lease` when still fenced,
    /// or acquiring a fresh lease if absent or expired.
    ///
    /// # Errors
    ///
    /// Returns [`GcError`] on lease, budget, verification, or store failure.
    pub async fn run_cycle_with_lease(
        &self,
        held_lease: &mut Option<ActiveLease>,
    ) -> Result<GcReport, GcError> {
        self.config.validate()?;
        if self.store.mode() != OpenMode::ReadWrite {
            return Err(GcError::ReadOnlyStore);
        }

        let mut lease = match held_lease.take() {
            Some(mut existing) => match self.renew_lease(&mut existing).await {
                Ok(()) => existing,
                Err(GcError::LeaseFencingExpired | GcError::LeaseLost) => {
                    self.acquire_lease().await?
                }
                Err(err) => return Err(err),
            },
            None => self.acquire_lease().await?,
        };

        let result = self.execute_cycle(&mut lease).await;
        if result.is_ok() {
            *held_lease = Some(lease);
        }
        result
    }

    #[allow(clippy::too_many_lines)]
    async fn execute_cycle(&self, lease: &mut ActiveLease) -> Result<GcReport, GcError> {
        let mut report = GcReport {
            lease_epoch: lease.lease.epoch,
            ..GcReport::default()
        };

        // ------------------------------------------------------------------
        // Phase 1: Root snapshot & full bucket inventory (strictly bounded
        // by `timing.mark_budget()`).
        // ------------------------------------------------------------------
        let mark_start_boot = self.clock.boottime_secs();
        let all_entries = self.store.list_prefix("").await?;
        let mark_taken = lease.store_now;

        type WalSlotKey = (Domain, Vec<u8>, u64);
        let mut pack_born: BTreeMap<PackIdent, u64> = BTreeMap::new();
        let mut idx_born: BTreeMap<PackIdent, u64> = BTreeMap::new();
        let mut pack_tombstone_specs: Vec<(PackIdent, StoreKey, String, u64)> = Vec::new();
        let mut meta_tombstone_specs: Vec<(StoreKey, String, u64)> = Vec::new();
        let mut wal_quarantine_specs: Vec<(WalSlotKey, StoreKey, String, u64)> = Vec::new();
        let mut manifest_entries: Vec<(Domain, u64, u64, String, u64)> = Vec::new();
        let mut snapshot_keys_by_slot: BTreeMap<(Domain, u64, u64), String> = BTreeMap::new();
        let mut wal_entries: Vec<(Domain, Vec<u8>, u64, String, u64)> = Vec::new();
        let mut meta_objects: BTreeMap<String, LoadedMeta> = BTreeMap::new();
        let mut recall_entries: Vec<(Option<Domain>, String)> = Vec::new();
        let mut probe_entries: Vec<(String, u64)> = Vec::new();
        let mut domains: BTreeSet<Domain> = BTreeSet::new();

        for entry in &all_entries {
            if let Ok(key) = StoreKey::parse(&entry.key) {
                match key {
                    StoreKey::Pack { domain, id, nonce } => {
                        domains.insert(domain.clone());
                        pack_born.insert(PackIdent::Main { domain, id, nonce }, entry.modified);
                    }
                    StoreKey::Index { domain, id, nonce } => {
                        domains.insert(domain.clone());
                        idx_born.insert(PackIdent::Main { domain, id, nonce }, entry.modified);
                    }
                    StoreKey::Tombstone { domain, id, nonce } => {
                        domains.insert(domain.clone());
                        let tkey = StoreKey::Tombstone {
                            domain: domain.clone(),
                            id,
                            nonce,
                        };
                        pack_tombstone_specs.push((
                            PackIdent::Main { domain, id, nonce },
                            tkey,
                            entry.key.clone(),
                            entry.modified,
                        ));
                    }
                    StoreKey::WalTombstone {
                        domain,
                        writer,
                        id,
                        nonce,
                    } => {
                        domains.insert(domain.clone());
                        let tkey = StoreKey::WalTombstone {
                            domain: domain.clone(),
                            writer: writer.clone(),
                            id,
                            nonce,
                        };
                        pack_tombstone_specs.push((
                            PackIdent::WalDelta {
                                domain,
                                writer,
                                id,
                                nonce,
                            },
                            tkey,
                            entry.key.clone(),
                            entry.modified,
                        ));
                    }
                    StoreKey::MetaTombstone { domain, id } => {
                        domains.insert(domain.clone());
                        let tkey = StoreKey::MetaTombstone { domain, id };
                        meta_tombstone_specs.push((tkey, entry.key.clone(), entry.modified));
                    }
                    StoreKey::WalQuarantine {
                        domain,
                        writer,
                        seq,
                    } => {
                        domains.insert(domain.clone());
                        let qkey = StoreKey::WalQuarantine {
                            domain: domain.clone(),
                            writer: writer.clone(),
                            seq,
                        };
                        wal_quarantine_specs.push((
                            (domain, writer, seq),
                            qkey,
                            entry.key.clone(),
                            entry.modified,
                        ));
                    }
                    StoreKey::Probe(_) => {
                        probe_entries.push((entry.key.clone(), entry.modified));
                    }
                    StoreKey::DomainProbe { domain, .. } => {
                        domains.insert(domain);
                        probe_entries.push((entry.key.clone(), entry.modified));
                    }
                    _ => {}
                }
                continue;
            }

            if let Ok(wkey) = WalKey::parse(&entry.key) {
                match wkey {
                    WalKey::Segment {
                        domain,
                        writer,
                        seq,
                    } => {
                        domains.insert(domain.clone());
                        wal_entries.push((domain, writer, seq, entry.key.clone(), entry.modified));
                    }
                    WalKey::DeltaPack {
                        domain,
                        writer,
                        id,
                        nonce,
                    } => {
                        domains.insert(domain.clone());
                        pack_born.insert(
                            PackIdent::WalDelta {
                                domain,
                                writer,
                                id,
                                nonce,
                            },
                            entry.modified,
                        );
                    }
                    WalKey::DeltaIndex {
                        domain,
                        writer,
                        id,
                        nonce,
                    } => {
                        domains.insert(domain.clone());
                        idx_born.insert(
                            PackIdent::WalDelta {
                                domain,
                                writer,
                                id,
                                nonce,
                            },
                            entry.modified,
                        );
                    }
                    WalKey::Probe { domain, .. } => {
                        domains.insert(domain);
                        probe_entries.push((entry.key.clone(), entry.modified));
                    }
                }
                continue;
            }

            if let Ok(ckey) = CatalogKey::parse(&entry.key) {
                match ckey {
                    CatalogKey::Manifest { domain, epoch, seq } => {
                        domains.insert(domain.clone());
                        manifest_entries.push((
                            domain,
                            epoch,
                            seq,
                            entry.key.clone(),
                            entry.modified,
                        ));
                    }
                    CatalogKey::Snapshot { domain, epoch, seq } => {
                        domains.insert(domain.clone());
                        snapshot_keys_by_slot
                            .insert((domain.clone(), epoch, seq), entry.key.clone());
                        meta_objects.insert(
                            entry.key.clone(),
                            LoadedMeta {
                                domain,
                                key: entry.key.clone(),
                                born: entry.modified,
                            },
                        );
                    }
                    CatalogKey::Hotcache { domain, .. }
                    | CatalogKey::HotcacheShard { domain, .. }
                    | CatalogKey::PackDir { domain, .. } => {
                        domains.insert(domain.clone());
                        meta_objects.insert(
                            entry.key.clone(),
                            LoadedMeta {
                                domain,
                                key: entry.key.clone(),
                                born: entry.modified,
                            },
                        );
                    }
                    CatalogKey::Recall { domain, .. } => {
                        domains.insert(domain.clone());
                        recall_entries.push((Some(domain), entry.key.clone()));
                    }
                    CatalogKey::GlobalRecall { .. } => {
                        recall_entries.push((None, entry.key.clone()));
                    }
                    CatalogKey::ManifestLatest { domain }
                    | CatalogKey::Timestamp { domain }
                    | CatalogKey::Endorsement { domain, .. }
                    | CatalogKey::CompactLease { domain } => {
                        domains.insert(domain);
                    }
                }
            }
        }

        report.domains_scanned = domains.len();

        // Load pack tombstones, metadata tombstones, and WAL quarantine
        // markers concurrently in bounded chunks with proactive lease renewal.
        let mut pack_tombstones: BTreeMap<PackIdent, (StoreKey, u64)> = BTreeMap::new();
        for chunk in pack_tombstone_specs.chunks(GC_LEASE_RENEW_BATCH) {
            self.maybe_renew_lease(lease).await?;
            let futs: Vec<_> = chunk
                .iter()
                .map(|(ident, tkey, raw_key, modified)| {
                    let ident = ident.clone();
                    let tkey = tkey.clone();
                    let raw_key = raw_key.clone();
                    let modified = *modified;
                    async move {
                        let res = self.store.get(&tkey).await?.ok_or_else(|| {
                            GcError::CorruptStoreObject {
                                key: raw_key,
                                detail: "listed pack tombstone missing during mark".to_owned(),
                            }
                        })?;
                        let tomb = Tombstone::decode(&res.value)?;
                        Ok::<_, GcError>((ident, (tkey, tomb.since(modified))))
                    }
                })
                .collect();
            for item in run_bounded(futs, GC_IO_CONCURRENCY).await {
                let (ident, val) = item?;
                pack_tombstones.insert(ident, val);
            }
        }

        let mut meta_tombstones: Vec<LoadedMetaTombstone> =
            Vec::with_capacity(meta_tombstone_specs.len());
        for chunk in meta_tombstone_specs.chunks(GC_LEASE_RENEW_BATCH) {
            self.maybe_renew_lease(lease).await?;
            let futs: Vec<_> = chunk
                .iter()
                .map(|(tkey, raw_key, modified)| {
                    let tkey = tkey.clone();
                    let raw_key = raw_key.clone();
                    let modified = *modified;
                    async move {
                        let res = self.store.get(&tkey).await?.ok_or_else(|| {
                            GcError::CorruptStoreObject {
                                key: raw_key.clone(),
                                detail: "listed metadata tombstone missing during mark".to_owned(),
                            }
                        })?;
                        let tomb = MetaTombstone::decode(&res.value)?;
                        let target_key = String::from_utf8(tomb.target_key).map_err(|_| {
                            GcError::CorruptStoreObject {
                                key: raw_key,
                                detail: "metadata tombstone target key is not valid UTF-8"
                                    .to_owned(),
                            }
                        })?;
                        Ok::<_, GcError>(LoadedMetaTombstone {
                            tombstone_key: tkey,
                            target_key,
                            since: tomb.written.max(modified),
                        })
                    }
                })
                .collect();
            for item in run_bounded(futs, GC_IO_CONCURRENCY).await {
                meta_tombstones.push(item?);
            }
        }

        let mut wal_quarantines: BTreeMap<(Domain, Vec<u8>, u64), (StoreKey, u64)> =
            BTreeMap::new();
        for chunk in wal_quarantine_specs.chunks(GC_LEASE_RENEW_BATCH) {
            self.maybe_renew_lease(lease).await?;
            let futs: Vec<_> = chunk
                .iter()
                .map(|(slot_key, qkey, raw_key, modified)| {
                    let slot_key = slot_key.clone();
                    let qkey = qkey.clone();
                    let raw_key = raw_key.clone();
                    let modified = *modified;
                    async move {
                        let res = self.store.get(&qkey).await?.ok_or_else(|| {
                            GcError::CorruptStoreObject {
                                key: raw_key,
                                detail: "listed WAL quarantine record missing during mark"
                                    .to_owned(),
                            }
                        })?;
                        let q = WalQuarantine::decode(&res.value)?;
                        Ok::<_, GcError>((slot_key, (qkey, q.quarantined_at.max(modified))))
                    }
                })
                .collect();
            for item in run_bounded(futs, GC_IO_CONCURRENCY).await {
                let (slot_key, val) = item?;
                wal_quarantines.insert(slot_key, val);
            }
        }

        // Load global and per-domain recalls FIRST so shard and WAL streaming
        // only track the small set of recalled `TokenId`s instead of retaining
        // full `Vec<Variant>` allocations across all historical manifests.
        let mut loaded_recalls: Vec<LoadedRecall> = Vec::with_capacity(recall_entries.len());
        for chunk in recall_entries.chunks(GC_LEASE_RENEW_BATCH) {
            self.maybe_renew_lease(lease).await?;
            let recall_futs: Vec<_> = chunk
                .iter()
                .map(|(domain, key)| {
                    let domain = domain.clone();
                    let key = key.clone();
                    async move {
                        let res = self.store.backend().get(&key).await?.ok_or_else(|| {
                            GcError::CorruptStoreObject {
                                key: key.clone(),
                                detail: "listed recall entry missing during mark".to_owned(),
                            }
                        })?;
                        let entry = RecallEntry::decode(&res.value)?;
                        Ok::<_, GcError>(LoadedRecall { key, domain, entry })
                    }
                })
                .collect();
            for item in run_bounded(recall_futs, GC_IO_CONCURRENCY).await {
                loaded_recalls.push(item?);
            }
        }
        let recalled_token_ids: BTreeSet<Digest> = loaded_recalls
            .iter()
            .filter_map(|r| match r.entry.target {
                RecallTarget::TokenId { id, .. } => Some(id),
                _ => None,
            })
            .collect();

        // Sweep orphan pack tombstones whose `.idx` is already absent and whose
        // tombstone has aged past `grace` before building the complete-pack inventory.
        let mut swept_idents = Vec::new();
        for (ident, (tkey, since)) in &pack_tombstones {
            if !idx_born.contains_key(ident)
                && since.saturating_add(self.config.timing.grace) <= mark_taken
            {
                swept_idents.push((ident.clone(), tkey.clone()));
            }
        }
        if !swept_idents.is_empty() && !self.config.dry_run {
            let _ = self.verify_store_uuid(lease).await?;
        }
        for (ident, tkey) in swept_idents {
            if !self.config.dry_run {
                self.maybe_renew_lease(lease).await?;
                lease.ensure_fenced(self.clock.as_ref())?;
                if pack_born.contains_key(&ident) {
                    let _ = self.store.backend().delete(&ident.pack_key()?).await?;
                }
                let _ = self.store.delete(&tkey).await?;
            }
            pack_born.remove(&ident);
            pack_tombstones.remove(&ident);
            report.orphan_tombstones_swept += 1;
        }

        // Load L1 manifests per domain concurrently (fail-closed on any missing
        // or corrupt manifest, hotcache, shard, or pack-dir index so GC never
        // under-marks), deduplicating content-addressed Hotcache, PackDir, and
        // HotcacheShard fetches across historical manifests.
        let mut raw_loaded_manifests = Vec::with_capacity(manifest_entries.len());
        for chunk in manifest_entries.chunks(GC_LEASE_RENEW_BATCH) {
            self.maybe_renew_lease(lease).await?;
            let manifest_futs: Vec<_> = chunk
                .iter()
                .map(|(domain, epoch, seq, key, modified)| async move {
                    let res = self.store.backend().get(key).await?.ok_or_else(|| {
                        GcError::CorruptStoreObject {
                            key: key.clone(),
                            detail: "listed L1 manifest missing during mark".to_owned(),
                        }
                    })?;
                    let manifest = Manifest::decode(&res.value)?;
                    Ok::<_, GcError>((
                        domain.clone(),
                        *epoch,
                        *seq,
                        key.clone(),
                        *modified,
                        manifest,
                    ))
                })
                .collect();
            for item in run_bounded(manifest_futs, GC_IO_CONCURRENCY).await {
                raw_loaded_manifests.push(item?);
            }
        }

        // Collect unique pack-dir root keys and hotcache keys across all manifests.
        let mut unique_pd_roots: BTreeMap<String, (Domain, Digest)> = BTreeMap::new();
        let mut unique_hotcaches: BTreeMap<String, (Domain, Digest)> = BTreeMap::new();
        for (domain, _, _, _, _, manifest) in &raw_loaded_manifests {
            let pd_root_key = (CatalogKey::PackDir {
                domain: domain.clone(),
                node_id: manifest.pack_dir_root,
            })
            .render()?;
            unique_pd_roots
                .entry(pd_root_key)
                .or_insert_with(|| (domain.clone(), manifest.pack_dir_root));

            let hc_key = (CatalogKey::Hotcache {
                domain: domain.clone(),
                digest: manifest.hotcache_hash,
            })
            .render()?;
            unique_hotcaches
                .entry(hc_key)
                .or_insert_with(|| (domain.clone(), manifest.hotcache_hash));
        }

        // Fetch unique pack-dir root indexes concurrently.
        let unique_pd_vec: Vec<(String, Domain, Digest)> = unique_pd_roots
            .into_iter()
            .map(|(k, (d, r))| (k, d, r))
            .collect();
        let mut pd_shard_keys_by_root: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for chunk in unique_pd_vec.chunks(GC_LEASE_RENEW_BATCH) {
            self.maybe_renew_lease(lease).await?;
            let pd_futs: Vec<_> = chunk
                .iter()
                .map(|(pd_root_key, domain, expected_root)| {
                    let listed = meta_objects.contains_key(pd_root_key);
                    async move {
                        let mut shard_keys = Vec::new();
                        if let Some(pd_res) = self.store.backend().get(pd_root_key).await? {
                            let pd_metas = decode_pack_dir_index(&pd_res.value)?;
                            if pack_dir_tree_root(&pd_metas)? != *expected_root {
                                return Err(GcError::CorruptStoreObject {
                                    key: pd_root_key.clone(),
                                    detail: "pack-dir root index digest mismatch".to_owned(),
                                });
                            }
                            for sm in pd_metas {
                                shard_keys.push(
                                    (CatalogKey::PackDir {
                                        domain: domain.clone(),
                                        node_id: sm.node_id,
                                    })
                                    .render()?,
                                );
                            }
                        } else if listed {
                            return Err(GcError::CorruptStoreObject {
                                key: pd_root_key.clone(),
                                detail: "listed pack-dir root index vanished during mark"
                                    .to_owned(),
                            });
                        }
                        Ok::<_, GcError>((pd_root_key.clone(), shard_keys))
                    }
                })
                .collect();
            for item in run_bounded(pd_futs, GC_IO_CONCURRENCY).await {
                let (k, sk) = item?;
                pd_shard_keys_by_root.insert(k, sk);
            }
        }

        // Fetch and verify unique Hotcache blobs concurrently.
        let unique_hc_vec: Vec<(String, Digest)> = unique_hotcaches
            .into_iter()
            .map(|(k, (_, d))| (k, d))
            .collect();
        let mut hotcache_cache: BTreeMap<String, (Hotcache, Digest)> = BTreeMap::new();
        for chunk in unique_hc_vec.chunks(GC_LEASE_RENEW_BATCH) {
            self.maybe_renew_lease(lease).await?;
            let hc_futs: Vec<_> = chunk
                .iter()
                .map(|(hc_key, expected_digest)| async move {
                    let hc_res = self.store.backend().get(hc_key).await?.ok_or_else(|| {
                        GcError::CorruptStoreObject {
                            key: hc_key.clone(),
                            detail: "manifest hotcache missing during mark".to_owned(),
                        }
                    })?;
                    let hc = Hotcache::decode(&hc_res.value)?;
                    if hotcache_digest(&hc)? != *expected_digest {
                        return Err(GcError::CorruptStoreObject {
                            key: hc_key.clone(),
                            detail: "hotcache digest does not match manifest.hotcache_hash"
                                .to_owned(),
                        });
                    }
                    let computed_tree_root = shard_tree_root(&hc.shards)?;
                    Ok::<_, GcError>((hc_key.clone(), hc, computed_tree_root))
                })
                .collect();
            for item in run_bounded(hc_futs, GC_IO_CONCURRENCY).await {
                let (k, hc, computed_root) = item?;
                hotcache_cache.insert(k, (hc, computed_root));
            }
        }

        // Collect unique HotcacheShard keys across all verified Hotcaches and
        // stream/summarize each distinct shard ONCE (never retaining `Vec<Variant>`).
        let mut unique_shards: BTreeMap<String, Digest> = BTreeMap::new();
        for (domain, _, _, _, _, manifest) in &raw_loaded_manifests {
            let hc_key = (CatalogKey::Hotcache {
                domain: domain.clone(),
                digest: manifest.hotcache_hash,
            })
            .render()?;
            let Some((hc, computed_root)) = hotcache_cache.get(&hc_key) else {
                return Err(GcError::CorruptStoreObject {
                    key: hc_key,
                    detail: "manifest hotcache missing during mark".to_owned(),
                });
            };
            if hc.root != manifest.tree_root || *computed_root != manifest.tree_root {
                return Err(GcError::CorruptStoreObject {
                    key: hc_key,
                    detail: "hotcache shard tree root does not match manifest.tree_root".to_owned(),
                });
            }
            for sm in &hc.shards {
                let sh_key = (CatalogKey::HotcacheShard {
                    domain: domain.clone(),
                    node_id: sm.node_id,
                })
                .render()?;
                unique_shards.entry(sh_key).or_insert(sm.node_id);
            }
        }

        let unique_shard_vec: Vec<(String, Digest)> = unique_shards.into_iter().collect();
        let mut shard_summary_cache: BTreeMap<String, ShardSummary> = BTreeMap::new();
        for chunk in unique_shard_vec.chunks(GC_LEASE_RENEW_BATCH) {
            self.maybe_renew_lease(lease).await?;
            let shard_futs: Vec<_> = chunk
                .iter()
                .map(|(sh_key, expected_node_id)| {
                    let recalled_ref = &recalled_token_ids;
                    async move {
                        let sh_res = self.store.backend().get(sh_key).await?.ok_or_else(|| {
                            GcError::CorruptStoreObject {
                                key: sh_key.clone(),
                                detail: "hotcache shard missing during mark".to_owned(),
                            }
                        })?;
                        let records = decode_shard(&sh_res.value)?;
                        if shard_digest(&records)? != *expected_node_id {
                            return Err(GcError::CorruptStoreObject {
                                key: sh_key.clone(),
                                detail: "hotcache shard digest mismatch".to_owned(),
                            });
                        }
                        let mut root_set: BTreeSet<Digest> = BTreeSet::new();
                        let mut matched_recalled_tokens: BTreeSet<Digest> = BTreeSet::new();
                        for rec in &records {
                            if recalled_ref.contains(&rec.val.writer_token_id) {
                                matched_recalled_tokens.insert(rec.val.writer_token_id);
                            }
                            let variant = record_to_variant(rec);
                            for r in live_object_roots(&variant) {
                                root_set.insert(r);
                            }
                        }
                        Ok::<_, GcError>((
                            sh_key.clone(),
                            ShardSummary {
                                roots: root_set.into_iter().collect(),
                                matched_recalled_tokens,
                            },
                        ))
                    }
                })
                .collect();
            for item in run_bounded(shard_futs, GC_IO_CONCURRENCY).await {
                let (sh_key, summary) = item?;
                shard_summary_cache.insert(sh_key, summary);
            }
        }

        // Fetch and verify companion `Snapshot` objects for listed manifests
        // concurrently so snapshot-less, corrupted, or unsigned manifests are
        // never treated as accepted / latest.
        let catalog_id = lease.store_record.catalog_id();
        let snap_specs: Vec<(Domain, u64, u64, String, Manifest)> = raw_loaded_manifests
            .iter()
            .filter_map(|(domain, epoch, seq, _, _, manifest)| {
                let snap_key = snapshot_keys_by_slot
                    .get(&(domain.clone(), *epoch, *seq))?
                    .clone();
                Some((domain.clone(), *epoch, *seq, snap_key, manifest.clone()))
            })
            .collect();
        let mut verified_snapshots: BTreeMap<(Domain, u64, u64), bool> = BTreeMap::new();
        for chunk in snap_specs.chunks(GC_LEASE_RENEW_BATCH) {
            self.maybe_renew_lease(lease).await?;
            let snap_futs: Vec<_> = chunk
                .iter()
                .map(|(domain, epoch, seq, snap_key, manifest)| {
                    let cid = catalog_id;
                    let dom = domain.clone();
                    let ep = *epoch;
                    let sq = *seq;
                    async move {
                        let Some(snap_res) = self.store.backend().get(snap_key).await? else {
                            return Ok::<_, GcError>(((dom, ep, sq), false));
                        };
                        let verified = match Snapshot::decode(&snap_res.value) {
                            Ok(snap) => self.verify_companion_snapshot(&cid, &dom, manifest, &snap),
                            Err(_) => false,
                        };
                        Ok(((dom, ep, sq), verified))
                    }
                })
                .collect();
            for item in run_bounded(snap_futs, GC_IO_CONCURRENCY).await {
                let (slot, ok) = item?;
                verified_snapshots.insert(slot, ok);
            }
        }

        // Store ONLY lightweight `shard_keys` on each `LoadedManifest` — zero
        // cloned `Vec<Variant>` or `Vec<Digest>` per historical manifest!
        let mut loaded_manifests: Vec<LoadedManifest> =
            Vec::with_capacity(raw_loaded_manifests.len());
        for (domain, epoch, seq, key, modified, manifest) in raw_loaded_manifests {
            let mut meta_artifacts = Vec::new();
            let mut shard_keys = Vec::new();

            let snap_key = (CatalogKey::Snapshot {
                domain: domain.clone(),
                epoch,
                seq,
            })
            .render()?;
            meta_artifacts.push(snap_key);

            let pd_root_key = (CatalogKey::PackDir {
                domain: domain.clone(),
                node_id: manifest.pack_dir_root,
            })
            .render()?;
            meta_artifacts.push(pd_root_key.clone());
            if let Some(pd_shards) = pd_shard_keys_by_root.get(&pd_root_key) {
                meta_artifacts.extend(pd_shards.iter().cloned());
            }

            let hc_key = (CatalogKey::Hotcache {
                domain: domain.clone(),
                digest: manifest.hotcache_hash,
            })
            .render()?;
            meta_artifacts.push(hc_key.clone());
            if let Some((hc, _)) = hotcache_cache.get(&hc_key) {
                shard_keys.reserve(hc.shards.len());
                for sm in &hc.shards {
                    let sh_key = (CatalogKey::HotcacheShard {
                        domain: domain.clone(),
                        node_id: sm.node_id,
                    })
                    .render()?;
                    shard_keys.push(sh_key);
                }
            }

            let key_and_catalog_valid = manifest.catalog_id.as_slice() == catalog_id.as_slice()
                && manifest.domain == domain
                && manifest.compactor_epoch == epoch
                && manifest.seq == seq
                && manifest.is_well_formed();
            let has_verified_snapshot = verified_snapshots
                .get(&(domain.clone(), epoch, seq))
                .copied()
                .unwrap_or(false);

            loaded_manifests.push(LoadedManifest {
                key,
                domain,
                epoch,
                seq,
                manifest,
                created_at: modified,
                has_verified_snapshot,
                key_and_catalog_valid,
                meta_artifacts,
                shard_keys,
            });
        }
        drop(hotcache_cache);
        report.manifests_scanned = loaded_manifests.len();

        // Compute per-domain accepted & latest accepted manifest indices using
        // `resolve_latest_manifest_keyed` (without cloning `LoadedManifest`).
        let mut latest_manifest_by_domain: BTreeMap<Domain, usize> = BTreeMap::new();
        let mut accepted_manifests_by_domain: BTreeMap<Domain, Vec<usize>> = BTreeMap::new();
        for domain in &domains {
            let domain_indices: Vec<usize> = loaded_manifests
                .iter()
                .enumerate()
                .filter(|(_, m)| &m.domain == domain)
                .map(|(idx, _)| idx)
                .collect();
            let verified_hashes: BTreeSet<Digest> = domain_indices
                .iter()
                .map(|&idx| &loaded_manifests[idx])
                .filter(|m| m.has_verified_snapshot && m.key_and_catalog_valid)
                .filter_map(|m| manifest_hash(&m.manifest).ok())
                .collect();
            let keyed: Vec<(Vec<u8>, Manifest)> = domain_indices
                .iter()
                .map(|&idx| {
                    let m = &loaded_manifests[idx];
                    (m.key.as_bytes().to_vec(), m.manifest.clone())
                })
                .collect();

            if let Some(latest_m) = resolve_latest_manifest_keyed(
                &catalog_id,
                domain,
                |m| {
                    manifest_hash(m)
                        .ok()
                        .is_some_and(|h| verified_hashes.contains(&h))
                },
                None,
                &keyed,
            ) {
                let max_ep = latest_m.compactor_epoch;
                let mut accepted: Vec<usize> = domain_indices
                    .into_iter()
                    .filter(|&idx| {
                        let m = &loaded_manifests[idx];
                        m.has_verified_snapshot && m.key_and_catalog_valid && m.epoch == max_ep
                    })
                    .collect();
                accepted.sort_by_key(|&idx| loaded_manifests[idx].seq);
                if let Some(&latest_idx) = accepted.iter().find(|&&idx| {
                    let m = &loaded_manifests[idx];
                    m.epoch == latest_m.compactor_epoch && m.seq == latest_m.seq
                }) {
                    latest_manifest_by_domain.insert(domain.clone(), latest_idx);
                }
                accepted_manifests_by_domain.insert(domain.clone(), accepted);
            } else {
                accepted_manifests_by_domain.insert(domain.clone(), Vec::new());
            }
        }

        // Load L0 WAL segments concurrently, retaining only extracted roots and
        // matched recalled token IDs (dropping full `Vec<Variant>` immediately).
        let mut loaded_wals: Vec<LoadedWal> = Vec::with_capacity(wal_entries.len());
        for chunk in wal_entries.chunks(GC_LEASE_RENEW_BATCH) {
            self.maybe_renew_lease(lease).await?;
            let wal_futs: Vec<_> = chunk
                .iter()
                .map(|(domain, writer, seq, key, modified)| {
                    let domain = domain.clone();
                    let writer = writer.clone();
                    let seq = *seq;
                    let key = key.clone();
                    let modified = *modified;
                    let qinfo = wal_quarantines
                        .get(&(domain.clone(), writer.clone(), seq))
                        .map(|(k, ts)| (k.clone(), *ts));
                    let cid = catalog_id;
                    let recalled_ref = &recalled_token_ids;
                    async move {
                        let Some(res) = self.store.backend().get(&key).await? else {
                            return Ok::<_, GcError>(None);
                        };
                        let (qkey, quarantined_at) =
                            qinfo.map_or((None, None), |(k, ts)| (Some(k), Some(ts)));
                        let dummy_env = empty_envelope();
                        let auth_scheme = Ed25519TokenScheme::new(&dummy_env);
                        let loaded = match WalSegment::decode(&res.value) {
                            Ok(seg) => {
                                let ps = PulledSegment {
                                    key_seq: seq,
                                    server_created_at: modified,
                                    segment: seg.clone(),
                                };
                                if self.validate_wal_segment(
                                    &cid,
                                    &domain,
                                    &writer,
                                    &ps,
                                    &auth_scheme,
                                ) {
                                    let attributed = attribute_segment(&ps);
                                    let mut root_set: BTreeSet<Digest> = BTreeSet::new();
                                    let mut matched_recalled_tokens: BTreeSet<Digest> =
                                        BTreeSet::new();
                                    for attr in &attributed {
                                        if let Ok(rec) = record_of_attributed(&auth_scheme, attr) {
                                            if recalled_ref.contains(&rec.val.writer_token_id) {
                                                matched_recalled_tokens
                                                    .insert(rec.val.writer_token_id);
                                            }
                                            let variant = record_to_variant(&rec);
                                            for r in live_object_roots(&variant) {
                                                root_set.insert(r);
                                            }
                                        }
                                    }
                                    LoadedWal {
                                        key,
                                        domain,
                                        writer,
                                        seq,
                                        created_at: modified,
                                        segment: Some(seg),
                                        corrupt: false,
                                        quarantined_at,
                                        quarantine_key: qkey,
                                        root_digests: root_set.into_iter().collect(),
                                        matched_recalled_tokens,
                                    }
                                } else {
                                    LoadedWal {
                                        key,
                                        domain,
                                        writer,
                                        seq,
                                        created_at: modified,
                                        segment: None,
                                        corrupt: true,
                                        quarantined_at,
                                        quarantine_key: qkey,
                                        root_digests: Vec::new(),
                                        matched_recalled_tokens: BTreeSet::new(),
                                    }
                                }
                            }
                            Err(_) => LoadedWal {
                                key,
                                domain,
                                writer,
                                seq,
                                created_at: modified,
                                segment: None,
                                corrupt: true,
                                quarantined_at,
                                quarantine_key: qkey,
                                root_digests: Vec::new(),
                                matched_recalled_tokens: BTreeSet::new(),
                            },
                        };
                        Ok(Some(loaded))
                    }
                })
                .collect();
            for item in run_bounded(wal_futs, GC_IO_CONCURRENCY).await {
                if let Some(w) = item? {
                    loaded_wals.push(w);
                }
            }
        }
        report.wals_scanned = loaded_wals.len();

        // Enforce Phase 1 mark budget strictly before descending into Phase 2.
        let phase1_elapsed = self.clock.boottime_secs().saturating_sub(mark_start_boot);
        let mark_budget = self.config.timing.mark_budget();
        if phase1_elapsed >= mark_budget {
            return Err(GcError::MarkBudgetExceeded {
                elapsed_secs: phase1_elapsed,
                budget_secs: mark_budget,
            });
        }

        // Compute live roots, live delta packs, live WAL base epochs, and live
        // metadata artifacts from the Phase 1 snapshot (`gc_model::listed_roots`).
        let mut live_meta: BTreeSet<String> = BTreeSet::new();
        let mut live_delta_packs: BTreeSet<PackIdent> = BTreeSet::new();
        let mut live_wal_base_seqs: BTreeSet<(Domain, u64)> = BTreeSet::new();
        let mut domain_roots: BTreeMap<Domain, BTreeSet<Digest>> = BTreeMap::new();

        // Mark delta packs, pinned base epochs, and variant roots of ALL listed
        // WALs (including compacted-but-unaged segments until `deleteWal`
        // removes them after `grace`).
        for w in &loaded_wals {
            if let Some(seg) = &w.segment {
                live_wal_base_seqs.insert((w.domain.clone(), seg.header.base_l1_epoch));
                for (pid, nonce) in &seg.header.delta_packs {
                    if let Ok(nonce_arr) = <[u8; NONCE_BYTES]>::try_from(nonce.as_slice()) {
                        live_delta_packs.insert(PackIdent::WalDelta {
                            domain: w.domain.clone(),
                            writer: w.writer.clone(),
                            id: *pid,
                            nonce: nonce_arr,
                        });
                    }
                }
                let entry_roots = domain_roots.entry(w.domain.clone()).or_default();
                for &root in &w.root_digests {
                    entry_roots.insert(root);
                }
            }
        }

        // Seed roots from ALL live manifests, deduplicating shard traversal so
        // each unique `(domain, shard_key)` contributes its roots ONCE even
        // across thousands of historical manifests.
        let accepted_manifest_indices: BTreeSet<usize> = accepted_manifests_by_domain
            .values()
            .flat_map(|v| v.iter().copied())
            .collect();
        let mut live_shards_by_domain: BTreeMap<Domain, BTreeSet<&str>> = BTreeMap::new();
        for (idx, m) in loaded_manifests.iter().enumerate() {
            for mk in &m.meta_artifacts {
                live_meta.insert(mk.clone());
            }
            for sk in &m.shard_keys {
                live_meta.insert(sk.clone());
            }
            let within_grace = m.created_at.saturating_add(self.config.timing.grace) > mark_taken;
            let pinned_by_wal = live_wal_base_seqs.contains(&(m.domain.clone(), m.seq));
            let is_live_manifest = if accepted_manifest_indices.contains(&idx) {
                let is_latest = latest_manifest_by_domain
                    .get(&m.domain)
                    .is_some_and(|&latest_idx| latest_idx == idx);
                let superseded_past_grace = accepted_manifests_by_domain
                    .get(&m.domain)
                    .is_some_and(|acc| {
                        acc.iter().any(|&succ_idx| {
                            let succ = &loaded_manifests[succ_idx];
                            succ.seq > m.seq
                                && succ.created_at.saturating_add(self.config.timing.list_lag)
                                    < mark_taken
                                && succ.created_at.saturating_add(self.config.timing.grace)
                                    <= mark_taken
                        })
                    });
                is_latest || within_grace || pinned_by_wal || !superseded_past_grace
            } else if m.has_verified_snapshot && m.key_and_catalog_valid {
                match latest_manifest_by_domain.get(&m.domain) {
                    Some(&latest_idx) if m.epoch < loaded_manifests[latest_idx].epoch => {
                        let has_aged_accepted = accepted_manifests_by_domain
                            .get(&m.domain)
                            .is_some_and(|acc| {
                                acc.iter().any(|&m2_idx| {
                                    let m2 = &loaded_manifests[m2_idx];
                                    m2.created_at.saturating_add(self.config.timing.list_lag)
                                        < mark_taken
                                        && m2.created_at.saturating_add(self.config.timing.grace)
                                            <= mark_taken
                                })
                            });
                        within_grace || pinned_by_wal || !has_aged_accepted
                    }
                    // Equivocation / broken chain: keep objects live fail-closed.
                    _ => true,
                }
            } else {
                within_grace || pinned_by_wal
            };
            if is_live_manifest {
                let dom_shards = live_shards_by_domain.entry(m.domain.clone()).or_default();
                for sk in &m.shard_keys {
                    dom_shards.insert(sk.as_str());
                }
            }
        }
        for (domain, shard_set) in live_shards_by_domain {
            let entry_roots = domain_roots.entry(domain).or_default();
            for sk in shard_set {
                if let Some(summary) = shard_summary_cache.get(sk) {
                    for &root in &summary.roots {
                        entry_roots.insert(root);
                    }
                }
            }
        }

        // ------------------------------------------------------------------
        // Phase 2: Load pack indexes and walk the TRNPACK object graph.
        // ------------------------------------------------------------------
        let mut complete_packs: BTreeMap<PackIdent, LivePack> = BTreeMap::new();
        let mut orphan_packs: Vec<(PackIdent, u64)> = Vec::new();
        let mut orphan_indexes: Vec<(PackIdent, u64)> = Vec::new();

        let mut complete_pack_specs: Vec<(PackIdent, u64, String, Option<u64>)> = Vec::new();
        for (ident, &born) in &pack_born {
            if idx_born.contains_key(ident) {
                let idx_key = ident.index_key()?;
                let tombstone_since = pack_tombstones.get(ident).map(|(_, ts)| *ts);
                complete_pack_specs.push((ident.clone(), born, idx_key, tombstone_since));
            } else {
                orphan_packs.push((ident.clone(), born));
            }
        }
        for chunk in complete_pack_specs.chunks(GC_LEASE_RENEW_BATCH) {
            self.maybe_renew_lease(lease).await?;
            let idx_futs: Vec<_> = chunk
                .iter()
                .map(|(ident, born, idx_key, tombstone_since)| {
                    let ident = ident.clone();
                    let born = *born;
                    let idx_key = idx_key.clone();
                    let tombstone_since = *tombstone_since;
                    async move {
                        let res = self.store.backend().get(&idx_key).await?.ok_or_else(|| {
                            GcError::CorruptStoreObject {
                                key: idx_key.clone(),
                                detail: "listed pack index vanished during mark".to_owned(),
                            }
                        })?;
                        let index = decode_index(&res.value)?;
                        Ok::<_, GcError>(LivePack {
                            ident,
                            index,
                            born,
                            tombstone_since,
                        })
                    }
                })
                .collect();
            for item in run_bounded(idx_futs, GC_IO_CONCURRENCY).await {
                let pack = item?;
                complete_packs.insert(pack.ident.clone(), pack);
            }
        }
        for (ident, &born) in &idx_born {
            if !pack_born.contains_key(ident) {
                orphan_indexes.push((ident.clone(), born));
            }
        }

        let object_index = build_object_index(&complete_packs);
        let live_objects = self
            .walk_live_objects(lease, &object_index, &domain_roots)
            .await?;
        report.live_objects = live_objects.len();

        // ------------------------------------------------------------------
        // Step 4: Two-phase Pack GC (main `gc/trash/` & WAL `gc/trash-wal/`).
        // ------------------------------------------------------------------
        if !self.config.dry_run {
            let _ = self.verify_store_uuid(lease).await?;
        }
        self.settle_and_tombstone_packs(
            lease,
            mark_taken,
            &mut complete_packs,
            &pack_tombstones,
            &live_objects,
            &live_delta_packs,
            &orphan_packs,
            &orphan_indexes,
            &mut report,
        )
        .await?;

        // ------------------------------------------------------------------
        // Step 5: Two-phase `StoredMeta` GC (`gc/trash-meta/`).
        // ------------------------------------------------------------------
        if !self.config.dry_run {
            let _ = self.verify_store_uuid(lease).await?;
        }
        self.settle_and_tombstone_meta(
            lease,
            mark_taken,
            &meta_objects,
            &meta_tombstones,
            &live_meta,
            &mut report,
        )
        .await?;

        // ------------------------------------------------------------------
        // Step 6: WAL deletion & evidence-based quarantine.
        // ------------------------------------------------------------------
        if !self.config.dry_run {
            let _ = self.verify_store_uuid(lease).await?;
        }
        self.collect_wals(
            lease,
            mark_taken,
            &loaded_wals,
            &loaded_manifests,
            &latest_manifest_by_domain,
            &mut report,
        )
        .await?;

        // ------------------------------------------------------------------
        // Step 7: Superseded L1 manifest deletion (`deleteManifest`).
        // ------------------------------------------------------------------
        if !self.config.dry_run {
            let _ = self.verify_store_uuid(lease).await?;
        }
        self.collect_manifests(
            lease,
            mark_taken,
            &loaded_manifests,
            &accepted_manifests_by_domain,
            &latest_manifest_by_domain,
            &live_wal_base_seqs,
            &mut report,
        )
        .await?;

        // ------------------------------------------------------------------
        // Step 8: Safe token-recall draining (`pruneRecall`).
        // ------------------------------------------------------------------
        if !self.config.dry_run {
            let _ = self.verify_store_uuid(lease).await?;
        }
        self.prune_drained_recalls(
            lease,
            mark_taken,
            &loaded_recalls,
            &loaded_manifests,
            &shard_summary_cache,
            &loaded_wals,
            &mut report,
        )
        .await?;

        // ------------------------------------------------------------------
        // Step 9: Stale probe cleanup (`deleteProbe`).
        // ------------------------------------------------------------------
        let stale_probes: Vec<String> = probe_entries
            .into_iter()
            .filter(|(_, born)| born.saturating_add(self.config.timing.grace) <= mark_taken)
            .map(|(probe_key, _)| probe_key)
            .collect();
        if !stale_probes.is_empty() && !self.config.dry_run {
            let _ = self.verify_store_uuid(lease).await?;
        }
        if self.config.dry_run {
            report.probes_deleted += stale_probes.len();
        } else {
            for chunk in stale_probes.chunks(GC_LEASE_RENEW_BATCH) {
                self.maybe_renew_lease(lease).await?;
                let lease_ref: &ActiveLease = lease;
                let futs: Vec<_> = chunk
                    .iter()
                    .map(|probe_key| async move {
                        lease_ref.ensure_fenced(self.clock.as_ref())?;
                        let _ = self.store.backend().delete(probe_key).await?;
                        Ok::<(), GcError>(())
                    })
                    .collect();
                for item in run_bounded(futs, GC_IO_CONCURRENCY).await {
                    item?;
                    report.probes_deleted += 1;
                }
            }
        }

        Ok(report)
    }

    fn verify_companion_snapshot(
        &self,
        catalog_id: &[u8],
        domain: &Domain,
        manifest: &Manifest,
        snap: &Snapshot,
    ) -> bool {
        let Ok(m_hash) = manifest_hash(manifest) else {
            return false;
        };
        if !snap.is_well_formed()
            || snap.catalog_id != catalog_id
            || &snap.domain != domain
            || snap.manifest_seq != manifest.seq
            || snap.catalog_root != manifest.tree_root
            || snap.recall_root != manifest.recall_root
            || snap.recall_root != snap.recalls.root()
            || snap.manifest_hash != m_hash
        {
            return false;
        }
        if !self.config.snapshot_keys.is_empty()
            && !check_freshness(
                &Ed25519StrictScheme,
                &self.config.snapshot_keys,
                &[],
                catalog_id,
                domain,
                FreshnessMode::Monotonic,
                0,
                0,
                snap,
                None,
            )
        {
            return false;
        }
        true
    }

    fn validate_wal_segment(
        &self,
        catalog_id: &[u8],
        domain: &Domain,
        writer: &[u8],
        ps: &PulledSegment,
        auth_scheme: &Ed25519TokenScheme<'_>,
    ) -> bool {
        let seg = &ps.segment;
        let h = &seg.header;
        if ps.key_seq != h.seq
            || h.seq == 0
            || h.writer_id != writer
            || &h.domain != domain
            || h.catalog_id != catalog_id
            || !within_budget(Budget::standard(), seg)
            || !well_formed(&h.token)
            || !h.unsigned_to_cbor().is_well_formed()
            || merkle_root(&seg.entries).ok() != Some(h.segment_merkle_root)
        {
            return false;
        }
        if !self.config.issuer_keys.is_empty()
            && !validate_segment(
                &Ed25519StrictScheme,
                auth_scheme,
                &self.config.issuer_keys,
                Budget::standard(),
                catalog_id,
                domain,
                ps,
            )
        {
            return false;
        }
        true
    }

    async fn walk_live_objects(
        &self,
        lease: &mut ActiveLease,
        object_index: &ObjectIndex,
        domain_roots: &BTreeMap<Domain, BTreeSet<Digest>>,
    ) -> Result<BTreeSet<(Domain, Digest)>, GcError> {
        let mut live: BTreeSet<(Domain, Digest)> = BTreeSet::new();
        let mut queue: VecDeque<(Domain, Digest)> = VecDeque::new();

        for (domain, roots) in domain_roots {
            for &digest in roots {
                if live.insert((domain.clone(), digest)) {
                    queue.push_back((domain.clone(), digest));
                }
            }
        }

        let mut steps: usize = 0;
        while !queue.is_empty() {
            // Drain up to `GC_IO_CONCURRENCY` metadata objects for concurrent
            // ranged fetching, while resolving `Kind::Chunk` leaves immediately
            // with zero pack I/O (chunks have no outgoing object-graph edges).
            let mut batch: Vec<(Domain, Digest)> = Vec::with_capacity(GC_IO_CONCURRENCY);
            while batch.len() < GC_IO_CONCURRENCY
                && let Some((domain, digest)) = queue.pop_front()
            {
                steps += 1;
                if steps.is_multiple_of(64) {
                    self.maybe_renew_lease(lease).await?;
                }

                if has_metadata_witness(&domain, digest, object_index) {
                    batch.push((domain, digest));
                } else if let Some(chunk_domain) = find_chunk_domain(&domain, digest, object_index)
                {
                    live.insert((chunk_domain, digest));
                } else {
                    return Err(GcError::MissingReachableObject {
                        id: hex_encode(digest.as_bytes()),
                    });
                }
            }

            if batch.is_empty() {
                continue;
            }

            self.maybe_renew_lease(lease).await?;
            let fetch_futs: Vec<_> = batch
                .iter()
                .map(|(domain, digest)| async move {
                    let fetched = self
                        .fetch_metadata_object(domain, *digest, object_index)
                        .await?;
                    Ok::<_, GcError>((domain.clone(), *digest, fetched))
                })
                .collect();

            for item in run_bounded(fetch_futs, GC_IO_CONCURRENCY).await {
                let (domain, digest, fetched) = item?;
                let Some((resolved_domain, kind, payload)) = fetched else {
                    return Err(GcError::MissingReachableObject {
                        id: hex_encode(digest.as_bytes()),
                    });
                };
                live.insert((resolved_domain, digest));

                let children = extract_child_digests(kind, &payload)?;
                for child in children {
                    if live.insert((domain.clone(), child)) {
                        queue.push_back((domain.clone(), child));
                    }
                }
            }
        }

        Ok(live)
    }

    async fn fetch_metadata_object(
        &self,
        domain: &Domain,
        digest: Digest,
        object_index: &ObjectIndex,
    ) -> Result<Option<(Domain, Kind, Bytes)>, GcError> {
        let search_domains: Vec<Domain> = if *domain == Domain::Public {
            vec![Domain::Public]
        } else {
            vec![domain.clone(), Domain::Public]
        };

        for cand_domain in search_domains {
            for kind in [Kind::Commit, Kind::Node, Kind::Manifest] {
                let Some(witnesses) = object_index.get(&(cand_domain.clone(), kind, digest)) else {
                    continue;
                };
                for (ident, row) in witnesses {
                    let Some(frame_len) = span(row.length) else {
                        continue;
                    };
                    let Some(frame_bytes) = self
                        .store
                        .backend()
                        .get_range(&ident.pack_key()?, row.offset, frame_len)
                        .await?
                    else {
                        continue;
                    };

                    if let Some(body) = extract_frame(&frame_bytes)
                        && body.kind == kind
                        && body.id == digest
                    {
                        let decoded: Result<Vec<u8>, _> = match body.codec {
                            PackCodec::Raw => Ok(body.stored),
                            PackCodec::Zstd => self
                                .codec
                                .decompress_bounded(&body.stored, max_decompressed(kind)),
                        };
                        if let Ok(payload) = decoded
                            && object_id(kind, &payload) == digest
                        {
                            return Ok(Some((cand_domain, kind, Bytes::from(payload))));
                        }
                    }
                }
            }
        }

        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    async fn settle_and_tombstone_packs(
        &self,
        lease: &mut ActiveLease,
        mark_taken: u64,
        complete_packs: &mut BTreeMap<PackIdent, LivePack>,
        pack_tombstones: &BTreeMap<PackIdent, (StoreKey, u64)>,
        live_objects: &BTreeSet<(Domain, Digest)>,
        live_delta_packs: &BTreeSet<PackIdent>,
        orphan_packs: &[(PackIdent, u64)],
        orphan_indexes: &[(PackIdent, u64)],
        report: &mut GcReport,
    ) -> Result<(), GcError> {
        // Secondary index of all live digests across any domain so Public
        // pack checks run in O(log N) instead of scanning `live_objects`.
        let live_any_domain: BTreeSet<Digest> = live_objects.iter().map(|(_, d)| *d).collect();

        // Count non-tombstoned witnesses per `(domain, digest)`.
        let mut witness_counts: BTreeMap<(Domain, Digest), usize> = BTreeMap::new();
        for pack in complete_packs.values() {
            if pack.tombstone_since.is_none() {
                for row in &pack.index.rows {
                    *witness_counts
                        .entry((pack.ident.domain().clone(), row.id))
                        .or_insert(0) += 1;
                }
            }
        }

        // 1. Settle waited tombstoned packs (restore vs `.idx -> .pack -> tombstone` delete).
        let tombstoned_idents: Vec<PackIdent> = complete_packs
            .values()
            .filter(|p| p.tombstone_since.is_some())
            .map(|p| p.ident.clone())
            .collect();

        for ident in tombstoned_idents {
            let Some(pack) = complete_packs.get(&ident) else {
                continue;
            };
            let Some(since) = pack.tombstone_since else {
                continue;
            };
            if since.saturating_add(self.config.timing.grace) > mark_taken {
                continue;
            }

            let needed = live_delta_packs.contains(&ident)
                || pack_has_unwitnessed_live_object(
                    pack,
                    live_objects,
                    &live_any_domain,
                    &witness_counts,
                );
            let tkey = pack_tombstones
                .get(&ident)
                .map_or_else(|| ident.tombstone_key(), |(k, _)| Ok(k.clone()))?;

            if needed {
                if !self.config.dry_run {
                    self.maybe_renew_lease(lease).await?;
                    lease.ensure_fenced(self.clock.as_ref())?;
                    let _ = self.store.delete(&tkey).await?;
                }
                if let Some(p) = complete_packs.get_mut(&ident) {
                    p.tombstone_since = None;
                    for row in &p.index.rows {
                        *witness_counts
                            .entry((p.ident.domain().clone(), row.id))
                            .or_insert(0) += 1;
                    }
                }
                report.packs_restored += 1;
            } else {
                if !self.config.dry_run {
                    self.maybe_renew_lease(lease).await?;
                    lease.ensure_fenced(self.clock.as_ref())?;
                    // Strict `.idx -> .pack -> tombstone` deletion order.
                    let _ = self.store.backend().delete(&ident.index_key()?).await?;
                    lease.ensure_fenced(self.clock.as_ref())?;
                    let _ = self.store.backend().delete(&ident.pack_key()?).await?;
                    lease.ensure_fenced(self.clock.as_ref())?;
                    let _ = self.store.delete(&tkey).await?;
                }
                complete_packs.remove(&ident);
                report.packs_deleted += 1;
            }
        }

        // 2. Reclaim unpaired orphan `.pack` (tombstone) and `.idx` (delete) older than `grace`.
        for (ident, born) in orphan_packs {
            if born.saturating_add(self.config.timing.grace) <= mark_taken
                && !pack_tombstones.contains_key(ident)
            {
                if !self.config.dry_run {
                    self.maybe_renew_lease(lease).await?;
                    lease.ensure_fenced(self.clock.as_ref())?;
                    let tomb = Tombstone {
                        epoch: lease.lease.epoch,
                        written: lease.store_now,
                    };
                    let _ = self
                        .store
                        .create(&ident.tombstone_key()?, Bytes::from(tomb.encode()?))
                        .await?;
                }
                report.orphan_files_reclaimed += 1;
            }
        }
        for (ident, born) in orphan_indexes {
            if born.saturating_add(self.config.timing.grace) <= mark_taken {
                if !self.config.dry_run {
                    self.maybe_renew_lease(lease).await?;
                    lease.ensure_fenced(self.clock.as_ref())?;
                    let _ = self.store.backend().delete(&ident.index_key()?).await?;
                }
                report.orphan_files_reclaimed += 1;
            }
        }

        // 3. Sequentially tombstone spare non-tombstoned packs older than `grace`.
        //    Order candidates to reclaim ephemeral `WalDelta` packs before
        //    consolidated `Main` packs, sparser (lower live-byte ratio) packs
        //    before denser packs, and older packs before newer ones so online
        //    repacking converges cleanly instead of tombstoning newly
        //    consolidated packs.
        let mut durable_witness_counts: BTreeMap<(Domain, Digest), usize> = BTreeMap::new();
        for pack in complete_packs.values() {
            if pack.tombstone_since.is_none() && !live_delta_packs.contains(&pack.ident) {
                for row in &pack.index.rows {
                    *durable_witness_counts
                        .entry((pack.ident.domain().clone(), row.id))
                        .or_insert(0) += 1;
                }
            }
        }

        let mut candidate_specs: Vec<(u8, u64, u64, PackIdent)> = complete_packs
            .values()
            .filter(|p| {
                p.tombstone_since.is_none()
                    && p.born.saturating_add(self.config.timing.grace) <= mark_taken
            })
            .map(|p| {
                let is_main = u8::from(matches!(p.ident, PackIdent::Main { .. }));
                let domain = p.ident.domain();
                let mut total_bytes = 0u64;
                let mut live_bytes = 0u64;
                for row in &p.index.rows {
                    total_bytes = total_bytes.saturating_add(row.length);
                    let is_live = live_objects.contains(&(domain.clone(), row.id))
                        || (*domain == Domain::Public && live_any_domain.contains(&row.id));
                    if is_live {
                        live_bytes = live_bytes.saturating_add(row.length);
                    }
                }
                let density_bps = if total_bytes == 0 {
                    0
                } else {
                    live_bytes
                        .saturating_mul(10_000)
                        .checked_div(total_bytes)
                        .unwrap_or(0)
                };
                (is_main, density_bps, p.born, p.ident.clone())
            })
            .collect();
        candidate_specs.sort_unstable();

        for (_, _, _, ident) in candidate_specs {
            if live_delta_packs.contains(&ident) {
                continue;
            }
            let Some(pack) = complete_packs.get(&ident) else {
                continue;
            };
            // Never tombstone a consolidated `Main` pack solely because a
            // soon-to-be-drained WAL delta pack in `live_delta_packs` holds a
            // temporary duplicate copy.
            let counts_for_pack = if matches!(ident, PackIdent::Main { .. }) {
                &durable_witness_counts
            } else {
                &witness_counts
            };
            let is_spare = pack_is_spare(pack, live_objects, &live_any_domain, counts_for_pack);
            if !is_spare {
                continue;
            }

            if !self.config.dry_run {
                self.maybe_renew_lease(lease).await?;
                lease.ensure_fenced(self.clock.as_ref())?;
                let tomb = Tombstone {
                    epoch: lease.lease.epoch,
                    written: lease.store_now,
                };
                let _ = self
                    .store
                    .create(&ident.tombstone_key()?, Bytes::from(tomb.encode()?))
                    .await?;
            }

            // Immediately remove this pack from the live witness sets before
            // evaluating the next pack (sequential `Spare` tracking).
            if let Some(p) = complete_packs.get_mut(&ident) {
                p.tombstone_since = Some(lease.store_now);
                for row in &p.index.rows {
                    let key = (p.ident.domain().clone(), row.id);
                    if let Some(count) = witness_counts.get_mut(&key) {
                        *count = count.saturating_sub(1);
                    }
                    if let Some(count) = durable_witness_counts.get_mut(&key) {
                        *count = count.saturating_sub(1);
                    }
                }
            }
            report.packs_tombstoned += 1;
        }

        Ok(())
    }

    async fn settle_and_tombstone_meta(
        &self,
        lease: &mut ActiveLease,
        mark_taken: u64,
        meta_objects: &BTreeMap<String, LoadedMeta>,
        meta_tombstones: &[LoadedMetaTombstone],
        live_meta: &BTreeSet<String>,
        report: &mut GcReport,
    ) -> Result<(), GcError> {
        let mut already_tombstoned: BTreeSet<&str> = BTreeSet::new();
        let mut restores: Vec<&StoreKey> = Vec::new();
        let mut deletes: Vec<(&str, &StoreKey)> = Vec::new();
        for tomb in meta_tombstones {
            already_tombstoned.insert(tomb.target_key.as_str());
            if tomb.since.saturating_add(self.config.timing.grace) > mark_taken {
                continue;
            }
            if live_meta.contains(&tomb.target_key) {
                restores.push(&tomb.tombstone_key);
            } else {
                deletes.push((tomb.target_key.as_str(), &tomb.tombstone_key));
            }
        }

        if self.config.dry_run {
            report.meta_restored += restores.len();
            report.meta_deleted += deletes.len();
        } else {
            for chunk in restores.chunks(GC_LEASE_RENEW_BATCH) {
                self.maybe_renew_lease(lease).await?;
                let lease_ref: &ActiveLease = lease;
                let futs: Vec<_> = chunk
                    .iter()
                    .map(|tkey| async move {
                        lease_ref.ensure_fenced(self.clock.as_ref())?;
                        let _ = self.store.delete(tkey).await?;
                        Ok::<(), GcError>(())
                    })
                    .collect();
                for item in run_bounded(futs, GC_IO_CONCURRENCY).await {
                    item?;
                    report.meta_restored += 1;
                }
            }
            for chunk in deletes.chunks(GC_LEASE_RENEW_BATCH) {
                self.maybe_renew_lease(lease).await?;
                let lease_ref: &ActiveLease = lease;
                let futs: Vec<_> = chunk
                    .iter()
                    .map(|(target_key, tkey)| async move {
                        lease_ref.ensure_fenced(self.clock.as_ref())?;
                        let _ = self.store.backend().delete(target_key).await?;
                        lease_ref.ensure_fenced(self.clock.as_ref())?;
                        let _ = self.store.delete(tkey).await?;
                        Ok::<(), GcError>(())
                    })
                    .collect();
                for item in run_bounded(futs, GC_IO_CONCURRENCY).await {
                    item?;
                    report.meta_deleted += 1;
                }
            }
        }

        let to_tombstone: Vec<&LoadedMeta> = meta_objects
            .values()
            .filter(|meta| {
                !live_meta.contains(&meta.key)
                    && !already_tombstoned.contains(meta.key.as_str())
                    && meta.born.saturating_add(self.config.timing.grace) <= mark_taken
            })
            .collect();

        if self.config.dry_run {
            report.meta_tombstoned += to_tombstone.len();
        } else {
            for chunk in to_tombstone.chunks(GC_LEASE_RENEW_BATCH) {
                self.maybe_renew_lease(lease).await?;
                let epoch = lease.lease.epoch;
                let written = lease.store_now;
                let lease_ref: &ActiveLease = lease;
                let futs: Vec<_> = chunk
                    .iter()
                    .map(|meta| async move {
                        lease_ref.ensure_fenced(self.clock.as_ref())?;
                        let id = Digest::new(*blake3::hash(meta.key.as_bytes()).as_bytes());
                        let tkey = StoreKey::MetaTombstone {
                            domain: meta.domain.clone(),
                            id,
                        };
                        let record = MetaTombstone {
                            epoch,
                            written,
                            target_key: meta.key.as_bytes().to_vec(),
                        };
                        let _ = self
                            .store
                            .create(&tkey, Bytes::from(record.encode()?))
                            .await?;
                        Ok::<(), GcError>(())
                    })
                    .collect();
                for item in run_bounded(futs, GC_IO_CONCURRENCY).await {
                    item?;
                    report.meta_tombstoned += 1;
                }
            }
        }

        Ok(())
    }

    async fn collect_wals(
        &self,
        lease: &mut ActiveLease,
        mark_taken: u64,
        loaded_wals: &[LoadedWal],
        loaded_manifests: &[LoadedManifest],
        latest_manifest_by_domain: &BTreeMap<Domain, usize>,
        report: &mut GcReport,
    ) -> Result<(), GcError> {
        let existing_slots: BTreeSet<(&Domain, &[u8], u64)> = loaded_wals
            .iter()
            .map(|w| (&w.domain, w.writer.as_slice(), w.seq))
            .collect();

        let mut quarantined_deletes: Vec<(&str, &StoreKey)> = Vec::new();
        let mut normal_deletes: Vec<&str> = Vec::new();
        let mut new_quarantines: Vec<(&LoadedWal, &'static str)> = Vec::new();

        for w in loaded_wals {
            // 1. Delete previously quarantined WAL once quarantine grace elapsed.
            if let (Some(q_at), Some(q_key)) = (w.quarantined_at, &w.quarantine_key) {
                if q_at.saturating_add(self.config.timing.grace) <= mark_taken {
                    quarantined_deletes.push((w.key.as_str(), q_key));
                }
                continue;
            }

            let Some(&latest_idx) = latest_manifest_by_domain.get(&w.domain) else {
                continue;
            };
            let latest = &loaded_manifests[latest_idx];
            let wm = latest
                .manifest
                .watermarks
                .iter()
                .find(|(wr, _)| wr == &w.writer)
                .map(|(_, wm)| wm);
            let wm_seq = wm.map_or(0, |x| x.seq);
            let wm_hash = wm.map_or(GENESIS_HASH, |x| x.wal_hash);

            // 2. Normal `deleteWal`: drained into latest accepted manifest past `grace`.
            if w.seq <= wm_seq {
                if latest.created_at.saturating_add(self.config.timing.grace) <= mark_taken
                    && w.created_at.saturating_add(self.config.timing.grace) <= mark_taken
                {
                    normal_deletes.push(w.key.as_str());
                }
                continue;
            }

            // 3. Evidence-based `quarantineWal`:
            //    w.created_at + list_lag < latest.created_at AND
            //    w.created_at + grace <= mark_taken AND
            //    concrete evidence (corrupt | gap | chain_broken).
            if w.created_at.saturating_add(self.config.timing.list_lag) >= latest.created_at
                || w.created_at.saturating_add(self.config.timing.grace) > mark_taken
            {
                continue;
            }

            let next_seq = wm_seq.saturating_add(1);
            let reason = if w.seq == next_seq && w.corrupt {
                Some("corrupt")
            } else if w.seq > next_seq
                && !existing_slots.contains(&(&w.domain, w.writer.as_slice(), next_seq))
            {
                Some("gap")
            } else if w.seq == next_seq
                && w.segment
                    .as_ref()
                    .is_some_and(|seg| seg.header.prev_wal_hash != wm_hash)
            {
                Some("chain_broken")
            } else {
                None
            };

            if let Some(reason_str) = reason {
                new_quarantines.push((w, reason_str));
            }
        }

        if self.config.dry_run {
            report.quarantined_wals_deleted += quarantined_deletes.len();
            report.wals_deleted += normal_deletes.len();
            report.wals_quarantined += new_quarantines.len();
            return Ok(());
        }

        for chunk in quarantined_deletes.chunks(GC_LEASE_RENEW_BATCH) {
            self.maybe_renew_lease(lease).await?;
            let lease_ref: &ActiveLease = lease;
            let futs: Vec<_> = chunk
                .iter()
                .map(|(wal_key, q_key)| async move {
                    lease_ref.ensure_fenced(self.clock.as_ref())?;
                    let _ = self.store.backend().delete(wal_key).await?;
                    lease_ref.ensure_fenced(self.clock.as_ref())?;
                    let _ = self.store.delete(q_key).await?;
                    Ok::<(), GcError>(())
                })
                .collect();
            for item in run_bounded(futs, GC_IO_CONCURRENCY).await {
                item?;
                report.quarantined_wals_deleted += 1;
            }
        }

        for chunk in normal_deletes.chunks(GC_LEASE_RENEW_BATCH) {
            self.maybe_renew_lease(lease).await?;
            let lease_ref: &ActiveLease = lease;
            let futs: Vec<_> = chunk
                .iter()
                .map(|wal_key| async move {
                    lease_ref.ensure_fenced(self.clock.as_ref())?;
                    let _ = self.store.backend().delete(wal_key).await?;
                    Ok::<(), GcError>(())
                })
                .collect();
            for item in run_bounded(futs, GC_IO_CONCURRENCY).await {
                item?;
                report.wals_deleted += 1;
            }
        }

        for chunk in new_quarantines.chunks(GC_LEASE_RENEW_BATCH) {
            self.maybe_renew_lease(lease).await?;
            let epoch = lease.lease.epoch;
            let quarantined_at = lease.store_now;
            let lease_ref: &ActiveLease = lease;
            let futs: Vec<_> = chunk
                .iter()
                .map(|(w, reason_str)| async move {
                    lease_ref.ensure_fenced(self.clock.as_ref())?;
                    let qkey = StoreKey::WalQuarantine {
                        domain: w.domain.clone(),
                        writer: w.writer.clone(),
                        seq: w.seq,
                    };
                    let rec = WalQuarantine {
                        epoch,
                        quarantined_at,
                        reason: (*reason_str).to_owned(),
                    };
                    let _ = self.store.create(&qkey, Bytes::from(rec.encode()?)).await?;
                    Ok::<(), GcError>(())
                })
                .collect();
            for item in run_bounded(futs, GC_IO_CONCURRENCY).await {
                item?;
                report.wals_quarantined += 1;
            }
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn collect_manifests(
        &self,
        lease: &mut ActiveLease,
        mark_taken: u64,
        loaded_manifests: &[LoadedManifest],
        accepted_by_domain: &BTreeMap<Domain, Vec<usize>>,
        latest_by_domain: &BTreeMap<Domain, usize>,
        live_wal_base_seqs: &BTreeSet<(Domain, u64)>,
        report: &mut GcReport,
    ) -> Result<(), GcError> {
        let mut accepted_indices: BTreeSet<usize> = BTreeSet::new();

        // 1. Accepted manifests (`max_epoch`): enforce strict `min(seq)`
        //    tail-only deletion per domain matching `gc_model.rs` so no
        //    interior chain hole can ever be created on a mid-delete crash.
        let mut accepted_tail_by_domain: Vec<Vec<&str>> = Vec::new();
        for (domain, accepted) in accepted_by_domain {
            for &idx in accepted {
                accepted_indices.insert(idx);
            }
            let Some(&latest_idx) = latest_by_domain.get(domain) else {
                continue;
            };
            let mut domain_deletes: Vec<&str> = Vec::new();
            // `accepted` is sorted ascending by `seq` within `max_epoch`.
            for &idx in accepted {
                let m = &loaded_manifests[idx];
                if idx == latest_idx {
                    break;
                }
                if live_wal_base_seqs.contains(&(m.domain.clone(), m.seq)) {
                    break;
                }
                if m.created_at.saturating_add(self.config.timing.grace) > mark_taken {
                    break;
                }
                let superseded_past_grace = accepted.iter().any(|&succ_idx| {
                    let succ = &loaded_manifests[succ_idx];
                    succ.seq > m.seq
                        && succ.created_at.saturating_add(self.config.timing.list_lag) < mark_taken
                        && succ.created_at.saturating_add(self.config.timing.grace) <= mark_taken
                });
                if !superseded_past_grace {
                    break;
                }
                domain_deletes.push(m.key.as_str());
            }
            if !domain_deletes.is_empty() {
                accepted_tail_by_domain.push(domain_deletes);
            }
        }

        // Execute per-domain ascending tail deletions sequentially within each
        // domain (preserving tail-only crash safety) while renewing the lease
        // across batches.
        for domain_deletes in accepted_tail_by_domain {
            for m_key in domain_deletes {
                if !self.config.dry_run {
                    self.maybe_renew_lease(lease).await?;
                    lease.ensure_fenced(self.clock.as_ref())?;
                    let _ = self.store.backend().delete(m_key).await?;
                }
                report.manifests_deleted += 1;
            }
        }

        // 2. Non-accepted manifests: older-epoch zombies (`epoch < max_epoch`,
        //    matching `gc_model.rs` `zombie_case`) and orphaned unverified /
        //    snapshot-less / wrong-key / wrong-catalog-id manifests aged past
        //    `grace`. Verified-snapshot manifests in an equivocating domain
        //    (`latest_by_domain` absent) are never deleted (fail-closed).
        let mut zombie_deletes: Vec<&str> = Vec::new();
        for (idx, m) in loaded_manifests.iter().enumerate() {
            if accepted_indices.contains(&idx) {
                continue;
            }
            if live_wal_base_seqs.contains(&(m.domain.clone(), m.seq)) {
                continue;
            }
            if m.created_at.saturating_add(self.config.timing.grace) > mark_taken {
                continue;
            }

            if m.has_verified_snapshot && m.key_and_catalog_valid {
                let Some(&latest_idx) = latest_by_domain.get(&m.domain) else {
                    continue;
                };
                if m.epoch >= loaded_manifests[latest_idx].epoch {
                    continue;
                }
                let has_aged_accepted = accepted_by_domain.get(&m.domain).is_some_and(|acc| {
                    acc.iter().any(|&m2_idx| {
                        let m2 = &loaded_manifests[m2_idx];
                        m2.created_at.saturating_add(self.config.timing.list_lag) < mark_taken
                            && m2.created_at.saturating_add(self.config.timing.grace) <= mark_taken
                    })
                });
                if !has_aged_accepted {
                    continue;
                }
            }

            zombie_deletes.push(m.key.as_str());
        }

        if self.config.dry_run {
            report.manifests_deleted += zombie_deletes.len();
        } else {
            for chunk in zombie_deletes.chunks(GC_LEASE_RENEW_BATCH) {
                self.maybe_renew_lease(lease).await?;
                let lease_ref: &ActiveLease = lease;
                let futs: Vec<_> = chunk
                    .iter()
                    .map(|m_key| async move {
                        lease_ref.ensure_fenced(self.clock.as_ref())?;
                        let _ = self.store.backend().delete(m_key).await?;
                        Ok::<(), GcError>(())
                    })
                    .collect();
                for item in run_bounded(futs, GC_IO_CONCURRENCY).await {
                    item?;
                    report.manifests_deleted += 1;
                }
            }
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn prune_drained_recalls(
        &self,
        lease: &mut ActiveLease,
        mark_taken: u64,
        loaded_recalls: &[LoadedRecall],
        loaded_manifests: &[LoadedManifest],
        shard_summary_cache: &BTreeMap<String, ShardSummary>,
        loaded_wals: &[LoadedWal],
        report: &mut GcReport,
    ) -> Result<(), GcError> {
        let has_token_recalls = loaded_recalls
            .iter()
            .any(|r| matches!(r.entry.target, RecallTarget::TokenId { .. }));
        if !has_token_recalls {
            return Ok(());
        }

        // Accumulate active recalled token IDs per domain by visiting each
        // UNIQUE shard key ONCE across all listed manifests + each listed WAL
        // ONCE (`O(unique shards + wals)` RAM and time instead of cloning
        // `Vec<Variant>` per recall * manifest).
        let mut active_l1_tokens_by_domain: BTreeMap<Domain, BTreeSet<Digest>> = BTreeMap::new();
        let mut active_l1_tokens_global: BTreeSet<Digest> = BTreeSet::new();
        let mut visited_shards_by_domain: BTreeMap<&Domain, BTreeSet<&str>> = BTreeMap::new();
        for m in loaded_manifests {
            let seen = visited_shards_by_domain.entry(&m.domain).or_default();
            for sk in &m.shard_keys {
                if seen.insert(sk.as_str())
                    && let Some(summary) = shard_summary_cache.get(sk)
                    && !summary.matched_recalled_tokens.is_empty()
                {
                    let dom_tokens = active_l1_tokens_by_domain
                        .entry(m.domain.clone())
                        .or_default();
                    for &tok_id in &summary.matched_recalled_tokens {
                        dom_tokens.insert(tok_id);
                        active_l1_tokens_global.insert(tok_id);
                    }
                }
            }
        }

        let mut active_wal_tokens_by_domain: BTreeMap<Domain, BTreeSet<Digest>> = BTreeMap::new();
        let mut active_wal_tokens_global: BTreeSet<Digest> = BTreeSet::new();
        for w in loaded_wals {
            if !w.matched_recalled_tokens.is_empty() {
                let dom_tokens = active_wal_tokens_by_domain
                    .entry(w.domain.clone())
                    .or_default();
                for &tok_id in &w.matched_recalled_tokens {
                    dom_tokens.insert(tok_id);
                    active_wal_tokens_global.insert(tok_id);
                }
            }
        }

        let mut prunable_keys: Vec<&str> = Vec::new();
        for recall in loaded_recalls {
            // Never auto-prune content-digest or unsigned-payload recalls.
            let RecallTarget::TokenId { id, .. } = recall.entry.target else {
                continue;
            };
            let has_l1_match = match &recall.domain {
                Some(dom) => active_l1_tokens_by_domain
                    .get(dom)
                    .is_some_and(|set| set.contains(&id)),
                None => active_l1_tokens_global.contains(&id),
            };
            let has_wal_match = match &recall.domain {
                Some(dom) => active_wal_tokens_by_domain
                    .get(dom)
                    .is_some_and(|set| set.contains(&id)),
                None => active_wal_tokens_global.contains(&id),
            };

            let synthetic_marker = |present: bool| -> Vec<Variant> {
                if !present {
                    return Vec::new();
                }
                vec![Variant {
                    ns: Vec::new(),
                    key: Vec::new(),
                    variant_id: Digest::ZERO,
                    content_id: Digest::ZERO,
                    unsigned_payload_hash: Digest::ZERO,
                    writer_token_id: id,
                    raw_signature: Vec::new(),
                    labels: Vec::new(),
                    attested_at: 0,
                    metadata: Vec::new(),
                    kind: terrane_catalog::wal::EntryKind::Live,
                }]
            };

            let drain = DrainState {
                l1_variants: synthetic_marker(has_l1_match),
                listed_wal_variants: synthetic_marker(has_wal_match),
                now: mark_taken,
                list_lag: self.config.timing.list_lag,
                grace: self.config.timing.grace,
            };
            if may_prune_tombstone(&recall.entry, &drain) {
                prunable_keys.push(recall.key.as_str());
            }
        }

        if self.config.dry_run {
            report.recalls_pruned += prunable_keys.len();
        } else {
            for chunk in prunable_keys.chunks(GC_LEASE_RENEW_BATCH) {
                self.maybe_renew_lease(lease).await?;
                let lease_ref: &ActiveLease = lease;
                let futs: Vec<_> = chunk
                    .iter()
                    .map(|recall_key| async move {
                        lease_ref.ensure_fenced(self.clock.as_ref())?;
                        let _ = self.store.backend().delete(recall_key).await?;
                        Ok::<(), GcError>(())
                    })
                    .collect();
                for item in run_bounded(futs, GC_IO_CONCURRENCY).await {
                    item?;
                    report.recalls_pruned += 1;
                }
            }
        }

        Ok(())
    }
}

fn empty_envelope() -> Envelope {
    Envelope {
        method: Vec::new(),
        target: Vec::new(),
        body_hash: vec![0u8; 32],
        timestamp: 0,
        nonce: vec![0u8; 16],
        selector_hash: Vec::new(),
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

fn build_object_index(packs: &BTreeMap<PackIdent, LivePack>) -> ObjectIndex {
    let mut index: ObjectIndex = BTreeMap::new();
    for pack in packs.values() {
        for row in &pack.index.rows {
            index
                .entry((pack.ident.domain().clone(), row.kind, row.id))
                .or_default()
                .push((pack.ident.clone(), *row));
        }
    }
    index
}

fn has_metadata_witness(domain: &Domain, digest: Digest, object_index: &ObjectIndex) -> bool {
    for kind in [Kind::Commit, Kind::Node, Kind::Manifest] {
        if object_index.contains_key(&(domain.clone(), kind, digest)) {
            return true;
        }
        if *domain != Domain::Public && object_index.contains_key(&(Domain::Public, kind, digest)) {
            return true;
        }
    }
    false
}

fn find_chunk_domain(
    domain: &Domain,
    digest: Digest,
    object_index: &ObjectIndex,
) -> Option<Domain> {
    if object_index.contains_key(&(domain.clone(), Kind::Chunk, digest)) {
        return Some(domain.clone());
    }
    if *domain != Domain::Public
        && object_index.contains_key(&(Domain::Public, Kind::Chunk, digest))
    {
        return Some(Domain::Public);
    }
    None
}

fn pack_has_unwitnessed_live_object(
    pack: &LivePack,
    live_objects: &BTreeSet<(Domain, Digest)>,
    live_any_domain: &BTreeSet<Digest>,
    witness_counts: &BTreeMap<(Domain, Digest), usize>,
) -> bool {
    let domain = pack.ident.domain();
    for row in &pack.index.rows {
        let is_live = live_objects.contains(&(domain.clone(), row.id))
            || (*domain == Domain::Public && live_any_domain.contains(&row.id));
        if is_live {
            let count = witness_counts
                .get(&(domain.clone(), row.id))
                .copied()
                .unwrap_or(0);
            if count == 0 {
                return true;
            }
        }
    }
    false
}

fn pack_is_spare(
    pack: &LivePack,
    live_objects: &BTreeSet<(Domain, Digest)>,
    live_any_domain: &BTreeSet<Digest>,
    witness_counts: &BTreeMap<(Domain, Digest), usize>,
) -> bool {
    let domain = pack.ident.domain();
    for row in &pack.index.rows {
        let is_live = live_objects.contains(&(domain.clone(), row.id))
            || (*domain == Domain::Public && live_any_domain.contains(&row.id));
        if is_live {
            let count = witness_counts
                .get(&(domain.clone(), row.id))
                .copied()
                .unwrap_or(0);
            // Current pack is itself 1 witness; need >= 2 so another
            // non-tombstoned pack remains if this one is tombstoned.
            if count <= 1 {
                return false;
            }
        }
    }
    true
}

/// Extracts `TRNPACK` root digests pinned by `variant` for Phase 2 mark BFS,
/// excluding `ns = "refs"` [`RefOp::Delete`] control ops whose `content_id` is
/// the zero sentinel rather than a stored commit object.
fn live_object_roots(variant: &Variant) -> Vec<Digest> {
    if variant.ns.as_slice() == REFS_NAMESPACE
        && matches!(decode_ref_op(&variant.metadata), Ok(RefOp::Delete { .. }))
    {
        return Vec::new();
    }
    catalog_variant_objects(variant)
}

fn extract_child_digests(kind: Kind, payload: &[u8]) -> Result<Vec<Digest>, GcError> {
    match kind {
        Kind::Commit => {
            let commit = decode_commit(payload)?;
            let mut out = commit.parents;
            out.push(commit.tree);
            Ok(out)
        }
        Kind::Node => {
            let node = decode_node(payload)?;
            Ok(match node {
                StoredNode::Leaf(items) => items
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
                StoredNode::Inner { children, .. } => children.into_iter().map(|c| c.id).collect(),
            })
        }
        Kind::Manifest => {
            let m = decode_manifest(payload)?;
            Ok(m.chunks.into_iter().map(|(id, _)| id).collect())
        }
        Kind::Chunk | Kind::Token | Kind::Pack => Ok(Vec::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use terrane_store::{CounterNonceSource, ManualClock, MemoryBucket};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[tokio::test]
    async fn collector_acquires_lease_and_sweeps_stale_probes_and_orphan_tombstones() -> TestResult
    {
        let bucket = MemoryBucket::with_clock(1_000, 0);
        let nonces = Arc::new(CounterNonceSource::default());
        let store = TypedStore::open(bucket, nonces.as_ref()).await?;

        let store_rec = StoreRecord::new([0x77; 16]);
        let _ = store
            .create(&StoreKey::Store, Bytes::from(store_rec.encode()?))
            .await?;

        // Seed a stale probe key well older than grace.
        let probe_key = StoreKey::Probe([0xAB; 16]).render()?;
        let _ = store
            .backend()
            .create(&probe_key, Bytes::from_static(b"x"))
            .await?;

        // Advance bucket clock past grace.
        let timing = CatalogTiming::standard();
        store.backend().advance(timing.grace + 100);

        let clock = Arc::new(ManualClock::new(100, 1_000 + timing.grace + 100));
        let collector = Collector::new(store, clock, nonces, GcConfig::default());
        let report = collector.run_cycle().await?;

        assert_eq!(report.lease_epoch, 1);
        assert_eq!(report.probes_deleted, 1);
        assert!(collector.store().backend().get(&probe_key).await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn collector_never_auto_prunes_content_digest_recalls() -> TestResult {
        let bucket = MemoryBucket::with_clock(1_000, 0);
        let nonces = Arc::new(CounterNonceSource::default());
        let store = TypedStore::open(bucket, nonces.as_ref()).await?;

        let store_rec = StoreRecord::new([0x33; 16]);
        let _ = store
            .create(&StoreKey::Store, Bytes::from(store_rec.encode()?))
            .await?;

        let recall = RecallEntry {
            target: RecallTarget::ContentDigest(Digest::new([0x99; 32])),
            reason: b"cve-test".to_vec(),
            recalled_at: 1_000,
        };
        let recall_key = (CatalogKey::GlobalRecall {
            id: Digest::new([0x55; 32]),
        })
        .render()?;
        let _ = store
            .backend()
            .create(&recall_key, Bytes::from(recall.encode()?))
            .await?;

        let timing = CatalogTiming::standard();
        store.backend().advance(timing.grace * 10);

        let clock = Arc::new(ManualClock::new(100, 1_000 + timing.grace * 10));
        let collector = Collector::new(store, clock, nonces, GcConfig::default());
        let report = collector.run_cycle().await?;

        assert_eq!(report.recalls_pruned, 0);
        assert!(
            collector
                .store()
                .backend()
                .get(&recall_key)
                .await?
                .is_some()
        );
        Ok(())
    }

    fn make_gc_test_token(
        issuer_sk: &ed25519_dalek::SigningKey,
        writer_sk: &ed25519_dalek::SigningKey,
        writer_name: &[u8],
        expiry: u64,
    ) -> Result<terrane_authz::Token, Box<dyn std::error::Error>> {
        use terrane_authz::{Grant, Pattern, RootBlock, Segment, Verb, WRITER_ID_CLAIM_KEY};
        let root = RootBlock {
            subject: writer_name.to_vec(),
            grants: vec![
                Grant {
                    domain: Domain::Public,
                    pattern: Pattern {
                        segments: vec![
                            Segment::Literal(b"wal".to_vec()),
                            Segment::Literal(writer_name.to_vec()),
                        ],
                        rest: false,
                    },
                    verbs: vec![Verb::Commit],
                },
                Grant {
                    domain: Domain::Public,
                    pattern: Pattern {
                        segments: vec![Segment::Literal(b"catalog".to_vec())],
                        rest: true,
                    },
                    verbs: vec![Verb::Commit],
                },
            ],
            expiry,
            holder: writer_sk.verifying_key().to_bytes().to_vec(),
            claims: vec![(WRITER_ID_CLAIM_KEY.to_vec(), writer_name.to_vec())],
        };
        Ok(terrane_authz::issue_token_ed25519(issuer_sk, root)?)
    }

    #[allow(clippy::too_many_arguments)]
    async fn put_manifest_with_optional_snapshot(
        bucket: &MemoryBucket,
        catalog_id: &[u8],
        epoch: u64,
        seq: u64,
        prev_seq: u64,
        prev_hash: Digest,
        records: &[Record],
        watermarks: Vec<(Vec<u8>, terrane_catalog::wal::Watermark)>,
        recalls: terrane_catalog::recall::RecallSet,
        created_at: u64,
        snap_sk: Option<&ed25519_dalek::SigningKey>,
    ) -> Result<(String, Manifest, Digest), Box<dyn std::error::Error>> {
        use terrane_catalog::hotcache::{HOTCACHE_DOMAIN, build_hotcache_with_shards};
        use terrane_catalog::multimap::encode_shard;
        use terrane_catalog::pack_dir::{encode_pack_dir_index, pack_dir_tree_root};
        use terrane_catalog::wal::domain_hash;

        let (hc, shards) = build_hotcache_with_shards(records, 256)?;
        for (node_id, shard_recs) in shards {
            let sh_key = (CatalogKey::HotcacheShard {
                domain: Domain::Public,
                node_id,
            })
            .render()?;
            let _ = bucket
                .create(&sh_key, Bytes::from(encode_shard(&shard_recs)?))
                .await?;
        }
        let hc_bytes = hc.encode()?;
        let hc_digest = domain_hash(HOTCACHE_DOMAIN, &hc_bytes);
        let hc_key = (CatalogKey::Hotcache {
            domain: Domain::Public,
            digest: hc_digest,
        })
        .render()?;
        let _ = bucket.create(&hc_key, Bytes::from(hc_bytes)).await?;

        let pd_root = pack_dir_tree_root(&[])?;
        let pd_key = (CatalogKey::PackDir {
            domain: Domain::Public,
            node_id: pd_root,
        })
        .render()?;
        let _ = bucket
            .create(&pd_key, Bytes::from(encode_pack_dir_index(&[])?))
            .await?;

        let manifest = Manifest {
            catalog_id: catalog_id.to_vec(),
            domain: Domain::Public,
            seq,
            prev_seq,
            prev_manifest_hash: prev_hash,
            tree_root: hc.root,
            pack_dir_root: pd_root,
            watermarks,
            recall_root: recalls.root(),
            hotcache_hash: hc_digest,
            compactor_epoch: epoch,
            created_at,
        };
        let m_hash = manifest_hash(&manifest)?;
        let m_key = (CatalogKey::Manifest {
            domain: Domain::Public,
            epoch,
            seq,
        })
        .render()?;
        let _ = bucket
            .create(&m_key, Bytes::from(manifest.encode()?))
            .await?;

        if let Some(sk) = snap_sk {
            let mut snap = Snapshot::of_manifest(&manifest, recalls, Vec::new(), Vec::new())?;
            snap.sign(&Ed25519StrictScheme, &sk.to_bytes())?;
            let snap_key = (CatalogKey::Snapshot {
                domain: Domain::Public,
                epoch,
                seq,
            })
            .render()?;
            let _ = bucket
                .create(&snap_key, Bytes::from(snap.encode()?))
                .await?;
        }

        Ok((m_key, manifest, m_hash))
    }

    async fn put_chunk_pack(
        bucket: &MemoryBucket,
        payload: &[u8],
        nonce: [u8; NONCE_BYTES],
    ) -> Result<Digest, Box<dyn std::error::Error>> {
        let chunk_id = object_id(Kind::Chunk, payload);
        let mut builder = terrane_pack::PackBuilder::new();
        builder.add(terrane_pack::PackBody {
            kind: Kind::Chunk,
            id: chunk_id,
            codec: PackCodec::Raw,
            stored: payload.to_vec(),
        })?;
        let pack_bytes = builder.close()?;
        let pack_id = object_id(Kind::Pack, &pack_bytes);
        let idx = terrane_pack::index_of(&pack_bytes)?;
        let idx_bytes = terrane_pack::encode_index(&idx)?;
        let pack_key = (StoreKey::Pack {
            domain: Domain::Public,
            id: pack_id,
            nonce,
        })
        .render()?;
        let idx_key = (StoreKey::Index {
            domain: Domain::Public,
            id: pack_id,
            nonce,
        })
        .render()?;
        let _ = bucket.create(&pack_key, Bytes::from(pack_bytes)).await?;
        let _ = bucket.create(&idx_key, Bytes::from(idx_bytes)).await?;
        Ok(chunk_id)
    }

    #[tokio::test]
    async fn collect_manifests_enforces_min_seq_tail_only_deletion() -> TestResult {
        use terrane_catalog::recall::RecallSet;
        use terrane_catalog::wal::{EntryKind, MicroBatch, WalEntry};

        let bucket = MemoryBucket::with_clock(1_000, 0);
        let nonces = Arc::new(CounterNonceSource::default());
        let store_rec = StoreRecord::new([0xA1; 16]);
        let _ = bucket
            .create("STORE", Bytes::from(store_rec.encode()?))
            .await?;

        let snap_sk = ed25519_dalek::SigningKey::from_bytes(&[0x11; 32]);
        let issuer_sk = ed25519_dalek::SigningKey::from_bytes(&[0x22; 32]);
        let writer_sk = ed25519_dalek::SigningKey::from_bytes(&[0x33; 32]);

        let (k1, _, h1) = put_manifest_with_optional_snapshot(
            &bucket,
            &store_rec.catalog_id(),
            1,
            1,
            0,
            GENESIS_HASH,
            &[],
            Vec::new(),
            RecallSet::empty(),
            1_000,
            Some(&snap_sk),
        )
        .await?;
        let (k2, _, h2) = put_manifest_with_optional_snapshot(
            &bucket,
            &store_rec.catalog_id(),
            1,
            2,
            1,
            h1,
            &[],
            Vec::new(),
            RecallSet::empty(),
            1_000,
            Some(&snap_sk),
        )
        .await?;
        let (k3, _, _) = put_manifest_with_optional_snapshot(
            &bucket,
            &store_rec.catalog_id(),
            1,
            3,
            2,
            h2,
            &[],
            Vec::new(),
            RecallSet::empty(),
            1_000,
            Some(&snap_sk),
        )
        .await?;

        // Advance past grace, then write a valid WAL pinning `base_l1_epoch = 1`
        // (referencing a real chunk so Phase 2 mark succeeds).
        let timing = CatalogTiming::standard();
        let now = 1_000 + timing.grace + 100;
        bucket.advance(timing.grace + 100);
        let chunk_id = put_chunk_pack(&bucket, b"live-chunk-1", [0x01; 16]).await?;

        let token = make_gc_test_token(&issuer_sk, &writer_sk, b"w1", now + 10_000)?;
        let mut batch = MicroBatch::empty(16, 65_536, 16);
        batch.stage_entry(
            WalEntry {
                ns: b"nix".to_vec(),
                key: b"k1".to_vec(),
                content_id: chunk_id,
                metadata: b"m".to_vec(),
                attested_at: now,
                kind: EntryKind::Live,
            },
            &[],
        );
        let wal = batch.flush_segment(
            &Ed25519StrictScheme,
            store_rec.catalog_id().to_vec(),
            Domain::Public,
            b"w1".to_vec(),
            1,
            GENESIS_HASH,
            1, // pins manifest seq = 1!
            token,
            &writer_sk.to_bytes(),
            Vec::new(),
        )?;
        let wal_key = (WalKey::Segment {
            domain: Domain::Public,
            writer: b"w1".to_vec(),
            seq: 1,
        })
        .render()?;
        let _ = bucket.create(&wal_key, Bytes::from(wal.encode()?)).await?;

        let store = TypedStore::open(bucket, nonces.as_ref()).await?;
        let clock = Arc::new(ManualClock::new(100, now));
        let mut cfg = GcConfig::default();
        cfg.issuer_keys
            .push(issuer_sk.verifying_key().to_bytes().to_vec());
        cfg.snapshot_keys
            .push(snap_sk.verifying_key().to_bytes().to_vec());
        let collector = Collector::new(store, clock, nonces, cfg);

        // Cycle 1: seq=1 is pinned by WAL -> seq=2 MUST NOT be deleted either!
        let mut held = None;
        let r1 = collector.run_cycle_with_lease(&mut held).await?;
        assert_eq!(r1.manifests_deleted, 0);
        assert!(collector.store().backend().get(&k1).await?.is_some());
        assert!(collector.store().backend().get(&k2).await?.is_some());
        assert!(collector.store().backend().get(&k3).await?.is_some());

        // Remove the WAL pinning seq=1 and run Cycle 2 -> both seq=1 and seq=2
        // are deleted cleanly from the tail, leaving seq=3 intact.
        let _ = collector.store().backend().delete(&wal_key).await?;
        let r2 = collector.run_cycle_with_lease(&mut held).await?;
        assert_eq!(r2.manifests_deleted, 2);
        assert!(collector.store().backend().get(&k1).await?.is_none());
        assert!(collector.store().backend().get(&k2).await?.is_none());
        assert!(collector.store().backend().get(&k3).await?.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn collector_requires_verified_snapshot_and_ages_out_orphan_manifest() -> TestResult {
        use terrane_catalog::recall::RecallSet;

        let bucket = MemoryBucket::with_clock(1_000, 0);
        let nonces = Arc::new(CounterNonceSource::default());
        let store_rec = StoreRecord::new([0xA2; 16]);
        let _ = bucket
            .create("STORE", Bytes::from(store_rec.encode()?))
            .await?;

        let snap_sk = ed25519_dalek::SigningKey::from_bytes(&[0x12; 32]);
        let rogue_sk = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);

        // Valid manifest seq=1 with trusted Snapshot.
        let (k1, _, h1) = put_manifest_with_optional_snapshot(
            &bucket,
            &store_rec.catalog_id(),
            1,
            1,
            0,
            GENESIS_HASH,
            &[],
            Vec::new(),
            RecallSet::empty(),
            1_000,
            Some(&snap_sk),
        )
        .await?;

        // Orphaned snapshot-less manifest seq=2 (simulates crash before Snapshot PUT)
        // AND untrusted-signer manifest seq=3.
        let (k2_orphan, _, h2) = put_manifest_with_optional_snapshot(
            &bucket,
            &store_rec.catalog_id(),
            1,
            2,
            1,
            h1,
            &[],
            Vec::new(),
            RecallSet::empty(),
            1_000,
            None,
        )
        .await?;
        let (k3_rogue, _, _) = put_manifest_with_optional_snapshot(
            &bucket,
            &store_rec.catalog_id(),
            1,
            3,
            2,
            h2,
            &[],
            Vec::new(),
            RecallSet::empty(),
            1_000,
            Some(&rogue_sk),
        )
        .await?;

        let timing = CatalogTiming::standard();
        let store = TypedStore::open(bucket, nonces.as_ref()).await?;

        // Advance past grace so orphans are eligible to age out.
        store.backend().advance(timing.grace + 100);
        let clock = Arc::new(ManualClock::new(100, 1_000 + timing.grace + 100));
        let mut cfg = GcConfig::default();
        cfg.snapshot_keys
            .push(snap_sk.verifying_key().to_bytes().to_vec());
        let collector = Collector::new(store, clock, nonces, cfg);

        let report = collector.run_cycle().await?;
        // Orphans (snapshot-less seq=2 and untrusted-signature seq=3) age out,
        // while the real verified latest manifest seq=1 is PRESERVED!
        assert_eq!(report.manifests_deleted, 2);
        assert!(collector.store().backend().get(&k1).await?.is_some());
        assert!(collector.store().backend().get(&k2_orphan).await?.is_none());
        assert!(collector.store().backend().get(&k3_rogue).await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn prune_drained_recalls_does_not_exclude_young_listed_manifests() -> TestResult {
        use terrane_catalog::multimap::{EntryValue, RecordKey};
        use terrane_catalog::recall::{RecallSet, mk_token_recall};
        use terrane_catalog::wal::EntryKind;

        let bucket = MemoryBucket::with_clock(1_000, 0);
        let nonces = Arc::new(CounterNonceSource::default());
        let store_rec = StoreRecord::new([0xA3; 16]);
        let _ = bucket
            .create("STORE", Bytes::from(store_rec.encode()?))
            .await?;

        let snap_sk = ed25519_dalek::SigningKey::from_bytes(&[0x13; 32]);
        let issuer_sk = ed25519_dalek::SigningKey::from_bytes(&[0x23; 32]);
        let writer_sk = ed25519_dalek::SigningKey::from_bytes(&[0x34; 32]);

        let token = make_gc_test_token(&issuer_sk, &writer_sk, b"w1", 1_500)?;
        let dummy_env = empty_envelope();
        let auth_scheme = Ed25519TokenScheme::new(&dummy_env);
        let recall = mk_token_recall(&auth_scheme, &token.root, b"revoked".to_vec(), 1_000);
        let RecallTarget::TokenId { id: tok_id, .. } = recall.target else {
            return Err("expected TokenId recall".into());
        };
        let recall_key = (CatalogKey::GlobalRecall {
            id: Digest::new([0x77; 32]),
        })
        .render()?;
        let _ = bucket
            .create(&recall_key, Bytes::from(recall.encode()?))
            .await?;

        // Advance well past recall drain horizon (`recalled_at + list_lag + grace`
        // AND `token_expiry + max(list_lag, grace)`).
        let timing = CatalogTiming::standard();
        let now = 1_500 + timing.list_lag + timing.grace + 500;
        bucket.advance(now - 1_000);

        // Create a YOUNG listed L1 manifest (created_at == now, well within
        // `list_lag`) that STILL carries a variant from the revoked token!
        let chunk_id = put_chunk_pack(&bucket, b"revoked-payload", [0x02; 16]).await?;
        let rec = Record {
            rkey: RecordKey {
                ns: b"nix".to_vec(),
                key: b"revoked-pkg".to_vec(),
                variant_id: Digest::new([0x88; 32]),
            },
            val: EntryValue {
                content_id: chunk_id,
                unsigned_payload_hash: Digest::new([0x89; 32]),
                writer_token_id: tok_id,
                metadata: b"m".to_vec(),
                origin_claims: Vec::new(),
                attested_at: now,
                kind: EntryKind::Live,
            },
        };
        let _ = put_manifest_with_optional_snapshot(
            &bucket,
            &store_rec.catalog_id(),
            1,
            1,
            0,
            GENESIS_HASH,
            &[rec],
            Vec::new(),
            RecallSet::new(vec![recall]),
            now,
            Some(&snap_sk),
        )
        .await?;

        let store = TypedStore::open(bucket, nonces.as_ref()).await?;
        let clock = Arc::new(ManualClock::new(100, now));
        let mut cfg = GcConfig::default();
        cfg.snapshot_keys
            .push(snap_sk.verifying_key().to_bytes().to_vec());
        let collector = Collector::new(store, clock, nonces, cfg);

        let report = collector.run_cycle().await?;
        // Must NOT prune the TokenId recall because the young listed manifest
        // still contains a matching variant!
        assert_eq!(report.recalls_pruned, 0);
        assert!(
            collector
                .store()
                .backend()
                .get(&recall_key)
                .await?
                .is_some()
        );
        Ok(())
    }

    #[tokio::test]
    async fn collector_isolates_forged_wal_and_enforces_next_seq_quarantine_precondition()
    -> TestResult {
        use terrane_catalog::recall::RecallSet;
        use terrane_catalog::wal::{EntryKind, MicroBatch, WalEntry};

        let bucket = MemoryBucket::with_clock(1_000, 0);
        let nonces = Arc::new(CounterNonceSource::default());
        let store_rec = StoreRecord::new([0xA4; 16]);
        let _ = bucket
            .create("STORE", Bytes::from(store_rec.encode()?))
            .await?;

        let snap_sk = ed25519_dalek::SigningKey::from_bytes(&[0x14; 32]);
        let trusted_issuer_sk = ed25519_dalek::SigningKey::from_bytes(&[0x24; 32]);
        let untrusted_issuer_sk = ed25519_dalek::SigningKey::from_bytes(&[0x94; 32]);
        let writer_sk = ed25519_dalek::SigningKey::from_bytes(&[0x35; 32]);

        let timing = CatalogTiming::standard();
        let chunk_id = put_chunk_pack(&bucket, b"real-chunk", [0x03; 16]).await?;

        // Valid WAL at seq=1 from trusted issuer (created at t=1_000).
        let good_token = make_gc_test_token(&trusted_issuer_sk, &writer_sk, b"w1", 500_000)?;
        let mut good_batch = MicroBatch::empty(16, 65_536, 16);
        good_batch.stage_entry(
            WalEntry {
                ns: b"nix".to_vec(),
                key: b"good".to_vec(),
                content_id: chunk_id,
                metadata: b"m".to_vec(),
                attested_at: 1_000,
                kind: EntryKind::Live,
            },
            &[],
        );
        let good_wal = good_batch.flush_segment(
            &Ed25519StrictScheme,
            store_rec.catalog_id().to_vec(),
            Domain::Public,
            b"w1".to_vec(),
            1,
            GENESIS_HASH,
            0,
            good_token,
            &writer_sk.to_bytes(),
            Vec::new(),
        )?;
        let wal1_key = (WalKey::Segment {
            domain: Domain::Public,
            writer: b"w1".to_vec(),
            seq: 1,
        })
        .render()?;
        let _ = bucket
            .create(&wal1_key, Bytes::from(good_wal.encode()?))
            .await?;

        // Forged WAL at seq=2 signed under an UNTRUSTED issuer pointing to a
        // NONEXISTENT content_id digest!
        let bad_token = make_gc_test_token(&untrusted_issuer_sk, &writer_sk, b"w1", 500_000)?;
        let mut bad_batch = MicroBatch::empty(16, 65_536, 16);
        bad_batch.stage_entry(
            WalEntry {
                ns: b"nix".to_vec(),
                key: b"forged".to_vec(),
                content_id: Digest::new([0xFF; 32]), // nonexistent object!
                metadata: b"m".to_vec(),
                attested_at: 1_000,
                kind: EntryKind::Live,
            },
            &[],
        );
        let bad_wal = bad_batch.flush_segment(
            &Ed25519StrictScheme,
            store_rec.catalog_id().to_vec(),
            Domain::Public,
            b"w1".to_vec(),
            2,
            GENESIS_HASH,
            0,
            bad_token,
            &writer_sk.to_bytes(),
            Vec::new(),
        )?;
        let wal2_key = (WalKey::Segment {
            domain: Domain::Public,
            writer: b"w1".to_vec(),
            seq: 2,
        })
        .render()?;
        let _ = bucket
            .create(&wal2_key, Bytes::from(bad_wal.encode()?))
            .await?;

        // Also seed a corrupt WAL for writer `w2` at seq=1 == wm_seq + 1 (0 + 1).
        let w2_corrupt_key = (WalKey::Segment {
            domain: Domain::Public,
            writer: b"w2".to_vec(),
            seq: 1,
        })
        .render()?;
        let _ = bucket
            .create(&w2_corrupt_key, Bytes::from_static(b"not-valid-cbor"))
            .await?;

        // Publish latest manifest after `list_lag` with wm(w1)=0, wm(w2)=0.
        let manifest_time = 1_000 + timing.list_lag + 10;
        bucket.advance(timing.list_lag + 10);
        let _ = put_manifest_with_optional_snapshot(
            &bucket,
            &store_rec.catalog_id(),
            1,
            1,
            0,
            GENESIS_HASH,
            &[],
            Vec::new(),
            RecallSet::empty(),
            manifest_time,
            Some(&snap_sk),
        )
        .await?;

        // Advance past grace from WAL creation.
        let final_now = 1_000 + timing.grace + 100;
        bucket.advance(final_now - manifest_time);

        let store = TypedStore::open(bucket, nonces.as_ref()).await?;
        let clock = Arc::new(ManualClock::new(100, final_now));
        let mut cfg = GcConfig::default();
        cfg.issuer_keys
            .push(trusted_issuer_sk.verifying_key().to_bytes().to_vec());
        cfg.snapshot_keys
            .push(snap_sk.verifying_key().to_bytes().to_vec());
        let collector = Collector::new(store, clock, nonces, cfg);

        // Must NOT fail with MissingReachableObject despite forged WAL's bogus
        // content_id. Must quarantine ONLY `w2/seq=1` (seq == wm_seq + 1), NOT
        // `w1/seq=2` (because w1/seq=1 exists and wm_seq == 0).
        let report = collector.run_cycle().await?;
        assert_eq!(report.wals_quarantined, 1);
        let q_w2 = StoreKey::WalQuarantine {
            domain: Domain::Public,
            writer: b"w2".to_vec(),
            seq: 1,
        };
        let q_w1 = StoreKey::WalQuarantine {
            domain: Domain::Public,
            writer: b"w1".to_vec(),
            seq: 2,
        };
        assert!(collector.store().get(&q_w2).await?.is_some());
        assert!(collector.store().get(&q_w1).await?.is_none());
        Ok(())
    }

    struct GcFaultStore {
        inner: MemoryBucket,
        advance_clock_on_store_get: Option<(Arc<ManualClock>, u64)>,
        rotate_store_on_list: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl ObjectStore for GcFaultStore {
        async fn get(
            &self,
            key: &str,
        ) -> Result<Option<terrane_store::GetResult>, terrane_store::StoreError> {
            if key == "STORE"
                && let Some((clock, delta)) = &self.advance_clock_on_store_get
            {
                clock.advance(*delta);
            }
            self.inner.get(key).await
        }

        async fn get_range(
            &self,
            key: &str,
            offset: u64,
            len: u64,
        ) -> Result<Option<Bytes>, terrane_store::StoreError> {
            self.inner.get_range(key, offset, len).await
        }

        async fn head(
            &self,
            key: &str,
        ) -> Result<Option<terrane_store::HeadResult>, terrane_store::StoreError> {
            self.inner.head(key).await
        }

        async fn create(
            &self,
            key: &str,
            value: Bytes,
        ) -> Result<CreateOutcome, terrane_store::StoreError> {
            self.inner.create(key, value).await
        }

        async fn swap(
            &self,
            key: &str,
            expected_etag: &str,
            value: Bytes,
        ) -> Result<SwapOutcome, terrane_store::StoreError> {
            self.inner.swap(key, expected_etag, value).await
        }

        async fn delete(&self, key: &str) -> Result<u64, terrane_store::StoreError> {
            self.inner.delete(key).await
        }

        async fn list_prefix(
            &self,
            prefix: &str,
        ) -> Result<Vec<terrane_store::ListEntry>, terrane_store::StoreError> {
            let res = self.inner.list_prefix(prefix).await?;
            if prefix.is_empty()
                && self
                    .rotate_store_on_list
                    .swap(false, std::sync::atomic::Ordering::SeqCst)
                && let Some(cur) = self.inner.get("STORE").await?
            {
                let rotated = StoreRecord::new([0xEE; 16]);
                if let Ok(encoded) = rotated.encode() {
                    let _ = self
                        .inner
                        .swap("STORE", &cur.etag, Bytes::from(encoded))
                        .await;
                }
            }
            Ok(res)
        }
    }

    #[tokio::test]
    async fn collector_samples_boottime_pre_rpc_and_halts_on_store_uuid_rotation() -> TestResult {
        let timing = CatalogTiming::standard();
        let inner = MemoryBucket::with_clock(1_000, 0);
        let store_rec = StoreRecord::new([0xA5; 16]);
        let _ = inner
            .create("STORE", Bytes::from(store_rec.encode()?))
            .await?;

        let probe_key = StoreKey::Probe([0xBC; 16]).render()?;
        let _ = inner
            .create(&probe_key, Bytes::from_static(b"stale-probe"))
            .await?;
        inner.advance(timing.grace + 100);

        let clock = Arc::new(ManualClock::new(100, 1_000 + timing.grace + 100));
        let wrapped = GcFaultStore {
            inner,
            advance_clock_on_store_get: Some((Arc::clone(&clock), 15)),
            rotate_store_on_list: std::sync::atomic::AtomicBool::new(false),
        };
        let nonces = Arc::new(CounterNonceSource::default());
        let store = TypedStore::open(wrapped, nonces.as_ref()).await?;

        let cfg = GcConfig {
            lease_term_secs: 300,
            safety_margin_secs: 30,
            ..GcConfig::default()
        };
        let clock_dyn: Arc<dyn Clock> = clock.clone();
        let collector = Collector::new(store, clock_dyn, nonces, cfg);

        // 1. acquire_lease must anchor fencing_deadline_boottime to boot_before
        //    (STRICTLY BEFORE GET STORE advanced the clock by 15s).
        let boot_before_acq = clock.boottime_secs();
        let mut active = collector.acquire_lease().await?;
        assert_eq!(
            active.fencing_deadline_boottime,
            boot_before_acq + (300 - 30)
        );
        assert_eq!(clock.boottime_secs(), boot_before_acq + 15);

        // 2. renew_lease must also anchor fencing_deadline_boottime to boot_before.
        let boot_before_ren = clock.boottime_secs();
        collector.renew_lease(&mut active).await?;
        assert_eq!(
            active.fencing_deadline_boottime,
            boot_before_ren + (300 - 30)
        );
        assert_eq!(clock.boottime_secs(), boot_before_ren + 15);

        // 3. Rotating STORE UUID right after Phase 1 list_prefix (well within
        //    the first half of the lease window) must abort BEFORE deleting
        //    the stale probe!
        collector
            .store()
            .backend()
            .rotate_store_on_list
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let mut held = Some(active);
        let err = collector.run_cycle_with_lease(&mut held).await;
        assert!(matches!(err, Err(GcError::LeaseLost)));
        assert!(collector.store().backend().get(&probe_key).await?.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn collector_sweeps_domain_scoped_probes_after_grace() -> TestResult {
        let timing = CatalogTiming::standard();
        let bucket = MemoryBucket::with_clock(1_000, 0);
        let store_rec = StoreRecord::new([0xA6; 16]);
        let _ = bucket
            .create("STORE", Bytes::from(store_rec.encode()?))
            .await?;

        let root_probe = StoreKey::Probe([0x11; 16]).render()?;
        let pub_probe = StoreKey::DomainProbe {
            domain: Domain::Public,
            nonce: [0x22; 16],
        }
        .render()?;
        let priv_probe = StoreKey::DomainProbe {
            domain: Domain::Private(b"team-a".to_vec()),
            nonce: [0x33; 16],
        }
        .render()?;
        assert_eq!(pub_probe, "public/PROBE/22222222222222222222222222222222");
        assert_eq!(
            priv_probe,
            "private/team-a/PROBE/33333333333333333333333333333333"
        );

        for key in [&root_probe, &pub_probe, &priv_probe] {
            let _ = bucket.create(key, Bytes::from_static(b"probe")).await?;
        }

        let nonces = Arc::new(CounterNonceSource::default());
        let store = TypedStore::open(bucket, nonces.as_ref()).await?;

        // Before grace: none of the 3 probes should be deleted.
        let clock = Arc::new(ManualClock::new(100, 1_000));
        let collector = Collector::new(store, clock.clone(), nonces, GcConfig::default());
        let r_early = collector.run_cycle().await?;
        assert_eq!(r_early.probes_deleted, 0);

        // After grace: all 3 probes (root, public/PROBE, private/team-a/PROBE) are swept!
        collector.store().backend().advance(timing.grace + 100);
        clock.advance(10);
        let r_after = collector.run_cycle().await?;
        assert_eq!(r_after.probes_deleted, 3);
        for key in [&root_probe, &pub_probe, &priv_probe] {
            assert!(collector.store().backend().get(key).await?.is_none());
        }
        Ok(())
    }

    struct CountingSlowDeleteStore {
        inner: MemoryBucket,
        clock: Arc<ManualClock>,
        advance_on_delete_secs: u64,
        shard_gets: std::sync::atomic::AtomicUsize,
        lease_swaps: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl ObjectStore for CountingSlowDeleteStore {
        async fn get(
            &self,
            key: &str,
        ) -> Result<Option<terrane_store::GetResult>, terrane_store::StoreError> {
            if key.contains("/catalog/shards/") {
                self.shard_gets
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            self.inner.get(key).await
        }

        async fn get_range(
            &self,
            key: &str,
            offset: u64,
            len: u64,
        ) -> Result<Option<Bytes>, terrane_store::StoreError> {
            self.inner.get_range(key, offset, len).await
        }

        async fn head(
            &self,
            key: &str,
        ) -> Result<Option<terrane_store::HeadResult>, terrane_store::StoreError> {
            self.inner.head(key).await
        }

        async fn create(
            &self,
            key: &str,
            value: Bytes,
        ) -> Result<CreateOutcome, terrane_store::StoreError> {
            self.inner.create(key, value).await
        }

        async fn swap(
            &self,
            key: &str,
            expected_etag: &str,
            value: Bytes,
        ) -> Result<SwapOutcome, terrane_store::StoreError> {
            if key == "gc/lease" {
                self.lease_swaps
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            self.inner.swap(key, expected_etag, value).await
        }

        async fn delete(&self, key: &str) -> Result<u64, terrane_store::StoreError> {
            // Advance monotonic clock on every deletion in Steps 5–9 so the
            // total cycle duration exceeds the fencing window unless
            // `maybe_renew_lease` proactively renews `gc/lease`!
            if !key.starts_with("PROBE/") {
                self.clock.advance(self.advance_on_delete_secs);
            }
            self.inner.delete(key).await
        }

        async fn list_prefix(
            &self,
            prefix: &str,
        ) -> Result<Vec<terrane_store::ListEntry>, terrane_store::StoreError> {
            self.inner.list_prefix(prefix).await
        }
    }

    #[tokio::test]
    async fn collector_deduplicates_shared_shards_across_many_manifests_and_renews_leases_in_steps_5_to_9()
    -> TestResult {
        use terrane_catalog::multimap::{EntryValue, RecordKey};
        use terrane_catalog::recall::RecallSet;
        use terrane_catalog::wal::EntryKind;
        use terrane_surfaces::reapi::{REAPI_CAS_NAMESPACE, encode_reapi_blob_meta_with_size};

        let timing = CatalogTiming::standard();
        let inner = MemoryBucket::with_clock(1_000, 0);
        let store_rec = StoreRecord::new([0xA7; 16]);
        let _ = inner
            .create("STORE", Bytes::from(store_rec.encode()?))
            .await?;

        let snap_sk = ed25519_dalek::SigningKey::from_bytes(&[0x61; 32]);
        let chunk_id = put_chunk_pack(&inner, b"shared-live-payload", [0x77; 16]).await?;
        let cas_meta = encode_reapi_blob_meta_with_size(&ContentRef::Inline(chunk_id), 19)
            .ok_or("encode cas meta")?;
        let shared_rec = Record {
            rkey: RecordKey {
                ns: REAPI_CAS_NAMESPACE.to_vec(),
                key: b"sha256:shared".to_vec(),
                variant_id: Digest::new([0x88; 32]),
            },
            val: EntryValue {
                content_id: chunk_id,
                unsigned_payload_hash: Digest::ZERO,
                writer_token_id: Digest::new([0x10; 32]),
                metadata: cas_meta,
                origin_claims: Vec::new(),
                attested_at: 1_000,
                kind: EntryKind::Live,
            },
        };

        // Seed 60 historical manifests sharing the EXACT same external HotcacheShard!
        let mut prev_seq = 0u64;
        let mut prev_hash = GENESIS_HASH;
        for seq in 1u64..=60 {
            let (_mkey, _m, mh) = put_manifest_with_optional_snapshot(
                &inner,
                &store_rec.catalog_id(),
                1,
                seq,
                prev_seq,
                prev_hash,
                std::slice::from_ref(&shared_rec),
                Vec::new(),
                RecallSet::empty(),
                1_000 + seq,
                Some(&snap_sk),
            )
            .await?;
            prev_seq = seq;
            prev_hash = mh;
        }

        // Seed 10 stale domain probes and 1 drained TokenId recall.
        for i in 0u8..10 {
            let pkey = StoreKey::DomainProbe {
                domain: Domain::Public,
                nonce: [i.wrapping_add(0xA0); 16],
            }
            .render()?;
            let _ = inner.create(&pkey, Bytes::from_static(b"stale")).await?;
        }
        let recall = RecallEntry {
            target: RecallTarget::TokenId {
                id: Digest::new([0x99; 32]),
                token_expiry: 1_000,
            },
            reason: b"expired-ci-token".to_vec(),
            recalled_at: 1_000,
        };
        let recall_key = (CatalogKey::Recall {
            domain: Domain::Public,
            id: Digest::new([0x55; 32]),
        })
        .render()?;
        let _ = inner
            .create(&recall_key, Bytes::from(recall.encode()?))
            .await?;

        // Advance store clock well past `list_lag + grace`.
        let advance_by = timing.list_lag + timing.grace + 500;
        inner.advance(advance_by);
        let clock = Arc::new(ManualClock::new(100, 1_000 + advance_by));

        // Fencing window = 60 - 20 = 40s (half-window = 20s). Advancing 3s on
        // each of 59 manifest deletions + 10 probes + 1 recall = 210s > 40s!
        // Cycle succeeds ONLY if `maybe_renew_lease` runs during Steps 5–9.
        let wrapped = CountingSlowDeleteStore {
            inner,
            clock: Arc::clone(&clock),
            advance_on_delete_secs: 3,
            shard_gets: std::sync::atomic::AtomicUsize::new(0),
            lease_swaps: std::sync::atomic::AtomicUsize::new(0),
        };
        let nonces = Arc::new(CounterNonceSource::default());
        let store = TypedStore::open(wrapped, nonces.as_ref()).await?;

        let cfg = GcConfig {
            lease_term_secs: 60,
            safety_margin_secs: 20,
            snapshot_keys: vec![snap_sk.verifying_key().to_bytes().to_vec()],
            ..GcConfig::default()
        };
        let collector = Collector::new(store, clock, nonces, cfg);
        let report = collector.run_cycle().await?;

        assert_eq!(report.manifests_scanned, 60);
        // The single shared shard across all 60 historical manifests was
        // fetched ONCE (not 60 times!).
        assert_eq!(
            collector
                .store()
                .backend()
                .shard_gets
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        // Proactive lease renewals kept the cycle fenced across Steps 5–9!
        assert!(
            collector
                .store()
                .backend()
                .lease_swaps
                .load(std::sync::atomic::Ordering::SeqCst)
                >= 2
        );
        assert_eq!(report.manifests_deleted, 59);
        assert_eq!(report.probes_deleted, 10);
        assert_eq!(report.recalls_pruned, 1);
        assert_eq!(report.live_objects, 1);
        Ok(())
    }

    #[tokio::test]
    async fn collector_marks_generic_cache_meta_inline_and_chunked_closures_reachable() -> TestResult
    {
        use terrane_catalog::hotcache::{build_hotcache_with_shards, hotcache_digest};
        use terrane_catalog::multimap::{EntryValue, Manifest, Record, RecordKey, encode_shard};
        use terrane_catalog::recall::{RecallSet, Snapshot};
        use terrane_catalog::wal::EntryKind;
        use terrane_core::base::ContentRef;
        use terrane_core::content::{
            CborManifestCodec, Manifest as ContentManifest, ManifestCodec as _,
        };
        use terrane_store::ed25519_dalek::SigningKey;
        use terrane_surfaces::GenericCacheMeta;

        let bucket = MemoryBucket::with_clock(1_000, 0);
        let nonces = Arc::new(CounterNonceSource::default());
        let store_rec = StoreRecord::new([0xC7; 16]);
        let _ = bucket
            .create("STORE", Bytes::from(store_rec.encode()?))
            .await?;

        // 1. Write 3 packs:
        //    - pack 1: inline chunk referenced by custom namespace `GenericCacheMeta`
        //    - pack 2: manifest + 2 data chunks referenced by custom namespace `GenericCacheMeta`
        //    - pack 3: unreferenced orphan chunk (MUST be tombstoned and deleted!)
        let inline_chunk_id = put_chunk_pack(&bucket, b"custom-inline-payload", [0x11; 16]).await?;
        let data_chunk_1 = b"chunked-part-one".to_vec();
        let data_chunk_2 = b"chunked-part-two".to_vec();
        let cid1 = object_id(Kind::Chunk, &data_chunk_1);
        let cid2 = object_id(Kind::Chunk, &data_chunk_2);
        let content_manifest = ContentManifest {
            size: (data_chunk_1.len() + data_chunk_2.len()) as u64,
            chunks: vec![
                (cid1, data_chunk_1.len() as u64),
                (cid2, data_chunk_2.len() as u64),
            ],
        };
        let manifest_bytes = CborManifestCodec.encode(&content_manifest)?;
        let manifest_id = object_id(Kind::Manifest, &manifest_bytes);

        let mut chunked_builder = terrane_pack::PackBuilder::new();
        chunked_builder.add(terrane_pack::PackBody {
            kind: Kind::Manifest,
            id: manifest_id,
            codec: PackCodec::Raw,
            stored: manifest_bytes,
        })?;
        let meta_pack_bytes = chunked_builder.close()?;
        let meta_pack_id = object_id(Kind::Pack, &meta_pack_bytes);
        let meta_idx = terrane_pack::index_of(&meta_pack_bytes)?;
        let _ = bucket
            .create(
                &(StoreKey::Pack {
                    domain: Domain::Public,
                    id: meta_pack_id,
                    nonce: [0x22; 16],
                })
                .render()?,
                Bytes::from(meta_pack_bytes),
            )
            .await?;
        let _ = bucket
            .create(
                &(StoreKey::Index {
                    domain: Domain::Public,
                    id: meta_pack_id,
                    nonce: [0x22; 16],
                })
                .render()?,
                Bytes::from(terrane_pack::encode_index(&meta_idx)?),
            )
            .await?;

        let mut data_builder = terrane_pack::PackBuilder::new();
        data_builder.add(terrane_pack::PackBody {
            kind: Kind::Chunk,
            id: cid1,
            codec: PackCodec::Raw,
            stored: data_chunk_1,
        })?;
        data_builder.add(terrane_pack::PackBody {
            kind: Kind::Chunk,
            id: cid2,
            codec: PackCodec::Raw,
            stored: data_chunk_2,
        })?;
        let data_pack_bytes = data_builder.close()?;
        let data_pack_id = object_id(Kind::Pack, &data_pack_bytes);
        let data_idx = terrane_pack::index_of(&data_pack_bytes)?;
        let _ = bucket
            .create(
                &(StoreKey::Pack {
                    domain: Domain::Public,
                    id: data_pack_id,
                    nonce: [0x33; 16],
                })
                .render()?,
                Bytes::from(data_pack_bytes),
            )
            .await?;
        let _ = bucket
            .create(
                &(StoreKey::Index {
                    domain: Domain::Public,
                    id: data_pack_id,
                    nonce: [0x33; 16],
                })
                .render()?,
                Bytes::from(terrane_pack::encode_index(&data_idx)?),
            )
            .await?;

        // Orphan pack not referenced by any custom namespace entry.
        let _orphan_id = put_chunk_pack(&bucket, b"unreferenced-orphan-chunk", [0x44; 16]).await?;

        // 2. Publish L1 Manifest + Hotcache + Snapshot containing two custom-namespace
        //    `TRNCACHE1` records (`ns = "my-custom-cache"`).
        let inline_meta = GenericCacheMeta {
            content_ref: ContentRef::Inline(inline_chunk_id),
            payload_size_bytes: 21,
            eviction_priority: 1,
            refs: Vec::new(),
            user_metadata: Vec::new(),
        }
        .encode()?;
        let chunked_meta = GenericCacheMeta {
            content_ref: ContentRef::Chunked(manifest_id),
            payload_size_bytes: 32,
            eviction_priority: 2,
            refs: Vec::new(),
            user_metadata: Vec::new(),
        }
        .encode()?;

        let recs = vec![
            Record {
                rkey: RecordKey {
                    ns: b"my-custom-cache".to_vec(),
                    key: b"item/chunked".to_vec(),
                    variant_id: Digest::new([0x01; 32]),
                },
                val: EntryValue {
                    content_id: manifest_id,
                    unsigned_payload_hash: Digest::new([0x01; 32]),
                    writer_token_id: Digest::new([0x09; 32]),
                    metadata: chunked_meta,
                    origin_claims: Vec::new(),
                    attested_at: 1_000,
                    kind: EntryKind::Live,
                },
            },
            Record {
                rkey: RecordKey {
                    ns: b"my-custom-cache".to_vec(),
                    key: b"item/inline".to_vec(),
                    variant_id: Digest::new([0x02; 32]),
                },
                val: EntryValue {
                    content_id: inline_chunk_id,
                    unsigned_payload_hash: Digest::new([0x02; 32]),
                    writer_token_id: Digest::new([0x09; 32]),
                    metadata: inline_meta,
                    origin_claims: Vec::new(),
                    attested_at: 1_000,
                    kind: EntryKind::Live,
                },
            },
        ];

        let (hc, shards) = build_hotcache_with_shards(&recs, 1024)?;
        let hc_hash = hotcache_digest(&hc)?;
        let _ = bucket
            .create(
                &(CatalogKey::Hotcache {
                    domain: Domain::Public,
                    digest: hc_hash,
                })
                .render()?,
                Bytes::from(hc.encode()?),
            )
            .await?;
        for (node_id, shard_recs) in &shards {
            let _ = bucket
                .create(
                    &(CatalogKey::HotcacheShard {
                        domain: Domain::Public,
                        node_id: *node_id,
                    })
                    .render()?,
                    Bytes::from(encode_shard(shard_recs)?),
                )
                .await?;
        }

        let recalls = RecallSet::empty();
        let manifest = Manifest {
            catalog_id: store_rec.catalog_id().to_vec(),
            domain: Domain::Public,
            seq: 1,
            prev_seq: 0,
            prev_manifest_hash: GENESIS_HASH,
            tree_root: hc.root,
            pack_dir_root: Digest::ZERO,
            watermarks: Vec::new(),
            recall_root: recalls.root(),
            hotcache_hash: hc_hash,
            compactor_epoch: 1,
            created_at: 1_000,
        };
        let _ = bucket
            .create(
                &(CatalogKey::Manifest {
                    domain: Domain::Public,
                    epoch: 1,
                    seq: 1,
                })
                .render()?,
                Bytes::from(manifest.encode()?),
            )
            .await?;

        let snap_sk = SigningKey::from_bytes(&[0x77; 32]);
        let mut snap = Snapshot::of_manifest(&manifest, recalls, Vec::new(), Vec::new())?;
        snap.sign(&Ed25519StrictScheme, snap_sk.as_bytes())?;
        let _ = bucket
            .create(
                &(CatalogKey::Snapshot {
                    domain: Domain::Public,
                    epoch: 1,
                    seq: 1,
                })
                .render()?,
                Bytes::from(snap.encode()?),
            )
            .await?;

        // 3. Advance past grace window and run two GC cycles (tombstone -> delete).
        let timing = CatalogTiming::standard();
        bucket.advance(timing.grace + 100);
        let store = TypedStore::open(bucket, nonces.as_ref()).await?;
        let clock = Arc::new(ManualClock::new(100, 1_000 + timing.grace + 100));
        let cfg = GcConfig {
            snapshot_keys: vec![snap_sk.verifying_key().to_bytes().to_vec()],
            ..GcConfig::default()
        };
        let collector = Collector::new(store, clock.clone(), nonces, cfg);

        let r1 = collector.run_cycle().await?;
        // 4 live objects: inline_chunk_id + manifest_id + cid1 + cid2!
        assert_eq!(r1.live_objects, 4);
        // Only the 1 orphan pack is tombstoned; all 3 live packs survive!
        assert_eq!(r1.packs_tombstoned, 1);

        collector.store().backend().advance(timing.grace + 100);
        clock.advance(10);
        let r2 = collector.run_cycle().await?;
        assert_eq!(r2.live_objects, 4);
        assert_eq!(r2.packs_deleted, 1);

        let remaining_packs: Vec<_> = collector
            .store()
            .list_prefix("public/packs/")
            .await?
            .into_iter()
            .filter(|e| e.key.ends_with(".pack"))
            .collect();
        assert_eq!(
            remaining_packs.len(),
            3,
            "all 3 packs backing custom-namespace GenericCacheMeta entries MUST survive GC"
        );
        Ok(())
    }
}
