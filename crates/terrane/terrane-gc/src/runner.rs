//! Production two-mark garbage collector engine (`Collector`).
//!
//! Implements the complete operational lifecycle specified in `Terrane.Collect`:
//!
//! 1. **Lease acquisition / takeover / renewal** on `gc/lease` with monotonic
//!    `CLOCK_BOOTTIME` fencing (`expiry - safety_margin_secs`), ensuring no
//!    destructive request is ever issued past the fencing deadline.
//! 2. **Orphan tombstone sweep**: any `gc/trash/<domain>/<id>-<nonce>` whose
//!    `.idx` is already absent has its `.pack` deleted first and its tombstone
//!    deleted second.
//! 3. **Two-phase Mark**:
//!    - *Phase 1 (Ref Snapshot)*: lists and reads every ref record across all
//!      domains, collecting current heads plus active `retired` commits, and
//!      aborts with [`GcError::MarkBudgetExceeded`] if elapsed time reaches
//!      [`Timing::mark_budget`].
//!    - *Phase 2 (Graph Walk)*: unbounded O(V + E) immutable object graph walk
//!      from Phase 1 root commits, renewing the lease as needed.
//! 4. **Delete / Restore** of waited tombstoned packs (`tombstone_since + delay <= mark.taken`):
//!    doomed packs are deleted in strict order **`.idx` -> `.pack` -> `gc/trash`**;
//!    needed packs are restored by removing their tombstone.
//! 5. **Compaction**: copies live members of mostly-dead packs into a fresh
//!    data-or-metadata-preserving pack with a new 16-byte nonce (handling
//!    already-existing compacted packs idempotently).
//! 6. **Sequential `Spare` Tombstoning**: tombstoning pack `P1` immediately
//!    removes `P1` from the live non-tombstoned witness set before evaluating
//!    pack `P2`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use bytes::Bytes;
use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::ident::object_id;
use terrane_core::refs::RefTarget;
use terrane_format::commit::decode_commit;
use terrane_format::domain::Domain;
use terrane_format::keys::{NONCE_BYTES, StoreKey};
use terrane_format::manifest::decode_manifest;
use terrane_format::node::{StoredEntry, StoredNode, decode_node};
use terrane_format::records::{Lease, StoreRecord, Tombstone, lease_takeover, lease_vacant};
use terrane_format::ref_record::decode_ref_record;
use terrane_pack::{
    HardenedZstdCodec, IndexRow, PackBody, PackBuilder, PackCodec, PackFlag, PackIndex, ZstdCodec,
    decode_index, encode_index, extract, index_of, max_decompressed,
};
use terrane_store::{
    Clock, CreateOutcome, NonceSource, ObjectStore, OpenMode, SwapOutcome, TypedStore,
};

use crate::error::GcError;
use crate::protocol::Timing;

/// Configuration for [`Collector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcConfig {
    /// Operator-facing holder identity written into `gc/lease`.
    pub holder: String,
    /// Protocol timing constants (`Timing::standard()` by default).
    pub timing: Timing,
    /// Lease duration in seconds per acquisition or renewal.
    pub lease_term_secs: u64,
    /// Monotonic `CLOCK_BOOTTIME` safety margin subtracted from `lease_term_secs`
    /// to form the hard fencing deadline before lease expiry.
    pub safety_margin_secs: u64,
    /// Dead-object percentage threshold (`1..=100`) above which a partially live
    /// pack older than `grace` is compacted.
    pub compaction_dead_ratio_percent: u8,
    /// When `true`, compute the plan without mutating packs or tombstones.
    pub dry_run: bool,
}

impl Default for GcConfig {
    fn default() -> Self {
        Self {
            holder: "terrane-gc".to_owned(),
            timing: Timing::standard(),
            lease_term_secs: 300,
            safety_margin_secs: 30,
            compaction_dead_ratio_percent: 50,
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
        if self.compaction_dead_ratio_percent > 100 {
            return Err(GcError::InvalidConfig {
                reason: "compaction_dead_ratio_percent must be <= 100",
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
    /// Number of orphan tombstones swept (absent `.idx`).
    pub orphan_tombstones_swept: usize,
    /// Number of ref records read during Mark Phase 1.
    pub refs_scanned: usize,
    /// Total live objects discovered across all domains during Mark Phase 2.
    pub live_objects: usize,
    /// Number of partially live packs compacted into fresh packs.
    pub packs_compacted: usize,
    /// Number of spare packs newly tombstoned.
    pub packs_tombstoned: usize,
    /// Number of tombstoned packs restored because a live object needed them.
    pub packs_restored: usize,
    /// Number of doomed packs deleted in `.idx -> .pack -> gc/trash` order.
    pub packs_deleted: usize,
    /// Number of unpaired orphan `.pack` (tombstoned) or `.idx` (deleted) files
    /// reclaimed after `timing.grace`.
    pub orphan_files_reclaimed: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct PackIdentity {
    domain: Domain,
    id: Digest,
    nonce: [u8; NONCE_BYTES],
}

#[derive(Debug, Clone)]
struct LivePack {
    ident: PackIdentity,
    index: PackIndex,
    flag: PackFlag,
    born: u64,
    tombstone_since: Option<u64>,
}

struct PackInventory {
    complete: BTreeMap<PackIdentity, LivePack>,
    orphan_packs: Vec<(PackIdentity, u64)>,
    orphan_indexes: Vec<(PackIdentity, u64, bool)>,
    domains: BTreeSet<Domain>,
}

type ObjectIndex = BTreeMap<(Domain, Kind, Digest), Vec<(PackIdentity, IndexRow)>>;

/// Hard upper bound on pack bytes cached in memory during Phase 2 mark (128 MiB).
const MAX_MARK_PACK_CACHE_BYTES: usize = 128 * 1024 * 1024;

/// FIFO-evicting byte-bounded pack cache used during Phase 2 object-graph mark.
struct BoundedPackCache {
    max_bytes: usize,
    total_bytes: usize,
    entries: BTreeMap<PackIdentity, Bytes>,
    order: VecDeque<PackIdentity>,
}

impl BoundedPackCache {
    fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            total_bytes: 0,
            entries: BTreeMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&self, ident: &PackIdentity) -> Option<Bytes> {
        self.entries.get(ident).cloned()
    }

    fn insert(&mut self, ident: PackIdentity, bytes: Bytes) {
        let len = bytes.len();
        if len > self.max_bytes {
            return;
        }
        if let Some(prev) = self.entries.remove(&ident) {
            self.total_bytes = self.total_bytes.saturating_sub(prev.len());
            self.order.retain(|existing| existing != &ident);
        }
        while self.total_bytes.saturating_add(len) > self.max_bytes {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some(removed) = self.entries.remove(&oldest) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.len());
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(len);
        self.entries.insert(ident.clone(), bytes);
        self.order.push_back(ident);
    }
}

/// Production two-mark garbage collector over a [`TypedStore`].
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

    /// Acquires or takes over `gc/lease` and establishes the monotonic
    /// `CLOCK_BOOTTIME` fencing deadline.
    ///
    /// Strictly refuses to steal or renew any unexpired lease — even when its
    /// `holder` string matches `self.config.holder` — so a second process can
    /// never hijack an active collector's lease without an epoch bump.
    ///
    /// # Errors
    ///
    /// Returns [`GcError`] if `STORE` is missing, another collector holds an
    /// active lease, a concurrent collector wins the CAS, or acquisition
    /// exceeds the monotonic fencing window.
    pub async fn acquire_lease(&self) -> Result<ActiveLease, GcError> {
        self.config.validate()?;
        if self.store.mode() != OpenMode::ReadWrite {
            return Err(GcError::ReadOnlyStore);
        }

        // Capture `CLOCK_BOOTTIME` strictly BEFORE issuing any store reads so
        // network latency or OS suspend during acquisition is charged against
        // the lease fencing budget.
        let boottime_before = self.clock.boottime_secs();

        let Some(store_got) = self.store.get(&StoreKey::Store).await? else {
            return Err(GcError::MissingStoreRecord);
        };
        let store_record = StoreRecord::decode(&store_got.value)?;
        let existing = self.store.get(&StoreKey::Lease).await?;

        let (new_lease, etag, store_now) = match existing {
            None => {
                let now = store_got.store_now;
                let lease = lease_takeover(
                    &store_record,
                    self.config.holder.clone(),
                    now,
                    self.config.lease_term_secs,
                    None,
                )?;
                let encoded = Bytes::from(lease.encode()?);
                match self.store.create(&StoreKey::Lease, encoded).await? {
                    CreateOutcome::Created { etag, store_now } => (lease, etag, store_now),
                    CreateOutcome::Taken => return Err(GcError::LeaseLost),
                }
            }
            Some(got) => {
                let current = Lease::decode(&got.value)?;
                let now = got.store_now;
                if !lease_vacant(&store_record, now, Some(&current)) {
                    return Err(GcError::LeaseHeldByOther {
                        holder: current.holder,
                        expiry: current.expiry,
                    });
                }

                let next_lease = lease_takeover(
                    &store_record,
                    self.config.holder.clone(),
                    now,
                    self.config.lease_term_secs,
                    Some(&current),
                )?;

                let encoded = Bytes::from(next_lease.encode()?);
                match self
                    .store
                    .swap(&StoreKey::Lease, &got.etag, encoded)
                    .await?
                {
                    SwapOutcome::Swapped { etag, store_now } => (next_lease, etag, store_now),
                    SwapOutcome::Mismatch => return Err(GcError::LeaseLost),
                }
            }
        };

        let usable = self
            .config
            .lease_term_secs
            .saturating_sub(self.config.safety_margin_secs);
        let fencing_deadline_boottime = boottime_before.saturating_add(usable);

        let active = ActiveLease {
            store_record,
            lease: new_lease,
            etag,
            fencing_deadline_boottime,
            store_now,
        };
        active.ensure_fenced(self.clock.as_ref())?;
        Ok(active)
    }

    /// Renews an [`ActiveLease`] already acquired by this collector instance,
    /// re-reading `STORE` to reject restored/copied buckets (`restore_refuses_old`)
    /// and verifying exact ETag + epoch ownership before swapping `gc/lease`.
    async fn renew_active_lease(&self, active: &mut ActiveLease) -> Result<(), GcError> {
        active.ensure_fenced(self.clock.as_ref())?;

        // Capture `CLOCK_BOOTTIME` strictly BEFORE reading `STORE` / `gc/lease`.
        let boottime_before = self.clock.boottime_secs();

        let Some(store_got) = self.store.get(&StoreKey::Store).await? else {
            return Err(GcError::LeaseLost);
        };
        let current_store = StoreRecord::decode(&store_got.value)?;
        if current_store.uuid != active.store_record.uuid {
            return Err(GcError::LeaseLost);
        }

        let Some(got) = self.store.get(&StoreKey::Lease).await? else {
            return Err(GcError::LeaseLost);
        };
        if got.etag != active.etag {
            return Err(GcError::LeaseLost);
        }
        let current = Lease::decode(&got.value)?;
        if !current.permits(&current_store, &active.lease.holding(), got.store_now) {
            return Err(GcError::LeaseLost);
        }

        let renewed = current.renew(got.store_now, self.config.lease_term_secs)?;
        let encoded = Bytes::from(renewed.encode()?);
        match self
            .store
            .swap(&StoreKey::Lease, &got.etag, encoded)
            .await?
        {
            SwapOutcome::Swapped { etag, store_now } => {
                let usable = self
                    .config
                    .lease_term_secs
                    .saturating_sub(self.config.safety_margin_secs);
                active.lease = renewed;
                active.etag = etag;
                active.store_now = store_now;
                active.fencing_deadline_boottime = boottime_before.saturating_add(usable);
                active.ensure_fenced(self.clock.as_ref())?;
                Ok(())
            }
            SwapOutcome::Mismatch => Err(GcError::LeaseLost),
        }
    }

    /// Ensures the lease is still safely fenced on `CLOCK_BOOTTIME`, renewing
    /// it via `swap` if within `safety_margin_secs` of the fencing deadline.
    async fn ensure_or_renew_lease(&self, active: &mut ActiveLease) -> Result<(), GcError> {
        active.ensure_fenced(self.clock.as_ref())?;
        let now_boot = self.clock.boottime_secs();
        let remaining = active.fencing_deadline_boottime.saturating_sub(now_boot);
        if remaining > self.config.safety_margin_secs {
            return Ok(());
        }
        self.renew_active_lease(active).await
    }

    /// Enforces lease renewal and an immediate `CLOCK_BOOTTIME` fencing check
    /// directly before every destructive store request.
    async fn fence_before_write(&self, active: &mut ActiveLease) -> Result<(), GcError> {
        self.ensure_or_renew_lease(active).await?;
        active.ensure_fenced(self.clock.as_ref())
    }

    /// Runs one complete two-mark collection cycle, acquiring a fresh lease.
    ///
    /// # Errors
    ///
    /// Returns [`GcError`] on invalid config, lease contention/fencing expiry,
    /// mark Phase 1 budget exhaustion, missing reachable objects, or store I/O error.
    pub async fn run_cycle(&self) -> Result<GcReport, GcError> {
        let mut active = None;
        self.run_cycle_with_lease(&mut active).await
    }

    /// Runs one complete two-mark collection cycle, reusing and renewing an
    /// in-memory [`ActiveLease`] already held by this collector process across
    /// periodic daemon cycles (or acquiring a fresh lease if none is held or
    /// the prior lease expired).
    ///
    /// # Errors
    ///
    /// Returns [`GcError`] on invalid config, lease contention/fencing expiry,
    /// mark Phase 1 budget exhaustion, missing reachable objects, or store I/O error.
    pub async fn run_cycle_with_lease(
        &self,
        held_lease: &mut Option<ActiveLease>,
    ) -> Result<GcReport, GcError> {
        let mut active = match held_lease.take() {
            Some(mut existing) => match self.renew_active_lease(&mut existing).await {
                Ok(()) => existing,
                Err(GcError::LeaseFencingExpired | GcError::LeaseLost) => {
                    self.acquire_lease().await?
                }
                Err(err) => return Err(err),
            },
            None => self.acquire_lease().await?,
        };

        let result = self.run_cycle_inner(&mut active).await;
        match result {
            Ok(report) => {
                *held_lease = Some(active);
                Ok(report)
            }
            Err(err) => {
                if !matches!(
                    err,
                    GcError::LeaseLost
                        | GcError::LeaseFencingExpired
                        | GcError::LeaseHeldByOther { .. }
                ) && active.ensure_fenced(self.clock.as_ref()).is_ok()
                {
                    *held_lease = Some(active);
                }
                Err(err)
            }
        }
    }

    async fn run_cycle_inner(&self, active: &mut ActiveLease) -> Result<GcReport, GcError> {
        let mut report = GcReport {
            lease_epoch: active.lease.epoch,
            ..GcReport::default()
        };

        // 1. Orphan tombstone sweep (tombstones whose `.idx` is already absent).
        report.orphan_tombstones_swept = self.sweep_orphan_tombstones(active).await?;

        // 2. Inventory complete packs, active tombstones, orphan pack/idx files,
        //    and known domains across the store.
        let mut inventory = self.inventory_packs().await?;

        // 3. Two-phase Mark (Phase 1 Ref Snapshot scanning only `<domain>/refs/`
        //    prefixes within `mark_budget`; Phase 2 unbounded immutable object
        //    graph walk with `private/* -> public` cross-domain fallback).
        let (mark_taken, refs_scanned, live_by_domain) = self
            .two_phase_mark(active, &inventory.complete, &inventory.domains)
            .await?;
        report.refs_scanned = refs_scanned;
        report.live_objects = live_by_domain.values().map(BTreeSet::len).sum();

        // 4. Process waited tombstoned packs (Delete in `.idx -> .pack -> gc/trash`
        //    order or Restore if a live object needs the pack).
        self.process_tombstoned_packs(
            active,
            &mut inventory.complete,
            mark_taken,
            &live_by_domain,
            &mut report,
        )
        .await?;

        // 5. Compact mostly-dead live packs (verifying every live object before
        //    copying and preserving Data vs Metadata class).
        let now = active.store_now;
        self.compact_packs(
            active,
            &mut inventory.complete,
            now,
            &live_by_domain,
            &mut report,
        )
        .await?;

        // 6. Sequentially tombstone Spare packs older than `grace`.
        self.tombstone_spare_packs(
            active,
            &mut inventory.complete,
            now,
            &live_by_domain,
            &mut report,
        )
        .await?;

        // 7. Reclaim unpaired orphan `.pack` and `.idx` files older than `grace`.
        self.reclaim_orphan_pack_files(
            active,
            &inventory.orphan_packs,
            &inventory.orphan_indexes,
            now,
            &mut report,
        )
        .await?;

        Ok(report)
    }

    async fn sweep_orphan_tombstones(&self, active: &mut ActiveLease) -> Result<usize, GcError> {
        let trash_entries = self.store.list_prefix("gc/trash/").await?;
        let mut swept = 0usize;

        for entry in trash_entries {
            let Ok(StoreKey::Tombstone { domain, id, nonce }) = StoreKey::parse(&entry.key) else {
                continue;
            };
            let idx_key = StoreKey::Index {
                domain: domain.clone(),
                id,
                nonce,
            };
            if self.store.head(&idx_key).await?.is_none() {
                if !self.config.dry_run {
                    // Delete any leftover `.pack` before deleting the tombstone,
                    // verifying lease fencing immediately before EACH delete.
                    let pack_key = StoreKey::Pack {
                        domain: domain.clone(),
                        id,
                        nonce,
                    };
                    self.fence_before_write(active).await?;
                    let _ = self.store.delete(&pack_key).await?;

                    let tomb_key = StoreKey::Tombstone { domain, id, nonce };
                    self.fence_before_write(active).await?;
                    let now = self.store.delete(&tomb_key).await?;
                    active.store_now = active.store_now.max(now);
                }
                swept += 1;
            }
        }

        Ok(swept)
    }

    async fn inventory_packs(&self) -> Result<PackInventory, GcError> {
        let all_entries = self.store.list_prefix("").await?;
        let mut pack_mtimes: BTreeMap<PackIdentity, u64> = BTreeMap::new();
        let mut idx_mtimes: BTreeMap<PackIdentity, u64> = BTreeMap::new();
        let mut trash_mtimes: BTreeMap<PackIdentity, u64> = BTreeMap::new();
        let mut domains: BTreeSet<Domain> = BTreeSet::new();
        domains.insert(Domain::Public);

        for entry in all_entries {
            match StoreKey::parse(&entry.key) {
                Ok(StoreKey::Pack { domain, id, nonce }) => {
                    domains.insert(domain.clone());
                    pack_mtimes.insert(PackIdentity { domain, id, nonce }, entry.modified);
                }
                Ok(StoreKey::Index { domain, id, nonce }) => {
                    domains.insert(domain.clone());
                    idx_mtimes.insert(PackIdentity { domain, id, nonce }, entry.modified);
                }
                Ok(StoreKey::Tombstone { domain, id, nonce }) => {
                    domains.insert(domain.clone());
                    trash_mtimes.insert(PackIdentity { domain, id, nonce }, entry.modified);
                }
                Ok(StoreKey::Ref { domain, .. } | StoreKey::Log { domain, .. }) => {
                    domains.insert(domain);
                }
                _ => {}
            }
        }

        let mut complete = BTreeMap::new();
        let mut orphan_indexes = Vec::new();
        let mut orphan_packs = Vec::new();

        for (ident, pack_mtime) in &pack_mtimes {
            if !idx_mtimes.contains_key(ident) && !trash_mtimes.contains_key(ident) {
                orphan_packs.push((ident.clone(), *pack_mtime));
            }
        }

        for (ident, idx_mtime) in idx_mtimes {
            let Some(&pack_mtime) = pack_mtimes.get(&ident) else {
                let has_tombstone = trash_mtimes.contains_key(&ident);
                orphan_indexes.push((ident, idx_mtime, has_tombstone));
                continue;
            };
            let idx_key = StoreKey::Index {
                domain: ident.domain.clone(),
                id: ident.id,
                nonce: ident.nonce,
            };
            let Some(idx_got) = self.store.get(&idx_key).await? else {
                continue;
            };
            let index = match decode_index(&idx_got.value) {
                Ok(decoded) => decoded,
                Err(err) => {
                    tracing::warn!(
                        domain = ?ident.domain,
                        pack_id = %ident.id,
                        error = %err,
                        "skipping pack with corrupted .idx during inventory"
                    );
                    continue;
                }
            };
            let flag = index
                .rows
                .first()
                .map_or(PackFlag::Data, |row| PackFlag::of_kind(row.kind));

            // Pack birth time = max(pack.mtime, idx.mtime).
            let born = pack_mtime.max(idx_mtime);

            let tombstone_since = if let Some(&tomb_mtime) = trash_mtimes.get(&ident) {
                let tomb_key = StoreKey::Tombstone {
                    domain: ident.domain.clone(),
                    id: ident.id,
                    nonce: ident.nonce,
                };
                if let Some(tomb_got) = self.store.get(&tomb_key).await? {
                    let fallback_ts = tomb_mtime.max(tomb_got.modified);
                    let since = match Tombstone::decode(&tomb_got.value) {
                        Ok(tomb) => tomb.since(fallback_ts),
                        Err(err) => {
                            // `Terrane/Format/Records.lean`: malformed tombstone still counts
                            // as present using its store modified timestamp.
                            tracing::warn!(
                                domain = ?ident.domain,
                                pack_id = %ident.id,
                                error = %err,
                                fallback_since = fallback_ts,
                                "malformed tombstone CBOR; falling back to modified timestamp"
                            );
                            fallback_ts
                        }
                    };
                    Some(since)
                } else {
                    None
                }
            } else {
                None
            };

            complete.insert(
                ident.clone(),
                LivePack {
                    ident,
                    index,
                    flag,
                    born,
                    tombstone_since,
                },
            );
        }

        Ok(PackInventory {
            complete,
            orphan_packs,
            orphan_indexes,
            domains,
        })
    }

    fn record_live_object(
        domain: &Domain,
        kind: Kind,
        id: Digest,
        obj_index: &ObjectIndex,
        live_by_domain: &mut BTreeMap<Domain, BTreeSet<Digest>>,
    ) {
        live_by_domain.entry(domain.clone()).or_default().insert(id);
        // Cross-domain preservation: `private/*` refs may reference commits,
        // trees, manifests, or chunks stored in `Domain::Public`. Whenever
        // `Public` holds `(kind, id)`, mark it live in `Public` as well so GC
        // never deletes shared public packs after public refs drop them.
        if *domain != Domain::Public && obj_index.contains_key(&(Domain::Public, kind, id)) {
            live_by_domain.entry(Domain::Public).or_default().insert(id);
        }
    }

    async fn two_phase_mark(
        &self,
        active: &mut ActiveLease,
        packs: &BTreeMap<PackIdentity, LivePack>,
        domains: &BTreeSet<Domain>,
    ) -> Result<(u64, usize, BTreeMap<Domain, BTreeSet<Digest>>), GcError> {
        let budget = self.config.timing.mark_budget();

        // --- Phase 1: Ref Snapshot (strictly bounded by `mark_budget`) ---
        // List ONLY `<domain>/refs/` prefixes rather than scanning every pack
        // and log key in the bucket a second time.
        let boottime_start = self.clock.boottime_secs();
        let store_head = self.store.head(&StoreKey::Store).await?;
        let t_start = store_head.map(|h| h.store_now).unwrap_or(active.store_now);
        let mut t_end = t_start;

        let mut roots_by_domain: BTreeMap<Domain, BTreeSet<Digest>> = BTreeMap::new();
        let mut refs_scanned = 0usize;

        for domain in domains {
            let dom_rendered = domain.render()?;
            let ref_entries = self
                .store
                .list_prefix(&format!("{dom_rendered}/refs/"))
                .await?;
            for entry in ref_entries {
                let Ok(parsed_key) = StoreKey::parse(&entry.key) else {
                    continue;
                };
                let StoreKey::Ref {
                    domain: ref key_domain,
                    ..
                } = parsed_key
                else {
                    continue;
                };
                let Some(got) = self.store.get(&parsed_key).await? else {
                    continue;
                };
                refs_scanned += 1;
                t_end = t_end.max(got.store_now);
                let record = decode_ref_record(&got.value)?;
                let roots = roots_by_domain.entry(key_domain.clone()).or_default();
                if let RefTarget::Commit(commit_id) = record.target {
                    roots.insert(commit_id);
                }
                for (retired_commit, at) in record.retired {
                    if t_start < at.saturating_add(self.config.timing.delay) {
                        roots.insert(retired_commit);
                    }
                }
            }
        }

        let boottime_end = self.clock.boottime_secs();
        let boottime_elapsed = boottime_end.saturating_sub(boottime_start);
        if boottime_elapsed >= budget {
            return Err(GcError::MarkBudgetExceeded {
                elapsed_secs: boottime_elapsed,
                budget_secs: budget,
            });
        }
        let store_elapsed = t_end.saturating_sub(t_start);
        if store_elapsed >= budget {
            return Err(GcError::MarkBudgetExceeded {
                elapsed_secs: store_elapsed,
                budget_secs: budget,
            });
        }
        active.store_now = active.store_now.max(t_end);

        // --- Phase 2: Unbounded immutable graph walk from Phase 1 roots ---
        let mut obj_index: ObjectIndex = BTreeMap::new();
        for (ident, pack) in packs {
            for &row in &pack.index.rows {
                obj_index
                    .entry((ident.domain.clone(), row.kind, row.id))
                    .or_default()
                    .push((ident.clone(), row));
            }
        }

        let mut pack_cache = BoundedPackCache::new(MAX_MARK_PACK_CACHE_BYTES);
        let mut live_by_domain: BTreeMap<Domain, BTreeSet<Digest>> = BTreeMap::new();

        for (domain, root_commits) in roots_by_domain {
            let mut visited: BTreeSet<(Kind, Digest)> = BTreeSet::new();
            let mut queue: VecDeque<(Kind, Digest)> = VecDeque::new();

            for commit_id in root_commits {
                if visited.insert((Kind::Commit, commit_id)) {
                    Self::record_live_object(
                        &domain,
                        Kind::Commit,
                        commit_id,
                        &obj_index,
                        &mut live_by_domain,
                    );
                    queue.push_back((Kind::Commit, commit_id));
                }
            }

            while let Some((kind, id)) = queue.pop_front() {
                self.ensure_or_renew_lease(active).await?;

                if kind == Kind::Chunk {
                    continue;
                }

                let (served_domain, raw_bytes) = self
                    .load_verified_object(&domain, kind, id, &obj_index, &mut pack_cache)
                    .await?;
                live_by_domain.entry(served_domain).or_default().insert(id);

                match kind {
                    Kind::Commit => {
                        let commit = decode_commit(&raw_bytes)?;
                        if visited.insert((Kind::Node, commit.tree)) {
                            Self::record_live_object(
                                &domain,
                                Kind::Node,
                                commit.tree,
                                &obj_index,
                                &mut live_by_domain,
                            );
                            queue.push_back((Kind::Node, commit.tree));
                        }
                        for parent in commit.parents {
                            if visited.insert((Kind::Commit, parent)) {
                                Self::record_live_object(
                                    &domain,
                                    Kind::Commit,
                                    parent,
                                    &obj_index,
                                    &mut live_by_domain,
                                );
                                queue.push_back((Kind::Commit, parent));
                            }
                        }
                    }
                    Kind::Node => {
                        let node = decode_node(&raw_bytes)?;
                        match node {
                            StoredNode::Inner { children, .. } => {
                                for child in children {
                                    if visited.insert((Kind::Node, child.id)) {
                                        Self::record_live_object(
                                            &domain,
                                            Kind::Node,
                                            child.id,
                                            &obj_index,
                                            &mut live_by_domain,
                                        );
                                        queue.push_back((Kind::Node, child.id));
                                    }
                                }
                            }
                            StoredNode::Leaf(items) => {
                                for (_, entry) in items {
                                    match entry {
                                        StoredEntry::Dir(sub_root) => {
                                            if visited.insert((Kind::Node, sub_root)) {
                                                Self::record_live_object(
                                                    &domain,
                                                    Kind::Node,
                                                    sub_root,
                                                    &obj_index,
                                                    &mut live_by_domain,
                                                );
                                                queue.push_back((Kind::Node, sub_root));
                                            }
                                        }
                                        StoredEntry::File { content, .. } => match content {
                                            ContentRef::Inline(chunk_id) => {
                                                visited.insert((Kind::Chunk, chunk_id));
                                                Self::record_live_object(
                                                    &domain,
                                                    Kind::Chunk,
                                                    chunk_id,
                                                    &obj_index,
                                                    &mut live_by_domain,
                                                );
                                            }
                                            ContentRef::Chunked(manifest_id) => {
                                                if visited.insert((Kind::Manifest, manifest_id)) {
                                                    Self::record_live_object(
                                                        &domain,
                                                        Kind::Manifest,
                                                        manifest_id,
                                                        &obj_index,
                                                        &mut live_by_domain,
                                                    );
                                                    queue.push_back((Kind::Manifest, manifest_id));
                                                }
                                            }
                                        },
                                        StoredEntry::Symlink(_) => {}
                                    }
                                }
                            }
                        }
                    }
                    Kind::Manifest => {
                        let manifest = decode_manifest(&raw_bytes)?;
                        for (chunk_id, _) in manifest.chunks {
                            visited.insert((Kind::Chunk, chunk_id));
                            Self::record_live_object(
                                &domain,
                                Kind::Chunk,
                                chunk_id,
                                &obj_index,
                                &mut live_by_domain,
                            );
                        }
                    }
                    Kind::Chunk | Kind::Pack | Kind::Token => {}
                }
            }
        }

        Ok((t_start, refs_scanned, live_by_domain))
    }

    async fn try_load_from_candidates(
        &self,
        candidates: &[(PackIdentity, IndexRow)],
        kind: Kind,
        id: Digest,
        pack_cache: &mut BoundedPackCache,
    ) -> Result<Option<(Domain, Vec<u8>)>, GcError> {
        for (ident, row) in candidates {
            let pack_bytes = if let Some(cached) = pack_cache.get(ident) {
                cached
            } else {
                let pack_key = StoreKey::Pack {
                    domain: ident.domain.clone(),
                    id: ident.id,
                    nonce: ident.nonce,
                };
                let Some(got) = self.store.get(&pack_key).await? else {
                    tracing::warn!(
                        domain = ?ident.domain,
                        pack_id = %ident.id,
                        object_id = %id,
                        "candidate pack missing while loading reachable object; trying alternate pack"
                    );
                    continue;
                };
                pack_cache.insert(ident.clone(), got.value.clone());
                got.value
            };

            let Some(body) = extract(&pack_bytes, row.offset, row.length) else {
                tracing::warn!(
                    domain = ?ident.domain,
                    pack_id = %ident.id,
                    object_id = %id,
                    "failed to extract frame from candidate pack; trying alternate pack"
                );
                continue;
            };
            if body.kind != kind || body.id != id {
                tracing::warn!(
                    domain = ?ident.domain,
                    pack_id = %ident.id,
                    object_id = %id,
                    "candidate frame header mismatch; trying alternate pack"
                );
                continue;
            }

            let cap = max_decompressed(kind);
            let decoded = match body.codec {
                PackCodec::Raw => {
                    if body.stored.len() > cap {
                        continue;
                    }
                    body.stored
                }
                PackCodec::Zstd => match self.codec.decompress_bounded(&body.stored, cap) {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        tracing::warn!(
                            domain = ?ident.domain,
                            pack_id = %ident.id,
                            object_id = %id,
                            error = %err,
                            "candidate frame decompression failed; trying alternate pack"
                        );
                        continue;
                    }
                },
            };

            if decoded.len() <= cap && object_id(kind, &decoded) == id {
                return Ok(Some((ident.domain.clone(), decoded)));
            }

            tracing::warn!(
                domain = ?ident.domain,
                pack_id = %ident.id,
                object_id = %id,
                "candidate object digest mismatch; trying alternate pack"
            );
        }

        Ok(None)
    }

    async fn load_verified_object(
        &self,
        domain: &Domain,
        kind: Kind,
        id: Digest,
        obj_index: &ObjectIndex,
        pack_cache: &mut BoundedPackCache,
    ) -> Result<(Domain, Vec<u8>), GcError> {
        if let Some(candidates) = obj_index.get(&(domain.clone(), kind, id))
            && let Some(loaded) = self
                .try_load_from_candidates(candidates, kind, id, pack_cache)
                .await?
        {
            return Ok(loaded);
        }

        // Cross-domain fallback: `private/<name>` may resolve immutable objects
        // from `Domain::Public`.
        if *domain != Domain::Public
            && let Some(public_candidates) = obj_index.get(&(Domain::Public, kind, id))
            && let Some(loaded) = self
                .try_load_from_candidates(public_candidates, kind, id, pack_cache)
                .await?
        {
            return Ok(loaded);
        }

        Err(GcError::MissingReachableObject { id: id.to_string() })
    }

    async fn process_tombstoned_packs(
        &self,
        active: &mut ActiveLease,
        packs: &mut BTreeMap<PackIdentity, LivePack>,
        mark_taken: u64,
        live_by_domain: &BTreeMap<Domain, BTreeSet<Digest>>,
        report: &mut GcReport,
    ) -> Result<(), GcError> {
        let tombstoned_idents: Vec<PackIdentity> = packs
            .iter()
            .filter_map(|(ident, pack)| {
                let since = pack.tombstone_since?;
                if since.saturating_add(self.config.timing.delay) <= mark_taken {
                    Some(ident.clone())
                } else {
                    None
                }
            })
            .collect();

        for ident in tombstoned_idents {
            let Some(pack) = packs.get(&ident).cloned() else {
                continue;
            };
            let live_set = live_by_domain.get(&ident.domain);

            // Check if every live member of this tombstoned pack is resolvable
            // in another non-tombstoned pack of the same domain.
            let doomed = pack.index.rows.iter().all(|row| {
                let is_live = live_set.is_some_and(|s| s.contains(&row.id));
                if !is_live {
                    return true;
                }
                packs.values().any(|other| {
                    other.ident != ident
                        && other.ident.domain == ident.domain
                        && other.tombstone_since.is_none()
                        && other.index.rows.iter().any(|r| r.id == row.id)
                })
            });

            if doomed {
                if !self.config.dry_run {
                    // STRICT DELETE ORDER: `.idx` -> `.pack` -> `gc/trash`!
                    // Re-check lease fencing immediately before EVERY delete!
                    let idx_key = StoreKey::Index {
                        domain: ident.domain.clone(),
                        id: ident.id,
                        nonce: ident.nonce,
                    };
                    let pack_key = StoreKey::Pack {
                        domain: ident.domain.clone(),
                        id: ident.id,
                        nonce: ident.nonce,
                    };
                    let tomb_key = StoreKey::Tombstone {
                        domain: ident.domain.clone(),
                        id: ident.id,
                        nonce: ident.nonce,
                    };
                    self.fence_before_write(active).await?;
                    let _ = self.store.delete(&idx_key).await?;

                    self.fence_before_write(active).await?;
                    let _ = self.store.delete(&pack_key).await?;

                    self.fence_before_write(active).await?;
                    let now = self.store.delete(&tomb_key).await?;
                    active.store_now = active.store_now.max(now);
                }
                packs.remove(&ident);
                report.packs_deleted += 1;
            } else {
                if !self.config.dry_run {
                    self.fence_before_write(active).await?;
                    let tomb_key = StoreKey::Tombstone {
                        domain: ident.domain.clone(),
                        id: ident.id,
                        nonce: ident.nonce,
                    };
                    let now = self.store.delete(&tomb_key).await?;
                    active.store_now = active.store_now.max(now);
                }
                if let Some(entry) = packs.get_mut(&ident) {
                    entry.tombstone_since = None;
                }
                report.packs_restored += 1;
            }
        }

        Ok(())
    }

    async fn compact_packs(
        &self,
        active: &mut ActiveLease,
        packs: &mut BTreeMap<PackIdentity, LivePack>,
        now: u64,
        live_by_domain: &BTreeMap<Domain, BTreeSet<Digest>>,
        report: &mut GcReport,
    ) -> Result<(), GcError> {
        if self.config.compaction_dead_ratio_percent == 0 {
            return Ok(());
        }

        let candidates: Vec<PackIdentity> = packs
            .iter()
            .filter_map(|(ident, pack)| {
                if pack.tombstone_since.is_some()
                    || pack.born.saturating_add(self.config.timing.grace) >= now
                {
                    return None;
                }
                let live_set = live_by_domain.get(&ident.domain)?;
                let total = pack.index.rows.len();
                if total == 0 {
                    return None;
                }
                let live_count = pack
                    .index
                    .rows
                    .iter()
                    .filter(|r| live_set.contains(&r.id))
                    .count();
                if live_count == 0 || live_count == total {
                    return None;
                }
                let dead_count = total - live_count;
                // Integer ratio check: dead_count * 100 >= threshold * total (zero float math!).
                let lhs = dead_count.saturating_mul(100);
                let rhs =
                    usize::from(self.config.compaction_dead_ratio_percent).saturating_mul(total);
                if lhs >= rhs {
                    Some(ident.clone())
                } else {
                    None
                }
            })
            .collect();

        for ident in candidates {
            let Some(pack) = packs.get(&ident).cloned() else {
                continue;
            };
            let Some(live_set) = live_by_domain.get(&ident.domain) else {
                continue;
            };

            // Skip compaction if every live member is already resolvable elsewhere.
            let already_spare = pack.index.rows.iter().all(|row| {
                !live_set.contains(&row.id)
                    || packs.values().any(|other| {
                        other.ident != ident
                            && other.ident.domain == ident.domain
                            && other.tombstone_since.is_none()
                            && other.index.rows.iter().any(|r| r.id == row.id)
                    })
            });
            if already_spare {
                continue;
            }

            let pack_key = StoreKey::Pack {
                domain: ident.domain.clone(),
                id: ident.id,
                nonce: ident.nonce,
            };
            let Some(pack_got) = self.store.get(&pack_key).await? else {
                continue;
            };

            let mut builder = PackBuilder::new();
            let mut corrupted = false;
            for row in &pack.index.rows {
                if !live_set.contains(&row.id) {
                    continue;
                }
                // Preserve Data vs Metadata pack class strictly.
                if PackFlag::of_kind(row.kind) != pack.flag {
                    continue;
                }
                let Some(body): Option<PackBody> = extract(&pack_got.value, row.offset, row.length)
                else {
                    tracing::warn!(
                        domain = ?ident.domain,
                        pack_id = %ident.id,
                        object_id = %row.id,
                        "aborting compaction of pack: frame extraction failed"
                    );
                    corrupted = true;
                    break;
                };
                if body.kind != row.kind || body.id != row.id {
                    tracing::warn!(
                        domain = ?ident.domain,
                        pack_id = %ident.id,
                        object_id = %row.id,
                        "aborting compaction of pack: frame header does not match index row"
                    );
                    corrupted = true;
                    break;
                }
                // Decompress and cryptographically verify every live object before
                // copying so corrupted bytes are never laundered into a fresh pack.
                let cap = max_decompressed(body.kind);
                let decoded_ok = match body.codec {
                    PackCodec::Raw => {
                        body.stored.len() <= cap && object_id(body.kind, &body.stored) == row.id
                    }
                    PackCodec::Zstd => match self.codec.decompress_bounded(&body.stored, cap) {
                        Ok(decoded) => {
                            decoded.len() <= cap && object_id(body.kind, &decoded) == row.id
                        }
                        Err(err) => {
                            tracing::warn!(
                                domain = ?ident.domain,
                                pack_id = %ident.id,
                                object_id = %row.id,
                                error = %err,
                                "aborting compaction of pack: zstd decompression failed"
                            );
                            false
                        }
                    },
                };
                if !decoded_ok {
                    tracing::warn!(
                        domain = ?ident.domain,
                        pack_id = %ident.id,
                        object_id = %row.id,
                        "aborting compaction of pack: object digest verification failed"
                    );
                    corrupted = true;
                    break;
                }
                builder.add(body)?;
            }
            if corrupted || builder.is_empty() {
                continue;
            }

            let new_pack_bytes = builder.close()?;
            let new_pack_id = object_id(Kind::Pack, &new_pack_bytes);
            let new_index = index_of(&new_pack_bytes)?;
            let new_index_bytes = encode_index(&new_index)?;
            let new_nonce = self.nonces.next_nonce()?;

            if !self.config.dry_run {
                let new_pack_key = StoreKey::Pack {
                    domain: ident.domain.clone(),
                    id: new_pack_id,
                    nonce: new_nonce,
                };
                let new_idx_key = StoreKey::Index {
                    domain: ident.domain.clone(),
                    id: new_pack_id,
                    nonce: new_nonce,
                };

                // Handle CreateOutcome::Taken idempotently if compacted pack already exists.
                self.fence_before_write(active).await?;
                if let CreateOutcome::Created { store_now, .. } = self
                    .store
                    .create(&new_pack_key, Bytes::from(new_pack_bytes))
                    .await?
                {
                    active.store_now = active.store_now.max(store_now);
                }

                self.fence_before_write(active).await?;
                if let CreateOutcome::Created { store_now, .. } = self
                    .store
                    .create(&new_idx_key, Bytes::from(new_index_bytes))
                    .await?
                {
                    active.store_now = active.store_now.max(store_now);
                }
            }

            let new_ident = PackIdentity {
                domain: ident.domain.clone(),
                id: new_pack_id,
                nonce: new_nonce,
            };
            packs.insert(
                new_ident.clone(),
                LivePack {
                    ident: new_ident,
                    index: new_index,
                    flag: pack.flag,
                    born: active.store_now,
                    tombstone_since: None,
                },
            );
            report.packs_compacted += 1;
        }

        Ok(())
    }

    async fn tombstone_spare_packs(
        &self,
        active: &mut ActiveLease,
        packs: &mut BTreeMap<PackIdentity, LivePack>,
        now: u64,
        live_by_domain: &BTreeMap<Domain, BTreeSet<Digest>>,
        report: &mut GcReport,
    ) -> Result<(), GcError> {
        // Iterate deterministically; critically, tombstoning pack P1 MUST
        // immediately update `packs[P1].tombstone_since = Some(now)` BEFORE
        // evaluating whether P2 is spare!
        let ordered_idents: Vec<PackIdentity> = packs.keys().cloned().collect();

        for ident in ordered_idents {
            let Some(pack) = packs.get(&ident).cloned() else {
                continue;
            };
            if pack.tombstone_since.is_some() {
                continue;
            }
            if pack.born.saturating_add(self.config.timing.grace) >= now {
                continue;
            }

            let live_set = live_by_domain.get(&ident.domain);
            let is_spare_now = pack.index.rows.iter().all(|row| {
                let is_live = live_set.is_some_and(|s| s.contains(&row.id));
                if !is_live {
                    return true;
                }
                packs.values().any(|other| {
                    other.ident != ident
                        && other.ident.domain == ident.domain
                        && other.tombstone_since.is_none()
                        && other.index.rows.iter().any(|r| r.id == row.id)
                })
            });

            if !is_spare_now {
                continue;
            }

            let mut written_at = now;
            if !self.config.dry_run {
                self.fence_before_write(active).await?;
                let tomb = Tombstone {
                    epoch: active.lease.epoch,
                    written: active.store_now,
                };
                let encoded = Bytes::from(tomb.encode()?);
                let tomb_key = StoreKey::Tombstone {
                    domain: ident.domain.clone(),
                    id: ident.id,
                    nonce: ident.nonce,
                };
                if let CreateOutcome::Created { store_now, .. } =
                    self.store.create(&tomb_key, encoded).await?
                {
                    active.store_now = active.store_now.max(store_now);
                    written_at = store_now;
                }
            }

            // Immediately remove `ident` from the non-tombstoned witness set!
            if let Some(entry) = packs.get_mut(&ident) {
                entry.tombstone_since = Some(written_at);
            }
            report.packs_tombstoned += 1;
        }

        Ok(())
    }

    async fn reclaim_orphan_pack_files(
        &self,
        active: &mut ActiveLease,
        orphan_packs: &[(PackIdentity, u64)],
        orphan_indexes: &[(PackIdentity, u64, bool)],
        now: u64,
        report: &mut GcReport,
    ) -> Result<(), GcError> {
        // Unpaired `.pack` (no `.idx`) older than `timing.grace` -> tombstone so
        // the next cycle's `sweep_orphan_tombstones` deletes `.pack` -> `gc/trash`.
        for (ident, pack_mtime) in orphan_packs {
            if pack_mtime.saturating_add(self.config.timing.grace) >= now {
                continue;
            }
            if !self.config.dry_run {
                self.fence_before_write(active).await?;
                let tomb = Tombstone {
                    epoch: active.lease.epoch,
                    written: active.store_now,
                };
                let encoded = Bytes::from(tomb.encode()?);
                let tomb_key = StoreKey::Tombstone {
                    domain: ident.domain.clone(),
                    id: ident.id,
                    nonce: ident.nonce,
                };
                if let CreateOutcome::Created { store_now, .. } =
                    self.store.create(&tomb_key, encoded).await?
                {
                    active.store_now = active.store_now.max(store_now);
                }
            }
            report.orphan_files_reclaimed += 1;
        }

        // Unpaired `.idx` (no `.pack`) older than `timing.grace` -> delete `.idx`
        // (and any associated tombstone).
        for (ident, idx_mtime, has_tombstone) in orphan_indexes {
            if idx_mtime.saturating_add(self.config.timing.grace) >= now {
                continue;
            }
            if !self.config.dry_run {
                let idx_key = StoreKey::Index {
                    domain: ident.domain.clone(),
                    id: ident.id,
                    nonce: ident.nonce,
                };
                self.fence_before_write(active).await?;
                let now_del = self.store.delete(&idx_key).await?;
                active.store_now = active.store_now.max(now_del);

                if *has_tombstone {
                    let tomb_key = StoreKey::Tombstone {
                        domain: ident.domain.clone(),
                        id: ident.id,
                        nonce: ident.nonce,
                    };
                    self.fence_before_write(active).await?;
                    let now_tomb = self.store.delete(&tomb_key).await?;
                    active.store_now = active.store_now.max(now_tomb);
                }
            }
            report.orphan_files_reclaimed += 1;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use async_trait::async_trait;
    use terrane_core::history::Commit;
    use terrane_core::refs::{RefName, RefRecord};
    use terrane_format::commit::{commit_id, encode_commit};
    use terrane_format::node::{StoredNode, encode_node, node_id};
    use terrane_format::ref_record::encode_ref_record;
    use terrane_store::{
        CounterNonceSource, GetResult, HeadResult, ListEntry, ManualClock, MemoryBucket, StoreError,
    };

    use super::*;
    use crate::check::{ObjectGraph, check};
    use crate::protocol::{CollectState, Event, PackRecord, Refusal, apply, readable};

    /// Recording wrapper around [`MemoryBucket`] to assert exact delete ordering
    /// (`.idx` -> `.pack` -> `gc/trash`).
    #[derive(Clone)]
    struct RecordingStore {
        inner: MemoryBucket,
        deletes: Arc<Mutex<Vec<String>>>,
    }

    impl RecordingStore {
        fn new(inner: MemoryBucket) -> Self {
            Self {
                inner,
                deletes: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn recorded_deletes(&self) -> Vec<String> {
            self.deletes.lock().map(|g| g.clone()).unwrap_or_default()
        }
    }

    #[async_trait]
    impl ObjectStore for RecordingStore {
        async fn get(&self, key: &str) -> Result<Option<GetResult>, StoreError> {
            self.inner.get(key).await
        }

        async fn head(&self, key: &str) -> Result<Option<HeadResult>, StoreError> {
            self.inner.head(key).await
        }

        async fn create(&self, key: &str, value: Bytes) -> Result<CreateOutcome, StoreError> {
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
            if let Ok(mut guard) = self.deletes.lock() {
                guard.push(key.to_owned());
            }
            self.inner.delete(key).await
        }

        async fn list_prefix(&self, prefix: &str) -> Result<Vec<ListEntry>, StoreError> {
            self.inner.list_prefix(prefix).await
        }
    }

    fn test_timing() -> Timing {
        Timing {
            window: 10,
            grace: 100,
            delay: 50,
            skew: 2,
            list_lag: 5,
        }
    }

    async fn put_pack_and_index<B: ObjectStore>(
        store: &TypedStore<B>,
        domain: &Domain,
        bodies: Vec<PackBody>,
        nonce: [u8; NONCE_BYTES],
    ) -> Digest {
        let mut builder = PackBuilder::new();
        for body in bodies {
            let Ok(()) = builder.add(body) else {
                panic!("add body");
            };
        }
        let Ok(pack_bytes) = builder.close() else {
            panic!("close pack");
        };
        let pack_id = object_id(Kind::Pack, &pack_bytes);
        let Ok(idx) = index_of(&pack_bytes) else {
            panic!("index_of");
        };
        let Ok(idx_bytes) = encode_index(&idx) else {
            panic!("encode_index");
        };
        let Ok(CreateOutcome::Created { .. }) = store
            .create(
                &StoreKey::Pack {
                    domain: domain.clone(),
                    id: pack_id,
                    nonce,
                },
                Bytes::from(pack_bytes),
            )
            .await
        else {
            panic!("put pack");
        };
        let Ok(CreateOutcome::Created { .. }) = store
            .create(
                &StoreKey::Index {
                    domain: domain.clone(),
                    id: pack_id,
                    nonce,
                },
                Bytes::from(idx_bytes),
            )
            .await
        else {
            panic!("put index");
        };
        pack_id
    }

    fn make_empty_commit(message: &str) -> (Digest, Vec<u8>, Digest, Vec<u8>) {
        let leaf = StoredNode::Leaf(Vec::new());
        let Ok(node_bytes) = encode_node(&leaf) else {
            panic!("encode node");
        };
        let Ok(tree_id) = node_id(&leaf) else {
            panic!("node_id");
        };
        let commit = Commit {
            tree: tree_id,
            parents: Vec::new(),
            author: "tester".to_owned(),
            time: 10,
            message: message.to_owned(),
            token: Digest::ZERO,
            signer: vec![0x11; 32],
            signature: vec![0x22; 64],
        };
        let Ok(commit_bytes) = encode_commit(&commit) else {
            panic!("encode commit");
        };
        let Ok(cid) = commit_id(&commit) else {
            panic!("commit_id");
        };
        (cid, commit_bytes, tree_id, node_bytes)
    }

    #[tokio::test]
    async fn two_mark_gc_deletes_in_strict_idx_pack_trash_order_and_sweeps_orphans() {
        let bucket = MemoryBucket::with_clock(10, 0);
        let recorder = RecordingStore::new(bucket.clone());
        let nonces = Arc::new(CounterNonceSource::default());
        let Ok(store) = TypedStore::open(recorder.clone(), nonces.as_ref()).await else {
            panic!("open store");
        };

        // Initialize STORE record.
        let store_rec = StoreRecord { uuid: [0x77; 16] };
        let Ok(store_bytes) = store_rec.encode() else {
            panic!("encode store");
        };
        let _ = store
            .create(&StoreKey::Store, Bytes::from(store_bytes))
            .await;

        // Upload a live pack (referenced by heads/main) and a dead pack (unreferenced).
        let (live_cid, live_cbytes, tree_id, node_bytes) = make_empty_commit("live");
        let _live_pack = put_pack_and_index(
            &store,
            &Domain::Public,
            vec![
                PackBody {
                    kind: Kind::Node,
                    id: tree_id,
                    codec: PackCodec::Raw,
                    stored: node_bytes,
                },
                PackBody {
                    kind: Kind::Commit,
                    id: live_cid,
                    codec: PackCodec::Raw,
                    stored: live_cbytes,
                },
            ],
            [1u8; 16],
        )
        .await;

        let dead_chunk = b"unreferenced-garbage-payload".to_vec();
        let dead_id = object_id(Kind::Chunk, &dead_chunk);
        let dead_pack_id = put_pack_and_index(
            &store,
            &Domain::Public,
            vec![PackBody {
                kind: Kind::Chunk,
                id: dead_id,
                codec: PackCodec::Raw,
                stored: dead_chunk,
            }],
            [2u8; 16],
        )
        .await;

        // Seed an orphan tombstone (has `.pack` + `gc/trash`, missing `.idx`).
        let orphan_id = Digest::new([0xEE; 32]);
        let orphan_nonce = [3u8; 16];
        let _ = store
            .create(
                &StoreKey::Pack {
                    domain: Domain::Public,
                    id: orphan_id,
                    nonce: orphan_nonce,
                },
                Bytes::from_static(b"leftover-pack"),
            )
            .await;
        let Ok(orphan_tomb) = (Tombstone {
            epoch: 0,
            written: 5,
        })
        .encode() else {
            panic!("encode orphan tomb");
        };
        let _ = store
            .create(
                &StoreKey::Tombstone {
                    domain: Domain::Public,
                    id: orphan_id,
                    nonce: orphan_nonce,
                },
                Bytes::from(orphan_tomb),
            )
            .await;

        // Point heads/main at live_cid.
        let Ok(ref_name) = RefName::parse("heads/main") else {
            panic!("ref");
        };
        let ref_rec = RefRecord {
            target: RefTarget::Commit(live_cid),
            seq: 1,
            epoch: 0,
            retired: Vec::new(),
        };
        let Ok(ref_bytes) = encode_ref_record(&ref_rec) else {
            panic!("encode ref");
        };
        let _ = store
            .create(
                &StoreKey::Ref {
                    domain: Domain::Public,
                    name: ref_name,
                },
                Bytes::from(ref_bytes),
            )
            .await;

        // Advance past grace=100.
        bucket.set_now(200);
        let clock = Arc::new(ManualClock::new(200, 200));
        let config = GcConfig {
            timing: test_timing(),
            lease_term_secs: 60,
            safety_margin_secs: 10,
            ..GcConfig::default()
        };
        let collector = Collector::new(store, clock.clone(), nonces, config);

        // Cycle 1: sweeps orphan tombstone AND tombstones dead_pack (never deletes yet!).
        let Ok(r1) = collector.run_cycle().await else {
            panic!("cycle 1");
        };
        assert_eq!(r1.orphan_tombstones_swept, 1);
        assert_eq!(r1.packs_tombstoned, 1);
        assert_eq!(r1.packs_deleted, 0);

        // Advance past delay=50 (and past lease expiry).
        bucket.set_now(300);
        clock.set_boottime(300);
        clock.set_realtime(300);

        // Cycle 2: second mark sees dead_pack waited >= delay -> deletes in strict order!
        let Ok(r2) = collector.run_cycle().await else {
            panic!("cycle 2");
        };
        assert_eq!(r2.packs_deleted, 1);

        let deletes = recorder.recorded_deletes();
        let Ok(dead_idx_key) = StoreKey::Index {
            domain: Domain::Public,
            id: dead_pack_id,
            nonce: [2u8; 16],
        }
        .render() else {
            panic!("render");
        };
        let Ok(dead_pack_key) = StoreKey::Pack {
            domain: Domain::Public,
            id: dead_pack_id,
            nonce: [2u8; 16],
        }
        .render() else {
            panic!("render");
        };
        let Ok(dead_tomb_key) = StoreKey::Tombstone {
            domain: Domain::Public,
            id: dead_pack_id,
            nonce: [2u8; 16],
        }
        .render() else {
            panic!("render");
        };

        let idx_pos = deletes.iter().position(|k| k == &dead_idx_key);
        let pack_pos = deletes.iter().position(|k| k == &dead_pack_key);
        let tomb_pos = deletes.iter().position(|k| k == &dead_tomb_key);
        assert!(idx_pos < pack_pos && pack_pos < tomb_pos);
    }

    #[tokio::test]
    async fn sequential_spare_tracking_prevents_double_tombstoning_shared_live_object() {
        let bucket = MemoryBucket::with_clock(10, 0);
        let nonces = Arc::new(CounterNonceSource::default());
        let Ok(store) = TypedStore::open(bucket.clone(), nonces.as_ref()).await else {
            panic!("open store");
        };

        let store_rec = StoreRecord { uuid: [0x88; 16] };
        let Ok(store_bytes) = store_rec.encode() else {
            panic!("encode store");
        };
        let _ = store
            .create(&StoreKey::Store, Bytes::from(store_bytes))
            .await;

        // P1 and P2 BOTH hold the exact same live commit + tree (plus different dead objects).
        let (cid, cbytes, tid, nbytes) = make_empty_commit("shared-live");
        let dead_a = b"dead-meta-a".to_vec();
        let dead_b = b"dead-meta-b".to_vec();

        let _p1 = put_pack_and_index(
            &store,
            &Domain::Public,
            vec![
                PackBody {
                    kind: Kind::Node,
                    id: tid,
                    codec: PackCodec::Raw,
                    stored: nbytes.clone(),
                },
                PackBody {
                    kind: Kind::Commit,
                    id: cid,
                    codec: PackCodec::Raw,
                    stored: cbytes.clone(),
                },
                PackBody {
                    kind: Kind::Commit,
                    id: object_id(Kind::Commit, &dead_a),
                    codec: PackCodec::Raw,
                    stored: dead_a,
                },
            ],
            [0x10; 16],
        )
        .await;

        let _p2 = put_pack_and_index(
            &store,
            &Domain::Public,
            vec![
                PackBody {
                    kind: Kind::Node,
                    id: tid,
                    codec: PackCodec::Raw,
                    stored: nbytes,
                },
                PackBody {
                    kind: Kind::Commit,
                    id: cid,
                    codec: PackCodec::Raw,
                    stored: cbytes,
                },
                PackBody {
                    kind: Kind::Commit,
                    id: object_id(Kind::Commit, &dead_b),
                    codec: PackCodec::Raw,
                    stored: dead_b,
                },
            ],
            [0x20; 16],
        )
        .await;

        let Ok(ref_name) = RefName::parse("heads/main") else {
            panic!("ref");
        };
        let Ok(ref_bytes) = encode_ref_record(&RefRecord {
            target: RefTarget::Commit(cid),
            seq: 1,
            epoch: 0,
            retired: Vec::new(),
        }) else {
            panic!("encode ref");
        };
        let _ = store
            .create(
                &StoreKey::Ref {
                    domain: Domain::Public,
                    name: ref_name,
                },
                Bytes::from(ref_bytes),
            )
            .await;

        bucket.set_now(200);
        let clock = Arc::new(ManualClock::new(200, 200));
        let config = GcConfig {
            timing: test_timing(),
            compaction_dead_ratio_percent: 0, // disable compaction to test pure Spare tracking
            ..GcConfig::default()
        };
        let collector = Collector::new(store, clock, nonces, config);
        let Ok(report) = collector.run_cycle().await else {
            panic!("run cycle");
        };

        // Strictly ONE of P1 / P2 may be tombstoned; the other MUST remain live!
        assert_eq!(report.packs_tombstoned, 1);
    }

    #[test]
    fn protocol_prevents_single_mark_unsafe_and_unretained_swap_unsafe_scenarios() {
        let tm = test_timing();
        assert!(tm.is_valid());
        let mut graph = ObjectGraph::new();
        graph.insert("o", Vec::new());

        // Scenario 1 (`single_mark_unsafe`): writer asks `has(o)` before mark;
        // collector marks and tombstones; writer commits inside window; after
        // delay, the SECOND mark sees `o` and refuses deletion (MemberNeeded)!
        let mut s = CollectState {
            packs: vec![PackRecord {
                id: "p",
                members: vec!["o"],
                born: 0,
                tombstone: None,
            }],
            refs: Vec::new(),
            writers: BTreeMap::new(),
            lease: 0,
            mark: None,
            now: tm.grace + 1,
        };
        let steps = [
            Event::Has {
                writer: "w",
                object: "o",
            },
            Event::Mark {
                epoch: 0,
                live: Vec::new(),
            },
            Event::Tombstone {
                epoch: 0,
                pack: "p",
            },
            Event::Commit {
                writer: "w",
                ref_name: "r",
                expect: None,
                commit: "o",
                descends: false,
            },
            Event::Tick { elapsed: tm.delay },
        ];
        for ev in &steps {
            assert_eq!(check(&tm, &graph, &s, ev), None);
            s = apply(&tm, &s, ev);
        }
        // Attempting an incomplete mark omitting `o` is refused (`IncompleteMark`).
        assert_eq!(
            check(
                &tm,
                &graph,
                &s,
                &Event::Mark {
                    epoch: 0,
                    live: Vec::new(),
                }
            ),
            Some(Refusal::IncompleteMark)
        );
        // Taking a valid second mark includes `o`, so Delete is refused (`MemberNeeded`)!
        let m2 = Event::Mark {
            epoch: 0,
            live: vec!["o"],
        };
        assert_eq!(check(&tm, &graph, &s, &m2), None);
        s = apply(&tm, &s, &m2);
        assert_eq!(
            check(
                &tm,
                &graph,
                &s,
                &Event::Delete {
                    epoch: 0,
                    pack: "p",
                }
            ),
            Some(Refusal::MemberNeeded)
        );
        assert!(readable(&s.packs, &"o"));

        // Scenario 2 (`unretained_swap_unsafe`): after `unref(r)`, `r` retains
        // `o` in `retired` for `delay`, so a concurrent fork survives and the
        // collector MUST see `o` in its second mark!
        let s_after_unref = apply(&tm, &s, &Event::Unref { ref_name: "r" });
        assert_eq!(
            check(
                &tm,
                &graph,
                &s_after_unref,
                &Event::Mark {
                    epoch: 0,
                    live: Vec::new(),
                }
            ),
            Some(Refusal::IncompleteMark)
        );
    }

    #[tokio::test]
    async fn compaction_preserves_class_and_restores_needed_tombstoned_pack() {
        let bucket = MemoryBucket::with_clock(10, 0);
        let nonces = Arc::new(CounterNonceSource::default());
        let Ok(store) = TypedStore::open(bucket.clone(), nonces.as_ref()).await else {
            panic!("open store");
        };
        let store_rec = StoreRecord { uuid: [0x99; 16] };
        let Ok(store_bytes) = store_rec.encode() else {
            panic!("encode store");
        };
        let _ = store
            .create(&StoreKey::Store, Bytes::from(store_bytes))
            .await;

        // One metadata pack holding 1 live commit + 1 live tree + 3 dead commits (60% dead >= 50%).
        let (cid, cbytes, tid, nbytes) = make_empty_commit("compact-live");
        let mut bodies = vec![
            PackBody {
                kind: Kind::Node,
                id: tid,
                codec: PackCodec::Raw,
                stored: nbytes,
            },
            PackBody {
                kind: Kind::Commit,
                id: cid,
                codec: PackCodec::Raw,
                stored: cbytes,
            },
        ];
        for i in 0..3u8 {
            let dead = vec![0xD0 + i; 24];
            bodies.push(PackBody {
                kind: Kind::Commit,
                id: object_id(Kind::Commit, &dead),
                codec: PackCodec::Raw,
                stored: dead,
            });
        }
        let old_pack_id = put_pack_and_index(&store, &Domain::Public, bodies, [0x31; 16]).await;

        // Also seed a tombstoned pack that STILL holds a live object referenced by a second ref.
        let (cid2, cbytes2, tid2, nbytes2) = make_empty_commit("restore-me");
        let tomb_pack_id = put_pack_and_index(
            &store,
            &Domain::Public,
            vec![
                PackBody {
                    kind: Kind::Node,
                    id: tid2,
                    codec: PackCodec::Raw,
                    stored: nbytes2,
                },
                PackBody {
                    kind: Kind::Commit,
                    id: cid2,
                    codec: PackCodec::Raw,
                    stored: cbytes2,
                },
            ],
            [0x32; 16],
        )
        .await;
        let Ok(tomb_bytes) = (Tombstone {
            epoch: 0,
            written: 20,
        })
        .encode() else {
            panic!("encode tomb");
        };
        let _ = store
            .create(
                &StoreKey::Tombstone {
                    domain: Domain::Public,
                    id: tomb_pack_id,
                    nonce: [0x32; 16],
                },
                Bytes::from(tomb_bytes),
            )
            .await;

        for (name, target) in [("heads/compact", cid), ("heads/restore", cid2)] {
            let Ok(rn) = RefName::parse(name) else {
                panic!("ref");
            };
            let Ok(rb) = encode_ref_record(&RefRecord {
                target: RefTarget::Commit(target),
                seq: 1,
                epoch: 0,
                retired: Vec::new(),
            }) else {
                panic!("encode ref");
            };
            let _ = store
                .create(
                    &StoreKey::Ref {
                        domain: Domain::Public,
                        name: rn,
                    },
                    Bytes::from(rb),
                )
                .await;
        }

        bucket.set_now(200);
        let clock = Arc::new(ManualClock::new(200, 200));
        let config = GcConfig {
            timing: test_timing(),
            compaction_dead_ratio_percent: 50,
            ..GcConfig::default()
        };
        let collector = Collector::new(store, clock, nonces, config);
        let Ok(report) = collector.run_cycle().await else {
            panic!("run cycle");
        };

        // `tomb_pack_id` had waited >= delay (20 + 50 <= 200) and was STILL needed -> restored!
        assert_eq!(report.packs_restored, 1);
        // `old_pack_id` was 60% dead -> compacted into a fresh metadata pack and then tombstoned!
        assert_eq!(report.packs_compacted, 1);
        assert_eq!(report.packs_tombstoned, 1);
        assert_eq!(report.packs_deleted, 0);

        // Old pack must now have a tombstone while compacted pack is live.
        let Ok(old_tomb) = collector
            .store()
            .head(&StoreKey::Tombstone {
                domain: Domain::Public,
                id: old_pack_id,
                nonce: [0x31; 16],
            })
            .await
        else {
            panic!("head old tomb");
        };
        assert!(old_tomb.is_some());
    }

    #[tokio::test]
    async fn active_lease_fencing_fails_closed_at_boottime_deadline() {
        let clock = ManualClock::new(500, 1_000);
        let active = ActiveLease {
            store_record: StoreRecord { uuid: [0x11; 16] },
            lease: Lease {
                store: [0x11; 16],
                holder: "gc".to_owned(),
                epoch: 1,
                expiry: 1_300,
            },
            etag: "0".to_owned(),
            fencing_deadline_boottime: 770,
            store_now: 1_000,
        };
        assert!(active.ensure_fenced(&clock).is_ok());
        clock.set_boottime(770);
        assert!(matches!(
            active.ensure_fenced(&clock),
            Err(GcError::LeaseFencingExpired)
        ));
    }

    #[tokio::test]
    async fn cross_domain_private_ref_keeps_public_commit_node_manifest_and_chunks_alive() {
        use terrane_core::content::Manifest;
        use terrane_format::manifest::{encode_manifest, manifest_id};

        let bucket = MemoryBucket::with_clock(10, 0);
        let nonces = Arc::new(CounterNonceSource::default());
        let Ok(store) = TypedStore::open(bucket.clone(), nonces.as_ref()).await else {
            panic!("open store");
        };
        let Ok(store_bytes) = (StoreRecord { uuid: [0xA1; 16] }).encode() else {
            panic!("encode store");
        };
        let _ = store
            .create(&StoreKey::Store, Bytes::from(store_bytes))
            .await;

        // Build an inline chunk, a chunked-file chunk + manifest, a leaf node,
        // and a commit — and store ALL of them exclusively in `Domain::Public`!
        let inline_bytes = b"shared-public-inline-chunk".to_vec();
        let inline_id = object_id(Kind::Chunk, &inline_bytes);

        let big_chunk_bytes = b"shared-public-manifest-chunk".to_vec();
        let big_chunk_id = object_id(Kind::Chunk, &big_chunk_bytes);
        let manifest = Manifest {
            size: big_chunk_bytes.len() as u64,
            chunks: vec![(big_chunk_id, big_chunk_bytes.len() as u64)],
        };
        let Ok(manifest_bytes) = encode_manifest(&manifest) else {
            panic!("encode manifest");
        };
        let Ok(mid) = manifest_id(&manifest) else {
            panic!("manifest_id");
        };

        let leaf = StoredNode::Leaf(vec![
            (
                b"inline.txt".to_vec(),
                StoredEntry::File {
                    executable: false,
                    size: inline_bytes.len() as u64,
                    content: ContentRef::Inline(inline_id),
                },
            ),
            (
                b"chunked.bin".to_vec(),
                StoredEntry::File {
                    executable: false,
                    size: big_chunk_bytes.len() as u64,
                    content: ContentRef::Chunked(mid),
                },
            ),
        ]);
        let Ok(node_bytes) = encode_node(&leaf) else {
            panic!("encode node");
        };
        let Ok(tree_id) = node_id(&leaf) else {
            panic!("node_id");
        };

        let commit = Commit {
            tree: tree_id,
            parents: Vec::new(),
            author: "tester".to_owned(),
            time: 10,
            message: "public-base".to_owned(),
            token: Digest::ZERO,
            signer: vec![0x11; 32],
            signature: vec![0x22; 64],
        };
        let Ok(commit_bytes) = encode_commit(&commit) else {
            panic!("encode commit");
        };
        let Ok(cid) = commit_id(&commit) else {
            panic!("commit_id");
        };

        // Upload separate Public data pack (chunks) and Public metadata pack (manifest+node+commit).
        let pub_data_pack = put_pack_and_index(
            &store,
            &Domain::Public,
            vec![
                PackBody {
                    kind: Kind::Chunk,
                    id: inline_id,
                    codec: PackCodec::Raw,
                    stored: inline_bytes,
                },
                PackBody {
                    kind: Kind::Chunk,
                    id: big_chunk_id,
                    codec: PackCodec::Raw,
                    stored: big_chunk_bytes,
                },
            ],
            [0x51; 16],
        )
        .await;
        let pub_meta_pack = put_pack_and_index(
            &store,
            &Domain::Public,
            vec![
                PackBody {
                    kind: Kind::Manifest,
                    id: mid,
                    codec: PackCodec::Raw,
                    stored: manifest_bytes,
                },
                PackBody {
                    kind: Kind::Node,
                    id: tree_id,
                    codec: PackCodec::Raw,
                    stored: node_bytes,
                },
                PackBody {
                    kind: Kind::Commit,
                    id: cid,
                    codec: PackCodec::Raw,
                    stored: commit_bytes,
                },
            ],
            [0x52; 16],
        )
        .await;

        // ZERO refs in `Domain::Public`; ONLY `private/team` points at `cid`!
        let Ok(ref_name) = RefName::parse("heads/team-branch") else {
            panic!("ref");
        };
        let Ok(ref_bytes) = encode_ref_record(&RefRecord {
            target: RefTarget::Commit(cid),
            seq: 1,
            epoch: 0,
            retired: Vec::new(),
        }) else {
            panic!("encode ref");
        };
        let _ = store
            .create(
                &StoreKey::Ref {
                    domain: Domain::Private(b"team".to_vec()),
                    name: ref_name,
                },
                Bytes::from(ref_bytes),
            )
            .await;

        // Advance well past `grace` and run TWO full GC cycles (past `delay` too).
        bucket.set_now(300);
        let clock = Arc::new(ManualClock::new(300, 300));
        let config = GcConfig {
            timing: test_timing(),
            lease_term_secs: 60,
            safety_margin_secs: 10,
            ..GcConfig::default()
        };
        let collector = Collector::new(store, clock.clone(), nonces, config);

        let Ok(r1) = collector.run_cycle().await else {
            panic!("cycle 1");
        };
        assert_eq!(r1.packs_tombstoned, 0);
        assert_eq!(r1.packs_deleted, 0);

        bucket.set_now(500);
        clock.set_boottime(500);
        clock.set_realtime(500);
        let Ok(r2) = collector.run_cycle().await else {
            panic!("cycle 2");
        };
        assert_eq!(r2.packs_tombstoned, 0);
        assert_eq!(r2.packs_deleted, 0);

        // Both Public packs MUST still exist and have NO tombstones!
        for (pid, nonce) in [(pub_data_pack, [0x51; 16]), (pub_meta_pack, [0x52; 16])] {
            assert!(
                collector
                    .store()
                    .head(&StoreKey::Pack {
                        domain: Domain::Public,
                        id: pid,
                        nonce,
                    })
                    .await
                    .ok()
                    .flatten()
                    .is_some()
            );
            assert!(
                collector
                    .store()
                    .head(&StoreKey::Tombstone {
                        domain: Domain::Public,
                        id: pid,
                        nonce,
                    })
                    .await
                    .ok()
                    .flatten()
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn same_holder_cannot_steal_active_lease_and_store_uuid_change_fences_renewal() {
        let bucket = MemoryBucket::with_clock(100, 0);
        let nonces = Arc::new(CounterNonceSource::default());
        let Ok(store1) = TypedStore::open(bucket.clone(), nonces.as_ref()).await else {
            panic!("open store 1");
        };
        let Ok(store2) = TypedStore::open(bucket.clone(), nonces.as_ref()).await else {
            panic!("open store 2");
        };

        let Ok(store_bytes) = (StoreRecord { uuid: [0xB1; 16] }).encode() else {
            panic!("encode store");
        };
        let _ = store1
            .create(&StoreKey::Store, Bytes::from(store_bytes))
            .await;

        let clock = Arc::new(ManualClock::new(100, 100));
        let config = GcConfig {
            holder: "identical-holder".to_owned(),
            timing: test_timing(),
            lease_term_secs: 60,
            safety_margin_secs: 10,
            ..GcConfig::default()
        };

        let c1 = Collector::new(
            store1,
            Arc::clone(&clock) as Arc<dyn Clock>,
            Arc::clone(&nonces) as Arc<dyn NonceSource>,
            config.clone(),
        );
        let c2 = Collector::new(store2, Arc::clone(&clock) as Arc<dyn Clock>, nonces, config);

        let Ok(mut lease1) = c1.acquire_lease().await else {
            panic!("c1 acquire lease");
        };
        assert_eq!(lease1.lease.epoch, 1);

        // Second collector with the EXACT SAME holder string MUST be refused
        // while lease1 is unexpired!
        let steal_attempt = c2.acquire_lease().await;
        assert!(matches!(
            steal_attempt,
            Err(GcError::LeaseHeldByOther { ref holder, expiry: 160 }) if holder == "identical-holder"
        ));

        // Simulate bucket restore replacing `STORE` UUID before c1 renews:
        // renewal MUST fail with `LeaseLost` (`restore_refuses_old`).
        let _ = bucket.delete("STORE").await;
        let Ok(new_store_bytes) = (StoreRecord { uuid: [0xB2; 16] }).encode() else {
            panic!("encode new store");
        };
        let _ = bucket.create("STORE", Bytes::from(new_store_bytes)).await;

        // Advance into the renewal window (remaining <= safety_margin_secs) but
        // before fencing_deadline_boottime (150).
        clock.set_boottime(145);
        bucket.set_now(145);
        assert!(matches!(
            c1.ensure_or_renew_lease(&mut lease1).await,
            Err(GcError::LeaseLost)
        ));
    }

    #[tokio::test]
    async fn compaction_aborts_corrupted_pack_instead_of_laundering_bad_bytes() {
        let bucket = MemoryBucket::with_clock(10, 0);
        let nonces = Arc::new(CounterNonceSource::default());
        let Ok(store) = TypedStore::open(bucket.clone(), nonces.as_ref()).await else {
            panic!("open store");
        };
        let Ok(store_bytes) = (StoreRecord { uuid: [0xC1; 16] }).encode() else {
            panic!("encode store");
        };
        let _ = store
            .create(&StoreKey::Store, Bytes::from(store_bytes))
            .await;

        // Build a commit referencing one live chunk.
        let live_chunk = b"authentic-live-chunk-payload".to_vec();
        let live_chunk_id = object_id(Kind::Chunk, &live_chunk);
        let leaf = StoredNode::Leaf(vec![(
            b"data.bin".to_vec(),
            StoredEntry::File {
                executable: false,
                size: live_chunk.len() as u64,
                content: ContentRef::Inline(live_chunk_id),
            },
        )]);
        let Ok(node_bytes) = encode_node(&leaf) else {
            panic!("encode node");
        };
        let Ok(tree_id) = node_id(&leaf) else {
            panic!("node_id");
        };
        let commit = Commit {
            tree: tree_id,
            parents: Vec::new(),
            author: "tester".to_owned(),
            time: 10,
            message: "corrupt-compact-test".to_owned(),
            token: Digest::ZERO,
            signer: vec![0x11; 32],
            signature: vec![0x22; 64],
        };
        let Ok(commit_bytes) = encode_commit(&commit) else {
            panic!("encode commit");
        };
        let Ok(cid) = commit_id(&commit) else {
            panic!("commit_id");
        };
        let _meta_pack = put_pack_and_index(
            &store,
            &Domain::Public,
            vec![
                PackBody {
                    kind: Kind::Node,
                    id: tree_id,
                    codec: PackCodec::Raw,
                    stored: node_bytes,
                },
                PackBody {
                    kind: Kind::Commit,
                    id: cid,
                    codec: PackCodec::Raw,
                    stored: commit_bytes,
                },
            ],
            [0x61; 16],
        )
        .await;

        // Build a data pack with 1 live chunk + 3 dead chunks (75% dead), then
        // tamper with the live chunk's payload bytes directly inside the stored `.pack`!
        let mut builder = PackBuilder::new();
        let _ = builder.add(PackBody {
            kind: Kind::Chunk,
            id: live_chunk_id,
            codec: PackCodec::Raw,
            stored: live_chunk,
        });
        for i in 0..3u8 {
            let dead = vec![0xE0 + i; 28];
            let _ = builder.add(PackBody {
                kind: Kind::Chunk,
                id: object_id(Kind::Chunk, &dead),
                codec: PackCodec::Raw,
                stored: dead,
            });
        }
        let Ok(mut pack_bytes) = builder.close() else {
            panic!("close pack");
        };
        let Ok(idx) = index_of(&pack_bytes) else {
            panic!("index_of");
        };
        let Ok(idx_bytes) = encode_index(&idx) else {
            panic!("encode_index");
        };
        // Corrupt the live chunk's payload bytes in place (keeping valid framing!).
        let Some(live_row) = idx.rows.iter().find(|r| r.id == live_chunk_id) else {
            panic!("live row");
        };
        let payload_offset = usize::try_from(live_row.offset).unwrap_or(0) + 38;
        pack_bytes[payload_offset] ^= 0xFF;

        let corrupted_pack_id = object_id(Kind::Pack, &pack_bytes);
        let _ = store
            .create(
                &StoreKey::Pack {
                    domain: Domain::Public,
                    id: corrupted_pack_id,
                    nonce: [0x62; 16],
                },
                Bytes::from(pack_bytes),
            )
            .await;
        let _ = store
            .create(
                &StoreKey::Index {
                    domain: Domain::Public,
                    id: corrupted_pack_id,
                    nonce: [0x62; 16],
                },
                Bytes::from(idx_bytes),
            )
            .await;

        let Ok(ref_name) = RefName::parse("heads/main") else {
            panic!("ref");
        };
        let Ok(ref_bytes) = encode_ref_record(&RefRecord {
            target: RefTarget::Commit(cid),
            seq: 1,
            epoch: 0,
            retired: Vec::new(),
        }) else {
            panic!("encode ref");
        };
        let _ = store
            .create(
                &StoreKey::Ref {
                    domain: Domain::Public,
                    name: ref_name,
                },
                Bytes::from(ref_bytes),
            )
            .await;

        bucket.set_now(250);
        let clock = Arc::new(ManualClock::new(250, 250));
        let config = GcConfig {
            timing: test_timing(),
            compaction_dead_ratio_percent: 50,
            ..GcConfig::default()
        };
        let collector = Collector::new(store, clock, nonces, config);
        let Ok(report) = collector.run_cycle().await else {
            panic!("run cycle");
        };
        // Corrupted pack MUST NOT be compacted or tombstoned!
        assert_eq!(report.packs_compacted, 0);
        assert_eq!(report.packs_tombstoned, 0);
    }

    #[tokio::test]
    async fn tolerates_corrupt_tombstone_and_corrupt_idx_and_reclaims_unpaired_pack_and_idx() {
        let bucket = MemoryBucket::with_clock(10, 0);
        let nonces = Arc::new(CounterNonceSource::default());
        let Ok(store) = TypedStore::open(bucket.clone(), nonces.as_ref()).await else {
            panic!("open store");
        };
        let Ok(store_bytes) = (StoreRecord { uuid: [0xD1; 16] }).encode() else {
            panic!("encode store");
        };
        let _ = store
            .create(&StoreKey::Store, Bytes::from(store_bytes))
            .await;

        // 1. Dead pack with MALFORMED tombstone CBOR written at t=10.
        let dead_bytes = b"dead-with-corrupt-tombstone".to_vec();
        let dead_id = object_id(Kind::Chunk, &dead_bytes);
        let dead_pack_id = put_pack_and_index(
            &store,
            &Domain::Public,
            vec![PackBody {
                kind: Kind::Chunk,
                id: dead_id,
                codec: PackCodec::Raw,
                stored: dead_bytes,
            }],
            [0x71; 16],
        )
        .await;
        let _ = store
            .create(
                &StoreKey::Tombstone {
                    domain: Domain::Public,
                    id: dead_pack_id,
                    nonce: [0x71; 16],
                },
                Bytes::from_static(b"not-valid-cbor-tombstone!!!"),
            )
            .await;

        // 2. Pack with a CORRUPTED `.idx` file — MUST NOT brick GC!
        let bad_idx_id = Digest::new([0x72; 32]);
        let _ = store
            .create(
                &StoreKey::Pack {
                    domain: Domain::Public,
                    id: bad_idx_id,
                    nonce: [0x72; 16],
                },
                Bytes::from_static(b"opaque-pack"),
            )
            .await;
        let _ = store
            .create(
                &StoreKey::Index {
                    domain: Domain::Public,
                    id: bad_idx_id,
                    nonce: [0x72; 16],
                },
                Bytes::from_static(b"corrupted-idx-bytes"),
            )
            .await;

        // 3. Unpaired orphan `.pack` (no `.idx`) and unpaired orphan `.idx` (no `.pack`) at t=10.
        let orphan_pack_id = Digest::new([0x73; 32]);
        let _ = store
            .create(
                &StoreKey::Pack {
                    domain: Domain::Public,
                    id: orphan_pack_id,
                    nonce: [0x73; 16],
                },
                Bytes::from_static(b"orphan-pack-without-idx"),
            )
            .await;
        let orphan_idx_id = Digest::new([0x74; 32]);
        let _ = store
            .create(
                &StoreKey::Index {
                    domain: Domain::Public,
                    id: orphan_idx_id,
                    nonce: [0x74; 16],
                },
                Bytes::from_static(b"orphan-idx-without-pack"),
            )
            .await;

        // Advance past grace (100) and delay (50).
        bucket.set_now(200);
        let clock = Arc::new(ManualClock::new(200, 200));
        let config = GcConfig {
            timing: test_timing(),
            lease_term_secs: 60,
            safety_margin_secs: 10,
            ..GcConfig::default()
        };
        let collector = Collector::new(store, clock.clone(), nonces, config);

        // Cycle 1: corrupt tombstone still counts via modified=10 (10+50 <= 200) -> deleted!
        // Orphan `.idx` deleted immediately; orphan `.pack` tombstoned!
        let Ok(r1) = collector.run_cycle().await else {
            panic!("cycle 1");
        };
        assert_eq!(r1.packs_deleted, 1);
        assert_eq!(r1.orphan_files_reclaimed, 2);
        assert!(
            collector
                .store()
                .head(&StoreKey::Index {
                    domain: Domain::Public,
                    id: orphan_idx_id,
                    nonce: [0x74; 16],
                })
                .await
                .ok()
                .flatten()
                .is_none()
        );
        assert!(
            collector
                .store()
                .head(&StoreKey::Tombstone {
                    domain: Domain::Public,
                    id: orphan_pack_id,
                    nonce: [0x73; 16],
                })
                .await
                .ok()
                .flatten()
                .is_some()
        );

        // Cycle 2: orphan tombstone sweeps the unpaired `.pack` and its tombstone!
        bucket.set_now(300);
        clock.set_boottime(300);
        clock.set_realtime(300);
        let Ok(r2) = collector.run_cycle().await else {
            panic!("cycle 2");
        };
        assert_eq!(r2.orphan_tombstones_swept, 1);
        assert!(
            collector
                .store()
                .head(&StoreKey::Pack {
                    domain: Domain::Public,
                    id: orphan_pack_id,
                    nonce: [0x73; 16],
                })
                .await
                .ok()
                .flatten()
                .is_none()
        );
    }

    #[test]
    fn bounded_pack_cache_evicts_oldest_and_respects_byte_cap() {
        let mut cache = BoundedPackCache::new(10);
        let mk_id = |b: u8| PackIdentity {
            domain: Domain::Public,
            id: Digest::new([b; 32]),
            nonce: [b; 16],
        };
        let p1 = mk_id(1);
        let p2 = mk_id(2);
        let p3 = mk_id(3);
        let p4 = mk_id(4);

        cache.insert(p1.clone(), Bytes::from_static(b"12345"));
        cache.insert(p2.clone(), Bytes::from_static(b"67890"));
        assert_eq!(cache.total_bytes, 10);
        assert!(cache.get(&p1).is_some());
        assert!(cache.get(&p2).is_some());

        // Inserting 4 more bytes must evict p1 (oldest).
        cache.insert(p3.clone(), Bytes::from_static(b"abcd"));
        assert!(cache.total_bytes <= 10);
        assert!(cache.get(&p1).is_none());
        assert!(cache.get(&p2).is_some());
        assert!(cache.get(&p3).is_some());

        // Oversized single pack (> max_bytes) is skipped without wiping existing entries.
        cache.insert(p4.clone(), Bytes::from_static(b"0123456789X"));
        assert!(cache.get(&p4).is_none());
        assert!(cache.get(&p2).is_some());
        assert!(cache.get(&p3).is_some());
        assert_eq!(cache.total_bytes, 9);
    }
}
