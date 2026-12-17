//! Core host cache daemon coordinating verified chunks, durable leases,
//! single-flight coalescing, S3-FIFO eviction, and sealed-file handover.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Seek as _, SeekFrom, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use aos_linux_fsverity::measure_verity;
use async_trait::async_trait;
use bytes::Bytes;
use rustix::fs::{AtFlags, CWD, Mode, OFlags, fstat, openat, renameat, unlinkat};
use rustix::time::{ClockId, clock_gettime};
use terrane_cbor::{CborValue, decode as cbor_decode, encode as cbor_encode};
use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::chunker::ChunkerProfile;
use terrane_core::ident::{FILE_DOMAIN, hex_encode, object_id};
use terrane_format::manifest::decode_manifest;
use terrane_host_ipc::IpcErrorCode;
use terrane_host_model::cache::{Lease, Ledger, Quarantined};
use terrane_host_model::seal::Dir;
use terrane_host_model::system::{DEFAULT_BLOCK_SIZE, block_aligned, sealed_disk_charge};
use terrane_tiers::{HomeStore, TieredReader};

use crate::chunk_store::{ChunkReadOutcome, ChunkStore};
use crate::error::CacheDaemonError;
use crate::evict::IndexedQueues;
use crate::lease_store::{LeaseJournalOp, LeaseStore, OwnedLease};
use crate::sealer_client::SealerClient;
use crate::singleflight::SingleFlight;

/// Maximum byte count permitted in a single `ReadRange` request (512 KiB).
pub const MAX_READ_RANGE_LEN: u64 = 512 * 1024;

/// Maximum duration permitted for a single `AcquireLease` request (24 hours).
pub const MAX_LEASE_TTL_SECS: u64 = 86_400;

/// Maximum number of content keys permitted in a single `AcquireLease` or
/// `ExtendLease` RPC (bounded by `MAX_IPC_FRAME`).
pub const MAX_LEASE_KEYS: usize = 65_536;

/// Maximum total deduplicated content keys pinned by a single lease across
/// paginated `AcquireLease` + `ExtendLease` calls.
pub const MAX_LEASE_TOTAL_KEYS: usize = 1_048_576;

/// Maximum number of simultaneously active (live or in-grace) leases.
pub const MAX_ACTIVE_LEASES: usize = 4_096;

/// Bounded concurrency for parallel upstream/local chunk fetches in
/// `read_range` and `seal_from_content_ref`.
const CHUNK_FETCH_CONCURRENCY: usize = 8;

/// Polls up to `limit` fallible futures concurrently and returns their outputs
/// in exact input order, cancelling remaining in-flight futures on first error.
async fn run_bounded<T, E, F>(futures: Vec<F>, limit: usize) -> Result<Vec<T>, E>
where
    F: std::future::Future<Output = Result<T, E>>,
{
    let cap = limit.max(1);
    let total = futures.len();
    let mut pending: Vec<(usize, std::pin::Pin<Box<F>>)> = futures
        .into_iter()
        .enumerate()
        .map(|(idx, f)| (idx, Box::pin(f)))
        .collect();
    pending.reverse();

    let mut in_flight: Vec<(usize, std::pin::Pin<Box<F>>)> = Vec::with_capacity(cap.min(total));
    let mut results: Vec<Option<T>> = (0..total).map(|_| None).collect();

    while !pending.is_empty() || !in_flight.is_empty() {
        while in_flight.len() < cap {
            if let Some(next) = pending.pop() {
                in_flight.push(next);
            } else {
                break;
            }
        }
        let completed = std::future::poll_fn(|cx| {
            for i in 0..in_flight.len() {
                if let std::task::Poll::Ready(res) = in_flight[i].1.as_mut().poll(cx) {
                    let (idx, _) = in_flight.swap_remove(i);
                    return std::task::Poll::Ready((idx, res));
                }
            }
            std::task::Poll::Pending
        })
        .await;
        match completed {
            (idx, Ok(val)) => results[idx] = Some(val),
            (_, Err(err)) => return Err(err),
        }
    }

    let mut out = Vec::with_capacity(total);
    out.extend(results.into_iter().flatten());
    Ok(out)
}

/// Explicit monotonic clock abstraction (zero `Instant::now` / `SystemTime::now`).
pub trait HostClock: Send + Sync {
    /// Returns the current monotonic timestamp in whole seconds.
    fn now_secs(&self) -> u64;
}

/// Production [`HostClock`] reading Linux `CLOCK_BOOTTIME`.
#[derive(Debug, Default, Clone, Copy)]
pub struct BoottimeClock;

impl BoottimeClock {
    /// Creates a new [`BoottimeClock`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl HostClock for BoottimeClock {
    fn now_secs(&self) -> u64 {
        let ts = clock_gettime(ClockId::Boottime);
        u64::try_from(ts.tv_sec).unwrap_or(0)
    }
}

/// Deterministic controllable [`HostClock`] for unit and integration tests.
#[derive(Debug)]
pub struct ManualHostClock {
    now: AtomicU64,
}

impl ManualHostClock {
    /// Creates a manual clock initialized to `start_secs`.
    #[must_use]
    pub const fn new(start_secs: u64) -> Self {
        Self {
            now: AtomicU64::new(start_secs),
        }
    }

    /// Advances the clock by `delta_secs`.
    pub fn advance(&self, delta_secs: u64) {
        self.now.fetch_add(delta_secs, Ordering::SeqCst);
    }
}

impl HostClock for ManualHostClock {
    fn now_secs(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }
}

/// Upstream verified blob source consulted on local chunk-store misses.
#[async_trait]
pub trait UpstreamFetcher: Send + Sync {
    /// Fetches verified bytes for `(kind, id)` from upstream cache tiers / home store.
    async fn fetch_blob(&self, kind: Kind, id: &Digest) -> Result<Option<Bytes>, CacheDaemonError>;
}

/// Production [`UpstreamFetcher`] adapter backed by [`TieredReader`].
pub struct TieredUpstreamFetcher<H: HomeStore> {
    reader: TieredReader<H>,
}

impl<H: HomeStore> TieredUpstreamFetcher<H> {
    /// Wraps a [`TieredReader`] as an [`UpstreamFetcher`].
    #[must_use]
    pub const fn new(reader: TieredReader<H>) -> Self {
        Self { reader }
    }
}

#[async_trait]
impl<H: HomeStore + 'static> UpstreamFetcher for TieredUpstreamFetcher<H> {
    async fn fetch_blob(&self, kind: Kind, id: &Digest) -> Result<Option<Bytes>, CacheDaemonError> {
        Ok(self.reader.get(kind, id).await?)
    }
}

/// Configuration parameters for [`HostCacheDaemon`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCacheConfig {
    /// Domain host-cache root directory.
    pub root: PathBuf,
    /// Quota byte ceiling matching the project quota (`QuotaSetup.cacheLimit`).
    pub limit_bytes: u64,
    /// Grace period in seconds after explicit lease release.
    pub grace_secs: u64,
    /// Minimum/base number of queue heads examined per S3-FIFO eviction pass.
    pub scan_limit: usize,
    /// When `true` (default), scales the effective eviction scan budget up to
    /// `max(scan_limit, 4 * queue_len)` so caches with more than `scan_limit`
    /// accessed or pinned entries never wedge at `QuotaExceeded`.
    pub scale_scan_limit_with_queue: bool,
    /// Filesystem block size in bytes (typically 4096).
    pub block_size: u64,
}

impl HostCacheConfig {
    /// Creates a configuration with standard defaults (`block_size = 4096`,
    /// `scan_limit = 256`, `scale_scan_limit_with_queue = true`).
    #[must_use]
    pub fn new(root: PathBuf, limit_bytes: u64, grace_secs: u64) -> Self {
        Self {
            root,
            limit_bytes,
            grace_secs,
            scan_limit: 256,
            scale_scan_limit_with_queue: true,
            block_size: DEFAULT_BLOCK_SIZE,
        }
    }
}

/// Metadata for a sealed whole file managed by [`HostCacheDaemon`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealedInfo {
    /// Content identifier (`Ident.fileId`).
    pub file_id: Digest,
    /// Logical byte length.
    pub size: u64,
    /// On-disk allocated byte charge.
    pub allocated_bytes: u64,
    /// Kernel fs-verity SHA-256 digest (if measured on seal).
    pub verity_sha256: Option<[u8; 32]>,
}

/// Point-in-time accounting snapshot for observability and testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheStats {
    /// Bytes charged to resident entries plus quarantined objects.
    pub resident: u64,
    /// Bytes reserved for in-flight writes.
    pub reserved: u64,
    /// Bytes in the first phase of delete.
    pub pending: u64,
    /// Bytes of unlinked files still kept alive by open reader handles.
    pub draining: u64,
    /// Number of currently tracked open reader handles.
    pub open_handles: usize,
    /// Number of quarantined objects currently retained on disk.
    pub quarantined_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResidentKind {
    Chunk,
    Sealed,
}

#[derive(Debug, Clone)]
struct ResidentEntry {
    kind: ResidentKind,
    size: u64,
    pending: bool,
}

#[derive(Debug, Clone)]
struct OpenHandle {
    conn_id: u64,
    file_id: Digest,
    inode: u64,
}

#[derive(Debug)]
struct DaemonState {
    ledger: Ledger,
    entries: BTreeMap<Digest, ResidentEntry>,
    quarantined: Vec<Quarantined<Digest>>,
    next_quarantine: u64,
    reservations: BTreeMap<u64, u64>,
    next_reservation: u64,
    leases: BTreeMap<u64, Lease<Digest>>,
    lease_owners: BTreeMap<u64, u32>,
    /// Secondary refcount index of active leases referencing each digest for
    /// `O(log K)` eviction pinning checks.
    lease_pin_counts: BTreeMap<Digest, usize>,
    /// Per-digest map of `lease_id -> expiry` supporting `O(log K)` exact
    /// `now < expiry` pin and live-lease checks without scanning all leases.
    lease_key_expiries: BTreeMap<Digest, BTreeMap<u64, u64>>,
    next_lease: u64,
    queues: IndexedQueues<Digest>,
    sealed_meta: BTreeMap<Digest, SealedInfo>,
    /// Maps each resident sealed `file_id` to the chunk digests it covers.
    covered_by: BTreeMap<Digest, Vec<Digest>>,
    /// Reverse refcount index `chunk_id -> number of resident sealed files covering it`
    /// for fast covered-chunk preference checks during eviction.
    covered_chunk_counts: BTreeMap<Digest, usize>,
    handles: BTreeMap<u64, OpenHandle>,
    /// Secondary refcount index `file_id -> open handle count` for fast pin checks.
    handle_file_counts: BTreeMap<Digest, usize>,
    /// Secondary refcount index `inode -> open handle count` for fast draining cleanup.
    handle_inode_counts: BTreeMap<u64, usize>,
    next_handle: u64,
    conn_handles: BTreeMap<u64, BTreeSet<u64>>,
    /// Unlinked inodes still open: `inode -> charged_bytes`.
    draining: BTreeMap<u64, u64>,
    /// Incrementally maintained sum of `draining.values()`.
    draining_total: u64,
    /// Debounced last-access timestamp (60-second buckets) per digest for LRU telemetry.
    last_access: BTreeMap<Digest, u64>,
    /// Adaptive filesystem non-data overhead watermark (e.g., ext4 `00..ff`
    /// bucket directory blocks, extent trees, and `state/` lease journal)
    /// learned reactively if kernel `prjquota` returns `EDQUOT` before the
    /// logical ledger hits `limit_bytes`.
    fs_overhead_bytes: u64,
}

/// Access-timestamp debounce granularity in seconds (one write per 60s bucket per digest).
const ACCESS_BUCKET_SECS: u64 = 60;

/// File name under `state/` storing persisted `covered_by` sealed->chunk mappings.
const COVERED_STATE_FILE_NAME: &str = "covered";

/// Maximum retry iterations in `reserve_with_eviction` when concurrent writers
/// consume freshly evicted quota before a reservation is recorded.
const MAX_RESERVE_RETRIES: usize = 8;

/// Maximum emergency S3-FIFO eviction retries when a filesystem write hits
/// kernel `EDQUOT` due to filesystem directory/extent/journal overhead.
const MAX_EDQUOT_RETRIES: usize = 4;

/// Minimum byte target evicted on a reactive kernel `EDQUOT` recovery pass.
const MIN_EDQUOT_EVICT_BYTES: u64 = 1024 * 1024;

/// Extra safety cushion added to `fs_overhead_bytes` after a kernel `EDQUOT`
/// so subsequent writes and `state/leases.journal` appends always have free
/// kernel project-quota headroom even if a new lease pins all resident files.
const EDQUOT_OVERHEAD_CUSHION_BYTES: u64 = 1024 * 1024;

/// Returns whether `err` represents a kernel project-quota exhaustion (`EDQUOT`).
fn is_edquot_error(err: &CacheDaemonError) -> bool {
    match err {
        CacheDaemonError::Io { source, .. } => {
            source.raw_os_error() == Some(rustix::io::Errno::DQUOT.raw_os_error())
        }
        CacheDaemonError::SealerRejected { code, message } => {
            *code == IpcErrorCode::QuotaExceeded
                || message.contains("Disk quota exceeded")
                || message.contains("os error 122")
        }
        _ => false,
    }
}

impl DaemonState {
    fn new(limit_bytes: u64) -> Self {
        Self {
            ledger: Ledger::default(),
            entries: BTreeMap::new(),
            quarantined: Vec::new(),
            next_quarantine: 0,
            reservations: BTreeMap::new(),
            next_reservation: 1,
            leases: BTreeMap::new(),
            lease_owners: BTreeMap::new(),
            lease_pin_counts: BTreeMap::new(),
            lease_key_expiries: BTreeMap::new(),
            next_lease: 1,
            queues: IndexedQueues::empty(limit_bytes),
            sealed_meta: BTreeMap::new(),
            covered_by: BTreeMap::new(),
            covered_chunk_counts: BTreeMap::new(),
            handles: BTreeMap::new(),
            handle_file_counts: BTreeMap::new(),
            handle_inode_counts: BTreeMap::new(),
            next_handle: 1,
            conn_handles: BTreeMap::new(),
            draining: BTreeMap::new(),
            draining_total: 0,
            last_access: BTreeMap::new(),
            fs_overhead_bytes: 0,
        }
    }

    /// Records a debounced access timestamp for `key`, returning `true` when
    /// `key` advanced to a newer 60-second bucket.
    fn record_access(&mut self, key: Digest, now: u64) -> bool {
        let bucket = now - (now % ACCESS_BUCKET_SECS);
        match self.last_access.get(&key).copied() {
            Some(prev) if prev >= bucket => false,
            _ => {
                self.last_access.insert(key, bucket);
                true
            }
        }
    }

    fn draining_bytes(&self) -> u64 {
        self.draining_total
    }

    fn total_charge(&self) -> u64 {
        self.ledger.total().saturating_add(self.draining_total)
    }

    fn insert_resident_entry(&mut self, key: Digest, kind: ResidentKind, size: u64) -> bool {
        if self.entries.contains_key(&key) {
            return false;
        }
        self.entries.insert(
            key,
            ResidentEntry {
                kind,
                size,
                pending: false,
            },
        );
        self.queues.insert_in_place(key, size);
        self.ledger.resident = self.ledger.resident.saturating_add(size);
        true
    }

    fn remove_entry(&mut self, key: &Digest) -> Option<ResidentEntry> {
        let removed = self.entries.remove(key)?;
        if removed.pending {
            self.ledger.pending = self.ledger.pending.saturating_sub(removed.size);
        } else {
            self.ledger.resident = self.ledger.resident.saturating_sub(removed.size);
        }
        self.last_access.remove(key);
        Some(removed)
    }

    fn mark_entry_pending(&mut self, key: &Digest) -> Option<(ResidentKind, u64)> {
        let entry = self.entries.get_mut(key)?;
        if entry.pending {
            return None;
        }
        entry.pending = true;
        self.ledger.resident = self.ledger.resident.saturating_sub(entry.size);
        self.ledger.pending = self.ledger.pending.saturating_add(entry.size);
        Some((entry.kind, entry.size))
    }

    fn restore_pending_entry(&mut self, key: Digest, size: u64) {
        if let Some(entry) = self.entries.get_mut(&key)
            && entry.pending
        {
            entry.pending = false;
            self.ledger.pending = self.ledger.pending.saturating_sub(entry.size);
            self.ledger.resident = self.ledger.resident.saturating_add(entry.size);
            self.queues.insert_in_place(key, size);
        }
    }

    fn add_quarantined(&mut self, q: Quarantined<Digest>) {
        self.ledger.resident = self.ledger.resident.saturating_add(q.size);
        self.quarantined.push(q);
    }

    fn remove_quarantined(&mut self, quarantine_id: u64) {
        let mut removed_bytes = 0u64;
        self.quarantined.retain(|q| {
            if q.id == quarantine_id {
                removed_bytes = removed_bytes.saturating_add(q.size);
                false
            } else {
                true
            }
        });
        self.ledger.resident = self.ledger.resident.saturating_sub(removed_bytes);
    }

    fn add_reservation(&mut self, amount: u64) -> u64 {
        let rid = self.next_reservation;
        self.next_reservation = rid.saturating_add(1);
        self.reservations.insert(rid, amount);
        self.ledger.reserved = self.ledger.reserved.saturating_add(amount);
        rid
    }

    fn remove_reservation(&mut self, res_id: u64) {
        if let Some(amount) = self.reservations.remove(&res_id) {
            self.ledger.reserved = self.ledger.reserved.saturating_sub(amount);
        }
    }

    fn insert_draining(&mut self, inode: u64, charge: u64) {
        if let Some(prev) = self.draining.insert(inode, charge) {
            self.draining_total = self.draining_total.saturating_sub(prev);
        }
        self.draining_total = self.draining_total.saturating_add(charge);
    }

    fn insert_draining_if_absent(&mut self, inode: u64, charge: u64) {
        if let std::collections::btree_map::Entry::Vacant(slot) = self.draining.entry(inode) {
            slot.insert(charge);
            self.draining_total = self.draining_total.saturating_add(charge);
        }
    }

    fn remove_draining(&mut self, inode: u64) {
        if let Some(prev) = self.draining.remove(&inode) {
            self.draining_total = self.draining_total.saturating_sub(prev);
        }
    }

    fn set_covered_by(&mut self, file_id: Digest, chunks: Vec<Digest>) {
        self.remove_covered_by(&file_id);
        let mut unique = BTreeSet::new();
        let mut deduped = Vec::with_capacity(chunks.len());
        for chunk in chunks {
            if unique.insert(chunk) {
                *self.covered_chunk_counts.entry(chunk).or_insert(0) += 1;
                deduped.push(chunk);
            }
        }
        if !deduped.is_empty() {
            self.covered_by.insert(file_id, deduped);
        }
    }

    fn remove_covered_by(&mut self, file_id: &Digest) -> bool {
        let Some(chunks) = self.covered_by.remove(file_id) else {
            return false;
        };
        for chunk in chunks {
            if let Some(count) = self.covered_chunk_counts.get_mut(&chunk) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.covered_chunk_counts.remove(&chunk);
                }
            }
        }
        true
    }

    fn track_handle(&mut self, conn_id: u64, file_id: Digest, inode: u64) -> u64 {
        let hid = self.next_handle;
        self.next_handle = hid.saturating_add(1);
        self.handles.insert(
            hid,
            OpenHandle {
                conn_id,
                file_id,
                inode,
            },
        );
        self.conn_handles.entry(conn_id).or_default().insert(hid);
        *self.handle_file_counts.entry(file_id).or_insert(0) += 1;
        *self.handle_inode_counts.entry(inode).or_insert(0) += 1;
        hid
    }

    fn untrack_handle(&mut self, handle_id: u64) -> Option<OpenHandle> {
        let h = self.handles.remove(&handle_id)?;
        if let Some(count) = self.handle_file_counts.get_mut(&h.file_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.handle_file_counts.remove(&h.file_id);
            }
        }
        let inode_now_zero = match self.handle_inode_counts.get_mut(&h.inode) {
            Some(count) => {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.handle_inode_counts.remove(&h.inode);
                    true
                } else {
                    false
                }
            }
            None => true,
        };
        if inode_now_zero {
            self.remove_draining(h.inode);
        }
        Some(h)
    }

    fn index_lease(&mut self, lease: &Lease<Digest>) {
        let mut seen = BTreeSet::new();
        for key in &lease.keys {
            if !seen.insert(*key) {
                continue;
            }
            *self.lease_pin_counts.entry(*key).or_insert(0) += 1;
            self.lease_key_expiries
                .entry(*key)
                .or_default()
                .insert(lease.id, lease.expiry);
        }
    }

    fn unindex_lease(&mut self, lease: &Lease<Digest>) {
        let mut seen = BTreeSet::new();
        for key in &lease.keys {
            if !seen.insert(*key) {
                continue;
            }
            if let Some(count) = self.lease_pin_counts.get_mut(key) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.lease_pin_counts.remove(key);
                }
            }
            if let Some(map) = self.lease_key_expiries.get_mut(key) {
                map.remove(&lease.id);
                if map.is_empty() {
                    self.lease_key_expiries.remove(key);
                }
            }
        }
    }

    fn update_lease_expiry(&mut self, lease_id: u64, keys: &[Digest], expiry: u64) {
        for key in keys {
            if let Some(map) = self.lease_key_expiries.get_mut(key) {
                map.insert(lease_id, expiry);
            }
        }
    }

    #[cfg(test)]
    fn is_lease_pinned(&self, now: u64, key: &Digest) -> bool {
        if self.lease_pin_counts.get(key).copied().unwrap_or(0) == 0 {
            return false;
        }
        self.lease_key_expiries
            .get(key)
            .is_some_and(|expiries| expiries.values().any(|&exp| now < exp))
    }

    fn lease_authorized_for_uid(&self, lease_id: u64, peer_uid: Option<u32>) -> bool {
        match (self.lease_owners.get(&lease_id).copied(), peer_uid) {
            (Some(owner), Some(caller)) => caller == owner || caller == 0,
            (None, Some(0)) => true,
            (None, Some(_)) => false,
            (_, None) => true,
        }
    }

    fn has_live_lease_for_uid(
        &self,
        now: u64,
        lease_id: u64,
        key: &Digest,
        peer_uid: Option<u32>,
    ) -> bool {
        if !self.lease_authorized_for_uid(lease_id, peer_uid) {
            return false;
        }
        let Some(lease) = self.leases.get(&lease_id) else {
            return false;
        };
        if !lease.live(now) {
            return false;
        }
        self.lease_key_expiries
            .get(key)
            .is_some_and(|expiries| expiries.get(&lease_id).is_some_and(|&exp| now < exp))
    }

    fn prune_expired_leases(&mut self, now: u64) {
        let expired_ids: Vec<u64> = self
            .leases
            .iter()
            .filter_map(|(&id, l)| (!l.pins(now)).then_some(id))
            .collect();
        for id in expired_ids {
            if let Some(lease) = self.leases.remove(&id) {
                self.unindex_lease(&lease);
            }
            self.lease_owners.remove(&id);
        }
    }

    fn leases_with_owners_snapshot(&self) -> Vec<OwnedLease> {
        self.leases
            .values()
            .cloned()
            .map(|lease| {
                let owner = self.lease_owners.get(&lease.id).copied();
                (lease, owner)
            })
            .collect()
    }

    #[cfg(test)]
    fn is_covered(&self, key: &Digest) -> bool {
        self.covered_chunk_counts.get(key).copied().unwrap_or(0) > 0
    }

    #[cfg(test)]
    fn recomputed_ledger_for_check(&self) -> Ledger {
        let mut resident = 0u64;
        let mut pending = 0u64;
        for entry in self.entries.values() {
            if entry.pending {
                pending = pending.saturating_add(entry.size);
            } else {
                resident = resident.saturating_add(entry.size);
            }
        }
        for q in &self.quarantined {
            resident = resident.saturating_add(q.size);
        }
        let reserved = self.reservations.values().copied().sum();
        Ledger {
            resident,
            reserved,
            pending,
        }
    }
}

/// Asynchronous host cache daemon (`terrane-cached`).
pub struct HostCacheDaemon {
    config: HostCacheConfig,
    chunk_store: Arc<ChunkStore>,
    lease_store: Arc<LeaseStore>,
    lease_persist_lock: tokio::sync::Mutex<()>,
    access_log_lock: Arc<Mutex<()>>,
    covered_persist_lock: Arc<Mutex<()>>,
    sealer: SealerClient,
    upstream: Arc<dyn UpstreamFetcher>,
    clock: Arc<dyn HostClock>,
    sealed_dir_fd: Arc<OwnedFd>,
    state_dir_fd: Arc<OwnedFd>,
    state: Mutex<DaemonState>,
    chunk_flight: SingleFlight<Digest, Vec<u8>, Arc<CacheDaemonError>>,
    seal_flight: SingleFlight<Digest, SealedInfo, Arc<CacheDaemonError>>,
    temp_seq: AtomicU64,
}

impl HostCacheDaemon {
    /// Opens a [`HostCacheDaemon`] over an initialized domain cache root.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::Io`] if required directories cannot be opened.
    pub fn open(
        config: HostCacheConfig,
        sealer: SealerClient,
        upstream: Arc<dyn UpstreamFetcher>,
        clock: Arc<dyn HostClock>,
    ) -> Result<Self, CacheDaemonError> {
        let chunk_store = Arc::new(ChunkStore::open(&config.root)?);
        let lease_store = Arc::new(LeaseStore::open(&config.root)?);

        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let root_fd = openat(CWD, &config.root, dir_flags, Mode::empty()).map_err(|errno| {
            CacheDaemonError::Io {
                operation: "open cache root",
                source: errno.into(),
            }
        })?;
        let sealed_dir_fd = openat(&root_fd, Dir::Sealed.name(), dir_flags, Mode::empty())
            .map_err(|errno| CacheDaemonError::Io {
                operation: "open sealed directory read-only",
                source: errno.into(),
            })?;
        let state_dir_fd =
            openat(&root_fd, Dir::State.name(), dir_flags, Mode::empty()).map_err(|errno| {
                CacheDaemonError::Io {
                    operation: "open state directory",
                    source: errno.into(),
                }
            })?;

        let limit = config.limit_bytes;
        Ok(Self {
            config,
            chunk_store,
            lease_store,
            lease_persist_lock: tokio::sync::Mutex::new(()),
            access_log_lock: Arc::new(Mutex::new(())),
            covered_persist_lock: Arc::new(Mutex::new(())),
            sealer,
            upstream,
            clock,
            sealed_dir_fd: Arc::new(sealed_dir_fd),
            state_dir_fd: Arc::new(state_dir_fd),
            state: Mutex::new(DaemonState::new(limit)),
            chunk_flight: SingleFlight::new(),
            seal_flight: SingleFlight::new(),
            temp_seq: AtomicU64::new(1),
        })
    }

    /// Runs coordinated startup recovery across `terrane-seal`, `chunks/`,
    /// `quarantine/`, durable `state/leases` (+ `state/leases.journal`), and
    /// persisted `state/covered` mappings.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError`] if sealer recovery, chunk scan, or lease
    /// loading fails.
    pub async fn startup_recover(&self, verify_full: bool) -> Result<(), CacheDaemonError> {
        let sealed_entries = self.sealer.sync_recover(verify_full).await?;
        let chunk_store = Arc::clone(&self.chunk_store);
        let lease_store = Arc::clone(&self.lease_store);
        let state_dir = Arc::clone(&self.state_dir_fd);

        let (chunk_report, leases_with_owners, persisted_covered) =
            tokio::task::spawn_blocking(move || {
                let report = chunk_store.recover_on_startup()?;
                let leases = lease_store.load_with_owners()?;
                let covered = load_covered_map(state_dir.as_fd());
                Ok::<_, CacheDaemonError>((report, leases, covered))
            })
            .await
            .map_err(|err| CacheDaemonError::Io {
                operation: "join startup recovery task",
                source: std::io::Error::other(err.to_string()),
            })??;
        let chunks = chunk_report.chunks;
        let quarantined = chunk_report.quarantined;

        let block_size = self.config.block_size;
        let mut st = self.lock_state()?;
        *st = DaemonState::new(self.config.limit_bytes);

        let mut next_lease = 1u64;
        for (lease, owner_uid) in leases_with_owners {
            next_lease = next_lease.max(lease.id.saturating_add(1));
            if let Some(uid) = owner_uid {
                st.lease_owners.insert(lease.id, uid);
            }
            st.index_lease(&lease);
            st.leases.insert(lease.id, lease);
        }
        st.next_lease = next_lease;

        let mut next_q = 0u64;
        for (qid, key, size) in quarantined {
            let charge = block_aligned(block_size, size);
            next_q = next_q.max(qid.saturating_add(1));
            st.add_quarantined(Quarantined {
                id: qid,
                key,
                size: charge,
            });
        }
        st.next_quarantine = next_q;

        let mut surviving_chunks = BTreeSet::new();
        for (id, size) in chunks {
            let charge = block_aligned(block_size, size);
            surviving_chunks.insert(id);
            st.insert_resident_entry(id, ResidentKind::Chunk, charge);
        }

        let mut surviving_sealed = BTreeSet::new();
        for entry in sealed_entries {
            let charge = entry
                .allocated_bytes
                .max(block_aligned(block_size, entry.size));
            surviving_sealed.insert(entry.id);
            st.insert_resident_entry(entry.id, ResidentKind::Sealed, charge);
            st.sealed_meta.insert(
                entry.id,
                SealedInfo {
                    file_id: entry.id,
                    size: entry.size,
                    allocated_bytes: entry.allocated_bytes,
                    verity_sha256: None,
                },
            );
        }

        // Reconstruct `covered_by` strictly from surviving sealed files and
        // surviving chunks so covered-chunk eviction preference is restored
        // across restarts without retaining stale references.
        for (file_id, chunk_ids) in persisted_covered {
            if !surviving_sealed.contains(&file_id) {
                continue;
            }
            let live_chunks: Vec<Digest> = chunk_ids
                .into_iter()
                .filter(|cid| surviving_chunks.contains(cid))
                .collect();
            if !live_chunks.is_empty() {
                st.set_covered_by(file_id, live_chunks);
            }
        }

        Ok(())
    }

    /// Returns a point-in-time snapshot of ledger, draining, handle, and
    /// quarantine statistics.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::Io`] if internal state lock is poisoned.
    pub fn snapshot_stats(&self) -> Result<CacheStats, CacheDaemonError> {
        let st = self.lock_state()?;
        Ok(CacheStats {
            resident: st.ledger.resident,
            reserved: st.ledger.reserved,
            pending: st.ledger.pending,
            draining: st.draining_bytes(),
            open_handles: st.handles.len(),
            quarantined_count: st.quarantined.len(),
        })
    }

    /// Acquires a durable lease pinning `keys` for `ttl_secs`, serializing
    /// persistence to `state/leases` and rolling back in-memory state if
    /// persistence fails.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::InvalidArgument`] if `ttl_secs == 0`,
    /// exceeds [`MAX_LEASE_TTL_SECS`], `keys.len() > MAX_LEASE_KEYS`, or the
    /// active lease limit [`MAX_ACTIVE_LEASES`] is reached, or
    /// [`CacheDaemonError`] if durable persistence fails.
    pub async fn acquire_lease(
        &self,
        keys: Vec<Digest>,
        ttl_secs: u64,
    ) -> Result<(u64, u64), CacheDaemonError> {
        self.acquire_lease_for_uid(keys, ttl_secs, Some(0)).await
    }

    /// Acquires a durable lease owned by `owner_uid` (from `SO_PEERCRED`),
    /// enforcing [`MAX_LEASE_TTL_SECS`], [`MAX_LEASE_KEYS`], and
    /// [`MAX_ACTIVE_LEASES`].
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::InvalidArgument`] if limits are violated or
    /// a requested key is pending deletion, or [`CacheDaemonError`] if durable
    /// persistence fails.
    pub async fn acquire_lease_for_uid(
        &self,
        keys: Vec<Digest>,
        ttl_secs: u64,
        owner_uid: Option<u32>,
    ) -> Result<(u64, u64), CacheDaemonError> {
        self.acquire_lease_for_uid_delegated(keys, ttl_secs, owner_uid, None)
            .await
    }

    /// Acquires a durable lease for `caller_uid`, optionally delegating lease
    /// ownership to `delegate_uid` when and only when `caller_uid == Some(0)`
    /// (root).
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::PermissionDenied`] if a non-root caller
    /// specifies `delegate_uid`, [`CacheDaemonError::InvalidArgument`] if
    /// limits are violated or a key is pending deletion, or
    /// [`CacheDaemonError`] if durable persistence fails.
    pub async fn acquire_lease_for_uid_delegated(
        &self,
        keys: Vec<Digest>,
        ttl_secs: u64,
        caller_uid: Option<u32>,
        delegate_uid: Option<u32>,
    ) -> Result<(u64, u64), CacheDaemonError> {
        if delegate_uid.is_some() && caller_uid != Some(0) {
            return Err(CacheDaemonError::PermissionDenied {
                detail: "AcquireLease delegate_uid is restricted to root (uid 0)".to_owned(),
            });
        }
        let effective_owner = delegate_uid.or(caller_uid);

        if ttl_secs == 0 || ttl_secs > MAX_LEASE_TTL_SECS {
            return Err(CacheDaemonError::InvalidArgument {
                detail: format!("lease ttl_secs must be in 1..={MAX_LEASE_TTL_SECS}"),
            });
        }
        if keys.len() > MAX_LEASE_KEYS {
            return Err(CacheDaemonError::InvalidArgument {
                detail: format!(
                    "lease key count {} exceeds maximum {MAX_LEASE_KEYS}",
                    keys.len()
                ),
            });
        }

        let _persist_guard = self.lease_persist_lock.lock().await;
        let now = self.clock.now_secs();
        let expiry = now.saturating_add(ttl_secs);

        let (lease_id, journal_op, snapshot, access_advanced) = {
            let mut st = self.lock_state()?;
            // Drop expired non-pinning leases opportunistically before checking capacity.
            st.prune_expired_leases(now);
            if st.leases.len() >= MAX_ACTIVE_LEASES {
                return Err(CacheDaemonError::InvalidArgument {
                    detail: format!("active lease limit ({MAX_ACTIVE_LEASES}) reached"),
                });
            }
            // Refuse leasing keys that are already in the pending delete phase.
            for key in &keys {
                if let Some(entry) = st.entries.get(key)
                    && entry.pending
                {
                    return Err(CacheDaemonError::InvalidArgument {
                        detail: format!("key {key} is currently pending deletion"),
                    });
                }
            }
            let mut access_advanced = false;
            for key in &keys {
                if st.record_access(*key, now) {
                    access_advanced = true;
                }
            }
            let id = st.next_lease;
            st.next_lease = id.saturating_add(1);
            let op = LeaseJournalOp::Acquire {
                id,
                keys: keys.clone(),
                expiry,
                owner_uid: effective_owner,
            };
            let new_lease = Lease {
                id,
                keys,
                expiry,
                released: false,
            };
            st.index_lease(&new_lease);
            st.leases.insert(id, new_lease);
            if let Some(uid) = effective_owner {
                st.lease_owners.insert(id, uid);
            }
            (id, op, st.leases_with_owners_snapshot(), access_advanced)
        };

        if let Err(err) = self.persist_lease_op(journal_op, snapshot).await {
            if let Ok(mut st) = self.lock_state() {
                if let Some(rolled_back) = st.leases.remove(&lease_id) {
                    st.unindex_lease(&rolled_back);
                }
                st.lease_owners.remove(&lease_id);
            }
            return Err(err);
        }
        if access_advanced {
            self.flush_access_log_async().await;
        }
        Ok((lease_id, expiry))
    }

    /// Appends additional content `keys` to an existing live lease owned by
    /// `peer_uid` (or root UID `0`), enabling paginated closure pinning beyond
    /// one IPC frame up to [`MAX_LEASE_TOTAL_KEYS`].
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::InvalidArgument`] if limits are violated or
    /// a key is pending deletion, [`CacheDaemonError::LeaseRequired`] if no
    /// live lease with `lease_id` is authorized for `peer_uid`, or
    /// [`CacheDaemonError`] if durable persistence fails.
    pub async fn extend_lease_for_uid(
        &self,
        lease_id: u64,
        keys: Vec<Digest>,
        peer_uid: Option<u32>,
    ) -> Result<u64, CacheDaemonError> {
        self.renew_lease_for_uid(lease_id, keys, None, false, peer_uid)
            .await
            .map(|(key_count, _)| key_count)
    }

    /// Renews an existing live lease's expiry and/or updates its pinned key set
    /// without peer UID filtering, returning `(key_count, expiry)`.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::InvalidArgument`] if limits are violated,
    /// `ttl_secs` is `Some(0)`, or a key is pending deletion,
    /// [`CacheDaemonError::LeaseRequired`] if no live lease has `lease_id`, or
    /// [`CacheDaemonError`] if durable persistence fails.
    pub async fn renew_lease(
        &self,
        lease_id: u64,
        keys: Vec<Digest>,
        ttl_secs: Option<u64>,
        replace_keys: bool,
    ) -> Result<(u64, u64), CacheDaemonError> {
        self.renew_lease_for_uid(lease_id, keys, ttl_secs, replace_keys, None)
            .await
    }

    /// Renews an existing live lease owned by `peer_uid` (or root UID `0`),
    /// optionally refreshing `expiry` (clamped to [`MAX_LEASE_TTL_SECS`]) and
    /// either replacing (`replace_keys = true`) or appending (`replace_keys = false`)
    /// its pinned key set, returning `(key_count, expiry)`.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::InvalidArgument`] if limits are violated,
    /// `ttl_secs` is `Some(0)`, or a key is pending deletion,
    /// [`CacheDaemonError::LeaseRequired`] if no live lease with `lease_id` is
    /// authorized for `peer_uid`, or [`CacheDaemonError`] if durable
    /// persistence fails.
    pub async fn renew_lease_for_uid(
        &self,
        lease_id: u64,
        keys: Vec<Digest>,
        ttl_secs: Option<u64>,
        replace_keys: bool,
        peer_uid: Option<u32>,
    ) -> Result<(u64, u64), CacheDaemonError> {
        if ttl_secs == Some(0) {
            return Err(CacheDaemonError::InvalidArgument {
                detail: format!("lease ttl_secs must be in 1..={MAX_LEASE_TTL_SECS}"),
            });
        }
        if keys.len() > MAX_LEASE_KEYS {
            return Err(CacheDaemonError::InvalidArgument {
                detail: format!(
                    "renew lease key count {} exceeds per-RPC maximum {MAX_LEASE_KEYS}",
                    keys.len()
                ),
            });
        }

        let _persist_guard = self.lease_persist_lock.lock().await;
        let now = self.clock.now_secs();

        let (prev_keys, prev_expiry, new_len, new_expiry, journal_op, snapshot, access_advanced) = {
            let mut st = self.lock_state()?;
            if !st.lease_authorized_for_uid(lease_id, peer_uid) {
                return Err(CacheDaemonError::LeaseRequired);
            }
            for key in &keys {
                if let Some(entry) = st.entries.get(key)
                    && entry.pending
                {
                    return Err(CacheDaemonError::InvalidArgument {
                        detail: format!("key {key} is currently pending deletion"),
                    });
                }
            }
            let Some(existing) = st.leases.get(&lease_id).filter(|l| l.live(now)) else {
                return Err(CacheDaemonError::LeaseRequired);
            };

            let prev_keys = existing.keys.clone();
            let prev_expiry = existing.expiry;

            let mut next_set: BTreeSet<Digest> = if replace_keys {
                BTreeSet::new()
            } else {
                prev_keys.iter().copied().collect()
            };
            for key in &keys {
                next_set.insert(*key);
            }
            if next_set.len() > MAX_LEASE_TOTAL_KEYS {
                return Err(CacheDaemonError::InvalidArgument {
                    detail: format!(
                        "total lease key count {} exceeds maximum {MAX_LEASE_TOTAL_KEYS}",
                        next_set.len()
                    ),
                });
            }

            let new_expiry = match ttl_secs {
                Some(ttl) => now.saturating_add(ttl.min(MAX_LEASE_TTL_SECS)),
                None => prev_expiry,
            };

            let mut access_advanced = false;
            for key in &keys {
                if st.record_access(*key, now) {
                    access_advanced = true;
                }
            }

            let op = LeaseJournalOp::Renew {
                id: lease_id,
                keys,
                expiry: new_expiry,
                replace_keys,
            };

            let next_vec: Vec<Digest> = next_set.into_iter().collect();
            let new_len = next_vec.len() as u64;
            if let Some(prev_lease) = st.leases.get(&lease_id).cloned() {
                st.unindex_lease(&prev_lease);
            }
            if let Some(slot) = st.leases.get_mut(&lease_id) {
                slot.keys = next_vec;
                slot.expiry = new_expiry;
            }
            if let Some(updated_lease) = st.leases.get(&lease_id).cloned() {
                st.index_lease(&updated_lease);
            }
            (
                prev_keys,
                prev_expiry,
                new_len,
                new_expiry,
                op,
                st.leases_with_owners_snapshot(),
                access_advanced,
            )
        };

        if let Err(err) = self.persist_lease_op(journal_op, snapshot).await {
            if let Ok(mut st) = self.lock_state()
                && let Some(failed_lease) = st.leases.get(&lease_id).cloned()
            {
                st.unindex_lease(&failed_lease);
                if let Some(slot) = st.leases.get_mut(&lease_id) {
                    slot.keys = prev_keys;
                    slot.expiry = prev_expiry;
                }
                if let Some(restored_lease) = st.leases.get(&lease_id).cloned() {
                    st.index_lease(&restored_lease);
                }
            }
            return Err(err);
        }
        if access_advanced {
            self.flush_access_log_async().await;
        }
        Ok((new_len, new_expiry))
    }

    /// Releases a live lease into its grace period, serializing persistence to
    /// `state/leases` and rolling back in-memory state on persistence failure.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::NotFound`] if no live lease has `lease_id`.
    pub async fn release_lease(&self, lease_id: u64) -> Result<(), CacheDaemonError> {
        self.release_lease_for_uid(lease_id, None).await
    }

    /// Releases a live lease owned by `peer_uid` (or root UID `0`) into its
    /// grace period.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::LeaseRequired`] if `peer_uid` does not own
    /// the lease, or [`CacheDaemonError::NotFound`] if no live lease has
    /// `lease_id`.
    pub async fn release_lease_for_uid(
        &self,
        lease_id: u64,
        peer_uid: Option<u32>,
    ) -> Result<(), CacheDaemonError> {
        let _persist_guard = self.lease_persist_lock.lock().await;
        let now = self.clock.now_secs();
        let grace_expiry = now.saturating_add(self.config.grace_secs);

        let (prev_state, journal_op, snapshot) = {
            let mut st = self.lock_state()?;
            let live_exists = st.leases.get(&lease_id).is_some_and(|l| l.live(now));
            if !live_exists {
                return Err(CacheDaemonError::NotFound {
                    detail: format!("live lease {lease_id}"),
                });
            }
            if !st.lease_authorized_for_uid(lease_id, peer_uid) {
                return Err(CacheDaemonError::LeaseRequired);
            }

            let Some(lease) = st.leases.get_mut(&lease_id).filter(|l| l.live(now)) else {
                return Err(CacheDaemonError::NotFound {
                    detail: format!("live lease {lease_id}"),
                });
            };
            let prev_rel = lease.released;
            let prev_exp = lease.expiry;
            let updated_keys = lease.keys.clone();
            lease.released = true;
            lease.expiry = grace_expiry;
            st.update_lease_expiry(lease_id, &updated_keys, grace_expiry);
            let op = LeaseJournalOp::Release {
                id: lease_id,
                grace_expiry,
            };
            ((prev_rel, prev_exp), op, st.leases_with_owners_snapshot())
        };

        if let Err(err) = self.persist_lease_op(journal_op, snapshot).await {
            if let Ok(mut st) = self.lock_state()
                && let Some(lease) = st.leases.get_mut(&lease_id)
            {
                lease.released = prev_state.0;
                lease.expiry = prev_state.1;
                let reverted_keys = lease.keys.clone();
                if !reverted_keys.is_empty() {
                    st.update_lease_expiry(lease_id, &reverted_keys, prev_state.1);
                }
            }
            return Err(err);
        }
        Ok(())
    }

    /// Opens a read-only descriptor for an already-sealed `file_id` under
    /// `lease_id`, records handle ownership under `conn_id`, and returns
    /// `(handle_id, fd)`.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::LeaseRequired`] if `lease_id` is not live or
    /// does not cover `file_id`, [`CacheDaemonError::NotFound`] if the sealed
    /// file is absent, or [`CacheDaemonError::Io`] on open failure.
    pub async fn open_sealed(
        &self,
        conn_id: u64,
        lease_id: u64,
        file_id: Digest,
    ) -> Result<(u64, OwnedFd), CacheDaemonError> {
        self.open_sealed_or_assemble_for_uid(conn_id, lease_id, file_id, None, None)
            .await
    }

    /// Opens a read-only descriptor for sealed `file_id` under `lease_id`,
    /// optionally assembling and sealing from `content_ref` on a cache miss
    /// before opening the file.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::LeaseRequired`] if `lease_id` is not live or
    /// does not cover `file_id`, [`CacheDaemonError::NotFound`] if absent and
    /// no `content_ref` was provided (or upstream missed), or
    /// [`CacheDaemonError`] if assembly, sealing, or opening fails.
    pub async fn open_sealed_or_assemble(
        &self,
        conn_id: u64,
        lease_id: u64,
        file_id: Digest,
        content_ref: Option<(ContentRef, u64)>,
    ) -> Result<(u64, OwnedFd), CacheDaemonError> {
        self.open_sealed_or_assemble_for_uid(conn_id, lease_id, file_id, content_ref, None)
            .await
    }

    /// Opens a read-only descriptor for sealed `file_id` under `lease_id`,
    /// verifying that `peer_uid` owns `lease_id` (or is root UID `0`).
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::LeaseRequired`] if `lease_id` is not live,
    /// not owned by `peer_uid`, or does not cover `file_id`, or
    /// [`CacheDaemonError`] on assembly, sealing, or open failure.
    pub async fn open_sealed_or_assemble_for_uid(
        &self,
        conn_id: u64,
        lease_id: u64,
        file_id: Digest,
        content_ref: Option<(ContentRef, u64)>,
        peer_uid: Option<u32>,
    ) -> Result<(u64, OwnedFd), CacheDaemonError> {
        let now = self.clock.now_secs();
        {
            let st = self.lock_state()?;
            if !st.has_live_lease_for_uid(now, lease_id, &file_id, peer_uid) {
                return Err(CacheDaemonError::LeaseRequired);
            }
            if let Some(entry) = st.entries.get(&file_id)
                && entry.pending
            {
                return Err(CacheDaemonError::NotFound {
                    detail: format!("sealed file {file_id} is pending deletion"),
                });
            }
        }

        let (fd, inode, opened_charge) = match self.open_sealed_fd_blocking(file_id).await {
            Ok(opened) => opened,
            Err(CacheDaemonError::NotFound { .. }) if content_ref.is_some() => {
                let Some((cref, expected_size)) = content_ref else {
                    return Err(CacheDaemonError::NotFound {
                        detail: format!("sealed file {file_id}"),
                    });
                };
                self.seal_from_content_ref_with_size(cref, file_id, Some(expected_size))
                    .await?;
                self.open_sealed_fd_blocking(file_id).await?
            }
            Err(err) => return Err(err),
        };

        let (handle_id, access_advanced) = {
            let mut st = self.lock_state()?;
            let advanced = st.record_access(file_id, now);
            let hid = st.track_handle(conn_id, file_id, inode);

            // If eviction removed the sealed entry while openat was in flight,
            // account for this open unlinked inode in `draining` immediately.
            let resident = st
                .entries
                .get(&file_id)
                .is_some_and(|e| e.kind == ResidentKind::Sealed && !e.pending);
            if resident {
                st.queues.access_in_place(&file_id);
            } else {
                st.insert_draining_if_absent(inode, opened_charge);
            }
            (hid, advanced)
        };
        if access_advanced {
            self.flush_access_log_async().await;
        }

        Ok((handle_id, fd))
    }

    /// Returns a snapshot of the debounced last-access timestamps (seconds,
    /// 60-second buckets) recorded on leases, sealed opens, and range reads.
    #[must_use]
    pub fn access_snapshot(&self) -> BTreeMap<Digest, u64> {
        self.lock_state()
            .map(|st| st.last_access.clone())
            .unwrap_or_default()
    }

    fn write_access_log_snapshot(
        lock: &Mutex<()>,
        state_dir: &Path,
        seq: u64,
        snapshot: &BTreeMap<Digest, u64>,
    ) {
        if snapshot.is_empty() {
            return;
        }
        let mut buf = String::with_capacity(snapshot.len() * 80);
        for (digest, ts) in snapshot {
            buf.push_str(&hex_encode(digest.as_bytes()));
            buf.push(' ');
            buf.push_str(&ts.to_string());
            buf.push('\n');
        }
        let _guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tmp = state_dir.join(format!(".access-log.{}.{seq:016x}.tmp", std::process::id()));
        let dst = state_dir.join("access-log.txt");
        if std::fs::write(&tmp, buf.as_bytes()).is_ok() && std::fs::rename(&tmp, &dst).is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
    }

    /// Atomically persists the debounced LRU access telemetry map to
    /// `<root>/state/access-log.txt` (`<hex-digest> <epoch-bucket-secs>`).
    pub fn flush_access_log(&self) {
        let snapshot = self.access_snapshot();
        let state_dir = self.config.root.join("state");
        let seq = self.temp_seq.fetch_add(1, Ordering::Relaxed);
        Self::write_access_log_snapshot(&self.access_log_lock, &state_dir, seq, &snapshot);
    }

    /// Offloads [`Self::flush_access_log`] file I/O off Tokio worker threads
    /// via [`tokio::task::spawn_blocking`].
    async fn flush_access_log_async(&self) {
        let snapshot = self.access_snapshot();
        if snapshot.is_empty() {
            return;
        }
        let state_dir = self.config.root.join("state");
        let lock = Arc::clone(&self.access_log_lock);
        let seq = self.temp_seq.fetch_add(1, Ordering::Relaxed);
        let _ = tokio::task::spawn_blocking(move || {
            Self::write_access_log_snapshot(&lock, &state_dir, seq, &snapshot);
        })
        .await;
    }

    async fn open_sealed_fd_blocking(
        &self,
        file_id: Digest,
    ) -> Result<(OwnedFd, u64, u64), CacheDaemonError> {
        let sealed_dir = Arc::clone(&self.sealed_dir_fd);
        let block_size = self.config.block_size;
        tokio::task::spawn_blocking(move || {
            let hex_id = hex_encode(file_id.as_bytes());
            let rel_path = format!("{}/{hex_id}", &hex_id[..2]);
            let fd = openat(
                sealed_dir.as_fd(),
                &rel_path,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|errno| {
                if errno == rustix::io::Errno::NOENT {
                    CacheDaemonError::NotFound {
                        detail: format!("sealed file {file_id}"),
                    }
                } else {
                    CacheDaemonError::Io {
                        operation: "open sealed file read-only",
                        source: errno.into(),
                    }
                }
            })?;
            let st_meta = fstat(&fd).map_err(|errno| CacheDaemonError::Io {
                operation: "fstat opened sealed file",
                source: errno.into(),
            })?;
            let inode = st_meta.st_ino;
            let blocks = u64::try_from(st_meta.st_blocks).unwrap_or(0);
            let logical = u64::try_from(st_meta.st_size).unwrap_or(0);
            let charge = blocks
                .saturating_mul(512)
                .max(block_aligned(block_size, logical));
            Ok((fd, inode, charge))
        })
        .await
        .map_err(|err| CacheDaemonError::Io {
            operation: "join open_sealed task",
            source: std::io::Error::other(err.to_string()),
        })?
    }

    /// Closes one handle tracked for `conn_id`, releasing any draining quota
    /// charge whose last referencing handle just closed.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::NotFound`] if `handle_id` does not belong to
    /// `conn_id`.
    pub fn close_handle(&self, conn_id: u64, handle_id: u64) -> Result<(), CacheDaemonError> {
        let mut st = self.lock_state()?;
        let Some(handle) = st.handles.get(&handle_id) else {
            return Err(CacheDaemonError::NotFound {
                detail: format!("open handle {handle_id}"),
            });
        };
        if handle.conn_id != conn_id {
            return Err(CacheDaemonError::NotFound {
                detail: format!("open handle {handle_id} for connection {conn_id}"),
            });
        }
        let _ = st.untrack_handle(handle_id);
        if let Some(set) = st.conn_handles.get_mut(&conn_id) {
            set.remove(&handle_id);
            if set.is_empty() {
                st.conn_handles.remove(&conn_id);
            }
        }
        Ok(())
    }

    /// Closes every open handle associated with `conn_id` (invoked
    /// unconditionally when a reader's Unix-socket connection hits EOF or
    /// disconnects).
    pub fn close_connection(&self, conn_id: u64) {
        let Ok(mut st) = self.lock_state() else {
            return;
        };
        let Some(handle_ids) = st.conn_handles.remove(&conn_id) else {
            return;
        };
        for hid in handle_ids {
            let _ = st.untrack_handle(hid);
        }
    }

    /// Reads a verified byte range `[offset, offset + len)` from `content_ref`
    /// under `lease_id`.
    ///
    /// Rejects requests exceeding [`MAX_READ_RANGE_LEN`] (512 KiB).
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::InvalidArgument`] if `len > MAX_READ_RANGE_LEN`,
    /// [`CacheDaemonError::LeaseRequired`] if `lease_id` does not cover
    /// the referenced object, [`CacheDaemonError::NotFound`] on upstream miss,
    /// or [`CacheDaemonError::IntegrityFailed`] on verification failure.
    pub async fn read_range(
        &self,
        lease_id: u64,
        content_ref: ContentRef,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, CacheDaemonError> {
        self.read_range_for_uid(lease_id, content_ref, offset, len, None)
            .await
    }

    /// Reads a verified byte range `[offset, offset + len)` from `content_ref`
    /// under `lease_id`, verifying that `peer_uid` owns `lease_id` (or is root
    /// UID `0`).
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::InvalidArgument`] if `len > MAX_READ_RANGE_LEN`,
    /// [`CacheDaemonError::LeaseRequired`] if `lease_id` is not live, not owned
    /// by `peer_uid`, or does not cover `content_ref`, or [`CacheDaemonError`]
    /// on upstream miss or verification failure.
    pub async fn read_range_for_uid(
        &self,
        lease_id: u64,
        content_ref: ContentRef,
        offset: u64,
        len: u64,
        peer_uid: Option<u32>,
    ) -> Result<Vec<u8>, CacheDaemonError> {
        if len > MAX_READ_RANGE_LEN {
            return Err(CacheDaemonError::InvalidArgument {
                detail: format!(
                    "read_range length {len} exceeds maximum {MAX_READ_RANGE_LEN} bytes"
                ),
            });
        }
        let ref_digest = match content_ref {
            ContentRef::Inline(id) | ContentRef::Chunked(id) => id,
        };
        let now = self.clock.now_secs();
        let access_advanced = {
            let mut st = self.lock_state()?;
            if !st.has_live_lease_for_uid(now, lease_id, &ref_digest, peer_uid) {
                return Err(CacheDaemonError::LeaseRequired);
            }
            st.record_access(ref_digest, now)
        };
        if access_advanced {
            self.flush_access_log_async().await;
        }

        match content_ref {
            ContentRef::Inline(id) => {
                let bytes = self.fetch_or_load_object(Kind::Chunk, id).await?;
                let start = usize::try_from(offset)
                    .unwrap_or(bytes.len())
                    .min(bytes.len());
                let avail = bytes.len() - start;
                let take = usize::try_from(len).unwrap_or(avail).min(avail);
                Ok(bytes[start..start + take].to_vec())
            }
            ContentRef::Chunked(manifest_id) => {
                let manifest_bytes = self
                    .fetch_or_load_object(Kind::Manifest, manifest_id)
                    .await?;
                let manifest = decode_manifest(&manifest_bytes).map_err(|err| {
                    CacheDaemonError::IntegrityFailed {
                        detail: format!("invalid manifest {manifest_id}: {err}"),
                    }
                })?;
                if !manifest.shaped(&ChunkerProfile::production()) {
                    return Err(CacheDaemonError::IntegrityFailed {
                        detail: format!("manifest {manifest_id} failed shape check"),
                    });
                }

                let mut rem_offset = offset;
                let mut rem_len = len;
                let mut spans: Vec<(Digest, u64, usize, usize)> = Vec::new();
                let mut total_take = 0usize;
                for &(chunk_id, chunk_len) in &manifest.chunks {
                    if rem_len == 0 {
                        break;
                    }
                    if chunk_len <= rem_offset {
                        rem_offset -= chunk_len;
                        continue;
                    }
                    let chunk_len_usize = usize::try_from(chunk_len).unwrap_or(usize::MAX);
                    let start = usize::try_from(rem_offset)
                        .unwrap_or(chunk_len_usize)
                        .min(chunk_len_usize);
                    let avail = chunk_len_usize.saturating_sub(start);
                    let take = usize::try_from(rem_len).unwrap_or(avail).min(avail);
                    spans.push((chunk_id, chunk_len, start, take));
                    total_take = total_take.saturating_add(take);
                    rem_len -= take as u64;
                    rem_offset = 0;
                }

                let fetched = if spans.len() <= 1 {
                    let mut single = Vec::with_capacity(spans.len());
                    for &(chunk_id, _, _, _) in &spans {
                        single.push(self.fetch_or_load_object(Kind::Chunk, chunk_id).await?);
                    }
                    single
                } else {
                    let futs = spans
                        .iter()
                        .map(|&(chunk_id, _, _, _)| {
                            self.fetch_or_load_object(Kind::Chunk, chunk_id)
                        })
                        .collect();
                    run_bounded(futs, CHUNK_FETCH_CONCURRENCY).await?
                };

                let mut out = Vec::with_capacity(total_take);
                for ((chunk_id, chunk_len, start, take), chunk) in spans.into_iter().zip(fetched) {
                    if chunk.len() as u64 != chunk_len {
                        return Err(CacheDaemonError::IntegrityFailed {
                            detail: format!("chunk {chunk_id} length mismatch"),
                        });
                    }
                    let end = start.saturating_add(take).min(chunk.len());
                    out.extend_from_slice(&chunk[start..end]);
                }
                Ok(out)
            }
        }
    }

    /// Reassembles `content_ref` from verified chunks by streaming directly to
    /// an unlinked staging descriptor and seals it through `terrane-seal` using
    /// single-flight coalescing per `expected_file_id`.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError`] if chunk fetching, manifest shape
    /// validation, quota reservation, eviction, or `terrane-seal` fails.
    pub async fn seal_from_content_ref(
        &self,
        content_ref: ContentRef,
        expected_file_id: Digest,
    ) -> Result<SealedInfo, CacheDaemonError> {
        self.seal_from_content_ref_with_size(content_ref, expected_file_id, None)
            .await
    }

    /// Reassembles `content_ref` with an optional `expected_size` verification
    /// and seals it through `terrane-seal`.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError`] on size/manifest mismatch, quota
    /// exhaustion, upstream miss, or sealer error.
    pub async fn seal_from_content_ref_with_size(
        &self,
        content_ref: ContentRef,
        expected_file_id: Digest,
        expected_size: Option<u64>,
    ) -> Result<SealedInfo, CacheDaemonError> {
        {
            let st = self.lock_state()?;
            if let Some(entry) = st.entries.get(&expected_file_id) {
                if entry.pending {
                    return Err(CacheDaemonError::InvalidArgument {
                        detail: format!("sealed file {expected_file_id} is pending deletion"),
                    });
                }
                if let Some(info) = st.sealed_meta.get(&expected_file_id).copied() {
                    return Ok(info);
                }
            }
        }

        self.seal_flight
            .run(
                expected_file_id,
                || async move {
                    self.seal_from_content_ref_inner(content_ref, expected_file_id, expected_size)
                        .await
                        .map_err(Arc::new)
                },
                || {
                    Arc::new(CacheDaemonError::Io {
                        operation: "seal single-flight",
                        source: std::io::Error::other("seal single-flight lock poisoned"),
                    })
                },
            )
            .await
            .map_err(CacheDaemonError::Shared)
    }

    async fn seal_from_content_ref_inner(
        &self,
        content_ref: ContentRef,
        expected_file_id: Digest,
        expected_size: Option<u64>,
    ) -> Result<SealedInfo, CacheDaemonError> {
        // Resolve the chunk plan and logical length BEFORE reserving quota and
        // streaming chunks to disk so multi-GB files are never buffered in RAM.
        enum SealPlan {
            Inline {
                chunk_id: Digest,
                bytes: Vec<u8>,
            },
            Chunked {
                chunks: Vec<(Digest, u64)>,
                logical_len: u64,
            },
        }

        let (plan, logical_len) = match content_ref {
            ContentRef::Inline(chunk_id) => {
                let bytes = self.fetch_or_load_object(Kind::Chunk, chunk_id).await?;
                let len = bytes.len() as u64;
                if let Some(exp) = expected_size
                    && len != exp
                {
                    return Err(CacheDaemonError::IntegrityFailed {
                        detail: format!(
                            "inline chunk {chunk_id} length {len} did not match expected {exp}"
                        ),
                    });
                }
                (SealPlan::Inline { chunk_id, bytes }, len)
            }
            ContentRef::Chunked(manifest_id) => {
                let manifest_bytes = self
                    .fetch_or_load_object(Kind::Manifest, manifest_id)
                    .await?;
                let manifest = decode_manifest(&manifest_bytes).map_err(|err| {
                    CacheDaemonError::IntegrityFailed {
                        detail: format!("invalid manifest {manifest_id}: {err}"),
                    }
                })?;
                if !manifest.shaped(&ChunkerProfile::production()) {
                    return Err(CacheDaemonError::IntegrityFailed {
                        detail: format!("manifest {manifest_id} failed shape check"),
                    });
                }
                if let Some(exp) = expected_size
                    && manifest.size != exp
                {
                    return Err(CacheDaemonError::IntegrityFailed {
                        detail: format!(
                            "manifest {manifest_id} size {} did not match expected {exp}",
                            manifest.size
                        ),
                    });
                }
                let len = manifest.size;
                (
                    SealPlan::Chunked {
                        chunks: manifest.chunks,
                        logical_len: len,
                    },
                    len,
                )
            }
        };

        let sealed_charge = sealed_disk_charge(self.config.block_size, logical_len);
        if sealed_charge > self.config.limit_bytes {
            return Err(CacheDaemonError::QuotaExceeded {
                needed: sealed_charge,
            });
        }

        // For `Inline` files, the verified chunk is already resident on disk in
        // `chunks/<aa>/<hex>`: pass a read-only fd directly to `terrane-seal`
        // so zero duplicate staging copy is written and only `sealed_charge`
        // (1x) is reserved instead of 2x–3x.
        //
        // For `Chunked` files, reserve `staging_charge` while streaming into an
        // unlinked staging fd (so chunk fetches do not compete with a premature
        // `sealed_charge` reservation), then reserve `sealed_charge` for the
        // `sealer.seal()` handoff and release both cleanly upon completion.
        let mut staging_res_id: Option<u64> = None;
        let (fd, covered_chunks, sealed_res_id) = match plan {
            SealPlan::Inline { chunk_id, bytes } => {
                let mut hasher = blake3::Hasher::new();
                hasher.update(FILE_DOMAIN.as_bytes());
                hasher.update(&[0x00]);
                hasher.update(&bytes);
                let computed_id = Digest::new(*hasher.finalize().as_bytes());
                if computed_id != expected_file_id {
                    return Err(CacheDaemonError::IntegrityFailed {
                        detail: "inline chunk file_id did not match expected_file_id".to_owned(),
                    });
                }

                let chunk_store = Arc::clone(&self.chunk_store);
                let direct_fd =
                    tokio::task::spawn_blocking(move || chunk_store.open_readonly(chunk_id))
                        .await
                        .map_err(|err| CacheDaemonError::Io {
                            operation: "join open inline chunk readonly task",
                            source: std::io::Error::other(err.to_string()),
                        })??;

                if let Some(fd) = direct_fd {
                    let s_rid = self.reserve_with_eviction(sealed_charge).await?;
                    (fd, vec![chunk_id], s_rid)
                } else {
                    // Fallback if chunk was evicted between fetch and open.
                    let staging_charge = block_aligned(self.config.block_size, logical_len);
                    let total_needed = sealed_charge.saturating_add(staging_charge);
                    if total_needed > self.config.limit_bytes {
                        return Err(CacheDaemonError::QuotaExceeded {
                            needed: total_needed,
                        });
                    }
                    let st_rid = self.reserve_with_eviction(staging_charge).await?;
                    staging_res_id = Some(st_rid);
                    let file_res = async {
                        let file = self.create_empty_anonymous_staging_file().await?;
                        let file = write_staging_chunk(file, bytes).await?;
                        rewind_staging_file(file).await
                    }
                    .await;
                    let fd = match file_res {
                        Ok(fd) => fd,
                        Err(err) => {
                            self.cancel_reservation(st_rid);
                            return Err(err);
                        }
                    };
                    let s_rid = match self.reserve_with_eviction(sealed_charge).await {
                        Ok(rid) => rid,
                        Err(err) => {
                            self.cancel_reservation(st_rid);
                            return Err(err);
                        }
                    };
                    (fd, vec![chunk_id], s_rid)
                }
            }
            SealPlan::Chunked {
                chunks,
                logical_len: expected_total,
            } => {
                let staging_charge = block_aligned(self.config.block_size, logical_len);
                let peak_extra = sealed_charge.saturating_add(staging_charge);
                if peak_extra > self.config.limit_bytes {
                    return Err(CacheDaemonError::QuotaExceeded { needed: peak_extra });
                }

                let st_rid = self.reserve_with_eviction(staging_charge).await?;
                staging_res_id = Some(st_rid);

                let stream_res: Result<(OwnedFd, Vec<Digest>), CacheDaemonError> = async {
                    let mut file = self.create_empty_anonymous_staging_file().await?;
                    let mut hasher = blake3::Hasher::new();
                    hasher.update(FILE_DOMAIN.as_bytes());
                    hasher.update(&[0x00]);
                    let mut written_total = 0u64;
                    let mut covered_chunks = Vec::with_capacity(chunks.len());

                    for window in chunks.chunks(CHUNK_FETCH_CONCURRENCY) {
                        let fetched = if window.len() == 1 {
                            vec![self.fetch_or_load_object(Kind::Chunk, window[0].0).await?]
                        } else {
                            let futs = window
                                .iter()
                                .map(|&(chunk_id, _)| {
                                    self.fetch_or_load_object(Kind::Chunk, chunk_id)
                                })
                                .collect();
                            run_bounded(futs, CHUNK_FETCH_CONCURRENCY).await?
                        };

                        for (&(chunk_id, chunk_len), chunk) in window.iter().zip(fetched) {
                            if chunk.len() as u64 != chunk_len {
                                return Err(CacheDaemonError::IntegrityFailed {
                                    detail: format!("chunk {chunk_id} length mismatch"),
                                });
                            }
                            hasher.update(&chunk);
                            written_total = written_total.saturating_add(chunk_len);
                            file = write_staging_chunk(file, chunk).await?;
                            covered_chunks.push(chunk_id);
                        }
                    }

                    if written_total != expected_total || written_total != logical_len {
                        return Err(CacheDaemonError::IntegrityFailed {
                            detail: format!(
                                "streamed byte count {written_total} != logical length {logical_len}"
                            ),
                        });
                    }

                    let computed_id = Digest::new(*hasher.finalize().as_bytes());
                    if computed_id != expected_file_id {
                        return Err(CacheDaemonError::IntegrityFailed {
                            detail: "reassembled file_id did not match expected_file_id"
                                .to_owned(),
                        });
                    }

                    let fd = rewind_staging_file(file).await?;
                    Ok((fd, covered_chunks))
                }
                .await;

                let (fd, covered_chunks) = match stream_res {
                    Ok(pair) => pair,
                    Err(err) => {
                        self.cancel_reservation(st_rid);
                        return Err(err);
                    }
                };

                let s_rid = match self.reserve_with_eviction(sealed_charge).await {
                    Ok(rid) => rid,
                    Err(err) => {
                        drop(fd);
                        self.cancel_reservation(st_rid);
                        return Err(err);
                    }
                };
                (fd, covered_chunks, s_rid)
            }
        };

        let mut sealed_res = Err(CacheDaemonError::QuotaExceeded {
            needed: sealed_charge,
        });
        for attempt in 0..=MAX_EDQUOT_RETRIES {
            let attempt_fd = fd.try_clone().map_err(|source| CacheDaemonError::Io {
                operation: "clone source descriptor for seal",
                source,
            })?;
            match self
                .sealer
                .seal(attempt_fd, expected_file_id, logical_len)
                .await
            {
                Ok(outcome) => {
                    sealed_res = Ok(outcome);
                    break;
                }
                Err(err) if is_edquot_error(&err) && attempt < MAX_EDQUOT_RETRIES => {
                    let evicted = self
                        .evict_unpinned_for_edquot(sealed_charge.saturating_mul(16))
                        .await?;
                    if !evicted {
                        sealed_res = Err(CacheDaemonError::QuotaExceeded {
                            needed: sealed_charge,
                        });
                        break;
                    }
                }
                Err(err) => {
                    sealed_res = Err(err);
                    break;
                }
            }
        }
        drop(fd);
        match sealed_res {
            Ok(outcome) => {
                let charge = outcome
                    .allocated_bytes
                    .max(block_aligned(self.config.block_size, logical_len));
                let info = SealedInfo {
                    file_id: expected_file_id,
                    size: logical_len,
                    allocated_bytes: outcome.allocated_bytes,
                    verity_sha256: Some(outcome.verity_sha256),
                };
                let covered_snapshot = {
                    let mut st = self.lock_state()?;
                    st.remove_reservation(sealed_res_id);
                    if let Some(st_rid) = staging_res_id {
                        st.remove_reservation(st_rid);
                    }
                    st.insert_resident_entry(expected_file_id, ResidentKind::Sealed, charge);
                    st.sealed_meta.insert(expected_file_id, info);
                    st.set_covered_by(expected_file_id, covered_chunks);
                    st.covered_by.clone()
                };
                self.persist_covered_map_async(covered_snapshot).await;
                Ok(info)
            }
            Err(err) => {
                self.cancel_reservation(sealed_res_id);
                if let Some(st_rid) = staging_res_id {
                    self.cancel_reservation(st_rid);
                }
                Err(err)
            }
        }
    }

    /// Measures the kernel SHA-256 fs-verity digest of sealed `file_id` via
    /// `FS_IOC_MEASURE_VERITY` synchronously.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::NotFound`] if the sealed file does not exist,
    /// or [`CacheDaemonError::FsVerity`] if the ioctl fails.
    pub fn measure_verity(&self, file_id: Digest) -> Result<[u8; 32], CacheDaemonError> {
        measure_verity_in_dir(self.sealed_dir_fd.as_fd(), file_id)
    }

    /// Measures the kernel SHA-256 fs-verity digest of sealed `file_id` on
    /// Tokio's blocking pool so async worker threads are never stalled.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::NotFound`] if the sealed file does not exist,
    /// or [`CacheDaemonError::FsVerity`] if the ioctl fails.
    pub async fn measure_verity_async(
        &self,
        file_id: Digest,
    ) -> Result<[u8; 32], CacheDaemonError> {
        let sealed_dir = Arc::clone(&self.sealed_dir_fd);
        tokio::task::spawn_blocking(move || measure_verity_in_dir(sealed_dir.as_fd(), file_id))
            .await
            .map_err(|err| CacheDaemonError::Io {
                operation: "join measure_verity task",
                source: std::io::Error::other(err.to_string()),
            })?
    }

    /// Measures the kernel SHA-256 fs-verity digest of sealed `file_id` only
    /// after verifying that `lease_id` is a live lease owned by `peer_uid` (or
    /// root) covering `file_id`.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::LeaseRequired`] if `lease_id` is `None`,
    /// expired, unauthorized for `peer_uid`, or does not cover `file_id`,
    /// [`CacheDaemonError::NotFound`] if the sealed file does not exist, or
    /// [`CacheDaemonError::FsVerity`] if the ioctl fails.
    pub async fn measure_verity_for_uid_async(
        &self,
        lease_id: Option<u64>,
        file_id: Digest,
        peer_uid: Option<u32>,
    ) -> Result<[u8; 32], CacheDaemonError> {
        let Some(lid) = lease_id else {
            return Err(CacheDaemonError::LeaseRequired);
        };
        let now = self.clock.now_secs();
        {
            let st = self.lock_state()?;
            if !st.has_live_lease_for_uid(now, lid, &file_id, peer_uid) {
                return Err(CacheDaemonError::LeaseRequired);
            }
        }
        self.measure_verity_async(file_id).await
    }

    /// Purges a quarantined object from `quarantine/` on disk and releases its
    /// quota charge from `ledger.resident` only after the unlink commits.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::NotFound`] if `quarantine_id` does not
    /// exist, or [`CacheDaemonError::Io`] if unlinking fails.
    pub async fn purge_quarantined(&self, quarantine_id: u64) -> Result<(), CacheDaemonError> {
        let key = {
            let st = self.lock_state()?;
            st.quarantined
                .iter()
                .find(|q| q.id == quarantine_id)
                .map(|q| q.key)
                .ok_or_else(|| CacheDaemonError::NotFound {
                    detail: format!("quarantined object {quarantine_id}"),
                })?
        };

        let store = Arc::clone(&self.chunk_store);
        tokio::task::spawn_blocking(move || store.purge_quarantined(key, quarantine_id))
            .await
            .map_err(|err| CacheDaemonError::Io {
                operation: "join purge_quarantined task",
                source: std::io::Error::other(err.to_string()),
            })??;

        let mut st = self.lock_state()?;
        st.remove_quarantined(quarantine_id);
        Ok(())
    }

    /// Fetches `id` from local `chunks/` (re-verifying and quarantining on
    /// corruption) or falls through to upstream via single-flight coalescing.
    ///
    /// Corruption quarantine and re-fetch are serialized inside `chunk_flight`
    /// with `(st_dev, st_ino)` identity verification so concurrent readers
    /// hitting a rotted chunk can never quarantine a freshly re-admitted valid
    /// chunk or record phantom quarantine ledger entries.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError`] if upstream misses, returns corrupt bytes,
    /// or quota cannot accommodate the fetched chunk.
    pub async fn fetch_or_load_object(
        &self,
        kind: Kind,
        id: Digest,
    ) -> Result<Vec<u8>, CacheDaemonError> {
        // Lock-free fast path for verified on-disk cache hits.
        let chunk_store = Arc::clone(&self.chunk_store);
        let outcome = tokio::task::spawn_blocking(move || chunk_store.get_verified(kind, id))
            .await
            .map_err(|err| CacheDaemonError::Io {
                operation: "join chunk read task",
                source: std::io::Error::other(err.to_string()),
            })??;

        if let ChunkReadOutcome::Hit(bytes) = outcome {
            if let Ok(mut st) = self.lock_state() {
                st.queues.access_in_place(&id);
            }
            return Ok(bytes);
        }

        // Single-flight miss/corruption recovery + verified admission preserving
        // typed errors across all coalesced waiters.
        self.chunk_flight
            .run(
                id,
                || async move {
                    self.recover_or_fetch_chunk(kind, id)
                        .await
                        .map_err(Arc::new)
                },
                || {
                    Arc::new(CacheDaemonError::Io {
                        operation: "chunk single-flight",
                        source: std::io::Error::other("chunk single-flight lock poisoned"),
                    })
                },
            )
            .await
            .map_err(CacheDaemonError::Shared)
    }

    async fn recover_or_fetch_chunk(
        &self,
        kind: Kind,
        id: Digest,
    ) -> Result<Vec<u8>, CacheDaemonError> {
        let chunk_store = Arc::clone(&self.chunk_store);
        let outcome = tokio::task::spawn_blocking(move || chunk_store.get_verified(kind, id))
            .await
            .map_err(|err| CacheDaemonError::Io {
                operation: "join serialized chunk verify task",
                source: std::io::Error::other(err.to_string()),
            })??;

        match outcome {
            ChunkReadOutcome::Hit(bytes) => {
                if let Ok(mut st) = self.lock_state() {
                    st.queues.access_in_place(&id);
                }
                return Ok(bytes);
            }
            ChunkReadOutcome::Corrupted { size, dev, ino } => {
                let qid = {
                    let mut st = self.lock_state()?;
                    let qid = st.next_quarantine;
                    st.next_quarantine = qid.saturating_add(1);
                    qid
                };
                let chunk_store = Arc::clone(&self.chunk_store);
                let moved = tokio::task::spawn_blocking(move || {
                    chunk_store.quarantine_if_same_inode(id, qid, dev, ino)
                })
                .await
                .map_err(|err| CacheDaemonError::Io {
                    operation: "join quarantine task",
                    source: std::io::Error::other(err.to_string()),
                })??;

                if moved {
                    // Quarantine committed on disk: keep ledger.resident charged,
                    // free the active key slot so immediate re-fetch & re-admit can proceed.
                    let charge = block_aligned(self.config.block_size, size);
                    let mut st = self.lock_state()?;
                    st.remove_entry(&id);
                    st.queues.forget_in_place(&id);
                    st.add_quarantined(Quarantined {
                        id: qid,
                        key: id,
                        size: charge,
                    });
                } else {
                    // File was already removed or replaced by a different inode;
                    // re-verify before re-fetching and never leak a phantom ledger charge.
                    let chunk_store = Arc::clone(&self.chunk_store);
                    if let ChunkReadOutcome::Hit(bytes) =
                        tokio::task::spawn_blocking(move || chunk_store.get_verified(kind, id))
                            .await
                            .map_err(|err| CacheDaemonError::Io {
                                operation: "join post-quarantine recheck task",
                                source: std::io::Error::other(err.to_string()),
                            })??
                    {
                        if let Ok(mut st) = self.lock_state() {
                            st.queues.access_in_place(&id);
                        }
                        return Ok(bytes);
                    }
                }
            }
            ChunkReadOutcome::Miss => {}
        }

        self.fetch_and_admit_chunk(kind, id).await
    }

    async fn fetch_and_admit_chunk(
        &self,
        kind: Kind,
        id: Digest,
    ) -> Result<Vec<u8>, CacheDaemonError> {
        let Some(bytes) = self.upstream.fetch_blob(kind, &id).await? else {
            return Err(CacheDaemonError::NotFound {
                detail: format!("{kind:?} object {id}"),
            });
        };
        if object_id(kind, &bytes) != id {
            return Err(CacheDaemonError::IntegrityFailed {
                detail: format!("upstream returned mismatched bytes for {kind:?} {id}"),
            });
        }
        let body = bytes.to_vec();
        let charge = block_aligned(self.config.block_size, body.len() as u64);
        if charge > self.config.limit_bytes {
            return Err(CacheDaemonError::QuotaExceeded { needed: charge });
        }

        // Avoid colliding with an in-flight two-phase deletion of the same key:
        // return the verified bytes directly without racing on-disk renameat.
        {
            let st = self.lock_state()?;
            if st.entries.get(&id).is_some_and(|e| e.pending) {
                return Ok(body);
            }
        }

        let res_id = self.reserve_with_eviction(charge).await?;

        let mut write_res = Err(CacheDaemonError::QuotaExceeded { needed: charge });
        for attempt in 0..=MAX_EDQUOT_RETRIES {
            let chunk_store = Arc::clone(&self.chunk_store);
            let body_for_disk = body.clone();
            let res = tokio::task::spawn_blocking(move || {
                chunk_store.put_verified(kind, id, &body_for_disk)
            })
            .await
            .map_err(|err| CacheDaemonError::Io {
                operation: "join chunk write task",
                source: std::io::Error::other(err.to_string()),
            })?;
            match res {
                Ok(written_size) => {
                    write_res = Ok(written_size);
                    break;
                }
                Err(err) if is_edquot_error(&err) && attempt < MAX_EDQUOT_RETRIES => {
                    let evicted = self
                        .evict_unpinned_for_edquot(charge.saturating_mul(16))
                        .await?;
                    if !evicted {
                        write_res = Err(CacheDaemonError::QuotaExceeded { needed: charge });
                        break;
                    }
                }
                Err(err) => {
                    write_res = Err(err);
                    break;
                }
            }
        }

        match write_res {
            Ok(written_size) => {
                let actual_charge = block_aligned(self.config.block_size, written_size);
                let mut st = self.lock_state()?;
                st.remove_reservation(res_id);
                st.insert_resident_entry(id, ResidentKind::Chunk, actual_charge);
                Ok(body)
            }
            Err(err) => {
                self.cancel_reservation(res_id);
                Err(err)
            }
        }
    }

    /// Runs reactive S3-FIFO eviction when a filesystem write hits kernel
    /// `EDQUOT` (typically because ext4 directory/extent/journal blocks under
    /// the same `project_id` push kernel `dqb_curspace` against `limit_bytes`
    /// slightly ahead of the logical file-block ledger).
    ///
    /// Also raises `DaemonState::fs_overhead_bytes` so future calls to
    /// [`Self::reserve_with_eviction`] evict proactively without repeatedly
    /// hitting `EDQUOT`. Returns `Ok(true)` if at least one unpinned victim was
    /// evicted, or `Ok(false)` when every resident entry is pinned.
    async fn evict_unpinned_for_edquot(&self, min_bytes: u64) -> Result<bool, CacheDaemonError> {
        let target = min_bytes
            .max(MIN_EDQUOT_EVICT_BYTES)
            .min(self.config.limit_bytes);
        let now = self.clock.now_secs();

        let victims_to_delete: Vec<(Digest, ResidentKind, u64)> = {
            let mut st = self.lock_state()?;
            let observed_overhead = self
                .config
                .limit_bytes
                .saturating_sub(st.total_charge())
                .saturating_add(EDQUOT_OVERHEAD_CUSHION_BYTES);
            let max_overhead = self.config.limit_bytes / 2;
            st.fs_overhead_bytes = st
                .fs_overhead_bytes
                .max(observed_overhead.min(max_overhead));

            let effective_scan_limit = if self.config.scale_scan_limit_with_queue {
                self.config
                    .scan_limit
                    .max(st.queues.len().saturating_mul(4).max(256))
            } else {
                self.config.scan_limit
            };

            let DaemonState {
                queues,
                lease_pin_counts,
                lease_key_expiries,
                handle_file_counts,
                covered_chunk_counts,
                ..
            } = &mut *st;

            let plan = queues.plan_preferring_in_place(
                |k| {
                    let lease_pinned = lease_pin_counts.get(k).copied().unwrap_or(0) > 0
                        && lease_key_expiries
                            .get(k)
                            .is_some_and(|m| m.values().any(|&exp| now < exp));
                    let handle_pinned = handle_file_counts.get(k).copied().unwrap_or(0) > 0;
                    lease_pinned || handle_pinned
                },
                |k| covered_chunk_counts.get(k).copied().unwrap_or(0) > 0,
                effective_scan_limit,
                target,
            );

            if plan.victims.is_empty() {
                return Ok(false);
            }

            let mut to_delete = Vec::with_capacity(plan.victims.len());
            for victim in &plan.victims {
                if let Some((kind, size)) = st.mark_entry_pending(&victim.key) {
                    to_delete.push((victim.key, kind, size));
                }
            }
            to_delete
        };

        if victims_to_delete.is_empty() {
            return Ok(false);
        }

        self.execute_eviction_victims(victims_to_delete).await?;
        Ok(true)
    }

    /// Reserves `amount` bytes, running bounded transactional S3-FIFO eviction
    /// (preferring covered chunks and skipping lease-pinned & open-handle
    /// entries) when needed.
    ///
    /// Persists in-place queue state progress (`accessed`-bit clears,
    /// promotions, and rotations) even when an individual scan budget is
    /// exhausted so subsequent calls converge instead of livelocking at
    /// `QuotaExceeded`, and retries cleanly across concurrent reservation races.
    ///
    /// Never swallows `ChunkStore` or `SealerClient` deletion errors: entries
    /// are removed from `st.entries` ONLY after both phases of deletion commit
    /// on disk.
    async fn reserve_with_eviction(&self, amount: u64) -> Result<u64, CacheDaemonError> {
        if amount > self.config.limit_bytes {
            return Err(CacheDaemonError::QuotaExceeded { needed: amount });
        }

        for _attempt in 0..MAX_RESERVE_RETRIES {
            let now = self.clock.now_secs();

            // Plan eviction & mark victims pending under the lock without holding lock across I/O.
            let victims_to_delete: Vec<(Digest, ResidentKind, u64)> = {
                let mut st = self.lock_state()?;
                let effective_limit = self
                    .config
                    .limit_bytes
                    .saturating_sub(st.fs_overhead_bytes)
                    .max(amount);
                let need = st
                    .total_charge()
                    .saturating_add(amount)
                    .saturating_sub(effective_limit);

                if need == 0 {
                    return Ok(st.add_reservation(amount));
                }

                let effective_scan_limit = if self.config.scale_scan_limit_with_queue {
                    self.config
                        .scan_limit
                        .max(st.queues.len().saturating_mul(4).max(256))
                } else {
                    self.config.scan_limit
                };

                // Extract borrow-disjoint references for closures over `DaemonState`.
                let DaemonState {
                    queues,
                    lease_pin_counts,
                    lease_key_expiries,
                    handle_file_counts,
                    covered_chunk_counts,
                    ..
                } = &mut *st;

                let plan = queues.plan_preferring_in_place(
                    |k| {
                        let lease_pinned = lease_pin_counts.get(k).copied().unwrap_or(0) > 0
                            && lease_key_expiries
                                .get(k)
                                .is_some_and(|m| m.values().any(|&exp| now < exp));
                        let handle_pinned = handle_file_counts.get(k).copied().unwrap_or(0) > 0;
                        lease_pinned || handle_pinned
                    },
                    |k| covered_chunk_counts.get(k).copied().unwrap_or(0) > 0,
                    effective_scan_limit,
                    need,
                );

                if !plan.satisfied {
                    // Persist all `accessed`-bit clears, promotions, and
                    // rotations made in-place so future calls converge, while
                    // returning only the un-evicted victim keys to the queue.
                    queues.reinsert_victims(plan.victims);
                    return Err(CacheDaemonError::QuotaExceeded { needed: amount });
                }

                let mut to_delete = Vec::with_capacity(plan.victims.len());
                for victim in &plan.victims {
                    if let Some((kind, size)) = st.mark_entry_pending(&victim.key) {
                        to_delete.push((victim.key, kind, size));
                    }
                }
                to_delete
            };

            self.execute_eviction_victims(victims_to_delete).await?;

            // Final check and record reservation; retry if a concurrent writer
            // raced and consumed the freed room while we were deleting.
            let mut st = self.lock_state()?;
            let effective_limit = self
                .config
                .limit_bytes
                .saturating_sub(st.fs_overhead_bytes)
                .max(amount);
            if st.total_charge().saturating_add(amount) <= effective_limit {
                return Ok(st.add_reservation(amount));
            }
        }

        Err(CacheDaemonError::QuotaExceeded { needed: amount })
    }

    async fn execute_eviction_victims(
        &self,
        victims_to_delete: Vec<(Digest, ResidentKind, u64)>,
    ) -> Result<(), CacheDaemonError> {
        let mut covered_changed = false;
        // Execute transactional two-phase delete for each victim outside the state mutex.
        for (key, kind, size) in victims_to_delete {
            match kind {
                ResidentKind::Chunk => {
                    let store = Arc::clone(&self.chunk_store);
                    let retire_res =
                        tokio::task::spawn_blocking(move || store.retire_to_pending(key))
                            .await
                            .map_err(|err| CacheDaemonError::Io {
                                operation: "join chunk retire task",
                                source: std::io::Error::other(err.to_string()),
                            })?;
                    if let Err(err) = retire_res {
                        tracing::warn!(%key, error = %err, "chunk retire_to_pending failed; restoring resident state");
                        let mut st = self.lock_state()?;
                        st.restore_pending_entry(key, size);
                        continue;
                    }

                    let store = Arc::clone(&self.chunk_store);
                    let unlink_res = tokio::task::spawn_blocking(move || store.unlink_pending(key))
                        .await
                        .map_err(|err| CacheDaemonError::Io {
                            operation: "join chunk unlink task",
                            source: std::io::Error::other(err.to_string()),
                        })?;
                    if let Err(err) = unlink_res {
                        // File is in pending on disk; keep entry.pending = true so
                        // ledger.pending retains its quota charge until recovery.
                        tracing::warn!(%key, error = %err, "chunk unlink_pending failed; retaining pending charge");
                        continue;
                    }
                }
                ResidentKind::Sealed => {
                    match self.sealer.rename_to_pending(key).await {
                        Ok(())
                        | Err(CacheDaemonError::SealerRejected {
                            code: IpcErrorCode::NotFound,
                            ..
                        }) => {}
                        Err(err) => {
                            tracing::warn!(%key, error = %err, "sealer rename_to_pending failed; restoring resident state");
                            let mut st = self.lock_state()?;
                            st.restore_pending_entry(key, size);
                            continue;
                        }
                    }

                    match self.sealer.unlink_pending(key).await {
                        Ok(())
                        | Err(CacheDaemonError::SealerRejected {
                            code: IpcErrorCode::NotFound,
                            ..
                        }) => {}
                        Err(err) => {
                            tracing::warn!(%key, error = %err, "sealer unlink_pending failed; retaining pending charge");
                            continue;
                        }
                    }
                }
            }

            let mut st = self.lock_state()?;
            if let Some(removed) = st.remove_entry(&key) {
                st.sealed_meta.remove(&key);
                if st.remove_covered_by(&key) {
                    covered_changed = true;
                }
                // If an open handle appeared concurrently, shift its bytes into draining.
                if kind == ResidentKind::Sealed {
                    let open_inodes: Vec<u64> = st
                        .handles
                        .values()
                        .filter(|h| h.file_id == key)
                        .map(|h| h.inode)
                        .collect();
                    for ino in open_inodes {
                        st.insert_draining(ino, removed.size);
                    }
                }
            }
        }

        if covered_changed {
            let covered_snapshot = self.lock_state()?.covered_by.clone();
            self.persist_covered_map_async(covered_snapshot).await;
        }
        Ok(())
    }

    fn cancel_reservation(&self, res_id: u64) {
        if let Ok(mut st) = self.lock_state() {
            st.remove_reservation(res_id);
        }
    }

    async fn persist_lease_op(
        &self,
        op: LeaseJournalOp,
        snapshot_if_compact: Vec<OwnedLease>,
    ) -> Result<(), CacheDaemonError> {
        for attempt in 0..=MAX_EDQUOT_RETRIES {
            let store = Arc::clone(&self.lease_store);
            let op_clone = op.clone();
            let snap_clone = snapshot_if_compact.clone();
            let res =
                tokio::task::spawn_blocking(move || store.append_op(&op_clone, || snap_clone))
                    .await
                    .map_err(|err| CacheDaemonError::Io {
                        operation: "join lease journal persistence task",
                        source: std::io::Error::other(err.to_string()),
                    })?;
            match res {
                Ok(()) => return Ok(()),
                Err(err) if is_edquot_error(&err) && attempt < MAX_EDQUOT_RETRIES => {
                    let evicted = self
                        .evict_unpinned_for_edquot(MIN_EDQUOT_EVICT_BYTES)
                        .await?;
                    if !evicted {
                        return Err(err);
                    }
                }
                Err(err) => return Err(err),
            }
        }
        Err(CacheDaemonError::QuotaExceeded {
            needed: MIN_EDQUOT_EVICT_BYTES,
        })
    }

    async fn persist_covered_map_async(&self, covered: BTreeMap<Digest, Vec<Digest>>) {
        let state_dir = Arc::clone(&self.state_dir_fd);
        let lock = Arc::clone(&self.covered_persist_lock);
        let seq = self.temp_seq.fetch_add(1, Ordering::Relaxed);
        let _ = tokio::task::spawn_blocking(move || {
            let _guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = save_covered_map(state_dir.as_fd(), seq, &covered);
        })
        .await;
    }

    async fn create_empty_anonymous_staging_file(&self) -> Result<File, CacheDaemonError> {
        let state_dir = Arc::clone(&self.state_dir_fd);
        let seq = self.temp_seq.fetch_add(1, Ordering::Relaxed);
        tokio::task::spawn_blocking(move || {
            let name = format!("reassemble.{}.{seq:016x}.tmp", std::process::id());
            let fd = openat(
                state_dir.as_fd(),
                &name,
                OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
            .map_err(|errno| CacheDaemonError::Io {
                operation: "create reassembly temporary file",
                source: errno.into(),
            })?;
            // Unlink immediately so the inode disappears automatically when the fd closes.
            let _ = unlinkat(state_dir.as_fd(), &name, AtFlags::empty());
            Ok(File::from(fd))
        })
        .await
        .map_err(|err| CacheDaemonError::Io {
            operation: "join create staging file task",
            source: std::io::Error::other(err.to_string()),
        })?
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, DaemonState>, CacheDaemonError> {
        self.state.lock().map_err(|_| CacheDaemonError::Io {
            operation: "lock cache daemon state",
            source: std::io::Error::other("cache daemon state mutex poisoned"),
        })
    }
}

fn measure_verity_in_dir(
    sealed_dir: rustix::fd::BorrowedFd<'_>,
    file_id: Digest,
) -> Result<[u8; 32], CacheDaemonError> {
    let hex_id = hex_encode(file_id.as_bytes());
    let rel_path = format!("{}/{hex_id}", &hex_id[..2]);
    let fd = openat(
        sealed_dir,
        &rel_path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| {
        if errno == rustix::io::Errno::NOENT {
            CacheDaemonError::NotFound {
                detail: format!("sealed file {file_id}"),
            }
        } else {
            CacheDaemonError::Io {
                operation: "open sealed file for verity measurement",
                source: errno.into(),
            }
        }
    })?;
    let digest = measure_verity(fd.as_fd())?;
    Ok(*digest.as_bytes())
}

fn load_covered_map(state_dir: rustix::fd::BorrowedFd<'_>) -> BTreeMap<Digest, Vec<Digest>> {
    use std::io::Read as _;

    let Ok(fd) = openat(
        state_dir,
        COVERED_STATE_FILE_NAME,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return BTreeMap::new();
    };
    let mut file = File::from(fd);
    let mut raw = Vec::new();
    if file.read_to_end(&mut raw).is_err() {
        return BTreeMap::new();
    }
    let Ok(val) = cbor_decode(&raw) else {
        return BTreeMap::new();
    };
    let Some(entries) = val.as_array() else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    for entry in entries {
        let Some(pair) = entry.as_array() else {
            continue;
        };
        if pair.len() != 2 {
            continue;
        }
        let Some(fid_bytes) = pair[0].as_bytes() else {
            continue;
        };
        let Ok(file_id) = Digest::try_from(fid_bytes) else {
            continue;
        };
        let Some(raw_chunks) = pair[1].as_array() else {
            continue;
        };
        let mut chunks = Vec::with_capacity(raw_chunks.len());
        for raw_chunk in raw_chunks {
            if let Some(cb) = raw_chunk.as_bytes()
                && let Ok(cid) = Digest::try_from(cb)
            {
                chunks.push(cid);
            }
        }
        if !chunks.is_empty() {
            out.insert(file_id, chunks);
        }
    }
    out
}

fn save_covered_map(
    state_dir: rustix::fd::BorrowedFd<'_>,
    seq: u64,
    covered: &BTreeMap<Digest, Vec<Digest>>,
) -> Result<(), CacheDaemonError> {
    let items: Vec<CborValue> = covered
        .iter()
        .map(|(file_id, chunks)| {
            let encoded_chunks = chunks
                .iter()
                .map(|c| CborValue::Bytes(c.as_bytes().to_vec()))
                .collect();
            CborValue::Array(vec![
                CborValue::Bytes(file_id.as_bytes().to_vec()),
                CborValue::Array(encoded_chunks),
            ])
        })
        .collect();
    let encoded = cbor_encode(&CborValue::Array(items))?;
    let tmp_name = format!("covered.{}.{seq:016x}.tmp", std::process::id());
    let fd = openat(
        state_dir,
        &tmp_name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|errno| CacheDaemonError::Io {
        operation: "create temporary covered map file",
        source: errno.into(),
    })?;
    let write_res = (|| -> Result<(), CacheDaemonError> {
        let mut file = File::from(fd);
        file.write_all(&encoded)
            .map_err(|source| CacheDaemonError::Io {
                operation: "write temporary covered map file",
                source,
            })?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = unlinkat(state_dir, &tmp_name, AtFlags::empty());
        return Err(err);
    }
    if let Err(errno) = renameat(state_dir, &tmp_name, state_dir, COVERED_STATE_FILE_NAME) {
        let _ = unlinkat(state_dir, &tmp_name, AtFlags::empty());
        return Err(CacheDaemonError::Io {
            operation: "rename covered map into place",
            source: errno.into(),
        });
    }
    Ok(())
}

async fn write_staging_chunk(mut file: File, bytes: Vec<u8>) -> Result<File, CacheDaemonError> {
    tokio::task::spawn_blocking(move || {
        file.write_all(&bytes)
            .map_err(|source| CacheDaemonError::Io {
                operation: "stream chunk into reassembly staging file",
                source,
            })?;
        Ok(file)
    })
    .await
    .map_err(|err| CacheDaemonError::Io {
        operation: "join write staging chunk task",
        source: std::io::Error::other(err.to_string()),
    })?
}

async fn rewind_staging_file(mut file: File) -> Result<OwnedFd, CacheDaemonError> {
    tokio::task::spawn_blocking(move || {
        file.seek(SeekFrom::Start(0))
            .map_err(|source| CacheDaemonError::Io {
                operation: "seek reassembled staging file to start",
                source,
            })?;
        Ok(OwnedFd::from(file))
    })
    .await
    .map_err(|err| CacheDaemonError::Io {
        operation: "join rewind staging file task",
        source: std::io::Error::other(err.to_string()),
    })?
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::AtomicUsize;
    use std::thread;

    use terrane_core::ident::file_id;
    use terrane_seal::{Sealer, serve_connection};

    use super::*;
    use crate::setup::prepare_cache_directory_layout;

    struct MapUpstream {
        blobs: Mutex<BTreeMap<Digest, Bytes>>,
        fetches: AtomicUsize,
    }

    impl MapUpstream {
        fn new() -> Self {
            Self {
                blobs: Mutex::new(BTreeMap::new()),
                fetches: AtomicUsize::new(0),
            }
        }

        fn insert(&self, kind: Kind, data: &[u8]) -> Digest {
            let id = object_id(kind, data);
            if let Ok(mut g) = self.blobs.lock() {
                g.insert(id, Bytes::copy_from_slice(data));
            }
            id
        }
    }

    #[async_trait]
    impl UpstreamFetcher for MapUpstream {
        async fn fetch_blob(
            &self,
            _kind: Kind,
            id: &Digest,
        ) -> Result<Option<Bytes>, CacheDaemonError> {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            Ok(self.blobs.lock().ok().and_then(|m| m.get(id).cloned()))
        }
    }

    fn start_test_sealer(root: &std::path::Path) -> (SealerClient, thread::JoinHandle<()>) {
        let (client_sock, server_sock) =
            UnixStream::pair().unwrap_or_else(|e| panic!("socketpair: {e}"));
        let sealer = Sealer::open_for_tests_without_kernel_verity(root)
            .unwrap_or_else(|e| panic!("open test sealer: {e}"));
        let handle = thread::spawn(move || {
            let _ = serve_connection(&server_sock, None, &sealer);
        });
        (SealerClient::from_stream(client_sock), handle)
    }

    #[tokio::test]
    async fn full_lifecycle_leases_quarantine_seal_open_and_handle_cleanup() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        prepare_cache_directory_layout(dir.path()).unwrap_or_else(|e| panic!("layout: {e}"));

        let (sealer_client, _sealer_thread) = start_test_sealer(dir.path());
        let upstream = Arc::new(MapUpstream::new());
        let clock = Arc::new(ManualHostClock::new(100));

        let payload = b"hello-terrane-host-cache-world";
        let chunk_id = upstream.insert(Kind::Chunk, payload);
        let sealed_id = file_id(payload);

        let daemon = HostCacheDaemon::open(
            HostCacheConfig::new(dir.path().to_path_buf(), 1024 * 1024, 30),
            sealer_client,
            Arc::clone(&upstream) as Arc<dyn UpstreamFetcher>,
            Arc::clone(&clock) as Arc<dyn HostClock>,
        )
        .unwrap_or_else(|e| panic!("open daemon: {e}"));

        daemon
            .startup_recover(false)
            .await
            .unwrap_or_else(|e| panic!("startup_recover: {e}"));

        // Acquire durable lease covering chunk_id and sealed_id.
        let (lease_id, expiry) = daemon
            .acquire_lease(vec![chunk_id, sealed_id], 60)
            .await
            .unwrap_or_else(|e| panic!("acquire_lease: {e}"));
        assert_eq!(expiry, 160);

        // Read range populates chunk store from upstream.
        let range = daemon
            .read_range(lease_id, ContentRef::Inline(chunk_id), 6, 7)
            .await
            .unwrap_or_else(|e| panic!("read_range: {e}"));
        assert_eq!(range, b"terrane");
        assert_eq!(upstream.fetches.load(Ordering::SeqCst), 1);

        // Corrupt on-disk chunk; next read quarantines it and immediately re-fetches!
        let hex = hex_encode(chunk_id.as_bytes());
        let chunk_file = dir.path().join("chunks").join(&hex[..2]).join(&hex);
        std::fs::set_permissions(
            &chunk_file,
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )
        .unwrap_or_else(|e| panic!("chmod chunk: {e}"));
        std::fs::write(&chunk_file, b"CORRUPTED-DISK-BYTES-OF-SAME!!")
            .unwrap_or_else(|e| panic!("corrupt chunk: {e}"));

        let range2 = daemon
            .read_range(lease_id, ContentRef::Inline(chunk_id), 0, 5)
            .await
            .unwrap_or_else(|e| panic!("read_range after rot: {e}"));
        assert_eq!(range2, b"hello");
        assert_eq!(upstream.fetches.load(Ordering::SeqCst), 2);
        let stats = daemon
            .snapshot_stats()
            .unwrap_or_else(|e| panic!("stats: {e}"));
        assert_eq!(stats.quarantined_count, 1);

        // Seal whole file via terrane-seal and open read-only fd.
        let info = daemon
            .seal_from_content_ref(ContentRef::Inline(chunk_id), sealed_id)
            .await
            .unwrap_or_else(|e| panic!("seal: {e}"));
        assert_eq!(info.file_id, sealed_id);
        assert_eq!(info.size, payload.len() as u64);

        let (handle_id, fd) = daemon
            .open_sealed(77, lease_id, sealed_id)
            .await
            .unwrap_or_else(|e| panic!("open_sealed: {e}"));
        let mut f = File::from(fd);
        let mut read_back = Vec::new();
        f.read_to_end(&mut read_back)
            .unwrap_or_else(|e| panic!("read sealed fd: {e}"));
        assert_eq!(read_back, payload);

        let stats_open = daemon
            .snapshot_stats()
            .unwrap_or_else(|e| panic!("stats open: {e}"));
        assert_eq!(stats_open.open_handles, 1);

        // Closing the connection drops all handles owned by conn 77.
        daemon.close_connection(77);
        let stats_closed = daemon
            .snapshot_stats()
            .unwrap_or_else(|e| panic!("stats closed: {e}"));
        assert_eq!(stats_closed.open_handles, 0);
        assert!(daemon.close_handle(77, handle_id).is_err());

        // Release lease and verify it enters grace period and persists on disk.
        daemon
            .release_lease(lease_id)
            .await
            .unwrap_or_else(|e| panic!("release_lease: {e}"));
        let persisted = LeaseStore::open(dir.path())
            .unwrap_or_else(|e| panic!("open lease store: {e}"))
            .load()
            .unwrap_or_else(|e| panic!("load leases: {e}"));
        assert_eq!(persisted.len(), 1);
        assert!(persisted[0].released);
        assert_eq!(persisted[0].expiry, 130);

        // Purge quarantined entry and confirm count drops to 0.
        daemon
            .purge_quarantined(0)
            .await
            .unwrap_or_else(|e| panic!("purge_quarantined: {e}"));
        let stats_purged = daemon
            .snapshot_stats()
            .unwrap_or_else(|e| panic!("stats purged: {e}"));
        assert_eq!(stats_purged.quarantined_count, 0);

        // Oversized ReadRange (> 512 KiB) must be refused cleanly.
        let oversized = daemon
            .read_range(
                lease_id,
                ContentRef::Inline(chunk_id),
                0,
                MAX_READ_RANGE_LEN + 1,
            )
            .await;
        assert!(matches!(
            oversized,
            Err(CacheDaemonError::InvalidArgument { .. })
        ));
    }

    #[tokio::test]
    async fn open_sealed_on_miss_assembles_and_quota_rejects_oversized() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        prepare_cache_directory_layout(dir.path()).unwrap_or_else(|e| panic!("layout: {e}"));
        let (sealer_client, _sealer_thread) = start_test_sealer(dir.path());
        let upstream = Arc::new(MapUpstream::new());
        let clock = Arc::new(ManualHostClock::new(10));

        let payload = b"on-miss-assembled-payload";
        let chunk_id = upstream.insert(Kind::Chunk, payload);
        let fid = file_id(payload);

        // Limit large enough for small file (32 KiB) but smaller than 64 KiB blob.
        let daemon = HostCacheDaemon::open(
            HostCacheConfig::new(dir.path().to_path_buf(), 32 * 1024, 15),
            sealer_client,
            Arc::clone(&upstream) as Arc<dyn UpstreamFetcher>,
            clock as Arc<dyn HostClock>,
        )
        .unwrap_or_else(|e| panic!("open daemon: {e}"));
        daemon
            .startup_recover(false)
            .await
            .unwrap_or_else(|e| panic!("recover: {e}"));

        let (lease_id, _) = daemon
            .acquire_lease(vec![fid], 60)
            .await
            .unwrap_or_else(|e| panic!("lease: {e}"));

        // File is NOT sealed yet; open_sealed_or_assemble seals it on miss!
        let (_hid, fd) = daemon
            .open_sealed_or_assemble(
                1,
                lease_id,
                fid,
                Some((ContentRef::Inline(chunk_id), payload.len() as u64)),
            )
            .await
            .unwrap_or_else(|e| panic!("open_sealed_or_assemble: {e}"));
        let mut f = File::from(fd);
        let mut got = Vec::new();
        f.read_to_end(&mut got)
            .unwrap_or_else(|e| panic!("read: {e}"));
        assert_eq!(got, payload);

        // Sealing a file whose sealed_disk_charge > limit_bytes must return QuotaExceeded!
        let huge_payload = vec![0x5Au8; 24 * 1024];
        let huge_chunk = upstream.insert(Kind::Chunk, &huge_payload);
        let huge_fid = file_id(&huge_payload);
        let Err(err) = daemon
            .seal_from_content_ref(ContentRef::Inline(huge_chunk), huge_fid)
            .await
        else {
            panic!("oversized file must fail with QuotaExceeded");
        };
        assert_eq!(err.wire_code(), IpcErrorCode::QuotaExceeded);
    }

    #[tokio::test]
    async fn concurrent_corrupt_chunk_quarantine_coalesces_without_phantom_entries() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        prepare_cache_directory_layout(dir.path()).unwrap_or_else(|e| panic!("layout: {e}"));
        let (sealer_client, _sealer_thread) = start_test_sealer(dir.path());
        let upstream = Arc::new(MapUpstream::new());
        let clock = Arc::new(ManualHostClock::new(10));

        let payload = b"concurrent-corruption-quarantine-test-payload";
        let chunk_id = upstream.insert(Kind::Chunk, payload);

        let daemon = Arc::new(
            HostCacheDaemon::open(
                HostCacheConfig::new(dir.path().to_path_buf(), 1024 * 1024, 15),
                sealer_client,
                Arc::clone(&upstream) as Arc<dyn UpstreamFetcher>,
                clock as Arc<dyn HostClock>,
            )
            .unwrap_or_else(|e| panic!("open daemon: {e}")),
        );
        daemon
            .startup_recover(false)
            .await
            .unwrap_or_else(|e| panic!("recover: {e}"));

        // Initial admit from upstream (1 call).
        let initial = daemon
            .fetch_or_load_object(Kind::Chunk, chunk_id)
            .await
            .unwrap_or_else(|e| panic!("initial fetch: {e}"));
        assert_eq!(initial, payload);
        assert_eq!(upstream.fetches.load(Ordering::SeqCst), 1);

        // Corrupt the on-disk chunk in place (flip bytes).
        let hex_id = hex_encode(chunk_id.as_bytes());
        let chunk_path = dir.path().join("chunks").join(&hex_id[..2]).join(&hex_id);
        let mut perms = std::fs::metadata(&chunk_path)
            .unwrap_or_else(|e| panic!("meta: {e}"))
            .permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o600);
        std::fs::set_permissions(&chunk_path, perms).unwrap_or_else(|e| panic!("chmod: {e}"));
        std::fs::write(
            &chunk_path,
            b"corrupted-bytes-matching-length-of-original!!",
        )
        .unwrap_or_else(|e| panic!("rot chunk: {e}"));

        // Launch 16 concurrent readers hitting the rotted chunk simultaneously.
        let mut handles = Vec::new();
        for _ in 0..16 {
            let d = Arc::clone(&daemon);
            handles.push(tokio::spawn(async move {
                d.fetch_or_load_object(Kind::Chunk, chunk_id).await
            }));
        }
        for h in handles {
            let res = h
                .await
                .unwrap_or_else(|e| panic!("join reader: {e}"))
                .unwrap_or_else(|e| panic!("fetch_or_load_object: {e}"));
            assert_eq!(res, payload);
        }

        // Exactly ONE quarantine entry (no phantom quota leak) and re-admitted
        // chunk on disk is intact!
        let stats = daemon
            .snapshot_stats()
            .unwrap_or_else(|e| panic!("stats: {e}"));
        assert_eq!(stats.quarantined_count, 1);
        assert_eq!(
            upstream.fetches.load(Ordering::SeqCst),
            2,
            "corrupted chunk re-fetch should coalesce into a single upstream call"
        );
        let verified_again = daemon
            .fetch_or_load_object(Kind::Chunk, chunk_id)
            .await
            .unwrap_or_else(|e| panic!("re-read: {e}"));
        assert_eq!(verified_again, payload);
        assert_eq!(upstream.fetches.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn lease_limits_and_per_uid_ownership_are_enforced() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        prepare_cache_directory_layout(dir.path()).unwrap_or_else(|e| panic!("layout: {e}"));
        let (sealer_client, _sealer_thread) = start_test_sealer(dir.path());
        let upstream = Arc::new(MapUpstream::new());
        let clock = Arc::new(ManualHostClock::new(10));

        let payload = b"uid-owned-lease-payload";
        let chunk_id = upstream.insert(Kind::Chunk, payload);
        let fid = file_id(payload);

        let daemon = HostCacheDaemon::open(
            HostCacheConfig::new(dir.path().to_path_buf(), 1024 * 1024, 15),
            sealer_client,
            Arc::clone(&upstream) as Arc<dyn UpstreamFetcher>,
            clock as Arc<dyn HostClock>,
        )
        .unwrap_or_else(|e| panic!("open daemon: {e}"));
        daemon
            .startup_recover(false)
            .await
            .unwrap_or_else(|e| panic!("recover: {e}"));
        daemon
            .seal_from_content_ref(ContentRef::Inline(chunk_id), fid)
            .await
            .unwrap_or_else(|e| panic!("seal: {e}"));

        // Exceeding MAX_LEASE_TTL_SECS or MAX_LEASE_KEYS is rejected.
        assert!(matches!(
            daemon
                .acquire_lease_for_uid(vec![chunk_id], MAX_LEASE_TTL_SECS + 1, Some(1000))
                .await,
            Err(CacheDaemonError::InvalidArgument { .. })
        ));
        assert!(matches!(
            daemon
                .acquire_lease_for_uid(vec![chunk_id; MAX_LEASE_KEYS + 1], 60, Some(1000))
                .await,
            Err(CacheDaemonError::InvalidArgument { .. })
        ));

        // UID 1000 acquires a lease.
        let (lease_id, _) = daemon
            .acquire_lease_for_uid(vec![chunk_id, fid], 60, Some(1000))
            .await
            .unwrap_or_else(|e| panic!("acquire lease: {e}"));

        // UID 1001 cannot read_range, open_sealed, or release UID 1000's lease.
        assert!(matches!(
            daemon
                .read_range_for_uid(lease_id, ContentRef::Inline(chunk_id), 0, 4, Some(1001))
                .await,
            Err(CacheDaemonError::LeaseRequired)
        ));
        assert!(matches!(
            daemon
                .open_sealed_or_assemble_for_uid(1, lease_id, fid, None, Some(1001))
                .await,
            Err(CacheDaemonError::LeaseRequired)
        ));
        assert!(matches!(
            daemon.release_lease_for_uid(lease_id, Some(1001)).await,
            Err(CacheDaemonError::LeaseRequired)
        ));

        // Owner UID 1000 and root UID 0 are both permitted.
        let got = daemon
            .read_range_for_uid(lease_id, ContentRef::Inline(chunk_id), 0, 4, Some(1000))
            .await
            .unwrap_or_else(|e| panic!("owner read_range: {e}"));
        assert_eq!(got, b"uid-");
        let (hid, _fd) = daemon
            .open_sealed_or_assemble_for_uid(2, lease_id, fid, None, Some(0))
            .await
            .unwrap_or_else(|e| panic!("root open_sealed: {e}"));
        daemon
            .close_handle(2, hid)
            .unwrap_or_else(|e| panic!("close handle: {e}"));
        daemon
            .release_lease_for_uid(lease_id, Some(1000))
            .await
            .unwrap_or_else(|e| panic!("owner release: {e}"));

        // Non-root cannot use delegate_uid; root delegates ownership to UID 424.
        assert!(matches!(
            daemon
                .acquire_lease_for_uid_delegated(vec![chunk_id], 60, Some(1000), Some(424))
                .await,
            Err(CacheDaemonError::PermissionDenied { .. })
        ));
        let (delegated_id, _) = daemon
            .acquire_lease_for_uid_delegated(vec![chunk_id], 60, Some(0), Some(424))
            .await
            .unwrap_or_else(|e| panic!("root delegate lease: {e}"));

        // Delegated owner (424) can read chunk_id, extend the lease with fid,
        // and non-owner (1001) cannot extend or access it.
        assert!(matches!(
            daemon
                .extend_lease_for_uid(delegated_id, vec![fid], Some(1001))
                .await,
            Err(CacheDaemonError::LeaseRequired)
        ));
        let total = daemon
            .extend_lease_for_uid(delegated_id, vec![fid], Some(424))
            .await
            .unwrap_or_else(|e| panic!("extend delegated lease: {e}"));
        assert_eq!(total, 2);
        {
            let st = daemon
                .lock_state()
                .unwrap_or_else(|e| panic!("lock state: {e}"));
            assert!(st.is_lease_pinned(10, &fid));
            assert_eq!(
                st.lease_key_expiries
                    .get(&fid)
                    .and_then(|m| m.get(&delegated_id))
                    .copied(),
                Some(70)
            );
            assert_eq!(
                st.lease_key_expiries
                    .get(&chunk_id)
                    .and_then(|m| m.get(&delegated_id))
                    .copied(),
                Some(70)
            );
        }

        // Unleased or unauthorized MeasureVerity must fail with LeaseRequired.
        assert!(matches!(
            daemon
                .measure_verity_for_uid_async(None, fid, Some(424))
                .await,
            Err(CacheDaemonError::LeaseRequired)
        ));
        assert!(matches!(
            daemon
                .measure_verity_for_uid_async(Some(delegated_id), fid, Some(1001))
                .await,
            Err(CacheDaemonError::LeaseRequired)
        ));
        // Authorized MeasureVerity passes the lease gate (failing only at ioctl
        // when the test filesystem does not support fs-verity).
        let verity_res = daemon
            .measure_verity_for_uid_async(Some(delegated_id), fid, Some(424))
            .await;
        assert!(!matches!(verity_res, Err(CacheDaemonError::LeaseRequired)));

        daemon
            .release_lease_for_uid(delegated_id, Some(424))
            .await
            .unwrap_or_else(|e| panic!("release delegated lease: {e}"));
        {
            let mut st = daemon
                .lock_state()
                .unwrap_or_else(|e| panic!("lock state: {e}"));
            assert_eq!(
                st.lease_key_expiries
                    .get(&fid)
                    .and_then(|m| m.get(&delegated_id))
                    .copied(),
                Some(25)
            );
            st.prune_expired_leases(100);
            assert!(st.lease_pin_counts.is_empty());
            assert!(st.lease_key_expiries.is_empty());
        }
    }

    #[tokio::test]
    async fn lease_renewal_updates_expiry_prunes_keys_and_enforces_uid() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        prepare_cache_directory_layout(dir.path()).unwrap_or_else(|e| panic!("layout: {e}"));
        let (sealer_client, _sealer_thread) = start_test_sealer(dir.path());
        let upstream = Arc::new(MapUpstream::new());
        let clock = Arc::new(ManualHostClock::new(10));

        let payload_a = b"old-pinned-generation-payload-alpha";
        let chunk_a = upstream.insert(Kind::Chunk, payload_a);
        let fid_a = file_id(payload_a);

        let payload_b = b"new-pinned-generation-payload-bravo";
        let chunk_b = upstream.insert(Kind::Chunk, payload_b);
        let fid_b = file_id(payload_b);

        let daemon = HostCacheDaemon::open(
            HostCacheConfig::new(dir.path().to_path_buf(), 1024 * 1024, 15),
            sealer_client,
            Arc::clone(&upstream) as Arc<dyn UpstreamFetcher>,
            Arc::clone(&clock) as Arc<dyn HostClock>,
        )
        .unwrap_or_else(|e| panic!("open daemon: {e}"));
        daemon
            .startup_recover(false)
            .await
            .unwrap_or_else(|e| panic!("recover: {e}"));
        daemon
            .seal_from_content_ref(ContentRef::Inline(chunk_a), fid_a)
            .await
            .unwrap_or_else(|e| panic!("seal a: {e}"));
        daemon
            .seal_from_content_ref(ContentRef::Inline(chunk_b), fid_b)
            .await
            .unwrap_or_else(|e| panic!("seal b: {e}"));

        // Acquire initial lease at t=10 for 60s (expiry = 70) owned by UID 1000.
        let (lease_id, initial_expiry) = daemon
            .acquire_lease_for_uid(vec![chunk_a, fid_a], 60, Some(1000))
            .await
            .unwrap_or_else(|e| panic!("acquire: {e}"));
        assert_eq!(initial_expiry, 70);

        // Unauthorized UID 1001 cannot renew or replace keys.
        assert!(matches!(
            daemon
                .renew_lease_for_uid(lease_id, vec![chunk_b], Some(120), true, Some(1001))
                .await,
            Err(CacheDaemonError::LeaseRequired)
        ));

        // Zero TTL is rejected fail-closed.
        assert!(matches!(
            daemon
                .renew_lease_for_uid(lease_id, Vec::new(), Some(0), false, Some(1000))
                .await,
            Err(CacheDaemonError::InvalidArgument { .. })
        ));

        // Advance to t=50 and renew TTL with an excessive value: clamped to MAX_LEASE_TTL_SECS.
        clock.advance(40);
        let (count, clamped_expiry) = daemon
            .renew_lease_for_uid(
                lease_id,
                Vec::new(),
                Some(MAX_LEASE_TTL_SECS.saturating_mul(10)),
                false,
                Some(1000),
            )
            .await
            .unwrap_or_else(|e| panic!("renew ttl: {e}"));
        assert_eq!(count, 2);
        assert_eq!(clamped_expiry, 50 + MAX_LEASE_TTL_SECS);

        // Advance past original expiry (t=80 > 70): lease is still live and pins chunk_a.
        clock.advance(30);
        let got_a = daemon
            .read_range_for_uid(lease_id, ContentRef::Inline(chunk_a), 0, 3, Some(1000))
            .await
            .unwrap_or_else(|e| panic!("read chunk_a past old expiry: {e}"));
        assert_eq!(got_a, b"old");

        // Replace keys with [chunk_b, fid_b] and shorten/reset TTL to 120s (expiry = 200)
        // as root UID 0 (matching host daemon renewing a delegated lease).
        let (replaced_count, replaced_expiry) = daemon
            .renew_lease_for_uid(lease_id, vec![chunk_b, fid_b], Some(120), true, Some(0))
            .await
            .unwrap_or_else(|e| panic!("replace keys: {e}"));
        assert_eq!(replaced_count, 2);
        assert_eq!(replaced_expiry, 200);

        // Old keys are pruned and unpinned immediately; new keys are pinned and readable.
        {
            let st = daemon
                .lock_state()
                .unwrap_or_else(|e| panic!("lock state: {e}"));
            assert!(!st.is_lease_pinned(80, &chunk_a));
            assert!(!st.is_lease_pinned(80, &fid_a));
            assert!(st.is_lease_pinned(80, &chunk_b));
            assert!(st.is_lease_pinned(80, &fid_b));
        }
        assert!(matches!(
            daemon
                .read_range_for_uid(lease_id, ContentRef::Inline(chunk_a), 0, 3, Some(1000))
                .await,
            Err(CacheDaemonError::LeaseRequired)
        ));
        assert!(matches!(
            daemon
                .open_sealed_or_assemble_for_uid(1, lease_id, fid_a, None, Some(1000))
                .await,
            Err(CacheDaemonError::LeaseRequired)
        ));
        let got_b = daemon
            .read_range_for_uid(lease_id, ContentRef::Inline(chunk_b), 0, 3, Some(1000))
            .await
            .unwrap_or_else(|e| panic!("read chunk_b after replace: {e}"));
        assert_eq!(got_b, b"new");

        // Once expired (t=200), renewal fails closed with LeaseRequired.
        clock.advance(120);
        assert!(matches!(
            daemon
                .renew_lease_for_uid(lease_id, vec![chunk_b], Some(60), false, Some(1000))
                .await,
            Err(CacheDaemonError::LeaseRequired)
        ));
    }

    #[tokio::test]
    async fn eviction_converges_past_256_accessed_entries_and_recovers_covered_by() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        prepare_cache_directory_layout(dir.path()).unwrap_or_else(|e| panic!("layout: {e}"));

        let (client_sock, server_sock) =
            UnixStream::pair().unwrap_or_else(|e| panic!("socketpair: {e}"));
        let sealer = Sealer::open_for_tests_without_kernel_verity(dir.path())
            .unwrap_or_else(|e| panic!("open sealer: {e}"));
        let _sealer_thread = thread::spawn(move || {
            let _ = serve_connection(&server_sock, None, &sealer);
        });

        let upstream = Arc::new(MapUpstream::new());
        let mut ids = Vec::new();
        for i in 0u32..300 {
            let data = format!("chunk-payload-{i:04}-padding");
            ids.push(upstream.insert(Kind::Chunk, data.as_bytes()));
        }
        let extra_data = b"extra-after-300-accessed-entries";
        let extra_id = upstream.insert(Kind::Chunk, extra_data);
        let extra_fid = file_id(extra_data);

        let clock = Arc::new(ManualHostClock::new(100));
        // Capacity for exactly 300 4 KiB blocks so admitting entry 301 MUST evict.
        let cfg = HostCacheConfig::new(dir.path().to_path_buf(), 300 * 4096, 10);
        let daemon = HostCacheDaemon::open(
            cfg.clone(),
            SealerClient::from_stream(client_sock),
            Arc::clone(&upstream) as Arc<dyn UpstreamFetcher>,
            Arc::clone(&clock) as Arc<dyn HostClock>,
        )
        .unwrap_or_else(|e| panic!("open daemon: {e}"));
        daemon
            .startup_recover(false)
            .await
            .unwrap_or_else(|e| panic!("recover: {e}"));

        // Admit 300 chunks and hit every single one so all 300 have `accessed = true`.
        for &id in &ids {
            let _ = daemon
                .fetch_or_load_object(Kind::Chunk, id)
                .await
                .unwrap_or_else(|e| panic!("admit chunk: {e}"));
            let _ = daemon
                .fetch_or_load_object(Kind::Chunk, id)
                .await
                .unwrap_or_else(|e| panic!("hit chunk: {e}"));
        }

        // Admitting entry 301 must NOT livelock at QuotaExceeded even though
        // >256 entries had `accessed = true`!
        let got_extra = daemon
            .fetch_or_load_object(Kind::Chunk, extra_id)
            .await
            .unwrap_or_else(|e| panic!("admit 301st chunk: {e}"));
        assert_eq!(got_extra, extra_data);

        // Seal `extra_id` inline (zero-copy direct fd) and verify incremental
        // ledger matches full recomputation + covered_by persists across restart!
        daemon
            .seal_from_content_ref(ContentRef::Inline(extra_id), extra_fid)
            .await
            .unwrap_or_else(|e| panic!("seal extra: {e}"));
        {
            let st = daemon
                .lock_state()
                .unwrap_or_else(|e| panic!("lock state: {e}"));
            assert_eq!(st.ledger, st.recomputed_ledger_for_check());
            assert!(st.is_covered(&extra_id));
        }

        // Simulate restart: covered_by must be reconstructed from `state/covered`!
        daemon
            .startup_recover(false)
            .await
            .unwrap_or_else(|e| panic!("second startup_recover: {e}"));
        {
            let st = daemon
                .lock_state()
                .unwrap_or_else(|e| panic!("lock state after recover: {e}"));
            assert!(
                st.is_covered(&extra_id),
                "covered_by must survive startup recovery"
            );
            assert_eq!(st.ledger, st.recomputed_ledger_for_check());
        }
    }

    #[tokio::test]
    async fn inline_seal_avoids_staging_double_quota_and_evicts_last_access() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        prepare_cache_directory_layout(dir.path()).unwrap_or_else(|e| panic!("layout: {e}"));

        let (client_sock, server_sock) =
            UnixStream::pair().unwrap_or_else(|e| panic!("socketpair: {e}"));
        let sealer = Sealer::open_for_tests_without_kernel_verity(dir.path())
            .unwrap_or_else(|e| panic!("open sealer: {e}"));
        let _sealer_thread = thread::spawn(move || {
            let _ = serve_connection(&server_sock, None, &sealer);
        });

        let upstream = Arc::new(MapUpstream::new());
        // 16 KiB payload: chunk charge = 16 KiB, sealed_disk_charge(4096, 16384) = 20 KiB.
        // With a 36 KiB limit, resident chunk (16 KiB) + sealed (20 KiB) fits cleanly
        // ONLY when zero-copy inline sealing avoids reserving an extra 16 KiB staging copy!
        let payload = vec![0xABu8; 16 * 1024];
        let chunk_id = upstream.insert(Kind::Chunk, &payload);
        let fid = file_id(&payload);
        let clock = Arc::new(ManualHostClock::new(120));

        // Exact limit for 1x resident chunk + 1x sealed file (ZERO extra staging copy).
        let exact_limit = 16 * 1024 + sealed_disk_charge(DEFAULT_BLOCK_SIZE, 16 * 1024);
        let cfg = HostCacheConfig::new(dir.path().to_path_buf(), exact_limit, 10);
        let daemon = HostCacheDaemon::open(
            cfg,
            SealerClient::from_stream(client_sock),
            Arc::clone(&upstream) as Arc<dyn UpstreamFetcher>,
            Arc::clone(&clock) as Arc<dyn HostClock>,
        )
        .unwrap_or_else(|e| panic!("open daemon: {e}"));
        daemon
            .startup_recover(false)
            .await
            .unwrap_or_else(|e| panic!("recover: {e}"));

        let sealed = daemon
            .seal_from_content_ref(ContentRef::Inline(chunk_id), fid)
            .await
            .unwrap_or_else(|e| panic!("inline seal under tight quota must succeed: {e}"));
        assert_eq!(sealed.file_id, fid);

        // Verify `last_access` drops evicted keys instead of growing unboundedly.
        let other = vec![0xCDu8; 16 * 1024];
        let other_id = upstream.insert(Kind::Chunk, &other);
        {
            let mut st = daemon
                .lock_state()
                .unwrap_or_else(|e| panic!("lock state: {e}"));
            st.record_access(chunk_id, 120);
            assert!(st.last_access.contains_key(&chunk_id));
        }
        let _ = daemon
            .fetch_or_load_object(Kind::Chunk, other_id)
            .await
            .unwrap_or_else(|e| panic!("fetch other forcing eviction of covered chunk_id: {e}"));
        {
            let st = daemon
                .lock_state()
                .unwrap_or_else(|e| panic!("lock state: {e}"));
            assert!(
                !st.last_access.contains_key(&chunk_id),
                "evicted chunk key must be removed from last_access"
            );
            assert_eq!(st.ledger, st.recomputed_ledger_for_check());
        }
    }
}
