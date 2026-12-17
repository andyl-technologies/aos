//! Production non-deleting L0 WAL → L1 Prolly multimap compaction engine
//! (`Compactor`).
//!
//! # Crash-safe commit order
//!
//! Every compaction cycle executes strictly in create-before-reference order
//! using only `GET`, `LIST`, `CREATE` (`If-None-Match: *`), and `SWAP`
//! (`If-Match`) — never `DELETE`:
//!
//! 1. Acquire or renew `<domain>/leases/compact` with `CLOCK_BOOTTIME` fencing
//!    and verify `STORE` UUID has not rotated.
//! 2. Resolve the latest accepted L1 [`Manifest`] (`resolve_latest_manifest_keyed`)
//!    and scan per-writer L0 WAL segments (`scan_writer_slots`), stopping
//!    cleanly at the first gap or corrupt segment per writer.
//! 3. Load active recalls from `provenance/recalls/` and
//!    `<domain>/provenance/recalls/`, overlay newly validated WAL entries onto
//!    L1 records, and apply compaction-time retention
//!    ([`plan_compaction_retention`]) using server-clamped `ns = "access"`
//!    touches strictly from `trusted_touch_writers`.
//! 4. When new WAL entries arrived (or no manifest exists yet):
//!    - Upload immutable `pack-dir` shards and root index (`CatalogKey::PackDir`)
//!    - Upload immutable multimap leaf shards (`CatalogKey::HotcacheShard`)
//!    - Upload immutable [`Hotcache`] (`CatalogKey::Hotcache`)
//!    - Re-check fencing & `STORE` UUID, then create immutable L1 [`Manifest`]
//!      (`CatalogKey::Manifest`)
//!    - Create immutable signed epoch-keyed [`Snapshot`] (`CatalogKey::Snapshot`)
//!    - Create/swap signed short-TTL [`Timestamp`] (`CatalogKey::Timestamp`)
//!    - Best-effort create/swap `_latest` hint (`CatalogKey::ManifestLatest`)
//! 5. When no new WAL segments arrived and a latest manifest + snapshot already
//!    exist, refresh the signed [`Timestamp`] so `FreshnessMode::Strict`
//!    readers remain live.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use ed25519_dalek::SigningKey;
use terrane_authz::{Ed25519TokenScheme, Envelope};
use terrane_catalog::hotcache::{
    HOTCACHE_DOMAIN, Hotcache, bloom_bit_index, build_hotcache_with_shards,
};
use terrane_catalog::multimap::{
    CompactLease, MULTIMAP_SHARD_LIMIT, Manifest, Record, SHARD_DOMAIN, ZoneShardMeta,
    composite_key, decode_shard, encode_shard, is_valid_multimap, manifest_hash,
    overlay_attributed, prolly_boundary_record_key, prolly_leaf_shards, renew_lease,
    resolve_latest_manifest_keyed, shard_tree_root, takeover_lease,
};
use terrane_catalog::pack_dir::{
    PackDirEntry, PackLocation, decode_pack_dir_index, encode_pack_dir_index,
    encode_pack_dir_shard, normalize_pack_dir, pack_dir_tree_root, prolly_pack_dir_shards,
};
use terrane_catalog::provenance::{ScopedLabel, TrustScope, Variant};
use terrane_catalog::recall::{RecallEntry, RecallSet, Snapshot, Timestamp, canonicalize_recalls};
use terrane_catalog::retention::{
    NsRetention, RetentionPolicy, extract_access_touches, plan_compaction_retention,
};
use terrane_catalog::wal::{
    AttributedEntry, Budget, GENESIS_HASH, OverlayResult, PulledSegment, PulledSlot, WalSegment,
    Watermark, attribute_segment, domain_hash, scan_writer_slots, segment_hash, validate_segment,
};
use terrane_core::base::Digest;
use terrane_format::commit::{Ed25519StrictScheme, SignatureScheme};
use terrane_format::domain::Domain;
use terrane_format::keys::{CatalogKey, NONCE_BYTES, StoreKey};
use terrane_format::records::StoreRecord;
use terrane_format::wal_keys::WalKey;
use terrane_pack::decode_index;
use terrane_store::{
    Clock, CreateOutcome, NonceSource, ObjectStore, OpenMode, StoreOp, SwapOutcome, TypedStore,
};

use crate::error::CompactError;

/// Default Hotcache Bloom filter size in bits (`65_536` = 8 KiB).
pub const DEFAULT_BLOOM_BITS: usize = 65_536;

/// Default per-domain compaction lease term in seconds.
pub const DEFAULT_LEASE_TERM_SECS: u64 = 120;

/// Default monotonic `CLOCK_BOOTTIME` safety margin in seconds.
pub const DEFAULT_LEASE_MARGIN_SECS: u64 = 30;

/// Default signed `Timestamp` TTL in seconds (10 minutes).
pub const DEFAULT_TIMESTAMP_TTL_SECS: u64 = 600;

/// Maximum number of concurrent object-store requests in flight during a
/// compaction tick.
const COMPACT_IO_CONCURRENCY: usize = 16;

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

/// Distinct Ed25519 signing seeds for `Snapshot` and `Timestamp` authorities.
///
/// The two seeds must be strictly distinct (never sharing a key or reusing
/// token-issuer/client keys).
#[derive(Clone)]
pub struct CompactorKeys {
    /// 32-byte Ed25519 seed exclusively signing epoch-keyed `Snapshot` records.
    snapshot_seed: [u8; 32],
    /// 32-byte Ed25519 seed exclusively signing short-TTL `Timestamp` records.
    timestamp_seed: [u8; 32],
}

impl std::fmt::Debug for CompactorKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompactorKeys")
            .field("snapshot_pub", &self.snapshot_public_key())
            .field("timestamp_pub", &self.timestamp_public_key())
            .finish()
    }
}

impl CompactorKeys {
    /// Constructs a validated key pair, rejecting identical seeds.
    ///
    /// # Errors
    ///
    /// Returns [`CompactError::InvalidConfig`] when `snapshot_seed == timestamp_seed`.
    pub fn new(snapshot_seed: [u8; 32], timestamp_seed: [u8; 32]) -> Result<Self, CompactError> {
        if snapshot_seed == timestamp_seed {
            return Err(CompactError::InvalidConfig {
                reason: "snapshot_key_file and ts_key_file must contain distinct Ed25519 seeds",
            });
        }
        Ok(Self {
            snapshot_seed,
            timestamp_seed,
        })
    }

    /// Loads both seeds from disk and verifies they are distinct.
    ///
    /// # Errors
    ///
    /// Returns [`CompactError::Io`] or [`CompactError::InvalidConfig`].
    pub fn from_files(snapshot_path: &Path, ts_path: &Path) -> Result<Self, CompactError> {
        let snapshot_seed = load_ed25519_seed(snapshot_path)?;
        let timestamp_seed = load_ed25519_seed(ts_path)?;
        Self::new(snapshot_seed, timestamp_seed)
    }

    /// Returns the 32-byte Ed25519 verifying key for `Snapshot` records.
    #[must_use]
    pub fn snapshot_public_key(&self) -> Vec<u8> {
        SigningKey::from_bytes(&self.snapshot_seed)
            .verifying_key()
            .to_bytes()
            .to_vec()
    }

    /// Returns the 32-byte Ed25519 verifying key for `Timestamp` records.
    #[must_use]
    pub fn timestamp_public_key(&self) -> Vec<u8> {
        SigningKey::from_bytes(&self.timestamp_seed)
            .verifying_key()
            .to_bytes()
            .to_vec()
    }
}

impl Drop for CompactorKeys {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.snapshot_seed.zeroize();
        self.timestamp_seed.zeroize();
    }
}

/// Loads a 32-byte Ed25519 secret seed from `path`, enforcing
/// `O_NOFOLLOW | O_CLOEXEC`, regular file type, and mode `0600`
/// (`(mode & 0o077) == 0`). Accepts either raw 32 bytes or trimmed 64-character
/// hex text.
///
/// # Errors
///
/// Returns [`CompactError::Io`] on read failure or [`CompactError::InvalidConfig`]
/// if the file has insecure permissions, is not a regular file, or does not
/// contain a valid 32-byte seed.
pub fn load_ed25519_seed(path: &Path) -> Result<[u8; 32], CompactError> {
    use terrane_config::secret::{SecretError, SecretSeed};

    let seed = SecretSeed::load_ed25519_file(path).map_err(|err| match err {
        SecretError::Io(io_err) => CompactError::Io(io_err),
        SecretError::InsecurePermissions { .. } => CompactError::InvalidConfig {
            reason: "refusing Ed25519 key file with insecure permissions (expected mode 0600)",
        },
        SecretError::NotRegularFile => CompactError::InvalidConfig {
            reason: "refusing non-regular Ed25519 key file",
        },
        SecretError::InvalidSeedFormat | SecretError::FileTooLarge | SecretError::InvalidPath => {
            CompactError::InvalidConfig {
                reason: "Ed25519 key file must contain 32 raw bytes or 64 hex characters",
            }
        }
    })?;
    Ok(*seed.as_bytes())
}

/// Configuration for [`Compactor`].
#[derive(Debug, Clone)]
pub struct CompactorConfig {
    /// Operator-facing holder identity written into `<domain>/leases/compact`.
    pub holder: String,
    /// Disclosure domain compacted by this instance.
    pub domain: Domain,
    /// Distinct Ed25519 signing seeds for `Snapshot` and `Timestamp`.
    pub keys: CompactorKeys,
    /// Trusted token issuer public keys used to cryptographically validate WAL
    /// segment capability tokens (required; non-empty 32-byte Ed25519 keys).
    pub issuer_keys: Vec<Vec<u8>>,
    /// Trusted `ns = "access"` touch writer token IDs allowed to refresh LRU
    /// `last_used` timestamps during retention planning.
    pub trusted_touch_writers: BTreeSet<Digest>,
    /// Per-namespace retention rules (`ns_bytes -> NsRetention`).
    pub retention_by_ns: BTreeMap<Vec<u8>, NsRetention>,
    /// WAL segment validation budget.
    pub wal_budget: Budget,
    /// Hotcache Bloom filter size in bits (`> 0`).
    pub bloom_bits: usize,
    /// Short-TTL `Timestamp` validity duration in seconds (`> 0`).
    pub timestamp_ttl_secs: u64,
    /// Lease duration in seconds per acquisition or renewal.
    pub lease_term_secs: u64,
    /// Monotonic `CLOCK_BOOTTIME` safety margin in seconds (`< lease_term_secs`).
    pub lease_margin_secs: u64,
    /// When `true`, compute compaction outputs without writing to the store.
    pub dry_run: bool,
}

impl CompactorConfig {
    /// Constructs a [`CompactorConfig`] with standard production defaults for
    /// `domain` and `keys`.
    #[must_use]
    pub fn with_defaults(holder: impl Into<String>, domain: Domain, keys: CompactorKeys) -> Self {
        Self {
            holder: holder.into(),
            domain,
            keys,
            issuer_keys: Vec::new(),
            trusted_touch_writers: BTreeSet::new(),
            retention_by_ns: BTreeMap::new(),
            wal_budget: Budget::standard(),
            bloom_bits: DEFAULT_BLOOM_BITS,
            timestamp_ttl_secs: DEFAULT_TIMESTAMP_TTL_SECS,
            lease_term_secs: DEFAULT_LEASE_TERM_SECS,
            lease_margin_secs: DEFAULT_LEASE_MARGIN_SECS,
            dry_run: false,
        }
    }

    /// Validates domain, holder, Bloom size, timestamp TTL, and lease fencing bounds.
    ///
    /// # Errors
    ///
    /// Returns [`CompactError::InvalidConfig`] on any invalid field.
    pub fn validate(&self) -> Result<(), CompactError> {
        if self.holder.is_empty() {
            return Err(CompactError::InvalidConfig {
                reason: "holder name must be non-empty",
            });
        }
        if !self.domain.is_valid() {
            return Err(CompactError::InvalidConfig {
                reason: "domain is invalid",
            });
        }
        if self.bloom_bits == 0 {
            return Err(CompactError::InvalidConfig {
                reason: "bloom_bits must be strictly positive",
            });
        }
        if self.timestamp_ttl_secs == 0 {
            return Err(CompactError::InvalidConfig {
                reason: "timestamp_ttl_secs must be strictly positive",
            });
        }
        if self.lease_term_secs == 0 || self.lease_margin_secs >= self.lease_term_secs {
            return Err(CompactError::InvalidConfig {
                reason: "lease_margin_secs must be strictly less than lease_term_secs",
            });
        }
        if self.issuer_keys.is_empty() || self.issuer_keys.iter().any(|k| k.len() != 32) {
            return Err(CompactError::InvalidConfig {
                reason: "issuer_keys must contain at least one 32-byte Ed25519 public key",
            });
        }
        Ok(())
    }
}

/// Active per-domain compaction lease held by a [`Compactor`].
#[derive(Debug, Clone)]
pub struct ActiveCompactLease {
    /// Store descriptor read from `STORE` at lease acquisition time.
    pub store_record: StoreRecord,
    /// Active `<domain>/leases/compact` lease payload.
    pub lease: CompactLease,
    /// Current entity tag of `<domain>/leases/compact`.
    pub etag: String,
    /// Hard monotonic `CLOCK_BOOTTIME` deadline after which no write may proceed.
    pub fencing_deadline_boottime: u64,
    /// Most recent store clock observed while acquiring or renewing the lease.
    pub store_now: u64,
}

impl ActiveCompactLease {
    /// Verifies `clock.boottime_secs() < self.fencing_deadline_boottime`.
    ///
    /// # Errors
    ///
    /// Returns [`CompactError::LeaseFencingExpired`] once the fencing deadline passes.
    pub fn ensure_fenced(&self, clock: &dyn Clock) -> Result<(), CompactError> {
        if clock.boottime_secs() >= self.fencing_deadline_boottime {
            return Err(CompactError::LeaseFencingExpired);
        }
        Ok(())
    }
}

/// Summary counters returned by [`Compactor::run_once`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CompactReport {
    /// Active compaction lease epoch.
    pub lease_epoch: u64,
    /// Published manifest sequence (either newly compacted or existing on timestamp-only refresh).
    pub manifest_seq: u64,
    /// Whether a new L1 manifest + snapshot were committed in this tick.
    pub compacted: bool,
    /// Whether the signed `Timestamp` was created or refreshed in this tick.
    pub timestamp_refreshed: bool,
    /// Number of newly validated L0 WAL segments folded into L1.
    pub wal_segments_folded: usize,
    /// Number of writers whose WAL chain stopped at a gap or corrupt segment.
    pub quarantined_writers: usize,
    /// Number of L1 multimap records retained after compaction retention.
    pub records_retained: usize,
    /// Number of variants evicted by compaction retention.
    pub variants_evicted: usize,
    /// Number of external multimap shards uploaded.
    pub shards_uploaded: usize,
    /// Number of `pack-dir` shards uploaded.
    pub pack_dir_shards_uploaded: usize,
    /// Number of active recall entries committed into the Snapshot.
    pub active_recalls: usize,
}

/// Non-deleting L0 WAL → L1 Prolly multimap compactor over a [`TypedStore`].
pub struct Compactor<B: ObjectStore> {
    store: TypedStore<B>,
    clock: Arc<dyn Clock>,
    config: CompactorConfig,
}

impl<B: ObjectStore> Compactor<B> {
    /// Probes `backend` with the 9-step `createSwap` probe (never issuing
    /// `DELETE`) and constructs a [`Compactor`].
    ///
    /// # Errors
    ///
    /// Returns [`CompactError::UnsupportedStoreMode`] if the backend fails the
    /// 9-step `createSwap` probe, or [`CompactError::InvalidConfig`] on invalid config.
    pub async fn open(
        backend: B,
        probe_prefix: &str,
        nonces: &dyn NonceSource,
        clock: Arc<dyn Clock>,
        config: CompactorConfig,
    ) -> Result<Self, CompactError> {
        config.validate()?;
        let store = TypedStore::open_create_swap(backend, probe_prefix, nonces).await?;
        if !store.mode().allows(StoreOp::Create) || !store.mode().allows(StoreOp::Swap) {
            return Err(CompactError::UnsupportedStoreMode);
        }
        Ok(Self {
            store,
            clock,
            config,
        })
    }

    /// Constructs a [`Compactor`] from an already-probed [`TypedStore`].
    ///
    /// # Errors
    ///
    /// Returns [`CompactError::UnsupportedStoreMode`] if `store.mode()` does
    /// not permit both `Create` and `Swap`, or [`CompactError::InvalidConfig`]
    /// on invalid config.
    pub fn from_store(
        store: TypedStore<B>,
        clock: Arc<dyn Clock>,
        config: CompactorConfig,
    ) -> Result<Self, CompactError> {
        config.validate()?;
        if store.mode() != OpenMode::CreateSwap && store.mode() != OpenMode::ReadWrite {
            return Err(CompactError::UnsupportedStoreMode);
        }
        Ok(Self {
            store,
            clock,
            config,
        })
    }

    /// Returns a shared reference to the underlying [`TypedStore`].
    #[must_use]
    pub const fn store(&self) -> &TypedStore<B> {
        &self.store
    }

    fn compute_fencing_deadline(&self, boot_before: u64) -> u64 {
        boot_before.saturating_add(
            self.config
                .lease_term_secs
                .saturating_sub(self.config.lease_margin_secs),
        )
    }

    fn lease_key(&self) -> Result<String, CompactError> {
        Ok((CatalogKey::CompactLease {
            domain: self.config.domain.clone(),
        })
        .render()?)
    }

    async fn read_store_record(&self) -> Result<(StoreRecord, u64), CompactError> {
        let Some(res) = self.store.get(&StoreKey::Store).await? else {
            return Err(CompactError::MissingStoreRecord);
        };
        let rec = StoreRecord::decode(&res.value)?;
        Ok((rec, res.store_now))
    }

    async fn verify_store_uuid(&self, active: &ActiveCompactLease) -> Result<u64, CompactError> {
        active.ensure_fenced(self.clock.as_ref())?;
        let (current, store_now) = self.read_store_record().await?;
        if current.uuid != active.store_record.uuid {
            return Err(CompactError::StoreUuidRotated);
        }
        Ok(store_now)
    }

    async fn observed_max_manifest_epoch(&self) -> Result<u64, CompactError> {
        let dom_str = self.config.domain.render()?;
        let prefix = format!("{dom_str}/manifests/");
        let mut max_ep = 0u64;
        for entry in self.store.list_prefix(&prefix).await? {
            if let Ok(CatalogKey::Manifest { domain, epoch, .. }) = CatalogKey::parse(&entry.key)
                && domain == self.config.domain
            {
                max_ep = max_ep.max(epoch);
            }
        }
        Ok(max_ep)
    }

    /// Acquires or takes over `<domain>/leases/compact`.
    ///
    /// # Errors
    ///
    /// Returns [`CompactError`] if `STORE` is missing, another compactor holds
    /// an unexpired lease, or the CAS loses a race.
    pub async fn acquire_lease(&self) -> Result<ActiveCompactLease, CompactError> {
        self.config.validate()?;
        let (store_record, _) = self.read_store_record().await?;
        let observed_max_epoch = self.observed_max_manifest_epoch().await?;
        let lease_key = self.lease_key()?;
        let boot_before = self.clock.boottime_secs();
        let existing = self.store.backend().get(&lease_key).await?;

        match existing {
            None => {
                let (fresh_store, store_now) = self.read_store_record().await?;
                if fresh_store.uuid != store_record.uuid {
                    return Err(CompactError::StoreUuidRotated);
                }
                let lease = takeover_lease(
                    &fresh_store.uuid,
                    None,
                    self.config.holder.as_bytes(),
                    store_now,
                    self.config.lease_term_secs,
                    self.config.lease_margin_secs,
                    observed_max_epoch,
                )
                .ok_or(CompactError::InvalidConfig {
                    reason: "failed to construct initial compaction lease",
                })?;
                let encoded = Bytes::from(lease.encode()?);
                match self.store.backend().create(&lease_key, encoded).await? {
                    CreateOutcome::Created { etag, store_now } => Ok(ActiveCompactLease {
                        store_record: fresh_store,
                        lease,
                        etag,
                        fencing_deadline_boottime: self.compute_fencing_deadline(boot_before),
                        store_now,
                    }),
                    CreateOutcome::Taken => Err(CompactError::LeaseLost),
                }
            }
            Some(existing_res) => {
                let current = CompactLease::decode(&existing_res.value)?;
                let store_now = existing_res.store_now;
                if !CompactLease::is_vacant(&store_record.uuid, store_now, Some(&current)) {
                    return Err(CompactError::LeaseHeldByOther {
                        domain: self.config.domain.render()?,
                        holder: String::from_utf8_lossy(&current.holder).into_owned(),
                        expiry: current.expires_at,
                    });
                }
                let next = takeover_lease(
                    &store_record.uuid,
                    Some(&current),
                    self.config.holder.as_bytes(),
                    store_now,
                    self.config.lease_term_secs,
                    self.config.lease_margin_secs,
                    observed_max_epoch,
                )
                .ok_or(CompactError::LeaseLost)?;
                let encoded = Bytes::from(next.encode()?);
                match self
                    .store
                    .backend()
                    .swap(&lease_key, &existing_res.etag, encoded)
                    .await?
                {
                    SwapOutcome::Swapped { etag, store_now } => Ok(ActiveCompactLease {
                        store_record,
                        lease: next,
                        etag,
                        fencing_deadline_boottime: self.compute_fencing_deadline(boot_before),
                        store_now,
                    }),
                    SwapOutcome::Mismatch => Err(CompactError::LeaseLost),
                }
            }
        }
    }

    /// Renews an active `<domain>/leases/compact` in place, aborting if `STORE`
    /// UUID rotated or the fencing deadline passed.
    ///
    /// # Errors
    ///
    /// Returns [`CompactError`] on fencing expiry, UUID rotation, or CAS conflict.
    pub async fn renew_active_lease(
        &self,
        active: &mut ActiveCompactLease,
    ) -> Result<(), CompactError> {
        let boot_before = self.clock.boottime_secs();
        let store_now = self.verify_store_uuid(active).await?;
        let Some(renewed) = renew_lease(
            &active.lease,
            &active.store_record.uuid,
            self.config.holder.as_bytes(),
            active.lease.epoch,
            store_now,
            self.config.lease_term_secs,
        ) else {
            return Err(CompactError::LeaseFencingExpired);
        };
        let lease_key = self.lease_key()?;
        let encoded = Bytes::from(renewed.encode()?);
        match self
            .store
            .backend()
            .swap(&lease_key, &active.etag, encoded)
            .await?
        {
            SwapOutcome::Swapped { etag, store_now } => {
                active.lease = renewed;
                active.etag = etag;
                active.store_now = store_now;
                active.fencing_deadline_boottime = self.compute_fencing_deadline(boot_before);
                Ok(())
            }
            SwapOutcome::Mismatch => Err(CompactError::LeaseLost),
        }
    }

    /// Atomically advances the active lease's fencing epoch strictly above
    /// `min_epoch` (e.g., to step past an orphaned snapshot-less manifest slot)
    /// while preserving lease ownership via CAS.
    async fn advance_lease_epoch(
        &self,
        active: &mut ActiveCompactLease,
        min_epoch: u64,
    ) -> Result<(), CompactError> {
        let boot_before = self.clock.boottime_secs();
        let store_now = self.verify_store_uuid(active).await?;
        if !active.lease.permits(
            &active.store_record.uuid,
            self.config.holder.as_bytes(),
            active.lease.epoch,
            store_now,
        ) {
            return Err(CompactError::LeaseFencingExpired);
        }
        let next_epoch = active
            .lease
            .epoch
            .max(min_epoch)
            .checked_add(1)
            .ok_or(CompactError::LeaseLost)?;
        let new_expires = store_now
            .checked_add(self.config.lease_term_secs)
            .ok_or(CompactError::LeaseLost)?
            .max(active.lease.expires_at);
        let advanced = CompactLease {
            epoch: next_epoch,
            expires_at: new_expires,
            ..active.lease.clone()
        };
        let lease_key = self.lease_key()?;
        let encoded = Bytes::from(advanced.encode()?);
        match self
            .store
            .backend()
            .swap(&lease_key, &active.etag, encoded)
            .await?
        {
            SwapOutcome::Swapped { etag, store_now } => {
                active.lease = advanced;
                active.etag = etag;
                active.store_now = store_now;
                active.fencing_deadline_boottime = self.compute_fencing_deadline(boot_before);
                Ok(())
            }
            SwapOutcome::Mismatch => Err(CompactError::LeaseLost),
        }
    }

    /// Runs a single compaction (or timestamp-refresh) tick, acquiring a fresh
    /// per-domain compaction lease first.
    ///
    /// # Errors
    ///
    /// Returns [`CompactError`] on lease contention, fencing expiry, UUID
    /// rotation, or store I/O failures.
    pub async fn run_once(&self) -> Result<CompactReport, CompactError> {
        let mut lease = None;
        self.run_once_with_lease(&mut lease).await
    }

    async fn dry_run_lease(&self) -> Result<ActiveCompactLease, CompactError> {
        let boot_before = self.clock.boottime_secs();
        let (store_record, store_now) = self.read_store_record().await?;
        let observed_max_epoch = self.observed_max_manifest_epoch().await?;
        let lease = takeover_lease(
            &store_record.uuid,
            None,
            self.config.holder.as_bytes(),
            store_now,
            self.config.lease_term_secs,
            self.config.lease_margin_secs,
            observed_max_epoch,
        )
        .ok_or(CompactError::InvalidConfig {
            reason: "failed to construct dry-run compaction lease",
        })?;
        Ok(ActiveCompactLease {
            store_record,
            lease,
            etag: String::new(),
            fencing_deadline_boottime: self.compute_fencing_deadline(boot_before),
            store_now,
        })
    }

    /// Runs a single compaction (or timestamp-refresh) tick reusing
    /// `held_lease` when still fenced.
    ///
    /// # Errors
    ///
    /// Returns [`CompactError`] on lease, fencing, UUID rotation, or store errors.
    pub async fn run_once_with_lease(
        &self,
        held_lease: &mut Option<ActiveCompactLease>,
    ) -> Result<CompactReport, CompactError> {
        self.config.validate()?;
        if self.config.dry_run {
            let mut lease = self.dry_run_lease().await?;
            return self.execute_tick(&mut lease).await;
        }
        let mut lease = match held_lease.take() {
            Some(mut existing) => match self.renew_active_lease(&mut existing).await {
                Ok(()) => existing,
                Err(CompactError::LeaseFencingExpired | CompactError::LeaseLost) => {
                    self.acquire_lease().await?
                }
                Err(err) => return Err(err),
            },
            None => self.acquire_lease().await?,
        };

        let result = self.execute_tick(&mut lease).await;
        if result.is_ok() || matches!(result, Err(CompactError::ManifestVanished { .. })) {
            *held_lease = Some(lease);
        }
        result
    }

    #[allow(clippy::too_many_lines)]
    async fn execute_tick(
        &self,
        lease: &mut ActiveCompactLease,
    ) -> Result<CompactReport, CompactError> {
        let mut report = CompactReport {
            lease_epoch: lease.lease.epoch,
            ..CompactReport::default()
        };

        let dom_str = self.config.domain.render()?;
        let catalog_id = lease.store_record.catalog_id().to_vec();

        // 1. Resolve latest accepted L1 manifest for this domain, requiring a
        //    companion Snapshot object and failing closed on equivocation.
        let manifest_prefix = format!("{dom_str}/manifests/");
        let snapshot_prefix = format!("{dom_str}/provenance/snapshots/");
        let wal_prefix = format!("{dom_str}/wal/");
        let (manifest_entries, snapshot_entries, wal_entries) = tokio::try_join!(
            self.store.list_prefix(&manifest_prefix),
            self.store.list_prefix(&snapshot_prefix),
            self.store.list_prefix(&wal_prefix),
        )?;
        let mut snapshot_slots: BTreeSet<(u64, u64)> = BTreeSet::new();
        for entry in &snapshot_entries {
            if let Ok(CatalogKey::Snapshot { domain, epoch, seq }) = CatalogKey::parse(&entry.key)
                && domain == self.config.domain
            {
                snapshot_slots.insert((epoch, seq));
            }
        }
        let mut listed_manifest_slots: BTreeSet<(u64, u64)> = BTreeSet::new();
        let mut max_listed_manifest_epoch: u64 = 0;
        let manifest_keys: Vec<String> = manifest_entries
            .iter()
            .filter_map(|entry| {
                if let Ok(CatalogKey::Manifest { domain, epoch, seq }) =
                    CatalogKey::parse(&entry.key)
                    && domain == self.config.domain
                {
                    listed_manifest_slots.insert((epoch, seq));
                    max_listed_manifest_epoch = max_listed_manifest_epoch.max(epoch);
                    Some(entry.key.clone())
                } else {
                    None
                }
            })
            .collect();
        let manifest_futs: Vec<_> = manifest_keys
            .iter()
            .map(|key| async move {
                let res = self
                    .store
                    .backend()
                    .get(key)
                    .await?
                    .ok_or_else(|| CompactError::ManifestVanished { key: key.clone() })?;
                let m = Manifest::decode(&res.value)?;
                Ok::<_, CompactError>((key.as_bytes().to_vec(), m))
            })
            .collect();
        let mut keyed_manifests: Vec<(Vec<u8>, Manifest)> = Vec::with_capacity(manifest_keys.len());
        for item in run_bounded(manifest_futs, COMPACT_IO_CONCURRENCY).await {
            keyed_manifests.push(item?);
        }
        let latest_manifest = resolve_latest_manifest_keyed(
            &catalog_id,
            &self.config.domain,
            |m| snapshot_slots.contains(&(m.compactor_epoch, m.seq)),
            None,
            &keyed_manifests,
        );
        if !keyed_manifests.is_empty() && latest_manifest.is_none() {
            let has_snapshot_backed = keyed_manifests.iter().any(|(_, m)| {
                m.catalog_id == catalog_id
                    && m.domain == self.config.domain
                    && m.is_well_formed()
                    && snapshot_slots.contains(&(m.compactor_epoch, m.seq))
            });
            if has_snapshot_backed {
                return Err(CompactError::CorruptCatalogState {
                    detail: format!(
                        "domain `{dom_str}` has {} manifest(s) with snapshot(s) but none could be resolved (equivocation or broken chain)",
                        keyed_manifests.len()
                    ),
                });
            }
            // All listed manifests lack a companion Snapshot (e.g., an earlier
            // compactor crashed after writing `seq = 1` Manifest and before
            // writing its Snapshot). Treat as no accepted manifest yet so a new
            // epoch writes `(epoch + 1, seq = 1)` + Snapshot cleanly rather
            // than permanently bricking the domain.
            tracing::warn!(
                domain = %dom_str,
                orphan_manifests = keyed_manifests.len(),
                "ignoring orphaned snapshot-less manifests and compacting fresh from seq = 1"
            );
        }

        // 2. Scan per-writer L0 WAL slots starting at each writer's committed
        //    watermark (`seq >= wm.seq`) so `scan_writer_slots` detects
        //    watermark-boundary equivocation or corruption while skipping
        //    strictly older already-compacted WALs (`seq < wm.seq`).
        let mut new_watermarks: BTreeMap<Vec<u8>, Watermark> = BTreeMap::new();
        if let Some(prev) = &latest_manifest {
            for (w, wm) in &prev.watermarks {
                new_watermarks.insert(w.clone(), *wm);
            }
        }

        let mut pending_wal_specs: Vec<(Vec<u8>, u64, u64, String)> = Vec::new();
        let mut wal_delta_index_keys: BTreeMap<(Vec<u8>, Digest, [u8; NONCE_BYTES]), String> =
            BTreeMap::new();

        for entry in &wal_entries {
            if let Ok(wkey) = WalKey::parse(&entry.key) {
                match wkey {
                    WalKey::Segment {
                        domain,
                        writer,
                        seq,
                    } if domain == self.config.domain => {
                        let wm_seq = new_watermarks.get(&writer).map_or(0, |wm| wm.seq);
                        if seq < wm_seq {
                            continue;
                        }
                        pending_wal_specs.push((writer, seq, entry.modified, entry.key.clone()));
                    }
                    WalKey::DeltaIndex {
                        domain,
                        writer,
                        id,
                        nonce,
                    } if domain == self.config.domain => {
                        wal_delta_index_keys.insert((writer, id, nonce), entry.key.clone());
                    }
                    _ => {}
                }
            }
        }

        let wal_futs: Vec<_> = pending_wal_specs
            .into_iter()
            .map(|(writer, seq, modified, key)| {
                let cid = &catalog_id;
                async move {
                    let slot = match self.store.backend().get(&key).await? {
                        Some(res) => match WalSegment::decode(&res.value) {
                            Ok(seg) => {
                                let ps = PulledSegment {
                                    key_seq: seq,
                                    server_created_at: modified,
                                    segment: seg,
                                };
                                if ps.segment.header.writer_id == writer
                                    && self.validate_pulled_segment(cid, &ps)
                                {
                                    Some(PulledSlot::Valid(Box::new(ps)))
                                } else {
                                    Some(PulledSlot::Corrupt(seq))
                                }
                            }
                            Err(_) => Some(PulledSlot::Corrupt(seq)),
                        },
                        None => None,
                    };
                    Ok::<_, CompactError>((writer, slot))
                }
            })
            .collect();
        let mut slots_by_writer: BTreeMap<Vec<u8>, Vec<PulledSlot>> = BTreeMap::new();
        for item in run_bounded(wal_futs, COMPACT_IO_CONCURRENCY).await {
            let (writer, maybe_slot) = item?;
            if let Some(slot) = maybe_slot {
                slots_by_writer.entry(writer).or_default().push(slot);
            }
        }

        let mut new_attributed: Vec<AttributedEntry> = Vec::new();
        let mut newly_compacted_deltas: Vec<(Vec<u8>, Digest, [u8; NONCE_BYTES])> = Vec::new();

        for (writer, slots) in slots_by_writer {
            let wm = new_watermarks
                .get(&writer)
                .copied()
                .unwrap_or(Watermark::EMPTY);
            match scan_writer_slots(&writer, wm, &slots) {
                OverlayResult::Ok { entries, tip } => {
                    for slot in &slots {
                        if let PulledSlot::Valid(ps) = slot
                            && ps.segment.header.seq > wm.seq
                            && ps.segment.header.seq <= tip.seq
                        {
                            for (pid, nonce) in &ps.segment.header.delta_packs {
                                if let Ok(nonce_arr) =
                                    <[u8; NONCE_BYTES]>::try_from(nonce.as_slice())
                                {
                                    newly_compacted_deltas.push((writer.clone(), *pid, nonce_arr));
                                }
                            }
                            report.wal_segments_folded += 1;
                        }
                    }
                    new_attributed.extend(entries);
                    if tip.seq > wm.seq {
                        new_watermarks.insert(writer, tip);
                    }
                }
                OverlayResult::GapDetected { .. } | OverlayResult::CorruptChain { .. } => {
                    // Isolate faulty writer cleanly: fold only the unambiguous
                    // contiguous valid prefix strictly before any gap, corrupt
                    // slot, or equivocating duplicate seq, and never advance
                    // past a compromised watermark boundary.
                    let (prefix_entries, prefix_deltas, prefix_wm, folded) =
                        fold_contiguous_valid_prefix(&writer, wm, &slots);
                    new_attributed.extend(prefix_entries);
                    newly_compacted_deltas.extend(prefix_deltas);
                    report.wal_segments_folded += folded;
                    if prefix_wm.seq > wm.seq {
                        new_watermarks.insert(writer, prefix_wm);
                    }
                    report.quarantined_writers += 1;
                }
            }
        }

        // 3. Load active recalls (global + domain).
        let recalls = self.load_active_recalls(&dom_str).await?;
        report.active_recalls = recalls.entries.len();

        // Check if this is a timestamp-only refresh tick (existing manifest, no
        // new WAL segments, and recalls unchanged).
        if let Some(prev) = &latest_manifest
            && report.wal_segments_folded == 0
            && prev.recall_root == recalls.root()
        {
            report.manifest_seq = prev.seq;
            report.timestamp_refreshed = self
                .refresh_timestamp_for_manifest(lease, &catalog_id, prev, &recalls)
                .await?;
            return Ok(report);
        }

        // 4–7. Overlay new WAL entries onto L1, apply compaction retention,
        //      and build the new Hotcache + external Prolly shards.
        //
        //      When a prior manifest exists with matching recall_root,
        //      matching bloom_bits, and no TTL/quota retention rules that can
        //      evict untouched shards, run O(Delta) zone-map-guided incremental
        //      Prolly shard compaction: load, merge, and re-cut ONLY shards
        //      touched by `new_attributed` (expanding right until each run
        //      closes on a natural Prolly cut or limit boundary), producing a
        //      `tree_root` and `hotcache_hash` bit-for-bit identical to a full
        //      L1 rebuild.
        let store_now = self.verify_store_uuid(lease).await?;
        let dummy_env = empty_envelope();
        let auth_scheme = Ed25519TokenScheme::new(&dummy_env);

        let (prev_hc_opt, prev_shard_ids, prev_pack_dir_ids) = match &latest_manifest {
            Some(prev) => {
                let (hc, shard_ids, pd_ids) =
                    self.load_manifest_hotcache_and_pack_dir_ids(prev).await?;
                (Some(hc), shard_ids, pd_ids)
            }
            None => (None, BTreeSet::new(), BTreeSet::new()),
        };

        let mut loaded_shards: BTreeMap<usize, Vec<Record>> = BTreeMap::new();
        let can_try_incremental = latest_manifest.as_ref().is_some_and(|prev| {
            !new_attributed.is_empty()
                && prev.recall_root == recalls.root()
                && self
                    .config
                    .retention_by_ns
                    .values()
                    .all(|r| r.idle_ttl.is_none() && r.quota_bytes.is_none())
        }) && prev_hc_opt
            .as_ref()
            .is_some_and(|hc| hc.bloom_bits == self.config.bloom_bits && !hc.shards.is_empty());

        let incremental_result = if can_try_incremental && let Some(prev_hc) = prev_hc_opt.as_ref()
        {
            self.try_incremental_l1_compaction(
                prev_hc,
                &new_attributed,
                &recalls,
                store_now,
                &auth_scheme,
                &mut loaded_shards,
            )
            .await?
        } else {
            None
        };

        let (hotcache, external_shards) = if let Some((hc, touched_shards, retained_count)) =
            incremental_result
        {
            report.variants_evicted = 0;
            report.records_retained = retained_count;
            (hc, touched_shards)
        } else {
            let prev_records = if let Some(prev_hc) = prev_hc_opt.as_ref() {
                self.load_all_manifest_records(prev_hc, &mut loaded_shards)
                    .await?
            } else {
                Vec::new()
            };

            let overlaid = overlay_attributed(&auth_scheme, &prev_records, &new_attributed)?;

            // Run compaction-driven retention (server-clamped `ns = "access"`
            // touches strictly from `trusted_touch_writers`, TTL, priority-LRU).
            let mut touch_pairs: Vec<(Variant, u64)> = prev_records
                .iter()
                .filter(|rec| rec.rkey.ns.as_slice() == b"access")
                .map(|rec| (record_to_variant(rec), rec.val.attested_at))
                .collect();
            touch_pairs.extend(new_attributed.iter().filter_map(|attr| {
                terrane_catalog::multimap::record_of_attributed(&auth_scheme, attr)
                    .ok()
                    .map(|rec| (record_to_variant(&rec), attr.server_created_at))
            }));
            let trusted_writers = &self.config.trusted_touch_writers;
            let touches = extract_access_touches(
                |v| trusted_writers.contains(&v.writer_token_id),
                &recalls,
                &touch_pairs,
            );

            let all_variants: Vec<Variant> = overlaid.iter().map(record_to_variant).collect();
            let retention_by_ns = &self.config.retention_by_ns;
            let by_ns_fn = |ns: &[u8]| retention_by_ns.get(ns).copied().unwrap_or_default();
            let ns_rank_fn = |_: &[u8]| 0u64;
            let size_of_fn = |v: &Variant| u64::try_from(v.metadata.len()).unwrap_or(u64::MAX);
            let protected_fn = |_: &[Variant], _: &Variant| false;
            let prio_fn = |_: &Variant| 0u64;
            let policy = RetentionPolicy {
                by_ns: &by_ns_fn,
                ns_rank: &ns_rank_fn,
                size_of: &size_of_fn,
                protected_by_live: &protected_fn,
                eviction_priority: &prio_fn,
            };
            let plan =
                plan_compaction_retention(&policy, &recalls, &touches, store_now, &all_variants);
            report.variants_evicted = plan.evicted_variants.len();

            let surviving_keys: BTreeSet<(Vec<u8>, Vec<u8>, Digest)> = plan
                .surviving_variants
                .iter()
                .map(|v| (v.ns.clone(), v.key.clone(), v.variant_id))
                .collect();
            let retained_records: Vec<Record> = overlaid
                .into_iter()
                .filter(|r| {
                    surviving_keys.contains(&(
                        r.rkey.ns.clone(),
                        r.rkey.key.clone(),
                        r.rkey.variant_id,
                    ))
                })
                .collect();
            report.records_retained = retained_records.len();

            build_hotcache_with_shards(&retained_records, self.config.bloom_bits)?
        };

        // 6. Build consolidated `pack-dir` shards covering main packs & all
        //    live WAL delta packs under `<domain>/wal/`.
        let _ = &newly_compacted_deltas;
        let pack_dir_rows = self
            .build_pack_dir_rows(&dom_str, &wal_delta_index_keys)
            .await?;
        let pack_dir_shards = prolly_pack_dir_shards(&pack_dir_rows)?;
        let pack_dir_metas: Vec<_> = pack_dir_shards.iter().map(|(m, _)| m.clone()).collect();
        let pack_dir_root = pack_dir_tree_root(&pack_dir_metas)?;
        let pack_dir_index_bytes = encode_pack_dir_index(&pack_dir_metas)?;

        let hc_bytes = hotcache.encode()?;
        let hc_digest = domain_hash(HOTCACHE_DOMAIN, &hc_bytes);

        // 8. Construct next L1 Manifest, signed Snapshot, and signed Timestamp.
        let (next_seq, prev_seq, prev_hash) = match &latest_manifest {
            Some(prev) => (prev.seq.saturating_add(1), prev.seq, manifest_hash(prev)?),
            None => (1, 0, GENESIS_HASH),
        };
        if listed_manifest_slots.contains(&(lease.lease.epoch, next_seq)) {
            if self.config.dry_run {
                lease.lease.epoch = lease
                    .lease
                    .epoch
                    .max(max_listed_manifest_epoch)
                    .saturating_add(1);
            } else {
                self.advance_lease_epoch(lease, max_listed_manifest_epoch)
                    .await?;
            }
            report.lease_epoch = lease.lease.epoch;
        }
        let watermarks_vec: Vec<(Vec<u8>, Watermark)> = new_watermarks.into_iter().collect();
        let next_manifest = Manifest {
            catalog_id: catalog_id.clone(),
            domain: self.config.domain.clone(),
            seq: next_seq,
            prev_seq,
            prev_manifest_hash: prev_hash,
            tree_root: hotcache.root,
            pack_dir_root,
            watermarks: watermarks_vec,
            recall_root: recalls.root(),
            hotcache_hash: hc_digest,
            compactor_epoch: lease.lease.epoch,
            created_at: store_now,
        };
        let manifest_bytes = next_manifest.encode()?;

        let sig_scheme = Ed25519StrictScheme;
        let mut snapshot = Snapshot::of_manifest(&next_manifest, recalls, Vec::new(), Vec::new())?;
        snapshot.sign(&sig_scheme, &self.config.keys.snapshot_seed)?;
        let snap_bytes = snapshot.encode()?;
        let snap_digest = snapshot.digest()?;

        let mut timestamp = Timestamp {
            catalog_id,
            domain: self.config.domain.clone(),
            snapshot_seq: next_seq,
            snapshot_hash: snap_digest,
            issued_at: store_now,
            expires_at: store_now.saturating_add(self.config.timestamp_ttl_secs),
            signer: Vec::new(),
            signature: Vec::new(),
        };
        sign_timestamp(
            &sig_scheme,
            &self.config.keys.timestamp_seed,
            &mut timestamp,
        )?;
        let ts_bytes = timestamp.encode()?;

        // Filter out already-published content-addressed pack-dir & L1 shards.
        let new_pack_dir_shards: Vec<_> = pack_dir_shards
            .iter()
            .filter(|(meta, _)| !prev_pack_dir_ids.contains(&meta.node_id))
            .collect();
        let pack_dir_root_unchanged = latest_manifest
            .as_ref()
            .is_some_and(|prev| prev.pack_dir_root == pack_dir_root);
        let new_external_shards: Vec<_> = external_shards
            .iter()
            .filter(|(node_id, _)| !prev_shard_ids.contains(node_id))
            .collect();

        report.manifest_seq = next_seq;
        report.pack_dir_shards_uploaded = new_pack_dir_shards.len();
        report.shards_uploaded = new_external_shards.len();

        if self.config.dry_run {
            report.compacted = true;
            report.timestamp_refreshed = true;
            return Ok(report);
        }

        // ------------------------------------------------------------------
        // Strict crash-safe commit order (NO DELETE anywhere!):
        //   pack-dir shards & multimap shards (bounded concurrent)
        //   -> pack-dir root & Hotcache
        //   -> verify STORE UUID + fencing
        //   -> Manifest -> Snapshot -> Timestamp -> best-effort _latest.
        // ------------------------------------------------------------------
        lease.ensure_fenced(self.clock.as_ref())?;

        // Prepare and upload all new content-addressed shards concurrently.
        let mut shard_uploads: Vec<(String, Bytes)> =
            Vec::with_capacity(new_pack_dir_shards.len() + new_external_shards.len() + 2);
        for (meta, shard) in &new_pack_dir_shards {
            let key = (CatalogKey::PackDir {
                domain: self.config.domain.clone(),
                node_id: meta.node_id,
            })
            .render()?;
            let encoded = encode_pack_dir_shard(shard)?;
            shard_uploads.push((key, Bytes::from(encoded)));
        }
        for (node_id, records) in &new_external_shards {
            let key = (CatalogKey::HotcacheShard {
                domain: self.config.domain.clone(),
                node_id: *node_id,
            })
            .render()?;
            let encoded = encode_shard(records)?;
            shard_uploads.push((key, Bytes::from(encoded)));
        }
        if !shard_uploads.is_empty() {
            let lease_ref: &ActiveCompactLease = lease;
            let upload_futs: Vec<_> = shard_uploads
                .into_iter()
                .map(|(key, bytes)| async move {
                    lease_ref.ensure_fenced(self.clock.as_ref())?;
                    let _ = self.store.backend().create(&key, bytes).await?;
                    Ok::<(), CompactError>(())
                })
                .collect();
            for item in run_bounded(upload_futs, COMPACT_IO_CONCURRENCY).await {
                item?;
            }
        }

        // Upload pack-dir root (if changed) and Hotcache (if changed) after all
        // child shards exist, preserving create-before-reference order.
        let mut root_uploads: Vec<(String, Bytes)> = Vec::with_capacity(2);
        if !pack_dir_root_unchanged {
            let key = (CatalogKey::PackDir {
                domain: self.config.domain.clone(),
                node_id: pack_dir_root,
            })
            .render()?;
            root_uploads.push((key, Bytes::from(pack_dir_index_bytes)));
        }
        if !latest_manifest
            .as_ref()
            .is_some_and(|prev| prev.hotcache_hash == hc_digest)
        {
            let hc_key = (CatalogKey::Hotcache {
                domain: self.config.domain.clone(),
                digest: hc_digest,
            })
            .render()?;
            root_uploads.push((hc_key, Bytes::from(hc_bytes)));
        }
        if !root_uploads.is_empty() {
            let lease_ref: &ActiveCompactLease = lease;
            let root_futs: Vec<_> = root_uploads
                .into_iter()
                .map(|(key, bytes)| async move {
                    lease_ref.ensure_fenced(self.clock.as_ref())?;
                    let _ = self.store.backend().create(&key, bytes).await?;
                    Ok::<(), CompactError>(())
                })
                .collect();
            for item in run_bounded(root_futs, COMPACT_IO_CONCURRENCY).await {
                item?;
            }
        }

        // Single authoritative STORE UUID & fencing verification right before
        // publishing the visible Manifest + Snapshot + Timestamp commit.
        let _ = self.verify_store_uuid(lease).await?;

        {
            let m_key = (CatalogKey::Manifest {
                domain: self.config.domain.clone(),
                epoch: lease.lease.epoch,
                seq: next_seq,
            })
            .render()?;
            match self
                .store
                .backend()
                .create(&m_key, Bytes::from(manifest_bytes.clone()))
                .await?
            {
                CreateOutcome::Created { .. } => {}
                CreateOutcome::Taken => {
                    return Err(CompactError::ManifestSlotTaken {
                        epoch: lease.lease.epoch,
                        seq: next_seq,
                    });
                }
            }
        }

        {
            lease.ensure_fenced(self.clock.as_ref())?;
            let snap_key = (CatalogKey::Snapshot {
                domain: self.config.domain.clone(),
                epoch: lease.lease.epoch,
                seq: next_seq,
            })
            .render()?;
            let _ = self
                .store
                .backend()
                .create(&snap_key, Bytes::from(snap_bytes))
                .await?;
        }

        let ts_written = self
            .write_timestamp_cas_fenced(lease, Bytes::from(ts_bytes))
            .await?;
        self.write_latest_hint_best_effort_fenced(lease, Bytes::from(manifest_bytes))
            .await?;

        report.compacted = true;
        report.timestamp_refreshed = ts_written;
        Ok(report)
    }

    fn validate_pulled_segment(&self, catalog_id: &[u8], ps: &PulledSegment) -> bool {
        let dummy_env = empty_envelope();
        let auth_scheme = Ed25519TokenScheme::new(&dummy_env);
        validate_segment(
            &Ed25519StrictScheme,
            &auth_scheme,
            &self.config.issuer_keys,
            self.config.wal_budget,
            catalog_id,
            &self.config.domain,
            ps,
        )
    }

    async fn load_active_recalls(&self, dom_str: &str) -> Result<RecallSet, CompactError> {
        let global_prefix = "provenance/recalls/";
        let domain_prefix = format!("{dom_str}/provenance/recalls/");
        let (global_list, domain_list) = tokio::try_join!(
            self.store.list_prefix(global_prefix),
            self.store.list_prefix(&domain_prefix),
        )?;
        let keys: Vec<String> = global_list
            .into_iter()
            .chain(domain_list)
            .map(|item| item.key)
            .collect();
        let futs: Vec<_> = keys
            .into_iter()
            .map(|key| async move {
                if let Some(res) = self.store.backend().get(&key).await?
                    && let Ok(entry) = RecallEntry::decode(&res.value)
                    && entry.is_well_formed()
                {
                    return Ok::<_, CompactError>(Some(entry));
                }
                Ok(None)
            })
            .collect();
        let mut entries = Vec::new();
        for item in run_bounded(futs, COMPACT_IO_CONCURRENCY).await {
            if let Some(entry) = item? {
                entries.push(entry);
            }
        }
        Ok(RecallSet {
            entries: canonicalize_recalls(&entries),
        })
    }

    async fn load_manifest_hotcache_and_pack_dir_ids(
        &self,
        manifest: &Manifest,
    ) -> Result<(Hotcache, BTreeSet<Digest>, BTreeSet<Digest>), CompactError> {
        let hc_key = (CatalogKey::Hotcache {
            domain: self.config.domain.clone(),
            digest: manifest.hotcache_hash,
        })
        .render()?;
        let pd_root_key = (CatalogKey::PackDir {
            domain: self.config.domain.clone(),
            node_id: manifest.pack_dir_root,
        })
        .render()?;

        let (hc_res, pd_res) = tokio::try_join!(
            self.store.backend().get(&hc_key),
            self.store.backend().get(&pd_root_key),
        )?;

        let hc_res = hc_res.ok_or_else(|| CompactError::CorruptCatalogState {
            detail: format!("prior manifest hotcache `{hc_key}` is missing"),
        })?;
        // Hotcache::decode enforces strict canonical CBOR, so hashing the raw
        // verified bytes avoids a redundant re-encode.
        let hc = Hotcache::decode(&hc_res.value)?;
        if domain_hash(HOTCACHE_DOMAIN, &hc_res.value) != manifest.hotcache_hash {
            return Err(CompactError::CorruptCatalogState {
                detail: format!("hotcache `{hc_key}` digest mismatch"),
            });
        }
        if hc.root != manifest.tree_root || shard_tree_root(&hc.shards)? != manifest.tree_root {
            return Err(CompactError::CorruptCatalogState {
                detail: format!("hotcache `{hc_key}` shard tree root mismatch"),
            });
        }

        let mut prev_pack_dir_ids: BTreeSet<Digest> = BTreeSet::new();
        if let Some(pd_root_res) = pd_res
            && let Ok(pd_metas) = decode_pack_dir_index(&pd_root_res.value)
            && pack_dir_tree_root(&pd_metas).ok() == Some(manifest.pack_dir_root)
        {
            for sm in pd_metas {
                prev_pack_dir_ids.insert(sm.node_id);
            }
        }

        let prev_shard_ids: BTreeSet<Digest> = hc.shards.iter().map(|m| m.node_id).collect();
        Ok((hc, prev_shard_ids, prev_pack_dir_ids))
    }

    async fn fetch_shard_indices(
        &self,
        metas: &[ZoneShardMeta],
        indices: &[usize],
        loaded_shards: &mut BTreeMap<usize, Vec<Record>>,
    ) -> Result<(), CompactError> {
        let mut specs: Vec<(usize, String, Digest)> = Vec::new();
        for &idx in indices {
            if loaded_shards.contains_key(&idx) {
                continue;
            }
            let Some(meta) = metas.get(idx) else {
                continue;
            };
            let sh_key = (CatalogKey::HotcacheShard {
                domain: self.config.domain.clone(),
                node_id: meta.node_id,
            })
            .render()?;
            specs.push((idx, sh_key, meta.node_id));
        }
        if specs.is_empty() {
            return Ok(());
        }

        let shard_futs: Vec<_> = specs
            .into_iter()
            .map(|(idx, sh_key, expected_id)| async move {
                let sh_res = self.store.backend().get(&sh_key).await?.ok_or_else(|| {
                    CompactError::CorruptCatalogState {
                        detail: format!("prior manifest shard `{sh_key}` is missing"),
                    }
                })?;
                let shard_records = decode_shard(&sh_res.value)?;
                if !is_valid_multimap(&shard_records)
                    || domain_hash(SHARD_DOMAIN, &sh_res.value) != expected_id
                {
                    return Err(CompactError::CorruptCatalogState {
                        detail: format!("prior manifest shard `{sh_key}` digest mismatch"),
                    });
                }
                Ok::<_, CompactError>((idx, shard_records))
            })
            .collect();

        for item in run_bounded(shard_futs, COMPACT_IO_CONCURRENCY).await {
            let (idx, recs) = item?;
            loaded_shards.insert(idx, recs);
        }
        Ok(())
    }

    async fn load_all_manifest_records(
        &self,
        hc: &Hotcache,
        loaded_shards: &mut BTreeMap<usize, Vec<Record>>,
    ) -> Result<Vec<Record>, CompactError> {
        let all_indices: Vec<usize> = (0..hc.shards.len()).collect();
        self.fetch_shard_indices(&hc.shards, &all_indices, loaded_shards)
            .await?;
        let mut records = Vec::new();
        for idx in 0..hc.shards.len() {
            if let Some(recs) = loaded_shards.get(&idx) {
                records.extend(recs.iter().cloned());
            }
        }
        Ok(records)
    }

    /// Zone-map-guided `O(Delta)` incremental Prolly shard compaction.
    ///
    /// Loads, merges, and re-cuts ONLY the leaf shards whose key ranges are
    /// touched by `new_attributed`, expanding each touched run rightward until
    /// its final Prolly chunk closes on a natural boundary or
    /// [`MULTIMAP_SHARD_LIMIT`]. Returns `Ok(None)` to fall back to a full L1
    /// rebuild whenever any variant is evicted (so the Bloom filter and
    /// retention counters stay bit-for-bit identical to a full rebuild).
    async fn try_incremental_l1_compaction(
        &self,
        prev_hc: &Hotcache,
        new_attributed: &[AttributedEntry],
        recalls: &RecallSet,
        store_now: u64,
        auth_scheme: &Ed25519TokenScheme<'_>,
        loaded_shards: &mut BTreeMap<usize, Vec<Record>>,
    ) -> Result<Option<(Hotcache, Vec<(Digest, Vec<Record>)>, usize)>, CompactError> {
        let shards = &prev_hc.shards;
        let n = shards.len();
        if n == 0 {
            return Ok(None);
        }

        // Precompute composite keys for all new WAL entries once.
        let new_with_ck: Vec<(Vec<u8>, &AttributedEntry)> = new_attributed
            .iter()
            .map(|ae| (composite_key(&ae.entry.ns, &ae.entry.key), ae))
            .collect();

        // Mark every existing shard overlapped by any new key (plus the tail
        // shard when inserting past the end of the multimap).
        let mut raw_runs: Vec<(usize, usize)> = Vec::with_capacity(new_with_ck.len());
        for (ck, _) in &new_with_ck {
            let pos = shards.partition_point(|m| m.max_key.as_slice() < ck.as_slice());
            if pos >= n {
                raw_runs.push((n - 1, n - 1));
            } else {
                let mut end = pos;
                while end + 1 < n && shards[end + 1].min_key.as_slice() <= ck.as_slice() {
                    end += 1;
                }
                raw_runs.push((pos, end));
            }
        }
        let mut runs = coalesce_shard_runs(raw_runs);

        let by_ns_fn = |_: &[u8]| NsRetention::default();
        let ns_rank_fn = |_: &[u8]| 0u64;
        let size_of_fn = |v: &Variant| u64::try_from(v.metadata.len()).unwrap_or(u64::MAX);
        let protected_fn = |_: &[Variant], _: &Variant| false;
        let prio_var_fn = |_: &Variant| 0u64;
        let policy = RetentionPolicy {
            by_ns: &by_ns_fn,
            ns_rank: &ns_rank_fn,
            size_of: &size_of_fn,
            protected_by_live: &protected_fn,
            eviction_priority: &prio_var_fn,
        };

        type CutShardRun = ((usize, usize), Vec<(ZoneShardMeta, Vec<Record>)>);
        let final_run_cuts: Vec<CutShardRun>;
        loop {
            let needed: Vec<usize> = runs
                .iter()
                .flat_map(|&(lo, hi)| lo..=hi)
                .filter(|idx| !loaded_shards.contains_key(idx))
                .collect();
            self.fetch_shard_indices(shards, &needed, loaded_shards)
                .await?;

            let mut extended = false;
            let mut next_runs: Vec<(usize, usize)> = Vec::with_capacity(runs.len());
            let mut cuts: Vec<CutShardRun> = Vec::with_capacity(runs.len());
            let mut assigned_total = 0usize;

            for &(lo, hi) in &runs {
                let mut base_records = Vec::new();
                for idx in lo..=hi {
                    if let Some(recs) = loaded_shards.get(&idx) {
                        base_records.extend(recs.iter().cloned());
                    }
                }
                let run_attributed: Vec<AttributedEntry> = new_with_ck
                    .iter()
                    .filter(|(ck, _)| {
                        let ge_lo = lo == 0 || shards[lo - 1].max_key.as_slice() < ck.as_slice();
                        let le_hi = hi + 1 == n || ck.as_slice() <= shards[hi].max_key.as_slice();
                        ge_lo && le_hi
                    })
                    .map(|(_, ae)| (*ae).clone())
                    .collect();
                assigned_total += run_attributed.len();

                let overlaid = overlay_attributed(auth_scheme, &base_records, &run_attributed)?;
                let run_variants: Vec<Variant> = overlaid.iter().map(record_to_variant).collect();
                let plan =
                    plan_compaction_retention(&policy, recalls, &[], store_now, &run_variants);
                if !plan.evicted_variants.is_empty() {
                    // Evictions can clear Bloom bits or alter cross-shard
                    // totals; fall back cleanly to a full L1 rebuild (reusing
                    // every shard already in `loaded_shards`).
                    return Ok(None);
                }

                let cut_shards = prolly_leaf_shards(&overlaid)?;
                let closes_cleanly = if hi + 1 == n {
                    true
                } else if let Some((_, last_recs)) = cut_shards.last() {
                    last_recs.len() == MULTIMAP_SHARD_LIMIT
                        || last_recs
                            .last()
                            .is_some_and(|r| prolly_boundary_record_key(0, &r.rkey))
                } else {
                    false
                };

                if !closes_cleanly && hi + 1 < n {
                    next_runs.push((lo, hi + 1));
                    extended = true;
                } else {
                    next_runs.push((lo, hi));
                    cuts.push(((lo, hi), cut_shards));
                }
            }

            if assigned_total != new_with_ck.len() {
                return Ok(None);
            }

            if !extended {
                final_run_cuts = cuts;
                break;
            }
            runs = coalesce_shard_runs(next_runs);
        }

        // Splice newly cut shards back into the untouched zone-shard list.
        let mut new_metas: Vec<ZoneShardMeta> = Vec::with_capacity(n + final_run_cuts.len());
        let mut touched_external: Vec<(Digest, Vec<Record>)> = Vec::new();
        let mut touched_retained = 0usize;
        let mut cursor = 0usize;
        for ((lo, hi), cut_shards) in final_run_cuts {
            if cursor < lo {
                new_metas.extend_from_slice(&shards[cursor..lo]);
            }
            for (meta, recs) in cut_shards {
                touched_retained += recs.len();
                touched_external.push((meta.node_id, recs));
                new_metas.push(meta);
            }
            cursor = hi + 1;
        }
        if cursor < n {
            new_metas.extend_from_slice(&shards[cursor..n]);
        }

        // Update the packed Bloom filter incrementally: since no records were
        // evicted, OR-ing the 2 hash positions for every new WAL entry yields
        // the exact same bitset as rebuilding over all retained records.
        let mut bloom = prev_hc.bloom.clone();
        let num_bits = self.config.bloom_bits;
        for ae in new_attributed {
            let i0 = bloom_bit_index(num_bits, 0, &ae.entry.ns, &ae.entry.key);
            let i1 = bloom_bit_index(num_bits, 1, &ae.entry.ns, &ae.entry.key);
            bloom[i0 >> 3] |= 1u8 << (i0 & 7);
            bloom[i1 >> 3] |= 1u8 << (i1 & 7);
        }

        let root = shard_tree_root(&new_metas)?;
        let top_levels: Vec<(Vec<u8>, Digest)> = new_metas
            .iter()
            .map(|s| (s.max_key.clone(), s.node_id))
            .collect();
        let hotcache = Hotcache {
            root,
            top_levels,
            shards: new_metas,
            bloom_bits: num_bits,
            bloom,
        };

        Ok(Some((hotcache, touched_external, touched_retained)))
    }

    async fn build_pack_dir_rows(
        &self,
        dom_str: &str,
        wal_delta_index_keys: &BTreeMap<(Vec<u8>, Digest, [u8; NONCE_BYTES]), String>,
    ) -> Result<Vec<(Digest, PackDirEntry)>, CompactError> {
        let mut fetch_specs: Vec<(PackLocation, String)> = Vec::new();

        // Main domain packs (`<domain>/packs/`).
        let pack_prefix = format!("{dom_str}/packs/");
        for entry in self.store.list_prefix(&pack_prefix).await? {
            if let Ok(StoreKey::Index { domain, id, nonce }) = StoreKey::parse(&entry.key)
                && domain == self.config.domain
            {
                fetch_specs.push((
                    PackLocation::Main {
                        domain,
                        pack_id: id,
                        nonce: nonce.to_vec(),
                    },
                    entry.key,
                ));
            }
        }

        // All live WAL delta packs under `<domain>/wal/` (preserving packs
        // compacted on earlier ticks until GC removes their `.idx`).
        for ((writer, id, nonce), idx_key) in wal_delta_index_keys {
            fetch_specs.push((
                PackLocation::WalDelta {
                    domain: self.config.domain.clone(),
                    writer: writer.clone(),
                    pack_id: *id,
                    nonce: nonce.to_vec(),
                },
                idx_key.clone(),
            ));
        }

        let idx_futs: Vec<_> = fetch_specs
            .into_iter()
            .map(|(loc, idx_key)| async move {
                let mut local_rows = Vec::new();
                if let Some(res) = self.store.backend().get(&idx_key).await?
                    && let Ok(idx) = decode_index(&res.value)
                {
                    for row in &idx.rows {
                        local_rows.push((
                            row.id,
                            PackDirEntry {
                                location: loc.clone(),
                                offset: row.offset,
                                len: row.length,
                            },
                        ));
                    }
                }
                Ok::<_, CompactError>(local_rows)
            })
            .collect();

        let mut rows: Vec<(Digest, PackDirEntry)> = Vec::new();
        for item in run_bounded(idx_futs, COMPACT_IO_CONCURRENCY).await {
            rows.extend(item?);
        }

        Ok(normalize_pack_dir(&rows))
    }

    async fn refresh_timestamp_for_manifest(
        &self,
        lease: &ActiveCompactLease,
        catalog_id: &[u8],
        manifest: &Manifest,
        recalls: &RecallSet,
    ) -> Result<bool, CompactError> {
        let store_now = self.verify_store_uuid(lease).await?;
        let snap_key = (CatalogKey::Snapshot {
            domain: self.config.domain.clone(),
            epoch: manifest.compactor_epoch,
            seq: manifest.seq,
        })
        .render()?;
        let sig_scheme = Ed25519StrictScheme;

        let snap_digest = if let Some(res) = self.store.backend().get(&snap_key).await? {
            let snap = Snapshot::decode(&res.value)?;
            snap.digest()?
        } else {
            let mut snap =
                Snapshot::of_manifest(manifest, recalls.clone(), Vec::new(), Vec::new())?;
            snap.sign(&sig_scheme, &self.config.keys.snapshot_seed)?;
            let digest = snap.digest()?;
            if !self.config.dry_run {
                let _ = self
                    .store
                    .backend()
                    .create(&snap_key, Bytes::from(snap.encode()?))
                    .await?;
            }
            digest
        };

        let mut ts = Timestamp {
            catalog_id: catalog_id.to_vec(),
            domain: self.config.domain.clone(),
            snapshot_seq: manifest.seq,
            snapshot_hash: snap_digest,
            issued_at: store_now,
            expires_at: store_now.saturating_add(self.config.timestamp_ttl_secs),
            signer: Vec::new(),
            signature: Vec::new(),
        };
        sign_timestamp(&sig_scheme, &self.config.keys.timestamp_seed, &mut ts)?;
        if self.config.dry_run {
            return Ok(true);
        }
        self.write_timestamp_cas(lease, Bytes::from(ts.encode()?))
            .await
    }

    async fn write_timestamp_cas(
        &self,
        lease: &ActiveCompactLease,
        bytes: Bytes,
    ) -> Result<bool, CompactError> {
        let _ = self.verify_store_uuid(lease).await?;
        self.write_timestamp_cas_fenced(lease, bytes).await
    }

    async fn write_timestamp_cas_fenced(
        &self,
        lease: &ActiveCompactLease,
        bytes: Bytes,
    ) -> Result<bool, CompactError> {
        lease.ensure_fenced(self.clock.as_ref())?;
        let ts_key = (CatalogKey::Timestamp {
            domain: self.config.domain.clone(),
        })
        .render()?;
        match self.store.backend().get(&ts_key).await? {
            None => match self.store.backend().create(&ts_key, bytes).await? {
                CreateOutcome::Created { .. } => Ok(true),
                CreateOutcome::Taken => Ok(false),
            },
            Some(existing) => match self
                .store
                .backend()
                .swap(&ts_key, &existing.etag, bytes)
                .await?
            {
                SwapOutcome::Swapped { .. } => Ok(true),
                SwapOutcome::Mismatch => Ok(false),
            },
        }
    }

    async fn write_latest_hint_best_effort_fenced(
        &self,
        lease: &ActiveCompactLease,
        bytes: Bytes,
    ) -> Result<(), CompactError> {
        lease.ensure_fenced(self.clock.as_ref())?;
        let latest_key = (CatalogKey::ManifestLatest {
            domain: self.config.domain.clone(),
        })
        .render()?;
        match self.store.backend().get(&latest_key).await? {
            None => {
                let _ = self.store.backend().create(&latest_key, bytes).await?;
            }
            Some(existing) => {
                let _ = self
                    .store
                    .backend()
                    .swap(&latest_key, &existing.etag, bytes)
                    .await?;
            }
        }
        Ok(())
    }
}

/// Folds only the unambiguous, contiguous valid WAL prefix strictly before any
/// gap, corrupt slot, or equivocating duplicate sequence number.
///
/// Refuses to advance past `wm` if slot `wm.seq` itself is corrupt or
/// equivocates against `wm.wal_hash`.
type PrefixFoldResult = (
    Vec<AttributedEntry>,
    Vec<(Vec<u8>, Digest, [u8; NONCE_BYTES])>,
    Watermark,
    usize,
);

fn fold_contiguous_valid_prefix(
    writer: &[u8],
    wm: Watermark,
    slots: &[PulledSlot],
) -> PrefixFoldResult {
    // Never advance past a compromised watermark boundary.
    if wm.seq > 0 {
        let watermark_compromised = slots.iter().any(|slot| match slot {
            PulledSlot::Corrupt(seq) => *seq == wm.seq,
            PulledSlot::Valid(ps) => {
                ps.segment.header.writer_id == writer
                    && ps.segment.header.seq == wm.seq
                    && segment_hash(&ps.segment).ok() != Some(wm.wal_hash)
            }
        });
        if watermark_compromised {
            return (Vec::new(), Vec::new(), wm, 0);
        }
    }

    let mut poisoned_seqs: BTreeSet<u64> = BTreeSet::new();
    let mut valid_by_seq: BTreeMap<u64, (Digest, PulledSegment)> = BTreeMap::new();

    for slot in slots {
        match slot {
            PulledSlot::Corrupt(seq) if *seq > wm.seq => {
                poisoned_seqs.insert(*seq);
            }
            PulledSlot::Valid(ps)
                if ps.segment.header.writer_id == writer && ps.segment.header.seq > wm.seq =>
            {
                let seq = ps.segment.header.seq;
                let Ok(sh) = segment_hash(&ps.segment) else {
                    poisoned_seqs.insert(seq);
                    continue;
                };
                match valid_by_seq.get_mut(&seq) {
                    None => {
                        valid_by_seq.insert(seq, (sh, (**ps).clone()));
                    }
                    Some((existing_hash, existing_ps)) => {
                        if *existing_hash != sh {
                            // Equivocation: > 1 distinct valid segment at `seq`.
                            poisoned_seqs.insert(seq);
                        } else if ps.server_created_at < existing_ps.server_created_at {
                            *existing_ps = (**ps).clone();
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let mut entries = Vec::new();
    let mut deltas = Vec::new();
    let mut prefix_wm = wm;
    let mut folded = 0usize;
    let mut next_seq = wm.seq.saturating_add(1);

    while !poisoned_seqs.contains(&next_seq)
        && let Some((sh, ps)) = valid_by_seq.remove(&next_seq)
    {
        if ps.segment.header.prev_wal_hash != prefix_wm.wal_hash {
            break;
        }
        for (pid, nonce) in &ps.segment.header.delta_packs {
            if let Ok(nonce_arr) = <[u8; NONCE_BYTES]>::try_from(nonce.as_slice()) {
                deltas.push((writer.to_vec(), *pid, nonce_arr));
            }
        }
        entries.extend(attribute_segment(&ps));
        prefix_wm = Watermark {
            seq: next_seq,
            wal_hash: sh,
        };
        folded += 1;
        next_seq = next_seq.saturating_add(1);
    }

    (entries, deltas, prefix_wm, folded)
}

/// Sorts and merges overlapping or adjacent inclusive shard index ranges.
fn coalesce_shard_runs(mut raw: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    raw.sort_unstable();
    let mut out: Vec<(usize, usize)> = Vec::with_capacity(raw.len());
    for (lo, hi) in raw {
        if let Some(last) = out.last_mut()
            && lo <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(hi);
            continue;
        }
        out.push((lo, hi));
    }
    out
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

fn sign_timestamp<S: SignatureScheme>(
    sig_scheme: &S,
    secret: &[u8],
    ts: &mut Timestamp,
) -> Result<(), CompactError> {
    ts.signer = sig_scheme.public_key(secret)?;
    let pre = ts.preimage()?;
    ts.signature = sig_scheme.sign(secret, &pre)?;
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use terrane_authz::{
        Grant, Pattern, RootBlock, Segment, Verb, WRITER_ID_CLAIM_KEY, issue_token_ed25519,
    };
    use terrane_catalog::recall::{FreshnessMode, check_freshness};
    use terrane_catalog::wal::{EntryKind, MicroBatch, WalEntry};
    use terrane_store::{CounterNonceSource, ManualClock, MemoryBucket};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn rejects_identical_snapshot_and_timestamp_seeds() {
        let same = [0x42; 32];
        assert!(matches!(
            CompactorKeys::new(same, same),
            Err(CompactError::InvalidConfig { .. })
        ));
    }

    #[tokio::test]
    async fn compactor_opens_create_swap_folds_wal_and_refreshes_timestamp() -> TestResult {
        let bucket = MemoryBucket::with_clock(2_000, 0);
        let nonces = CounterNonceSource::default();
        let store_rec = StoreRecord::new([0xAA; 16]);
        let _ = bucket
            .create("STORE", Bytes::from(store_rec.encode()?))
            .await?;

        // Prepare one cryptographically valid WAL segment.
        let issuer_sk = SigningKey::from_bytes(&[0x11; 32]);
        let writer_sk = SigningKey::from_bytes(&[0x22; 32]);
        let root = RootBlock {
            subject: b"ci-writer".to_vec(),
            grants: vec![
                Grant {
                    domain: Domain::Public,
                    pattern: Pattern {
                        segments: vec![
                            Segment::Literal(b"wal".to_vec()),
                            Segment::Literal(b"ci-writer".to_vec()),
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
            expiry: 50_000,
            holder: writer_sk.verifying_key().to_bytes().to_vec(),
            claims: vec![(WRITER_ID_CLAIM_KEY.to_vec(), b"ci-writer".to_vec())],
        };
        let token = issue_token_ed25519(&issuer_sk, root)?;

        let mut batch = MicroBatch::empty(16, 65_536, 16);
        batch.stage_entry(
            WalEntry {
                ns: b"nix".to_vec(),
                key: b"hello-1.0".to_vec(),
                content_id: Digest::new(*blake3::hash(b"hello-nar").as_bytes()),
                metadata: b"meta".to_vec(),
                attested_at: 2_000,
                kind: EntryKind::Live,
            },
            &[],
        );
        let seg = batch.flush_segment(
            &Ed25519StrictScheme,
            store_rec.catalog_id().to_vec(),
            Domain::Public,
            b"ci-writer".to_vec(),
            1,
            GENESIS_HASH,
            0,
            token,
            &writer_sk.to_bytes(),
            Vec::new(),
        )?;
        let seg_key = (WalKey::Segment {
            domain: Domain::Public,
            writer: b"ci-writer".to_vec(),
            seq: 1,
        })
        .render()?;
        let _ = bucket.create(&seg_key, Bytes::from(seg.encode()?)).await?;

        let keys = CompactorKeys::new([0x33; 32], [0x44; 32])?;
        let snap_pk = keys.snapshot_public_key();
        let ts_pk = keys.timestamp_public_key();
        let mut config = CompactorConfig::with_defaults("compactor-1", Domain::Public, keys);
        config
            .issuer_keys
            .push(issuer_sk.verifying_key().to_bytes().to_vec());

        let clock = Arc::new(ManualClock::new(10, 2_000));
        let compactor = Compactor::open(bucket, "", &nonces, clock.clone(), config).await?;
        assert_eq!(compactor.store().mode(), OpenMode::CreateSwap);

        // Tick 1: folds WAL segment 1 -> manifest seq 1 + Snapshot + Timestamp.
        let mut held = None;
        let r1 = compactor.run_once_with_lease(&mut held).await?;
        assert!(r1.compacted);
        assert!(r1.timestamp_refreshed);
        assert_eq!(r1.manifest_seq, 1);
        assert_eq!(r1.wal_segments_folded, 1);
        assert_eq!(r1.records_retained, 1);

        // Verify Snapshot & Timestamp pass `check_freshness` in Strict mode.
        let snap_key = (CatalogKey::Snapshot {
            domain: Domain::Public,
            epoch: r1.lease_epoch,
            seq: 1,
        })
        .render()?;
        let ts_key = (CatalogKey::Timestamp {
            domain: Domain::Public,
        })
        .render()?;
        let snap = Snapshot::decode(
            &compactor
                .store()
                .backend()
                .get(&snap_key)
                .await?
                .ok_or("missing snapshot")?
                .value,
        )?;
        let ts = Timestamp::decode(
            &compactor
                .store()
                .backend()
                .get(&ts_key)
                .await?
                .ok_or("missing timestamp")?
                .value,
        )?;
        assert!(check_freshness(
            &Ed25519StrictScheme,
            std::slice::from_ref(&snap_pk),
            std::slice::from_ref(&ts_pk),
            &store_rec.catalog_id(),
            &Domain::Public,
            FreshnessMode::Strict { max_age: 600 },
            1,
            2_010,
            &snap,
            Some(&ts),
        ));

        // WAL segment was NOT deleted (structural no-delete invariant!).
        assert!(compactor.store().backend().get(&seg_key).await?.is_some());

        // Tick 2 with no new WALs: refreshes Timestamp only, keeping manifest_seq == 1.
        compactor.store().backend().advance(30);
        clock.advance(30);
        let r2 = compactor.run_once_with_lease(&mut held).await?;
        assert!(!r2.compacted);
        assert!(r2.timestamp_refreshed);
        assert_eq!(r2.manifest_seq, 1);
        let ts2 = Timestamp::decode(
            &compactor
                .store()
                .backend()
                .get(&ts_key)
                .await?
                .ok_or("missing refreshed timestamp")?
                .value,
        )?;
        assert!(ts2.issued_at > ts.issued_at);

        // Rotating STORE UUID mid-flight (as `terrane restore` does) aborts compaction immediately.
        let store_res = compactor
            .store()
            .get(&StoreKey::Store)
            .await?
            .ok_or("missing STORE")?;
        let rotated = StoreRecord::new([0xBB; 16]);
        let _ = compactor
            .store()
            .backend()
            .swap("STORE", &store_res.etag, Bytes::from(rotated.encode()?))
            .await?;
        let err = compactor.run_once_with_lease(&mut held).await;
        assert!(matches!(err, Err(CompactError::StoreUuidRotated)));

        Ok(())
    }

    #[tokio::test]
    async fn incremental_shard_compaction_matches_full_rebuild_bit_for_bit() -> TestResult {
        let bucket = MemoryBucket::with_clock(2_000, 0);
        let nonces = CounterNonceSource::default();
        let store_rec = StoreRecord::new([0xCC; 16]);
        let _ = bucket
            .create("STORE", Bytes::from(store_rec.encode()?))
            .await?;

        let issuer_sk = SigningKey::from_bytes(&[0x51; 32]);
        let writer_sk = SigningKey::from_bytes(&[0x62; 32]);
        let root = RootBlock {
            subject: b"ci-writer".to_vec(),
            grants: vec![
                Grant {
                    domain: Domain::Public,
                    pattern: Pattern {
                        segments: vec![
                            Segment::Literal(b"wal".to_vec()),
                            Segment::Literal(b"ci-writer".to_vec()),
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
            expiry: 50_000,
            holder: writer_sk.verifying_key().to_bytes().to_vec(),
            claims: vec![(WRITER_ID_CLAIM_KEY.to_vec(), b"ci-writer".to_vec())],
        };
        let token = issue_token_ed25519(&issuer_sk, root)?;

        // Seed 600 initial L1 records across ~10+ Prolly shards via Tick 1.
        let mut all_wal_entries = Vec::new();
        let mut batch1 = MicroBatch::empty(1_024, 1_048_576, 16);
        for i in 0..600u32 {
            let key = format!("pkg-{i:04}").into_bytes();
            let entry = WalEntry {
                ns: b"nix".to_vec(),
                key,
                content_id: Digest::new(*blake3::hash(&i.to_le_bytes()).as_bytes()),
                metadata: b"m".to_vec(),
                attested_at: 2_000,
                kind: EntryKind::Live,
            };
            all_wal_entries.push(entry.clone());
            batch1.stage_entry(entry, &[]);
        }
        let seg1 = batch1.flush_segment(
            &Ed25519StrictScheme,
            store_rec.catalog_id().to_vec(),
            Domain::Public,
            b"ci-writer".to_vec(),
            1,
            GENESIS_HASH,
            0,
            token.clone(),
            &writer_sk.to_bytes(),
            Vec::new(),
        )?;
        let seg1_hash = segment_hash(&seg1)?;
        let seg1_key = (WalKey::Segment {
            domain: Domain::Public,
            writer: b"ci-writer".to_vec(),
            seq: 1,
        })
        .render()?;
        let _ = bucket
            .create(&seg1_key, Bytes::from(seg1.encode()?))
            .await?;

        let keys = CompactorKeys::new([0x73; 32], [0x84; 32])?;
        let mut config = CompactorConfig::with_defaults("compactor-inc", Domain::Public, keys);
        config
            .issuer_keys
            .push(issuer_sk.verifying_key().to_bytes().to_vec());
        let clock = Arc::new(ManualClock::new(10, 2_000));
        let compactor = Compactor::open(bucket, "", &nonces, clock.clone(), config).await?;

        let mut held = None;
        let r1 = compactor.run_once_with_lease(&mut held).await?;
        assert!(r1.compacted);
        assert_eq!(r1.manifest_seq, 1);

        // Append Tick 2 WAL segment hitting: before first key, middle keys,
        // update of existing key, and past last key (exercising all boundary cases).
        let delta_keys = [
            b"aaa-before-first".to_vec(),
            b"pkg-0050-mid".to_vec(),
            b"pkg-0200".to_vec(),
            b"pkg-0412-mid".to_vec(),
            b"zzz-after-last".to_vec(),
        ];
        let mut batch2 = MicroBatch::empty(64, 65_536, 16);
        for (idx, key) in delta_keys.iter().enumerate() {
            let entry = WalEntry {
                ns: b"nix".to_vec(),
                key: key.clone(),
                content_id: Digest::new(*blake3::hash(key).as_bytes()),
                metadata: vec![u8::try_from(idx).unwrap_or(0)],
                attested_at: 2_010,
                kind: EntryKind::Live,
            };
            all_wal_entries.push(entry.clone());
            batch2.stage_entry(entry, &[]);
        }
        let seg2 = batch2.flush_segment(
            &Ed25519StrictScheme,
            store_rec.catalog_id().to_vec(),
            Domain::Public,
            b"ci-writer".to_vec(),
            2,
            seg1_hash,
            1,
            token,
            &writer_sk.to_bytes(),
            Vec::new(),
        )?;
        let seg2_key = (WalKey::Segment {
            domain: Domain::Public,
            writer: b"ci-writer".to_vec(),
            seq: 2,
        })
        .render()?;
        compactor.store().backend().advance(10);
        clock.advance(10);
        let _ = compactor
            .store()
            .backend()
            .create(&seg2_key, Bytes::from(seg2.encode()?))
            .await?;

        let r2 = compactor.run_once_with_lease(&mut held).await?;
        assert!(r2.compacted);
        assert_eq!(r2.manifest_seq, 2);

        // Load Manifest 2 produced by incremental shard compaction.
        let m2_key = (CatalogKey::Manifest {
            domain: Domain::Public,
            epoch: r2.lease_epoch,
            seq: 2,
        })
        .render()?;
        let m2_bytes = compactor
            .store()
            .backend()
            .get(&m2_key)
            .await?
            .ok_or("missing manifest 2")?
            .value;
        let m2 = Manifest::decode(&m2_bytes)?;

        // Compute the ground-truth full rebuild from all WAL entries from scratch.
        let dummy_env = empty_envelope();
        let auth_scheme = Ed25519TokenScheme::new(&dummy_env);
        let ps1 = PulledSegment {
            key_seq: 1,
            segment: seg1,
            server_created_at: 2_000,
        };
        let ps2 = PulledSegment {
            key_seq: 2,
            segment: seg2,
            server_created_at: 2_010,
        };
        let mut all_attr = attribute_segment(&ps1);
        all_attr.extend(attribute_segment(&ps2));
        let full_records = overlay_attributed(&auth_scheme, &[], &all_attr)?;
        let (full_hc, _) = build_hotcache_with_shards(&full_records, DEFAULT_BLOOM_BITS)?;
        let full_hc_hash = domain_hash(HOTCACHE_DOMAIN, &full_hc.encode()?);

        // Bit-for-bit identical `tree_root` and `hotcache_hash`!
        assert_eq!(m2.tree_root, full_hc.root);
        assert_eq!(m2.hotcache_hash, full_hc_hash);

        Ok(())
    }

    fn make_test_writer_token(
        issuer_sk: &SigningKey,
        writer_sk: &SigningKey,
        writer_name: &[u8],
    ) -> Result<terrane_authz::Token, Box<dyn std::error::Error>> {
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
            expiry: 50_000,
            holder: writer_sk.verifying_key().to_bytes().to_vec(),
            claims: vec![(WRITER_ID_CLAIM_KEY.to_vec(), writer_name.to_vec())],
        };
        Ok(issue_token_ed25519(issuer_sk, root)?)
    }

    #[allow(clippy::too_many_arguments)]
    fn make_test_wal_segment(
        catalog_id: &[u8],
        writer_name: &[u8],
        writer_sk: &SigningKey,
        token: terrane_authz::Token,
        seq: u64,
        prev_hash: Digest,
        key_name: &[u8],
        attested_at: u64,
    ) -> Result<WalSegment, Box<dyn std::error::Error>> {
        let mut batch = MicroBatch::empty(16, 65_536, 16);
        batch.stage_entry(
            WalEntry {
                ns: b"nix".to_vec(),
                key: key_name.to_vec(),
                content_id: Digest::new(*blake3::hash(key_name).as_bytes()),
                metadata: b"m".to_vec(),
                attested_at,
                kind: EntryKind::Live,
            },
            &[],
        );
        Ok(batch.flush_segment(
            &Ed25519StrictScheme,
            catalog_id.to_vec(),
            Domain::Public,
            writer_name.to_vec(),
            seq,
            prev_hash,
            0,
            token,
            &writer_sk.to_bytes(),
            Vec::new(),
        )?)
    }

    #[tokio::test]
    async fn compactor_recovers_from_orphan_snapshotless_seq1_and_fails_closed_on_equivocation()
    -> TestResult {
        let bucket = MemoryBucket::with_clock(2_000, 0);
        let nonces = CounterNonceSource::default();
        let store_rec = StoreRecord::new([0xD1; 16]);
        let _ = bucket
            .create("STORE", Bytes::from(store_rec.encode()?))
            .await?;

        let issuer_sk = SigningKey::from_bytes(&[0x12; 32]);
        let writer_sk = SigningKey::from_bytes(&[0x23; 32]);
        let token = make_test_writer_token(&issuer_sk, &writer_sk, b"w1")?;
        let seg1 = make_test_wal_segment(
            &store_rec.catalog_id(),
            b"w1",
            &writer_sk,
            token,
            1,
            GENESIS_HASH,
            b"pkg-1",
            2_000,
        )?;
        let seg_key = (WalKey::Segment {
            domain: Domain::Public,
            writer: b"w1".to_vec(),
            seq: 1,
        })
        .render()?;
        let _ = bucket.create(&seg_key, Bytes::from(seg1.encode()?)).await?;

        // Seed an orphaned snapshot-less Manifest at (epoch = 1, seq = 1),
        // simulating a crash right between Manifest PUT and Snapshot PUT.
        let (empty_hc, _) = build_hotcache_with_shards(&[], DEFAULT_BLOOM_BITS)?;
        let empty_hc_hash = domain_hash(HOTCACHE_DOMAIN, &empty_hc.encode()?);
        let orphan_m = Manifest {
            catalog_id: store_rec.catalog_id().to_vec(),
            domain: Domain::Public,
            seq: 1,
            prev_seq: 0,
            prev_manifest_hash: GENESIS_HASH,
            tree_root: empty_hc.root,
            pack_dir_root: pack_dir_tree_root(&[])?,
            watermarks: Vec::new(),
            recall_root: RecallSet::empty().root(),
            hotcache_hash: empty_hc_hash,
            compactor_epoch: 1,
            created_at: 2_000,
        };
        let orphan_key = (CatalogKey::Manifest {
            domain: Domain::Public,
            epoch: 1,
            seq: 1,
        })
        .render()?;
        let _ = bucket
            .create(&orphan_key, Bytes::from(orphan_m.encode()?))
            .await?;

        let keys = CompactorKeys::new([0x34; 32], [0x45; 32])?;
        let mut config = CompactorConfig::with_defaults("compactor-orphan", Domain::Public, keys);
        config
            .issuer_keys
            .push(issuer_sk.verifying_key().to_bytes().to_vec());
        let clock = Arc::new(ManualClock::new(10, 2_000));
        let compactor = Compactor::open(bucket, "", &nonces, clock, config).await?;

        // Recovery must succeed on epoch >= 2 instead of bricking with CorruptCatalogState.
        let mut held = None;
        let report = compactor.run_once_with_lease(&mut held).await?;
        assert!(report.compacted);
        assert_eq!(report.manifest_seq, 1);
        assert!(report.lease_epoch >= 2);
        assert_eq!(report.wal_segments_folded, 1);

        // Now inject genuine equivocation among snapshot-backed manifests:
        // place a valid snapshot-backed manifest under a mismatched key (epoch=99, seq=1).
        let snap_key = (CatalogKey::Snapshot {
            domain: Domain::Public,
            epoch: report.lease_epoch,
            seq: 1,
        })
        .render()?;
        assert!(compactor.store().backend().get(&snap_key).await?.is_some());
        let live_m_key = (CatalogKey::Manifest {
            domain: Domain::Public,
            epoch: report.lease_epoch,
            seq: 1,
        })
        .render()?;
        let live_m_bytes = compactor
            .store()
            .backend()
            .get(&live_m_key)
            .await?
            .ok_or("missing live manifest")?
            .value;
        let bad_key = (CatalogKey::Manifest {
            domain: Domain::Public,
            epoch: 99,
            seq: 1,
        })
        .render()?;
        let _ = compactor
            .store()
            .backend()
            .create(&bad_key, live_m_bytes)
            .await?;

        let err = compactor.run_once_with_lease(&mut held).await;
        assert!(matches!(err, Err(CompactError::CorruptCatalogState { .. })));
        Ok(())
    }

    #[tokio::test]
    async fn compactor_detects_watermark_equivocation_at_wm_seq() -> TestResult {
        let bucket = MemoryBucket::with_clock(2_000, 0);
        let nonces = CounterNonceSource::default();
        let store_rec = StoreRecord::new([0xD2; 16]);
        let _ = bucket
            .create("STORE", Bytes::from(store_rec.encode()?))
            .await?;

        let issuer_sk = SigningKey::from_bytes(&[0x13; 32]);
        let writer_sk = SigningKey::from_bytes(&[0x24; 32]);
        let token = make_test_writer_token(&issuer_sk, &writer_sk, b"w1")?;

        let seg1 = make_test_wal_segment(
            &store_rec.catalog_id(),
            b"w1",
            &writer_sk,
            token.clone(),
            1,
            GENESIS_HASH,
            b"pkg-1",
            2_000,
        )?;
        let seg1_hash = segment_hash(&seg1)?;
        let seg1_key = (WalKey::Segment {
            domain: Domain::Public,
            writer: b"w1".to_vec(),
            seq: 1,
        })
        .render()?;
        let _ = bucket
            .create(&seg1_key, Bytes::from(seg1.encode()?))
            .await?;

        let keys = CompactorKeys::new([0x35; 32], [0x46; 32])?;
        let mut config = CompactorConfig::with_defaults("compactor-wm", Domain::Public, keys);
        config
            .issuer_keys
            .push(issuer_sk.verifying_key().to_bytes().to_vec());
        let clock = Arc::new(ManualClock::new(10, 2_000));
        let compactor = Compactor::open(bucket, "", &nonces, clock.clone(), config).await?;

        // Tick 1 establishes watermark wm = (seq=1, wal_hash=seg1_hash).
        let mut held = None;
        let r1 = compactor.run_once_with_lease(&mut held).await?;
        assert!(r1.compacted);
        assert_eq!(r1.wal_segments_folded, 1);

        // Replace slot `seq=1` with a conflicting valid segment (equivocating
        // against committed watermark) AND append valid `seq=2` chaining off
        // the original `seg1_hash`.
        let seg1_fork = make_test_wal_segment(
            &store_rec.catalog_id(),
            b"w1",
            &writer_sk,
            token.clone(),
            1,
            GENESIS_HASH,
            b"pkg-1-fork",
            2_000,
        )?;
        let _ = compactor.store().backend().delete(&seg1_key).await?;
        let _ = compactor
            .store()
            .backend()
            .create(&seg1_key, Bytes::from(seg1_fork.encode()?))
            .await?;

        let seg2 = make_test_wal_segment(
            &store_rec.catalog_id(),
            b"w1",
            &writer_sk,
            token,
            2,
            seg1_hash,
            b"pkg-2",
            2_010,
        )?;
        let seg2_key = (WalKey::Segment {
            domain: Domain::Public,
            writer: b"w1".to_vec(),
            seq: 2,
        })
        .render()?;
        compactor.store().backend().advance(10);
        clock.advance(10);
        let _ = compactor
            .store()
            .backend()
            .create(&seg2_key, Bytes::from(seg2.encode()?))
            .await?;

        // Tick 2 must detect equivocation at wm.seq == 1, quarantine `w1`, and
        // refuse to fold `seq=2`.
        let r2 = compactor.run_once_with_lease(&mut held).await?;
        assert_eq!(r2.quarantined_writers, 1);
        assert_eq!(r2.wal_segments_folded, 0);
        Ok(())
    }

    #[test]
    fn fold_contiguous_valid_prefix_stops_before_corrupt_or_equivocating_seq() -> TestResult {
        let catalog_id = [0xD3; 16];
        let issuer_sk = SigningKey::from_bytes(&[0x14; 32]);
        let writer_sk = SigningKey::from_bytes(&[0x25; 32]);
        let token = make_test_writer_token(&issuer_sk, &writer_sk, b"w1")?;

        let seg1 = make_test_wal_segment(
            &catalog_id,
            b"w1",
            &writer_sk,
            token.clone(),
            1,
            GENESIS_HASH,
            b"k1",
            2_000,
        )?;
        let h1 = segment_hash(&seg1)?;
        let seg2a = make_test_wal_segment(
            &catalog_id,
            b"w1",
            &writer_sk,
            token.clone(),
            2,
            h1,
            b"k2-a",
            2_005,
        )?;
        let h2a = segment_hash(&seg2a)?;
        let seg2b = make_test_wal_segment(
            &catalog_id,
            b"w1",
            &writer_sk,
            token.clone(),
            2,
            h1,
            b"k2-b",
            2_006,
        )?;
        let seg3 =
            make_test_wal_segment(&catalog_id, b"w1", &writer_sk, token, 3, h2a, b"k3", 2_010)?;

        let ps = |seg: WalSegment, seq: u64, ts: u64| PulledSegment {
            segment: seg,
            key_seq: seq,
            server_created_at: ts,
        };

        // 1. Two distinct valid segments at seq=2 -> must stop strictly before seq=2.
        let equiv_slots = vec![
            PulledSlot::Valid(Box::new(ps(seg1.clone(), 1, 2_000))),
            PulledSlot::Valid(Box::new(ps(seg2a.clone(), 2, 2_005))),
            PulledSlot::Valid(Box::new(ps(seg2b, 2, 2_006))),
            PulledSlot::Valid(Box::new(ps(seg3.clone(), 3, 2_010))),
        ];
        let (entries, _, tip, folded) =
            fold_contiguous_valid_prefix(b"w1", Watermark::EMPTY, &equiv_slots);
        assert_eq!(folded, 1);
        assert_eq!(entries.len(), 1);
        assert_eq!(tip.seq, 1);

        // 2. Co-located Corrupt(2) alongside Valid(2) -> must stop strictly before seq=2.
        let colocated_corrupt = vec![
            PulledSlot::Valid(Box::new(ps(seg1.clone(), 1, 2_000))),
            PulledSlot::Valid(Box::new(ps(seg2a.clone(), 2, 2_005))),
            PulledSlot::Corrupt(2),
            PulledSlot::Valid(Box::new(ps(seg3, 3, 2_010))),
        ];
        let (_, _, tip2, folded2) =
            fold_contiguous_valid_prefix(b"w1", Watermark::EMPTY, &colocated_corrupt);
        assert_eq!(folded2, 1);
        assert_eq!(tip2.seq, 1);

        // 3. Compromised watermark boundary Corrupt(1) when wm.seq == 1 -> folds 0 segments.
        let wm1 = Watermark {
            seq: 1,
            wal_hash: h1,
        };
        let bad_wm_slots = vec![
            PulledSlot::Corrupt(1),
            PulledSlot::Valid(Box::new(ps(seg2a.clone(), 2, 2_005))),
        ];
        let (_, _, tip3, folded3) = fold_contiguous_valid_prefix(b"w1", wm1, &bad_wm_slots);
        assert_eq!(folded3, 0);
        assert_eq!(tip3, wm1);

        // 4. Identical duplicate valid segment at seq=1 keeps earlier server_created_at.
        let dup_slots = vec![
            PulledSlot::Valid(Box::new(ps(seg1.clone(), 1, 2_010))),
            PulledSlot::Valid(Box::new(ps(seg1, 1, 2_000))),
            PulledSlot::Corrupt(2),
        ];
        let (dup_entries, _, tip4, folded4) =
            fold_contiguous_valid_prefix(b"w1", Watermark::EMPTY, &dup_slots);
        assert_eq!(folded4, 1);
        assert_eq!(tip4.seq, 1);
        assert_eq!(dup_entries[0].server_created_at, 2_000);
        Ok(())
    }

    /// Test wrapper around [`MemoryBucket`] that can vanish a manifest on its
    /// first `GET` or advance a [`ManualClock`] during `GET STORE`.
    struct FaultInjectingStore {
        inner: MemoryBucket,
        vanish_manifest_once: std::sync::atomic::AtomicBool,
        clock_advance_on_store_get: Option<(Arc<ManualClock>, u64)>,
    }

    #[async_trait::async_trait]
    impl ObjectStore for FaultInjectingStore {
        async fn get(
            &self,
            key: &str,
        ) -> Result<Option<terrane_store::GetResult>, terrane_store::StoreError> {
            if key == "STORE"
                && let Some((clock, delta)) = &self.clock_advance_on_store_get
            {
                clock.advance(*delta);
            }
            if key.contains("/manifests/")
                && !key.ends_with("/_latest")
                && self
                    .vanish_manifest_once
                    .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Ok(None);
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
            self.inner.list_prefix(prefix).await
        }
    }

    #[tokio::test]
    async fn vanished_manifest_returns_transient_error_and_renew_samples_boottime_pre_rpc()
    -> TestResult {
        let inner = MemoryBucket::with_clock(2_000, 0);
        let store_rec = StoreRecord::new([0xD4; 16]);
        let _ = inner
            .create("STORE", Bytes::from(store_rec.encode()?))
            .await?;

        let issuer_sk = SigningKey::from_bytes(&[0x15; 32]);
        let writer_sk = SigningKey::from_bytes(&[0x26; 32]);
        let token = make_test_writer_token(&issuer_sk, &writer_sk, b"w1")?;
        let seg1 = make_test_wal_segment(
            &store_rec.catalog_id(),
            b"w1",
            &writer_sk,
            token,
            1,
            GENESIS_HASH,
            b"pkg-1",
            2_000,
        )?;
        let seg_key = (WalKey::Segment {
            domain: Domain::Public,
            writer: b"w1".to_vec(),
            seq: 1,
        })
        .render()?;
        let _ = inner.create(&seg_key, Bytes::from(seg1.encode()?)).await?;

        let clock = Arc::new(ManualClock::new(100, 2_000));
        let wrapped = FaultInjectingStore {
            inner,
            vanish_manifest_once: std::sync::atomic::AtomicBool::new(false),
            clock_advance_on_store_get: Some((Arc::clone(&clock), 20)),
        };
        let nonces = CounterNonceSource::default();
        let keys = CompactorKeys::new([0x37; 32], [0x48; 32])?;
        let mut config = CompactorConfig::with_defaults("compactor-fault", Domain::Public, keys);
        config
            .issuer_keys
            .push(issuer_sk.verifying_key().to_bytes().to_vec());
        config.lease_term_secs = 120;
        config.lease_margin_secs = 30;

        let clock_dyn: Arc<dyn Clock> = clock.clone();
        let compactor = Compactor::open(wrapped, "", &nonces, clock_dyn, config).await?;

        // Tick 1 succeeds and establishes manifest seq 1 + held lease.
        let mut held = None;
        let r1 = compactor.run_once_with_lease(&mut held).await?;
        assert!(r1.compacted);
        let mut active = held.take().ok_or("expected held lease")?;

        // Renewing lease when GET STORE takes 20s must anchor fencing deadline
        // strictly to `boot_before` (before GET STORE), NOT `boot_after`.
        let boot_before_renew = clock.boottime_secs();
        compactor.renew_active_lease(&mut active).await?;
        assert_eq!(
            active.fencing_deadline_boottime,
            boot_before_renew + (120 - 30)
        );
        assert_eq!(clock.boottime_secs(), boot_before_renew + 20);

        // Simulate concurrent GC removing a listed manifest before GET:
        // must return transient `ManifestVanished` and retain `held_lease`.
        compactor
            .store()
            .backend()
            .vanish_manifest_once
            .store(true, std::sync::atomic::Ordering::SeqCst);
        held = Some(active);
        let err = compactor.run_once_with_lease(&mut held).await;
        assert!(matches!(err, Err(CompactError::ManifestVanished { .. })));
        assert!(held.is_some());

        // Immediate retry succeeds using the preserved lease.
        let r2 = compactor.run_once_with_lease(&mut held).await?;
        assert_eq!(r2.manifest_seq, 1);
        Ok(())
    }
}
