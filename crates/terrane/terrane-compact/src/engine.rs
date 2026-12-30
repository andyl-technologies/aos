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
use std::sync::{Arc, Mutex};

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
    PackDirEntry, PackLocation, decode_pack_dir_index, decode_pack_dir_shard,
    encode_pack_dir_index, encode_pack_dir_shard, normalize_pack_dir, pack_dir_tree_root,
    prolly_pack_dir_shards,
};
use terrane_catalog::provenance::{ScopedLabel, TrustScope, Variant};
use terrane_catalog::recall::{RecallEntry, RecallSet, Snapshot, Timestamp, canonicalize_recalls};
use terrane_catalog::retention::{
    ACCESS_NAMESPACE, NsRetention, RetentionPolicy, decode_trusted_access_touch,
    extract_access_touches, merge_touches, plan_compaction_retention,
    plan_compaction_retention_fixpoint_indexed,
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
use terrane_pack::{SEAL_AT, decode_index};
use terrane_store::{
    Clock, CreateOutcome, LeaseTiming, NonceSource, ObjectStore, OpenMode, OsNonceSource, StoreOp,
    SwapOutcome, TypedStore,
};
use terrane_surfaces::descriptor::SurfaceRegistry;

use crate::error::CompactError;
use crate::repack::{RepackConfig, repack_sparse_packs};

/// Default Hotcache Bloom filter size in bits (`65_536` = 8 KiB).
pub const DEFAULT_BLOOM_BITS: usize = 65_536;

/// Upper safety cap for dynamically sized Hotcache Bloom filters
/// (`64 MiB` bits = `8 MiB` bytes), keeping memory bounded even on multi-million
/// key catalogs.
pub const MAX_BLOOM_BITS: usize = 64 * 1024 * 1024;

/// Default per-domain compaction lease term in seconds.
pub const DEFAULT_LEASE_TERM_SECS: u64 = 120;

/// Default monotonic `CLOCK_BOOTTIME` safety margin in seconds.
pub const DEFAULT_LEASE_MARGIN_SECS: u64 = 30;

/// Default signed `Timestamp` TTL in seconds (10 minutes).
pub const DEFAULT_TIMESTAMP_TTL_SECS: u64 = 600;

/// Default cadence in seconds between full retention sweeps when `idle_ttl` or
/// `quota_bytes` rules are configured (5 minutes).
pub const DEFAULT_RETENTION_INTERVAL_SECS: u64 = 300;

/// Default cadence in seconds between online sparse-pack repacking passes (1 hour).
pub const DEFAULT_REPACK_INTERVAL_SECS: u64 = 3600;

/// Maximum CAS retry attempts when updating `<domain>/provenance/timestamp.cbor`.
const MAX_TIMESTAMP_CAS_RETRIES: usize = 3;

/// Maximum number of concurrent object-store requests in flight during a
/// compaction tick.
const COMPACT_IO_CONCURRENCY: usize = 16;

/// Number of store operations per chunk between proactive lease-renewal checks.
const LEASE_RENEW_BATCH: usize = COMPACT_IO_CONCURRENCY * 4;

/// Computes the dynamically sized Hotcache Bloom filter bit count from
/// `retained_keys` so the 2-hash false-positive rate remains below ~1% past
/// 200k+ keys while staying bounded by [`MAX_BLOOM_BITS`].
#[must_use]
pub fn compute_bloom_bits(min_bits: usize, retained_keys: usize) -> usize {
    let target = retained_keys
        .saturating_mul(10)
        .checked_next_power_of_two()
        .unwrap_or(MAX_BLOOM_BITS);
    target.max(min_bits).clamp(1, MAX_BLOOM_BITS)
}

/// Executes `futs` concurrently with at most `concurrency` futures in flight,
/// preserving deterministic input order without requiring `'static`.
pub(crate) async fn run_bounded<T, F>(futs: Vec<F>, concurrency: usize) -> Vec<T>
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
        SecretError::InvalidSeedFormat
        | SecretError::InvalidNixSigningKeyFormat
        | SecretError::FileTooLarge
        | SecretError::InvalidPath => CompactError::InvalidConfig {
            reason: "Ed25519 key file must contain 32 raw bytes or 64 hex characters",
        },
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
    /// Optional Actions baseline branch (e.g., `b"refs/heads/main"`) elevated
    /// above feature branches during Actions quota eviction.
    pub actions_baseline_branch: Option<Vec<u8>>,
    /// Minimum interval in seconds between full retention sweeps when
    /// `idle_ttl` or `quota_bytes` rules are configured (decoupled from
    /// incremental WAL-folding ticks).
    pub retention_interval_secs: u64,
    /// Optional sparse-pack live-byte ratio threshold (`0.0 < t < 1.0`)
    /// enabling non-deleting online pack repacking.
    pub repack_threshold: Option<f64>,
    /// Minimum interval in seconds between sparse-pack repacking passes.
    pub repack_interval_secs: u64,
    /// Optional override for the consolidated repack sealing size in bytes
    /// (defaults to `SEAL_AT` = 32 MiB when `None`).
    pub repack_seal_at: Option<usize>,
    /// WAL segment validation budget.
    pub wal_budget: Budget,
    /// Minimum Hotcache Bloom filter size in bits (`> 0`).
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
            actions_baseline_branch: None,
            retention_interval_secs: DEFAULT_RETENTION_INTERVAL_SECS,
            repack_threshold: None,
            repack_interval_secs: DEFAULT_REPACK_INTERVAL_SECS,
            repack_seal_at: None,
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
        if let Some(threshold) = self.repack_threshold
            && (!threshold.is_finite() || threshold <= 0.0 || threshold >= 1.0)
        {
            return Err(CompactError::InvalidConfig {
                reason: "repack_threshold must be strictly between 0.0 and 1.0",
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
    /// Number of duplicate or orphaned `ns = "access"` touch records pruned.
    pub touches_pruned: usize,
    /// Number of external multimap shards uploaded.
    pub shards_uploaded: usize,
    /// Number of `pack-dir` shards uploaded.
    pub pack_dir_shards_uploaded: usize,
    /// Number of active recall entries committed into the Snapshot.
    pub active_recalls: usize,
    /// Number of fragmented packs selected for online non-deleting repacking.
    pub sparse_packs_repacked: usize,
    /// Number of fresh consolidated main packs uploaded by online repacking.
    pub repack_packs_created: usize,
}

type PackIndexCache = BTreeMap<(PackLocation, String), Vec<(Digest, u64, u64)>>;

/// Non-deleting L0 WAL → L1 Prolly multimap compactor over a [`TypedStore`].
pub struct Compactor<B: ObjectStore> {
    store: TypedStore<B>,
    clock: Arc<dyn Clock>,
    nonces: Arc<dyn NonceSource>,
    config: CompactorConfig,
    pack_index_cache: Mutex<PackIndexCache>,
    shard_record_counts: Mutex<BTreeMap<Digest, usize>>,
    last_manifest_records: Mutex<Option<(Digest, usize)>>,
    last_retention_sweep_at: Mutex<Option<u64>>,
    last_repack_at: Mutex<Option<u64>>,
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
        Ok(Self::new_inner(store, clock, config))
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
        Ok(Self::new_inner(store, clock, config))
    }

    fn new_inner(store: TypedStore<B>, clock: Arc<dyn Clock>, config: CompactorConfig) -> Self {
        Self {
            store,
            clock,
            nonces: Arc::new(OsNonceSource::new()),
            config,
            pack_index_cache: Mutex::new(BTreeMap::new()),
            shard_record_counts: Mutex::new(BTreeMap::new()),
            last_manifest_records: Mutex::new(None),
            last_retention_sweep_at: Mutex::new(None),
            last_repack_at: Mutex::new(None),
        }
    }

    /// Configures a custom [`NonceSource`] (for example, deterministic nonces
    /// during sparse-pack repacking tests).
    #[must_use]
    pub fn with_nonces(mut self, nonces: Arc<dyn NonceSource>) -> Self {
        self.nonces = nonces;
        self
    }

    /// Returns a shared reference to the underlying [`TypedStore`].
    #[must_use]
    pub const fn store(&self) -> &TypedStore<B> {
        &self.store
    }

    /// Returns the disclosure domain compacted by this instance.
    #[must_use]
    pub const fn domain(&self) -> &Domain {
        &self.config.domain
    }

    /// Proactively renews `active` once half of its safe `CLOCK_BOOTTIME`
    /// fencing window has elapsed (matching [`terrane_store::FencedLease`]).
    async fn maybe_renew_lease(&self, active: &mut ActiveCompactLease) -> Result<(), CompactError> {
        if self.config.dry_run {
            return Ok(());
        }
        active.ensure_fenced(self.clock.as_ref())?;
        let Ok(timing) = LeaseTiming::new(
            self.config.lease_term_secs,
            self.config.lease_margin_secs.max(1),
        ) else {
            return Ok(());
        };
        let remaining = active
            .fencing_deadline_boottime
            .saturating_sub(self.clock.boottime_secs());
        if remaining <= timing.renewal_lead_secs() {
            self.renew_active_lease(active).await?;
        }
        Ok(())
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

    /// Releases an active `<domain>/leases/compact` lease cleanly without
    /// deleting the object, CAS-swapping `expires_at` to `store_now` under
    /// `OpenMode::CreateSwap` so a subsequent compactor with a distinct holder
    /// ID can immediately take over with a strictly greater monotonic `epoch`.
    ///
    /// Never issues `DELETE`.
    ///
    /// # Errors
    ///
    /// Returns [`CompactError`] on fencing expiry, `STORE` UUID rotation,
    /// CAS conflict ([`CompactError::LeaseLost`]), or store I/O failure.
    pub async fn release_lease(&self, active: &ActiveCompactLease) -> Result<(), CompactError> {
        if self.config.dry_run {
            return Ok(());
        }
        let store_now = self.verify_store_uuid(active).await?;
        let released = CompactLease {
            expires_at: store_now.min(active.lease.expires_at),
            ..active.lease.clone()
        };
        let lease_key = self.lease_key()?;
        let encoded = Bytes::from(released.encode()?);
        match self
            .store
            .backend()
            .swap(&lease_key, &active.etag, encoded)
            .await?
        {
            SwapOutcome::Swapped { .. } => Ok(()),
            SwapOutcome::Mismatch => Err(CompactError::LeaseLost),
        }
    }

    /// Runs a single compaction (or timestamp-refresh) tick, acquiring a fresh
    /// per-domain compaction lease and cleanly releasing it via a non-deleting
    /// CAS swap before returning.
    ///
    /// # Errors
    ///
    /// Returns [`CompactError`] on lease contention, fencing expiry, UUID
    /// rotation, or store I/O failures.
    pub async fn run_once(&self) -> Result<CompactReport, CompactError> {
        let mut lease = None;
        let result = self.run_once_with_lease(&mut lease).await;
        if let Some(active) = lease.as_ref()
            && let Err(err) = self.release_lease(active).await
        {
            tracing::warn!(
                error = %err,
                epoch = active.lease.epoch,
                "best-effort compaction lease release after run_once failed"
            );
        }
        result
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
                        Some(res) => {
                            match WalSegment::decode_with_budget(&res.value, self.config.wal_budget)
                            {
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
                            }
                        }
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

        // 3. Load active recalls (global + domain) and verify store clock / UUID.
        let recalls = self.load_active_recalls(&dom_str).await?;
        report.active_recalls = recalls.entries.len();
        let store_now = self.verify_store_uuid(lease).await?;

        let has_retention_rules = self
            .config
            .retention_by_ns
            .values()
            .any(|r| r.idle_ttl.is_some() || r.quota_bytes.is_some());
        let min_idle_ttl = self
            .config
            .retention_by_ns
            .values()
            .filter_map(|r| r.idle_ttl)
            .min();
        let effective_retention_interval = match min_idle_ttl {
            Some(ttl) => self.config.retention_interval_secs.min(ttl),
            None => self.config.retention_interval_secs,
        };
        let last_retention_at = self
            .last_retention_sweep_at
            .lock()
            .ok()
            .and_then(|g| *g)
            .or_else(|| latest_manifest.as_ref().map(|m| m.created_at))
            .unwrap_or(0);
        let retention_due = has_retention_rules
            && (latest_manifest.is_none()
                || store_now.saturating_sub(last_retention_at) >= effective_retention_interval);

        let last_repack_at = self
            .last_repack_at
            .lock()
            .ok()
            .and_then(|g| *g)
            .or_else(|| latest_manifest.as_ref().map(|m| m.created_at))
            .unwrap_or(0);
        let repack_due = self.config.repack_threshold.is_some()
            && (latest_manifest.is_none()
                || store_now.saturating_sub(last_repack_at) >= self.config.repack_interval_secs);

        // Check if this is a timestamp-only refresh tick: existing manifest,
        // no new WAL segments, recalls unchanged, and neither retention nor
        // sparse-pack repacking is due.
        if let Some(prev) = &latest_manifest
            && report.wal_segments_folded == 0
            && prev.recall_root == recalls.root()
            && !retention_due
            && !repack_due
        {
            report.manifest_seq = prev.seq;
            report.timestamp_refreshed = self
                .refresh_timestamp_for_manifest(lease, &catalog_id, prev, &recalls)
                .await?;
            return Ok(report);
        }

        // 4–7. Overlay new WAL entries onto L1, apply real SurfaceRegistry +
        //      ProtectionIndex compaction retention, coalesce/prune `ns = "access"`
        //      touches, optionally repack sparse packs, and build the new
        //      Hotcache + external Prolly shards.
        //
        //      Normal WAL-folding ticks run O(Delta) zone-map-guided
        //      incremental Prolly shard compaction even when retention rules
        //      are configured, decoupled from periodic retention sweeps
        //      (`retention_interval_secs`).
        let dummy_env = empty_envelope();
        let auth_scheme = Ed25519TokenScheme::new(&dummy_env);
        let registry =
            SurfaceRegistry::with_actions_baseline(self.config.actions_baseline_branch.clone());

        let (prev_hc_opt, prev_shard_ids, prev_pack_dir_ids) = match &latest_manifest {
            Some(prev) => {
                let (hc, shard_ids, pd_ids) =
                    self.load_manifest_hotcache_and_pack_dir_ids(prev).await?;
                (Some(hc), shard_ids, pd_ids)
            }
            None => (None, BTreeSet::new(), BTreeSet::new()),
        };

        let cached_prev_total = latest_manifest.as_ref().and_then(|prev| {
            self.last_manifest_records
                .lock()
                .ok()
                .and_then(|g| *g)
                .filter(|(root, _)| *root == prev.tree_root)
                .map(|(_, count)| count)
        });
        let has_access_entries = new_attributed
            .iter()
            .any(|ae| ae.entry.ns.as_slice() == ACCESS_NAMESPACE);

        let mut loaded_shards: BTreeMap<usize, Vec<Record>> = BTreeMap::new();
        let estimated_keys = cached_prev_total
            .unwrap_or(0)
            .saturating_add(new_attributed.len());
        let expected_bloom_bits = compute_bloom_bits(self.config.bloom_bits, estimated_keys);

        let can_try_incremental = latest_manifest.as_ref().is_some_and(|prev| {
            !new_attributed.is_empty()
                && prev.recall_root == recalls.root()
                && !retention_due
                && !repack_due
                && !has_access_entries
        }) && prev_hc_opt
            .as_ref()
            .is_some_and(|hc| hc.bloom_bits == expected_bloom_bits && !hc.shards.is_empty());

        let incremental_result = if can_try_incremental && let Some(prev_hc) = prev_hc_opt.as_ref()
        {
            self.try_incremental_l1_compaction(
                lease,
                prev_hc,
                cached_prev_total,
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

        let tombstoned_packs = self.load_tombstoned_packs(&dom_str).await?;

        let (hotcache, external_shards) =
            if let Some((hc, touched_shards, total_retained)) = incremental_result {
                report.variants_evicted = 0;
                report.records_retained = total_retained;
                (hc, touched_shards)
            } else {
                let prev_records = if let Some(prev_hc) = prev_hc_opt.as_ref() {
                    self.load_all_manifest_records(lease, prev_hc, &mut loaded_shards)
                        .await?
                } else {
                    Vec::new()
                };

                let overlaid = overlay_attributed(&auth_scheme, &prev_records, &new_attributed)?;
                let prev_created_at = latest_manifest.as_ref().map_or(store_now, |m| m.created_at);

                // Split `ns = "access"` touches from surface records so touches are
                // coalesced per target and pruned whenever their target is evicted
                // or recalled.
                let mut non_access_records: Vec<Record> = Vec::with_capacity(overlaid.len());
                let mut access_records: Vec<Record> = Vec::new();
                for rec in overlaid {
                    if rec.rkey.ns.as_slice() == ACCESS_NAMESPACE {
                        access_records.push(rec);
                    } else {
                        non_access_records.push(rec);
                    }
                }

                let mut new_access_server_ts: BTreeMap<(Vec<u8>, Digest), u64> = BTreeMap::new();
                for attr in &new_attributed {
                    if attr.entry.ns.as_slice() == ACCESS_NAMESPACE
                        && let Ok(rec) =
                            terrane_catalog::multimap::record_of_attributed(&auth_scheme, attr)
                    {
                        new_access_server_ts
                            .entry((rec.rkey.key.clone(), rec.rkey.variant_id))
                            .and_modify(|ts| *ts = (*ts).max(attr.server_created_at))
                            .or_insert(attr.server_created_at);
                    }
                }

                let mut touch_pairs: Vec<(Variant, u64)> = prev_records
                    .iter()
                    .filter(|rec| rec.rkey.ns.as_slice() == ACCESS_NAMESPACE)
                    .map(|rec| {
                        (
                            record_to_variant(rec),
                            prev_created_at.max(rec.val.attested_at),
                        )
                    })
                    .collect();
                touch_pairs.extend(new_attributed.iter().filter_map(|attr| {
                    if attr.entry.ns.as_slice() != ACCESS_NAMESPACE {
                        return None;
                    }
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

                let non_access_variants: Vec<Variant> =
                    non_access_records.iter().map(record_to_variant).collect();
                let retention_by_ns = &self.config.retention_by_ns;
                let by_ns_fn = |ns: &[u8]| retention_by_ns.get(ns).copied().unwrap_or_default();
                let ns_rank_fn = |ns: &[u8]| registry.ns_rank(ns);
                let size_of_fn = |v: &Variant| registry.payload_size_bytes(v);
                let protected_fallback_fn =
                    |live: &[Variant], v: &Variant| registry.protected_by_live(live, v);
                let prio_fn = |v: &Variant| registry.eviction_priority(v);
                let policy = RetentionPolicy {
                    by_ns: &by_ns_fn,
                    ns_rank: &ns_rank_fn,
                    size_of: &size_of_fn,
                    protected_by_live: &protected_fallback_fn,
                    eviction_priority: &prio_fn,
                };
                let plan = plan_compaction_retention_fixpoint_indexed(
                    &policy,
                    |live| {
                        let idx = registry.protection_index(live);
                        move |v: &Variant| idx.is_protected(v)
                    },
                    &recalls,
                    &touches,
                    store_now,
                    &non_access_variants,
                );
                report.variants_evicted = plan.evicted_variants.len();

                if retention_due && let Ok(mut guard) = self.last_retention_sweep_at.lock() {
                    *guard = Some(store_now);
                }

                let surviving_keys: BTreeSet<(Vec<u8>, Vec<u8>, Digest)> = plan
                    .surviving_variants
                    .iter()
                    .map(|v| (v.ns.clone(), v.key.clone(), v.variant_id))
                    .collect();
                let mut retained_records: Vec<Record> = non_access_records
                    .into_iter()
                    .filter(|r| {
                        surviving_keys.contains(&(
                            r.rkey.ns.clone(),
                            r.rkey.key.clone(),
                            r.rkey.variant_id,
                        ))
                    })
                    .collect();

                // Coalesce `plan.surviving_touches` per `(target_ns, target_key, target_variant_id)`
                // keeping only the single record with the latest clamped `last_used`,
                // and prune all older/duplicate/orphaned/untrusted `ns = "access"` records.
                let coalesced_touches = merge_touches(&plan.surviving_touches);
                let total_access_seen = access_records.len();
                let mut winning_access: BTreeMap<(Vec<u8>, Vec<u8>, Digest), Record> =
                    BTreeMap::new();
                for rec in access_records {
                    let clamp_ts = new_access_server_ts
                        .get(&(rec.rkey.key.clone(), rec.rkey.variant_id))
                        .copied()
                        .unwrap_or_else(|| prev_created_at.max(rec.val.attested_at));
                    let variant = record_to_variant(&rec);
                    let Some(touch) = decode_trusted_access_touch(
                        |v| trusted_writers.contains(&v.writer_token_id),
                        &recalls,
                        &variant,
                        clamp_ts,
                    ) else {
                        continue;
                    };
                    let target_key = (touch.target_ns, touch.target_key, touch.target_variant_id);
                    if coalesced_touches.get(&target_key) != Some(&touch.last_used) {
                        continue;
                    }
                    match winning_access.get(&target_key) {
                        None => {
                            winning_access.insert(target_key, rec);
                        }
                        Some(existing) => {
                            let better = rec.val.attested_at > existing.val.attested_at
                                || (rec.val.attested_at == existing.val.attested_at
                                    && rec.rkey.variant_id.as_bytes()
                                        < existing.rkey.variant_id.as_bytes());
                            if better {
                                winning_access.insert(target_key, rec);
                            }
                        }
                    }
                }
                report.touches_pruned = total_access_seen.saturating_sub(winning_access.len());
                retained_records.extend(winning_access.into_values());
                retained_records.sort_by(|a, b| a.rkey.cmp(&b.rkey));
                report.records_retained = retained_records.len();

                // Optional online, non-deleting sparse-pack repacking pass.
                let mut repacked_any = false;
                if repack_due && let Some(threshold) = self.config.repack_threshold {
                    self.maybe_renew_lease(lease).await?;
                    let repack_cfg = RepackConfig {
                        threshold,
                        seal_at: self.config.repack_seal_at.unwrap_or_else(|| {
                            usize::try_from(SEAL_AT).unwrap_or(32 * 1024 * 1024)
                        }),
                        dry_run: self.config.dry_run,
                    };
                    let repack_rep = repack_sparse_packs(
                        &self.store,
                        self.clock.as_ref(),
                        self.nonces.as_ref(),
                        lease,
                        &self.config.domain,
                        &retained_records,
                        &wal_delta_index_keys,
                        &tombstoned_packs,
                        &registry,
                        &repack_cfg,
                    )
                    .await?;
                    report.sparse_packs_repacked = repack_rep.sparse_packs_selected;
                    report.repack_packs_created = repack_rep.packs_created;
                    repacked_any = repack_rep.packs_created > 0;
                    if let Ok(mut guard) = self.last_repack_at.lock() {
                        *guard = Some(store_now);
                    }
                }

                // On an idle retention/repack sweep that produced zero evictions,
                // zero pruned touches, and zero new repacked packs, skip empty
                // manifest churn and refresh the signed Timestamp only.
                if let Some(prev) = &latest_manifest
                    && report.wal_segments_folded == 0
                    && prev.recall_root == recalls.root()
                    && report.variants_evicted == 0
                    && report.touches_pruned == 0
                    && !repacked_any
                    && retained_records == prev_records
                {
                    report.manifest_seq = prev.seq;
                    report.timestamp_refreshed = self
                        .refresh_timestamp_for_manifest(lease, &catalog_id, prev, &recalls)
                        .await?;
                    return Ok(report);
                }

                let dynamic_bloom_bits =
                    compute_bloom_bits(self.config.bloom_bits, retained_records.len());
                build_hotcache_with_shards(&retained_records, dynamic_bloom_bits)?
            };

        // 6. Build consolidated `pack-dir` shards covering non-tombstoned main
        //    packs & live WAL delta packs under `<domain>/wal/`, using the
        //    incremental in-memory pack-index cache.
        let _ = &newly_compacted_deltas;
        let pack_dir_rows = self
            .build_pack_dir_rows(
                lease,
                &dom_str,
                &wal_delta_index_keys,
                &tombstoned_packs,
                &prev_pack_dir_ids,
            )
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
            for batch in shard_uploads.chunks(LEASE_RENEW_BATCH) {
                self.maybe_renew_lease(lease).await?;
                let lease_ref: &ActiveCompactLease = lease;
                let upload_futs: Vec<_> = batch
                    .iter()
                    .map(|(key, bytes)| {
                        let bytes = bytes.clone();
                        async move {
                            lease_ref.ensure_fenced(self.clock.as_ref())?;
                            let _ = self.store.backend().create(key, bytes).await?;
                            Ok::<(), CompactError>(())
                        }
                    })
                    .collect();
                for item in run_bounded(upload_futs, COMPACT_IO_CONCURRENCY).await {
                    item?;
                }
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

        // Record shard sizes and total retained record count for exact
        // incremental accounting on subsequent ticks.
        if let Ok(mut counts) = self.shard_record_counts.lock() {
            for (node_id, recs) in &external_shards {
                counts.insert(*node_id, recs.len());
            }
        }
        if let Ok(mut total_guard) = self.last_manifest_records.lock() {
            *total_guard = Some((hotcache.root, report.records_retained));
        }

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
        lease: &mut ActiveCompactLease,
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

        for chunk in specs.chunks(LEASE_RENEW_BATCH) {
            self.maybe_renew_lease(lease).await?;
            let shard_futs: Vec<_> = chunk
                .iter()
                .map(|(idx, sh_key, expected_id)| {
                    let idx = *idx;
                    let expected_id = *expected_id;
                    async move {
                        let sh_res = self.store.backend().get(sh_key).await?.ok_or_else(|| {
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
                        Ok::<_, CompactError>((idx, expected_id, shard_records))
                    }
                })
                .collect();

            for item in run_bounded(shard_futs, COMPACT_IO_CONCURRENCY).await {
                let (idx, node_id, recs) = item?;
                if let Ok(mut counts) = self.shard_record_counts.lock() {
                    counts.insert(node_id, recs.len());
                }
                loaded_shards.insert(idx, recs);
            }
        }
        Ok(())
    }

    async fn load_all_manifest_records(
        &self,
        lease: &mut ActiveCompactLease,
        hc: &Hotcache,
        loaded_shards: &mut BTreeMap<usize, Vec<Record>>,
    ) -> Result<Vec<Record>, CompactError> {
        let all_indices: Vec<usize> = (0..hc.shards.len()).collect();
        self.fetch_shard_indices(lease, &hc.shards, &all_indices, loaded_shards)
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
    #[allow(clippy::too_many_arguments)]
    async fn try_incremental_l1_compaction(
        &self,
        lease: &mut ActiveCompactLease,
        prev_hc: &Hotcache,
        cached_prev_total: Option<usize>,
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

        type CutShardRun = ((usize, usize), usize, Vec<(ZoneShardMeta, Vec<Record>)>);
        let final_run_cuts: Vec<CutShardRun>;
        loop {
            let needed: Vec<usize> = runs
                .iter()
                .flat_map(|&(lo, hi)| lo..=hi)
                .filter(|idx| !loaded_shards.contains_key(idx))
                .collect();
            self.fetch_shard_indices(lease, shards, &needed, loaded_shards)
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
                let old_run_len = base_records.len();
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
                    cuts.push(((lo, hi), old_run_len, cut_shards));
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
        let mut old_touched_total = 0usize;
        let mut touched_retained = 0usize;
        let mut cursor = 0usize;
        for ((lo, hi), old_run_len, cut_shards) in final_run_cuts {
            old_touched_total = old_touched_total.saturating_add(old_run_len);
            if cursor < lo {
                new_metas.extend_from_slice(&shards[cursor..lo]);
            }
            for (meta, recs) in cut_shards {
                touched_retained = touched_retained.saturating_add(recs.len());
                touched_external.push((meta.node_id, recs));
                new_metas.push(meta);
            }
            cursor = hi + 1;
        }
        if cursor < n {
            new_metas.extend_from_slice(&shards[cursor..n]);
        }

        // Compute exact total `records_retained` across all shards (touched +
        // untouched), using the cached prior manifest total or per-shard counts.
        let total_retained = if let Some(prev_total) = cached_prev_total {
            prev_total
                .saturating_sub(old_touched_total)
                .saturating_add(touched_retained)
        } else if let Ok(counts) = self.shard_record_counts.lock() {
            let mut sum = 0usize;
            let mut all_known = true;
            for meta in &new_metas {
                if let Some(&c) = counts.get(&meta.node_id) {
                    sum = sum.saturating_add(c);
                } else if let Some((_, recs)) =
                    touched_external.iter().find(|(id, _)| *id == meta.node_id)
                {
                    sum = sum.saturating_add(recs.len());
                } else {
                    all_known = false;
                    break;
                }
            }
            if all_known { sum } else { touched_retained }
        } else {
            touched_retained
        };

        // If dynamic Bloom sizing grew past `prev_hc.bloom_bits`, fall back to
        // a full rebuild so the new Bloom filter is sized accurately.
        let num_bits = prev_hc.bloom_bits;
        if compute_bloom_bits(self.config.bloom_bits, total_retained) != num_bits {
            return Ok(None);
        }

        // Update the packed Bloom filter incrementally: since no records were
        // evicted, OR-ing the 2 hash positions for every new WAL entry yields
        // the exact same bitset as rebuilding over all retained records.
        let mut bloom = prev_hc.bloom.clone();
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

        Ok(Some((hotcache, touched_external, total_retained)))
    }

    async fn load_tombstoned_packs(
        &self,
        dom_str: &str,
    ) -> Result<BTreeSet<PackLocation>, CompactError> {
        let trash_prefix = format!("gc/trash/{dom_str}/");
        let wal_trash_prefix = format!("gc/trash-wal/{dom_str}/");
        let (main_trash, wal_trash) = tokio::try_join!(
            self.store.list_prefix(&trash_prefix),
            self.store.list_prefix(&wal_trash_prefix),
        )?;

        let mut tombstoned = BTreeSet::new();
        for entry in main_trash {
            if let Ok(StoreKey::Tombstone { domain, id, nonce }) = StoreKey::parse(&entry.key)
                && domain == self.config.domain
            {
                tombstoned.insert(PackLocation::Main {
                    domain,
                    pack_id: id,
                    nonce: nonce.to_vec(),
                });
            }
        }
        for entry in wal_trash {
            if let Ok(StoreKey::WalTombstone {
                domain,
                writer,
                id,
                nonce,
            }) = StoreKey::parse(&entry.key)
                && domain == self.config.domain
            {
                tombstoned.insert(PackLocation::WalDelta {
                    domain,
                    writer,
                    pack_id: id,
                    nonce: nonce.to_vec(),
                });
            }
        }
        Ok(tombstoned)
    }

    async fn seed_pack_index_cache_from_existing_pack_dir(
        &self,
        lease: &mut ActiveCompactLease,
        prev_pack_dir_ids: &BTreeSet<Digest>,
        active_keys: &BTreeMap<PackLocation, String>,
    ) -> Result<(), CompactError> {
        if prev_pack_dir_ids.is_empty() || active_keys.is_empty() {
            return Ok(());
        }
        let shard_keys: Vec<String> = prev_pack_dir_ids
            .iter()
            .filter_map(|&node_id| {
                (CatalogKey::PackDir {
                    domain: self.config.domain.clone(),
                    node_id,
                })
                .render()
                .ok()
            })
            .collect();

        let mut seeded: PackIndexCache = BTreeMap::new();
        for chunk in shard_keys.chunks(LEASE_RENEW_BATCH) {
            self.maybe_renew_lease(lease).await?;
            let futs: Vec<_> = chunk
                .iter()
                .map(|key| async move {
                    if let Some(res) = self.store.backend().get(key).await?
                        && let Ok(rows) = decode_pack_dir_shard(&res.value)
                    {
                        return Ok::<_, CompactError>(rows);
                    }
                    Ok(Vec::new())
                })
                .collect();
            for item in run_bounded(futs, COMPACT_IO_CONCURRENCY).await {
                for (obj_id, entry) in item? {
                    if let Some(idx_key) = active_keys.get(&entry.location) {
                        seeded
                            .entry((entry.location, idx_key.clone()))
                            .or_default()
                            .push((obj_id, entry.offset, entry.len));
                    }
                }
            }
        }

        if let Ok(mut cache) = self.pack_index_cache.lock() {
            for (k, v) in seeded {
                cache.entry(k).or_insert(v);
            }
        }
        Ok(())
    }

    async fn build_pack_dir_rows(
        &self,
        lease: &mut ActiveCompactLease,
        dom_str: &str,
        wal_delta_index_keys: &BTreeMap<(Vec<u8>, Digest, [u8; NONCE_BYTES]), String>,
        tombstoned_packs: &BTreeSet<PackLocation>,
        prev_pack_dir_ids: &BTreeSet<Digest>,
    ) -> Result<Vec<(Digest, PackDirEntry)>, CompactError> {
        let mut active_specs: Vec<(PackLocation, String)> = Vec::new();
        let mut active_key_map: BTreeMap<PackLocation, String> = BTreeMap::new();

        // Main domain packs (`<domain>/packs/`), excluding tombstoned packs.
        let pack_prefix = format!("{dom_str}/packs/");
        for entry in self.store.list_prefix(&pack_prefix).await? {
            if let Ok(StoreKey::Index { domain, id, nonce }) = StoreKey::parse(&entry.key)
                && domain == self.config.domain
            {
                let loc = PackLocation::Main {
                    domain,
                    pack_id: id,
                    nonce: nonce.to_vec(),
                };
                if tombstoned_packs.contains(&loc) {
                    continue;
                }
                active_key_map.insert(loc.clone(), entry.key.clone());
                active_specs.push((loc, entry.key));
            }
        }

        // All live non-tombstoned WAL delta packs under `<domain>/wal/`.
        for ((writer, id, nonce), idx_key) in wal_delta_index_keys {
            let loc = PackLocation::WalDelta {
                domain: self.config.domain.clone(),
                writer: writer.clone(),
                pack_id: *id,
                nonce: nonce.to_vec(),
            };
            if tombstoned_packs.contains(&loc) {
                continue;
            }
            active_key_map.insert(loc.clone(), idx_key.clone());
            active_specs.push((loc, idx_key.clone()));
        }

        // Cold-start cache seeding from prior `pack-dir` shards avoids
        // re-downloading unchanged `.idx` files on compactor restart.
        let cache_empty = self
            .pack_index_cache
            .lock()
            .ok()
            .is_some_and(|c| c.is_empty());
        if cache_empty && !prev_pack_dir_ids.is_empty() {
            self.seed_pack_index_cache_from_existing_pack_dir(
                lease,
                prev_pack_dir_ids,
                &active_key_map,
            )
            .await?;
        }

        // Determine which `.idx` files are missing from the in-memory cache
        // and prune vanished/tombstoned packs from the cache.
        let active_set: BTreeSet<(PackLocation, String)> = active_specs.iter().cloned().collect();
        let uncached_specs: Vec<(PackLocation, String)> =
            if let Ok(mut cache) = self.pack_index_cache.lock() {
                cache.retain(|k, _| active_set.contains(k));
                active_specs
                    .iter()
                    .filter(|spec| !cache.contains_key(*spec))
                    .cloned()
                    .collect()
            } else {
                active_specs.clone()
            };

        for chunk in uncached_specs.chunks(LEASE_RENEW_BATCH) {
            self.maybe_renew_lease(lease).await?;
            let idx_futs: Vec<_> = chunk
                .iter()
                .map(|(loc, idx_key)| {
                    let loc = loc.clone();
                    let idx_key = idx_key.clone();
                    async move {
                        let mut local_rows = Vec::new();
                        if let Some(res) = self.store.backend().get(&idx_key).await?
                            && let Ok(idx) = decode_index(&res.value)
                        {
                            for row in &idx.rows {
                                local_rows.push((row.id, row.offset, row.length));
                            }
                        }
                        Ok::<_, CompactError>(((loc, idx_key), local_rows))
                    }
                })
                .collect();

            let fetched = run_bounded(idx_futs, COMPACT_IO_CONCURRENCY).await;
            let mut decoded_batch = Vec::with_capacity(fetched.len());
            for item in fetched {
                decoded_batch.push(item?);
            }
            if let Ok(mut cache) = self.pack_index_cache.lock() {
                for (cache_key, local_rows) in decoded_batch {
                    cache.insert(cache_key, local_rows);
                }
            }
        }

        // Assemble rows in deterministic `active_specs` order from cache.
        let mut rows: Vec<(Digest, PackDirEntry)> = Vec::new();
        if let Ok(cache) = self.pack_index_cache.lock() {
            for spec in &active_specs {
                if let Some(entries) = cache.get(spec) {
                    for &(obj_id, offset, len) in entries {
                        rows.push((
                            obj_id,
                            PackDirEntry {
                                location: spec.0.clone(),
                                offset,
                                len,
                            },
                        ));
                    }
                }
            }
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
        let ts_key = (CatalogKey::Timestamp {
            domain: self.config.domain.clone(),
        })
        .render()?;
        for _ in 0..MAX_TIMESTAMP_CAS_RETRIES {
            lease.ensure_fenced(self.clock.as_ref())?;
            match self.store.backend().get(&ts_key).await? {
                None => match self.store.backend().create(&ts_key, bytes.clone()).await? {
                    CreateOutcome::Created { .. } => return Ok(true),
                    CreateOutcome::Taken => {}
                },
                Some(existing) => match self
                    .store
                    .backend()
                    .swap(&ts_key, &existing.etag, bytes.clone())
                    .await?
                {
                    SwapOutcome::Swapped { .. } => return Ok(true),
                    SwapOutcome::Mismatch => {}
                },
            }
        }
        Ok(false)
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

    async fn read_latest_manifest_records<B: ObjectStore>(
        store: &TypedStore<B>,
        domain: &Domain,
        epoch: u64,
        seq: u64,
    ) -> Result<Vec<Record>, Box<dyn std::error::Error>> {
        let m_key = (CatalogKey::Manifest {
            domain: domain.clone(),
            epoch,
            seq,
        })
        .render()?;
        let m_res = store
            .backend()
            .get(&m_key)
            .await?
            .ok_or("missing manifest")?;
        let manifest = Manifest::decode(&m_res.value)?;
        let hc_key = (CatalogKey::Hotcache {
            domain: domain.clone(),
            digest: manifest.hotcache_hash,
        })
        .render()?;
        let hc_res = store
            .backend()
            .get(&hc_key)
            .await?
            .ok_or("missing hotcache")?;
        let hc = Hotcache::decode(&hc_res.value)?;
        let mut all = Vec::new();
        for sm in &hc.shards {
            let sh_key = (CatalogKey::HotcacheShard {
                domain: domain.clone(),
                node_id: sm.node_id,
            })
            .render()?;
            let sh_res = store.backend().get(&sh_key).await?.ok_or("missing shard")?;
            all.extend(decode_shard(&sh_res.value)?);
        }
        Ok(all)
    }

    #[allow(clippy::too_many_arguments)]
    fn make_multi_entry_wal_segment(
        catalog_id: &[u8],
        writer: &[u8],
        writer_sk: &SigningKey,
        token: terrane_authz::Token,
        seq: u64,
        prev_hash: Digest,
        entries: Vec<WalEntry>,
        delta_packs: &[(Digest, [u8; NONCE_BYTES])],
    ) -> Result<WalSegment, Box<dyn std::error::Error>> {
        let mut batch = MicroBatch::empty(64, 1_048_576, 64);
        let delta_vec: Vec<(Digest, Vec<u8>)> = delta_packs
            .iter()
            .map(|(id, nonce)| (*id, nonce.to_vec()))
            .collect();
        for (idx, entry) in entries.into_iter().enumerate() {
            let deltas = if idx == 0 { delta_vec.as_slice() } else { &[] };
            batch.stage_entry(entry, deltas);
        }
        Ok(batch.flush_segment(
            &Ed25519StrictScheme,
            catalog_id.to_vec(),
            Domain::Public,
            writer.to_vec(),
            seq,
            prev_hash,
            0,
            token,
            writer_sk.as_bytes(),
            Vec::new(),
        )?)
    }

    #[tokio::test]
    async fn real_payload_quota_evicts_by_payload_bytes_and_protects_reapi_cas_and_nix_refs()
    -> TestResult {
        use terrane_core::base::ContentRef;
        use terrane_surfaces::nix::{NixBindingWalMeta, encode_nix_wal_meta_with_details};
        use terrane_surfaces::reapi::{
            REAPI_AC_NAMESPACE, REAPI_CAS_NAMESPACE, encode_reapi_action_meta_with_details,
            encode_reapi_blob_meta_with_size,
        };

        let bucket = MemoryBucket::with_clock(5_000, 0);
        let store_rec = StoreRecord::new([0xE1; 16]);
        let _ = bucket
            .create("STORE", Bytes::from(store_rec.encode()?))
            .await?;

        let issuer_sk = SigningKey::from_bytes(&[0x19; 32]);
        let writer_sk = SigningKey::from_bytes(&[0x29; 32]);
        let token = make_test_writer_token(&issuer_sk, &writer_sk, b"w-ret")?;

        let five_mib: u64 = 5 * 1024 * 1024;
        let cas_ref_id = Digest::new([0x31; 32]);
        let cas_unr_id = Digest::new([0x32; 32]);
        let ac_id = Digest::new([0x33; 32]);

        let cas_ref_meta =
            encode_reapi_blob_meta_with_size(&ContentRef::Chunked(cas_ref_id), five_mib)
                .ok_or("encode cas ref")?;
        let cas_unr_meta =
            encode_reapi_blob_meta_with_size(&ContentRef::Chunked(cas_unr_id), five_mib)
                .ok_or("encode cas unr")?;
        let ac_meta = encode_reapi_action_meta_with_details(
            &ContentRef::Inline(ac_id),
            512,
            &[b"sha256:cas-pinned".to_vec()],
        )
        .ok_or("encode ac")?;

        let nix_dep_hash = b"dep00000000000000000000000000000";
        let nix_app_hash = b"app00000000000000000000000000000";
        let nix_orphan_hash = b"orp00000000000000000000000000000";

        let mk_nix_meta =
            |seed: u8, refs: &[Vec<u8>]| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
                let wm = NixBindingWalMeta {
                    payload_content_ref: ContentRef::Inline(Digest::new([seed; 32])),
                    nar_content_ref: ContentRef::Chunked(Digest::new([seed.wrapping_add(1); 32])),
                    metadata_digest: vec![seed; 32],
                };
                Ok(encode_nix_wal_meta_with_details(&wm, five_mib, refs)?)
            };

        // Notice: `cas-pinned` and `nix-dep` have the OLDEST `attested_at` so
        // without protection they would be the FIRST LRU victims!
        let entries = vec![
            WalEntry {
                ns: REAPI_CAS_NAMESPACE.to_vec(),
                key: b"sha256:cas-pinned".to_vec(),
                content_id: cas_ref_id,
                metadata: cas_ref_meta,
                attested_at: 4_900,
                kind: EntryKind::Live,
            },
            WalEntry {
                ns: REAPI_CAS_NAMESPACE.to_vec(),
                key: b"sha256:cas-unreferenced".to_vec(),
                content_id: cas_unr_id,
                metadata: cas_unr_meta,
                attested_at: 4_910,
                kind: EntryKind::Live,
            },
            WalEntry {
                ns: REAPI_AC_NAMESPACE.to_vec(),
                key: b"sha256:action-live".to_vec(),
                content_id: ac_id,
                metadata: ac_meta,
                attested_at: 4_920,
                kind: EntryKind::Live,
            },
            WalEntry {
                ns: b"nix".to_vec(),
                key: nix_dep_hash.to_vec(),
                content_id: Digest::new([0x41; 32]),
                metadata: mk_nix_meta(0x41, &[])?,
                attested_at: 4_900,
                kind: EntryKind::Live,
            },
            WalEntry {
                ns: b"nix".to_vec(),
                key: nix_orphan_hash.to_vec(),
                content_id: Digest::new([0x43; 32]),
                metadata: mk_nix_meta(0x43, &[])?,
                attested_at: 4_910,
                kind: EntryKind::Live,
            },
            WalEntry {
                ns: b"nix".to_vec(),
                key: nix_app_hash.to_vec(),
                content_id: Digest::new([0x45; 32]),
                metadata: mk_nix_meta(0x45, &[nix_dep_hash.to_vec()])?,
                attested_at: 4_920,
                kind: EntryKind::Live,
            },
        ];

        let seg = make_multi_entry_wal_segment(
            &store_rec.catalog_id(),
            b"w-ret",
            &writer_sk,
            token,
            1,
            GENESIS_HASH,
            entries,
            &[],
        )?;
        let seg_key = (WalKey::Segment {
            domain: Domain::Public,
            writer: b"w-ret".to_vec(),
            seq: 1,
        })
        .render()?;
        let _ = bucket.create(&seg_key, Bytes::from(seg.encode()?)).await?;

        let nonces = CounterNonceSource::default();
        let clock = Arc::new(ManualClock::new(100, 5_000));
        let keys = CompactorKeys::new([0x51; 32], [0x52; 32])?;
        let mut config = CompactorConfig::with_defaults("compactor-ret", Domain::Public, keys);
        config
            .issuer_keys
            .push(issuer_sk.verifying_key().to_bytes().to_vec());
        // Real payload quotas: 6 MiB for reapi-cas (2 * 5 MiB = 10 MiB > 6 MiB)
        // and 11 MiB for nix (3 * 5 MiB = 15 MiB > 11 MiB). Metadata bytes are
        // < 200B each, proving real payload sizes are accounted!
        config.retention_by_ns.insert(
            REAPI_CAS_NAMESPACE.to_vec(),
            NsRetention {
                idle_ttl: None,
                quota_bytes: Some(6 * 1024 * 1024),
            },
        );
        config.retention_by_ns.insert(
            b"nix".to_vec(),
            NsRetention {
                idle_ttl: None,
                quota_bytes: Some(11 * 1024 * 1024),
            },
        );

        let compactor = Compactor::open(bucket, "", &nonces, clock, config).await?;
        let report = compactor.run_once().await?;
        assert!(report.compacted);
        assert_eq!(report.variants_evicted, 2);

        let recs = read_latest_manifest_records(
            compactor.store(),
            &Domain::Public,
            report.lease_epoch,
            report.manifest_seq,
        )
        .await?;
        let keys_kept: BTreeSet<(Vec<u8>, Vec<u8>)> = recs
            .iter()
            .map(|r| (r.rkey.ns.clone(), r.rkey.key.clone()))
            .collect();

        // Referenced `reapi-cas` blob and Nix closure `dep` MUST survive;
        // unreferenced `cas-unreferenced` and `nix_orphan` MUST be evicted!
        assert!(keys_kept.contains(&(REAPI_AC_NAMESPACE.to_vec(), b"sha256:action-live".to_vec())));
        assert!(keys_kept.contains(&(REAPI_CAS_NAMESPACE.to_vec(), b"sha256:cas-pinned".to_vec())));
        assert!(!keys_kept.contains(&(
            REAPI_CAS_NAMESPACE.to_vec(),
            b"sha256:cas-unreferenced".to_vec()
        )));
        assert!(keys_kept.contains(&(b"nix".to_vec(), nix_app_hash.to_vec())));
        assert!(keys_kept.contains(&(b"nix".to_vec(), nix_dep_hash.to_vec())));
        assert!(!keys_kept.contains(&(b"nix".to_vec(), nix_orphan_hash.to_vec())));
        Ok(())
    }

    #[tokio::test]
    async fn idle_domain_evicts_past_idle_ttl_with_zero_new_wal_segments_and_coalesces_prunes_touches()
    -> TestResult {
        use terrane_catalog::recall::root_token_id;
        use terrane_catalog::retention::{AccessTouch, access_touch_key};

        let bucket = MemoryBucket::with_clock(2_000, 0);
        let store_rec = StoreRecord::new([0xE2; 16]);
        let _ = bucket
            .create("STORE", Bytes::from(store_rec.encode()?))
            .await?;

        let issuer_sk = SigningKey::from_bytes(&[0x1A; 32]);
        let writer_sk = SigningKey::from_bytes(&[0x2A; 32]);
        let token = make_test_writer_token(&issuer_sk, &writer_sk, b"w-touch")?;
        let dummy_env = empty_envelope();
        let writer_token_id = root_token_id(&Ed25519TokenScheme::new(&dummy_env), &token.root);

        let entry_a = WalEntry {
            ns: b"nix".to_vec(),
            key: b"item-a".to_vec(),
            content_id: Digest::new([0x61; 32]),
            metadata: b"meta-a".to_vec(),
            attested_at: 2_000,
            kind: EntryKind::Live,
        };
        let entry_b = WalEntry {
            ns: b"nix".to_vec(),
            key: b"item-b".to_vec(),
            content_id: Digest::new([0x62; 32]),
            metadata: b"meta-b".to_vec(),
            attested_at: 2_000,
            kind: EntryKind::Live,
        };

        // Publish seq=1 with A and B first to obtain their exact variant_ids.
        let seg1 = make_multi_entry_wal_segment(
            &store_rec.catalog_id(),
            b"w-touch",
            &writer_sk,
            token.clone(),
            1,
            GENESIS_HASH,
            vec![entry_a, entry_b],
            &[],
        )?;
        let seg1_hash = segment_hash(&seg1)?;
        let seg1_key = (WalKey::Segment {
            domain: Domain::Public,
            writer: b"w-touch".to_vec(),
            seq: 1,
        })
        .render()?;
        let _ = bucket
            .create(&seg1_key, Bytes::from(seg1.encode()?))
            .await?;

        let nonces = CounterNonceSource::default();
        let clock = Arc::new(ManualClock::new(100, 2_000));
        let keys = CompactorKeys::new([0x53; 32], [0x54; 32])?;
        let mut config = CompactorConfig::with_defaults("compactor-idle", Domain::Public, keys);
        config
            .issuer_keys
            .push(issuer_sk.verifying_key().to_bytes().to_vec());
        config.trusted_touch_writers.insert(writer_token_id);
        config.retention_by_ns.insert(
            b"nix".to_vec(),
            NsRetention {
                idle_ttl: Some(200),
                quota_bytes: None,
            },
        );
        config.retention_interval_secs = 60;
        config.lease_term_secs = 600;
        config.lease_margin_secs = 30;

        let compactor = Compactor::open(bucket, "", &nonces, clock.clone(), config).await?;
        let mut held = None;
        let r1 = compactor.run_once_with_lease(&mut held).await?;
        assert!(r1.compacted);
        assert_eq!(r1.records_retained, 2);

        let recs1 = read_latest_manifest_records(
            compactor.store(),
            &Domain::Public,
            r1.lease_epoch,
            r1.manifest_seq,
        )
        .await?;
        let vid_a = recs1
            .iter()
            .find(|r| r.rkey.key.as_slice() == b"item-a")
            .ok_or("missing item-a")?
            .rkey
            .variant_id;
        let vid_b = recs1
            .iter()
            .find(|r| r.rkey.key.as_slice() == b"item-b")
            .ok_or("missing item-b")?
            .rkey
            .variant_id;

        // Advance clock to 2_300 (still before item-a/item-b TTL? No, 2000+200=2200!
        // Write 3 touches for item-a (2100, 2200, 2300) and 1 touch for item-b (2050)
        // at store time 2_300: item-a stays fresh (2300+200=2500 > 2300), while
        // item-b is expired (2050+200=2250 <= 2300) AND item-a's 3 touches coalesce to 1!).
        compactor.store().backend().advance(150); // store_now = 2_150 (both still live!)
        clock.advance(10);

        let touch_key_a = access_touch_key(b"nix", b"item-a", vid_a)?;
        let touch_key_b = access_touch_key(b"nix", b"item-b", vid_b)?;
        let mk_touch_entry = |key: &[u8],
                              target_key: &[u8],
                              vid: Digest,
                              last_used: u64,
                              att: u64|
         -> Result<WalEntry, Box<dyn std::error::Error>> {
            let touch = AccessTouch {
                target_ns: b"nix".to_vec(),
                target_key: target_key.to_vec(),
                target_variant_id: vid,
                last_used,
            };
            Ok(WalEntry {
                ns: ACCESS_NAMESPACE.to_vec(),
                key: key.to_vec(),
                content_id: Digest::ZERO,
                metadata: touch.encode()?,
                attested_at: att,
                kind: EntryKind::Live,
            })
        };

        let seg2 = make_multi_entry_wal_segment(
            &store_rec.catalog_id(),
            b"w-touch",
            &writer_sk,
            token,
            2,
            seg1_hash,
            vec![
                mk_touch_entry(&touch_key_a, b"item-a", vid_a, 2_080, 2_080)?,
                mk_touch_entry(&touch_key_a, b"item-a", vid_a, 2_120, 2_120)?,
                mk_touch_entry(&touch_key_a, b"item-a", vid_a, 2_150, 2_150)?,
                mk_touch_entry(&touch_key_b, b"item-b", vid_b, 2_020, 2_020)?,
            ],
            &[],
        )?;
        let seg2_key = (WalKey::Segment {
            domain: Domain::Public,
            writer: b"w-touch".to_vec(),
            seq: 2,
        })
        .render()?;
        let _ = compactor
            .store()
            .backend()
            .create(&seg2_key, Bytes::from(seg2.encode()?))
            .await?;

        // Tick 2 at t=2_150: both A and B survive; A's 3 touches coalesce into 1 (`touches_pruned == 2`)!
        let r2 = compactor.run_once_with_lease(&mut held).await?;
        assert!(r2.compacted);
        assert_eq!(r2.variants_evicted, 0);
        assert_eq!(r2.touches_pruned, 2);
        let recs2 = read_latest_manifest_records(
            compactor.store(),
            &Domain::Public,
            r2.lease_epoch,
            r2.manifest_seq,
        )
        .await?;
        let access_recs2: Vec<&Record> = recs2
            .iter()
            .filter(|r| r.rkey.ns.as_slice() == ACCESS_NAMESPACE)
            .collect();
        assert_eq!(access_recs2.len(), 2);

        // Now advance store clock by +100s to t=2_250 with ZERO new WAL segments!
        // item-b (last_used 2_020 + 200 = 2_220 <= 2_250) MUST be evicted AND its touch pruned!
        // item-a (last_used 2_150 + 200 = 2_350 > 2_250) MUST survive with its single touch!
        compactor.store().backend().advance(100);
        clock.advance(10);
        let r3 = compactor.run_once_with_lease(&mut held).await?;
        assert!(r3.compacted);
        assert_eq!(r3.wal_segments_folded, 0);
        assert_eq!(r3.variants_evicted, 1);
        assert_eq!(r3.touches_pruned, 1);
        assert_eq!(r3.records_retained, 2); // item-a + item-a's single coalesced touch

        let recs3 = read_latest_manifest_records(
            compactor.store(),
            &Domain::Public,
            r3.lease_epoch,
            r3.manifest_seq,
        )
        .await?;
        assert!(
            recs3
                .iter()
                .any(|r| r.rkey.ns.as_slice() == b"nix" && r.rkey.key.as_slice() == b"item-a")
        );
        assert!(
            !recs3
                .iter()
                .any(|r| r.rkey.ns.as_slice() == b"nix" && r.rkey.key.as_slice() == b"item-b")
        );
        let access_recs3: Vec<&Record> = recs3
            .iter()
            .filter(|r| r.rkey.ns.as_slice() == ACCESS_NAMESPACE)
            .collect();
        assert_eq!(access_recs3.len(), 1);
        let surviving_touch = AccessTouch::decode(&access_recs3[0].val.metadata)?;
        assert_eq!(surviving_touch.target_key, b"item-a");
        assert_eq!(surviving_touch.last_used, 2_150);
        Ok(())
    }

    #[tokio::test]
    async fn sparse_pack_repacking_zero_deletes_and_gc_reclaims_old_fragmented_packs() -> TestResult
    {
        use terrane_core::base::{ContentRef, Kind};
        use terrane_core::ident::object_id;
        use terrane_gc::{CatalogTiming, Collector, GcConfig};
        use terrane_pack::{PackBody, PackCodec, close_pack, encode_index, index_of};
        use terrane_surfaces::reapi::{REAPI_CAS_NAMESPACE, encode_reapi_blob_meta_with_size};

        let bucket = Arc::new(MemoryBucket::with_clock(10_000, 0));
        let store_rec = StoreRecord::new([0xE3; 16]);
        let _ = bucket
            .create("STORE", Bytes::from(store_rec.encode()?))
            .await?;

        let issuer_sk = SigningKey::from_bytes(&[0x1B; 32]);
        let writer_sk = SigningKey::from_bytes(&[0x2B; 32]);
        let token = make_test_writer_token(&issuer_sk, &writer_sk, b"w-frag")?;

        // Build 3 fragmented WAL delta packs: each has 1 live 4 KiB chunk +
        // 5 dead 4 KiB chunks (live ratio ~16.7% < 0.40).
        let mut live_entries = Vec::new();
        let mut delta_refs = Vec::new();
        let mut live_chunk_ids = Vec::new();

        for pack_num in 0u8..3 {
            let mut bodies = Vec::new();
            let live_payload: Vec<u8> = (0..4_096usize)
                .map(|i| ((i.wrapping_mul(31) + usize::from(pack_num) * 97) & 0xFF) as u8)
                .collect();
            let live_id = object_id(Kind::Chunk, &live_payload);
            live_chunk_ids.push((live_id, live_payload.clone()));
            bodies.push(PackBody {
                kind: Kind::Chunk,
                id: live_id,
                codec: PackCodec::Raw,
                stored: live_payload,
            });

            for dead_idx in 0u8..5 {
                let dead_payload: Vec<u8> = (0..4_096usize)
                    .map(|i| {
                        ((i.wrapping_mul(53)
                            + usize::from(pack_num) * 19
                            + usize::from(dead_idx) * 71)
                            & 0xFF) as u8
                    })
                    .collect();
                let dead_id = object_id(Kind::Chunk, &dead_payload);
                bodies.push(PackBody {
                    kind: Kind::Chunk,
                    id: dead_id,
                    codec: PackCodec::Raw,
                    stored: dead_payload,
                });
            }

            let pack_bytes = close_pack(bodies).ok_or("close fragmented pack")?;
            let idx = index_of(&pack_bytes)?;
            let pack_id = idx.pack;
            let idx_bytes = encode_index(&idx)?;
            let nonce = [pack_num.wrapping_add(1); NONCE_BYTES];

            let pack_key = (WalKey::DeltaPack {
                domain: Domain::Public,
                writer: b"w-frag".to_vec(),
                id: pack_id,
                nonce,
            })
            .render()?;
            let idx_key = (WalKey::DeltaIndex {
                domain: Domain::Public,
                writer: b"w-frag".to_vec(),
                id: pack_id,
                nonce,
            })
            .render()?;
            let _ = bucket.create(&pack_key, Bytes::from(pack_bytes)).await?;
            let _ = bucket.create(&idx_key, Bytes::from(idx_bytes)).await?;
            delta_refs.push((pack_id, nonce));

            let meta = encode_reapi_blob_meta_with_size(&ContentRef::Inline(live_id), 4_096)
                .ok_or("encode cas meta")?;
            live_entries.push(WalEntry {
                ns: REAPI_CAS_NAMESPACE.to_vec(),
                key: format!("sha256:live-{pack_num}").into_bytes(),
                content_id: live_id,
                metadata: meta,
                attested_at: 10_000,
                kind: EntryKind::Live,
            });
        }

        let seg1 = make_multi_entry_wal_segment(
            &store_rec.catalog_id(),
            b"w-frag",
            &writer_sk,
            token,
            1,
            GENESIS_HASH,
            live_entries,
            &delta_refs,
        )?;
        let seg_key = (WalKey::Segment {
            domain: Domain::Public,
            writer: b"w-frag".to_vec(),
            seq: 1,
        })
        .render()?;
        let _ = bucket.create(&seg_key, Bytes::from(seg1.encode()?)).await?;

        let measure_pack_bytes = |b: Arc<MemoryBucket>| async move {
            let mut total = 0u64;
            for entry in b.list_prefix("public/").await.unwrap_or_default() {
                if entry.key.ends_with(".pack") {
                    total += entry.size;
                }
            }
            total
        };
        let bytes_before = measure_pack_bytes(Arc::clone(&bucket)).await;
        assert!(bytes_before > 60_000);

        // Run non-deleting Compactor with sparse-pack repacking enabled
        // (OpenMode::CreateSwap guarantees ZERO deletes!).
        let nonces = Arc::new(CounterNonceSource::default());
        let clock = Arc::new(ManualClock::new(100, 10_000));
        let keys = CompactorKeys::new([0x55; 32], [0x56; 32])?;
        let mut config = CompactorConfig::with_defaults("compactor-repack", Domain::Public, keys);
        config
            .issuer_keys
            .push(issuer_sk.verifying_key().to_bytes().to_vec());
        config.repack_threshold = Some(0.40);
        config.repack_interval_secs = 0;

        let compactor = Compactor::open(
            Arc::clone(&bucket),
            "public/",
            nonces.as_ref(),
            clock.clone(),
            config,
        )
        .await?
        .with_nonces(Arc::clone(&nonces) as Arc<dyn NonceSource>);
        let c_rep = compactor.run_once().await?;
        assert!(c_rep.compacted);
        assert_eq!(c_rep.sparse_packs_repacked, 3);
        assert_eq!(c_rep.repack_packs_created, 1);

        // Advance past GC grace so WAL is drained & old fragmented packs are eligible.
        let timing = CatalogTiming::standard();
        bucket.advance(timing.grace + 100);
        clock.advance(10);

        // Run terrane-gc cycle 1: deletes drained WAL & tombstones old sparse packs
        // (now that all 3 live chunks have witness_counts >= 2 thanks to repacking!).
        let gc_store = TypedStore::open(Arc::clone(&bucket), nonces.as_ref()).await?;
        let mut gc_cfg = GcConfig::default();
        gc_cfg
            .issuer_keys
            .push(issuer_sk.verifying_key().to_bytes().to_vec());
        let collector = Collector::new(
            gc_store,
            clock.clone(),
            Arc::clone(&nonces) as Arc<dyn NonceSource>,
            gc_cfg,
        );
        let gc1 = collector.run_cycle().await?;
        assert_eq!(gc1.wals_deleted, 1);

        // Advance past grace again so WAL deletion settles and old delta packs
        // are no longer pinned by any listed WAL, then tombstone & delete them!
        bucket.advance(timing.grace + 100);
        clock.advance(10);
        let gc2 = collector.run_cycle().await?;
        assert_eq!(gc2.packs_tombstoned, 3);

        bucket.advance(timing.grace + 100);
        clock.advance(10);
        let gc3 = collector.run_cycle().await?;
        assert_eq!(gc3.packs_deleted, 3);
        assert_eq!(gc3.live_objects, 3);

        let bytes_after = measure_pack_bytes(Arc::clone(&bucket)).await;
        assert!(
            bytes_after < bytes_before / 2,
            "expected repacked + GC'd bytes ({bytes_after}) to drop >50% from {bytes_before}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn custom_namespace_generic_cache_meta_enforces_quota_priority_and_cross_namespace_protection()
    -> TestResult {
        use terrane_core::base::ContentRef;
        use terrane_surfaces::GenericCacheMeta;

        let bucket = MemoryBucket::with_clock(5_000, 0);
        let store_rec = StoreRecord::new([0xF1; 16]);
        let _ = bucket
            .create("STORE", Bytes::from(store_rec.encode()?))
            .await?;

        let issuer_sk = SigningKey::from_bytes(&[0x31; 32]);
        let writer_sk = SigningKey::from_bytes(&[0x32; 32]);
        let token = make_test_writer_token(&issuer_sk, &writer_sk, b"w-generic")?;

        // Custom parent in `ns = "ml-models"` pins `("ml-weights", "layer-pinned")` across namespaces!
        let parent_meta = GenericCacheMeta {
            content_ref: ContentRef::Inline(Digest::new([0x11; 32])),
            payload_size_bytes: 1_000,
            eviction_priority: 10,
            refs: vec![(b"ml-weights".to_vec(), b"layer-pinned".to_vec())],
            user_metadata: Vec::new(),
        }
        .encode()?;

        // Three entries in `ns = "ml-weights"` (5 MiB each => 15 MiB total > 11 MiB quota):
        // - `layer-pinned`: oldest, priority 0, BUT protected by `ml-models/model-v1` -> MUST survive!
        // - `layer-high-prio`: priority 20 -> MUST survive!
        // - `layer-self-ref`: priority 0, lists ITSELF in `refs` -> MUST NOT self-protect -> evicted!
        let pinned_meta = GenericCacheMeta {
            content_ref: ContentRef::Chunked(Digest::new([0x21; 32])),
            payload_size_bytes: 5 * 1024 * 1024,
            eviction_priority: 0,
            refs: Vec::new(),
            user_metadata: Vec::new(),
        }
        .encode()?;
        let high_prio_meta = GenericCacheMeta {
            content_ref: ContentRef::Chunked(Digest::new([0x22; 32])),
            payload_size_bytes: 5 * 1024 * 1024,
            eviction_priority: 20,
            refs: Vec::new(),
            user_metadata: Vec::new(),
        }
        .encode()?;
        let self_ref_meta = GenericCacheMeta {
            content_ref: ContentRef::Chunked(Digest::new([0x23; 32])),
            payload_size_bytes: 5 * 1024 * 1024,
            eviction_priority: 0,
            refs: vec![(b"ml-weights".to_vec(), b"layer-self-ref".to_vec())],
            user_metadata: Vec::new(),
        }
        .encode()?;

        let seg = make_multi_entry_wal_segment(
            &store_rec.catalog_id(),
            b"w-generic",
            &writer_sk,
            token,
            1,
            GENESIS_HASH,
            vec![
                WalEntry {
                    ns: b"ml-models".to_vec(),
                    key: b"model-v1".to_vec(),
                    content_id: Digest::new([0x11; 32]),
                    metadata: parent_meta,
                    attested_at: 4_930,
                    kind: EntryKind::Live,
                },
                WalEntry {
                    ns: b"ml-weights".to_vec(),
                    key: b"layer-pinned".to_vec(),
                    content_id: Digest::new([0x21; 32]),
                    metadata: pinned_meta,
                    attested_at: 4_900,
                    kind: EntryKind::Live,
                },
                WalEntry {
                    ns: b"ml-weights".to_vec(),
                    key: b"layer-high-prio".to_vec(),
                    content_id: Digest::new([0x22; 32]),
                    metadata: high_prio_meta,
                    attested_at: 4_910,
                    kind: EntryKind::Live,
                },
                WalEntry {
                    ns: b"ml-weights".to_vec(),
                    key: b"layer-self-ref".to_vec(),
                    content_id: Digest::new([0x23; 32]),
                    metadata: self_ref_meta,
                    attested_at: 4_920,
                    kind: EntryKind::Live,
                },
            ],
            &[],
        )?;
        let wal_key = (WalKey::Segment {
            domain: Domain::Public,
            writer: b"w-generic".to_vec(),
            seq: 1,
        })
        .render()?;
        let _ = bucket.create(&wal_key, Bytes::from(seg.encode()?)).await?;

        let nonces = CounterNonceSource::default();
        let clock = Arc::new(ManualClock::new(100, 5_000));
        let keys = CompactorKeys::new([0x61; 32], [0x62; 32])?;
        let mut config = CompactorConfig::with_defaults("compactor-generic", Domain::Public, keys);
        config
            .issuer_keys
            .push(issuer_sk.verifying_key().to_bytes().to_vec());
        config.retention_by_ns.insert(
            b"ml-weights".to_vec(),
            NsRetention {
                idle_ttl: None,
                quota_bytes: Some(11 * 1024 * 1024),
            },
        );

        let compactor = Compactor::open(bucket, "", &nonces, clock, config).await?;
        let report = compactor.run_once().await?;
        assert!(report.compacted);
        assert_eq!(report.variants_evicted, 1);
        assert_eq!(report.records_retained, 3);

        let recs = read_latest_manifest_records(
            compactor.store(),
            &Domain::Public,
            report.lease_epoch,
            report.manifest_seq,
        )
        .await?;
        let kept: BTreeSet<(Vec<u8>, Vec<u8>)> = recs
            .iter()
            .map(|r| (r.rkey.ns.clone(), r.rkey.key.clone()))
            .collect();

        assert!(kept.contains(&(b"ml-models".to_vec(), b"model-v1".to_vec())));
        assert!(kept.contains(&(b"ml-weights".to_vec(), b"layer-pinned".to_vec())));
        assert!(kept.contains(&(b"ml-weights".to_vec(), b"layer-high-prio".to_vec())));
        assert!(
            !kept.contains(&(b"ml-weights".to_vec(), b"layer-self-ref".to_vec())),
            "self-referencing entry must be evicted when quota_bytes is exceeded"
        );
        Ok(())
    }

    struct DeleteTrackingStore {
        inner: Arc<MemoryBucket>,
        delete_calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl ObjectStore for DeleteTrackingStore {
        async fn get(
            &self,
            key: &str,
        ) -> Result<Option<terrane_store::GetResult>, terrane_store::StoreError> {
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
            self.delete_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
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
    async fn run_once_releases_lease_cleanly_for_consecutive_holders_with_monotonic_epochs_and_zero_deletes()
    -> TestResult {
        let bucket = Arc::new(MemoryBucket::with_clock(5_000, 0));
        let delete_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let store_rec = StoreRecord::new([0xE1; 16]);
        let _ = bucket
            .create("STORE", Bytes::from(store_rec.encode()?))
            .await?;

        let issuer_sk = SigningKey::from_bytes(&[0x61; 32]);
        let writer_sk = SigningKey::from_bytes(&[0x62; 32]);
        let token = make_test_writer_token(&issuer_sk, &writer_sk, b"w1")?;

        let seg1 = make_test_wal_segment(
            &store_rec.catalog_id(),
            b"w1",
            &writer_sk,
            token.clone(),
            1,
            GENESIS_HASH,
            b"entry-1",
            5_000,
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

        let keys = CompactorKeys::new([0x63; 32], [0x64; 32])?;
        let make_compactor = |holder: &str, nonce_seed: u8| {
            let bucket = Arc::clone(&bucket);
            let delete_calls = Arc::clone(&delete_calls);
            let keys = keys.clone();
            let issuer_pub = issuer_sk.verifying_key().to_bytes().to_vec();
            let holder = holder.to_owned();
            async move {
                let mut config = CompactorConfig::with_defaults(holder, Domain::Public, keys);
                config.issuer_keys.push(issuer_pub);
                config.lease_term_secs = 300;
                config.lease_margin_secs = 30;
                let wrapped = DeleteTrackingStore {
                    inner: bucket,
                    delete_calls,
                };
                let nonces = CounterNonceSource::new([nonce_seed; 8], 1);
                let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(100, 5_000));
                Compactor::open(wrapped, "public/", &nonces, clock, config).await
            }
        };

        // Run 1: distinct holder ID compacts WAL seq 1 and releases lease cleanly.
        let c1 = make_compactor("terrane-compact-1001-aabbccdd", 1).await?;
        let r1 = c1.run_once().await?;
        assert!(r1.compacted);
        assert_eq!(r1.lease_epoch, 1);
        assert_eq!(r1.manifest_seq, 1);

        let lease_key = (CatalogKey::CompactLease {
            domain: Domain::Public,
        })
        .render()?;
        let after_r1 = bucket
            .get(&lease_key)
            .await?
            .ok_or("lease object must not be deleted on release")?;
        let lease1 = CompactLease::decode(&after_r1.value)?;
        assert_eq!(lease1.epoch, 1);
        assert!(
            CompactLease::is_vacant(&store_rec.uuid, after_r1.store_now, Some(&lease1)),
            "lease must be immediately vacant after run_once exit"
        );

        // Run 2 immediately at the exact same timestamp (0s elapsed < 300s lease_term_secs)
        // with a different holder ID: must succeed with strictly monotonic epoch 2.
        let seg2 = make_test_wal_segment(
            &store_rec.catalog_id(),
            b"w1",
            &writer_sk,
            token,
            2,
            seg1_hash,
            b"entry-2",
            5_000,
        )?;
        let seg2_key = (WalKey::Segment {
            domain: Domain::Public,
            writer: b"w1".to_vec(),
            seq: 2,
        })
        .render()?;
        let _ = bucket
            .create(&seg2_key, Bytes::from(seg2.encode()?))
            .await?;

        let c2 = make_compactor("terrane-compact-1002-11223344", 2).await?;
        let r2 = c2.run_once().await?;
        assert!(r2.compacted);
        assert_eq!(r2.lease_epoch, 2);
        assert_eq!(r2.manifest_seq, 2);

        // Run 3 immediately with a third holder ID (timestamp-only refresh): epoch 3.
        let c3 = make_compactor("terrane-compact-1003-deadbeef", 3).await?;
        let r3 = c3.run_once().await?;
        assert!(!r3.compacted);
        assert!(r3.timestamp_refreshed);
        assert_eq!(r3.lease_epoch, 3);
        assert_eq!(r3.manifest_seq, 2);

        let after_r3 = bucket
            .get(&lease_key)
            .await?
            .ok_or("lease object must remain present after third run_once")?;
        let lease3 = CompactLease::decode(&after_r3.value)?;
        assert_eq!(lease3.epoch, 3);
        assert!(CompactLease::is_vacant(
            &store_rec.uuid,
            after_r3.store_now,
            Some(&lease3)
        ));
        assert_eq!(
            delete_calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "compactor must NEVER issue DELETE"
        );
        Ok(())
    }

    #[tokio::test]
    async fn release_lease_fails_closed_on_fencing_expiry_and_cas_mismatch() -> TestResult {
        let bucket = Arc::new(MemoryBucket::with_clock(6_000, 0));
        let store_rec = StoreRecord::new([0xE2; 16]);
        let _ = bucket
            .create("STORE", Bytes::from(store_rec.encode()?))
            .await?;

        let issuer_sk = SigningKey::from_bytes(&[0x71; 32]);
        let keys = CompactorKeys::new([0x72; 32], [0x73; 32])?;
        let mut config = CompactorConfig::with_defaults("holder-a", Domain::Public, keys);
        config
            .issuer_keys
            .push(issuer_sk.verifying_key().to_bytes().to_vec());
        config.lease_term_secs = 120;
        config.lease_margin_secs = 30;

        let clock = Arc::new(ManualClock::new(100, 6_000));
        let clock_dyn: Arc<dyn Clock> = clock.clone();
        let nonces = CounterNonceSource::new([0x74; 8], 1);
        let compactor =
            Compactor::open(Arc::clone(&bucket), "public/", &nonces, clock_dyn, config).await?;

        // 1. Expired boottime fencing refuses to touch the lease object.
        let active = compactor.acquire_lease().await?;
        clock.advance(95); // past 120 - 30 = 90s fencing window
        let err = compactor.release_lease(&active).await;
        assert!(matches!(err, Err(CompactError::LeaseFencingExpired)));

        // 2. CAS etag mismatch returns LeaseLost without clobbering a new holder.
        bucket.advance(200);
        clock.advance(200);
        let active2 = compactor.acquire_lease().await?;
        let lease_key = (CatalogKey::CompactLease {
            domain: Domain::Public,
        })
        .render()?;
        let takeover = CompactLease {
            store: store_rec.uuid.to_vec(),
            holder: b"holder-other".to_vec(),
            epoch: active2.lease.epoch + 1,
            expires_at: 6_500,
            margin: 30,
        };
        let _ = bucket
            .swap(&lease_key, &active2.etag, Bytes::from(takeover.encode()?))
            .await?;

        let err2 = compactor.release_lease(&active2).await;
        assert!(matches!(err2, Err(CompactError::LeaseLost)));
        let stored =
            CompactLease::decode(&bucket.get(&lease_key).await?.ok_or("lease missing")?.value)?;
        assert_eq!(stored.holder, b"holder-other");
        assert_eq!(stored.expires_at, 6_500);
        Ok(())
    }
}
