//! Asynchronous verified tiered content reader ([`TieredReader`]) and
//! home-first writer ([`TieredWriter`]).
//!
//! # Guarantees
//!
//! - Every blob read from any tier or home store is verified against
//!   [`terrane_core::ident::object_id`]. Corrupted or mismatched blobs are
//!   treated as misses, and writable tiers above the hit are atomically
//!   repaired on fallthrough.
//! - Read-only tiers (`writable() == false`) are NEVER mutated by fills,
//!   repairs, or writes.
//! - Writes hit the home store first; post-home cache fills are strictly
//!   best-effort (errors are logged and never fail an acknowledged write).
//! - `has`, WAL segment appends, and L1 catalog resolution bypass cache tiers
//!   completely (home-only).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use rustix::fs::{
    AtFlags, CWD, FileType, Mode, OFlags, fstat, fsync, mkdirat, openat, renameat, statat, unlinkat,
};
use rustix::io::Errno;
use terrane_core::base::{Digest, Kind};
use terrane_core::ident::{hex_encode, object_id};
use terrane_sdk::{
    AccessMode, Domain as SdkDomain, DomainClient, Namespace, ObjectDigest, ObjectKind, ReadOnly,
    ReadWrite, WalEntrySpec, WriterId,
};
use terrane_store::terrane_format::domain::Domain;
use terrane_store::terrane_format::key_listing::ListPrefix;
use terrane_store::terrane_format::wal_keys::WalKey;
use terrane_store::{
    ByteBudgetLru, CatalogClient, CatalogClientConfig, CreateOutcome, DEFAULT_OBJECT_CACHE_BYTES,
    DemandPackReader, NonceSource, ObjectStore, OsNonceSource, StoreError, StreamingPackWriter,
    TypedStore,
};

use crate::error::TierError;

/// Default byte budget for [`MemoryBlobTier`] (64 MiB).
pub const DEFAULT_MEMORY_TIER_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Default total on-disk quota for [`FsBlobTier`] (1 GiB).
pub const DEFAULT_FS_TIER_MAX_BYTES: u64 = 1024 * 1024 * 1024;

/// Default maximum single-blob size accepted or read by [`FsBlobTier`] (64 MiB).
pub const DEFAULT_FS_TIER_MAX_BLOB_BYTES: u64 = 64 * 1024 * 1024;

/// One untrusted cache tier backing [`TieredReader`] and [`TieredWriter`].
#[async_trait]
pub trait BlobTier: Send + Sync {
    /// Whether reads may consult this tier.
    fn readable(&self) -> bool;

    /// Whether fills, repairs, and write-through updates may mutate this tier.
    fn writable(&self) -> bool;

    /// Fetches the raw bytes cached under `id`, or `None` on miss.
    async fn get_blob(&self, id: &Digest) -> Result<Option<Bytes>, TierError>;

    /// Atomically stores or overwrites `bytes` under `id` (used for fills and
    /// corruption repair on writable tiers).
    async fn put_blob(&self, id: &Digest, bytes: Bytes) -> Result<(), TierError>;
}

/// Authoritative `Kind`-aware home store backing [`TieredReader`] and
/// [`TieredWriter`].
///
/// `has`, WAL appends, and L1 catalog resolution are home-only and never touch
/// cache tiers (`catalog_home_only`).
#[async_trait]
pub trait HomeStore: Send + Sync {
    /// Fetches object bytes for `(kind, id)` from the home store.
    async fn get_object(&self, kind: Kind, id: &Digest) -> Result<Option<Bytes>, TierError>;

    /// Persists object bytes for `(kind, id)` into the home store.
    async fn put_object(&self, kind: Kind, id: &Digest, bytes: Bytes) -> Result<(), TierError>;

    /// Persists a batch of `(kind, id, bytes)` objects into the home store.
    ///
    /// Implementations backed by pack stores override this to seal multi-object
    /// compressed packs instead of emitting one pack per object.
    async fn put_objects(&self, items: &[(Kind, Digest, Bytes)]) -> Result<(), TierError> {
        for (kind, id, bytes) in items {
            self.put_object(*kind, id, bytes.clone()).await?;
        }
        Ok(())
    }

    /// Queries home-store resolvability (`has`) for each `(kind, id)`,
    /// bypassing all cache tiers.
    async fn has(&self, items: &[(Kind, Digest)]) -> Result<Vec<bool>, TierError>;

    /// Reads an immutable WAL segment `(writer, seq)` directly from the home store.
    async fn read_wal(&self, writer: &[u8], seq: u64) -> Result<Option<Bytes>, TierError>;

    /// Appends an immutable WAL segment `(writer, seq)` with create-if-absent
    /// semantics directly at the home store (never touching cache tiers).
    async fn append_wal(
        &self,
        writer: &[u8],
        seq: u64,
        segment: Bytes,
    ) -> Result<CreateOutcome, TierError>;

    /// Lists canonical L1 manifest keys directly from the home store, bypassing
    /// all cache tiers (`resolveCatalog`).
    async fn list_catalog_manifests(&self) -> Result<Vec<String>, TierError>;
}

/// Byte-bounded LRU in-memory [`BlobTier`] for testing and embedded caches.
#[derive(Debug, Clone)]
pub struct MemoryBlobTier {
    readable: bool,
    writable: bool,
    max_bytes: usize,
    blobs: Arc<Mutex<ByteBudgetLru<Digest, Bytes>>>,
}

impl MemoryBlobTier {
    /// Creates an empty in-memory cache tier with explicit `readable`/`writable`
    /// flags capped at [`DEFAULT_MEMORY_TIER_MAX_BYTES`] (64 MiB).
    #[must_use]
    pub fn new(readable: bool, writable: bool) -> Self {
        Self::with_max_bytes(readable, writable, DEFAULT_MEMORY_TIER_MAX_BYTES)
    }

    /// Creates an empty in-memory cache tier with an explicit byte-budget LRU
    /// cap `max_bytes`.
    #[must_use]
    pub fn with_max_bytes(readable: bool, writable: bool, max_bytes: usize) -> Self {
        Self {
            readable,
            writable,
            max_bytes,
            blobs: Arc::new(Mutex::new(ByteBudgetLru::new(max_bytes))),
        }
    }

    /// Returns the configured maximum byte budget for this tier.
    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Returns the total resident byte weight currently cached in this tier.
    #[must_use]
    pub fn current_bytes(&self) -> usize {
        self.blobs.lock().map_or(0, |guard| guard.current_bytes())
    }

    /// Returns the number of cached entries currently resident in this tier.
    #[must_use]
    pub fn len(&self) -> usize {
        self.blobs.lock().map_or(0, |guard| guard.len())
    }

    /// Returns whether this tier currently holds no cached entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Inserts raw bytes directly into the tier (even if read-only, simulating
    /// external population or corruption in tests).
    pub fn seed(&self, id: Digest, bytes: Bytes) {
        let len = bytes.len();
        if let Ok(mut guard) = self.blobs.lock() {
            guard.insert(id, bytes, len);
        }
    }

    /// Returns a snapshot of the raw bytes currently stored under `id`.
    #[must_use]
    pub fn inspect(&self, id: &Digest) -> Option<Bytes> {
        self.blobs
            .lock()
            .ok()
            .and_then(|mut guard| guard.get_cloned(id))
    }
}

#[async_trait]
impl BlobTier for MemoryBlobTier {
    fn readable(&self) -> bool {
        self.readable
    }

    fn writable(&self) -> bool {
        self.writable
    }

    async fn get_blob(&self, id: &Digest) -> Result<Option<Bytes>, TierError> {
        if !self.readable {
            return Ok(None);
        }
        Ok(self.inspect(id))
    }

    async fn put_blob(&self, id: &Digest, bytes: Bytes) -> Result<(), TierError> {
        if !self.writable {
            return Err(TierError::ReadOnlyTier);
        }
        let len = bytes.len();
        if self.max_bytes == 0 || len > self.max_bytes {
            return Err(TierError::BlobTooLarge {
                size: len as u64,
                max_bytes: self.max_bytes as u64,
            });
        }
        if let Ok(mut guard) = self.blobs.lock() {
            guard.insert(*id, bytes, len);
        }
        Ok(())
    }
}

/// Directory-backed [`BlobTier`] using atomic temp-file + `fsync` + `rename`
/// overwrites, symlink-refusing `openat(..., O_NOFOLLOW)`, configurable
/// single-blob size cap, and oldest-first disk-quota eviction.
#[derive(Clone)]
pub struct FsBlobTier {
    root: PathBuf,
    readable: bool,
    writable: bool,
    max_bytes: u64,
    max_blob_bytes: u64,
    nonces: Arc<dyn NonceSource>,
    evict_lock: Arc<Mutex<()>>,
}

impl std::fmt::Debug for FsBlobTier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FsBlobTier")
            .field("root", &self.root)
            .field("readable", &self.readable)
            .field("writable", &self.writable)
            .field("max_bytes", &self.max_bytes)
            .field("max_blob_bytes", &self.max_blob_bytes)
            .finish()
    }
}

impl FsBlobTier {
    /// Opens a directory-backed blob tier with default disk quota
    /// ([`DEFAULT_FS_TIER_MAX_BYTES`]) and single-blob size cap
    /// ([`DEFAULT_FS_TIER_MAX_BLOB_BYTES`]). Creates directories only when
    /// `writable == true` so read-only shared mounts are never mutated.
    ///
    /// # Errors
    ///
    /// Returns [`TierError::Io`] if writable directories cannot be created.
    pub fn open(
        root: impl Into<PathBuf>,
        readable: bool,
        writable: bool,
    ) -> Result<Self, TierError> {
        Self::open_with_limits(
            root,
            readable,
            writable,
            DEFAULT_FS_TIER_MAX_BYTES,
            DEFAULT_FS_TIER_MAX_BLOB_BYTES,
        )
    }

    /// Opens a directory-backed blob tier with explicit total disk quota
    /// (`max_bytes`) and single-blob size cap (`max_blob_bytes`).
    ///
    /// # Errors
    ///
    /// Returns [`TierError::Io`] if writable directories cannot be created.
    pub fn open_with_limits(
        root: impl Into<PathBuf>,
        readable: bool,
        writable: bool,
        max_bytes: u64,
        max_blob_bytes: u64,
    ) -> Result<Self, TierError> {
        let root = root.into();
        if writable {
            fs::create_dir_all(root.join("blobs"))?;
            fs::create_dir_all(root.join("tmp"))?;
        }
        Ok(Self {
            root,
            readable,
            writable,
            max_bytes,
            max_blob_bytes,
            nonces: Arc::new(OsNonceSource::new()),
            evict_lock: Arc::new(Mutex::new(())),
        })
    }

    /// Returns the configured total disk quota in bytes.
    #[must_use]
    pub const fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Returns the configured maximum single-blob size in bytes.
    #[must_use]
    pub const fn max_blob_bytes(&self) -> u64 {
        self.max_blob_bytes
    }

    #[cfg(test)]
    fn blob_path(&self, id: &Digest) -> PathBuf {
        let hex = hex_encode(id.as_bytes());
        let fan = &hex[..2];
        self.root.join("blobs").join(fan).join(hex)
    }

    /// Returns the root path of this cache tier.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }
}

/// Scans `blobs_dir/<fan>/<hex>` strictly with `O_NOFOLLOW` and unlinks the
/// oldest regular files (excluding `(keep_fan, keep_hex)`) whenever total
/// resident bytes exceed `max_bytes`.
fn evict_oldest_blobs_if_over_quota(
    blobs_dir: &Path,
    max_bytes: u64,
    keep_fan: &str,
    keep_hex: &str,
) -> Result<(), TierError> {
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let blobs_fd = match openat(CWD, blobs_dir, dir_flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(()),
        Err(errno) => return Err(TierError::Io(std::io::Error::from(errno))),
    };

    let mut total_bytes: u64 = 0;
    let mut candidates: Vec<(i64, i64, String, String, u64)> = Vec::new();

    let fan_entries = match fs::read_dir(blobs_dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(TierError::Io(err)),
    };

    for fan_entry in fan_entries {
        let Ok(fan_entry) = fan_entry else {
            continue;
        };
        let fan_name_os = fan_entry.file_name();
        let Some(fan_name) = fan_name_os.to_str() else {
            continue;
        };
        if fan_name.len() != 2 || !fan_name.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let Ok(fan_fd) = openat(blobs_fd.as_fd(), fan_name, dir_flags, Mode::empty()) else {
            continue;
        };
        let Ok(blob_entries) = fs::read_dir(blobs_dir.join(fan_name)) else {
            continue;
        };
        for blob_entry in blob_entries {
            let Ok(blob_entry) = blob_entry else {
                continue;
            };
            let name_os = blob_entry.file_name();
            let Some(name) = name_os.to_str() else {
                continue;
            };
            let Ok(st) = statat(fan_fd.as_fd(), name, AtFlags::SYMLINK_NOFOLLOW) else {
                continue;
            };
            if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                continue;
            }
            let size = u64::try_from(st.st_size).unwrap_or(0);
            total_bytes = total_bytes.saturating_add(size);
            if !(fan_name == keep_fan && name == keep_hex) {
                candidates.push((
                    st.st_mtime,
                    i64::try_from(st.st_mtime_nsec).unwrap_or(0),
                    fan_name.to_owned(),
                    name.to_owned(),
                    size,
                ));
            }
        }
    }

    if total_bytes <= max_bytes {
        return Ok(());
    }

    candidates.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.3.cmp(&b.3))
    });

    for (_, _, fan_name, name, size) in candidates {
        if total_bytes <= max_bytes {
            break;
        }
        if let Ok(fan_fd) = openat(
            blobs_fd.as_fd(),
            fan_name.as_str(),
            dir_flags,
            Mode::empty(),
        ) && unlinkat(fan_fd.as_fd(), name.as_str(), AtFlags::empty()).is_ok()
        {
            total_bytes = total_bytes.saturating_sub(size);
        }
    }

    Ok(())
}

#[async_trait]
impl BlobTier for FsBlobTier {
    fn readable(&self) -> bool {
        self.readable
    }

    fn writable(&self) -> bool {
        self.writable
    }

    async fn get_blob(&self, id: &Digest) -> Result<Option<Bytes>, TierError> {
        if !self.readable {
            return Ok(None);
        }
        let blobs_dir = self.root.join("blobs");
        let hex = hex_encode(id.as_bytes());
        let fan = hex[..2].to_owned();
        let max_blob_bytes = self.max_blob_bytes;

        tokio::task::spawn_blocking(move || {
            let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let blobs_fd = match openat(CWD, &blobs_dir, dir_flags, Mode::empty()) {
                Ok(fd) => fd,
                Err(Errno::NOENT) => return Ok(None),
                Err(errno) => return Err(TierError::Io(std::io::Error::from(errno))),
            };
            let fan_fd = match openat(blobs_fd.as_fd(), fan.as_str(), dir_flags, Mode::empty()) {
                Ok(fd) => fd,
                Err(Errno::NOENT) => return Ok(None),
                Err(errno) => return Err(TierError::Io(std::io::Error::from(errno))),
            };
            let blob_fd = match openat(
                fan_fd.as_fd(),
                hex.as_str(),
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                Err(Errno::NOENT) => return Ok(None),
                Err(errno) => return Err(TierError::Io(std::io::Error::from(errno))),
            };

            let st = fstat(&blob_fd).map_err(|errno| TierError::Errno {
                operation: "fstat(tier_blob)",
                code: errno.raw_os_error(),
            })?;
            if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                return Err(TierError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "tier blob is not a regular file",
                )));
            }
            let size = u64::try_from(st.st_size).unwrap_or(u64::MAX);
            if size > max_blob_bytes {
                return Err(TierError::BlobTooLarge {
                    size,
                    max_bytes: max_blob_bytes,
                });
            }

            let mut file = File::from(blob_fd);
            let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
            let mut limited =
                std::io::Read::by_ref(&mut file).take(max_blob_bytes.saturating_add(1));
            limited.read_to_end(&mut bytes)?;
            if (bytes.len() as u64) > max_blob_bytes {
                return Err(TierError::BlobTooLarge {
                    size: bytes.len() as u64,
                    max_bytes: max_blob_bytes,
                });
            }
            Ok(Some(Bytes::from(bytes)))
        })
        .await
        .map_err(|err| TierError::Io(std::io::Error::other(err.to_string())))?
    }

    async fn put_blob(&self, id: &Digest, bytes: Bytes) -> Result<(), TierError> {
        if !self.writable {
            return Err(TierError::ReadOnlyTier);
        }
        let byte_len = bytes.len() as u64;
        let effective_cap = self.max_blob_bytes.min(self.max_bytes);
        if byte_len > effective_cap {
            return Err(TierError::BlobTooLarge {
                size: byte_len,
                max_bytes: effective_cap,
            });
        }

        let blobs_dir = self.root.join("blobs");
        let tmp_dir = self.root.join("tmp");
        let hex = hex_encode(id.as_bytes());
        let fan = hex[..2].to_owned();
        let nonces = Arc::clone(&self.nonces);
        let max_bytes = self.max_bytes;
        let evict_lock = Arc::clone(&self.evict_lock);

        tokio::task::spawn_blocking(move || {
            let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let dir_mode = Mode::from_raw_mode(0o777);

            fs::create_dir_all(&blobs_dir)?;
            fs::create_dir_all(&tmp_dir)?;

            let blobs_fd = openat(CWD, &blobs_dir, dir_flags, Mode::empty())
                .map_err(|errno| TierError::Io(std::io::Error::from(errno)))?;
            match mkdirat(blobs_fd.as_fd(), fan.as_str(), dir_mode) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(errno) => return Err(TierError::Io(std::io::Error::from(errno))),
            }
            let fan_fd = openat(blobs_fd.as_fd(), fan.as_str(), dir_flags, Mode::empty())
                .map_err(|errno| TierError::Io(std::io::Error::from(errno)))?;
            // Always fsync `blobs/` even when another concurrent writer created
            // the fan-out directory first so rename durability never races.
            fsync(&blobs_fd).map_err(|errno| TierError::Errno {
                operation: "fsync(tier_blobs_dir)",
                code: errno.raw_os_error(),
            })?;

            let tmp_fd = openat(CWD, &tmp_dir, dir_flags, Mode::empty())
                .map_err(|errno| TierError::Io(std::io::Error::from(errno)))?;

            let nonce = nonces.next_nonce()?;
            let tmp_name = format!("{}.tmp", hex::encode(nonce));
            let file_fd = openat(
                tmp_fd.as_fd(),
                tmp_name.as_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o666),
            )
            .map_err(|errno| TierError::Io(std::io::Error::from(errno)))?;
            let mut file = File::from(file_fd);

            let write_res = (|| -> Result<(), TierError> {
                file.write_all(&bytes)?;
                fsync(&file).map_err(|errno| TierError::Errno {
                    operation: "fsync(tier_tmp)",
                    code: errno.raw_os_error(),
                })?;
                Ok(())
            })();
            drop(file);
            if let Err(err) = write_res {
                let _ = unlinkat(tmp_fd.as_fd(), tmp_name.as_str(), AtFlags::empty());
                return Err(err);
            }

            if let Err(errno) = renameat(
                tmp_fd.as_fd(),
                tmp_name.as_str(),
                fan_fd.as_fd(),
                hex.as_str(),
            ) {
                let _ = unlinkat(tmp_fd.as_fd(), tmp_name.as_str(), AtFlags::empty());
                return Err(TierError::Io(std::io::Error::from(errno)));
            }
            fsync(&fan_fd).map_err(|errno| TierError::Errno {
                operation: "fsync(tier_dir)",
                code: errno.raw_os_error(),
            })?;

            if let Ok(_guard) = evict_lock.lock() {
                evict_oldest_blobs_if_over_quota(&blobs_dir, max_bytes, &fan, &hex)?;
            }
            Ok(())
        })
        .await
        .map_err(|err| TierError::Io(std::io::Error::other(err.to_string())))?
    }
}

const fn kind_to_sdk(kind: Kind) -> ObjectKind {
    match kind {
        Kind::Chunk => ObjectKind::Chunk,
        Kind::Manifest => ObjectKind::Manifest,
        Kind::Node => ObjectKind::Node,
        Kind::Commit => ObjectKind::Commit,
        Kind::Pack => ObjectKind::Pack,
        Kind::Token => ObjectKind::Token,
    }
}

/// In-memory staging buffer used when write batching is enabled on
/// [`SdkHomeStore`] or [`PackHomeStore`].
#[derive(Default)]
struct PendingPackBatch {
    entries: BTreeMap<(Kind, Digest), Bytes>,
    total_bytes: usize,
}

/// Production [`HomeStore`] adapter backed by `terrane-sdk`'s capability-safe
/// [`DomainClient<M>`].
///
/// Works identically across Gateway, DirectStore (FS / S3 / GCS), and
/// HybridZonal transports without duplicating pack sealing, catalog index
/// loading, or verification logic:
/// - Reads (`get_object`, `has`) delegate to [`DomainClient::get_object`] and
///   [`DomainClient::has_objects`], automatically falling back from private
///   domains to [`SdkDomain::public`] on miss.
/// - [`SdkHomeStore<ReadOnly>`] rejects all mutating operations fail-closed
///   with [`StoreError::ReadOnly`].
/// - [`SdkHomeStore<ReadWrite>`] streams batched object writes through
///   [`DomainClient::begin_write`] (`WriteSession`) and binds uploaded delta
///   packs via [`DomainClient::publish_wal`] so objects are immediately
///   resolvable on subsequent reads.
#[derive(Clone)]
pub struct SdkHomeStore<M: AccessMode = ReadWrite> {
    client: DomainClient<M>,
    publish_namespace: Option<Namespace>,
    write_batch_bytes: usize,
    pending: Arc<Mutex<PendingPackBatch>>,
}

impl<M: AccessMode> std::fmt::Debug for SdkHomeStore<M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SdkHomeStore")
            .field("domain", self.client.domain())
            .field("read_write", &M::IS_READ_WRITE)
            .field("write_batch_bytes", &self.write_batch_bytes)
            .finish()
    }
}

impl<M: AccessMode> SdkHomeStore<M> {
    /// Creates an [`SdkHomeStore`] delegating home-store operations to `client`.
    #[must_use]
    pub fn new(client: DomainClient<M>) -> Self {
        Self {
            client,
            publish_namespace: Namespace::parse("tiers").ok(),
            write_batch_bytes: 0,
            pending: Arc::new(Mutex::new(PendingPackBatch::default())),
        }
    }

    /// Returns the disclosure [`SdkDomain`] targeted by this home store.
    #[must_use]
    pub const fn domain(&self) -> &SdkDomain {
        self.client.domain()
    }

    /// Returns a shared reference to the underlying [`DomainClient<M>`].
    #[must_use]
    pub const fn client(&self) -> &DomainClient<M> {
        &self.client
    }

    async fn get_object_via_sdk(
        &self,
        kind: Kind,
        id: &Digest,
    ) -> Result<Option<Bytes>, TierError> {
        if let Ok(guard) = self.pending.lock()
            && let Some(bytes) = guard.entries.get(&(kind, *id))
        {
            return Ok(Some(bytes.clone()));
        }

        let sdk_kind = kind_to_sdk(kind);
        let sdk_id = ObjectDigest::from_bytes(*id.as_bytes());
        if let Some(chunk) = self.client.get_object(sdk_kind, sdk_id).await? {
            return Ok(Some(Bytes::from(chunk.into_vec())));
        }

        if !self.client.domain().is_public()
            && let Some(chunk) = self
                .client
                .client()
                .public()
                .get_object(sdk_kind, sdk_id)
                .await?
        {
            return Ok(Some(Bytes::from(chunk.into_vec())));
        }

        Ok(None)
    }

    async fn has_via_sdk(&self, items: &[(Kind, Digest)]) -> Result<Vec<bool>, TierError> {
        if items.is_empty() {
            return Ok(Vec::new());
        }

        let mut results = vec![false; items.len()];
        let mut remaining_indices = Vec::new();

        {
            let guard = self.pending.lock().ok();
            for (idx, item) in items.iter().enumerate() {
                if guard
                    .as_ref()
                    .is_some_and(|pending| pending.entries.contains_key(item))
                {
                    results[idx] = true;
                } else {
                    remaining_indices.push(idx);
                }
            }
        }

        if remaining_indices.is_empty() {
            return Ok(results);
        }

        let query: Vec<(ObjectKind, ObjectDigest)> = remaining_indices
            .iter()
            .map(|&idx| {
                let (kind, id) = items[idx];
                (kind_to_sdk(kind), ObjectDigest::from_bytes(*id.as_bytes()))
            })
            .collect();

        let primary_hits = self.client.has_objects(&query).await?;
        let mut fallback_indices = Vec::new();
        for (&orig_idx, hit) in remaining_indices.iter().zip(primary_hits) {
            if hit {
                results[orig_idx] = true;
            } else {
                fallback_indices.push(orig_idx);
            }
        }

        if !fallback_indices.is_empty() && !self.client.domain().is_public() {
            let fallback_query: Vec<(ObjectKind, ObjectDigest)> = fallback_indices
                .iter()
                .map(|&idx| {
                    let (kind, id) = items[idx];
                    (kind_to_sdk(kind), ObjectDigest::from_bytes(*id.as_bytes()))
                })
                .collect();
            let public_hits = self
                .client
                .client()
                .public()
                .has_objects(&fallback_query)
                .await?;
            for (&orig_idx, hit) in fallback_indices.iter().zip(public_hits) {
                if hit {
                    results[orig_idx] = true;
                }
            }
        }

        Ok(results)
    }

    async fn read_wal_via_sdk(&self, writer: &[u8], seq: u64) -> Result<Option<Bytes>, TierError> {
        let writer_str = std::str::from_utf8(writer).map_err(|err| TierError::HomeUnavailable {
            message: format!("invalid UTF-8 WAL writer identifier: {err}"),
        })?;
        let writer_id = WriterId::parse(writer_str)?;
        Ok(self
            .client
            .read_wal(&writer_id, seq)
            .await?
            .map(|chunk| Bytes::from(chunk.into_vec())))
    }

    async fn list_catalog_manifests_via_sdk(&self) -> Result<Vec<String>, TierError> {
        Ok(self.client.list_catalog_manifests().await?)
    }
}

impl SdkHomeStore<ReadWrite> {
    /// Overrides the catalog [`Namespace`] used when publishing signed WAL
    /// binding records for delta packs uploaded by [`HomeStore::put_object`] /
    /// [`HomeStore::put_objects`]. Defaults to `"tiers"`.
    #[must_use]
    pub fn with_publish_namespace(mut self, namespace: Namespace) -> Self {
        self.publish_namespace = Some(namespace);
        self
    }

    /// Enables cross-call write batching on [`HomeStore::put_object`], buffering
    /// objects until `batch_bytes` accumulate (or until [`Self::flush`] is
    /// called) instead of opening a new `WriteSession` per call.
    #[must_use]
    pub const fn with_write_batch_bytes(mut self, batch_bytes: usize) -> Self {
        self.write_batch_bytes = batch_bytes;
        self
    }

    /// Seals and publishes all objects currently staged in the write batch
    /// buffer through a single `terrane-sdk` [`terrane_sdk::WriteSession`].
    ///
    /// # Errors
    ///
    /// Returns [`TierError`] if delta-pack upload or WAL publication fails.
    pub async fn flush(&self) -> Result<(), TierError> {
        let drained: Vec<(Kind, Digest, Bytes)> = {
            let mut guard = self
                .pending
                .lock()
                .map_err(|_| TierError::HomeUnavailable {
                    message: "SDK write batch lock poisoned".to_owned(),
                })?;
            if guard.entries.is_empty() {
                return Ok(());
            }
            guard.total_bytes = 0;
            std::mem::take(&mut guard.entries)
                .into_iter()
                .map(|((kind, id), bytes)| (kind, id, bytes))
                .collect()
        };

        if let Err(err) = self.write_sdk_batch(&drained).await {
            if let Ok(mut guard) = self.pending.lock() {
                for (kind, id, bytes) in drained {
                    let len = bytes.len();
                    if guard.entries.insert((kind, id), bytes).is_none() {
                        guard.total_bytes = guard.total_bytes.saturating_add(len);
                    }
                }
            }
            return Err(err);
        }

        Ok(())
    }

    async fn write_sdk_batch(&self, blobs: &[(Kind, Digest, Bytes)]) -> Result<(), TierError> {
        if blobs.is_empty() {
            return Ok(());
        }

        for (kind, id, bytes) in blobs {
            if object_id(*kind, bytes) != *id {
                return Err(TierError::HomeUnavailable {
                    message: format!("payload bytes do not match object digest {id}"),
                });
            }
        }

        let mut session = self.client.begin_write()?;
        for (kind, _, bytes) in blobs {
            let _ = session.put_object(kind_to_sdk(*kind), bytes).await?;
        }
        let delta = session.finish().await?;

        if !delta.packs.is_empty()
            && let Some(ref ns) = self.publish_namespace
        {
            let entries: Vec<WalEntrySpec> = delta
                .packs
                .iter()
                .map(|pack| {
                    WalEntrySpec::live(
                        ns.clone(),
                        pack.pack_id.to_string().into_bytes(),
                        ObjectDigest::from_bytes(pack.pack_id.into_bytes()),
                        Vec::new(),
                    )
                })
                .collect();
            let _ = self.client.publish_wal(&delta, &entries).await?;
        }

        Ok(())
    }
}

#[async_trait]
impl HomeStore for SdkHomeStore<ReadOnly> {
    async fn get_object(&self, kind: Kind, id: &Digest) -> Result<Option<Bytes>, TierError> {
        self.get_object_via_sdk(kind, id).await
    }

    async fn put_object(&self, _kind: Kind, _id: &Digest, _bytes: Bytes) -> Result<(), TierError> {
        Err(TierError::Store(StoreError::ReadOnly))
    }

    async fn put_objects(&self, _items: &[(Kind, Digest, Bytes)]) -> Result<(), TierError> {
        Err(TierError::Store(StoreError::ReadOnly))
    }

    async fn has(&self, items: &[(Kind, Digest)]) -> Result<Vec<bool>, TierError> {
        self.has_via_sdk(items).await
    }

    async fn read_wal(&self, writer: &[u8], seq: u64) -> Result<Option<Bytes>, TierError> {
        self.read_wal_via_sdk(writer, seq).await
    }

    async fn append_wal(
        &self,
        _writer: &[u8],
        _seq: u64,
        _segment: Bytes,
    ) -> Result<CreateOutcome, TierError> {
        Err(TierError::Store(StoreError::ReadOnly))
    }

    async fn list_catalog_manifests(&self) -> Result<Vec<String>, TierError> {
        self.list_catalog_manifests_via_sdk().await
    }
}

#[async_trait]
impl HomeStore for SdkHomeStore<ReadWrite> {
    async fn get_object(&self, kind: Kind, id: &Digest) -> Result<Option<Bytes>, TierError> {
        self.get_object_via_sdk(kind, id).await
    }

    async fn put_object(&self, kind: Kind, id: &Digest, bytes: Bytes) -> Result<(), TierError> {
        if object_id(kind, &bytes) != *id {
            return Err(TierError::HomeUnavailable {
                message: format!("payload bytes do not match object digest {id} for kind {kind:?}"),
            });
        }

        if self.write_batch_bytes > 0 {
            let should_flush = {
                let mut guard = self
                    .pending
                    .lock()
                    .map_err(|_| TierError::HomeUnavailable {
                        message: "SDK write batch lock poisoned".to_owned(),
                    })?;
                let len = bytes.len();
                if guard.entries.insert((kind, *id), bytes).is_none() {
                    guard.total_bytes = guard.total_bytes.saturating_add(len);
                }
                guard.total_bytes >= self.write_batch_bytes
            };
            if should_flush {
                self.flush().await?;
            }
            return Ok(());
        }

        self.write_sdk_batch(&[(kind, *id, bytes)]).await
    }

    async fn put_objects(&self, items: &[(Kind, Digest, Bytes)]) -> Result<(), TierError> {
        self.write_sdk_batch(items).await
    }

    async fn has(&self, items: &[(Kind, Digest)]) -> Result<Vec<bool>, TierError> {
        self.has_via_sdk(items).await
    }

    async fn read_wal(&self, writer: &[u8], seq: u64) -> Result<Option<Bytes>, TierError> {
        self.read_wal_via_sdk(writer, seq).await
    }

    async fn append_wal(
        &self,
        _writer: &[u8],
        _seq: u64,
        _segment: Bytes,
    ) -> Result<CreateOutcome, TierError> {
        Err(TierError::HomeUnavailable {
            message: "SdkHomeStore signs WAL segments via DomainClient::publish_wal; raw unsigned WAL appends are unsupported".to_owned(),
        })
    }

    async fn list_catalog_manifests(&self) -> Result<Vec<String>, TierError> {
        self.list_catalog_manifests_via_sdk().await
    }
}

/// Production [`HomeStore`] adapter over a pack-backed [`TypedStore`].
///
/// Resolves objects on demand via [`CatalogClient`] (live WAL delta `.idx`
/// files, `pack-dir` Prolly shards, and bounded-LRU `<domain>/packs/*.idx`
/// fallback) and [`DemandPackReader`] ranged pack reads — never downloading
/// full `.pack` files into memory.
///
/// Writes delegate directly to [`StreamingPackWriter`] (sealing multi-object
/// compressed `Data` and `Metadata` packs into `<domain>/wal/<writer>/packs/`
/// when a WAL writer is configured, or `<domain>/packs/` otherwise).
#[derive(Clone)]
pub struct PackHomeStore<B> {
    store: Arc<TypedStore<B>>,
    domain: Domain,
    nonces: Arc<dyn NonceSource>,
    catalog: Arc<CatalogClient<dyn ObjectStore>>,
    reader: Arc<DemandPackReader<dyn ObjectStore>>,
    wal_writer: Option<Vec<u8>>,
    write_batch_bytes: usize,
    pending: Arc<Mutex<PendingPackBatch>>,
}

impl<B> std::fmt::Debug for PackHomeStore<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PackHomeStore")
            .field("domain", &self.domain)
            .field("has_wal_writer", &self.wal_writer.is_some())
            .field("write_batch_bytes", &self.write_batch_bytes)
            .finish()
    }
}

impl<B: ObjectStore + 'static> PackHomeStore<B> {
    /// Creates a production [`PackHomeStore`] over `store` in `domain`.
    #[must_use]
    pub fn new(store: Arc<TypedStore<B>>, domain: Domain, nonces: Arc<dyn NonceSource>) -> Self {
        let catalog = Arc::new(CatalogClient::new(
            store.as_object_store(),
            CatalogClientConfig::default(),
        ));
        let reader = Arc::new(DemandPackReader::new(
            Arc::clone(&catalog),
            DEFAULT_OBJECT_CACHE_BYTES,
        ));
        Self {
            store,
            domain,
            nonces,
            catalog,
            reader,
            wal_writer: None,
            write_batch_bytes: 0,
            pending: Arc::new(Mutex::new(PendingPackBatch::default())),
        }
    }

    /// Configures trust roots and bounded cache budgets for the internal
    /// [`CatalogClient`] and [`DemandPackReader`].
    #[must_use]
    pub fn with_catalog_config(mut self, config: CatalogClientConfig) -> Self {
        let catalog = Arc::new(CatalogClient::new(self.store.as_object_store(), config));
        let reader = Arc::new(DemandPackReader::new(
            Arc::clone(&catalog),
            DEFAULT_OBJECT_CACHE_BYTES,
        ));
        self.catalog = catalog;
        self.reader = reader;
        self
    }

    /// Routes pack writes through [`StreamingPackWriter`] into the writer's
    /// WAL delta-pack inbox (`<domain>/wal/<writer>/packs/`).
    #[must_use]
    pub fn with_wal_writer(mut self, writer: Vec<u8>) -> Self {
        self.wal_writer = Some(writer);
        self
    }

    /// Enables cross-call write batching on [`HomeStore::put_object`], buffering
    /// objects until `batch_bytes` accumulate (or until [`Self::flush`] is
    /// called) instead of emitting one pack per `put_object` call.
    ///
    /// Defaults to `0` (each `put_object` seals immediately;
    /// [`HomeStore::put_objects`] always batches its slice into multi-object
    /// packs).
    #[must_use]
    pub const fn with_write_batch_bytes(mut self, batch_bytes: usize) -> Self {
        self.write_batch_bytes = batch_bytes;
        self
    }

    /// Returns the disclosure domain targeted by this home store adapter.
    #[must_use]
    pub const fn domain(&self) -> &Domain {
        &self.domain
    }

    /// Returns a shared reference to the underlying [`TypedStore`].
    #[must_use]
    pub fn store(&self) -> &Arc<TypedStore<B>> {
        &self.store
    }

    /// Seals and uploads all objects currently staged in the write batch buffer.
    ///
    /// # Errors
    ///
    /// Returns [`TierError`] if pack encoding or store upload fails.
    pub async fn flush(&self) -> Result<(), TierError> {
        let drained: Vec<(Kind, Digest, Bytes)> = {
            let mut guard = self
                .pending
                .lock()
                .map_err(|_| TierError::HomeUnavailable {
                    message: "pack write batch lock poisoned".to_owned(),
                })?;
            if guard.entries.is_empty() {
                return Ok(());
            }
            guard.total_bytes = 0;
            std::mem::take(&mut guard.entries)
                .into_iter()
                .map(|((kind, id), bytes)| (kind, id, bytes))
                .collect()
        };
        if let Err(err) = self.write_pack_batch(&drained).await {
            if let Ok(mut guard) = self.pending.lock() {
                for (kind, id, bytes) in drained {
                    let len = bytes.len();
                    if guard.entries.insert((kind, id), bytes).is_none() {
                        guard.total_bytes = guard.total_bytes.saturating_add(len);
                    }
                }
            }
            return Err(err);
        }
        Ok(())
    }

    fn search_domains(&self) -> Vec<Domain> {
        if self.domain == Domain::Public {
            vec![Domain::Public]
        } else {
            vec![self.domain.clone(), Domain::Public]
        }
    }

    async fn write_pack_batch(&self, blobs: &[(Kind, Digest, Bytes)]) -> Result<(), TierError> {
        if blobs.is_empty() {
            return Ok(());
        }
        if !self.store.mode().allows(terrane_store::StoreOp::Create) {
            return Err(TierError::Store(StoreError::ReadOnly));
        }

        // Validate every object's digest against its declared kind before sealing.
        for (kind, id, bytes) in blobs {
            if object_id(*kind, bytes) != *id {
                return Err(TierError::HomeUnavailable {
                    message: format!("payload bytes do not match object digest {id}"),
                });
            }
        }

        let mut writer = match self.wal_writer {
            Some(ref writer_id) => StreamingPackWriter::new(
                self.store.as_object_store(),
                Arc::clone(&self.nonces),
                self.domain.clone(),
                writer_id.clone(),
            ),
            None => StreamingPackWriter::for_main_packs(
                self.store.as_object_store(),
                Arc::clone(&self.nonces),
                self.domain.clone(),
            ),
        };
        for (kind, _, bytes) in blobs {
            writer.add_object(*kind, bytes).await?;
        }
        let _ = writer.finish().await?;
        Ok(())
    }
}

#[async_trait]
impl<B: ObjectStore + 'static> HomeStore for PackHomeStore<B> {
    async fn get_object(&self, kind: Kind, id: &Digest) -> Result<Option<Bytes>, TierError> {
        if let Ok(guard) = self.pending.lock()
            && let Some(bytes) = guard.entries.get(&(kind, *id))
        {
            return Ok(Some(bytes.clone()));
        }

        for domain in self.search_domains() {
            let state = self.catalog.resolve_domain(&domain).await?;
            if let Some(bytes) = self.reader.get_object_in_state(&state, kind, *id).await? {
                return Ok(Some(bytes));
            }
        }
        Ok(None)
    }

    async fn put_object(&self, kind: Kind, id: &Digest, bytes: Bytes) -> Result<(), TierError> {
        if object_id(kind, &bytes) != *id {
            return Err(TierError::HomeUnavailable {
                message: format!("payload bytes do not match object digest {id} for kind {kind:?}"),
            });
        }

        if self.write_batch_bytes > 0 {
            let should_flush = {
                let mut guard = self
                    .pending
                    .lock()
                    .map_err(|_| TierError::HomeUnavailable {
                        message: "pack write batch lock poisoned".to_owned(),
                    })?;
                let len = bytes.len();
                if guard.entries.insert((kind, *id), bytes).is_none() {
                    guard.total_bytes = guard.total_bytes.saturating_add(len);
                }
                guard.total_bytes >= self.write_batch_bytes
            };
            if should_flush {
                self.flush().await?;
            }
            return Ok(());
        }

        self.write_pack_batch(&[(kind, *id, bytes)]).await
    }

    async fn put_objects(&self, items: &[(Kind, Digest, Bytes)]) -> Result<(), TierError> {
        self.write_pack_batch(items).await
    }

    async fn has(&self, items: &[(Kind, Digest)]) -> Result<Vec<bool>, TierError> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let wanted: BTreeSet<(Kind, Digest)> = items.iter().copied().collect();
        let mut present: BTreeSet<(Kind, Digest)> = BTreeSet::new();

        if let Ok(guard) = self.pending.lock() {
            for item in &wanted {
                if guard.entries.contains_key(item) {
                    present.insert(*item);
                }
            }
            if present.len() == wanted.len() {
                return Ok(items.iter().map(|item| present.contains(item)).collect());
            }
        }

        for domain in self.search_domains() {
            let remaining: Vec<(Kind, Digest)> = wanted.difference(&present).copied().collect();
            if remaining.is_empty() {
                break;
            }
            let state = self.catalog.resolve_domain(&domain).await?;
            let found = self
                .catalog
                .has_objects_in_state(&state, &remaining)
                .await?;
            for (item, is_present) in remaining.into_iter().zip(found) {
                if is_present {
                    present.insert(item);
                }
            }
            if present.len() == wanted.len() {
                break;
            }
        }

        Ok(items.iter().map(|item| present.contains(item)).collect())
    }

    async fn read_wal(&self, writer: &[u8], seq: u64) -> Result<Option<Bytes>, TierError> {
        let key = WalKey::Segment {
            domain: self.domain.clone(),
            writer: writer.to_vec(),
            seq,
        }
        .render()
        .map_err(StoreError::from)?;
        let Some(got) = self.store.backend().get(&key).await? else {
            return Ok(None);
        };
        Ok(Some(got.value))
    }

    async fn append_wal(
        &self,
        writer: &[u8],
        seq: u64,
        segment: Bytes,
    ) -> Result<CreateOutcome, TierError> {
        if !self.store.mode().allows(terrane_store::StoreOp::Create) {
            return Err(TierError::Store(StoreError::ReadOnly));
        }
        let key = WalKey::Segment {
            domain: self.domain.clone(),
            writer: writer.to_vec(),
            seq,
        }
        .render()
        .map_err(StoreError::from)?;
        Ok(self.store.backend().create(&key, segment).await?)
    }

    async fn list_catalog_manifests(&self) -> Result<Vec<String>, TierError> {
        let prefix = ListPrefix::Manifests(self.domain.clone())
            .prefix()
            .map_err(StoreError::from)?;
        let entries = self.store.list_prefix(&prefix).await?;
        Ok(entries.into_iter().map(|e| e.key).collect())
    }
}

/// Verified read-through reader across an ordered stack of untrusted cache
/// tiers in front of an authoritative [`HomeStore`].
#[derive(Clone)]
pub struct TieredReader<H> {
    caches: Vec<Arc<dyn BlobTier>>,
    home: Arc<H>,
}

impl<H: HomeStore> TieredReader<H> {
    /// Constructs a [`TieredReader`] querying `caches` in order before `home`.
    #[must_use]
    pub fn new(caches: Vec<Arc<dyn BlobTier>>, home: Arc<H>) -> Self {
        Self { caches, home }
    }

    /// Reads and verifies `(kind, id)` through the tier stack, repairing or
    /// filling passed writable tiers on fallthrough (best-effort; never
    /// mutates read-only tiers).
    ///
    /// # Errors
    ///
    /// Returns [`TierError`] only if the authoritative home store fails when
    /// consulted. Errors from untrusted cache tiers are logged and treated as misses.
    pub async fn get(&self, kind: Kind, id: &Digest) -> Result<Option<Bytes>, TierError> {
        let mut passed_writable: Vec<usize> = Vec::new();
        let mut found: Option<Bytes> = None;

        for (idx, tier) in self.caches.iter().enumerate() {
            if tier.readable() {
                match tier.get_blob(id).await {
                    Ok(Some(bytes)) if object_id(kind, &bytes) == *id => {
                        found = Some(bytes);
                        break;
                    }
                    Ok(Some(_)) => {
                        tracing::warn!(
                            tier_index = idx,
                            %id,
                            "cache tier returned corrupted or mismatched bytes; falling through"
                        );
                    }
                    Ok(None) => {}
                    Err(err) => {
                        tracing::warn!(
                            tier_index = idx,
                            %id,
                            error = %err,
                            "cache tier read failed; falling through"
                        );
                    }
                }
            }
            if tier.writable() {
                passed_writable.push(idx);
            }
        }

        if found.is_none()
            && let Some(bytes) = self.home.get_object(kind, id).await?
        {
            if object_id(kind, &bytes) == *id {
                found = Some(bytes);
            } else {
                tracing::warn!(%id, "home store returned bytes that failed digest verification");
            }
        }

        if let Some(verified_bytes) = &found {
            for idx in passed_writable {
                let tier = &self.caches[idx];
                if tier.writable()
                    && let Err(err) = tier.put_blob(id, verified_bytes.clone()).await
                {
                    tracing::warn!(
                        tier_index = idx,
                        %id,
                        error = %err,
                        "best-effort cache tier fill/repair failed"
                    );
                }
            }
        }

        Ok(found)
    }

    /// Queries resolvability (`has`) for each `(kind, id)` directly at the home
    /// store, bypassing all cache tiers.
    ///
    /// # Errors
    ///
    /// Returns [`TierError`] if the home store fails.
    pub async fn has(&self, items: &[(Kind, Digest)]) -> Result<Vec<bool>, TierError> {
        self.home.has(items).await
    }

    /// Reads a WAL segment `(writer, seq)` directly from the home store,
    /// bypassing all cache tiers (`Terrane.Tiers.readWal`).
    ///
    /// # Errors
    ///
    /// Returns [`TierError`] if the home store fails.
    pub async fn read_wal(&self, writer: &[u8], seq: u64) -> Result<Option<Bytes>, TierError> {
        self.home.read_wal(writer, seq).await
    }

    /// Lists canonical L1 manifest keys directly from the home store, bypassing
    /// all cache tiers (`Terrane.Tiers.resolveCatalog`).
    ///
    /// # Errors
    ///
    /// Returns [`TierError`] if the home store fails.
    pub async fn list_catalog_manifests(&self) -> Result<Vec<String>, TierError> {
        self.home.list_catalog_manifests().await
    }
}

/// Home-first writer across an ordered stack of cache tiers and a [`HomeStore`].
#[derive(Clone)]
pub struct TieredWriter<H> {
    caches: Vec<Arc<dyn BlobTier>>,
    home: Arc<H>,
}

impl<H: HomeStore> TieredWriter<H> {
    /// Constructs a [`TieredWriter`] writing to `home` first and filling
    /// writable `caches` best-effort afterwards.
    #[must_use]
    pub fn new(caches: Vec<Arc<dyn BlobTier>>, home: Arc<H>) -> Self {
        Self { caches, home }
    }

    /// Writes `(kind, bytes)` to the home store first; only after the home
    /// store acknowledges the write are writable cache tiers filled best-effort.
    ///
    /// # Errors
    ///
    /// Returns [`TierError`] if the home store refuses or fails the write (in
    /// which case no cache tier is touched).
    pub async fn put(&self, kind: Kind, bytes: Bytes) -> Result<Digest, TierError> {
        let id = object_id(kind, &bytes);
        self.home.put_object(kind, &id, bytes.clone()).await?;

        for (idx, tier) in self.caches.iter().enumerate() {
            if tier.writable()
                && let Err(err) = tier.put_blob(&id, bytes.clone()).await
            {
                tracing::warn!(
                    tier_index = idx,
                    %id,
                    error = %err,
                    "best-effort post-home cache fill failed"
                );
            }
        }

        Ok(id)
    }

    /// Writes a batch of `(kind, bytes)` objects to the home store in a single
    /// batched call (allowing [`PackHomeStore`] to seal multi-object compressed
    /// packs), then fills writable cache tiers best-effort.
    ///
    /// # Errors
    ///
    /// Returns [`TierError`] if the home store fails the batch write (in which
    /// case no cache tier is touched).
    pub async fn put_batch(&self, items: &[(Kind, Bytes)]) -> Result<Vec<Digest>, TierError> {
        let mut prepared = Vec::with_capacity(items.len());
        let mut ids = Vec::with_capacity(items.len());
        for (kind, bytes) in items {
            let id = object_id(*kind, bytes);
            ids.push(id);
            prepared.push((*kind, id, bytes.clone()));
        }
        self.home.put_objects(&prepared).await?;

        for (_, id, bytes) in prepared {
            for (idx, tier) in self.caches.iter().enumerate() {
                if tier.writable()
                    && let Err(err) = tier.put_blob(&id, bytes.clone()).await
                {
                    tracing::warn!(
                        tier_index = idx,
                        %id,
                        error = %err,
                        "best-effort post-home batch cache fill failed"
                    );
                }
            }
        }
        Ok(ids)
    }

    /// Appends an immutable WAL segment `(writer, seq)` strictly at the home
    /// store with create-if-absent semantics, never touching cache tiers
    /// (`Terrane.Tiers.appendWal`).
    ///
    /// # Errors
    ///
    /// Returns [`TierError`] if the home store fails.
    pub async fn append_wal(
        &self,
        writer: &[u8],
        seq: u64,
        segment: Bytes,
    ) -> Result<CreateOutcome, TierError> {
        self.home.append_wal(writer, seq, segment).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    struct MockHome {
        blobs: Mutex<BTreeMap<(Kind, Digest), Bytes>>,
        wals: Mutex<BTreeMap<(Vec<u8>, u64), Bytes>>,
        manifests: Mutex<Vec<String>>,
        accept_writes: AtomicBool,
    }

    impl MockHome {
        fn new(accept_writes: bool) -> Self {
            Self {
                blobs: Mutex::new(BTreeMap::new()),
                wals: Mutex::new(BTreeMap::new()),
                manifests: Mutex::new(Vec::new()),
                accept_writes: AtomicBool::new(accept_writes),
            }
        }
    }

    #[async_trait]
    impl HomeStore for MockHome {
        async fn get_object(&self, kind: Kind, id: &Digest) -> Result<Option<Bytes>, TierError> {
            Ok(self
                .blobs
                .lock()
                .ok()
                .and_then(|m| m.get(&(kind, *id)).cloned()))
        }

        async fn put_object(&self, kind: Kind, id: &Digest, bytes: Bytes) -> Result<(), TierError> {
            if !self.accept_writes.load(Ordering::SeqCst) {
                return Err(TierError::HomeUnavailable {
                    message: "home offline".to_owned(),
                });
            }
            if let Ok(mut guard) = self.blobs.lock() {
                guard.insert((kind, *id), bytes);
            }
            Ok(())
        }

        async fn has(&self, items: &[(Kind, Digest)]) -> Result<Vec<bool>, TierError> {
            let guard = self.blobs.lock().map_err(|_| TierError::HomeUnavailable {
                message: "lock poisoned".to_owned(),
            })?;
            Ok(items.iter().map(|item| guard.contains_key(item)).collect())
        }

        async fn read_wal(&self, writer: &[u8], seq: u64) -> Result<Option<Bytes>, TierError> {
            Ok(self
                .wals
                .lock()
                .ok()
                .and_then(|m| m.get(&(writer.to_vec(), seq)).cloned()))
        }

        async fn append_wal(
            &self,
            writer: &[u8],
            seq: u64,
            segment: Bytes,
        ) -> Result<CreateOutcome, TierError> {
            if !self.accept_writes.load(Ordering::SeqCst) {
                return Err(TierError::HomeUnavailable {
                    message: "home offline".to_owned(),
                });
            }
            let mut guard = self.wals.lock().map_err(|_| TierError::HomeUnavailable {
                message: "lock poisoned".to_owned(),
            })?;
            let key = (writer.to_vec(), seq);
            if guard.contains_key(&key) {
                return Ok(CreateOutcome::Taken);
            }
            guard.insert(key, segment);
            Ok(CreateOutcome::Created {
                etag: "1".to_owned(),
                store_now: 100,
            })
        }

        async fn list_catalog_manifests(&self) -> Result<Vec<String>, TierError> {
            Ok(self.manifests.lock().map(|m| m.clone()).unwrap_or_default())
        }
    }

    #[tokio::test]
    async fn read_repairs_corrupted_writable_tier_and_never_mutates_readonly_tier() {
        let payload = Bytes::from_static(b"authentic-chunk-bytes");
        let id = object_id(Kind::Chunk, &payload);

        let writable_corrupt = Arc::new(MemoryBlobTier::new(true, true));
        writable_corrupt.seed(id, Bytes::from_static(b"corrupted-garbage"));

        let readonly_corrupt = Arc::new(MemoryBlobTier::new(true, false));
        readonly_corrupt.seed(id, Bytes::from_static(b"readonly-garbage"));

        let home = Arc::new(MockHome::new(true));
        let Ok(()) = home.put_object(Kind::Chunk, &id, payload.clone()).await else {
            panic!("seed home");
        };

        let reader = TieredReader::new(
            vec![
                Arc::clone(&writable_corrupt) as Arc<dyn BlobTier>,
                Arc::clone(&readonly_corrupt) as Arc<dyn BlobTier>,
            ],
            Arc::clone(&home),
        );

        let Ok(Some(got)) = reader.get(Kind::Chunk, &id).await else {
            panic!("read through");
        };
        assert_eq!(got, payload);
        // Writable tier was repaired!
        assert_eq!(writable_corrupt.inspect(&id), Some(payload));
        // Read-only tier was NEVER mutated!
        assert_eq!(
            readonly_corrupt.inspect(&id),
            Some(Bytes::from_static(b"readonly-garbage"))
        );

        // Wrong kind must miss even when bytes exist under the chunk digest.
        let Ok(wrong_kind) = reader.get(Kind::Manifest, &id).await else {
            panic!("wrong kind read");
        };
        assert_eq!(wrong_kind, None);
    }

    #[tokio::test]
    async fn write_hits_home_first_and_has_bypasses_caches() {
        let cache = Arc::new(MemoryBlobTier::new(true, true));
        let home = Arc::new(MockHome::new(false));
        let writer = TieredWriter::new(
            vec![Arc::clone(&cache) as Arc<dyn BlobTier>],
            Arc::clone(&home),
        );
        let reader = TieredReader::new(
            vec![Arc::clone(&cache) as Arc<dyn BlobTier>],
            Arc::clone(&home),
        );

        let data = Bytes::from_static(b"payload-v1");
        let id = object_id(Kind::Chunk, &data);

        // Home offline -> write fails and cache is NOT populated.
        assert!(writer.put(Kind::Chunk, data.clone()).await.is_err());
        assert_eq!(cache.inspect(&id), None);

        // Even if cache holds the blob, `has` checks home only -> false!
        cache.seed(id, data.clone());
        let Ok(has_res) = reader.has(&[(Kind::Chunk, id)]).await else {
            panic!("has");
        };
        assert_eq!(has_res, vec![false]);

        // Enable home writes -> write succeeds and WAL ops work home-only.
        home.accept_writes.store(true, Ordering::SeqCst);
        let Ok(written_id) = writer.put(Kind::Chunk, data.clone()).await else {
            panic!("write");
        };
        assert_eq!(written_id, id);

        let wal_payload = Bytes::from_static(b"wal-segment-1");
        assert!(matches!(
            writer.append_wal(b"writer-a", 1, wal_payload.clone()).await,
            Ok(CreateOutcome::Created { .. })
        ));
        // Duplicate create-if-absent returns Taken.
        assert!(matches!(
            writer.append_wal(b"writer-a", 1, wal_payload.clone()).await,
            Ok(CreateOutcome::Taken)
        ));
        let Ok(Some(loaded)) = reader.read_wal(b"writer-a", 1).await else {
            panic!("read_wal");
        };
        assert_eq!(loaded, wal_payload);
    }

    #[tokio::test]
    async fn fs_blob_tier_roundtrip_repair_and_readonly_discipline() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let rw_root = dir.path().join("rw-cache");
        let Ok(rw) = FsBlobTier::open(&rw_root, true, true) else {
            panic!("open rw FsBlobTier");
        };

        let payload = Bytes::from_static(b"fs-blob-tier-chunk-data");
        let id = object_id(Kind::Chunk, &payload);
        assert_eq!(rw.get_blob(&id).await.ok(), Some(None));

        let Ok(()) = rw.put_blob(&id, payload.clone()).await else {
            panic!("put_blob");
        };
        assert_eq!(rw.get_blob(&id).await.ok(), Some(Some(payload.clone())));

        // Overwrite with corrupt bytes directly on disk, then let TieredReader repair it.
        let corrupt_path = rw.blob_path(&id);
        let Ok(()) = fs::write(&corrupt_path, b"corrupted-on-disk") else {
            panic!("corrupt file");
        };
        let home = Arc::new(MockHome::new(true));
        let Ok(()) = home.put_object(Kind::Chunk, &id, payload.clone()).await else {
            panic!("seed home");
        };
        let reader = TieredReader::new(vec![Arc::new(rw.clone()) as Arc<dyn BlobTier>], home);
        let Ok(Some(repaired)) = reader.get(Kind::Chunk, &id).await else {
            panic!("read through FsBlobTier");
        };
        assert_eq!(repaired, payload);
        assert_eq!(rw.get_blob(&id).await.ok(), Some(Some(payload.clone())));

        // Read-only FsBlobTier refuses writes and NEVER creates directories.
        let ro_root = dir.path().join("ro-nonexistent");
        let Ok(ro) = FsBlobTier::open(&ro_root, true, false) else {
            panic!("open ro FsBlobTier");
        };
        assert!(!ro_root.exists());
        assert!(matches!(
            ro.put_blob(&id, payload).await,
            Err(TierError::ReadOnlyTier)
        ));
        assert!(!ro_root.exists());

        // Non-readable tier always returns Ok(None).
        let Ok(wo) = FsBlobTier::open(&rw_root, false, true) else {
            panic!("open wo FsBlobTier");
        };
        assert_eq!(wo.get_blob(&id).await.ok(), Some(None));
    }

    #[tokio::test]
    async fn pack_home_store_bridges_tiered_stack_with_cross_domain_fallback_and_tombstone_exclusion()
     {
        use terrane_store::terrane_format::keys::StoreKey;
        use terrane_store::terrane_format::records::Tombstone;
        use terrane_store::{CounterNonceSource, MemoryBucket};

        let bucket = MemoryBucket::with_clock(100, 0);
        let nonces = Arc::new(CounterNonceSource::default());
        let Ok(store) = TypedStore::open(bucket, nonces.as_ref()).await else {
            panic!("open typed store");
        };
        let store = Arc::new(store);

        let public_home = Arc::new(PackHomeStore::new(
            Arc::clone(&store),
            Domain::Public,
            Arc::clone(&nonces) as Arc<dyn NonceSource>,
        ));
        let private_home = Arc::new(PackHomeStore::new(
            Arc::clone(&store),
            Domain::Private(b"team".to_vec()),
            Arc::clone(&nonces) as Arc<dyn NonceSource>,
        ));

        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let Ok(fs_tier) = FsBlobTier::open(dir.path(), true, true) else {
            panic!("open fs tier");
        };
        let caches: Vec<Arc<dyn BlobTier>> = vec![Arc::new(fs_tier)];

        let pub_writer = TieredWriter::new(caches.clone(), Arc::clone(&public_home));
        let priv_reader = TieredReader::new(caches, Arc::clone(&private_home));

        // Write a chunk into Public via TieredWriter -> PackHomeStore.
        let chunk = Bytes::from_static(b"shared-public-chunk");
        let Ok(chunk_id) = pub_writer.put(Kind::Chunk, chunk.clone()).await else {
            panic!("put chunk to public");
        };

        // Private domain can resolve & read the Public chunk via fallback.
        assert_eq!(
            priv_reader.has(&[(Kind::Chunk, chunk_id)]).await.ok(),
            Some(vec![true])
        );
        // Wrong Kind does NOT match in `has`!
        assert_eq!(
            priv_reader.has(&[(Kind::Manifest, chunk_id)]).await.ok(),
            Some(vec![false])
        );
        assert_eq!(
            priv_reader.get(Kind::Chunk, &chunk_id).await.ok(),
            Some(Some(chunk.clone()))
        );

        // Tombstoning the Public pack removes it from `has`, while `get_object` still reads it.
        let Ok(pack_entries) = store.list_prefix("public/packs/").await else {
            panic!("list public packs");
        };
        for entry in pack_entries {
            if let Ok(StoreKey::Pack { domain, id, nonce }) = StoreKey::parse(&entry.key) {
                let Ok(tomb_bytes) = (Tombstone {
                    epoch: 1,
                    written: 100,
                })
                .encode() else {
                    panic!("encode tombstone");
                };
                let _ = store
                    .create(
                        &StoreKey::Tombstone { domain, id, nonce },
                        Bytes::from(tomb_bytes),
                    )
                    .await;
            }
        }
        assert_eq!(
            public_home.has(&[(Kind::Chunk, chunk_id)]).await.ok(),
            Some(vec![false])
        );
        assert_eq!(
            public_home.get_object(Kind::Chunk, &chunk_id).await.ok(),
            Some(Some(chunk))
        );

        // Home-only WAL & catalog manifest operations work directly against PackHomeStore.
        let wal_payload = Bytes::from_static(b"wal-seg-001");
        assert!(matches!(
            public_home
                .append_wal(b"writer-a", 1, wal_payload.clone())
                .await,
            Ok(CreateOutcome::Created { .. })
        ));
        assert!(matches!(
            public_home
                .append_wal(b"writer-a", 1, wal_payload.clone())
                .await,
            Ok(CreateOutcome::Taken)
        ));
        assert_eq!(
            public_home.read_wal(b"writer-a", 1).await.ok().flatten(),
            Some(wal_payload)
        );
        assert_eq!(
            public_home.list_catalog_manifests().await.ok(),
            Some(Vec::new())
        );
    }

    #[tokio::test]
    async fn fs_blob_tier_rejects_symlinked_blobs_and_fanout_dirs() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let tier_root = dir.path().join("tier");
        let outside_file = dir.path().join("outside-secret");
        let outside_dir = dir.path().join("outside-dir");
        let Ok(()) = fs::write(&outside_file, b"outside-secret-payload") else {
            panic!("write outside file");
        };
        let Ok(()) = fs::create_dir(&outside_dir) else {
            panic!("create outside dir");
        };

        let Ok(tier) = FsBlobTier::open(&tier_root, true, true) else {
            panic!("open FsBlobTier");
        };

        // 1. Symlinked blob file must fail closed (Err, not Ok(Some) or Ok(None)).
        let payload = Bytes::from_static(b"authentic-blob-bytes");
        let id = object_id(Kind::Chunk, &payload);
        let blob_path = tier.blob_path(&id);
        let Some(fan_dir) = blob_path.parent() else {
            panic!("blob path parent");
        };
        let Ok(()) = fs::create_dir_all(fan_dir) else {
            panic!("create fan dir");
        };
        let Ok(()) = std::os::unix::fs::symlink(&outside_file, &blob_path) else {
            panic!("symlink blob");
        };
        assert!(
            matches!(tier.get_blob(&id).await, Err(TierError::Io(_))),
            "symlinked blob file must fail closed with TierError::Io"
        );

        // 2. Symlinked fan-out directory must fail closed on both get_blob and put_blob.
        let other_payload = Bytes::from_static(b"other-fanout-blob");
        let other_id = object_id(Kind::Chunk, &other_payload);
        let other_hex = hex_encode(other_id.as_bytes());
        let other_fan = &other_hex[..2];
        let other_fan_path = tier_root.join("blobs").join(other_fan);
        let _ = fs::remove_dir_all(&other_fan_path);
        let Ok(()) = std::os::unix::fs::symlink(&outside_dir, &other_fan_path) else {
            panic!("symlink fan-out dir");
        };
        assert!(matches!(
            tier.get_blob(&other_id).await,
            Err(TierError::Io(_))
        ));
        assert!(matches!(
            tier.put_blob(&other_id, other_payload).await,
            Err(TierError::Io(_))
        ));
    }

    #[tokio::test]
    async fn memory_blob_tier_enforces_byte_budget_lru_and_oversized_rejection() {
        let tier = MemoryBlobTier::with_max_bytes(true, true, 16);
        let a = Bytes::from_static(b"aaaaaaaa"); // 8 bytes
        let b = Bytes::from_static(b"bbbbbbbb"); // 8 bytes
        let c = Bytes::from_static(b"cccccccc"); // 8 bytes
        let huge = Bytes::from_static(b"0123456789abcdefX"); // 17 bytes

        let id_a = object_id(Kind::Chunk, &a);
        let id_b = object_id(Kind::Chunk, &b);
        let id_c = object_id(Kind::Chunk, &c);
        let id_huge = object_id(Kind::Chunk, &huge);

        assert!(matches!(
            tier.put_blob(&id_huge, huge).await,
            Err(TierError::BlobTooLarge {
                size: 17,
                max_bytes: 16
            })
        ));

        assert!(tier.put_blob(&id_a, a.clone()).await.is_ok());
        assert!(tier.put_blob(&id_b, b.clone()).await.is_ok());
        assert_eq!(tier.current_bytes(), 16);

        // Touch `a` so `b` becomes LRU.
        assert_eq!(tier.get_blob(&id_a).await.ok(), Some(Some(a.clone())));

        // Inserting `c` (8 bytes) evicts LRU `b`, keeping `a` and `c`.
        assert!(tier.put_blob(&id_c, c.clone()).await.is_ok());
        assert!(tier.current_bytes() <= 16);
        assert_eq!(tier.inspect(&id_b), None);
        assert_eq!(tier.inspect(&id_a), Some(a));
        assert_eq!(tier.inspect(&id_c), Some(c));
    }

    #[tokio::test]
    async fn fs_blob_tier_enforces_disk_quota_and_max_blob_size() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let Ok(tier) = FsBlobTier::open_with_limits(dir.path(), true, true, 24, 12) else {
            panic!("open bounded fs tier");
        };

        // Single-blob cap rejects oversized writes.
        let huge = Bytes::from_static(b"0123456789abc"); // 13 bytes > 12
        let id_huge = object_id(Kind::Chunk, &huge);
        assert!(matches!(
            tier.put_blob(&id_huge, huge).await,
            Err(TierError::BlobTooLarge {
                size: 13,
                max_bytes: 12
            })
        ));

        // Three 10-byte blobs exceed the 24-byte quota, evicting the oldest entry.
        let b1 = Bytes::from_static(b"0123456789");
        let b2 = Bytes::from_static(b"abcdefghij");
        let b3 = Bytes::from_static(b"ABCDEFGHIJ");
        let id1 = object_id(Kind::Chunk, &b1);
        let id2 = object_id(Kind::Chunk, &b2);
        let id3 = object_id(Kind::Chunk, &b3);

        assert!(tier.put_blob(&id1, b1.clone()).await.is_ok());
        // Ensure distinct mtime ordering on filesystems with coarse timestamp resolution.
        std::thread::sleep(std::time::Duration::from_millis(15));
        assert!(tier.put_blob(&id2, b2.clone()).await.is_ok());
        std::thread::sleep(std::time::Duration::from_millis(15));
        assert!(tier.put_blob(&id3, b3.clone()).await.is_ok());

        // Oldest blob `id1` was evicted; newest `id3` is preserved.
        assert_eq!(tier.get_blob(&id1).await.ok(), Some(None));
        assert_eq!(tier.get_blob(&id3).await.ok(), Some(Some(b3)));
        assert_eq!(tier.get_blob(&id2).await.ok(), Some(Some(b2)));

        // Pre-existing oversized file on disk is rejected by `get_blob` cap.
        let oversized_on_disk = Bytes::from(vec![0x55u8; 20]);
        let id_over = object_id(Kind::Chunk, &oversized_on_disk);
        let path = tier.blob_path(&id_over);
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(&path, &oversized_on_disk);
        assert!(matches!(
            tier.get_blob(&id_over).await,
            Err(TierError::BlobTooLarge {
                size: 20,
                max_bytes: 12
            })
        ));
    }

    #[tokio::test]
    async fn pack_home_store_uses_ranged_reads_and_batches_multi_object_packs() {
        use std::sync::atomic::AtomicUsize;

        use terrane_store::{
            ByteStream, CounterNonceSource, GetResult, HeadResult, ListEntry, ListPage,
            MemoryBucket, SwapOutcome,
        };

        struct SpyStore {
            inner: MemoryBucket,
            full_pack_gets: AtomicUsize,
            range_pack_gets: AtomicUsize,
        }

        #[async_trait]
        impl ObjectStore for SpyStore {
            async fn head(&self, key: &str) -> Result<Option<HeadResult>, StoreError> {
                self.inner.head(key).await
            }

            async fn get(&self, key: &str) -> Result<Option<GetResult>, StoreError> {
                if key.ends_with(".pack") {
                    self.full_pack_gets.fetch_add(1, Ordering::SeqCst);
                }
                self.inner.get(key).await
            }

            async fn get_range(
                &self,
                key: &str,
                offset: u64,
                len: u64,
            ) -> Result<Option<Bytes>, StoreError> {
                if key.ends_with(".pack") {
                    self.range_pack_gets.fetch_add(1, Ordering::SeqCst);
                }
                self.inner.get_range(key, offset, len).await
            }

            async fn get_stream(
                &self,
                key: &str,
            ) -> Result<Option<(HeadResult, ByteStream)>, StoreError> {
                self.inner.get_stream(key).await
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
                self.inner.delete(key).await
            }

            async fn list_prefix(&self, prefix: &str) -> Result<Vec<ListEntry>, StoreError> {
                self.inner.list_prefix(prefix).await
            }

            async fn list_prefix_page(
                &self,
                prefix: &str,
                cursor: Option<&str>,
                limit: usize,
            ) -> Result<ListPage, StoreError> {
                self.inner.list_prefix_page(prefix, cursor, limit).await
            }
        }

        let spy = SpyStore {
            inner: MemoryBucket::with_clock(100, 0),
            full_pack_gets: AtomicUsize::new(0),
            range_pack_gets: AtomicUsize::new(0),
        };
        let nonces = Arc::new(CounterNonceSource::default());
        let Ok(store) = TypedStore::open(spy, nonces.as_ref()).await else {
            panic!("open typed store");
        };
        let store = Arc::new(store);

        let home = Arc::new(PackHomeStore::new(
            Arc::clone(&store),
            Domain::Public,
            Arc::clone(&nonces) as Arc<dyn NonceSource>,
        ));

        // 1. Batch write 5 chunks via TieredWriter::put_batch -> emits ONE multi-object pack!
        let writer = TieredWriter::new(Vec::new(), Arc::clone(&home));
        let chunks: Vec<(Kind, Bytes)> = (0u8..5)
            .map(|i| (Kind::Chunk, Bytes::from(vec![i; 4096])))
            .collect();
        let Ok(ids) = writer.put_batch(&chunks).await else {
            panic!("put_batch");
        };

        let Ok(pack_entries) = store.list_prefix("public/packs/").await else {
            panic!("list public packs");
        };
        let pack_count = pack_entries
            .iter()
            .filter(|e| e.key.ends_with(".pack"))
            .count();
        assert_eq!(pack_count, 1, "5 chunks must be batched into 1 pack");

        // 2. Reading back via get_object uses ranged reads ONLY (0 full-pack GETs).
        for (idx, id) in ids.iter().enumerate() {
            let Ok(Some(got)) = home.get_object(Kind::Chunk, id).await else {
                panic!("get_object {idx}");
            };
            assert_eq!(got, chunks[idx].1);
        }
        assert_eq!(
            store.backend().full_pack_gets.load(Ordering::SeqCst),
            0,
            "PackHomeStore must never download full .pack files"
        );
        assert!(
            store.backend().range_pack_gets.load(Ordering::SeqCst) >= 5,
            "PackHomeStore must read frames via get_range"
        );

        // 3. Cross-call write batching buffers multiple put_object calls until flush().
        let buffered = PackHomeStore::new(
            Arc::clone(&store),
            Domain::Public,
            Arc::clone(&nonces) as Arc<dyn NonceSource>,
        )
        .with_write_batch_bytes(1024 * 1024);
        let c1 = Bytes::from_static(b"buffered-chunk-one");
        let c2 = Bytes::from_static(b"buffered-chunk-two");
        let id1 = object_id(Kind::Chunk, &c1);
        let id2 = object_id(Kind::Chunk, &c2);
        assert!(
            buffered
                .put_object(Kind::Chunk, &id1, c1.clone())
                .await
                .is_ok()
        );
        assert!(
            buffered
                .put_object(Kind::Chunk, &id2, c2.clone())
                .await
                .is_ok()
        );
        // Still buffered -> readable immediately and no new pack yet.
        assert_eq!(
            buffered.get_object(Kind::Chunk, &id1).await.ok(),
            Some(Some(c1.clone()))
        );
        assert_eq!(
            buffered
                .has(&[(Kind::Chunk, id1), (Kind::Chunk, id2)])
                .await
                .ok(),
            Some(vec![true, true])
        );
        let Ok(before_flush) = store.list_prefix("public/packs/").await else {
            panic!("list before flush");
        };
        assert_eq!(
            before_flush
                .iter()
                .filter(|e| e.key.ends_with(".pack"))
                .count(),
            1
        );
        assert!(buffered.flush().await.is_ok());
        let Ok(after_flush) = store.list_prefix("public/packs/").await else {
            panic!("list after flush");
        };
        assert_eq!(
            after_flush
                .iter()
                .filter(|e| e.key.ends_with(".pack"))
                .count(),
            2,
            "flushing two buffered chunks seals 1 combined pack"
        );
        assert_eq!(
            home.get_object(Kind::Chunk, &id1).await.ok(),
            Some(Some(c1))
        );
        assert_eq!(
            home.get_object(Kind::Chunk, &id2).await.ok(),
            Some(Some(c2))
        );
    }

    #[tokio::test]
    async fn sdk_home_store_bridges_tiered_stack_with_read_only_and_cross_domain_fallback() {
        use terrane_sdk::{
            ClientBuilder, Credentials, DirectStoreSpec, FreshnessPolicy, SigningKey,
            SnapshotTrust, TrustPolicy, WriteCapability,
        };
        use terrane_store::terrane_authz::{
            Grant, Pattern, RootBlock, Verb, WRITER_ID_CLAIM_KEY, encode_token, issue_token_ed25519,
        };
        use terrane_store::terrane_format::keys::StoreKey;
        use terrane_store::terrane_format::records::StoreRecord;
        use terrane_store::{FsStore, ObjectStore as _};

        let Ok(store_dir) = tempfile::tempdir() else {
            panic!("store tempdir");
        };
        let Ok(cache_dir) = tempfile::tempdir() else {
            panic!("cache tempdir");
        };

        // Initialize the FS store descriptor (`STORE`) so DirectStore connects cleanly.
        let Ok(fs_store) = FsStore::open(store_dir.path()) else {
            panic!("open FsStore");
        };
        let store_record = StoreRecord {
            uuid: [0x11; 16],
            catalog_id: Some([0x22; 16]),
        };
        let Ok(store_key) = StoreKey::Store.render() else {
            panic!("render STORE key");
        };
        let Ok(store_bytes) = store_record.encode() else {
            panic!("encode STORE record");
        };
        let Ok(_) = fs_store.create(&store_key, Bytes::from(store_bytes)).await else {
            panic!("create STORE record");
        };

        // Mint issuer/holder keys and credentials granting read/write on public + private/team.
        let issuer = SigningKey::from_bytes([0x41; 32]);
        let holder = SigningKey::from_bytes([0x42; 32]);
        let issuer_dalek = ed25519_dalek::SigningKey::from_bytes(&[0x41; 32]);
        let Some(wildcard) = Pattern::parse_utf8("**") else {
            panic!("parse wildcard pattern");
        };
        let Ok(writer_id) = WriterId::parse("tiers-writer-01") else {
            panic!("parse writer_id");
        };
        let root_block = RootBlock {
            subject: b"tiers-sdk-writer".to_vec(),
            grants: vec![
                Grant {
                    domain: Domain::Public,
                    pattern: wildcard.clone(),
                    verbs: vec![Verb::Read, Verb::Commit, Verb::Admin],
                },
                Grant {
                    domain: Domain::Private(b"team".to_vec()),
                    pattern: wildcard,
                    verbs: vec![Verb::Read, Verb::Commit, Verb::Admin],
                },
            ],
            expiry: 2_500_000_000,
            holder: holder.public_key().as_bytes().to_vec(),
            claims: vec![(WRITER_ID_CLAIM_KEY.to_vec(), writer_id.as_bytes().to_vec())],
        };
        let Ok(token) = issue_token_ed25519(&issuer_dalek, root_block) else {
            panic!("issue token");
        };
        let Ok(token_cbor) = encode_token(&token) else {
            panic!("encode token");
        };
        let Ok(creds) = Credentials::from_cbor_token_and_key(&token_cbor, holder) else {
            panic!("build credentials");
        };
        let Ok(write_cap) = WriteCapability::token_bound(creds, writer_id) else {
            panic!("build write capability");
        };
        let trust = TrustPolicy::builder(
            vec![issuer.public_key()],
            SnapshotTrust::DaemonlessMonotonic {
                snapshot_keys: vec![issuer.public_key()],
            },
            FreshnessPolicy::Monotonic { min_floor_seq: 0 },
        )
        .build()
        .unwrap_or_else(|err| panic!("build trust policy: {err}"));

        let rw_client = ClientBuilder::direct(DirectStoreSpec::fs(store_dir.path()), trust.clone())
            .write_capability(write_cap)
            .connect()
            .await
            .unwrap_or_else(|err| panic!("connect read-write SDK client: {err}"));
        let ro_client = ClientBuilder::direct(DirectStoreSpec::fs(store_dir.path()), trust)
            .connect_read_only()
            .await
            .unwrap_or_else(|err| panic!("connect read-only SDK client: {err}"));

        let pub_rw = Arc::new(SdkHomeStore::new(rw_client.public()));
        let Ok(team_domain) = SdkDomain::private("team") else {
            panic!("parse team domain");
        };
        let team_ro = Arc::new(SdkHomeStore::new(ro_client.domain(team_domain)));

        let mem_tier = Arc::new(MemoryBlobTier::new(true, true));
        let Ok(fs_tier) = FsBlobTier::open(cache_dir.path(), true, true) else {
            panic!("open FsBlobTier");
        };
        let caches: Vec<Arc<dyn BlobTier>> = vec![
            Arc::clone(&mem_tier) as Arc<dyn BlobTier>,
            Arc::new(fs_tier) as Arc<dyn BlobTier>,
        ];

        // 1. Write a batch through TieredWriter -> SdkHomeStore<ReadWrite>.
        let writer = TieredWriter::new(caches.clone(), Arc::clone(&pub_rw));
        let c1 = Bytes::from_static(b"sdk-tiered-chunk-one");
        let c2 = Bytes::from_static(b"sdk-tiered-chunk-two");
        let Ok(ids) = writer
            .put_batch(&[(Kind::Chunk, c1.clone()), (Kind::Chunk, c2.clone())])
            .await
        else {
            panic!("put_batch via SdkHomeStore");
        };
        assert_eq!(ids.len(), 2);

        // 2. Corrupt L1 memory tier and read back through private SdkHomeStore<ReadOnly>
        //    (verifies cross-domain public fallback + corruption repair).
        mem_tier.seed(ids[0], Bytes::from_static(b"corrupted-memory-bytes"));
        let reader = TieredReader::new(caches, Arc::clone(&team_ro));
        assert_eq!(
            reader
                .has(&[(Kind::Chunk, ids[0]), (Kind::Manifest, ids[0])])
                .await
                .ok(),
            Some(vec![true, false])
        );
        assert_eq!(
            reader.get(Kind::Chunk, &ids[0]).await.ok(),
            Some(Some(c1.clone()))
        );
        assert_eq!(mem_tier.inspect(&ids[0]), Some(c1));

        // 3. Direct WAL read and catalog manifest listing through SdkHomeStore<ReadOnly>.
        let pub_ro = Arc::new(SdkHomeStore::new(ro_client.public()));
        assert!(
            pub_ro
                .read_wal(b"tiers-writer-01", 1)
                .await
                .ok()
                .flatten()
                .is_some(),
            "published WAL segment 1 must be readable via SdkHomeStore::read_wal"
        );
        assert_eq!(pub_ro.list_catalog_manifests().await.ok(), Some(Vec::new()));

        // 4. SdkHomeStore<ReadOnly> refuses all writes fail-closed.
        let ro_writer = TieredWriter::new(Vec::new(), Arc::clone(&pub_ro));
        assert!(matches!(
            ro_writer
                .put(Kind::Chunk, Bytes::from_static(b"nope"))
                .await,
            Err(TierError::Store(StoreError::ReadOnly))
        ));

        // 5. Cross-call write batching buffers until flush().
        let buffered = SdkHomeStore::new(rw_client.public()).with_write_batch_bytes(1024 * 1024);
        let c3 = Bytes::from_static(b"sdk-buffered-chunk");
        let id3 = object_id(Kind::Chunk, &c3);
        assert!(
            buffered
                .put_object(Kind::Chunk, &id3, c3.clone())
                .await
                .is_ok()
        );
        assert_eq!(
            buffered.get_object(Kind::Chunk, &id3).await.ok(),
            Some(Some(c3.clone()))
        );
        assert_eq!(
            buffered.has(&[(Kind::Chunk, id3)]).await.ok(),
            Some(vec![true])
        );
        assert_eq!(pub_ro.get_object(Kind::Chunk, &id3).await.ok(), Some(None));
        assert!(buffered.flush().await.is_ok());
        assert_eq!(
            pub_ro.get_object(Kind::Chunk, &id3).await.ok(),
            Some(Some(c3))
        );
    }
}
