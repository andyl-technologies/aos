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
use terrane_store::terrane_format::domain::Domain;
use terrane_store::terrane_format::key_listing::ListPrefix;
use terrane_store::terrane_format::keys::{NONCE_BYTES, StoreKey};
use terrane_store::terrane_format::wal_keys::WalKey;
use terrane_store::terrane_pack::verify::decode_and_verify_body;
use terrane_store::terrane_pack::{
    FRAME_HEADER_SIZE, HardenedZstdCodec, PackBody, PackBuilder, PackCodec, PackFlag, PackIndex,
    PackVerifier, SEAL_AT, ZstdCodec, decode_index, encode_index, extract_frame, index_of,
};
use terrane_store::{
    ByteBudgetLru, ByteStream, CatalogClient, CatalogClientConfig, CreateOutcome,
    DEFAULT_INDEX_CACHE_BYTES, DEFAULT_OBJECT_CACHE_BYTES, DemandPackReader, GetResult, HeadResult,
    ListEntry, ListPage, NonceSource, ObjectStore, OsNonceSource, StoreError, StreamingPackWriter,
    SwapOutcome, TypedStore,
};

use crate::error::TierError;

/// Default byte budget for [`MemoryBlobTier`] (64 MiB).
pub const DEFAULT_MEMORY_TIER_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Default total on-disk quota for [`FsBlobTier`] (1 GiB).
pub const DEFAULT_FS_TIER_MAX_BYTES: u64 = 1024 * 1024 * 1024;

/// Default maximum single-blob size accepted or read by [`FsBlobTier`] (64 MiB).
pub const DEFAULT_FS_TIER_MAX_BLOB_BYTES: u64 = 64 * 1024 * 1024;

/// Page size used for bounded `list_prefix_page` calls inside [`PackHomeStore`].
const PACK_LIST_PAGE_SIZE: usize = 512;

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

/// Authoritative home store backing [`TieredReader`] and [`TieredWriter`].
///
/// `has`, WAL appends, and L1 catalog resolution are home-only and never touch
/// cache tiers (`catalog_home_only`).
#[async_trait]
pub trait HomeStore: Send + Sync {
    /// Fetches object bytes from the home store.
    async fn get_blob(&self, id: &Digest) -> Result<Option<Bytes>, TierError>;

    /// Persists object bytes into the home store.
    async fn put_blob(&self, id: &Digest, bytes: Bytes) -> Result<(), TierError>;

    /// Persists a batch of `(kind, id, bytes)` objects into the home store.
    ///
    /// Implementations backed by pack stores override this to seal multi-object
    /// compressed packs instead of emitting one pack per object.
    async fn put_blobs(&self, blobs: &[(Kind, Digest, Bytes)]) -> Result<(), TierError> {
        for (_, id, bytes) in blobs {
            self.put_blob(id, bytes.clone()).await?;
        }
        Ok(())
    }

    /// Queries home-store resolvability (`has`), bypassing all cache tiers.
    async fn has(&self, ids: &[Digest]) -> Result<Vec<bool>, TierError>;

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

/// Private [`ObjectStore`] adapter borrowing the backend of an
/// `Arc<TypedStore<B>>` so [`PackHomeStore`] can compose [`CatalogClient`],
/// [`DemandPackReader`], and [`StreamingPackWriter`] directly over the same
/// store handle without requiring `B: Clone`.
struct TypedBackendAdapter<B>(Arc<TypedStore<B>>);

#[async_trait]
impl<B: ObjectStore + 'static> ObjectStore for TypedBackendAdapter<B> {
    async fn head(&self, key: &str) -> Result<Option<HeadResult>, StoreError> {
        self.0.backend().head(key).await
    }

    async fn get(&self, key: &str) -> Result<Option<GetResult>, StoreError> {
        self.0.backend().get(key).await
    }

    async fn get_range(
        &self,
        key: &str,
        offset: u64,
        len: u64,
    ) -> Result<Option<Bytes>, StoreError> {
        self.0.backend().get_range(key, offset, len).await
    }

    async fn get_stream(&self, key: &str) -> Result<Option<(HeadResult, ByteStream)>, StoreError> {
        self.0.backend().get_stream(key).await
    }

    async fn create(&self, key: &str, value: Bytes) -> Result<CreateOutcome, StoreError> {
        self.0.backend().create(key, value).await
    }

    async fn swap(
        &self,
        key: &str,
        expected_etag: &str,
        value: Bytes,
    ) -> Result<SwapOutcome, StoreError> {
        self.0.backend().swap(key, expected_etag, value).await
    }

    async fn delete(&self, key: &str) -> Result<u64, StoreError> {
        self.0.backend().delete(key).await
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<ListEntry>, StoreError> {
        self.0.backend().list_prefix(prefix).await
    }

    async fn list_prefix_page(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<ListPage, StoreError> {
        self.0
            .backend()
            .list_prefix_page(prefix, cursor, limit)
            .await
    }
}

/// In-memory staging buffer used when [`PackHomeStore::with_write_batch_bytes`]
/// batches multiple [`HomeStore::put_blob`] calls into multi-object packs.
#[derive(Default)]
struct PendingPackBatch {
    entries: BTreeMap<Digest, (Kind, Bytes)>,
    total_bytes: usize,
}

/// Production [`HomeStore`] adapter over a pack-backed [`TypedStore`].
///
/// Resolves objects on demand via [`CatalogClient`] (`pack-dir` Prolly shards
/// and live WAL delta `.idx` files) and [`DemandPackReader`] ranged pack reads,
/// falling back to bounded-cache `<domain>/packs/*.idx` lookups plus single-frame
/// [`ObjectStore::get_range`] reads for uncompacted main packs (never downloading
/// full `.pack` files into memory).
///
/// Writes compress frames with `C` (default [`HardenedZstdCodec`]) and seal
/// multi-object `Data` and `Metadata` packs at [`SEAL_AT`] (32 MiB) via
/// [`StreamingPackWriter`] (when a WAL writer is configured) or direct
/// `.pack` -> `.idx` publication.
#[derive(Clone)]
pub struct PackHomeStore<B, C = HardenedZstdCodec> {
    store: Arc<TypedStore<B>>,
    domain: Domain,
    nonces: Arc<dyn NonceSource>,
    codec: C,
    catalog: Arc<CatalogClient<TypedBackendAdapter<B>>>,
    reader: Arc<DemandPackReader<TypedBackendAdapter<B>>>,
    index_cache: Arc<Mutex<ByteBudgetLru<String, PackIndex>>>,
    wal_writer: Option<Vec<u8>>,
    write_batch_bytes: usize,
    pending: Arc<Mutex<PendingPackBatch>>,
}

impl<B, C> std::fmt::Debug for PackHomeStore<B, C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PackHomeStore")
            .field("domain", &self.domain)
            .field("has_wal_writer", &self.wal_writer.is_some())
            .field("write_batch_bytes", &self.write_batch_bytes)
            .finish()
    }
}

impl<B: ObjectStore + 'static> PackHomeStore<B, HardenedZstdCodec> {
    /// Creates a production [`PackHomeStore`] using [`HardenedZstdCodec`].
    #[must_use]
    pub fn new(store: Arc<TypedStore<B>>, domain: Domain, nonces: Arc<dyn NonceSource>) -> Self {
        Self::with_codec(store, domain, nonces, HardenedZstdCodec::default())
    }
}

impl<B: ObjectStore + 'static, C: ZstdCodec + Send + Sync> PackHomeStore<B, C> {
    /// Creates a [`PackHomeStore`] with an explicit [`ZstdCodec`] implementation.
    #[must_use]
    pub fn with_codec(
        store: Arc<TypedStore<B>>,
        domain: Domain,
        nonces: Arc<dyn NonceSource>,
        codec: C,
    ) -> Self {
        let adapter = Arc::new(TypedBackendAdapter(Arc::clone(&store)));
        let catalog = Arc::new(CatalogClient::new(adapter, CatalogClientConfig::default()));
        let reader = Arc::new(DemandPackReader::new(
            Arc::clone(&catalog),
            DEFAULT_OBJECT_CACHE_BYTES,
        ));
        Self {
            store,
            domain,
            nonces,
            codec,
            catalog,
            reader,
            index_cache: Arc::new(Mutex::new(ByteBudgetLru::new(DEFAULT_INDEX_CACHE_BYTES))),
            wal_writer: None,
            write_batch_bytes: 0,
            pending: Arc::new(Mutex::new(PendingPackBatch::default())),
        }
    }

    /// Configures trust roots and bounded cache budgets for the internal
    /// [`CatalogClient`] and [`DemandPackReader`].
    #[must_use]
    pub fn with_catalog_config(mut self, config: CatalogClientConfig) -> Self {
        let adapter = Arc::new(TypedBackendAdapter(Arc::clone(&self.store)));
        let catalog = Arc::new(CatalogClient::new(adapter, config));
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

    /// Enables cross-call write batching on [`HomeStore::put_blob`], buffering
    /// objects until `batch_bytes` accumulate (or until [`Self::flush`] is
    /// called) instead of emitting one pack per `put_blob` call.
    ///
    /// Defaults to `0` (each `put_blob` seals immediately; [`HomeStore::put_blobs`]
    /// always batches its slice into multi-object packs).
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
                .map(|(id, (kind, bytes))| (kind, id, bytes))
                .collect()
        };
        if let Err(err) = self.write_pack_batch(&drained).await {
            if let Ok(mut guard) = self.pending.lock() {
                for (kind, id, bytes) in drained {
                    let len = bytes.len();
                    if guard.entries.insert(id, (kind, bytes)).is_none() {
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

    async fn list_all_paginated(&self, prefix: &str) -> Result<Vec<ListEntry>, TierError> {
        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let page = self
                .store
                .backend()
                .list_prefix_page(prefix, cursor.as_deref(), PACK_LIST_PAGE_SIZE)
                .await?;
            all.extend(page.entries);
            match page.next_cursor {
                Some(next) if !next.is_empty() => cursor = Some(next),
                _ => break,
            }
        }
        Ok(all)
    }

    async fn list_tombstoned_pack_keys(
        &self,
        domain: &Domain,
    ) -> Result<BTreeSet<String>, TierError> {
        let rendered = domain.render().map_err(StoreError::from)?;
        let entries = self
            .list_all_paginated(&format!("gc/trash/{rendered}/"))
            .await?;
        let mut tombstoned = BTreeSet::new();
        for entry in entries {
            if let Ok(StoreKey::Tombstone { domain, id, nonce }) = StoreKey::parse(&entry.key)
                && let Ok(pack_key) = (StoreKey::Pack { domain, id, nonce }).render()
            {
                tombstoned.insert(pack_key);
            }
        }
        Ok(tombstoned)
    }

    async fn list_complete_packs(
        &self,
        domain: &Domain,
        tombstoned_pack_keys: Option<&BTreeSet<String>>,
    ) -> Result<Vec<(Digest, [u8; NONCE_BYTES])>, TierError> {
        let rendered = domain.render().map_err(StoreError::from)?;
        let entries = self
            .list_all_paginated(&format!("{rendered}/packs/"))
            .await?;

        let mut packs: BTreeSet<(Digest, [u8; NONCE_BYTES])> = BTreeSet::new();
        let mut indexes: BTreeSet<(Digest, [u8; NONCE_BYTES])> = BTreeSet::new();
        for entry in entries {
            match StoreKey::parse(&entry.key) {
                Ok(StoreKey::Pack { id, nonce, .. }) => {
                    packs.insert((id, nonce));
                }
                Ok(StoreKey::Index { id, nonce, .. }) => {
                    indexes.insert((id, nonce));
                }
                _ => {}
            }
        }

        let mut result = Vec::new();
        for (id, nonce) in indexes {
            if !packs.contains(&(id, nonce)) {
                continue;
            }
            if let Some(tombstoned) = tombstoned_pack_keys
                && let Ok(pack_key) = (StoreKey::Pack {
                    domain: domain.clone(),
                    id,
                    nonce,
                })
                .render()
                && tombstoned.contains(&pack_key)
            {
                continue;
            }
            result.push((id, nonce));
        }
        Ok(result)
    }

    async fn load_pack_index(
        &self,
        domain: &Domain,
        pack_id: Digest,
        nonce: [u8; NONCE_BYTES],
    ) -> Result<Option<PackIndex>, TierError> {
        let idx_key = StoreKey::Index {
            domain: domain.clone(),
            id: pack_id,
            nonce,
        };
        let rendered = idx_key.render().map_err(StoreError::from)?;
        if let Ok(mut guard) = self.index_cache.lock()
            && let Some(cached) = guard.get_cloned(&rendered)
        {
            return Ok(Some(cached));
        }
        let Some(got) = self.store.get(&idx_key).await? else {
            return Ok(None);
        };
        match decode_index(&got.value) {
            Ok(index) => {
                if let Ok(mut guard) = self.index_cache.lock() {
                    guard.insert(rendered, index.clone(), got.value.len());
                }
                Ok(Some(index))
            }
            Err(err) => {
                tracing::warn!(
                    domain = ?domain,
                    %pack_id,
                    error = %err,
                    "ignoring corrupted pack index while querying PackHomeStore"
                );
                Ok(None)
            }
        }
    }

    async fn read_frame_range(
        &self,
        pack_key: &str,
        offset: u64,
        length: u64,
        expected_kind: Kind,
        expected_id: Digest,
    ) -> Result<Option<Bytes>, TierError> {
        let Some(frame_len) = length.checked_add(FRAME_HEADER_SIZE as u64) else {
            return Ok(None);
        };
        let Some(range_bytes) = self
            .store
            .backend()
            .get_range(pack_key, offset, frame_len)
            .await?
        else {
            return Ok(None);
        };
        if range_bytes.len() as u64 != frame_len {
            tracing::warn!(
                pack_key,
                offset,
                expected = frame_len,
                actual = range_bytes.len(),
                "ranged pack read returned short slice; skipping"
            );
            return Ok(None);
        }
        let Some(body) = extract_frame(&range_bytes) else {
            tracing::warn!(pack_key, offset, "corrupt pack frame header; skipping");
            return Ok(None);
        };
        if body.kind != expected_kind || body.id != expected_id {
            tracing::warn!(
                pack_key,
                offset,
                object_id = %expected_id,
                "pack frame identity mismatch; skipping"
            );
            return Ok(None);
        }
        match decode_and_verify_body(&body, &self.codec) {
            Ok(decoded) => Ok(Some(Bytes::from(decoded))),
            Err(err) => {
                tracing::warn!(
                    pack_key,
                    offset,
                    object_id = %expected_id,
                    error = %err,
                    "pack frame verification failed; skipping"
                );
                Ok(None)
            }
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

        // When a WAL writer is configured, delegate directly to StreamingPackWriter
        // so packs land under `<domain>/wal/<writer>/packs/` with Zstd compression
        // and `SEAL_AT` multi-object sealing.
        if let Some(ref writer_id) = self.wal_writer {
            let adapter = Arc::new(TypedBackendAdapter(Arc::clone(&self.store)));
            let mut writer = StreamingPackWriter::new(
                adapter,
                Arc::clone(&self.nonces),
                self.domain.clone(),
                writer_id.clone(),
            );
            for (kind, _, bytes) in blobs {
                writer.add_object(*kind, bytes).await?;
            }
            let _ = writer.finish().await?;
            return Ok(());
        }

        // Otherwise seal compressed multi-object Data and Metadata packs at
        // `SEAL_AT` into `<domain>/packs/` in crash-safe `.pack` -> `.idx` order.
        let seal_at = usize::try_from(SEAL_AT).unwrap_or(32 * 1024 * 1024);
        let mut seen: BTreeSet<(Kind, Digest)> = BTreeSet::new();
        let mut data_lane: Vec<PackBody> = Vec::new();
        let mut data_bytes: usize = 0;
        let mut meta_lane: Vec<PackBody> = Vec::new();
        let mut meta_bytes: usize = 0;

        for (kind, id, bytes) in blobs {
            if !seen.insert((*kind, *id)) {
                continue;
            }
            let (codec, stored) = match self.codec.compress(bytes) {
                Ok(compressed) if compressed.len() < bytes.len() => (PackCodec::Zstd, compressed),
                _ => (PackCodec::Raw, bytes.to_vec()),
            };
            let approx_frame = FRAME_HEADER_SIZE.saturating_add(stored.len());
            let body = PackBody {
                kind: *kind,
                id: *id,
                codec,
                stored,
            };
            match PackFlag::of_kind(*kind) {
                PackFlag::Data => {
                    data_lane.push(body);
                    data_bytes = data_bytes.saturating_add(approx_frame);
                    if data_bytes >= seal_at {
                        self.seal_and_upload_main_pack(&mut data_lane).await?;
                        data_bytes = 0;
                    }
                }
                PackFlag::Metadata => {
                    meta_lane.push(body);
                    meta_bytes = meta_bytes.saturating_add(approx_frame);
                    if meta_bytes >= seal_at {
                        self.seal_and_upload_main_pack(&mut meta_lane).await?;
                        meta_bytes = 0;
                    }
                }
            }
        }

        if !data_lane.is_empty() {
            self.seal_and_upload_main_pack(&mut data_lane).await?;
        }
        if !meta_lane.is_empty() {
            self.seal_and_upload_main_pack(&mut meta_lane).await?;
        }
        Ok(())
    }

    async fn seal_and_upload_main_pack(&self, bodies: &mut Vec<PackBody>) -> Result<(), TierError> {
        let taken = std::mem::take(bodies);
        if taken.is_empty() {
            return Ok(());
        }
        let mut builder = PackBuilder::new();
        for body in taken {
            builder
                .add(body)
                .map_err(|err| TierError::HomeUnavailable {
                    message: format!("failed to add object to pack: {err}"),
                })?;
        }
        let pack_bytes = builder.close().map_err(|err| TierError::HomeUnavailable {
            message: format!("failed to close pack: {err}"),
        })?;
        let pack_id = object_id(Kind::Pack, &pack_bytes);
        PackVerifier::verify(pack_id, &pack_bytes, &self.codec).map_err(|err| {
            TierError::HomeUnavailable {
                message: format!("newly built pack failed verification: {err}"),
            }
        })?;
        let index = index_of(&pack_bytes).map_err(|err| TierError::HomeUnavailable {
            message: format!("failed to build pack index: {err}"),
        })?;
        let index_bytes = encode_index(&index).map_err(|err| TierError::HomeUnavailable {
            message: format!("failed to encode pack index: {err}"),
        })?;
        let nonce = self.nonces.next_nonce()?;

        // Strict crash-safe publication order: `.pack` BEFORE `.idx`.
        let pack_key = StoreKey::Pack {
            domain: self.domain.clone(),
            id: pack_id,
            nonce,
        };
        let _ = self
            .store
            .create(&pack_key, Bytes::from(pack_bytes))
            .await?;

        let idx_key = StoreKey::Index {
            domain: self.domain.clone(),
            id: pack_id,
            nonce,
        };
        let idx_rendered = idx_key.render().map_err(StoreError::from)?;
        let idx_len = index_bytes.len();
        let _ = self
            .store
            .create(&idx_key, Bytes::from(index_bytes))
            .await?;
        if let Ok(mut guard) = self.index_cache.lock() {
            guard.insert(idx_rendered, index, idx_len);
        }
        Ok(())
    }
}

const STORABLE_KINDS: [Kind; 4] = [Kind::Chunk, Kind::Manifest, Kind::Node, Kind::Commit];

fn infer_storable_kind(id: &Digest, bytes: &[u8]) -> Option<Kind> {
    STORABLE_KINDS
        .into_iter()
        .find(|&kind| object_id(kind, bytes) == *id)
}

#[async_trait]
impl<B: ObjectStore + 'static, C: ZstdCodec + Send + Sync> HomeStore for PackHomeStore<B, C> {
    async fn get_blob(&self, id: &Digest) -> Result<Option<Bytes>, TierError> {
        if let Ok(guard) = self.pending.lock()
            && let Some((_, bytes)) = guard.entries.get(id)
        {
            return Ok(Some(bytes.clone()));
        }

        for domain in self.search_domains() {
            // 1. Primary path: demand-driven `pack-dir` / WAL `.idx` + ranged pack read.
            if let Ok(state) = self.catalog.resolve_domain(&domain).await
                && (state.manifest.is_some() || !state.wal_delta_packs.is_empty())
            {
                for kind in STORABLE_KINDS {
                    match self.reader.get_object_in_state(&state, kind, *id).await {
                        Ok(Some(bytes)) => return Ok(Some(bytes)),
                        Ok(None) => {}
                        Err(err) => {
                            tracing::warn!(
                                domain = ?domain,
                                object_id = %id,
                                error = %err,
                                "DemandPackReader failed; falling back to main pack index scan"
                            );
                        }
                    }
                }
            }

            // 2. Fallback for uncompacted main packs: cached `.idx` + single-frame `get_range`.
            let candidates = self.list_complete_packs(&domain, None).await?;
            for (pack_id, nonce) in candidates {
                let Some(index) = self.load_pack_index(&domain, pack_id, nonce).await? else {
                    continue;
                };
                let Some(row) = index.rows.iter().find(|r| r.id == *id) else {
                    continue;
                };
                let pack_key = (StoreKey::Pack {
                    domain: domain.clone(),
                    id: pack_id,
                    nonce,
                })
                .render()
                .map_err(StoreError::from)?;
                if let Some(decoded) = self
                    .read_frame_range(&pack_key, row.offset, row.length, row.kind, *id)
                    .await?
                {
                    return Ok(Some(decoded));
                }
            }
        }
        Ok(None)
    }

    async fn put_blob(&self, id: &Digest, bytes: Bytes) -> Result<(), TierError> {
        let Some(kind) = infer_storable_kind(id, &bytes) else {
            return Err(TierError::HomeUnavailable {
                message: format!("payload bytes do not match any storable object kind for {id}"),
            });
        };

        if self.write_batch_bytes > 0 {
            let should_flush = {
                let mut guard = self
                    .pending
                    .lock()
                    .map_err(|_| TierError::HomeUnavailable {
                        message: "pack write batch lock poisoned".to_owned(),
                    })?;
                let len = bytes.len();
                if guard.entries.insert(*id, (kind, bytes)).is_none() {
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

    async fn put_blobs(&self, blobs: &[(Kind, Digest, Bytes)]) -> Result<(), TierError> {
        self.write_pack_batch(blobs).await
    }

    async fn has(&self, ids: &[Digest]) -> Result<Vec<bool>, TierError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let wanted: BTreeSet<Digest> = ids.iter().copied().collect();
        let mut present: BTreeSet<Digest> = BTreeSet::new();

        if let Ok(guard) = self.pending.lock() {
            for id in &wanted {
                if guard.entries.contains_key(id) {
                    present.insert(*id);
                }
            }
            if present.len() == wanted.len() {
                return Ok(ids.iter().map(|id| present.contains(id)).collect());
            }
        }

        for domain in self.search_domains() {
            let tombstoned = self.list_tombstoned_pack_keys(&domain).await?;

            // 1. Check L1 `pack-dir` and live WAL delta pack indexes first.
            if let Ok(state) = self.catalog.resolve_domain(&domain).await
                && (state.manifest.is_some() || !state.wal_delta_packs.is_empty())
            {
                let remaining: Vec<Digest> = wanted.difference(&present).copied().collect();
                for id in remaining {
                    for kind in STORABLE_KINDS {
                        if let Ok(Some(loc)) =
                            self.catalog.locate_object_in_state(&state, kind, id).await
                            && !tombstoned.contains(&loc.pack_key)
                        {
                            present.insert(id);
                            break;
                        }
                    }
                }
                if present.len() == wanted.len() {
                    break;
                }
            }

            // 2. Fallback for uncompacted main packs (cached `.idx`, excluding tombstoned).
            let candidates = self.list_complete_packs(&domain, Some(&tombstoned)).await?;
            for (pack_id, nonce) in candidates {
                let Some(index) = self.load_pack_index(&domain, pack_id, nonce).await? else {
                    continue;
                };
                for row in index.rows {
                    if wanted.contains(&row.id) {
                        present.insert(row.id);
                    }
                }
                if present.len() == wanted.len() {
                    break;
                }
            }
            if present.len() == wanted.len() {
                break;
            }
        }

        Ok(ids.iter().map(|id| present.contains(id)).collect())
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
            && let Some(bytes) = self.home.get_blob(id).await?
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

    /// Queries resolvability (`has`) directly at the home store, bypassing all cache tiers.
    ///
    /// # Errors
    ///
    /// Returns [`TierError`] if the home store fails.
    pub async fn has(&self, ids: &[Digest]) -> Result<Vec<bool>, TierError> {
        self.home.has(ids).await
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
        self.home.put_blob(&id, bytes.clone()).await?;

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
        self.home.put_blobs(&prepared).await?;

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
        blobs: Mutex<BTreeMap<Digest, Bytes>>,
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
        async fn get_blob(&self, id: &Digest) -> Result<Option<Bytes>, TierError> {
            Ok(self.blobs.lock().ok().and_then(|m| m.get(id).cloned()))
        }

        async fn put_blob(&self, id: &Digest, bytes: Bytes) -> Result<(), TierError> {
            if !self.accept_writes.load(Ordering::SeqCst) {
                return Err(TierError::HomeUnavailable {
                    message: "home offline".to_owned(),
                });
            }
            if let Ok(mut guard) = self.blobs.lock() {
                guard.insert(*id, bytes);
            }
            Ok(())
        }

        async fn has(&self, ids: &[Digest]) -> Result<Vec<bool>, TierError> {
            let guard = self.blobs.lock().map_err(|_| TierError::HomeUnavailable {
                message: "lock poisoned".to_owned(),
            })?;
            Ok(ids.iter().map(|id| guard.contains_key(id)).collect())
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
        let Ok(()) = home.put_blob(&id, payload.clone()).await else {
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
        let Ok(has_res) = reader.has(&[id]).await else {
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
        let Ok(()) = home.put_blob(&id, payload.clone()).await else {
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
        assert_eq!(priv_reader.has(&[chunk_id]).await.ok(), Some(vec![true]));
        assert_eq!(
            priv_reader.get(Kind::Chunk, &chunk_id).await.ok(),
            Some(Some(chunk.clone()))
        );

        // Tombstoning the Public pack removes it from `has`, while `get_blob` still reads it.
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
        assert_eq!(public_home.has(&[chunk_id]).await.ok(), Some(vec![false]));
        assert_eq!(
            public_home.get_blob(&chunk_id).await.ok(),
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

        use terrane_store::{CounterNonceSource, MemoryBucket};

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

        // 2. Reading back via get_blob uses ranged reads ONLY (0 full-pack GETs).
        for (idx, id) in ids.iter().enumerate() {
            let Ok(Some(got)) = home.get_blob(id).await else {
                panic!("get_blob {idx}");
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

        // 3. Cross-call write batching buffers multiple put_blob calls until flush().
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
        assert!(buffered.put_blob(&id1, c1.clone()).await.is_ok());
        assert!(buffered.put_blob(&id2, c2.clone()).await.is_ok());
        // Still buffered -> readable immediately and no new pack yet.
        assert_eq!(buffered.get_blob(&id1).await.ok(), Some(Some(c1.clone())));
        assert_eq!(buffered.has(&[id1, id2]).await.ok(), Some(vec![true, true]));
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
        assert_eq!(home.get_blob(&id1).await.ok(), Some(Some(c1)));
        assert_eq!(home.get_blob(&id2).await.ok(), Some(Some(c2)));
    }
}
