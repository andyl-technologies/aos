//! Domain-partitioned content-addressed [`FetchBlobStore`] implementations.
//!
//! - [`DiskFetchBlobStore`]: streams incoming chunks directly to `O_EXCL |
//!   O_NOFOLLOW` `0o600` staging files on disk (zero full-body RAM buffering on
//!   swapless hosts), commits immutable `0o400` blobs with atomic `.meta`
//!   sidecars, scans `domains/` on startup to restore bounded FIFO cache
//!   accounting across restarts, opens verified FDs while holding the cache
//!   index lock (eliminating eviction-vs-open races), and partitions lookup
//!   indices strictly by disclosure domain.
//! - [`MemoryFetchBlobStore`]: deterministic domain-partitioned in-memory CAS
//!   for unit and integration tests.

use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File};
use std::io::Write;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use super::traits::{
    BoxFuture, FetchBlobRef, FetchBlobStore, FetchBlobWriter, FetchDigest, OpenedVerifiedBlob,
    ProxyError,
};

/// Default disk cache budget for [`DiskFetchBlobStore`] (`2 GiB`).
pub const DEFAULT_DISK_CACHE_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Default total in-flight `.staging/` byte budget across concurrent downloads (`2 GiB`).
pub const DEFAULT_MAX_STAGING_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Atomically reserves `delta` bytes against `counter` up to `limit`, returning
/// [`ProxyError::SizeLimitExceeded`] if the aggregate in-flight budget would be
/// exceeded.
pub(crate) fn try_charge_atomic_bytes(
    counter: &AtomicU64,
    limit: u64,
    delta: u64,
) -> Result<(), ProxyError> {
    if delta == 0 {
        return Ok(());
    }
    let mut cur = counter.load(Ordering::Relaxed);
    loop {
        let next = cur.saturating_add(delta);
        if next > limit {
            return Err(ProxyError::SizeLimitExceeded { max_bytes: limit });
        }
        match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return Ok(()),
            Err(observed) => cur = observed,
        }
    }
}

/// Releases `delta` bytes previously reserved via [`try_charge_atomic_bytes`].
pub(crate) fn release_atomic_bytes(counter: &AtomicU64, delta: u64) {
    if delta > 0 {
        let _ = counter.fetch_update(Ordering::AcqRel, Ordering::Relaxed, |cur| {
            Some(cur.saturating_sub(delta))
        });
    }
}

static STAGING_SEQ: AtomicU64 = AtomicU64::new(1);

/// Ensures a private `0o700` staging directory exists and is not a symlink.
///
/// When `configured` is `None`, creates a dedicated per-process `0o700`
/// subdirectory under `std::env::temp_dir()` instead of writing directly into
/// world-writable `/tmp`.
///
/// # Errors
/// Returns [`ProxyError::Storage`] if directory creation or safety checks fail.
pub(crate) fn ensure_private_staging_dir(configured: Option<&Path>) -> Result<PathBuf, ProxyError> {
    let dir = match configured {
        Some(p) => p.to_path_buf(),
        None => std::env::temp_dir().join(format!("aos-net-proxy-staging-{}", std::process::id())),
    };

    if let Ok(meta) = fs::symlink_metadata(&dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(ProxyError::Storage {
                message: format!(
                    "staging path {} must be a real directory, not a symlink",
                    dir.display()
                ),
            });
        }
        // SAFETY: `geteuid()` is always safe to call on Unix.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(ProxyError::Storage {
                message: format!(
                    "staging directory {} is owned by uid {}, expected {euid}",
                    dir.display(),
                    meta.uid()
                ),
            });
        }
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|err| {
            ProxyError::Storage {
                message: format!("chmod 0700 {}: {err}", dir.display()),
            }
        })?;
        return Ok(dir);
    }

    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(|err| ProxyError::Storage {
            message: format!("mkdir {}: {err}", dir.display()),
        })?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|err| {
        ProxyError::Storage {
            message: format!("chmod 0700 {}: {err}", dir.display()),
        }
    })?;
    Ok(dir)
}

/// Atomically creates a unique `0o600` staging file inside `staging_dir` using
/// `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`.
///
/// # Errors
/// Returns [`ProxyError::Storage`] if the file cannot be created exclusively.
pub(crate) fn create_exclusive_staging_file(
    staging_dir: &Path,
    prefix: &str,
) -> Result<(PathBuf, File), ProxyError> {
    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = staging_dir.join(format!("{prefix}-{}-{seq}.tmp", std::process::id()));
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|err| ProxyError::Storage {
            message: format!("create staging file {}: {err}", path.display()),
        })?;
    Ok((path, file))
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct StoreLookupKey {
    domain: String,
    digest: FetchDigest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BlobMetaSidecar {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    domain: Option<String>,
    size: u64,
    sha256: String,
    sha512: String,
    blake3: String,
}

#[derive(Debug)]
struct EvictionRecord {
    domain: String,
    sha256: [u8; 32],
    sha512: [u8; 64],
    blake3: [u8; 32],
    size: u64,
    paths: Vec<PathBuf>,
}

#[derive(Debug, Default)]
struct CacheIndex {
    entries: BTreeMap<StoreLookupKey, FetchBlobRef>,
    order: VecDeque<EvictionRecord>,
    total_bytes: u64,
}

impl CacheIndex {
    fn get(&self, domain: &str, expected: &FetchDigest) -> Option<FetchBlobRef> {
        self.entries
            .get(&StoreLookupKey {
                domain: domain.to_string(),
                digest: expected.clone(),
            })
            .cloned()
    }

    fn insert(
        &mut self,
        blob: FetchBlobRef,
        paths: Vec<PathBuf>,
        max_total_bytes: u64,
    ) -> Vec<PathBuf> {
        let sha256_key = StoreLookupKey {
            domain: blob.domain.clone(),
            digest: FetchDigest::Sha256(blob.sha256),
        };
        let sha512_key = StoreLookupKey {
            domain: blob.domain.clone(),
            digest: FetchDigest::Sha512(blob.sha512),
        };
        let blake3_key = StoreLookupKey {
            domain: blob.domain.clone(),
            digest: FetchDigest::Blake3(blob.blake3),
        };

        if self.entries.contains_key(&sha256_key) {
            self.entries.insert(sha256_key, blob.clone());
            self.entries.insert(sha512_key, blob.clone());
            self.entries.insert(blake3_key, blob);
            return Vec::new();
        }

        let mut evicted_paths = Vec::new();
        while self.total_bytes.saturating_add(blob.size) > max_total_bytes
            && let Some(ev) = self.order.pop_front()
        {
            self.entries.remove(&StoreLookupKey {
                domain: ev.domain.clone(),
                digest: FetchDigest::Sha256(ev.sha256),
            });
            self.entries.remove(&StoreLookupKey {
                domain: ev.domain.clone(),
                digest: FetchDigest::Sha512(ev.sha512),
            });
            self.entries.remove(&StoreLookupKey {
                domain: ev.domain,
                digest: FetchDigest::Blake3(ev.blake3),
            });
            self.total_bytes = self.total_bytes.saturating_sub(ev.size);
            evicted_paths.extend(ev.paths);
        }

        self.total_bytes = self.total_bytes.saturating_add(blob.size);
        self.order.push_back(EvictionRecord {
            domain: blob.domain.clone(),
            sha256: blob.sha256,
            sha512: blob.sha512,
            blake3: blob.blake3,
            size: blob.size,
            paths,
        });
        self.entries.insert(sha256_key, blob.clone());
        self.entries.insert(sha512_key, blob.clone());
        self.entries.insert(blake3_key, blob);
        evicted_paths
    }
}

/// Production disk-backed [`FetchBlobStore`] streaming chunks to staging files
/// with bounded total storage, bounded in-flight `.staging/` disk growth,
/// restart durability across all three hash algorithms, lock-held FD opening,
/// and strict per-domain partitioning.
#[derive(Debug, Clone)]
pub struct DiskFetchBlobStore {
    root_dir: PathBuf,
    max_total_bytes: u64,
    max_staging_bytes: u64,
    in_flight_staging_bytes: Arc<AtomicU64>,
    index: Arc<Mutex<CacheIndex>>,
}

impl DiskFetchBlobStore {
    /// Creates a new [`DiskFetchBlobStore`] rooted at `root_dir` with bounded
    /// total cache budget `max_total_bytes`, scanning `root_dir/domains/` to
    /// restore [`CacheIndex`] byte accounting and FIFO eviction order across
    /// daemon restarts.
    ///
    /// # Errors
    /// Returns [`ProxyError::Storage`] if `root_dir` or `.staging` cannot be created.
    pub fn new(root_dir: PathBuf, max_total_bytes: u64) -> Result<Self, ProxyError> {
        let staging = root_dir.join(".staging");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&staging)
            .map_err(|err| ProxyError::Storage {
                message: format!("mkdir {}: {err}", staging.display()),
            })?;
        let _ = fs::set_permissions(&root_dir, fs::Permissions::from_mode(0o700));
        let _ = fs::set_permissions(&staging, fs::Permissions::from_mode(0o700));

        let mut index = CacheIndex::default();
        let evicted = Self::scan_existing_domains(&root_dir, max_total_bytes, &mut index);
        for old in evicted {
            let _ = fs::remove_file(old);
        }

        Ok(Self {
            root_dir,
            max_total_bytes,
            max_staging_bytes: max_total_bytes.max(DEFAULT_MAX_STAGING_BYTES),
            in_flight_staging_bytes: Arc::new(AtomicU64::new(0)),
            index: Arc::new(Mutex::new(index)),
        })
    }

    /// Configures the aggregate byte budget for all concurrent in-flight files
    /// in `.staging/`.
    #[must_use]
    pub const fn with_max_staging_bytes(mut self, max_staging_bytes: u64) -> Self {
        self.max_staging_bytes = max_staging_bytes;
        self
    }

    /// Returns the aggregate in-flight `.staging/` bytes currently reserved.
    #[must_use]
    pub fn in_flight_staging_bytes(&self) -> u64 {
        self.in_flight_staging_bytes.load(Ordering::Acquire)
    }

    fn scan_existing_domains(
        root_dir: &Path,
        max_total_bytes: u64,
        index: &mut CacheIndex,
    ) -> Vec<PathBuf> {
        let domains_root = root_dir.join("domains");
        let Ok(domain_dirs) = fs::read_dir(&domains_root) else {
            return Vec::new();
        };

        let mut discovered: Vec<(SystemTime, FetchBlobRef, Vec<PathBuf>)> = Vec::new();
        for dir_entry in domain_dirs.flatten() {
            let domain_dir = dir_entry.path();
            if !domain_dir.is_dir() {
                continue;
            }
            let dir_tag = dir_entry.file_name().to_string_lossy().into_owned();
            let Ok(files) = fs::read_dir(&domain_dir) else {
                continue;
            };
            for file_entry in files.flatten() {
                let name = file_entry.file_name();
                let Some(name_str) = name.to_str() else {
                    continue;
                };
                if !name_str.starts_with("sha256-") || !name_str.ends_with(".meta") {
                    continue;
                }
                let meta_path = file_entry.path();
                let Ok(raw_meta) = fs::read(&meta_path) else {
                    continue;
                };
                let Ok(sidecar) = serde_json::from_slice::<BlobMetaSidecar>(&raw_meta) else {
                    continue;
                };
                let Some((sha256, sha512, blake3)) = decode_sidecar_digests(&sidecar) else {
                    continue;
                };
                let expected_meta_name = format!("sha256-{}.meta", hex::encode(sha256));
                if name_str != expected_meta_name {
                    continue;
                }
                let sha256_path = domain_dir.join(format!("sha256-{}", hex::encode(sha256)));
                let Ok(blob_meta) = fs::symlink_metadata(&sha256_path) else {
                    continue;
                };
                if !blob_meta.is_file() || blob_meta.len() != sidecar.size {
                    continue;
                }
                let mtime = blob_meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                let domain_key = sidecar
                    .domain
                    .clone()
                    .unwrap_or_else(|| format!("__tag__/{dir_tag}"));
                let tracked_paths = tracked_blob_paths(&domain_dir, sha256, sha512, blake3);
                let blob = FetchBlobRef {
                    domain: domain_key,
                    size: sidecar.size,
                    sha256,
                    sha512,
                    blake3,
                    path: Some(sha256_path),
                    inline_bytes: None,
                };
                discovered.push((mtime, blob, tracked_paths));
            }
        }

        // Oldest-first so FIFO eviction removes the oldest on-disk entries first.
        discovered.sort_by_key(|(mtime, _, _)| *mtime);

        let mut evicted_paths = Vec::new();
        for (_, blob, paths) in discovered {
            evicted_paths.extend(index.insert(blob, paths, max_total_bytes));
        }
        evicted_paths
    }

    /// Returns the root cache directory.
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Returns the configured maximum disk cache budget in bytes.
    #[must_use]
    pub const fn max_total_bytes(&self) -> u64 {
        self.max_total_bytes
    }

    /// Returns the total verified bytes currently tracked in the disk cache.
    pub async fn total_bytes(&self) -> u64 {
        self.index.lock().await.total_bytes
    }

    /// Opens an already-committed on-disk blob read-only (`O_RDONLY | O_NOFOLLOW | O_CLOEXEC`)
    /// suitable for `SCM_RIGHTS` FD handoff without symlink traversal.
    ///
    /// # Errors
    /// Returns [`ProxyError::Storage`] if `path` cannot be opened safely.
    pub fn open_readonly_fd(path: &Path) -> Result<OwnedFd, ProxyError> {
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|err| ProxyError::Storage {
                message: format!("open blob {}: {err}", path.display()),
            })?;
        Ok(OwnedFd::from(file))
    }

    /// Generates a unique staging path inside `.staging/`.
    #[must_use]
    pub fn create_staging_path(&self) -> PathBuf {
        let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
        self.root_dir
            .join(".staging")
            .join(format!("fetch-{}-{seq}.tmp", std::process::id()))
    }

    fn domain_dir(&self, domain: &str) -> PathBuf {
        let domain_tag = hex::encode(blake3::hash(domain.as_bytes()).as_bytes());
        self.root_dir.join("domains").join(&domain_tag[..32])
    }

    fn blob_filename(digest: &FetchDigest) -> String {
        format!("{}-{}", digest.alg().as_str(), digest.to_hex())
    }

    fn lookup_disk_fallback(
        &self,
        domain: &str,
        expected: &FetchDigest,
    ) -> Option<(FetchBlobRef, Vec<PathBuf>)> {
        let name = Self::blob_filename(expected);
        let domain_dir = self.domain_dir(domain);
        let blob_path = domain_dir.join(&name);
        let meta_path = domain_dir.join(format!("{name}.meta"));
        let meta = fs::symlink_metadata(&blob_path).ok()?;
        if !meta.is_file() {
            return None;
        }
        let raw_meta = fs::read(&meta_path).ok()?;
        let sidecar = serde_json::from_slice::<BlobMetaSidecar>(&raw_meta).ok()?;
        if sidecar.size != meta.len() {
            return None;
        }
        if let Some(sidecar_domain) = &sidecar.domain
            && sidecar_domain != domain
        {
            return None;
        }
        let (sha256, sha512, blake3) = decode_sidecar_digests(&sidecar)?;
        let digest_matches = match expected {
            FetchDigest::Sha256(exp) => exp == &sha256,
            FetchDigest::Sha512(exp) => exp == &sha512,
            FetchDigest::Blake3(exp) => exp == &blake3,
        };
        if !digest_matches {
            return None;
        }
        let paths = tracked_blob_paths(&domain_dir, sha256, sha512, blake3);
        let blob = FetchBlobRef {
            domain: domain.to_string(),
            size: meta.len(),
            sha256,
            sha512,
            blake3,
            path: Some(blob_path),
            inline_bytes: None,
        };
        Some((blob, paths))
    }
}

fn decode_sidecar_digests(sidecar: &BlobMetaSidecar) -> Option<([u8; 32], [u8; 64], [u8; 32])> {
    let sha256_vec = hex::decode(&sidecar.sha256).ok()?;
    let sha512_vec = hex::decode(&sidecar.sha512).ok()?;
    let blake3_vec = hex::decode(&sidecar.blake3).ok()?;
    let sha256 = <[u8; 32]>::try_from(sha256_vec).ok()?;
    let sha512 = <[u8; 64]>::try_from(sha512_vec).ok()?;
    let blake3 = <[u8; 32]>::try_from(blake3_vec).ok()?;
    Some((sha256, sha512, blake3))
}

fn tracked_blob_paths(
    domain_dir: &Path,
    sha256: [u8; 32],
    sha512: [u8; 64],
    blake3: [u8; 32],
) -> Vec<PathBuf> {
    let s256 = hex::encode(sha256);
    let s512 = hex::encode(sha512);
    let b3 = hex::encode(blake3);
    vec![
        domain_dir.join(format!("sha256-{s256}")),
        domain_dir.join(format!("sha512-{s512}")),
        domain_dir.join(format!("blake3-{b3}")),
        domain_dir.join(format!("sha256-{s256}.meta")),
        domain_dir.join(format!("sha512-{s512}.meta")),
        domain_dir.join(format!("blake3-{b3}.meta")),
    ]
}

struct DiskBlobWriter {
    store: DiskFetchBlobStore,
    tmp_path: PathBuf,
    file: Option<File>,
    written: u64,
    charged: u64,
    max_bytes: u64,
}

impl DiskBlobWriter {
    fn release_charge(&mut self) {
        let amount = std::mem::take(&mut self.charged);
        release_atomic_bytes(&self.store.in_flight_staging_bytes, amount);
    }
}

impl Drop for DiskBlobWriter {
    fn drop(&mut self) {
        self.file.take();
        let _ = fs::remove_file(&self.tmp_path);
        self.release_charge();
    }
}

impl FetchBlobWriter for DiskBlobWriter {
    fn write_chunk<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), ProxyError>> {
        Box::pin(async move {
            let delta = chunk.len() as u64;
            let next_len = self.written.saturating_add(delta);
            if next_len > self.max_bytes {
                return Err(ProxyError::SizeLimitExceeded {
                    max_bytes: self.max_bytes,
                });
            }
            try_charge_atomic_bytes(
                &self.store.in_flight_staging_bytes,
                self.store.max_staging_bytes,
                delta,
            )?;
            self.charged = self.charged.saturating_add(delta);
            let Some(file) = self.file.as_mut() else {
                return Err(ProxyError::Storage {
                    message: "blob writer already closed".to_string(),
                });
            };
            file.write_all(chunk).map_err(|err| ProxyError::Storage {
                message: format!("write staging blob {}: {err}", self.tmp_path.display()),
            })?;
            self.written = next_len;
            Ok(())
        })
    }

    fn commit<'a>(
        mut self: Box<Self>,
        domain: &'a str,
        sha256: [u8; 32],
        sha512: [u8; 64],
        blake3: [u8; 32],
    ) -> BoxFuture<'a, Result<FetchBlobRef, ProxyError>> {
        let domain_owned = domain.to_string();
        Box::pin(async move {
            if let Some(mut file) = self.file.take() {
                file.flush().map_err(|err| ProxyError::Storage {
                    message: format!("flush staging blob: {err}"),
                })?;
            }

            let domain_dir = self.store.domain_dir(&domain_owned);
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&domain_dir)
                .map_err(|err| ProxyError::Storage {
                    message: format!("mkdir {}: {err}", domain_dir.display()),
                })?;

            let s256 = hex::encode(sha256);
            let s512 = hex::encode(sha512);
            let b3 = hex::encode(blake3);
            let sha256_path = domain_dir.join(format!("sha256-{s256}"));
            let sha512_path = domain_dir.join(format!("sha512-{s512}"));
            let blake3_path = domain_dir.join(format!("blake3-{b3}"));
            let meta_path = domain_dir.join(format!("sha256-{s256}.meta"));

            let _ = fs::set_permissions(&self.tmp_path, fs::Permissions::from_mode(0o400));
            if let Err(err) = fs::rename(&self.tmp_path, &sha256_path)
                && fs::symlink_metadata(&sha256_path).is_err()
            {
                return Err(ProxyError::Storage {
                    message: format!(
                        "rename {} -> {}: {err}",
                        self.tmp_path.display(),
                        sha256_path.display()
                    ),
                });
            }

            // Hardlink secondary algorithm aliases to the same immutable inode.
            for alias in [&sha512_path, &blake3_path] {
                if fs::symlink_metadata(alias).is_err() {
                    let _ = fs::hard_link(&sha256_path, alias);
                }
            }

            let sidecar = BlobMetaSidecar {
                domain: Some(domain_owned.clone()),
                size: self.written,
                sha256: s256,
                sha512: s512.clone(),
                blake3: b3.clone(),
            };
            if let Ok(meta_json) = serde_json::to_vec(&sidecar)
                && let Ok((meta_tmp, mut meta_file)) =
                    create_exclusive_staging_file(&domain_dir, ".meta")
            {
                let write_ok = meta_file.write_all(&meta_json).is_ok() && meta_file.flush().is_ok();
                drop(meta_file);
                if write_ok {
                    let _ = fs::set_permissions(&meta_tmp, fs::Permissions::from_mode(0o400));
                    if fs::rename(&meta_tmp, &meta_path).is_ok() {
                        let sha512_meta = domain_dir.join(format!("sha512-{s512}.meta"));
                        let blake3_meta = domain_dir.join(format!("blake3-{b3}.meta"));
                        if fs::symlink_metadata(&sha512_meta).is_err() {
                            let _ = fs::hard_link(&meta_path, &sha512_meta);
                        }
                        if fs::symlink_metadata(&blake3_meta).is_err() {
                            let _ = fs::hard_link(&meta_path, &blake3_meta);
                        }
                    } else {
                        let _ = fs::remove_file(&meta_tmp);
                    }
                } else {
                    let _ = fs::remove_file(&meta_tmp);
                }
            }

            let tracked_paths = tracked_blob_paths(&domain_dir, sha256, sha512, blake3);
            let blob = FetchBlobRef {
                domain: domain_owned,
                size: self.written,
                sha256,
                sha512,
                blake3,
                path: Some(sha256_path),
                inline_bytes: None,
            };

            let evicted = self.store.index.lock().await.insert(
                blob.clone(),
                tracked_paths,
                self.store.max_total_bytes,
            );
            for old in evicted {
                let _ = fs::remove_file(old);
            }
            self.release_charge();

            Ok(blob)
        })
    }

    fn abort<'a>(mut self: Box<Self>) -> BoxFuture<'a, Result<(), ProxyError>> {
        Box::pin(async move {
            self.file.take();
            let _ = fs::remove_file(&self.tmp_path);
            self.release_charge();
            Ok(())
        })
    }
}

impl FetchBlobStore for DiskFetchBlobStore {
    fn get_verified<'a>(
        &'a self,
        domain: &'a str,
        expected: &'a FetchDigest,
    ) -> BoxFuture<'a, Result<Option<FetchBlobRef>, ProxyError>> {
        let domain_owned = domain.to_string();
        let expected_owned = expected.clone();
        Box::pin(async move {
            let guard = self.index.lock().await;
            if let Some(hit) = guard.get(&domain_owned, &expected_owned)
                && hit.path.as_ref().is_none_or(|p| p.is_file())
            {
                return Ok(Some(hit));
            }
            drop(guard);

            // Restart-durable disk fallback across all three hash algorithms via
            // hardlink + verified `.meta` sidecar.
            if let Some((blob, paths)) = self.lookup_disk_fallback(&domain_owned, &expected_owned) {
                let evicted =
                    self.index
                        .lock()
                        .await
                        .insert(blob.clone(), paths, self.max_total_bytes);
                for old in evicted {
                    let _ = fs::remove_file(old);
                }
                return Ok(Some(blob));
            }
            Ok(None)
        })
    }

    fn begin_write<'a>(
        &'a self,
        max_bytes: u64,
    ) -> BoxFuture<'a, Result<Box<dyn FetchBlobWriter + Send>, ProxyError>> {
        Box::pin(async move {
            let staging = self.root_dir.join(".staging");
            let (tmp_path, file) = create_exclusive_staging_file(&staging, "fetch")?;
            let writer: Box<dyn FetchBlobWriter + Send> = Box::new(DiskBlobWriter {
                store: self.clone(),
                tmp_path,
                file: Some(file),
                written: 0,
                charged: 0,
                max_bytes,
            });
            Ok(writer)
        })
    }

    fn open_verified_fd<'a>(
        &'a self,
        domain: &'a str,
        expected: &'a FetchDigest,
    ) -> BoxFuture<'a, Result<Option<OpenedVerifiedBlob>, ProxyError>> {
        let domain_owned = domain.to_string();
        let expected_owned = expected.clone();
        Box::pin(async move {
            let mut guard = self.index.lock().await;
            if let Some(hit) = guard.get(&domain_owned, &expected_owned)
                && let Some(path) = &hit.path
                && let Ok(fd) = Self::open_readonly_fd(path)
            {
                return Ok(Some((hit, Some(fd))));
            }
            if let Some((blob, paths)) = self.lookup_disk_fallback(&domain_owned, &expected_owned)
                && let Some(path) = &blob.path
            {
                let fd = Self::open_readonly_fd(path)?;
                let evicted = guard.insert(blob.clone(), paths, self.max_total_bytes);
                drop(guard);
                for old in evicted {
                    let _ = fs::remove_file(old);
                }
                return Ok(Some((blob, Some(fd))));
            }
            Ok(None)
        })
    }
}

/// Deterministic, bounded, domain-partitioned in-memory [`FetchBlobStore`] for
/// unit and integration tests.
#[derive(Debug, Clone)]
pub struct MemoryFetchBlobStore {
    max_total_bytes: u64,
    index: Arc<Mutex<CacheIndex>>,
}

impl Default for MemoryFetchBlobStore {
    fn default() -> Self {
        Self::new(64 * 1024 * 1024)
    }
}

impl MemoryFetchBlobStore {
    /// Creates an empty in-memory store with bounded `max_total_bytes` budget.
    #[must_use]
    pub fn new(max_total_bytes: u64) -> Self {
        Self {
            max_total_bytes,
            index: Arc::new(Mutex::new(CacheIndex::default())),
        }
    }

    /// Pre-populates a verified blob directly inside `domain`.
    pub async fn seed_verified(&self, domain: impl Into<String>, payload: Bytes) -> FetchBlobRef {
        use sha2::{Digest as _, Sha256, Sha512};

        let sha256: [u8; 32] = Sha256::digest(&payload).into();
        let sha512: [u8; 64] = Sha512::digest(&payload).into();
        let blake3: [u8; 32] = *blake3::hash(&payload).as_bytes();
        let blob = FetchBlobRef {
            domain: domain.into(),
            size: payload.len() as u64,
            sha256,
            sha512,
            blake3,
            path: None,
            inline_bytes: Some(payload),
        };
        let _ = self
            .index
            .lock()
            .await
            .insert(blob.clone(), Vec::new(), self.max_total_bytes);
        blob
    }

    /// Returns the number of distinct domain-scoped blobs cached.
    pub async fn len(&self) -> usize {
        self.index.lock().await.order.len()
    }

    /// Returns `true` when the store holds no blobs.
    pub async fn is_empty(&self) -> bool {
        self.len().await == 0
    }
}

struct MemoryBlobWriter {
    store: MemoryFetchBlobStore,
    buf: Vec<u8>,
    max_bytes: u64,
}

impl FetchBlobWriter for MemoryBlobWriter {
    fn write_chunk<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), ProxyError>> {
        Box::pin(async move {
            let next_len = (self.buf.len() as u64).saturating_add(chunk.len() as u64);
            if next_len > self.max_bytes {
                return Err(ProxyError::SizeLimitExceeded {
                    max_bytes: self.max_bytes,
                });
            }
            self.buf.extend_from_slice(chunk);
            Ok(())
        })
    }

    fn commit<'a>(
        self: Box<Self>,
        domain: &'a str,
        sha256: [u8; 32],
        sha512: [u8; 64],
        blake3: [u8; 32],
    ) -> BoxFuture<'a, Result<FetchBlobRef, ProxyError>> {
        let domain_owned = domain.to_string();
        Box::pin(async move {
            let bytes = Bytes::from(self.buf);
            let blob = FetchBlobRef {
                domain: domain_owned,
                size: bytes.len() as u64,
                sha256,
                sha512,
                blake3,
                path: None,
                inline_bytes: Some(bytes),
            };
            let _ = self.store.index.lock().await.insert(
                blob.clone(),
                Vec::new(),
                self.store.max_total_bytes,
            );
            Ok(blob)
        })
    }

    fn abort<'a>(self: Box<Self>) -> BoxFuture<'a, Result<(), ProxyError>> {
        Box::pin(async move { Ok(()) })
    }
}

impl FetchBlobStore for MemoryFetchBlobStore {
    fn get_verified<'a>(
        &'a self,
        domain: &'a str,
        expected: &'a FetchDigest,
    ) -> BoxFuture<'a, Result<Option<FetchBlobRef>, ProxyError>> {
        let domain_owned = domain.to_string();
        let expected_owned = expected.clone();
        Box::pin(async move { Ok(self.index.lock().await.get(&domain_owned, &expected_owned)) })
    }

    fn begin_write<'a>(
        &'a self,
        max_bytes: u64,
    ) -> BoxFuture<'a, Result<Box<dyn FetchBlobWriter + Send>, ProxyError>> {
        Box::pin(async move {
            let writer: Box<dyn FetchBlobWriter + Send> = Box::new(MemoryBlobWriter {
                store: self.clone(),
                buf: Vec::new(),
                max_bytes,
            });
            Ok(writer)
        })
    }
}
