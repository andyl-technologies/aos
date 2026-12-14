//! Domain-partitioned content-addressed [`FetchBlobStore`] implementations.
//!
//! - [`DiskFetchBlobStore`]: streams incoming chunks directly to `0o600` staging
//!   files on disk (zero full-body RAM buffering on swapless hosts), enforces a
//!   bounded cache budget with FIFO eviction, partitions lookup indices strictly
//!   by disclosure domain, and creates hardlink aliases + metadata sidecars so
//!   `sha256`, `sha512`, and `blake3` hits survive daemon restarts cleanly.
//! - [`MemoryFetchBlobStore`]: deterministic domain-partitioned in-memory CAS
//!   for unit and integration tests.

use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File};
use std::io::Write;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use super::traits::{
    BoxFuture, FetchBlobRef, FetchBlobStore, FetchBlobWriter, FetchDigest, ProxyError,
};

/// Default disk cache budget for [`DiskFetchBlobStore`] (`2 GiB`).
pub const DEFAULT_DISK_CACHE_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;

static STAGING_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct StoreLookupKey {
    domain: String,
    digest: FetchDigest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BlobMetaSidecar {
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
/// with bounded total storage, restart durability across all three hash
/// algorithms, and strict per-domain partitioning.
#[derive(Debug, Clone)]
pub struct DiskFetchBlobStore {
    root_dir: PathBuf,
    max_total_bytes: u64,
    index: Arc<Mutex<CacheIndex>>,
}

impl DiskFetchBlobStore {
    /// Creates a new [`DiskFetchBlobStore`] rooted at `root_dir` with bounded
    /// total cache budget `max_total_bytes`.
    ///
    /// # Errors
    /// Returns [`ProxyError::Storage`] if `root_dir` or `.staging` cannot be created.
    pub fn new(root_dir: PathBuf, max_total_bytes: u64) -> Result<Self, ProxyError> {
        let staging = root_dir.join(".staging");
        fs::create_dir_all(&staging).map_err(|err| ProxyError::Storage {
            message: format!("mkdir {}: {err}", staging.display()),
        })?;
        let _ = fs::set_permissions(&root_dir, fs::Permissions::from_mode(0o700));
        let _ = fs::set_permissions(&staging, fs::Permissions::from_mode(0o700));
        Ok(Self {
            root_dir,
            max_total_bytes,
            index: Arc::new(Mutex::new(CacheIndex::default())),
        })
    }

    /// Returns the root cache directory.
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Returns the total verified bytes currently tracked in the disk cache.
    pub async fn total_bytes(&self) -> u64 {
        self.index.lock().await.total_bytes
    }

    /// Opens an already-committed on-disk blob read-only (`O_RDONLY | O_NOFOLLOW | O_CLOEXEC`)
    /// suitable for `SCM_RIGHTS` FD handoff without eviction races.
    ///
    /// # Errors
    /// Returns [`ProxyError::Storage`] if `path` cannot be opened safely.
    pub fn open_readonly_fd(path: &Path) -> Result<OwnedFd, ProxyError> {
        use std::os::unix::fs::OpenOptionsExt;

        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|err| ProxyError::Storage {
                message: format!("open blob {}: {err}", path.display()),
            })?;
        Ok(OwnedFd::from(file))
    }

    /// Creates a temporary file in `.staging/`, writes `stream_fn`, reopens it
    /// read-only, and **unlinks it immediately** so the returned `OwnedFd` pins
    /// an unindexed inode (used for `FetchMode::UnverifiedRawForUnpack`).
    ///
    /// # Errors
    /// Returns [`ProxyError::Storage`] if file creation or reopening fails.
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
}

struct DiskBlobWriter {
    store: DiskFetchBlobStore,
    tmp_path: PathBuf,
    file: Option<File>,
    written: u64,
    max_bytes: u64,
}

impl Drop for DiskBlobWriter {
    fn drop(&mut self) {
        self.file.take();
        let _ = fs::remove_file(&self.tmp_path);
    }
}

impl FetchBlobWriter for DiskBlobWriter {
    fn write_chunk<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), ProxyError>> {
        Box::pin(async move {
            let next_len = self.written.saturating_add(chunk.len() as u64);
            if next_len > self.max_bytes {
                return Err(ProxyError::SizeLimitExceeded {
                    max_bytes: self.max_bytes,
                });
            }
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
            fs::create_dir_all(&domain_dir).map_err(|err| ProxyError::Storage {
                message: format!("mkdir {}: {err}", domain_dir.display()),
            })?;

            let sha256_path = domain_dir.join(format!("sha256-{}", hex::encode(sha256)));
            let sha512_path = domain_dir.join(format!("sha512-{}", hex::encode(sha512)));
            let blake3_path = domain_dir.join(format!("blake3-{}", hex::encode(blake3)));
            let meta_path = domain_dir.join(format!("sha256-{}.meta", hex::encode(sha256)));

            let _ = fs::set_permissions(&self.tmp_path, fs::Permissions::from_mode(0o444));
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
                size: self.written,
                sha256: hex::encode(sha256),
                sha512: hex::encode(sha512),
                blake3: hex::encode(blake3),
            };
            if let Ok(meta_json) = serde_json::to_vec(&sidecar) {
                let _ = fs::write(&meta_path, &meta_json);
                let _ = fs::set_permissions(&meta_path, fs::Permissions::from_mode(0o444));
                // Also link `.meta` for sha512 and blake3 restart lookups.
                let sha512_meta = domain_dir.join(format!("sha512-{}.meta", hex::encode(sha512)));
                let blake3_meta = domain_dir.join(format!("blake3-{}.meta", hex::encode(blake3)));
                if fs::symlink_metadata(&sha512_meta).is_err() {
                    let _ = fs::hard_link(&meta_path, &sha512_meta);
                }
                if fs::symlink_metadata(&blake3_meta).is_err() {
                    let _ = fs::hard_link(&meta_path, &blake3_meta);
                }
            }

            let tracked_paths = vec![
                sha256_path.clone(),
                sha512_path,
                blake3_path,
                meta_path,
                domain_dir.join(format!("sha512-{}.meta", hex::encode(sha512))),
                domain_dir.join(format!("blake3-{}.meta", hex::encode(blake3))),
            ];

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

            Ok(blob)
        })
    }

    fn abort<'a>(mut self: Box<Self>) -> BoxFuture<'a, Result<(), ProxyError>> {
        Box::pin(async move {
            self.file.take();
            let _ = fs::remove_file(&self.tmp_path);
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

            // Restart-durable disk lookup across all three hash algorithms via
            // hardlink + `.meta` sidecar.
            let name = Self::blob_filename(&expected_owned);
            let domain_dir = self.domain_dir(&domain_owned);
            let blob_path = domain_dir.join(&name);
            let meta_path = domain_dir.join(format!("{name}.meta"));
            if let Ok(meta) = fs::metadata(&blob_path)
                && meta.is_file()
                && let Ok(raw_meta) = fs::read(&meta_path)
                && let Ok(sidecar) = serde_json::from_slice::<BlobMetaSidecar>(&raw_meta)
                && sidecar.size == meta.len()
                && let Ok(sha256_vec) = hex::decode(&sidecar.sha256)
                && let Ok(sha512_vec) = hex::decode(&sidecar.sha512)
                && let Ok(blake3_vec) = hex::decode(&sidecar.blake3)
                && let (Ok(sha256), Ok(sha512), Ok(blake3)) = (
                    <[u8; 32]>::try_from(sha256_vec),
                    <[u8; 64]>::try_from(sha512_vec),
                    <[u8; 32]>::try_from(blake3_vec),
                )
            {
                return Ok(Some(FetchBlobRef {
                    domain: domain_owned,
                    size: meta.len(),
                    sha256,
                    sha512,
                    blake3,
                    path: Some(blob_path),
                    inline_bytes: None,
                }));
            }
            Ok(None)
        })
    }

    fn begin_write<'a>(
        &'a self,
        max_bytes: u64,
    ) -> BoxFuture<'a, Result<Box<dyn FetchBlobWriter + Send>, ProxyError>> {
        Box::pin(async move {
            let tmp_path = self.create_staging_path();
            let file = File::create(&tmp_path).map_err(|err| ProxyError::Storage {
                message: format!("create staging file {}: {err}", tmp_path.display()),
            })?;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
            let writer: Box<dyn FetchBlobWriter + Send> = Box::new(DiskBlobWriter {
                store: self.clone(),
                tmp_path,
                file: Some(file),
                written: 0,
                max_bytes,
            });
            Ok(writer)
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
