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
//! - `has` and all ref reads/writes bypass cache tiers completely (home-only).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use rustix::fs::{AtFlags, CWD, Mode, OFlags, fsync, mkdirat, openat, renameat, unlinkat};
use rustix::io::Errno;
use terrane_core::base::{Digest, Kind};
use terrane_core::ident::{hex_encode, object_id};
use terrane_core::refs::{RefName, RefRecord};
use terrane_store::terrane_format::domain::Domain;
use terrane_store::terrane_format::keys::{NONCE_BYTES, StoreKey};
use terrane_store::terrane_format::ref_record::{decode_ref_record, encode_ref_record};
use terrane_store::terrane_pack::verify::decode_and_verify_body;
use terrane_store::terrane_pack::{
    HardenedZstdCodec, PackBody, PackBuilder, PackCodec, PackIndex, PackVerifier, ZstdCodec,
    decode_index, encode_index, extract, index_of,
};
use terrane_store::{
    CreateOutcome, NonceSource, ObjectStore, OsNonceSource, StoreError, SwapOutcome, TypedStore,
};

use crate::error::TierError;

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
/// `has` and all ref operations are home-only and never touch cache tiers.
#[async_trait]
pub trait HomeStore: Send + Sync {
    /// Fetches object bytes from the home store.
    async fn get_blob(&self, id: &Digest) -> Result<Option<Bytes>, TierError>;

    /// Persists object bytes into the home store.
    async fn put_blob(&self, id: &Digest, bytes: Bytes) -> Result<(), TierError>;

    /// Queries home-store resolvability (`has`), bypassing all cache tiers.
    async fn has(&self, ids: &[Digest]) -> Result<Vec<bool>, TierError>;

    /// Reads a ref record directly from the home store.
    async fn get_ref(&self, name: &RefName) -> Result<Option<(RefRecord, String)>, TierError>;

    /// Creates a new ref record directly at the home store.
    async fn create_ref(
        &self,
        name: &RefName,
        record: &RefRecord,
    ) -> Result<CreateOutcome, TierError>;

    /// Compare-and-swaps an existing ref record directly at the home store.
    async fn swap_ref(
        &self,
        name: &RefName,
        expected_etag: &str,
        record: &RefRecord,
    ) -> Result<SwapOutcome, TierError>;
}

/// In-memory [`BlobTier`] for testing and embedded caches.
#[derive(Debug, Clone)]
pub struct MemoryBlobTier {
    readable: bool,
    writable: bool,
    blobs: Arc<Mutex<BTreeMap<Digest, Bytes>>>,
}

impl MemoryBlobTier {
    /// Creates an empty in-memory cache tier with explicit `readable`/`writable` flags.
    #[must_use]
    pub fn new(readable: bool, writable: bool) -> Self {
        Self {
            readable,
            writable,
            blobs: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// Inserts raw bytes directly into the tier (even if read-only, simulating
    /// external population or corruption in tests).
    pub fn seed(&self, id: Digest, bytes: Bytes) {
        if let Ok(mut guard) = self.blobs.lock() {
            guard.insert(id, bytes);
        }
    }

    /// Returns a snapshot of the raw bytes currently stored under `id`.
    #[must_use]
    pub fn inspect(&self, id: &Digest) -> Option<Bytes> {
        self.blobs
            .lock()
            .ok()
            .and_then(|guard| guard.get(id).cloned())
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
        if let Ok(mut guard) = self.blobs.lock() {
            guard.insert(*id, bytes);
        }
        Ok(())
    }
}

/// Directory-backed [`BlobTier`] using atomic temp-file + `fsync` + `rename`
/// overwrites so corrupted entries in writable cache directories are repaired
/// cleanly without partial reads.
#[derive(Clone)]
pub struct FsBlobTier {
    root: PathBuf,
    readable: bool,
    writable: bool,
    nonces: Arc<dyn NonceSource>,
}

impl std::fmt::Debug for FsBlobTier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FsBlobTier")
            .field("root", &self.root)
            .field("readable", &self.readable)
            .field("writable", &self.writable)
            .finish()
    }
}

impl FsBlobTier {
    /// Opens a directory-backed blob tier. Creates directories only when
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
        let root = root.into();
        if writable {
            fs::create_dir_all(root.join("blobs"))?;
            fs::create_dir_all(root.join("tmp"))?;
        }
        Ok(Self {
            root,
            readable,
            writable,
            nonces: Arc::new(OsNonceSource::new()),
        })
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

            let mut file = File::from(blob_fd);
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            Ok(Some(Bytes::from(bytes)))
        })
        .await
        .map_err(|err| TierError::Io(std::io::Error::other(err.to_string())))?
    }

    async fn put_blob(&self, id: &Digest, bytes: Bytes) -> Result<(), TierError> {
        if !self.writable {
            return Err(TierError::ReadOnlyTier);
        }
        let blobs_dir = self.root.join("blobs");
        let tmp_dir = self.root.join("tmp");
        let hex = hex_encode(id.as_bytes());
        let fan = hex[..2].to_owned();
        let nonces = Arc::clone(&self.nonces);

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
            Ok(())
        })
        .await
        .map_err(|err| TierError::Io(std::io::Error::other(err.to_string())))?
    }
}

/// Production [`HomeStore`] adapter over a pack-backed [`TypedStore`].
///
/// Resolves objects from complete `.pack` + `.idx` pairs in `domain` (falling
/// back to [`Domain::Public`] when reading from a `private/<name>` domain),
/// verifies every fetched pack via [`PackVerifier`], writes new objects as
/// verified single-object packs in strict `putPack -> putIndex` order, and
/// excludes tombstoned packs from `has` resolvability queries.
#[derive(Clone)]
pub struct PackHomeStore<B, C = HardenedZstdCodec> {
    store: Arc<TypedStore<B>>,
    domain: Domain,
    nonces: Arc<dyn NonceSource>,
    codec: C,
}

impl<B, C> std::fmt::Debug for PackHomeStore<B, C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PackHomeStore")
            .field("domain", &self.domain)
            .finish()
    }
}

impl<B: ObjectStore> PackHomeStore<B, HardenedZstdCodec> {
    /// Creates a production [`PackHomeStore`] using [`HardenedZstdCodec`].
    #[must_use]
    pub fn new(store: Arc<TypedStore<B>>, domain: Domain, nonces: Arc<dyn NonceSource>) -> Self {
        Self::with_codec(store, domain, nonces, HardenedZstdCodec::default())
    }
}

impl<B: ObjectStore, C: ZstdCodec + Send + Sync> PackHomeStore<B, C> {
    /// Creates a [`PackHomeStore`] with an explicit [`ZstdCodec`] implementation.
    #[must_use]
    pub fn with_codec(
        store: Arc<TypedStore<B>>,
        domain: Domain,
        nonces: Arc<dyn NonceSource>,
        codec: C,
    ) -> Self {
        Self {
            store,
            domain,
            nonces,
            codec,
        }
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

    fn search_domains(&self) -> Vec<Domain> {
        if self.domain == Domain::Public {
            vec![Domain::Public]
        } else {
            vec![self.domain.clone(), Domain::Public]
        }
    }

    async fn list_complete_packs(
        &self,
        domain: &Domain,
        exclude_tombstoned: bool,
    ) -> Result<Vec<(Digest, [u8; NONCE_BYTES])>, TierError> {
        let rendered = domain.render().map_err(StoreError::from)?;
        let entries = self
            .store
            .list_prefix(&format!("{rendered}/packs/"))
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

        let tombstoned: BTreeSet<(Digest, [u8; NONCE_BYTES])> = if exclude_tombstoned {
            let trash_entries = self
                .store
                .list_prefix(&format!("gc/trash/{rendered}/"))
                .await?;
            trash_entries
                .into_iter()
                .filter_map(|e| match StoreKey::parse(&e.key) {
                    Ok(StoreKey::Tombstone { id, nonce, .. }) => Some((id, nonce)),
                    _ => None,
                })
                .collect()
        } else {
            BTreeSet::new()
        };

        Ok(indexes
            .into_iter()
            .filter(|pair| packs.contains(pair) && !tombstoned.contains(pair))
            .collect())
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
        let Some(got) = self.store.get(&idx_key).await? else {
            return Ok(None);
        };
        match decode_index(&got.value) {
            Ok(index) => Ok(Some(index)),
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
}

fn infer_storable_kind(id: &Digest, bytes: &[u8]) -> Option<Kind> {
    [Kind::Chunk, Kind::Manifest, Kind::Node, Kind::Commit]
        .into_iter()
        .find(|&kind| object_id(kind, bytes) == *id)
}

#[async_trait]
impl<B: ObjectStore, C: ZstdCodec + Send + Sync> HomeStore for PackHomeStore<B, C> {
    async fn get_blob(&self, id: &Digest) -> Result<Option<Bytes>, TierError> {
        for domain in self.search_domains() {
            let candidates = self.list_complete_packs(&domain, false).await?;
            for (pack_id, nonce) in candidates {
                let Some(index) = self.load_pack_index(&domain, pack_id, nonce).await? else {
                    continue;
                };
                let Some(row) = index.rows.iter().find(|r| r.id == *id) else {
                    continue;
                };
                let pack_key = StoreKey::Pack {
                    domain: domain.clone(),
                    id: pack_id,
                    nonce,
                };
                let Some(pack_got) = self.store.get(&pack_key).await? else {
                    continue;
                };
                if let Err(err) = PackVerifier::verify(pack_id, &pack_got.value, &self.codec) {
                    tracing::warn!(
                        domain = ?domain,
                        %pack_id,
                        object_id = %id,
                        error = %err,
                        "pack failed PackVerifier during get_blob; skipping"
                    );
                    continue;
                }
                let Some(body) = extract(&pack_got.value, row.offset, row.length) else {
                    continue;
                };
                if body.kind != row.kind || body.id != *id {
                    continue;
                }
                if let Ok(decoded) = decode_and_verify_body(&body, &self.codec) {
                    return Ok(Some(Bytes::from(decoded)));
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

        let mut builder = PackBuilder::new();
        builder
            .add(PackBody {
                kind,
                id: *id,
                codec: PackCodec::Raw,
                stored: bytes.to_vec(),
            })
            .map_err(|err| TierError::HomeUnavailable {
                message: format!("failed to add object {id} to pack: {err}"),
            })?;
        let pack_bytes = builder.close().map_err(|err| TierError::HomeUnavailable {
            message: format!("failed to close pack for {id}: {err}"),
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
        let _ = self
            .store
            .create(&idx_key, Bytes::from(index_bytes))
            .await?;

        Ok(())
    }

    async fn has(&self, ids: &[Digest]) -> Result<Vec<bool>, TierError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let wanted: BTreeSet<Digest> = ids.iter().copied().collect();
        let mut present: BTreeSet<Digest> = BTreeSet::new();

        for domain in self.search_domains() {
            let candidates = self.list_complete_packs(&domain, true).await?;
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

    async fn get_ref(&self, name: &RefName) -> Result<Option<(RefRecord, String)>, TierError> {
        let key = StoreKey::Ref {
            domain: self.domain.clone(),
            name: name.clone(),
        };
        let Some(got) = self.store.get(&key).await? else {
            return Ok(None);
        };
        let record = decode_ref_record(&got.value).map_err(StoreError::from)?;
        Ok(Some((record, got.etag)))
    }

    async fn create_ref(
        &self,
        name: &RefName,
        record: &RefRecord,
    ) -> Result<CreateOutcome, TierError> {
        let key = StoreKey::Ref {
            domain: self.domain.clone(),
            name: name.clone(),
        };
        let encoded = encode_ref_record(record).map_err(StoreError::from)?;
        Ok(self.store.create(&key, Bytes::from(encoded)).await?)
    }

    async fn swap_ref(
        &self,
        name: &RefName,
        expected_etag: &str,
        record: &RefRecord,
    ) -> Result<SwapOutcome, TierError> {
        let key = StoreKey::Ref {
            domain: self.domain.clone(),
            name: name.clone(),
        };
        let encoded = encode_ref_record(record).map_err(StoreError::from)?;
        Ok(self
            .store
            .swap(&key, expected_etag, Bytes::from(encoded))
            .await?)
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

    /// Reads a ref record directly from the home store, bypassing all cache tiers.
    ///
    /// # Errors
    ///
    /// Returns [`TierError`] if the home store fails.
    pub async fn get_ref(&self, name: &RefName) -> Result<Option<(RefRecord, String)>, TierError> {
        self.home.get_ref(name).await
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

    /// Creates a ref strictly at the home store (bypassing all cache tiers).
    ///
    /// # Errors
    ///
    /// Returns [`TierError`] if the home store fails.
    pub async fn create_ref(
        &self,
        name: &RefName,
        record: &RefRecord,
    ) -> Result<CreateOutcome, TierError> {
        self.home.create_ref(name, record).await
    }

    /// Compare-and-swaps a ref strictly at the home store (bypassing all cache tiers).
    ///
    /// # Errors
    ///
    /// Returns [`TierError`] if the home store fails.
    pub async fn swap_ref(
        &self,
        name: &RefName,
        expected_etag: &str,
        record: &RefRecord,
    ) -> Result<SwapOutcome, TierError> {
        self.home.swap_ref(name, expected_etag, record).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use terrane_core::refs::RefTarget;

    use super::*;

    struct MockHome {
        blobs: Mutex<BTreeMap<Digest, Bytes>>,
        refs: Mutex<BTreeMap<RefName, (RefRecord, u64)>>,
        accept_writes: AtomicBool,
    }

    impl MockHome {
        fn new(accept_writes: bool) -> Self {
            Self {
                blobs: Mutex::new(BTreeMap::new()),
                refs: Mutex::new(BTreeMap::new()),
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

        async fn get_ref(&self, name: &RefName) -> Result<Option<(RefRecord, String)>, TierError> {
            Ok(self
                .refs
                .lock()
                .ok()
                .and_then(|m| m.get(name).map(|(r, tag)| (r.clone(), tag.to_string()))))
        }

        async fn create_ref(
            &self,
            name: &RefName,
            record: &RefRecord,
        ) -> Result<CreateOutcome, TierError> {
            let mut guard = self.refs.lock().map_err(|_| TierError::HomeUnavailable {
                message: "lock poisoned".to_owned(),
            })?;
            if guard.contains_key(name) {
                return Ok(CreateOutcome::Taken);
            }
            guard.insert(name.clone(), (record.clone(), 1));
            Ok(CreateOutcome::Created {
                etag: "1".to_owned(),
                store_now: 100,
            })
        }

        async fn swap_ref(
            &self,
            name: &RefName,
            expected_etag: &str,
            record: &RefRecord,
        ) -> Result<SwapOutcome, TierError> {
            let mut guard = self.refs.lock().map_err(|_| TierError::HomeUnavailable {
                message: "lock poisoned".to_owned(),
            })?;
            let Some((_, cur_tag)) = guard.get(name) else {
                return Ok(SwapOutcome::Mismatch);
            };
            if cur_tag.to_string() != expected_etag {
                return Ok(SwapOutcome::Mismatch);
            }
            let next_tag = cur_tag + 1;
            guard.insert(name.clone(), (record.clone(), next_tag));
            Ok(SwapOutcome::Swapped {
                etag: next_tag.to_string(),
                store_now: 101,
            })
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

        // Enable home writes -> write succeeds and refs work home-only.
        home.accept_writes.store(true, Ordering::SeqCst);
        let Ok(written_id) = writer.put(Kind::Chunk, data.clone()).await else {
            panic!("write");
        };
        assert_eq!(written_id, id);

        let Ok(ref_name) = RefName::parse("heads/main") else {
            panic!("ref");
        };
        let rec = RefRecord {
            target: RefTarget::Commit(id),
            seq: 1,
            epoch: 0,
            retired: Vec::new(),
        };
        assert!(matches!(
            writer.create_ref(&ref_name, &rec).await,
            Ok(CreateOutcome::Created { .. })
        ));
        let Ok(Some((loaded, _))) = reader.get_ref(&ref_name).await else {
            panic!("get_ref");
        };
        assert_eq!(loaded, rec);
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

        // Ref operations work directly against PackHomeStore.
        let Ok(ref_name) = RefName::parse("heads/main") else {
            panic!("ref");
        };
        let rec1 = RefRecord {
            target: RefTarget::Commit(chunk_id),
            seq: 1,
            epoch: 0,
            retired: Vec::new(),
        };
        let Ok(CreateOutcome::Created { etag, .. }) =
            public_home.create_ref(&ref_name, &rec1).await
        else {
            panic!("create_ref");
        };
        let rec2 = RefRecord {
            target: RefTarget::Commit(chunk_id),
            seq: 2,
            epoch: 0,
            retired: Vec::new(),
        };
        assert!(matches!(
            public_home.swap_ref(&ref_name, &etag, &rec2).await,
            Ok(SwapOutcome::Swapped { .. })
        ));
        assert_eq!(
            public_home
                .get_ref(&ref_name)
                .await
                .ok()
                .flatten()
                .map(|(r, _)| r),
            Some(rec2)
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
}
