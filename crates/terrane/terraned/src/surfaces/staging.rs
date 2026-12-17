//! Multi-step upload staging for Nix, REAPI ByteStream, OCI, and GitHub Actions
//! protocol surfaces.
//!
//! Keeps unfinished multi-step upload sessions separate from [`crate::service::TerranedState`]
//! behind a dedicated async mutex so read routes never contend with upload
//! staging, and optionally persists session metadata and payload bytes under
//! `[gateway].stagingDir` so chunked uploads avoid buffering large bodies in RAM
//! and survive daemon restarts or shared-staging multi-replica routing.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use terrane_core::base::Digest;
use terrane_core::ident::{blake3_hash, hex_encode};
use terrane_surfaces::nix::{self as nix_surface, StagedInfo};

use super::SurfaceId;

/// Maximum number of active Actions download tokens retained in memory.
pub(super) const MAX_ACTIONS_DOWNLOADS: usize = 4096;

/// Payload storage backing one staged upload buffer (bounded RAM in unit tests
/// or temp-file-backed under `[gateway].stagingDir` in production).
#[derive(Debug, Clone)]
pub enum StagedPayload {
    /// In-memory byte buffer (used when no `staging_dir` is configured).
    Memory(Vec<u8>),
    /// File-backed byte buffer on disk under `staging_dir`.
    File {
        /// Path to the staged binary payload file.
        path: PathBuf,
        /// Current byte length of the staged payload.
        len: usize,
    },
}

impl StagedPayload {
    /// Returns the byte length of the staged payload.
    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::Memory(buf) => buf.len(),
            Self::File { len, .. } => *len,
        }
    }

    /// Returns whether the staged payload is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Reads the staged payload bytes.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if reading a file-backed staged payload fails.
    pub fn read_all(&self) -> std::io::Result<Vec<u8>> {
        match self {
            Self::Memory(buf) => Ok(buf.clone()),
            Self::File { path, .. } => fs::read(path),
        }
    }

    /// Appends `chunk` to this staged payload.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if writing to a file-backed staged payload fails.
    pub fn append(&mut self, chunk: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Memory(buf) => {
                buf.extend_from_slice(chunk);
                Ok(())
            }
            Self::File { path, len } => {
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut file = OpenOptions::new().create(true).append(true).open(path)?;
                file.write_all(chunk)?;
                *len = len.saturating_add(chunk.len());
                Ok(())
            }
        }
    }

    /// Replaces the payload contents with `bytes`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if writing a file-backed staged payload fails.
    pub fn overwrite(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Memory(buf) => {
                buf.clear();
                buf.extend_from_slice(bytes);
                Ok(())
            }
            Self::File { path, len } => {
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(path, bytes)?;
                *len = bytes.len();
                Ok(())
            }
        }
    }

    /// Deletes any backing disk file for this staged payload (best-effort).
    pub fn cleanup_disk(&self) {
        if let Self::File { path, .. } = self {
            let _ = fs::remove_file(path);
        }
    }

    /// Streams all bytes from `src_path` onto the end of this payload without
    /// buffering the entire file in RAM, promoting in-memory staging to a
    /// disk-backed file when `fallback_path` is provided and the resulting
    /// size exceeds 1 MiB.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if reading `src_path` or writing to the destination
    /// fails.
    pub fn append_from_file(
        &mut self,
        src_path: &Path,
        fallback_path: Option<PathBuf>,
    ) -> std::io::Result<u64> {
        let src_len = fs::metadata(src_path)?.len();
        if let Self::Memory(buf) = self
            && buf
                .len()
                .saturating_add(usize::try_from(src_len).unwrap_or(usize::MAX))
                > 1024 * 1024
            && let Some(path) = fallback_path
        {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&path, &buf)?;
            let existing = buf.len();
            *self = Self::File {
                path,
                len: existing,
            };
        }
        match self {
            Self::Memory(buf) => {
                let mut src = fs::File::open(src_path)?;
                let mut scratch = [0u8; 64 * 1024];
                let mut copied = 0u64;
                loop {
                    let n = std::io::Read::read(&mut src, &mut scratch)?;
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&scratch[..n]);
                    copied = copied.saturating_add(n as u64);
                }
                Ok(copied)
            }
            Self::File { path, len } => {
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut src = fs::File::open(src_path)?;
                let mut dst = OpenOptions::new().create(true).append(true).open(path)?;
                let copied = std::io::copy(&mut src, &mut dst)?;
                *len = len.saturating_add(usize::try_from(copied).unwrap_or(usize::MAX));
                Ok(copied)
            }
        }
    }

    /// Replaces this payload by streaming bytes from `src_path` without
    /// buffering the entire file in RAM.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if reading `src_path` or writing the destination fails.
    pub fn overwrite_from_file(
        &mut self,
        src_path: &Path,
        fallback_path: Option<PathBuf>,
    ) -> std::io::Result<u64> {
        let src_len = fs::metadata(src_path)?.len();
        if matches!(self, Self::Memory(_))
            && src_len > 1024 * 1024
            && let Some(path) = fallback_path
        {
            *self = Self::File { path, len: 0 };
        }
        match self {
            Self::Memory(buf) => {
                buf.clear();
                let mut src = fs::File::open(src_path)?;
                let mut scratch = [0u8; 64 * 1024];
                let mut copied = 0u64;
                loop {
                    let n = std::io::Read::read(&mut src, &mut scratch)?;
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&scratch[..n]);
                    copied = copied.saturating_add(n as u64);
                }
                Ok(copied)
            }
            Self::File { path, len } => {
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut src = fs::File::open(src_path)?;
                let mut dst = fs::File::create(path)?;
                let copied = std::io::copy(&mut src, &mut dst)?;
                *len = usize::try_from(copied).unwrap_or(usize::MAX);
                Ok(copied)
            }
        }
    }

    /// Opens an [`tokio::io::AsyncRead`] stream over this staged payload without
    /// loading a disk-backed file into RAM.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if opening a disk-backed payload fails.
    pub async fn open_async_reader(
        &self,
    ) -> std::io::Result<Box<dyn tokio::io::AsyncRead + Unpin + Send>> {
        match self {
            Self::Memory(buf) => Ok(Box::new(std::io::Cursor::new(buf.clone()))),
            Self::File { path, .. } => {
                let file = tokio::fs::File::open(path).await?;
                Ok(Box::new(file))
            }
        }
    }
}

/// Staged Nix NAR archive awaiting its companion `.narinfo`.
#[derive(Debug, Clone)]
pub struct StagedNixNar {
    /// 52-character Nix base32 SHA-256 `NarHash`.
    pub nar_hash: Vec<u8>,
    /// Staged uncompressed NAR bytes.
    pub payload: StagedPayload,
    /// Staging timestamp in Unix seconds.
    pub staged_at: u64,
    /// Uploader token identity.
    pub writer_token_id: Digest,
}

/// Active REAPI v2 ByteStream upload session.
#[derive(Debug, Clone)]
pub struct ReapiUploadSession {
    /// Accumulated uploaded bytes.
    pub payload: StagedPayload,
    /// Creation timestamp in Unix seconds.
    pub created_at: u64,
}

/// Active chunked OCI blob upload session.
#[derive(Debug, Clone)]
pub struct OciUploadSession {
    /// Repository name (`library/app`).
    pub repo: String,
    /// Accumulated uploaded bytes.
    pub payload: StagedPayload,
    /// Creation timestamp in Unix seconds.
    pub created_at: u64,
}

/// Active GitHub Actions v2 block-addressed upload session.
#[derive(Debug, Clone)]
pub struct ActionsUploadSession {
    /// 64-character hex cache version.
    pub version: Vec<u8>,
    /// Original un-normalized cache key.
    pub key: Vec<u8>,
    /// Monotonic Twirp `entry_id` returned upon finalization.
    pub entry_id: u64,
    /// Authorizing writer token identifier that created this upload session.
    pub writer_token_id: Digest,
    /// Committed ordered block list from `comp=blocklist`, if received.
    pub block_list: Option<Vec<Vec<u8>>>,
    /// Insertion-order list of staged block IDs for fallback if `blocklist` is omitted.
    pub staged_order: Vec<Vec<u8>>,
    /// Per-block byte sizes tracked to enforce aggregate session size limits.
    pub block_sizes: BTreeMap<Vec<u8>, usize>,
    /// Staged block payloads keyed by raw block ID.
    pub blocks: BTreeMap<Vec<u8>, StagedPayload>,
    /// Aggregate bytes currently staged across all blocks in this session.
    pub staged_bytes: usize,
    /// Creation timestamp in Unix seconds.
    pub created_at: u64,
}

impl ActionsUploadSession {
    /// Assembles the ordered blocks in `order` into a single archive payload,
    /// enforcing unique block IDs, presence of every block, optional
    /// `expected_size`, and `max_bytes`.
    #[must_use]
    pub fn assemble_blocks(
        &self,
        order: &[Vec<u8>],
        expected_size: Option<u64>,
        max_bytes: usize,
    ) -> Option<Vec<u8>> {
        let mut seen = std::collections::BTreeSet::new();
        let mut total: usize = 0;
        for id in order {
            if !seen.insert(id.as_slice()) {
                return None;
            }
            let len = self.blocks.get(id)?.len();
            total = total.checked_add(len)?;
            if total > max_bytes {
                return None;
            }
        }
        if let Some(exp) = expected_size
            && total as u64 != exp
        {
            return None;
        }
        let mut out = Vec::with_capacity(total);
        for id in order {
            let chunk = self.blocks.get(id)?.read_all().ok()?;
            out.extend_from_slice(&chunk);
        }
        Some(out)
    }

    /// Removes any disk files associated with this upload session.
    pub fn cleanup_disk(&self) {
        for payload in self.blocks.values() {
            payload.cleanup_disk();
        }
    }
}

/// Issued GitHub Actions v2 download token entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionsDownloadEntry {
    /// 64-char hex cache version.
    pub version: Vec<u8>,
    /// Normalized lowercase cache key.
    pub norm_key: Vec<u8>,
    /// Creation timestamp in Unix seconds.
    pub created_at: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedReapiMeta {
    resource_name: String,
    created_at: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedOciMeta {
    uuid: String,
    repo: String,
    created_at: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedActionsMeta {
    token: String,
    version: Vec<u8>,
    key: Vec<u8>,
    entry_id: u64,
    writer_token_id: [u8; 32],
    block_list: Option<Vec<Vec<u8>>>,
    staged_order: Vec<Vec<u8>>,
    block_sizes: Vec<(Vec<u8>, usize)>,
    staged_bytes: usize,
    created_at: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedNixNarMeta {
    nar_hash: Vec<u8>,
    staged_at: u64,
    writer_token_id: [u8; 32],
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedNixInfo {
    text: Vec<u8>,
    staged_at: u64,
    writer_token_id: [u8; 32],
    cosigner_token_ids: Vec<[u8; 32]>,
}

fn key_filename(raw: &[u8]) -> String {
    hex_encode(&blake3_hash(raw))
}

/// Multi-step upload staging store shared across all four mounted protocol
/// surfaces, with optional disk persistence under `staging_dir`.
#[derive(Debug)]
pub struct SurfaceStaging {
    staging_dir: Option<PathBuf>,
    spill_dir: Option<tempfile::TempDir>,
    /// Bounded gateway-local staged Nix NAR archives (newest first).
    pub nix_nars: Vec<StagedNixNar>,
    /// Bounded gateway-local staged Nix narinfos (oldest first).
    pub nix_infos: Vec<StagedInfo>,
    /// Active REAPI ByteStream uploads keyed by `resource_name`.
    pub reapi_uploads: BTreeMap<String, ReapiUploadSession>,
    /// Active chunked OCI blob upload sessions keyed by session UUID.
    pub oci_uploads: BTreeMap<String, OciUploadSession>,
    /// Active Actions upload reservations keyed by unpredictable hex upload token.
    pub actions_uploads: BTreeMap<String, ActionsUploadSession>,
    /// Download tokens keyed by unpredictable hex download token.
    pub actions_downloads: BTreeMap<String, ActionsDownloadEntry>,
    /// Next monotonically increasing Actions Twirp `entry_id`.
    pub next_actions_id: u64,
}

impl Default for SurfaceStaging {
    fn default() -> Self {
        Self::new(None)
    }
}

impl SurfaceStaging {
    /// Creates a new staging store, optionally backed by `staging_dir` on disk.
    #[must_use]
    pub fn new(staging_dir: Option<PathBuf>) -> Self {
        let mut me = Self {
            staging_dir,
            spill_dir: None,
            nix_nars: Vec::new(),
            nix_infos: Vec::new(),
            reapi_uploads: BTreeMap::new(),
            oci_uploads: BTreeMap::new(),
            actions_uploads: BTreeMap::new(),
            actions_downloads: BTreeMap::new(),
            next_actions_id: 1,
        };
        me.load_from_disk();
        me
    }

    /// Returns the configured disk staging directory, if any.
    #[must_use]
    pub fn staging_dir(&self) -> Option<&Path> {
        self.staging_dir.as_deref()
    }

    /// Returns a disk-backed staging path for `(subdir, key)`, using
    /// `staging_dir` when configured or lazily creating a process-private
    /// temporary spill directory so large streamed uploads (`> 128 MiB`) never
    /// buffer in RAM even without explicit `[gateway].stagingDir`.
    pub fn spill_path(&mut self, subdir: &str, key: &[u8]) -> Option<PathBuf> {
        if let Some(root) = &self.staging_dir {
            return Some(root.join(subdir).join(format!("{}.bin", key_filename(key))));
        }
        if self.spill_dir.is_none() {
            self.spill_dir = tempfile::tempdir().ok();
        }
        self.spill_dir.as_ref().map(|dir| {
            dir.path()
                .join(subdir)
                .join(format!("{}.bin", key_filename(key)))
        })
    }

    /// Allocates a new empty [`StagedPayload`] for `(subdir, key)`.
    pub fn new_payload(&self, subdir: &str, key: &[u8]) -> StagedPayload {
        match &self.staging_dir {
            Some(root) => {
                let path = root.join(subdir).join(format!("{}.bin", key_filename(key)));
                StagedPayload::File { path, len: 0 }
            }
            None => StagedPayload::Memory(Vec::new()),
        }
    }

    /// Allocates a [`StagedPayload`] initialized with `bytes`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if persisting a file-backed payload fails.
    pub fn payload_from_bytes(
        &self,
        subdir: &str,
        key: &[u8],
        bytes: Vec<u8>,
    ) -> std::io::Result<StagedPayload> {
        match &self.staging_dir {
            Some(root) => {
                let dir = root.join(subdir);
                fs::create_dir_all(&dir)?;
                let path = dir.join(format!("{}.bin", key_filename(key)));
                fs::write(&path, &bytes)?;
                Ok(StagedPayload::File {
                    path,
                    len: bytes.len(),
                })
            }
            None => Ok(StagedPayload::Memory(bytes)),
        }
    }

    /// Prunes expired upload sessions and download tokens across all surfaces.
    pub fn prune_expired(&mut self, now: u64, age_for: impl Fn(SurfaceId) -> u64) {
        let now_u128 = u128::from(now);

        let nix_age = u128::from(age_for(SurfaceId::Nix).min(nix_surface::STAGING_LIMIT));
        let mut kept_nars = Vec::with_capacity(self.nix_nars.len());
        let mut expired_nars = Vec::new();
        for item in std::mem::take(&mut self.nix_nars) {
            if now_u128 < u128::from(item.staged_at) + nix_age {
                kept_nars.push(item);
            } else {
                expired_nars.push(item);
            }
        }
        self.nix_nars = kept_nars;
        for item in expired_nars {
            self.remove_nix_nar_disk(&item.nar_hash);
            item.payload.cleanup_disk();
        }
        let before_infos = self.nix_infos.len();
        self.nix_infos
            .retain(|(_, staged_at, _, _)| now_u128 < u128::from(*staged_at) + nix_age);
        if self.nix_infos.len() != before_infos {
            self.persist_nix_infos();
        }

        let reapi_age = u128::from(age_for(SurfaceId::Reapi));
        let expired_reapi: Vec<String> = self
            .reapi_uploads
            .iter()
            .filter(|(_, s)| now_u128 >= u128::from(s.created_at) + reapi_age)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired_reapi {
            if let Some(sess) = self.reapi_uploads.remove(&k) {
                sess.payload.cleanup_disk();
            }
            self.remove_reapi_meta_disk(&k);
        }

        let oci_age = u128::from(age_for(SurfaceId::Oci));
        let expired_oci: Vec<String> = self
            .oci_uploads
            .iter()
            .filter(|(_, s)| now_u128 >= u128::from(s.created_at) + oci_age)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired_oci {
            if let Some(sess) = self.oci_uploads.remove(&k) {
                sess.payload.cleanup_disk();
            }
            self.remove_oci_meta_disk(&k);
        }

        let actions_age = u128::from(age_for(SurfaceId::Actions));
        let expired_actions: Vec<String> = self
            .actions_uploads
            .iter()
            .filter(|(_, s)| now_u128 >= u128::from(s.created_at) + actions_age)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired_actions {
            if let Some(sess) = self.actions_uploads.remove(&k) {
                sess.cleanup_disk();
            }
            self.remove_actions_upload_disk(&k);
        }

        let expired_dl: Vec<String> = self
            .actions_downloads
            .iter()
            .filter(|(_, d)| now_u128 >= u128::from(d.created_at) + actions_age)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired_dl {
            self.actions_downloads.remove(&k);
            self.remove_actions_download_disk(&k);
        }
    }

    /// Persists a Nix staged NAR metadata sidecar when `staging_dir` is set.
    pub fn persist_nix_nar(&self, item: &StagedNixNar) {
        let Some(root) = &self.staging_dir else {
            return;
        };
        let dir = root.join("nix/nars");
        if fs::create_dir_all(&dir).is_err() {
            return;
        }
        let meta = PersistedNixNarMeta {
            nar_hash: item.nar_hash.clone(),
            staged_at: item.staged_at,
            writer_token_id: *item.writer_token_id.as_bytes(),
        };
        if let Ok(json) = serde_json::to_vec(&meta) {
            let _ = fs::write(
                dir.join(format!("{}.json", key_filename(&item.nar_hash))),
                json,
            );
        }
    }

    /// Removes a Nix staged NAR metadata sidecar from disk.
    pub fn remove_nix_nar_disk(&self, nar_hash: &[u8]) {
        if let Some(root) = &self.staging_dir {
            let stem = key_filename(nar_hash);
            let _ = fs::remove_file(root.join("nix/nars").join(format!("{stem}.json")));
            let _ = fs::remove_file(root.join("nix/nars").join(format!("{stem}.bin")));
        }
    }

    /// Persists staged Nix narinfo metadata list when `staging_dir` is set.
    pub fn persist_nix_infos(&self) {
        let Some(root) = &self.staging_dir else {
            return;
        };
        let dir = root.join("nix");
        if fs::create_dir_all(&dir).is_err() {
            return;
        }
        let list: Vec<PersistedNixInfo> = self
            .nix_infos
            .iter()
            .map(|(text, staged_at, writer, cosigners)| PersistedNixInfo {
                text: text.clone(),
                staged_at: *staged_at,
                writer_token_id: *writer.as_bytes(),
                cosigner_token_ids: cosigners.iter().map(|d| *d.as_bytes()).collect(),
            })
            .collect();
        if let Ok(json) = serde_json::to_vec(&list) {
            let _ = fs::write(dir.join("infos.json"), json);
        }
    }

    /// Persists a REAPI ByteStream session metadata file when `staging_dir` is set.
    pub fn persist_reapi_meta(&self, resource_name: &str, created_at: u64) {
        let Some(root) = &self.staging_dir else {
            return;
        };
        let dir = root.join("reapi");
        if fs::create_dir_all(&dir).is_err() {
            return;
        }
        let meta = PersistedReapiMeta {
            resource_name: resource_name.to_owned(),
            created_at,
        };
        if let Ok(json) = serde_json::to_vec(&meta) {
            let _ = fs::write(
                dir.join(format!("{}.json", key_filename(resource_name.as_bytes()))),
                json,
            );
        }
    }

    /// Removes a REAPI ByteStream session from disk.
    pub fn remove_reapi_meta_disk(&self, resource_name: &str) {
        if let Some(root) = &self.staging_dir {
            let stem = key_filename(resource_name.as_bytes());
            let _ = fs::remove_file(root.join("reapi").join(format!("{stem}.json")));
            let _ = fs::remove_file(root.join("reapi").join(format!("{stem}.bin")));
        }
    }

    /// Loads a REAPI upload session from disk if missing in memory (shared staging).
    /// Loads or refreshes a REAPI ByteStream upload session from `staging_dir`
    /// so shared-staging multi-replica routing observes chunks written by peer
    /// replicas immediately.
    pub fn ensure_reapi_session_loaded(&mut self, resource_name: &str) {
        let Some(root) = &self.staging_dir else {
            return;
        };
        let stem = key_filename(resource_name.as_bytes());
        let meta_path = root.join("reapi").join(format!("{stem}.json"));
        let bin_path = root.join("reapi").join(format!("{stem}.bin"));
        if let Ok(raw) = fs::read(&meta_path)
            && let Ok(meta) = serde_json::from_slice::<PersistedReapiMeta>(&raw)
            && meta.resource_name == resource_name
        {
            let len = fs::metadata(&bin_path).map_or(0, |m| m.len() as usize);
            self.reapi_uploads.insert(
                resource_name.to_owned(),
                ReapiUploadSession {
                    payload: StagedPayload::File {
                        path: bin_path,
                        len,
                    },
                    created_at: meta.created_at,
                },
            );
        } else {
            self.reapi_uploads.remove(resource_name);
        }
    }

    /// Persists an OCI upload session metadata file when `staging_dir` is set.
    pub fn persist_oci_meta(&self, uuid: &str, session: &OciUploadSession) {
        let Some(root) = &self.staging_dir else {
            return;
        };
        let dir = root.join("oci");
        if fs::create_dir_all(&dir).is_err() {
            return;
        }
        let meta = PersistedOciMeta {
            uuid: uuid.to_owned(),
            repo: session.repo.clone(),
            created_at: session.created_at,
        };
        if let Ok(json) = serde_json::to_vec(&meta) {
            let _ = fs::write(
                dir.join(format!("{}.json", key_filename(uuid.as_bytes()))),
                json,
            );
        }
    }

    /// Removes an OCI upload session from disk.
    pub fn remove_oci_meta_disk(&self, uuid: &str) {
        if let Some(root) = &self.staging_dir {
            let stem = key_filename(uuid.as_bytes());
            let _ = fs::remove_file(root.join("oci").join(format!("{stem}.json")));
            let _ = fs::remove_file(root.join("oci").join(format!("{stem}.bin")));
        }
    }

    /// Loads an OCI upload session from disk if missing in memory (shared staging).
    /// Loads or refreshes an OCI upload session from `staging_dir` so
    /// round-robin multi-replica `POST` -> `PATCH` -> `PUT` uploads stay
    /// coherent across replicas sharing one staging directory.
    pub fn ensure_oci_session_loaded(&mut self, uuid: &str) {
        let Some(root) = &self.staging_dir else {
            return;
        };
        let stem = key_filename(uuid.as_bytes());
        let meta_path = root.join("oci").join(format!("{stem}.json"));
        let bin_path = root.join("oci").join(format!("{stem}.bin"));
        if let Ok(raw) = fs::read(&meta_path)
            && let Ok(meta) = serde_json::from_slice::<PersistedOciMeta>(&raw)
        {
            let len = fs::metadata(&bin_path).map_or(0, |m| m.len() as usize);
            self.oci_uploads.insert(
                uuid.to_owned(),
                OciUploadSession {
                    repo: meta.repo,
                    payload: StagedPayload::File {
                        path: bin_path,
                        len,
                    },
                    created_at: meta.created_at,
                },
            );
        } else {
            self.oci_uploads.remove(uuid);
        }
    }

    /// Persists an Actions upload session metadata file when `staging_dir` is set.
    pub fn persist_actions_upload(&self, token: &str, session: &ActionsUploadSession) {
        let Some(root) = &self.staging_dir else {
            return;
        };
        let dir = root
            .join("actions/uploads")
            .join(key_filename(token.as_bytes()));
        if fs::create_dir_all(&dir).is_err() {
            return;
        }
        let meta = PersistedActionsMeta {
            token: token.to_owned(),
            version: session.version.clone(),
            key: session.key.clone(),
            entry_id: session.entry_id,
            writer_token_id: *session.writer_token_id.as_bytes(),
            block_list: session.block_list.clone(),
            staged_order: session.staged_order.clone(),
            block_sizes: session
                .block_sizes
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect(),
            staged_bytes: session.staged_bytes,
            created_at: session.created_at,
        };
        if let Ok(json) = serde_json::to_vec(&meta) {
            let _ = fs::write(dir.join("meta.json"), json);
        }
    }

    /// Allocates a block [`StagedPayload`] under an Actions upload session directory.
    pub fn actions_block_payload(&self, token: &str, block_id: &[u8]) -> StagedPayload {
        match &self.staging_dir {
            Some(root) => {
                let path = root
                    .join("actions/uploads")
                    .join(key_filename(token.as_bytes()))
                    .join(format!("block-{}.bin", key_filename(block_id)));
                StagedPayload::File { path, len: 0 }
            }
            None => StagedPayload::Memory(Vec::new()),
        }
    }

    /// Loads an Actions upload session from disk if missing in memory.
    /// Loads or refreshes an Actions upload session from `staging_dir` so
    /// multi-replica block uploads and blocklist assembly stay coherent.
    pub fn ensure_actions_upload_loaded(&mut self, token: &str) {
        let Some(root) = &self.staging_dir else {
            return;
        };
        let dir = root
            .join("actions/uploads")
            .join(key_filename(token.as_bytes()));
        if let Ok(raw) = fs::read(dir.join("meta.json"))
            && let Ok(meta) = serde_json::from_slice::<PersistedActionsMeta>(&raw)
            && meta.token == token
        {
            let mut blocks = BTreeMap::new();
            let mut block_sizes = BTreeMap::new();
            for (bid, sz) in meta.block_sizes {
                let path = dir.join(format!("block-{}.bin", key_filename(&bid)));
                let len = fs::metadata(&path).map_or(sz, |m| m.len() as usize);
                block_sizes.insert(bid.clone(), len);
                blocks.insert(bid, StagedPayload::File { path, len });
            }
            self.next_actions_id = self.next_actions_id.max(meta.entry_id.saturating_add(1));
            self.actions_uploads.insert(
                token.to_owned(),
                ActionsUploadSession {
                    version: meta.version,
                    key: meta.key,
                    entry_id: meta.entry_id,
                    writer_token_id: Digest::new(meta.writer_token_id),
                    block_list: meta.block_list,
                    staged_order: meta.staged_order,
                    block_sizes,
                    blocks,
                    staged_bytes: meta.staged_bytes,
                    created_at: meta.created_at,
                },
            );
        } else {
            self.actions_uploads.remove(token);
        }
    }

    /// Removes an Actions upload session directory from disk.
    pub fn remove_actions_upload_disk(&self, token: &str) {
        if let Some(root) = &self.staging_dir {
            let dir = root
                .join("actions/uploads")
                .join(key_filename(token.as_bytes()));
            let _ = fs::remove_dir_all(dir);
        }
    }

    /// Allocates and persists a download token for GitHub Actions Cache v2.
    pub fn allocate_actions_download(
        &mut self,
        version: Vec<u8>,
        norm_key: Vec<u8>,
        now: u64,
        nonce: [u8; 16],
    ) -> String {
        if self.actions_downloads.len() >= MAX_ACTIONS_DOWNLOADS
            && let Some(oldest_key) = self
                .actions_downloads
                .iter()
                .min_by_key(|(_, entry)| entry.created_at)
                .map(|(k, _)| k.clone())
        {
            self.actions_downloads.remove(&oldest_key);
            self.remove_actions_download_disk(&oldest_key);
        }
        let token = hex_encode(&nonce);
        let entry = ActionsDownloadEntry {
            version,
            norm_key,
            created_at: now,
        };
        if let Some(root) = &self.staging_dir {
            let dir = root.join("actions/downloads");
            if fs::create_dir_all(&dir).is_ok()
                && let Ok(json) = serde_json::to_vec(&entry)
            {
                let _ = fs::write(
                    dir.join(format!("{}.json", key_filename(token.as_bytes()))),
                    json,
                );
            }
        }
        self.actions_downloads.insert(token.clone(), entry);
        token
    }

    /// Resolves an Actions download token, checking memory then `staging_dir`.
    pub fn get_actions_download(&mut self, token: &str) -> Option<ActionsDownloadEntry> {
        if let Some(entry) = self.actions_downloads.get(token) {
            return Some(entry.clone());
        }
        let root = self.staging_dir.as_ref()?;
        let path = root
            .join("actions/downloads")
            .join(format!("{}.json", key_filename(token.as_bytes())));
        let raw = fs::read(&path).ok()?;
        let entry: ActionsDownloadEntry = serde_json::from_slice(&raw).ok()?;
        self.actions_downloads
            .insert(token.to_owned(), entry.clone());
        Some(entry)
    }

    fn remove_actions_download_disk(&self, token: &str) {
        if let Some(root) = &self.staging_dir {
            let _ = fs::remove_file(
                root.join("actions/downloads")
                    .join(format!("{}.json", key_filename(token.as_bytes()))),
            );
        }
    }

    /// Reloads persisted staging metadata from `staging_dir` on daemon startup.
    fn load_from_disk(&mut self) {
        let Some(root) = self.staging_dir.clone() else {
            return;
        };

        // Nix staged narinfos
        if let Ok(raw) = fs::read(root.join("nix/infos.json"))
            && let Ok(list) = serde_json::from_slice::<Vec<PersistedNixInfo>>(&raw)
        {
            self.nix_infos = list
                .into_iter()
                .map(|p| {
                    (
                        p.text,
                        p.staged_at,
                        Digest::new(p.writer_token_id),
                        p.cosigner_token_ids.into_iter().map(Digest::new).collect(),
                    )
                })
                .collect();
        }

        // Nix staged NARs
        if let Ok(entries) = fs::read_dir(root.join("nix/nars")) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("json") {
                    continue;
                }
                if let Ok(raw) = fs::read(&path)
                    && let Ok(meta) = serde_json::from_slice::<PersistedNixNarMeta>(&raw)
                {
                    let bin_path = path.with_extension("bin");
                    if let Ok(bin_meta) = fs::metadata(&bin_path) {
                        self.nix_nars.push(StagedNixNar {
                            nar_hash: meta.nar_hash,
                            payload: StagedPayload::File {
                                path: bin_path,
                                len: bin_meta.len() as usize,
                            },
                            staged_at: meta.staged_at,
                            writer_token_id: Digest::new(meta.writer_token_id),
                        });
                    }
                }
            }
        }

        // REAPI uploads
        if let Ok(entries) = fs::read_dir(root.join("reapi")) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("json") {
                    continue;
                }
                if let Ok(raw) = fs::read(&path)
                    && let Ok(meta) = serde_json::from_slice::<PersistedReapiMeta>(&raw)
                {
                    let bin_path = path.with_extension("bin");
                    let len = fs::metadata(&bin_path).map_or(0, |m| m.len() as usize);
                    self.reapi_uploads.insert(
                        meta.resource_name,
                        ReapiUploadSession {
                            payload: StagedPayload::File {
                                path: bin_path,
                                len,
                            },
                            created_at: meta.created_at,
                        },
                    );
                }
            }
        }

        // OCI uploads
        if let Ok(entries) = fs::read_dir(root.join("oci")) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("json") {
                    continue;
                }
                if let Ok(raw) = fs::read(&path)
                    && let Ok(meta) = serde_json::from_slice::<PersistedOciMeta>(&raw)
                {
                    let bin_path = path.with_extension("bin");
                    let len = fs::metadata(&bin_path).map_or(0, |m| m.len() as usize);
                    self.oci_uploads.insert(
                        meta.uuid,
                        OciUploadSession {
                            repo: meta.repo,
                            payload: StagedPayload::File {
                                path: bin_path,
                                len,
                            },
                            created_at: meta.created_at,
                        },
                    );
                }
            }
        }

        // Actions uploads
        if let Ok(entries) = fs::read_dir(root.join("actions/uploads")) {
            for entry in entries.flatten() {
                let dir = entry.path();
                if !dir.is_dir() {
                    continue;
                }
                if let Ok(raw) = fs::read(dir.join("meta.json"))
                    && let Ok(meta) = serde_json::from_slice::<PersistedActionsMeta>(&raw)
                {
                    let mut blocks = BTreeMap::new();
                    let mut block_sizes = BTreeMap::new();
                    for (bid, sz) in meta.block_sizes {
                        let path = dir.join(format!("block-{}.bin", key_filename(&bid)));
                        let len = fs::metadata(&path).map_or(sz, |m| m.len() as usize);
                        block_sizes.insert(bid.clone(), len);
                        blocks.insert(bid, StagedPayload::File { path, len });
                    }
                    self.next_actions_id =
                        self.next_actions_id.max(meta.entry_id.saturating_add(1));
                    self.actions_uploads.insert(
                        meta.token,
                        ActionsUploadSession {
                            version: meta.version,
                            key: meta.key,
                            entry_id: meta.entry_id,
                            writer_token_id: Digest::new(meta.writer_token_id),
                            block_list: meta.block_list,
                            staged_order: meta.staged_order,
                            block_sizes,
                            blocks,
                            staged_bytes: meta.staged_bytes,
                            created_at: meta.created_at,
                        },
                    );
                }
            }
        }
    }
}
