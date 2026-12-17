//! Native Terrane content-addressed tree store integration for AOS sandboxes.
//!
//! Bridges `aos-sandboxd` and `aos-sbx-bind` directly to Terrane's full storage,
//! verification, and host-cache stack (`terrane-store`, `terrane-pack` with
//! hardened RFC 8878 Zstd, `terrane-checkout`, `terrane-index`,
//! `terrane-host-ipc`), while `aos-sbx-init` remains isolated in its own
//! minimal static crate (`allowedReferences = []`).
//!
//! # Capabilities
//!
//! - **Demand-driven `CatalogClient` + `DemandPackReader` resolution**:
//!   resolves target refs via `CatalogClient` (verifying Snapshot, Timestamp,
//!   WAL signatures, and fail-closed recalls), walks only the candidate head
//!   commit ancestors, loads only the target commit and its reachable Prolly
//!   tree nodes via ranged pack I/O, and never downloads file chunks before
//!   `terrane-fuse` starts.
//! - **Fail-closed issuer trust & persistent signing key**: requires non-empty
//!   `trusted_issuers` on every verification path and creates/loads the host
//!   signing key atomically with `0o600` + `O_NOFOLLOW` (failing closed rather
//!   than silently falling back to an ephemeral key).
//! - **Streaming sandbox exports (`publish_dir_to_terrane`)**: ingests a
//!   sandbox directory via `terrane-checkout`, streams chunks and metadata
//!   through [`StreamingPackWriter`] (hardened Zstd + `SEAL_AT`), embeds the
//!   real issued [`Token::id`] into the signed commit, and publishes via
//!   [`WalPublisher`] with CAS retries preserving uploaded `delta_packs`.
//! - **Host-cache lease IPC (`acquire_cache_lease` / `release_cache_lease`)**:
//!   communicates with `terrane-cached` over `terrane-host-ipc` to pin sealed
//!   files for live sandboxes and prevent S3-FIFO eviction while mounted.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use aos_sandbox_core::host_policy::TerranePolicy;
use aos_sandbox_core::layout::STATE_ROOT;
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use terrane_authz::{Grant, Pattern, RootBlock, Verb, WRITER_ID_CLAIM_KEY, issue_token_ed25519};
use terrane_catalog::multimap::Record;
use terrane_catalog::provenance::{ScopedLabel, TrustScope, Variant};
use terrane_catalog::recall::is_recalled;
use terrane_catalog::refs::{RefBinding, active_heads, pick_earliest_variant};
use terrane_catalog::retention::tombstone_supersedes;
use terrane_catalog::wal::{EntryKind, WalEntry};
use terrane_checkout::fs::{CheckoutError, execute_checkout, scan_directory};
use terrane_checkout::model::ingest_root;
use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::chunker::ChunkerProfile;
use terrane_core::history::Commit;
use terrane_core::ident::{
    FILE_DOMAIN, format_digest, hex_decode, hex_encode, object_id, parse_digest,
};
use terrane_core::refs::{REFS_NAMESPACE, RefName, RefOp, RefSpace, decode_ref_op, encode_ref_op};
use terrane_core::tree::Node;
use terrane_format::commit::{
    Ed25519StrictScheme, SignatureScheme, StoredCommit, commit_id, decode_commit, encode_commit,
    preimage,
};
use terrane_format::domain::Domain;
use terrane_format::keys::{NONCE_BYTES, StoreKey};
use terrane_format::manifest::{decode_manifest, read_file, store_file};
use terrane_format::node::{StoredEntry, StoredNode, decode_node};
use terrane_format::records::StoreRecord;
use terrane_format::tree_id::{root_id, tree_depth, written_nodes};
use terrane_format::tree_load::tree_load;
use terrane_format::wal_keys::WalKey;
use terrane_host_ipc::{CacheRequest, CacheResponse, recv_cache_response, send_cache_request};
use terrane_index::{IndexBuilder, IndexView};
use terrane_pack::verify::decode_and_verify_body;
use terrane_pack::{
    FRAME_HEADER_SIZE, HardenedZstdCodec, PackBody, PackBuilder, PackCodec, PackIndex, PackScanner,
    PackVerifier, decode_index, extract_frame, max_decompressed,
};
use terrane_store::{
    ByteBudgetLru, CatalogClient, CatalogClientConfig, CreateOutcome, DEFAULT_INDEX_CACHE_BYTES,
    DEFAULT_OBJECT_CACHE_BYTES, DemandPackReader, FsStore, ObjectStore, OsNonceSource,
    ResolvedDomainCatalog, StreamingPackWriter, SystemClock, WalPublisher,
};

/// Writer identifier used by `aos-sandbox` when appending L0 WAL segments.
const SANDBOX_WAL_WRITER: &[u8] = b"aos-sandbox";

/// Environment variable overriding the host daemon's Terrane signer key path.
pub const SIGNER_KEY_PATH_ENV: &str = "AOS_SANDBOX_SIGNER_KEY_PATH";

/// Default TTL in seconds requested when acquiring a `terrane-cached` lease
/// for a mounted sandbox attachment (24 hours).
pub const SANDBOX_CACHE_LEASE_TTL_SECS: u64 = 86_400;

/// Page size for bounded paginated listings in fallback pack scans.
const LIST_PAGE_SIZE: usize = 512;

/// Result metadata returned after publishing a sandbox tree to Terrane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedCommit {
    /// Canonical `blake3:<64-hex>` commit digest.
    pub commit: String,
    /// Canonical `blake3:<64-hex>` Prolly tree root digest.
    pub tree: String,
    /// Target Terrane ref name (`heads/...`, `tags/...`, `jobs/...`).
    pub ref_name: String,
    /// Target disclosure domain (`public` or `private/<name>`).
    pub domain: String,
    /// Resulting monotonic ref sequence number.
    pub seq: u64,
    /// Number of regular files ingested.
    pub files: u64,
    /// Total regular-file payload bytes ingested.
    pub bytes: u64,
}

/// Demand-driven store handle shared by [`ResolvedTree`] so file blobs are
/// fetched strictly on demand (for XFS materialization or explicit reads)
/// without hydrating the tree into RAM prior to `terrane-fuse` startup.
struct DemandTreeBacking {
    store: Arc<dyn ObjectStore>,
    search_domains: Vec<Domain>,
    catalog: Arc<CatalogClient<Arc<dyn ObjectStore>>>,
    reader: Arc<DemandPackReader<Arc<dyn ObjectStore>>>,
    states: Vec<ResolvedDomainCatalog>,
    index_cache: Mutex<ByteBudgetLru<String, PackIndex>>,
    fallback_objects: Mutex<BTreeMap<Digest, Vec<u8>>>,
    loaded_full_packs: Mutex<BTreeSet<String>>,
    codec: HardenedZstdCodec,
}

impl std::fmt::Debug for DemandTreeBacking {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DemandTreeBacking")
            .field("search_domains", &self.search_domains)
            .finish()
    }
}

impl DemandTreeBacking {
    async fn new(
        store: Arc<dyn ObjectStore>,
        domain: Domain,
        config: CatalogClientConfig,
    ) -> Result<Self, String> {
        let search_domains = if domain == Domain::Public {
            vec![Domain::Public]
        } else {
            vec![domain, Domain::Public]
        };
        let store_arc = Arc::new(store);
        let catalog = Arc::new(CatalogClient::new(Arc::clone(&store_arc), config));
        let reader = Arc::new(DemandPackReader::new(
            Arc::clone(&catalog),
            DEFAULT_OBJECT_CACHE_BYTES,
        ));
        let mut states = Vec::with_capacity(search_domains.len());
        for dom in &search_domains {
            let st = catalog
                .resolve_domain(dom)
                .await
                .map_err(|e| format!("resolve Terrane catalog domain: {e}"))?;
            states.push(st);
        }
        Ok(Self {
            store: (*store_arc).clone(),
            search_domains,
            catalog,
            reader,
            states,
            index_cache: Mutex::new(ByteBudgetLru::new(DEFAULT_INDEX_CACHE_BYTES)),
            fallback_objects: Mutex::new(BTreeMap::new()),
            loaded_full_packs: Mutex::new(BTreeSet::new()),
            codec: HardenedZstdCodec::default(),
        })
    }

    fn primary_state(&self) -> &ResolvedDomainCatalog {
        &self.states[0]
    }

    async fn list_all_paginated(
        &self,
        prefix: &str,
    ) -> Result<Vec<terrane_store::ListEntry>, String> {
        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let page = self
                .store
                .list_prefix_page(prefix, cursor.as_deref(), LIST_PAGE_SIZE)
                .await
                .map_err(|e| format!("list Terrane prefix `{prefix}`: {e}"))?;
            all.extend(page.entries);
            match page.next_cursor {
                Some(next) if !next.is_empty() => cursor = Some(next),
                _ => break,
            }
        }
        Ok(all)
    }

    async fn load_cached_index(&self, idx_key: &str) -> Result<Option<PackIndex>, String> {
        if let Ok(mut guard) = self.index_cache.lock()
            && let Some(idx) = guard.get_cloned(&idx_key.to_owned())
        {
            return Ok(Some(idx));
        }
        let Some(got) = self
            .store
            .get(idx_key)
            .await
            .map_err(|e| format!("read pack index `{idx_key}`: {e}"))?
        else {
            return Ok(None);
        };
        let Ok(idx) = decode_index(&got.value) else {
            return Ok(None);
        };
        if let Ok(mut guard) = self.index_cache.lock() {
            guard.insert(idx_key.to_owned(), idx.clone(), got.value.len());
        }
        Ok(Some(idx))
    }

    /// Loads one verified object on demand via `DemandPackReader` (L1
    /// `pack-dir` + live WAL delta `.idx` + ranged pack reads), falling back
    /// to cached `<domain>/packs/*.idx` + single-frame `get_range`, and
    /// finally to full-pack verification ONLY for packs missing a valid `.idx`.
    async fn load_object(&self, kind: Kind, id: Digest) -> Result<Option<Vec<u8>>, String> {
        // 1. Primary demand path: DemandPackReader (`pack-dir` + WAL `.idx` + `get_range`).
        for state in &self.states {
            if let Some(bytes) = self
                .reader
                .get_object_in_state(state, kind, id)
                .await
                .map_err(|e| format!("demand-read Terrane object {}: {e}", format_digest(&id)))?
            {
                return Ok(Some(bytes.to_vec()));
            }
        }

        // 2. Already unpacked from an unindexed fallback pack?
        if let Ok(guard) = self.fallback_objects.lock()
            && let Some(bytes) = guard.get(&id)
        {
            return Ok(Some(bytes.clone()));
        }

        // 3. Fallback for uncompacted main packs or unindexed packs.
        for dom in &self.search_domains {
            let dom_str = dom.render().map_err(|e| format!("domain render: {e}"))?;
            let prefixes = [format!("{dom_str}/packs/"), format!("{dom_str}/wal/")];
            let mut unindexed: Vec<(String, Digest)> = Vec::new();

            for prefix in prefixes {
                let entries = self.list_all_paginated(&prefix).await?;
                let mut pack_by_stem: BTreeMap<String, Digest> = BTreeMap::new();
                let mut idx_keys: Vec<String> = Vec::new();
                for entry in entries {
                    if let Some(stem) = entry.key.strip_suffix(".pack") {
                        if let Some(pid) = parse_pack_id_from_key(&entry.key) {
                            pack_by_stem.insert(stem.to_owned(), pid);
                        }
                    } else if entry.key.ends_with(".idx") {
                        idx_keys.push(entry.key);
                    }
                }
                let mut covered: BTreeSet<String> = BTreeSet::new();
                for idx_key in idx_keys {
                    let Some(stem) = idx_key.strip_suffix(".idx") else {
                        continue;
                    };
                    let Some(&pack_id) = pack_by_stem.get(stem) else {
                        continue;
                    };
                    let Some(idx) = self.load_cached_index(&idx_key).await? else {
                        continue;
                    };
                    if idx.pack != pack_id {
                        continue;
                    }
                    covered.insert(stem.to_owned());
                    if let Some(row) = idx.lookup(kind, &id) {
                        let pack_key = format!("{stem}.pack");
                        let Some(frame_len) = row.length.checked_add(FRAME_HEADER_SIZE as u64)
                        else {
                            continue;
                        };
                        let Some(range_bytes) = self
                            .store
                            .get_range(&pack_key, row.offset, frame_len)
                            .await
                            .map_err(|e| format!("range-read Terrane pack `{pack_key}`: {e}"))?
                        else {
                            continue;
                        };
                        if range_bytes.len() as u64 != frame_len {
                            return Err(format!(
                                "truncated frame range in `{pack_key}` (expected {frame_len}, got {})",
                                range_bytes.len()
                            ));
                        }
                        let frame = extract_frame(&range_bytes)
                            .ok_or_else(|| format!("corrupt pack frame header in `{pack_key}`"))?;
                        if frame.kind != kind || frame.id != id || frame.codec != row.codec {
                            return Err(format!("pack frame header mismatch in `{pack_key}`"));
                        }
                        let decoded = decode_and_verify_body(&frame, &self.codec)
                            .map_err(|e| format!("verify pack frame in `{pack_key}`: {e}"))?;
                        return Ok(Some(decoded));
                    }
                }
                for (stem, pack_id) in pack_by_stem {
                    if !covered.contains(&stem) {
                        unindexed.push((format!("{stem}.pack"), pack_id));
                    }
                }
            }

            // Full-pack verification ONLY for packs lacking a valid sibling `.idx`.
            for (pack_key, pack_id) in unindexed {
                let already = self
                    .loaded_full_packs
                    .lock()
                    .is_ok_and(|g| g.contains(&pack_key));
                if already {
                    continue;
                }
                let Some(got) = self
                    .store
                    .get(&pack_key)
                    .await
                    .map_err(|e| format!("read Terrane pack `{pack_key}`: {e}"))?
                else {
                    continue;
                };
                let _idx = PackVerifier::verify(pack_id, &got.value, &self.codec)
                    .map_err(|e| format!("verify Terrane pack `{pack_key}`: {e:?}"))?;
                let bodies = PackScanner::scan(&got.value)
                    .map_err(|e| format!("scan Terrane pack `{pack_key}`: {e:?}"))?;
                let mut unpacked = BTreeMap::new();
                for body in bodies {
                    let decoded = decode_and_verify_body(&body, &self.codec)
                        .map_err(|e| format!("verify body in `{pack_key}`: {e}"))?;
                    unpacked.insert(body.id, decoded);
                }
                if let Ok(mut guard) = self.loaded_full_packs.lock() {
                    guard.insert(pack_key);
                }
                let found = unpacked.get(&id).cloned();
                if let Ok(mut guard) = self.fallback_objects.lock() {
                    guard.extend(unpacked);
                }
                if let Some(bytes) = found {
                    return Ok(Some(bytes));
                }
            }
        }

        Ok(None)
    }

    async fn read_content_async(&self, content_ref: &ContentRef) -> Result<Vec<u8>, String> {
        match content_ref {
            ContentRef::Inline(chunk_id) => self
                .load_object(Kind::Chunk, *chunk_id)
                .await?
                .ok_or_else(|| format!("Terrane chunk `{}` not found", format_digest(chunk_id))),
            ContentRef::Chunked(manifest_id) => {
                let manifest_bytes = self
                    .load_object(Kind::Manifest, *manifest_id)
                    .await?
                    .ok_or_else(|| {
                        format!(
                            "Terrane manifest `{}` not found",
                            format_digest(manifest_id)
                        )
                    })?;
                let manifest = decode_manifest(&manifest_bytes)
                    .map_err(|e| format!("decode Terrane manifest: {e}"))?;
                let mut out = Vec::with_capacity(usize::try_from(manifest.size).unwrap_or(0));
                for (chunk_id, expected_len) in manifest.chunks {
                    let chunk =
                        self.load_object(Kind::Chunk, chunk_id)
                            .await?
                            .ok_or_else(|| {
                                format!("Terrane chunk `{}` not found", format_digest(&chunk_id))
                            })?;
                    if chunk.len() as u64 != expected_len {
                        return Err(format!(
                            "Terrane chunk `{}` length mismatch ({} != {expected_len})",
                            format_digest(&chunk_id),
                            chunk.len()
                        ));
                    }
                    out.extend_from_slice(&chunk);
                }
                Ok(out)
            }
        }
    }
}

/// Verified, lazily backed Terrane tree ready for checkout or FUSE serving.
///
/// Resolving a [`ResolvedTree`] downloads ONLY the target commit and its
/// reachable Prolly tree nodes — file blobs are fetched strictly on demand
/// via [`Self::read_content`] or `terrane-fuse`/`terrane-cached`.
#[derive(Debug, Clone)]
pub struct ResolvedTree {
    /// Canonical `blake3:<64-hex>` commit digest.
    pub commit_hex: String,
    /// Canonical Prolly tree root (or narrowed subpath subtree).
    pub tree: Node,
    /// Compiled, validated binary `TRNINDEX` structural index bytes.
    pub structural_index: Vec<u8>,
    /// Lazy content-addressed file keys for every regular file in `tree`.
    pub sealed_file_ids: Vec<Digest>,
    /// Demand-driven store handle for on-demand content reads.
    backing: Arc<DemandTreeBacking>,
}

impl ResolvedTree {
    /// Reads and verifies raw file bytes for `content_ref` on demand from the
    /// backing Terrane store without hydrating unrelated files.
    ///
    /// # Errors
    /// Returns [`CheckoutError::Content`] if any chunk or manifest is missing or corrupt.
    pub fn read_content(&self, content_ref: &ContentRef) -> Result<Vec<u8>, CheckoutError> {
        let backing = Arc::clone(&self.backing);
        let cref = *content_ref;
        block_on_store(async move { backing.read_content_async(&cref).await })
            .map_err(|err| CheckoutError::Content(format!("read Terrane content: {err}")))
    }
}

/// Maps a canonical sandbox Terrane disclosure domain (`public` or
/// `private/<name>`) to Terrane's [`Domain`].
///
/// # Errors
/// Returns an error string if `domain` is not a valid disclosure domain.
pub fn parse_sandbox_domain(domain: &str) -> Result<Domain, String> {
    if domain == "public" {
        return Ok(Domain::Public);
    }
    if let Some(rest) = domain.strip_prefix("private/") {
        return Domain::private_from_str(rest).map_err(|e| format!("invalid private domain: {e}"));
    }
    Err(format!(
        "invalid Terrane disclosure domain `{domain}` (expected `public` or `private/<name>`)"
    ))
}

/// Parses a Terrane ref name (`heads/...`, `tags/...`, `jobs/...`).
///
/// # Errors
/// Returns an error string if `raw` is not a valid [`RefName`].
pub fn parse_terrane_ref_name(raw: &str) -> Result<RefName, String> {
    RefName::parse(raw).map_err(|e| {
        format!(
            "invalid Terrane ref `{raw}` ({e}; expected heads/<name>, tags/<name>, or jobs/<job>/<shard>)"
        )
    })
}

/// Resolves a configured `file://` store URL or clean absolute path to a local
/// filesystem directory.
///
/// # Errors
/// Returns an error string if the store URL is empty or not a local `file://` path.
pub fn parse_store_dir(store_url: &str) -> Result<PathBuf, String> {
    let trimmed = store_url.trim();
    if trimmed.is_empty() {
        return Err("Terrane store URL is not configured".to_string());
    }
    let path_str = if let Some(rest) = trimmed.strip_prefix("file://") {
        rest
    } else if trimmed.starts_with('/') {
        trimmed
    } else {
        return Err(format!(
            "unsupported Terrane store URL `{trimmed}` (expected file://<path>)"
        ));
    };
    if !path_str.starts_with('/') {
        return Err(format!("Terrane store path `{path_str}` must be absolute"));
    }
    Ok(PathBuf::from(path_str))
}

/// Runs an async `terrane-store` future synchronously, safely cooperating with
/// an outer Tokio runtime if present.
fn block_on_store<F, T>(fut: F) -> Result<T, String>
where
    F: std::future::Future<Output = Result<T, String>> + Send,
    T: Send,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
            return tokio::task::block_in_place(|| handle.block_on(fut));
        }
        return std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|e| format!("build Tokio runtime for Terrane store: {e}"))?;
                    rt.block_on(fut)
                })
                .join()
                .map_err(|_| "Terrane store worker thread panicked".to_string())?
        });
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("build Tokio runtime for Terrane store: {e}"))?;
    rt.block_on(fut)
}

fn default_signer_key_path() -> PathBuf {
    if let Ok(override_path) = std::env::var(SIGNER_KEY_PATH_ENV)
        && !override_path.trim().is_empty()
    {
        return PathBuf::from(override_path);
    }
    Path::new(STATE_ROOT).join("terrane-signer.key")
}

/// Reads an existing 32-byte Ed25519 signing seed strictly via `O_NOFOLLOW`,
/// verifying it is a regular file with no group/other permissions (`0o077 == 0`).
fn read_verified_key_file(key_path: &Path) -> Result<Option<SigningKey>, String> {
    let c_path = CString::new(key_path.as_os_str().as_bytes())
        .map_err(|_| format!("NUL byte in signing key path `{}`", key_path.display()))?;
    // SAFETY: Opening key file read-only with `O_NOFOLLOW | O_CLOEXEC`.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(format!(
            "open Terrane signing key `{}`: {err}",
            key_path.display()
        ));
    }
    // SAFETY: `fd` is a valid newly opened descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    // SAFETY: Calling `fstat` on our open descriptor.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &raw mut st) } != 0 {
        let err = io::Error::last_os_error();
        return Err(format!(
            "fstat Terrane signing key `{}`: {err}",
            key_path.display()
        ));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(format!(
            "Terrane signing key `{}` is not a regular file",
            key_path.display()
        ));
    }
    if (st.st_mode & 0o077) != 0 {
        return Err(format!(
            "Terrane signing key `{}` has overly permissive mode {:04o} (expected 0600)",
            key_path.display(),
            st.st_mode & 0o777
        ));
    }
    if st.st_size != 32 {
        return Err(format!(
            "Terrane signing key `{}` has invalid length {} (expected 32 bytes)",
            key_path.display(),
            st.st_size
        ));
    }

    let mut file = File::from(owned);
    let mut seed = [0u8; 32];
    file.read_exact(&mut seed)
        .map_err(|e| format!("read Terrane signing key `{}`: {e}", key_path.display()))?;
    Ok(Some(SigningKey::from_bytes(&seed)))
}

/// Returns the 64-lowercase-hex public verifying key of the local host daemon's
/// persistent Ed25519 Terrane signer if present and valid on disk.
#[must_use]
pub fn local_daemon_signer_pubkey_hex() -> Option<String> {
    let key_path = default_signer_key_path();
    let key = read_verified_key_file(&key_path).ok().flatten()?;
    Some(hex_encode(&key.verifying_key().to_bytes()))
}

/// Loads or atomically initializes an Ed25519 signing key at `key_path`.
///
/// New key files are created with mode `0o600` and `O_NOFOLLOW | O_CLOEXEC`
/// in a unique sibling temporary file, synced to disk, and linked into place
/// via `hard_link` so no world-readable window or partial file is ever exposed.
/// Fails closed on any filesystem, permission, or symlink error rather than
/// falling back to an ephemeral key.
///
/// # Errors
/// Returns a descriptive error string if reading, validating, creating, or
/// persisting the key fails.
pub fn load_or_create_signing_key_at(key_path: &Path) -> Result<SigningKey, String> {
    if let Some(existing) = read_verified_key_file(key_path)? {
        return Ok(existing);
    }

    let parent = key_path.parent().ok_or_else(|| {
        format!(
            "Terrane signing key path `{}` has no parent directory",
            key_path.display()
        )
    })?;
    fs::create_dir_all(parent).map_err(|e| {
        format!(
            "create Terrane signing key parent dir `{}`: {e}",
            parent.display()
        )
    })?;

    let mut seed = [0u8; 32];
    fill_os_random(&mut seed)?;
    let nonce = random_nonce()?;
    let tmp_name = format!(".terrane-signer-{}.tmp", hex_encode(&nonce));
    let tmp_path = parent.join(tmp_name);

    let mut tmp_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp_path)
        .map_err(|e| {
            format!(
                "create temporary Terrane signing key `{}`: {e}",
                tmp_path.display()
            )
        })?;

    if let Err(err) = tmp_file.write_all(&seed).and_then(|()| tmp_file.sync_all()) {
        drop(tmp_file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "write temporary Terrane signing key `{}`: {err}",
            tmp_path.display()
        ));
    }
    drop(tmp_file);

    match fs::hard_link(&tmp_path, key_path) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp_path);
            Ok(SigningKey::from_bytes(&seed))
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp_path);
            read_verified_key_file(key_path)?.ok_or_else(|| {
                format!(
                    "Terrane signing key `{}` vanished after concurrent creation",
                    key_path.display()
                )
            })
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            Err(format!(
                "persist Terrane signing key `{}`: {err}",
                key_path.display()
            ))
        }
    }
}

/// Loads or initializes the host daemon's persistent Ed25519 commit signing key.
fn load_or_create_signing_key() -> Result<SigningKey, String> {
    load_or_create_signing_key_at(&default_signer_key_path())
}

fn fill_os_random(buf: &mut [u8]) -> Result<(), String> {
    let mut urandom = File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom: {e}"))?;
    urandom
        .read_exact(buf)
        .map_err(|e| format!("read /dev/urandom: {e}"))
}

fn random_nonce() -> Result<[u8; NONCE_BYTES], String> {
    let mut nonce = [0u8; NONCE_BYTES];
    fill_os_random(&mut nonce)?;
    Ok(nonce)
}

fn now_unix_secs() -> u64 {
    #[allow(clippy::disallowed_methods)]
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Scans `source_dir` through `terrane-checkout`, streams content and metadata
/// objects through [`StreamingPackWriter`], signs an Ed25519 commit carrying
/// the real issued [`Token::id`], and publishes via [`WalPublisher`] with CAS
/// retries preserving uploaded `delta_packs`.
///
/// # Errors
/// Returns a descriptive error string if signing key loading, ingestion,
/// packing, signing, or WAL publication fails.
#[allow(clippy::too_many_arguments)]
pub fn publish_dir_to_terrane(
    store_url: &str,
    domain_str: &str,
    ref_raw: &str,
    source_dir: &Path,
    author: &str,
    message: &str,
) -> Result<PublishedCommit, String> {
    let signing_key = load_or_create_signing_key()?;
    publish_dir_to_terrane_with_key(
        store_url,
        domain_str,
        ref_raw,
        source_dir,
        author,
        message,
        &signing_key,
    )
}

/// Like [`publish_dir_to_terrane`], signing with an explicit `signing_key`.
///
/// # Errors
/// Returns a descriptive error string if ingestion, packing, signing, or WAL
/// publication fails.
#[allow(clippy::too_many_arguments)]
pub fn publish_dir_to_terrane_with_key(
    store_url: &str,
    domain_str: &str,
    ref_raw: &str,
    source_dir: &Path,
    author: &str,
    message: &str,
    signing_key: &SigningKey,
) -> Result<PublishedCommit, String> {
    let store_dir = parse_store_dir(store_url)?;
    let store: Arc<dyn ObjectStore> = Arc::new(
        FsStore::open(&store_dir)
            .map_err(|e| format!("open Terrane FsStore {}: {e}", store_dir.display()))?,
    );
    let domain = parse_sandbox_domain(domain_str)?;
    let ref_name = parse_terrane_ref_name(ref_raw)?;

    let mut staged_objects: Vec<(Kind, Vec<u8>)> = Vec::new();
    let mut file_count: u64 = 0;
    let mut total_bytes: u64 = 0;

    let found = scan_directory(source_dir, |bytes| {
        let (content_ref, stored_objects) = store_file(bytes)
            .map_err(|err| CheckoutError::Content(format!("chunk file: {err}")))?;
        file_count = file_count.saturating_add(1);
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
        for obj in stored_objects {
            match obj.kind {
                Kind::Chunk | Kind::Manifest => staged_objects.push((obj.kind, obj.body)),
                other => {
                    return Err(CheckoutError::Content(format!(
                        "unexpected content object kind {other:?}"
                    )));
                }
            }
        }
        Ok(content_ref)
    })
    .map_err(|e| format!("scan directory {}: {e}", source_dir.display()))?;

    let tree = ingest_root(&found).map_err(|bad_path| {
        let joined = bad_path
            .iter()
            .map(|seg| String::from_utf8_lossy(seg))
            .collect::<Vec<_>>()
            .join("/");
        format!("directory contains unsupported entry `{joined}` for Terrane tree")
    })?;

    let tree_digest = root_id(&tree).map_err(|e| format!("compute Prolly root id: {e}"))?;
    let tree_nodes = written_nodes(&tree).map_err(|e| format!("encode Prolly nodes: {e}"))?;
    for obj in tree_nodes {
        staged_objects.push((obj.kind, obj.body));
    }

    let signer_pub = signing_key.verifying_key().to_bytes().to_vec();
    let commit_time = now_unix_secs();
    let all_pat = Pattern::parse(b"**").ok_or_else(|| "parse wildcard pattern".to_string())?;
    let token = issue_token_ed25519(
        signing_key,
        RootBlock {
            subject: SANDBOX_WAL_WRITER.to_vec(),
            grants: vec![Grant {
                domain: domain.clone(),
                pattern: all_pat,
                verbs: vec![Verb::Read, Verb::Fork, Verb::Commit, Verb::Tag, Verb::Admin],
            }],
            expiry: commit_time.saturating_add(3600),
            holder: signer_pub.clone(),
            claims: vec![(WRITER_ID_CLAIM_KEY.to_vec(), SANDBOX_WAL_WRITER.to_vec())],
        },
    )
    .map_err(|e| format!("issue sandbox WAL token: {e}"))?;
    let token_id = token
        .id()
        .map_err(|e| format!("compute sandbox WAL token id: {e}"))?;

    let signing_seed = signing_key.to_bytes();
    let author_owned = author.to_string();
    let message_owned = message.to_string();

    let (commit_digest, next_seq) = block_on_store(async move {
        let _catalog_id = ensure_store_catalog_id(store.as_ref()).await?;

        let cfg = CatalogClientConfig {
            issuer_keys: vec![signer_pub.clone()],
            ..CatalogClientConfig::default()
        };
        let backing = DemandTreeBacking::new(Arc::clone(&store), domain.clone(), cfg).await?;
        let parents = match resolve_ref_from_catalog(&backing, &ref_name).await? {
            Some(parent_id) => vec![parent_id],
            None => Vec::new(),
        };

        let mut commit: StoredCommit = Commit {
            tree: tree_digest,
            parents: parents.clone(),
            author: author_owned,
            time: commit_time,
            message: message_owned,
            token: token_id,
            signer: signer_pub,
            signature: Vec::new(),
        };
        let msg_bytes = preimage(&commit).map_err(|e| format!("encode commit preimage: {e}"))?;
        commit.signature = Ed25519StrictScheme
            .sign(&signing_seed, &msg_bytes)
            .map_err(|e| format!("sign commit: {e}"))?;
        let commit_bytes = encode_commit(&commit).map_err(|e| format!("encode commit: {e}"))?;
        let commit_digest = commit_id(&commit).map_err(|e| format!("hash commit: {e}"))?;

        let mut writer = StreamingPackWriter::new(
            Arc::new(Arc::clone(&store)),
            Arc::new(OsNonceSource::new()),
            domain.clone(),
            SANDBOX_WAL_WRITER.to_vec(),
        );
        for (kind, raw) in &staged_objects {
            let _ = writer
                .add_object(*kind, raw)
                .await
                .map_err(|e| format!("stream pack object: {e}"))?;
        }
        let _ = writer
            .add_object(Kind::Commit, &commit_bytes)
            .await
            .map_err(|e| format!("stream commit object: {e}"))?;
        let uploaded = writer
            .finish()
            .await
            .map_err(|e| format!("seal Terrane delta packs: {e}"))?;
        let delta_packs: Vec<(Digest, [u8; NONCE_BYTES])> =
            uploaded.into_iter().map(|p| (p.pack_id, p.nonce)).collect();

        let ref_op_meta = encode_ref_op(&RefOp::Advance {
            commit_id: commit_digest,
            parents,
        })
        .map_err(|e| format!("encode RefOp: {e}"))?;
        let entries = vec![WalEntry {
            ns: REFS_NAMESPACE.to_vec(),
            key: ref_name.render().into_bytes(),
            content_id: commit_digest,
            metadata: ref_op_meta,
            attested_at: commit_time,
            kind: EntryKind::Live,
        }];

        let key = SigningKey::from_bytes(&signing_seed);
        let publisher = WalPublisher::new(
            Arc::new(store),
            domain,
            SANDBOX_WAL_WRITER.to_vec(),
            token,
            &key,
            Arc::new(SystemClock),
        );
        let published = publisher
            .publish(entries, &delta_packs)
            .await
            .map_err(|e| format!("publish WAL segment: {e}"))?;

        Ok((commit_digest, published.seq))
    })?;

    Ok(PublishedCommit {
        commit: format_digest(&commit_digest),
        tree: format_digest(&tree_digest),
        ref_name: ref_raw.to_string(),
        domain: domain_str.to_string(),
        seq: next_seq,
        files: file_count,
        bytes: total_bytes,
    })
}

async fn ensure_store_catalog_id(store: &dyn ObjectStore) -> Result<Vec<u8>, String> {
    let store_key = StoreKey::Store
        .render()
        .map_err(|e| format!("render STORE key: {e}"))?;
    if let Some(got) = store
        .get(&store_key)
        .await
        .map_err(|e| format!("read STORE record: {e}"))?
    {
        let rec =
            StoreRecord::decode(&got.value).map_err(|e| format!("decode STORE record: {e}"))?;
        return Ok(rec.catalog_id().to_vec());
    }
    let fresh = StoreRecord::new(random_nonce()?);
    let encoded = fresh
        .encode()
        .map_err(|e| format!("encode STORE record: {e}"))?;
    match store
        .create(&store_key, Bytes::from(encoded))
        .await
        .map_err(|e| format!("create STORE record: {e}"))?
    {
        CreateOutcome::Created { .. } => Ok(fresh.catalog_id().to_vec()),
        CreateOutcome::Taken => {
            let got = store
                .get(&store_key)
                .await
                .map_err(|e| format!("re-read STORE record after race: {e}"))?
                .ok_or_else(|| "STORE record missing after CreateOutcome::Taken".to_string())?;
            let rec =
                StoreRecord::decode(&got.value).map_err(|e| format!("decode STORE record: {e}"))?;
            Ok(rec.catalog_id().to_vec())
        }
    }
}

async fn resolve_ref_from_catalog(
    backing: &DemandTreeBacking,
    ref_name: &RefName,
) -> Result<Option<Digest>, String> {
    let state = backing.primary_state();
    let target_key = ref_name.render().into_bytes();
    let records = backing
        .catalog
        .get_all_records_in_state(state, REFS_NAMESPACE, &target_key)
        .await
        .map_err(|e| format!("query catalog ref `{}`: {e}", ref_name.render()))?;

    let mut named: Vec<RefBinding> = Vec::new();
    for rec in &records {
        if let Ok(op) = decode_ref_op(&rec.val.metadata) {
            named.push(RefBinding {
                name: ref_name.clone(),
                op,
                variant: sandbox_record_to_variant(rec),
            });
        }
    }
    if named.is_empty() {
        return Ok(None);
    }

    if ref_name.space() == RefSpace::Tags {
        let live: Vec<Variant> = named
            .iter()
            .filter(|b| {
                matches!(b.op, RefOp::Advance { .. })
                    && b.variant.kind == EntryKind::Live
                    && !is_recalled(&state.recalls, &b.variant)
            })
            .map(|b| b.variant.clone())
            .collect();
        return Ok(pick_earliest_variant(&live).map(|v| v.content_id));
    }

    let tombstones: Vec<Variant> = named
        .iter()
        .filter(|b| {
            b.variant.kind == EntryKind::Tombstone && !is_recalled(&state.recalls, &b.variant)
        })
        .map(|b| b.variant.clone())
        .collect();
    let filtered: Vec<RefBinding> = named
        .into_iter()
        .filter(|b| {
            b.variant.kind != EntryKind::Live
                || !tombstones
                    .iter()
                    .any(|t| tombstone_supersedes(t, &b.variant))
        })
        .collect();

    let candidate_commits: Vec<Digest> = filtered
        .iter()
        .filter_map(|b| match b.op {
            RefOp::Advance { commit_id, .. } => Some(commit_id),
            RefOp::Delete { .. } => None,
        })
        .collect();
    let ancestors = load_candidate_commit_ancestors(backing, &candidate_commits).await?;
    let ancestors_of = |cid: &Digest| ancestors.get(cid).cloned().unwrap_or_default();
    let heads = active_heads(&ancestors_of, &state.recalls, &filtered);
    Ok(heads.into_iter().find_map(|b| match b.op {
        RefOp::Advance { commit_id, .. } => Some(commit_id),
        RefOp::Delete { .. } => None,
    }))
}

async fn load_candidate_commit_ancestors(
    backing: &DemandTreeBacking,
    roots: &[Digest],
) -> Result<BTreeMap<Digest, Vec<Digest>>, String> {
    let mut parents_map: BTreeMap<Digest, Vec<Digest>> = BTreeMap::new();
    let mut queue: VecDeque<Digest> = VecDeque::new();
    let mut seen: BTreeSet<Digest> = BTreeSet::new();
    for &root in roots {
        if seen.insert(root) {
            queue.push_back(root);
        }
    }
    while let Some(cid) = queue.pop_front() {
        if let Some(raw) = backing.load_object(Kind::Commit, cid).await?
            && let Ok(c) = decode_commit(&raw)
        {
            for &p in &c.parents {
                if seen.insert(p) {
                    queue.push_back(p);
                }
            }
            parents_map.insert(cid, c.parents);
        }
    }

    let mut out = BTreeMap::new();
    for &root in roots {
        let mut visited = BTreeSet::new();
        let mut q = VecDeque::new();
        if let Some(ps) = parents_map.get(&root) {
            for &p in ps {
                if visited.insert(p) {
                    q.push_back(p);
                }
            }
        }
        while let Some(cur) = q.pop_front() {
            if let Some(ps) = parents_map.get(&cur) {
                for &p in ps {
                    if visited.insert(p) {
                        q.push_back(p);
                    }
                }
            }
        }
        out.insert(root, visited.into_iter().collect());
    }
    Ok(out)
}

fn sandbox_record_to_variant(rec: &Record) -> Variant {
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

fn parse_trusted_issuer_keys(
    trusted_issuers: &[String],
    allow_local_daemon_signer: bool,
) -> Result<(Vec<Vec<u8>>, BTreeSet<String>), String> {
    if trusted_issuers.is_empty() {
        return Err(
            "Terrane verification requires at least one trusted issuer in policy.terrane.issuers"
                .to_string(),
        );
    }
    let mut allowed_hex: BTreeSet<String> = BTreeSet::new();
    let mut issuer_bytes: Vec<Vec<u8>> = Vec::new();
    for hex_key in trusted_issuers {
        let trimmed = hex_key.trim().to_ascii_lowercase();
        let raw =
            hex_decode(&trimmed).map_err(|e| format!("invalid hex issuer key `{hex_key}`: {e}"))?;
        if raw.len() != 32 {
            return Err(format!(
                "trusted issuer key `{hex_key}` must be 32 bytes (64 hex chars)"
            ));
        }
        if allowed_hex.insert(trimmed) {
            issuer_bytes.push(raw);
        }
    }
    if allow_local_daemon_signer
        && let Some(local_hex) = local_daemon_signer_pubkey_hex()
        && let Ok(raw) = hex_decode(&local_hex)
        && raw.len() == 32
        && allowed_hex.insert(local_hex)
    {
        issuer_bytes.push(raw);
    }
    Ok((issuer_bytes, allowed_hex))
}

/// Resolves a Terrane ref (`heads/...`, `tags/...`, `jobs/...`) or commit
/// digest within `domain_str` strictly on demand via [`CatalogClient`] and
/// [`DemandPackReader`].
///
/// Verifies non-empty `trusted_issuers` (fail-closed), Snapshot/Timestamp/WAL
/// signatures and recalls, Ed25519 commit signature + issuer membership, and
/// canonical Prolly tree structure; narrows to `subpath` if non-empty; and
/// compiles a validated `TRNINDEX` structural index **without downloading any
/// file chunks before `terrane-fuse` starts**.
///
/// # Errors
/// Returns a descriptive error string on empty `trusted_issuers`, missing
/// ref/commit, untrusted signer, signature/hash failure, corrupt pack, invalid
/// subpath, or non-directory root.
pub fn resolve_terrane_tree_verified(
    store_url: &str,
    domain_str: &str,
    reference: &str,
    subpath: &str,
    trusted_issuers: &[String],
    allow_local_daemon_signer: bool,
) -> Result<ResolvedTree, String> {
    let store_dir = parse_store_dir(store_url)?;
    let store: Arc<dyn ObjectStore> = Arc::new(
        FsStore::open(&store_dir)
            .map_err(|e| format!("open Terrane FsStore {}: {e}", store_dir.display()))?,
    );
    block_on_store(resolve_terrane_tree_verified_from_store(
        store,
        domain_str,
        reference,
        subpath,
        trusted_issuers,
        allow_local_daemon_signer,
    ))
}

async fn resolve_terrane_tree_verified_from_store(
    store: Arc<dyn ObjectStore>,
    domain_str: &str,
    reference: &str,
    subpath: &str,
    trusted_issuers: &[String],
    allow_local_daemon_signer: bool,
) -> Result<ResolvedTree, String> {
    let (issuer_key_bytes, allowed_hex) =
        parse_trusted_issuer_keys(trusted_issuers, allow_local_daemon_signer)?;
    let domain = parse_sandbox_domain(domain_str)?;
    let cfg = CatalogClientConfig {
        issuer_keys: issuer_key_bytes,
        ..CatalogClientConfig::default()
    };
    let backing = Arc::new(DemandTreeBacking::new(store, domain, cfg).await?);

    let commit_digest = if let Ok(digest) = parse_digest(reference) {
        digest
    } else if reference.len() == 64
        && let Ok(raw) = hex_decode(reference)
        && let Ok(digest) = Digest::try_from(raw.as_slice())
    {
        digest
    } else {
        let ref_name = parse_terrane_ref_name(reference)?;
        let Some(digest) = resolve_ref_from_catalog(&backing, &ref_name).await? else {
            return Err(format!(
                "Terrane ref `{reference}` not found in domain `{domain_str}`"
            ));
        };
        digest
    };

    // 1. Demand-load & cryptographically verify the commit object + issuer policy.
    let commit_bytes = backing
        .load_object(Kind::Commit, commit_digest)
        .await?
        .ok_or_else(|| {
            format!(
                "Terrane commit `{}` not found",
                format_digest(&commit_digest)
            )
        })?;
    if object_id(Kind::Commit, &commit_bytes) != commit_digest {
        return Err("Terrane commit digest mismatch".to_string());
    }
    let commit = decode_commit(&commit_bytes).map_err(|e| format!("decode commit: {e}"))?;
    let pre = preimage(&commit).map_err(|e| format!("commit preimage: {e}"))?;
    if !Ed25519StrictScheme.verify(&commit.signer, &pre, &commit.signature) {
        return Err(format!(
            "Terrane commit `{}` failed Ed25519 signature verification",
            format_digest(&commit_digest)
        ));
    }

    let signer_hex = hex_encode(&commit.signer);
    if !allowed_hex.contains(&signer_hex) {
        return Err(format!(
            "Terrane commit `{}` signed by untrusted key `{signer_hex}`",
            format_digest(&commit_digest)
        ));
    }

    // 2. Demand-load ONLY the Prolly tree `Kind::Node` objects reachable from
    //    `commit.tree`, verify canonical Prolly structure, and narrow to `subpath`.
    //    ZERO file chunks or manifests are downloaded here.
    let mut node_objects: BTreeMap<Digest, Vec<u8>> = BTreeMap::new();
    let mut pending_nodes: Vec<Digest> = vec![commit.tree];
    while let Some(node_id) = pending_nodes.pop() {
        if node_objects.contains_key(&node_id) {
            continue;
        }
        let node_bytes = backing
            .load_object(Kind::Node, node_id)
            .await?
            .ok_or_else(|| format!("Terrane tree node `{}` not found", format_digest(&node_id)))?;
        if let Ok(decoded_node) = decode_node(&node_bytes) {
            match decoded_node {
                StoredNode::Leaf(entries) => {
                    for (_, entry) in entries {
                        if let StoredEntry::Dir(child_root) = entry {
                            pending_nodes.push(child_root);
                        }
                    }
                }
                StoredNode::Inner { children, .. } => {
                    for child in children {
                        pending_nodes.push(child.id);
                    }
                }
            }
        }
        node_objects.insert(node_id, node_bytes);
    }

    let full_tree = tree_load(&mut |id| node_objects.get(id).cloned(), &commit.tree, 128)
        .map_err(|e| format!("load canonical Terrane tree: {e}"))?;
    let _ = tree_depth(&full_tree);

    let narrowed = if subpath.is_empty() {
        full_tree
    } else {
        select_subpath(&full_tree, subpath)?
    };
    if !matches!(narrowed, Node::Dir(_)) {
        return Err(format!(
            "Terrane subpath `{subpath}` must resolve to a directory"
        ));
    }

    // 3. Stream verified file chunks (O(1 chunk) RAM, zero sealed-cache writes)
    //    to compute canonical `file_id = BLAKE3("terrane-file-v1\0" || bytes)`
    //    expected by `terrane-cached`, `terrane-seal`, and `terrane-fuse`.
    let sealed_map = compute_sealed_file_ids(&narrowed, &backing).await?;
    let sealed_set: BTreeSet<Digest> = sealed_map.values().copied().collect();
    let sealed_file_ids: Vec<Digest> = sealed_set.into_iter().collect();

    let structural_index = IndexBuilder::compile(&narrowed, |cref| {
        sealed_map.get(cref).copied().unwrap_or(Digest::ZERO)
    })
    .map_err(|e| format!("compile Terrane structural index: {e}"))?;
    let _view = IndexView::validate(&structural_index)
        .map_err(|e| format!("validate Terrane structural index: {e}"))?;

    Ok(ResolvedTree {
        commit_hex: format_digest(&commit_digest),
        tree: narrowed,
        structural_index,
        sealed_file_ids,
        backing,
    })
}

/// Convenience wrapper for [`resolve_terrane_tree_verified`] trusting the local
/// host daemon's persistent signer key (failing closed if absent).
///
/// # Errors
/// Propagates any missing-key, resolution, or verification failure.
pub fn resolve_terrane_tree(
    store_url: &str,
    domain_str: &str,
    reference: &str,
    subpath: &str,
) -> Result<ResolvedTree, String> {
    let local_issuer = local_daemon_signer_pubkey_hex().ok_or_else(|| {
        "local daemon Terrane signing key not present; pass explicit trusted_issuers".to_string()
    })?;
    resolve_terrane_tree_verified(
        store_url,
        domain_str,
        reference,
        subpath,
        &[local_issuer],
        true,
    )
}

fn parse_pack_id_from_key(key: &str) -> Option<Digest> {
    if let Ok(StoreKey::Pack { id, .. }) = StoreKey::parse(key) {
        return Some(id);
    }
    if let Ok(WalKey::DeltaPack { id, .. }) = WalKey::parse(key) {
        return Some(id);
    }
    let leaf = key.rsplit('/').next()?;
    let stem = leaf.strip_suffix(".pack")?;
    let (id_hex, _nonce) = stem.split_once('-')?;
    let raw = hex_decode(id_hex).ok()?;
    Digest::try_from(raw.as_slice()).ok()
}

async fn compute_sealed_file_ids(
    tree: &Node,
    backing: &DemandTreeBacking,
) -> Result<BTreeMap<ContentRef, Digest>, String> {
    let mut sealed_ids = BTreeMap::new();
    let mut stack = vec![tree];
    let profile = ChunkerProfile::production();

    while let Some(node) = stack.pop() {
        match node {
            Node::Dir(entries) => {
                for (_, child) in entries {
                    stack.push(child);
                }
            }
            Node::File { content, size, .. } => {
                if sealed_ids.contains_key(content) {
                    continue;
                }
                let mut hasher = blake3::Hasher::new();
                hasher.update(FILE_DOMAIN.as_bytes());
                hasher.update(&[0x00]);
                match *content {
                    ContentRef::Inline(chunk_id) => {
                        let raw = backing
                            .load_object(Kind::Chunk, chunk_id)
                            .await?
                            .ok_or_else(|| {
                                format!(
                                    "missing inline chunk {} for mount index",
                                    format_digest(&chunk_id)
                                )
                            })?;
                        if raw.len() as u64 != *size {
                            return Err(format!(
                                "inline chunk {} length {} != tree size {size}",
                                format_digest(&chunk_id),
                                raw.len()
                            ));
                        }
                        hasher.update(&raw);
                    }
                    ContentRef::Chunked(manifest_id) => {
                        let raw = backing
                            .load_object(Kind::Manifest, manifest_id)
                            .await?
                            .ok_or_else(|| {
                                format!(
                                    "missing manifest {} for mount index",
                                    format_digest(&manifest_id)
                                )
                            })?;
                        let manifest = decode_manifest(&raw)
                            .map_err(|e| format!("decode manifest for mount index: {e}"))?;
                        if !manifest.shaped(&profile) {
                            return Err(format!(
                                "manifest {} failed shape check for mount index",
                                format_digest(&manifest_id)
                            ));
                        }
                        if manifest.size != *size {
                            return Err(format!(
                                "manifest {} size {} != tree size {size}",
                                format_digest(&manifest_id),
                                manifest.size
                            ));
                        }
                        let mut seen_bytes = 0u64;
                        for (chunk_id, expected_len) in manifest.chunks {
                            let chunk_raw = backing
                                .load_object(Kind::Chunk, chunk_id)
                                .await?
                                .ok_or_else(|| {
                                    format!(
                                        "missing chunk {} for mount index",
                                        format_digest(&chunk_id)
                                    )
                                })?;
                            if chunk_raw.len() as u64 != expected_len {
                                return Err(format!(
                                    "chunk {} length {} != manifest length {expected_len}",
                                    format_digest(&chunk_id),
                                    chunk_raw.len()
                                ));
                            }
                            hasher.update(&chunk_raw);
                            seen_bytes = seen_bytes.saturating_add(expected_len);
                        }
                        if seen_bytes != manifest.size {
                            return Err(format!(
                                "manifest {} chunk sum {seen_bytes} != declared size {}",
                                format_digest(&manifest_id),
                                manifest.size
                            ));
                        }
                    }
                }
                sealed_ids.insert(*content, Digest::new(*hasher.finalize().as_bytes()));
            }
            Node::Symlink(_) => {}
        }
    }

    Ok(sealed_ids)
}

fn select_subpath(root: &Node, subpath: &str) -> Result<Node, String> {
    let mut current = root;
    for seg in subpath.split('/').filter(|s| !s.is_empty()) {
        if seg == "." || seg == ".." {
            return Err(format!("invalid subpath segment `{seg}`"));
        }
        let Node::Dir(entries) = current else {
            return Err(format!("subpath `{subpath}` traverses non-directory"));
        };
        let Some((_, child)) = entries
            .iter()
            .find(|(name, _)| name.as_slice() == seg.as_bytes())
        else {
            return Err(format!("subpath `{subpath}` not found in Terrane tree"));
        };
        current = child;
    }
    Ok(current.clone())
}

/// Checks out a verified [`ResolvedTree`] into an empty or absent `target_dir`
/// using strictly descriptor-relative operations (`terrane-checkout`), reading
/// file payloads on demand, and optionally writes the validated binary
/// structural index to `index_out`.
///
/// # Errors
/// Returns a descriptive error string if checkout or index persistence fails.
pub fn materialize_terrane_tree(
    resolved: &ResolvedTree,
    target_dir: &Path,
    index_out: Option<&Path>,
) -> Result<(), String> {
    execute_checkout(target_dir, &resolved.tree, |cref| {
        resolved.read_content(cref)
    })
    .map_err(|e| format!("checkout Terrane tree to {}: {e}", target_dir.display()))?;
    if let Some(idx_path) = index_out {
        if let Some(parent) = idx_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(idx_path, &resolved.structural_index)
            .map_err(|e| format!("write structural index {}: {e}", idx_path.display()))?;
    }
    Ok(())
}

/// Maximum number of content digests sent in one `AcquireLease` or
/// `ExtendLease` frame (~573 KiB CBOR, safely under `MAX_IPC_FRAME = 1 MiB`).
const LEASE_BATCH_KEYS: usize = 16_384;

/// Acquires a durable lease from `terrane-cached` over `terrane-host-ipc`
/// pinning all `keys` for `ttl_secs`, preventing S3-FIFO eviction while a
/// sandbox mount is active.
///
/// Returns `Ok(Some(lease_id))` on success, or `Ok(None)` if `cache.sock` is
/// unreachable.
///
/// # Errors
/// Returns an error string if the cache daemon returned a protocol error.
pub fn try_acquire_cache_lease(
    ipc_dir: &Path,
    keys: &[Digest],
    ttl_secs: u64,
) -> Result<Option<u64>, String> {
    try_acquire_cache_lease_delegated(ipc_dir, keys, ttl_secs, None)
}

/// Acquires a durable lease from `terrane-cached` over `terrane-host-ipc`
/// pinning all `keys` for `ttl_secs` with optional root-only `delegate_uid`
/// ownership delegation (e.g. to `terrane-fuse`), paginating large key sets
/// across `ExtendLease` RPCs.
///
/// # Errors
/// Returns an error string if the cache daemon returned a protocol error.
pub fn try_acquire_cache_lease_delegated(
    ipc_dir: &Path,
    keys: &[Digest],
    ttl_secs: u64,
    delegate_uid: Option<u32>,
) -> Result<Option<u64>, String> {
    if keys.is_empty() {
        return Ok(None);
    }
    let cache_sock = ipc_dir.join("cache.sock");
    let Ok(stream) = UnixStream::connect(&cache_sock) else {
        return Ok(None);
    };
    let mut chunks = keys.chunks(LEASE_BATCH_KEYS);
    let first_batch = chunks.next().unwrap_or(&[]);
    let req = CacheRequest::AcquireLease {
        keys: first_batch.to_vec(),
        ttl_secs,
        delegate_uid,
    };
    send_cache_request(stream.as_fd(), &req)
        .map_err(|e| format!("send AcquireLease to terrane-cached: {e}"))?;
    let (resp, _fd) = recv_cache_response(stream.as_fd())
        .map_err(|e| format!("recv AcquireLease from terrane-cached: {e}"))?;
    let lease_id = match resp {
        CacheResponse::LeaseAcquired { lease_id, .. } => lease_id,
        CacheResponse::Error { code, message } => {
            return Err(format!(
                "terrane-cached AcquireLease error ({code:?}): {message}"
            ));
        }
        other => {
            return Err(format!(
                "unexpected terrane-cached AcquireLease reply: {other:?}"
            ));
        }
    };

    for batch in chunks {
        let ext_req = CacheRequest::ExtendLease {
            lease_id,
            keys: batch.to_vec(),
        };
        if let Err(err) = send_cache_request(stream.as_fd(), &ext_req) {
            release_cache_lease(ipc_dir, lease_id);
            return Err(format!("send ExtendLease to terrane-cached: {err}"));
        }
        let (ext_resp, _) = match recv_cache_response(stream.as_fd()) {
            Ok(pair) => pair,
            Err(err) => {
                release_cache_lease(ipc_dir, lease_id);
                return Err(format!("recv ExtendLease from terrane-cached: {err}"));
            }
        };
        match ext_resp {
            CacheResponse::LeaseExtended { .. } => {}
            CacheResponse::Error { code, message } => {
                release_cache_lease(ipc_dir, lease_id);
                return Err(format!(
                    "terrane-cached ExtendLease error ({code:?}): {message}"
                ));
            }
            other => {
                release_cache_lease(ipc_dir, lease_id);
                return Err(format!(
                    "unexpected terrane-cached ExtendLease reply: {other:?}"
                ));
            }
        }
    }
    Ok(Some(lease_id))
}

/// Extends an existing `terrane-cached` lease (`ExtendLease`) with additional
/// content/sealed-file digests, paginating across `LEASE_BATCH_KEYS` batches.
///
/// Must be called **before** updating a following-mode `terrane-fuse`
/// `.trnindex` and sending `SIGHUP`, so the running `terrane-fuse` process
/// (which continues to use its startup `--lease` ID) already has every new
/// file pinned when the `MOVE_MOUNT_BENEATH` generation opens files.
///
/// # Errors
/// Returns an error string if `cache.sock` cannot be reached or `terrane-cached`
/// returns a protocol error.
pub fn extend_cache_lease(ipc_dir: &Path, lease_id: u64, keys: &[Digest]) -> Result<u64, String> {
    if keys.is_empty() {
        return Ok(0);
    }
    let cache_sock = ipc_dir.join("cache.sock");
    let stream = UnixStream::connect(&cache_sock)
        .map_err(|e| format!("connect {}: {e}", cache_sock.display()))?;
    let mut last_count = 0u64;
    for batch in keys.chunks(LEASE_BATCH_KEYS) {
        let ext_req = CacheRequest::ExtendLease {
            lease_id,
            keys: batch.to_vec(),
        };
        send_cache_request(stream.as_fd(), &ext_req)
            .map_err(|e| format!("send ExtendLease to terrane-cached: {e}"))?;
        let (ext_resp, _) = recv_cache_response(stream.as_fd())
            .map_err(|e| format!("recv ExtendLease from terrane-cached: {e}"))?;
        match ext_resp {
            CacheResponse::LeaseExtended { key_count, .. } => {
                last_count = key_count;
            }
            CacheResponse::Error { code, message } => {
                return Err(format!(
                    "terrane-cached ExtendLease error ({code:?}): {message}"
                ));
            }
            other => {
                return Err(format!(
                    "unexpected terrane-cached ExtendLease reply: {other:?}"
                ));
            }
        }
    }
    Ok(last_count)
}

/// Releases a previously acquired `terrane-cached` lease (`ReleaseLease`),
/// starting its configured grace period before S3-FIFO may evict its keys.
pub fn release_cache_lease(ipc_dir: &Path, lease_id: u64) {
    let cache_sock = ipc_dir.join("cache.sock");
    let Ok(stream) = UnixStream::connect(&cache_sock) else {
        return;
    };
    let req = CacheRequest::ReleaseLease { lease_id };
    if send_cache_request(stream.as_fd(), &req).is_ok() {
        let _ = recv_cache_response(stream.as_fd());
    }
}

/// Magic header framing a content-addressed Terrane workspace seed pack stream.
const SEED_PACK_MAGIC: &[u8; 8] = b"TRNSEED1";

/// Maximum serialized Terrane seed pack accepted over `daemon.sock` (512 MiB).
const MAX_SEED_PACK_BYTES: u64 = 512 * 1024 * 1024;

/// Decoded, BLAKE3-verified Terrane workspace seed pack ready for checkout.
#[derive(Debug, Clone)]
pub struct DecodedSeedPack {
    /// Canonical Prolly tree root (`Node::Dir`).
    pub tree: Node,
    /// Verified object table (chunks, manifests, and tree nodes).
    pub objects: BTreeMap<Digest, Vec<u8>>,
}

impl DecodedSeedPack {
    /// Reads and verifies the file bytes referenced by `cref`.
    ///
    /// # Errors
    /// Returns an I/O error if any chunk or manifest is missing or corrupt.
    pub fn read_content(&self, cref: &ContentRef) -> io::Result<Vec<u8>> {
        read_file(|id| self.objects.get(id).cloned(), cref).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("read seed content: {e}"),
            )
        })
    }
}

/// Scans `source_dir` through `terrane-checkout` (enforcing Terrane's canonical
/// tree model), deduplicates chunks into a data `terrane-pack` and
/// manifests/Prolly nodes into a metadata `terrane-pack`, and streams the framed
/// `TRNSEED1` payload into `writer`.
///
/// # Errors
/// Returns an I/O error if scanning `source_dir`, encoding the Terrane packs,
/// or writing to `writer` fails.
pub fn write_seed_pack(source_dir: &Path, writer: &mut impl Write) -> io::Result<()> {
    let mut data_builder = PackBuilder::new();
    let mut meta_builder = PackBuilder::new();
    let mut seen_ids: BTreeSet<Digest> = BTreeSet::new();
    let mut has_data = false;

    let found = scan_directory(source_dir, |bytes| {
        let (content_ref, stored_objects) = store_file(bytes)
            .map_err(|err| CheckoutError::Content(format!("chunk seed file: {err}")))?;
        for obj in stored_objects {
            if !seen_ids.insert(obj.id) {
                continue;
            }
            let body = PackBody {
                kind: obj.kind,
                id: obj.id,
                codec: PackCodec::Raw,
                stored: obj.body,
            };
            match obj.kind {
                Kind::Chunk => {
                    has_data = true;
                    data_builder.add(body).map_err(|err| {
                        CheckoutError::Content(format!("pack seed chunk: {err:?}"))
                    })?;
                }
                Kind::Manifest => {
                    meta_builder.add(body).map_err(|err| {
                        CheckoutError::Content(format!("pack seed manifest: {err:?}"))
                    })?;
                }
                other => {
                    return Err(CheckoutError::Content(format!(
                        "unexpected seed object kind {other:?}"
                    )));
                }
            }
        }
        Ok(content_ref)
    })
    .map_err(|e| io::Error::other(format!("scan seed directory {}: {e}", source_dir.display())))?;

    let tree = ingest_root(&found).map_err(|bad_path| {
        let joined = bad_path
            .iter()
            .map(|seg| String::from_utf8_lossy(seg))
            .collect::<Vec<_>>()
            .join("/");
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("seed directory contains unsupported entry `{joined}`"),
        )
    })?;

    let tree_root = root_id(&tree)
        .map_err(|e| io::Error::other(format!("compute seed Prolly root id: {e}")))?;
    let tree_nodes = written_nodes(&tree)
        .map_err(|e| io::Error::other(format!("encode seed Prolly nodes: {e}")))?;
    for obj in tree_nodes {
        if !seen_ids.insert(obj.id) {
            continue;
        }
        meta_builder
            .add(PackBody {
                kind: obj.kind,
                id: obj.id,
                codec: PackCodec::Raw,
                stored: obj.body,
            })
            .map_err(|e| io::Error::other(format!("pack seed tree node: {e:?}")))?;
    }

    let (data_pack_id, data_pack_bytes) = if has_data {
        let bytes = data_builder
            .close()
            .map_err(|e| io::Error::other(format!("close Terrane seed data pack: {e:?}")))?;
        (object_id(Kind::Pack, &bytes), bytes)
    } else {
        (Digest::new([0u8; 32]), Vec::new())
    };
    let meta_pack_bytes = meta_builder
        .close()
        .map_err(|e| io::Error::other(format!("close Terrane seed metadata pack: {e:?}")))?;
    let meta_pack_id = object_id(Kind::Pack, &meta_pack_bytes);

    writer.write_all(SEED_PACK_MAGIC)?;
    writer.write_all(tree_root.as_bytes())?;
    write_framed_pack(writer, &data_pack_id, &data_pack_bytes)?;
    write_framed_pack(writer, &meta_pack_id, &meta_pack_bytes)?;
    Ok(())
}

fn write_framed_pack(writer: &mut impl Write, id: &Digest, bytes: &[u8]) -> io::Result<()> {
    writer.write_all(id.as_bytes())?;
    let len = u64::try_from(bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "seed pack length overflow"))?;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(bytes)?;
    Ok(())
}

fn read_and_verify_framed_pack(
    reader: &mut impl Read,
    codec: &HardenedZstdCodec,
    allow_empty: bool,
    objects: &mut BTreeMap<Digest, Vec<u8>>,
) -> io::Result<()> {
    let mut id_raw = [0u8; 32];
    reader.read_exact(&mut id_raw)?;
    let pack_id = Digest::new(id_raw);

    let mut len_buf = [0u8; 8];
    reader.read_exact(&mut len_buf)?;
    let len_u64 = u64::from_le_bytes(len_buf);
    if len_u64 == 0 {
        if allow_empty {
            return Ok(());
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing required Terrane seed metadata pack",
        ));
    }
    if len_u64 > MAX_SEED_PACK_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Terrane seed pack length {len_u64} exceeds {MAX_SEED_PACK_BYTES}"),
        ));
    }
    let len = usize::try_from(len_u64)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "seed pack length overflow"))?;

    let mut pack_bytes = vec![0u8; len];
    reader.read_exact(&mut pack_bytes)?;

    let _idx = PackVerifier::verify(pack_id, &pack_bytes, codec).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Terrane seed pack verification failed: {e:?}"),
        )
    })?;
    let bodies = PackScanner::scan(&pack_bytes).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("scan Terrane seed pack: {e:?}"),
        )
    })?;

    for body in bodies {
        let decoded = match body.codec {
            PackCodec::Raw => body.stored,
            PackCodec::Zstd => terrane_pack::ZstdCodec::decompress_bounded(
                codec,
                &body.stored,
                max_decompressed(body.kind),
            )
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("decompress Terrane seed object: {e:?}"),
                )
            })?,
        };
        if object_id(body.kind, &decoded) != body.id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Terrane seed object digest mismatch",
            ));
        }
        objects.insert(body.id, decoded);
    }
    Ok(())
}

/// Reads a framed `TRNSEED1` stream from `reader`, cryptographically verifies
/// both data and metadata packs, every object digest (including bounded Zstd
/// frames), and the canonical Prolly tree rooted at `tree_root`.
///
/// # Errors
/// Returns an I/O error on bad magic, oversized payload, pack/object digest
/// mismatch, or corrupt tree structure.
pub fn read_seed_pack(reader: &mut impl Read) -> io::Result<DecodedSeedPack> {
    let mut magic = [0u8; 8];
    reader.read_exact(&mut magic)?;
    if &magic != SEED_PACK_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Terrane seed pack header magic",
        ));
    }

    let mut root_raw = [0u8; 32];
    reader.read_exact(&mut root_raw)?;
    let tree_root = Digest::new(root_raw);

    let codec = HardenedZstdCodec::default();
    let mut objects = BTreeMap::new();
    read_and_verify_framed_pack(reader, &codec, true, &mut objects)?;
    read_and_verify_framed_pack(reader, &codec, false, &mut objects)?;

    let tree = tree_load(&mut |id| objects.get(id).cloned(), &tree_root, 128).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("load Terrane seed Prolly tree: {e}"),
        )
    })?;
    if !matches!(tree, Node::Dir(_)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Terrane seed root must be a directory",
        ));
    }

    Ok(DecodedSeedPack { tree, objects })
}

/// Probes Terrane store and host daemon IPC readiness for `aos sandbox limits`.
#[must_use]
pub fn probe_terrane_health(policy: &TerranePolicy) -> Value {
    let store_initialized = parse_store_dir(&policy.store)
        .ok()
        .is_some_and(|dir| dir.join("objects").join("f_STORE.obj").is_file());

    let ipc_dir = Path::new(&policy.ipc_dir);
    let cache_sock = ipc_dir.join("cache.sock");
    let seal_sock = ipc_dir.join("seal.sock");
    let cache_socket_ready = UnixStream::connect(&cache_sock).is_ok() || cache_sock.exists();
    let seal_socket_ready = UnixStream::connect(&seal_sock).is_ok() || seal_sock.exists();

    json!({
        "enabled": policy.enabled,
        "store": policy.store,
        "store_initialized": store_initialized,
        "ipc_dir": policy.ipc_dir,
        "cache_socket_ready": cache_socket_ready,
        "seal_socket_ready": seal_socket_ready,
        "domains": policy.domains,
        "issuers": policy.issuers,
        "daemon_signer_pubkey": local_daemon_signer_pubkey_hex(),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::future::Future;
    use std::os::unix::fs::PermissionsExt;
    use std::pin::Pin;
    use std::sync::Mutex;

    use terrane_store::{GetResult, HeadResult, ListEntry, StoreError, SwapOutcome};

    use super::*;

    #[derive(Debug, Default)]
    struct IoStats {
        pack_get_calls: usize,
        pack_get_bytes: u64,
        pack_get_range_calls: usize,
        pack_get_range_bytes: u64,
        idx_reads: BTreeMap<String, usize>,
    }

    struct CountingStore {
        inner: FsStore,
        stats: Mutex<IoStats>,
    }

    impl CountingStore {
        fn new(inner: FsStore) -> Self {
            Self {
                inner,
                stats: Mutex::new(IoStats::default()),
            }
        }

        fn snapshot(&self) -> (usize, u64, usize, u64, BTreeMap<String, usize>) {
            let s = self.stats.lock().unwrap();
            (
                s.pack_get_calls,
                s.pack_get_bytes,
                s.pack_get_range_calls,
                s.pack_get_range_bytes,
                s.idx_reads.clone(),
            )
        }
    }

    impl ObjectStore for CountingStore {
        fn get<'life0, 'life1, 'async_trait>(
            &'life0 self,
            key: &'life1 str,
        ) -> Pin<
            Box<dyn Future<Output = Result<Option<GetResult>, StoreError>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                let res = self.inner.get(key).await?;
                let mut stats = self.stats.lock().unwrap();
                if key.ends_with(".pack") {
                    stats.pack_get_calls += 1;
                    if let Some(ref got) = res {
                        stats.pack_get_bytes =
                            stats.pack_get_bytes.saturating_add(got.value.len() as u64);
                    }
                } else if key.ends_with(".idx") {
                    *stats.idx_reads.entry(key.to_string()).or_insert(0) += 1;
                }
                Ok(res)
            })
        }

        fn get_range<'life0, 'life1, 'async_trait>(
            &'life0 self,
            key: &'life1 str,
            offset: u64,
            len: u64,
        ) -> Pin<Box<dyn Future<Output = Result<Option<Bytes>, StoreError>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                let res = self.inner.get_range(key, offset, len).await?;
                if key.ends_with(".pack") {
                    let mut stats = self.stats.lock().unwrap();
                    stats.pack_get_range_calls += 1;
                    if let Some(ref got) = res {
                        stats.pack_get_range_bytes =
                            stats.pack_get_range_bytes.saturating_add(got.len() as u64);
                    }
                }
                Ok(res)
            })
        }

        fn head<'life0, 'life1, 'async_trait>(
            &'life0 self,
            key: &'life1 str,
        ) -> Pin<
            Box<dyn Future<Output = Result<Option<HeadResult>, StoreError>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { self.inner.head(key).await })
        }

        fn create<'life0, 'life1, 'async_trait>(
            &'life0 self,
            key: &'life1 str,
            value: Bytes,
        ) -> Pin<Box<dyn Future<Output = Result<CreateOutcome, StoreError>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { self.inner.create(key, value).await })
        }

        fn swap<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            key: &'life1 str,
            expected_etag: &'life2 str,
            value: Bytes,
        ) -> Pin<Box<dyn Future<Output = Result<SwapOutcome, StoreError>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { self.inner.swap(key, expected_etag, value).await })
        }

        fn delete<'life0, 'life1, 'async_trait>(
            &'life0 self,
            key: &'life1 str,
        ) -> Pin<Box<dyn Future<Output = Result<u64, StoreError>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { self.inner.delete(key).await })
        }

        fn list_prefix<'life0, 'life1, 'async_trait>(
            &'life0 self,
            prefix: &'life1 str,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<ListEntry>, StoreError>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { self.inner.list_prefix(prefix).await })
        }
    }

    #[test]
    fn signing_key_atomic_0600_creation_and_fail_closed_checks() {
        let tmp = tempfile::tempdir().unwrap();
        let key_path = tmp.path().join("keys/terrane-signer.key");

        // Atomic creation sets strict 0o600 permissions and persists across reloads.
        let k1 = load_or_create_signing_key_at(&key_path).unwrap();
        let meta = fs::symlink_metadata(&key_path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let k2 = load_or_create_signing_key_at(&key_path).unwrap();
        assert_eq!(k1.to_bytes(), k2.to_bytes());

        // Overly permissive mode must fail closed.
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_or_create_signing_key_at(&key_path).is_err());
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

        // Symlinked key path must fail closed (`O_NOFOLLOW`).
        let link_path = tmp.path().join("keys/symlink.key");
        std::os::unix::fs::symlink(&key_path, &link_path).unwrap();
        assert!(load_or_create_signing_key_at(&link_path).is_err());

        // Unwritable parent path (a regular file) must fail closed, never ephemeral.
        let blocker = tmp.path().join("not-a-dir");
        fs::write(&blocker, b"x").unwrap();
        assert!(load_or_create_signing_key_at(&blocker.join("key")).is_err());
    }

    #[test]
    fn demand_driven_idx_get_range_skips_file_chunks_and_enforces_trusted_issuers() {
        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp.path().join("store");
        let store_url = format!("file://{}", store_dir.display());
        let src = tmp.path().join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::create_dir_all(src.join("unrelated")).unwrap();

        let key_path = tmp.path().join("signer.key");
        let signing_key = load_or_create_signing_key_at(&key_path).unwrap();
        let issuer_hex = hex_encode(&signing_key.verifying_key().to_bytes());
        let trusted = vec![issuer_hex];

        // Large incompressible unrelated sibling file in the same data pack so
        // full-pack reads transfer >256 KiB even under Zstd compression, while
        // demand-driven `sub` resolution transfers ONLY the commit + Prolly tree
        // metadata (ZERO file chunks before FUSE starts!).
        let mut large_unrelated = vec![0u8; 256 * 1024];
        fill_os_random(&mut large_unrelated).unwrap();
        fs::write(src.join("unrelated/big.bin"), &large_unrelated).unwrap();
        fs::write(src.join("sub/target.txt"), b"v1-small-target\n").unwrap();

        let pub1 = publish_dir_to_terrane_with_key(
            &store_url,
            "public",
            "heads/demo",
            &src,
            "tester",
            "v1",
            &signing_key,
        )
        .unwrap();

        // Publish a second commit so ref resolution exercises multi-commit DAG
        // ancestor loading (`load_candidate_commit_ancestors`).
        fs::write(src.join("sub/target.txt"), b"v2-small-target\n").unwrap();
        let pub2 = publish_dir_to_terrane_with_key(
            &store_url,
            "public",
            "heads/demo",
            &src,
            "tester",
            "v2",
            &signing_key,
        )
        .unwrap();
        assert_ne!(pub1.commit, pub2.commit);

        // Empty `trusted_issuers` MUST fail closed (no silent trust-all fallback).
        let empty_err =
            resolve_terrane_tree_verified(&store_url, "public", "heads/demo", "sub", &[], true);
        assert!(empty_err.is_err(), "empty trusted_issuers must fail closed");

        // Compute total on-disk `.pack` size across the store's WAL delta packs.
        let fs_store = FsStore::open(&store_dir).unwrap();
        let (total_pack_bytes, idx_keys) = block_on_store(async {
            let entries = fs_store
                .list_prefix("public/wal/")
                .await
                .map_err(|e| e.to_string())?;
            let mut pack_bytes = 0u64;
            let mut idxs = Vec::new();
            for entry in entries {
                if entry.key.ends_with(".pack") {
                    pack_bytes = pack_bytes.saturating_add(entry.size);
                } else if entry.key.ends_with(".idx") {
                    idxs.push(entry.key);
                }
            }
            Ok((pack_bytes, idxs))
        })
        .unwrap();
        assert!(total_pack_bytes > 200 * 1024);
        assert!(!idx_keys.is_empty());

        // 1. Resolve with `.idx` present: MUST use bounded `get_range` reads,
        //    ZERO full-pack `get` calls, and ZERO file-chunk downloads!
        let counting_ranged = Arc::new(CountingStore::new(FsStore::open(&store_dir).unwrap()));
        let ranged = block_on_store(resolve_terrane_tree_verified_from_store(
            Arc::clone(&counting_ranged) as Arc<dyn ObjectStore>,
            "public",
            "heads/demo",
            "sub",
            &trusted,
            false,
        ))
        .unwrap();

        let (pack_gets, pack_get_bytes, range_calls, range_bytes, idx_reads) =
            counting_ranged.snapshot();
        assert_eq!(pack_gets, 0, "indexed packs must not issue full-pack get()");
        assert_eq!(pack_get_bytes, 0);
        assert!(
            range_calls > 0,
            "indexed resolution must issue get_range() calls"
        );
        assert!(
            range_bytes < total_pack_bytes / 4,
            "range reads ({range_bytes} bytes) must be much smaller than total pack size ({total_pack_bytes} bytes)"
        );
        for (k, count) in &idx_reads {
            assert_eq!(*count, 1, "pack index `{k}` must be read at most once");
        }
        assert_eq!(ranged.commit_hex, pub2.commit);
        let Node::File { content, .. } = ranged.tree.child(b"target.txt").unwrap() else {
            panic!("expected sub/target.txt file");
        };
        // Demand read fetches the requested file chunk only when asked!
        assert_eq!(ranged.read_content(content).unwrap(), b"v2-small-target\n");

        // 2. Remove all `.idx` files and resolve again: MUST fall back cleanly to
        //    full-pack `get()` and produce an identical `ResolvedTree`.
        block_on_store(async {
            for idx_key in &idx_keys {
                fs_store.delete(idx_key).await.map_err(|e| e.to_string())?;
            }
            Ok(())
        })
        .unwrap();

        let counting_fallback = Arc::new(CountingStore::new(FsStore::open(&store_dir).unwrap()));
        let fallback = block_on_store(resolve_terrane_tree_verified_from_store(
            Arc::clone(&counting_fallback) as Arc<dyn ObjectStore>,
            "public",
            "heads/demo",
            "sub",
            &trusted,
            false,
        ))
        .unwrap();

        let (fb_pack_gets, fb_pack_bytes, fb_range_calls, _, _) = counting_fallback.snapshot();
        assert!(
            fb_pack_gets > 0 && fb_pack_bytes > range_bytes,
            "unindexed fallback must read full packs via get()"
        );
        assert_eq!(fb_range_calls, 0);
        assert_eq!(fallback.commit_hex, ranged.commit_hex);
        assert_eq!(fallback.tree, ranged.tree);
        assert_eq!(fallback.structural_index, ranged.structural_index);
        assert_eq!(fallback.sealed_file_ids, ranged.sealed_file_ids);
        let Node::File {
            content: fb_content,
            ..
        } = fallback.tree.child(b"target.txt").unwrap()
        else {
            panic!("expected sub/target.txt in fallback tree");
        };
        assert_eq!(
            fallback.read_content(fb_content).unwrap(),
            b"v2-small-target\n"
        );
    }
}
