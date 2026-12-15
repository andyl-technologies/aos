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
//! - **Real `terrane-store` backends**: reads and writes through `FsStore`
//!   (`file://` or absolute path) with per-resolve `.idx` pack-index caching,
//!   demand-driven [`ObjectStore::get_range`] frame loading (falling back
//!   cleanly to full-pack reads when `.idx` is absent), and support for both
//!   raw and hardened Zstd pack frames.
//! - **Commit issuer trust & WAL provenance**: verifies Ed25519 commit
//!   signatures against configured `aos.terrane.issuers` (fail-closed) and
//!   appends signed L0 WAL `ns = "refs"` segments on publication.
//! - **Sanitized sandbox exports (`publish_dir_to_terrane`)**: ingests a
//!   sandbox directory via `terrane-checkout` (stripping setuid/setgid, device
//!   nodes, FIFOs, ownership, and timestamps by construction), chunks files
//!   with FastCDC + BLAKE3, builds a canonical Prolly tree, signs an Ed25519
//!   commit, writes verified data/metadata packs and sibling indexes, and
//!   appends a signed `RefOp::Advance` WAL segment for the target ref.
//! - **Host-cache lease IPC (`acquire_cache_lease` / `release_cache_lease`)**:
//!   communicates with `terrane-cached` over `terrane-host-ipc` to pin sealed
//!   files for live sandboxes and prevent S3-FIFO eviction while mounted.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aos_sandbox_core::host_policy::TerranePolicy;
use aos_sandbox_core::layout::STATE_ROOT;
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use terrane_authz::{
    Ed25519TokenScheme, Envelope, Grant, Pattern, Proof, RootBlock, Verb, WRITER_ID_CLAIM_KEY,
    issue_token_ed25519,
};
use terrane_catalog::hotcache::{Hotcache, hotcache_digest};
use terrane_catalog::multimap::{
    Manifest, Record, decode_shard, overlay_attributed, resolve_latest_manifest_keyed,
    shard_digest, shard_tree_root,
};
use terrane_catalog::provenance::{ScopedLabel, TrustScope, Variant};
use terrane_catalog::recall::{
    RecallEntry, RecallSet, Snapshot, canonicalize_recalls, is_recalled,
};
use terrane_catalog::refs::{RefBinding, active_heads, pick_earliest_variant};
use terrane_catalog::retention::tombstone_supersedes;
use terrane_catalog::wal::{
    EntryKind, GENESIS_HASH, PulledSegment, SegmentHeader, WalEntry, WalSegment, Watermark,
    attribute_segment, merkle_root, segment_hash, segment_preimage,
};
use terrane_checkout::fs::{CheckoutError, execute_checkout, scan_directory};
use terrane_checkout::model::ingest_root;
use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::history::Commit;
use terrane_core::ident::{format_digest, hex_decode, hex_encode, object_id, parse_digest};
use terrane_core::refs::{REFS_NAMESPACE, RefName, RefOp, RefSpace, decode_ref_op, encode_ref_op};
use terrane_core::tree::Node;
use terrane_format::commit::{
    Ed25519StrictScheme, SignatureScheme, StoredCommit, commit_id, decode_commit, encode_commit,
    preimage,
};
use terrane_format::domain::Domain;
use terrane_format::keys::{CatalogKey, NONCE_BYTES, StoreKey};
use terrane_format::manifest::{decode_manifest, read_file, store_file};
use terrane_format::records::StoreRecord;
use terrane_format::tree_id::{root_id, tree_depth, written_nodes};
use terrane_format::tree_load::tree_load;
use terrane_format::wal_keys::WalKey;
use terrane_host_ipc::{CacheRequest, CacheResponse, recv_cache_response, send_cache_request};
use terrane_index::{IndexBuilder, IndexView, file_id};
use terrane_pack::{
    HardenedZstdCodec, IndexRow, PackBody, PackBuilder, PackCodec, PackScanner, PackVerifier,
    ZstdCodec, decode_index, encode_index, extract_frame, max_decompressed, span,
};
use terrane_store::{CreateOutcome, FsStore, ObjectStore};

/// Writer identifier used by `aos-sandbox` when appending L0 WAL segments.
const SANDBOX_WAL_WRITER: &[u8] = b"aos-sandbox";

/// Default TTL in seconds requested when acquiring a `terrane-cached` lease
/// for a mounted sandbox attachment (24 hours).
pub const SANDBOX_CACHE_LEASE_TTL_SECS: u64 = 86_400;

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

/// Verified, in-memory resolved Terrane tree ready for checkout or FUSE serving.
#[derive(Debug, Clone)]
pub struct ResolvedTree {
    /// Canonical `blake3:<64-hex>` commit digest.
    pub commit_hex: String,
    /// Canonical Prolly tree root (or narrowed subpath subtree).
    pub tree: Node,
    /// Compiled, validated binary `TRNINDEX` structural index bytes.
    pub structural_index: Vec<u8>,
    /// Sealed `file_id` digests for every regular file in `tree`.
    pub sealed_file_ids: Vec<Digest>,
    /// Verified object payloads keyed by content digest.
    objects: BTreeMap<Digest, Vec<u8>>,
}

impl ResolvedTree {
    /// Reads and verifies raw file bytes for `content_ref` from the resolved object map.
    ///
    /// # Errors
    /// Returns [`CheckoutError::Content`] if any chunk or manifest is missing or corrupt.
    pub fn read_content(&self, content_ref: &ContentRef) -> Result<Vec<u8>, CheckoutError> {
        read_file(|id| self.objects.get(id).cloned(), content_ref)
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

/// Returns the 64-lowercase-hex public verifying key of the local host daemon's
/// persistent Ed25519 Terrane signer if present on disk.
#[must_use]
pub fn local_daemon_signer_pubkey_hex() -> Option<String> {
    let key_path = Path::new(STATE_ROOT).join("terrane-signer.key");
    let raw = fs::read(key_path).ok()?;
    if raw.len() != 32 {
        return None;
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&raw);
    let key = SigningKey::from_bytes(&seed);
    Some(hex_encode(&key.verifying_key().to_bytes()))
}

/// Loads or initializes the host daemon's persistent Ed25519 commit signing key.
fn load_or_create_signing_key() -> Result<SigningKey, String> {
    let key_path = Path::new(STATE_ROOT).join("terrane-signer.key");
    if let Ok(raw) = fs::read(&key_path)
        && raw.len() == 32
    {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&raw);
        return Ok(SigningKey::from_bytes(&seed));
    }
    let mut seed = [0u8; 32];
    fill_os_random(&mut seed)?;
    if let Some(parent) = key_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut f) = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&key_path)
    {
        let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
        let _ = f.write_all(&seed);
        let _ = f.sync_all();
    } else if let Ok(raw) = fs::read(&key_path)
        && raw.len() == 32
    {
        seed.copy_from_slice(&raw);
    }
    Ok(SigningKey::from_bytes(&seed))
}

fn fill_os_random(buf: &mut [u8]) -> Result<(), String> {
    use std::io::Read;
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

/// Scans `source_dir` through `terrane-checkout` (enforcing Terrane's filesystem
/// tree model), builds chunks/manifests/Prolly nodes, signs an Ed25519 commit,
/// writes content-addressed data and metadata packs + indexes through `FsStore`,
/// and appends a signed L0 WAL `RefOp::Advance` entry for `ref_name`.
///
/// # Errors
/// Returns a descriptive error string if ingestion, packing, signing, or WAL
/// ref publication fails.
#[allow(clippy::too_many_arguments)]
pub fn publish_dir_to_terrane(
    store_url: &str,
    domain_str: &str,
    ref_raw: &str,
    source_dir: &Path,
    author: &str,
    message: &str,
) -> Result<PublishedCommit, String> {
    let store_dir = parse_store_dir(store_url)?;
    let store = FsStore::open(&store_dir)
        .map_err(|e| format!("open Terrane FsStore {}: {e}", store_dir.display()))?;
    let domain = parse_sandbox_domain(domain_str)?;
    let ref_name = parse_terrane_ref_name(ref_raw)?;

    let mut data_builder = PackBuilder::new();
    let mut meta_builder = PackBuilder::new();
    let mut file_count: u64 = 0;
    let mut total_bytes: u64 = 0;

    let found = scan_directory(source_dir, |bytes| {
        let (content_ref, stored_objects) = store_file(bytes)
            .map_err(|err| CheckoutError::Content(format!("chunk file: {err}")))?;
        file_count = file_count.saturating_add(1);
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
        for obj in stored_objects {
            let body = PackBody {
                kind: obj.kind,
                id: obj.id,
                codec: PackCodec::Raw,
                stored: obj.body,
            };
            match obj.kind {
                Kind::Chunk => {
                    data_builder
                        .add(body)
                        .map_err(|err| CheckoutError::Content(format!("pack chunk: {err:?}")))?;
                }
                Kind::Manifest => {
                    meta_builder
                        .add(body)
                        .map_err(|err| CheckoutError::Content(format!("pack manifest: {err:?}")))?;
                }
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
        meta_builder
            .add(PackBody {
                kind: obj.kind,
                id: obj.id,
                codec: PackCodec::Raw,
                stored: obj.body,
            })
            .map_err(|e| format!("pack tree node: {e:?}"))?;
    }

    let signing_key = load_or_create_signing_key()?;
    let signer_pub = signing_key.verifying_key().to_bytes().to_vec();
    let token_id = Digest::new(*blake3::hash(author.as_bytes()).as_bytes());
    let commit_time = now_unix_secs();

    let (commit_digest, next_seq) = block_on_store(async move {
        let catalog_id = ensure_store_catalog_id(&store).await?;
        let mut loader = DemandPackLoader::new();
        let parents =
            match resolve_ref_from_catalog(&store, &domain, &ref_name, &mut loader).await? {
                Some(parent_id) => vec![parent_id],
                None => Vec::new(),
            };

        let mut commit: StoredCommit = Commit {
            tree: tree_digest,
            parents: parents.clone(),
            author: author.to_string(),
            time: commit_time,
            message: message.to_string(),
            token: token_id,
            signer: signer_pub.clone(),
            signature: Vec::new(),
        };
        let msg_bytes = preimage(&commit).map_err(|e| format!("encode commit preimage: {e}"))?;
        commit.signature = Ed25519StrictScheme
            .sign(&signing_key.to_bytes(), &msg_bytes)
            .map_err(|e| format!("sign commit: {e}"))?;
        let commit_bytes = encode_commit(&commit).map_err(|e| format!("encode commit: {e}"))?;
        let commit_digest = commit_id(&commit).map_err(|e| format!("hash commit: {e}"))?;

        meta_builder
            .add(PackBody {
                kind: Kind::Commit,
                id: commit_digest,
                codec: PackCodec::Raw,
                stored: commit_bytes,
            })
            .map_err(|e| format!("pack commit: {e:?}"))?;

        // Crash-safe publication order: putPack -> putIndex (data first, then metadata) -> appendWal.
        if !data_builder.is_empty() {
            write_pack_and_index_async(&store, &domain, data_builder).await?;
        }
        write_pack_and_index_async(&store, &domain, meta_builder).await?;

        let (next_seq, prev_hash) =
            read_wal_head_async(&store, &domain, SANDBOX_WAL_WRITER).await?;
        let all_pat = Pattern::parse(b"**").ok_or_else(|| "parse wildcard pattern".to_string())?;
        let token = issue_token_ed25519(
            &signing_key,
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
        let entries_root =
            merkle_root(&entries).map_err(|e| format!("compute WAL entries root: {e}"))?;
        let mut seg = WalSegment {
            header: SegmentHeader {
                catalog_id,
                domain: domain.clone(),
                writer_id: SANDBOX_WAL_WRITER.to_vec(),
                seq: next_seq,
                prev_wal_hash: prev_hash,
                base_l1_epoch: 0,
                delta_packs: Vec::new(),
                token,
                segment_merkle_root: entries_root,
                filter_summary: Vec::new(),
                signer: signer_pub,
                signature: Vec::new(),
            },
            entries,
        };
        let seg_pre =
            segment_preimage(&seg.header).map_err(|e| format!("WAL header preimage: {e}"))?;
        seg.header.signature = Ed25519StrictScheme
            .sign(&signing_key.to_bytes(), &seg_pre)
            .map_err(|e| format!("sign WAL segment: {e}"))?;
        let seg_bytes = seg
            .encode()
            .map_err(|e| format!("encode WAL segment: {e}"))?;
        let wal_key = WalKey::Segment {
            domain: domain.clone(),
            writer: SANDBOX_WAL_WRITER.to_vec(),
            seq: next_seq,
        }
        .render()
        .map_err(|e| format!("render WAL key: {e}"))?;
        match store
            .create(&wal_key, Bytes::from(seg_bytes))
            .await
            .map_err(|e| format!("create WAL segment `{wal_key}`: {e}"))?
        {
            CreateOutcome::Created { .. } => {}
            CreateOutcome::Taken => {
                return Err(format!("WAL conflict writing `{wal_key}`"));
            }
        }

        Ok((commit_digest, next_seq))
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

async fn load_latest_manifest_async(
    store: &dyn ObjectStore,
    domain: &Domain,
    catalog_id: &[u8],
) -> Result<Option<Manifest>, String> {
    let dom_str = domain.render().map_err(|e| format!("render domain: {e}"))?;
    let snap_prefix = format!("{dom_str}/provenance/snapshots/");
    let snap_entries = store
        .list_prefix(&snap_prefix)
        .await
        .map_err(|e| format!("list snapshots `{snap_prefix}`: {e}"))?;
    let mut snapshot_slots: BTreeSet<(u64, u64)> = BTreeSet::new();
    for entry in snap_entries {
        if let Ok(CatalogKey::Snapshot {
            domain: snap_dom,
            epoch,
            seq,
        }) = CatalogKey::parse(&entry.key)
            && &snap_dom == domain
        {
            snapshot_slots.insert((epoch, seq));
        }
    }

    let manifest_prefix = format!("{dom_str}/manifests/");
    let manifest_entries = store
        .list_prefix(&manifest_prefix)
        .await
        .map_err(|e| format!("list manifests `{manifest_prefix}`: {e}"))?;
    let mut keyed: Vec<(Vec<u8>, Manifest)> = Vec::new();
    for entry in manifest_entries {
        if matches!(
            CatalogKey::parse(&entry.key),
            Ok(CatalogKey::Manifest { .. })
        ) && let Some(got) = store
            .get(&entry.key)
            .await
            .map_err(|e| format!("read manifest `{}`: {e}", entry.key))?
            && let Ok(m) = Manifest::decode(&got.value)
        {
            keyed.push((entry.key.into_bytes(), m));
        }
    }
    Ok(resolve_latest_manifest_keyed(
        catalog_id,
        domain,
        |m| snapshot_slots.contains(&(m.compactor_epoch, m.seq)),
        None,
        &keyed,
    ))
}

async fn read_wal_head_async(
    store: &dyn ObjectStore,
    domain: &Domain,
    writer_id: &[u8],
) -> Result<(u64, Digest), String> {
    let dom_str = domain.render().map_err(|e| format!("render domain: {e}"))?;
    let writer_str =
        std::str::from_utf8(writer_id).map_err(|e| format!("invalid writer UTF-8: {e}"))?;
    let prefix = format!("{dom_str}/wal/{writer_str}/");
    let entries = store
        .list_prefix(&prefix)
        .await
        .map_err(|e| format!("list WAL `{prefix}`: {e}"))?;
    let mut highest: Option<(u64, String)> = None;
    for entry in entries {
        if let Ok(WalKey::Segment { writer, seq, .. }) = WalKey::parse(&entry.key)
            && writer.as_slice() == writer_id
            && highest.as_ref().is_none_or(|(best, _)| seq > *best)
        {
            highest = Some((seq, entry.key));
        }
    }

    let store_key = StoreKey::Store
        .render()
        .map_err(|e| format!("render STORE key: {e}"))?;
    let catalog_id = match store
        .get(&store_key)
        .await
        .map_err(|e| format!("read STORE: {e}"))?
    {
        Some(got) => StoreRecord::decode(&got.value)
            .map(|r| r.catalog_id().to_vec())
            .unwrap_or_default(),
        None => Vec::new(),
    };
    let latest_manifest = load_latest_manifest_async(store, domain, &catalog_id).await?;
    let wm = latest_manifest
        .as_ref()
        .map_or(Watermark::EMPTY, |m| m.watermark_of(writer_id));

    if let Some((seq, key)) = highest
        && seq >= wm.seq
    {
        let Some(got) = store
            .get(&key)
            .await
            .map_err(|e| format!("read WAL segment `{key}`: {e}"))?
        else {
            return Err(format!("WAL segment `{key}` disappeared"));
        };
        let seg = WalSegment::decode(&got.value)
            .map_err(|e| format!("decode WAL segment `{key}`: {e}"))?;
        let prev_hash = segment_hash(&seg).map_err(|e| format!("hash WAL segment `{key}`: {e}"))?;
        return Ok((seq.saturating_add(1), prev_hash));
    }
    if wm.seq > 0 {
        return Ok((wm.seq.saturating_add(1), wm.wal_hash));
    }
    Ok((1, GENESIS_HASH))
}

async fn resolve_ref_from_catalog(
    store: &dyn ObjectStore,
    domain: &Domain,
    ref_name: &RefName,
    loader: &mut DemandPackLoader,
) -> Result<Option<Digest>, String> {
    let dom_str = domain.render().map_err(|e| format!("render domain: {e}"))?;

    let store_key = StoreKey::Store
        .render()
        .map_err(|e| format!("render STORE key: {e}"))?;
    let catalog_id = match store
        .get(&store_key)
        .await
        .map_err(|e| format!("read STORE: {e}"))?
    {
        Some(got) => StoreRecord::decode(&got.value)
            .map(|r| r.catalog_id().to_vec())
            .unwrap_or_default(),
        None => Vec::new(),
    };

    // 1. Load global + domain recalls.
    let mut recall_entries = Vec::new();
    for prefix in [
        "provenance/recalls/".to_owned(),
        format!("{dom_str}/provenance/recalls/"),
    ] {
        let listed = store
            .list_prefix(&prefix)
            .await
            .map_err(|e| format!("list recalls `{prefix}`: {e}"))?;
        for entry in listed {
            if let Some(got) = store
                .get(&entry.key)
                .await
                .map_err(|e| format!("read recall `{}`: {e}", entry.key))?
                && let Ok(re) = RecallEntry::decode(&got.value)
            {
                recall_entries.push(re);
            }
        }
    }

    // 2. Load & cryptographically verify latest accepted manifest + snapshot
    //    recalls + hotcache/shards.
    let mut l1_records = Vec::new();
    let latest_manifest = load_latest_manifest_async(store, domain, &catalog_id).await?;
    if let Some(manifest) = &latest_manifest {
        let snap_key = CatalogKey::Snapshot {
            domain: domain.clone(),
            epoch: manifest.compactor_epoch,
            seq: manifest.seq,
        }
        .render()
        .map_err(|e| format!("render snapshot key: {e}"))?;
        if let Some(snap_got) = store
            .get(&snap_key)
            .await
            .map_err(|e| format!("read snapshot `{snap_key}`: {e}"))?
            && let Ok(snap) = Snapshot::decode(&snap_got.value)
        {
            recall_entries.extend(snap.recalls.entries);
        }

        let hc_key = CatalogKey::Hotcache {
            domain: domain.clone(),
            digest: manifest.hotcache_hash,
        }
        .render()
        .map_err(|e| format!("render hotcache key: {e}"))?;
        let got = store
            .get(&hc_key)
            .await
            .map_err(|e| format!("read hotcache `{hc_key}`: {e}"))?
            .ok_or_else(|| format!("manifest hotcache `{hc_key}` missing"))?;
        let hc =
            Hotcache::decode(&got.value).map_err(|e| format!("decode hotcache `{hc_key}`: {e}"))?;
        if hotcache_digest(&hc).ok() != Some(manifest.hotcache_hash)
            || hc.root != manifest.tree_root
            || shard_tree_root(&hc.shards).ok() != Some(manifest.tree_root)
        {
            return Err(format!("manifest hotcache `{hc_key}` digest/root mismatch"));
        }
        for sh in &hc.shards {
            let sh_key = CatalogKey::HotcacheShard {
                domain: domain.clone(),
                node_id: sh.node_id,
            }
            .render()
            .map_err(|e| format!("render shard key: {e}"))?;
            let sh_got = store
                .get(&sh_key)
                .await
                .map_err(|e| format!("read shard `{sh_key}`: {e}"))?
                .ok_or_else(|| format!("hotcache shard `{sh_key}` missing"))?;
            let recs =
                decode_shard(&sh_got.value).map_err(|e| format!("decode shard `{sh_key}`: {e}"))?;
            if shard_digest(&recs).ok() != Some(sh.node_id) {
                return Err(format!("hotcache shard `{sh_key}` digest mismatch"));
            }
            l1_records.extend(recs);
        }
    }

    let recalls = RecallSet {
        entries: canonicalize_recalls(&recall_entries),
    };

    // 3. Scan & verify L0 WAL chains above each writer's watermark.
    let wal_prefix = format!("{dom_str}/wal/");
    let wal_entries = store
        .list_prefix(&wal_prefix)
        .await
        .map_err(|e| format!("list WAL `{wal_prefix}`: {e}"))?;
    let mut by_writer: BTreeMap<Vec<u8>, BTreeMap<u64, (String, u64)>> = BTreeMap::new();
    for entry in wal_entries {
        if let Ok(WalKey::Segment { writer, seq, .. }) = WalKey::parse(&entry.key) {
            by_writer
                .entry(writer)
                .or_default()
                .insert(seq, (entry.key, entry.modified));
        }
    }

    let mut attributed = Vec::new();
    for (writer, slots) in by_writer {
        let wm = latest_manifest
            .as_ref()
            .map_or(Watermark::EMPTY, |m| m.watermark_of(&writer));
        let mut expected_seq = wm.seq.saturating_add(1);
        let mut expected_prev_hash = wm.wal_hash;
        for (seq, (key, modified)) in slots {
            if seq <= wm.seq {
                continue;
            }
            if seq != expected_seq {
                break;
            }
            let Some(got) = store
                .get(&key)
                .await
                .map_err(|e| format!("read WAL `{key}`: {e}"))?
            else {
                break;
            };
            let Ok(seg) = WalSegment::decode(&got.value) else {
                break;
            };
            let ok = seg.header.catalog_id == catalog_id
                && &seg.header.domain == domain
                && seg.header.writer_id == writer
                && seg.header.seq == seq
                && seg.header.prev_wal_hash == expected_prev_hash
                && merkle_root(&seg.entries).ok() == Some(seg.header.segment_merkle_root)
                && segment_preimage(&seg.header).is_ok_and(|pre| {
                    Ed25519StrictScheme.verify(&seg.header.signer, &pre, &seg.header.signature)
                });
            if !ok {
                break;
            }
            let Ok(next_hash) = segment_hash(&seg) else {
                break;
            };
            attributed.extend(attribute_segment(&PulledSegment {
                key_seq: seq,
                segment: seg,
                server_created_at: modified,
            }));
            expected_seq = expected_seq.saturating_add(1);
            expected_prev_hash = next_hash;
        }
    }

    let dummy_proof = Proof {
        timestamp: 0,
        nonce: vec![0u8; 16],
        signature: Vec::new(),
    };
    let dummy_env = Envelope::of(b"", b"", b"", &dummy_proof);
    let auth_scheme = Ed25519TokenScheme::new(&dummy_env);
    let merged = overlay_attributed(&auth_scheme, &l1_records, &attributed)
        .map_err(|e| format!("overlay catalog records: {e}"))?;
    let target_key = ref_name.render().into_bytes();

    // 4. Resolve ref via `Terrane.Refs` (enforcing recalls, tombstones before
    //    `active_heads`, commit-DAG antichain, and first-wins tags).
    let mut named: Vec<RefBinding> = Vec::new();
    for rec in &merged {
        if rec.rkey.ns == REFS_NAMESPACE
            && rec.rkey.key == target_key
            && let Ok(op) = decode_ref_op(&rec.val.metadata)
        {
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
                    && !is_recalled(&recalls, &b.variant)
            })
            .map(|b| b.variant.clone())
            .collect();
        return Ok(pick_earliest_variant(&live).map(|v| v.content_id));
    }

    let ancestors = loader.load_commit_ancestors(store, domain).await?;
    let ancestors_of = |cid: &Digest| ancestors.get(cid).cloned().unwrap_or_default();
    let tombstones: Vec<Variant> = named
        .iter()
        .filter(|b| b.variant.kind == EntryKind::Tombstone && !is_recalled(&recalls, &b.variant))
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
    let heads = active_heads(&ancestors_of, &recalls, &filtered);
    Ok(heads.into_iter().find_map(|b| match b.op {
        RefOp::Advance { commit_id, .. } => Some(commit_id),
        RefOp::Delete { .. } => None,
    }))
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

/// Per-resolve demand-driven pack loader backed by `.idx` row lookup and
/// [`ObjectStore::get_range`].
///
/// Each pack's `.idx` file is fetched and decoded at most once per resolve
/// operation (shared across commit-DAG ancestor loading, Prolly tree loading,
/// and narrowed subpath file content loading). Packs lacking a valid sibling
/// `.idx` fall back cleanly to full-pack [`ObjectStore::get`] verification.
struct DemandPackLoader {
    codec: HardenedZstdCodec,
    indexed_domains: BTreeSet<Domain>,
    locations: BTreeMap<Digest, (String, Digest, IndexRow)>,
    commit_rows: Vec<(String, Digest, IndexRow)>,
    unindexed_packs: Vec<(String, Digest)>,
    loaded_full_packs: BTreeSet<String>,
    objects: BTreeMap<Digest, Vec<u8>>,
}

impl DemandPackLoader {
    fn new() -> Self {
        Self {
            codec: HardenedZstdCodec::default(),
            indexed_domains: BTreeSet::new(),
            locations: BTreeMap::new(),
            commit_rows: Vec::new(),
            unindexed_packs: Vec::new(),
            loaded_full_packs: BTreeSet::new(),
            objects: BTreeMap::new(),
        }
    }

    async fn index_search_domains(
        &mut self,
        store: &dyn ObjectStore,
        domain: &Domain,
    ) -> Result<(), String> {
        self.index_domain_if_needed(store, domain).await?;
        if *domain != Domain::Public {
            self.index_domain_if_needed(store, &Domain::Public).await?;
        }
        Ok(())
    }

    async fn index_domain_if_needed(
        &mut self,
        store: &dyn ObjectStore,
        dom: &Domain,
    ) -> Result<(), String> {
        if !self.indexed_domains.insert(dom.clone()) {
            return Ok(());
        }
        let dom_str = dom.render().map_err(|e| format!("domain render: {e}"))?;

        // 1. Committed main packs (`<domain>/packs/`).
        let pack_prefix = format!("{dom_str}/packs/");
        let entries = store
            .list_prefix(&pack_prefix)
            .await
            .map_err(|e| format!("list Terrane packs under `{pack_prefix}`: {e}"))?;
        let mut pack_keys: BTreeMap<String, Digest> = BTreeMap::new();
        let mut idx_keys: Vec<String> = Vec::new();
        for entry in entries {
            if let Some(stem) = entry.key.strip_suffix(".pack") {
                if let Some(id) = parse_pack_id_from_key(&entry.key) {
                    pack_keys.insert(stem.to_string(), id);
                }
            } else if entry.key.ends_with(".idx") {
                idx_keys.push(entry.key);
            }
        }
        self.ingest_pack_indices(store, pack_keys, idx_keys).await?;

        // 2. Committed WAL delta packs (`<domain>/wal/<writer>/packs/`).
        let wal_prefix = format!("{dom_str}/wal/");
        let wal_entries = store
            .list_prefix(&wal_prefix)
            .await
            .map_err(|e| format!("list Terrane WAL packs under `{wal_prefix}`: {e}"))?;
        let mut wal_pack_keys: BTreeMap<String, Digest> = BTreeMap::new();
        let mut wal_idx_keys: Vec<String> = Vec::new();
        for entry in wal_entries {
            match WalKey::parse(&entry.key) {
                Ok(WalKey::DeltaPack { id, .. }) => {
                    if let Some(stem) = entry.key.strip_suffix(".pack") {
                        wal_pack_keys.insert(stem.to_string(), id);
                    }
                }
                Ok(WalKey::DeltaIndex { .. }) => {
                    wal_idx_keys.push(entry.key);
                }
                _ => {}
            }
        }
        self.ingest_pack_indices(store, wal_pack_keys, wal_idx_keys)
            .await?;

        Ok(())
    }

    async fn ingest_pack_indices(
        &mut self,
        store: &dyn ObjectStore,
        pack_keys: BTreeMap<String, Digest>,
        idx_keys: Vec<String>,
    ) -> Result<(), String> {
        let mut covered_stems: BTreeSet<String> = BTreeSet::new();
        for idx_key in idx_keys {
            let Some(stem) = idx_key.strip_suffix(".idx") else {
                continue;
            };
            let Some(&pack_id) = pack_keys.get(stem) else {
                continue;
            };
            if let Some(got) = store
                .get(&idx_key)
                .await
                .map_err(|e| format!("read pack index `{idx_key}`: {e}"))?
                && let Ok(parsed_idx) = decode_index(&got.value)
                && parsed_idx.pack == pack_id
            {
                let pack_key = format!("{stem}.pack");
                for row in parsed_idx.rows {
                    if row.kind == Kind::Commit {
                        self.commit_rows.push((pack_key.clone(), pack_id, row));
                    }
                    self.locations
                        .entry(row.id)
                        .or_insert_with(|| (pack_key.clone(), pack_id, row));
                }
                covered_stems.insert(stem.to_string());
            }
        }
        for (stem, pack_id) in pack_keys {
            if !covered_stems.contains(&stem) {
                self.unindexed_packs.push((format!("{stem}.pack"), pack_id));
            }
        }
        Ok(())
    }

    async fn ensure_object(
        &mut self,
        store: &dyn ObjectStore,
        wanted_id: &Digest,
    ) -> Result<(), String> {
        if self.objects.contains_key(wanted_id) {
            return Ok(());
        }
        if let Some((pack_key, pack_id, row)) = self.locations.get(wanted_id).cloned() {
            let decoded = load_verified_frame(store, &self.codec, &pack_key, pack_id, &row).await?;
            self.objects.insert(row.id, decoded);
            return Ok(());
        }
        let unindexed = self.unindexed_packs.clone();
        for (pack_key, pack_id) in unindexed {
            if !self.loaded_full_packs.contains(&pack_key) {
                let _ = load_verified_pack(
                    store,
                    &self.codec,
                    &pack_key,
                    pack_id,
                    &mut self.loaded_full_packs,
                    &mut self.objects,
                )
                .await?;
                if self.objects.contains_key(wanted_id) {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    async fn load_commit_ancestors(
        &mut self,
        store: &dyn ObjectStore,
        domain: &Domain,
    ) -> Result<BTreeMap<Digest, Vec<Digest>>, String> {
        self.index_search_domains(store, domain).await?;

        let mut parents_map: BTreeMap<Digest, Vec<Digest>> = BTreeMap::new();

        // Demand-load ONLY `Kind::Commit` frames from indexed packs via
        // `ObjectStore::get_range`, skipping data packs completely.
        let indexed_commits = self.commit_rows.clone();
        for (_, _, row) in indexed_commits {
            self.ensure_object(store, &row.id).await?;
            if let Some(raw) = self.objects.get(&row.id)
                && let Ok(c) = decode_commit(raw)
            {
                parents_map.insert(row.id, c.parents);
            }
        }

        // Fall back to full-pack verification only for packs missing a valid `.idx`.
        let unindexed = self.unindexed_packs.clone();
        for (pack_key, pack_id) in unindexed {
            let found_commits = load_verified_pack(
                store,
                &self.codec,
                &pack_key,
                pack_id,
                &mut self.loaded_full_packs,
                &mut self.objects,
            )
            .await?;
            for cid in found_commits {
                if let Some(raw) = self.objects.get(&cid)
                    && let Ok(c) = decode_commit(raw)
                {
                    parents_map.insert(cid, c.parents);
                }
            }
        }

        let mut out = BTreeMap::new();
        for &cid in parents_map.keys() {
            let mut visited = BTreeSet::new();
            let mut queue = VecDeque::new();
            if let Some(ps) = parents_map.get(&cid) {
                for &p in ps {
                    if visited.insert(p) {
                        queue.push_back(p);
                    }
                }
            }
            while let Some(cur) = queue.pop_front() {
                if let Some(ps) = parents_map.get(&cur) {
                    for &p in ps {
                        if visited.insert(p) {
                            queue.push_back(p);
                        }
                    }
                }
            }
            out.insert(cid, visited.into_iter().collect());
        }
        Ok(out)
    }
}

async fn load_verified_frame(
    store: &dyn ObjectStore,
    codec: &HardenedZstdCodec,
    pack_key: &str,
    pack_id: Digest,
    row: &IndexRow,
) -> Result<Vec<u8>, String> {
    let frame_len = span(row.length).ok_or_else(|| {
        format!(
            "pack frame length overflow for {} in {}",
            format_digest(&row.id),
            format_digest(&pack_id)
        )
    })?;
    let Some(frame_bytes) = store
        .get_range(pack_key, row.offset, frame_len)
        .await
        .map_err(|e| format!("range-read Terrane pack `{pack_key}`: {e}"))?
    else {
        return Err(format!(
            "Terrane pack `{pack_key}` missing frame for {}",
            format_digest(&row.id)
        ));
    };
    if (frame_bytes.len() as u64) != frame_len {
        return Err(format!(
            "truncated frame range for {} in `{pack_key}` (expected {frame_len} bytes, got {})",
            format_digest(&row.id),
            frame_bytes.len()
        ));
    }
    let body = extract_frame(&frame_bytes).ok_or_else(|| {
        format!(
            "malformed pack frame header for {} in `{pack_key}`",
            format_digest(&row.id)
        )
    })?;
    if body.kind != row.kind || body.id != row.id || body.codec != row.codec {
        return Err(format!(
            "pack frame header mismatch for {} in `{pack_key}`",
            format_digest(&row.id)
        ));
    }
    decode_and_verify_pack_body(&body, pack_id, codec)
}

fn decode_and_verify_pack_body(
    body: &PackBody,
    pack_id: Digest,
    codec: &HardenedZstdCodec,
) -> Result<Vec<u8>, String> {
    let decoded = match body.codec {
        PackCodec::Raw => body.stored.clone(),
        PackCodec::Zstd => codec
            .decompress_bounded(&body.stored, max_decompressed(body.kind))
            .map_err(|e| {
                format!(
                    "decompress zstd pack body {} in {}: {e:?}",
                    format_digest(&body.id),
                    format_digest(&pack_id)
                )
            })?,
    };
    if object_id(body.kind, &decoded) != body.id {
        return Err(format!(
            "pack body digest mismatch for {} in {}",
            format_digest(&body.id),
            format_digest(&pack_id)
        ));
    }
    Ok(decoded)
}

fn collect_tree_content_refs(node: &Node, out: &mut Vec<ContentRef>) {
    match node {
        Node::File { content, .. } => out.push(*content),
        Node::Symlink(_) => {}
        Node::Dir(entries) => {
            for (_, child) in entries {
                collect_tree_content_refs(child, out);
            }
        }
    }
}

async fn write_pack_and_index_async(
    store: &FsStore,
    domain: &Domain,
    builder: PackBuilder,
) -> Result<Digest, String> {
    let pack_bytes = builder
        .close()
        .map_err(|e| format!("close Terrane pack: {e:?}"))?;
    let pack_id = object_id(Kind::Pack, &pack_bytes);
    let codec = HardenedZstdCodec::default();
    let idx = PackVerifier::verify(pack_id, &pack_bytes, &codec)
        .map_err(|e| format!("self-verify Terrane pack: {e:?}"))?;
    let idx_bytes = encode_index(&idx).map_err(|e| format!("encode Terrane pack index: {e:?}"))?;
    let nonce = random_nonce()?;

    let pack_key = StoreKey::Pack {
        domain: domain.clone(),
        id: pack_id,
        nonce,
    }
    .render()
    .map_err(|e| format!("render pack key: {e}"))?;
    let idx_key = StoreKey::Index {
        domain: domain.clone(),
        id: pack_id,
        nonce,
    }
    .render()
    .map_err(|e| format!("render pack index key: {e}"))?;

    match store
        .create(&pack_key, Bytes::from(pack_bytes))
        .await
        .map_err(|e| format!("create pack `{pack_key}`: {e}"))?
    {
        CreateOutcome::Created { .. } | CreateOutcome::Taken => {}
    }
    match store
        .create(&idx_key, Bytes::from(idx_bytes))
        .await
        .map_err(|e| format!("create pack index `{idx_key}`: {e}"))?
    {
        CreateOutcome::Created { .. } | CreateOutcome::Taken => {}
    }
    Ok(pack_id)
}

/// Resolves a Terrane ref (`heads/...`, `tags/...`, `jobs/...`) or commit
/// digest within `domain_str`, verifies pack hashes (including Zstd frames),
/// Ed25519 commit signature + issuer trust policy, canonical Prolly tree nodes,
/// narrows to `subpath` if non-empty, and compiles + validates a binary
/// `TRNINDEX` structural index.
///
/// When `trusted_issuers` is non-empty, the commit's Ed25519 signer public key
/// MUST appear in `trusted_issuers` (or match the local daemon signer when
/// `allow_local_daemon_signer` is `true`).
///
/// # Errors
/// Returns a descriptive error string on missing ref/commit, untrusted signer,
/// signature/hash failure, corrupt pack, invalid subpath, or non-directory root.
pub fn resolve_terrane_tree_verified(
    store_url: &str,
    domain_str: &str,
    reference: &str,
    subpath: &str,
    trusted_issuers: &[String],
    allow_local_daemon_signer: bool,
) -> Result<ResolvedTree, String> {
    let store_dir = parse_store_dir(store_url)?;
    let store = FsStore::open(&store_dir)
        .map_err(|e| format!("open Terrane FsStore {}: {e}", store_dir.display()))?;
    block_on_store(resolve_terrane_tree_verified_from_store(
        &store,
        domain_str,
        reference,
        subpath,
        trusted_issuers,
        allow_local_daemon_signer,
    ))
}

async fn resolve_terrane_tree_verified_from_store(
    store: &dyn ObjectStore,
    domain_str: &str,
    reference: &str,
    subpath: &str,
    trusted_issuers: &[String],
    allow_local_daemon_signer: bool,
) -> Result<ResolvedTree, String> {
    let domain = parse_sandbox_domain(domain_str)?;
    let mut loader = DemandPackLoader::new();

    let commit_digest = if let Ok(digest) = parse_digest(reference) {
        digest
    } else if reference.len() == 64
        && let Ok(raw) = hex_decode(reference)
        && let Ok(digest) = Digest::try_from(raw.as_slice())
    {
        digest
    } else {
        let ref_name = parse_terrane_ref_name(reference)?;
        let Some(digest) = resolve_ref_from_catalog(store, &domain, &ref_name, &mut loader).await?
        else {
            return Err(format!(
                "Terrane ref `{reference}` not found in domain `{domain_str}`"
            ));
        };
        digest
    };

    // Index pack `.idx` files across `domain` + `Domain::Public` (at most once
    // per domain for this resolve call) so every object load below uses
    // demand-driven `ObjectStore::get_range` frame reads.
    loader.index_search_domains(store, &domain).await?;

    // 1. Demand-load & cryptographically verify the commit object + issuer policy.
    loader.ensure_object(store, &commit_digest).await?;
    let commit_bytes = loader
        .objects
        .get(&commit_digest)
        .ok_or_else(|| {
            format!(
                "Terrane commit `{}` not found",
                format_digest(&commit_digest)
            )
        })?
        .clone();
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

    // Fail-closed issuer trust verification (`aos.terrane.issuers`).
    if !trusted_issuers.is_empty() {
        let signer_hex = hex_encode(&commit.signer);
        let matches_configured = trusted_issuers.iter().any(|k| k == &signer_hex);
        let matches_local = allow_local_daemon_signer
            && local_daemon_signer_pubkey_hex().is_some_and(|local| local == signer_hex);
        if !matches_configured && !matches_local {
            return Err(format!(
                "Terrane commit `{}` signed by untrusted key `{signer_hex}`",
                format_digest(&commit_digest)
            ));
        }
    }

    // 2. Demand-load ONLY the Prolly tree `Kind::Node` objects reachable from
    //    `commit.tree`, then verify canonical Prolly structure and narrow to
    //    `subpath` before fetching any file content frames.
    let mut pending_nodes: Vec<Digest> = vec![commit.tree];
    let mut visited_nodes: BTreeSet<Digest> = BTreeSet::new();
    while let Some(node_id) = pending_nodes.pop() {
        if !visited_nodes.insert(node_id) {
            continue;
        }
        loader.ensure_object(store, &node_id).await?;
        if let Some(node_bytes) = loader.objects.get(&node_id).cloned()
            && let Ok(decoded_node) = terrane_format::node::decode_node(&node_bytes)
        {
            match decoded_node {
                terrane_format::node::StoredNode::Leaf(entries) => {
                    for (_, entry) in entries {
                        if let terrane_format::node::StoredEntry::Dir(child_root) = entry {
                            pending_nodes.push(child_root);
                        }
                    }
                }
                terrane_format::node::StoredNode::Inner { children, .. } => {
                    for child in children {
                        pending_nodes.push(child.id);
                    }
                }
            }
        }
    }

    let full_tree = tree_load(&mut |id| loader.objects.get(id).cloned(), &commit.tree, 128)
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

    // 3. Demand-load ONLY the file manifests and chunks referenced inside the
    //    narrowed subtree via `ObjectStore::get_range`.
    let mut content_refs = Vec::new();
    collect_tree_content_refs(&narrowed, &mut content_refs);
    for cref in content_refs {
        match cref {
            ContentRef::Inline(chunk_id) => {
                loader.ensure_object(store, &chunk_id).await?;
            }
            ContentRef::Chunked(manifest_id) => {
                loader.ensure_object(store, &manifest_id).await?;
                if let Some(m_bytes) = loader.objects.get(&manifest_id).cloned()
                    && let Ok(manifest) = decode_manifest(&m_bytes)
                {
                    for (chunk_id, _len) in manifest.chunks {
                        loader.ensure_object(store, &chunk_id).await?;
                    }
                }
            }
        }
    }

    let objects = loader.objects;
    let mut sealed_ids: BTreeMap<(bool, Digest), Digest> = BTreeMap::new();
    collect_sealed_file_ids(&narrowed, &objects, &mut sealed_ids)?;
    let sealed_file_ids: Vec<Digest> = sealed_ids.values().copied().collect();

    let structural_index = IndexBuilder::compile(&narrowed, |cref| {
        let key = content_ref_key(cref);
        sealed_ids
            .get(&key)
            .copied()
            .unwrap_or(Digest::new([0u8; 32]))
    })
    .map_err(|e| format!("compile Terrane structural index: {e}"))?;
    let _view = IndexView::validate(&structural_index)
        .map_err(|e| format!("validate Terrane structural index: {e}"))?;

    Ok(ResolvedTree {
        commit_hex: format_digest(&commit_digest),
        tree: narrowed,
        structural_index,
        sealed_file_ids,
        objects,
    })
}

/// Convenience wrapper for [`resolve_terrane_tree_verified`] with no issuer
/// restriction (for unit tests and offline local inspection).
///
/// # Errors
/// Propagates any resolution or verification failure.
pub fn resolve_terrane_tree(
    store_url: &str,
    domain_str: &str,
    reference: &str,
    subpath: &str,
) -> Result<ResolvedTree, String> {
    resolve_terrane_tree_verified(store_url, domain_str, reference, subpath, &[], true)
}

async fn load_verified_pack(
    store: &dyn ObjectStore,
    codec: &HardenedZstdCodec,
    pack_key: &str,
    pack_id: Digest,
    loaded_packs: &mut BTreeSet<String>,
    objects: &mut BTreeMap<Digest, Vec<u8>>,
) -> Result<Vec<Digest>, String> {
    if !loaded_packs.insert(pack_key.to_string()) {
        return Ok(Vec::new());
    }
    let Some(got) = store
        .get(pack_key)
        .await
        .map_err(|e| format!("read Terrane pack `{pack_key}`: {e}"))?
    else {
        return Ok(Vec::new());
    };
    let pack_bytes = got.value;
    let _idx = PackVerifier::verify(pack_id, &pack_bytes, codec)
        .map_err(|e| format!("verify Terrane pack {}: {e:?}", format_digest(&pack_id)))?;
    let bodies = PackScanner::scan(&pack_bytes)
        .map_err(|e| format!("scan Terrane pack {}: {e:?}", format_digest(&pack_id)))?;
    let mut commit_ids = Vec::new();
    for body in bodies {
        let decoded = decode_and_verify_pack_body(&body, pack_id, codec)?;
        if body.kind == Kind::Commit {
            commit_ids.push(body.id);
        }
        objects.insert(body.id, decoded);
    }
    Ok(commit_ids)
}

fn parse_pack_id_from_key(key: &str) -> Option<Digest> {
    let leaf = key.rsplit('/').next()?;
    let stem = leaf.strip_suffix(".pack")?;
    let (id_hex, _nonce) = stem.split_once('-')?;
    let raw = hex_decode(id_hex).ok()?;
    Digest::try_from(raw.as_slice()).ok()
}

fn content_ref_key(cref: &ContentRef) -> (bool, Digest) {
    match cref {
        ContentRef::Inline(d) => (false, *d),
        ContentRef::Chunked(d) => (true, *d),
    }
}

fn collect_sealed_file_ids(
    node: &Node,
    objects: &BTreeMap<Digest, Vec<u8>>,
    out: &mut BTreeMap<(bool, Digest), Digest>,
) -> Result<(), String> {
    match node {
        Node::File { content, .. } => {
            let key = content_ref_key(content);
            if let std::collections::btree_map::Entry::Vacant(slot) = out.entry(key) {
                let bytes = read_file(|id| objects.get(id).cloned(), content)
                    .map_err(|e| format!("read Terrane file content for sealing: {e}"))?;
                slot.insert(file_id(&bytes));
            }
            Ok(())
        }
        Node::Symlink(_) => Ok(()),
        Node::Dir(entries) => {
            for (_, child) in entries {
                collect_sealed_file_ids(child, objects, out)?;
            }
            Ok(())
        }
    }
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
/// using strictly descriptor-relative operations (`terrane-checkout`), and
/// optionally writes the validated binary structural index to `index_out`.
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
            PackCodec::Zstd => codec
                .decompress_bounded(&body.stored, max_decompressed(body.kind))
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
    fn demand_driven_idx_get_range_matches_full_pack_and_bounds_reads() {
        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp.path().join("store");
        let store_url = format!("file://{}", store_dir.display());
        let src = tmp.path().join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::create_dir_all(src.join("unrelated")).unwrap();

        // Large unrelated sibling file in the same data pack so full-pack reads
        // transfer >256 KiB while demand-driven `sub` resolution transfers only
        // the tiny target file + metadata frames.
        let large_unrelated: Vec<u8> = (0..(256 * 1024))
            .map(|i| u8::try_from((i * 17 + (i >> 7)) & 0xff).unwrap())
            .collect();
        fs::write(src.join("unrelated/big.bin"), &large_unrelated).unwrap();
        fs::write(src.join("sub/target.txt"), b"v1-small-target\n").unwrap();

        let pub1 = publish_dir_to_terrane(&store_url, "public", "heads/demo", &src, "tester", "v1")
            .unwrap();

        // Publish a second commit so ref resolution exercises multi-commit DAG
        // ancestor loading (`load_commit_ancestors`).
        fs::write(src.join("sub/target.txt"), b"v2-small-target\n").unwrap();
        let pub2 = publish_dir_to_terrane(&store_url, "public", "heads/demo", &src, "tester", "v2")
            .unwrap();
        assert_ne!(pub1.commit, pub2.commit);

        // Compute total on-disk `.pack` size across the store.
        let fs_store = FsStore::open(&store_dir).unwrap();
        let (total_pack_bytes, idx_keys) = block_on_store(async {
            let entries = fs_store
                .list_prefix("public/packs/")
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
        assert!(total_pack_bytes > 256 * 1024);
        assert!(!idx_keys.is_empty());

        // 1. Resolve with `.idx` present: MUST use bounded `get_range` reads,
        //    ZERO full-pack `get` calls, and read each `.idx` at most once.
        let counting_ranged = CountingStore::new(FsStore::open(&store_dir).unwrap());
        let ranged = block_on_store(resolve_terrane_tree_verified_from_store(
            &counting_ranged,
            "public",
            "heads/demo",
            "sub",
            &[],
            true,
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
        assert_eq!(idx_reads.len(), idx_keys.len());
        for (k, count) in &idx_reads {
            assert_eq!(*count, 1, "pack index `{k}` must be read at most once");
        }
        assert_eq!(ranged.commit_hex, pub2.commit);
        let Node::File { content, .. } = ranged.tree.child(b"target.txt").unwrap() else {
            panic!("expected sub/target.txt file");
        };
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

        let counting_fallback = CountingStore::new(FsStore::open(&store_dir).unwrap());
        let fallback = block_on_store(resolve_terrane_tree_verified_from_store(
            &counting_fallback,
            "public",
            "heads/demo",
            "sub",
            &[],
            true,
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
