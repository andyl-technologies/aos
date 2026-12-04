//! Store abstraction for `terrane-job` supporting `file://`, `s3://`, `gs://`,
//! and `https://`/`http://` gateways.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use ed25519_dalek::SigningKey;
use terrane_config::{StoreUrl, parse_store_url};
use terrane_core::base::{Digest, Kind};
use terrane_core::ident::{format_digest, object_id};
use terrane_core::refs::{RefName, RefRecord, RefTarget};
use terrane_core::tree::Node;
use terrane_format::commit::{
    Ed25519StrictScheme, StoredCommit, decode_commit, encode_commit, sign_commit,
};
use terrane_format::domain::Domain;
use terrane_format::keys::StoreKey;
use terrane_format::manifest::{read_file, store_file};
use terrane_format::records::LogEntry;
use terrane_format::ref_record::{decode_ref_record, encode_ref_record};
use terrane_format::tree_id::{root_id, written_nodes};
use terrane_format::tree_load::tree_load;
use terrane_pack::{
    HardenedZstdCodec, PackBody, PackCodec, PackScanner, ZstdCodec, close_pack, encode_index,
    index_of, max_decompressed,
};
use terrane_store::backend::ObjectStore;
use terrane_store::clock::{NonceSource, OsNonceSource};
use terrane_store::fs::FsStore;
use terrane_store::http::{HttpGatewayClient, PackPutOutcome, RefGetResponse, RefPutOutcome};
use terrane_store::model::{CreateOutcome, SwapOutcome};
use terrane_store::s3::{S3Config, S3Store};
use terrane_wire::route::Condition;
use url::Url;

use crate::credentials::JobCredentials;
use crate::pack_cache::GatewayPackCache;
use crate::runner::{CURSOR_DIR, CURSOR_FILE, RunnerError};
use crate::{CursorRecord, decode_cursor};

/// Maximum tree depth when loading commits for job execution or fold-back.
const MAX_TREE_DEPTH: usize = 256;

fn gcs_s3_config(bucket: String, prefix: String) -> Result<S3Config, RunnerError> {
    let custom_endpoint = std::env::var("GCS_ENDPOINT_URL")
        .ok()
        .filter(|v| !v.trim().is_empty());
    let mut cfg = S3Config::for_gcs(bucket, prefix, custom_endpoint, None)
        .map_err(|err| RunnerError::Usage(err.to_string()))?;
    if let Some(region) = std::env::var("GCS_REGION")
        .ok()
        .filter(|v| !v.trim().is_empty())
    {
        cfg.region = region;
    }
    if let Some(token) = std::env::var("GCS_SESSION_TOKEN")
        .ok()
        .filter(|v| !v.trim().is_empty())
        && let Some(creds) = cfg.credentials.as_mut()
    {
        creds.session_token = Some(token);
    }
    Ok(cfg)
}

fn unpack_into(
    pack_bytes: &[u8],
    codec: &HardenedZstdCodec,
    out: &mut BTreeMap<Digest, (Kind, Vec<u8>)>,
) -> Result<(), RunnerError> {
    let frames = PackScanner::scan(pack_bytes)
        .map_err(|err| RunnerError::Corrupt(format!("scan pack: {err}")))?;
    for frame in frames {
        let raw = match frame.codec {
            PackCodec::Raw => frame.stored,
            PackCodec::Zstd => codec
                .decompress_bounded(&frame.stored, max_decompressed(frame.kind))
                .map_err(|err| RunnerError::Corrupt(format!("decompress pack object: {err}")))?,
        };
        let id = object_id(frame.kind, &raw);
        out.insert(id, (frame.kind, raw));
    }
    Ok(())
}

/// Unified store handle supporting `file://`, `s3://`, `gs://`, and
/// `https://`/`http://` gateways.
pub enum JobStore {
    /// Direct object-store backend (`FsStore` or `S3Store`).
    Direct(Arc<dyn ObjectStore>),
    /// Remote Terrane HTTP gateway client.
    Gateway(Box<HttpGatewayClient>),
}

impl JobStore {
    /// Opens a store from a URL string (`file://`, `s3://`, `gs://`, `https://`, or `http://`).
    ///
    /// # Errors
    ///
    /// Returns [`RunnerError`] if the URL is invalid or opening the store fails.
    pub async fn open(url_str: &str, creds: &JobCredentials) -> Result<Self, RunnerError> {
        if let Some(parsed) = parse_store_url(url_str) {
            match parsed {
                StoreUrl::File(path) => {
                    let fs = FsStore::open(Path::new(&path))
                        .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
                    return Ok(Self::Direct(Arc::new(fs)));
                }
                StoreUrl::S3 { bucket, prefix } => {
                    let region = std::env::var("AWS_REGION")
                        .ok()
                        .filter(|v| !v.trim().is_empty())
                        .or_else(|| {
                            std::env::var("AWS_DEFAULT_REGION")
                                .ok()
                                .filter(|v| !v.trim().is_empty())
                        })
                        .unwrap_or_else(|| "us-east-1".to_owned());
                    let endpoint_url = std::env::var("AWS_ENDPOINT_URL")
                        .ok()
                        .filter(|v| !v.trim().is_empty());
                    let mut cfg = S3Config::for_s3(bucket, prefix, region);
                    cfg.force_path_style = endpoint_url.is_some();
                    cfg.endpoint_url = endpoint_url;
                    let s3 = S3Store::from_config(cfg).await;
                    return Ok(Self::Direct(Arc::new(s3)));
                }
                StoreUrl::Gateway(_) => {
                    return Self::open_gateway(url_str, creds);
                }
                StoreUrl::Gs { bucket, prefix } => {
                    let s3 = S3Store::from_config(gcs_s3_config(bucket, prefix)?).await;
                    return Ok(Self::Direct(Arc::new(s3)));
                }
            }
        }
        if url_str.starts_with("http://") {
            return Self::open_gateway(url_str, creds);
        }
        Err(RunnerError::Usage(format!("invalid store URL: {url_str}")))
    }

    fn open_gateway(raw_url: &str, creds: &JobCredentials) -> Result<Self, RunnerError> {
        let token = creds.token.clone().ok_or_else(|| {
            RunnerError::Usage("gateway store URL requires --token <bundle>".to_owned())
        })?;
        let url = Url::parse(raw_url)
            .map_err(|err| RunnerError::Usage(format!("invalid gateway URL: {err}")))?;
        let client =
            HttpGatewayClient::new(url, token, SigningKey::from_bytes(&creds.signing_seed))
                .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
        Ok(Self::Gateway(Box::new(client)))
    }

    /// Reads the current ref record (and ETag if direct) for `(domain, name)`.
    pub(crate) async fn get_ref(
        &self,
        domain: &Domain,
        name: &RefName,
    ) -> Result<Option<(RefRecord, Option<String>)>, RunnerError> {
        match self {
            Self::Direct(store) => {
                let key = StoreKey::Ref {
                    domain: domain.clone(),
                    name: name.clone(),
                }
                .render()
                .map_err(|err| RunnerError::Corrupt(err.to_string()))?;
                match store
                    .get(&key)
                    .await
                    .map_err(|err| RunnerError::Unavailable(err.to_string()))?
                {
                    Some(res) => {
                        let rec = decode_ref_record(&res.value)
                            .map_err(|err| RunnerError::Corrupt(err.to_string()))?;
                        Ok(Some((rec, Some(res.etag))))
                    }
                    None => Ok(None),
                }
            }
            Self::Gateway(client) => match client
                .get_ref(domain, name, None)
                .await
                .map_err(|err| RunnerError::Unavailable(err.to_string()))?
            {
                RefGetResponse::Found { record, .. } => Ok(Some((record, None))),
                RefGetResponse::NotFound { .. } | RefGetResponse::NotModified { .. } => Ok(None),
            },
        }
    }

    /// Loads all objects from committed (`.pack` + `.idx`) packs in `domain`
    /// into an in-memory map, ignoring unpaired orphan `.pack` files.
    pub(crate) async fn load_objects(
        &self,
        domain: &Domain,
    ) -> Result<BTreeMap<Digest, (Kind, Vec<u8>)>, RunnerError> {
        let mut objects = BTreeMap::new();
        let codec = HardenedZstdCodec::default();
        match self {
            Self::Direct(store) => {
                let dom_prefix = domain
                    .render()
                    .map_err(|err| RunnerError::Corrupt(err.to_string()))?;
                let prefix = format!("{dom_prefix}/packs/");
                let entries = store
                    .list_prefix(&prefix)
                    .await
                    .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
                let indexed: BTreeSet<(Digest, [u8; 16])> = entries
                    .iter()
                    .filter_map(|e| match StoreKey::parse(&e.key) {
                        Ok(StoreKey::Index { id, nonce, .. }) => Some((id, nonce)),
                        _ => None,
                    })
                    .collect();
                for entry in entries {
                    let Ok(StoreKey::Pack { id, nonce, .. }) = StoreKey::parse(&entry.key) else {
                        continue;
                    };
                    if !indexed.contains(&(id, nonce)) {
                        continue;
                    }
                    if let Some(got) = store
                        .get(&entry.key)
                        .await
                        .map_err(|err| RunnerError::Unavailable(err.to_string()))?
                    {
                        unpack_into(&got.value, &codec, &mut objects)?;
                    }
                }
            }
            Self::Gateway(client) => {
                let pack_cache = GatewayPackCache::from_env();
                let packs = pack_cache.load_or_fetch_packs(client, domain).await?;
                for (_pack_id, bytes) in packs {
                    unpack_into(&bytes, &codec, &mut objects)?;
                }
            }
        }
        Ok(objects)
    }

    /// Publishes data (`Chunk`/`Manifest`) and metadata (`Node`/`Commit`) packs
    /// in closure order and atomically updates `ref_name` to point at `commit_id`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn publish_commit(
        &self,
        domain: &Domain,
        ref_name: &RefName,
        expected: Option<(RefRecord, Option<String>)>,
        commit_id: Digest,
        commit_time: u64,
        token_id: Digest,
        bodies: Vec<PackBody>,
    ) -> Result<RefRecord, RunnerError> {
        let mut data_bodies = Vec::new();
        let mut meta_bodies = Vec::new();
        for body in bodies {
            match body.kind {
                Kind::Chunk | Kind::Manifest => data_bodies.push(body),
                Kind::Node | Kind::Commit | Kind::Pack | Kind::Token => meta_bodies.push(body),
            }
        }

        let mut packs: Vec<(Digest, Vec<u8>)> = Vec::new();
        if !data_bodies.is_empty() {
            let pack_bytes = close_pack(data_bodies)
                .ok_or_else(|| RunnerError::Corrupt("failed to close data pack".to_owned()))?;
            packs.push((object_id(Kind::Pack, &pack_bytes), pack_bytes));
        }
        if !meta_bodies.is_empty() {
            let pack_bytes = close_pack(meta_bodies)
                .ok_or_else(|| RunnerError::Corrupt("failed to close metadata pack".to_owned()))?;
            packs.push((object_id(Kind::Pack, &pack_bytes), pack_bytes));
        }

        let (next_seq, next_epoch) = match &expected {
            Some((rec, _)) => (rec.seq.saturating_add(1), rec.epoch),
            None => (1, 0),
        };
        let new_record = RefRecord {
            target: RefTarget::Commit(commit_id),
            seq: next_seq,
            epoch: next_epoch,
            retired: Vec::new(),
        };

        match self {
            Self::Direct(store) => {
                for (pack_id, pack_bytes) in packs {
                    let nonce = OsNonceSource
                        .next_nonce()
                        .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
                    let pack_key = StoreKey::Pack {
                        domain: domain.clone(),
                        id: pack_id,
                        nonce,
                    }
                    .render()
                    .map_err(|err| RunnerError::Corrupt(err.to_string()))?;
                    let _ = store
                        .create(&pack_key, Bytes::from(pack_bytes.clone()))
                        .await
                        .map_err(|err| RunnerError::Unavailable(err.to_string()))?;

                    let index = index_of(&pack_bytes)
                        .map_err(|err| RunnerError::Corrupt(err.to_string()))?;
                    let idx_bytes = encode_index(&index)
                        .map_err(|err| RunnerError::Corrupt(err.to_string()))?;
                    let idx_key = StoreKey::Index {
                        domain: domain.clone(),
                        id: pack_id,
                        nonce,
                    }
                    .render()
                    .map_err(|err| RunnerError::Corrupt(err.to_string()))?;
                    let _ = store
                        .create(&idx_key, Bytes::from(idx_bytes))
                        .await
                        .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
                }

                let ref_key = StoreKey::Ref {
                    domain: domain.clone(),
                    name: ref_name.clone(),
                }
                .render()
                .map_err(|err| RunnerError::Corrupt(err.to_string()))?;
                let encoded_ref = encode_ref_record(&new_record)
                    .map_err(|err| RunnerError::Corrupt(err.to_string()))?;
                match expected {
                    None => match store
                        .create(&ref_key, Bytes::from(encoded_ref))
                        .await
                        .map_err(|err| RunnerError::Unavailable(err.to_string()))?
                    {
                        CreateOutcome::Created { .. } => {}
                        CreateOutcome::Taken => {
                            return Err(RunnerError::Conflict(format!(
                                "ref {} already exists",
                                ref_name.render()
                            )));
                        }
                    },
                    Some((_, Some(etag))) => match store
                        .swap(&ref_key, &etag, Bytes::from(encoded_ref))
                        .await
                        .map_err(|err| RunnerError::Unavailable(err.to_string()))?
                    {
                        SwapOutcome::Swapped { .. } => {}
                        SwapOutcome::Mismatch => {
                            return Err(RunnerError::Conflict(format!(
                                "concurrent update on ref {}",
                                ref_name.render()
                            )));
                        }
                    },
                    Some((_, None)) => {
                        return Err(RunnerError::Conflict(
                            "missing ETag for ref swap".to_owned(),
                        ));
                    }
                }

                let log_entry = LogEntry {
                    record: new_record.clone(),
                    commit: Some((token_id, commit_time)),
                };
                let log_key = log_entry
                    .key(domain.clone(), ref_name.clone())
                    .render()
                    .map_err(|err| RunnerError::Corrupt(err.to_string()))?;
                let log_bytes = log_entry
                    .encode()
                    .map_err(|err| RunnerError::Corrupt(err.to_string()))?;
                let _ = store
                    .create(&log_key, Bytes::from(log_bytes))
                    .await
                    .map_err(|err| RunnerError::Unavailable(err.to_string()))?;

                Ok(new_record)
            }
            Self::Gateway(client) => {
                let pack_cache = GatewayPackCache::from_env();
                for (pack_id, pack_bytes) in packs {
                    let outcome = client
                        .put_pack(domain, pack_id, Bytes::from(pack_bytes.clone()))
                        .await
                        .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
                    let _ = match outcome {
                        PackPutOutcome::Stored { store_now }
                        | PackPutOutcome::Pending { store_now } => store_now,
                    };
                    pack_cache.record_pack(domain, pack_id, &pack_bytes);
                }

                let cond = match &expected {
                    None => Condition::IfNoneMatchStar,
                    Some((rec, _)) => Condition::IfMatch(rec.seq),
                };
                match client
                    .put_ref(domain, ref_name, cond, &new_record)
                    .await
                    .map_err(|err| RunnerError::Unavailable(err.to_string()))?
                {
                    RefPutOutcome::Accepted { .. } => Ok(new_record),
                    RefPutOutcome::Conflict { .. } => Err(RunnerError::Conflict(format!(
                        "concurrent update on ref {}",
                        ref_name.render()
                    ))),
                }
            }
        }
    }
}

pub(crate) fn load_commit_tree(
    objects: &BTreeMap<Digest, (Kind, Vec<u8>)>,
    commit_id: &Digest,
) -> Result<(StoredCommit, Node), RunnerError> {
    let (_, raw_commit) = objects.get(commit_id).ok_or_else(|| {
        RunnerError::NotFound(format!(
            "commit {} not found in store",
            format_digest(commit_id)
        ))
    })?;
    let commit = decode_commit(raw_commit)
        .map_err(|err| RunnerError::Corrupt(format!("decode commit: {err}")))?;
    let tree = tree_load(
        &mut |id| objects.get(id).map(|(_, b)| b.clone()),
        &commit.tree,
        MAX_TREE_DEPTH,
    )
    .map_err(|err| RunnerError::Corrupt(format!("load tree: {err}")))?;
    Ok((commit, tree))
}

pub(crate) fn read_cursor_from_tree(
    objects: &BTreeMap<Digest, (Kind, Vec<u8>)>,
    tree: &Node,
) -> Result<Option<CursorRecord>, RunnerError> {
    let Some(Node::File { content, .. }) = tree.lookup(&[CURSOR_DIR, CURSOR_FILE]) else {
        return Ok(None);
    };
    let bytes = read_file(|id| objects.get(id).map(|(_, b)| b.clone()), content)
        .map_err(|err| RunnerError::Corrupt(format!("read cursor blob: {err}")))?;
    let rec = decode_cursor(&bytes)
        .map_err(|err| RunnerError::Corrupt(format!("decode cursor record: {err}")))?;
    Ok(Some(rec))
}

pub(crate) fn insert_cursor_into_tree(
    base_tree: &Node,
    cursor_bytes: &[u8],
) -> Result<(Node, Vec<PackBody>), RunnerError> {
    let (content_ref, content_objs) = store_file(cursor_bytes)
        .map_err(|err| RunnerError::Corrupt(format!("store cursor file: {err}")))?;
    let cursor_node = Node::File {
        executable: false,
        size: cursor_bytes.len() as u64,
        content: content_ref,
    };

    let existing_root = match base_tree {
        Node::Dir(entries) => entries.clone(),
        _ => Vec::new(),
    };
    let existing_terrane = match base_tree.child(CURSOR_DIR) {
        Some(Node::Dir(entries)) => entries.clone(),
        _ => Vec::new(),
    };
    let mut new_terrane = upsert_sorted(existing_terrane, CURSOR_FILE.to_vec(), cursor_node);
    new_terrane.sort_by(|a, b| a.0.cmp(&b.0));
    let new_root = upsert_sorted(existing_root, CURSOR_DIR.to_vec(), Node::Dir(new_terrane));

    let bodies = content_objs
        .into_iter()
        .map(|obj| PackBody {
            kind: obj.kind,
            id: obj.id,
            codec: PackCodec::Raw,
            stored: obj.body,
        })
        .collect();
    Ok((Node::Dir(new_root), bodies))
}

pub(crate) fn strip_cursor_dir(tree: &Node) -> Node {
    match tree {
        Node::Dir(entries) => {
            let mut filtered = Vec::with_capacity(entries.len());
            for (name, child) in entries {
                if name.as_slice() == CURSOR_DIR {
                    if let Node::Dir(inner) = child {
                        let kept: Vec<(Vec<u8>, Node)> = inner
                            .iter()
                            .filter(|(inner_name, _)| inner_name.as_slice() != CURSOR_FILE)
                            .cloned()
                            .collect();
                        if !kept.is_empty() {
                            filtered.push((name.clone(), Node::Dir(kept)));
                        }
                    } else {
                        filtered.push((name.clone(), child.clone()));
                    }
                } else {
                    filtered.push((name.clone(), child.clone()));
                }
            }
            Node::Dir(filtered)
        }
        other => other.clone(),
    }
}

fn upsert_sorted(
    mut entries: Vec<(Vec<u8>, Node)>,
    name: Vec<u8>,
    node: Node,
) -> Vec<(Vec<u8>, Node)> {
    entries.retain(|(existing, _)| existing != &name);
    entries.push((name, node));
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries
}

pub(crate) fn build_signed_commit_bodies(
    tree: &Node,
    parents: Vec<Digest>,
    author: &str,
    message: &str,
    creds: &JobCredentials,
    now: u64,
    mut extra_bodies: Vec<PackBody>,
) -> Result<(Digest, Vec<PackBody>), RunnerError> {
    let tree_digest = root_id(tree)
        .map_err(|err| RunnerError::Corrupt(format!("compute tree root_id: {err}")))?;
    let node_objs = written_nodes(tree)
        .map_err(|err| RunnerError::Corrupt(format!("encode tree nodes: {err}")))?;
    for obj in node_objs {
        extra_bodies.push(PackBody {
            kind: obj.kind,
            id: obj.id,
            codec: PackCodec::Raw,
            stored: obj.body,
        });
    }

    let unsigned = StoredCommit {
        tree: tree_digest,
        parents,
        author: author.to_owned(),
        time: now,
        message: message.to_owned(),
        token: creds.token_id,
        signer: Vec::new(),
        signature: Vec::new(),
    };
    let signed = sign_commit(&Ed25519StrictScheme, &creds.signing_seed, &unsigned)
        .map_err(|err| RunnerError::Corrupt(format!("sign commit: {err}")))?;
    let commit_bytes = encode_commit(&signed)
        .map_err(|err| RunnerError::Corrupt(format!("encode commit: {err}")))?;
    let commit_id = object_id(Kind::Commit, &commit_bytes);
    extra_bodies.push(PackBody {
        kind: Kind::Commit,
        id: commit_id,
        codec: PackCodec::Raw,
        stored: commit_bytes,
    });
    Ok((commit_id, extra_bodies))
}

pub(crate) fn collect_tree_keys(tree: &Node) -> Vec<String> {
    let mut keys = Vec::new();
    if let Node::Dir(entries) = tree {
        for (name, _) in entries {
            if name.as_slice() != CURSOR_DIR
                && let Ok(s) = std::str::from_utf8(name)
            {
                keys.push(s.to_owned());
            }
        }
    }
    keys
}
