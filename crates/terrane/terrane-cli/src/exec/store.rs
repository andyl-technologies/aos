//! Store handle, credentials, key loading, and object/tree/commit/history
//! helpers shared across Terrane CLI commands.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use terrane_authz::Token;
use terrane_core::base::{Digest, Kind};
use terrane_core::history::{Commit, History};
use terrane_core::ident::{format_digest, object_id};
use terrane_core::refs::{RefName, RefRecord, RefTarget, RefWrite, retired_after};
use terrane_core::tree::Node;
use terrane_format::commit::{
    Ed25519StrictScheme, StoredCommit, decode_commit, encode_commit, sign_commit,
};
use terrane_format::domain::Domain;
use terrane_format::keys::StoreKey;
use terrane_format::records::LogEntry;
use terrane_format::ref_record::{decode_ref_record, encode_ref_record};
use terrane_format::tree_id::{root_id, written_nodes};
use terrane_format::tree_load::tree_load;
use terrane_gc::protocol::CatalogTiming as GcTiming;
use terrane_jobs::pack_cache::GatewayPackCache;
use terrane_jobs::runner::JobCredentials;
use terrane_pack::{
    HardenedZstdCodec, PackBody, PackCodec, PackScanner, ZstdCodec, close_pack, encode_index,
    index_of, max_decompressed,
};
use terrane_store::backend::ObjectStore;
use terrane_store::clock::{NonceSource, OsNonceSource};
use terrane_store::error::StoreError;
use terrane_store::fs::FsStore;
use terrane_store::http::{HttpGatewayClient, PackPutOutcome, RefGetResponse, RefPutOutcome};
use terrane_store::model::{CreateOutcome, GetResult, HeadResult, ListEntry, SwapOutcome};
use terrane_store::s3::{S3Config, S3Store};
use terrane_wire::route::Condition;
use url::Url;

use super::{CliError, MAX_TREE_DEPTH, render_path_bytes};
use crate::parser::{Failure, Invocation, Rev, StoreUrl, View, parse_store_url};
use crate::token_bundle::read_token_bundle;

#[derive(Clone)]
pub(super) struct DynObjectStore(pub(super) Arc<dyn ObjectStore>);

#[async_trait]
impl ObjectStore for DynObjectStore {
    async fn get(&self, key: &str) -> Result<Option<GetResult>, StoreError> {
        self.0.get(key).await
    }

    async fn head(&self, key: &str) -> Result<Option<HeadResult>, StoreError> {
        self.0.head(key).await
    }

    async fn create(&self, key: &str, value: Bytes) -> Result<CreateOutcome, StoreError> {
        self.0.create(key, value).await
    }

    async fn swap(
        &self,
        key: &str,
        expected_etag: &str,
        value: Bytes,
    ) -> Result<SwapOutcome, StoreError> {
        self.0.swap(key, expected_etag, value).await
    }

    async fn delete(&self, key: &str) -> Result<u64, StoreError> {
        self.0.delete(key).await
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<ListEntry>, StoreError> {
        self.0.list_prefix(prefix).await
    }
}

pub(super) struct AuthCreds {
    pub(super) token: Option<Token>,
    pub(super) token_id: Digest,
    pub(super) signing_seed: [u8; 32],
}

impl AuthCreds {
    pub(super) fn from_invocation(inv: &Invocation) -> Result<Self, CliError> {
        if let Some(path) = inv.flag_value("token") {
            let bundle = read_token_bundle(Path::new(path))
                .map_err(|err| CliError::new(Failure::Refused, err.to_string()))?;
            let token_id = bundle
                .token
                .id()
                .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
            return Ok(Self {
                token: Some(bundle.token),
                token_id,
                signing_seed: bundle.holder_privkey,
            });
        }

        let n1 = OsNonceSource
            .next_nonce()
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
        let n2 = OsNonceSource
            .next_nonce()
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
        let mut seed = [0u8; 32];
        seed[..16].copy_from_slice(&n1);
        seed[16..].copy_from_slice(&n2);

        Ok(Self {
            token: None,
            token_id: Digest::ZERO,
            signing_seed: seed,
        })
    }

    pub(super) fn as_job_credentials(&self) -> JobCredentials {
        JobCredentials {
            token: self.token.clone(),
            token_id: self.token_id,
            signing_seed: self.signing_seed,
        }
    }
}

fn gcs_s3_config(bucket: String, prefix: String) -> Result<S3Config, CliError> {
    let custom_endpoint = std::env::var("GCS_ENDPOINT_URL")
        .ok()
        .filter(|v| !v.trim().is_empty());
    let mut cfg = S3Config::for_gcs(bucket, prefix, custom_endpoint, None)
        .map_err(|err| CliError::new(Failure::Usage, err.to_string()))?;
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

pub(super) enum StoreHandle {
    Direct(Arc<dyn ObjectStore>),
    Gateway {
        client: Box<HttpGatewayClient>,
        pack_cache: GatewayPackCache,
    },
}

impl StoreHandle {
    pub(super) async fn open(
        raw_url: &str,
        creds: &AuthCreds,
        pack_cache: &GatewayPackCache,
    ) -> Result<Self, CliError> {
        if let Some(parsed) = parse_store_url(raw_url) {
            match parsed {
                StoreUrl::File(dir) => {
                    let store = FsStore::open(Path::new(&dir))
                        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
                    return Ok(Self::Direct(Arc::new(store)));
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
                    return Self::open_gateway(raw_url, creds, pack_cache.clone());
                }
                StoreUrl::Gs { bucket, prefix } => {
                    let s3 = S3Store::from_config(gcs_s3_config(bucket, prefix)?).await;
                    return Ok(Self::Direct(Arc::new(s3)));
                }
            }
        }
        if raw_url.starts_with("http://") {
            return Self::open_gateway(raw_url, creds, pack_cache.clone());
        }
        Err(CliError::new(
            Failure::Usage,
            format!("invalid store URL: {raw_url}"),
        ))
    }

    fn open_gateway(
        raw_url: &str,
        creds: &AuthCreds,
        pack_cache: GatewayPackCache,
    ) -> Result<Self, CliError> {
        let token = creds.token.clone().ok_or_else(|| {
            CliError::new(
                Failure::Refused,
                "gateway store URL requires --token <bundle>",
            )
        })?;
        let url = Url::parse(raw_url)
            .map_err(|err| CliError::new(Failure::Usage, format!("invalid URL: {err}")))?;
        let client =
            HttpGatewayClient::new(url, token, SigningKey::from_bytes(&creds.signing_seed))
                .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
        Ok(Self::Gateway {
            client: Box::new(client),
            pack_cache,
        })
    }

    pub(super) fn require_direct(&self, cmd: &str) -> Result<Arc<dyn ObjectStore>, CliError> {
        match self {
            Self::Direct(store) => Ok(Arc::clone(store)),
            Self::Gateway { .. } => Err(CliError::new(
                Failure::Usage,
                format!("`terrane {cmd}` requires a direct store URL (file://, s3://, or gs://)"),
            )),
        }
    }

    pub(super) async fn get_ref(
        &self,
        domain: &Domain,
        name: &RefName,
    ) -> Result<Option<(RefRecord, Option<String>)>, CliError> {
        match self {
            Self::Direct(store) => {
                let key = StoreKey::Ref {
                    domain: domain.clone(),
                    name: name.clone(),
                }
                .render()
                .map_err(|err| CliError::new(Failure::Usage, err.to_string()))?;
                match store
                    .get(&key)
                    .await
                    .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
                {
                    Some(got) => {
                        let rec = decode_ref_record(&got.value)
                            .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                        Ok(Some((rec, Some(got.etag))))
                    }
                    None => Ok(None),
                }
            }
            Self::Gateway { client, .. } => match client
                .get_ref(domain, name, None)
                .await
                .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
            {
                RefGetResponse::Found { record, .. } => Ok(Some((record, None))),
                RefGetResponse::NotFound { .. } | RefGetResponse::NotModified { .. } => Ok(None),
            },
        }
    }

    pub(super) async fn list_refs(
        &self,
        domain: &Domain,
    ) -> Result<Vec<(RefName, RefRecord)>, CliError> {
        match self {
            Self::Direct(store) => {
                let dom_str = domain
                    .render()
                    .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                let prefix = format!("{dom_str}/refs/");
                let entries = store
                    .list_prefix(&prefix)
                    .await
                    .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
                let mut out = Vec::new();
                for entry in entries {
                    let Some(rel) = entry.key.strip_prefix(&prefix) else {
                        continue;
                    };
                    let Ok(name) = RefName::parse(rel) else {
                        continue;
                    };
                    if let Some(got) = store
                        .get(&entry.key)
                        .await
                        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
                        && let Ok(rec) = decode_ref_record(&got.value)
                    {
                        out.push((name, rec));
                    }
                }
                Ok(out)
            }
            Self::Gateway { client, .. } => {
                let mut out = Vec::new();
                for space in [b"heads".as_slice(), b"tags".as_slice(), b"jobs".as_slice()] {
                    let listed = client
                        .list_refs(domain, vec![space.to_vec()])
                        .await
                        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
                    for (parts, cid) in listed.0 {
                        let rendered = parts
                            .iter()
                            .map(|p| String::from_utf8_lossy(p).into_owned())
                            .collect::<Vec<_>>()
                            .join("/");
                        if let Ok(name) = RefName::parse(&rendered) {
                            out.push((
                                name,
                                RefRecord {
                                    target: RefTarget::Commit(cid),
                                    seq: 0,
                                    epoch: 0,
                                    retired: Vec::new(),
                                },
                            ));
                        }
                    }
                }
                Ok(out)
            }
        }
    }

    async fn list_committed_direct_packs(
        store: &Arc<dyn ObjectStore>,
        domain: &Domain,
        dedup_ids: bool,
    ) -> Result<Vec<(Digest, Vec<u8>)>, CliError> {
        let dom_str = domain
            .render()
            .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
        let prefix = format!("{dom_str}/packs/");
        let entries = store
            .list_prefix(&prefix)
            .await
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;

        // Only read committed packs that have a sibling `.idx` key so unpaired
        // in-flight uploads or tombstoned orphan `.pack` files never break
        // readers (`Terrane.Publish`).
        let indexed: BTreeSet<(Digest, [u8; 16])> = entries
            .iter()
            .filter_map(|e| match StoreKey::parse(&e.key) {
                Ok(StoreKey::Index { id, nonce, .. }) => Some((id, nonce)),
                _ => None,
            })
            .collect();

        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for entry in entries {
            let Ok(StoreKey::Pack { id, nonce, .. }) = StoreKey::parse(&entry.key) else {
                continue;
            };
            if !indexed.contains(&(id, nonce)) {
                continue;
            }
            if dedup_ids && !seen.insert(id) {
                continue;
            }
            if let Some(got) = store
                .get(&entry.key)
                .await
                .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
            {
                out.push((id, got.value.to_vec()));
            }
        }
        Ok(out)
    }

    pub(super) async fn load_all_objects(
        &self,
        domain: &Domain,
    ) -> Result<BTreeMap<Digest, (Kind, Vec<u8>)>, CliError> {
        let mut objects = BTreeMap::new();
        let codec = HardenedZstdCodec::default();
        let packs = match self {
            Self::Direct(store) => Self::list_committed_direct_packs(store, domain, false).await?,
            Self::Gateway { client, pack_cache } => {
                pack_cache.load_or_fetch_packs(client, domain).await?
            }
        };
        for (_pack_id, bytes) in packs {
            unpack_into(&bytes, &codec, &mut objects)?;
        }
        Ok(objects)
    }

    pub(super) async fn list_packs(
        &self,
        domain: &Domain,
    ) -> Result<Vec<(Digest, Vec<u8>)>, CliError> {
        match self {
            Self::Direct(store) => Self::list_committed_direct_packs(store, domain, true).await,
            Self::Gateway { client, pack_cache } => {
                Ok(pack_cache.load_or_fetch_packs(client, domain).await?)
            }
        }
    }

    pub(super) async fn put_raw_pack(
        &self,
        domain: &Domain,
        pack_bytes: Vec<u8>,
    ) -> Result<Digest, CliError> {
        let pack_id = object_id(Kind::Pack, &pack_bytes);
        match self {
            Self::Direct(store) => {
                let nonce = OsNonceSource
                    .next_nonce()
                    .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
                let pack_key = StoreKey::Pack {
                    domain: domain.clone(),
                    id: pack_id,
                    nonce,
                }
                .render()
                .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                let _ = store
                    .create(&pack_key, Bytes::from(pack_bytes.clone()))
                    .await
                    .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;

                let index = index_of(&pack_bytes)
                    .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                let idx_bytes = encode_index(&index)
                    .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                let idx_key = StoreKey::Index {
                    domain: domain.clone(),
                    id: pack_id,
                    nonce,
                }
                .render()
                .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                let _ = store
                    .create(&idx_key, Bytes::from(idx_bytes))
                    .await
                    .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
                Ok(pack_id)
            }
            Self::Gateway { client, pack_cache } => {
                let outcome = client
                    .put_pack(domain, pack_id, Bytes::from(pack_bytes.clone()))
                    .await
                    .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
                let _ = match outcome {
                    PackPutOutcome::Stored { store_now }
                    | PackPutOutcome::Pending { store_now } => store_now,
                };
                pack_cache.record_pack(domain, pack_id, &pack_bytes);
                Ok(pack_id)
            }
        }
    }

    pub(super) async fn write_bodies(
        &self,
        domain: &Domain,
        bodies: Vec<PackBody>,
    ) -> Result<(), CliError> {
        let mut data_bodies = Vec::new();
        let mut meta_bodies = Vec::new();
        for body in bodies {
            match body.kind {
                Kind::Chunk | Kind::Manifest => data_bodies.push(body),
                Kind::Node | Kind::Commit | Kind::Pack | Kind::Token => meta_bodies.push(body),
            }
        }
        if !data_bodies.is_empty() {
            let pack = close_pack(data_bodies)
                .ok_or_else(|| CliError::new(Failure::Corrupt, "failed to seal data pack"))?;
            let _ = self.put_raw_pack(domain, pack).await?;
        }
        if !meta_bodies.is_empty() {
            let pack = close_pack(meta_bodies)
                .ok_or_else(|| CliError::new(Failure::Corrupt, "failed to seal metadata pack"))?;
            let _ = self.put_raw_pack(domain, pack).await?;
        }
        Ok(())
    }

    pub(super) async fn cas_ref(
        &self,
        domain: &Domain,
        name: &RefName,
        expected: Option<(RefRecord, Option<String>)>,
        new_record: RefRecord,
        commit_stamp: Option<(Digest, u64)>,
    ) -> Result<RefRecord, CliError> {
        match self {
            Self::Direct(store) => {
                let key = StoreKey::Ref {
                    domain: domain.clone(),
                    name: name.clone(),
                }
                .render()
                .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                let encoded = encode_ref_record(&new_record)
                    .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;

                match expected {
                    None => match store
                        .create(&key, Bytes::from(encoded))
                        .await
                        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
                    {
                        CreateOutcome::Created { .. } => {}
                        CreateOutcome::Taken => {
                            return Err(CliError::new(
                                Failure::Conflict,
                                format!("ref {} already exists", name.render()),
                            ));
                        }
                    },
                    Some((_, Some(etag))) => match store
                        .swap(&key, &etag, Bytes::from(encoded))
                        .await
                        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
                    {
                        SwapOutcome::Swapped { .. } => {}
                        SwapOutcome::Mismatch => {
                            return Err(CliError::new(
                                Failure::Conflict,
                                format!("ref {} changed concurrently", name.render()),
                            ));
                        }
                    },
                    Some((_, None)) => {
                        return Err(CliError::new(
                            Failure::Conflict,
                            "missing ETag for ref swap",
                        ));
                    }
                }

                let log_entry = LogEntry {
                    record: new_record.clone(),
                    commit: commit_stamp,
                };
                let log_key = log_entry
                    .key(domain.clone(), name.clone())
                    .render()
                    .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                let log_bytes = log_entry
                    .encode()
                    .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                let _ = store
                    .create(&log_key, Bytes::from(log_bytes))
                    .await
                    .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;

                Ok(new_record)
            }
            Self::Gateway { client, .. } => {
                let cond = match &expected {
                    None => Condition::IfNoneMatchStar,
                    Some((rec, _)) => Condition::IfMatch(rec.seq),
                };
                match client
                    .put_ref(domain, name, cond, &new_record)
                    .await
                    .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
                {
                    RefPutOutcome::Accepted { .. } => Ok(new_record),
                    RefPutOutcome::Conflict { .. } => Err(CliError::new(
                        Failure::Conflict,
                        format!("ref {} changed concurrently", name.render()),
                    )),
                }
            }
        }
    }
}

fn unpack_into(
    pack_bytes: &[u8],
    codec: &HardenedZstdCodec,
    out: &mut BTreeMap<Digest, (Kind, Vec<u8>)>,
) -> Result<(), CliError> {
    let frames = PackScanner::scan(pack_bytes)
        .map_err(|err| CliError::new(Failure::Corrupt, format!("scan pack: {err}")))?;
    for frame in frames {
        let raw = match frame.codec {
            PackCodec::Raw => frame.stored,
            PackCodec::Zstd => codec
                .decompress_bounded(&frame.stored, max_decompressed(frame.kind))
                .map_err(|err| CliError::new(Failure::Corrupt, format!("decompress: {err}")))?,
        };
        let id = object_id(frame.kind, &raw);
        out.insert(id, (frame.kind, raw));
    }
    Ok(())
}

/// Computes the next [`RefRecord`] with updated `retired` entries for a ref
/// transition from `old_rec` to `target`.
pub(super) fn next_ref_record(
    ref_name: &RefName,
    old_rec: Option<&RefRecord>,
    target: RefTarget,
    next_seq: u64,
    next_epoch: u64,
    descends: bool,
    now: u64,
) -> RefRecord {
    let delay = GcTiming::standard().grace;
    let retired = match old_rec {
        Some(prev) => {
            let provisional = RefWrite {
                name: ref_name.clone(),
                expected: Some(prev.clone()),
                new: RefRecord {
                    target: target.clone(),
                    seq: next_seq,
                    epoch: next_epoch,
                    retired: Vec::new(),
                },
                fence: None,
                descends,
                now,
            };
            retired_after(delay, Some(prev), &provisional)
        }
        None => Vec::new(),
    };
    RefRecord {
        target,
        seq: next_seq,
        epoch: next_epoch,
        retired,
    }
}

pub(super) async fn resolve_rev_commit(
    store: &StoreHandle,
    domain: &Domain,
    rev: &Rev,
) -> Result<Digest, CliError> {
    match rev {
        Rev::Commit(id) => Ok(*id),
        Rev::Ref(name) => match store.get_ref(domain, name).await? {
            Some((rec, _)) => match rec.target {
                RefTarget::Commit(id) => Ok(id),
                RefTarget::Deleted => Err(CliError::new(
                    Failure::NotFound,
                    format!("ref {} is deleted", name.render()),
                )),
            },
            None => Err(CliError::new(
                Failure::NotFound,
                format!("ref {} not found", name.render()),
            )),
        },
    }
}

pub(super) fn load_commit_obj(
    objects: &BTreeMap<Digest, (Kind, Vec<u8>)>,
    id: &Digest,
) -> Result<StoredCommit, CliError> {
    let (_, raw) = objects.get(id).ok_or_else(|| {
        CliError::new(
            Failure::NotFound,
            format!("commit {} not found", format_digest(id)),
        )
    })?;
    decode_commit(raw)
        .map_err(|err| CliError::new(Failure::Corrupt, format!("decode commit: {err}")))
}

pub(super) fn load_tree_for_commit(
    objects: &BTreeMap<Digest, (Kind, Vec<u8>)>,
    commit: &StoredCommit,
) -> Result<Node, CliError> {
    tree_load(
        &mut |id| objects.get(id).map(|(_, b)| b.clone()),
        &commit.tree,
        MAX_TREE_DEPTH,
    )
    .map_err(|err| CliError::new(Failure::Corrupt, format!("load tree: {err}")))
}

pub(super) async fn resolve_view_tree(
    store: &StoreHandle,
    domain: &Domain,
    objects: &BTreeMap<Digest, (Kind, Vec<u8>)>,
    view: &View,
) -> Result<(Digest, Node), CliError> {
    let cid = resolve_rev_commit(store, domain, &view.rev).await?;
    let commit = load_commit_obj(objects, &cid)?;
    let root = load_tree_for_commit(objects, &commit)?;
    if view.subdir.is_empty() {
        return Ok((cid, root));
    }
    let path_refs: Vec<&[u8]> = view.subdir.iter().map(Vec::as_slice).collect();
    let sub = root.lookup(&path_refs).cloned().ok_or_else(|| {
        CliError::new(
            Failure::NotFound,
            format!(
                "subdir `{}` not found in view",
                render_path_bytes(&view.subdir)
            ),
        )
    })?;
    Ok((cid, sub))
}

/// Inserts commits into a [`History`] in topological parent-before-child order.
fn insert_commits_topological<T>(mut pending: BTreeMap<Digest, Commit<T, Digest>>) -> History<T> {
    let mut history = History::new();
    while !pending.is_empty() {
        let ready: Vec<Digest> = pending
            .iter()
            .filter(|(_, c)| {
                c.parents
                    .iter()
                    .all(|p| history.contains(p) || !pending.contains_key(p))
            })
            .map(|(id, _)| *id)
            .collect();
        if ready.is_empty() {
            break;
        }
        let mut progressed = false;
        for id in ready {
            if let Some(commit) = pending.remove(&id)
                && history.add(id, commit).is_ok()
            {
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    history
}

pub(super) fn build_commit_history_digests(
    objects: &BTreeMap<Digest, (Kind, Vec<u8>)>,
) -> History<Digest> {
    let mut pending = BTreeMap::new();
    for (&id, (kind, raw)) in objects {
        if *kind == Kind::Commit
            && let Ok(commit) = decode_commit(raw)
        {
            pending.insert(id, commit);
        }
    }
    insert_commits_topological(pending)
}

pub(super) fn build_commit_history_trees(
    objects: &BTreeMap<Digest, (Kind, Vec<u8>)>,
    head: &Digest,
) -> Result<History<Node>, CliError> {
    let mut pending = BTreeMap::new();
    let mut queue = VecDeque::new();
    let mut visited = BTreeSet::new();
    queue.push_back(*head);
    visited.insert(*head);
    while let Some(cid) = queue.pop_front() {
        let Ok(commit) = load_commit_obj(objects, &cid) else {
            continue;
        };
        let tree = load_tree_for_commit(objects, &commit)?;
        for &p in &commit.parents {
            if visited.insert(p) {
                queue.push_back(p);
            }
        }
        pending.insert(
            cid,
            Commit {
                tree,
                parents: commit.parents,
                author: commit.author,
                time: commit.time,
                message: commit.message,
                token: commit.token,
                signer: commit.signer,
                signature: commit.signature,
            },
        );
    }
    Ok(insert_commits_topological(pending))
}

pub(super) fn build_signed_commit(
    tree: &Node,
    parents: Vec<Digest>,
    author: &str,
    message: &str,
    creds: &AuthCreds,
    now: u64,
    mut extra_bodies: Vec<PackBody>,
) -> Result<(Digest, Vec<PackBody>), CliError> {
    let tree_digest = root_id(tree)
        .map_err(|err| CliError::new(Failure::Corrupt, format!("tree root_id: {err}")))?;
    let node_objs = written_nodes(tree)
        .map_err(|err| CliError::new(Failure::Corrupt, format!("encode tree nodes: {err}")))?;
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
        .map_err(|err| CliError::new(Failure::Corrupt, format!("sign commit: {err}")))?;
    let encoded = encode_commit(&signed)
        .map_err(|err| CliError::new(Failure::Corrupt, format!("encode commit: {err}")))?;
    let cid = object_id(Kind::Commit, &encoded);
    extra_bodies.push(PackBody {
        kind: Kind::Commit,
        id: cid,
        codec: PackCodec::Raw,
        stored: encoded,
    });
    Ok((cid, extra_bodies))
}
