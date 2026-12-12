//! Store abstraction for `terrane-job` supporting `file://`, `s3://`, `gs://`,
//! and `https://`/`http://` gateways over unified WAL segments (`ns = "jobs"`
//! and `ns = "refs"`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use ed25519_dalek::{Signer, SigningKey};
use terrane_authz::{
    Ed25519TokenScheme, Envelope, Grant, Pattern, Proof, RootBlock, Token, Verb,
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
use terrane_config::{StoreUrl, parse_store_url};
use terrane_core::base::{Digest, Kind};
use terrane_core::ident::{format_digest, object_id};
use terrane_core::refs::{REFS_NAMESPACE, RefName, RefOp, RefSpace, decode_ref_op, encode_ref_op};
use terrane_core::tree::Node;
use terrane_format::commit::{
    Ed25519StrictScheme, SignatureScheme, StoredCommit, decode_commit, encode_commit, sign_commit,
};
use terrane_format::domain::Domain;
use terrane_format::keys::{CatalogKey, StoreKey};
use terrane_format::records::{STORE_UUID_LEN, StoreRecord};
use terrane_format::tree_id::{root_id, written_nodes};
use terrane_format::tree_load::tree_load;
use terrane_format::wal_keys::WalKey;
use terrane_pack::{
    HardenedZstdCodec, PackBody, PackCodec, PackScanner, ZstdCodec, close_pack, encode_index,
    index_of, max_decompressed,
};
use terrane_store::backend::ObjectStore;
use terrane_store::clock::{NonceSource, OsNonceSource};
use terrane_store::fs::FsStore;
use terrane_store::http::{HttpGatewayClient, WalAppendOutcome, WalPackPutOutcome};
use terrane_store::model::CreateOutcome;
use terrane_store::s3::{S3Config, S3Store};
use url::Url;

use crate::credentials::JobCredentials;
use crate::pack_cache::GatewayPackCache;
use crate::runner::RunnerError;
use crate::{CursorRecord, JOBS_NAMESPACE, decode_cursor, encode_cursor, job_key};

/// Maximum tree depth when loading commits for job execution or fold-back.
const MAX_TREE_DEPTH: usize = 256;

/// Persisted WAL checkpoint resolved for one shard under `ns = "jobs"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ShardCheckpoint {
    /// Decoded canonical cursor record.
    pub cursor: CursorRecord,
    /// Shard commit digest recorded in the WAL entry's `content_id`.
    pub commit_id: Digest,
    /// WAL segment sequence number that carried this checkpoint.
    pub seq: u64,
}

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
        if id != frame.id {
            return Err(RunnerError::Corrupt(format!(
                "pack frame digest mismatch: header {} != computed {}",
                format_digest(&frame.id),
                format_digest(&id)
            )));
        }
        out.insert(id, (frame.kind, raw));
    }
    Ok(())
}

/// Builds a well-formed self-issued token when `creds.token` is absent
/// (local `--key-file` direct-store execution).
fn resolve_segment_token(
    creds: &JobCredentials,
    domain: &Domain,
    writer_id: &[u8],
    signing_key: &SigningKey,
) -> Result<Token, RunnerError> {
    if let Some(tok) = &creds.token {
        return Ok(tok.clone());
    }
    let holder = signing_key.verifying_key().to_bytes().to_vec();
    let wal_pat = Pattern::parse(&[b"wal/", writer_id, b"/**"].concat())
        .ok_or_else(|| RunnerError::Usage("invalid writer_id for WAL token".to_owned()))?;
    let refs_pat = Pattern::parse(b"refs/**")
        .ok_or_else(|| RunnerError::Corrupt("static refs pattern".to_owned()))?;
    let jobs_pat = Pattern::parse(b"catalog/jobs/**")
        .ok_or_else(|| RunnerError::Corrupt("static jobs pattern".to_owned()))?;
    let root = RootBlock {
        subject: writer_id.to_vec(),
        grants: vec![
            Grant {
                domain: domain.clone(),
                pattern: wal_pat,
                verbs: vec![Verb::Commit],
            },
            Grant {
                domain: domain.clone(),
                pattern: refs_pat,
                verbs: vec![Verb::Commit],
            },
            Grant {
                domain: domain.clone(),
                pattern: jobs_pat,
                verbs: vec![Verb::Commit],
            },
        ],
        expiry: u64::MAX - 1,
        holder,
        claims: Vec::new(),
    };
    issue_token_ed25519(signing_key, root)
        .map_err(|err| RunnerError::Corrupt(format!("issue direct WAL token: {err}")))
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

    async fn read_catalog_id(&self) -> Result<[u8; STORE_UUID_LEN], RunnerError> {
        match self {
            Self::Direct(store) => {
                let Some(got) = store
                    .get("STORE")
                    .await
                    .map_err(|err| RunnerError::Unavailable(err.to_string()))?
                else {
                    return Ok([0u8; STORE_UUID_LEN]);
                };
                let rec = StoreRecord::decode(&got.value)
                    .map_err(|err| RunnerError::Corrupt(format!("decode STORE record: {err}")))?;
                Ok(rec.catalog_id())
            }
            Self::Gateway(client) => {
                let (rec, _) = client
                    .get_store()
                    .await
                    .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
                Ok(rec.catalog_id())
            }
        }
    }

    /// Loads all objects from committed main packs (`<domain>/packs/`) and
    /// committed WAL delta packs (`<domain>/wal/<writer>/packs/`) into memory.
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

                // 1. Committed main packs (<domain>/packs/).
                let packs_prefix = format!("{dom_prefix}/packs/");
                let pack_entries = store
                    .list_prefix(&packs_prefix)
                    .await
                    .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
                let indexed_main: BTreeSet<(Digest, [u8; 16])> = pack_entries
                    .iter()
                    .filter_map(|e| match StoreKey::parse(&e.key) {
                        Ok(StoreKey::Index { id, nonce, .. }) => Some((id, nonce)),
                        _ => None,
                    })
                    .collect();
                for entry in pack_entries {
                    let Ok(StoreKey::Pack { id, nonce, .. }) = StoreKey::parse(&entry.key) else {
                        continue;
                    };
                    if !indexed_main.contains(&(id, nonce)) {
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

                // 2. Committed WAL delta packs (<domain>/wal/<writer>/packs/).
                let wal_prefix = format!("{dom_prefix}/wal/");
                let wal_entries = store
                    .list_prefix(&wal_prefix)
                    .await
                    .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
                let indexed_delta: BTreeSet<(Vec<u8>, Digest, [u8; 16])> = wal_entries
                    .iter()
                    .filter_map(|e| match WalKey::parse(&e.key) {
                        Ok(WalKey::DeltaIndex {
                            writer, id, nonce, ..
                        }) => Some((writer, id, nonce)),
                        _ => None,
                    })
                    .collect();
                for entry in wal_entries {
                    let Ok(WalKey::DeltaPack {
                        writer, id, nonce, ..
                    }) = WalKey::parse(&entry.key)
                    else {
                        continue;
                    };
                    if !indexed_delta.contains(&(writer, id, nonce)) {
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

    async fn load_latest_direct_manifest(
        store: &Arc<dyn ObjectStore>,
        domain: &Domain,
        catalog_id: &[u8],
    ) -> Result<Option<Manifest>, RunnerError> {
        let dom_prefix = domain
            .render()
            .map_err(|err| RunnerError::Corrupt(err.to_string()))?;
        let snap_prefix = format!("{dom_prefix}/provenance/snapshots/");
        let snap_entries = store
            .list_prefix(&snap_prefix)
            .await
            .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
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

        let manifest_prefix = format!("{dom_prefix}/manifests/");
        let manifest_entries = store
            .list_prefix(&manifest_prefix)
            .await
            .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
        let mut keyed: Vec<(Vec<u8>, Manifest)> = Vec::new();
        for entry in manifest_entries {
            if matches!(
                CatalogKey::parse(&entry.key),
                Ok(CatalogKey::Manifest { .. })
            ) && let Some(got) = store
                .get(&entry.key)
                .await
                .map_err(|err| RunnerError::Unavailable(err.to_string()))?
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

    async fn load_direct_catalog(
        &self,
        domain: &Domain,
    ) -> Result<(Option<Manifest>, Vec<Record>, RecallSet), RunnerError> {
        let Self::Direct(store) = self else {
            return Err(RunnerError::Unavailable(
                "load_direct_catalog requires Direct store".to_owned(),
            ));
        };
        let dom_prefix = domain
            .render()
            .map_err(|err| RunnerError::Corrupt(err.to_string()))?;
        let catalog_id = self.read_catalog_id().await?.to_vec();

        // 1. Load global + domain recalls.
        let mut recall_entries = Vec::new();
        for prefix in [
            "provenance/recalls/".to_owned(),
            format!("{dom_prefix}/provenance/recalls/"),
        ] {
            let listed = store
                .list_prefix(&prefix)
                .await
                .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
            for entry in listed {
                if let Some(got) = store
                    .get(&entry.key)
                    .await
                    .map_err(|err| RunnerError::Unavailable(err.to_string()))?
                    && let Ok(re) = RecallEntry::decode(&got.value)
                {
                    recall_entries.push(re);
                }
            }
        }

        // 2. Load & verify L1 manifest + snapshot recalls + hotcache/shards.
        let latest_manifest = Self::load_latest_direct_manifest(store, domain, &catalog_id).await?;
        let mut l1_records = Vec::new();
        if let Some(manifest) = &latest_manifest {
            let snap_key = CatalogKey::Snapshot {
                domain: domain.clone(),
                epoch: manifest.compactor_epoch,
                seq: manifest.seq,
            }
            .render()
            .map_err(|err| RunnerError::Corrupt(err.to_string()))?;
            if let Some(snap_got) = store
                .get(&snap_key)
                .await
                .map_err(|err| RunnerError::Unavailable(err.to_string()))?
                && let Ok(snap) = Snapshot::decode(&snap_got.value)
            {
                recall_entries.extend(snap.recalls.entries);
            }

            let hc_key = CatalogKey::Hotcache {
                domain: domain.clone(),
                digest: manifest.hotcache_hash,
            }
            .render()
            .map_err(|err| RunnerError::Corrupt(err.to_string()))?;
            let hc_got = store
                .get(&hc_key)
                .await
                .map_err(|err| RunnerError::Unavailable(err.to_string()))?
                .ok_or_else(|| {
                    RunnerError::Corrupt(format!("manifest hotcache `{hc_key}` missing"))
                })?;
            let hc = Hotcache::decode(&hc_got.value).map_err(|err| {
                RunnerError::Corrupt(format!("decode hotcache `{hc_key}`: {err}"))
            })?;
            if hotcache_digest(&hc).ok() != Some(manifest.hotcache_hash)
                || hc.root != manifest.tree_root
                || shard_tree_root(&hc.shards).ok() != Some(manifest.tree_root)
            {
                return Err(RunnerError::Corrupt(format!(
                    "manifest hotcache `{hc_key}` digest/root mismatch"
                )));
            }
            for sh in &hc.shards {
                let sh_key = CatalogKey::HotcacheShard {
                    domain: domain.clone(),
                    node_id: sh.node_id,
                }
                .render()
                .map_err(|err| RunnerError::Corrupt(err.to_string()))?;
                let sh_got = store
                    .get(&sh_key)
                    .await
                    .map_err(|err| RunnerError::Unavailable(err.to_string()))?
                    .ok_or_else(|| {
                        RunnerError::Corrupt(format!("hotcache shard `{sh_key}` missing"))
                    })?;
                let recs = decode_shard(&sh_got.value).map_err(|err| {
                    RunnerError::Corrupt(format!("decode shard `{sh_key}`: {err}"))
                })?;
                if shard_digest(&recs).ok() != Some(sh.node_id) {
                    return Err(RunnerError::Corrupt(format!(
                        "hotcache shard `{sh_key}` digest mismatch"
                    )));
                }
                l1_records.extend(recs);
            }
        }

        let recalls = RecallSet {
            entries: canonicalize_recalls(&recall_entries),
        };

        // 3. Scan & cryptographically verify L0 WAL chains above each writer's watermark.
        let wal_prefix = format!("{dom_prefix}/wal/");
        let listed = store
            .list_prefix(&wal_prefix)
            .await
            .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
        let mut by_writer: BTreeMap<Vec<u8>, BTreeMap<u64, (String, u64)>> = BTreeMap::new();
        for entry in listed {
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
                    .map_err(|err| RunnerError::Unavailable(err.to_string()))?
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
            .map_err(|err| RunnerError::Corrupt(format!("overlay catalog records: {err}")))?;
        Ok((latest_manifest, merged, recalls))
    }

    /// Resolves the latest persisted [`ShardCheckpoint`] for `(job, shard)` from
    /// `ns = "jobs"` catalog entries (both L1 and L0, enforcing recalls & tombstones).
    pub(crate) async fn get_shard_checkpoint(
        &self,
        domain: &Domain,
        job: &[u8],
        shard: u64,
    ) -> Result<Option<ShardCheckpoint>, RunnerError> {
        let target_key = job_key(job, shard);
        match self {
            Self::Gateway(client) => {
                let row_opt = client
                    .catalog_get(domain, JOBS_NAMESPACE, &target_key, None)
                    .await
                    .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
                let Some((row, _)) = row_opt else {
                    return Ok(None);
                };
                let cursor = decode_cursor(&row.metadata)
                    .map_err(|err| RunnerError::Corrupt(format!("decode cursor: {err}")))?;
                Ok(Some(ShardCheckpoint {
                    cursor,
                    commit_id: row.content_id,
                    seq: 0,
                }))
            }
            Self::Direct(_) => {
                let (_, records, recalls) = self.load_direct_catalog(domain).await?;
                let matching: Vec<&Record> = records
                    .iter()
                    .filter(|r| r.rkey.ns == JOBS_NAMESPACE && r.rkey.key == target_key)
                    .collect();
                Ok(pick_live_checkpoint(&matching, &recalls))
            }
        }
    }

    /// Lists the latest [`ShardCheckpoint`] per shard key for `job` under `ns = "jobs"`.
    pub(crate) async fn list_job_checkpoints(
        &self,
        domain: &Domain,
        job: &[u8],
    ) -> Result<Vec<(String, ShardCheckpoint)>, RunnerError> {
        let mut prefix = Vec::with_capacity(job.len() + 1);
        prefix.extend_from_slice(job);
        prefix.push(b'/');

        match self {
            Self::Gateway(client) => {
                let mut out = Vec::new();
                let mut after: Option<Vec<u8>> = None;
                loop {
                    let (rows, next_after, _) = client
                        .catalog_scan(
                            domain,
                            JOBS_NAMESPACE,
                            &prefix,
                            1000,
                            after.as_deref(),
                            None,
                        )
                        .await
                        .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
                    for row in rows {
                        if let Ok(cursor) = decode_cursor(&row.metadata) {
                            out.push((
                                String::from_utf8_lossy(&row.key).into_owned(),
                                ShardCheckpoint {
                                    cursor,
                                    commit_id: row.content_id,
                                    seq: 0,
                                },
                            ));
                        }
                    }
                    if next_after.is_none() {
                        break;
                    }
                    after = next_after;
                }
                Ok(out)
            }
            Self::Direct(_) => {
                let (_, records, recalls) = self.load_direct_catalog(domain).await?;
                let mut by_key: BTreeMap<Vec<u8>, Vec<&Record>> = BTreeMap::new();
                for rec in &records {
                    if rec.rkey.ns == JOBS_NAMESPACE && rec.rkey.key.starts_with(&prefix) {
                        by_key.entry(rec.rkey.key.clone()).or_default().push(rec);
                    }
                }
                let mut out = Vec::new();
                for (k, recs) in by_key {
                    if let Some(cp) = pick_live_checkpoint(&recs, &recalls) {
                        out.push((String::from_utf8_lossy(&k).into_owned(), cp));
                    }
                }
                Ok(out)
            }
        }
    }

    /// Resolves the latest active commit head for `ref_name` from `ns = "refs"`
    /// catalog entries using `Terrane.Refs` (`active_heads` / `pick_earliest_variant`).
    pub(crate) async fn get_ref_head(
        &self,
        domain: &Domain,
        ref_name: &RefName,
    ) -> Result<Option<Digest>, RunnerError> {
        let ref_key = ref_name.render().into_bytes();
        let (named, recalls) = match self {
            Self::Gateway(client) => {
                let rows_opt = client
                    .catalog_get_all(domain, REFS_NAMESPACE, &ref_key, None)
                    .await
                    .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
                let Some((rows, _)) = rows_opt else {
                    return Ok(None);
                };
                let mut named = Vec::new();
                for row in rows {
                    if let Ok(op) = decode_ref_op(&row.metadata) {
                        named.push(RefBinding {
                            name: ref_name.clone(),
                            op,
                            variant: Variant {
                                ns: REFS_NAMESPACE.to_vec(),
                                key: ref_key.clone(),
                                variant_id: row.variant_id,
                                content_id: row.content_id,
                                unsigned_payload_hash: Digest::ZERO,
                                writer_token_id: Digest::ZERO,
                                raw_signature: Vec::new(),
                                labels: row.labels,
                                attested_at: row.attested_at,
                                metadata: row.metadata,
                                kind: row.kind,
                            },
                        });
                    }
                }
                (named, RecallSet::empty())
            }
            Self::Direct(_) => {
                let (_, records, recalls) = self.load_direct_catalog(domain).await?;
                let mut named = Vec::new();
                for rec in &records {
                    if rec.rkey.ns == REFS_NAMESPACE
                        && rec.rkey.key == ref_key
                        && let Ok(op) = decode_ref_op(&rec.val.metadata)
                    {
                        named.push(RefBinding {
                            name: ref_name.clone(),
                            op,
                            variant: record_to_variant(rec),
                        });
                    }
                }
                (named, recalls)
            }
        };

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

        let objects = self.load_objects(domain).await?;
        let ancestors = build_commit_ancestors(&objects);
        let ancestors_of = |cid: &Digest| ancestors.get(cid).cloned().unwrap_or_default();
        let tombstones: Vec<Variant> = named
            .iter()
            .filter(|b| {
                b.variant.kind == EntryKind::Tombstone && !is_recalled(&recalls, &b.variant)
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
        let heads = active_heads(&ancestors_of, &recalls, &filtered);
        Ok(heads.into_iter().find_map(|b| match b.op {
            RefOp::Advance { commit_id, .. } => Some(commit_id),
            RefOp::Delete { .. } => None,
        }))
    }

    /// Writes `bodies` as writer-scoped WAL delta packs (data before metadata)
    /// and appends a signed immutable [`WalSegment`] under `<domain>/wal/<writer_id>/`
    /// (over either direct `ObjectStore` or the 15-route `HttpGatewayClient`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn append_wal_entries(
        &self,
        domain: &Domain,
        writer_id: &[u8],
        creds: &JobCredentials,
        bodies: Vec<PackBody>,
        entries: Vec<WalEntry>,
    ) -> Result<u64, RunnerError> {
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

        let catalog_id = self.read_catalog_id().await?.to_vec();
        let signing_key = SigningKey::from_bytes(&creds.signing_seed);
        let token = resolve_segment_token(creds, domain, writer_id, &signing_key)?;
        let root = merkle_root(&entries)
            .map_err(|err| RunnerError::Corrupt(format!("compute WAL merkle root: {err}")))?;

        match self {
            Self::Gateway(client) => {
                let mut delta_packs = Vec::with_capacity(packs.len());
                for (pack_id, pack_bytes) in packs {
                    let outcome = client
                        .put_wal_pack(domain, writer_id, pack_id, Bytes::from(pack_bytes))
                        .await
                        .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
                    let nonce = match outcome {
                        WalPackPutOutcome::Stored { nonce, .. } => nonce,
                        WalPackPutOutcome::Pending { .. } => {
                            return Err(RunnerError::Unavailable(
                                "gateway returned 202 pending for WAL delta pack".to_owned(),
                            ));
                        }
                    };
                    delta_packs.push((pack_id, nonce.to_vec()));
                }
                let (next_seq, prev_wal_hash, _now) = client
                    .get_wal_head(domain, writer_id)
                    .await
                    .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
                let mut header = SegmentHeader {
                    catalog_id,
                    domain: domain.clone(),
                    writer_id: writer_id.to_vec(),
                    seq: next_seq,
                    prev_wal_hash,
                    base_l1_epoch: 0,
                    delta_packs,
                    token,
                    segment_merkle_root: root,
                    filter_summary: Vec::new(),
                    signer: signing_key.verifying_key().to_bytes().to_vec(),
                    signature: vec![0u8; 64],
                };
                let preimage = segment_preimage(&header)
                    .map_err(|err| RunnerError::Corrupt(format!("WAL segment preimage: {err}")))?;
                header.signature = signing_key.sign(&preimage).to_bytes().to_vec();
                let segment = WalSegment { header, entries };
                let encoded = segment
                    .encode()
                    .map_err(|err| RunnerError::Corrupt(format!("encode WAL segment: {err}")))?;
                match client
                    .append_wal(domain, writer_id, Bytes::from(encoded))
                    .await
                    .map_err(|err| RunnerError::Unavailable(err.to_string()))?
                {
                    WalAppendOutcome::Created { .. } => Ok(next_seq),
                    WalAppendOutcome::Conflict { .. } => Err(RunnerError::Conflict(format!(
                        "concurrent gateway WAL write at seq {next_seq}"
                    ))),
                }
            }
            Self::Direct(store) => {
                let mut delta_packs = Vec::with_capacity(packs.len());
                for (pack_id, pack_bytes) in packs {
                    let nonce = OsNonceSource
                        .next_nonce()
                        .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
                    let pack_key = WalKey::DeltaPack {
                        domain: domain.clone(),
                        writer: writer_id.to_vec(),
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
                    let idx_key = WalKey::DeltaIndex {
                        domain: domain.clone(),
                        writer: writer_id.to_vec(),
                        id: pack_id,
                        nonce,
                    }
                    .render()
                    .map_err(|err| RunnerError::Corrupt(err.to_string()))?;
                    let _ = store
                        .create(&idx_key, Bytes::from(idx_bytes))
                        .await
                        .map_err(|err| RunnerError::Unavailable(err.to_string()))?;

                    delta_packs.push((pack_id, nonce.to_vec()));
                }

                // Determine next WAL `(seq, prev_wal_hash)` from highest on-disk
                // segment, falling back to latest L1 manifest watermark if GC
                // has already pruned prior segments.
                let dom_prefix = domain
                    .render()
                    .map_err(|err| RunnerError::Corrupt(err.to_string()))?;
                let w_str = std::str::from_utf8(writer_id)
                    .map_err(|_| RunnerError::Usage("writer id must be valid UTF-8".to_owned()))?;
                let prefix = format!("{dom_prefix}/wal/{w_str}/");
                let listed = store
                    .list_prefix(&prefix)
                    .await
                    .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
                let mut highest: Option<(u64, String)> = None;
                for e in listed {
                    if let Ok(WalKey::Segment { writer, seq, .. }) = WalKey::parse(&e.key)
                        && writer.as_slice() == writer_id
                        && highest.as_ref().is_none_or(|(best, _)| seq > *best)
                    {
                        highest = Some((seq, e.key));
                    }
                }
                let latest_manifest =
                    Self::load_latest_direct_manifest(store, domain, &catalog_id).await?;
                let wm = latest_manifest
                    .as_ref()
                    .map_or(Watermark::EMPTY, |m| m.watermark_of(writer_id));
                let (next_seq, prev_wal_hash) = match highest {
                    Some((seq, key)) if seq >= wm.seq => {
                        let got = store
                            .get(&key)
                            .await
                            .map_err(|err| RunnerError::Unavailable(err.to_string()))?
                            .ok_or_else(|| {
                                RunnerError::Unavailable(format!("WAL head `{key}` disappeared"))
                            })?;
                        let seg = WalSegment::decode(&got.value)
                            .map_err(|err| RunnerError::Corrupt(format!("decode {key}: {err}")))?;
                        let prev_id = segment_hash(&seg)
                            .map_err(|err| RunnerError::Corrupt(format!("segment_hash: {err}")))?;
                        (seq.saturating_add(1), prev_id)
                    }
                    _ if wm.seq > 0 => (wm.seq.saturating_add(1), wm.wal_hash),
                    _ => (1, GENESIS_HASH),
                };

                let mut header = SegmentHeader {
                    catalog_id,
                    domain: domain.clone(),
                    writer_id: writer_id.to_vec(),
                    seq: next_seq,
                    prev_wal_hash,
                    base_l1_epoch: latest_manifest.as_ref().map_or(0, |m| m.seq),
                    delta_packs,
                    token,
                    segment_merkle_root: root,
                    filter_summary: Vec::new(),
                    signer: signing_key.verifying_key().to_bytes().to_vec(),
                    signature: vec![0u8; 64],
                };
                let preimage = segment_preimage(&header)
                    .map_err(|err| RunnerError::Corrupt(format!("WAL segment preimage: {err}")))?;
                header.signature = signing_key.sign(&preimage).to_bytes().to_vec();

                let segment = WalSegment { header, entries };
                let encoded = segment
                    .encode()
                    .map_err(|err| RunnerError::Corrupt(format!("encode WAL segment: {err}")))?;
                let seg_key = WalKey::Segment {
                    domain: domain.clone(),
                    writer: writer_id.to_vec(),
                    seq: next_seq,
                }
                .render()
                .map_err(|err| RunnerError::Corrupt(err.to_string()))?;

                match store
                    .create(&seg_key, Bytes::from(encoded))
                    .await
                    .map_err(|err| RunnerError::Unavailable(err.to_string()))?
                {
                    CreateOutcome::Created { .. } => Ok(next_seq),
                    CreateOutcome::Taken => Err(RunnerError::Conflict(format!(
                        "concurrent WAL write at {seg_key}"
                    ))),
                }
            }
        }
    }

    /// Publishes a shard checkpoint commit via `ns = "jobs"` + `ns = "refs"`
    /// entries in a single atomic WAL segment.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn publish_shard_checkpoint(
        &self,
        domain: &Domain,
        writer_id: &[u8],
        shard_ref: &RefName,
        cursor: &CursorRecord,
        commit_id: Digest,
        parents: Vec<Digest>,
        now: u64,
        creds: &JobCredentials,
        bodies: Vec<PackBody>,
    ) -> Result<u64, RunnerError> {
        let cursor_bytes = encode_cursor(cursor)
            .map_err(|err| RunnerError::Corrupt(format!("encode cursor: {err}")))?;
        let ref_op_bytes = encode_ref_op(&RefOp::Advance { commit_id, parents })
            .map_err(|err| RunnerError::Corrupt(format!("encode ref op: {err}")))?;
        let entries = vec![
            WalEntry {
                ns: JOBS_NAMESPACE.to_vec(),
                key: job_key(&cursor.job, cursor.shard),
                content_id: commit_id,
                metadata: cursor_bytes,
                attested_at: now,
                kind: EntryKind::Live,
            },
            WalEntry {
                ns: REFS_NAMESPACE.to_vec(),
                key: shard_ref.render().into_bytes(),
                content_id: commit_id,
                metadata: ref_op_bytes,
                attested_at: now,
                kind: EntryKind::Live,
            },
        ];
        self.append_wal_entries(domain, writer_id, creds, bodies, entries)
            .await
    }

    /// Publishes a ref commit via a `ns = "refs"` WAL entry (`RefOp::Advance`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn publish_ref_commit(
        &self,
        domain: &Domain,
        writer_id: &[u8],
        ref_name: &RefName,
        commit_id: Digest,
        parents: Vec<Digest>,
        now: u64,
        creds: &JobCredentials,
        bodies: Vec<PackBody>,
    ) -> Result<u64, RunnerError> {
        let ref_op_bytes = encode_ref_op(&RefOp::Advance { commit_id, parents })
            .map_err(|err| RunnerError::Corrupt(format!("encode ref op: {err}")))?;
        let entries = vec![WalEntry {
            ns: REFS_NAMESPACE.to_vec(),
            key: ref_name.render().into_bytes(),
            content_id: commit_id,
            metadata: ref_op_bytes,
            attested_at: now,
            kind: EntryKind::Live,
        }];
        self.append_wal_entries(domain, writer_id, creds, bodies, entries)
            .await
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

fn record_to_variant(rec: &Record) -> Variant {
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

fn pick_live_checkpoint(records: &[&Record], recalls: &RecallSet) -> Option<ShardCheckpoint> {
    let variants: Vec<Variant> = records.iter().map(|r| record_to_variant(r)).collect();
    let tombstones: Vec<&Variant> = variants
        .iter()
        .filter(|v| v.kind == EntryKind::Tombstone && !is_recalled(recalls, v))
        .collect();
    let mut best: Option<(u64, u64, Digest, ShardCheckpoint)> = None;
    for v in &variants {
        if v.kind != EntryKind::Live || is_recalled(recalls, v) {
            continue;
        }
        if tombstones.iter().any(|t| tombstone_supersedes(t, v)) {
            continue;
        }
        let Ok(cursor) = decode_cursor(&v.metadata) else {
            continue;
        };
        let cp = ShardCheckpoint {
            cursor: cursor.clone(),
            commit_id: v.content_id,
            seq: v.attested_at,
        };
        let replace = match &best {
            None => true,
            Some((pc, pa, pvid, _)) => {
                (cursor.cursor, v.attested_at) > (*pc, *pa)
                    || ((cursor.cursor, v.attested_at) == (*pc, *pa)
                        && v.variant_id.as_bytes() < pvid.as_bytes())
            }
        };
        if replace {
            best = Some((cursor.cursor, v.attested_at, v.variant_id, cp));
        }
    }
    best.map(|(_, _, _, cp)| cp)
}

fn build_commit_ancestors(
    objects: &BTreeMap<Digest, (Kind, Vec<u8>)>,
) -> BTreeMap<Digest, Vec<Digest>> {
    let mut parents_map: BTreeMap<Digest, Vec<Digest>> = BTreeMap::new();
    for (&id, (kind, raw)) in objects {
        if *kind == Kind::Commit
            && let Ok(c) = decode_commit(raw)
        {
            parents_map.insert(id, c.parents);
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
    out
}

pub(crate) fn collect_tree_keys(tree: &Node) -> Vec<String> {
    let mut keys = Vec::new();
    if let Node::Dir(entries) = tree {
        for (name, _) in entries {
            if let Ok(s) = std::str::from_utf8(name) {
                keys.push(s.to_owned());
            }
        }
    }
    keys
}
