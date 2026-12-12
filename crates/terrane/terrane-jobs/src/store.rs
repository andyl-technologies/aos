//! Store abstraction for `terrane-job` supporting `file://`, `s3://`, `gs://`,
//! and `https://`/`http://` gateways over unified WAL segments (`ns = "jobs"`
//! and `ns = "refs"`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use ed25519_dalek::{Signer, SigningKey};
use terrane_authz::{Grant, Pattern, RootBlock, Token, Verb, issue_token_ed25519};
use terrane_catalog::{
    EntryKind, GENESIS_HASH, SegmentHeader, WalEntry, WalSegment, merkle_root, segment_hash,
    segment_preimage,
};
use terrane_config::{StoreUrl, parse_store_url};
use terrane_core::base::{Digest, Kind};
use terrane_core::ident::{format_digest, object_id};
use terrane_core::refs::{REFS_NAMESPACE, RefName, RefOp, decode_ref_op, encode_ref_op};
use terrane_core::tree::Node;
use terrane_format::commit::{
    Ed25519StrictScheme, StoredCommit, decode_commit, encode_commit, sign_commit,
};
use terrane_format::domain::Domain;
use terrane_format::keys::StoreKey;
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
use terrane_store::http::HttpGatewayClient;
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
        let Self::Direct(store) = self else {
            return Ok([0u8; STORE_UUID_LEN]);
        };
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

    /// Reads all valid WAL segments under `<domain>/wal/` (optionally restricted
    /// to one writer inbox), ordered by `(writer, seq)`.
    async fn load_wal_segments(
        &self,
        domain: &Domain,
        writer_filter: Option<&[u8]>,
    ) -> Result<Vec<(WalSegment, Vec<u8>)>, RunnerError> {
        let Self::Direct(store) = self else {
            return Err(RunnerError::Unavailable(
                "gateway WAL checkpoint reads require the unified WAL gateway".to_owned(),
            ));
        };
        let dom_prefix = domain
            .render()
            .map_err(|err| RunnerError::Corrupt(err.to_string()))?;
        let prefix = match writer_filter {
            Some(w) => {
                let w_str = std::str::from_utf8(w)
                    .map_err(|_| RunnerError::Usage("writer id must be valid UTF-8".to_owned()))?;
                format!("{dom_prefix}/wal/{w_str}/")
            }
            None => format!("{dom_prefix}/wal/"),
        };
        let listed = store
            .list_prefix(&prefix)
            .await
            .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
        let mut keys: Vec<(Vec<u8>, u64, String)> = listed
            .into_iter()
            .filter_map(|e| match WalKey::parse(&e.key) {
                Ok(WalKey::Segment { writer, seq, .. }) => Some((writer, seq, e.key)),
                _ => None,
            })
            .collect();
        keys.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut out = Vec::new();
        for (_, _, key) in keys {
            if let Some(got) = store
                .get(&key)
                .await
                .map_err(|err| RunnerError::Unavailable(err.to_string()))?
            {
                let seg = WalSegment::decode(&got.value).map_err(|err| {
                    RunnerError::Corrupt(format!("decode WAL segment {key}: {err}"))
                })?;
                out.push((seg, got.value.to_vec()));
            }
        }
        Ok(out)
    }

    /// Resolves the latest persisted [`ShardCheckpoint`] for `(job, shard)` from
    /// `ns = "jobs"` WAL entries.
    pub(crate) async fn get_shard_checkpoint(
        &self,
        domain: &Domain,
        job: &[u8],
        shard: u64,
    ) -> Result<Option<ShardCheckpoint>, RunnerError> {
        let target_key = job_key(job, shard);
        let segments = self.load_wal_segments(domain, None).await?;
        let mut best: Option<(u64, u64, ShardCheckpoint)> = None;
        for (seg, _) in segments {
            for entry in seg.entries {
                if entry.ns != JOBS_NAMESPACE || entry.key != target_key {
                    continue;
                }
                if entry.kind == EntryKind::Tombstone {
                    continue;
                }
                let Ok(cursor) = decode_cursor(&entry.metadata) else {
                    continue;
                };
                let candidate = ShardCheckpoint {
                    cursor,
                    commit_id: entry.content_id,
                    seq: seg.header.seq,
                };
                let rank = (candidate.cursor.cursor, entry.attested_at, seg.header.seq);
                let replace = match &best {
                    None => true,
                    Some((prev_cursor, prev_at, prev_cp)) => {
                        rank > (*prev_cursor, *prev_at, prev_cp.seq)
                    }
                };
                if replace {
                    best = Some((candidate.cursor.cursor, entry.attested_at, candidate));
                }
            }
        }
        Ok(best.map(|(_, _, cp)| cp))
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

        let segments = self.load_wal_segments(domain, None).await?;
        let mut per_key: BTreeMap<Vec<u8>, (u64, u64, ShardCheckpoint)> = BTreeMap::new();
        for (seg, _) in segments {
            for entry in seg.entries {
                if entry.ns != JOBS_NAMESPACE || !entry.key.starts_with(&prefix) {
                    continue;
                }
                if entry.kind == EntryKind::Tombstone {
                    continue;
                }
                let Ok(cursor) = decode_cursor(&entry.metadata) else {
                    continue;
                };
                let cp = ShardCheckpoint {
                    cursor,
                    commit_id: entry.content_id,
                    seq: seg.header.seq,
                };
                let rank = (cp.cursor.cursor, entry.attested_at, seg.header.seq);
                let replace = match per_key.get(&entry.key) {
                    None => true,
                    Some((pc, pa, pcp)) => rank > (*pc, *pa, pcp.seq),
                };
                if replace {
                    per_key.insert(entry.key, (cp.cursor.cursor, entry.attested_at, cp));
                }
            }
        }

        Ok(per_key
            .into_iter()
            .map(|(k, (_, _, cp))| (String::from_utf8_lossy(&k).into_owned(), cp))
            .collect())
    }

    /// Resolves the latest active commit head for `ref_name` from `ns = "refs"`
    /// WAL entries (`RefOp::Advance` / `RefOp::Delete`).
    pub(crate) async fn get_ref_head(
        &self,
        domain: &Domain,
        ref_name: &RefName,
    ) -> Result<Option<Digest>, RunnerError> {
        let ref_key = ref_name.render().into_bytes();
        let segments = self.load_wal_segments(domain, None).await?;
        let mut best: Option<(u64, u64, Option<Digest>)> = None;
        for (seg, _) in segments {
            for entry in seg.entries {
                if entry.ns != REFS_NAMESPACE || entry.key != ref_key {
                    continue;
                }
                let target = match entry.kind {
                    EntryKind::Tombstone => None,
                    EntryKind::Live => match decode_ref_op(&entry.metadata) {
                        Ok(RefOp::Advance { commit_id, .. }) => Some(commit_id),
                        Ok(RefOp::Delete { .. }) => None,
                        Err(_) => continue,
                    },
                };
                let rank = (entry.attested_at, seg.header.seq);
                if best.as_ref().is_none_or(|(pa, ps, _)| rank >= (*pa, *ps)) {
                    best = Some((entry.attested_at, seg.header.seq, target));
                }
            }
        }
        Ok(best.and_then(|(_, _, cid)| cid))
    }

    /// Writes `bodies` as writer-scoped WAL delta packs (data before metadata)
    /// and appends a signed immutable [`WalSegment`] under `<domain>/wal/<writer_id>/`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn append_wal_entries(
        &self,
        domain: &Domain,
        writer_id: &[u8],
        creds: &JobCredentials,
        bodies: Vec<PackBody>,
        entries: Vec<WalEntry>,
    ) -> Result<u64, RunnerError> {
        let Self::Direct(store) = self else {
            return Err(RunnerError::Unavailable(
                "gateway WAL checkpoint writes require the unified WAL gateway".to_owned(),
            ));
        };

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

            let index =
                index_of(&pack_bytes).map_err(|err| RunnerError::Corrupt(err.to_string()))?;
            let idx_bytes =
                encode_index(&index).map_err(|err| RunnerError::Corrupt(err.to_string()))?;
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

        let existing = self.load_wal_segments(domain, Some(writer_id)).await?;
        let (next_seq, prev_wal_hash) = match existing.last() {
            Some((last_seg, _)) => {
                let prev_id = segment_hash(last_seg)
                    .map_err(|err| RunnerError::Corrupt(format!("segment_hash: {err}")))?;
                (last_seg.header.seq.saturating_add(1), prev_id)
            }
            None => (1, GENESIS_HASH),
        };

        let catalog_id = self.read_catalog_id().await?.to_vec();
        let signing_key = SigningKey::from_bytes(&creds.signing_seed);
        let token = resolve_segment_token(creds, domain, writer_id, &signing_key)?;
        let root = merkle_root(&entries)
            .map_err(|err| RunnerError::Corrupt(format!("compute WAL merkle root: {err}")))?;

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
