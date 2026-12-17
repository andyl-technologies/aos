//! Store handle, credentials, unified L0 WAL + L1 catalog access, and
//! object/tree/commit/history helpers shared across Terrane CLI commands.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::Write as _;
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use terrane_authz::{
    Ed25519TokenScheme, Envelope, Grant, Pattern, Proof, RootBlock, Token, Verb,
    WRITER_ID_CLAIM_KEY, issue_token_ed25519, valid_writer_id,
};
use terrane_catalog::hotcache::{Hotcache, hotcache_digest};
use terrane_catalog::multimap::{
    Manifest, Record, decode_shard, overlay_attributed, resolve_latest_manifest_keyed,
    shard_digest, shard_tree_root,
};
use terrane_catalog::provenance::{
    Endorsement, ScopedLabel, Selector, TierOutcome, TrustScope, Variant, select_tiered,
    sort_tiers_desc,
};
use terrane_catalog::recall::{
    RecallEntry, RecallSet, Snapshot, canonicalize_recalls, is_recalled,
};
use terrane_catalog::refs::{
    RefBinding, active_heads, pick_earliest_variant, resolve_branch_from_tiers,
};
use terrane_catalog::wal::{
    EntryKind, GENESIS_HASH, PulledSegment, SegmentHeader, WalEntry, WalSegment, attribute_segment,
    merkle_root, segment_hash, segment_preimage,
};
use terrane_checkout::{CheckoutError, CheckoutOp, execute_checkout_streaming};
use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::chunker::ChunkerProfile;
use terrane_core::history::{Commit, History};
use terrane_core::ident::{format_digest, object_id};
use terrane_core::refs::{REFS_NAMESPACE, RefName, RefOp, RefSpace, decode_ref_op, encode_ref_op};
use terrane_core::tree::Node;
use terrane_format::commit::{
    Ed25519StrictScheme, SignatureScheme, StoredCommit, decode_commit, encode_commit, sign_commit,
};
use terrane_format::domain::Domain;
use terrane_format::keys::{CatalogKey, StoreKey};
use terrane_format::manifest::{decode_manifest, read_file};
use terrane_format::node::{StoredEntry, StoredNode, decode_node};
use terrane_format::records::StoreRecord;
use terrane_format::tree_id::{root_id, written_nodes};
use terrane_format::tree_load::tree_load;
use terrane_format::wal_keys::WalKey;
use terrane_jobs::pack_cache::GatewayPackCache;
use terrane_jobs::runner::JobCredentials;
use terrane_pack::verify::decode_and_verify_body;
use terrane_pack::{
    FRAME_HEADER_SIZE, HardenedZstdCodec, IndexRow, PACK_HEADER_SIZE, PackBody, PackCodec,
    PackScanner, SEAL_AT, ZstdCodec, close_pack, decode_index, encode_index, extract_frame,
    index_of, max_decompressed,
};
use terrane_store::backend::ObjectStore;
use terrane_store::clock::{Clock, NonceSource, OsNonceSource, SystemClock};
use terrane_store::error::StoreError;
use terrane_store::fs::FsStore;
use terrane_store::http::{HttpGatewayClient, PackPutOutcome, WalAppendOutcome};
use terrane_store::model::{CreateOutcome, GetResult, HeadResult, ListEntry, SwapOutcome};
use terrane_store::s3::{S3Config, S3Store};
use terrane_wire::body::ManifestSummary;
use terrane_wire::gateway::{Effect, StoreOperation};
use url::Url;

use super::{CliError, MAX_TREE_DEPTH, default_permissive_selector, render_path_bytes};
use crate::parser::{Failure, Invocation, Rev, StoreUrl, View, parse_store_url};
use crate::token_bundle::read_token_bundle;

#[derive(Clone)]
pub(super) struct DynObjectStore(pub(super) Arc<dyn ObjectStore>);

#[async_trait]
impl ObjectStore for DynObjectStore {
    async fn get(&self, key: &str) -> Result<Option<GetResult>, StoreError> {
        self.0.get(key).await
    }

    async fn get_range(
        &self,
        key: &str,
        offset: u64,
        len: u64,
    ) -> Result<Option<Bytes>, StoreError> {
        self.0.get_range(key, offset, len).await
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

    async fn get_stream(
        &self,
        key: &str,
    ) -> Result<Option<(HeadResult, terrane_store::ByteStream)>, StoreError> {
        self.0.get_stream(key).await
    }

    async fn get_range_stream(
        &self,
        key: &str,
        offset: u64,
        len: u64,
    ) -> Result<Option<terrane_store::ByteStream>, StoreError> {
        self.0.get_range_stream(key, offset, len).await
    }

    async fn create_stream(
        &self,
        key: &str,
        content_len: u64,
        body: terrane_store::ByteStream,
    ) -> Result<CreateOutcome, StoreError> {
        self.0.create_stream(key, content_len, body).await
    }

    async fn list_prefix_page(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        max_keys: usize,
    ) -> Result<terrane_store::ListPage, StoreError> {
        self.0.list_prefix_page(prefix, cursor, max_keys).await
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
                token: Some(bundle.token.clone()),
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

    /// Derives the writer identifier used for WAL segment paths:
    /// prefers `("writer_id", v)` in token root claims, falling back to a
    /// valid token subject or `"cli"`.
    pub(super) fn writer_id(&self) -> Vec<u8> {
        if let Some(tok) = &self.token {
            if let Some((_, wid)) = tok
                .root
                .claims
                .iter()
                .find(|(k, _)| k.as_slice() == WRITER_ID_CLAIM_KEY)
                && valid_writer_id(wid)
            {
                return wid.clone();
            }
            if valid_writer_id(&tok.root.subject) {
                return tok.root.subject.clone();
            }
        }
        b"cli".to_vec()
    }

    /// Returns the capability token to embed in a signed WAL segment,
    /// synthesizing an ephemeral self-signed token for unauthenticated direct
    /// filesystem/bucket operations.
    pub(super) fn wal_token(
        &self,
        domain: &Domain,
        writer_id: &[u8],
        now: u64,
    ) -> Result<Token, CliError> {
        if let Some(tok) = &self.token {
            return Ok(tok.clone());
        }
        let sk = SigningKey::from_bytes(&self.signing_seed);
        let all_pat = Pattern::parse(b"**")
            .ok_or_else(|| CliError::new(Failure::Corrupt, "failed to parse wildcard pattern"))?;
        issue_token_ed25519(
            &sk,
            RootBlock {
                subject: writer_id.to_vec(),
                grants: vec![Grant {
                    domain: domain.clone(),
                    pattern: all_pat,
                    verbs: vec![Verb::Read, Verb::Fork, Verb::Commit, Verb::Tag, Verb::Admin],
                }],
                expiry: now.saturating_add(3600),
                holder: sk.verifying_key().to_bytes().to_vec(),
                claims: vec![(WRITER_ID_CLAIM_KEY.to_vec(), writer_id.to_vec())],
            },
        )
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))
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

/// Active catalog manifest summary returned by [`StoreHandle::get_catalog_manifest`].
#[derive(Debug, Clone)]
pub(super) struct ActiveManifestInfo {
    pub(super) epoch: u64,
    pub(super) seq: u64,
    pub(super) hotcache_digest: Digest,
    pub(super) snapshot_seq: u64,
    pub(super) timestamp_now: Option<u64>,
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

    /// Reads the `STORE` descriptor and returns `(StoreRecord, Option<etag>)`.
    pub(super) async fn load_store_record(
        &self,
    ) -> Result<(StoreRecord, Option<String>), CliError> {
        match self {
            Self::Direct(store) => {
                let store_key = StoreKey::Store
                    .render()
                    .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                let got = store
                    .get(&store_key)
                    .await
                    .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
                    .ok_or_else(|| CliError::new(Failure::NotFound, "STORE record not found"))?;
                let rec = StoreRecord::decode(&got.value)
                    .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                Ok((rec, Some(got.etag)))
            }
            Self::Gateway { client, .. } => {
                let (rec, _now) = client.get_store().await.map_err(map_store_error)?;
                Ok((rec, None))
            }
        }
    }

    /// Reads the active L1 manifest summary for `domain`, if one has been published.
    pub(super) async fn get_catalog_manifest(
        &self,
        domain: &Domain,
        selector: Option<&Selector>,
    ) -> Result<Option<ActiveManifestInfo>, CliError> {
        match self {
            Self::Direct(store) => {
                let Some(manifest) = load_latest_direct_manifest(store, domain).await? else {
                    return Ok(None);
                };
                Ok(Some(ActiveManifestInfo {
                    epoch: manifest.compactor_epoch,
                    seq: manifest.seq,
                    hotcache_digest: manifest.hotcache_hash,
                    snapshot_seq: manifest.seq,
                    timestamp_now: Some(manifest.created_at),
                }))
            }
            Self::Gateway { client, .. } => {
                let opt = client
                    .catalog_manifest(domain, selector)
                    .await
                    .map_err(map_store_error)?;
                Ok(
                    opt.map(|(s, _): (ManifestSummary, u64)| ActiveManifestInfo {
                        epoch: s.epoch,
                        seq: s.seq,
                        hotcache_digest: s.hotcache_digest,
                        snapshot_seq: s.snapshot_seq,
                        timestamp_now: s.timestamp_now,
                    }),
                )
            }
        }
    }

    /// Resolves all active heads for `name` under `domain`, applying commit-DAG
    /// antichain filtering for branches/jobs and first-wins resolution for tags.
    pub(super) async fn resolve_ref_heads(
        &self,
        domain: &Domain,
        name: &RefName,
        objects: Option<&BTreeMap<Digest, (Kind, Vec<u8>)>>,
        selector: Option<&Selector>,
    ) -> Result<Vec<Digest>, CliError> {
        match self {
            Self::Direct(store) => {
                let (records, recalls) = load_direct_merged_records(store, domain).await?;
                let key_bytes = name.render().into_bytes();
                let matching: Vec<&Record> = records
                    .iter()
                    .filter(|r| r.rkey.ns == REFS_NAMESPACE && r.rkey.key == key_bytes)
                    .collect();
                if matching.is_empty() {
                    return Ok(Vec::new());
                }
                let all_variants = variants_from_records(&matching);
                let mut named = Vec::new();
                for v in &all_variants {
                    if let Ok(op) = decode_ref_op(&v.metadata) {
                        named.push(RefBinding {
                            name: name.clone(),
                            op,
                            variant: v.clone(),
                        });
                    }
                }
                if named.is_empty() {
                    return Ok(Vec::new());
                }

                let eff_sel = selector
                    .cloned()
                    .unwrap_or_else(default_permissive_selector);
                let ordered_tiers = sort_tiers_desc(&eff_sel.tiers);

                if name.space() == RefSpace::Tags {
                    let chosen = select_tiered(
                        |tier| {
                            let tier_all: Vec<Variant> = named
                                .iter()
                                .filter(|b| {
                                    matches!(b.op, RefOp::Advance { .. })
                                        && b.variant.kind == EntryKind::Live
                                        && b.variant.satisfies_tier(&eff_sel.required_local, tier)
                                })
                                .map(|b| b.variant.clone())
                                .collect();
                            let tier_admitted: Vec<Variant> = tier_all
                                .iter()
                                .filter(|v| !is_recalled(&recalls, v))
                                .cloned()
                                .collect();
                            match pick_earliest_variant(&tier_admitted) {
                                Some(win) => TierOutcome::Selected(win),
                                None if tier_all.is_empty() => TierOutcome::Missed,
                                None => TierOutcome::Recalled,
                            }
                        },
                        &ordered_tiers,
                    );
                    return Ok(chosen.into_iter().map(|v| v.content_id).collect());
                }

                let ancestors = match objects {
                    Some(map) => build_commit_ancestors(map),
                    None => {
                        let seeds: Vec<Digest> = named
                            .iter()
                            .filter_map(|b| match b.op {
                                RefOp::Advance { commit_id, .. } => Some(commit_id),
                                RefOp::Delete { .. } => None,
                            })
                            .collect();
                        let mut loader = self.open_loader(domain).await?;
                        loader.load_commit_ancestors(&seeds).await?
                    }
                };
                let ancestors_of = |cid: &Digest| -> Vec<Digest> {
                    ancestors.get(cid).cloned().unwrap_or_default()
                };

                // Primary head via tier-scoped branch resolution (tombstones
                // filtered before `active_heads`), plus concurrent antichain heads.
                let primary = resolve_branch_from_tiers(
                    &eff_sel.required_local,
                    &recalls,
                    &ancestors_of,
                    &all_variants,
                    &named,
                    &ordered_tiers,
                );
                let Some(win) = primary else {
                    return Ok(Vec::new());
                };
                let heads = active_heads(&ancestors_of, &recalls, &named);
                let mut out = vec![win.content_id];
                for b in heads {
                    if let RefOp::Advance { commit_id, .. } = b.op
                        && !out.contains(&commit_id)
                    {
                        out.push(commit_id);
                    }
                }
                Ok(out)
            }
            Self::Gateway { client, .. } => {
                let key_bytes = name.render().into_bytes();
                let rows_opt = client
                    .catalog_get_all(domain, REFS_NAMESPACE, &key_bytes, selector)
                    .await
                    .map_err(map_store_error)?;
                let Some((rows, _)) = rows_opt else {
                    return Ok(Vec::new());
                };
                let mut named = Vec::new();
                for row in &rows {
                    if let Ok(op) = decode_ref_op(&row.metadata) {
                        named.push(RefBinding {
                            name: name.clone(),
                            op,
                            variant: Variant {
                                ns: REFS_NAMESPACE.to_vec(),
                                key: key_bytes.clone(),
                                variant_id: row.variant_id,
                                content_id: row.content_id,
                                unsigned_payload_hash: Digest::ZERO,
                                writer_token_id: Digest::ZERO,
                                raw_signature: Vec::new(),
                                labels: row.labels.clone(),
                                attested_at: row.attested_at,
                                metadata: row.metadata.clone(),
                                kind: row.kind,
                            },
                        });
                    }
                }
                if named.is_empty() {
                    return Ok(Vec::new());
                }
                let empty_recalls = RecallSet::default();
                if name.space() == RefSpace::Tags {
                    let live: Vec<Variant> = named
                        .iter()
                        .filter(|b| {
                            matches!(b.op, RefOp::Advance { .. })
                                && b.variant.kind == EntryKind::Live
                        })
                        .map(|b| b.variant.clone())
                        .collect();
                    return Ok(pick_earliest_variant(&live)
                        .into_iter()
                        .map(|v| v.content_id)
                        .collect());
                }

                let ancestors = match objects {
                    Some(map) => build_commit_ancestors(map),
                    None => {
                        let seeds: Vec<Digest> = named
                            .iter()
                            .filter_map(|b| match b.op {
                                RefOp::Advance { commit_id, .. } => Some(commit_id),
                                RefOp::Delete { .. } => None,
                            })
                            .collect();
                        let mut loader = self.open_loader(domain).await?;
                        loader.load_commit_ancestors(&seeds).await?
                    }
                };
                let ancestors_of = |cid: &Digest| -> Vec<Digest> {
                    ancestors.get(cid).cloned().unwrap_or_default()
                };
                let heads = active_heads(&ancestors_of, &empty_recalls, &named);
                let mut out = Vec::with_capacity(heads.len());
                for b in heads {
                    if let RefOp::Advance { commit_id, .. } = b.op
                        && !out.contains(&commit_id)
                    {
                        out.push(commit_id);
                    }
                }
                Ok(out)
            }
        }
    }

    /// Resolves the primary active commit digest of `name` using a demand-driven
    /// [`ObjectLoader`] so only candidate commits and their ancestors are fetched.
    pub(super) async fn resolve_ref_with_loader(
        &self,
        domain: &Domain,
        name: &RefName,
        loader: &mut ObjectLoader,
        selector: Option<&Selector>,
    ) -> Result<Option<Digest>, CliError> {
        let heads = self
            .resolve_ref_heads_with_loader(domain, name, loader, selector)
            .await?;
        Ok(heads.into_iter().next())
    }

    pub(super) async fn resolve_ref_heads_with_loader(
        &self,
        domain: &Domain,
        name: &RefName,
        loader: &mut ObjectLoader,
        selector: Option<&Selector>,
    ) -> Result<Vec<Digest>, CliError> {
        match loader {
            ObjectLoader::Eager(map) => {
                self.resolve_ref_heads(domain, name, Some(map), selector)
                    .await
            }
            ObjectLoader::Direct(_) => match self {
                Self::Direct(store) => {
                    let (records, recalls) = load_direct_merged_records(store, domain).await?;
                    let key_bytes = name.render().into_bytes();
                    let matching: Vec<&Record> = records
                        .iter()
                        .filter(|r| r.rkey.ns == REFS_NAMESPACE && r.rkey.key == key_bytes)
                        .collect();
                    if matching.is_empty() {
                        return Ok(Vec::new());
                    }

                    let default_sel = default_permissive_selector();
                    let eff_sel = selector.unwrap_or(&default_sel);
                    let ordered_tiers = sort_tiers_desc(&eff_sel.tiers);

                    let all_variants = variants_from_records(&matching);
                    let mut named = Vec::with_capacity(all_variants.len());
                    for variant in &all_variants {
                        if let Ok(op) = decode_ref_op(&variant.metadata) {
                            named.push(RefBinding {
                                name: name.clone(),
                                op,
                                variant: variant.clone(),
                            });
                        }
                    }
                    if named.is_empty() {
                        return Ok(Vec::new());
                    }

                    if name.space() == RefSpace::Tags {
                        let chosen = select_tiered(
                            |tier| {
                                let tier_all: Vec<Variant> = named
                                    .iter()
                                    .filter(|b| {
                                        matches!(b.op, RefOp::Advance { .. })
                                            && b.variant.kind == EntryKind::Live
                                            && b.variant
                                                .satisfies_tier(&eff_sel.required_local, tier)
                                    })
                                    .map(|b| b.variant.clone())
                                    .collect();
                                let tier_admitted: Vec<Variant> = tier_all
                                    .iter()
                                    .filter(|v| !is_recalled(&recalls, v))
                                    .cloned()
                                    .collect();
                                match pick_earliest_variant(&tier_admitted) {
                                    Some(win) => TierOutcome::Selected(win),
                                    None if tier_all.is_empty() => TierOutcome::Missed,
                                    None => TierOutcome::Recalled,
                                }
                            },
                            &ordered_tiers,
                        );
                        return Ok(chosen.into_iter().map(|v| v.content_id).collect());
                    }

                    let seeds: Vec<Digest> = named
                        .iter()
                        .filter_map(|b| match b.op {
                            RefOp::Advance { commit_id, .. } => Some(commit_id),
                            RefOp::Delete { .. } => None,
                        })
                        .collect();
                    let ancestors = loader.load_commit_ancestors(&seeds).await?;
                    let ancestors_of = |cid: &Digest| -> Vec<Digest> {
                        ancestors.get(cid).cloned().unwrap_or_default()
                    };

                    let primary = resolve_branch_from_tiers(
                        &eff_sel.required_local,
                        &recalls,
                        &ancestors_of,
                        &all_variants,
                        &named,
                        &ordered_tiers,
                    );
                    let Some(win) = primary else {
                        return Ok(Vec::new());
                    };
                    let heads = active_heads(&ancestors_of, &recalls, &named);
                    let mut out = vec![win.content_id];
                    for b in heads {
                        if let RefOp::Advance { commit_id, .. } = b.op
                            && !out.contains(&commit_id)
                        {
                            out.push(commit_id);
                        }
                    }
                    Ok(out)
                }
                Self::Gateway { .. } => self.resolve_ref_heads(domain, name, None, selector).await,
            },
        }
    }

    /// Opens an on-demand [`ObjectLoader`] for `domain`.
    ///
    /// For direct object stores (`file://`, `s3://`, `gs://`), only pack `.idx`
    /// files are read up front and object frames are fetched on demand via
    /// [`ObjectStore::get_range`] into a bounded LRU cache.
    pub(super) async fn open_loader(&self, domain: &Domain) -> Result<ObjectLoader, CliError> {
        match self {
            Self::Direct(store) => Ok(ObjectLoader::Direct(
                DirectObjectLoader::open(Arc::clone(store), domain).await?,
            )),
            Self::Gateway { .. } => Ok(ObjectLoader::Eager(self.load_all_objects(domain).await?)),
        }
    }

    /// Resolves the primary active commit digest of `name`, if live.
    pub(super) async fn resolve_ref(
        &self,
        domain: &Domain,
        name: &RefName,
        objects: Option<&BTreeMap<Digest, (Kind, Vec<u8>)>>,
        selector: Option<&Selector>,
    ) -> Result<Option<Digest>, CliError> {
        let heads = self
            .resolve_ref_heads(domain, name, objects, selector)
            .await?;
        Ok(heads.into_iter().next())
    }

    /// Lists all active `(RefName, primary_commit)` pairs under `domain`.
    pub(super) async fn list_refs(
        &self,
        domain: &Domain,
        selector: Option<&Selector>,
    ) -> Result<Vec<(RefName, Digest)>, CliError> {
        match self {
            Self::Direct(store) => {
                let (records, _) = load_direct_merged_records(store, domain).await?;
                let mut loader = ObjectLoader::Direct(
                    DirectObjectLoader::open(Arc::clone(store), domain).await?,
                );
                let mut seen_names = BTreeSet::new();
                let mut out = Vec::new();
                for rec in &records {
                    if rec.rkey.ns != REFS_NAMESPACE {
                        continue;
                    }
                    let Ok(name_str) = std::str::from_utf8(&rec.rkey.key) else {
                        continue;
                    };
                    if !seen_names.insert(name_str.to_owned()) {
                        continue;
                    }
                    let Ok(name) = RefName::parse(name_str) else {
                        continue;
                    };
                    if let Some(cid) = self
                        .resolve_ref_with_loader(domain, &name, &mut loader, selector)
                        .await?
                    {
                        out.push((name, cid));
                    }
                }
                Ok(out)
            }
            Self::Gateway { client, .. } => {
                let mut out = Vec::new();
                let mut after: Option<Vec<u8>> = None;
                let objects = self.load_all_objects(domain).await?;
                loop {
                    let (rows, next_after, _) = client
                        .catalog_scan(
                            domain,
                            REFS_NAMESPACE,
                            b"",
                            1000,
                            after.as_deref(),
                            selector,
                        )
                        .await
                        .map_err(map_store_error)?;
                    for row in rows {
                        let Ok(name_str) = std::str::from_utf8(&row.key) else {
                            continue;
                        };
                        let Ok(name) = RefName::parse(name_str) else {
                            continue;
                        };
                        if let Some(cid) = self
                            .resolve_ref(domain, &name, Some(&objects), selector)
                            .await?
                        {
                            out.push((name, cid));
                        }
                    }
                    if next_after.is_none() {
                        break;
                    }
                    after = next_after;
                }
                Ok(out)
            }
        }
    }

    /// Appends one or more entries as a single signed L0 WAL segment for
    /// `creds.writer_id()`, returning the committed WAL sequence number.
    pub(super) async fn append_catalog_wal(
        &self,
        domain: &Domain,
        creds: &AuthCreds,
        entries: Vec<WalEntry>,
    ) -> Result<u64, CliError> {
        let now = SystemClock.realtime_secs();
        let (store_rec, _) = self.load_store_record().await?;
        let catalog_id = store_rec.catalog_id().to_vec();
        let writer_id = creds.writer_id();
        let token = creds.wal_token(domain, &writer_id, now)?;
        let sk = SigningKey::from_bytes(&creds.signing_seed);
        let signer_pub = sk.verifying_key().to_bytes().to_vec();
        let entries_root = merkle_root(&entries)
            .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;

        match self {
            Self::Direct(store) => {
                let (next_seq, prev_wal_hash) = direct_wal_head(store, domain, &writer_id).await?;
                let mut seg = WalSegment {
                    header: SegmentHeader {
                        catalog_id,
                        domain: domain.clone(),
                        writer_id: writer_id.clone(),
                        seq: next_seq,
                        prev_wal_hash,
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
                let pre = segment_preimage(&seg.header)
                    .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                seg.header.signature = Ed25519StrictScheme
                    .sign(&creds.signing_seed, &pre)
                    .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                let encoded = seg
                    .encode()
                    .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                let wal_key = WalKey::Segment {
                    domain: domain.clone(),
                    writer: writer_id,
                    seq: next_seq,
                }
                .render()
                .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                match store
                    .create(&wal_key, Bytes::from(encoded))
                    .await
                    .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
                {
                    CreateOutcome::Created { .. } => Ok(next_seq),
                    CreateOutcome::Taken => Err(CliError::new(
                        Failure::Conflict,
                        format!("WAL sequence {next_seq} was claimed concurrently"),
                    )),
                }
            }
            Self::Gateway { client, .. } => {
                let (next_seq, prev_wal_hash, _store_now) = client
                    .get_wal_head(domain, &writer_id)
                    .await
                    .map_err(map_store_error)?;
                let mut seg = WalSegment {
                    header: SegmentHeader {
                        catalog_id,
                        domain: domain.clone(),
                        writer_id: writer_id.clone(),
                        seq: next_seq,
                        prev_wal_hash,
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
                let pre = segment_preimage(&seg.header)
                    .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                seg.header.signature = Ed25519StrictScheme
                    .sign(&creds.signing_seed, &pre)
                    .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                let encoded = seg
                    .encode()
                    .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                match client
                    .append_wal(domain, &writer_id, Bytes::from(encoded))
                    .await
                    .map_err(map_store_error)?
                {
                    WalAppendOutcome::Created { .. } => Ok(next_seq),
                    WalAppendOutcome::Conflict { .. } => Err(CliError::new(
                        Failure::Conflict,
                        format!("WAL sequence {next_seq} conflicted on gateway"),
                    )),
                }
            }
        }
    }

    /// Appends a single `ns = "refs"` [`RefOp`] entry to the writer's WAL.
    pub(super) async fn append_ref_wal(
        &self,
        domain: &Domain,
        creds: &AuthCreds,
        name: &RefName,
        op: RefOp,
        now: u64,
    ) -> Result<u64, CliError> {
        let content_id = match &op {
            RefOp::Advance { commit_id, .. } => *commit_id,
            RefOp::Delete { .. } => GENESIS_HASH,
        };
        let metadata =
            encode_ref_op(&op).map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
        let entry = WalEntry {
            ns: REFS_NAMESPACE.to_vec(),
            key: name.render().into_bytes(),
            content_id,
            metadata,
            attested_at: now,
            kind: EntryKind::Live,
        };
        self.append_catalog_wal(domain, creds, vec![entry]).await
    }

    /// Loads the effective active [`RecallSet`] for `domain` (global, domain,
    /// and latest snapshot recalls in direct mode; empty in gateway mode where
    /// the gateway enforces recalls authoritatively).
    pub(super) async fn load_recalls(&self, domain: &Domain) -> Result<RecallSet, CliError> {
        match self {
            Self::Direct(store) => {
                let (_, recalls) = load_direct_merged_records(store, domain).await?;
                Ok(recalls)
            }
            Self::Gateway { .. } => Ok(RecallSet::empty()),
        }
    }

    /// Publishes a signed provenance [`Endorsement`].
    pub(super) async fn put_endorsement(
        &self,
        domain: &Domain,
        endorsement: &Endorsement,
    ) -> Result<Digest, CliError> {
        let effect = Effect::PutEndorsement {
            domain: domain.clone(),
            endorsement: endorsement.clone(),
        };
        let ops = effect
            .operations()
            .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
        let id = ops
            .iter()
            .find_map(|op| match op {
                StoreOperation::CreateCatalog {
                    key: CatalogKey::Endorsement { id, .. },
                    ..
                } => Some(*id),
                _ => None,
            })
            .ok_or_else(|| {
                CliError::new(
                    Failure::Corrupt,
                    "endorsement effect did not produce an endorsement key",
                )
            })?;
        match self {
            Self::Direct(store) => {
                for op in ops {
                    if let StoreOperation::CreateCatalog { key, value } = op {
                        let rendered = key
                            .render()
                            .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                        let _ = store
                            .create(&rendered, Bytes::from(value))
                            .await
                            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
                    }
                }
                Ok(id)
            }
            Self::Gateway { client, .. } => {
                let _ = client
                    .endorse(domain, endorsement)
                    .await
                    .map_err(map_store_error)?;
                Ok(id)
            }
        }
    }

    /// Publishes a domain-scoped or global permanent [`RecallEntry`].
    pub(super) async fn put_recall(
        &self,
        domain: &Domain,
        entry: &RecallEntry,
        root: Option<&RootBlock>,
        global: bool,
    ) -> Result<Digest, CliError> {
        let effect = if global {
            Effect::PutGlobalRecall {
                entry: entry.clone(),
            }
        } else {
            Effect::PutRecall {
                domain: domain.clone(),
                entry: entry.clone(),
            }
        };
        let ops = effect
            .operations()
            .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
        let id = ops
            .iter()
            .find_map(|op| match op {
                StoreOperation::CreateCatalog {
                    key: CatalogKey::Recall { id, .. } | CatalogKey::GlobalRecall { id },
                    ..
                } => Some(*id),
                _ => None,
            })
            .ok_or_else(|| {
                CliError::new(
                    Failure::Corrupt,
                    "recall effect did not produce a recall key",
                )
            })?;
        match self {
            Self::Direct(store) => {
                for op in ops {
                    if let StoreOperation::CreateCatalog { key, value } = op {
                        let rendered = key
                            .render()
                            .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                        let _ = store
                            .create(&rendered, Bytes::from(value))
                            .await
                            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
                    }
                }
                Ok(id)
            }
            Self::Gateway { client, .. } => {
                if global {
                    let _ = client
                        .global_recall(entry, root)
                        .await
                        .map_err(map_store_error)?;
                } else {
                    let _ = client
                        .recall(domain, entry, root)
                        .await
                        .map_err(map_store_error)?;
                }
                Ok(id)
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
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();

        // 1. Committed main-store packs (`<domain>/packs/`).
        let prefix = format!("{dom_str}/packs/");
        let entries = store
            .list_prefix(&prefix)
            .await
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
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

        // 2. Committed WAL delta packs (`<domain>/wal/<writer>/packs/`).
        let wal_prefix = format!("{dom_str}/wal/");
        let wal_entries = store
            .list_prefix(&wal_prefix)
            .await
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
        let wal_indexed: BTreeSet<(Vec<u8>, Digest, [u8; 16])> = wal_entries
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
            if !wal_indexed.contains(&(writer, id, nonce)) {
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
            Self::Direct(store) => {
                let mut all = Self::list_committed_direct_packs(store, domain, false).await?;
                if *domain != Domain::Public {
                    all.extend(
                        Self::list_committed_direct_packs(store, &Domain::Public, false).await?,
                    );
                }
                all
            }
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
                    .map_err(map_store_error)?;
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
        let mut batcher = StreamingPackBatcher::new();
        for body in bodies {
            if let Some(sealed) = batcher.push(body)? {
                let _ = self.put_raw_pack(domain, sealed).await?;
            }
        }
        for sealed in batcher.finish()? {
            let _ = self.put_raw_pack(domain, sealed).await?;
        }
        Ok(())
    }
}

/// Bounded-memory pack batcher separating `PackFlag::Data` (`Kind::Chunk`) from
/// `PackFlag::Metadata` (`Kind::Manifest | Kind::Node | Kind::Commit | Kind::Pack | Kind::Token`),
/// deduplicating repeated object digests within a stream, and sealing packs as
/// soon as accumulated frame bytes reach [`SEAL_AT`] (32 MiB).
#[derive(Debug, Default)]
pub struct StreamingPackBatcher {
    seen: BTreeSet<Digest>,
    data_bodies: Vec<PackBody>,
    data_bytes: usize,
    meta_bodies: Vec<PackBody>,
    meta_bytes: usize,
    seal_at: usize,
}

impl StreamingPackBatcher {
    /// Creates a new batcher sealing packs at the canonical [`SEAL_AT`] (32 MiB)
    /// boundary.
    #[must_use]
    pub fn new() -> Self {
        Self::with_seal_at(usize::try_from(SEAL_AT).unwrap_or(usize::MAX))
    }

    /// Creates a new batcher with an explicit sealing byte threshold (clamped
    /// to at least [`PACK_HEADER_SIZE`] + [`FRAME_HEADER_SIZE`] + 1).
    #[must_use]
    pub fn with_seal_at(seal_at: usize) -> Self {
        Self {
            seen: BTreeSet::new(),
            data_bodies: Vec::new(),
            data_bytes: PACK_HEADER_SIZE,
            meta_bodies: Vec::new(),
            meta_bytes: PACK_HEADER_SIZE,
            seal_at: seal_at.max(PACK_HEADER_SIZE + FRAME_HEADER_SIZE + 1),
        }
    }

    /// Pushes one [`PackBody`] into the matching data or metadata batch.
    ///
    /// Returns `Ok(Some(sealed_pack_bytes))` whenever adding `body` would push
    /// the current batch over the sealing threshold, sealing the prior batch
    /// immediately so buffered chunk RAM stays bounded to `O(SEAL_AT)`.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if sealing a completed batch fails.
    pub fn push(&mut self, body: PackBody) -> Result<Option<Vec<u8>>, CliError> {
        if !self.seen.insert(body.id) {
            return Ok(None);
        }
        let frame_len = FRAME_HEADER_SIZE.saturating_add(body.stored.len());
        let (slot, bytes_slot, label) = match body.kind {
            Kind::Chunk => (&mut self.data_bodies, &mut self.data_bytes, "data"),
            Kind::Manifest | Kind::Node | Kind::Commit | Kind::Pack | Kind::Token => {
                (&mut self.meta_bodies, &mut self.meta_bytes, "metadata")
            }
        };

        let mut sealed = None;
        if !slot.is_empty() && bytes_slot.saturating_add(frame_len) > self.seal_at {
            let batch = std::mem::take(slot);
            *bytes_slot = PACK_HEADER_SIZE;
            sealed = Some(close_pack(batch).ok_or_else(|| {
                CliError::new(Failure::Corrupt, format!("failed to seal {label} pack"))
            })?);
        }

        *bytes_slot = bytes_slot.saturating_add(frame_len);
        slot.push(body);
        Ok(sealed)
    }

    /// Consumes the batcher and seals any remaining non-empty data and metadata
    /// tail batches (data packs first, then metadata packs).
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if sealing a tail batch fails.
    pub fn finish(mut self) -> Result<Vec<Vec<u8>>, CliError> {
        let mut packs = Vec::new();
        if !self.data_bodies.is_empty() {
            let batch = std::mem::take(&mut self.data_bodies);
            packs.push(
                close_pack(batch)
                    .ok_or_else(|| CliError::new(Failure::Corrupt, "failed to seal data pack"))?,
            );
        }
        if !self.meta_bodies.is_empty() {
            let batch = std::mem::take(&mut self.meta_bodies);
            packs.push(
                close_pack(batch).ok_or_else(|| {
                    CliError::new(Failure::Corrupt, "failed to seal metadata pack")
                })?,
            );
        }
        Ok(packs)
    }

    /// Extracts any remaining buffered data and metadata bodies without sealing
    /// them (used by `cmd_commit` to merge tail bodies with tree/commit metadata).
    #[must_use]
    pub fn into_remaining_bodies(self) -> Vec<PackBody> {
        let mut out = self.data_bodies;
        out.extend(self.meta_bodies);
        out
    }
}

fn map_store_error(err: StoreError) -> CliError {
    match &err {
        StoreError::Http {
            status: Some(code), ..
        }
        | StoreError::GatewayOutcome { status: code, .. } => match *code {
            400 | 405 | 411 | 413 | 415 => CliError::new(Failure::Usage, err.to_string()),
            401 | 403 | 410 | 421 => CliError::new(Failure::Refused, err.to_string()),
            404 => CliError::new(Failure::NotFound, err.to_string()),
            409 | 412 => CliError::new(Failure::Conflict, err.to_string()),
            _ => CliError::new(Failure::Unavailable, err.to_string()),
        },
        StoreError::WalWriteReread { .. } => CliError::new(Failure::Conflict, err.to_string()),
        StoreError::Format(_) | StoreError::Wire(_) | StoreError::Catalog(_) => {
            CliError::new(Failure::Corrupt, err.to_string())
        }
        _ => CliError::new(Failure::Unavailable, err.to_string()),
    }
}

async fn load_latest_direct_manifest(
    store: &Arc<dyn ObjectStore>,
    domain: &Domain,
) -> Result<Option<Manifest>, CliError> {
    let dom_str = domain
        .render()
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    let snap_prefix = format!("{dom_str}/provenance/snapshots/");
    let snap_entries = store
        .list_prefix(&snap_prefix)
        .await
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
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

    let prefix = format!("{dom_str}/manifests/");
    let entries = store
        .list_prefix(&prefix)
        .await
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
    let mut keyed: Vec<(Vec<u8>, Manifest)> = Vec::new();
    for entry in entries {
        if !matches!(
            CatalogKey::parse(&entry.key),
            Ok(CatalogKey::Manifest { .. })
        ) {
            continue;
        }
        if let Some(got) = store
            .get(&entry.key)
            .await
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
            && let Ok(m) = Manifest::decode(&got.value)
        {
            keyed.push((entry.key.into_bytes(), m));
        }
    }
    let store_key = StoreKey::Store
        .render()
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    let catalog_id = match store
        .get(&store_key)
        .await
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
    {
        Some(got) => StoreRecord::decode(&got.value)
            .map(|r| r.catalog_id().to_vec())
            .unwrap_or_default(),
        None => Vec::new(),
    };
    Ok(resolve_latest_manifest_keyed(
        &catalog_id,
        domain,
        |m| snapshot_slots.contains(&(m.compactor_epoch, m.seq)),
        None,
        &keyed,
    ))
}

async fn load_direct_merged_records(
    store: &Arc<dyn ObjectStore>,
    domain: &Domain,
) -> Result<(Vec<Record>, RecallSet), CliError> {
    let dom_str = domain
        .render()
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;

    let store_key = StoreKey::Store
        .render()
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    let catalog_id = match store
        .get(&store_key)
        .await
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
    {
        Some(got) => StoreRecord::decode(&got.value)
            .map(|r| r.catalog_id().to_vec())
            .unwrap_or_default(),
        None => Vec::new(),
    };

    // 1. Load active recalls (global + domain + latest snapshot).
    let mut recall_entries = Vec::new();
    for prefix in [
        "provenance/recalls/".to_owned(),
        format!("{dom_str}/provenance/recalls/"),
    ] {
        let listed = store
            .list_prefix(&prefix)
            .await
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
        for entry in listed {
            if let Some(got) = store
                .get(&entry.key)
                .await
                .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
                && let Ok(re) = RecallEntry::decode(&got.value)
            {
                recall_entries.push(re);
            }
        }
    }

    // 2. Load and cryptographically verify L1 records + snapshot recalls from
    //    the latest accepted manifest.
    let mut l1_records: Vec<Record> = Vec::new();
    let latest_manifest = load_latest_direct_manifest(store, domain).await?;
    if let Some(manifest) = &latest_manifest {
        let snap_key = CatalogKey::Snapshot {
            domain: domain.clone(),
            epoch: manifest.compactor_epoch,
            seq: manifest.seq,
        }
        .render()
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
        if let Some(snap_got) = store
            .get(&snap_key)
            .await
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
            && let Ok(snap) = Snapshot::decode(&snap_got.value)
        {
            recall_entries.extend(snap.recalls.entries);
        }

        let hc_key = CatalogKey::Hotcache {
            domain: domain.clone(),
            digest: manifest.hotcache_hash,
        }
        .render()
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
        let got = store
            .get(&hc_key)
            .await
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
            .ok_or_else(|| {
                CliError::new(
                    Failure::Corrupt,
                    format!("manifest hotcache `{hc_key}` missing"),
                )
            })?;
        let hc = Hotcache::decode(&got.value)
            .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
        if hotcache_digest(&hc).ok() != Some(manifest.hotcache_hash)
            || hc.root != manifest.tree_root
            || shard_tree_root(&hc.shards).ok() != Some(manifest.tree_root)
        {
            return Err(CliError::new(
                Failure::Corrupt,
                format!("manifest hotcache `{hc_key}` failed digest/root verification"),
            ));
        }
        for sh in &hc.shards {
            let sh_key = CatalogKey::HotcacheShard {
                domain: domain.clone(),
                node_id: sh.node_id,
            }
            .render()
            .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
            let sh_got = store
                .get(&sh_key)
                .await
                .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
                .ok_or_else(|| {
                    CliError::new(
                        Failure::Corrupt,
                        format!("hotcache shard `{sh_key}` missing"),
                    )
                })?;
            let recs = decode_shard(&sh_got.value)
                .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
            if shard_digest(&recs).ok() != Some(sh.node_id) {
                return Err(CliError::new(
                    Failure::Corrupt,
                    format!("hotcache shard `{sh_key}` failed digest verification"),
                ));
            }
            l1_records.extend(recs);
        }
    }

    let recalls = RecallSet {
        entries: canonicalize_recalls(&recall_entries),
    };

    // 3. Scan & verify L0 WAL segments above the manifest watermark per writer.
    let wal_prefix = format!("{dom_str}/wal/");
    let wal_entries = store
        .list_prefix(&wal_prefix)
        .await
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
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
            .map_or(terrane_catalog::wal::Watermark::EMPTY, |m| {
                m.watermark_of(&writer)
            });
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
                .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
            else {
                break;
            };
            let Ok(seg) = WalSegment::decode(&got.value) else {
                break;
            };
            // Verify segment catalog/domain/writer/chain/merkle/signature invariants.
            let header_ok = seg.header.catalog_id == catalog_id
                && &seg.header.domain == domain
                && seg.header.writer_id == writer
                && seg.header.seq == seq
                && seg.header.prev_wal_hash == expected_prev_hash
                && merkle_root(&seg.entries).ok() == Some(seg.header.segment_merkle_root)
                && segment_preimage(&seg.header).is_ok_and(|pre| {
                    Ed25519StrictScheme.verify(&seg.header.signer, &pre, &seg.header.signature)
                });
            if !header_ok {
                break;
            }
            let Ok(next_hash) = segment_hash(&seg) else {
                break;
            };
            let ps = PulledSegment {
                key_seq: seq,
                segment: seg,
                server_created_at: modified,
            };
            attributed.extend(attribute_segment(&ps));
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
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    Ok((merged, recalls))
}

async fn direct_wal_head(
    store: &Arc<dyn ObjectStore>,
    domain: &Domain,
    writer_id: &[u8],
) -> Result<(u64, Digest), CliError> {
    let dom_str = domain
        .render()
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    let writer_str = std::str::from_utf8(writer_id)
        .map_err(|_| CliError::new(Failure::Usage, "writer_id must be valid UTF-8"))?;
    let prefix = format!("{dom_str}/wal/{writer_str}/");
    let entries = store
        .list_prefix(&prefix)
        .await
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;

    let mut highest: Option<(u64, String)> = None;
    for entry in entries {
        if let Ok(WalKey::Segment { writer, seq, .. }) = WalKey::parse(&entry.key)
            && writer.as_slice() == writer_id
            && highest.as_ref().is_none_or(|(best, _)| seq > *best)
        {
            highest = Some((seq, entry.key));
        }
    }

    if let Some((seq, key)) = highest {
        let got = store
            .get(&key)
            .await
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
            .ok_or_else(|| CliError::new(Failure::Unavailable, "WAL head disappeared"))?;
        let seg = WalSegment::decode(&got.value)
            .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
        let prev_hash =
            segment_hash(&seg).map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
        return Ok((seq.saturating_add(1), prev_hash));
    }

    // Fall back to latest L1 manifest watermark if all prior WAL segments were GC'd.
    if let Some(manifest) = load_latest_direct_manifest(store, domain).await? {
        let wm = manifest.watermark_of(writer_id);
        if wm.seq > 0 {
            return Ok((wm.seq.saturating_add(1), wm.wal_hash));
        }
    }

    Ok((1, GENESIS_HASH))
}

fn variants_from_records(recs: &[&Record]) -> Vec<Variant> {
    recs.iter()
        .map(|rec| {
            let ev = &rec.val;
            let labels = ev
                .origin_claims
                .iter()
                .map(|(k, v)| ScopedLabel {
                    scope: TrustScope::Origin,
                    key: k.clone(),
                    value: v.clone(),
                })
                .collect();
            Variant {
                ns: rec.rkey.ns.clone(),
                key: rec.rkey.key.clone(),
                variant_id: rec.rkey.variant_id,
                content_id: ev.content_id,
                unsigned_payload_hash: ev.unsigned_payload_hash,
                writer_token_id: ev.writer_token_id,
                raw_signature: Vec::new(),
                labels,
                attested_at: ev.attested_at,
                metadata: ev.metadata.clone(),
                kind: ev.kind,
            }
        })
        .collect()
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
        if id != frame.id {
            return Err(CliError::new(
                Failure::Corrupt,
                format!(
                    "pack frame digest mismatch: header {} != computed {}",
                    format_digest(&frame.id),
                    format_digest(&id)
                ),
            ));
        }
        out.insert(id, (frame.kind, raw));
    }
    Ok(())
}

/// Default bounded memory cap for [`DirectObjectLoader`]'s verified object LRU
/// cache (64 MiB).
pub const DEFAULT_LOADER_CACHE_BYTES: usize = 64 * 1024 * 1024;

/// Demand-driven, range-backed TRNPACK object loader over an [`ObjectStore`].
///
/// Reads only the small `.idx` files for committed main and WAL delta packs
/// under a disclosure domain (plus `Domain::Public` when the requested domain
/// is non-public), then fetches, decompresses, and cryptographically verifies
/// ONLY the exact frame byte range `[offset, offset + 44 + stored_len)` for
/// each visited object via [`ObjectStore::get_range`].
///
/// Verified objects are retained in a deterministic bounded-memory LRU cache
/// (default [`DEFAULT_LOADER_CACHE_BYTES`]) so read-only CLI commands never
/// download or buffer unrelated packs.
pub struct DirectObjectLoader {
    store: Arc<dyn ObjectStore>,
    locations: BTreeMap<Digest, (String, IndexRow)>,
    codec: HardenedZstdCodec,
    max_cache_bytes: usize,
    cached_bytes: usize,
    tick: u64,
    cache: BTreeMap<Digest, ((Kind, Vec<u8>), u64)>,
    lru_order: BTreeMap<u64, Digest>,
}

impl DirectObjectLoader {
    /// Indexes committed `.idx` files for `domain` (plus `Domain::Public` when
    /// `domain != Domain::Public`) with the default 64 MiB LRU cache cap.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if listing or reading pack index files fails.
    pub async fn open(store: Arc<dyn ObjectStore>, domain: &Domain) -> Result<Self, CliError> {
        Self::open_with_cache_bytes(store, domain, DEFAULT_LOADER_CACHE_BYTES).await
    }

    /// Indexes committed `.idx` files for `domain` with an explicit bounded LRU
    /// cache byte cap.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if listing or reading pack index files fails.
    pub async fn open_with_cache_bytes(
        store: Arc<dyn ObjectStore>,
        domain: &Domain,
        max_cache_bytes: usize,
    ) -> Result<Self, CliError> {
        let mut locations = BTreeMap::new();
        Self::index_domain_packs(store.as_ref(), domain, &mut locations).await?;
        if *domain != Domain::Public {
            Self::index_domain_packs(store.as_ref(), &Domain::Public, &mut locations).await?;
        }
        Ok(Self {
            store,
            locations,
            codec: HardenedZstdCodec::default(),
            max_cache_bytes,
            cached_bytes: 0,
            tick: 0,
            cache: BTreeMap::new(),
            lru_order: BTreeMap::new(),
        })
    }

    async fn index_domain_packs(
        store: &dyn ObjectStore,
        domain: &Domain,
        locations: &mut BTreeMap<Digest, (String, IndexRow)>,
    ) -> Result<(), CliError> {
        let dom_str = domain
            .render()
            .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;

        // 1. Committed main packs (`<domain>/packs/`).
        let pack_prefix = format!("{dom_str}/packs/");
        let entries = store
            .list_prefix(&pack_prefix)
            .await
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
        let mut main_packs: BTreeMap<(Digest, [u8; 16]), String> = BTreeMap::new();
        let mut main_indices: Vec<((Digest, [u8; 16]), String)> = Vec::new();
        for entry in entries {
            match StoreKey::parse(&entry.key) {
                Ok(StoreKey::Pack { id, nonce, .. }) => {
                    main_packs.insert((id, nonce), entry.key);
                }
                Ok(StoreKey::Index { id, nonce, .. }) => {
                    main_indices.push(((id, nonce), entry.key));
                }
                _ => {}
            }
        }
        for (pair, idx_key) in main_indices {
            let Some(pack_key) = main_packs.get(&pair) else {
                continue;
            };
            if let Some(res) = store
                .get(&idx_key)
                .await
                .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
                && let Ok(index) = decode_index(&res.value)
            {
                for row in index.rows {
                    locations
                        .entry(row.id)
                        .or_insert_with(|| (pack_key.clone(), row));
                }
            }
        }

        // 2. Committed WAL delta packs (`<domain>/wal/<writer>/packs/`).
        let wal_prefix = format!("{dom_str}/wal/");
        let wal_entries = store
            .list_prefix(&wal_prefix)
            .await
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
        type WalPackKey = (Vec<u8>, Digest, [u8; 16]);
        let mut wal_packs: BTreeMap<WalPackKey, String> = BTreeMap::new();
        let mut wal_indices: Vec<(WalPackKey, String)> = Vec::new();
        for entry in wal_entries {
            match WalKey::parse(&entry.key) {
                Ok(WalKey::DeltaPack {
                    writer, id, nonce, ..
                }) => {
                    wal_packs.insert((writer, id, nonce), entry.key);
                }
                Ok(WalKey::DeltaIndex {
                    writer, id, nonce, ..
                }) => {
                    wal_indices.push(((writer, id, nonce), entry.key));
                }
                _ => {}
            }
        }
        for (triple, idx_key) in wal_indices {
            let Some(pack_key) = wal_packs.get(&triple) else {
                continue;
            };
            if let Some(res) = store
                .get(&idx_key)
                .await
                .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
                && let Ok(index) = decode_index(&res.value)
            {
                for row in index.rows {
                    locations
                        .entry(row.id)
                        .or_insert_with(|| (pack_key.clone(), row));
                }
            }
        }

        Ok(())
    }

    /// Returns whether `id` is indexed in any committed pack without fetching
    /// any pack bytes.
    #[must_use]
    pub fn contains(&self, id: &Digest) -> bool {
        self.locations.contains_key(id)
    }

    /// Returns the total number of indexed objects across all committed packs.
    #[must_use]
    pub fn indexed_count(&self) -> usize {
        self.locations.len()
    }

    /// Fetches, decompresses, and cryptographically verifies the single object
    /// `id` via [`ObjectStore::get_range`], using the bounded LRU cache on hits.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the store range read fails or the frame fails
    /// decompression, size bounds, or BLAKE3 digest verification.
    pub async fn get(&mut self, id: &Digest) -> Result<Option<(Kind, Vec<u8>)>, CliError> {
        if let Some((entry, old_tick)) = self.cache.get(id) {
            let out = entry.clone();
            let prev = *old_tick;
            self.lru_order.remove(&prev);
            self.tick = self.tick.saturating_add(1);
            let next = self.tick;
            if let Some((_, t)) = self.cache.get_mut(id) {
                *t = next;
            }
            self.lru_order.insert(next, *id);
            return Ok(Some(out));
        }

        let Some((pack_key, row)) = self.locations.get(id).cloned() else {
            return Ok(None);
        };
        let frame_len = (FRAME_HEADER_SIZE as u64)
            .checked_add(row.length)
            .ok_or_else(|| CliError::new(Failure::Corrupt, "pack frame length overflow"))?;
        let Some(frame_bytes) = self
            .store
            .get_range(&pack_key, row.offset, frame_len)
            .await
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
        else {
            return Err(CliError::new(
                Failure::Corrupt,
                format!("pack `{pack_key}` missing frame for {}", format_digest(id)),
            ));
        };
        let body = extract_frame(&frame_bytes).ok_or_else(|| {
            CliError::new(
                Failure::Corrupt,
                format!(
                    "malformed pack frame header for {} in `{pack_key}`",
                    format_digest(id)
                ),
            )
        })?;
        if body.kind != row.kind || body.id != *id {
            return Err(CliError::new(
                Failure::Corrupt,
                format!(
                    "pack frame header mismatch for {} in `{pack_key}`",
                    format_digest(id)
                ),
            ));
        }
        let raw = decode_and_verify_body(&body, &self.codec).map_err(|err| {
            CliError::new(
                Failure::Corrupt,
                format!("verify object {}: {err}", format_digest(id)),
            )
        })?;

        self.insert_cache(*id, (body.kind, raw.clone()));
        Ok(Some((body.kind, raw)))
    }

    fn insert_cache(&mut self, id: Digest, entry: (Kind, Vec<u8>)) {
        let len = entry.1.len();
        if let Some((old, old_tick)) = self.cache.remove(&id) {
            self.cached_bytes = self.cached_bytes.saturating_sub(old.1.len());
            self.lru_order.remove(&old_tick);
        }
        if len > self.max_cache_bytes {
            return;
        }
        while self.cached_bytes.saturating_add(len) > self.max_cache_bytes {
            let Some((&oldest_tick, _)) = self.lru_order.first_key_value() else {
                break;
            };
            if let Some(evict_id) = self.lru_order.remove(&oldest_tick)
                && let Some((evicted, _)) = self.cache.remove(&evict_id)
            {
                self.cached_bytes = self.cached_bytes.saturating_sub(evicted.1.len());
            }
        }
        self.tick = self.tick.saturating_add(1);
        let t = self.tick;
        self.cached_bytes = self.cached_bytes.saturating_add(len);
        self.lru_order.insert(t, id);
        self.cache.insert(id, (entry, t));
    }

    /// Loads and decodes a single [`StoredCommit`] on demand.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the commit is absent or malformed.
    pub async fn load_commit(&mut self, id: &Digest) -> Result<StoredCommit, CliError> {
        let (_, raw) = self.get(id).await?.ok_or_else(|| {
            CliError::new(
                Failure::NotFound,
                format!("commit {} not found", format_digest(id)),
            )
        })?;
        decode_commit(&raw)
            .map_err(|err| CliError::new(Failure::Corrupt, format!("decode commit: {err}")))
    }

    /// Loads and canonically verifies ONLY the Prolly [`Node`] objects
    /// reachable from `tree_id`.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if any reachable node is missing or fails canonical
    /// Prolly verification in [`tree_load`].
    pub async fn load_tree(&mut self, tree_id: &Digest) -> Result<Node, CliError> {
        let mut node_bodies: BTreeMap<Digest, Vec<u8>> = BTreeMap::new();
        let mut queue: VecDeque<Digest> = VecDeque::new();
        queue.push_back(*tree_id);

        while let Some(nid) = queue.pop_front() {
            if node_bodies.contains_key(&nid) {
                continue;
            }
            let Some((Kind::Node, raw)) = self.get(&nid).await? else {
                continue;
            };
            if let Ok(parsed) = decode_node(&raw) {
                match parsed {
                    StoredNode::Inner { children, .. } => {
                        for child in children {
                            if !node_bodies.contains_key(&child.id) {
                                queue.push_back(child.id);
                            }
                        }
                    }
                    StoredNode::Leaf(entries) => {
                        for (_, entry) in entries {
                            if let StoredEntry::Dir(dir_id) = entry
                                && !node_bodies.contains_key(&dir_id)
                            {
                                queue.push_back(dir_id);
                            }
                        }
                    }
                }
            }
            node_bodies.insert(nid, raw);
        }

        tree_load(
            &mut |id| node_bodies.get(id).cloned(),
            tree_id,
            MAX_TREE_DEPTH,
        )
        .map_err(|err| CliError::new(Failure::Corrupt, format!("load tree: {err}")))
    }

    /// Loads and verifies ONLY the chunk/manifest objects required to
    /// materialize `cref`.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if any required chunk or manifest is missing or corrupt.
    pub async fn read_file_content(&mut self, cref: &ContentRef) -> Result<Vec<u8>, CliError> {
        let mut objs: BTreeMap<Digest, Vec<u8>> = BTreeMap::new();
        match cref {
            ContentRef::Inline(id) => {
                if let Some((_, raw)) = self.get(id).await? {
                    objs.insert(*id, raw);
                }
            }
            ContentRef::Chunked(manifest_id) => {
                if let Some((_, raw)) = self.get(manifest_id).await? {
                    if let Ok(m) = decode_manifest(&raw) {
                        for (chunk_id, _) in m.chunks {
                            if !objs.contains_key(&chunk_id)
                                && let Some((_, chunk_raw)) = self.get(&chunk_id).await?
                            {
                                objs.insert(chunk_id, chunk_raw);
                            }
                        }
                    }
                    objs.insert(*manifest_id, raw);
                }
            }
        }
        read_file(|id| objs.get(id).cloned(), cref)
            .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))
    }

    /// Checks out `tree` into `target_path` by streaming each file's chunks
    /// directly into the destination file descriptor via
    /// [`execute_checkout_streaming`], keeping peak checkout RAM bounded to one
    /// chunk plus the loader's LRU cap instead of materializing full files or
    /// the entire tree in heap memory.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if checkout preconditions fail, any manifest or
    /// chunk is missing/corrupt/misshapen, or filesystem writes fail.
    pub async fn checkout_tree_streaming(
        &mut self,
        target_path: &Path,
        tree: &Node,
    ) -> Result<Vec<CheckoutOp>, CliError> {
        let mut wrapper = ObjectLoader::Direct(std::mem::replace(
            self,
            Self {
                store: Arc::clone(&self.store),
                locations: BTreeMap::new(),
                codec: HardenedZstdCodec::default(),
                cache: BTreeMap::new(),
                lru_order: BTreeMap::new(),
                cached_bytes: 0,
                max_cache_bytes: self.max_cache_bytes,
                tick: 0,
            },
        ));
        let res = wrapper.checkout_tree_streaming(target_path, tree).await;
        if let ObjectLoader::Direct(restored) = wrapper {
            *self = restored;
        }
        res
    }
}

/// Demand-driven object loader over either a direct [`DirectObjectLoader`] or
/// an eager gateway object map.
pub(super) enum ObjectLoader {
    Direct(DirectObjectLoader),
    Eager(BTreeMap<Digest, (Kind, Vec<u8>)>),
}

impl ObjectLoader {
    pub(super) fn contains(&self, id: &Digest) -> bool {
        match self {
            Self::Direct(loader) => loader.contains(id),
            Self::Eager(map) => map.contains_key(id),
        }
    }

    pub(super) async fn get(&mut self, id: &Digest) -> Result<Option<(Kind, Vec<u8>)>, CliError> {
        match self {
            Self::Direct(loader) => loader.get(id).await,
            Self::Eager(map) => Ok(map.get(id).cloned()),
        }
    }

    pub(super) async fn load_commit(&mut self, id: &Digest) -> Result<StoredCommit, CliError> {
        match self {
            Self::Direct(loader) => loader.load_commit(id).await,
            Self::Eager(map) => load_commit_obj(map, id),
        }
    }

    pub(super) async fn load_tree(&mut self, tree_id: &Digest) -> Result<Node, CliError> {
        match self {
            Self::Direct(loader) => loader.load_tree(tree_id).await,
            Self::Eager(map) => tree_load(
                &mut |id| map.get(id).map(|(_, b)| b.clone()),
                tree_id,
                MAX_TREE_DEPTH,
            )
            .map_err(|err| CliError::new(Failure::Corrupt, format!("load tree: {err}"))),
        }
    }

    /// Loads ONLY the commits reachable from `seeds` and computes their
    /// transitive ancestor map for branch head resolution.
    pub(super) async fn load_commit_ancestors(
        &mut self,
        seeds: &[Digest],
    ) -> Result<BTreeMap<Digest, Vec<Digest>>, CliError> {
        if let Self::Eager(map) = self {
            return Ok(build_commit_ancestors(map));
        }

        let mut parents_map: BTreeMap<Digest, Vec<Digest>> = BTreeMap::new();
        let mut queue: VecDeque<Digest> = VecDeque::new();
        for &cid in seeds {
            if !parents_map.contains_key(&cid) {
                queue.push_back(cid);
            }
        }
        while let Some(cid) = queue.pop_front() {
            if parents_map.contains_key(&cid) {
                continue;
            }
            if let Some((Kind::Commit, raw)) = self.get(&cid).await?
                && let Ok(commit) = decode_commit(&raw)
            {
                for &p in &commit.parents {
                    if !parents_map.contains_key(&p) {
                        queue.push_back(p);
                    }
                }
                parents_map.insert(cid, commit.parents);
            }
        }

        let mut out = BTreeMap::new();
        for &cid in parents_map.keys() {
            let mut visited = BTreeSet::new();
            let mut q = VecDeque::new();
            if let Some(ps) = parents_map.get(&cid) {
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
            out.insert(cid, visited.into_iter().collect());
        }
        Ok(out)
    }

    pub(super) async fn resolve_view_tree(
        &mut self,
        store: &StoreHandle,
        domain: &Domain,
        view: &View,
        selector: Option<&Selector>,
    ) -> Result<(Digest, Node), CliError> {
        let cid = resolve_rev_commit_with_loader(store, domain, &view.rev, self, selector).await?;
        let commit = self.load_commit(&cid).await?;
        let root = self.load_tree(&commit.tree).await?;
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

    pub(super) async fn build_commit_history_trees(
        &mut self,
        head: &Digest,
    ) -> Result<History<Node>, CliError> {
        let mut pending = BTreeMap::new();
        let mut queue = VecDeque::new();
        let mut visited = BTreeSet::new();
        queue.push_back(*head);
        visited.insert(*head);
        while let Some(cid) = queue.pop_front() {
            let Ok(commit) = self.load_commit(&cid).await else {
                continue;
            };
            let tree = self.load_tree(&commit.tree).await?;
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

    /// Walks ONLY the transitive TRNPACK object closure reachable from
    /// `root_commit`, fetching each visited object on demand.
    pub(super) async fn collect_commit_closure(
        &mut self,
        root_commit: Digest,
    ) -> Result<BTreeMap<Digest, (Kind, Vec<u8>)>, CliError> {
        let mut closure: BTreeMap<Digest, (Kind, Vec<u8>)> = BTreeMap::new();
        let mut queue: VecDeque<Digest> = VecDeque::new();
        queue.push_back(root_commit);

        while let Some(id) = queue.pop_front() {
            if closure.contains_key(&id) {
                continue;
            }
            let Some((kind, raw)) = self.get(&id).await? else {
                return Err(CliError::new(
                    Failure::Corrupt,
                    format!(
                        "missing reachable object {} while walking promotion closure",
                        format_digest(&id)
                    ),
                ));
            };
            let children: Vec<Digest> = match kind {
                Kind::Commit => {
                    let commit = decode_commit(&raw)
                        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                    let mut kids = commit.parents;
                    kids.push(commit.tree);
                    kids
                }
                Kind::Node => {
                    let node = decode_node(&raw)
                        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                    match node {
                        StoredNode::Leaf(items) => items
                            .into_iter()
                            .filter_map(|(_, entry)| match entry {
                                StoredEntry::File {
                                    content: ContentRef::Inline(d) | ContentRef::Chunked(d),
                                    ..
                                }
                                | StoredEntry::Dir(d) => Some(d),
                                StoredEntry::Symlink(_) => None,
                            })
                            .collect(),
                        StoredNode::Inner { children, .. } => {
                            children.into_iter().map(|c| c.id).collect()
                        }
                    }
                }
                Kind::Manifest => {
                    let m = decode_manifest(&raw)
                        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                    m.chunks.into_iter().map(|(d, _)| d).collect()
                }
                Kind::Chunk | Kind::Token | Kind::Pack => Vec::new(),
            };
            closure.insert(id, (kind, raw));
            for child in children {
                if !closure.contains_key(&child) {
                    queue.push_back(child);
                }
            }
        }
        Ok(closure)
    }

    /// Checks out `tree` into `target_path` by streaming each file's verified
    /// chunks directly into its destination file descriptor without buffering
    /// the entire tree or full multi-chunk files in RAM.
    pub(super) async fn checkout_tree_streaming(
        &mut self,
        target_path: &Path,
        tree: &Node,
    ) -> Result<Vec<CheckoutOp>, CliError> {
        type FetchReply = std::sync::mpsc::SyncSender<Result<Option<(Kind, Vec<u8>)>, CliError>>;

        let (req_tx, mut req_rx) = tokio::sync::mpsc::channel::<(Digest, FetchReply)>(1);
        let target_owned = target_path.to_path_buf();
        let tree_owned = tree.clone();

        let join = tokio::task::spawn_blocking(move || {
            let fetch_object = |id: Digest| -> Result<Option<(Kind, Vec<u8>)>, CheckoutError> {
                let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
                req_tx.blocking_send((id, reply_tx)).map_err(|_| {
                    CheckoutError::Content("object loader channel closed".to_owned())
                })?;
                let res = reply_rx.recv().map_err(|_| {
                    CheckoutError::Content("object loader dropped reply channel".to_owned())
                })?;
                res.map_err(|err| CheckoutError::Content(err.message))
            };

            execute_checkout_streaming(&target_owned, &tree_owned, |cref, file| match *cref {
                ContentRef::Inline(chunk_id) => {
                    let Some((kind, raw)) = fetch_object(chunk_id)? else {
                        return Err(CheckoutError::Content(format!(
                            "missing inline chunk {}",
                            format_digest(&chunk_id)
                        )));
                    };
                    if kind != Kind::Chunk {
                        return Err(CheckoutError::Content(format!(
                            "expected Chunk for {}, got {kind:?}",
                            format_digest(&chunk_id)
                        )));
                    }
                    if object_id(Kind::Chunk, &raw) != chunk_id {
                        return Err(CheckoutError::Content(format!(
                            "inline chunk digest mismatch for {}",
                            format_digest(&chunk_id)
                        )));
                    }
                    file.write_all(&raw).map_err(|source| CheckoutError::Io {
                        path: target_owned.clone(),
                        source,
                    })?;
                    Ok(raw.len() as u64)
                }
                ContentRef::Chunked(manifest_id) => {
                    let Some((kind, raw)) = fetch_object(manifest_id)? else {
                        return Err(CheckoutError::Content(format!(
                            "missing manifest {}",
                            format_digest(&manifest_id)
                        )));
                    };
                    if kind != Kind::Manifest {
                        return Err(CheckoutError::Content(format!(
                            "expected Manifest for {}, got {kind:?}",
                            format_digest(&manifest_id)
                        )));
                    }
                    if object_id(Kind::Manifest, &raw) != manifest_id {
                        return Err(CheckoutError::Content(format!(
                            "manifest digest mismatch for {}",
                            format_digest(&manifest_id)
                        )));
                    }
                    let manifest = decode_manifest(&raw)
                        .map_err(|err| CheckoutError::Content(err.to_string()))?;
                    if !manifest.shaped(&ChunkerProfile::production()) {
                        return Err(CheckoutError::Content(format!(
                            "manifest {} failed production chunker shape check",
                            format_digest(&manifest_id)
                        )));
                    }
                    let mut written = 0u64;
                    for (chunk_id, expected_len) in manifest.chunks {
                        let Some((ckind, chunk_raw)) = fetch_object(chunk_id)? else {
                            return Err(CheckoutError::Content(format!(
                                "missing chunk {}",
                                format_digest(&chunk_id)
                            )));
                        };
                        if ckind != Kind::Chunk {
                            return Err(CheckoutError::Content(format!(
                                "expected Chunk for {}, got {ckind:?}",
                                format_digest(&chunk_id)
                            )));
                        }
                        if chunk_raw.len() as u64 != expected_len {
                            return Err(CheckoutError::Content(format!(
                                "chunk {} length {} did not match manifest entry {expected_len}",
                                format_digest(&chunk_id),
                                chunk_raw.len()
                            )));
                        }
                        if object_id(Kind::Chunk, &chunk_raw) != chunk_id {
                            return Err(CheckoutError::Content(format!(
                                "chunk digest mismatch for {}",
                                format_digest(&chunk_id)
                            )));
                        }
                        file.write_all(&chunk_raw)
                            .map_err(|source| CheckoutError::Io {
                                path: target_owned.clone(),
                                source,
                            })?;
                        written = written.saturating_add(chunk_raw.len() as u64);
                    }
                    if written != manifest.size {
                        return Err(CheckoutError::SizeMismatch {
                            expected: manifest.size,
                            actual: written,
                        });
                    }
                    Ok(written)
                }
            })
        });

        while let Some((id, reply_tx)) = req_rx.recv().await {
            let res = self.get(&id).await;
            let _ = reply_tx.send(res);
        }

        let ops = join
            .await
            .map_err(|err| {
                CliError::new(Failure::Unavailable, format!("checkout task failed: {err}"))
            })?
            .map_err(|err| CliError::new(Failure::Refused, err.to_string()))?;
        Ok(ops)
    }
}

pub(super) async fn resolve_rev_commit_with_loader(
    store: &StoreHandle,
    domain: &Domain,
    rev: &Rev,
    loader: &mut ObjectLoader,
    selector: Option<&Selector>,
) -> Result<Digest, CliError> {
    match rev {
        Rev::Commit(id) => Ok(*id),
        Rev::Ref(name) => store
            .resolve_ref_with_loader(domain, name, loader, selector)
            .await?
            .ok_or_else(|| {
                CliError::new(
                    Failure::NotFound,
                    format!("ref {} not found", name.render()),
                )
            }),
    }
}

pub(super) async fn resolve_rev_commit(
    store: &StoreHandle,
    domain: &Domain,
    rev: &Rev,
    objects: Option<&BTreeMap<Digest, (Kind, Vec<u8>)>>,
    selector: Option<&Selector>,
) -> Result<Digest, CliError> {
    match rev {
        Rev::Commit(id) => Ok(*id),
        Rev::Ref(name) => store
            .resolve_ref(domain, name, objects, selector)
            .await?
            .ok_or_else(|| {
                CliError::new(
                    Failure::NotFound,
                    format!("ref {} not found", name.render()),
                )
            }),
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
    selector: Option<&Selector>,
) -> Result<(Digest, Node), CliError> {
    let cid = resolve_rev_commit(store, domain, &view.rev, Some(objects), selector).await?;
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

pub(super) fn build_signed_commit(
    tree: &Node,
    parents: Vec<Digest>,
    author: &str,
    message: &str,
    creds: &AuthCreds,
    now: u64,
    mut bodies: Vec<PackBody>,
) -> Result<(Digest, Vec<PackBody>), CliError> {
    let tree_digest =
        root_id(tree).map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    let node_objs =
        written_nodes(tree).map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    for obj in node_objs {
        bodies.push(PackBody {
            kind: obj.kind,
            id: obj.id,
            codec: PackCodec::Raw,
            stored: obj.body,
        });
    }

    let sk = SigningKey::from_bytes(&creds.signing_seed);
    let unsigned = Commit {
        tree: tree_digest,
        parents,
        author: author.to_owned(),
        time: now,
        message: message.to_owned(),
        token: creds.token_id,
        signer: sk.verifying_key().to_bytes().to_vec(),
        signature: Vec::new(),
    };
    let signed = sign_commit(&Ed25519StrictScheme, &creds.signing_seed, &unsigned)
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    let commit_bytes =
        encode_commit(&signed).map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    let cid = object_id(Kind::Commit, &commit_bytes);
    bodies.push(PackBody {
        kind: Kind::Commit,
        id: cid,
        codec: PackCodec::Raw,
        stored: commit_bytes,
    });
    Ok((cid, bodies))
}
