//! Store handle, credentials, demand-driven L0 WAL + L1 catalog access, and
//! ranged object/tree/commit/history loaders shared across Terrane CLI
//! commands.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ed25519_dalek::SigningKey;
use terrane_authz::{
    Grant, Pattern, RootBlock, Token, Verb, WRITER_ID_CLAIM_KEY, issue_token_ed25519,
    valid_writer_id,
};
use terrane_catalog::multimap::Record;
use terrane_catalog::provenance::{
    Endorsement, ScopedLabel, Selector, Tier, TierOutcome, TrustScope, Variant,
    active_tier_tombstones, classify_empty_tier, pick_best_variant, select_tiered, sort_tiers_desc,
    variant_better,
};
use terrane_catalog::recall::{RecallEntry, RecallSet, RecallTarget, is_recalled};
use terrane_catalog::refs::{RefBinding, active_heads, pick_earliest_variant};
use terrane_catalog::retention::tombstone_supersedes;
use terrane_catalog::wal::{
    EntryKind, GENESIS_HASH, SegmentHeader, WalEntry, WalSegment, merkle_root, segment_preimage,
};
use terrane_checkout::{CheckoutError, CheckoutOp, execute_checkout_streaming};
use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::chunker::ChunkerProfile;
use terrane_core::history::{Commit, History};
use terrane_core::ident::{format_digest, hex_decode, hex_encode, object_id};
use terrane_core::refs::{REFS_NAMESPACE, RefName, RefOp, RefSpace, decode_ref_op, encode_ref_op};
use terrane_core::tree::Node;
use terrane_format::commit::{
    Ed25519StrictScheme, SignatureScheme, StoredCommit, decode_commit, encode_commit, sign_commit,
};
use terrane_format::domain::Domain;
use terrane_format::keys::{CatalogKey, NONCE_BYTES, StoreKey};
use terrane_format::manifest::{decode_manifest, read_file};
use terrane_format::node::{StoredEntry, StoredNode, decode_node};
use terrane_format::records::StoreRecord;
use terrane_format::tree_id::{root_id, written_nodes};
use terrane_format::tree_load::tree_load;
use terrane_format::wal_keys::WalKey;
use terrane_jobs::runner::JobCredentials;
use terrane_pack::verify::decode_and_verify_body;
use terrane_pack::{
    FRAME_HEADER_SIZE, HardenedZstdCodec, IndexRow, PACK_HEADER_SIZE, PackBody, PackCodec, SEAL_AT,
    ZstdCodec as _, close_pack, decode_index, encode_index, extract_frame, index_of,
};
use terrane_store::backend::ObjectStore;
use terrane_store::client::{
    ByteBudgetLru, CatalogClient, CatalogClientConfig, DemandPackReader, ResolvedDomainCatalog,
};
use terrane_store::clock::{Clock, NonceSource, OsNonceSource, SystemClock};
use terrane_store::error::StoreError;
use terrane_store::fs::FsStore;
use terrane_store::http::{HttpGatewayClient, PackPutOutcome, WalAppendOutcome};
use terrane_store::s3::{S3Config, S3Store};
use terrane_store::writer::{StreamingPackWriter, WalPublisher};
use terrane_wire::ByteRange;
use terrane_wire::body::ManifestSummary;
use terrane_wire::gateway::{Effect, StoreOperation};
use url::Url;

use super::pack_cache::GatewayPackCache;
use super::{CliError, MAX_TREE_DEPTH, default_permissive_selector, render_path_bytes};
use crate::parser::{Failure, Invocation, Rev, StoreUrl, View, parse_store_url};
use crate::token_bundle::read_token_bundle;

/// Minimum raw payload size (bytes) before attempting Zstd compression in
/// [`StreamingPackBatcher`].
const MIN_COMPRESS_BYTES: usize = 64;

/// Maximum `POST /v1/<domain>/has` digests queried in one gateway request.
const HAS_BATCH_SIZE: usize = 1024;

/// Bounded polling schedule when a gateway returns `202 Accepted`
/// ([`PackPutOutcome::Pending`]) on `PUT /v1/<domain>/packs/<id>`.
const PENDING_POLL_DELAYS_MS: &[u64] = &[25, 50, 100, 200, 400, 800];

/// Maximum CAS retry attempts for gateway WAL appends on `409`/`412` conflicts.
const MAX_GATEWAY_WAL_RETRIES: usize = 8;

/// Default bounded memory cap for [`DirectObjectLoader`] and gateway object
/// loader verified LRU caches (64 MiB).
pub const DEFAULT_LOADER_CACHE_BYTES: usize = 64 * 1024 * 1024;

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

    pub(super) fn as_job_credentials(&self) -> Result<JobCredentials, CliError> {
        if let Some(ref tok) = self.token {
            let token_cbor = terrane_authz::encode_token(tok)
                .map_err(|err| CliError::new(Failure::Corrupt, format!("encode token: {err}")))?;
            JobCredentials::from_token_cbor_and_seed(&token_cbor, self.signing_seed)
                .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))
        } else {
            Ok(JobCredentials::from_signing_seed(self.signing_seed))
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

fn parse_env_hex_pubkeys(var_name: &str) -> Result<Vec<Vec<u8>>, CliError> {
    let Ok(raw) = std::env::var(var_name) else {
        return Ok(Vec::new());
    };
    let mut keys = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let bytes = hex_decode(trimmed).map_err(|err| {
            CliError::new(
                Failure::Usage,
                format!("invalid hex in {var_name} (`{trimmed}`): {err}"),
            )
        })?;
        if bytes.len() != 32 {
            return Err(CliError::new(
                Failure::Usage,
                format!("{var_name} entry `{trimmed}` must be 32 bytes (64 hex chars)"),
            ));
        }
        if !keys.contains(&bytes) {
            keys.push(bytes);
        }
    }
    Ok(keys)
}

fn catalog_client_config_from_env() -> Result<CatalogClientConfig, CliError> {
    Ok(CatalogClientConfig {
        issuer_keys: parse_env_hex_pubkeys("TERRANE_ISSUER_KEYS")?,
        snapshot_keys: parse_env_hex_pubkeys("TERRANE_SNAPSHOT_KEYS")?,
        ts_keys: parse_env_hex_pubkeys("TERRANE_TS_KEYS")?,
        ..CatalogClientConfig::default()
    })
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
    Direct {
        store: Arc<dyn ObjectStore>,
        catalog: Arc<CatalogClient<Arc<dyn ObjectStore>>>,
        reader: Arc<DemandPackReader<Arc<dyn ObjectStore>>>,
    },
    Gateway {
        client: Arc<HttpGatewayClient>,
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
    fn from_direct(store: Arc<dyn ObjectStore>) -> Result<Self, CliError> {
        let cfg = catalog_client_config_from_env()?;
        let catalog = Arc::new(CatalogClient::new(Arc::new(Arc::clone(&store)), cfg));
        let reader = Arc::new(DemandPackReader::new(
            Arc::clone(&catalog),
            DEFAULT_LOADER_CACHE_BYTES,
        ));
        Ok(Self::Direct {
            store,
            catalog,
            reader,
        })
    }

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
                    return Self::from_direct(Arc::new(store));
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
                    return Self::from_direct(Arc::new(s3));
                }
                StoreUrl::Gateway(_) => {
                    return Self::open_gateway(raw_url, creds, pack_cache.clone());
                }
                StoreUrl::Gs { bucket, prefix } => {
                    let s3 = S3Store::from_config(gcs_s3_config(bucket, prefix)?).await;
                    return Self::from_direct(Arc::new(s3));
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
            client: Arc::new(client),
            pack_cache,
        })
    }

    pub(super) fn require_direct(&self, cmd: &str) -> Result<Arc<dyn ObjectStore>, CliError> {
        match self {
            Self::Direct { store, .. } => Ok(Arc::clone(store)),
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
            Self::Direct { store, .. } => {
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

    /// Reads the cryptographically verified active L1 manifest summary for
    /// `domain`, if one has been published.
    pub(super) async fn get_catalog_manifest(
        &self,
        domain: &Domain,
        selector: Option<&Selector>,
    ) -> Result<Option<ActiveManifestInfo>, CliError> {
        match self {
            Self::Direct { catalog, .. } => {
                let state = catalog
                    .resolve_domain(domain)
                    .await
                    .map_err(map_store_error)?;
                let Some(manifest) = state.manifest else {
                    return Ok(None);
                };
                let snapshot_seq = state
                    .snapshot
                    .as_ref()
                    .map_or(manifest.seq, |snap| snap.manifest_seq);
                let timestamp_now = state
                    .timestamp
                    .as_ref()
                    .map(|ts| ts.issued_at)
                    .or(Some(manifest.created_at));
                Ok(Some(ActiveManifestInfo {
                    epoch: manifest.compactor_epoch,
                    seq: manifest.seq,
                    hotcache_digest: manifest.hotcache_hash,
                    snapshot_seq,
                    timestamp_now,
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

    /// Resolves all active heads for `name` under `domain`, applying
    /// tier-scoped selector filtering, tombstone suppression, active recall
    /// filtering, commit-DAG antichain resolution for branches/jobs, and
    /// first-wins resolution for tags.
    pub(super) async fn resolve_ref_heads(
        &self,
        domain: &Domain,
        name: &RefName,
        selector: Option<&Selector>,
    ) -> Result<Vec<Digest>, CliError> {
        let mut loader = self.open_loader(domain).await?;
        self.resolve_ref_heads_with_loader(domain, name, &mut loader, selector)
            .await
    }

    /// Resolves the primary active commit digest of `name` using an already-open
    /// demand-driven [`ObjectLoader`].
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

    /// Resolves all active heads for `name` under `domain`, reusing `loader`
    /// so only candidate commits and their ancestors are fetched on demand.
    pub(super) async fn resolve_ref_heads_with_loader(
        &self,
        domain: &Domain,
        name: &RefName,
        loader: &mut ObjectLoader,
        selector: Option<&Selector>,
    ) -> Result<Vec<Digest>, CliError> {
        let key_bytes = name.render().into_bytes();
        let default_sel = default_permissive_selector();
        let eff_sel = selector.unwrap_or(&default_sel);
        let ordered_tiers = sort_tiers_desc(&eff_sel.tiers);

        let (all_variants, recalls) = match self {
            Self::Direct { catalog, .. } => {
                let state = catalog
                    .resolve_domain(domain)
                    .await
                    .map_err(map_store_error)?;
                let records = catalog
                    .get_all_records_in_state(&state, REFS_NAMESPACE, &key_bytes)
                    .await
                    .map_err(map_store_error)?;
                if records.is_empty() {
                    return Ok(Vec::new());
                }
                let refs: Vec<&Record> = records.iter().collect();
                (variants_from_records(&refs), state.recalls)
            }
            Self::Gateway { client, .. } => {
                let rows_opt = client
                    .catalog_get_all(domain, REFS_NAMESPACE, &key_bytes, selector)
                    .await
                    .map_err(map_store_error)?;
                let Some((rows, _)) = rows_opt else {
                    return Ok(Vec::new());
                };
                let variants: Vec<Variant> = rows
                    .into_iter()
                    .map(|row| Variant {
                        ns: REFS_NAMESPACE.to_vec(),
                        key: key_bytes.clone(),
                        variant_id: row.variant_id,
                        content_id: row.content_id,
                        unsigned_payload_hash: Digest::ZERO,
                        writer_token_id: Digest::ZERO,
                        raw_signature: Vec::new(),
                        labels: row.labels,
                        attested_at: row.attested_at,
                        metadata: row.metadata,
                        kind: row.kind,
                    })
                    .collect();
                (variants, RecallSet::empty())
            }
        };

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

        let seeds: Vec<Digest> = named
            .iter()
            .filter_map(|b| match b.op {
                RefOp::Advance { commit_id, .. } => Some(commit_id),
                RefOp::Delete { .. } => None,
            })
            .collect();
        let ancestors = loader.load_commit_ancestors(&seeds).await?;
        let ancestors_of =
            |cid: &Digest| -> Vec<Digest> { ancestors.get(cid).cloned().unwrap_or_default() };

        Ok(resolve_branch_heads_from_tiers(
            &eff_sel.required_local,
            &recalls,
            &ancestors_of,
            &all_variants,
            &named,
            &ordered_tiers,
        ))
    }

    /// Opens an on-demand [`ObjectLoader`] for `domain`.
    ///
    /// - Direct stores use [`DemandPackReader`] (`pack-dir` + WAL delta `.idx`
    ///   + `get_range`) with lazy `.idx` fallback for uncompacted main packs.
    /// - Gateway stores discover packs dynamically via
    ///   [`HttpGatewayClient::list_packs`] merged with [`GatewayPackCache`],
    ///   fetch `.idx` lazily, and issue ranged `GET /v1/<domain>/packs/<id>`
    ///   reads into a bounded LRU cache.
    pub(super) async fn open_loader(&self, domain: &Domain) -> Result<ObjectLoader, CliError> {
        match self {
            Self::Direct {
                store,
                catalog,
                reader,
            } => Ok(ObjectLoader::Direct(
                DirectObjectLoader::open_with_catalog(
                    Arc::clone(store),
                    Arc::clone(catalog),
                    Arc::clone(reader),
                    domain,
                    DEFAULT_LOADER_CACHE_BYTES,
                )
                .await?,
            )),
            Self::Gateway { client, pack_cache } => Ok(ObjectLoader::Gateway(
                GatewayObjectLoader::open(
                    Arc::clone(client),
                    pack_cache.clone(),
                    domain,
                    DEFAULT_LOADER_CACHE_BYTES,
                )
                .await?,
            )),
        }
    }

    /// Resolves the primary active commit digest of `name`, if live.
    pub(super) async fn resolve_ref(
        &self,
        domain: &Domain,
        name: &RefName,
        selector: Option<&Selector>,
    ) -> Result<Option<Digest>, CliError> {
        let heads = self.resolve_ref_heads(domain, name, selector).await?;
        Ok(heads.into_iter().next())
    }

    /// Lists all active `(RefName, primary_commit)` pairs under `domain`
    /// without hydrating unrelated catalog shards or packs.
    pub(super) async fn list_refs(
        &self,
        domain: &Domain,
        selector: Option<&Selector>,
    ) -> Result<Vec<(RefName, Digest)>, CliError> {
        let mut loader = self.open_loader(domain).await?;
        match self {
            Self::Direct { catalog, .. } => {
                let state = catalog
                    .resolve_domain(domain)
                    .await
                    .map_err(map_store_error)?;
                let records = catalog
                    .prefix_scan_all_records_in_state(&state, REFS_NAMESPACE, b"")
                    .await
                    .map_err(map_store_error)?;
                let mut seen_names = BTreeSet::new();
                let mut out = Vec::new();
                for rec in &records {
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
                let mut seen_names = BTreeSet::new();
                let mut out = Vec::new();
                let mut after: Option<Vec<u8>> = None;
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
                    if next_after.is_none() {
                        break;
                    }
                    after = next_after;
                }
                Ok(out)
            }
        }
    }

    /// Queries whether each `(kind, id)` object already exists in `domain`.
    ///
    /// - Direct stores consult [`CatalogClient::locate_object_in_state`]
    ///   (live WAL `.idx` + `pack-dir` shards) without hydrating pack payloads.
    /// - Gateway stores call `POST /v1/<domain>/has` in bounded batches,
    ///   degrading gracefully to `false` if a legacy gateway returns `404`.
    pub(super) async fn has_objects(
        &self,
        domain: &Domain,
        items: &[(Kind, Digest)],
    ) -> Result<Vec<bool>, CliError> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        match self {
            Self::Direct { catalog, .. } => {
                let state = catalog
                    .resolve_domain(domain)
                    .await
                    .map_err(map_store_error)?;
                let mut out = Vec::with_capacity(items.len());
                for &(kind, id) in items {
                    let present = catalog
                        .locate_object_in_state(&state, kind, id)
                        .await
                        .map_err(map_store_error)?
                        .is_some();
                    out.push(present);
                }
                Ok(out)
            }
            Self::Gateway { client, .. } => {
                let mut out = Vec::with_capacity(items.len());
                for chunk in items.chunks(HAS_BATCH_SIZE) {
                    let ids: Vec<Digest> = chunk.iter().map(|(_, d)| *d).collect();
                    match client.has(domain, &ids).await {
                        Ok((bits, _)) => out.extend(bits),
                        Err(StoreError::Http {
                            status: Some(404), ..
                        })
                        | Err(StoreError::GatewayOutcome { status: 404, .. }) => {
                            out.resize(out.len() + chunk.len(), false);
                        }
                        Err(err) => return Err(map_store_error(err)),
                    }
                }
                Ok(out)
            }
        }
    }

    /// Appends one or more entries as a single signed L0 WAL segment for
    /// `creds.writer_id()`, attaching `delta_packs` and retrying on CAS
    /// contention without re-uploading any pack.
    pub(super) async fn append_catalog_wal_with_packs(
        &self,
        domain: &Domain,
        creds: &AuthCreds,
        entries: Vec<WalEntry>,
        delta_packs: &[(Digest, [u8; NONCE_BYTES])],
    ) -> Result<u64, CliError> {
        let now = SystemClock.realtime_secs();
        let writer_id = creds.writer_id();
        let token = creds.wal_token(domain, &writer_id, now)?;
        let sk = SigningKey::from_bytes(&creds.signing_seed);

        match self {
            Self::Direct { store, .. } => {
                let publisher = WalPublisher::new(
                    Arc::new(Arc::clone(store)),
                    domain.clone(),
                    writer_id,
                    token,
                    &sk,
                    Arc::new(SystemClock::new()),
                );
                let published = publisher
                    .publish(entries, delta_packs)
                    .await
                    .map_err(map_store_error)?;
                Ok(published.seq)
            }
            Self::Gateway { client, .. } => {
                let (store_rec, _) = self.load_store_record().await?;
                let catalog_id = store_rec.catalog_id().to_vec();
                let signer_pub = sk.verifying_key().to_bytes().to_vec();
                let entries_root = merkle_root(&entries)
                    .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;

                for attempt in 0..MAX_GATEWAY_WAL_RETRIES {
                    let (next_seq, prev_wal_hash, _store_now) = client
                        .get_wal_head(domain, &writer_id)
                        .await
                        .map_err(map_store_error)?;
                    let mut seg = WalSegment {
                        header: SegmentHeader {
                            catalog_id: catalog_id.clone(),
                            domain: domain.clone(),
                            writer_id: writer_id.clone(),
                            seq: next_seq,
                            prev_wal_hash,
                            base_l1_epoch: 0,
                            delta_packs: Vec::new(),
                            token: token.clone(),
                            segment_merkle_root: entries_root,
                            filter_summary: Vec::new(),
                            signer: signer_pub.clone(),
                            signature: Vec::new(),
                        },
                        entries: entries.clone(),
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
                        WalAppendOutcome::Created { .. } => return Ok(next_seq),
                        WalAppendOutcome::Conflict { .. }
                            if attempt + 1 < MAX_GATEWAY_WAL_RETRIES =>
                        {
                            continue;
                        }
                        WalAppendOutcome::Conflict { .. } => {
                            return Err(CliError::new(
                                Failure::Conflict,
                                format!(
                                    "WAL sequence {next_seq} conflicted on gateway after {MAX_GATEWAY_WAL_RETRIES} attempts"
                                ),
                            ));
                        }
                    }
                }
                Err(CliError::new(
                    Failure::Conflict,
                    "WAL append exhausted CAS retry budget on gateway",
                ))
            }
        }
    }

    /// Appends a single `ns = "refs"` [`RefOp`] entry to the writer's WAL,
    /// attaching `delta_packs`.
    pub(super) async fn append_ref_wal_with_packs(
        &self,
        domain: &Domain,
        creds: &AuthCreds,
        name: &RefName,
        op: RefOp,
        now: u64,
        delta_packs: &[(Digest, [u8; NONCE_BYTES])],
    ) -> Result<u64, CliError> {
        let entry = make_ref_wal_entry(name, op, now)?;
        self.append_catalog_wal_with_packs(domain, creds, vec![entry], delta_packs)
            .await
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
        self.append_ref_wal_with_packs(domain, creds, name, op, now, &[])
            .await
    }

    /// Loads the effective active [`RecallSet`] for `domain` (global, domain,
    /// and verified snapshot recalls in direct mode, failing closed on corrupt
    /// recall files; empty in gateway mode where the gateway enforces recalls
    /// authoritatively).
    pub(super) async fn load_recalls(&self, domain: &Domain) -> Result<RecallSet, CliError> {
        match self {
            Self::Direct { catalog, .. } => {
                let state = catalog
                    .resolve_domain(domain)
                    .await
                    .map_err(map_store_error)?;
                Ok(state.recalls)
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
            Self::Direct { store, .. } => {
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
            Self::Direct { store, .. } => {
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

    /// Uploads a raw sealed TRNPACK blob.
    ///
    /// In gateway mode, handles `202 Accepted` ([`PackPutOutcome::Pending`]) by
    /// polling `POST /v1/<domain>/has` for an object inside the pack with
    /// bounded exponential backoff and failing closed with
    /// [`Failure::Unavailable`] if the pack does not become resolvable.
    pub(super) async fn put_raw_pack(
        &self,
        domain: &Domain,
        pack_bytes: Vec<u8>,
    ) -> Result<Digest, CliError> {
        let pack_id = object_id(Kind::Pack, &pack_bytes);
        match self {
            Self::Direct { store, .. } => {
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
                let probe_id = index_of(&pack_bytes)
                    .ok()
                    .and_then(|idx| idx.rows.first().map(|row| row.id));
                let outcome = client
                    .put_pack(domain, pack_id, Bytes::from(pack_bytes.clone()))
                    .await
                    .map_err(map_store_error)?;
                match outcome {
                    PackPutOutcome::Stored { .. } => {}
                    PackPutOutcome::Pending { .. } => {
                        let Some(probe) = probe_id else {
                            return Err(CliError::new(
                                Failure::Unavailable,
                                format!(
                                    "gateway returned 202 Pending for empty pack {}",
                                    format_digest(&pack_id)
                                ),
                            ));
                        };
                        let mut resolved = false;
                        for &delay_ms in PENDING_POLL_DELAYS_MS {
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                            match client.has(domain, &[probe]).await {
                                Ok((bits, _)) if bits.first().copied() == Some(true) => {
                                    resolved = true;
                                    break;
                                }
                                Ok(_) => continue,
                                Err(err) => return Err(map_store_error(err)),
                            }
                        }
                        if !resolved {
                            return Err(CliError::new(
                                Failure::Unavailable,
                                format!(
                                    "pack {} remained pending on gateway after polling /has",
                                    format_digest(&pack_id)
                                ),
                            ));
                        }
                    }
                }
                pack_cache.record_pack(domain, pack_id, &pack_bytes);
                Ok(pack_id)
            }
        }
    }

    /// Deduplicates via `Has`, Zstd-compresses, seals, and uploads `bodies`
    /// into `domain`, returning `(delta_packs, packs_uploaded)`.
    ///
    /// Direct stores stream objects through [`StreamingPackWriter`] into
    /// writer-scoped WAL delta packs (`<domain>/wal/<writer>/packs/`); gateway
    /// stores batch through [`StreamingPackBatcher`] and upload via
    /// [`Self::put_raw_pack`].
    pub(super) async fn write_delta_packs(
        &self,
        domain: &Domain,
        creds: &AuthCreds,
        bodies: Vec<PackBody>,
    ) -> Result<(Vec<(Digest, [u8; NONCE_BYTES])>, usize), CliError> {
        if bodies.is_empty() {
            return Ok((Vec::new(), 0));
        }

        // Local dedup + store `Has` dedup before packing.
        let mut unique = Vec::with_capacity(bodies.len());
        let mut seen = BTreeSet::new();
        for body in bodies {
            if seen.insert(body.id) {
                unique.push(body);
            }
        }
        let query: Vec<(Kind, Digest)> = unique.iter().map(|b| (b.kind, b.id)).collect();
        let present = self.has_objects(domain, &query).await?;
        let missing: Vec<PackBody> = unique
            .into_iter()
            .zip(present)
            .filter_map(|(body, exists)| (!exists).then_some(body))
            .collect();
        if missing.is_empty() {
            return Ok((Vec::new(), 0));
        }

        let codec = HardenedZstdCodec::default();
        match self {
            Self::Direct { store, .. } => {
                let writer_id = creds.writer_id();
                let mut writer = StreamingPackWriter::new(
                    Arc::new(Arc::clone(store)),
                    Arc::new(OsNonceSource::new()),
                    domain.clone(),
                    writer_id,
                );
                for body in missing {
                    let raw = decode_body_raw(&body, &codec)?;
                    let _ = writer
                        .add_object(body.kind, &raw)
                        .await
                        .map_err(map_store_error)?;
                }
                let uploaded = writer.finish().await.map_err(map_store_error)?;
                let count = uploaded.len();
                let pairs = uploaded.into_iter().map(|p| (p.pack_id, p.nonce)).collect();
                Ok((pairs, count))
            }
            Self::Gateway { .. } => {
                let mut batcher = StreamingPackBatcher::new();
                let mut uploaded_count = 0usize;
                for body in missing {
                    if let Some(sealed) = batcher.push(body)? {
                        let _ = self.put_raw_pack(domain, sealed).await?;
                        uploaded_count += 1;
                    }
                }
                for sealed in batcher.finish()? {
                    let _ = self.put_raw_pack(domain, sealed).await?;
                    uploaded_count += 1;
                }
                Ok((Vec::new(), uploaded_count))
            }
        }
    }

    /// Opens an incremental streaming pack uploader for `cmd_commit`, supporting
    /// `Has` deduplication, Zstd compression, and `SEAL_AT` flushing across
    /// both Direct (`StreamingPackWriter`) and Gateway (`StreamingPackBatcher`)
    /// stores.
    pub(super) fn begin_pack_upload(
        &self,
        domain: &Domain,
        creds: &AuthCreds,
    ) -> PackUploadSession<'_> {
        match self {
            Self::Direct { store, .. } => PackUploadSession::Direct {
                handle: self,
                domain: domain.clone(),
                seen: BTreeSet::new(),
                writer: StreamingPackWriter::new(
                    Arc::new(Arc::clone(store)),
                    Arc::new(OsNonceSource::new()),
                    domain.clone(),
                    creds.writer_id(),
                ),
            },
            Self::Gateway { .. } => PackUploadSession::Gateway {
                handle: self,
                domain: domain.clone(),
                seen: BTreeSet::new(),
                batcher: StreamingPackBatcher::new(),
                uploaded: 0,
            },
        }
    }
}

/// Incremental `Has`-deduplicating, Zstd-compressing pack uploader for
/// streaming commits over either a Direct store or an HTTP Gateway.
pub(super) enum PackUploadSession<'a> {
    Direct {
        handle: &'a StoreHandle,
        domain: Domain,
        seen: BTreeSet<Digest>,
        writer: StreamingPackWriter<Arc<dyn ObjectStore>>,
    },
    Gateway {
        handle: &'a StoreHandle,
        domain: Domain,
        seen: BTreeSet<Digest>,
        batcher: StreamingPackBatcher,
        uploaded: usize,
    },
}

impl PackUploadSession<'_> {
    /// Deduplicates `batch` locally and against the store (`Has`), compresses,
    /// and buffers/flushes any missing objects.
    pub(super) async fn push_batch(
        &mut self,
        batch: Vec<(Kind, Digest, Vec<u8>)>,
    ) -> Result<(), CliError> {
        if batch.is_empty() {
            return Ok(());
        }
        let (handle, domain, seen) = match self {
            Self::Direct {
                handle,
                domain,
                seen,
                ..
            }
            | Self::Gateway {
                handle,
                domain,
                seen,
                ..
            } => (*handle, domain.clone(), seen),
        };

        let mut fresh = Vec::with_capacity(batch.len());
        for (kind, id, raw) in batch {
            if seen.insert(id) {
                fresh.push((kind, id, raw));
            }
        }
        if fresh.is_empty() {
            return Ok(());
        }

        let query: Vec<(Kind, Digest)> = fresh.iter().map(|(k, id, _)| (*k, *id)).collect();
        let present = handle.has_objects(&domain, &query).await?;

        match self {
            Self::Direct { writer, .. } => {
                for ((kind, _id, raw), exists) in fresh.into_iter().zip(present) {
                    if exists {
                        continue;
                    }
                    let _ = writer
                        .add_object(kind, &raw)
                        .await
                        .map_err(map_store_error)?;
                }
            }
            Self::Gateway {
                handle,
                domain,
                batcher,
                uploaded,
                ..
            } => {
                for ((kind, id, raw), exists) in fresh.into_iter().zip(present) {
                    if exists {
                        continue;
                    }
                    if let Some(sealed) = batcher.push(PackBody {
                        kind,
                        id,
                        codec: PackCodec::Raw,
                        stored: raw,
                    })? {
                        let _ = handle.put_raw_pack(domain, sealed).await?;
                        *uploaded += 1;
                    }
                }
            }
        }
        Ok(())
    }

    /// Flushes all remaining buffered data and metadata packs, returning
    /// `(delta_packs, packs_uploaded)`.
    pub(super) async fn finish(
        self,
    ) -> Result<(Vec<(Digest, [u8; NONCE_BYTES])>, usize), CliError> {
        match self {
            Self::Direct { writer, .. } => {
                let uploaded = writer.finish().await.map_err(map_store_error)?;
                let count = uploaded.len();
                let pairs = uploaded.into_iter().map(|p| (p.pack_id, p.nonce)).collect();
                Ok((pairs, count))
            }
            Self::Gateway {
                handle,
                domain,
                batcher,
                mut uploaded,
                ..
            } => {
                for sealed in batcher.finish()? {
                    let _ = handle.put_raw_pack(&domain, sealed).await?;
                    uploaded += 1;
                }
                Ok((Vec::new(), uploaded))
            }
        }
    }
}

pub(super) fn make_ref_wal_entry(
    name: &RefName,
    op: RefOp,
    now: u64,
) -> Result<WalEntry, CliError> {
    let content_id = match &op {
        RefOp::Advance { commit_id, .. } => *commit_id,
        RefOp::Delete { .. } => GENESIS_HASH,
    };
    let metadata =
        encode_ref_op(&op).map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    Ok(WalEntry {
        ns: REFS_NAMESPACE.to_vec(),
        key: name.render().into_bytes(),
        content_id,
        metadata,
        attested_at: now,
        kind: EntryKind::Live,
    })
}

fn decode_body_raw(body: &PackBody, codec: &HardenedZstdCodec) -> Result<Vec<u8>, CliError> {
    match body.codec {
        PackCodec::Raw => Ok(body.stored.clone()),
        PackCodec::Zstd => decode_and_verify_body(body, codec)
            .map_err(|err| CliError::new(Failure::Corrupt, err.to_string())),
    }
}

fn compress_pack_body(mut body: PackBody, codec: &HardenedZstdCodec) -> PackBody {
    if body.codec == PackCodec::Raw
        && body.stored.len() >= MIN_COMPRESS_BYTES
        && let Ok(compressed) = codec.compress(&body.stored)
        && compressed.len() < body.stored.len()
    {
        body.codec = PackCodec::Zstd;
        body.stored = compressed;
    }
    body
}

/// Bounded-memory pack batcher separating `PackFlag::Data` (`Kind::Chunk`) from
/// `PackFlag::Metadata` (`Kind::Manifest | Kind::Node | Kind::Commit | Kind::Pack | Kind::Token`),
/// deduplicating repeated object digests within a stream, Zstd-compressing
/// compressible payloads, and sealing packs as soon as accumulated frame bytes
/// reach [`SEAL_AT`] (32 MiB).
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

    /// Pushes one [`PackBody`] into the matching data or metadata batch,
    /// applying Zstd compression when it reduces frame size.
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
        let body = compress_pack_body(body, &HardenedZstdCodec::default());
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
    /// them.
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
        StoreError::Format(_)
        | StoreError::Wire(_)
        | StoreError::Catalog(_)
        | StoreError::InvalidResponse { .. }
        | StoreError::Authz(_) => CliError::new(Failure::Corrupt, err.to_string()),
        _ => CliError::new(Failure::Unavailable, err.to_string()),
    }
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

/// Evaluates branch head resolution across ordered selector tiers, applying
/// `satisfies_tier`, active-tier tombstone suppression (`tombstone_supersedes`
/// and `variant_better`), and recall filtering *before* returning the winning
/// tier's primary head followed by any concurrent antichain heads in that same
/// tier.
pub(super) fn resolve_branch_heads_from_tiers<F>(
    required_local: &[ScopedLabel],
    recalls: &RecallSet,
    ancestors_of: &F,
    all_key_variants: &[Variant],
    named: &[RefBinding],
    tiers: &[Tier],
) -> Vec<Digest>
where
    F: Fn(&Digest) -> Vec<Digest>,
{
    select_tiered(
        |tier| {
            let tier_bindings: Vec<RefBinding> = named
                .iter()
                .filter(|b| b.variant.satisfies_tier(required_local, tier))
                .cloned()
                .collect();
            let tier_raw: Vec<&Variant> = all_key_variants
                .iter()
                .filter(|v| v.satisfies_tier(required_local, tier))
                .collect();
            let tier_tombs =
                active_tier_tombstones(required_local, recalls, tier, all_key_variants);

            // Drop pre-tombstone bindings BEFORE computing `active_heads` so
            // pre-tombstone descendants or deletes cannot leak or kill
            // post-tombstone recreation at an ancestor commit.
            let live_bindings: Vec<RefBinding> = tier_bindings
                .iter()
                .filter(|b| {
                    !tier_tombs
                        .iter()
                        .any(|tomb| tombstone_supersedes(tomb, &b.variant))
                })
                .cloned()
                .collect();

            let heads: Vec<RefBinding> = active_heads(ancestors_of, recalls, &live_bindings)
                .into_iter()
                .filter(|h| {
                    !tier_tombs
                        .iter()
                        .any(|tomb| variant_better(tomb, &h.variant))
                })
                .collect();

            let head_variants: Vec<Variant> = heads.iter().map(|h| h.variant.clone()).collect();
            match pick_best_variant(&head_variants) {
                Some(winner) => {
                    let mut out = vec![winner.content_id];
                    for binding in &heads {
                        if let RefOp::Advance { commit_id, .. } = binding.op
                            && !out.contains(&commit_id)
                        {
                            out.push(commit_id);
                        }
                    }
                    TierOutcome::Selected(out)
                }
                None => {
                    let had_delete = live_bindings.iter().any(|b| match b.op {
                        RefOp::Delete { .. } => {
                            !is_recalled(recalls, &b.variant) && b.variant.kind == EntryKind::Live
                        }
                        RefOp::Advance { .. } => false,
                    });
                    let had_recalled = tier_bindings.iter().any(|b| match b.op {
                        RefOp::Advance { .. } => is_recalled(recalls, &b.variant),
                        RefOp::Delete { .. } => false,
                    }) || tier_raw.iter().any(|v| is_recalled(recalls, v));
                    classify_empty_tier(had_delete || !tier_tombs.is_empty(), had_recalled)
                }
            }
        },
        tiers,
    )
    .unwrap_or_default()
}

/// Checks every object and commit token in `closure` against `recalls_sets`
/// (`ContentDigest`, `UnsignedPayload`, and `TokenId`), failing closed with
/// [`Failure::Refused`] on any match.
pub(super) fn check_closure_recalls(
    action: &str,
    root_commit: &Digest,
    closure: &BTreeMap<Digest, (Kind, Vec<u8>)>,
    recall_sets: &[&RecallSet],
) -> Result<(), CliError> {
    for (id, (kind, raw)) in closure {
        for recalls in recall_sets {
            let digest_recalled = recalls.entries.iter().any(|r| {
                matches!(
                    r.target,
                    RecallTarget::ContentDigest(d) | RecallTarget::UnsignedPayload(d) if d == *id
                )
            });
            if digest_recalled {
                return Err(CliError::new(
                    Failure::Refused,
                    format!(
                        "cannot {action} {}: object {} is recalled",
                        format_digest(root_commit),
                        format_digest(id)
                    ),
                ));
            }
        }

        if *kind == Kind::Commit {
            let commit = decode_commit(raw)
                .map_err(|err| CliError::new(Failure::Corrupt, format!("decode commit: {err}")))?;
            if commit.token != Digest::ZERO {
                for recalls in recall_sets {
                    let token_recalled = recalls.entries.iter().any(|r| {
                        matches!(
                            r.target,
                            RecallTarget::TokenId { id: tok_id, .. } if tok_id == commit.token
                        )
                    });
                    if token_recalled {
                        return Err(CliError::new(
                            Failure::Refused,
                            format!(
                                "cannot {action} {}: commit {} authored by recalled token {}",
                                format_digest(root_commit),
                                format_digest(id),
                                format_digest(&commit.token)
                            ),
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Demand-driven, range-backed TRNPACK object loader over an [`ObjectStore`].
///
/// When opened through the CLI store handle, resolves objects through
/// [`DemandPackReader`] (`pack-dir` Prolly shards + live WAL delta `.idx` +
/// [`ObjectStore::get_range`]) without scanning `<domain>/packs/`, lazily
/// indexing uncompacted main-pack `.idx` files only on a cache miss.
///
/// Verified objects are retained in a deterministic bounded-memory LRU cache
/// (default [`DEFAULT_LOADER_CACHE_BYTES`]) so read-only CLI commands never
/// download or buffer unrelated packs.
pub struct DirectObjectLoader {
    store: Arc<dyn ObjectStore>,
    domain: Domain,
    reader: Option<Arc<DemandPackReader<Arc<dyn ObjectStore>>>>,
    states: Vec<ResolvedDomainCatalog>,
    fallback_indexed: bool,
    locations: BTreeMap<Digest, (String, IndexRow)>,
    codec: HardenedZstdCodec,
    cache: ByteBudgetLru<Digest, (Kind, Vec<u8>)>,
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
            domain: domain.clone(),
            reader: None,
            states: Vec::new(),
            fallback_indexed: true,
            locations,
            codec: HardenedZstdCodec::default(),
            cache: ByteBudgetLru::new(max_cache_bytes),
        })
    }

    /// Opens a catalog-backed [`DirectObjectLoader`] that resolves objects via
    /// [`DemandPackReader`] (`pack-dir` + WAL `.idx` + `get_range`) without
    /// scanning `<domain>/packs/` unless an uncompacted main pack is needed.
    async fn open_with_catalog(
        store: Arc<dyn ObjectStore>,
        catalog: Arc<CatalogClient<Arc<dyn ObjectStore>>>,
        reader: Arc<DemandPackReader<Arc<dyn ObjectStore>>>,
        domain: &Domain,
        max_cache_bytes: usize,
    ) -> Result<Self, CliError> {
        let mut states = vec![
            catalog
                .resolve_domain(domain)
                .await
                .map_err(map_store_error)?,
        ];
        if *domain != Domain::Public {
            states.push(
                catalog
                    .resolve_domain(&Domain::Public)
                    .await
                    .map_err(map_store_error)?,
            );
        }
        Ok(Self {
            store,
            domain: domain.clone(),
            reader: Some(reader),
            states,
            fallback_indexed: false,
            locations: BTreeMap::new(),
            codec: HardenedZstdCodec::default(),
            cache: ByteBudgetLru::new(max_cache_bytes),
        })
    }

    async fn ensure_fallback_indexed(&mut self) -> Result<(), CliError> {
        if self.fallback_indexed {
            return Ok(());
        }
        Self::index_domain_packs(self.store.as_ref(), &self.domain, &mut self.locations).await?;
        if self.domain != Domain::Public {
            Self::index_domain_packs(self.store.as_ref(), &Domain::Public, &mut self.locations)
                .await?;
        }
        self.fallback_indexed = true;
        Ok(())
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

    /// Returns whether `id` is indexed in any already-scanned `.idx` file
    /// without fetching any pack bytes.
    #[must_use]
    pub fn contains(&self, id: &Digest) -> bool {
        self.locations.contains_key(id)
    }

    /// Returns the total number of indexed objects in the fallback `.idx` map.
    #[must_use]
    pub fn indexed_count(&self) -> usize {
        self.locations.len()
    }

    async fn get_from_fallback_index(
        &mut self,
        id: &Digest,
    ) -> Result<Option<(Kind, Vec<u8>)>, CliError> {
        self.ensure_fallback_indexed().await?;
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
        let cost = raw.len();
        self.cache.insert(*id, (body.kind, raw.clone()), cost);
        Ok(Some((body.kind, raw)))
    }

    /// Fetches, decompresses, and cryptographically verifies the object of
    /// known `kind` and `id` via [`DemandPackReader`] (with lazy fallback to
    /// uncompacted main packs).
    pub(super) async fn get_kind(
        &mut self,
        kind: Kind,
        id: &Digest,
    ) -> Result<Option<(Kind, Vec<u8>)>, CliError> {
        if let Some(hit) = self.cache.get_cloned(id) {
            return Ok(Some(hit));
        }
        if let Some(reader) = &self.reader {
            for state in &self.states {
                if let Some(bytes) = reader
                    .get_object_in_state(state, kind, *id)
                    .await
                    .map_err(map_store_error)?
                {
                    let raw = bytes.to_vec();
                    let cost = raw.len();
                    self.cache.insert(*id, (kind, raw.clone()), cost);
                    return Ok(Some((kind, raw)));
                }
            }
        }
        self.get_from_fallback_index(id).await
    }

    /// Fetches, decompresses, and cryptographically verifies the single object
    /// `id` via [`ObjectStore::get_range`], using the bounded LRU cache on hits.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the store range read fails or the frame fails
    /// decompression, size bounds, or BLAKE3 digest verification.
    pub async fn get(&mut self, id: &Digest) -> Result<Option<(Kind, Vec<u8>)>, CliError> {
        if let Some(hit) = self.cache.get_cloned(id) {
            return Ok(Some(hit));
        }
        if let Some(reader) = &self.reader {
            for kind in [Kind::Chunk, Kind::Node, Kind::Commit, Kind::Manifest] {
                for state in &self.states {
                    if let Some(bytes) = reader
                        .get_object_in_state(state, kind, *id)
                        .await
                        .map_err(map_store_error)?
                    {
                        let raw = bytes.to_vec();
                        let cost = raw.len();
                        self.cache.insert(*id, (kind, raw.clone()), cost);
                        return Ok(Some((kind, raw)));
                    }
                }
            }
        }
        self.get_from_fallback_index(id).await
    }

    /// Loads and decodes a single [`StoredCommit`] on demand.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the commit is absent or malformed.
    pub async fn load_commit(&mut self, id: &Digest) -> Result<StoredCommit, CliError> {
        let (_, raw) = self.get_kind(Kind::Commit, id).await?.ok_or_else(|| {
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
            let Some((Kind::Node, raw)) = self.get_kind(Kind::Node, &nid).await? else {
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
                if let Some((_, raw)) = self.get_kind(Kind::Chunk, id).await? {
                    objs.insert(*id, raw);
                }
            }
            ContentRef::Chunked(manifest_id) => {
                if let Some((_, raw)) = self.get_kind(Kind::Manifest, manifest_id).await? {
                    if let Ok(m) = decode_manifest(&raw) {
                        for (chunk_id, _) in m.chunks {
                            if !objs.contains_key(&chunk_id)
                                && let Some((_, chunk_raw)) =
                                    self.get_kind(Kind::Chunk, &chunk_id).await?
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
        let max_bytes = self.cache.max_bytes();
        let placeholder = Self {
            store: Arc::clone(&self.store),
            domain: self.domain.clone(),
            reader: None,
            states: Vec::new(),
            fallback_indexed: true,
            locations: BTreeMap::new(),
            codec: HardenedZstdCodec::default(),
            cache: ByteBudgetLru::new(max_bytes),
        };
        let mut wrapper = ObjectLoader::Direct(std::mem::replace(self, placeholder));
        let res = wrapper.checkout_tree_streaming(target_path, tree).await;
        if let ObjectLoader::Direct(restored) = wrapper {
            *self = restored;
        }
        res
    }
}

/// Demand-driven, range-backed TRNPACK loader over an HTTP gateway.
///
/// Discovers pack digests dynamically via [`HttpGatewayClient::list_packs`]
/// merged with [`GatewayPackCache::known_pack_ids`], indexes any locally cached
/// `.pack` files with zero HTTP round-trips, and lazily fetches `.idx` files
/// and exact frame byte ranges (`206 Partial Content`) for remote packs,
/// degrading gracefully to cached full-pack `GET` on legacy gateways that do
/// not serve `.idx` or `Range`.
pub(super) struct GatewayObjectLoader {
    client: Arc<HttpGatewayClient>,
    pack_cache: GatewayPackCache,
    unindexed_packs: VecDeque<(Domain, Digest)>,
    locations: BTreeMap<Digest, (Domain, Digest, IndexRow)>,
    local_packs: BTreeMap<(Domain, Digest), PathBuf>,
    index_supported: bool,
    range_supported: bool,
    codec: HardenedZstdCodec,
    cache: ByteBudgetLru<Digest, (Kind, Vec<u8>)>,
}

impl GatewayObjectLoader {
    async fn open(
        client: Arc<HttpGatewayClient>,
        pack_cache: GatewayPackCache,
        domain: &Domain,
        max_cache_bytes: usize,
    ) -> Result<Self, CliError> {
        let mut domains = vec![domain.clone()];
        if *domain != Domain::Public {
            domains.push(Domain::Public);
        }

        let mut loader = Self {
            client,
            pack_cache,
            unindexed_packs: VecDeque::new(),
            locations: BTreeMap::new(),
            local_packs: BTreeMap::new(),
            index_supported: true,
            range_supported: true,
            codec: HardenedZstdCodec::default(),
            cache: ByteBudgetLru::new(max_cache_bytes),
        };

        for dom in domains {
            let mut ids: BTreeSet<Digest> = loader.pack_cache.known_pack_ids(&dom)?;
            if let Ok((discovered, _)) = loader.client.list_packs(&dom).await {
                ids.extend(discovered);
            }
            let dom_str = dom
                .render()
                .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
            let dom_dir = loader.pack_cache.root().join(dom_str);

            for pack_id in ids {
                let pack_path = dom_dir.join(format!("{}.pack", hex_encode(pack_id.as_bytes())));
                if let Ok(cached) = std::fs::read(&pack_path)
                    && object_id(Kind::Pack, &cached) == pack_id
                    && let Ok(index) = index_of(&cached)
                {
                    loader.local_packs.insert((dom.clone(), pack_id), pack_path);
                    for row in index.rows {
                        loader
                            .locations
                            .entry(row.id)
                            .or_insert_with(|| (dom.clone(), pack_id, row));
                    }
                } else {
                    loader.unindexed_packs.push_back((dom.clone(), pack_id));
                }
            }
        }

        Ok(loader)
    }

    async fn fetch_and_index_full_pack(
        &mut self,
        dom: &Domain,
        pack_id: Digest,
    ) -> Result<(), CliError> {
        let Some((fetched, _)) = self
            .client
            .get_pack(dom, pack_id, None)
            .await
            .map_err(map_store_error)?
        else {
            return Ok(());
        };
        let actual = object_id(Kind::Pack, &fetched);
        if actual != pack_id {
            return Err(CliError::new(
                Failure::Corrupt,
                format!(
                    "gateway pack {} digest mismatch (computed {})",
                    format_digest(&pack_id),
                    format_digest(&actual)
                ),
            ));
        }
        let index = index_of(&fetched)
            .map_err(|err| CliError::new(Failure::Corrupt, format!("index gateway pack: {err}")))?;
        self.pack_cache.record_pack(dom, pack_id, &fetched);
        let dom_str = dom
            .render()
            .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
        let pack_path = self
            .pack_cache
            .root()
            .join(dom_str)
            .join(format!("{}.pack", hex_encode(pack_id.as_bytes())));
        self.local_packs.insert((dom.clone(), pack_id), pack_path);
        for row in index.rows {
            self.locations
                .entry(row.id)
                .or_insert_with(|| (dom.clone(), pack_id, row));
        }
        Ok(())
    }

    async fn ensure_indexed_for(&mut self, target: &Digest) -> Result<(), CliError> {
        while !self.locations.contains_key(target) {
            let Some((dom, pack_id)) = self.unindexed_packs.pop_front() else {
                break;
            };
            if self.index_supported {
                match self.client.get_index(&dom, pack_id).await {
                    Ok(Some((index, _))) => {
                        for row in index.rows {
                            self.locations
                                .entry(row.id)
                                .or_insert_with(|| (dom.clone(), pack_id, row));
                        }
                        continue;
                    }
                    Ok(None) => {
                        self.index_supported = false;
                        self.fetch_and_index_full_pack(&dom, pack_id).await?;
                        continue;
                    }
                    Err(err) => return Err(map_store_error(err)),
                }
            }
            self.fetch_and_index_full_pack(&dom, pack_id).await?;
        }
        Ok(())
    }

    fn read_frame_from_local(
        path: &Path,
        offset: u64,
        frame_len: u64,
    ) -> Result<Vec<u8>, CliError> {
        let len_usize = usize::try_from(frame_len)
            .map_err(|_| CliError::new(Failure::Corrupt, "pack frame length exceeds usize"))?;
        let mut file = File::open(path).map_err(|err| {
            CliError::new(
                Failure::Unavailable,
                format!("open cached pack {}: {err}", path.display()),
            )
        })?;
        file.seek(SeekFrom::Start(offset)).map_err(|err| {
            CliError::new(
                Failure::Corrupt,
                format!("seek cached pack {}: {err}", path.display()),
            )
        })?;
        let mut buf = vec![0u8; len_usize];
        file.read_exact(&mut buf).map_err(|err| {
            CliError::new(
                Failure::Corrupt,
                format!("read cached pack {}: {err}", path.display()),
            )
        })?;
        Ok(buf)
    }

    async fn get(&mut self, id: &Digest) -> Result<Option<(Kind, Vec<u8>)>, CliError> {
        if let Some(hit) = self.cache.get_cloned(id) {
            return Ok(Some(hit));
        }

        self.ensure_indexed_for(id).await?;
        let Some((dom, pack_id, row)) = self.locations.get(id).cloned() else {
            return Ok(None);
        };
        let frame_len = (FRAME_HEADER_SIZE as u64)
            .checked_add(row.length)
            .ok_or_else(|| CliError::new(Failure::Corrupt, "pack frame length overflow"))?;

        let frame_bytes = if let Some(path) = self.local_packs.get(&(dom.clone(), pack_id)) {
            Self::read_frame_from_local(path, row.offset, frame_len)?
        } else if self.range_supported {
            let range = ByteRange {
                offset: row.offset,
                length: frame_len,
            };
            match self.client.get_pack(&dom, pack_id, Some(range)).await {
                Ok(Some((bytes, _))) => bytes.to_vec(),
                Ok(None) => return Ok(None),
                Err(StoreError::InvalidResponse { .. }) => {
                    self.range_supported = false;
                    self.fetch_and_index_full_pack(&dom, pack_id).await?;
                    let Some(path) = self.local_packs.get(&(dom.clone(), pack_id)) else {
                        return Ok(None);
                    };
                    Self::read_frame_from_local(path, row.offset, frame_len)?
                }
                Err(err) => return Err(map_store_error(err)),
            }
        } else {
            self.fetch_and_index_full_pack(&dom, pack_id).await?;
            let Some(path) = self.local_packs.get(&(dom.clone(), pack_id)) else {
                return Ok(None);
            };
            Self::read_frame_from_local(path, row.offset, frame_len)?
        };

        let body = extract_frame(&frame_bytes).ok_or_else(|| {
            CliError::new(
                Failure::Corrupt,
                format!(
                    "malformed gateway pack frame header for {} in {}",
                    format_digest(id),
                    format_digest(&pack_id)
                ),
            )
        })?;
        if body.kind != row.kind || body.id != *id {
            return Err(CliError::new(
                Failure::Corrupt,
                format!(
                    "gateway pack frame header mismatch for {} in {}",
                    format_digest(id),
                    format_digest(&pack_id)
                ),
            ));
        }
        let raw = decode_and_verify_body(&body, &self.codec).map_err(|err| {
            CliError::new(
                Failure::Corrupt,
                format!("verify object {}: {err}", format_digest(id)),
            )
        })?;
        let cost = raw.len();
        self.cache.insert(*id, (body.kind, raw.clone()), cost);
        Ok(Some((body.kind, raw)))
    }
}

/// Demand-driven object loader over either a direct [`DirectObjectLoader`] or
/// a ranged [`GatewayObjectLoader`].
pub(super) enum ObjectLoader {
    Direct(DirectObjectLoader),
    Gateway(GatewayObjectLoader),
}

impl ObjectLoader {
    pub(super) async fn get_kind(
        &mut self,
        kind: Kind,
        id: &Digest,
    ) -> Result<Option<(Kind, Vec<u8>)>, CliError> {
        match self {
            Self::Direct(loader) => loader.get_kind(kind, id).await,
            Self::Gateway(loader) => loader.get(id).await,
        }
    }

    pub(super) async fn load_commit(&mut self, id: &Digest) -> Result<StoredCommit, CliError> {
        let (_, raw) = self.get_kind(Kind::Commit, id).await?.ok_or_else(|| {
            CliError::new(
                Failure::NotFound,
                format!("commit {} not found", format_digest(id)),
            )
        })?;
        decode_commit(&raw)
            .map_err(|err| CliError::new(Failure::Corrupt, format!("decode commit: {err}")))
    }

    pub(super) async fn load_tree(&mut self, tree_id: &Digest) -> Result<Node, CliError> {
        match self {
            Self::Direct(loader) => loader.load_tree(tree_id).await,
            Self::Gateway(_) => {
                let mut node_bodies: BTreeMap<Digest, Vec<u8>> = BTreeMap::new();
                let mut queue: VecDeque<Digest> = VecDeque::new();
                queue.push_back(*tree_id);

                while let Some(nid) = queue.pop_front() {
                    if node_bodies.contains_key(&nid) {
                        continue;
                    }
                    let Some((Kind::Node, raw)) = self.get_kind(Kind::Node, &nid).await? else {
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
        }
    }

    /// Loads ONLY the commits reachable from `seeds` and computes their
    /// transitive ancestor map for branch head resolution.
    pub(super) async fn load_commit_ancestors(
        &mut self,
        seeds: &[Digest],
    ) -> Result<BTreeMap<Digest, Vec<Digest>>, CliError> {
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
            if let Some((Kind::Commit, raw)) = self.get_kind(Kind::Commit, &cid).await?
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

    /// Walks ONLY the commits reachable from `seeds` and builds a topological
    /// [`History<Digest>`] for merge-base computation without hydrating the
    /// whole store.
    pub(super) async fn build_commit_history_digests_from(
        &mut self,
        seeds: &[Digest],
    ) -> Result<History<Digest>, CliError> {
        let mut pending = BTreeMap::new();
        let mut queue = VecDeque::new();
        let mut visited = BTreeSet::new();
        for &seed in seeds {
            if visited.insert(seed) {
                queue.push_back(seed);
            }
        }
        while let Some(cid) = queue.pop_front() {
            let Ok(commit) = self.load_commit(&cid).await else {
                continue;
            };
            for &p in &commit.parents {
                if visited.insert(p) {
                    queue.push_back(p);
                }
            }
            pending.insert(cid, commit);
        }
        Ok(insert_commits_topological(pending))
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
    /// `root_commit`, fetching each visited object on demand by its exact
    /// [`Kind`].
    pub(super) async fn collect_commit_closure(
        &mut self,
        root_commit: Digest,
    ) -> Result<BTreeMap<Digest, (Kind, Vec<u8>)>, CliError> {
        let mut closure: BTreeMap<Digest, (Kind, Vec<u8>)> = BTreeMap::new();
        let mut queue: VecDeque<(Kind, Digest)> = VecDeque::new();
        queue.push_back((Kind::Commit, root_commit));

        while let Some((expected_kind, id)) = queue.pop_front() {
            if closure.contains_key(&id) {
                continue;
            }
            let Some((kind, raw)) = self.get_kind(expected_kind, &id).await? else {
                return Err(CliError::new(
                    Failure::Corrupt,
                    format!(
                        "missing reachable object {} while walking commit closure",
                        format_digest(&id)
                    ),
                ));
            };
            if kind != expected_kind {
                return Err(CliError::new(
                    Failure::Corrupt,
                    format!(
                        "object {} kind mismatch: expected {expected_kind:?}, got {kind:?}",
                        format_digest(&id)
                    ),
                ));
            }
            let children: Vec<(Kind, Digest)> = match kind {
                Kind::Commit => {
                    let commit = decode_commit(&raw)
                        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                    let mut kids: Vec<(Kind, Digest)> = commit
                        .parents
                        .into_iter()
                        .map(|p| (Kind::Commit, p))
                        .collect();
                    kids.push((Kind::Node, commit.tree));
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
                                    content: ContentRef::Inline(d),
                                    ..
                                } => Some((Kind::Chunk, d)),
                                StoredEntry::File {
                                    content: ContentRef::Chunked(d),
                                    ..
                                } => Some((Kind::Manifest, d)),
                                StoredEntry::Dir(d) => Some((Kind::Node, d)),
                                StoredEntry::Symlink(_) => None,
                            })
                            .collect(),
                        StoredNode::Inner { children, .. } => {
                            children.into_iter().map(|c| (Kind::Node, c.id)).collect()
                        }
                    }
                }
                Kind::Manifest => {
                    let m = decode_manifest(&raw)
                        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                    m.chunks
                        .into_iter()
                        .map(|(d, _)| (Kind::Chunk, d))
                        .collect()
                }
                Kind::Chunk | Kind::Token | Kind::Pack => Vec::new(),
            };
            closure.insert(id, (kind, raw));
            for (child_kind, child_id) in children {
                if !closure.contains_key(&child_id) {
                    queue.push_back((child_kind, child_id));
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

        let (req_tx, mut req_rx) = tokio::sync::mpsc::channel::<(Kind, Digest, FetchReply)>(1);
        let target_owned = target_path.to_path_buf();
        let tree_owned = tree.clone();

        let join = tokio::task::spawn_blocking(move || {
            let fetch_object =
                |kind: Kind, id: Digest| -> Result<Option<(Kind, Vec<u8>)>, CheckoutError> {
                    let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
                    req_tx.blocking_send((kind, id, reply_tx)).map_err(|_| {
                        CheckoutError::Content("object loader channel closed".to_owned())
                    })?;
                    let res = reply_rx.recv().map_err(|_| {
                        CheckoutError::Content("object loader dropped reply channel".to_owned())
                    })?;
                    res.map_err(|err| CheckoutError::Content(err.message))
                };

            execute_checkout_streaming(&target_owned, &tree_owned, |cref, file| match *cref {
                ContentRef::Inline(chunk_id) => {
                    let Some((kind, raw)) = fetch_object(Kind::Chunk, chunk_id)? else {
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
                    let Some((kind, raw)) = fetch_object(Kind::Manifest, manifest_id)? else {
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
                        let Some((ckind, chunk_raw)) = fetch_object(Kind::Chunk, chunk_id)? else {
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

        while let Some((kind, id, reply_tx)) = req_rx.recv().await {
            let res = self.get_kind(kind, &id).await;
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
    selector: Option<&Selector>,
) -> Result<Digest, CliError> {
    match rev {
        Rev::Commit(id) => Ok(*id),
        Rev::Ref(name) => store
            .resolve_ref(domain, name, selector)
            .await?
            .ok_or_else(|| {
                CliError::new(
                    Failure::NotFound,
                    format!("ref {} not found", name.render()),
                )
            }),
    }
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

#[cfg(test)]
mod tests {
    use terrane_catalog::provenance::Tier;

    use super::*;

    fn make_binding(
        name: &RefName,
        variant_byte: u8,
        commit_byte: u8,
        attested_at: u64,
        kind: EntryKind,
        label: Option<(&[u8], &[u8])>,
    ) -> RefBinding {
        let commit_id = Digest::new([commit_byte; 32]);
        let op = RefOp::Advance {
            commit_id,
            parents: Vec::new(),
        };
        let labels = label
            .map(|(k, v)| {
                vec![ScopedLabel {
                    scope: TrustScope::Origin,
                    key: k.to_vec(),
                    value: v.to_vec(),
                }]
            })
            .unwrap_or_default();
        RefBinding {
            name: name.clone(),
            op: op.clone(),
            variant: Variant {
                ns: REFS_NAMESPACE.to_vec(),
                key: name.render().into_bytes(),
                variant_id: Digest::new([variant_byte; 32]),
                content_id: commit_id,
                unsigned_payload_hash: Digest::ZERO,
                writer_token_id: Digest::ZERO,
                raw_signature: Vec::new(),
                labels,
                attested_at,
                metadata: encode_ref_op(&op).unwrap_or_default(),
                kind,
            },
        }
    }

    #[test]
    fn resolve_branch_heads_filters_tombstones_and_unselected_tiers() {
        let Ok(name) = RefName::parse("heads/main") else {
            panic!("valid ref");
        };
        let b_old_tombstoned = make_binding(
            &name,
            0x01,
            0xA1,
            10,
            EntryKind::Live,
            Some((b"env", b"prod")),
        );
        let b_tomb = make_binding(
            &name,
            0x02,
            0xA1,
            20,
            EntryKind::Tombstone,
            Some((b"env", b"prod")),
        );
        let b_prod_live = make_binding(
            &name,
            0x03,
            0xA2,
            30,
            EntryKind::Live,
            Some((b"env", b"prod")),
        );
        let b_dev_other = make_binding(
            &name,
            0x04,
            0xB9,
            40,
            EntryKind::Live,
            Some((b"env", b"dev")),
        );

        let named = vec![
            b_old_tombstoned.clone(),
            b_tomb.clone(),
            b_prod_live.clone(),
            b_dev_other.clone(),
        ];
        let all_variants: Vec<Variant> = named.iter().map(|b| b.variant.clone()).collect();
        let prod_tier = Tier {
            name: b"prod".to_vec(),
            required_labels: vec![ScopedLabel {
                scope: TrustScope::Origin,
                key: b"env".to_vec(),
                value: b"prod".to_vec(),
            }],
            priority: 10,
            allow_fallback_on_miss: false,
            allow_fallback_on_recall: false,
        };

        let heads = resolve_branch_heads_from_tiers(
            &[],
            &RecallSet::empty(),
            &|_| Vec::new(),
            &all_variants,
            &named,
            &[prod_tier],
        );
        // Only the post-tombstone prod commit `0xA2` survives; the pre-tombstone
        // `0xA1` and unselected dev commit `0xB9` are both excluded!
        assert_eq!(heads, vec![Digest::new([0xA2; 32])]);
    }
}
