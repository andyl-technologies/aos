//! Store abstraction for `terrane-job` supporting `file://`, `s3://`, `gs://`,
//! and `https://`/`http://` gateways over unified WAL segments (`ns = "jobs"`
//! and `ns = "refs"`).
//!
//! Direct-mode reads and writes compose [`CatalogClient`], [`DemandPackReader`],
//! [`StreamingPackWriter`], and [`WalPublisher`] so shards never hydrate the
//! full object store and always enforce cryptographic Snapshot, Timestamp, WAL,
//! and fail-closed recall verification.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use ed25519_dalek::{Signer, SigningKey};
use terrane_authz::{
    Grant, Pattern, RootBlock, Token, Verb, WRITER_ID_CLAIM_KEY, issue_token_ed25519,
};
use terrane_catalog::multimap::Record;
use terrane_catalog::provenance::{ScopedLabel, TrustScope, Variant};
use terrane_catalog::recall::{RecallSet, is_recalled};
use terrane_catalog::refs::{RefBinding, active_heads, pick_earliest_variant};
use terrane_catalog::retention::tombstone_supersedes;
use terrane_catalog::wal::{
    EntryKind, SegmentHeader, WalEntry, WalSegment, merkle_root, segment_preimage,
};
use terrane_config::{StoreUrl, parse_store_url};
use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::content::{CborManifestCodec, ManifestCodec as _};
use terrane_core::ident::{format_digest, hex_decode, object_id};
use terrane_core::refs::{REFS_NAMESPACE, RefName, RefOp, RefSpace, decode_ref_op, encode_ref_op};
use terrane_core::tree::Node;
use terrane_format::commit::{
    Ed25519StrictScheme, StoredCommit, decode_commit, encode_commit, sign_commit,
};
use terrane_format::domain::Domain;
use terrane_format::keys::{NONCE_BYTES, StoreKey};
use terrane_format::node::{StoredEntry, StoredNode, decode_node};
use terrane_format::records::{STORE_UUID_LEN, StoreRecord};
use terrane_format::tree_id::{root_id, written_nodes};
use terrane_format::tree_load::tree_load;
use terrane_pack::verify::decode_and_verify_body;
use terrane_pack::{
    FRAME_HEADER_SIZE, HardenedZstdCodec, PackBody, PackCodec, PackFlag, PackIndex, PackScanner,
    SEAL_AT, ZstdCodec, close_pack, decode_index, extract_frame, max_decompressed,
};
use terrane_store::backend::ObjectStore;
use terrane_store::client::{
    ByteBudgetLru, CatalogClient, CatalogClientConfig, DEFAULT_INDEX_CACHE_BYTES,
    DEFAULT_OBJECT_CACHE_BYTES, DemandPackReader, ResolvedDomainCatalog,
};
use terrane_store::clock::{OsNonceSource, SystemClock};
use terrane_store::fs::FsStore;
use terrane_store::http::{HttpGatewayClient, WalAppendOutcome, WalPackPutOutcome};
use terrane_store::s3::{S3Config, S3Store};
use terrane_store::terrane_wire::ByteRange;
use terrane_store::writer::{MAX_WAL_PUBLISH_RETRIES, StreamingPackWriter, WalPublisher};
use url::{Host, Url};

use crate::credentials::JobCredentials;
use crate::pack_cache::GatewayPackCache;
use crate::runner::RunnerError;
use crate::{CursorRecord, JOBS_NAMESPACE, decode_cursor, encode_cursor, job_key};

/// Maximum tree depth when loading commits for job execution or fold-back.
const MAX_TREE_DEPTH: usize = 256;

/// Page size for bounded paginated listings in Direct-mode fallback scans.
const LIST_PAGE_SIZE: usize = 512;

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

fn parse_env_ed25519_keys(var_name: &str) -> Result<Vec<Vec<u8>>, RunnerError> {
    let Ok(raw) = std::env::var(var_name) else {
        return Ok(Vec::new());
    };
    let mut keys = Vec::new();
    for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let bytes = hex_decode(item).map_err(|err| {
            RunnerError::Usage(format!("invalid hex public key in {var_name}: {err}"))
        })?;
        if bytes.len() != 32 {
            return Err(RunnerError::Usage(format!(
                "public key in {var_name} must be 32 bytes (64 hex chars), got {} bytes",
                bytes.len()
            )));
        }
        keys.push(bytes);
    }
    Ok(keys)
}

/// Builds a [`CatalogClientConfig`] from optional environment trust roots
/// (`TERRANE_ISSUER_KEYS`, `TERRANE_SNAPSHOT_KEYS`, `TERRANE_TS_KEYS`).
///
/// # Errors
///
/// Returns [`RunnerError::Usage`] if any configured key environment variable
/// contains malformed hex or a non-32-byte key.
pub fn catalog_config_from_env() -> Result<CatalogClientConfig, RunnerError> {
    Ok(CatalogClientConfig {
        issuer_keys: parse_env_ed25519_keys("TERRANE_ISSUER_KEYS")?,
        snapshot_keys: parse_env_ed25519_keys("TERRANE_SNAPSHOT_KEYS")?,
        ts_keys: parse_env_ed25519_keys("TERRANE_TS_KEYS")?,
        ..CatalogClientConfig::default()
    })
}

/// Validates the transport security policy for a gateway URL.
///
/// - `https://` is always allowed.
/// - `http://` is allowed automatically for loopback hosts (`localhost`,
///   `127.0.0.1`, `::1`, or any loopback IP) and rejected for non-loopback
///   hosts unless `allow_insecure_http` is `true`.
///
/// # Errors
///
/// Returns [`RunnerError::Usage`] when a non-loopback `http://` URL is
/// provided without `allow_insecure_http`, or when the scheme is unsupported.
pub fn validate_gateway_http_policy(
    url: &Url,
    allow_insecure_http: bool,
) -> Result<(), RunnerError> {
    match url.scheme() {
        "https" => Ok(()),
        "http" => {
            let is_loopback = match url.host() {
                Some(Host::Domain(domain)) => domain
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case("localhost"),
                Some(Host::Ipv4(ip)) => ip.is_loopback(),
                Some(Host::Ipv6(ip)) => ip.is_loopback(),
                None => false,
            };
            if is_loopback || allow_insecure_http {
                Ok(())
            } else {
                Err(RunnerError::Usage(format!(
                    "refusing plaintext http:// gateway URL `{url}` for non-loopback host; \
                     use https:// or pass --allow-insecure-http"
                )))
            }
        }
        other => Err(RunnerError::Usage(format!(
            "unsupported gateway URL scheme `{other}`"
        ))),
    }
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

fn map_store_error(err: terrane_store::StoreError) -> RunnerError {
    match err {
        terrane_store::StoreError::InvalidResponse { message } => RunnerError::Corrupt(message),
        terrane_store::StoreError::Format(e) => RunnerError::Corrupt(e.to_string()),
        terrane_store::StoreError::Catalog(e) => RunnerError::Corrupt(e.to_string()),
        terrane_store::StoreError::Authz(e) => RunnerError::Corrupt(e.to_string()),
        other => RunnerError::Unavailable(other.to_string()),
    }
}

fn unpack_one(
    pack_bytes: &[u8],
    codec: &HardenedZstdCodec,
    wanted_kind: Kind,
    wanted_id: Digest,
) -> Result<Option<Bytes>, RunnerError> {
    let frames = PackScanner::scan(pack_bytes)
        .map_err(|err| RunnerError::Corrupt(format!("scan pack: {err}")))?;
    for frame in frames {
        if frame.kind != wanted_kind || frame.id != wanted_id {
            continue;
        }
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
        return Ok(Some(Bytes::from(raw)));
    }
    Ok(None)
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
    let all_pat = Pattern::parse(b"**")
        .ok_or_else(|| RunnerError::Corrupt("static wildcard pattern".to_owned()))?;
    let root = RootBlock {
        subject: writer_id.to_vec(),
        grants: vec![Grant {
            domain: domain.clone(),
            pattern: all_pat,
            verbs: vec![Verb::Read, Verb::Fork, Verb::Commit, Verb::Tag, Verb::Admin],
        }],
        expiry: u64::MAX - 1,
        holder,
        claims: vec![(WRITER_ID_CLAIM_KEY.to_vec(), writer_id.to_vec())],
    };
    issue_token_ed25519(signing_key, root)
        .map_err(|err| RunnerError::Corrupt(format!("issue direct WAL token: {err}")))
}

/// Direct object-store backing state for [`JobStore`].
pub struct DirectJobStore {
    store: Arc<dyn ObjectStore>,
    catalog: Arc<CatalogClient<Arc<dyn ObjectStore>>>,
    reader: Arc<DemandPackReader<Arc<dyn ObjectStore>>>,
    main_indexes: Mutex<ByteBudgetLru<String, PackIndex>>,
    codec: HardenedZstdCodec,
}

impl std::fmt::Debug for DirectJobStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectJobStore")
            .field("catalog", &self.catalog)
            .finish()
    }
}

/// Unified store handle supporting `file://`, `s3://`, `gs://`, and
/// `https://`/`http://` gateways.
pub enum JobStore {
    /// Direct object-store backend (`FsStore` or `S3Store`) backed by
    /// [`CatalogClient`] and [`DemandPackReader`].
    Direct(Box<DirectJobStore>),
    /// Remote Terrane HTTP gateway client.
    Gateway(Box<HttpGatewayClient>),
}

impl JobStore {
    /// Constructs a direct-mode [`JobStore`] over `store` with explicit
    /// [`CatalogClientConfig`] trust roots.
    #[must_use]
    pub fn from_direct(store: Arc<dyn ObjectStore>, config: CatalogClientConfig) -> Self {
        let store_arc = Arc::new(store);
        let catalog = Arc::new(CatalogClient::new(Arc::clone(&store_arc), config));
        let reader = Arc::new(DemandPackReader::new(
            Arc::clone(&catalog),
            DEFAULT_OBJECT_CACHE_BYTES,
        ));
        Self::Direct(Box::new(DirectJobStore {
            store: (*store_arc).clone(),
            catalog,
            reader,
            main_indexes: Mutex::new(ByteBudgetLru::new(DEFAULT_INDEX_CACHE_BYTES)),
            codec: HardenedZstdCodec::default(),
        }))
    }

    /// Opens a store from a URL string (`file://`, `s3://`, `gs://`, `https://`,
    /// or loopback `http://`) with strict TLS enforcement for remote gateways
    /// and trust roots loaded from environment variables.
    ///
    /// # Errors
    ///
    /// Returns [`RunnerError`] if the URL is invalid, uses plaintext `http://`
    /// on a non-loopback host, or opening the store fails.
    pub async fn open(url_str: &str, creds: &JobCredentials) -> Result<Self, RunnerError> {
        let config = catalog_config_from_env()?;
        Self::open_with_options(url_str, creds, false, config).await
    }

    /// Opens a store from a URL string with explicit plaintext-HTTP opt-in and
    /// [`CatalogClientConfig`] trust roots.
    ///
    /// # Errors
    ///
    /// Returns [`RunnerError`] if the URL is invalid, violates the plaintext
    /// HTTP policy, or opening the store fails.
    pub async fn open_with_options(
        url_str: &str,
        creds: &JobCredentials,
        allow_insecure_http: bool,
        catalog_config: CatalogClientConfig,
    ) -> Result<Self, RunnerError> {
        if let Some(parsed) = parse_store_url(url_str) {
            match parsed {
                StoreUrl::File(path) => {
                    let fs = FsStore::open(Path::new(&path))
                        .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
                    return Ok(Self::from_direct(Arc::new(fs), catalog_config));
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
                    return Ok(Self::from_direct(Arc::new(s3), catalog_config));
                }
                StoreUrl::Gateway(_) => {
                    return Self::open_gateway(url_str, creds, allow_insecure_http);
                }
                StoreUrl::Gs { bucket, prefix } => {
                    let s3 = S3Store::from_config(gcs_s3_config(bucket, prefix)?).await;
                    return Ok(Self::from_direct(Arc::new(s3), catalog_config));
                }
            }
        }
        if url_str.starts_with("http://") {
            return Self::open_gateway(url_str, creds, allow_insecure_http);
        }
        Err(RunnerError::Usage(format!("invalid store URL: {url_str}")))
    }

    fn open_gateway(
        raw_url: &str,
        creds: &JobCredentials,
        allow_insecure_http: bool,
    ) -> Result<Self, RunnerError> {
        let url = Url::parse(raw_url)
            .map_err(|err| RunnerError::Usage(format!("invalid gateway URL: {err}")))?;
        validate_gateway_http_policy(&url, allow_insecure_http)?;
        let token = creds.token.clone().ok_or_else(|| {
            RunnerError::Usage("gateway store URL requires --token <bundle>".to_owned())
        })?;
        let client =
            HttpGatewayClient::new(url, token, SigningKey::from_bytes(&creds.signing_seed))
                .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
        Ok(Self::Gateway(Box::new(client)))
    }

    async fn read_catalog_id(&self) -> Result<[u8; STORE_UUID_LEN], RunnerError> {
        match self {
            Self::Direct(direct) => {
                let Some(got) = direct
                    .store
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

    async fn resolve_direct_state(
        direct: &DirectJobStore,
        domain: &Domain,
    ) -> Result<ResolvedDomainCatalog, RunnerError> {
        direct
            .catalog
            .resolve_domain(domain)
            .await
            .map_err(map_store_error)
    }

    async fn list_all_paginated(
        store: &Arc<dyn ObjectStore>,
        prefix: &str,
    ) -> Result<Vec<terrane_store::ListEntry>, RunnerError> {
        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let page = store
                .list_prefix_page(prefix, cursor.as_deref(), LIST_PAGE_SIZE)
                .await
                .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
            all.extend(page.entries);
            match page.next_cursor {
                Some(next) if !next.is_empty() => cursor = Some(next),
                _ => break,
            }
        }
        Ok(all)
    }

    async fn load_main_pack_index(
        direct: &DirectJobStore,
        idx_key: &str,
    ) -> Result<Option<PackIndex>, RunnerError> {
        if let Ok(mut guard) = direct.main_indexes.lock()
            && let Some(cached) = guard.get_cloned(&idx_key.to_owned())
        {
            return Ok(Some(cached));
        }
        let Some(got) = direct
            .store
            .get(idx_key)
            .await
            .map_err(|err| RunnerError::Unavailable(err.to_string()))?
        else {
            return Ok(None);
        };
        let index = decode_index(&got.value)
            .map_err(|err| RunnerError::Corrupt(format!("decode pack index `{idx_key}`: {err}")))?;
        if let Ok(mut guard) = direct.main_indexes.lock() {
            guard.insert(idx_key.to_owned(), index.clone(), got.value.len());
        }
        Ok(Some(index))
    }

    /// Loads one verified content-addressed object on demand without hydrating
    /// the full store.
    ///
    /// - In Direct mode: queries [`DemandPackReader`] (`pack-dir` Prolly shards
    ///   and live WAL delta pack `.idx` files via ranged reads), falling back to
    ///   bounded-cache `<domain>/packs/*.idx` + single-frame `get_range` for
    ///   uncompacted main packs.
    /// - In Gateway mode: discovers packs via `GET /v1/<domain>/packs` plus
    ///   [`GatewayPackCache`], reads `.idx` + ranged pack frames via
    ///   `get_index` / `get_pack(..., Some(range))`, and falls back to cached
    ///   packs if the gateway does not serve `.idx`.
    pub(crate) async fn load_object(
        &self,
        domain: &Domain,
        kind: Kind,
        id: Digest,
    ) -> Result<Option<Bytes>, RunnerError> {
        match self {
            Self::Direct(direct) => {
                let state = Self::resolve_direct_state(direct, domain).await?;
                self.load_object_direct_in_state(direct, &state, kind, id)
                    .await
            }
            Self::Gateway(client) => Self::load_object_gateway(client, domain, kind, id).await,
        }
    }

    async fn load_object_direct_in_state(
        &self,
        direct: &DirectJobStore,
        state: &ResolvedDomainCatalog,
        kind: Kind,
        id: Digest,
    ) -> Result<Option<Bytes>, RunnerError> {
        // 1. Primary path: DemandPackReader (WAL delta `.idx` + L1 `pack-dir` + ranged read).
        if let Some(bytes) = direct
            .reader
            .get_object_in_state(state, kind, id)
            .await
            .map_err(map_store_error)?
        {
            return Ok(Some(bytes));
        }

        // 2. Fallback for uncompacted main packs: cached `.idx` + single-frame `get_range`.
        let dom_prefix = state
            .domain
            .render()
            .map_err(|err| RunnerError::Corrupt(err.to_string()))?;
        let pack_entries =
            Self::list_all_paginated(&direct.store, &format!("{dom_prefix}/packs/")).await?;
        let mut packs: BTreeSet<(Digest, [u8; NONCE_BYTES])> = BTreeSet::new();
        let mut indexes: Vec<(Digest, [u8; NONCE_BYTES], String)> = Vec::new();
        for entry in pack_entries {
            match StoreKey::parse(&entry.key) {
                Ok(StoreKey::Pack { id: pid, nonce, .. }) => {
                    packs.insert((pid, nonce));
                }
                Ok(StoreKey::Index { id: pid, nonce, .. }) => {
                    indexes.push((pid, nonce, entry.key));
                }
                _ => {}
            }
        }
        for (pack_id, nonce, idx_key) in indexes {
            if !packs.contains(&(pack_id, nonce)) {
                continue;
            }
            let Some(index) = Self::load_main_pack_index(direct, &idx_key).await? else {
                continue;
            };
            let Some(row) = index.lookup(kind, &id) else {
                continue;
            };
            let pack_key = StoreKey::Pack {
                domain: state.domain.clone(),
                id: pack_id,
                nonce,
            }
            .render()
            .map_err(|err| RunnerError::Corrupt(err.to_string()))?;
            let Some(frame_len) = row.length.checked_add(FRAME_HEADER_SIZE as u64) else {
                continue;
            };
            let Some(range_bytes) = direct
                .store
                .get_range(&pack_key, row.offset, frame_len)
                .await
                .map_err(|err| RunnerError::Unavailable(err.to_string()))?
            else {
                continue;
            };
            if range_bytes.len() as u64 != frame_len {
                return Err(RunnerError::Corrupt(format!(
                    "ranged pack read for `{pack_key}` returned {} bytes, expected {frame_len}",
                    range_bytes.len()
                )));
            }
            let frame = extract_frame(&range_bytes).ok_or_else(|| {
                RunnerError::Corrupt(format!("corrupt pack frame header in `{pack_key}`"))
            })?;
            if frame.kind != kind || frame.id != id {
                return Err(RunnerError::Corrupt(format!(
                    "pack frame identity mismatch in `{pack_key}`"
                )));
            }
            let decoded = decode_and_verify_body(&frame, &direct.codec).map_err(|err| {
                RunnerError::Corrupt(format!("verify pack frame in `{pack_key}`: {err}"))
            })?;
            return Ok(Some(Bytes::from(decoded)));
        }

        Ok(None)
    }

    async fn load_object_gateway(
        client: &HttpGatewayClient,
        domain: &Domain,
        kind: Kind,
        id: Digest,
    ) -> Result<Option<Bytes>, RunnerError> {
        let pack_cache = GatewayPackCache::from_env();
        let mut pack_ids = pack_cache.known_pack_ids(domain)?;
        if let Ok((listed, _)) = client.list_packs(domain).await {
            pack_ids.extend(listed);
        }

        let codec = HardenedZstdCodec::default();
        let mut unindexed_ids = Vec::new();
        for pack_id in &pack_ids {
            match client.get_index(domain, *pack_id).await {
                Ok(Some((index, _))) => {
                    if let Some(row) = index.lookup(kind, &id) {
                        let Some(frame_len) = row.length.checked_add(FRAME_HEADER_SIZE as u64)
                        else {
                            continue;
                        };
                        if let Some((range_bytes, _)) = client
                            .get_pack(
                                domain,
                                *pack_id,
                                Some(ByteRange {
                                    offset: row.offset,
                                    length: frame_len,
                                }),
                            )
                            .await
                            .map_err(|err| RunnerError::Unavailable(err.to_string()))?
                        {
                            let frame = extract_frame(&range_bytes).ok_or_else(|| {
                                RunnerError::Corrupt(format!(
                                    "corrupt gateway pack frame in {}",
                                    format_digest(pack_id)
                                ))
                            })?;
                            if frame.kind != kind || frame.id != id {
                                return Err(RunnerError::Corrupt(format!(
                                    "gateway pack frame mismatch in {}",
                                    format_digest(pack_id)
                                )));
                            }
                            let decoded =
                                decode_and_verify_body(&frame, &codec).map_err(|err| {
                                    RunnerError::Corrupt(format!(
                                        "verify gateway pack frame: {err}"
                                    ))
                                })?;
                            return Ok(Some(Bytes::from(decoded)));
                        }
                    }
                }
                Ok(None) => unindexed_ids.push(*pack_id),
                Err(err) => return Err(RunnerError::Unavailable(err.to_string())),
            }
        }

        // Legacy/mock gateway fallback when `.idx` endpoint is not served.
        for pack_id in unindexed_ids {
            if let Some((fetched, _)) = client
                .get_pack(domain, pack_id, None)
                .await
                .map_err(|err| RunnerError::Unavailable(err.to_string()))?
            {
                let actual = object_id(Kind::Pack, &fetched);
                if actual != pack_id {
                    return Err(RunnerError::Corrupt(format!(
                        "gateway pack {} digest mismatch",
                        format_digest(&pack_id)
                    )));
                }
                pack_cache.record_pack(domain, pack_id, &fetched);
                if let Some(found) = unpack_one(&fetched, &codec, kind, id)? {
                    return Ok(Some(found));
                }
            }
        }

        Ok(None)
    }

    /// Loads one commit and its tree structure on demand (reading ONLY the
    /// commit object and its reachable `Kind::Node` objects, never hydrating
    /// file chunks or unrelated commits) while preserving full canonical Prolly
    /// verification via [`tree_load`].
    pub(crate) async fn load_commit_tree(
        &self,
        domain: &Domain,
        commit_id: &Digest,
    ) -> Result<(StoredCommit, Node), RunnerError> {
        match self {
            Self::Direct(direct) => {
                let state = Self::resolve_direct_state(direct, domain).await?;
                let raw_commit = self
                    .load_object_direct_in_state(direct, &state, Kind::Commit, *commit_id)
                    .await?
                    .ok_or_else(|| {
                        RunnerError::NotFound(format!(
                            "commit {} not found in store",
                            format_digest(commit_id)
                        ))
                    })?;
                let commit = decode_commit(&raw_commit)
                    .map_err(|err| RunnerError::Corrupt(format!("decode commit: {err}")))?;
                let node_map = self
                    .collect_reachable_nodes_direct(direct, &state, commit.tree)
                    .await?;
                let tree = tree_load(
                    &mut |id| node_map.get(id).cloned(),
                    &commit.tree,
                    MAX_TREE_DEPTH,
                )
                .map_err(|err| RunnerError::Corrupt(format!("load tree: {err}")))?;
                Ok((commit, tree))
            }
            Self::Gateway(client) => {
                let raw_commit =
                    Self::load_object_gateway(client, domain, Kind::Commit, *commit_id)
                        .await?
                        .ok_or_else(|| {
                            RunnerError::NotFound(format!(
                                "commit {} not found in store",
                                format_digest(commit_id)
                            ))
                        })?;
                let commit = decode_commit(&raw_commit)
                    .map_err(|err| RunnerError::Corrupt(format!("decode commit: {err}")))?;
                let node_map =
                    Self::collect_reachable_nodes_gateway(client, domain, commit.tree).await?;
                let tree = tree_load(
                    &mut |id| node_map.get(id).cloned(),
                    &commit.tree,
                    MAX_TREE_DEPTH,
                )
                .map_err(|err| RunnerError::Corrupt(format!("load tree: {err}")))?;
                Ok((commit, tree))
            }
        }
    }

    async fn collect_reachable_nodes_direct(
        &self,
        direct: &DirectJobStore,
        state: &ResolvedDomainCatalog,
        root: Digest,
    ) -> Result<BTreeMap<Digest, Vec<u8>>, RunnerError> {
        let mut nodes = BTreeMap::new();
        let mut queue = VecDeque::new();
        queue.push_back(root);
        while let Some(node_id) = queue.pop_front() {
            if nodes.contains_key(&node_id) {
                continue;
            }
            let raw = self
                .load_object_direct_in_state(direct, state, Kind::Node, node_id)
                .await?
                .ok_or_else(|| {
                    RunnerError::NotFound(format!(
                        "tree node {} not found",
                        format_digest(&node_id)
                    ))
                })?;
            let decoded = decode_node(&raw)
                .map_err(|err| RunnerError::Corrupt(format!("decode tree node: {err}")))?;
            enqueue_child_nodes(&decoded, &mut queue);
            nodes.insert(node_id, raw.to_vec());
        }
        Ok(nodes)
    }

    async fn collect_reachable_nodes_gateway(
        client: &HttpGatewayClient,
        domain: &Domain,
        root: Digest,
    ) -> Result<BTreeMap<Digest, Vec<u8>>, RunnerError> {
        let mut nodes = BTreeMap::new();
        let mut queue = VecDeque::new();
        queue.push_back(root);
        while let Some(node_id) = queue.pop_front() {
            if nodes.contains_key(&node_id) {
                continue;
            }
            let raw = Self::load_object_gateway(client, domain, Kind::Node, node_id)
                .await?
                .ok_or_else(|| {
                    RunnerError::NotFound(format!(
                        "tree node {} not found",
                        format_digest(&node_id)
                    ))
                })?;
            let decoded = decode_node(&raw)
                .map_err(|err| RunnerError::Corrupt(format!("decode tree node: {err}")))?;
            enqueue_child_nodes(&decoded, &mut queue);
            nodes.insert(node_id, raw.to_vec());
        }
        Ok(nodes)
    }

    /// Reads the raw bytes of a single [`ContentRef`] on demand (used when
    /// staging an input key for a worker command).
    pub(crate) async fn read_content_bytes(
        &self,
        domain: &Domain,
        content: &ContentRef,
    ) -> Result<Vec<u8>, RunnerError> {
        match content {
            ContentRef::Inline(chunk_id) => {
                let bytes = self
                    .load_object(domain, Kind::Chunk, *chunk_id)
                    .await?
                    .ok_or_else(|| {
                        RunnerError::NotFound(format!(
                            "chunk {} not found in store",
                            format_digest(chunk_id)
                        ))
                    })?;
                Ok(bytes.to_vec())
            }
            ContentRef::Chunked(manifest_id) => {
                let manifest_bytes = self
                    .load_object(domain, Kind::Manifest, *manifest_id)
                    .await?
                    .ok_or_else(|| {
                        RunnerError::NotFound(format!(
                            "manifest {} not found in store",
                            format_digest(manifest_id)
                        ))
                    })?;
                let manifest = CborManifestCodec
                    .decode(&manifest_bytes)
                    .map_err(|err| RunnerError::Corrupt(format!("decode file manifest: {err}")))?;
                let mut out = Vec::new();
                for (chunk_id, _) in &manifest.chunks {
                    let chunk = self
                        .load_object(domain, Kind::Chunk, *chunk_id)
                        .await?
                        .ok_or_else(|| {
                            RunnerError::NotFound(format!(
                                "chunk {} not found in store",
                                format_digest(chunk_id)
                            ))
                        })?;
                    out.extend_from_slice(&chunk);
                }
                Ok(out)
            }
        }
    }

    async fn load_commit_ancestors(
        &self,
        domain: &Domain,
        roots: &[Digest],
    ) -> Result<BTreeMap<Digest, Vec<Digest>>, RunnerError> {
        let mut parents_map: BTreeMap<Digest, Vec<Digest>> = BTreeMap::new();
        let mut queue: VecDeque<Digest> = VecDeque::new();
        let mut seen: BTreeSet<Digest> = BTreeSet::new();
        for &root in roots {
            if seen.insert(root) {
                queue.push_back(root);
            }
        }
        while let Some(cid) = queue.pop_front() {
            let Some(raw) = self.load_object(domain, Kind::Commit, cid).await? else {
                continue;
            };
            if let Ok(commit) = decode_commit(&raw) {
                for &parent in &commit.parents {
                    if seen.insert(parent) {
                        queue.push_back(parent);
                    }
                }
                parents_map.insert(cid, commit.parents);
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

    /// Resolves the latest persisted [`ShardCheckpoint`] for `(job, shard)` from
    /// `ns = "jobs"` catalog entries (both L1 and L0, enforcing verified
    /// signatures, recalls, and tombstones).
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
            Self::Direct(direct) => {
                let state = Self::resolve_direct_state(direct, domain).await?;
                let records = direct
                    .catalog
                    .get_all_records_in_state(&state, JOBS_NAMESPACE, &target_key)
                    .await
                    .map_err(map_store_error)?;
                let refs: Vec<&Record> = records.iter().collect();
                Ok(pick_live_checkpoint(&refs, &state.recalls))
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
            Self::Direct(direct) => {
                let state = Self::resolve_direct_state(direct, domain).await?;
                let records = direct
                    .catalog
                    .prefix_scan_all_records_in_state(&state, JOBS_NAMESPACE, &prefix)
                    .await
                    .map_err(map_store_error)?;
                let mut by_key: BTreeMap<Vec<u8>, Vec<&Record>> = BTreeMap::new();
                for rec in &records {
                    by_key.entry(rec.rkey.key.clone()).or_default().push(rec);
                }
                let mut out = Vec::new();
                for (k, recs) in by_key {
                    if let Some(cp) = pick_live_checkpoint(&recs, &state.recalls) {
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
            Self::Direct(direct) => {
                let state = Self::resolve_direct_state(direct, domain).await?;
                let records = direct
                    .catalog
                    .get_all_records_in_state(&state, REFS_NAMESPACE, &ref_key)
                    .await
                    .map_err(map_store_error)?;
                let mut named = Vec::new();
                for rec in &records {
                    if let Ok(op) = decode_ref_op(&rec.val.metadata) {
                        named.push(RefBinding {
                            name: ref_name.clone(),
                            op,
                            variant: record_to_variant(rec),
                        });
                    }
                }
                (named, state.recalls)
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

        let candidate_commits: Vec<Digest> = filtered
            .iter()
            .filter_map(|b| match b.op {
                RefOp::Advance { commit_id, .. } => Some(commit_id),
                RefOp::Delete { .. } => None,
            })
            .collect();
        let ancestors = self
            .load_commit_ancestors(domain, &candidate_commits)
            .await?;
        let ancestors_of = |cid: &Digest| ancestors.get(cid).cloned().unwrap_or_default();
        let heads = active_heads(&ancestors_of, &recalls, &filtered);
        Ok(heads.into_iter().find_map(|b| match b.op {
            RefOp::Advance { commit_id, .. } => Some(commit_id),
            RefOp::Delete { .. } => None,
        }))
    }

    /// Writes `bodies` as compressed writer-scoped WAL delta packs (via
    /// [`StreamingPackWriter`] in Direct mode) and appends a signed immutable
    /// [`WalSegment`] with CAS retry preserving already-uploaded `delta_packs`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn append_wal_entries(
        &self,
        domain: &Domain,
        writer_id: &[u8],
        creds: &JobCredentials,
        bodies: Vec<PackBody>,
        entries: Vec<WalEntry>,
    ) -> Result<u64, RunnerError> {
        let signing_key = SigningKey::from_bytes(&creds.signing_seed);
        let token = resolve_segment_token(creds, domain, writer_id, &signing_key)?;

        match self {
            Self::Direct(direct) => {
                let mut writer = StreamingPackWriter::new(
                    Arc::new(Arc::clone(&direct.store)),
                    Arc::new(OsNonceSource::new()),
                    domain.clone(),
                    writer_id.to_vec(),
                );
                for body in bodies {
                    let raw = match body.codec {
                        PackCodec::Raw => body.stored,
                        PackCodec::Zstd => direct
                            .codec
                            .decompress_bounded(&body.stored, max_decompressed(body.kind))
                            .map_err(|err| {
                                RunnerError::Corrupt(format!("decompress staged object: {err}"))
                            })?,
                    };
                    let _ = writer
                        .add_object(body.kind, &raw)
                        .await
                        .map_err(map_store_error)?;
                }
                let uploaded = writer.finish().await.map_err(map_store_error)?;
                let delta_packs: Vec<(Digest, [u8; NONCE_BYTES])> =
                    uploaded.into_iter().map(|p| (p.pack_id, p.nonce)).collect();

                let publisher = WalPublisher::new(
                    Arc::new(Arc::clone(&direct.store)),
                    domain.clone(),
                    writer_id.to_vec(),
                    token,
                    &signing_key,
                    Arc::new(SystemClock),
                );
                let published = publisher
                    .publish(entries, &delta_packs)
                    .await
                    .map_err(map_store_error)?;
                Ok(published.seq)
            }
            Self::Gateway(client) => {
                let codec = HardenedZstdCodec::default();
                let seal_at = usize::try_from(SEAL_AT).unwrap_or(32 * 1024 * 1024);
                let mut data_lane: Vec<PackBody> = Vec::new();
                let mut data_bytes: usize = 0;
                let mut meta_lane: Vec<PackBody> = Vec::new();
                let mut meta_bytes: usize = 0;
                let mut packs: Vec<(Digest, Vec<u8>)> = Vec::new();

                for body in bodies {
                    let compressed_body = match body.codec {
                        PackCodec::Raw => match codec.compress(&body.stored) {
                            Ok(z) if z.len() < body.stored.len() => PackBody {
                                kind: body.kind,
                                id: body.id,
                                codec: PackCodec::Zstd,
                                stored: z,
                            },
                            _ => body,
                        },
                        PackCodec::Zstd => body,
                    };
                    let approx = FRAME_HEADER_SIZE.saturating_add(compressed_body.stored.len());
                    match PackFlag::of_kind(compressed_body.kind) {
                        PackFlag::Data => {
                            data_lane.push(compressed_body);
                            data_bytes = data_bytes.saturating_add(approx);
                            if data_bytes >= seal_at {
                                let pack_bytes = close_pack(std::mem::take(&mut data_lane))
                                    .ok_or_else(|| {
                                        RunnerError::Corrupt(
                                            "failed to close gateway data pack".to_owned(),
                                        )
                                    })?;
                                packs.push((object_id(Kind::Pack, &pack_bytes), pack_bytes));
                                data_bytes = 0;
                            }
                        }
                        PackFlag::Metadata => {
                            meta_lane.push(compressed_body);
                            meta_bytes = meta_bytes.saturating_add(approx);
                            if meta_bytes >= seal_at {
                                let pack_bytes = close_pack(std::mem::take(&mut meta_lane))
                                    .ok_or_else(|| {
                                        RunnerError::Corrupt(
                                            "failed to close gateway metadata pack".to_owned(),
                                        )
                                    })?;
                                packs.push((object_id(Kind::Pack, &pack_bytes), pack_bytes));
                                meta_bytes = 0;
                            }
                        }
                    }
                }
                if !data_lane.is_empty() {
                    let pack_bytes = close_pack(data_lane).ok_or_else(|| {
                        RunnerError::Corrupt("failed to close gateway data pack".to_owned())
                    })?;
                    packs.push((object_id(Kind::Pack, &pack_bytes), pack_bytes));
                }
                if !meta_lane.is_empty() {
                    let pack_bytes = close_pack(meta_lane).ok_or_else(|| {
                        RunnerError::Corrupt("failed to close gateway metadata pack".to_owned())
                    })?;
                    packs.push((object_id(Kind::Pack, &pack_bytes), pack_bytes));
                }

                // Upload delta packs once and preserve them across WAL CAS retries.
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

                let catalog_id = self.read_catalog_id().await?.to_vec();
                let root = merkle_root(&entries).map_err(|err| {
                    RunnerError::Corrupt(format!("compute WAL merkle root: {err}"))
                })?;

                for _attempt in 0..MAX_WAL_PUBLISH_RETRIES {
                    let (next_seq, prev_wal_hash, _now) = client
                        .get_wal_head(domain, writer_id)
                        .await
                        .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
                    let mut header = SegmentHeader {
                        catalog_id: catalog_id.clone(),
                        domain: domain.clone(),
                        writer_id: writer_id.to_vec(),
                        seq: next_seq,
                        prev_wal_hash,
                        base_l1_epoch: 0,
                        delta_packs: delta_packs.clone(),
                        token: token.clone(),
                        segment_merkle_root: root,
                        filter_summary: Vec::new(),
                        signer: signing_key.verifying_key().to_bytes().to_vec(),
                        signature: vec![0u8; 64],
                    };
                    let preimage = segment_preimage(&header).map_err(|err| {
                        RunnerError::Corrupt(format!("WAL segment preimage: {err}"))
                    })?;
                    header.signature = signing_key.sign(&preimage).to_bytes().to_vec();
                    let segment = WalSegment {
                        header,
                        entries: entries.clone(),
                    };
                    let encoded = segment.encode().map_err(|err| {
                        RunnerError::Corrupt(format!("encode WAL segment: {err}"))
                    })?;
                    match client
                        .append_wal(domain, writer_id, Bytes::from(encoded))
                        .await
                        .map_err(|err| RunnerError::Unavailable(err.to_string()))?
                    {
                        WalAppendOutcome::Created { .. } => return Ok(next_seq),
                        WalAppendOutcome::Conflict { .. } => continue,
                    }
                }
                Err(RunnerError::Conflict(format!(
                    "gateway WAL append exhausted {MAX_WAL_PUBLISH_RETRIES} CAS retries"
                )))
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

fn enqueue_child_nodes(node: &StoredNode, queue: &mut VecDeque<Digest>) {
    match node {
        StoredNode::Inner { children, .. } => {
            for child in children {
                queue.push_back(child.id);
            }
        }
        StoredNode::Leaf(entries) => {
            for (_, entry) in entries {
                if let StoredEntry::Dir(sub_id) = entry {
                    queue.push_back(*sub_id);
                }
            }
        }
    }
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
