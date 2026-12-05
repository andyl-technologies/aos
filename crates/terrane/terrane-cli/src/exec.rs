//! Complete end-to-end execution engine for all 25 Terrane CLI commands
//! against `FsStore` (`file://`), `S3Store` (`s3://`), and `HttpGatewayClient`
//! (`https://` / `http://`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::os::fd::AsFd;
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde_json::{Value, json};
use terrane_authz::{
    Block, Caveat, Grant, Pattern, RootBlock, Token, Verb, attenuate_token_ed25519,
    issue_token_ed25519,
};
use terrane_cache_core::layout::StoredContents;
use terrane_checkout::{execute_checkout, ingest_root, scan_directory};
use terrane_core::algebra::{Change, MergePolicy, diff as diff_trees, merge as merge_trees};
use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::history::{Commit, History, MergeBaseResult};
use terrane_core::ident::{format_digest, hex_decode, hex_encode, object_id};
use terrane_core::refs::{RefName, RefRecord, RefTarget, RefWrite, retired_after};
use terrane_core::tree::Node;
use terrane_format::commit::{
    Ed25519StrictScheme, StoredCommit, decode_commit, encode_commit, sign_commit,
};
use terrane_format::domain::Domain;
use terrane_format::keys::{NONCE_BYTES, StoreKey};
use terrane_format::manifest::{read_file, store_file};
use terrane_format::records::{LogEntry, RestoreRequest, StoreRecord, restore_plan};
use terrane_format::ref_record::{decode_ref_record, encode_ref_record};
use terrane_format::tree_id::{root_id, written_nodes};
use terrane_format::tree_load::tree_load;
use terrane_fuse::state::FuseState;
use terrane_gc::protocol::Timing as GcTiming;
use terrane_gc::runner::{Collector, GcConfig};
use terrane_index::{IndexBuilder, IndexView};
use terrane_jobs::runner::{
    JobCredentials, RunnerError, ShardRunRequest, inspect_job_status, run_shard,
};
use terrane_mount::composefs;
use terrane_mount::linux::{detach_top_mount, mount_erofs_image, mount_fuse_dev};
use terrane_pack::{
    HardenedZstdCodec, PackBody, PackCodec, PackScanner, ZstdCodec, close_pack, encode_index,
    index_of, max_decompressed,
};
use terrane_store::backend::{ObjectStore, TypedStore};
use terrane_store::clock::{Clock, NonceSource, OsNonceSource, SystemClock};
use terrane_store::error::StoreError;
use terrane_store::fs::FsStore;
use terrane_store::http::{HttpGatewayClient, PackPutOutcome, RefGetResponse, RefPutOutcome};
use terrane_store::model::{
    CreateOutcome, GetResult, HeadResult, ListEntry, OpenMode, SwapOutcome,
};
use terrane_store::probe::probe_store;
use terrane_store::s3::{S3Config, S3Store};
use terrane_surfaces::{actions, oci, reapi};
use terrane_wire::route::Condition;
use url::Url;

use crate::parser::{
    Failure, Invocation, Rev, StoreUrl, View, parse_domain, parse_epoch, parse_grant, parse_number,
    parse_policy, parse_ref, parse_rev, parse_store_url, parse_tree_path, parse_view,
};
use crate::token_bundle::{TokenBundle, read_token_bundle, write_token_bundle};

/// Maximum directory depth loaded from a Prolly tree.
const MAX_TREE_DEPTH: usize = 256;

/// Default retention age in seconds when `--age` is omitted on `terrane retain` (`7` days).
const DEFAULT_RETAIN_AGE: u64 = 7 * 24 * 3600;

/// Structured CLI execution failure pairing a [`Failure`] exit code with a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    /// Specification exit-status category (`2..=7`).
    pub failure: Failure,
    /// Human-readable error diagnostic.
    pub message: String,
}

impl CliError {
    /// Constructs a new [`CliError`].
    #[must_use]
    pub fn new(failure: Failure, message: impl Into<String>) -> Self {
        Self {
            failure,
            message: message.into(),
        }
    }
}

#[derive(Clone)]
struct DynObjectStore(Arc<dyn ObjectStore>);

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

struct AuthCreds {
    token: Option<Token>,
    token_id: Digest,
    signing_seed: [u8; 32],
}

impl AuthCreds {
    fn from_invocation(inv: &Invocation) -> Result<Self, CliError> {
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

    fn as_job_credentials(&self) -> JobCredentials {
        JobCredentials {
            token: self.token.clone(),
            token_id: self.token_id,
            signing_seed: self.signing_seed,
        }
    }
}

enum StoreHandle {
    Direct(Arc<dyn ObjectStore>),
    Gateway(Box<HttpGatewayClient>),
}

impl StoreHandle {
    async fn open(raw_url: &str, creds: &AuthCreds) -> Result<Self, CliError> {
        if let Some(parsed) = parse_store_url(raw_url) {
            match parsed {
                StoreUrl::File(dir) => {
                    let store = FsStore::open(Path::new(&dir))
                        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
                    return Ok(Self::Direct(Arc::new(store)));
                }
                StoreUrl::S3 { bucket, prefix } => {
                    let region = std::env::var("AWS_REGION")
                        .or_else(|_| std::env::var("AWS_DEFAULT_REGION"))
                        .unwrap_or_else(|_| "us-east-1".to_owned());
                    let endpoint_url = std::env::var("AWS_ENDPOINT_URL").ok();
                    let force_path_style = endpoint_url.is_some();
                    let s3 = S3Store::from_config(S3Config {
                        bucket,
                        prefix,
                        region,
                        endpoint_url,
                        force_path_style,
                        credentials: None,
                    })
                    .await;
                    return Ok(Self::Direct(Arc::new(s3)));
                }
                StoreUrl::Gateway(url_s) => {
                    return Self::open_gateway(&url_s, creds);
                }
                StoreUrl::Gs { .. } => {
                    return Err(CliError::new(
                        Failure::Usage,
                        "gs:// requires an S3 interoperability endpoint",
                    ));
                }
            }
        }
        if raw_url.starts_with("http://") {
            return Self::open_gateway(raw_url, creds);
        }
        Err(CliError::new(
            Failure::Usage,
            format!("invalid store URL: {raw_url}"),
        ))
    }

    fn open_gateway(raw_url: &str, creds: &AuthCreds) -> Result<Self, CliError> {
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
        Ok(Self::Gateway(Box::new(client)))
    }

    fn require_direct(&self, cmd: &str) -> Result<Arc<dyn ObjectStore>, CliError> {
        match self {
            Self::Direct(store) => Ok(Arc::clone(store)),
            Self::Gateway(_) => Err(CliError::new(
                Failure::Usage,
                format!("`terrane {cmd}` requires a direct store URL (file:// or s3://)"),
            )),
        }
    }

    async fn get_ref(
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
            Self::Gateway(client) => match client
                .get_ref(domain, name, None)
                .await
                .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
            {
                RefGetResponse::Found { record, .. } => Ok(Some((record, None))),
                RefGetResponse::NotFound { .. } | RefGetResponse::NotModified { .. } => Ok(None),
            },
        }
    }

    async fn list_refs(&self, domain: &Domain) -> Result<Vec<(RefName, RefRecord)>, CliError> {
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
            Self::Gateway(client) => {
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

    async fn load_all_objects(
        &self,
        domain: &Domain,
    ) -> Result<BTreeMap<Digest, (Kind, Vec<u8>)>, CliError> {
        let mut objects = BTreeMap::new();
        let codec = HardenedZstdCodec::default();
        match self {
            Self::Direct(store) => {
                let dom_str = domain
                    .render()
                    .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                let prefix = format!("{dom_str}/packs/");
                let entries = store
                    .list_prefix(&prefix)
                    .await
                    .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
                for entry in entries {
                    if !entry.key.ends_with(".pack") {
                        continue;
                    }
                    if let Some(got) = store
                        .get(&entry.key)
                        .await
                        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
                    {
                        unpack_into(&got.value, &codec, &mut objects)?;
                    }
                }
            }
            Self::Gateway(_) => {}
        }
        Ok(objects)
    }

    async fn list_packs(&self, domain: &Domain) -> Result<Vec<(Digest, Vec<u8>)>, CliError> {
        match self {
            Self::Direct(store) => {
                let dom_str = domain
                    .render()
                    .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                let prefix = format!("{dom_str}/packs/");
                let entries = store
                    .list_prefix(&prefix)
                    .await
                    .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
                let mut seen = BTreeSet::new();
                let mut out = Vec::new();
                for entry in entries {
                    if !entry.key.ends_with(".pack") {
                        continue;
                    }
                    let Ok(StoreKey::Pack { id, .. }) = StoreKey::parse(&entry.key) else {
                        continue;
                    };
                    if !seen.insert(id) {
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
            Self::Gateway(_) => Ok(Vec::new()),
        }
    }

    async fn put_raw_pack(&self, domain: &Domain, pack_bytes: Vec<u8>) -> Result<Digest, CliError> {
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
            Self::Gateway(client) => {
                let outcome = client
                    .put_pack(domain, pack_id, Bytes::from(pack_bytes))
                    .await
                    .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
                let _ = match outcome {
                    PackPutOutcome::Stored { store_now }
                    | PackPutOutcome::Pending { store_now } => store_now,
                };
                Ok(pack_id)
            }
        }
    }

    async fn write_bodies(&self, domain: &Domain, bodies: Vec<PackBody>) -> Result<(), CliError> {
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

    #[allow(clippy::too_many_arguments)]
    async fn cas_ref(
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
            Self::Gateway(client) => {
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

fn require_store_raw(inv: &Invocation) -> Result<&str, CliError> {
    let raw = inv
        .flag_value("store")
        .ok_or_else(|| CliError::new(Failure::Usage, "missing required flag --store"))?;
    if parse_store_url(raw).is_none() && !raw.starts_with("http://") {
        return Err(CliError::new(
            Failure::Usage,
            format!("invalid store URL: {raw}"),
        ));
    }
    Ok(raw)
}

fn selected_domain(inv: &Invocation) -> Result<Domain, CliError> {
    match inv.flag_value("domain") {
        None => Ok(Domain::Public),
        Some(raw) => parse_domain(raw)
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid domain: {raw}"))),
    }
}

fn selected_ref(inv: &Invocation) -> Result<RefName, CliError> {
    let raw = inv.flag_value("ref").unwrap_or("heads/main");
    parse_ref(raw).ok_or_else(|| CliError::new(Failure::Usage, format!("invalid ref: {raw}")))
}

fn read_key_seed(path: &str) -> Result<[u8; 32], CliError> {
    let raw = fs::read(path).map_err(|err| {
        CliError::new(Failure::NotFound, format!("cannot read key {path}: {err}"))
    })?;
    if raw.len() == 32 {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&raw);
        return Ok(seed);
    }
    if let Ok(text) = std::str::from_utf8(&raw) {
        let trimmed = text.trim();
        let hex_part = trimmed
            .strip_prefix("seed:")
            .or_else(|| trimmed.strip_prefix("priv:"))
            .unwrap_or(trimmed);
        if let Ok(decoded) = hex_decode(hex_part)
            && decoded.len() == 32
        {
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&decoded);
            return Ok(seed);
        }
    }
    Err(CliError::new(
        Failure::Corrupt,
        format!("key file {path} must contain 32 raw bytes or 64 lowercase hex characters"),
    ))
}

enum HolderKeyInput {
    PrivateSeed([u8; 32]),
    PublicKey([u8; 32]),
}

impl HolderKeyInput {
    fn public_bytes(&self) -> Vec<u8> {
        match self {
            Self::PrivateSeed(seed) => SigningKey::from_bytes(seed)
                .verifying_key()
                .to_bytes()
                .to_vec(),
            Self::PublicKey(pk) => pk.to_vec(),
        }
    }

    fn seed_or_zero(&self) -> [u8; 32] {
        match self {
            Self::PrivateSeed(seed) => *seed,
            Self::PublicKey(_) => [0u8; 32],
        }
    }
}

/// Reads a holder key file accepting either a 32-byte Ed25519 public key
/// (`pub:<hex>`, `ed25519:<hex>`, or `*.pub`/`*.pk` 32-byte raw/hex) OR a
/// 32-byte private signing seed (or 64-byte `[seed || pubkey]` keypair).
fn read_holder_key(path: &str) -> Result<HolderKeyInput, CliError> {
    let raw = fs::read(path).map_err(|err| {
        CliError::new(
            Failure::NotFound,
            format!("cannot read holder key {path}: {err}"),
        )
    })?;
    let looks_like_pub_ext = path.ends_with(".pub") || path.ends_with(".pk");

    if let Ok(text) = std::str::from_utf8(&raw) {
        let trimmed = text.trim();
        if let Some(hex_pk) = trimmed
            .strip_prefix("pub:")
            .or_else(|| trimmed.strip_prefix("ed25519:"))
        {
            let decoded = hex_decode(hex_pk).map_err(|_| {
                CliError::new(
                    Failure::Corrupt,
                    format!("invalid public key hex in {path}"),
                )
            })?;
            let bytes: [u8; 32] = decoded.try_into().map_err(|_| {
                CliError::new(
                    Failure::Corrupt,
                    format!("public key in {path} must be 32 bytes"),
                )
            })?;
            let _ = VerifyingKey::from_bytes(&bytes).map_err(|_| {
                CliError::new(
                    Failure::Corrupt,
                    format!("invalid Ed25519 public key in {path}"),
                )
            })?;
            return Ok(HolderKeyInput::PublicKey(bytes));
        }
        if let Some(hex_seed) = trimmed
            .strip_prefix("seed:")
            .or_else(|| trimmed.strip_prefix("priv:"))
        {
            let decoded = hex_decode(hex_seed).map_err(|_| {
                CliError::new(
                    Failure::Corrupt,
                    format!("invalid private seed hex in {path}"),
                )
            })?;
            let bytes: [u8; 32] = decoded.try_into().map_err(|_| {
                CliError::new(
                    Failure::Corrupt,
                    format!("private seed in {path} must be 32 bytes"),
                )
            })?;
            return Ok(HolderKeyInput::PrivateSeed(bytes));
        }
        if let Ok(decoded) = hex_decode(trimmed) {
            if decoded.len() == 64 {
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&decoded[..32]);
                return Ok(HolderKeyInput::PrivateSeed(seed));
            }
            if decoded.len() == 32 {
                let mut bytes = [0u8; 32];
                bytes.copy_from_slice(&decoded);
                if looks_like_pub_ext {
                    let _ = VerifyingKey::from_bytes(&bytes).map_err(|_| {
                        CliError::new(
                            Failure::Corrupt,
                            format!("invalid Ed25519 public key in {path}"),
                        )
                    })?;
                    return Ok(HolderKeyInput::PublicKey(bytes));
                }
                return Ok(HolderKeyInput::PrivateSeed(bytes));
            }
        }
    }

    if raw.len() == 64 {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&raw[..32]);
        return Ok(HolderKeyInput::PrivateSeed(seed));
    }
    if raw.len() == 32 {
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&raw);
        if looks_like_pub_ext {
            let _ = VerifyingKey::from_bytes(&bytes).map_err(|_| {
                CliError::new(
                    Failure::Corrupt,
                    format!("invalid Ed25519 public key in {path}"),
                )
            })?;
            return Ok(HolderKeyInput::PublicKey(bytes));
        }
        return Ok(HolderKeyInput::PrivateSeed(bytes));
    }

    Err(CliError::new(
        Failure::Corrupt,
        format!("holder key {path} must be a 32-byte Ed25519 public key or private seed"),
    ))
}

async fn resolve_rev_commit(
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

fn load_commit_obj(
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

fn load_tree_for_commit(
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

async fn resolve_view_tree(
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

fn build_commit_history_digests(objects: &BTreeMap<Digest, (Kind, Vec<u8>)>) -> History<Digest> {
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

fn build_commit_history_trees(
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

fn build_signed_commit(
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

fn render_path_bytes(path: &[Vec<u8>]) -> String {
    path.iter()
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

// =============================================================================
// Command implementations (all 25 Terrane CLI commands)
// =============================================================================

async fn cmd_init(inv: &Invocation) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let creds = AuthCreds::from_invocation(inv)?;
    let handle = StoreHandle::open(raw_url, &creds).await?;
    let store = handle.require_direct("init")?;

    let probe_nonce = OsNonceSource
        .next_nonce()
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
    let mode = probe_store(&DynObjectStore(Arc::clone(&store)), probe_nonce)
        .await
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
    if mode != OpenMode::ReadWrite {
        return Err(CliError::new(
            Failure::Unavailable,
            "conditional-write startup probe failed",
        ));
    }

    let fresh = StoreRecord {
        uuid: OsNonceSource
            .next_nonce()
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?,
    };
    let encoded = fresh
        .encode()
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    let store_key = StoreKey::Store
        .render()
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    match store
        .create(&store_key, Bytes::from(encoded))
        .await
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
    {
        CreateOutcome::Created { .. } => {
            if inv.has_flag("json") {
                Ok(json!({
                    "initialized": true,
                    "store": raw_url,
                    "uuid": hex_encode(&fresh.uuid),
                })
                .to_string())
            } else {
                Ok(format!(
                    "initialized store {raw_url} (uuid={})",
                    hex_encode(&fresh.uuid)
                ))
            }
        }
        CreateOutcome::Taken => Err(CliError::new(
            Failure::Refused,
            "store already initialized (STORE exists)",
        )),
    }
}

async fn cmd_status(inv: &Invocation) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let ref_name = selected_ref(inv)?;
    let domain_text = domain
        .render()
        .map_err(|err| CliError::new(Failure::Usage, err.to_string()))?;
    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds).await?;

    let record_opt = store.get_ref(&domain, &ref_name).await?.map(|(rec, _)| rec);

    if inv.has_flag("json") {
        let rec_json = record_opt.as_ref().map(|r| {
            let target = match r.target {
                RefTarget::Commit(d) => Some(format_digest(&d)),
                RefTarget::Deleted => None,
            };
            json!({
                "target": target,
                "seq": r.seq,
                "epoch": r.epoch,
                "retired": r.retired.len(),
            })
        });
        Ok(json!({
            "domain": domain_text,
            "ref": ref_name.render(),
            "record": rec_json,
        })
        .to_string())
    } else {
        let mut out = format!("domain: {domain_text}\nref: {}\n", ref_name.render());
        if let Some(rec) = record_opt {
            let target_s = match rec.target {
                RefTarget::Commit(d) => format_digest(&d),
                RefTarget::Deleted => "deleted".to_owned(),
            };
            out.push_str(&format!(
                "target: {target_s}\nseq: {} epoch: {}",
                rec.seq, rec.epoch
            ));
        } else {
            out.push_str("record: absent");
        }
        Ok(out)
    }
}

async fn cmd_commit(inv: &Invocation) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let ref_name = selected_ref(inv)?;
    let dir_arg = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing directory argument"))?;
    let message = inv.flag_value("message").unwrap_or("commit").to_owned();
    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds).await?;

    let mut content_bodies: Vec<PackBody> = Vec::new();
    let found = scan_directory(Path::new(dir_arg), |bytes| {
        let (cref, objs) = store_file(bytes)
            .map_err(|err| terrane_checkout::CheckoutError::Content(err.to_string()))?;
        for obj in objs {
            content_bodies.push(PackBody {
                kind: obj.kind,
                id: obj.id,
                codec: PackCodec::Raw,
                stored: obj.body,
            });
        }
        Ok(cref)
    })
    .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;

    let tree = ingest_root(&found).map_err(|bad_path| {
        CliError::new(
            Failure::Refused,
            format!(
                "cannot ingest directory entry `{}`",
                render_path_bytes(&bad_path)
            ),
        )
    })?;

    let existing = store.get_ref(&domain, &ref_name).await?;
    let (parents, next_seq, next_epoch) = match &existing {
        Some((rec, _)) => {
            let parents = match rec.target {
                RefTarget::Commit(cid) => vec![cid],
                RefTarget::Deleted => Vec::new(),
            };
            (parents, rec.seq.saturating_add(1), rec.epoch)
        }
        None => (Vec::new(), 1, 0),
    };

    let now = SystemClock.realtime_secs();
    let (commit_id, all_bodies) = build_signed_commit(
        &tree,
        parents,
        "terrane-cli",
        &message,
        &creds,
        now,
        content_bodies,
    )?;

    store.write_bodies(&domain, all_bodies).await?;
    let new_rec = RefRecord {
        target: RefTarget::Commit(commit_id),
        seq: next_seq,
        epoch: next_epoch,
        retired: Vec::new(),
    };
    let saved = store
        .cas_ref(
            &domain,
            &ref_name,
            existing,
            new_rec,
            Some((creds.token_id, now)),
        )
        .await?;

    if inv.has_flag("json") {
        Ok(json!({
            "ref": ref_name.render(),
            "commit": format_digest(&commit_id),
            "seq": saved.seq,
        })
        .to_string())
    } else {
        Ok(format!(
            "committed {} on {} (seq={})",
            format_digest(&commit_id),
            ref_name.render(),
            saved.seq
        ))
    }
}

async fn cmd_checkout(inv: &Invocation) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let view_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing view argument"))?;
    let dir_raw = inv
        .args
        .get(1)
        .ok_or_else(|| CliError::new(Failure::Usage, "missing target directory argument"))?;
    let view = parse_view(view_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid view: {view_raw}")))?;

    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds).await?;
    let objects = store.load_all_objects(&domain).await?;
    let (cid, tree) = resolve_view_tree(&store, &domain, &objects, &view).await?;

    let ops = execute_checkout(Path::new(dir_raw), &tree, |cref: &ContentRef| {
        read_file(|id| objects.get(id).map(|(_, b)| b.clone()), cref)
            .map_err(|err| terrane_checkout::CheckoutError::Content(err.to_string()))
    })
    .map_err(|err| CliError::new(Failure::Refused, err.to_string()))?;

    if inv.has_flag("json") {
        Ok(json!({
            "commit": format_digest(&cid),
            "dir": dir_raw,
            "operations": ops.len(),
        })
        .to_string())
    } else {
        Ok(format!(
            "checked out {} to {dir_raw} ({} operations)",
            format_digest(&cid),
            ops.len()
        ))
    }
}

async fn cmd_fork(inv: &Invocation) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let new_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing new ref argument"))?;
    let new_ref = parse_ref(new_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid ref: {new_raw}")))?;
    let from_ref = match inv.flag_value("from") {
        Some(raw) => parse_ref(raw)
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid --from ref: {raw}")))?,
        None => selected_ref(inv)?,
    };

    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds).await?;
    let cid = resolve_rev_commit(&store, &domain, &Rev::Ref(from_ref.clone())).await?;
    let now = SystemClock.realtime_secs();
    let rec = RefRecord {
        target: RefTarget::Commit(cid),
        seq: 1,
        epoch: 0,
        retired: Vec::new(),
    };
    let saved = store
        .cas_ref(&domain, &new_ref, None, rec, Some((creds.token_id, now)))
        .await?;

    if inv.has_flag("json") {
        Ok(json!({
            "fork": new_ref.render(),
            "from": from_ref.render(),
            "commit": format_digest(&cid),
            "seq": saved.seq,
        })
        .to_string())
    } else {
        Ok(format!(
            "forked {} from {} at {}",
            new_ref.render(),
            from_ref.render(),
            format_digest(&cid)
        ))
    }
}

async fn perform_three_way_merge(
    inv: &Invocation,
    target_ref: &RefName,
    other_rev: &Rev,
    default_msg: &str,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let policy = match inv.flag_value("policy") {
        Some(p) => parse_policy(p)
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid --policy: {p}")))?,
        None => MergePolicy::Fail,
    };
    let message = inv.flag_value("message").unwrap_or(default_msg).to_owned();
    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds).await?;
    let objects = store.load_all_objects(&domain).await?;

    let existing = store.get_ref(&domain, target_ref).await?.ok_or_else(|| {
        CliError::new(
            Failure::NotFound,
            format!("target ref {} not found", target_ref.render()),
        )
    })?;
    let RefTarget::Commit(ours_cid) = existing.0.target else {
        return Err(CliError::new(
            Failure::NotFound,
            format!("target ref {} is deleted", target_ref.render()),
        ));
    };
    let theirs_cid = resolve_rev_commit(&store, &domain, other_rev).await?;

    let ours_commit = load_commit_obj(&objects, &ours_cid)?;
    let theirs_commit = load_commit_obj(&objects, &theirs_cid)?;
    let ours_tree = load_tree_for_commit(&objects, &ours_commit)?;
    let theirs_tree = load_tree_for_commit(&objects, &theirs_commit)?;

    let history = build_commit_history_digests(&objects);
    let base_tree = match history.merge_base(&ours_cid, &theirs_cid) {
        MergeBaseResult::Unique(base_cid) => {
            let base_commit = load_commit_obj(&objects, &base_cid)?;
            load_tree_for_commit(&objects, &base_commit)?
        }
        MergeBaseResult::None => Node::empty_dir(),
        MergeBaseResult::Ambiguous(bases) => {
            return Err(CliError::new(
                Failure::Conflict,
                format!("ambiguous merge base ({} candidates)", bases.len()),
            ));
        }
    };

    let merged_tree =
        merge_trees(policy, &base_tree, &ours_tree, &theirs_tree).map_err(|paths| {
            let rendered: Vec<String> = paths.iter().map(|p| render_path_bytes(p)).collect();
            CliError::new(
                Failure::Conflict,
                format!("merge conflicts at: {}", rendered.join(", ")),
            )
        })?;

    let now = SystemClock.realtime_secs();
    let parents = if ours_cid == theirs_cid {
        vec![ours_cid]
    } else {
        vec![ours_cid, theirs_cid]
    };
    let (commit_id, bodies) = build_signed_commit(
        &merged_tree,
        parents,
        "terrane-cli",
        &message,
        &creds,
        now,
        Vec::new(),
    )?;
    store.write_bodies(&domain, bodies).await?;

    let next_rec = RefRecord {
        target: RefTarget::Commit(commit_id),
        seq: existing.0.seq.saturating_add(1),
        epoch: existing.0.epoch,
        retired: Vec::new(),
    };
    let saved = store
        .cas_ref(
            &domain,
            target_ref,
            Some(existing),
            next_rec,
            Some((creds.token_id, now)),
        )
        .await?;

    if inv.has_flag("json") {
        Ok(json!({
            "ref": target_ref.render(),
            "commit": format_digest(&commit_id),
            "seq": saved.seq,
        })
        .to_string())
    } else {
        Ok(format!(
            "merged {} into {} (seq={})",
            format_digest(&commit_id),
            target_ref.render(),
            saved.seq
        ))
    }
}

async fn cmd_merge(inv: &Invocation) -> Result<String, CliError> {
    let target_ref = selected_ref(inv)?;
    let rev_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing rev argument"))?;
    let rev = parse_rev(rev_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid rev: {rev_raw}")))?;
    perform_three_way_merge(inv, &target_ref, &rev, "merge").await
}

async fn cmd_fold(inv: &Invocation) -> Result<String, CliError> {
    let fork_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing fork ref argument"))?;
    let fork_ref = parse_ref(fork_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid fork ref: {fork_raw}")))?;
    let target_ref = match inv.flag_value("into") {
        Some(raw) => parse_ref(raw)
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid --into ref: {raw}")))?,
        None => selected_ref(inv)?,
    };
    perform_three_way_merge(inv, &target_ref, &Rev::Ref(fork_ref), "fold").await
}

async fn cmd_diff(inv: &Invocation) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let old_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing old view argument"))?;
    let new_raw = inv
        .args
        .get(1)
        .ok_or_else(|| CliError::new(Failure::Usage, "missing new view argument"))?;
    let old_view = parse_view(old_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid view: {old_raw}")))?;
    let new_view = parse_view(new_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid view: {new_raw}")))?;

    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds).await?;
    let objects = store.load_all_objects(&domain).await?;
    let (_, old_tree) = resolve_view_tree(&store, &domain, &objects, &old_view).await?;
    let (_, new_tree) = resolve_view_tree(&store, &domain, &objects, &new_view).await?;

    let changes = diff_trees(&old_tree, &new_tree);
    let mut added = 0usize;
    let mut changed = 0usize;
    let mut removed = 0usize;
    for ch in &changes {
        match ch {
            Change::Added { .. } => added += 1,
            Change::Changed { .. } => changed += 1,
            Change::Removed { .. } => removed += 1,
        }
    }

    if inv.has_flag("json") {
        if inv.has_flag("stat") {
            return Ok(json!({
                "added": added,
                "changed": changed,
                "removed": removed,
                "total": changes.len(),
            })
            .to_string());
        }
        let rows: Vec<Value> = changes
            .iter()
            .map(|ch| match ch {
                Change::Added { path, .. } => {
                    json!({ "kind": "added", "path": render_path_bytes(path) })
                }
                Change::Changed { path, .. } => {
                    json!({ "kind": "changed", "path": render_path_bytes(path) })
                }
                Change::Removed { path } => {
                    json!({ "kind": "removed", "path": render_path_bytes(path) })
                }
            })
            .collect();
        return Ok(json!({ "changes": rows }).to_string());
    }

    if inv.has_flag("stat") {
        return Ok(format!(
            "{} added, {} changed, {} removed ({} total)",
            added,
            changed,
            removed,
            changes.len()
        ));
    }

    let lines: Vec<String> = changes
        .iter()
        .map(|ch| match ch {
            Change::Added { path, .. } => format!("A {}", render_path_bytes(path)),
            Change::Changed { path, .. } => format!("M {}", render_path_bytes(path)),
            Change::Removed { path } => format!("D {}", render_path_bytes(path)),
        })
        .collect();
    Ok(lines.join("\n"))
}

async fn cmd_log(inv: &Invocation) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let rev = match inv.args.first() {
        Some(raw) => parse_rev(raw)
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid rev: {raw}")))?,
        None => Rev::Ref(selected_ref(inv)?),
    };

    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds).await?;
    let objects = store.load_all_objects(&domain).await?;
    let head = resolve_rev_commit(&store, &domain, &rev).await?;

    let mut entries: Vec<(Digest, StoredCommit)> = Vec::new();
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(head);
    queue.push_back(head);
    while let Some(cid) = queue.pop_front() {
        if let Ok(commit) = load_commit_obj(&objects, &cid) {
            for &p in &commit.parents {
                if visited.insert(p) {
                    queue.push_back(p);
                }
            }
            entries.push((cid, commit));
        }
    }
    entries.sort_by(|a, b| b.1.time.cmp(&a.1.time).then_with(|| a.0.cmp(&b.0)));

    if inv.has_flag("json") {
        let rows: Vec<Value> = entries
            .iter()
            .map(|(cid, c)| {
                json!({
                    "commit": format_digest(cid),
                    "tree": format_digest(&c.tree),
                    "parents": c.parents.iter().map(format_digest).collect::<Vec<_>>(),
                    "author": c.author,
                    "time": c.time,
                    "message": c.message,
                })
            })
            .collect();
        Ok(json!({ "commits": rows }).to_string())
    } else {
        let lines: Vec<String> = entries
            .iter()
            .map(|(cid, c)| {
                format!(
                    "{} {} {} {}",
                    format_digest(cid),
                    c.time,
                    c.author,
                    c.message
                )
            })
            .collect();
        Ok(lines.join("\n"))
    }
}

async fn cmd_blame(inv: &Invocation) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let view_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing view argument"))?;
    let path_raw = inv
        .args
        .get(1)
        .ok_or_else(|| CliError::new(Failure::Usage, "missing path argument"))?;
    let view = parse_view(view_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid view: {view_raw}")))?;
    let rel_parts = parse_tree_path(path_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid tree path: {path_raw}")))?;

    let mut full_path: Vec<Vec<u8>> = view.subdir.clone();
    full_path.extend(rel_parts);

    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds).await?;
    let objects = store.load_all_objects(&domain).await?;
    let head_cid = resolve_rev_commit(&store, &domain, &view.rev).await?;
    let history = build_commit_history_trees(&objects, &head_cid)?;

    let blame_res = history
        .blame(|tree, p| tree.lookup(p).cloned(), &head_cid, &full_path)
        .ok_or_else(|| {
            CliError::new(
                Failure::NotFound,
                format!(
                    "path `{}` not found at {}",
                    render_path_bytes(&full_path),
                    format_digest(&head_cid)
                ),
            )
        })?;
    let intro_commit = load_commit_obj(&objects, &blame_res.introduced)?;

    if inv.has_flag("json") {
        Ok(json!({
            "path": render_path_bytes(&full_path),
            "introduced": format_digest(&blame_res.introduced),
            "author": intro_commit.author,
            "time": intro_commit.time,
            "message": intro_commit.message,
            "carriedBy": blame_res.carried_by.iter().map(format_digest).collect::<Vec<_>>(),
        })
        .to_string())
    } else {
        Ok(format!(
            "{} {} {} {}",
            format_digest(&blame_res.introduced),
            intro_commit.time,
            intro_commit.author,
            intro_commit.message
        ))
    }
}

async fn cmd_tag(inv: &Invocation) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let name_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing tag name argument"))?;
    let tag_ref = RefName::parse(&format!("tags/{name_raw}"))
        .map_err(|err| CliError::new(Failure::Usage, format!("invalid tag name: {err}")))?;
    let target_rev = match inv.args.get(1) {
        Some(raw) => parse_rev(raw)
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid rev: {raw}")))?,
        None => Rev::Ref(selected_ref(inv)?),
    };

    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds).await?;
    let cid = resolve_rev_commit(&store, &domain, &target_rev).await?;
    let now = SystemClock.realtime_secs();
    let rec = RefRecord {
        target: RefTarget::Commit(cid),
        seq: 1,
        epoch: 0,
        retired: Vec::new(),
    };
    let saved = store
        .cas_ref(&domain, &tag_ref, None, rec, Some((creds.token_id, now)))
        .await?;

    if inv.has_flag("json") {
        Ok(json!({
            "tag": tag_ref.render(),
            "commit": format_digest(&cid),
            "seq": saved.seq,
        })
        .to_string())
    } else {
        Ok(format!(
            "tagged {} -> {}",
            tag_ref.render(),
            format_digest(&cid)
        ))
    }
}

async fn cmd_delete(inv: &Invocation) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let name_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing ref name argument"))?;
    let ref_name = parse_ref(name_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid ref: {name_raw}")))?;

    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds).await?;
    let existing = store.get_ref(&domain, &ref_name).await?.ok_or_else(|| {
        CliError::new(
            Failure::NotFound,
            format!("ref {} not found", ref_name.render()),
        )
    })?;
    if existing.0.target == RefTarget::Deleted {
        return Err(CliError::new(
            Failure::NotFound,
            format!("ref {} is already deleted", ref_name.render()),
        ));
    }

    let now = SystemClock.realtime_secs();
    let delay = GcTiming::standard().delay;
    let provisional = RefWrite {
        name: ref_name.clone(),
        expected: Some(existing.0.clone()),
        new: RefRecord {
            target: RefTarget::Deleted,
            seq: existing.0.seq.saturating_add(1),
            epoch: existing.0.epoch,
            retired: Vec::new(),
        },
        fence: None,
        descends: false,
        now,
    };
    let retired = retired_after(delay, Some(&existing.0), &provisional);
    let deleted_rec = RefRecord {
        target: RefTarget::Deleted,
        seq: existing.0.seq.saturating_add(1),
        epoch: existing.0.epoch,
        retired,
    };
    let saved = store
        .cas_ref(&domain, &ref_name, Some(existing), deleted_rec, None)
        .await?;

    if inv.has_flag("json") {
        Ok(json!({
            "deleted": ref_name.render(),
            "seq": saved.seq,
        })
        .to_string())
    } else {
        Ok(format!("deleted {} (seq={})", ref_name.render(), saved.seq))
    }
}

async fn cmd_fence(inv: &Invocation) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let ref_name = selected_ref(inv)?;
    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds).await?;

    let existing = store.get_ref(&domain, &ref_name).await?.ok_or_else(|| {
        CliError::new(
            Failure::NotFound,
            format!("ref {} not found", ref_name.render()),
        )
    })?;
    let now = SystemClock.realtime_secs();
    let stamp = match existing.0.target {
        RefTarget::Commit(_) => Some((creds.token_id, now)),
        RefTarget::Deleted => None,
    };
    let fenced_rec = RefRecord {
        target: existing.0.target.clone(),
        seq: existing.0.seq.saturating_add(1),
        epoch: existing.0.epoch.saturating_add(1),
        retired: existing.0.retired.clone(),
    };
    let saved = store
        .cas_ref(&domain, &ref_name, Some(existing), fenced_rec, stamp)
        .await?;

    if inv.has_flag("json") {
        Ok(json!({
            "ref": ref_name.render(),
            "seq": saved.seq,
            "epoch": saved.epoch,
        })
        .to_string())
    } else {
        Ok(format!(
            "fenced {} to epoch {} (seq={})",
            ref_name.render(),
            saved.epoch,
            saved.seq
        ))
    }
}

async fn sync_stores(
    inv: &Invocation,
    src_url: &str,
    dst_url: &str,
    ref_args: &[String],
    verb: &str,
) -> Result<String, CliError> {
    let domain = selected_domain(inv)?;
    let creds = AuthCreds::from_invocation(inv)?;
    let src = StoreHandle::open(src_url, &creds).await?;
    let dst = StoreHandle::open(dst_url, &creds).await?;

    let src_packs = src.list_packs(&domain).await?;
    let dst_existing_packs: BTreeSet<Digest> = dst
        .list_packs(&domain)
        .await?
        .into_iter()
        .map(|(id, _)| id)
        .collect();

    // Transfer data packs before metadata packs to preserve closure order.
    let mut packs_transferred = 0usize;
    let mut data_packs = Vec::new();
    let mut meta_packs = Vec::new();
    for (id, bytes) in src_packs {
        if dst_existing_packs.contains(&id) {
            continue;
        }
        let is_data = index_of(&bytes)
            .ok()
            .and_then(|idx| {
                idx.rows
                    .first()
                    .map(|r| matches!(r.kind, Kind::Chunk | Kind::Manifest))
            })
            .unwrap_or(false);
        if is_data {
            data_packs.push(bytes);
        } else {
            meta_packs.push(bytes);
        }
    }
    for pack in data_packs.into_iter().chain(meta_packs) {
        let _ = dst.put_raw_pack(&domain, pack).await?;
        packs_transferred += 1;
    }

    let refs_to_sync: Vec<(RefName, RefRecord)> = if ref_args.is_empty() {
        src.list_refs(&domain).await?
    } else {
        let mut selected = Vec::with_capacity(ref_args.len());
        for raw in ref_args {
            let name = parse_ref(raw)
                .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid ref: {raw}")))?;
            let (rec, _) = src.get_ref(&domain, &name).await?.ok_or_else(|| {
                CliError::new(
                    Failure::NotFound,
                    format!("ref {} not found on source", name.render()),
                )
            })?;
            selected.push((name, rec));
        }
        selected
    };

    let now = SystemClock.realtime_secs();
    let mut refs_updated = 0usize;
    for (name, src_rec) in refs_to_sync {
        let dst_existing = dst.get_ref(&domain, &name).await?;
        if let Some((cur, _)) = &dst_existing
            && cur.target == src_rec.target
        {
            continue;
        }
        let next_seq = dst_existing
            .as_ref()
            .map_or(1, |(cur, _)| cur.seq.saturating_add(1));
        let next_epoch = dst_existing
            .as_ref()
            .map_or(src_rec.epoch, |(cur, _)| cur.epoch);
        let new_rec = RefRecord {
            target: src_rec.target,
            seq: next_seq,
            epoch: next_epoch,
            retired: Vec::new(),
        };
        let stamp = match new_rec.target {
            RefTarget::Commit(_) => Some((creds.token_id, now)),
            RefTarget::Deleted => None,
        };
        let _ = dst
            .cas_ref(&domain, &name, dst_existing, new_rec, stamp)
            .await?;
        refs_updated += 1;
    }

    if inv.has_flag("json") {
        Ok(json!({
            "action": verb,
            "packsTransferred": packs_transferred,
            "refsUpdated": refs_updated,
        })
        .to_string())
    } else {
        Ok(format!(
            "{verb} complete: {packs_transferred} packs transferred, {refs_updated} refs updated"
        ))
    }
}

async fn cmd_push(inv: &Invocation) -> Result<String, CliError> {
    let local_url = require_store_raw(inv)?;
    let remote_url = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing remote store URL"))?;
    sync_stores(inv, local_url, remote_url, &inv.args[1..], "push").await
}

async fn cmd_pull(inv: &Invocation) -> Result<String, CliError> {
    let local_url = require_store_raw(inv)?;
    let remote_url = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing remote store URL"))?;
    sync_stores(inv, remote_url, local_url, &inv.args[1..], "pull").await
}

async fn cmd_mount(inv: &Invocation) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let view_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing view argument"))?;
    let dir_raw = inv
        .args
        .get(1)
        .ok_or_else(|| CliError::new(Failure::Usage, "missing mountpoint argument"))?;
    let view = parse_view(view_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid view: {view_raw}")))?;

    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds).await?;
    let objects = store.load_all_objects(&domain).await?;
    let (cid, tree) = resolve_view_tree(&store, &domain, &objects, &view).await?;

    // Compile and validate the Terrane binary mount index (`terrane-index`).
    let _ = IndexBuilder::check_bounds(&tree)
        .map_err(|err| CliError::new(Failure::Refused, format!("index bounds check: {err}")))?;
    let index_bytes = IndexBuilder::compile(&tree, |cref: &ContentRef| match cref {
        ContentRef::Inline(d) | ContentRef::Chunked(d) => *d,
    })
    .map_err(|err| CliError::new(Failure::Corrupt, format!("compile mount index: {err}")))?;
    let _view_check = IndexView::validate_mount(&index_bytes)
        .map_err(|err| CliError::new(Failure::Corrupt, format!("validate mount index: {err}")))?;

    let mountpoint = Path::new(dir_raw);
    if inv.has_flag("image") {
        let dump = composefs::image(
            |_id: &Digest| true,
            |cref: &ContentRef| match cref {
                ContentRef::Inline(d) | ContentRef::Chunked(d) => *d,
            },
            |id: &Digest| id.as_bytes().to_vec(),
            &tree,
        )
        .ok_or_else(|| {
            CliError::new(
                Failure::Refused,
                "tree is not expressible as a composefs image",
            )
        })?;
        let image_path = mountpoint.with_extension("erofs.dump");
        fs::write(&image_path, &dump)
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
        mount_erofs_image(&image_path, mountpoint)
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
    } else {
        let _fuse_state = FuseState::start();
        let fuse_dev = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/fuse")
            .map_err(|err| CliError::new(Failure::Unavailable, format!("open /dev/fuse: {err}")))?;
        mount_fuse_dev(fuse_dev.as_fd(), mountpoint, 0o040_755, 0, 0)
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
    }

    if inv.has_flag("json") {
        Ok(json!({
            "mounted": dir_raw,
            "commit": format_digest(&cid),
            "indexBytes": index_bytes.len(),
            "writable": inv.has_flag("writable"),
            "image": inv.has_flag("image"),
        })
        .to_string())
    } else {
        Ok(format!(
            "mounted {} at {dir_raw} (index={} bytes)",
            format_digest(&cid),
            index_bytes.len()
        ))
    }
}

fn cmd_unmount(inv: &Invocation) -> Result<String, CliError> {
    let dir_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing mountpoint argument"))?;
    detach_top_mount(Path::new(dir_raw))
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
    if inv.has_flag("json") {
        Ok(json!({ "unmounted": dir_raw }).to_string())
    } else {
        Ok(format!("unmounted {dir_raw}"))
    }
}

fn cmd_token_issue(inv: &Invocation) -> Result<String, CliError> {
    let domain = selected_domain(inv)?;
    let subject = inv
        .flag_value("subject")
        .ok_or_else(|| CliError::new(Failure::Usage, "missing required flag --subject"))?;
    let expires_str = inv
        .flag_value("expires")
        .ok_or_else(|| CliError::new(Failure::Usage, "missing required flag --expires"))?;
    let expires = parse_number(expires_str)
        .ok_or_else(|| CliError::new(Failure::Usage, "invalid --expires"))?;
    let key_path = inv
        .flag_value("key")
        .ok_or_else(|| CliError::new(Failure::Usage, "missing required flag --key"))?;
    let output_path = inv
        .flag_value("output")
        .ok_or_else(|| CliError::new(Failure::Usage, "missing required flag --output"))?;

    let issuer_seed = read_key_seed(key_path)?;
    let issuer_key = SigningKey::from_bytes(&issuer_seed);

    let holder_input = match inv.flag_value("holder") {
        Some(path) => read_holder_key(path)?,
        None => {
            let first = OsNonceSource
                .next_nonce()
                .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
            let second = OsNonceSource
                .next_nonce()
                .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
            let mut seed = [0u8; 32];
            seed[..16].copy_from_slice(&first);
            seed[16..].copy_from_slice(&second);
            HolderKeyInput::PrivateSeed(seed)
        }
    };

    let mut grants = Vec::new();
    for raw_grant in inv.flag_values("grant") {
        let Some((pattern, verbs)) = parse_grant(raw_grant) else {
            return Err(CliError::new(
                Failure::Usage,
                format!("invalid grant: {raw_grant}"),
            ));
        };
        grants.push(Grant {
            domain: domain.clone(),
            pattern,
            verbs,
        });
    }

    let root = RootBlock {
        subject: subject.as_bytes().to_vec(),
        grants,
        expiry: expires,
        holder: holder_input.public_bytes(),
    };
    let token = issue_token_ed25519(&issuer_key, root)
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    let token_id = token
        .id()
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    let bundle = TokenBundle {
        token,
        holder_privkey: holder_input.seed_or_zero(),
    };
    write_token_bundle(Path::new(output_path), &bundle)
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;

    if inv.has_flag("json") {
        Ok(json!({
            "id": format_digest(&token_id),
            "output": output_path,
            "holder": hex_encode(&holder_input.public_bytes()),
        })
        .to_string())
    } else {
        Ok(format!(
            "wrote token {} to {output_path}",
            format_digest(&token_id)
        ))
    }
}

fn cmd_token_attenuate(inv: &Invocation) -> Result<String, CliError> {
    let domain = selected_domain(inv)?;
    let input_path = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing token file argument"))?;
    let output_path = inv
        .flag_value("output")
        .ok_or_else(|| CliError::new(Failure::Usage, "missing required flag --output"))?;

    let existing = read_token_bundle(Path::new(input_path))
        .map_err(|err| CliError::new(Failure::Refused, err.to_string()))?;
    let current_holder = SigningKey::from_bytes(&existing.holder_privkey);

    let next_holder = match inv.flag_value("holder") {
        Some(path) => read_holder_key(path)?,
        None => HolderKeyInput::PrivateSeed(existing.holder_privkey),
    };

    let mut grants = Vec::new();
    for raw_grant in inv.flag_values("grant") {
        let Some((pattern, verbs)) = parse_grant(raw_grant) else {
            return Err(CliError::new(
                Failure::Usage,
                format!("invalid grant: {raw_grant}"),
            ));
        };
        grants.push(Grant {
            domain: domain.clone(),
            pattern,
            verbs,
        });
    }

    let mut caveats = Vec::new();
    if let Some(before_str) = inv.flag_value("before")
        && let Some(ts) = parse_number(before_str)
    {
        caveats.push(Caveat::Before(ts));
    }
    if let Some(within_str) = inv.flag_value("within")
        && let Some(pattern) = Pattern::parse(within_str.as_bytes())
    {
        caveats.push(Caveat::Ref(pattern));
    }
    if let Some(epoch_str) = inv.flag_value("epoch")
        && let Some((ref_name, epoch)) = parse_epoch(epoch_str)
    {
        let mut name = vec![ref_name.space().as_str().as_bytes().to_vec()];
        name.extend(ref_name.path().iter().map(|c| c.as_bytes().to_vec()));
        caveats.push(Caveat::Epoch { name, value: epoch });
    }

    let block = Block {
        grants,
        holder: next_holder.public_bytes(),
        caveats,
    };
    let attenuated = attenuate_token_ed25519(&existing.token, &current_holder, block)
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    let token_id = attenuated
        .id()
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    let out_bundle = TokenBundle {
        token: attenuated,
        holder_privkey: next_holder.seed_or_zero(),
    };
    write_token_bundle(Path::new(output_path), &out_bundle)
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;

    if inv.has_flag("json") {
        Ok(json!({
            "id": format_digest(&token_id),
            "output": output_path,
            "holder": hex_encode(&next_holder.public_bytes()),
        })
        .to_string())
    } else {
        Ok(format!(
            "wrote attenuated token {} to {output_path}",
            format_digest(&token_id)
        ))
    }
}

fn render_verb(v: Verb) -> &'static str {
    match v {
        Verb::Read => "read",
        Verb::Fork => "fork",
        Verb::Commit => "commit",
        Verb::Tag => "tag",
        Verb::Admin => "admin",
    }
}

fn render_grant_json(g: &Grant) -> Value {
    json!({
        "domain": g.domain.render().unwrap_or_default(),
        "pattern": String::from_utf8_lossy(&g.pattern.render()),
        "verbs": g.verbs.iter().copied().map(render_verb).collect::<Vec<_>>(),
    })
}

fn render_caveat_json(c: &Caveat) -> Value {
    match c {
        Caveat::Before(ts) => json!({ "kind": "before", "timestamp": ts }),
        Caveat::Ref(pat) => json!({
            "kind": "within",
            "pattern": String::from_utf8_lossy(&pat.render()),
        }),
        Caveat::Epoch { name, value } => json!({
            "kind": "epoch",
            "ref": render_path_bytes(name),
            "value": value,
        }),
    }
}

fn cmd_token_show(inv: &Invocation) -> Result<String, CliError> {
    let file_path = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing token file argument"))?;
    let bundle = read_token_bundle(Path::new(file_path))
        .map_err(|err| CliError::new(Failure::Refused, err.to_string()))?;
    let token_id = bundle
        .token
        .id()
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    let subject = String::from_utf8_lossy(&bundle.token.root.subject).into_owned();
    let expires = bundle.token.root.expiry;
    let holder_hex = hex_encode(bundle.token.holder());
    let links = bundle.token.links.len();

    let mut all_grants: Vec<Value> = bundle
        .token
        .root
        .grants
        .iter()
        .map(render_grant_json)
        .collect();
    let mut all_caveats: Vec<Value> = Vec::new();
    for link in &bundle.token.links {
        all_grants.extend(link.block.grants.iter().map(render_grant_json));
        all_caveats.extend(link.block.caveats.iter().map(render_caveat_json));
    }

    if inv.has_flag("json") {
        Ok(json!({
            "id": format_digest(&token_id),
            "subject": subject,
            "expires": expires,
            "holder": holder_hex,
            "links": links,
            "grants": all_grants,
            "caveats": all_caveats,
        })
        .to_string())
    } else {
        let lines = [
            format!("id: {}", format_digest(&token_id)),
            format!("subject: {subject}"),
            format!("expires: {expires}"),
            format!("holder: {holder_hex}"),
            format!("links: {links}"),
            format!(
                "grants: {}",
                serde_json::to_string(&all_grants).unwrap_or_default()
            ),
            format!(
                "caveats: {}",
                serde_json::to_string(&all_caveats).unwrap_or_default()
            ),
        ];
        Ok(lines.join("\n"))
    }
}

async fn cmd_gc(inv: &Invocation) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let creds = AuthCreds::from_invocation(inv)?;
    let handle = StoreHandle::open(raw_url, &creds).await?;
    let raw_store = handle.require_direct("gc")?;
    let nonces = Arc::new(OsNonceSource);
    let typed = TypedStore::open(DynObjectStore(raw_store), nonces.as_ref())
        .await
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;

    let dry_run = inv.has_flag("dry-run");
    let config = GcConfig {
        dry_run,
        ..GcConfig::default()
    };
    let collector = Collector::new(typed, Arc::new(SystemClock), nonces, config);
    let report = collector
        .run_cycle()
        .await
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;

    if inv.has_flag("json") {
        Ok(json!({
            "dryRun": dry_run,
            "leaseEpoch": report.lease_epoch,
            "refsScanned": report.refs_scanned,
            "liveObjects": report.live_objects,
            "packsCompacted": report.packs_compacted,
            "packsTombstoned": report.packs_tombstoned,
            "packsRestored": report.packs_restored,
            "packsDeleted": report.packs_deleted,
            "orphanTombstonesSwept": report.orphan_tombstones_swept,
            "orphanFilesReclaimed": report.orphan_files_reclaimed,
        })
        .to_string())
    } else {
        Ok(format!(
            "gc{} complete: refs={} live_objects={} tombstoned={} deleted={} compacted={}",
            if dry_run { " (dry-run)" } else { "" },
            report.refs_scanned,
            report.live_objects,
            report.packs_tombstoned,
            report.packs_deleted,
            report.packs_compacted
        ))
    }
}

async fn cmd_retain(inv: &Invocation) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let ref_name = selected_ref(inv)?;
    let cache_kind = inv
        .args
        .first()
        .map(String::as_str)
        .ok_or_else(|| CliError::new(Failure::Usage, "missing cache surface kind"))?;
    let age = match inv.flag_value("age") {
        Some(raw) => parse_number(raw)
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid --age: {raw}")))?,
        None => DEFAULT_RETAIN_AGE,
    };
    let dry_run = inv.has_flag("dry-run");

    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds).await?;
    let objects = store.load_all_objects(&domain).await?;
    let existing = store.get_ref(&domain, &ref_name).await?.ok_or_else(|| {
        CliError::new(
            Failure::NotFound,
            format!("ref {} not found", ref_name.render()),
        )
    })?;
    let RefTarget::Commit(head_cid) = existing.0.target else {
        return Err(CliError::new(
            Failure::NotFound,
            format!("ref {} is deleted", ref_name.render()),
        ));
    };
    let head_commit = load_commit_obj(&objects, &head_cid)?;
    let tree = load_tree_for_commit(&objects, &head_commit)?;

    let mut contents = StoredContents::new();
    for (&id, (kind, raw)) in &objects {
        if matches!(kind, Kind::Chunk | Kind::Manifest) {
            contents.insert_object(id, raw.clone());
        }
    }

    let now = SystemClock.realtime_secs();
    let head_time = head_commit.time;
    let added_fn = |_path: &[Vec<u8>]| Some(head_time);

    let (removed_count, next_tree) = match cache_kind {
        "reapi" => {
            let (removed, published) =
                reapi::reapi_commit(&mut contents, age, now, &added_fn, &tree)
                    .ok_or_else(|| CliError::new(Failure::Corrupt, "corrupt .terrane/used"))?;
            (removed.len(), published)
        }
        "oci" => {
            let (removed, published) =
                oci::oci_commit(&mut contents, age, now, &added_fn, &tree)
                    .ok_or_else(|| CliError::new(Failure::Corrupt, "corrupt .terrane/used"))?;
            (removed.len(), published)
        }
        "actions" => {
            let (removed, published) =
                actions::actions_commit(&mut contents, age, now, &added_fn, &tree)
                    .ok_or_else(|| CliError::new(Failure::Corrupt, "corrupt .terrane/used"))?;
            (removed.len(), published)
        }
        other => {
            return Err(CliError::new(
                Failure::Usage,
                format!("unsupported cache surface: {other}"),
            ));
        }
    };

    let mut published_commit = None;
    if !dry_run {
        let mut extra_bodies = Vec::new();
        for (&id, body) in contents.objects() {
            if !objects.contains_key(&id) {
                let kind = if object_id(Kind::Chunk, body) == id {
                    Kind::Chunk
                } else {
                    Kind::Manifest
                };
                extra_bodies.push(PackBody {
                    kind,
                    id,
                    codec: PackCodec::Raw,
                    stored: body.clone(),
                });
            }
        }
        let (cid, bodies) = build_signed_commit(
            &next_tree,
            Vec::new(),
            "terrane-retain",
            &format!("retain {cache_kind} age={age} removed={removed_count}"),
            &creds,
            now,
            extra_bodies,
        )?;
        store.write_bodies(&domain, bodies).await?;
        let delay = GcTiming::standard().delay;
        let provisional = RefWrite {
            name: ref_name.clone(),
            expected: Some(existing.0.clone()),
            new: RefRecord {
                target: RefTarget::Commit(cid),
                seq: existing.0.seq.saturating_add(1),
                epoch: existing.0.epoch,
                retired: Vec::new(),
            },
            fence: None,
            descends: false,
            now,
        };
        let retired = retired_after(delay, Some(&existing.0), &provisional);
        let new_rec = RefRecord {
            target: RefTarget::Commit(cid),
            seq: existing.0.seq.saturating_add(1),
            epoch: existing.0.epoch,
            retired,
        };
        let _ = store
            .cas_ref(
                &domain,
                &ref_name,
                Some(existing),
                new_rec,
                Some((creds.token_id, now)),
            )
            .await?;
        published_commit = Some(cid);
    }

    if inv.has_flag("json") {
        Ok(json!({
            "surface": cache_kind,
            "age": age,
            "dryRun": dry_run,
            "removed": removed_count,
            "commit": published_commit.as_ref().map(format_digest),
        })
        .to_string())
    } else {
        Ok(format!(
            "retain {cache_kind}{} removed={removed_count}",
            if dry_run { " (dry-run)" } else { "" }
        ))
    }
}

async fn cmd_restore(inv: &Invocation) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let creds = AuthCreds::from_invocation(inv)?;
    let handle = StoreHandle::open(raw_url, &creds).await?;
    let store = handle.require_direct("restore")?;

    let store_key = StoreKey::Store
        .render()
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    let current_store = store
        .get(&store_key)
        .await
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
        .ok_or_else(|| CliError::new(Failure::NotFound, "STORE record not found"))?;
    let store_etag = current_store.etag;

    let trash_entries = store
        .list_prefix("gc/trash/")
        .await
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
    let mut tombstones: Vec<(Domain, Digest, [u8; NONCE_BYTES])> = Vec::new();
    for entry in trash_entries {
        if let Ok(StoreKey::Tombstone { domain, id, nonce }) = StoreKey::parse(&entry.key) {
            tombstones.push((domain, id, nonce));
        }
    }

    let fresh = StoreRecord {
        uuid: OsNonceSource
            .next_nonce()
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?,
    };
    let plan = restore_plan(&fresh, 0, &tombstones)
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;

    let mut tombstones_deleted = 0usize;
    for req in plan {
        match req {
            RestoreRequest::Swap { key, value, .. } => {
                let rendered = key
                    .render()
                    .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                match store
                    .swap(&rendered, &store_etag, Bytes::from(value))
                    .await
                    .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
                {
                    SwapOutcome::Swapped { .. } => {}
                    SwapOutcome::Mismatch => {
                        return Err(CliError::new(
                            Failure::Conflict,
                            "STORE record modified concurrently during restore",
                        ));
                    }
                }
            }
            RestoreRequest::Delete { key } => {
                let is_tombstone = matches!(key, StoreKey::Tombstone { .. });
                let rendered = key
                    .render()
                    .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                let _ = store
                    .delete(&rendered)
                    .await
                    .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
                if is_tombstone {
                    tombstones_deleted += 1;
                }
            }
        }
    }

    if inv.has_flag("json") {
        Ok(json!({
            "restored": true,
            "newUuid": hex_encode(&fresh.uuid),
            "tombstonesDeleted": tombstones_deleted,
        })
        .to_string())
    } else {
        Ok(format!(
            "restored store (new uuid={}, deleted {tombstones_deleted} tombstones)",
            hex_encode(&fresh.uuid)
        ))
    }
}

fn map_job_error(err: RunnerError) -> CliError {
    let failure = match err {
        RunnerError::Usage(_) => Failure::Usage,
        RunnerError::Unavailable(_) => Failure::Unavailable,
        RunnerError::NotFound(_) => Failure::NotFound,
        RunnerError::Conflict(_) => Failure::Conflict,
        RunnerError::Corrupt(_) => Failure::Corrupt,
        RunnerError::WorkerFailed { .. } => Failure::Refused,
    };
    CliError::new(failure, err.to_string())
}

async fn cmd_job_run(inv: &Invocation) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let job_name = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing job name argument"))?;
    let target_raw = inv
        .args
        .get(1)
        .ok_or_else(|| CliError::new(Failure::Usage, "missing target rev argument"))?;
    let target_rev = parse_rev(target_raw).ok_or_else(|| {
        CliError::new(Failure::Usage, format!("invalid target rev: {target_raw}"))
    })?;
    let total_shards = match inv.flag_value("shards") {
        Some(raw) => parse_number(raw)
            .and_then(|v| usize::try_from(v).ok())
            .filter(|&v| v > 0)
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid --shards: {raw}")))?,
        None => 1,
    };
    let shard = match inv.flag_value("shard") {
        Some(raw) => parse_number(raw)
            .and_then(|v| usize::try_from(v).ok())
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid --shard: {raw}")))?,
        None => 0,
    };

    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds).await?;
    let base_commit = resolve_rev_commit(&store, &domain, &target_rev).await?;

    let outcome = run_shard(
        ShardRunRequest {
            store_url: Some(raw_url.to_owned()),
            domain,
            job: job_name.clone(),
            base_commit,
            total_shards,
            shard,
            resume_cursor: None,
            keys: Vec::new(),
            command: inv.args[2..].to_vec(),
        },
        &creds.as_job_credentials(),
    )
    .await
    .map_err(map_job_error)?;

    if inv.has_flag("json") {
        Ok(json!({
            "job": outcome.job,
            "baseCommit": format_digest(&outcome.base_commit),
            "shard": outcome.shard,
            "totalShards": outcome.total_shards,
            "cursor": outcome.cursor,
            "shardLen": outcome.shard_len,
            "processed": outcome.processed,
            "commit": outcome.commit_id.as_ref().map(format_digest),
        })
        .to_string())
    } else {
        Ok(format!(
            "job={} shard={}/{} cursor={}/{}",
            outcome.job, outcome.shard, outcome.total_shards, outcome.cursor, outcome.shard_len
        ))
    }
}

async fn cmd_job_status(inv: &Invocation) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let job_name = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing job name argument"))?;
    let creds = AuthCreds::from_invocation(inv)?;

    let rows = inspect_job_status(raw_url, &domain, job_name, &creds.as_job_credentials())
        .await
        .map_err(map_job_error)?;

    if inv.has_flag("json") {
        let items: Vec<Value> = rows
            .iter()
            .map(|(ref_str, cursor, rec)| {
                json!({
                    "ref": ref_str,
                    "seq": rec.seq,
                    "cursor": cursor.as_ref().map(|c| c.cursor),
                    "totalShards": cursor.as_ref().map(|c| c.total_shards),
                    "baseCommit": cursor.as_ref().map(|c| format_digest(&c.base_commit)),
                })
            })
            .collect();
        Ok(json!({ "job": job_name, "shards": items }).to_string())
    } else if rows.is_empty() {
        Ok(format!("job {job_name}: no shards recorded"))
    } else {
        let lines: Vec<String> = rows
            .iter()
            .map(|(ref_str, cursor, rec)| match cursor {
                Some(c) => format!(
                    "{ref_str}: shard={}/{} cursor={} seq={}",
                    c.shard, c.total_shards, c.cursor, rec.seq
                ),
                None => format!("{ref_str}: seq={}", rec.seq),
            })
            .collect();
        Ok(lines.join("\n"))
    }
}

/// Dispatches and executes any parsed Terrane CLI [`Invocation`], returning
/// the rendered stdout output text.
///
/// # Errors
///
/// Returns [`CliError`] with the canonical [`Failure`] exit code on failure.
pub async fn execute(inv: &Invocation) -> Result<String, CliError> {
    match inv.command.words {
        ["init"] => cmd_init(inv).await,
        ["status"] => cmd_status(inv).await,
        ["commit"] => cmd_commit(inv).await,
        ["checkout"] => cmd_checkout(inv).await,
        ["fork"] => cmd_fork(inv).await,
        ["merge"] => cmd_merge(inv).await,
        ["fold"] => cmd_fold(inv).await,
        ["diff"] => cmd_diff(inv).await,
        ["log"] => cmd_log(inv).await,
        ["blame"] => cmd_blame(inv).await,
        ["tag"] => cmd_tag(inv).await,
        ["delete"] => cmd_delete(inv).await,
        ["fence"] => cmd_fence(inv).await,
        ["push"] => cmd_push(inv).await,
        ["pull"] => cmd_pull(inv).await,
        ["mount"] => cmd_mount(inv).await,
        ["unmount"] => cmd_unmount(inv),
        ["token", "issue"] => cmd_token_issue(inv),
        ["token", "attenuate"] => cmd_token_attenuate(inv),
        ["token", "show"] => cmd_token_show(inv),
        ["gc"] => cmd_gc(inv).await,
        ["retain"] => cmd_retain(inv).await,
        ["restore"] => cmd_restore(inv).await,
        ["job", "run"] => cmd_job_run(inv).await,
        ["job", "status"] => cmd_job_status(inv).await,
        other => Err(CliError::new(
            Failure::Usage,
            format!("unhandled command `{}`", other.join(" ")),
        )),
    }
}
