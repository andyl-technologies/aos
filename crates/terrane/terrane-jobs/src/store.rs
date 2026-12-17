//! Store abstraction for `terrane-job` backed entirely by `terrane-sdk`.
//!
//! Supports `file://`, `s3://`, `gs://`, and `https://`/`http://` gateways
//! uniformly through [`ClientBuilder`], [`DomainClient`], and [`WriteSession`],
//! automatically inheriting `terrane-sdk`'s cached ranged reads, `202 Pending`
//! polling, `ChunkerProfile::production()` content verification, cryptographic
//! catalog verification, and fail-closed plaintext-HTTP enforcement.

use std::collections::BTreeSet;

use terrane_sdk::{
    AccessMode, CatalogVariant, CatalogVariantKind, Client, ClientBuilder, CommitId,
    CommitMetadata, Domain, DomainClient, EndpointUrl, ErrorKind, Namespace, ObjectDigest,
    ReadOnlyDomainClient, RefName, TreeNode, TrustPolicy, WalEntrySpec, WriteCapability,
    WriteSession, WriterId,
};

use crate::credentials::JobCredentials;
use crate::runner::RunnerError;
use crate::{CursorRecord, decode_cursor, encode_cursor, job_key};

/// Persisted WAL checkpoint resolved for one shard under `ns = "jobs"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ShardCheckpoint {
    /// Decoded canonical cursor record.
    pub cursor: CursorRecord,
    /// Shard commit digest recorded in the WAL entry's `content_id`.
    pub commit_id: CommitId,
    /// Effective attestation timestamp / sequence marker for this checkpoint.
    pub seq: u64,
}

/// Maps a [`terrane_sdk::Error`] into a [`RunnerError`], preserving usage,
/// not-found, conflict, integrity/corrupt, and transport availability classes.
pub(crate) fn map_sdk_error(err: terrane_sdk::Error) -> RunnerError {
    match err.kind() {
        ErrorKind::InvalidInput
        | ErrorKind::InvalidConfig
        | ErrorKind::CheckoutRefused
        | ErrorKind::Unauthorized => RunnerError::Usage(err.to_string()),
        ErrorKind::NotFound => RunnerError::NotFound(err.to_string()),
        ErrorKind::Conflict | ErrorKind::UncertainCommit => RunnerError::Conflict(err.to_string()),
        ErrorKind::IntegrityViolation | ErrorKind::StaleMetadata | ErrorKind::Recalled => {
            RunnerError::Corrupt(err.to_string())
        }
        ErrorKind::ReadOnly
        | ErrorKind::TooLarge
        | ErrorKind::QuotaExceeded
        | ErrorKind::Unavailable
        | ErrorKind::Timeout
        | ErrorKind::RedirectExhausted
        | ErrorKind::Io
        | ErrorKind::Internal
        | _ => RunnerError::Unavailable(err.to_string()),
    }
}

/// Builds a [`TrustPolicy`] from optional environment trust-root variables
/// (`TERRANE_ISSUER_KEYS`, `TERRANE_SNAPSHOT_KEYS`, `TERRANE_TS_KEYS`),
/// falling back to [`TrustPolicy::unverified_local_dev`] only when no
/// trust-root environment variables are configured.
///
/// # Errors
///
/// Returns [`RunnerError::Usage`] if any configured key environment variable
/// contains malformed hex, a weak Ed25519 key, or an inconsistent key set.
pub fn trust_policy_from_env() -> Result<TrustPolicy, RunnerError> {
    TrustPolicy::from_env_or_local_dev().map_err(map_sdk_error)
}

/// Validates the transport security policy for a gateway URL via
/// [`EndpointUrl`].
///
/// - `https://` is always allowed.
/// - `http://` is allowed automatically for loopback hosts (`localhost`,
///   `127.0.0.1`, `::1`, or any loopback IP) and rejected for non-loopback
///   hosts unless `allow_insecure_http` is `true`.
///
/// # Errors
///
/// Returns [`RunnerError::Usage`] when a non-loopback `http://` URL is
/// provided without `allow_insecure_http`, or when the URL is malformed or
/// uses an unsupported scheme.
pub fn validate_gateway_http_policy(
    raw_url: &str,
    allow_insecure_http: bool,
) -> Result<EndpointUrl, RunnerError> {
    if allow_insecure_http {
        EndpointUrl::parse_insecure_http_for_dev(raw_url).map_err(map_sdk_error)
    } else {
        EndpointUrl::parse(raw_url).map_err(map_sdk_error)
    }
}

fn is_gateway_url(store_url: &str) -> bool {
    store_url.starts_with("https://") || store_url.starts_with("http://")
}

/// Opens a strict read-only [`ReadOnlyDomainClient`] (zero write probes on
/// direct stores) for job status inspection.
pub(crate) async fn open_read_only_domain(
    store_url: &str,
    domain: &Domain,
    creds: &JobCredentials,
    allow_insecure_http: bool,
    trust: TrustPolicy,
) -> Result<ReadOnlyDomainClient, RunnerError> {
    let sdk_creds = if is_gateway_url(store_url) {
        let tok = creds.token_credentials().ok_or_else(|| {
            RunnerError::Usage("gateway store URL requires --token <bundle>".to_owned())
        })?;
        Some(tok.clone())
    } else {
        creds.token_credentials().cloned()
    };

    let client =
        ClientBuilder::from_store_url_and_env(store_url, sdk_creds, trust, allow_insecure_http)
            .map_err(map_sdk_error)?
            .connect_read_only()
            .await
            .map_err(map_sdk_error)?;

    Ok(client.domain(domain.clone()))
}

/// Unified read-write store handle for `terrane-job` backed by
/// [`terrane_sdk::Client`].
#[derive(Debug, Clone)]
pub struct JobStore {
    client: Client,
    writer_id: WriterId,
}

impl JobStore {
    /// Wraps an already-connected [`terrane_sdk::Client`] and target
    /// [`WriterId`].
    #[must_use]
    pub const fn from_client(client: Client, writer_id: WriterId) -> Self {
        Self { client, writer_id }
    }

    /// Opens a read-write [`JobStore`] from a store URL (`file://`, `s3://`,
    /// `gs://`, `https://`, or loopback `http://`) with strict TLS enforcement
    /// for remote gateways and trust roots loaded from environment variables.
    ///
    /// # Errors
    ///
    /// Returns [`RunnerError`] if the URL is invalid, uses plaintext `http://`
    /// on a non-loopback host, lacks gateway credentials, or fails to connect.
    pub async fn open(
        url_str: &str,
        domain: &Domain,
        default_writer: &WriterId,
        creds: &JobCredentials,
    ) -> Result<Self, RunnerError> {
        let trust = trust_policy_from_env()?;
        Self::open_with_options(url_str, domain, default_writer, creds, false, trust).await
    }

    /// Opens a read-write [`JobStore`] from a store URL with explicit
    /// plaintext-HTTP opt-in and [`TrustPolicy`] trust roots.
    ///
    /// # Errors
    ///
    /// Returns [`RunnerError`] if the URL is invalid, violates the plaintext
    /// HTTP policy, lacks gateway credentials, or fails to connect.
    pub async fn open_with_options(
        url_str: &str,
        domain: &Domain,
        default_writer: &WriterId,
        creds: &JobCredentials,
        allow_insecure_http: bool,
        trust: TrustPolicy,
    ) -> Result<Self, RunnerError> {
        let (sdk_creds, writer_id) = if is_gateway_url(url_str) {
            let tok = creds.token_credentials().ok_or_else(|| {
                RunnerError::Usage("gateway store URL requires --token <bundle>".to_owned())
            })?;
            let writer = tok.writer_id().unwrap_or_else(|| default_writer.clone());
            (tok.clone(), writer)
        } else {
            creds.resolve_write_credentials(domain, default_writer)?
        };

        let write_cap = WriteCapability::token_bound(sdk_creds.clone(), writer_id.clone())
            .map_err(map_sdk_error)?;
        let client = ClientBuilder::from_store_url_and_env(
            url_str,
            Some(sdk_creds),
            trust,
            allow_insecure_http,
        )
        .map_err(map_sdk_error)?
        .write_capability(write_cap)
        .connect()
        .await
        .map_err(map_sdk_error)?;

        Ok(Self { client, writer_id })
    }

    /// Returns a domain-scoped read-write SDK client handle.
    #[must_use]
    pub fn domain(&self, domain: &Domain) -> DomainClient {
        self.client.domain(domain.clone())
    }

    /// Returns the effective WAL writer identifier bound to this handle.
    #[must_use]
    pub const fn writer_id(&self) -> &WriterId {
        &self.writer_id
    }

    /// Loads the canonical Prolly tree of `commit_id` on demand (zero file
    /// chunks downloaded).
    pub(crate) async fn load_commit_tree(
        &self,
        domain: &Domain,
        commit_id: CommitId,
    ) -> Result<TreeNode, RunnerError> {
        self.domain(domain)
            .load_commit_tree(commit_id)
            .await
            .map_err(map_sdk_error)
    }

    /// Resolves the primary active commit head of `ref_name`.
    pub(crate) async fn get_ref_head(
        &self,
        domain: &Domain,
        ref_name: &RefName,
    ) -> Result<Option<CommitId>, RunnerError> {
        self.domain(domain)
            .resolve_ref(ref_name, None)
            .await
            .map_err(map_sdk_error)
    }

    /// Resolves the highest-cursor live [`ShardCheckpoint`] for `(job, shard)`.
    pub(crate) async fn get_shard_checkpoint(
        &self,
        domain: &Domain,
        job: &[u8],
        shard: u64,
    ) -> Result<Option<ShardCheckpoint>, RunnerError> {
        let dom = self.domain(domain);
        get_shard_checkpoint_on(&dom, job, shard).await
    }

    /// Begins a new streaming [`WriteSession`] for this store's WAL writer.
    pub(crate) fn begin_write(&self, domain: &Domain) -> Result<WriteSession, RunnerError> {
        self.domain(domain)
            .begin_write_as(self.writer_id.clone())
            .map_err(map_sdk_error)
    }

    /// Stages `tree` and a signed commit inside `session`, seals the delta
    /// packs, and atomically publishes `ns = "jobs"` + `ns = "refs"` entries
    /// in one signed WAL segment.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn publish_shard_checkpoint(
        &self,
        domain: &Domain,
        mut session: WriteSession,
        tree: &TreeNode,
        shard_ref: &RefName,
        cursor: &CursorRecord,
        parents: Vec<CommitId>,
        message: &str,
    ) -> Result<CommitId, RunnerError> {
        let tree_id = session.stage_tree(tree).await.map_err(map_sdk_error)?;
        let meta = CommitMetadata::new("terrane-job", message).with_parents(parents.clone());
        let commit_id = session
            .stage_signed_commit(tree_id, &meta)
            .await
            .map_err(map_sdk_error)?;
        let delta = session.finish().await.map_err(map_sdk_error)?;

        let cursor_bytes = encode_cursor(cursor)
            .map_err(|err| RunnerError::Corrupt(format!("encode cursor: {err}")))?;
        let jobs_ns = Namespace::parse("jobs").map_err(map_sdk_error)?;
        let job_entry = WalEntrySpec::live(
            jobs_ns,
            job_key(&cursor.job, cursor.shard),
            ObjectDigest::from_bytes(commit_id.into_bytes()),
            cursor_bytes,
        );
        let ref_entry =
            WalEntrySpec::ref_advance(shard_ref, commit_id, &parents).map_err(map_sdk_error)?;

        let _ = self
            .domain(domain)
            .publish_wal(&delta, &[job_entry, ref_entry])
            .await
            .map_err(map_sdk_error)?;
        Ok(commit_id)
    }

    /// Stages `tree` and a signed commit and advances `ref_name` atomically.
    pub(crate) async fn publish_ref_commit(
        &self,
        domain: &Domain,
        ref_name: &RefName,
        tree: &TreeNode,
        parents: Vec<CommitId>,
        message: &str,
    ) -> Result<CommitId, RunnerError> {
        let meta = CommitMetadata::new("terrane-job", message).with_parents(parents);
        let receipt = self
            .domain(domain)
            .commit_tree(ref_name, tree, meta)
            .await
            .map_err(map_sdk_error)?;
        Ok(receipt.commit_id)
    }
}

/// Resolves the highest-cursor live [`ShardCheckpoint`] for `(job, shard)`
/// from `ns = "jobs"` across both Direct and Gateway transports.
pub(crate) async fn get_shard_checkpoint_on<M: AccessMode>(
    domain: &DomainClient<M>,
    job: &[u8],
    shard: u64,
) -> Result<Option<ShardCheckpoint>, RunnerError> {
    let jobs_ns = Namespace::parse("jobs").map_err(map_sdk_error)?;
    let target_key = job_key(job, shard);
    let variants = domain
        .catalog_get_all(&jobs_ns, &target_key, None)
        .await
        .map_err(map_sdk_error)?;
    Ok(pick_live_checkpoint(&variants))
}

/// Lists the highest-cursor [`ShardCheckpoint`] per shard key for `job` under
/// `ns = "jobs"` using keyset-paginated prefix scans.
pub(crate) async fn list_job_checkpoints_on<M: AccessMode>(
    domain: &DomainClient<M>,
    job: &[u8],
) -> Result<Vec<(String, ShardCheckpoint)>, RunnerError> {
    let jobs_ns = Namespace::parse("jobs").map_err(map_sdk_error)?;
    let mut prefix = Vec::with_capacity(job.len() + 1);
    prefix.extend_from_slice(job);
    prefix.push(b'/');

    let mut seen_keys: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut after: Option<Vec<u8>> = None;
    loop {
        let page = domain
            .catalog_scan_page(&jobs_ns, &prefix, after.as_deref(), 512, None)
            .await
            .map_err(map_sdk_error)?;
        for entry in page.entries {
            seen_keys.insert(entry.key);
        }
        match page.next_after {
            Some(next) if !next.is_empty() => after = Some(next),
            _ => break,
        }
    }

    let mut out = Vec::with_capacity(seen_keys.len());
    for key in seen_keys {
        let variants = domain
            .catalog_get_all(&jobs_ns, &key, None)
            .await
            .map_err(map_sdk_error)?;
        if let Some(cp) = pick_live_checkpoint(&variants) {
            out.push((String::from_utf8_lossy(&key).into_owned(), cp));
        }
    }
    Ok(out)
}

/// Picks the highest-cursor live checkpoint from tier-admitted, non-recalled
/// catalog variants, breaking ties by `attested_at` descending and then
/// `variant_id` ascending.
pub(crate) fn pick_live_checkpoint(variants: &[CatalogVariant]) -> Option<ShardCheckpoint> {
    let mut best: Option<(u64, u64, ObjectDigest, ShardCheckpoint)> = None;
    for v in variants {
        if v.kind != CatalogVariantKind::Live {
            continue;
        }
        let Ok(cursor) = decode_cursor(&v.metadata) else {
            continue;
        };
        let cp = ShardCheckpoint {
            cursor: cursor.clone(),
            commit_id: CommitId::from_bytes(v.content_id.into_bytes()),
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

pub(crate) fn collect_tree_keys(tree: &TreeNode) -> Vec<String> {
    let mut keys = Vec::new();
    if let Some(entries) = tree.entries() {
        for entry in entries {
            if let Some(s) = entry.name_str() {
                keys.push(s.to_owned());
            }
        }
    }
    keys
}
