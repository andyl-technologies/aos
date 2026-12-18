//! Deterministic in-memory test harness ([`TestStore`]) and fault injection
//! ([`FaultInjector`]) gated behind the `test-support` feature.
//!
//! Provides zero-I/O in-memory stores backed by `MemoryBucket`, `ManualClock`,
//! and `CounterNonceSource`, plus controlled token minting
//! ([`TestStore::issue_token`]) and deterministic failure injection
//! (`Unavailable`, `Conflict`, `UncertainCommit`, and `CorruptPayload`).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use terrane_authz::pattern::Pattern;
use terrane_authz::token::issue_token_ed25519;
use terrane_authz::{Grant, RootBlock, Verb, WRITER_ID_CLAIM_KEY};
use terrane_format::records::StoreRecord;
use terrane_pack::SEAL_AT;
use terrane_store::{
    CatalogClient, Clock, CounterNonceSource, MAX_WAL_PUBLISH_RETRIES, ManualClock, MemoryBucket,
    NonceSource, ObjectStore, TypedStore,
};

use crate::client::builder::{
    CacheBudgets, DirectStoreSpec, build_catalog_config, build_create_only_scoped_store,
    default_selector_for_trust,
};
use crate::client::handle::{Client, ReadOnlyClient, TerraneClient};
use crate::client::transport::{
    CatalogEntry, CatalogScanPage, CatalogVariant, DirectReadTransport, DirectWriteTransport,
    ManifestSummary, ReadTransport, SealedDelta, StoreInfo, WalEntrySpec, WalPublishReceipt,
    WriteSessionBackend, WriteTransport,
};
use crate::error::{Error, ErrorKind, Result, RetryAdvice};
use crate::io::{BlobChunk, BlobReader};
use crate::types::crypto::{Credentials, PublicKey, SigningKey};
use crate::types::ids::{BlobId, CatalogId, CommitId, ObjectDigest, ObjectKind, TreeId};
use crate::types::naming::{Domain, Namespace, WriterId};
use crate::types::provenance::{
    AdminCapability, FreshnessPolicy, RecallRequest, Selector, SignedEndorsement, SnapshotTrust,
    TrustPolicy, WriteCapability,
};

#[cfg(feature = "host-cache")]
pub use crate::test_host_cache::{HostCacheVerb, TestHostCache};

const DEFAULT_TEST_START_SECS: u64 = 1_700_000_000;

static TEST_HOLDER_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Operation class targeted by a [`FaultInjector`] rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FaultTarget {
    /// Matches any SDK operation.
    Any,
    /// Matches `store_info`.
    StoreInfo,
    /// Matches `get_object`.
    GetObject,
    /// Matches `has_objects`.
    HasObjects,
    /// Matches `open_blob` and `open_blob_range`.
    OpenBlob,
    /// Matches `manifest_summary`, `catalog_get`, `catalog_get_all`, and `catalog_scan_page`.
    CatalogRead,
    /// Matches `begin_write`.
    BeginWrite,
    /// Matches `publish_wal`.
    PublishWal,
    /// Matches `endorse`.
    Endorse,
    /// Matches `recall` and `recall_global`.
    Recall,
}

impl FaultTarget {
    const fn matches(self, op: Self) -> bool {
        matches!(self, Self::Any) || matches!((self, op), (a, b) if a as u8 == b as u8)
    }
}

/// Deterministic failure injected by [`FaultInjector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FaultKind {
    /// Injects a retryable [`ErrorKind::Unavailable`] failure.
    Unavailable {
        /// Optional server-suggested retry backoff.
        retry_after: Option<Duration>,
    },
    /// Injects a [`ErrorKind::Conflict`] failure with `RereadBeforeRetry` advice.
    Conflict,
    /// Injects a [`ErrorKind::UncertainCommit`] failure with `RereadBeforeRetry` advice.
    UncertainCommit {
        /// Optional server-suggested retry backoff.
        retry_after: Option<Duration>,
    },
    /// Injects an [`ErrorKind::IntegrityViolation`] failure simulating corrupt payload bytes.
    CorruptPayload,
}

impl FaultKind {
    fn into_error(self, op: &'static str) -> Error {
        match self {
            Self::Unavailable { retry_after } => {
                Error::new(ErrorKind::Unavailable, "injected Unavailable fault")
                    .with_operation(op)
                    .with_http_status(503)
                    .with_retry(RetryAdvice::Retry { after: retry_after })
            }
            Self::Conflict => Error::new(ErrorKind::Conflict, "injected Conflict fault")
                .with_operation(op)
                .with_http_status(412)
                .with_retry(RetryAdvice::RereadBeforeRetry { after: None }),
            Self::UncertainCommit { retry_after } => Error::new(
                ErrorKind::UncertainCommit,
                "injected UncertainCommit fault; re-read WAL head before retrying",
            )
            .with_operation(op)
            .with_http_status(503)
            .with_retry(RetryAdvice::RereadBeforeRetry { after: retry_after }),
            Self::CorruptPayload => Error::new(
                ErrorKind::IntegrityViolation,
                "injected CorruptPayload fault: digest mismatch",
            )
            .with_operation(op)
            .with_retry(RetryAdvice::DoNotRetry),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct QueuedFault {
    target: FaultTarget,
    kind: FaultKind,
    remaining: usize,
}

/// Thread-safe deterministic fault injector for unit and integration tests.
#[derive(Debug, Clone, Default)]
pub struct FaultInjector {
    rules: Arc<Mutex<VecDeque<QueuedFault>>>,
    triggered: Arc<AtomicUsize>,
}

impl FaultInjector {
    /// Creates an empty [`FaultInjector`] with no active rules.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Enqueues a fault rule firing `count` times whenever `target` is invoked.
    pub fn inject(&self, target: FaultTarget, kind: FaultKind, count: usize) -> &Self {
        if count == 0 {
            return self;
        }
        if let Ok(mut guard) = self.rules.lock() {
            guard.push_back(QueuedFault {
                target,
                kind,
                remaining: count,
            });
        }
        self
    }

    /// Enqueues a one-shot fault firing once on the next matching `target`.
    pub fn inject_once(&self, target: FaultTarget, kind: FaultKind) -> &Self {
        self.inject(target, kind, 1)
    }

    /// Removes all queued fault rules.
    pub fn clear(&self) {
        if let Ok(mut guard) = self.rules.lock() {
            guard.clear();
        }
    }

    /// Returns the total number of faults triggered so far.
    #[must_use]
    pub fn triggered_count(&self) -> usize {
        self.triggered.load(Ordering::SeqCst)
    }

    fn take(&self, op: FaultTarget) -> Option<FaultKind> {
        let mut guard = self.rules.lock().ok()?;
        let pos = guard.iter().position(|r| r.target.matches(op))?;
        let kind = guard[pos].kind;
        guard[pos].remaining = guard[pos].remaining.saturating_sub(1);
        if guard[pos].remaining == 0 {
            guard.remove(pos);
        }
        self.triggered.fetch_add(1, Ordering::SeqCst);
        Some(kind)
    }
}

/// Parameters for minting test [`Credentials`] via [`TestStore::issue_token`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct TestTokenSpec {
    /// UTF-8 subject recorded on the root authority block.
    pub subject: String,
    /// Disclosure domains granted by this test token (defaults to `[Domain::public()]`).
    pub domains: Vec<Domain>,
    /// Optional `writer_id` root claim bound to the token.
    pub writer_id: Option<WriterId>,
    /// Whether to include `Verb::Admin` in the granted verbs.
    pub admin: bool,
    /// Optional explicit expiry Unix timestamp (defaults to `store.now() + 86_400`).
    pub expiry: Option<u64>,
    /// Additional issuer-signed `origin.*` claims attached to the root block.
    pub origin_claims: Vec<(String, String)>,
}

impl Default for TestTokenSpec {
    fn default() -> Self {
        Self {
            subject: "test-client".to_owned(),
            domains: vec![Domain::public()],
            writer_id: WriterId::parse("test-writer").ok(),
            admin: false,
            expiry: None,
            origin_claims: Vec::new(),
        }
    }
}

impl TestTokenSpec {
    /// Creates a new [`TestTokenSpec`] for `subject` with `public` domain grants.
    #[must_use]
    pub fn new(subject: impl Into<String>) -> Self {
        Self {
            subject: subject.into(),
            ..Self::default()
        }
    }

    /// Overrides the granted disclosure domains.
    #[must_use]
    pub fn domains(mut self, domains: Vec<Domain>) -> Self {
        self.domains = domains;
        self
    }

    /// Sets the `writer_id` root claim on the issued token.
    #[must_use]
    pub fn writer_id(mut self, writer_id: WriterId) -> Self {
        self.writer_id = Some(writer_id);
        self
    }

    /// Grants `Admin` verb authority so the token can construct [`AdminCapability`].
    #[must_use]
    pub const fn admin(mut self, admin: bool) -> Self {
        self.admin = admin;
        self
    }

    /// Sets an explicit token expiry timestamp in Unix seconds.
    #[must_use]
    pub const fn expiry(mut self, unix_secs: u64) -> Self {
        self.expiry = Some(unix_secs);
        self
    }

    /// Attaches an issuer-signed root origin claim `(key, value)`.
    #[must_use]
    pub fn with_origin_claim(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.origin_claims.push((key.into(), value.into()));
        self
    }
}

/// Deterministic in-memory Terrane store for fast, zero-I/O unit and
/// integration testing.
#[derive(Clone)]
pub struct TestStore {
    bucket: Arc<MemoryBucket>,
    clock: Arc<ManualClock>,
    nonces: Arc<CounterNonceSource>,
    catalog_id: CatalogId,
    issuer_key: SigningKey,
    snapshot_key: SigningKey,
    timestamp_key: SigningKey,
    faults: Option<FaultInjector>,
}

impl std::fmt::Debug for TestStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestStore")
            .field("catalog_id", &self.catalog_id)
            .field("now", &self.now())
            .field("has_faults", &self.faults.is_some())
            .finish()
    }
}

impl TestStore {
    /// Initializes a fresh deterministic in-memory [`TestStore`] with a valid
    /// `STORE` record, `ManualClock`, `CounterNonceSource`, and test Ed25519
    /// issuer, snapshot, and timestamp keys.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if encoding or storing the initial `STORE` record fails.
    pub fn new() -> Result<Self> {
        let bucket = Arc::new(MemoryBucket::with_clock(DEFAULT_TEST_START_SECS, 0));
        let clock = Arc::new(ManualClock::new(100, DEFAULT_TEST_START_SECS));
        let nonces = Arc::new(CounterNonceSource::default());
        let catalog_id = CatalogId::from_bytes([0x54; 16]);

        let store_rec = StoreRecord::new(*catalog_id.as_bytes());
        let encoded = store_rec
            .encode()
            .map_err(|err| Error::new(ErrorKind::Internal, err.to_string()).with_source(err))?;

        // Populate `STORE` synchronously through a dedicated create call on MemoryBucket.
        let store_ref = Arc::clone(&bucket);
        let init_fut = async move { store_ref.create("STORE", Bytes::from(encoded)).await };
        let waker = futures_util::task::noop_waker();
        let mut cx = std::task::Context::from_waker(&waker);
        let mut pinned = Box::pin(init_fut);
        match pinned.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(Ok(_)) => {}
            std::task::Poll::Ready(Err(err)) => {
                return Err(Error::from_store_error("test_store_init", None, err));
            }
            std::task::Poll::Pending => {
                return Err(Error::new(
                    ErrorKind::Internal,
                    "MemoryBucket::create unexpectedly returned Pending",
                ));
            }
        }

        Ok(Self {
            bucket,
            clock,
            nonces,
            catalog_id,
            issuer_key: SigningKey::from_bytes([0x11; 32]),
            snapshot_key: SigningKey::from_bytes([0x22; 32]),
            timestamp_key: SigningKey::from_bytes([0x33; 32]),
            faults: None,
        })
    }

    /// Returns the 16-byte [`CatalogId`] written to this store's `STORE` record.
    #[must_use]
    pub const fn catalog_id(&self) -> CatalogId {
        self.catalog_id
    }

    /// Returns the test token-issuer Ed25519 [`PublicKey`].
    #[must_use]
    pub fn issuer_public_key(&self) -> PublicKey {
        self.issuer_key.public_key()
    }

    /// Returns the test Snapshot-authority Ed25519 [`PublicKey`].
    #[must_use]
    pub fn snapshot_public_key(&self) -> PublicKey {
        self.snapshot_key.public_key()
    }

    /// Returns the test Timestamp-authority Ed25519 [`PublicKey`].
    #[must_use]
    pub fn timestamp_public_key(&self) -> PublicKey {
        self.timestamp_key.public_key()
    }

    /// Returns a fail-closed daemonless monotonic [`TrustPolicy`] pinned to
    /// this store's issuer key, snapshot key, and [`CatalogId`].
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if constructing the trust policy fails.
    pub fn trust_policy(&self) -> Result<TrustPolicy> {
        TrustPolicy::builder(
            vec![self.issuer_public_key()],
            SnapshotTrust::DaemonlessMonotonic {
                snapshot_keys: vec![self.snapshot_public_key()],
            },
            FreshnessPolicy::monotonic(0),
        )
        .catalog_id(self.catalog_id)
        .build()
    }

    /// Returns a [`DirectStoreSpec`] backed by this store's in-memory bucket
    /// for use with [`crate::ClientBuilder::direct`] or
    /// [`crate::ClientBuilder::hybrid_zonal`].
    #[must_use]
    pub fn direct_store_spec(&self) -> DirectStoreSpec {
        DirectStoreSpec::InMemory {
            bucket: Arc::clone(&self.bucket),
            clock: Arc::clone(&self.clock) as Arc<dyn Clock>,
            nonces: Arc::clone(&self.nonces) as Arc<dyn NonceSource>,
        }
    }

    /// Mints validated test [`Credentials`] signed by this store's test issuer key.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if claims are invalid or token signing fails.
    pub fn issue_token(&self, spec: TestTokenSpec) -> Result<Credentials> {
        let seq = TEST_HOLDER_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut seed = [0x60u8; 32];
        seed[..8].copy_from_slice(&seq.to_le_bytes());
        let holder = SigningKey::from_bytes(seed);

        let pattern = Pattern::parse_utf8("**").ok_or_else(|| {
            Error::new(
                ErrorKind::Internal,
                "static wildcard pattern failed to parse",
            )
        })?;
        let mut verbs = vec![Verb::Read, Verb::Fork, Verb::Commit, Verb::Tag];
        if spec.admin {
            verbs.push(Verb::Admin);
        }

        let domains = if spec.domains.is_empty() {
            vec![Domain::public()]
        } else {
            spec.domains
        };
        let grants: Vec<Grant> = domains
            .into_iter()
            .map(|d| Grant {
                domain: d.to_format(),
                pattern: pattern.clone(),
                verbs: verbs.clone(),
            })
            .collect();

        let mut claims: Vec<(Vec<u8>, Vec<u8>)> = spec
            .origin_claims
            .into_iter()
            .map(|(k, v)| (k.into_bytes(), v.into_bytes()))
            .collect();
        if let Some(writer) = spec.writer_id {
            claims.retain(|(k, _)| k.as_slice() != WRITER_ID_CLAIM_KEY);
            claims.push((WRITER_ID_CLAIM_KEY.to_vec(), writer.as_bytes().to_vec()));
        }
        claims.sort_by(|a, b| a.0.cmp(&b.0));
        claims.dedup_by(|a, b| a.0 == b.0);

        let expiry = spec
            .expiry
            .unwrap_or_else(|| self.now().saturating_add(86_400));
        let root = RootBlock {
            subject: spec.subject.into_bytes(),
            grants,
            expiry,
            holder: holder.public_key().as_bytes().to_vec(),
            claims,
        };
        let token = issue_token_ed25519(self.issuer_key.as_dalek(), root).map_err(|err| {
            Error::new(ErrorKind::Internal, format!("issue test token: {err}"))
                .with_operation("test_issue_token")
                .with_source(err)
        })?;

        Credentials::from_token_and_key_internal(token, holder)
    }

    /// Advances both the store's simulated server clock and client `ManualClock`
    /// by `secs` seconds.
    pub fn advance_time(&self, secs: u64) {
        self.bucket.advance(secs);
        self.clock.advance(secs);
    }

    /// Returns the store's current simulated Unix time in seconds.
    #[must_use]
    pub fn now(&self) -> u64 {
        self.bucket.now()
    }

    /// Configures simulated object-store `LIST` visibility lag in seconds.
    pub fn set_list_lag(&self, lag_secs: u64) {
        self.bucket.set_list_lag(lag_secs);
    }

    /// Returns a cloned handle to this store with `faults` attached to every
    /// client subsequently constructed from it.
    #[must_use]
    pub fn with_faults(&self, faults: FaultInjector) -> Self {
        let mut cloned = self.clone();
        cloned.faults = Some(faults);
        cloned
    }

    /// Connects a strict [`ReadOnlyClient`] backed by this [`TestStore`]
    /// (`OpenMode::ReadOnly`, zero write probes).
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if building the trust policy fails.
    pub fn read_only_client(&self) -> Result<ReadOnlyClient> {
        let trust = self.trust_policy()?;
        let budgets = CacheBudgets::default();
        let ro_typed = Arc::new(TypedStore::open_read_only(Arc::clone(&self.bucket)));
        let ro_store = ro_typed.as_object_store();
        let catalog = Arc::new(CatalogClient::new(
            Arc::clone(&ro_store),
            build_catalog_config(&trust, &budgets),
        ));
        let sel = default_selector_for_trust(&trust, None)?;
        let direct = Arc::new(DirectReadTransport::new(
            ro_store,
            catalog,
            budgets.decoded_objects,
            trust.catalog_id(),
            sel,
        ));
        let read: Arc<dyn ReadTransport> = match &self.faults {
            Some(faults) => Arc::new(FaultingReadTransport {
                inner: direct,
                faults: faults.clone(),
            }),
            None => direct,
        };
        Ok(TerraneClient::new_read_only(read))
    }

    /// Connects a [`Client`] (`ReadWrite`) with a default writer token and a
    /// `CreateOnly`-probed `ScopedStore`.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if minting default credentials or running the
    /// `createOnly` startup probe fails.
    pub async fn client(&self) -> Result<Client> {
        let creds = self.issue_token(TestTokenSpec::default())?;
        self.client_with_credentials(creds).await
    }

    /// Connects a [`Client`] (`ReadWrite`) using explicit test `credentials`.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if `credentials` lack a `writer_id` claim or the
    /// `createOnly` startup probe fails.
    pub async fn client_with_credentials(&self, credentials: Credentials) -> Result<Client> {
        let trust = self.trust_policy()?;
        let budgets = CacheBudgets::default();
        let write_cap = WriteCapability::from_credentials(credentials)?;
        let scoped = build_create_only_scoped_store(
            Arc::clone(&self.bucket) as Arc<dyn ObjectStore>,
            &write_cap,
            &[],
            self.nonces.as_ref(),
        )
        .await?;

        let catalog = Arc::new(CatalogClient::new(
            Arc::clone(&scoped),
            build_catalog_config(&trust, &budgets),
        ));
        let sel = default_selector_for_trust(&trust, None)?;
        let direct_read = Arc::new(DirectReadTransport::new(
            Arc::clone(&scoped),
            Arc::clone(&catalog),
            budgets.decoded_objects,
            trust.catalog_id(),
            sel,
        ));
        let direct_write = Arc::new(DirectWriteTransport::new(
            scoped,
            catalog,
            write_cap,
            Arc::clone(&self.clock) as Arc<dyn Clock>,
            Arc::clone(&self.nonces) as Arc<dyn NonceSource>,
            usize::try_from(SEAL_AT).unwrap_or(32 * 1024 * 1024),
            MAX_WAL_PUBLISH_RETRIES,
        ));

        let (read, write): (Arc<dyn ReadTransport>, Arc<dyn WriteTransport>) = match &self.faults {
            Some(faults) => (
                Arc::new(FaultingReadTransport {
                    inner: direct_read,
                    faults: faults.clone(),
                }),
                Arc::new(FaultingWriteTransport {
                    inner: direct_write,
                    faults: faults.clone(),
                }),
            ),
            None => (direct_read, direct_write),
        };
        Ok(TerraneClient::new_read_write(read, write))
    }

    /// Returns the number of keys currently stored inside the underlying
    /// `MemoryBucket` (useful for asserting zero write probes on `ReadOnlyClient`).
    #[must_use]
    pub fn raw_key_count(&self) -> usize {
        self.bucket.len()
    }
}

struct FaultingReadTransport {
    inner: Arc<dyn ReadTransport>,
    faults: FaultInjector,
}

#[async_trait]
impl ReadTransport for FaultingReadTransport {
    async fn store_info(&self) -> Result<StoreInfo> {
        if let Some(kind) = self.faults.take(FaultTarget::StoreInfo) {
            return Err(kind.into_error("store_info"));
        }
        self.inner.store_info().await
    }

    async fn manifest_summary(
        &self,
        domain: &Domain,
        selector: Option<&Selector>,
    ) -> Result<Option<ManifestSummary>> {
        if let Some(kind) = self.faults.take(FaultTarget::CatalogRead) {
            return Err(kind.into_error("manifest_summary"));
        }
        self.inner.manifest_summary(domain, selector).await
    }

    async fn get_object(
        &self,
        domain: &Domain,
        kind: ObjectKind,
        id: ObjectDigest,
    ) -> Result<Option<BlobChunk>> {
        if let Some(fault) = self.faults.take(FaultTarget::GetObject) {
            return Err(fault.into_error("get_object"));
        }
        self.inner.get_object(domain, kind, id).await
    }

    async fn has_objects(
        &self,
        domain: &Domain,
        items: &[(ObjectKind, ObjectDigest)],
    ) -> Result<Vec<bool>> {
        if let Some(fault) = self.faults.take(FaultTarget::HasObjects) {
            return Err(fault.into_error("has_objects"));
        }
        self.inner.has_objects(domain, items).await
    }

    async fn open_blob(&self, domain: &Domain, id: BlobId) -> Result<BlobReader> {
        if let Some(fault) = self.faults.take(FaultTarget::OpenBlob) {
            return Err(fault.into_error("open_blob"));
        }
        self.inner.open_blob(domain, id).await
    }

    async fn open_blob_range(
        &self,
        domain: &Domain,
        id: BlobId,
        start: u64,
        end_inclusive: u64,
    ) -> Result<BlobReader> {
        if let Some(fault) = self.faults.take(FaultTarget::OpenBlob) {
            return Err(fault.into_error("open_blob_range"));
        }
        self.inner
            .open_blob_range(domain, id, start, end_inclusive)
            .await
    }

    async fn catalog_get(
        &self,
        domain: &Domain,
        namespace: &Namespace,
        key: &[u8],
        selector: Option<&Selector>,
    ) -> Result<Option<CatalogEntry>> {
        if let Some(fault) = self.faults.take(FaultTarget::CatalogRead) {
            return Err(fault.into_error("catalog_get"));
        }
        self.inner
            .catalog_get(domain, namespace, key, selector)
            .await
    }

    async fn catalog_get_all(
        &self,
        domain: &Domain,
        namespace: &Namespace,
        key: &[u8],
        selector: Option<&Selector>,
    ) -> Result<Vec<CatalogVariant>> {
        if let Some(fault) = self.faults.take(FaultTarget::CatalogRead) {
            return Err(fault.into_error("catalog_get_all"));
        }
        self.inner
            .catalog_get_all(domain, namespace, key, selector)
            .await
    }

    async fn catalog_scan_page(
        &self,
        domain: &Domain,
        namespace: &Namespace,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
        selector: Option<&Selector>,
    ) -> Result<CatalogScanPage> {
        if let Some(fault) = self.faults.take(FaultTarget::CatalogRead) {
            return Err(fault.into_error("catalog_scan_page"));
        }
        self.inner
            .catalog_scan_page(domain, namespace, prefix, after, limit, selector)
            .await
    }

    fn effective_catalog_selector(
        &self,
        selector: Option<&Selector>,
    ) -> terrane_catalog::provenance::Selector {
        self.inner.effective_catalog_selector(selector)
    }

    async fn load_raw_catalog_variants(
        &self,
        domain: &Domain,
        namespace: &[u8],
        key: &[u8],
        selector: Option<&Selector>,
    ) -> Result<(
        Vec<terrane_catalog::provenance::Variant>,
        terrane_catalog::recall::RecallSet,
    )> {
        if let Some(fault) = self.faults.take(FaultTarget::CatalogRead) {
            return Err(fault.into_error("resolve_ref"));
        }
        self.inner
            .load_raw_catalog_variants(domain, namespace, key, selector)
            .await
    }

    async fn load_recall_set(&self, domain: &Domain) -> Result<terrane_catalog::recall::RecallSet> {
        self.inner.load_recall_set(domain).await
    }

    async fn read_wal(
        &self,
        domain: &Domain,
        writer: &WriterId,
        seq: u64,
    ) -> Result<Option<BlobChunk>> {
        if let Some(fault) = self.faults.take(FaultTarget::CatalogRead) {
            return Err(fault.into_error("read_wal"));
        }
        self.inner.read_wal(domain, writer, seq).await
    }

    async fn list_catalog_manifests(&self, domain: &Domain) -> Result<Vec<String>> {
        if let Some(fault) = self.faults.take(FaultTarget::CatalogRead) {
            return Err(fault.into_error("list_catalog_manifests"));
        }
        self.inner.list_catalog_manifests(domain).await
    }
}

struct FaultingWriteTransport {
    inner: Arc<dyn WriteTransport>,
    faults: FaultInjector,
}

#[async_trait]
impl WriteTransport for FaultingWriteTransport {
    fn begin_write(&self, domain: &Domain) -> Result<(WriterId, WriteSessionBackend)> {
        if let Some(fault) = self.faults.take(FaultTarget::BeginWrite) {
            return Err(fault.into_error("begin_write"));
        }
        self.inner.begin_write(domain)
    }

    fn begin_write_as(
        &self,
        domain: &Domain,
        writer_id: WriterId,
    ) -> Result<(WriterId, WriteSessionBackend)> {
        if let Some(fault) = self.faults.take(FaultTarget::BeginWrite) {
            return Err(fault.into_error("begin_write_as"));
        }
        self.inner.begin_write_as(domain, writer_id)
    }

    async fn publish_wal(
        &self,
        domain: &Domain,
        delta: &SealedDelta,
        entries: &[WalEntrySpec],
    ) -> Result<WalPublishReceipt> {
        if let Some(fault) = self.faults.take(FaultTarget::PublishWal) {
            return Err(fault.into_error("publish_wal"));
        }
        self.inner.publish_wal(domain, delta, entries).await
    }

    async fn endorse(&self, domain: &Domain, endorsement: &SignedEndorsement) -> Result<u64> {
        if let Some(fault) = self.faults.take(FaultTarget::Endorse) {
            return Err(fault.into_error("endorse"));
        }
        self.inner.endorse(domain, endorsement).await
    }

    async fn recall(
        &self,
        domain: &Domain,
        admin: &AdminCapability,
        recall: &RecallRequest,
    ) -> Result<u64> {
        if let Some(fault) = self.faults.take(FaultTarget::Recall) {
            return Err(fault.into_error("recall"));
        }
        self.inner.recall(domain, admin, recall).await
    }

    async fn recall_global(&self, admin: &AdminCapability, recall: &RecallRequest) -> Result<u64> {
        if let Some(fault) = self.faults.take(FaultTarget::Recall) {
            return Err(fault.into_error("recall_global"));
        }
        self.inner.recall_global(admin, recall).await
    }

    fn build_signed_commit(
        &self,
        writer_id: &WriterId,
        tree_id: TreeId,
        parents: Vec<CommitId>,
        author: &str,
        message: &str,
        time: Option<u64>,
    ) -> Result<(CommitId, Vec<u8>)> {
        self.inner
            .build_signed_commit(writer_id, tree_id, parents, author, message, time)
    }
}
