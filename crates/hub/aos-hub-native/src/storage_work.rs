//! Native client for bounded work executed beside an object store by Workers.
//!
//! The Native Hub signs an exact, short-lived plan and accepts only a matching
//! typed result. Placement and binding rows remain authoritative in SQL; the
//! caller rechecks their revisions before committing any derived state.

use std::borrow::Cow;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};
use aos_hub_db::db::BindingCredentialRevisionRecord;
use aos_hub_db::db::BindingRecord;
use aos_hub_db::db::BindingWriteRevisionRecord;
use aos_hub_db::db::Database;
use aos_hub_db::db::OciUploadChunkRecord;
use aos_hub_db::db::SurfacePlacementRecord;
use aos_hub_db::storage_work::LEGACY_MAX_GIT_INSPECTION_BATCH;
use aos_hub_db::storage_work::MAX_BINDING_CONTROL_BYTES;
use aos_hub_db::storage_work::MAX_CANONICAL_IMAGE_METADATA_BYTES;
use aos_hub_db::storage_work::MAX_DOCUMENTATION_INSPECTION_BATCH;
use aos_hub_db::storage_work::MAX_DOCUMENTATION_ROWS;
use aos_hub_db::storage_work::MAX_GIT_INSPECTION_BATCH;
use aos_hub_db::storage_work::MAX_GIT_INSPECTION_CONTENT_BYTES;
use aos_hub_db::storage_work::MAX_METADATA_BYTES;
use aos_hub_db::storage_work::MAX_METADATA_INSPECTION_BATCH;
use aos_hub_db::storage_work::MAX_OCI_HASH_RANGE_BYTES;
use aos_hub_db::storage_work::MAX_OCI_RANGE_BYTES;
use aos_hub_db::storage_work::MAX_RESULT_BYTES;
use aos_hub_db::storage_work::MAX_VERIFY_SOURCE_BYTES;
use aos_hub_db::storage_work::STORAGE_BINDING_CONTROL_PATH;
use aos_hub_db::storage_work::STORAGE_CAPABILITIES_CHALLENGE;
use aos_hub_db::storage_work::STORAGE_CAPABILITIES_PATH;
use aos_hub_db::storage_work::STORAGE_WORK_PATH;
use aos_hub_db::storage_work::STORAGE_WORK_SIGNATURE_HEADER;
use aos_hub_db::storage_work::StorageBindingAcknowledgement;
use aos_hub_db::storage_work::StorageBindingControl;
use aos_hub_db::storage_work::StorageBindingPublication;
use aos_hub_db::storage_work::StorageBindingSnapshot;
use aos_hub_db::storage_work::StorageCapabilities;
use aos_hub_db::storage_work::StorageCredentialMaterial;
use aos_hub_db::storage_work::StorageCredentialSelector;
use aos_hub_db::storage_work::StorageDocumentationBatchCursor;
use aos_hub_db::storage_work::StorageDocumentationItem;
use aos_hub_db::storage_work::StorageGitObjectProjection;
use aos_hub_db::storage_work::StorageOciChunkSource;
use aos_hub_db::storage_work::StorageWorkKey;
use aos_hub_db::storage_work::StorageWorkOperation;
use aos_hub_db::storage_work::StorageWorkOutcome;
use aos_hub_db::storage_work::StorageWorkPlan;
use aos_hub_db::storage_work::StorageWorkResult;
use aos_hub_model::secret_version::SecretVersionResolver;
use aos_hub_model::secret_version::verify_secret_fingerprint;
use aos_hub_model::storage::DocumentationInspection;
use aos_hub_model::storage::FrozenSurfaceAccess;
use aos_hub_model::storage::MultipartAbortOutcome;
use aos_hub_model::storage::PartTag;
use aos_hub_model::storage::StorageCredentialProbeResult;
use aos_hub_service::fetch::DocumentationInspectionRequest;
use aos_hub_service::fetch::StreamedRead;
use aos_hub_service::fetch::SurfaceDeliveryHead;
use aos_hub_service::fetch::SurfaceFetch;
use aos_hub_service::fetch::SurfaceInventoryHashChunk;
use aos_hub_service::fetch::SurfaceListPage;
use aos_hub_service::fetch::SurfaceListedEvidence;
use aos_hub_service::fetch::SurfaceObjectEvidence;
use aos_hub_service::fetch::SurfaceProvider;
use aos_hub_service::surface_write::SurfaceDeleteOutcome;
use aos_hub_service::surface_write::SurfaceDeletePrecondition;
use aos_hub_service::surface_write::SurfaceWrite;
use aos_hub_service::surface_write::SurfaceWriteProvider;
use aos_hub_service::topology_probe::StorageCredentialProbeProvider;
use aos_registry_format::{object, object_bundle};
use async_trait::async_trait;
use base64::Engine as _;
use futures_util::{StreamExt as _, TryStreamExt as _};
use sha2::Digest as _;
use tokio::sync::{Mutex, Semaphore};
use zeroize::Zeroizing;

mod binding_cohorts;
mod binding_custody;
#[cfg(test)]
mod canonical_image_metadata_tests;
mod control;
mod fetch;
mod frozen;
mod frozen_head;
mod oci_projection;
mod protected_inspection;
mod read_retry;
#[cfg(test)]
mod read_retry_tests;
#[cfg(test)]
mod result_acceptance_tests;
mod telemetry;
mod tree_projection;

// Limit each index walk's simultaneous cross-cloud inspection requests.
const MAX_PARALLEL_GIT_INSPECTION_BATCHES: usize = 8;
// Limit simultaneous cross-cloud batched documentation inspection requests.
const MAX_PARALLEL_DOCUMENTATION_INSPECTION_BATCHES: usize = 8;
// Reuse a verified placement/binding fence across read-only storage-work bursts
// within one fetcher lifetime so an index walk does not issue 2N SQL queries.
// Mutating operations, retries, and version changes always recheck SQL live,
// and snapshot installation independently enforces `registry_index_mutation_guard`.
const READ_FENCE_CACHE_TTL: Duration = Duration::from_secs(5);
// Background indexing, inventory, cleanup, and mirror passes share a bounded
// controller pool so they never starve interactive user traffic.
const MAX_BACKGROUND_IN_FLIGHT_STORAGE_PLANS: usize = 4;
// Interactive reads, uploads, and OCI range operations run on a dedicated
// higher-concurrency semaphore.
const MAX_INTERACTIVE_IN_FLIGHT_STORAGE_PLANS: usize = 16;
const DEFAULT_STORAGE_WORK_TIMEOUT_SECS: u64 = 60;
const MIN_STORAGE_WORK_TIMEOUT_SECS: u64 = 5;
const MAX_STORAGE_WORK_TIMEOUT_SECS: u64 = 600;
const DEFAULT_STORAGE_WORK_LONG_TIMEOUT_SECS: u64 = 10 * 60;
const MIN_STORAGE_WORK_LONG_TIMEOUT_SECS: u64 = 60;
const MAX_STORAGE_WORK_LONG_TIMEOUT_SECS: u64 = 30 * 60;
const MAX_READ_WORK_ATTEMPTS: usize = 3;

/// Result of probing the paired hybrid Worker's capabilities and console bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsoleReadiness {
    /// Worker capabilities and console asset bundle version match Native.
    Ready,
    /// Worker capabilities match this deployment, but its console asset bundle
    /// differs from Native (expected briefly during rolling deploys).
    AssetVersionSkew {
        /// Console asset version compiled into this Native binary.
        expected: &'static str,
        /// Console asset version reported by the Worker, if any.
        actual: Option<String>,
    },
}

/// Configurable concurrency and HTTP timeout policy for [`RemoteStorageWorkClient`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageWorkClientConfig {
    /// Maximum simultaneous interactive storage-work requests.
    pub interactive_concurrency: usize,
    /// Maximum simultaneous background/controller storage-work requests.
    pub background_concurrency: usize,
    /// Base HTTP timeout for standard storage-work requests.
    pub request_timeout: Duration,
    /// Extended HTTP timeout for large `InspectSha256`, `ComposeOciBlob`, and
    /// mirror/pack verification operations.
    pub long_request_timeout: Duration,
}

impl Default for StorageWorkClientConfig {
    fn default() -> Self {
        Self {
            interactive_concurrency: MAX_INTERACTIVE_IN_FLIGHT_STORAGE_PLANS,
            background_concurrency: MAX_BACKGROUND_IN_FLIGHT_STORAGE_PLANS,
            request_timeout: Duration::from_secs(DEFAULT_STORAGE_WORK_TIMEOUT_SECS),
            long_request_timeout: Duration::from_secs(DEFAULT_STORAGE_WORK_LONG_TIMEOUT_SECS),
        }
    }
}

impl StorageWorkClientConfig {
    /// Reads client timeouts and concurrency limits from process environment variables.
    ///
    /// Supported variables:
    /// - `HUB_STORAGE_WORK_TIMEOUT_SECS` (default `60`, range `5..=600`)
    /// - `HUB_STORAGE_WORK_LONG_TIMEOUT_SECS` (default `600`, range `60..=1800`)
    /// - `HUB_STORAGE_WORK_INTERACTIVE_CONCURRENCY` (default `16`, range `1..=128`)
    /// - `HUB_STORAGE_WORK_BACKGROUND_CONCURRENCY` (default `4`, range `1..=64`)
    ///
    /// # Errors
    ///
    /// Returns an error if any configured variable cannot be parsed or is outside its valid range.
    pub fn from_env() -> Result<Self> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    pub(crate) fn from_lookup<F>(lookup: F) -> Result<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut config = Self::default();
        if let Some(raw) =
            lookup("HUB_STORAGE_WORK_TIMEOUT_SECS").filter(|value| !value.trim().is_empty())
        {
            let secs = raw
                .trim()
                .parse::<u64>()
                .context("HUB_STORAGE_WORK_TIMEOUT_SECS must be an integer")?;
            anyhow::ensure!(
                (MIN_STORAGE_WORK_TIMEOUT_SECS..=MAX_STORAGE_WORK_TIMEOUT_SECS).contains(&secs),
                "HUB_STORAGE_WORK_TIMEOUT_SECS must be between {MIN_STORAGE_WORK_TIMEOUT_SECS} and {MAX_STORAGE_WORK_TIMEOUT_SECS}"
            );
            config.request_timeout = Duration::from_secs(secs);
        }
        if let Some(raw) =
            lookup("HUB_STORAGE_WORK_LONG_TIMEOUT_SECS").filter(|value| !value.trim().is_empty())
        {
            let secs = raw
                .trim()
                .parse::<u64>()
                .context("HUB_STORAGE_WORK_LONG_TIMEOUT_SECS must be an integer")?;
            anyhow::ensure!(
                (MIN_STORAGE_WORK_LONG_TIMEOUT_SECS..=MAX_STORAGE_WORK_LONG_TIMEOUT_SECS)
                    .contains(&secs),
                "HUB_STORAGE_WORK_LONG_TIMEOUT_SECS must be between {MIN_STORAGE_WORK_LONG_TIMEOUT_SECS} and {MAX_STORAGE_WORK_LONG_TIMEOUT_SECS}"
            );
            config.long_request_timeout = Duration::from_secs(secs);
        }
        if let Some(raw) = lookup("HUB_STORAGE_WORK_INTERACTIVE_CONCURRENCY")
            .filter(|value| !value.trim().is_empty())
        {
            let count = raw
                .trim()
                .parse::<usize>()
                .context("HUB_STORAGE_WORK_INTERACTIVE_CONCURRENCY must be an integer")?;
            anyhow::ensure!(
                (1..=128).contains(&count),
                "HUB_STORAGE_WORK_INTERACTIVE_CONCURRENCY must be between 1 and 128"
            );
            config.interactive_concurrency = count;
        }
        if let Some(raw) = lookup("HUB_STORAGE_WORK_BACKGROUND_CONCURRENCY")
            .filter(|value| !value.trim().is_empty())
        {
            let count = raw
                .trim()
                .parse::<usize>()
                .context("HUB_STORAGE_WORK_BACKGROUND_CONCURRENCY must be an integer")?;
            anyhow::ensure!(
                (1..=64).contains(&count),
                "HUB_STORAGE_WORK_BACKGROUND_CONCURRENCY must be between 1 and 64"
            );
            config.background_concurrency = count;
        }
        if config.long_request_timeout < config.request_timeout {
            config.long_request_timeout = config.request_timeout;
        }
        Ok(config)
    }
}

pub(crate) fn is_background_storage_operation(operation: &StorageWorkOperation) -> bool {
    long_running_storage_operation(operation)
        || matches!(
            operation,
            StorageWorkOperation::ListPage { .. }
                | StorageWorkOperation::DeleteIfMatches { .. }
                | StorageWorkOperation::DeleteOciStaging { .. }
                | StorageWorkOperation::DeleteProbe { .. }
                | StorageWorkOperation::InspectGitObject { .. }
                | StorageWorkOperation::InspectGitObjects { .. }
                | StorageWorkOperation::FilterGitTreeEntries { .. }
                | StorageWorkOperation::InspectMetadata { .. }
                | StorageWorkOperation::InspectMetadataObjects { .. }
                | StorageWorkOperation::InspectCanonicalImageMetadata { .. }
                | StorageWorkOperation::InspectDocumentation { .. }
                | StorageWorkOperation::InspectDocumentationObjects { .. }
                | StorageWorkOperation::InspectDocumentationContent { .. }
                | StorageWorkOperation::VerifyPreparedGitIndex { .. }
                | StorageWorkOperation::PutPreparedControl { .. }
        )
}

fn retryable_read_operation(operation: &StorageWorkOperation) -> bool {
    matches!(
        operation,
        StorageWorkOperation::Head { .. }
            | StorageWorkOperation::VerifyPreparedGitIndex { .. }
            | StorageWorkOperation::ListPage { .. }
            | StorageWorkOperation::InspectSha256 { .. }
            | StorageWorkOperation::InspectGitObject { .. }
            | StorageWorkOperation::InspectGitObjects { .. }
            | StorageWorkOperation::FilterGitTreeEntries { .. }
            | StorageWorkOperation::InspectMetadata { .. }
            | StorageWorkOperation::InspectMetadataObjects { .. }
            | StorageWorkOperation::InspectCanonicalImageMetadata { .. }
            | StorageWorkOperation::InspectDocumentation { .. }
            | StorageWorkOperation::InspectDocumentationObjects { .. }
            | StorageWorkOperation::InspectDocumentationContent { .. }
            | StorageWorkOperation::InspectOciRange { .. }
            | StorageWorkOperation::InspectReleaseCatalogRange { .. }
            | StorageWorkOperation::HashOciRange { .. }
    )
}

fn cacheable_read_fence_operation(plan: &StorageWorkPlan) -> bool {
    plan.binding_snapshot_revision.is_none()
        && plan.binding_kind == "deployment_r2"
        && matches!(
            plan.operation,
            StorageWorkOperation::InspectGitObject { .. }
                | StorageWorkOperation::InspectGitObjects { .. }
                | StorageWorkOperation::FilterGitTreeEntries { .. }
                | StorageWorkOperation::InspectMetadata { .. }
                | StorageWorkOperation::InspectMetadataObjects { .. }
                | StorageWorkOperation::InspectCanonicalImageMetadata { .. }
                | StorageWorkOperation::InspectDocumentation { .. }
                | StorageWorkOperation::InspectDocumentationObjects { .. }
                | StorageWorkOperation::InspectDocumentationContent { .. }
        )
}

fn retryable_worker_status(status: reqwest::StatusCode) -> bool {
    matches!(
        status,
        reqwest::StatusCode::INTERNAL_SERVER_ERROR
            | reqwest::StatusCode::BAD_GATEWAY
            | reqwest::StatusCode::SERVICE_UNAVAILABLE
            | reqwest::StatusCode::GATEWAY_TIMEOUT
    )
}

/// Authenticated Native-to-Worker executor client.
pub struct RemoteStorageWorkClient {
    endpoint: String,
    capabilities_endpoint: String,
    binding_control_endpoint: String,
    frozen_cleanup_endpoint: String,
    oci_projection_endpoint: String,
    deployment_id: String,
    key: StorageWorkKey,
    http: reqwest::Client,
    semantic_observation_http: reqwest::Client,
    long_request_timeout: Duration,
    /// Bounded semaphore for background controller work (inventory, GC, mirrors).
    in_flight: Semaphore,
    /// Dedicated higher-concurrency semaphore for interactive user-facing work.
    interactive_in_flight: Semaphore,
    binding_publication_gate: Mutex<()>,
    binding_custody_cohorts: binding_cohorts::BindingCustodyCohorts,
    published_bindings: RwLock<BTreeMap<i64, StorageBindingSnapshot>>,
    /// Tracks whether the paired Worker advertises `inspect_documentation_objects`.
    /// Defaults to `true` and disables cleanly on older Workers during rolling deploys.
    supports_documentation_batch: AtomicBool,
    /// Maximum Git object batch size accepted by the paired Worker. Defaults to
    /// [`MAX_GIT_INSPECTION_BATCH`] and drops to [`LEGACY_MAX_GIT_INSPECTION_BATCH`]
    /// if an older Worker rejects a larger batch during a rolling deploy.
    max_git_inspection_batch: AtomicUsize,
}

impl RemoteStorageWorkClient {
    /// Creates a client for one explicit HTTPS Worker authority using
    /// [`StorageWorkClientConfig::from_env`].
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid URL, weak key, invalid timeout/concurrency
    /// environment variables, or HTTP client setup.
    pub fn new(worker_origin: &str, deployment_id: String, key: &[u8]) -> Result<Self> {
        let config = StorageWorkClientConfig::from_env()?;
        Self::new_with_config(worker_origin, deployment_id, key, config)
    }

    /// Creates a client for one explicit HTTPS Worker authority with explicit
    /// timeout and concurrency limits.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid URL, weak key, or HTTP client setup.
    pub fn new_with_config(
        worker_origin: &str,
        deployment_id: String,
        key: &[u8],
        config: StorageWorkClientConfig,
    ) -> Result<Self> {
        let origin = url::Url::parse(worker_origin).context("parsing storage Worker origin")?;
        anyhow::ensure!(
            origin.scheme() == "https"
                && origin.path() == "/"
                && origin.query().is_none()
                && origin.fragment().is_none()
                && origin.username().is_empty()
                && origin.password().is_none(),
            "storage Worker URL must be an HTTPS origin"
        );
        anyhow::ensure!(!deployment_id.is_empty(), "deployment identity is required");
        let endpoint = format!(
            "{}{}",
            origin.origin().ascii_serialization(),
            STORAGE_WORK_PATH
        );
        let capabilities_endpoint = format!(
            "{}{}",
            origin.origin().ascii_serialization(),
            STORAGE_CAPABILITIES_PATH
        );
        let binding_control_endpoint = format!(
            "{}{}",
            origin.origin().ascii_serialization(),
            STORAGE_BINDING_CONTROL_PATH
        );
        let frozen_cleanup_endpoint = format!(
            "{}{}",
            origin.origin().ascii_serialization(),
            aos_hub_db::storage_work::binding_custody::STORAGE_FROZEN_CLEANUP_CUSTODY_PATH
        );
        let oci_projection_endpoint = format!(
            "{}{}",
            origin.origin().ascii_serialization(),
            aos_hub_db::oci_projection::guard::OCI_PROJECTION_PATH
        );
        let http = aos_http::client::build_client(
            &aos_http::client::HttpClientConfig::default()
                .with_redirect_policy(aos_http::client::RedirectPolicy::None)
                // Retire idle connections before workerd's five-second server
                // timeout, even when a busy executor delays reading its close.
                .with_pool_idle_timeout(Some(Duration::from_secs(3)))
                .with_timeout(Some(config.request_timeout)),
        )
        .context("building storage Worker client")?;
        Ok(Self {
            endpoint,
            capabilities_endpoint,
            binding_control_endpoint,
            frozen_cleanup_endpoint,
            oci_projection_endpoint,
            deployment_id,
            key: StorageWorkKey::new(key)?,
            http,
            semantic_observation_http: single_attempt_http_client(config.request_timeout)?,
            long_request_timeout: config.long_request_timeout,
            in_flight: Semaphore::new(config.background_concurrency.max(1)),
            interactive_in_flight: Semaphore::new(config.interactive_concurrency.max(1)),
            binding_publication_gate: Mutex::new(()),
            binding_custody_cohorts: binding_cohorts::BindingCustodyCohorts::default(),
            published_bindings: RwLock::new(BTreeMap::new()),
            supports_documentation_batch: AtomicBool::new(true),
            max_git_inspection_batch: AtomicUsize::new(MAX_GIT_INSPECTION_BATCH),
        })
    }

    /// Registers a previous storage-work key for overlap-window verification
    /// and role-separation checks during zero-downtime key rotation.
    ///
    /// Outbound plans are always signed with the active key.
    ///
    /// # Errors
    ///
    /// Returns an error if the previous key is shorter than 32 bytes.
    pub fn with_previous_key(mut self, previous: &[u8]) -> Result<Self> {
        self.key = self.key.with_previous(previous)?;
        Ok(self)
    }

    fn semaphore_for_operation(&self, operation: &StorageWorkOperation) -> &Semaphore {
        if is_background_storage_operation(operation) {
            &self.in_flight
        } else {
            &self.interactive_in_flight
        }
    }

    #[cfg(test)]
    pub(crate) fn with_controlled_http(mut self, http: reqwest::Client) -> Self {
        self.http = http;
        self
    }

    /// Confirms that the paired Worker has the expected deployment and R2 contract.
    ///
    /// # Errors
    ///
    /// Returns an error if the Worker is unavailable, unauthenticated,
    /// mismatched, or missing a required operation or R2 binding.
    pub async fn check_ready(&self) -> Result<()> {
        self.capabilities().await.map(|_| ())
    }

    /// Probes storage capabilities and compares the Worker's console bundle
    /// version against this Native binary.
    ///
    /// Unlike [`Self::check_console_ready`], a console asset version mismatch
    /// returns `Ok(ConsoleReadiness::AssetVersionSkew { .. })` so rolling
    /// deploys can log a clear warning while waiting for the paired Worker to
    /// converge. Storage contract or deployment-identity mismatches still fail
    /// closed with `Err`.
    ///
    /// # Errors
    ///
    /// Returns an error if the Worker is unreachable, unauthenticated, or
    /// fails deployment/protocol capability validation.
    pub async fn probe_console_readiness(&self) -> Result<ConsoleReadiness> {
        let capabilities = self.capabilities().await?;
        evaluate_console_readiness(
            &self.deployment_id,
            aos_hub_service::web::assets::asset_version(),
            &capabilities,
        )
    }

    /// Confirms storage readiness and the console bundle used by Native pages.
    ///
    /// Hybrid serving requires this probe because the Worker serves console
    /// assets locally, using the immutable URLs rendered by Native.
    ///
    /// # Errors
    ///
    /// Returns an error for a failed storage probe or a missing or different
    /// Worker console bundle identity.
    pub async fn check_console_ready(&self) -> Result<()> {
        match self.probe_console_readiness().await? {
            ConsoleReadiness::Ready => Ok(()),
            ConsoleReadiness::AssetVersionSkew { .. } => {
                bail!("hybrid Worker console bundle is missing or differs from the Native bundle")
            }
        }
    }

    async fn capabilities(&self) -> Result<StorageCapabilities> {
        let signature = self.key.sign_body(STORAGE_CAPABILITIES_CHALLENGE)?;
        let response = self
            .http
            .post(&self.capabilities_endpoint)
            .header(STORAGE_WORK_SIGNATURE_HEADER, signature)
            .body(STORAGE_CAPABILITIES_CHALLENGE.to_vec())
            .send()
            .await
            .context("probing the hybrid storage Worker")?;
        anyhow::ensure!(
            response.status() == reqwest::StatusCode::OK,
            "hybrid storage Worker returned HTTP {} during readiness probe",
            response.status()
        );
        let body = read_bounded_response(response, 4096).await?;
        let capabilities: StorageCapabilities =
            serde_json::from_slice(&body).context("decoding storage Worker capabilities")?;
        validate_capabilities(&self.deployment_id, &capabilities)?;
        let has_doc_batch = capabilities
            .operations
            .iter()
            .any(|op| op == "inspect_documentation_objects");
        self.supports_documentation_batch
            .store(has_doc_batch, AtomicOrdering::Relaxed);
        Ok(capabilities)
    }

    /// Publishes one frozen external binding and its exact credential heads.
    ///
    /// The separate operator process supplies material through this bounded
    /// control. Native service plans use metadata-only adoption of the durable
    /// acknowledgement; no provider object body passes through this interface.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid binding coordinates, an unresolved or
    /// mismatched credential, Worker rejection, or transport failure.
    pub async fn publish_binding_snapshot(
        &self,
        binding: &BindingRecord,
        credentials: &[BindingCredentialRevisionRecord],
        resolver: &dyn SecretVersionResolver,
        now: i64,
    ) -> Result<StorageBindingSnapshot> {
        let gate = self.binding_custody_cohorts.gate(binding.id)?;
        let mut custody = gate.lock().await;
        custody.verified = None;
        self.publish_binding_snapshot_locked(binding, credentials, resolver, now)
            .await
    }

    async fn publish_binding_snapshot_locked(
        &self,
        binding: &BindingRecord,
        credentials: &[BindingCredentialRevisionRecord],
        resolver: &dyn SecretVersionResolver,
        now: i64,
    ) -> Result<StorageBindingSnapshot> {
        let snapshot = StorageBindingSnapshot::from_binding(
            self.deployment_id.clone(),
            binding,
            credentials,
            now,
            now.checked_add(60 * 60)
                .context("binding snapshot expiry overflowed")?,
        )?;
        let mut materials = Vec::with_capacity(snapshot.credentials.len());
        for reference in &snapshot.credentials {
            let secret = resolver.resolve(&reference.secret_version_ref).await?;
            verify_secret_fingerprint(&secret, &reference.fingerprint)?;
            materials.push(StorageCredentialMaterial {
                selector: StorageCredentialSelector {
                    purpose: reference.purpose.clone(),
                    generation: reference.generation,
                },
                value_base64: base64::engine::general_purpose::STANDARD
                    .encode(secret.expose_bytes()),
            });
        }
        let control = StorageBindingControl::Publish {
            publication: StorageBindingPublication {
                snapshot: snapshot.clone(),
                materials,
            },
        };
        control.validate(&self.deployment_id, now)?;
        let expected_revision = snapshot.revision()?;
        self.send_binding_control(&control, &expected_revision)
            .await?;
        self.published_bindings
            .write()
            .map_err(|_| anyhow::anyhow!("published binding state is poisoned"))?
            .insert(binding.id, snapshot.clone());
        Ok(snapshot)
    }

    /// Hydrates one SQL binding from operator-resolved exact credential versions.
    ///
    /// Native placement reads use [`Self::ensure_remote_binding_snapshot`].
    ///
    /// # Errors
    ///
    /// Returns an error when SQL changed during publication, a secret cannot
    /// be resolved, or the Worker cannot acknowledge the exact snapshot.
    pub async fn ensure_binding_snapshot(
        &self,
        db: &Database,
        binding: &BindingRecord,
        resolver: &dyn SecretVersionResolver,
    ) -> Result<()> {
        let _gate = self.binding_publication_gate.lock().await;
        let gate = self.binding_custody_cohorts.gate(binding.id)?;
        let mut custody = gate.lock().await;
        custody.verified = None;
        let current_binding = db
            .binding(binding.id)
            .await?
            .context("external storage binding disappeared")?;
        anyhow::ensure!(
            current_binding.resource_version == binding.resource_version
                && current_binding.stable_id == binding.stable_id,
            "external storage binding changed before publication"
        );
        let credentials = db.list_current_binding_credentials(binding.id).await?;
        let now = aos_hub_model::clock::now_unix_secs();
        let desired = StorageBindingSnapshot::from_binding(
            self.deployment_id.clone(),
            &current_binding,
            &credentials,
            now,
            now.checked_add(60 * 60)
                .context("binding snapshot expiry overflowed")?,
        )?;
        let published = self
            .published_bindings
            .read()
            .map_err(|_| anyhow::anyhow!("published binding state is poisoned"))?
            .get(&binding.id)
            .cloned();
        if let Some(published) = &published
            && published.expires_at > now.saturating_add(60)
            && published.binding_resource_version == desired.binding_resource_version
            && published.binding_spec_revision()? == desired.binding_spec_revision()?
            && published.credentials == desired.credentials
        {
            return Ok(());
        }

        // The replay fence uses Unix seconds. A changed binding in the same
        // second needs a fresh issue time before the Worker can admit it.
        if published.is_some_and(|snapshot| snapshot.issued_at >= now) {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let now = aos_hub_model::clock::now_unix_secs();

        let snapshot = self
            .publish_binding_snapshot_locked(&current_binding, &credentials, resolver, now)
            .await?;
        let latest = async {
            let binding = db
                .binding(binding.id)
                .await?
                .context("external storage binding disappeared after publication")?;
            let credentials = db.list_current_binding_credentials(binding.id).await?;
            StorageBindingSnapshot::from_binding(
                self.deployment_id.clone(),
                &binding,
                &credentials,
                snapshot.issued_at,
                snapshot.expires_at,
            )
        }
        .await;
        if !matches!(&latest, Ok(current) if current == &snapshot) {
            let revision = snapshot.revision()?;
            let revoke_at =
                aos_hub_model::clock::now_unix_secs().max(snapshot.issued_at.saturating_add(1));
            let revoke = self
                .revoke_binding_snapshot_locked(binding.id, &revision, revoke_at)
                .await;
            self.published_bindings
                .write()
                .map_err(|_| anyhow::anyhow!("published binding state is poisoned"))?
                .remove(&binding.id);
            revoke.context("revoking a binding changed during publication")?;
            latest.context("rechecking a published binding")?;
            anyhow::bail!("external storage binding changed during publication");
        }
        Ok(())
    }

    /// Returns the exact metadata snapshot acknowledged by this client instance.
    ///
    /// This local receipt establishes no provider readiness or mutation permission.
    /// Callers must recheck current SQL and obtain fresh remote authority before
    /// using it to configure or qualify an external executor.
    ///
    /// # Errors
    /// Returns an error if the snapshot has not been acknowledged or local state
    /// is poisoned.
    pub fn acknowledged_binding_snapshot(&self, binding_id: i64) -> Result<StorageBindingSnapshot> {
        self.published_bindings
            .read()
            .map_err(|_| anyhow::anyhow!("published binding state is poisoned"))?
            .get(&binding_id)
            .cloned()
            .context("external binding snapshot has not been acknowledged")
    }

    /// Returns this client's immutable paired deployment audience.
    #[must_use]
    pub fn deployment_id(&self) -> &str {
        &self.deployment_id
    }

    /// Returns the configured protected executor origin for an operator receipt.
    ///
    /// # Errors
    /// Rejects an invalid endpoint or a non-HTTPS executor.
    pub fn executor_origin(&self) -> Result<String> {
        let endpoint = url::Url::parse(&self.endpoint)?;
        anyhow::ensure!(
            endpoint.scheme() == "https",
            "operator executor must use HTTPS"
        );
        Ok(endpoint.origin().ascii_serialization())
    }

    fn validate_published_binding_snapshot(
        &self,
        binding: &BindingRecord,
        credentials: &[BindingCredentialRevisionRecord],
        expected_revision: &str,
    ) -> Result<()> {
        let published = self
            .published_bindings
            .read()
            .map_err(|_| anyhow::anyhow!("published binding state is poisoned"))?
            .get(&binding.id)
            .cloned()
            .context("external binding snapshot disappeared during Worker execution")?;
        anyhow::ensure!(
            published.revision()? == expected_revision,
            "external binding snapshot changed during Worker execution"
        );
        let current = StorageBindingSnapshot::from_binding(
            self.deployment_id.clone(),
            binding,
            credentials,
            published.issued_at,
            published.expires_at,
        )?;
        anyhow::ensure!(
            current == published,
            "external binding credentials changed during Worker execution"
        );
        Ok(())
    }

    /// Withdraws one exact external binding revision from the Worker.
    ///
    /// # Errors
    ///
    /// Returns an error when the signed revocation is stale, the Worker does
    /// not acknowledge the exact revision, or the control channel fails.
    pub async fn revoke_binding_snapshot(
        &self,
        binding_id: i64,
        revision: &str,
        now: i64,
    ) -> Result<()> {
        let gate = self.binding_custody_cohorts.gate(binding_id)?;
        let mut custody = gate.lock().await;
        custody.verified = None;
        custody.retry_after = None;
        self.revoke_binding_snapshot_locked(binding_id, revision, now)
            .await
    }

    // Callers hold the binding custody gate, including adoption race recovery.
    async fn revoke_binding_snapshot_locked(
        &self,
        binding_id: i64,
        revision: &str,
        now: i64,
    ) -> Result<()> {
        let control = StorageBindingControl::Revoke {
            deployment_id: self.deployment_id.clone(),
            binding_id,
            revision: revision.to_owned(),
            issued_at: now,
            expires_at: now
                .checked_add(30)
                .context("binding revocation expiry overflowed")?,
        };
        control.validate(&self.deployment_id, now)?;
        self.send_binding_control(&control, revision).await?;
        let mut published = self
            .published_bindings
            .write()
            .map_err(|_| anyhow::anyhow!("published binding state is poisoned"))?;
        if published
            .get(&binding_id)
            .is_some_and(|snapshot| snapshot.revision().ok().as_deref() == Some(revision))
        {
            published.remove(&binding_id);
        }
        Ok(())
    }

    async fn send_binding_control(
        &self,
        control: &StorageBindingControl,
        expected_revision: &str,
    ) -> Result<()> {
        let body = Zeroizing::new(serde_json::to_vec(control)?);
        anyhow::ensure!(
            body.len() <= MAX_BINDING_CONTROL_BYTES,
            "binding control body exceeds its limit"
        );
        let signature = self.key.sign_body(body.as_slice())?;
        let response = self
            .http
            .post(&self.binding_control_endpoint)
            .header("content-type", "application/json")
            .header(STORAGE_WORK_SIGNATURE_HEADER, signature)
            .body(body.to_vec())
            .send()
            .await
            .context("sending binding control to storage Worker")?;
        anyhow::ensure!(
            response.status() == reqwest::StatusCode::OK,
            "storage Worker rejected binding control with HTTP {}",
            response.status()
        );
        let response_body = read_bounded_response(response, 4096).await?;
        let acknowledgement: StorageBindingAcknowledgement =
            serde_json::from_slice(&response_body).context("decoding binding acknowledgement")?;
        anyhow::ensure!(
            acknowledgement.revision == expected_revision,
            "storage Worker acknowledged another binding revision"
        );
        Ok(())
    }

    /// Builds one short-lived plan from the selected SQL placement and binding.
    ///
    /// # Errors
    ///
    /// Returns an error if the placement and binding differ, the binding is
    /// unsupported, or the resulting selector is invalid.
    pub fn plan_for_placement(
        &self,
        placement: &SurfacePlacementRecord,
        binding: &BindingRecord,
        operation: StorageWorkOperation,
        now: i64,
    ) -> Result<StorageWorkPlan> {
        self.plan_for_placement_with_operation_id(placement, binding, operation, None, now)
    }

    /// Builds one short-lived plan with an explicit cross-attempt operation id.
    ///
    /// Mutating operations that may be reissued after a lost reply supply a
    /// stable `operation_id` so the Worker's per-key guard deduplicates retries
    /// even when `plan_id` rotates.
    ///
    /// # Errors
    ///
    /// Returns an error if the placement and binding differ, the binding is
    /// unsupported, or the resulting selector is invalid.
    pub fn plan_for_placement_with_operation_id(
        &self,
        placement: &SurfacePlacementRecord,
        binding: &BindingRecord,
        operation: StorageWorkOperation,
        operation_id: Option<String>,
        now: i64,
    ) -> Result<StorageWorkPlan> {
        anyhow::ensure!(
            placement.binding_id == binding.id,
            "storage work binding differs from its placement"
        );
        let snapshot = if binding.kind == "deployment_r2" && binding.is_instance_default {
            None
        } else {
            anyhow::ensure!(
                matches!(binding.kind.as_str(), "s3" | "r2") && !binding.is_instance_default,
                "storage work requires an admitted object-store binding"
            );
            Some(
                self.published_bindings
                    .read()
                    .map_err(|_| anyhow::anyhow!("published binding state is poisoned"))?
                    .get(&binding.id)
                    .cloned()
                    .context("external binding snapshot has not been acknowledged")?,
            )
        };
        let credential_references = if let Some(snapshot) = &snapshot {
            if snapshot.access_mode == "public" {
                Vec::new()
            } else {
                operation
                    .credential_purposes()
                    .iter()
                    .map(|purpose| {
                        let reference = snapshot
                            .credentials
                            .iter()
                            .find(|reference| reference.purpose == *purpose)
                            .with_context(|| {
                                format!("external binding lacks {purpose} credential")
                            })?;
                        Ok(StorageCredentialSelector {
                            purpose: reference.purpose.clone(),
                            generation: reference.generation,
                        })
                    })
                    .collect::<Result<Vec<_>>>()?
            }
        } else {
            Vec::new()
        };
        let resolved_operation_id =
            operation_id.or_else(|| operation.deterministic_operation_id(placement.id, binding.id));
        let plan = StorageWorkPlan {
            version: 1,
            plan_id: uuid::Uuid::new_v4().simple().to_string(),
            operation_id: resolved_operation_id,
            deployment_id: self.deployment_id.clone(),
            issued_at: now,
            expires_at: now
                .checked_add(30)
                .context("storage work expiry overflowed")?,
            placement_id: placement.id,
            placement_resource_version: placement.resource_version,
            binding_id: binding.id,
            binding_resource_version: binding.resource_version,
            binding_kind: binding.kind.clone(),
            binding_snapshot_revision: snapshot
                .as_ref()
                .map(StorageBindingSnapshot::revision)
                .transpose()?,
            credential_references,
            placement_prefix: placement.prefix.clone(),
            operation,
        };
        plan.validate(&self.deployment_id, now)?;
        if let Some(snapshot) = &snapshot {
            snapshot.authorizes(&plan, &self.deployment_id, now)?;
        }
        Ok(plan)
    }

    /// Executes one bounded plan and checks its response against the issued fence.
    ///
    /// This method returns only compact metadata or digest evidence. It never
    /// has a fallback that downloads the source object into Native.
    ///
    /// # Errors
    ///
    /// Returns an error for a stale plan, Worker failure, oversized response,
    /// malformed result, or mismatched placement and object identity.
    pub async fn execute(&self, plan: &StorageWorkPlan) -> Result<StorageWorkResult> {
        self.execute_with_control(plan, None).await
    }

    /// Executes exact prepared registry control bytes bound by a signed plan.
    ///
    /// # Errors
    /// Returns an error for changed control bytes, invalid plans or a failed Worker effect.
    async fn execute_prepared_control(
        &self,
        plan: &StorageWorkPlan,
        control: &[u8],
    ) -> Result<StorageWorkResult> {
        self.execute_with_control(plan, Some(control)).await
    }

    async fn execute_with_control(
        &self,
        plan: &StorageWorkPlan,
        control: Option<&[u8]>,
    ) -> Result<StorageWorkResult> {
        let _permit = self
            .semaphore_for_operation(&plan.operation)
            .acquire()
            .await
            .context("hybrid storage work executor closed")?;
        let now = aos_hub_model::clock::now_unix_secs();
        plan.validate(&self.deployment_id, now)?;
        let body = serde_json::to_vec(plan).context("encoding storage work plan")?;
        let signature = self.key.sign_body(&body)?;
        let (body, content_type) = match control {
            Some(control) => {
                aos_hub_db::storage_work::prepared_control::validate_body(
                    &plan.operation,
                    control,
                )?;
                (
                    aos_hub_db::storage_work::prepared_control::encode_frame(&body, control)?,
                    aos_hub_db::storage_work::prepared_control::CONTENT_TYPE,
                )
            }
            None => {
                anyhow::ensure!(
                    !matches!(
                        plan.operation,
                        StorageWorkOperation::VerifyPreparedGitIndex { .. }
                            | StorageWorkOperation::PutPreparedControl { .. }
                    ),
                    "prepared control operation requires its exact framed bytes"
                );
                (body, "application/json")
            }
        };
        let endpoint = self.endpoint.clone();
        let request_bytes = body.len();
        let started = Instant::now();
        let mut exchange = telemetry::ExchangeTelemetry::new(plan);

        // A lost response may follow a committed mutation; retry only reads.
        let max_attempts = if retryable_read_operation(&plan.operation) {
            MAX_READ_WORK_ATTEMPTS
        } else {
            1
        };
        let mut attempt = 0;
        let mut last_read_failure: Option<anyhow::Error> = None;
        let response = loop {
            attempt += 1;
            let now = aos_hub_model::clock::now_unix_secs();
            if let Err(error) = plan.validate(&self.deployment_id, now) {
                exchange.finish("invalid_plan");
                if error == aos_hub_db::storage_work::StorageWorkError::InvalidTime
                    && now > plan.expires_at
                    && let Some(failure) = last_read_failure.take()
                {
                    return Err(
                        anyhow::Error::new(error).context(read_retry::ExpiredReadPlan { failure })
                    );
                }
                return Err(error.into());
            }
            let mut request = self
                .http
                .post(&endpoint)
                .header("content-type", content_type)
                .header(STORAGE_WORK_SIGNATURE_HEADER, signature.clone())
                .header(
                    telemetry::STORAGE_CALL_ID_HEADER,
                    exchange.transport_call_id(),
                )
                .body(body.clone());
            if long_running_storage_operation(&plan.operation) {
                request = request.timeout(self.long_request_timeout);
            }
            exchange.offer_plan(request_bytes);
            let response = match request.send().await {
                Ok(response) => response,
                Err(error) if attempt < max_attempts => {
                    tracing::warn!(
                        plan_id = %plan.plan_id,
                        operation = plan.operation.kind(),
                        attempt,
                        timed_out = error.is_timeout(),
                        connect_failed = error.is_connect(),
                        error = %error,
                        "retrying read-only hybrid storage transport"
                    );
                    last_read_failure = Some(error.into());
                    tokio::time::sleep(Duration::from_millis(100 * attempt as u64)).await;
                    continue;
                }
                Err(error) => {
                    exchange.finish("transport_failed");
                    tracing::warn!(
                        plan_id = %plan.plan_id,
                        operation = plan.operation.kind(),
                        request_bytes,
                        attempts = attempt,
                        elapsed_ms = started.elapsed().as_millis() as u64,
                        error = %error,
                        "hybrid storage boundary transport failed"
                    );
                    return Err(error).context("sending storage work plan");
                }
            };
            if attempt < max_attempts && retryable_worker_status(response.status()) {
                exchange.discard_status_response();
                tracing::warn!(
                    plan_id = %plan.plan_id,
                    operation = plan.operation.kind(),
                    attempt,
                    http_status = response.status().as_u16(),
                    "retrying read-only hybrid storage work"
                );
                last_read_failure = Some(anyhow::anyhow!(
                    "storage Worker returned retryable HTTP {}",
                    response.status()
                ));
                tokio::time::sleep(Duration::from_millis(100 * attempt as u64)).await;
                continue;
            }
            break response;
        };
        let status = response.status();
        if status != reqwest::StatusCode::OK {
            tracing::warn!(
                plan_id = %plan.plan_id,
                operation = plan.operation.kind(),
                request_bytes,
                attempts = attempt,
                http_status = status.as_u16(),
                elapsed_ms = started.elapsed().as_millis() as u64,
                "hybrid storage boundary rejected"
            );
        }
        if status == reqwest::StatusCode::PAYLOAD_TOO_LARGE {
            exchange.discard_status_response();
            exchange.finish("response_too_large");
            return Err(StorageWorkResultTooLarge.into());
        }
        if status != reqwest::StatusCode::OK {
            exchange.discard_status_response();
            exchange.finish("http_rejected");
            bail!("storage Worker returned HTTP {status}");
        }
        let body = read_observed_response_chunks(
            response,
            plan.operation.maximum_result_bytes(),
            |chunk| {
                exchange.observe_body(chunk.len());
            },
        )
        .await
        .inspect_err(|_| {
            exchange.finish("response_read_failed");
        })?;
        let response_bytes = body.len();
        let result: StorageWorkResult = serde_json::from_slice(&body)
            .context("decoding storage work result")
            .inspect_err(|_| {
                exchange.finish("malformed_result");
            })?;
        validate_result(plan, &result).inspect_err(|_| {
            exchange.finish("invalid_result");
        })?;
        validate_result_acceptance_at(plan, &result, aos_hub_model::clock::now_unix_secs())
            .inspect_err(|_| {
                exchange.finish("expired_result");
            })?;
        exchange.finish("success");
        tracing::info!(
            plan_id = %plan.plan_id,
            operation = plan.operation.kind(),
            request_bytes,
            attempts = attempt,
            response_bytes,
            source_bytes = result.source_bytes,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "hybrid storage boundary"
        );
        Ok(result)
    }
}

/// Hybrid controller adapter that probes exact Worker-held credential material.
pub struct HybridStorageCredentialProbeProvider {
    work: Arc<RemoteStorageWorkClient>,
    db: Arc<Database>,
}

impl HybridStorageCredentialProbeProvider {
    /// Creates the controller-owned hybrid credential probe adapter.
    #[must_use]
    pub fn new(work: Arc<RemoteStorageWorkClient>, db: Arc<Database>) -> Self {
        Self { work, db }
    }
}

#[async_trait]
impl StorageCredentialProbeProvider for HybridStorageCredentialProbeProvider {
    async fn probe(
        &self,
        binding: &BindingRecord,
        credential: &BindingCredentialRevisionRecord,
        operation_id: &str,
        probe_token: &str,
    ) -> Result<StorageCredentialProbeResult> {
        anyhow::ensure!(
            credential.binding_id == binding.id,
            "credential probe binding mismatch"
        );
        let check = || async {
            let current_binding = self
                .db
                .binding(binding.id)
                .await?
                .context("probe binding absent")?;
            let current_credential = self
                .db
                .current_binding_credential(binding.id, &credential.purpose)
                .await?
                .context("probe credential absent")?;
            let now = aos_hub_model::clock::now_unix_secs();
            let current = StorageBindingSnapshot::for_credential_probe(
                self.work.deployment_id.clone(),
                &current_binding,
                &current_credential,
                now,
            )?;
            let original = StorageBindingSnapshot::for_credential_probe(
                self.work.deployment_id.clone(),
                binding,
                credential,
                now,
            )?;
            anyhow::ensure!(
                current_credential == *credential && current == original,
                "probe SQL originals changed"
            );
            Ok::<(), anyhow::Error>(())
        };
        check().await?;
        let evidence = self
            .work
            .probe_retained_credential(binding, credential, operation_id, probe_token)
            .await?;
        check().await?;
        Ok(evidence)
    }
}

#[derive(Debug, thiserror::Error)]
#[error("storage Worker result exceeds its limit")]
struct StorageWorkResultTooLarge;

fn single_attempt_http_client(timeout: Duration) -> Result<reqwest::Client> {
    aos_http::client::build_client(
        &aos_http::client::HttpClientConfig::default()
            .with_redirect_policy(aos_http::client::RedirectPolicy::None)
            .with_disable_reqwest_retry(true)
            .with_timeout(Some(timeout)),
    )
    .context("building single-attempt external storage client")
}

async fn read_bounded_response(response: reqwest::Response, maximum: usize) -> Result<Vec<u8>> {
    read_observed_response(response, maximum, |_| {}).await
}

async fn read_observed_response(
    response: reqwest::Response,
    maximum: usize,
    mut observe_chunk: impl FnMut(usize),
) -> Result<Vec<u8>> {
    read_observed_response_chunks(response, maximum, |chunk| observe_chunk(chunk.len())).await
}

async fn read_observed_response_chunks(
    response: reqwest::Response,
    maximum: usize,
    observe_chunk: impl FnMut(&[u8]),
) -> Result<Vec<u8>> {
    aos_http::body::read_body_capped_observed(response, maximum as u64, observe_chunk)
        .await
        .map_err(|error| match error {
            aos_http::body::BodyReadError::Oversized { .. } => {
                anyhow::anyhow!("storage Worker result exceeds the response limit")
            }
            other => anyhow::Error::new(other).context("reading storage Worker response"),
        })
}

#[cfg(any(test, feature = "test-support"))]
fn validate_console_asset_version(capabilities: &StorageCapabilities) -> Result<()> {
    anyhow::ensure!(
        capabilities.console_asset_version.as_deref()
            == Some(aos_hub_service::web::assets::asset_version()),
        "hybrid Worker console bundle is missing or differs from the Native bundle"
    );
    Ok(())
}

/// Checks retained legacy storage capabilities against the Native contract.
///
/// This observational facade does not authenticate the challenge response or
/// establish deployment authorization. The caller must retain the independently
/// correlated transport acceptance and original challenge.
///
/// # Errors
/// Returns an error for changed deployment, protocol, limits, required operations
/// or the console asset version compiled into Native.
/// Evaluates Worker capabilities and console asset compatibility for rolling
/// deploys: deployment identity and storage-work protocol checks fail closed
/// with `Err`, while a temporary `console_asset_version` mismatch returns
/// `Ok(ConsoleReadiness::AssetVersionSkew { .. })`.
pub(crate) fn evaluate_console_readiness(
    deployment_id: &str,
    expected_console_asset: &'static str,
    capabilities: &StorageCapabilities,
) -> Result<ConsoleReadiness> {
    validate_capabilities(deployment_id, capabilities)?;
    if capabilities.console_asset_version.as_deref() == Some(expected_console_asset) {
        Ok(ConsoleReadiness::Ready)
    } else {
        Ok(ConsoleReadiness::AssetVersionSkew {
            expected: expected_console_asset,
            actual: capabilities.console_asset_version.clone(),
        })
    }
}

#[cfg(feature = "test-support")]
pub fn validate_capabilities_for_test(
    deployment_id: &str,
    capabilities: &StorageCapabilities,
) -> Result<()> {
    validate_capabilities(deployment_id, capabilities)?;
    validate_console_asset_version(capabilities)
}

fn validate_capabilities(deployment_id: &str, capabilities: &StorageCapabilities) -> Result<()> {
    anyhow::ensure!(
        capabilities.version == 1
            && capabilities.deployment_id == deployment_id
            && capabilities.binding_kind == "deployment_r2"
            && capabilities.r2_gc_incarnation_v1
            && capabilities.max_result_bytes == MAX_RESULT_BYTES
            && capabilities.max_verify_source_bytes == MAX_VERIFY_SOURCE_BYTES
            && [
                "head",
                "list_page",
                "inspect_sha256",
                "inspect_git_object",
                "inspect_git_objects",
                "filter_git_tree_entries_v1",
                "inspect_metadata",
                "inspect_metadata_objects",
                "inspect_canonical_image_metadata",
                "inspect_documentation",
                "inspect_documentation_content",
                "inspect_oci_range",
                "hash_oci_range",
                "copy_object",
                "compose_oci_blob",
                "stage_oci_manifest",
                "delete_oci_staging",
                "delete_if_matches",
                "put_metadata",
                "verify_prepared_git_index_v1",
                "put_prepared_control_v1",
                "put_probe",
                "delete_probe",
                "create_multipart",
                "complete_multipart",
                "abort_multipart",
                "credential_probe"
            ]
            .iter()
            .all(|required| capabilities
                .operations
                .iter()
                .any(|actual| actual == required)),
        "hybrid storage Worker protocol, deployment, or R2 binding mismatch"
    );
    Ok(())
}

/// Checks retained storage-result correlation, semantics and byte budgets.
///
/// This observational check does not authenticate a reply, establish its live
/// acceptance time or grant execution permission. Transport evidence must bind
/// the exact accepted request and response independently.
///
/// # Errors
/// Returns an error for changed fences, invalid outcomes or exceeded costs.
#[cfg(feature = "test-support")]
pub fn validate_result_for_test(plan: &StorageWorkPlan, result: &StorageWorkResult) -> Result<()> {
    validate_result(plan, result)
}

fn long_running_storage_operation(operation: &StorageWorkOperation) -> bool {
    matches!(operation, StorageWorkOperation::ComposeOciBlob { .. })
        || matches!(
            operation,
            StorageWorkOperation::InspectSha256 { max_source_bytes, .. }
                if *max_source_bytes > 16 * 1024 * 1024
        )
}

// Live acceptance is separate from pure retained-result validation. Every
// storage-work operation enforces a finite acceptance horizon derived from the
// original plan issue/expiry time on Native's clock, never from reply arrival.
fn validate_result_acceptance_at(
    plan: &StorageWorkPlan,
    _result: &StorageWorkResult,
    now: i64,
) -> Result<()> {
    if long_running_storage_operation(&plan.operation) {
        plan.validate_observation_shape(&plan.deployment_id)?;
        let cutoff = plan
            .issued_at
            .checked_add(600)
            .context("long-running storage work cutoff overflow")?;
        anyhow::ensure!(
            now >= plan.issued_at && now < cutoff,
            "long-running storage work reply expired or clock regressed"
        );
        return Ok(());
    }

    plan.validate(&plan.deployment_id, now)?;
    anyhow::ensure!(now < plan.expires_at, "storage work reply expired");
    Ok(())
}

fn validate_result(plan: &StorageWorkPlan, result: &StorageWorkResult) -> Result<()> {
    anyhow::ensure!(
        result.plan_id == plan.plan_id
            && result.placement_id == plan.placement_id
            && result.placement_resource_version == plan.placement_resource_version
            && result.binding_id == plan.binding_id
            && result.binding_resource_version == plan.binding_resource_version,
        "storage Worker result does not match the issued fence"
    );
    match (&plan.operation, &result.outcome) {
        (
            StorageWorkOperation::Head { .. }
            | StorageWorkOperation::InspectSha256 { .. }
            | StorageWorkOperation::InspectMetadata { .. }
            | StorageWorkOperation::InspectCanonicalImageMetadata { .. }
            | StorageWorkOperation::InspectOciRange { .. }
            | StorageWorkOperation::InspectReleaseCatalogRange { .. }
            | StorageWorkOperation::HashOciRange { .. },
            StorageWorkOutcome::NotFound,
        ) => {
            anyhow::ensure!(
                result.source_bytes == 0,
                "missing object reported source bytes"
            );
        }
        (StorageWorkOperation::InspectGitObject { .. }, StorageWorkOutcome::NotFound) => {
            anyhow::ensure!(
                result.source_bytes <= object_bundle::MAX_BUNDLE_BYTES as u64,
                "missing Git object reported excessive source bytes"
            );
        }
        (StorageWorkOperation::FilterGitTreeEntries { .. }, StorageWorkOutcome::NotFound) => {
            anyhow::ensure!(
                result.source_bytes <= object_bundle::MAX_BUNDLE_BYTES as u64,
                "missing tree reported excessive source bytes"
            );
        }
        (StorageWorkOperation::InspectGitObjects { oids }, StorageWorkOutcome::NotFound) => {
            anyhow::ensure!(
                result.source_bytes
                    <= oids.len() as u64
                        * (object_bundle::MAX_BUNDLE_BYTES as u64
                            + object::MAX_PUBLISHED_LOOSE_OBJECT_BYTES),
                "missing Git batch reported excessive source bytes"
            );
        }
        (
            StorageWorkOperation::Head { path },
            StorageWorkOutcome::Head {
                object,
                guarded_source,
                ..
            },
        ) => {
            protected_inspection::validate_source_shape(path, object, guarded_source.as_ref())?;
            aos_hub_model::delivery_http::strong_if_match_etag(&object.etag)?;
            anyhow::ensure!(
                result.source_bytes == 0 && object.key == plan.object_key(path)?,
                "storage Worker head result names another object"
            );
        }
        (
            StorageWorkOperation::ListPage {
                prefix,
                cursor: requested_cursor,
                limit,
            },
            StorageWorkOutcome::ListPage { objects, cursor },
        ) => {
            let key_prefix = plan.object_key(prefix)?;
            anyhow::ensure!(
                result.source_bytes == 0
                    && objects.len() <= *limit
                    && objects
                        .iter()
                        .all(|object| object.key.starts_with(&key_prefix))
                    && objects.windows(2).all(|pair| pair[0].key < pair[1].key)
                    && objects.iter().all(|object| {
                        aos_hub_model::delivery_http::strong_if_match_etag(&object.etag).is_ok()
                    })
                    && (cursor.is_none() || !objects.is_empty())
                    && (cursor.is_none() || cursor != requested_cursor),
                "storage Worker list result escaped its prefix or page limit"
            );
        }
        (
            StorageWorkOperation::InspectSha256 {
                path,
                expected_sha256,
                max_source_bytes,
            },
            StorageWorkOutcome::Sha256Evidence { object, sha256 },
        ) => {
            aos_hub_model::delivery_http::strong_if_match_etag(&object.etag)?;
            anyhow::ensure!(
                object.key == plan.object_key(path)?
                    && result.source_bytes == object.size
                    && result.source_bytes <= *max_source_bytes
                    && expected_sha256
                        .as_ref()
                        .is_none_or(|expected| { sha256.eq_ignore_ascii_case(expected) }),
                "storage Worker verification result does not match the selected object"
            );
        }
        (
            StorageWorkOperation::ComposeOciBlob {
                path,
                expected_size,
                expected_sha256,
                ..
            },
            StorageWorkOutcome::OciBlobComposed { object, sha256 },
        ) => {
            aos_hub_model::delivery_http::strong_if_match_etag(&object.etag)?;
            anyhow::ensure!(
                object.key == plan.object_key(path)?
                    && object.size == *expected_size
                    && result.source_bytes == *expected_size
                    && sha256 == expected_sha256,
                "storage Worker OCI composition did not match its signed plan"
            );
        }
        (
            StorageWorkOperation::VerifyPreparedGitIndex {
                companion_sha256: expected,
                ..
            },
            StorageWorkOutcome::PreparedGitIndexVerified {
                companion_sha256,
                companion_size,
            },
        ) => {
            anyhow::ensure!(
                result.source_bytes == *companion_size
                    && *companion_size <= aos_registry_format::pack_index::MAX_PUBLISHED_PACK_BYTES
                    && companion_sha256.len() == 64
                    && companion_sha256
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
                    && expected
                        .as_ref()
                        .is_none_or(|expected| expected == companion_sha256),
                "storage Worker verified a different companion pack"
            );
        }
        (
            StorageWorkOperation::PutPreparedControl { path, .. },
            StorageWorkOutcome::MetadataWritten,
        ) => {
            let maximum = if aos_registry_format::keymap::is_git_pack_index_path(path) {
                aos_registry_format::pack_index::MAX_PUBLISHED_PACK_BYTES
            } else {
                0
            };
            anyhow::ensure!(
                result.source_bytes <= maximum,
                "storage Worker read unrelated source bytes for prepared control"
            );
        }
        (StorageWorkOperation::DeleteOciStaging { .. }, StorageWorkOutcome::OciStagingDeleted)
        | (
            StorageWorkOperation::DeleteDirectStaging { .. },
            StorageWorkOutcome::DirectStagingDeleted,
        )
        | (
            StorageWorkOperation::ReapDirectUpload { .. },
            StorageWorkOutcome::DirectUploadReaped { .. },
        )
        | (
            StorageWorkOperation::CheckDirectUploadReapFence { .. },
            StorageWorkOutcome::DirectUploadReapFence { .. },
        ) => {
            anyhow::ensure!(
                result.source_bytes == 0,
                "storage Worker staging deletion returned source bytes"
            );
        }
        (
            StorageWorkOperation::DeleteIfMatches { expected_etag, .. },
            StorageWorkOutcome::ObjectDeleted { etag },
        ) => {
            anyhow::ensure!(
                result.source_bytes == 0 && etag == expected_etag,
                "storage Worker deleted a different object identity"
            );
        }
        (
            StorageWorkOperation::DeleteIfMatches { .. },
            StorageWorkOutcome::NotFound | StorageWorkOutcome::DeletePreconditionFailed,
        )
        | (StorageWorkOperation::PutMetadata { .. }, StorageWorkOutcome::MetadataWritten)
        | (
            StorageWorkOperation::PutProbe { .. } | StorageWorkOperation::DeleteProbe { .. },
            StorageWorkOutcome::ProbeAcknowledged,
        ) => {
            anyhow::ensure!(
                result.source_bytes == 0,
                "storage Worker returned source bytes"
            );
        }
        (
            StorageWorkOperation::CreateMultipart { .. },
            StorageWorkOutcome::MultipartCreated { upload_id },
        ) => {
            anyhow::ensure!(
                result.source_bytes == 0
                    && !upload_id.is_empty()
                    && upload_id.len() <= 1024
                    && upload_id
                        .bytes()
                        .all(|byte| byte.is_ascii_graphic() && byte != b'"' && byte != b'\\'),
                "storage Worker returned an invalid multipart upload identity"
            );
        }
        (
            StorageWorkOperation::CompleteMultipart { path, .. },
            StorageWorkOutcome::MultipartCompleted { object },
        ) => {
            aos_hub_model::delivery_http::strong_if_match_etag(&object.etag)?;
            anyhow::ensure!(
                result.source_bytes == 0 && object.key == plan.object_key(path)?,
                "storage Worker completed a different multipart object"
            );
        }
        (
            StorageWorkOperation::AbortMultipart { .. },
            StorageWorkOutcome::MultipartAborted { .. },
        ) => {
            anyhow::ensure!(
                result.source_bytes == 0,
                "storage Worker multipart abort returned source bytes"
            );
        }
        (
            StorageWorkOperation::InspectGitObject { oid },
            StorageWorkOutcome::GitObject {
                source,
                oid: returned_oid,
                object_kind,
                content_base64,
            },
        ) => {
            let projection = StorageGitObjectProjection {
                source: source.clone(),
                oid: returned_oid.clone(),
                object_kind: object_kind.clone(),
                content_base64: content_base64.clone(),
            };
            validate_git_projection(plan, oid, &projection)?;
            anyhow::ensure!(
                result.source_bytes >= source.size
                    && result.source_bytes <= source.size + object_bundle::MAX_BUNDLE_BYTES as u64,
                "storage Worker Git result reported invalid source bytes"
            );
        }
        (
            StorageWorkOperation::InspectGitObjects { oids },
            StorageWorkOutcome::GitObjects { objects },
        ) => {
            anyhow::ensure!(
                objects.len() == oids.len()
                    && result.source_bytes
                        <= oids.len() as u64
                            * (object_bundle::MAX_BUNDLE_BYTES as u64
                                + object::MAX_PUBLISHED_LOOSE_OBJECT_BYTES),
                "storage Worker Git batch omitted objects or exceeded its source limit"
            );
            let mut sources = BTreeMap::new();
            for (oid, projection) in oids.iter().zip(objects) {
                validate_git_projection(plan, oid, projection)?;
                if let Some((size, etag)) = sources.insert(
                    projection.source.key.as_str(),
                    (projection.source.size, projection.source.etag.as_str()),
                ) {
                    anyhow::ensure!(
                        size == projection.source.size && etag == projection.source.etag,
                        "storage Worker Git batch reported conflicting source snapshots"
                    );
                }
            }
            let minimum_bytes = sources.values().try_fold(0_u64, |sum, (size, _)| {
                sum.checked_add(*size)
                    .context("Git batch source byte count overflowed")
            })?;
            anyhow::ensure!(
                result.source_bytes >= minimum_bytes,
                "storage Worker Git batch understated its source reads"
            );
        }
        (
            StorageWorkOperation::InspectMetadataObjects { .. },
            StorageWorkOutcome::MetadataObjects { page },
        ) => page.validate(plan, result.source_bytes)?,
        (
            StorageWorkOperation::FilterGitTreeEntries { oid, names, cursor },
            StorageWorkOutcome::GitTreeEntries {
                source,
                guarded_source,
                page,
            },
        ) => tree_projection::validate(
            plan,
            oid,
            names,
            cursor.as_ref(),
            source,
            guarded_source.as_ref(),
            page,
            result.source_bytes,
        )?,
        (
            StorageWorkOperation::InspectMetadata { path },
            StorageWorkOutcome::Metadata {
                source,
                content_base64,
            },
        ) => {
            aos_hub_model::delivery_http::strong_if_match_etag(&source.etag)?;
            anyhow::ensure!(
                source.key == plan.object_key(path)?
                    && source.size <= MAX_METADATA_BYTES as u64
                    && result.source_bytes == source.size,
                "storage Worker metadata result names another or oversized object"
            );
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(content_base64)
                .context("decoding Worker metadata document")?;
            anyhow::ensure!(
                bytes.len() as u64 == source.size,
                "storage Worker metadata body does not match its source size"
            );
        }
        (
            StorageWorkOperation::InspectCanonicalImageMetadata { path },
            StorageWorkOutcome::CanonicalImageMetadata {
                source,
                sha256,
                metadata,
            },
        ) => {
            aos_hub_model::delivery_http::strong_if_match_etag(&source.etag)?;
            anyhow::ensure!(
                source.key == plan.object_key(path)?
                    && source.size > 0
                    && source.size <= MAX_CANONICAL_IMAGE_METADATA_BYTES as u64
                    && result.source_bytes == source.size
                    && aos_core::digest::is_lower_hex_len(sha256, 64),
                "storage Worker canonical image metadata result names another, invalid, or oversized object"
            );
            metadata
                .validate()
                .context("validating Worker canonical image metadata projection")?;
        }
        (
            StorageWorkOperation::InspectDocumentation {
                artifact, cursor, ..
            },
            StorageWorkOutcome::Documentation { page },
        ) => {
            let max_source_bytes = artifact
                .nar_size
                .checked_add(MAX_METADATA_BYTES as u64)
                .context("documentation source byte limit overflowed")?;
            let page_rows = page.search.len();
            let end = cursor
                .checked_add(page_rows)
                .context("documentation page cursor overflowed")?;
            anyhow::ensure!(
                result.source_bytes >= artifact.nar_size
                    && result.source_bytes <= max_source_bytes
                    && page.total_rows <= MAX_DOCUMENTATION_ROWS
                    && *cursor <= page.total_rows
                    && end <= page.total_rows
                    && (page_rows > 0 || page.total_rows == 0)
                    && page.next_cursor == (end < page.total_rows).then_some(end)
                    && page.document_sha256 == artifact.document_sha256,
                "storage Worker documentation projection disagrees with the signed artifact"
            );
        }
        (
            StorageWorkOperation::InspectDocumentationObjects { .. },
            StorageWorkOutcome::DocumentationObjects { page },
        ) => {
            page.validate(plan, result.source_bytes)?;
        }
        (
            StorageWorkOperation::InspectDocumentationContent {
                package_name,
                package_version,
                platform,
                artifact,
            },
            StorageWorkOutcome::DocumentationContent { document_base64 },
        ) => {
            anyhow::ensure!(
                result.source_bytes >= artifact.nar_size
                    && result.source_bytes
                        <= artifact
                            .nar_size
                            .checked_add(MAX_METADATA_BYTES as u64)
                            .context("documentation content source limit overflowed")?,
                "documentation content source accounting exceeded its admitted limit"
            );
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(document_base64)
                .context("decoding Native documentation content")?;
            aos_hub_service::indexer::native_documentation::validate_native_documentation_content(
                &bytes,
                package_name,
                package_version,
                platform,
                artifact,
            )?;
        }
        (
            StorageWorkOperation::InspectOciRange { path, start, end },
            StorageWorkOutcome::OciRange {
                source,
                guarded_source,
                start: returned_start,
                end: returned_end,
                content_base64,
            },
        )
        | (
            StorageWorkOperation::InspectReleaseCatalogRange { path, start, end },
            StorageWorkOutcome::ReleaseCatalogRange {
                source,
                guarded_source,
                start: returned_start,
                end: returned_end,
                content_base64,
            },
        ) => {
            aos_hub_model::delivery_http::strong_if_match_etag(&source.etag)?;
            protected_inspection::validate_source_shape(path, source, guarded_source.as_ref())?;
            let expected = end - start + 1;
            anyhow::ensure!(
                source.key == plan.object_key(path)?
                    && returned_start == start
                    && returned_end == end
                    && *end < source.size
                    && result.source_bytes == expected
                    && result.source_bytes <= MAX_OCI_RANGE_BYTES as u64,
                "storage Worker range result names another object or range"
            );
            if matches!(
                plan.operation,
                StorageWorkOperation::InspectReleaseCatalogRange { .. }
            ) {
                anyhow::ensure!(
                    source.size <= aos_hub_db::storage_work::MAX_RELEASE_CATALOG_BYTES as u64,
                    "storage Worker release catalog ({} bytes) exceeds {} byte limit",
                    source.size,
                    aos_hub_db::storage_work::MAX_RELEASE_CATALOG_BYTES
                );
            }
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(content_base64)
                .context("decoding Worker bounded range")?;
            anyhow::ensure!(
                bytes.len() as u64 == expected,
                "storage Worker range body has the wrong length"
            );
        }
        (
            StorageWorkOperation::HashOciRange {
                path,
                start,
                end,
                total,
                strong_etag,
                expected_provider_version,
                guarded_source: original_guarded_source,
                ..
            },
            StorageWorkOutcome::OciRangeHashed {
                source,
                guarded_source,
                start: returned_start,
                end: returned_end,
                sha256_state,
            },
        ) => {
            protected_inspection::validate_source_shape(path, source, guarded_source.as_ref())?;
            anyhow::ensure!(
                original_guarded_source
                    .as_ref()
                    .is_none_or(|original| Some(original) == guarded_source.as_ref()),
                "storage Worker hash changed its original guarded source"
            );
            sha256_state.validate()?;
            anyhow::ensure!(
                source.key == plan.object_key(path)?
                    && source.size == *total
                    && source.etag == strong_etag.as_str()
                    && source.provider_version.as_ref() == expected_provider_version.as_ref()
                    && source
                        .provider_version
                        .as_deref()
                        .is_none_or(aos_hub_db::storage_work::valid_provider_version)
                    && returned_start == start
                    && returned_end == end
                    && sha256_state.total_bytes == end.saturating_add(1)
                    && result.source_bytes == end - start + 1
                    && result.source_bytes <= MAX_OCI_HASH_RANGE_BYTES as u64,
                "storage Worker OCI hash did not match the signed range or object"
            );
        }
        (
            StorageWorkOperation::CopyObject {
                source_binding_id,
                source_prefix,
                path,
                expected_size,
                expected_etag,
                ..
            },
            StorageWorkOutcome::ObjectCopied {
                source,
                destination,
            },
        ) => {
            aos_hub_model::delivery_http::strong_if_match_etag(&destination.etag)?;
            anyhow::ensure!(
                source_binding_id.is_none()
                    && source.key == aos_hub_model::keymap::r2_key(source_prefix, path)
                    && source.size == *expected_size
                    && source.etag == expected_etag.as_str()
                    && destination.key == plan.object_key(path)?
                    && destination.size == *expected_size
                    && result.source_bytes == *expected_size,
                "storage Worker copied a different source or destination object"
            );
        }
        _ => bail!("storage Worker returned the wrong result kind"),
    }
    Ok(())
}

fn validate_git_projection(
    plan: &StorageWorkPlan,
    oid: &str,
    projection: &StorageGitObjectProjection,
) -> Result<()> {
    let oid_value = object::Oid::from_hex(oid)?;
    let shard_path = object_bundle::shard_path(&oid[..2])?;
    let loose_path = oid_value.loose_path();
    let is_shard = projection.source.key == plan.object_key(&shard_path)?;
    let is_loose = projection.source.key == plan.object_key(&loose_path)?;
    let source_limit = if is_shard {
        object_bundle::MAX_BUNDLE_BYTES as u64
    } else {
        object::MAX_PUBLISHED_LOOSE_OBJECT_BYTES
    };
    aos_hub_model::delivery_http::strong_if_match_etag(&projection.source.etag)?;
    anyhow::ensure!(
        projection.oid == oid && (is_shard || is_loose) && projection.source.size <= source_limit,
        "storage Worker Git projection names another source or object"
    );
    let content = base64::engine::general_purpose::STANDARD
        .decode(&projection.content_base64)
        .context("decoding Worker Git object content")?;
    anyhow::ensure!(
        content.len() <= MAX_GIT_INSPECTION_CONTENT_BYTES
            && object::hash_object(
                object::ObjectKind::parse(&projection.object_kind)?,
                &content
            ) == oid_value,
        "storage Worker Git projection does not match the requested OID"
    );
    Ok(())
}

/// Native R2 reader whose provider I/O runs through bounded Worker plans.
pub struct HybridSurfaceProvider {
    db: Arc<Database>,
    work: Arc<RemoteStorageWorkClient>,
}

impl HybridSurfaceProvider {
    /// Creates a provider over the authoritative SQL database and Worker client.
    #[must_use]
    pub fn new(db: Arc<Database>, work: Arc<RemoteStorageWorkClient>) -> Self {
        Self { db, work }
    }
}

#[async_trait]
impl SurfaceProvider for HybridSurfaceProvider {
    fn storage_local_documentation_inspection(&self) -> bool {
        true
    }

    fn storage_local_git_inspection(&self) -> bool {
        true
    }

    fn storage_local_sha256(&self) -> bool {
        true
    }

    async fn placement_fetcher(
        &self,
        placement: &SurfacePlacementRecord,
    ) -> Result<Box<dyn SurfaceFetch>> {
        let binding = self
            .db
            .binding(placement.binding_id)
            .await?
            .context("hybrid placement references a missing storage binding")?;
        if !binding.is_instance_default {
            self.work
                .ensure_remote_binding_snapshot(&self.db, &binding)
                .await?;
        }
        Ok(Box::new(HybridSurfaceFetch {
            db: Arc::clone(&self.db),
            placement: placement.clone(),
            binding,
            work: Arc::clone(&self.work),
            read_fence_cache: Mutex::new(None),
        }))
    }

    async fn frozen_placement_fetcher(
        &self,
        access: &FrozenSurfaceAccess,
    ) -> Result<Box<dyn SurfaceFetch>> {
        Ok(Box::new(
            frozen::FrozenR2Surface::open(Arc::clone(&self.db), Arc::clone(&self.work), access)
                .await?,
        ))
    }

    async fn claimed_placement_fetcher(
        &self,
        access: &FrozenSurfaceAccess,
        claim: &aos_hub_db::db::OciGcPlacementActionClaim,
    ) -> Result<Box<dyn SurfaceFetch>> {
        let binding = self
            .db
            .binding(access.binding_id)
            .await?
            .context("frozen hybrid binding disappeared")?;
        if binding.kind == "deployment_r2" {
            return self.frozen_placement_fetcher(access).await;
        }

        Ok(Box::new(
            frozen_head::FrozenClaimSurface::open(
                Arc::clone(&self.db),
                Arc::clone(&self.work),
                access,
                claim,
            )
            .await?,
        ))
    }
}

#[derive(Clone)]
struct VerifiedReadFence {
    verified_at: Instant,
    placement_resource_version: i64,
    binding_resource_version: i64,
    binding_snapshot_revision: Option<String>,
    binding: BindingRecord,
}

struct HybridSurfaceFetch {
    db: Arc<Database>,
    placement: SurfacePlacementRecord,
    binding: BindingRecord,
    work: Arc<RemoteStorageWorkClient>,
    read_fence_cache: Mutex<Option<VerifiedReadFence>>,
}

impl HybridSurfaceFetch {
    async fn inspect_git_batch(
        &self,
        oids: Vec<object::Oid>,
    ) -> Result<BTreeMap<object::Oid, Option<(object::ObjectKind, Vec<u8>)>>> {
        let mut pending = VecDeque::from([oids]);
        let mut decoded = BTreeMap::new();
        while let Some(batch) = pending.pop_front() {
            let plan = self.work.plan_for_placement(
                &self.placement,
                &self.binding,
                StorageWorkOperation::InspectGitObjects {
                    oids: batch.iter().map(object::Oid::to_hex).collect(),
                },
                aos_hub_model::clock::now_unix_secs(),
            )?;
            let outcome = match self.execute(&plan).await {
                Ok(result) => result.outcome,
                Err(error)
                    if batch.len() > 1
                        && error.downcast_ref::<StorageWorkResultTooLarge>().is_some() =>
                {
                    split_git_batch(&mut pending, batch);
                    continue;
                }
                Err(error) if batch.len() > LEGACY_MAX_GIT_INSPECTION_BATCH => {
                    let message = format!("{error:#}");
                    if message.contains("HTTP 400") || message.contains("HTTP 401") {
                        tracing::info!(
                            batch_len = batch.len(),
                            fallback_limit = LEGACY_MAX_GIT_INSPECTION_BATCH,
                            error = %message,
                            "storage Worker rejected expanded Git batch size; falling back to legacy limit"
                        );
                        self.work
                            .max_git_inspection_batch
                            .fetch_min(LEGACY_MAX_GIT_INSPECTION_BATCH, AtomicOrdering::Relaxed);
                        for chunk in batch.chunks(LEGACY_MAX_GIT_INSPECTION_BATCH).rev() {
                            pending.push_front(chunk.to_vec());
                        }
                        continue;
                    }
                    return Err(error);
                }
                Err(error) => return Err(error),
            };
            match outcome {
                StorageWorkOutcome::GitObjects { objects } => {
                    for (oid, projection) in batch.into_iter().zip(objects) {
                        let kind = object::ObjectKind::parse(&projection.object_kind)?;
                        let content = base64::engine::general_purpose::STANDARD
                            .decode(projection.content_base64)
                            .context("decoding Git batch projection")?;
                        decoded.insert(oid, Some((kind, content)));
                    }
                }
                StorageWorkOutcome::NotFound if batch.len() > 1 => {
                    split_git_batch(&mut pending, batch);
                }
                StorageWorkOutcome::NotFound => {
                    decoded.insert(batch[0], None);
                }
                _ => bail!("storage Worker returned an unexpected Git batch result"),
            }
        }
        Ok(decoded)
    }

    async fn execute(&self, plan: &StorageWorkPlan) -> Result<StorageWorkResult> {
        self.execute_with_control(plan, None).await
    }

    async fn execute_with_control(
        &self,
        plan: &StorageWorkPlan,
        control: Option<&[u8]>,
    ) -> Result<StorageWorkResult> {
        let mut current_plan = Cow::Borrowed(plan);
        let mut reissued = false;
        let attempt = self.work.execute_with_control(plan, control).await;
        let result = match attempt {
            Ok(result) => result,
            Err(error) => {
                let Some(fresh_plan) = self.reissue_expired_managed_read(plan, &error).await?
                else {
                    return Err(error);
                };
                reissued = true;
                current_plan = Cow::Owned(fresh_plan);
                self.work
                    .execute_with_control(current_plan.as_ref(), control)
                    .await?
            }
        };
        let plan = current_plan.as_ref();
        let binding = self
            .verify_post_execution_fence(plan, cacheable_read_fence_operation(plan) && !reissued)
            .await?;
        protected_inspection::validate_current(self, plan, &result, &binding).await?;
        Ok(result)
    }

    async fn verify_post_execution_fence(
        &self,
        plan: &StorageWorkPlan,
        allow_read_cache: bool,
    ) -> Result<BindingRecord> {
        if allow_read_cache {
            let mut guard = self.read_fence_cache.lock().await;
            if let Some(cached) = guard.as_ref()
                && cached.verified_at.elapsed() < READ_FENCE_CACHE_TTL
                && cached.placement_resource_version == plan.placement_resource_version
                && cached.binding_resource_version == plan.binding_resource_version
                && cached.binding_snapshot_revision == plan.binding_snapshot_revision
            {
                return Ok(cached.binding.clone());
            }
            let binding = self.verify_post_execution_fence_live(plan).await?;
            *guard = Some(VerifiedReadFence {
                verified_at: Instant::now(),
                placement_resource_version: plan.placement_resource_version,
                binding_resource_version: plan.binding_resource_version,
                binding_snapshot_revision: plan.binding_snapshot_revision.clone(),
                binding: binding.clone(),
            });
            return Ok(binding);
        }

        let mut guard = self.read_fence_cache.lock().await;
        *guard = None;
        self.verify_post_execution_fence_live(plan).await
    }

    async fn verify_post_execution_fence_live(
        &self,
        plan: &StorageWorkPlan,
    ) -> Result<BindingRecord> {
        let placement = self
            .db
            .surface_placement(self.placement.id)
            .await?
            .context("storage placement was removed during Worker execution")?;
        let binding = self
            .db
            .binding(self.binding.id)
            .await?
            .context("storage binding was removed during Worker execution")?;
        anyhow::ensure!(
            placement.resource_version == plan.placement_resource_version
                && placement.binding_id == plan.binding_id
                && placement.prefix == plan.placement_prefix
                && binding.resource_version == plan.binding_resource_version
                && binding.kind == plan.binding_kind,
            "storage placement or binding changed during Worker execution"
        );
        if let Some(expected_revision) = &plan.binding_snapshot_revision {
            let credentials = self.db.list_current_binding_credentials(binding.id).await?;
            self.work.validate_published_binding_snapshot(
                &binding,
                &credentials,
                expected_revision,
            )?;
        }
        Ok(binding)
    }

    async fn inspect_documentation_chunk(
        &self,
        items: Vec<StorageDocumentationItem>,
    ) -> Result<Vec<DocumentationInspection>> {
        if !self
            .work
            .supports_documentation_batch
            .load(AtomicOrdering::Relaxed)
        {
            return self.inspect_documentation_chunk_fallback(&items).await;
        }

        let mut cursor = StorageDocumentationBatchCursor::default();
        let mut assembled: Vec<Option<DocumentationInspection>> = vec![None; items.len()];
        let mut expected_totals: Vec<Option<usize>> = vec![None; items.len()];

        for _ in 0..1024 {
            let plan = self.work.plan_for_placement(
                &self.placement,
                &self.binding,
                StorageWorkOperation::InspectDocumentationObjects {
                    items: items.clone(),
                    cursor,
                },
                aos_hub_model::clock::now_unix_secs(),
            )?;
            let result = match self.execute(&plan).await {
                Ok(result) => result,
                Err(error) if cursor.item_index == 0 && cursor.row_cursor == 0 => {
                    let message = format!("{error:#}");
                    if message.contains("HTTP 400")
                        || message.contains("HTTP 401")
                        || message.contains("HTTP 501")
                    {
                        tracing::info!(
                            error = %message,
                            "storage Worker does not support batched documentation inspection; falling back"
                        );
                        self.work
                            .supports_documentation_batch
                            .store(false, AtomicOrdering::Relaxed);
                        return self.inspect_documentation_chunk_fallback(&items).await;
                    }
                    return Err(error);
                }
                Err(error) => return Err(error),
            };
            let StorageWorkOutcome::DocumentationObjects { page } = result.outcome else {
                bail!("storage Worker returned an unexpected documentation batch result");
            };
            for entry in page.entries {
                anyhow::ensure!(
                    expected_totals[entry.item_index]
                        .is_none_or(|expected| expected == entry.total_rows),
                    "documentation batch pages disagree on total row count"
                );
                expected_totals[entry.item_index] = Some(entry.total_rows);
                let slot =
                    assembled[entry.item_index].get_or_insert_with(|| DocumentationInspection {
                        document_sha256: entry.document_sha256.clone(),
                        search: Vec::new(),
                    });
                anyhow::ensure!(
                    slot.document_sha256 == entry.document_sha256
                        && slot.search.len() == entry.row_cursor,
                    "documentation batch pages returned non-contiguous rows"
                );
                slot.search.extend(entry.search);
            }
            if let Some(next_cursor) = page.next_cursor {
                cursor = next_cursor;
                continue;
            }
            return assembled
                .into_iter()
                .zip(expected_totals)
                .map(|(inspection, total)| {
                    let inspection =
                        inspection.context("documentation batch omitted a requested item")?;
                    let total = total.context("documentation batch omitted row count")?;
                    anyhow::ensure!(
                        inspection.search.len() == total,
                        "documentation batch omitted index rows"
                    );
                    Ok(inspection)
                })
                .collect();
        }
        bail!("documentation batch inspection exceeded its page limit")
    }

    async fn inspect_documentation_chunk_fallback(
        &self,
        items: &[StorageDocumentationItem],
    ) -> Result<Vec<DocumentationInspection>> {
        let mut results = Vec::with_capacity(items.len());
        for group in items.chunks(MAX_PARALLEL_DOCUMENTATION_INSPECTION_BATCHES) {
            let group_results = futures_util::future::try_join_all(group.iter().map(|item| {
                self.inspect_package_documentation(
                    &item.package_name,
                    &item.package_version,
                    &item.platform,
                    &item.artifact,
                )
            }))
            .await?;
            results.extend(group_results);
        }
        Ok(results)
    }

    async fn fetch_metadata_chunk(
        &self,
        batch: Vec<String>,
    ) -> Result<Vec<(String, Option<Vec<u8>>)>> {
        let mut cursor = 0;
        let mut chunk_observations = Vec::with_capacity(batch.len());
        loop {
            let plan = self.work.plan_for_placement(
                &self.placement,
                &self.binding,
                StorageWorkOperation::InspectMetadataObjects {
                    paths: batch.clone(),
                    cursor,
                },
                aos_hub_model::clock::now_unix_secs(),
            )?;
            let result = self.execute(&plan).await?;
            let StorageWorkOutcome::MetadataObjects { page } = result.outcome else {
                bail!("storage Worker returned an unexpected metadata batch result");
            };
            for object in page.objects {
                let bytes = object
                    .document
                    .map(|document| {
                        base64::engine::general_purpose::STANDARD
                            .decode(document.content_base64)
                            .context("decoding batched metadata from storage Worker")
                    })
                    .transpose()?;
                chunk_observations.push((object.path, bytes));
            }
            let Some(next) = page.next_cursor else {
                break;
            };
            cursor = next;
        }
        Ok(chunk_observations)
    }

    async fn head(
        &self,
        path: &str,
    ) -> Result<Option<aos_hub_db::storage_work::StorageObjectIdentity>> {
        Ok(self.head_source(path).await?.map(|(object, _)| object))
    }

    async fn head_source(
        &self,
        path: &str,
    ) -> Result<
        Option<(
            aos_hub_db::storage_work::StorageObjectIdentity,
            Option<aos_hub_db::storage_work::protected_inspection::ProtectedInspectionSource>,
        )>,
    > {
        let plan = self.work.plan_for_placement(
            &self.placement,
            &self.binding,
            StorageWorkOperation::Head { path: path.into() },
            aos_hub_model::clock::now_unix_secs(),
        )?;
        let result = self.execute(&plan).await?;
        match result.outcome {
            StorageWorkOutcome::NotFound => Ok(None),
            StorageWorkOutcome::Head {
                object,
                guarded_source,
                ..
            } => Ok(Some((object, guarded_source))),
            _ => bail!("storage Worker returned an unexpected head result"),
        }
    }
}

#[async_trait]
impl SurfaceFetch for HybridSurfaceFetch {
    fn storage_local_tree_projection(&self) -> bool {
        true
    }

    async fn inspect_git_tree_entries(
        &self,
        oid: object::Oid,
        names: &[String],
        cursor: Option<&aos_hub_db::tree_projection::GitTreeCursor>,
    ) -> Result<Option<aos_hub_db::tree_projection::GitTreeEntriesPage>> {
        tree_projection::inspect(self, oid, names, cursor).await
    }

    async fn oci_document_projection(
        &self,
        path: &str,
        descriptor: &aos_oci_types::Descriptor,
        admission: Option<&aos_hub_db::hybrid_ingress::HybridOciManifestAdmission>,
    ) -> Result<Option<aos_hub_db::oci_projection::guard::VerifiedOciProjection>> {
        oci_projection::project(self, path, descriptor, admission).await
    }

    fn describe(&self) -> String {
        format!("hybrid Worker placement {}", self.placement.id)
    }

    async fn delivery_head(&self, path: &str) -> Result<Option<SurfaceDeliveryHead>> {
        Ok(self.head(path).await?.map(|object| SurfaceDeliveryHead {
            size: object.size,
            strong_etag: object.etag,
        }))
    }

    async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
        anyhow::ensure!(
            aos_hub_db::storage_work::admitted_metadata_path(path),
            "hybrid object bodies require a typed Worker inspection plan"
        );
        let plan = self.work.plan_for_placement(
            &self.placement,
            &self.binding,
            StorageWorkOperation::InspectMetadata { path: path.into() },
            aos_hub_model::clock::now_unix_secs(),
        )?;
        let result = self.execute(&plan).await?;
        match result.outcome {
            StorageWorkOutcome::NotFound => Ok(None),
            StorageWorkOutcome::Metadata { content_base64, .. } => Ok(Some(
                base64::engine::general_purpose::STANDARD
                    .decode(content_base64)
                    .context("decoding metadata from storage Worker")?,
            )),
            _ => bail!("storage Worker returned an unexpected metadata result"),
        }
    }

    async fn fetch_metadata_batch(&self, paths: &[String]) -> Result<Vec<Option<Vec<u8>>>> {
        let mut requested = paths.to_vec();
        requested.sort();
        requested.dedup();
        let batches = requested
            .chunks(MAX_METADATA_INSPECTION_BATCH)
            .map(|chunk| chunk.to_vec())
            .collect::<Vec<_>>();
        let groups = futures_util::stream::iter(batches)
            .map(|batch| self.fetch_metadata_chunk(batch))
            .buffer_unordered(MAX_PARALLEL_GIT_INSPECTION_BATCHES)
            .try_collect::<Vec<_>>()
            .await?;
        let observations: BTreeMap<_, _> = groups.into_iter().flatten().collect();
        paths
            .iter()
            .map(|path| {
                observations
                    .get(path)
                    .cloned()
                    .with_context(|| format!("storage Worker omitted metadata path '{path}'"))
            })
            .collect()
    }

    async fn fetch_bounded(&self, path: &str, max_bytes: usize) -> Result<Option<Vec<u8>>> {
        control::fetch_bounded(self, path, max_bytes).await
    }

    async fn inspect_canonical_image_metadata(
        &self,
        path: &str,
        max_bytes: usize,
    ) -> Result<Option<aos_hub_service::fetch::CanonicalImageMetadataInspection>> {
        anyhow::ensure!(
            aos_hub_db::storage_work::admitted_canonical_image_metadata_path(path),
            "hybrid canonical image metadata inspection requires a canonical release metadata path"
        );
        let effective_max = max_bytes.min(MAX_CANONICAL_IMAGE_METADATA_BYTES);
        let plan = self.work.plan_for_placement(
            &self.placement,
            &self.binding,
            StorageWorkOperation::InspectCanonicalImageMetadata { path: path.into() },
            aos_hub_model::clock::now_unix_secs(),
        )?;
        let result = self.execute(&plan).await?;
        match result.outcome {
            StorageWorkOutcome::NotFound => Ok(None),
            StorageWorkOutcome::CanonicalImageMetadata {
                source,
                sha256,
                metadata,
            } => {
                anyhow::ensure!(
                    source.size <= effective_max as u64,
                    "canonical image metadata '{path}' exceeds its {effective_max}-byte limit"
                );
                anyhow::ensure!(
                    aos_core::digest::is_lower_hex_len(&sha256, 64),
                    "storage Worker returned a malformed canonical image metadata SHA-256"
                );
                metadata.validate()?;
                Ok(Some(
                    aos_hub_service::fetch::CanonicalImageMetadataInspection {
                        size: source.size,
                        sha256,
                        metadata,
                    },
                ))
            }
            _ => bail!("storage Worker returned an unexpected canonical image metadata result"),
        }
    }

    fn storage_local_git_inspection(&self) -> bool {
        true
    }

    async fn verify_git_pack_index(
        &self,
        path: &str,
        index: &[u8],
        companion_sha256: Option<&str>,
    ) -> Result<()> {
        let plan = self.work.plan_for_placement(
            &self.placement,
            &self.binding,
            StorageWorkOperation::VerifyPreparedGitIndex {
                path: path.into(),
                sha256: hex::encode(sha2::Sha256::digest(index)),
                size: index.len() as u64,
                companion_sha256: companion_sha256.map(str::to_owned),
            },
            aos_hub_model::clock::now_unix_secs(),
        )?;
        self.execute_with_control(&plan, Some(index)).await?;
        Ok(())
    }

    fn storage_local_sha256(&self) -> bool {
        true
    }

    fn storage_local_documentation_inspection(&self) -> bool {
        true
    }

    async fn inspect_package_documentation(
        &self,
        package_name: &str,
        package_version: &str,
        platform: &str,
        artifact: &aos_registry_format::manifest::NativeArtifactMeta,
    ) -> Result<DocumentationInspection> {
        let mut cursor = 0;
        let mut total_rows = None;
        let mut complete: Option<DocumentationInspection> = None;
        for _ in 0..1024 {
            let plan = self.work.plan_for_placement(
                &self.placement,
                &self.binding,
                StorageWorkOperation::InspectDocumentation {
                    package_name: package_name.into(),
                    package_version: package_version.into(),
                    platform: platform.into(),
                    artifact: artifact.clone(),
                    cursor,
                },
                aos_hub_model::clock::now_unix_secs(),
            )?;
            let result = self.execute(&plan).await?;
            let StorageWorkOutcome::Documentation { page } = result.outcome else {
                bail!("storage Worker returned an unexpected documentation result");
            };
            anyhow::ensure!(
                total_rows.is_none_or(|expected| expected == page.total_rows)
                    && complete
                        .as_ref()
                        .is_none_or(|value| value.document_sha256 == page.document_sha256),
                "documentation pages describe different verified documents"
            );
            total_rows = Some(page.total_rows);
            let assembled = complete.get_or_insert_with(|| DocumentationInspection {
                document_sha256: page.document_sha256.clone(),
                search: Vec::new(),
            });
            assembled.search.extend(page.search);
            if let Some(next_cursor) = page.next_cursor {
                cursor = next_cursor;
                continue;
            }
            anyhow::ensure!(
                assembled.search.len() == page.total_rows,
                "documentation pages omitted index rows"
            );
            return complete.context("documentation inspection returned no pages");
        }
        bail!("documentation inspection exceeded its page limit")
    }

    async fn inspect_package_documentation_batch(
        &self,
        requests: &[DocumentationInspectionRequest<'_>],
    ) -> Result<Vec<DocumentationInspection>> {
        if requests.is_empty() {
            return Ok(Vec::new());
        }
        let chunks: Vec<Vec<StorageDocumentationItem>> = requests
            .chunks(MAX_DOCUMENTATION_INSPECTION_BATCH)
            .map(|chunk| {
                chunk
                    .iter()
                    .map(|request| StorageDocumentationItem {
                        package_name: request.package_name.to_owned(),
                        package_version: request.package_version.to_owned(),
                        platform: request.platform.to_owned(),
                        artifact: request.artifact.clone(),
                    })
                    .collect()
            })
            .collect();
        let groups: Vec<Vec<DocumentationInspection>> = futures_util::stream::iter(chunks)
            .map(|chunk| self.inspect_documentation_chunk(chunk))
            .buffered(MAX_PARALLEL_DOCUMENTATION_INSPECTION_BATCHES)
            .try_collect()
            .await?;
        Ok(groups.into_iter().flatten().collect())
    }

    async fn package_documentation_content(
        &self,
        package_name: &str,
        package_version: &str,
        platform: &str,
        artifact: &aos_registry_format::manifest::NativeArtifactMeta,
    ) -> Result<Vec<u8>> {
        let plan = self.work.plan_for_placement(
            &self.placement,
            &self.binding,
            StorageWorkOperation::InspectDocumentationContent {
                package_name: package_name.into(),
                package_version: package_version.into(),
                platform: platform.into(),
                artifact: artifact.clone(),
            },
            aos_hub_model::clock::now_unix_secs(),
        )?;
        let result = self.execute(&plan).await?;
        let StorageWorkOutcome::DocumentationContent { document_base64 } = result.outcome else {
            bail!("storage Worker returned an unexpected documentation content result");
        };
        base64::engine::general_purpose::STANDARD
            .decode(document_base64)
            .context("decoding Worker documentation query output")
    }

    async fn inspect_git_object(
        &self,
        oid: object::Oid,
    ) -> Result<Option<(object::ObjectKind, Vec<u8>)>> {
        let plan = self.work.plan_for_placement(
            &self.placement,
            &self.binding,
            StorageWorkOperation::InspectGitObject { oid: oid.to_hex() },
            aos_hub_model::clock::now_unix_secs(),
        )?;
        let result = self.execute(&plan).await?;
        match result.outcome {
            StorageWorkOutcome::NotFound => Ok(None),
            StorageWorkOutcome::GitObject {
                object_kind,
                content_base64,
                ..
            } => {
                let kind = object::ObjectKind::parse(&object_kind)?;
                let content = base64::engine::general_purpose::STANDARD
                    .decode(content_base64)
                    .context("decoding Git projection from storage Worker")?;
                Ok(Some((kind, content)))
            }
            _ => bail!("storage Worker returned an unexpected Git inspection result"),
        }
    }

    async fn inspect_git_objects(
        &self,
        oids: &[object::Oid],
    ) -> Result<Vec<Option<(object::ObjectKind, Vec<u8>)>>> {
        let mut sorted = oids.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let batch_size = self
            .work
            .max_git_inspection_batch
            .load(AtomicOrdering::Relaxed)
            .clamp(1, MAX_GIT_INSPECTION_BATCH);
        let batches = sorted
            .chunks(batch_size)
            .map(|chunk| chunk.to_vec())
            .collect::<Vec<_>>();
        let groups = futures_util::stream::iter(batches)
            .map(|batch| self.inspect_git_batch(batch))
            .buffer_unordered(MAX_PARALLEL_GIT_INSPECTION_BATCHES)
            .try_collect::<Vec<_>>()
            .await?;
        let decoded: BTreeMap<_, _> = groups.into_iter().flat_map(BTreeMap::into_iter).collect();

        oids.iter()
            .map(|oid| {
                decoded
                    .get(oid)
                    .cloned()
                    .context("Git batch omitted a requested object")
            })
            .collect()
    }

    async fn inspect_oci_range(
        &self,
        path: &str,
        range: (u64, u64),
    ) -> Result<Option<StreamedRead>> {
        Ok(self
            .inspect_oci_range_source(path, range)
            .await?
            .map(|(read, _)| read))
    }

    async fn inventory_hash_chunk_bounded(
        &self,
        path: &str,
        offset: u64,
        expected_total: u64,
        maximum_bytes: u64,
        strong_etag: &str,
        expected_provider_version: Option<&str>,
        sha256_state: aos_hub_db::db::OciSha256State,
    ) -> Result<Option<SurfaceInventoryHashChunk>> {
        self.inventory_hash_chunk_guarded_bounded(
            path,
            offset,
            expected_total,
            maximum_bytes,
            strong_etag,
            expected_provider_version,
            None,
            sha256_state,
        )
        .await
    }

    async fn inventory_hash_chunk_guarded_bounded(
        &self,
        path: &str,
        offset: u64,
        expected_total: u64,
        maximum_bytes: u64,
        strong_etag: &str,
        expected_provider_version: Option<&str>,
        guarded_source: Option<
            &aos_hub_db::storage_work::protected_inspection::ProtectedInspectionSource,
        >,
        sha256_state: aos_hub_db::db::OciSha256State,
    ) -> Result<Option<SurfaceInventoryHashChunk>> {
        sha256_state.validate()?;
        anyhow::ensure!(
            aos_hub_db::storage_work::admitted_oci_blob_path(path)
                && maximum_bytes > 0
                && offset < expected_total
                && sha256_state.total_bytes == offset,
            "hybrid OCI inventory hash request is invalid"
        );
        let length = maximum_bytes.min(MAX_OCI_HASH_RANGE_BYTES as u64);
        let end = offset
            .checked_add(length - 1)
            .context("hybrid OCI hash range overflowed")?
            .min(expected_total - 1);
        let plan = self.work.plan_for_placement(
            &self.placement,
            &self.binding,
            StorageWorkOperation::HashOciRange {
                guarded_source: guarded_source.cloned(),
                expected_provider_version: expected_provider_version.map(str::to_string),
                path: path.into(),
                start: offset,
                end,
                total: expected_total,
                strong_etag: strong_etag.into(),
                sha256_state,
            },
            aos_hub_model::clock::now_unix_secs(),
        )?;
        protected_inspection::check_hash_resume(self, &plan).await?;
        let result = self.execute(&plan).await?;
        match result.outcome {
            StorageWorkOutcome::NotFound => Ok(None),
            StorageWorkOutcome::OciRangeHashed {
                guarded_source,
                source,
                start,
                end,
                sha256_state,
            } => Ok(Some(SurfaceInventoryHashChunk {
                guarded_source,
                total: source.size,
                range: (start, end),
                strong_etag: source.etag,
                provider_version: source.provider_version,
                sha256_state,
            })),
            _ => bail!("storage Worker returned an unexpected OCI hash result"),
        }
    }

    async fn fetch_stream(
        &self,
        _path: &str,
        _range: Option<(u64, u64)>,
    ) -> Result<Option<StreamedRead>> {
        bail!("hybrid object delivery must terminate at the Worker")
    }

    async fn size(&self, path: &str) -> Result<Option<u64>> {
        Ok(self.head(path).await?.map(|object| object.size))
    }

    async fn list_page(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<SurfaceListPage> {
        self.list_page_with_prefix(prefix, cursor, limit).await
    }

    async fn list_page_with_prefix(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<SurfaceListPage> {
        aos_hub_service::fetch::validate_surface_list_prefix(prefix)?;
        anyhow::ensure!(
            (1..=1000).contains(&limit),
            "hybrid listing page limit is invalid"
        );
        // The canonical Native scan can ask for 1,000 entries. Its remote
        // executor is a Worker, whose signed metadata page ceiling is lower.
        let mut page_limit =
            limit.min(aos_hub_service::fetch::WORKER_MAX_SURFACE_LIST_PAGE_OBJECTS);
        let result = loop {
            let plan = self.work.plan_for_placement(
                &self.placement,
                &self.binding,
                StorageWorkOperation::ListPage {
                    prefix: prefix.to_owned(),
                    cursor: cursor.map(str::to_owned),
                    limit: page_limit,
                },
                aos_hub_model::clock::now_unix_secs(),
            )?;
            match self.execute(&plan).await {
                Ok(result) => break result,
                Err(error)
                    if page_limit > 1
                        && error.downcast_ref::<StorageWorkResultTooLarge>().is_some() =>
                {
                    page_limit = page_limit.div_ceil(2);
                }
                Err(error) => return Err(error),
            }
        };
        let requested_cursor = cursor;
        let StorageWorkOutcome::ListPage { objects, cursor } = result.outcome else {
            bail!("storage Worker returned an unexpected listing result");
        };
        let mut entries = Vec::with_capacity(objects.len());
        for object in objects {
            let relative = aos_hub_model::keymap::relative_key(&self.placement.prefix, &object.key)
                .context("storage Worker listed an object outside its placement")?;
            if relative.is_empty() {
                continue;
            }
            entries.push((
                relative,
                SurfaceListedEvidence {
                    provider_version: object.provider_version,
                    size: i64::try_from(object.size)
                        .context("storage Worker object size exceeds i64")?,
                    strong_etag: object.etag,
                },
            ));
        }
        let paths: Vec<String> = entries.iter().map(|(path, _)| path.clone()).collect();
        fetch::validate_list_page_ordering(prefix, requested_cursor, &paths, cursor.as_deref())?;
        let evidence: std::collections::BTreeMap<_, _> = entries.into_iter().collect();
        Ok(SurfaceListPage {
            paths,
            evidence,
            next_cursor: cursor,
        })
    }

    async fn inventory_head(
        &self,
        path: &str,
    ) -> Result<Option<aos_hub_service::fetch::SurfaceInventoryHead>> {
        self.head_source(path)
            .await?
            .map(|(object, guarded_source)| {
                anyhow::ensure!(
                    self.binding.kind != "deployment_r2"
                        || object
                            .provider_version
                            .as_deref()
                            .is_some_and(aos_hub_db::storage_work::valid_provider_version),
                    "R2 inventory HEAD has no valid provider upload version"
                );
                Ok(aos_hub_service::fetch::SurfaceInventoryHead {
                    guarded_source,
                    size: i64::try_from(object.size).context("R2 object size exceeds i64")?,
                    strong_etag: Some(object.etag),
                    provider_version: object.provider_version,
                })
            })
            .transpose()
    }

    async fn inventory_strong_etag(&self, path: &str) -> Result<Option<String>> {
        Ok(self.head(path).await?.map(|object| object.etag))
    }

    async fn inventory_size(&self, path: &str) -> Result<Option<i64>> {
        self.head(path)
            .await?
            .map(|object| i64::try_from(object.size).context("R2 object size exceeds i64"))
            .transpose()
    }

    async fn inventory_evidence_bounded(
        &self,
        path: &str,
        maximum_bytes: u64,
    ) -> Result<Option<SurfaceObjectEvidence>> {
        let maximum_bytes = maximum_bytes.min(MAX_VERIFY_SOURCE_BYTES);
        let plan = self.work.plan_for_placement(
            &self.placement,
            &self.binding,
            StorageWorkOperation::InspectSha256 {
                path: path.into(),
                expected_sha256: None,
                max_source_bytes: maximum_bytes,
            },
            aos_hub_model::clock::now_unix_secs(),
        )?;
        let result = self.execute(&plan).await?;
        match result.outcome {
            StorageWorkOutcome::NotFound => Ok(None),
            StorageWorkOutcome::Sha256Evidence { object, sha256 } => {
                let digest = hex::decode(sha256).context("decoding Worker object digest")?;
                let digest: [u8; 32] = digest
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("Worker object digest has the wrong length"))?;
                Ok(Some(SurfaceObjectEvidence {
                    provider_version: object.provider_version,
                    sha256: digest,
                    size: i64::try_from(object.size).context("R2 object size exceeds i64")?,
                    strong_etag: Some(object.etag),
                }))
            }
            _ => bail!("storage Worker returned an unexpected hash result"),
        }
    }
}

fn split_git_batch(pending: &mut VecDeque<Vec<object::Oid>>, batch: Vec<object::Oid>) {
    let midpoint = batch.len() / 2;
    pending.push_front(batch[midpoint..].to_vec());
    pending.push_front(batch[..midpoint].to_vec());
}

/// Storage-local writes authorized by the hybrid Native control plane.
pub struct HybridSurfaceWrites {
    db: Arc<Database>,
    work: Arc<RemoteStorageWorkClient>,
}

impl HybridSurfaceWrites {
    /// Creates a writer that composes OCI blobs through signed Worker work.
    #[must_use]
    pub fn new(db: Arc<Database>, work: Arc<RemoteStorageWorkClient>) -> Self {
        Self { db, work }
    }

    async fn recheck_copy_placements(
        &self,
        source: &SurfacePlacementRecord,
        destination: &SurfacePlacementRecord,
        binding: &BindingRecord,
    ) -> Result<()> {
        let current_source = self
            .db
            .surface_placement(source.id)
            .await?
            .context("hybrid copy source placement disappeared")?;
        let current_destination = self
            .db
            .surface_placement(destination.id)
            .await?
            .context("hybrid copy destination placement disappeared")?;
        let current_binding = self
            .db
            .binding(binding.id)
            .await?
            .context("hybrid copy binding disappeared")?;
        anyhow::ensure!(
            current_source.resource_version == source.resource_version
                && current_source.binding_id == binding.id
                && current_source.prefix == source.prefix
                && current_destination.resource_version == destination.resource_version
                && current_destination.binding_id == binding.id
                && current_destination.prefix == destination.prefix
                && current_binding.resource_version == binding.resource_version,
            "hybrid placement copy topology changed during storage work"
        );
        Ok(())
    }
}

#[async_trait]
impl SurfaceWriteProvider for HybridSurfaceWrites {
    async fn placement_copy_policy(
        &self,
        operation: &aos_hub_db::db::TopologyOperationRecord,
        claim_token: &str,
        source: &SurfacePlacementRecord,
        destination: &SurfacePlacementRecord,
        _path: &str,
    ) -> Result<Option<aos_hub_service::surface_write::PlacementCopyPolicy>> {
        let binding = self
            .db
            .binding(destination.binding_id)
            .await?
            .context("copy destination binding disappeared")?;
        if binding.kind == "deployment_r2" && binding.is_instance_default {
            return Ok(None);
        }
        bail!("external placement copy is unavailable on this runtime")
    }

    async fn copy_placement_object_with_policy(
        &self,
        _operation: &aos_hub_db::db::TopologyOperationRecord,
        _claim_token: &str,
        source: &SurfacePlacementRecord,
        destination: &SurfacePlacementRecord,
        path: &str,
        listed_source: Option<&SurfaceListedEvidence>,
        policy: Option<&aos_hub_service::surface_write::PlacementCopyPolicy>,
    ) -> Result<Option<u64>> {
        let binding = self
            .db
            .binding(destination.binding_id)
            .await?
            .context("copy destination binding disappeared")?;
        if binding.kind == "deployment_r2" && binding.is_instance_default {
            anyhow::ensure!(policy.is_none(), "managed copy policy changed");
            return self
                .copy_placement_object(source, destination, path, listed_source)
                .await;
        }
        bail!("external placement copy is unavailable on this runtime")
    }

    async fn copy_placement_object_claimed(
        &self,
        _operation: &aos_hub_db::db::TopologyOperationRecord,
        _claim_token: &str,
        source: &SurfacePlacementRecord,
        destination: &SurfacePlacementRecord,
        path: &str,
        listed_source: Option<&SurfaceListedEvidence>,
    ) -> Result<Option<u64>> {
        let binding = self
            .db
            .binding(destination.binding_id)
            .await?
            .context("copy destination binding disappeared")?;
        if binding.kind == "deployment_r2" && binding.is_instance_default {
            return self
                .copy_placement_object(source, destination, path, listed_source)
                .await;
        }
        bail!("external placement copy is unavailable on this runtime")
    }

    async fn copy_placement_object(
        &self,
        source: &SurfacePlacementRecord,
        destination: &SurfacePlacementRecord,
        path: &str,
        listed_source: Option<&SurfaceListedEvidence>,
    ) -> Result<Option<u64>> {
        anyhow::ensure!(
            source.id != destination.id
                && source.binding_id == destination.binding_id
                && source.registry_id == destination.registry_id
                && source.cache_id == destination.cache_id,
            "hybrid placement copy crosses a surface, binding, or write fence"
        );
        let listed = listed_source.context("hybrid placement copy lacks source evidence")?;
        let expected_size = u64::try_from(listed.size)
            .context("hybrid placement copy source has a negative size")?;
        let expected_etag =
            aos_hub_model::delivery_http::strong_if_match_etag(&listed.strong_etag)?;
        let binding = self
            .db
            .binding(destination.binding_id)
            .await?
            .context("hybrid placement copy binding disappeared")?;
        anyhow::ensure!(
            binding.kind == "deployment_r2" && binding.is_instance_default,
            "hybrid placement copy requires the deployment R2 binding"
        );
        let revision = self
            .db
            .placement_publication_write_revision(destination.id)
            .await?
            .context("hybrid placement copy destination lacks a validated writer")?;
        anyhow::ensure!(
            revision.binding_id == binding.id && revision.writes_supported,
            "hybrid placement copy destination write revision is invalid"
        );
        self.recheck_copy_placements(source, destination, &binding)
            .await?;

        let plan = self.work.plan_for_placement(
            destination,
            &binding,
            StorageWorkOperation::CopyObject {
                source_binding_id: None,
                source_placement_id: source.id,
                source_placement_resource_version: source.resource_version,
                source_prefix: source.prefix.clone(),
                path: path.into(),
                expected_size,
                expected_etag,
            },
            aos_hub_model::clock::now_unix_secs(),
        )?;
        let result = self.work.execute(&plan).await?;
        self.recheck_copy_placements(source, destination, &binding)
            .await?;
        let current_revision = self
            .db
            .placement_publication_write_revision(destination.id)
            .await?
            .context("hybrid placement copy destination writer disappeared")?;
        anyhow::ensure!(
            revision == current_revision,
            "hybrid placement copy destination writer changed"
        );
        anyhow::ensure!(
            matches!(result.outcome, StorageWorkOutcome::ObjectCopied { .. }),
            "storage Worker returned no placement copy evidence"
        );
        Ok(Some(expected_size))
    }

    async fn compose_oci_blob(
        &self,
        destination: &SurfacePlacementRecord,
        revision: &BindingWriteRevisionRecord,
        staging: Option<&SurfacePlacementRecord>,
        path: &str,
        chunks: &[OciUploadChunkRecord],
        expected_digest: aos_oci_types::Sha256Digest,
        expected_size: u64,
    ) -> Result<Option<SurfaceObjectEvidence>> {
        anyhow::ensure!(
            destination.binding_id == revision.binding_id,
            "OCI destination differs from its frozen write revision"
        );
        let staging_prefix = match staging {
            Some(staging) => {
                anyhow::ensure!(
                    staging.binding_id == destination.binding_id,
                    "OCI staging and destination use different R2 bindings"
                );
                staging.prefix.clone()
            }
            None if chunks.is_empty() && expected_size == 0 => String::new(),
            None => bail!("OCI staging placement is missing"),
        };
        let binding = self
            .db
            .binding(destination.binding_id)
            .await?
            .context("OCI destination binding is missing")?;
        let chunks = chunks
            .iter()
            .map(|chunk| StorageOciChunkSource {
                path: chunk.staging_object_key.clone(),
                size: chunk.byte_size,
                sha256: chunk.digest.encoded(),
            })
            .collect();
        let plan = self.work.plan_for_placement(
            destination,
            &binding,
            StorageWorkOperation::ComposeOciBlob {
                managed_effect: None,
                path: path.to_string(),
                staging_prefix,
                chunks,
                expected_size,
                expected_sha256: expected_digest.encoded(),
            },
            aos_hub_model::clock::now_unix_secs(),
        )?;
        let result = self.work.execute(&plan).await?;
        let StorageWorkOutcome::OciBlobComposed { object, sha256 } = result.outcome else {
            bail!("storage Worker returned no OCI composition evidence");
        };
        anyhow::ensure!(
            sha256 == expected_digest.encoded(),
            "storage Worker composed a different OCI digest"
        );
        let digest = hex::decode(sha256)?;
        let digest: [u8; 32] = digest
            .try_into()
            .map_err(|_| anyhow::anyhow!("storage Worker returned an invalid OCI digest"))?;
        Ok(Some(SurfaceObjectEvidence {
            provider_version: object.provider_version,
            sha256: digest,
            size: i64::try_from(object.size)?,
            strong_etag: Some(object.etag),
        }))
    }

    async fn placement_writer(
        &self,
        placement: &SurfacePlacementRecord,
    ) -> Result<Box<dyn SurfaceWrite>> {
        anyhow::ensure!(
            (placement.cache_id.is_some() || placement.registry_id.is_some())
                && placement.effective_write_enabled,
            "hybrid multipart placement is not writable"
        );
        let binding = self
            .db
            .binding(placement.binding_id)
            .await?
            .context("hybrid multipart binding is missing")?;
        anyhow::ensure!(
            binding.kind == "deployment_r2" && binding.is_instance_default,
            "hybrid multipart requires deployment R2"
        );
        Ok(Box::new(HybridR2MultipartWriter {
            placement: placement.clone(),
            binding,
            work: Arc::clone(&self.work),
        }))
    }

    async fn placement_writer_at_revision(
        &self,
        placement: &SurfacePlacementRecord,
        revision: &BindingWriteRevisionRecord,
    ) -> Result<Box<dyn SurfaceWrite>> {
        anyhow::ensure!(
            placement.binding_id == revision.binding_id,
            "hybrid staging writer differs from its frozen binding revision"
        );
        let persisted_revision = self
            .db
            .binding_write_revision(revision.binding_id, revision.revision)
            .await?
            .context("hybrid staging write revision is missing")?;
        anyhow::ensure!(
            &persisted_revision == revision && revision.writes_supported,
            "hybrid staging write revision changed or cannot write"
        );
        let binding = self
            .db
            .binding(placement.binding_id)
            .await?
            .context("hybrid staging binding is missing")?;
        anyhow::ensure!(
            binding.kind == "deployment_r2" && binding.is_instance_default,
            "hybrid staging cleanup requires deployment R2"
        );
        Ok(Box::new(HybridOciStagingWriter {
            placement: placement.clone(),
            binding,
            work: Arc::clone(&self.work),
        }))
    }

    async fn placement_deleter(
        &self,
        placement: &SurfacePlacementRecord,
        expected_binding_resource_version: i64,
        delete_credential_generation: i64,
    ) -> Result<Box<dyn SurfaceWrite>> {
        let binding = self
            .db
            .binding(placement.binding_id)
            .await?
            .context("hybrid delete binding disappeared")?;
        anyhow::ensure!(
            binding.kind == "deployment_r2" && binding.is_instance_default,
            "hybrid deletion requires deployment R2"
        );
        anyhow::ensure!(
            delete_credential_generation == 1,
            "invalid deployment R2 delete generation"
        );
        let current = self
            .db
            .surface_placement(placement.id)
            .await?
            .context("hybrid deletion placement disappeared")?;
        anyhow::ensure!(
            current.binding_id == placement.binding_id
                && current.prefix == placement.prefix
                && current.resource_version == placement.resource_version,
            "hybrid deletion placement changed"
        );
        let binding = self
            .db
            .binding(placement.binding_id)
            .await?
            .context("hybrid deletion binding disappeared")?;
        anyhow::ensure!(
            binding.kind == "deployment_r2"
                && binding.is_instance_default
                && binding.resource_version == expected_binding_resource_version,
            "hybrid deletion binding changed or is unsupported"
        );
        Ok(Box::new(HybridR2MultipartWriter {
            placement: current,
            binding,
            work: Arc::clone(&self.work),
        }))
    }

    async fn frozen_placement_deleter(
        &self,
        access: &FrozenSurfaceAccess,
    ) -> Result<Box<dyn SurfaceWrite>> {
        Ok(Box::new(
            frozen::FrozenR2Surface::open(Arc::clone(&self.db), Arc::clone(&self.work), access)
                .await?,
        ))
    }

    async fn claimed_placement_deleter(
        &self,
        access: &FrozenSurfaceAccess,
        claim: &aos_hub_db::db::OciGcPlacementActionClaim,
    ) -> Result<Box<dyn SurfaceWrite>> {
        anyhow::ensure!(
            *access == claim.frozen_access(),
            "hybrid delete access differs from claim"
        );
        let binding = self
            .db
            .binding(access.binding_id)
            .await?
            .context("hybrid claimed delete binding disappeared")?;
        if binding.kind == "deployment_r2" {
            return self.frozen_placement_deleter(access).await;
        }
        bail!("external claimed deletion is unavailable on this runtime")
    }
}

struct HybridR2MultipartWriter {
    placement: SurfacePlacementRecord,
    binding: BindingRecord,
    work: Arc<RemoteStorageWorkClient>,
}

#[async_trait]
impl SurfaceWrite for HybridR2MultipartWriter {
    fn multipart_protocol_version(&self) -> Option<u32> {
        Some(1)
    }

    fn abandoned_multipart_lifetime_secs(&self) -> Option<u64> {
        Some(7 * 24 * 60 * 60)
    }

    fn expected_multipart_etag(&self, parts: &[PartTag]) -> Result<Option<String>> {
        aos_hub_service::surface_write::md5_multipart_etag(parts)
    }

    async fn write(&self, path: &str, bytes: &[u8]) -> Result<()> {
        if aos_hub_db::storage_work::admitted_narinfo_path(path) {
            return write_hybrid_metadata(&self.work, &self.placement, &self.binding, path, bytes)
                .await;
        }
        if aos_hub_db::storage_work::prepared_control::admitted_path(path) {
            let plan = self.work.plan_for_placement(
                &self.placement,
                &self.binding,
                StorageWorkOperation::PutPreparedControl {
                    path: path.into(),
                    sha256: hex::encode(sha2::Sha256::digest(bytes)),
                    size: bytes.len() as u64,
                },
                aos_hub_model::clock::now_unix_secs(),
            )?;
            self.work.execute_prepared_control(&plan, bytes).await?;
            return Ok(());
        }
        write_hybrid_probe(&self.work, &self.placement, &self.binding, path, bytes).await
    }

    async fn delete(&self, path: &str) -> Result<()> {
        if aos_hub_db::storage_work::admitted_direct_staging_path(path) {
            return delete_hybrid_direct_staging(&self.work, &self.placement, &self.binding, path)
                .await;
        }
        delete_hybrid_probe(&self.work, &self.placement, &self.binding, path).await
    }

    async fn delete_if_matches(
        &self,
        path: &str,
        expected: &SurfaceDeletePrecondition,
    ) -> Result<SurfaceDeleteOutcome> {
        anyhow::ensure!(
            path.starts_with(".aos-internal/conditional-delete-probes/"),
            "hybrid deletion requires a durable claim"
        );
        let claim_id = uuid::Uuid::new_v4().simple().to_string();
        self.delete_if_matches_claimed(path, expected, &claim_id)
            .await
    }

    async fn delete_if_matches_claimed(
        &self,
        path: &str,
        expected: &SurfaceDeletePrecondition,
        claim_id: &str,
    ) -> Result<SurfaceDeleteOutcome> {
        let etag = expected
            .etag
            .as_ref()
            .context("hybrid deletion requires a strong ETag")?;
        let size = expected
            .size
            .context("hybrid deletion requires a reviewed size")?;
        let plan = self.work.plan_for_placement(
            &self.placement,
            &self.binding,
            StorageWorkOperation::DeleteIfMatches {
                path: path.into(),
                claim_id: claim_id.into(),
                expected_etag: etag.clone(),
                expected_size: u64::try_from(size)?,
                delete_binding_write_revision: None,
                expected_hash: expected.content_hash.clone(),
                expected_provider_version: expected.expected_provider_version.clone(),
                expected_incarnation: expected.expected_incarnation,
            },
            aos_hub_model::clock::now_unix_secs(),
        )?;
        let result = self.work.execute(&plan).await?;
        match result.outcome {
            StorageWorkOutcome::ObjectDeleted { etag } => {
                Ok(SurfaceDeleteOutcome::ConditionalDeleteAcknowledged { etag })
            }
            StorageWorkOutcome::NotFound => Ok(SurfaceDeleteOutcome::NotFound),
            StorageWorkOutcome::DeletePreconditionFailed => {
                Ok(SurfaceDeleteOutcome::PreconditionFailed {
                    detail: "R2 object identity changed".into(),
                })
            }
            _ => bail!("storage Worker returned an unexpected conditional deletion result"),
        }
    }

    async fn create_multipart(&self, path: &str) -> Result<String> {
        let plan = self.work.plan_for_placement(
            &self.placement,
            &self.binding,
            StorageWorkOperation::CreateMultipart { path: path.into() },
            aos_hub_model::clock::now_unix_secs(),
        )?;
        let result = self.work.execute(&plan).await?;
        let StorageWorkOutcome::MultipartCreated { upload_id } = result.outcome else {
            bail!("storage Worker did not create the multipart upload");
        };
        Ok(upload_id)
    }

    async fn complete_multipart(
        &self,
        path: &str,
        upload_id: &str,
        parts: &[PartTag],
    ) -> Result<String> {
        let plan = self.work.plan_for_placement(
            &self.placement,
            &self.binding,
            StorageWorkOperation::CompleteMultipart {
                path: path.into(),
                upload_id: upload_id.into(),
                parts: parts.to_vec(),
            },
            aos_hub_model::clock::now_unix_secs(),
        )?;
        let result = self.work.execute(&plan).await?;
        let StorageWorkOutcome::MultipartCompleted { object } = result.outcome else {
            bail!("storage Worker did not complete the multipart upload");
        };
        Ok(object.etag)
    }

    async fn abort_multipart(&self, path: &str, upload_id: &str) -> Result<MultipartAbortOutcome> {
        let plan = self.work.plan_for_placement(
            &self.placement,
            &self.binding,
            StorageWorkOperation::AbortMultipart {
                path: path.into(),
                upload_id: upload_id.into(),
            },
            aos_hub_model::clock::now_unix_secs(),
        )?;
        let result = self.work.execute(&plan).await?;
        let StorageWorkOutcome::MultipartAborted { outcome } = result.outcome else {
            bail!("storage Worker did not abort the multipart upload");
        };
        Ok(outcome)
    }
}

struct HybridOciStagingWriter {
    placement: SurfacePlacementRecord,
    binding: BindingRecord,
    work: Arc<RemoteStorageWorkClient>,
}

#[async_trait]
impl SurfaceWrite for HybridOciStagingWriter {
    async fn write(&self, path: &str, bytes: &[u8]) -> Result<()> {
        write_hybrid_probe(&self.work, &self.placement, &self.binding, path, bytes).await
    }

    async fn delete(&self, path: &str) -> Result<()> {
        if path.starts_with(".aos-internal/conditional-delete-probes/") {
            return delete_hybrid_probe(&self.work, &self.placement, &self.binding, path).await;
        }
        let plan = self.work.plan_for_placement(
            &self.placement,
            &self.binding,
            StorageWorkOperation::DeleteOciStaging { path: path.into() },
            aos_hub_model::clock::now_unix_secs(),
        )?;
        let result = self.work.execute(&plan).await?;
        anyhow::ensure!(
            matches!(result.outcome, StorageWorkOutcome::OciStagingDeleted),
            "storage Worker did not acknowledge OCI staging deletion"
        );
        Ok(())
    }
}

async fn write_hybrid_metadata(
    work: &RemoteStorageWorkClient,
    placement: &SurfacePlacementRecord,
    binding: &BindingRecord,
    path: &str,
    bytes: &[u8],
) -> Result<()> {
    anyhow::ensure!(
        bytes.len() <= aos_hub_db::storage_work::MAX_METADATA_BYTES,
        "hybrid metadata body is too large"
    );
    let plan = work.plan_for_placement(
        placement,
        binding,
        StorageWorkOperation::PutMetadata {
            path: path.into(),
            content_base64: base64::engine::general_purpose::STANDARD.encode(bytes),
            sha256: hex::encode(sha2::Sha256::digest(bytes)),
        },
        aos_hub_model::clock::now_unix_secs(),
    )?;
    let result = work.execute(&plan).await?;
    anyhow::ensure!(
        matches!(result.outcome, StorageWorkOutcome::MetadataWritten),
        "storage Worker did not acknowledge metadata write"
    );
    Ok(())
}

async fn write_hybrid_probe(
    work: &RemoteStorageWorkClient,
    placement: &SurfacePlacementRecord,
    binding: &BindingRecord,
    path: &str,
    bytes: &[u8],
) -> Result<()> {
    anyhow::ensure!(bytes.len() <= 4 * 1024, "hybrid probe body is too large");
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"aos-hybrid-probe-put-v1\0");
    hasher.update(placement.id.to_be_bytes());
    hasher.update(binding.id.to_be_bytes());
    hasher.update(path.as_bytes());
    hasher.update(b"\0");
    hasher.update(bytes);
    let operation_id = format!("probe-put:{}", hex::encode(hasher.finalize()));
    let plan = work.plan_for_placement_with_operation_id(
        placement,
        binding,
        StorageWorkOperation::PutProbe {
            path: path.into(),
            content_base64: base64::engine::general_purpose::STANDARD.encode(bytes),
        },
        Some(operation_id),
        aos_hub_model::clock::now_unix_secs(),
    )?;
    let result = work.execute(&plan).await?;
    anyhow::ensure!(
        matches!(result.outcome, StorageWorkOutcome::ProbeAcknowledged),
        "storage Worker did not acknowledge probe write"
    );
    Ok(())
}

async fn delete_hybrid_direct_staging(
    work: &RemoteStorageWorkClient,
    placement: &SurfacePlacementRecord,
    binding: &BindingRecord,
    path: &str,
) -> Result<()> {
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"aos-hybrid-direct-staging-delete-v1\0");
    hasher.update(placement.id.to_be_bytes());
    hasher.update(binding.id.to_be_bytes());
    hasher.update(path.as_bytes());
    let operation_id = format!("direct-stage-del:{}", hex::encode(hasher.finalize()));
    let plan = work.plan_for_placement_with_operation_id(
        placement,
        binding,
        StorageWorkOperation::DeleteDirectStaging { path: path.into() },
        Some(operation_id),
        aos_hub_model::clock::now_unix_secs(),
    )?;
    let result = work.execute(&plan).await?;
    anyhow::ensure!(
        matches!(result.outcome, StorageWorkOutcome::DirectStagingDeleted),
        "storage Worker did not acknowledge direct staging cleanup"
    );
    Ok(())
}

impl RemoteStorageWorkClient {
    /// Reaps an expired direct-upload session on the Worker side (open R2
    /// multipart uploads, closed R2 staging objects, `direct_guard` release,
    /// and `HybridDirectUpload` DO settlement), returning any open external S3
    /// `(placement_id, upload_id)` pairs for Native S3 abort.
    ///
    /// # Errors
    ///
    /// Returns an error if the Worker refuses the reap plan or fails to settle
    /// the session's staging resources, guards, or journal.
    pub async fn reap_direct_upload(
        &self,
        placement: &SurfacePlacementRecord,
        binding: &BindingRecord,
        admission: aos_hub_db::direct_upload::DirectUploadAdmission,
        abort_operation_id: String,
        now: i64,
    ) -> Result<Vec<(u64, String)>> {
        let operation_id = format!("reap-direct:{abort_operation_id}");
        let plan = self.plan_for_placement_with_operation_id(
            placement,
            binding,
            StorageWorkOperation::ReapDirectUpload {
                admission,
                abort_operation_id,
            },
            Some(operation_id),
            now,
        )?;
        let result = self.execute(&plan).await?;
        let StorageWorkOutcome::DirectUploadReaped {
            external_open_uploads,
        } = result.outcome
        else {
            bail!("storage Worker did not acknowledge direct upload reap");
        };
        Ok(external_open_uploads)
    }

    /// Inspects the hybrid `HybridDirectUpload` DO journal for an unknown
    /// `create-stage` outcome before SQL reaping claims the session (`UP-18`).
    ///
    /// # Errors
    ///
    /// Returns an error if the Worker refuses the plan or fails to inspect the
    /// session's journal.
    pub async fn check_direct_upload_reap_fence(
        &self,
        placement: &SurfacePlacementRecord,
        binding: &BindingRecord,
        admission: aos_hub_db::direct_upload::DirectUploadAdmission,
        now: i64,
    ) -> Result<aos_hub_db::storage_work::DirectUploadReapFenceStatus> {
        let plan = self.plan_for_placement(
            placement,
            binding,
            StorageWorkOperation::CheckDirectUploadReapFence { admission },
            now,
        )?;
        let result = self.execute(&plan).await?;
        let StorageWorkOutcome::DirectUploadReapFence { status } = result.outcome else {
            bail!("storage Worker did not return direct upload reap fence status");
        };
        Ok(status)
    }
}

async fn delete_hybrid_probe(
    work: &RemoteStorageWorkClient,
    placement: &SurfacePlacementRecord,
    binding: &BindingRecord,
    path: &str,
) -> Result<()> {
    let plan = work.plan_for_placement(
        placement,
        binding,
        StorageWorkOperation::DeleteProbe { path: path.into() },
        aos_hub_model::clock::now_unix_secs(),
    )?;
    let result = work.execute(&plan).await?;
    anyhow::ensure!(
        matches!(result.outcome, StorageWorkOutcome::ProbeAcknowledged),
        "storage Worker did not acknowledge probe cleanup"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aos_hub_db::storage_work::StorageCredentialReference;
    use aos_hub_db::storage_work::StorageObjectIdentity;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn prepared_control_transport_authenticates_bytes_and_never_retries_writes() {
        let control = b"StoreDir: /nix/store\n";
        let issued_at = aos_hub_model::clock::now_unix_secs();
        let plan = StorageWorkPlan {
            version: 1,
            plan_id: "a".repeat(32),
            operation_id: None,
            deployment_id: "deployment-1".into(),
            issued_at,
            expires_at: issued_at + 30,
            placement_id: 4,
            placement_resource_version: 2,
            binding_id: 3,
            binding_resource_version: 1,
            binding_kind: "deployment_r2".into(),
            binding_snapshot_revision: None,
            credential_references: Vec::new(),
            placement_prefix: "registry".into(),
            operation: StorageWorkOperation::PutPreparedControl {
                path: "nix-cache-info".into(),
                sha256: hex::encode(sha2::Sha256::digest(control)),
                size: control.len() as u64,
            },
        };
        let result = StorageWorkResult {
            versioned_sources: Vec::new(),
            plan_id: plan.plan_id.clone(),
            placement_id: plan.placement_id,
            placement_resource_version: plan.placement_resource_version,
            binding_id: plan.binding_id,
            binding_resource_version: plan.binding_resource_version,
            source_bytes: 0,
            outcome: StorageWorkOutcome::MetadataWritten,
        };
        let response_body = serde_json::to_vec(&result).unwrap();
        let attempts = Arc::new(AtomicUsize::new(0));
        let server_attempts = Arc::clone(&attempts);
        let app = axum::Router::new().route(
            "/",
            axum::routing::post(
                move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                    let attempts = Arc::clone(&server_attempts);
                    let response_body = response_body.clone();
                    async move {
                        assert_eq!(
                            headers["content-type"],
                            aos_hub_db::storage_work::prepared_control::CONTENT_TYPE
                        );
                        let (signed_plan, received) =
                            aos_hub_db::storage_work::prepared_control::split_frame(&body).unwrap();
                        let key =
                            StorageWorkKey::new(b"hybrid-storage-test-key-with-thirty-two-bytes")
                                .unwrap();
                        let plan = key
                            .verify_plan(
                                headers[STORAGE_WORK_SIGNATURE_HEADER].to_str().unwrap(),
                                signed_plan,
                                "deployment-1",
                                aos_hub_model::clock::now_unix_secs(),
                            )
                            .unwrap();
                        aos_hub_db::storage_work::prepared_control::validate_body(
                            &plan.operation,
                            received,
                        )
                        .unwrap();
                        assert_eq!(received, control);
                        if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                            (axum::http::StatusCode::OK, response_body)
                        } else {
                            (axum::http::StatusCode::INTERNAL_SERVER_ERROR, Vec::new())
                        }
                    }
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let mut client = RemoteStorageWorkClient::new(
            "https://worker.example",
            plan.deployment_id.clone(),
            b"hybrid-storage-test-key-with-thirty-two-bytes",
        )
        .unwrap();
        client.endpoint = format!("http://{address}/");

        assert!(
            client
                .execute_prepared_control(&plan, control)
                .await
                .is_ok()
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert!(
            client
                .execute_prepared_control(&plan, b"changed")
                .await
                .is_err()
        );
        assert!(client.execute(&plan).await.is_err());
        assert_eq!(attempts.load(Ordering::SeqCst), 1);

        // A server failure may follow a committed write: no automatic replay.
        assert!(
            client
                .execute_prepared_control(&plan, control)
                .await
                .is_err()
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        server.abort();
    }

    #[tokio::test]
    async fn retries_transient_read_work_without_replaying_mutations() {
        let issued_at = aos_hub_model::clock::now_unix_secs();
        let mut plan = StorageWorkPlan {
            version: 1,
            plan_id: "a".repeat(32),
            operation_id: None,
            deployment_id: "deployment-1".into(),
            issued_at,
            expires_at: issued_at + 30,
            placement_id: 4,
            placement_resource_version: 2,
            binding_id: 3,
            binding_resource_version: 1,
            binding_kind: "deployment_r2".into(),
            binding_snapshot_revision: None,
            credential_references: Vec::new(),
            placement_prefix: "registry".into(),
            operation: StorageWorkOperation::Head {
                path: "object".into(),
            },
        };
        let result = StorageWorkResult {
            versioned_sources: Vec::new(),
            plan_id: plan.plan_id.clone(),
            placement_id: plan.placement_id,
            placement_resource_version: plan.placement_resource_version,
            binding_id: plan.binding_id,
            binding_resource_version: plan.binding_resource_version,
            source_bytes: 0,
            outcome: StorageWorkOutcome::NotFound,
        };
        let response_body = serde_json::to_vec(&result).unwrap();
        let attempts = Arc::new(AtomicUsize::new(0));
        let server_attempts = Arc::clone(&attempts);
        let app = axum::Router::new().route(
            "/",
            axum::routing::post(move || {
                let attempts = Arc::clone(&server_attempts);
                let response_body = response_body.clone();
                async move {
                    let attempt = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                    if attempt % 2 == 1 {
                        (axum::http::StatusCode::INTERNAL_SERVER_ERROR, Vec::new())
                    } else {
                        (axum::http::StatusCode::OK, response_body)
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await });

        let mut client = RemoteStorageWorkClient::new(
            "https://worker.example",
            plan.deployment_id.clone(),
            b"hybrid-storage-test-key-with-thirty-two-bytes",
        )
        .unwrap();
        client.endpoint = format!("http://{address}/");
        assert!(client.execute(&plan).await.is_ok());
        assert_eq!(attempts.load(Ordering::SeqCst), 2);

        plan.operation = StorageWorkOperation::CreateMultipart {
            path: "object".into(),
        };
        assert!(client.execute(&plan).await.is_err());
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        server.abort();
    }

    #[test]
    fn external_plan_names_only_the_acknowledged_snapshot_and_required_credential() {
        let client = RemoteStorageWorkClient::new(
            "https://worker.example",
            "deployment-1".into(),
            b"hybrid-storage-test-key-with-thirty-two-bytes",
        )
        .unwrap();
        let binding = BindingRecord {
            id: 7,
            kind: "s3".into(),
            stable_id: "external-7".into(),
            resource_version: 3,
            ..BindingRecord::default()
        };
        let placement = SurfacePlacementRecord {
            id: 11,
            registry_id: Some(1),
            cache_id: None,
            name: "primary".into(),
            binding_id: binding.id,
            prefix: "registry".into(),
            derived_role: "primary".into(),
            state: "active".into(),
            completeness: "complete".into(),
            hash_range_start: None,
            hash_range_end: None,
            mutable_publication_id: None,
            effective_read_enabled: true,
            effective_write_enabled: false,
            read_order: 0,
            created_at: 0,
            updated_at: 0,
            resource_version: 2,
            kind: "complete".into(),
            desired_state: "active".into(),
            desired_read_enabled: true,
            write_spec_version: 1,
            requires_conditional_writes: false,
            observed_at: None,
            observation_version: None,
            watermark_resource_version: None,
            watermark_pending_publication_id: None,
            write_authority_id: None,
            authority_desired_placement_id: None,
            authority_observed_placement_id: None,
            authority_desired_write_spec_version: None,
            authority_observed_write_spec_version: None,
            authority_desired_binding_write_revision: None,
            authority_observed_binding_write_revision: None,
            authority_desired_generation: None,
            authority_observed_generation: None,
            authority_reconciliation_state: None,
        };
        let snapshot = StorageBindingSnapshot {
            version: 1,
            deployment_id: "deployment-1".into(),
            binding_id: binding.id,
            binding_resource_version: binding.resource_version,
            binding_stable_id: binding.stable_id.clone(),
            binding_kind: binding.kind.clone(),
            object_bucket: "bucket".into(),
            object_prefix: "tenant".into(),
            endpoint_scheme: "https".into(),
            endpoint_host_kind: "dns".into(),
            endpoint_host_bytes: b"s3.example.test".to_vec(),
            endpoint_port: Some(443),
            signing_region: "us-west-1".into(),
            access_mode: "private".into(),
            credentials: vec![StorageCredentialReference {
                purpose: "read".into(),
                generation: 2,
                secret_version_ref: "secret://test/binding/read/v2".into(),
                fingerprint: "a".repeat(64),
            }],
            issued_at: 100,
            expires_at: 200,
        };
        let operation = || StorageWorkOperation::Head {
            path: "object".into(),
        };
        assert!(
            client
                .plan_for_placement(&placement, &binding, operation(), 101)
                .is_err()
        );

        client
            .published_bindings
            .write()
            .unwrap()
            .insert(binding.id, snapshot.clone());
        let plan = client
            .plan_for_placement(&placement, &binding, operation(), 101)
            .unwrap();
        assert_eq!(
            plan.binding_snapshot_revision,
            Some(snapshot.revision().unwrap())
        );
        assert_eq!(
            plan.credential_references,
            vec![StorageCredentialSelector {
                purpose: "read".into(),
                generation: 2,
            }]
        );
        assert!(
            client
                .plan_for_placement(
                    &placement,
                    &binding,
                    StorageWorkOperation::ListPage {
                        prefix: "".into(),
                        cursor: None,
                        limit: 1,
                    },
                    101,
                )
                .is_err()
        );
        assert!(
            client
                .plan_for_placement(&placement, &binding, operation(), 201)
                .is_err()
        );
    }

    #[test]
    fn completed_external_work_rechecks_sql_credentials_and_binding_coordinates() {
        let client = RemoteStorageWorkClient::new(
            "https://worker.example",
            "deployment-1".into(),
            b"hybrid-storage-test-key-with-thirty-two-bytes",
        )
        .unwrap();
        let binding = BindingRecord {
            id: 7,
            kind: "s3".into(),
            stable_id: "external-7".into(),
            object_bucket: Some("bucket".into()),
            object_prefix: Some("tenant".into()),
            endpoint_scheme: Some("https".into()),
            endpoint_host_kind: Some("dns".into()),
            endpoint_host_bytes: Some(b"s3.example.test".to_vec()),
            endpoint_port: Some(443),
            signing_region: Some("us-west-1".into()),
            access_mode: Some("private".into()),
            resource_version: 3,
            ..BindingRecord::default()
        };
        let credential = BindingCredentialRevisionRecord {
            binding_id: binding.id,
            purpose: "read".into(),
            generation: 2,
            secret_version_ref: "secret://test/binding/read/v2".into(),
            validation_state: "valid".into(),
            validated_at: Some(100),
            validation_error: None,
            credential_fingerprint: "a".repeat(64),
            created_by: "fleet".into(),
            created_at: 100,
            head_resource_version: 2,
        };
        let snapshot = StorageBindingSnapshot::from_binding(
            "deployment-1".into(),
            &binding,
            &[credential.clone()],
            100,
            200,
        )
        .unwrap();
        let revision = snapshot.revision().unwrap();
        client
            .published_bindings
            .write()
            .unwrap()
            .insert(binding.id, snapshot);

        assert!(
            client
                .validate_published_binding_snapshot(&binding, &[credential.clone()], &revision)
                .is_ok()
        );
        let mut rotated = credential.clone();
        rotated.generation += 1;
        assert!(
            client
                .validate_published_binding_snapshot(&binding, &[rotated], &revision)
                .is_err()
        );
        let mut moved = binding.clone();
        moved.object_prefix = Some("other-tenant".into());
        assert!(
            client
                .validate_published_binding_snapshot(&moved, &[credential], &revision)
                .is_err()
        );
    }

    #[test]
    fn oci_composition_result_matches_the_signed_destination_and_digest() {
        let digest = "a".repeat(64);
        let path = format!("oci/blobs/sha256/{digest}");
        let plan = StorageWorkPlan {
            version: 1,
            plan_id: "b".repeat(32),
            operation_id: None,
            deployment_id: "deployment-1".into(),
            issued_at: 100,
            expires_at: 130,
            placement_id: 4,
            placement_resource_version: 2,
            binding_id: 3,
            binding_resource_version: 1,
            binding_kind: "deployment_r2".into(),
            binding_snapshot_revision: None,
            credential_references: Vec::new(),
            placement_prefix: "registry".into(),
            operation: StorageWorkOperation::ComposeOciBlob {
                managed_effect: None,
                path: path.clone(),
                staging_prefix: "staging".into(),
                chunks: vec![StorageOciChunkSource {
                    path: "oci/uploads/session/chunks/0-attempt".into(),
                    size: 4,
                    sha256: "b".repeat(64),
                }],
                expected_size: 4,
                expected_sha256: digest.clone(),
            },
        };
        let mut result = StorageWorkResult {
            versioned_sources: Vec::new(),
            plan_id: plan.plan_id.clone(),
            placement_id: plan.placement_id,
            placement_resource_version: plan.placement_resource_version,
            binding_id: plan.binding_id,
            binding_resource_version: plan.binding_resource_version,
            source_bytes: 4,
            outcome: StorageWorkOutcome::OciBlobComposed {
                object: StorageObjectIdentity {
                    provider_version: None,
                    key: plan.object_key(&path).unwrap(),
                    size: 4,
                    etag: "r2-etag".into(),
                },
                sha256: digest,
            },
        };
        assert!(validate_result(&plan, &result).is_ok());

        if let StorageWorkOutcome::OciBlobComposed { sha256, .. } = &mut result.outcome {
            *sha256 = "c".repeat(64);
        }
        assert!(validate_result(&plan, &result).is_err());
        if let StorageWorkOutcome::OciBlobComposed { object, sha256 } = &mut result.outcome {
            *sha256 = "a".repeat(64);
            object.key = "another/blob".into();
        }
        assert!(validate_result(&plan, &result).is_err());
    }

    #[test]
    fn readiness_rejects_another_deployment_or_missing_operation() {
        let mut capabilities = StorageCapabilities {
            r2_gc_incarnation_v1: true,
            version: 1,
            deployment_id: "deployment-1".into(),
            binding_kind: "deployment_r2".into(),
            console_asset_version: Some(aos_hub_service::web::assets::asset_version().into()),
            operations: vec![
                "head".into(),
                "list_page".into(),
                "inspect_sha256".into(),
                "inspect_git_object".into(),
                "inspect_git_objects".into(),
                "filter_git_tree_entries_v1".into(),
                "inspect_metadata".into(),
                "inspect_metadata_objects".into(),
                "inspect_canonical_image_metadata".into(),
                "inspect_documentation".into(),
                "inspect_documentation_content".into(),
                "inspect_oci_range".into(),
                "hash_oci_range".into(),
                "copy_object".into(),
                "compose_oci_blob".into(),
                "stage_oci_manifest".into(),
                "delete_oci_staging".into(),
                "delete_if_matches".into(),
                "put_metadata".into(),
                "verify_prepared_git_index_v1".into(),
                "put_prepared_control_v1".into(),
                "put_probe".into(),
                "delete_probe".into(),
                "create_multipart".into(),
                "complete_multipart".into(),
                "abort_multipart".into(),
                "credential_probe".into(),
            ],
            max_result_bytes: MAX_RESULT_BYTES,
            max_verify_source_bytes: MAX_VERIFY_SOURCE_BYTES,
        };
        assert!(validate_capabilities("deployment-1", &capabilities).is_ok());
        assert!(validate_console_asset_version(&capabilities).is_ok());

        let mut another_bundle = capabilities.clone();
        another_bundle.console_asset_version = Some("another-bundle".into());
        assert!(validate_capabilities("deployment-1", &another_bundle).is_ok());
        assert!(validate_console_asset_version(&another_bundle).is_err());

        let mut storage_only = capabilities.clone();
        storage_only.console_asset_version = None;
        let encoded = serde_json::to_vec(&storage_only).unwrap();
        let decoded: StorageCapabilities = serde_json::from_slice(&encoded).unwrap();
        assert!(validate_capabilities("deployment-1", &decoded).is_ok());
        assert!(validate_console_asset_version(&decoded).is_err());

        assert!(validate_capabilities("deployment-2", &capabilities).is_err());
        let mut without_incarnation_guard = capabilities.clone();
        without_incarnation_guard.r2_gc_incarnation_v1 = false;
        assert!(validate_capabilities("deployment-1", &without_incarnation_guard).is_err());
        let mut older = capabilities.clone();
        older
            .operations
            .retain(|operation| operation != "inspect_metadata_objects");
        assert!(validate_capabilities("deployment-1", &older).is_err());
        let mut without_canonical_image_meta = capabilities.clone();
        without_canonical_image_meta
            .operations
            .retain(|operation| operation != "inspect_canonical_image_metadata");
        assert!(validate_capabilities("deployment-1", &without_canonical_image_meta).is_err());
        let mut without_manifest_staging = capabilities.clone();
        without_manifest_staging
            .operations
            .retain(|operation| operation != "stage_oci_manifest");
        assert!(validate_capabilities("deployment-1", &without_manifest_staging).is_err());
        let mut without_tree_projection = capabilities.clone();
        without_tree_projection
            .operations
            .retain(|operation| operation != "filter_git_tree_entries_v1");
        assert!(validate_capabilities("deployment-1", &without_tree_projection).is_err());
        capabilities.operations.pop();
        assert!(validate_capabilities("deployment-1", &capabilities).is_err());
    }

    #[test]
    fn documentation_result_is_bound_to_the_signed_artifact() {
        let artifact = aos_registry_format::manifest::NativeArtifactMeta {
            store_path: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-package-docs".into(),
            nar_hash: format!("sha256:{}", "b".repeat(64)),
            nar_size: 1024,
            document_sha256: format!("sha256:{}", "c".repeat(64)),
            document_size: 512,
            references: Vec::new(),
        };
        let plan = StorageWorkPlan {
            version: 1,
            plan_id: "a".repeat(32),
            operation_id: None,
            deployment_id: "deployment-1".into(),
            issued_at: 100,
            expires_at: 130,
            placement_id: 4,
            placement_resource_version: 2,
            binding_id: 3,
            binding_resource_version: 1,
            binding_kind: "deployment_r2".into(),
            binding_snapshot_revision: None,
            credential_references: Vec::new(),
            placement_prefix: "registry".into(),
            operation: StorageWorkOperation::InspectDocumentation {
                package_name: "example".into(),
                package_version: "1.0.0".into(),
                platform: "x86_64-linux".into(),
                artifact,
                cursor: 0,
            },
        };
        let mut result = StorageWorkResult {
            versioned_sources: Vec::new(),
            plan_id: plan.plan_id.clone(),
            placement_id: plan.placement_id,
            placement_resource_version: plan.placement_resource_version,
            binding_id: plan.binding_id,
            binding_resource_version: plan.binding_resource_version,
            source_bytes: 1536,
            outcome: StorageWorkOutcome::Documentation {
                page: aos_hub_db::storage_work::StorageDocumentationPage {
                    document_sha256: format!("sha256:{}", "c".repeat(64)),
                    search: Vec::new(),
                    total_rows: 0,
                    next_cursor: None,
                },
            },
        };
        assert!(validate_result(&plan, &result).is_ok());

        if let StorageWorkOutcome::Documentation { page } = &mut result.outcome {
            page.document_sha256 = format!("sha256:{}", "f".repeat(64));
        }
        assert!(validate_result(&plan, &result).is_err());

        if let StorageWorkOutcome::Documentation { page } = &mut result.outcome {
            page.document_sha256 = format!("sha256:{}", "c".repeat(64));
        }
        result.source_bytes = 1024 + MAX_METADATA_BYTES as u64 + 1;
        assert!(validate_result(&plan, &result).is_err());

        result.source_bytes = 1536;
        if let StorageWorkOutcome::Documentation { page } = &mut result.outcome {
            page.next_cursor = Some(1);
        }
        assert!(validate_result(&plan, &result).is_err());
    }

    #[test]
    fn rejects_result_for_another_placement_or_object() {
        let plan = StorageWorkPlan {
            version: 1,
            plan_id: "a".repeat(32),
            operation_id: None,
            deployment_id: "deployment-1".into(),
            issued_at: 100,
            expires_at: 130,
            placement_id: 4,
            placement_resource_version: 2,
            binding_id: 3,
            binding_resource_version: 1,
            binding_kind: "deployment_r2".into(),
            binding_snapshot_revision: None,
            credential_references: Vec::new(),
            placement_prefix: "registry/".into(),
            operation: StorageWorkOperation::Head {
                path: "HEAD".into(),
            },
        };
        let mut result = StorageWorkResult {
            versioned_sources: Vec::new(),
            plan_id: plan.plan_id.clone(),
            placement_id: plan.placement_id,
            placement_resource_version: plan.placement_resource_version,
            binding_id: plan.binding_id,
            binding_resource_version: plan.binding_resource_version,
            source_bytes: 0,
            outcome: StorageWorkOutcome::Head {
                guarded_source: None,
                guard_incarnation: None,
                object: StorageObjectIdentity {
                    provider_version: None,
                    key: "registry/HEAD".into(),
                    size: 5,
                    etag: "\"etag\"".into(),
                },
            },
        };
        assert!(validate_result(&plan, &result).is_ok());
        result.placement_resource_version += 1;
        assert!(validate_result(&plan, &result).is_err());
        result.placement_resource_version -= 1;
        if let StorageWorkOutcome::Head { object, .. } = &mut result.outcome {
            object.key = "another/HEAD".into();
        }
        assert!(validate_result(&plan, &result).is_err());
    }

    #[test]
    fn placement_copy_result_requires_the_frozen_source_and_destination() {
        let plan = StorageWorkPlan {
            version: 1,
            plan_id: "a".repeat(32),
            operation_id: None,
            deployment_id: "deployment-1".into(),
            issued_at: 100,
            expires_at: 130,
            placement_id: 4,
            placement_resource_version: 2,
            binding_id: 3,
            binding_resource_version: 1,
            binding_kind: "deployment_r2".into(),
            binding_snapshot_revision: None,
            credential_references: Vec::new(),
            placement_prefix: "registry/".into(),
            operation: StorageWorkOperation::CopyObject {
                source_binding_id: None,
                source_placement_id: 5,
                source_placement_resource_version: 2,
                source_prefix: "source/".into(),
                path: "web/blob".into(),
                expected_size: 8,
                expected_etag: "\"source-etag\"".into(),
            },
        };
        let mut result = StorageWorkResult {
            versioned_sources: Vec::new(),
            plan_id: plan.plan_id.clone(),
            placement_id: plan.placement_id,
            placement_resource_version: plan.placement_resource_version,
            binding_id: plan.binding_id,
            binding_resource_version: plan.binding_resource_version,
            source_bytes: 8,
            outcome: StorageWorkOutcome::ObjectCopied {
                source: StorageObjectIdentity {
                    provider_version: None,
                    key: "source/web/blob".into(),
                    size: 8,
                    etag: "\"source-etag\"".into(),
                },
                destination: StorageObjectIdentity {
                    provider_version: None,
                    key: "registry/web/blob".into(),
                    size: 8,
                    etag: "\"destination-etag\"".into(),
                },
            },
        };
        assert!(validate_result(&plan, &result).is_ok());

        if let StorageWorkOutcome::ObjectCopied { source, .. } = &mut result.outcome {
            source.etag = "\"another-source\"".into();
        }
        assert!(validate_result(&plan, &result).is_err());

        if let StorageWorkOutcome::ObjectCopied {
            source,
            destination,
        } = &mut result.outcome
        {
            source.etag = "\"source-etag\"".into();
            destination.key = "another/web/blob".into();
        }
        assert!(validate_result(&plan, &result).is_err());
    }

    #[test]
    fn git_projection_is_rehashed_and_scoped_to_one_source() {
        let content = b"selected git content";
        let oid = object::hash_object(object::ObjectKind::Blob, content).to_hex();
        let plan = StorageWorkPlan {
            version: 1,
            plan_id: "a".repeat(32),
            operation_id: None,
            deployment_id: "deployment-1".into(),
            issued_at: 100,
            expires_at: 130,
            placement_id: 4,
            placement_resource_version: 2,
            binding_id: 3,
            binding_resource_version: 1,
            binding_kind: "deployment_r2".into(),
            binding_snapshot_revision: None,
            credential_references: Vec::new(),
            placement_prefix: "registry/".into(),
            operation: StorageWorkOperation::InspectGitObject { oid: oid.clone() },
        };
        let mut result = StorageWorkResult {
            versioned_sources: Vec::new(),
            plan_id: plan.plan_id.clone(),
            placement_id: plan.placement_id,
            placement_resource_version: plan.placement_resource_version,
            binding_id: plan.binding_id,
            binding_resource_version: plan.binding_resource_version,
            source_bytes: 128,
            outcome: StorageWorkOutcome::GitObject {
                source: StorageObjectIdentity {
                    provider_version: None,
                    key: format!(
                        "registry/{}",
                        object::Oid::from_hex(&oid).unwrap().loose_path()
                    ),
                    size: 128,
                    etag: "\"strong-etag\"".into(),
                },
                oid,
                object_kind: "blob".into(),
                content_base64: base64::engine::general_purpose::STANDARD.encode(content),
            },
        };
        assert!(validate_result(&plan, &result).is_ok());
        if let StorageWorkOutcome::GitObject { content_base64, .. } = &mut result.outcome {
            *content_base64 = base64::engine::general_purpose::STANDARD.encode(b"wrong");
        }
        assert!(validate_result(&plan, &result).is_err());
    }

    #[test]
    fn git_batch_rejects_swapped_or_corrupt_projections() {
        let first: &[u8] = b"first";
        let second: &[u8] = b"second";
        let first_oid = object::hash_object(object::ObjectKind::Blob, first).to_hex();
        let second_oid = object::hash_object(object::ObjectKind::Blob, second).to_hex();
        let oids = if first_oid < second_oid {
            vec![(first_oid, first), (second_oid, second)]
        } else {
            vec![(second_oid, second), (first_oid, first)]
        };
        let plan = StorageWorkPlan {
            version: 1,
            plan_id: "a".repeat(32),
            operation_id: None,
            deployment_id: "deployment-1".into(),
            issued_at: 100,
            expires_at: 130,
            placement_id: 4,
            placement_resource_version: 2,
            binding_id: 3,
            binding_resource_version: 1,
            binding_kind: "deployment_r2".into(),
            binding_snapshot_revision: None,
            credential_references: Vec::new(),
            placement_prefix: "registry/".into(),
            operation: StorageWorkOperation::InspectGitObjects {
                oids: oids.iter().map(|(oid, _)| oid.clone()).collect(),
            },
        };
        let objects = oids
            .iter()
            .map(|(oid, bytes)| StorageGitObjectProjection {
                source: StorageObjectIdentity {
                    provider_version: None,
                    key: format!(
                        "registry/{}",
                        object::Oid::from_hex(oid).unwrap().loose_path()
                    ),
                    size: 100,
                    etag: "\"strong-etag\"".into(),
                },
                oid: oid.clone(),
                object_kind: "blob".into(),
                content_base64: base64::engine::general_purpose::STANDARD.encode(bytes),
            })
            .collect();
        let mut result = StorageWorkResult {
            versioned_sources: Vec::new(),
            plan_id: plan.plan_id.clone(),
            placement_id: plan.placement_id,
            placement_resource_version: plan.placement_resource_version,
            binding_id: plan.binding_id,
            binding_resource_version: plan.binding_resource_version,
            source_bytes: 200,
            outcome: StorageWorkOutcome::GitObjects { objects },
        };
        assert!(validate_result(&plan, &result).is_ok());
        if let StorageWorkOutcome::GitObjects { objects } = &mut result.outcome {
            objects.swap(0, 1);
        }
        assert!(validate_result(&plan, &result).is_err());
        if let StorageWorkOutcome::GitObjects { objects } = &mut result.outcome {
            objects.swap(0, 1);
            objects[1].content_base64 = base64::engine::general_purpose::STANDARD.encode(b"wrong");
        }
        assert!(validate_result(&plan, &result).is_err());
    }

    #[test]
    fn metadata_projection_requires_the_selected_object_and_exact_size() {
        let plan = StorageWorkPlan {
            version: 1,
            plan_id: "a".repeat(32),
            operation_id: None,
            deployment_id: "deployment-1".into(),
            issued_at: 100,
            expires_at: 130,
            placement_id: 4,
            placement_resource_version: 2,
            binding_id: 3,
            binding_resource_version: 1,
            binding_kind: "deployment_r2".into(),
            binding_snapshot_revision: None,
            credential_references: Vec::new(),
            placement_prefix: "registry/".into(),
            operation: StorageWorkOperation::InspectMetadata {
                path: "HEAD".into(),
            },
        };
        let mut result = StorageWorkResult {
            versioned_sources: Vec::new(),
            plan_id: plan.plan_id.clone(),
            placement_id: plan.placement_id,
            placement_resource_version: plan.placement_resource_version,
            binding_id: plan.binding_id,
            binding_resource_version: plan.binding_resource_version,
            source_bytes: 3,
            outcome: StorageWorkOutcome::Metadata {
                source: StorageObjectIdentity {
                    provider_version: None,
                    key: "registry/HEAD".into(),
                    size: 3,
                    etag: "\"strong-etag\"".into(),
                },
                content_base64: base64::engine::general_purpose::STANDARD.encode(b"abc"),
            },
        };
        assert!(validate_result(&plan, &result).is_ok());
        if let StorageWorkOutcome::Metadata { source, .. } = &mut result.outcome {
            source.key = "registry/other".into();
        }
        assert!(validate_result(&plan, &result).is_err());
        if let StorageWorkOutcome::Metadata { source, .. } = &mut result.outcome {
            source.key = "registry/HEAD".into();
            source.size = 4;
        }
        assert!(validate_result(&plan, &result).is_err());
    }

    #[test]
    fn oci_projection_requires_the_exact_range_and_source() {
        let path = format!("oci/blobs/sha256/{}", "a".repeat(64));
        let plan = StorageWorkPlan {
            version: 1,
            plan_id: "a".repeat(32),
            operation_id: None,
            deployment_id: "deployment-1".into(),
            issued_at: 100,
            expires_at: 130,
            placement_id: 4,
            placement_resource_version: 2,
            binding_id: 3,
            binding_resource_version: 1,
            binding_kind: "deployment_r2".into(),
            binding_snapshot_revision: None,
            credential_references: Vec::new(),
            placement_prefix: "registry/".into(),
            operation: StorageWorkOperation::InspectOciRange {
                path: path.clone(),
                start: 10,
                end: 12,
            },
        };
        let mut result = StorageWorkResult {
            versioned_sources: Vec::new(),
            plan_id: plan.plan_id.clone(),
            placement_id: plan.placement_id,
            placement_resource_version: plan.placement_resource_version,
            binding_id: plan.binding_id,
            binding_resource_version: plan.binding_resource_version,
            source_bytes: 3,
            outcome: StorageWorkOutcome::OciRange {
                guarded_source: None,
                source: StorageObjectIdentity {
                    provider_version: None,
                    key: format!("registry/{path}"),
                    size: 100,
                    etag: "\"strong-etag\"".into(),
                },
                start: 10,
                end: 12,
                content_base64: base64::engine::general_purpose::STANDARD.encode(b"abc"),
            },
        };
        assert!(validate_result(&plan, &result).is_ok());
        if let StorageWorkOutcome::OciRange { end, .. } = &mut result.outcome {
            *end = 13;
        }
        assert!(validate_result(&plan, &result).is_err());
    }

    #[test]
    fn oci_inventory_hash_result_requires_the_frozen_range_and_etag() {
        let path = format!("oci/blobs/sha256/{}", "a".repeat(64));
        let mut next_state = aos_hub_db::db::OciSha256State::initial();
        next_state.update(b"abc").unwrap();
        let plan = StorageWorkPlan {
            version: 1,
            plan_id: "a".repeat(32),
            operation_id: None,
            deployment_id: "deployment-1".into(),
            issued_at: 100,
            expires_at: 130,
            placement_id: 4,
            placement_resource_version: 2,
            binding_id: 3,
            binding_resource_version: 1,
            binding_kind: "deployment_r2".into(),
            binding_snapshot_revision: None,
            credential_references: Vec::new(),
            placement_prefix: "registry/".into(),
            operation: StorageWorkOperation::HashOciRange {
                guarded_source: None,
                expected_provider_version: Some("upload-v1".into()),
                path: path.clone(),
                start: 0,
                end: 2,
                total: 3,
                strong_etag: "\"strong-etag\"".into(),
                sha256_state: aos_hub_db::db::OciSha256State::initial(),
            },
        };
        let mut result = StorageWorkResult {
            versioned_sources: Vec::new(),
            plan_id: plan.plan_id.clone(),
            placement_id: plan.placement_id,
            placement_resource_version: plan.placement_resource_version,
            binding_id: plan.binding_id,
            binding_resource_version: plan.binding_resource_version,
            source_bytes: 3,
            outcome: StorageWorkOutcome::OciRangeHashed {
                guarded_source: None,
                source: StorageObjectIdentity {
                    provider_version: Some("upload-v1".into()),
                    key: format!("registry/{path}"),
                    size: 3,
                    etag: "\"strong-etag\"".into(),
                },
                start: 0,
                end: 2,
                sha256_state: next_state,
            },
        };
        assert!(validate_result(&plan, &result).is_ok());
        if let StorageWorkOutcome::OciRangeHashed { source, .. } = &mut result.outcome {
            source.provider_version = Some("upload-v2".into());
        }
        assert!(validate_result(&plan, &result).is_err());
        if let StorageWorkOutcome::OciRangeHashed { source, .. } = &mut result.outcome {
            source.provider_version = Some("upload-v1".into());
        }
        if let StorageWorkOutcome::OciRangeHashed { source, .. } = &mut result.outcome {
            source.etag = "\"another-etag\"".into();
        }
        assert!(validate_result(&plan, &result).is_err());
    }

    #[test]
    fn storage_work_client_config_and_operation_classification() {
        let defaults = StorageWorkClientConfig::from_lookup(|_| None).unwrap();
        assert_eq!(defaults.interactive_concurrency, 16);
        assert_eq!(defaults.background_concurrency, 4);
        assert_eq!(defaults.request_timeout, Duration::from_secs(60));
        assert_eq!(defaults.long_request_timeout, Duration::from_secs(600));

        let custom = StorageWorkClientConfig::from_lookup(|name| match name {
            "HUB_STORAGE_WORK_TIMEOUT_SECS" => Some("90".into()),
            "HUB_STORAGE_WORK_LONG_TIMEOUT_SECS" => Some("900".into()),
            "HUB_STORAGE_WORK_INTERACTIVE_CONCURRENCY" => Some("32".into()),
            "HUB_STORAGE_WORK_BACKGROUND_CONCURRENCY" => Some("6".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(custom.interactive_concurrency, 32);
        assert_eq!(custom.background_concurrency, 6);
        assert_eq!(custom.request_timeout, Duration::from_secs(90));
        assert_eq!(custom.long_request_timeout, Duration::from_secs(900));

        assert!(
            StorageWorkClientConfig::from_lookup(|name| {
                (name == "HUB_STORAGE_WORK_TIMEOUT_SECS").then(|| "1".into())
            })
            .is_err()
        );

        // Interactive head/small-hash stay on the interactive pool while
        // background listing/GC/large-compose stay on the background pool.
        assert!(!is_background_storage_operation(
            &StorageWorkOperation::Head {
                path: "nar/a.nar".into(),
            }
        ));
        assert!(!is_background_storage_operation(
            &StorageWorkOperation::InspectSha256 {
                path: "nar/a.nar".into(),
                expected_sha256: None,
                max_source_bytes: 1024,
            }
        ));
        assert!(is_background_storage_operation(
            &StorageWorkOperation::InspectSha256 {
                path: "nar/huge.nar".into(),
                expected_sha256: None,
                max_source_bytes: 32 * 1024 * 1024,
            }
        ));
        assert!(is_background_storage_operation(
            &StorageWorkOperation::ListPage {
                prefix: "nar/".into(),
                cursor: None,
                limit: 100,
            }
        ));
    }

    #[test]
    fn storage_work_client_separates_interactive_and_background_semaphores() {
        let client = RemoteStorageWorkClient::new_with_config(
            "https://worker.example.test",
            "deploy-1".into(),
            &[7_u8; 32],
            StorageWorkClientConfig {
                interactive_concurrency: 8,
                background_concurrency: 2,
                request_timeout: Duration::from_secs(60),
                long_request_timeout: Duration::from_secs(600),
            },
        )
        .unwrap()
        .with_previous_key(&[8_u8; 32])
        .unwrap();

        assert_eq!(client.interactive_in_flight.available_permits(), 8);
        assert_eq!(client.in_flight.available_permits(), 2);

        // Exhausting the background semaphore must not block interactive ops.
        let _bg1 = client.in_flight.try_acquire().unwrap();
        let _bg2 = client.in_flight.try_acquire().unwrap();
        assert!(client.in_flight.try_acquire().is_err());
        assert!(client.interactive_in_flight.try_acquire().is_ok());
    }

    #[test]
    fn replays_rolling_deploy_formal_conformance_vectors() {
        let runfiles_dir = std::path::PathBuf::from("formal/hub/vectors");
        let root = if runfiles_dir.is_dir() {
            runfiles_dir
        } else {
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../formal/hub/vectors")
        };
        let path = root.join("rolling-deploy.json");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
        let vectors: Vec<serde_json::Value> = serde_json::from_str(&text)
            .unwrap_or_else(|err| panic!("failed to parse {}: {err}", path.display()));
        assert_eq!(vectors.len(), 6, "expected 6 rolling-deploy vectors");

        let required_ops: Vec<String> = [
            "head",
            "list_page",
            "inspect_sha256",
            "inspect_git_object",
            "inspect_git_objects",
            "filter_git_tree_entries_v1",
            "inspect_metadata",
            "inspect_metadata_objects",
            "inspect_canonical_image_metadata",
            "inspect_documentation",
            "inspect_documentation_content",
            "inspect_oci_range",
            "hash_oci_range",
            "copy_object",
            "compose_oci_blob",
            "stage_oci_manifest",
            "delete_oci_staging",
            "delete_if_matches",
            "put_metadata",
            "verify_prepared_git_index_v1",
            "put_prepared_control_v1",
            "put_probe",
            "delete_probe",
            "create_multipart",
            "complete_multipart",
            "abort_multipart",
            "credential_probe",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();

        for case in &vectors {
            let name = case["name"].as_str().unwrap();
            let input = &case["input"];
            let expected = &case["expected"];

            let native_asset: &'static str = match input["nativeAsset"].as_u64().unwrap() {
                10 => "v10",
                11 => "v11",
                other => panic!("unexpected nativeAsset {other}"),
            };
            let worker_asset = input["workerAsset"].as_u64().map(|n| format!("v{n}"));
            let deployment_matches = input["deploymentMatches"].as_bool().unwrap();
            let protocol_matches = input["storageProtocolMatches"].as_bool().unwrap();

            let caps = StorageCapabilities {
                version: if protocol_matches { 1 } else { 99 },
                deployment_id: if deployment_matches {
                    "deploy-1".to_string()
                } else {
                    "deploy-other".to_string()
                },
                binding_kind: "deployment_r2".to_string(),
                console_asset_version: worker_asset,
                r2_gc_incarnation_v1: true,
                operations: required_ops.clone(),
                max_result_bytes: MAX_RESULT_BYTES,
                max_verify_source_bytes: MAX_VERIFY_SOURCE_BYTES,
            };

            let (actual_outcome, storage_work_allowed) =
                match evaluate_console_readiness("deploy-1", native_asset, &caps) {
                    Ok(ConsoleReadiness::Ready) => ("ready", true),
                    Ok(ConsoleReadiness::AssetVersionSkew { .. }) => ("assetVersionSkew", true),
                    Err(_) => ("storageMismatch", false),
                };

            assert_eq!(
                actual_outcome,
                expected["outcome"].as_str().unwrap(),
                "rolling-deploy/{name}: outcome mismatch"
            );
            assert_eq!(
                storage_work_allowed,
                expected["storageWorkAllowed"].as_bool().unwrap(),
                "rolling-deploy/{name}: storageWorkAllowed mismatch"
            );
        }
    }

    #[tokio::test]
    async fn documentation_batch_falls_back_to_single_op_and_caches_read_fence() {
        use aos_hub_db::db::{NewSurfacePlacementSpec, SurfaceTarget};
        use axum::body::Bytes;
        use axum::http::{HeaderMap, StatusCode};
        use std::sync::atomic::AtomicUsize;

        let (counted_db, read_queries) =
            aos_hub_db::db::fixtures::count_queries(Database::open_in_memory().await.unwrap());
        let counted_db = Arc::new(counted_db);
        let registry_id = counted_db
            .register_registry("doc-fallback-counted", &[], false)
            .await
            .unwrap();
        let binding = counted_db
            .ensure_instance_default_binding("deployment_r2", None, Some("fallback-bucket"))
            .await
            .unwrap();
        let placement = counted_db
            .create_surface_placement(&NewSurfacePlacementSpec {
                surface: SurfaceTarget::Registry(registry_id),
                name: "primary".into(),
                binding_id: binding.id,
                prefix: "reg".into(),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: true,
                read_order: 0,
                requires_conditional_writes: false,
            })
            .await
            .unwrap();
        let placement = counted_db
            .observe_surface_placement(
                placement.id,
                "ready",
                "complete",
                placement.resource_version,
            )
            .await
            .unwrap();

        let key_bytes = b"fallback-test-key-with-thirty-two-bytes!";
        let batch_attempts = Arc::new(AtomicUsize::new(0));
        let single_attempts = Arc::new(AtomicUsize::new(0));
        let server_batch = Arc::clone(&batch_attempts);
        let server_single = Arc::clone(&single_attempts);
        let app = axum::Router::new().route(
            "/",
            axum::routing::post(move |headers: HeaderMap, body: Bytes| {
                let batch_attempts = Arc::clone(&server_batch);
                let single_attempts = Arc::clone(&server_single);
                async move {
                    let key = StorageWorkKey::new(key_bytes).unwrap();
                    let plan = key
                        .verify_plan(
                            headers
                                .get(STORAGE_WORK_SIGNATURE_HEADER)
                                .unwrap()
                                .to_str()
                                .unwrap(),
                            &body,
                            "deploy-fallback",
                            aos_hub_model::clock::now_unix_secs(),
                        )
                        .unwrap();
                    match &plan.operation {
                        StorageWorkOperation::InspectDocumentationObjects { .. } => {
                            batch_attempts.fetch_add(1, AtomicOrdering::SeqCst);
                            (StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({})))
                        }
                        StorageWorkOperation::InspectDocumentation { artifact, .. } => {
                            single_attempts.fetch_add(1, AtomicOrdering::SeqCst);
                            let result = StorageWorkResult {
                                versioned_sources: Vec::new(),
                                plan_id: plan.plan_id,
                                placement_id: plan.placement_id,
                                placement_resource_version: plan.placement_resource_version,
                                binding_id: plan.binding_id,
                                binding_resource_version: plan.binding_resource_version,
                                source_bytes: artifact.nar_size,
                                outcome: StorageWorkOutcome::Documentation {
                                    page: aos_hub_db::storage_work::StorageDocumentationPage {
                                        document_sha256: artifact.document_sha256.clone(),
                                        search: Vec::new(),
                                        total_rows: 0,
                                        next_cursor: None,
                                    },
                                },
                            };
                            (
                                StatusCode::OK,
                                axum::Json(serde_json::to_value(result).unwrap()),
                            )
                        }
                        StorageWorkOperation::Head { path } => {
                            let object_key = plan.object_key(path).unwrap();
                            let result = StorageWorkResult {
                                versioned_sources: Vec::new(),
                                plan_id: plan.plan_id,
                                placement_id: plan.placement_id,
                                placement_resource_version: plan.placement_resource_version,
                                binding_id: plan.binding_id,
                                binding_resource_version: plan.binding_resource_version,
                                source_bytes: 0,
                                outcome: StorageWorkOutcome::Head {
                                    object: aos_hub_db::storage_work::StorageObjectIdentity {
                                        key: object_key,
                                        size: 16,
                                        etag: "\"etag-1\"".into(),
                                        provider_version: None,
                                    },
                                    guarded_source: None,
                                    guard_incarnation: None,
                                },
                            };
                            (
                                StatusCode::OK,
                                axum::Json(serde_json::to_value(result).unwrap()),
                            )
                        }
                        other => panic!("unexpected op {}", other.kind()),
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let mut work = RemoteStorageWorkClient::new(
            "https://worker.example",
            "deploy-fallback".into(),
            key_bytes,
        )
        .unwrap()
        .with_controlled_http(reqwest::Client::builder().no_proxy().build().unwrap());
        work.endpoint = format!("http://{address}/");
        let work = Arc::new(work);
        let provider = HybridSurfaceProvider::new(Arc::clone(&counted_db), Arc::clone(&work));

        read_queries.store(0, AtomicOrdering::SeqCst);
        let fetch = provider.placement_fetcher(&placement).await.unwrap();
        let queries_after_open = read_queries.load(AtomicOrdering::SeqCst);

        let artifacts: Vec<_> = (0..4)
            .map(|idx| {
                let c = char::from(b'1' + idx as u8).to_string();
                aos_registry_format::manifest::NativeArtifactMeta {
                    store_path: format!("/nix/store/{}-doc", c.repeat(32)),
                    nar_hash: format!("sha256:{}", "a".repeat(64)),
                    nar_size: 256,
                    document_sha256: format!("sha256:{}", c.repeat(64)),
                    document_size: 128,
                    references: Vec::new(),
                }
            })
            .collect();
        let requests: Vec<_> = artifacts
            .iter()
            .enumerate()
            .map(|(idx, artifact)| DocumentationInspectionRequest {
                package_name: if idx % 2 == 0 { "pkg-a" } else { "pkg-b" },
                package_version: "1.0.0",
                platform: "x86_64-linux",
                artifact,
            })
            .collect();

        let results = fetch
            .inspect_package_documentation_batch(&requests)
            .await
            .unwrap();
        assert_eq!(results.len(), 4);
        assert_eq!(batch_attempts.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(single_attempts.load(AtomicOrdering::SeqCst), 4);
        assert!(
            !work
                .supports_documentation_batch
                .load(AtomicOrdering::Relaxed)
        );

        // First post-execution read verifies SQL live (2 queries: placement + binding);
        // the remaining 3 calls in the burst reuse the verified fence.
        let queries_after_first_burst = read_queries.load(AtomicOrdering::SeqCst);
        assert_eq!(
            queries_after_first_burst,
            queries_after_open + 2,
            "first post-execution inspection must verify SQL live, then reuse within TTL"
        );

        // Second call uses fallback directly without probing the batch route again
        // and reuses the still-valid fence (0 additional SQL queries).
        let results2 = fetch
            .inspect_package_documentation_batch(&requests)
            .await
            .unwrap();
        assert_eq!(results2.len(), 4);
        assert_eq!(batch_attempts.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(single_attempts.load(AtomicOrdering::SeqCst), 8);
        assert_eq!(
            read_queries.load(AtomicOrdering::SeqCst),
            queries_after_first_burst,
            "second content-verified read burst within TTL should reuse the verified fence"
        );

        // Evidence-producing `Head` must bypass and clear the cache, checking SQL live.
        let head = fetch.delivery_head("info/refs").await.unwrap();
        assert!(head.is_some());
        let queries_after_head = read_queries.load(AtomicOrdering::SeqCst);
        assert_eq!(
            queries_after_head,
            queries_after_first_burst + 2,
            "evidence-producing Head must verify SQL live and invalidate cached fence"
        );

        // A placement mutation after cache invalidation / TTL expiry fails closed.
        counted_db
            .update_surface_placement(
                placement.id,
                &aos_hub_db::db::UpdateSurfacePlacementSpec {
                    expected_version: placement.resource_version,
                    desired_state: "active".into(),
                    desired_read_enabled: true,
                    read_order: 1,
                },
            )
            .await
            .unwrap();
        let err = fetch
            .inspect_package_documentation_batch(&requests[..1])
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("storage placement or binding changed"),
            "unexpected error after placement mutation: {err:#}"
        );

        server.abort();
    }

    #[tokio::test]
    async fn read_fence_cache_rechecks_live_after_ttl_expiry() {
        use aos_hub_db::db::{NewSurfacePlacementSpec, SurfaceTarget};

        let (counted_db, read_queries) =
            aos_hub_db::db::fixtures::count_queries(Database::open_in_memory().await.unwrap());
        let db = Arc::new(counted_db);
        let registry_id = db.register_registry("fence-ttl", &[], false).await.unwrap();
        let binding = db
            .ensure_instance_default_binding("deployment_r2", None, Some("ttl-bucket"))
            .await
            .unwrap();
        let placement = db
            .create_surface_placement(&NewSurfacePlacementSpec {
                surface: SurfaceTarget::Registry(registry_id),
                name: "primary".into(),
                binding_id: binding.id,
                prefix: "reg".into(),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: true,
                read_order: 0,
                requires_conditional_writes: false,
            })
            .await
            .unwrap();
        let work = Arc::new(
            RemoteStorageWorkClient::new(
                "https://worker.example",
                "deploy-ttl".into(),
                b"ttl-test-key-with-thirty-two-bytes-123",
            )
            .unwrap(),
        );
        let fetch = HybridSurfaceFetch {
            db: Arc::clone(&db),
            placement: placement.clone(),
            binding: binding.clone(),
            work: Arc::clone(&work),
            read_fence_cache: Mutex::new(None),
        };
        let plan = work
            .plan_for_placement(
                &placement,
                &binding,
                StorageWorkOperation::InspectMetadata {
                    path: "info/refs".into(),
                },
                aos_hub_model::clock::now_unix_secs(),
            )
            .unwrap();

        read_queries.store(0, AtomicOrdering::SeqCst);
        fetch
            .verify_post_execution_fence(&plan, true)
            .await
            .unwrap();
        assert_eq!(read_queries.load(AtomicOrdering::SeqCst), 2);

        // Within TTL: 0 additional queries.
        fetch
            .verify_post_execution_fence(&plan, true)
            .await
            .unwrap();
        assert_eq!(read_queries.load(AtomicOrdering::SeqCst), 2);

        // Age the cached entry beyond `READ_FENCE_CACHE_TTL` and mutate placement.
        {
            let mut guard = fetch.read_fence_cache.lock().await;
            let entry = guard.as_mut().unwrap();
            entry.verified_at = Instant::now() - READ_FENCE_CACHE_TTL - Duration::from_secs(1);
        }
        db.update_surface_placement(
            placement.id,
            &aos_hub_db::db::UpdateSurfacePlacementSpec {
                expected_version: placement.resource_version,
                desired_state: "active".into(),
                desired_read_enabled: true,
                read_order: 1,
            },
        )
        .await
        .unwrap();
        let err = fetch
            .verify_post_execution_fence(&plan, true)
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("storage placement or binding changed"),
            "expired fence must recheck SQL live and reject mutated placement: {err:#}"
        );
    }

    #[tokio::test]
    async fn inspect_git_objects_uses_32_batch_and_falls_back_to_legacy_8_on_http_400_and_401() {
        for reject_status in [
            axum::http::StatusCode::BAD_REQUEST,
            axum::http::StatusCode::UNAUTHORIZED,
        ] {
            let db = Arc::new(Database::open_in_memory().await.unwrap());
            let registry = db
                .register_registry("git-batch-fallback", &[], false)
                .await
                .unwrap();
            let binding = db
                .ensure_instance_default_binding("deployment_r2", None, Some("fallback-bucket"))
                .await
                .unwrap();
            let placement = db
                .create_surface_placement(&aos_hub_db::db::NewSurfacePlacementSpec {
                    surface: aos_hub_db::db::SurfaceTarget::Registry(registry),
                    name: "primary".into(),
                    binding_id: binding.id,
                    prefix: "reg".into(),
                    kind: "complete".into(),
                    desired_state: "active".into(),
                    hash_range: None,
                    desired_read_enabled: true,
                    read_order: 0,
                    requires_conditional_writes: false,
                })
                .await
                .unwrap();
            let placement = db
                .observe_surface_placement(
                    placement.id,
                    "ready",
                    "complete",
                    placement.resource_version,
                )
                .await
                .unwrap();

            let key_bytes = b"git-batch-fallback-test-key-32bytes!";
            let mut blobs = BTreeMap::new();
            let mut oids = Vec::new();
            for idx in 0..20 {
                let content = format!("blob payload {idx}").into_bytes();
                let oid = object::hash_object(object::ObjectKind::Blob, &content);
                blobs.insert(oid.to_hex(), content);
                oids.push(oid);
            }
            oids.sort_unstable();

            let blobs = Arc::new(blobs);
            let rejected_large_batches = Arc::new(AtomicUsize::new(0));
            let max_accepted_batch = Arc::new(AtomicUsize::new(0));
            let always_reject_401 = Arc::new(AtomicBool::new(false));
            let blobs_srv = Arc::clone(&blobs);
            let rejected_srv = Arc::clone(&rejected_large_batches);
            let accepted_srv = Arc::clone(&max_accepted_batch);
            let always_401_srv = Arc::clone(&always_reject_401);
            let app = axum::Router::new().route(
                "/",
                axum::routing::post(move |body: axum::body::Bytes| {
                    let blobs = Arc::clone(&blobs_srv);
                    let rejected = Arc::clone(&rejected_srv);
                    let accepted = Arc::clone(&accepted_srv);
                    let always_401 = Arc::clone(&always_401_srv);
                    async move {
                        if always_401.load(AtomicOrdering::SeqCst) {
                            return (axum::http::StatusCode::UNAUTHORIZED, Vec::new());
                        }
                        let plan: StorageWorkPlan = serde_json::from_slice(&body).unwrap();
                        let StorageWorkOperation::InspectGitObjects { oids } = &plan.operation
                        else {
                            return (axum::http::StatusCode::BAD_REQUEST, Vec::new());
                        };
                        if oids.len() > LEGACY_MAX_GIT_INSPECTION_BATCH {
                            rejected.fetch_add(1, AtomicOrdering::SeqCst);
                            return (reject_status, Vec::new());
                        }
                        accepted.fetch_max(oids.len(), AtomicOrdering::SeqCst);
                        let mut objects = Vec::with_capacity(oids.len());
                        let mut source_bytes = 0_u64;
                        for oid_hex in oids {
                            let content = blobs.get(oid_hex).unwrap();
                            let oid_val = object::Oid::from_hex(oid_hex).unwrap();
                            let loose =
                                object::encode_loose(object::ObjectKind::Blob, content).unwrap();
                            let key = plan.object_key(&oid_val.loose_path()).unwrap();
                            source_bytes += loose.len() as u64;
                            objects.push(StorageGitObjectProjection {
                                source: aos_hub_db::storage_work::StorageObjectIdentity {
                                    key,
                                    size: loose.len() as u64,
                                    etag: "\"etag\"".into(),
                                    provider_version: None,
                                },
                                oid: oid_hex.clone(),
                                object_kind: "blob".into(),
                                content_base64: base64::engine::general_purpose::STANDARD
                                    .encode(content),
                            });
                        }
                        let result = StorageWorkResult {
                            plan_id: plan.plan_id,
                            placement_id: plan.placement_id,
                            placement_resource_version: plan.placement_resource_version,
                            binding_id: plan.binding_id,
                            binding_resource_version: plan.binding_resource_version,
                            source_bytes,
                            versioned_sources: Vec::new(),
                            outcome: StorageWorkOutcome::GitObjects { objects },
                        };
                        (
                            axum::http::StatusCode::OK,
                            serde_json::to_vec(&result).unwrap(),
                        )
                    }
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });

            let mut work = RemoteStorageWorkClient::new(
                "https://worker.example",
                "fallback-deploy".into(),
                key_bytes,
            )
            .unwrap();
            work.endpoint = format!("http://{addr}/");
            let work = Arc::new(
                work.with_controlled_http(reqwest::Client::builder().no_proxy().build().unwrap()),
            );
            let provider = HybridSurfaceProvider::new(Arc::clone(&db), Arc::clone(&work));
            let fetch = provider.placement_fetcher(&placement).await.unwrap();

            assert_eq!(
                work.max_git_inspection_batch.load(AtomicOrdering::Relaxed),
                MAX_GIT_INSPECTION_BATCH
            );

            let first = fetch.inspect_git_objects(&oids).await.unwrap();
            assert_eq!(first.len(), 20);
            for (oid, entry) in oids.iter().zip(&first) {
                let (kind, bytes) = entry.as_ref().unwrap();
                assert_eq!(*kind, object::ObjectKind::Blob);
                assert_eq!(bytes, blobs.get(&oid.to_hex()).unwrap());
            }
            assert_eq!(rejected_large_batches.load(AtomicOrdering::SeqCst), 1);
            assert_eq!(
                max_accepted_batch.load(AtomicOrdering::SeqCst),
                LEGACY_MAX_GIT_INSPECTION_BATCH
            );
            assert_eq!(
                work.max_git_inspection_batch.load(AtomicOrdering::Relaxed),
                LEGACY_MAX_GIT_INSPECTION_BATCH
            );

            // Second call uses the legacy 8-OID batch cap immediately without another rejection.
            let second = fetch.inspect_git_objects(&oids).await.unwrap();
            assert_eq!(second.len(), 20);
            assert_eq!(rejected_large_batches.load(AtomicOrdering::SeqCst), 1);

            // Persistent HTTP 401 on <=8-OID batches must fail closed.
            always_reject_401.store(true, AtomicOrdering::SeqCst);
            let err = fetch.inspect_git_objects(&oids[..4]).await.unwrap_err();
            assert!(
                format!("{err:#}").contains("HTTP 401"),
                "persistent 401 on <=8 batch must fail closed, got: {err:#}"
            );

            server.abort();
        }
    }
}
