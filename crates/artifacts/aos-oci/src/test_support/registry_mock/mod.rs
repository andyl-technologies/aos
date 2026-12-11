//! Loopback OCI Distribution v2 mock registry for integration tests.
//!
//! Provides an in-process Axum HTTP server implementing the Distribution v2
//! token challenge, manifest, blob, cross-repository mount, and chunked upload
//! endpoints along with deterministic fault-injection knobs and an optional
//! pre-authentication hook for Hub control-plane routes.

mod handlers;

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use aos_oci::{RegistryClient, RegistryReference};
use aos_oci_types::{MediaType, Sha256Digest};
use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Response};
use axum::routing::any;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

pub use self::handlers::{
    record_redirect_sink, redirect_every_request, redirect_upload_chunk, stall_forever,
};

/// Optional callback invoked before Distribution authentication for custom routes.
pub type PreAuthHandler =
    Arc<dyn Fn(&str, &HeaderMap, Bytes) -> Option<Response<Body>> + Send + Sync>;

/// Initial image objects used to seed a [`TestRegistry`].
pub struct SeedImage<'a> {
    /// Canonical OCI image index bytes stored under `latest` and its digest.
    pub index: &'a [u8],
    /// OCI image manifest bytes stored under `manifest_digest`.
    pub manifest: &'a [u8],
    /// Digest key under which `manifest` is served.
    pub manifest_digest: Sha256Digest,
    /// Content-addressed blobs served from `/v2/<repository>/blobs/<digest>`.
    pub blobs: &'a BTreeMap<Sha256Digest, Vec<u8>>,
}

/// Configuration for spawning a [`TestRegistry`].
pub struct MockRegistryConfig<'a> {
    /// Repository path served under `/v2/<repository>/...`.
    pub repository: &'a str,
    /// Optional initial image layout seeded into blobs and manifests.
    pub seed: Option<SeedImage<'a>>,
    /// Bearer seed credentials accepted by `/token` in addition to anonymous requests.
    pub allowed_seed_credentials: Vec<String>,
    /// Bearer token minted by `/token` and required on authenticated `/v2/` requests.
    pub exchanged_token: String,
    /// Truncates the first blob `GET` response to test range resumption.
    pub interrupt_blob_once: bool,
    /// Fails the first upload `PATCH` request with HTTP 500 to test upload resumption.
    pub fail_patch_once: bool,
    /// Fails `/token` requests with HTTP 500.
    pub fail_token: bool,
    /// Optional pre-authentication hook for non-Distribution routes (such as Hub RPCs).
    pub pre_auth_handler: Option<PreAuthHandler>,
}

impl Default for MockRegistryConfig<'_> {
    fn default() -> Self {
        Self {
            repository: "aos",
            seed: None,
            allowed_seed_credentials: vec![
                "hub-seed-secret".to_string(),
                "credential-that-must-not-appear".to_string(),
            ],
            exchanged_token: "registry-token".to_string(),
            interrupt_blob_once: false,
            fail_patch_once: false,
            fail_token: false,
            pre_auth_handler: None,
        }
    }
}

/// An ephemeral loopback HTTP server whose background task is aborted on drop.
pub struct SpawnedServer {
    /// Bound `127.0.0.1` socket address of the server.
    pub address: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl SpawnedServer {
    /// Spawns `router` on an ephemeral `127.0.0.1` port.
    ///
    /// # Panics
    ///
    /// Panics if binding the loopback TCP listener fails.
    pub async fn spawn(router: Router) -> Self {
        let listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(listener) => listener,
            Err(err) => panic!("test server listener bind failed: {err}"),
        };
        let address = match listener.local_addr() {
            Ok(address) => address,
            Err(err) => panic!("test server local address failed: {err}"),
        };
        let task = tokio::spawn(async move {
            if let Err(err) = axum::serve(listener, router).await {
                panic!("test HTTP server failed: {err}");
            }
        });
        Self { address, task }
    }

    /// Returns the `http://<addr>/` origin string for this server.
    pub fn origin(&self) -> String {
        format!("http://{}/", self.address)
    }

    /// Parses `<addr>/<path_and_ref>` as a [`RegistryReference`].
    ///
    /// # Panics
    ///
    /// Panics if `<addr>/<path_and_ref>` is not a valid [`RegistryReference`].
    pub fn reference(&self, path_and_ref: &str) -> RegistryReference {
        match RegistryReference::parse(&format!("{}/{path_and_ref}", self.address)) {
            Ok(reference) => reference,
            Err(err) => panic!("invalid test server registry reference: {err}"),
        }
    }
}

impl Drop for SpawnedServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Spawns a sink server that counts every received request.
pub async fn spawn_redirect_sink() -> (SpawnedServer, Arc<AtomicU64>) {
    let requests = Arc::new(AtomicU64::new(0));
    let router = Router::new()
        .fallback(any(record_redirect_sink))
        .with_state(requests.clone());
    (SpawnedServer::spawn(router).await, requests)
}

/// Shared mutable state and fault-injection knobs backing [`TestRegistry`].
pub struct RegistryState {
    /// Base `http://<addr>/` origin URL advertised in `WWW-Authenticate` challenges.
    pub base: String,
    /// Repository path served under `/v2/<repository>/...`.
    pub repository: String,
    /// Allowed seed bearer tokens (without the `Bearer ` prefix) for `/token`.
    pub allowed_seed_credentials: Vec<String>,
    /// Bearer token minted by `/token` and accepted on `/v2/` routes.
    pub exchanged_token: String,
    /// Optional pre-authentication hook for custom routes.
    pub pre_auth_handler: Option<PreAuthHandler>,
    /// Stored blobs keyed by `sha256:<hex>` digest.
    pub blobs: Mutex<BTreeMap<String, Vec<u8>>>,
    /// Stored manifests keyed by tag or digest, storing `(media_type, bytes)`.
    pub manifests: Mutex<BTreeMap<String, (String, Vec<u8>)>>,
    /// Source repository blobs available for cross-repository mounts, keyed by `(repo, digest)`.
    pub mount_sources: Mutex<BTreeMap<(String, String), Vec<u8>>>,
    /// Active chunked upload buffers keyed by upload session identifier.
    pub uploads: Mutex<BTreeMap<String, Vec<u8>>>,
    /// Ordered log of handled request and protocol events.
    pub events: Mutex<Vec<String>>,
    /// Monotonic upload session counter.
    pub next_upload: AtomicU64,
    /// Truncates the next blob `GET` response to half length.
    pub interrupt_blob_once: AtomicBool,
    /// Stalls the next blob `GET` body stream indefinitely.
    pub stall_blob_once: AtomicBool,
    /// Fails the next upload `PATCH` with HTTP 500 after appending the chunk.
    pub fail_patch_once: AtomicBool,
    /// Artificial delay in milliseconds applied to each upload `PATCH`.
    pub patch_delay_millis: AtomicU64,
    /// Count of currently active delayed upload `PATCH` requests.
    pub active_delayed_patches: AtomicU64,
    /// High-water mark of concurrent delayed upload `PATCH` requests.
    pub peak_delayed_patches: AtomicU64,
    /// Remaining upload `DELETE` requests that return HTTP 503.
    pub cancel_failures_remaining: AtomicU64,
    /// Stalls the next upload `DELETE` response after removing the session.
    pub delay_cancel_response_once: AtomicBool,
    /// Notified once a delayed upload `DELETE` enters its stall window.
    pub cancel_response_stalled: Notify,
    /// Stalls the next upload `PATCH` indefinitely before mutating state.
    pub stall_patch_once: AtomicBool,
    /// Returns an out-of-bounds `Range` acknowledgement on the next upload `PATCH`.
    pub invalid_ack_once: AtomicBool,
    /// Delays the next `PUT` to the `latest` tag manifest.
    pub delay_tag_once: AtomicBool,
    /// Notified once a delayed `latest` tag `PUT` starts.
    pub tag_started: Notify,
    /// Causes `/token` to return HTTP 500.
    pub fail_token: AtomicBool,
    /// Rejects anonymous `/token` requests with HTTP 401.
    pub require_seed: AtomicBool,
    /// Issues an insufficient-scope token for anonymous `/token` requests.
    pub anonymous_token_denied: AtomicBool,
    /// Permits `/v2/` requests without a bearer token.
    pub anonymous: AtomicBool,
    /// Forces a single HTTP 401 challenge even when the client presents a valid token.
    pub reject_registry_token_once: AtomicBool,
    /// Total number of `/token` requests handled.
    pub token_requests: AtomicU64,
    /// Sorted `scope` query parameters observed on each `/token` request.
    pub token_scopes: Mutex<Vec<Vec<String>>>,
    /// Optional explicit `scope="..."` parameter injected into `WWW-Authenticate` challenges.
    pub challenge_scope: Mutex<Option<String>>,
}

impl RegistryState {
    /// Returns a snapshot of all recorded events.
    pub fn events(&self) -> Vec<String> {
        lock_unpoisoned(&self.events).clone()
    }

    /// Returns whether any recorded event satisfies `predicate`.
    pub fn has_event(&self, predicate: impl Fn(&str) -> bool) -> bool {
        lock_unpoisoned(&self.events)
            .iter()
            .any(|event| predicate(event))
    }

    /// Counts recorded events starting with `prefix`.
    pub fn count_events(&self, prefix: &str) -> usize {
        lock_unpoisoned(&self.events)
            .iter()
            .filter(|event| event.starts_with(prefix))
            .count()
    }

    /// Returns a clone of the manifest bytes stored under `reference`, if present.
    pub fn manifest_bytes(&self, reference: &str) -> Option<Vec<u8>> {
        lock_unpoisoned(&self.manifests)
            .get(reference)
            .map(|(_, bytes)| bytes.clone())
    }

    /// Returns whether a manifest is stored under `reference`.
    pub fn has_manifest(&self, reference: &str) -> bool {
        lock_unpoisoned(&self.manifests).contains_key(reference)
    }

    /// Inserts or replaces a manifest stored under `reference`.
    pub fn insert_manifest(
        &self,
        reference: impl Into<String>,
        media_type: MediaType,
        bytes: Vec<u8>,
    ) {
        lock_unpoisoned(&self.manifests)
            .insert(reference.into(), (media_type.as_str().to_string(), bytes));
    }

    /// Returns the total number of `/token` requests served so far.
    pub fn token_requests(&self) -> u64 {
        self.token_requests.load(Ordering::SeqCst)
    }

    /// Returns the sorted scope lists recorded across all `/token` requests.
    pub fn token_scopes(&self) -> Vec<Vec<String>> {
        lock_unpoisoned(&self.token_scopes).clone()
    }

    /// Sets the `scope` parameter included in subsequent `WWW-Authenticate` challenges.
    pub fn set_challenge_scope(&self, scope: &str) {
        *lock_unpoisoned(&self.challenge_scope) = Some(scope.to_string());
    }
}

/// Running loopback mock OCI Distribution registry.
pub struct TestRegistry {
    /// Shared mutable state and fault-injection knobs.
    pub state: Arc<RegistryState>,
    /// Default `<authority>/<repository>:latest` registry reference.
    pub reference: RegistryReference,
    /// `host:port` authority of the bound loopback listener.
    pub authority: String,
    /// `http://<authority>/` origin URL.
    pub origin: String,
    /// Repository path served by this mock registry.
    pub repository: String,
    _server: SpawnedServer,
}

impl TestRegistry {
    /// Spawns a mock registry for repository `aos`, optionally seeded with `seed`.
    pub async fn spawn(seed: Option<SeedImage<'_>>) -> Self {
        Self::spawn_configured(MockRegistryConfig {
            seed,
            ..MockRegistryConfig::default()
        })
        .await
    }

    /// Spawns a mock registry for repository `aos` with explicit fault-injection flags.
    pub async fn spawn_with(
        seed: Option<SeedImage<'_>>,
        interrupt_blob_once: bool,
        fail_patch_once: bool,
        fail_token: bool,
    ) -> Self {
        Self::spawn_configured(MockRegistryConfig {
            seed,
            interrupt_blob_once,
            fail_patch_once,
            fail_token,
            ..MockRegistryConfig::default()
        })
        .await
    }

    /// Spawns a mock registry using a full [`MockRegistryConfig`].
    ///
    /// # Panics
    ///
    /// Panics if binding the loopback TCP listener fails or if the configured
    /// repository name cannot form a valid [`RegistryReference`].
    pub async fn spawn_configured(config: MockRegistryConfig<'_>) -> Self {
        let listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(listener) => listener,
            Err(err) => panic!("registry listener bind failed: {err}"),
        };
        let address = match listener.local_addr() {
            Ok(address) => address,
            Err(err) => panic!("registry listener local address failed: {err}"),
        };
        let origin = format!("http://{address}/");
        let repository = config.repository.to_string();
        let reference = match RegistryReference::parse(&format!("{address}/{repository}:latest")) {
            Ok(reference) => reference,
            Err(err) => panic!("invalid mock registry reference: {err}"),
        };

        let mut blobs = BTreeMap::new();
        let mut manifests = BTreeMap::new();
        if let Some(seed) = config.seed {
            for (digest, bytes) in seed.blobs {
                blobs.insert(digest.to_string(), bytes.clone());
            }
            let index_digest = Sha256Digest::digest(seed.index);
            let index_type = MediaType::OciImageIndex.as_str().to_string();
            manifests.insert(
                "latest".to_string(),
                (index_type.clone(), seed.index.to_vec()),
            );
            manifests.insert(index_digest.to_string(), (index_type, seed.index.to_vec()));
            manifests.insert(
                seed.manifest_digest.to_string(),
                (
                    MediaType::OciImageManifest.as_str().to_string(),
                    seed.manifest.to_vec(),
                ),
            );
        }

        let state = Arc::new(RegistryState {
            base: origin.clone(),
            repository: repository.clone(),
            allowed_seed_credentials: config.allowed_seed_credentials,
            exchanged_token: config.exchanged_token,
            pre_auth_handler: config.pre_auth_handler,
            blobs: Mutex::new(blobs),
            manifests: Mutex::new(manifests),
            mount_sources: Mutex::new(BTreeMap::new()),
            uploads: Mutex::new(BTreeMap::new()),
            events: Mutex::new(Vec::new()),
            next_upload: AtomicU64::new(1),
            interrupt_blob_once: AtomicBool::new(config.interrupt_blob_once),
            stall_blob_once: AtomicBool::new(false),
            fail_patch_once: AtomicBool::new(config.fail_patch_once),
            patch_delay_millis: AtomicU64::new(0),
            active_delayed_patches: AtomicU64::new(0),
            peak_delayed_patches: AtomicU64::new(0),
            cancel_failures_remaining: AtomicU64::new(0),
            delay_cancel_response_once: AtomicBool::new(false),
            cancel_response_stalled: Notify::new(),
            stall_patch_once: AtomicBool::new(false),
            invalid_ack_once: AtomicBool::new(false),
            delay_tag_once: AtomicBool::new(false),
            tag_started: Notify::new(),
            fail_token: AtomicBool::new(config.fail_token),
            require_seed: AtomicBool::new(false),
            anonymous_token_denied: AtomicBool::new(false),
            anonymous: AtomicBool::new(false),
            reject_registry_token_once: AtomicBool::new(false),
            token_requests: AtomicU64::new(0),
            token_scopes: Mutex::new(Vec::new()),
            challenge_scope: Mutex::new(None),
        });
        let router = Router::new()
            .fallback(any(handlers::handle))
            .with_state(state.clone());
        let task = tokio::spawn(async move {
            if let Err(err) = axum::serve(listener, router).await {
                panic!("registry server failed: {err}");
            }
        });
        Self {
            state,
            reference,
            authority: address.to_string(),
            origin,
            repository,
            _server: SpawnedServer { address, task },
        }
    }

    /// Constructs a [`RegistryClient`] bound to this registry's default reference.
    ///
    /// # Panics
    ///
    /// Panics if constructing the HTTP client fails.
    pub fn client(&self, seed: Option<&str>) -> RegistryClient {
        match RegistryClient::new(
            &self.reference,
            Some(&self.origin),
            seed.map(str::to_string),
        ) {
            Ok(client) => client,
            Err(err) => panic!("mock registry client construction failed: {err}"),
        }
    }

    /// Returns `<authority>/<repository>:<tag>`.
    pub fn tag_reference(&self, tag: &str) -> String {
        format!("{}/{}:{tag}", self.authority, self.repository)
    }

    /// Parses an immutable `<authority>/<repository>@<digest>` reference for this registry.
    ///
    /// # Panics
    ///
    /// Panics if the formatted reference fails to parse.
    pub fn digest_reference(&self, digest: &Sha256Digest) -> RegistryReference {
        match RegistryReference::parse(&format!(
            "{}/{}@{digest}",
            self.reference.authority(),
            self.repository
        )) {
            Ok(reference) => reference,
            Err(err) => panic!("immutable digest reference parse failed: {err}"),
        }
    }
}

/// Returns whether any entry in `dir` has file extension `extension`.
///
/// # Panics
///
/// Panics if `dir` cannot be read.
pub fn has_file_with_extension(dir: &Path, extension: &str) -> bool {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) => panic!("reading test directory {} failed: {err}", dir.display()),
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => panic!("reading test directory entry failed: {err}"),
        };
        if entry.path().extension().is_some_and(|ext| ext == extension) {
            return true;
        }
    }
    false
}

/// Finds the first entry in `dir` matching `extension`.
///
/// # Panics
///
/// Panics if `dir` cannot be read or contains no matching entry.
pub fn find_file_with_extension(dir: &Path, extension: &str) -> PathBuf {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) => panic!("reading test directory {} failed: {err}", dir.display()),
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => panic!("reading test directory entry failed: {err}"),
        };
        let path = entry.path();
        if path.extension().is_some_and(|ext| ext == extension) {
            return path;
        }
    }
    panic!(
        "no file with extension .{extension} found in {}",
        dir.display()
    )
}

/// Spawns a background task that cancels `cancel` once an event with `prefix` is recorded.
pub fn cancel_when_event_seen(
    state: Arc<RegistryState>,
    prefix: &'static str,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        loop {
            if state.has_event(|event| event.starts_with(prefix)) {
                cancel.cancel();
                break;
            }
            tokio::task::yield_now().await;
        }
    });
}

pub(super) fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}
