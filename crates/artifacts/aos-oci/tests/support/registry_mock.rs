//! Loopback OCI Distribution mock registry and test harness for integration tests.

#![allow(dead_code, clippy::expect_used)]

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use aos_oci::{PlatformSelector, PullOptions, PushOptions, RegistryClient, RegistryReference};
use aos_oci_types::{MediaType, Sha256Digest};
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::header::{
    AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, LOCATION, RANGE, WWW_AUTHENTICATE,
};
use axum::http::{HeaderMap, Method, Request, Response, StatusCode, Uri};
use axum::routing::any;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::CancellationToken;

use crate::support::{self, Fixture};

/// An ephemeral loopback HTTP server whose background task is aborted on drop.
pub struct SpawnedServer {
    pub address: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl SpawnedServer {
    /// Spawns `router` on an ephemeral `127.0.0.1` port.
    pub async fn spawn(router: Router) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test server listener");
        let address = listener.local_addr().expect("test server address");
        let task = tokio::spawn(async move {
            axum::serve(listener, router)
                .await
                .expect("test HTTP server");
        });
        Self { address, task }
    }

    /// Returns the `http://<addr>/` origin string for this server.
    pub fn origin(&self) -> String {
        format!("http://{}/", self.address)
    }

    /// Parses `<addr>/<path_and_ref>` as a [`RegistryReference`].
    pub fn reference(&self, path_and_ref: &str) -> RegistryReference {
        RegistryReference::parse(&format!("{}/{path_and_ref}", self.address))
            .expect("server registry reference")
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

/// Shared mutable state backing [`TestRegistry`].
pub struct RegistryState {
    pub base: String,
    pub blobs: Mutex<BTreeMap<String, Vec<u8>>>,
    pub manifests: Mutex<BTreeMap<String, (String, Vec<u8>)>>,
    pub mount_sources: Mutex<BTreeMap<(String, String), Vec<u8>>>,
    pub uploads: Mutex<BTreeMap<String, Vec<u8>>>,
    pub events: Mutex<Vec<String>>,
    pub next_upload: AtomicU64,
    pub interrupt_blob_once: AtomicBool,
    pub stall_blob_once: AtomicBool,
    pub fail_patch_once: AtomicBool,
    pub patch_delay_millis: AtomicU64,
    pub active_delayed_patches: AtomicU64,
    pub peak_delayed_patches: AtomicU64,
    pub cancel_failures_remaining: AtomicU64,
    pub delay_cancel_response_once: AtomicBool,
    pub cancel_response_stalled: Notify,
    pub stall_patch_once: AtomicBool,
    pub invalid_ack_once: AtomicBool,
    pub delay_tag_once: AtomicBool,
    pub tag_started: Notify,
    pub fail_token: AtomicBool,
    pub require_seed: AtomicBool,
    pub anonymous_token_denied: AtomicBool,
    pub anonymous: AtomicBool,
    pub reject_registry_token_once: AtomicBool,
    pub token_requests: AtomicU64,
    pub token_scopes: Mutex<Vec<Vec<String>>>,
    pub challenge_scope: Mutex<Option<String>>,
}

impl RegistryState {
    pub fn events(&self) -> Vec<String> {
        self.events.lock().expect("event lock").clone()
    }

    pub fn has_event(&self, predicate: impl Fn(&str) -> bool) -> bool {
        self.events
            .lock()
            .expect("event lock")
            .iter()
            .any(|event| predicate(event))
    }

    pub fn count_events(&self, prefix: &str) -> usize {
        self.events
            .lock()
            .expect("event lock")
            .iter()
            .filter(|event| event.starts_with(prefix))
            .count()
    }

    pub fn manifest_bytes(&self, reference: &str) -> Option<Vec<u8>> {
        self.manifests
            .lock()
            .expect("manifest lock")
            .get(reference)
            .map(|(_, bytes)| bytes.clone())
    }

    pub fn has_manifest(&self, reference: &str) -> bool {
        self.manifests
            .lock()
            .expect("manifest lock")
            .contains_key(reference)
    }

    pub fn insert_manifest(&self, reference: impl Into<String>, media_type: MediaType, bytes: Vec<u8>) {
        self.manifests
            .lock()
            .expect("manifest lock")
            .insert(reference.into(), (media_type.as_str().to_string(), bytes));
    }

    pub fn token_requests(&self) -> u64 {
        self.token_requests.load(Ordering::SeqCst)
    }

    pub fn token_scopes(&self) -> Vec<Vec<String>> {
        self.token_scopes.lock().expect("token scopes").clone()
    }

    pub fn set_challenge_scope(&self, scope: &str) {
        *self.challenge_scope.lock().expect("challenge scope lock") = Some(scope.to_string());
    }
}

/// Running loopback mock OCI Distribution registry.
pub struct TestRegistry {
    pub state: Arc<RegistryState>,
    pub reference: RegistryReference,
    pub origin: String,
    _server: SpawnedServer,
}

impl TestRegistry {
    /// Spawns a mock registry optionally seeded with `fixture`.
    pub async fn spawn(fixture: Option<&Fixture>) -> Self {
        Self::spawn_with(fixture, false, false, false).await
    }

    /// Spawns a mock registry with explicit fault-injection flags.
    pub async fn spawn_with(
        fixture: Option<&Fixture>,
        interrupt_blob_once: bool,
        fail_patch_once: bool,
        fail_token: bool,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("registry listener");
        let address = listener.local_addr().expect("registry address");
        let origin = format!("http://{address}/");
        let reference =
            RegistryReference::parse(&format!("{address}/aos:latest")).expect("registry reference");

        let mut blobs = BTreeMap::new();
        let mut manifests = BTreeMap::new();
        if let Some(fixture) = fixture {
            for (digest, bytes) in &fixture.blobs {
                blobs.insert(digest.to_string(), bytes.clone());
            }
            let index_digest = Sha256Digest::digest(&fixture.index);
            let index_type = MediaType::OciImageIndex.as_str().to_string();
            manifests.insert("latest".to_string(), (index_type.clone(), fixture.index.clone()));
            manifests.insert(index_digest.to_string(), (index_type, fixture.index.clone()));
            manifests.insert(
                fixture.manifest_descriptor.digest.to_string(),
                (
                    MediaType::OciImageManifest.as_str().to_string(),
                    fixture.manifest.clone(),
                ),
            );
        }

        let state = Arc::new(RegistryState {
            base: origin.clone(),
            blobs: Mutex::new(blobs),
            manifests: Mutex::new(manifests),
            mount_sources: Mutex::new(BTreeMap::new()),
            uploads: Mutex::new(BTreeMap::new()),
            events: Mutex::new(Vec::new()),
            next_upload: AtomicU64::new(1),
            interrupt_blob_once: AtomicBool::new(interrupt_blob_once),
            stall_blob_once: AtomicBool::new(false),
            fail_patch_once: AtomicBool::new(fail_patch_once),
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
            fail_token: AtomicBool::new(fail_token),
            require_seed: AtomicBool::new(false),
            anonymous_token_denied: AtomicBool::new(false),
            anonymous: AtomicBool::new(false),
            reject_registry_token_once: AtomicBool::new(false),
            token_requests: AtomicU64::new(0),
            token_scopes: Mutex::new(Vec::new()),
            challenge_scope: Mutex::new(None),
        });
        let router = Router::new()
            .fallback(any(handle))
            .with_state(state.clone());
        let task = tokio::spawn(async move {
            axum::serve(listener, router)
                .await
                .expect("registry server");
        });
        Self {
            state,
            reference,
            origin,
            _server: SpawnedServer { address, task },
        }
    }

    /// Constructs a [`RegistryClient`] bound to this registry's default `aos:latest` reference.
    pub fn client(&self, seed: Option<&str>) -> RegistryClient {
        RegistryClient::new(
            &self.reference,
            Some(&self.origin),
            seed.map(str::to_string),
        )
        .expect("registry client")
    }

    /// Parses an immutable `<authority>/aos@<digest>` reference for this registry.
    pub fn digest_reference(&self, digest: &Sha256Digest) -> RegistryReference {
        RegistryReference::parse(&format!("{}/aos@{digest}", self.reference.authority()))
            .expect("immutable digest reference")
    }
}

/// Bundled fixture, mock registry, client, and owned workspace directory.
///
/// Holding `workspace: TempDir` on the harness prevents premature directory cleanup or
/// leaked temporary directories across pull/push integration tests.
pub struct TestHarness {
    pub fixture: Fixture,
    pub registry: TestRegistry,
    pub client: RegistryClient,
    pub workspace: TempDir,
}

impl TestHarness {
    /// Creates a harness seeded for pull tests.
    pub async fn for_pull(seed: Option<&str>) -> Self {
        let fixture = support::fixture();
        let registry = TestRegistry::spawn(Some(&fixture)).await;
        let client = registry.client(seed);
        let workspace = tempfile::tempdir().expect("harness workspace");
        Self {
            fixture,
            registry,
            client,
            workspace,
        }
    }

    /// Creates a harness with an empty registry for push tests.
    pub async fn for_push(seed: Option<&str>) -> Self {
        let fixture = support::fixture();
        let registry = TestRegistry::spawn(None).await;
        let client = registry.client(seed);
        let workspace = tempfile::tempdir().expect("harness workspace");
        Self {
            fixture,
            registry,
            client,
            workspace,
        }
    }

    pub fn pull_dir(&self, name: &str) -> PathBuf {
        self.workspace.path().join(name)
    }

    pub fn upload_state(&self) -> PathBuf {
        self.workspace.path().join("uploads")
    }

    pub fn pull_options(&self, name: &str) -> PullOptions {
        PullOptions::native(self.pull_dir(name))
    }

    pub fn pull_options_with(
        &self,
        name: &str,
        cancellation: CancellationToken,
        events: Option<mpsc::UnboundedSender<aos_oci::TransferEvent>>,
    ) -> PullOptions {
        PullOptions {
            destination: self.pull_dir(name),
            platform: PlatformSelector::parse("linux/amd64").expect("platform"),
            cancellation,
            events,
        }
    }

    pub fn push_options(&self, chunk_bytes: usize) -> PushOptions {
        self.push_options_with(chunk_bytes, CancellationToken::new())
    }

    pub fn push_options_with(
        &self,
        chunk_bytes: usize,
        cancellation: CancellationToken,
    ) -> PushOptions {
        PushOptions {
            source: self.fixture.root().to_path_buf(),
            platform: PlatformSelector::parse("linux/amd64").expect("platform"),
            state_directory: self.upload_state(),
            chunk_bytes,
            cancellation,
            events: None,
        }
    }
}

/// Returns whether any entry in `dir` has file extension `extension`.
pub fn has_file_with_extension(dir: &Path, extension: &str) -> bool {
    fs::read_dir(dir)
        .expect("read test directory")
        .any(|entry| {
            entry
                .expect("test directory entry")
                .path()
                .extension()
                .is_some_and(|ext| ext == extension)
        })
}

/// Finds the first entry in `dir` matching `extension`.
pub fn find_file_with_extension(dir: &Path, extension: &str) -> PathBuf {
    fs::read_dir(dir)
        .expect("read test directory")
        .map(|entry| entry.expect("test directory entry").path())
        .find(|path| path.extension().is_some_and(|ext| ext == extension))
        .expect("expected file with extension")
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

pub async fn record_redirect_sink(
    State(requests): State<Arc<AtomicU64>>,
    _request: Request<Body>,
) -> Response<Body> {
    requests.fetch_add(1, Ordering::SeqCst);
    response(StatusCode::OK, Body::empty())
}

pub async fn redirect_every_request(
    State(location): State<String>,
    _request: Request<Body>,
) -> Response<Body> {
    Response::builder()
        .status(StatusCode::TEMPORARY_REDIRECT)
        .header(LOCATION, location)
        .body(Body::empty())
        .expect("redirect response")
}

pub async fn redirect_upload_chunk(
    State(location): State<String>,
    request: Request<Body>,
) -> Response<Body> {
    let path = request.uri().path();
    match (request.method(), path) {
        (&Method::HEAD, path) if path.starts_with("/v2/aos/blobs/") => {
            response(StatusCode::NOT_FOUND, Body::empty())
        }
        (&Method::POST, "/v2/aos/blobs/uploads/") => Response::builder()
            .status(StatusCode::ACCEPTED)
            .header(LOCATION, "/upload/1")
            .body(Body::empty())
            .expect("upload start response"),
        (&Method::PATCH, "/upload/1") => Response::builder()
            .status(StatusCode::TEMPORARY_REDIRECT)
            .header(LOCATION, location)
            .body(Body::empty())
            .expect("upload body redirect"),
        _ => response(StatusCode::NOT_FOUND, Body::empty()),
    }
}

pub async fn stall_forever(_request: Request<Body>) -> Response<Body> {
    std::future::pending::<Response<Body>>().await
}

async fn handle(State(state): State<Arc<RegistryState>>, request: Request<Body>) -> Response<Body> {
    let (parts, body) = request.into_parts();
    let body = axum::body::to_bytes(body, 16 * 1024 * 1024)
        .await
        .expect("request body");
    let path = parts.uri.path();
    if path == "/token" {
        return token_response(&state, &parts.headers, &parts.uri);
    }
    if state
        .reject_registry_token_once
        .swap(false, Ordering::SeqCst)
    {
        return challenge(&state);
    }
    if !state.anonymous.load(Ordering::SeqCst) && !authorized(&parts.headers) {
        return challenge(&state);
    }
    state
        .events
        .lock()
        .expect("event lock")
        .push(format!("{}:{path}", parts.method));

    if let Some(reference) = path.strip_prefix("/v2/aos/manifests/") {
        if parts.method == Method::PUT
            && reference == "latest"
            && state.delay_tag_once.swap(false, Ordering::SeqCst)
        {
            state.tag_started.notify_one();
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        return manifest_response(&state, &parts.method, reference, &parts.headers, body);
    }
    if let Some(digest) = path.strip_prefix("/v2/aos/blobs/")
        && !digest.starts_with("uploads/")
    {
        return blob_response(&state, &parts.method, digest, &parts.headers);
    }
    if let Some(remainder) = path.strip_prefix("/v2/")
        && let Some((repository, digest)) = remainder.split_once("/blobs/")
        && repository != "aos"
        && parts.method == Method::HEAD
    {
        let sources = state.mount_sources.lock().expect("mount source lock");
        let Some(bytes) = sources.get(&(repository.to_string(), digest.to_string())) else {
            return response(StatusCode::NOT_FOUND, Body::empty());
        };
        return Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_LENGTH, bytes.len())
            .header("docker-content-digest", digest)
            .body(Body::empty())
            .expect("mount source HEAD response");
    }
    if path == "/v2/aos/blobs/uploads/" && parts.method == Method::POST {
        if let Some(mounted) = mount_response(&state, &parts.uri) {
            return mounted;
        }
        return start_upload(&state, &parts.uri);
    }
    if let Some(identifier) = path.strip_prefix("/v2/aos/blobs/uploads/") {
        return upload_response(&state, &parts.method, identifier, &parts.uri, body).await;
    }
    response(StatusCode::NOT_FOUND, Body::empty())
}

fn authorized(headers: &HeaderMap) -> bool {
    headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        == Some("Bearer registry-token")
}

fn challenge(state: &RegistryState) -> Response<Body> {
    let scope = state
        .challenge_scope
        .lock()
        .expect("challenge scope lock")
        .as_ref()
        .map(|scope| format!(",scope=\"{scope}\""))
        .unwrap_or_default();
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(
            WWW_AUTHENTICATE,
            format!(
                "Bearer realm=\"{}token\",service=\"aos-test\"{scope}",
                state.base
            ),
        )
        .body(Body::empty())
        .expect("challenge response")
}

fn token_response(state: &RegistryState, headers: &HeaderMap, uri: &Uri) -> Response<Body> {
    state.token_requests.fetch_add(1, Ordering::SeqCst);
    let authorization = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok());
    assert!(
        authorization.is_none()
            || matches!(
                authorization,
                Some("Bearer hub-seed-secret" | "Bearer credential-that-must-not-appear")
            )
    );
    if state.anonymous_token_denied.load(Ordering::SeqCst) && authorization.is_none() {
        return response(
            StatusCode::OK,
            Body::from(r#"{"token":"insufficient-scope"}"#),
        );
    }
    if state.require_seed.load(Ordering::SeqCst) && authorization.is_none() {
        return response(StatusCode::UNAUTHORIZED, Body::empty());
    }
    if state.fail_token.load(Ordering::SeqCst) {
        return response(StatusCode::INTERNAL_SERVER_ERROR, Body::empty());
    }
    let mut scopes = uri
        .query()
        .into_iter()
        .flat_map(|query| url::form_urlencoded::parse(query.as_bytes()))
        .filter_map(|(key, value)| (key == "scope").then(|| value.into_owned()))
        .collect::<Vec<_>>();
    scopes.sort();
    state
        .token_scopes
        .lock()
        .expect("token scopes")
        .push(scopes);
    response(StatusCode::OK, Body::from(r#"{"token":"registry-token"}"#))
}

fn mount_response(state: &RegistryState, uri: &Uri) -> Option<Response<Body>> {
    let query = url::form_urlencoded::parse(uri.query()?.as_bytes())
        .into_owned()
        .collect::<BTreeMap<_, _>>();
    let source = query.get("from")?;
    let digest = query.get("mount")?;
    let bytes = state
        .mount_sources
        .lock()
        .expect("mount source lock")
        .get(&(source.clone(), digest.clone()))
        .cloned()?;
    state
        .blobs
        .lock()
        .expect("blob lock")
        .insert(digest.clone(), bytes);
    state.events.lock().expect("event lock").push(format!(
        "mount:{source}:{digest}:size={}",
        query.get("size").map(String::as_str).unwrap_or("missing")
    ));
    Some(
        Response::builder()
            .status(StatusCode::CREATED)
            .header("docker-content-digest", digest)
            .body(Body::empty())
            .expect("mount response"),
    )
}

fn manifest_response(
    state: &RegistryState,
    method: &Method,
    reference: &str,
    headers: &HeaderMap,
    body: Bytes,
) -> Response<Body> {
    if method == Method::GET || method == Method::HEAD {
        let manifests = state.manifests.lock().expect("manifest lock");
        let Some((media_type, bytes)) = manifests.get(reference) else {
            return response(StatusCode::NOT_FOUND, Body::empty());
        };
        let digest = Sha256Digest::digest(bytes);
        return Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, media_type)
            .header(CONTENT_LENGTH, bytes.len())
            .header("docker-content-digest", digest.to_string())
            .body(if method == Method::HEAD {
                Body::empty()
            } else {
                Body::from(bytes.clone())
            })
            .expect("manifest response");
    }
    if method == Method::PUT {
        let media_type = headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .expect("manifest content type")
            .to_string();
        state
            .manifests
            .lock()
            .expect("manifest lock")
            .insert(reference.to_string(), (media_type, body.to_vec()));
        state
            .events
            .lock()
            .expect("event lock")
            .push(format!("manifest:{reference}"));
        return response(StatusCode::CREATED, Body::empty());
    }
    if method == Method::DELETE {
        state
            .manifests
            .lock()
            .expect("manifest lock")
            .remove(reference);
        return response(StatusCode::ACCEPTED, Body::empty());
    }
    response(StatusCode::METHOD_NOT_ALLOWED, Body::empty())
}

fn blob_response(
    state: &RegistryState,
    method: &Method,
    digest: &str,
    headers: &HeaderMap,
) -> Response<Body> {
    let blobs = state.blobs.lock().expect("blob lock");
    let Some(bytes) = blobs.get(digest) else {
        return response(StatusCode::NOT_FOUND, Body::empty());
    };
    if method == Method::HEAD {
        return Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_LENGTH, bytes.len())
            .header("docker-content-digest", digest)
            .body(Body::empty())
            .expect("blob HEAD response");
    }
    if method != Method::GET {
        return response(StatusCode::METHOD_NOT_ALLOWED, Body::empty());
    }
    if let Some(range) = headers.get(RANGE).and_then(|value| value.to_str().ok()) {
        let offset = range
            .strip_prefix("bytes=")
            .and_then(|value| value.strip_suffix('-'))
            .and_then(|value| value.parse::<usize>().ok())
            .expect("range offset");
        state
            .events
            .lock()
            .expect("event lock")
            .push(format!("range:{offset}"));
        return Response::builder()
            .status(StatusCode::PARTIAL_CONTENT)
            .header(
                CONTENT_RANGE,
                format!("bytes {offset}-{}/{}", bytes.len() - 1, bytes.len()),
            )
            .body(Body::from(bytes[offset..].to_vec()))
            .expect("range response");
    }
    if state.interrupt_blob_once.swap(false, Ordering::SeqCst) {
        return response(
            StatusCode::OK,
            Body::from(bytes[..bytes.len() / 2].to_vec()),
        );
    }
    if state.stall_blob_once.swap(false, Ordering::SeqCst) {
        let stream = futures_util::stream::pending::<Result<Bytes, std::io::Error>>();
        return response(StatusCode::OK, Body::from_stream(stream));
    }
    response(StatusCode::OK, Body::from(bytes.clone()))
}

fn start_upload(state: &RegistryState, uri: &Uri) -> Response<Body> {
    let hints = uri
        .query()
        .into_iter()
        .flat_map(|query| url::form_urlencoded::parse(query.as_bytes()))
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect::<BTreeMap<_, _>>();
    state.events.lock().expect("event lock").push(format!(
        "upload-hint:{}:size={}",
        hints.get("digest").map(String::as_str).unwrap_or("missing"),
        hints.get("size").map(String::as_str).unwrap_or("missing")
    ));
    let identifier = state.next_upload.fetch_add(1, Ordering::SeqCst).to_string();
    state
        .uploads
        .lock()
        .expect("upload lock")
        .insert(identifier.clone(), Vec::new());
    Response::builder()
        .status(StatusCode::ACCEPTED)
        .header(LOCATION, format!("/v2/aos/blobs/uploads/{identifier}"))
        .body(Body::empty())
        .expect("start upload response")
}

async fn upload_response(
    state: &RegistryState,
    method: &Method,
    identifier: &str,
    uri: &Uri,
    body: Bytes,
) -> Response<Body> {
    if method == Method::GET {
        let uploads = state.uploads.lock().expect("upload lock");
        let Some(bytes) = uploads.get(identifier) else {
            return response(StatusCode::NOT_FOUND, Body::empty());
        };
        state
            .events
            .lock()
            .expect("event lock")
            .push(format!("upload-query:{}", bytes.len()));
        let mut builder = Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header(LOCATION, format!("/v2/aos/blobs/uploads/{identifier}"));
        if !bytes.is_empty() {
            builder = builder.header(RANGE, format!("0-{}", bytes.len() - 1));
        }
        return builder.body(Body::empty()).expect("query upload response");
    }
    if method == Method::PATCH {
        let delay = state.patch_delay_millis.load(Ordering::SeqCst);
        if delay != 0 {
            let active = state.active_delayed_patches.fetch_add(1, Ordering::SeqCst) + 1;
            state
                .peak_delayed_patches
                .fetch_max(active, Ordering::SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            state.active_delayed_patches.fetch_sub(1, Ordering::SeqCst);
        }
        if state.stall_patch_once.swap(false, Ordering::SeqCst) {
            return std::future::pending::<Response<Body>>().await;
        }
        let mut uploads = state.uploads.lock().expect("upload lock");
        let bytes = uploads.get_mut(identifier).expect("upload session");
        bytes.extend_from_slice(&body);
        if state.fail_patch_once.swap(false, Ordering::SeqCst) {
            return response(StatusCode::INTERNAL_SERVER_ERROR, Body::empty());
        }
        if state.invalid_ack_once.swap(false, Ordering::SeqCst) {
            return Response::builder()
                .status(StatusCode::ACCEPTED)
                .header(LOCATION, format!("/v2/aos/blobs/uploads/{identifier}"))
                .header(RANGE, format!("0-{}", bytes.len() + 100))
                .body(Body::empty())
                .expect("invalid acknowledgement response");
        }
        return Response::builder()
            .status(StatusCode::ACCEPTED)
            .header(LOCATION, format!("/v2/aos/blobs/uploads/{identifier}"))
            .header(RANGE, format!("0-{}", bytes.len() - 1))
            .body(Body::empty())
            .expect("patch upload response");
    }
    if method == Method::PUT {
        let digest = uri
            .query()
            .into_iter()
            .flat_map(|query| url::form_urlencoded::parse(query.as_bytes()))
            .find_map(|(key, value)| (key == "digest").then(|| value.into_owned()))
            .expect("final upload digest");
        let bytes = state
            .uploads
            .lock()
            .expect("upload lock")
            .remove(identifier)
            .expect("upload session");
        assert_eq!(Sha256Digest::digest(&bytes).to_string(), digest);
        state
            .blobs
            .lock()
            .expect("blob lock")
            .insert(digest.clone(), bytes);
        return Response::builder()
            .status(StatusCode::CREATED)
            .header("docker-content-digest", digest)
            .body(Body::empty())
            .expect("final upload response");
    }
    if method == Method::DELETE {
        if state
            .cancel_failures_remaining
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                remaining.checked_sub(1)
            })
            .is_ok()
        {
            return response(StatusCode::SERVICE_UNAVAILABLE, Body::empty());
        }
        let removed = state
            .uploads
            .lock()
            .expect("upload lock")
            .remove(identifier)
            .is_some();
        if state
            .delay_cancel_response_once
            .swap(false, Ordering::SeqCst)
        {
            state.cancel_response_stalled.notify_one();
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
        return response(
            if removed {
                StatusCode::NO_CONTENT
            } else {
                StatusCode::NOT_FOUND
            },
            Body::empty(),
        );
    }
    response(StatusCode::METHOD_NOT_ALLOWED, Body::empty())
}

fn response(status: StatusCode, body: Body) -> Response<Body> {
    Response::builder()
        .status(status)
        .body(body)
        .expect("test response")
}
