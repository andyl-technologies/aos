//! Reusable in-process Axum OCI Distribution & Hub ContainerService mock for CLI tests.

#![allow(dead_code, clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use aos_oci_types::{MediaType, Sha256Digest};
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::header::{
    AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, LOCATION, RANGE, WWW_AUTHENTICATE,
};
use axum::http::{HeaderMap, Method, Request, Response, StatusCode, Uri};
use axum::routing::any;
use serde_json::Value;
use tokio::net::TcpListener;

use crate::oci_support;

pub const SEED_CREDENTIAL: &str = "process-transfer-seed-credential";
pub const EXCHANGED_CREDENTIAL: &str = "process-transfer-registry-credential";
pub const SEED_AUTHORIZATION: &str = "Bearer process-transfer-seed-credential";
pub const EXCHANGED_AUTHORIZATION: &str = "Bearer process-transfer-registry-credential";

/// Shared mutable state for an in-process OCI/Hub mock registry.
pub struct RegistryState {
    pub origin: String,
    pub repository: String,
    pub blobs: Mutex<BTreeMap<String, Vec<u8>>>,
    pub manifests: Mutex<BTreeMap<String, (String, Vec<u8>)>>,
    pub uploads: Mutex<BTreeMap<String, Vec<u8>>>,
    pub events: Mutex<Vec<String>>,
    pub control_calls: Mutex<Vec<String>>,
    pub publication_root: Mutex<Option<String>>,
    pub next_upload: AtomicU64,
    pub token_requests: AtomicU64,
    pub require_seed: AtomicBool,
}

/// Running loopback OCI/Hub mock registry; aborts its server task on drop.
pub struct TestRegistry {
    pub state: Arc<RegistryState>,
    pub authority: String,
    pub origin: String,
    pub repository: String,
    task: tokio::task::JoinHandle<()>,
}

impl TestRegistry {
    /// Returns `<authority>/<repository>:<tag>`.
    pub fn reference(&self, tag: &str) -> String {
        format!("{}/{}:{tag}", self.authority, self.repository)
    }
}

impl Drop for TestRegistry {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Executes the compiled `aos` binary with an isolated `HOME` and empty `PATH`.
pub fn run_aos(directory: &Path, home: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aos"))
        .args(arguments)
        .current_dir(directory)
        .env_clear()
        .env("HOME", home)
        .env("PATH", "")
        .output()
        .expect("run process-level aos command")
}

/// Asserts that `output` succeeded and parses stdout as JSON.
pub fn successful_json(operation: &str, output: &Output) -> Value {
    if !output.status.success() {
        let stdout = redact(&String::from_utf8_lossy(&output.stdout));
        let stderr = redact(&String::from_utf8_lossy(&output.stderr));
        panic!("container {operation} failed\nstdout: {stdout}\nstderr: {stderr}");
    }
    serde_json::from_slice(&output.stdout).expect("CLI JSON output")
}

/// Asserts neither the seed nor exchanged bearer credential leaked into stdout or stderr.
pub fn assert_output_is_redacted(output: &Output) {
    for stream in [&output.stdout, &output.stderr] {
        assert!(
            !stream
                .windows(SEED_CREDENTIAL.len())
                .any(|window| window == SEED_CREDENTIAL.as_bytes()),
            "seed credential appeared in CLI output"
        );
        assert!(
            !stream
                .windows(EXCHANGED_CREDENTIAL.len())
                .any(|window| window == EXCHANGED_CREDENTIAL.as_bytes()),
            "exchanged credential appeared in CLI output"
        );
    }
}

fn redact(value: &str) -> String {
    value
        .replace(SEED_CREDENTIAL, "<redacted>")
        .replace(EXCHANGED_CREDENTIAL, "<redacted>")
}

/// Spawns a loopback mock OCI registry optionally seeded with `fixture`.
pub async fn spawn_registry(
    repository: &str,
    fixture: Option<&oci_support::Fixture>,
) -> TestRegistry {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("registry listener");
    let address = listener.local_addr().expect("registry address");
    let origin = format!("http://{address}/");

    let mut blobs = BTreeMap::new();
    let mut manifests = BTreeMap::new();
    if let Some(fixture) = fixture {
        for (digest, bytes) in &fixture.blobs {
            blobs.insert(digest.to_string(), bytes.clone());
        }
        let index_digest = Sha256Digest::digest(&fixture.index);
        manifests.insert(
            "latest".to_string(),
            (
                MediaType::OciImageIndex.as_str().to_string(),
                fixture.index.clone(),
            ),
        );
        manifests.insert(
            index_digest.to_string(),
            (
                MediaType::OciImageIndex.as_str().to_string(),
                fixture.index.clone(),
            ),
        );
        manifests.insert(
            fixture.manifest_descriptor.digest.to_string(),
            (
                MediaType::OciImageManifest.as_str().to_string(),
                fixture.manifest.clone(),
            ),
        );
    }

    let state = Arc::new(RegistryState {
        origin: origin.clone(),
        repository: repository.to_string(),
        blobs: Mutex::new(blobs),
        manifests: Mutex::new(manifests),
        uploads: Mutex::new(BTreeMap::new()),
        events: Mutex::new(Vec::new()),
        control_calls: Mutex::new(Vec::new()),
        publication_root: Mutex::new(None),
        next_upload: AtomicU64::new(1),
        token_requests: AtomicU64::new(0),
        require_seed: AtomicBool::new(false),
    });
    let router = Router::new()
        .fallback(any(handle_registry_request))
        .with_state(state.clone());
    let task = tokio::spawn(async move {
        axum::serve(listener, router)
            .await
            .expect("registry server");
    });
    TestRegistry {
        state,
        authority: address.to_string(),
        origin,
        repository: repository.to_string(),
        task,
    }
}

async fn handle_registry_request(
    State(state): State<Arc<RegistryState>>,
    request: Request<Body>,
) -> Response<Body> {
    let (parts, body) = request.into_parts();
    let body = axum::body::to_bytes(body, 16 * 1024 * 1024)
        .await
        .expect("registry request body");
    let path = parts.uri.path();
    if path.starts_with("/aos.hub.v1.ContainerService/") {
        return container_control_response(&state, path, &parts.headers, body);
    }
    if path == "/oauth2/token" {
        state
            .control_calls
            .lock()
            .expect("control calls")
            .push(path.to_string());
        return response(StatusCode::UNAUTHORIZED, Body::empty());
    }
    if path == "/token" {
        return token_response(&state, &parts.headers);
    }
    if !authorized(&parts.headers) {
        return challenge(&state);
    }
    state
        .events
        .lock()
        .expect("registry events")
        .push(format!("{}:{path}", parts.method));

    let manifests = format!("/v2/{}/manifests/", state.repository);
    if let Some(reference) = path.strip_prefix(&manifests) {
        return manifest_response(&state, &parts.method, reference, &parts.headers, body);
    }
    let blobs = format!("/v2/{}/blobs/", state.repository);
    if let Some(digest) = path.strip_prefix(&blobs)
        && !digest.starts_with("uploads/")
    {
        return blob_response(&state, &parts.method, digest);
    }
    let uploads = format!("/v2/{}/blobs/uploads/", state.repository);
    if path == uploads && parts.method == Method::POST {
        return start_upload(&state);
    }
    if let Some(identifier) = path.strip_prefix(&uploads) {
        return upload_response(&state, &parts.method, identifier, &parts.uri, body);
    }
    response(StatusCode::NOT_FOUND, Body::empty())
}

fn container_control_response(
    state: &RegistryState,
    path: &str,
    headers: &HeaderMap,
    body: Bytes,
) -> Response<Body> {
    assert_eq!(
        headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok()),
        Some(SEED_AUTHORIZATION)
    );
    assert_eq!(
        headers
            .get("connect-protocol-version")
            .and_then(|value| value.to_str().ok()),
        Some("1")
    );
    let request: Value = serde_json::from_slice(&body).expect("container control request");
    if path.ends_with("/BeginContainerPublication") {
        assert_eq!(request["registry"], "core");
        assert_eq!(request["repository"], "aos");
        assert_eq!(request["targetTag"], "stable");
        assert_eq!(request["idempotencyKey"], "process-release-1");
        assert!(request["containerReleaseJson"].is_string());
    } else if path.ends_with("/CommitContainerPublication") {
        assert_eq!(request["expectedResourceVersion"], "2");
        assert_eq!(request["idempotencyKey"], "process-release-1:commit");
    }
    state
        .control_calls
        .lock()
        .expect("control calls")
        .push(path.to_string());

    let ready = path.ends_with("/CommitContainerPublication");
    let root = state
        .publication_root
        .lock()
        .expect("publication root")
        .clone()
        .expect("configured publication root");
    let value = serde_json::json!({
        "publicationId": "publication-1",
        "registry": "core",
        "repository": "aos",
        "rootDigest": root,
        "catalogDigest": Sha256Digest::digest(b"catalog").to_string(),
        "topologyDigest": Sha256Digest::digest(b"topology").to_string(),
        "requiredPlacementCount": "1",
        "sourceKind": "channel",
        "state": if ready { "ready" } else { "preparing" },
        "targetTag": "stable",
        "resourceVersion": if ready { "3" } else { "2" },
        "expiresAt": "1800000000",
        "createdAt": "1700000000",
        "committedAt": if ready { "1700000001" } else { "0" },
        "confirmationHash": Sha256Digest::digest(b"confirmation").to_string(),
        "verifiedReleaseRoot": if ready { root } else { String::new() },
    });
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(&value).expect("container control response"),
        ))
        .expect("container control response")
}

fn authorized(headers: &HeaderMap) -> bool {
    headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        == Some(EXCHANGED_AUTHORIZATION)
}

fn challenge(state: &RegistryState) -> Response<Body> {
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(
            WWW_AUTHENTICATE,
            format!(
                "Bearer realm=\"{}token\",service=\"aos-test\"",
                state.origin
            ),
        )
        .body(Body::empty())
        .expect("registry challenge")
}

fn token_response(state: &RegistryState, headers: &HeaderMap) -> Response<Body> {
    state.token_requests.fetch_add(1, Ordering::SeqCst);
    let authorization = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok());
    assert!(authorization.is_none() || authorization == Some(SEED_AUTHORIZATION));
    if state.require_seed.load(Ordering::SeqCst) && authorization.is_none() {
        return response(StatusCode::UNAUTHORIZED, Body::empty());
    }
    response(
        StatusCode::OK,
        Body::from(format!(r#"{{"token":"{EXCHANGED_CREDENTIAL}"}}"#)),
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
        let manifests = state.manifests.lock().expect("registry manifests");
        let Some((media_type, bytes)) = manifests.get(reference) else {
            return response(StatusCode::NOT_FOUND, Body::empty());
        };
        return Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, media_type)
            // Registries report the manifest length on HEAD as well as GET.
            .header(CONTENT_LENGTH, bytes.len())
            .header(
                "docker-content-digest",
                Sha256Digest::digest(bytes).to_string(),
            )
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
            .expect("registry manifests")
            .insert(reference.to_string(), (media_type, body.to_vec()));
        state
            .events
            .lock()
            .expect("registry events")
            .push(format!("manifest:{reference}"));
        return response(StatusCode::CREATED, Body::empty());
    }
    response(StatusCode::METHOD_NOT_ALLOWED, Body::empty())
}

fn blob_response(state: &RegistryState, method: &Method, digest: &str) -> Response<Body> {
    let blobs = state.blobs.lock().expect("registry blobs");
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
    if method == Method::GET {
        return response(StatusCode::OK, Body::from(bytes.clone()));
    }
    response(StatusCode::METHOD_NOT_ALLOWED, Body::empty())
}

fn start_upload(state: &RegistryState) -> Response<Body> {
    let identifier = state.next_upload.fetch_add(1, Ordering::SeqCst).to_string();
    state
        .uploads
        .lock()
        .expect("registry uploads")
        .insert(identifier.clone(), Vec::new());
    Response::builder()
        .status(StatusCode::ACCEPTED)
        .header(
            LOCATION,
            format!("/v2/{}/blobs/uploads/{identifier}", state.repository),
        )
        .body(Body::empty())
        .expect("start upload response")
}

fn upload_response(
    state: &RegistryState,
    method: &Method,
    identifier: &str,
    uri: &Uri,
    body: Bytes,
) -> Response<Body> {
    let location = format!("/v2/{}/blobs/uploads/{identifier}", state.repository);
    if method == Method::GET {
        let uploads = state.uploads.lock().expect("registry uploads");
        let Some(bytes) = uploads.get(identifier) else {
            return response(StatusCode::NOT_FOUND, Body::empty());
        };
        let mut builder = Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header(LOCATION, &location);
        if !bytes.is_empty() {
            builder = builder.header(RANGE, format!("0-{}", bytes.len() - 1));
        }
        return builder.body(Body::empty()).expect("upload query response");
    }
    if method == Method::PATCH {
        let mut uploads = state.uploads.lock().expect("registry uploads");
        let bytes = uploads.get_mut(identifier).expect("upload session");
        bytes.extend_from_slice(&body);
        return Response::builder()
            .status(StatusCode::ACCEPTED)
            .header(LOCATION, &location)
            .header(RANGE, format!("0-{}", bytes.len() - 1))
            .body(Body::empty())
            .expect("upload patch response");
    }
    if method == Method::PUT {
        let digest = uri
            .query()
            .into_iter()
            .flat_map(|query| url::form_urlencoded::parse(query.as_bytes()))
            .find_map(|(key, value)| (key == "digest").then(|| value.into_owned()))
            .expect("final upload digest");
        let mut bytes = state
            .uploads
            .lock()
            .expect("registry uploads")
            .remove(identifier)
            .expect("upload session");
        bytes.extend_from_slice(&body);
        assert_eq!(Sha256Digest::digest(&bytes).to_string(), digest);
        state
            .blobs
            .lock()
            .expect("registry blobs")
            .insert(digest.clone(), bytes);
        return Response::builder()
            .status(StatusCode::CREATED)
            .header("docker-content-digest", digest)
            .body(Body::empty())
            .expect("finish upload response");
    }
    response(StatusCode::METHOD_NOT_ALLOWED, Body::empty())
}

fn response(status: StatusCode, body: Body) -> Response<Body> {
    Response::builder()
        .status(status)
        .body(body)
        .expect("test registry response")
}
