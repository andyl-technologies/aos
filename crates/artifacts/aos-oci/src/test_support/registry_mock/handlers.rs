//! Axum HTTP handlers backing the loopback OCI Distribution mock registry.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use aos_oci_types::Sha256Digest;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::header::{
    AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, LOCATION, RANGE, WWW_AUTHENTICATE,
};
use axum::http::{HeaderMap, Method, Request, Response, StatusCode, Uri};

use super::{RegistryState, lock_unpoisoned};

/// Sink handler that increments `requests` on every received HTTP request.
pub async fn record_redirect_sink(
    State(requests): State<Arc<AtomicU64>>,
    _request: Request<Body>,
) -> Response<Body> {
    requests.fetch_add(1, Ordering::SeqCst);
    response(StatusCode::OK, Body::empty())
}

/// Handler that responds to every request with `307 Temporary Redirect` to `location`.
pub async fn redirect_every_request(
    State(location): State<String>,
    _request: Request<Body>,
) -> Response<Body> {
    build_response(
        Response::builder()
            .status(StatusCode::TEMPORARY_REDIRECT)
            .header(LOCATION, location)
            .body(Body::empty()),
    )
}

/// Handler that redirects the first chunk `PATCH` during an upload session to `location`.
pub async fn redirect_upload_chunk(
    State(location): State<String>,
    request: Request<Body>,
) -> Response<Body> {
    let path = request.uri().path();
    match (request.method(), path) {
        (&Method::HEAD, path) if path.starts_with("/v2/aos/blobs/") => {
            response(StatusCode::NOT_FOUND, Body::empty())
        }
        (&Method::POST, "/v2/aos/blobs/uploads/") => build_response(
            Response::builder()
                .status(StatusCode::ACCEPTED)
                .header(LOCATION, "/upload/1")
                .body(Body::empty()),
        ),
        (&Method::PATCH, "/upload/1") => build_response(
            Response::builder()
                .status(StatusCode::TEMPORARY_REDIRECT)
                .header(LOCATION, location)
                .body(Body::empty()),
        ),
        _ => response(StatusCode::NOT_FOUND, Body::empty()),
    }
}

/// Handler that never resolves, used to verify in-flight request cancellation.
pub async fn stall_forever(_request: Request<Body>) -> Response<Body> {
    std::future::pending::<Response<Body>>().await
}

pub(super) async fn handle(
    State(state): State<Arc<RegistryState>>,
    request: Request<Body>,
) -> Response<Body> {
    let (parts, body) = request.into_parts();
    let body = match axum::body::to_bytes(body, 16 * 1024 * 1024).await {
        Ok(body) => body,
        Err(err) => panic!("mock registry failed reading request body: {err}"),
    };
    let path = parts.uri.path();

    if let Some(pre_auth) = &state.pre_auth_handler
        && let Some(custom) = pre_auth(path, &parts.headers, body.clone())
    {
        return custom;
    }
    if path == "/token" {
        return token_response(&state, &parts.headers, &parts.uri);
    }
    if state
        .reject_registry_token_once
        .swap(false, Ordering::SeqCst)
    {
        return challenge(&state);
    }
    if !state.anonymous.load(Ordering::SeqCst) && !authorized(&state, &parts.headers) {
        return challenge(&state);
    }
    lock_unpoisoned(&state.events).push(format!("{}:{path}", parts.method));

    let manifests_prefix = format!("/v2/{}/manifests/", state.repository);
    if let Some(reference) = path.strip_prefix(&manifests_prefix) {
        if parts.method == Method::PUT
            && reference == "latest"
            && state.delay_tag_once.swap(false, Ordering::SeqCst)
        {
            state.tag_started.notify_one();
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        return manifest_response(&state, &parts.method, reference, &parts.headers, body);
    }

    let blobs_prefix = format!("/v2/{}/blobs/", state.repository);
    if let Some(digest) = path.strip_prefix(&blobs_prefix)
        && !digest.starts_with("uploads/")
    {
        return blob_response(&state, &parts.method, digest, &parts.headers);
    }

    if let Some(remainder) = path.strip_prefix("/v2/")
        && let Some((repository, digest)) = remainder.split_once("/blobs/")
        && repository != state.repository
        && parts.method == Method::HEAD
    {
        let sources = lock_unpoisoned(&state.mount_sources);
        let Some(bytes) = sources.get(&(repository.to_string(), digest.to_string())) else {
            return response(StatusCode::NOT_FOUND, Body::empty());
        };
        return build_response(
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_LENGTH, bytes.len())
                .header("docker-content-digest", digest)
                .body(Body::empty()),
        );
    }

    let uploads_prefix = format!("/v2/{}/blobs/uploads/", state.repository);
    if path == uploads_prefix && parts.method == Method::POST {
        if let Some(mounted) = mount_response(&state, &parts.uri) {
            return mounted;
        }
        return start_upload(&state, &parts.uri);
    }
    if let Some(identifier) = path.strip_prefix(&uploads_prefix) {
        return upload_response(&state, &parts.method, identifier, &parts.uri, body).await;
    }
    response(StatusCode::NOT_FOUND, Body::empty())
}

fn authorized(state: &RegistryState, headers: &HeaderMap) -> bool {
    let expected = format!("Bearer {}", state.exchanged_token);
    headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        == Some(expected.as_str())
}

fn challenge(state: &RegistryState) -> Response<Body> {
    let scope = lock_unpoisoned(&state.challenge_scope)
        .as_ref()
        .map(|scope| format!(",scope=\"{scope}\""))
        .unwrap_or_default();
    build_response(
        Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(
                WWW_AUTHENTICATE,
                format!(
                    "Bearer realm=\"{}token\",service=\"aos-test\"{scope}",
                    state.base
                ),
            )
            .body(Body::empty()),
    )
}

fn token_response(state: &RegistryState, headers: &HeaderMap, uri: &Uri) -> Response<Body> {
    state.token_requests.fetch_add(1, Ordering::SeqCst);
    let authorization = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok());
    if let Some(header) = authorization {
        let allowed = state
            .allowed_seed_credentials
            .iter()
            .any(|seed| header == format!("Bearer {seed}"));
        assert!(allowed, "unexpected seed authorization header: {header}");
    }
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
    lock_unpoisoned(&state.token_scopes).push(scopes);
    response(
        StatusCode::OK,
        Body::from(format!(r#"{{"token":"{}"}}"#, state.exchanged_token)),
    )
}

fn mount_response(state: &RegistryState, uri: &Uri) -> Option<Response<Body>> {
    let query = url::form_urlencoded::parse(uri.query()?.as_bytes())
        .into_owned()
        .collect::<BTreeMap<_, _>>();
    let source = query.get("from")?;
    let digest = query.get("mount")?;
    let bytes = lock_unpoisoned(&state.mount_sources)
        .get(&(source.clone(), digest.clone()))
        .cloned()?;
    lock_unpoisoned(&state.blobs).insert(digest.clone(), bytes);
    lock_unpoisoned(&state.events).push(format!(
        "mount:{source}:{digest}:size={}",
        query.get("size").map(String::as_str).unwrap_or("missing")
    ));
    Some(build_response(
        Response::builder()
            .status(StatusCode::CREATED)
            .header("docker-content-digest", digest)
            .body(Body::empty()),
    ))
}

fn manifest_response(
    state: &RegistryState,
    method: &Method,
    reference: &str,
    headers: &HeaderMap,
    body: Bytes,
) -> Response<Body> {
    if method == Method::GET || method == Method::HEAD {
        let manifests = lock_unpoisoned(&state.manifests);
        let Some((media_type, bytes)) = manifests.get(reference) else {
            return response(StatusCode::NOT_FOUND, Body::empty());
        };
        let digest = Sha256Digest::digest(bytes);
        return build_response(
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, media_type)
                // Registries report the manifest length on HEAD as well as GET.
                .header(CONTENT_LENGTH, bytes.len())
                .header("docker-content-digest", digest.to_string())
                .body(if method == Method::HEAD {
                    Body::empty()
                } else {
                    Body::from(bytes.clone())
                }),
        );
    }
    if method == Method::PUT {
        let Some(media_type) = headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(ToOwned::to_owned)
        else {
            panic!("manifest PUT missing Content-Type header");
        };
        lock_unpoisoned(&state.manifests)
            .insert(reference.to_string(), (media_type, body.to_vec()));
        lock_unpoisoned(&state.events).push(format!("manifest:{reference}"));
        return response(StatusCode::CREATED, Body::empty());
    }
    if method == Method::DELETE {
        lock_unpoisoned(&state.manifests).remove(reference);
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
    let blobs = lock_unpoisoned(&state.blobs);
    let Some(bytes) = blobs.get(digest) else {
        return response(StatusCode::NOT_FOUND, Body::empty());
    };
    if method == Method::HEAD {
        return build_response(
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_LENGTH, bytes.len())
                .header("docker-content-digest", digest)
                .body(Body::empty()),
        );
    }
    if method != Method::GET {
        return response(StatusCode::METHOD_NOT_ALLOWED, Body::empty());
    }
    if let Some(range) = headers.get(RANGE).and_then(|value| value.to_str().ok()) {
        let Some(offset) = range
            .strip_prefix("bytes=")
            .and_then(|value| value.strip_suffix('-'))
            .and_then(|value| value.parse::<usize>().ok())
        else {
            panic!("invalid blob Range header: {range}");
        };
        lock_unpoisoned(&state.events).push(format!("range:{offset}"));
        return build_response(
            Response::builder()
                .status(StatusCode::PARTIAL_CONTENT)
                .header(
                    CONTENT_RANGE,
                    format!("bytes {offset}-{}/{}", bytes.len() - 1, bytes.len()),
                )
                .body(Body::from(bytes[offset..].to_vec())),
        );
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
    lock_unpoisoned(&state.events).push(format!(
        "upload-hint:{}:size={}",
        hints.get("digest").map(String::as_str).unwrap_or("missing"),
        hints.get("size").map(String::as_str).unwrap_or("missing")
    ));
    let identifier = state.next_upload.fetch_add(1, Ordering::SeqCst).to_string();
    lock_unpoisoned(&state.uploads).insert(identifier.clone(), Vec::new());
    build_response(
        Response::builder()
            .status(StatusCode::ACCEPTED)
            .header(
                LOCATION,
                format!("/v2/{}/blobs/uploads/{identifier}", state.repository),
            )
            .body(Body::empty()),
    )
}

async fn upload_response(
    state: &RegistryState,
    method: &Method,
    identifier: &str,
    uri: &Uri,
    body: Bytes,
) -> Response<Body> {
    let location = format!("/v2/{}/blobs/uploads/{identifier}", state.repository);
    if method == Method::GET {
        let uploads = lock_unpoisoned(&state.uploads);
        let Some(bytes) = uploads.get(identifier) else {
            return response(StatusCode::NOT_FOUND, Body::empty());
        };
        lock_unpoisoned(&state.events).push(format!("upload-query:{}", bytes.len()));
        let mut builder = Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header(LOCATION, &location);
        if !bytes.is_empty() {
            builder = builder.header(RANGE, format!("0-{}", bytes.len() - 1));
        }
        return build_response(builder.body(Body::empty()));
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
        let mut uploads = lock_unpoisoned(&state.uploads);
        let Some(bytes) = uploads.get_mut(identifier) else {
            panic!("upload session {identifier} missing during PATCH");
        };
        bytes.extend_from_slice(&body);
        if state.fail_patch_once.swap(false, Ordering::SeqCst) {
            return response(StatusCode::INTERNAL_SERVER_ERROR, Body::empty());
        }
        if state.invalid_ack_once.swap(false, Ordering::SeqCst) {
            return build_response(
                Response::builder()
                    .status(StatusCode::ACCEPTED)
                    .header(LOCATION, &location)
                    .header(RANGE, format!("0-{}", bytes.len() + 100))
                    .body(Body::empty()),
            );
        }
        return build_response(
            Response::builder()
                .status(StatusCode::ACCEPTED)
                .header(LOCATION, &location)
                .header(RANGE, format!("0-{}", bytes.len() - 1))
                .body(Body::empty()),
        );
    }
    if method == Method::PUT {
        let Some(digest) = uri
            .query()
            .into_iter()
            .flat_map(|query| url::form_urlencoded::parse(query.as_bytes()))
            .find_map(|(key, value)| (key == "digest").then(|| value.into_owned()))
        else {
            panic!("final upload PUT missing digest query parameter");
        };
        let Some(mut bytes) = lock_unpoisoned(&state.uploads).remove(identifier) else {
            panic!("upload session {identifier} missing during PUT");
        };
        if !body.is_empty() {
            bytes.extend_from_slice(&body);
        }
        assert_eq!(Sha256Digest::digest(&bytes).to_string(), digest);
        lock_unpoisoned(&state.blobs).insert(digest.clone(), bytes);
        return build_response(
            Response::builder()
                .status(StatusCode::CREATED)
                .header("docker-content-digest", digest)
                .body(Body::empty()),
        );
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
        let removed = lock_unpoisoned(&state.uploads).remove(identifier).is_some();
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
    build_response(Response::builder().status(status).body(body))
}

fn build_response(result: Result<Response<Body>, axum::http::Error>) -> Response<Body> {
    match result {
        Ok(response) => response,
        Err(err) => panic!("mock registry response construction failed: {err}"),
    }
}
