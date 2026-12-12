//! Distribution request framing and bounded recovery against real local HTTP faults.

#![allow(clippy::expect_used)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use aos_http::test_server::{CapturedRequest, TestHttpServer, TestResponse};
use axum::Router;
use axum::body::Bytes;
use axum::http::header::CONTENT_LENGTH;
use axum::http::{HeaderMap, StatusCode, Version};
use axum::routing::post;
use reqwest::Method;
use reqwest::redirect::Policy;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use super::RegistryClient;
use crate::RegistryReference;

#[tokio::test]
async fn empty_upload_start_has_explicit_length_over_http1() {
    assert_empty_upload_framing(Version::HTTP_11).await;
}

#[tokio::test]
async fn empty_upload_start_has_explicit_length_over_http2() {
    assert_empty_upload_framing(Version::HTTP_2).await;
}

#[tokio::test]
async fn bodyless_head_recovers_once_after_consumed_request_reset() {
    let server = FaultServer::start(|_| vec![Reply::Reset, Reply::status(200)]).await;
    let client = server.client();
    let scope = "repository:aos:pull";
    client
        .store_scoped_token(scope, zeroize::Zeroizing::new("fixture-token".into()))
        .expect("cached token");
    let mut headers = HeaderMap::new();
    headers.insert("x-fixture-probe", "exact-value".parse().expect("header"));
    let url = client
        .url("v2/aos/blobs/sha256:fixture?probe=1")
        .expect("URL");

    let response = tokio::time::timeout(
        Duration::from_secs(5),
        client.send(
            Method::HEAD,
            url,
            scope,
            &headers,
            None,
            &CancellationToken::new(),
        ),
    )
    .await
    .expect("request deadline")
    .expect("recovered HEAD");

    assert_eq!(response.status(), StatusCode::OK);
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0], requests[1]);
    assert_eq!(
        requests[0].request_line(),
        "HEAD /v2/aos/blobs/sha256:fixture?probe=1 HTTP/1.1"
    );
    assert_eq!(
        requests[0].header("authorization"),
        Some("Bearer fixture-token")
    );
    assert_eq!(requests[0].header("x-fixture-probe"), Some("exact-value"));
}

#[tokio::test]
async fn repeated_head_resets_stop_after_two_consumed_requests() {
    // A third response would succeed, making an extra retry observable.
    let server = FaultServer::start(|_| vec![Reply::Reset, Reply::Reset, Reply::status(200)]).await;
    let client = server.client();

    let error = tokio::time::timeout(
        Duration::from_secs(5),
        client.send(
            Method::HEAD,
            client.url("v2/aos/blobs/sha256:fixture").expect("URL"),
            "repository:aos:pull",
            &HeaderMap::new(),
            None,
            &CancellationToken::new(),
        ),
    )
    .await
    .expect("request deadline")
    .expect_err("second reset remains an error");

    assert!(error.downcast_ref::<reqwest::Error>().is_some());
    assert_eq!(server.requests().len(), 2);
}

#[tokio::test]
async fn head_transport_retry_preserves_token_across_concurrent_cache_refresh() {
    let shared_client = Arc::new(Mutex::new(None::<RegistryClient>));
    let refreshing_client = Arc::clone(&shared_client);
    let server = FaultServer::start(move |_| {
        vec![
            Reply::ResetAfter(Box::new(move || {
                refreshing_client
                    .lock()
                    .expect("shared client")
                    .as_ref()
                    .expect("client installed")
                    .store_scoped_token(
                        "repository:aos:pull",
                        zeroize::Zeroizing::new("replacement-token".into()),
                    )
                    .expect("concurrent cache refresh");
            })),
            Reply::status(200),
        ]
    })
    .await;
    let client = server.client();
    client
        .store_scoped_token(
            "repository:aos:pull",
            zeroize::Zeroizing::new("original-token".into()),
        )
        .expect("original token");
    *shared_client.lock().expect("shared client") = Some(client.clone());

    let response = tokio::time::timeout(
        Duration::from_secs(5),
        client.send(
            Method::HEAD,
            client.url("v2/aos/blobs/sha256:fixture").expect("URL"),
            "repository:aos:pull",
            &HeaderMap::new(),
            None,
            &CancellationToken::new(),
        ),
    )
    .await
    .expect("request deadline")
    .expect("recovered HEAD");

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        client
            .token_for_scope("repository:aos:pull")
            .expect("cached token")
            .map(|token| token.to_string()),
        Some("replacement-token".into())
    );
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0], requests[1]);
    assert_eq!(
        requests[1].header("authorization"),
        Some("Bearer original-token")
    );
}

#[tokio::test]
async fn reset_after_provider_effect_post_is_not_retried() {
    let server = FaultServer::start(|_| vec![Reply::Reset, Reply::status(201)]).await;
    let client = server.client();

    let result = tokio::time::timeout(
        Duration::from_secs(5),
        client.send(
            Method::POST,
            client.url("v2/aos/blobs/uploads/").expect("URL"),
            "repository:aos:pull,push",
            &HeaderMap::new(),
            Some(Bytes::from_static(b"provider-effect")),
            &CancellationToken::new(),
        ),
    )
    .await
    .expect("request deadline");

    assert!(result.is_err());
    let requests = server.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].request_line(),
        "POST /v2/aos/blobs/uploads/ HTTP/1.1"
    );
    assert_eq!(requests[0].body, b"provider-effect");
}

#[tokio::test]
async fn head_with_a_request_body_is_not_retried() {
    let server = FaultServer::start(|_| vec![Reply::Reset, Reply::status(200)]).await;
    let client = server.client();

    let result = tokio::time::timeout(
        Duration::from_secs(5),
        client.send(
            Method::HEAD,
            client.url("v2/aos/blobs/sha256:fixture").expect("URL"),
            "repository:aos:pull",
            &HeaderMap::new(),
            Some(Bytes::from_static(b"request-body")),
            &CancellationToken::new(),
        ),
    )
    .await
    .expect("request deadline");

    assert!(result.is_err());
    let requests = server.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].body, b"request-body");
}

#[tokio::test]
async fn cancelled_head_dispatches_no_request() {
    let server = FaultServer::start(|_| vec![Reply::status(200)]).await;
    let client = server.client();
    let cancellation = CancellationToken::new();
    cancellation.cancel();

    let result = client
        .send(
            Method::HEAD,
            client.url("v2/aos/blobs/sha256:fixture").expect("URL"),
            "repository:aos:pull",
            &HeaderMap::new(),
            None,
            &cancellation,
        )
        .await;

    let error = result.expect_err("cancelled before dispatch");
    assert_eq!(error.to_string(), "OCI transfer cancelled");
    assert!(server.requests().is_empty());
}

#[tokio::test]
async fn immutable_manifest_read_recovers_before_one_exact_put() {
    let server =
        FaultServer::start(|_| vec![Reply::Reset, Reply::status(404), Reply::status(201)]).await;

    publish_fixture_manifest(&server.client(), None)
        .await
        .expect("manifest published after read recovery");

    let requests = server.requests();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0], requests[1]);
    assert_eq!(requests[0].method, "HEAD");
    assert!(requests[0].target.starts_with("/v2/aos/manifests/sha256:"));
    assert_eq!(requests[2].method, "PUT");
    assert!(requests[2].target.starts_with("/v2/aos/manifests/sha256:"));
    assert_eq!(requests[2].body, br#"{"schemaVersion":2}"#);
}

#[tokio::test]
async fn immutable_manifest_reuses_only_an_exact_head_projection() {
    let digest = aos_oci_types::Sha256Digest::digest(FIXTURE_MANIFEST);
    let server = FaultServer::start(move |_| {
        vec![Reply::Response(
            TestResponse::head_status(200, "Fixture", FIXTURE_MANIFEST.len())
                .with_header("Docker-Content-Digest", digest.to_string())
                .with_header("Content-Type", "application/vnd.oci.image.manifest.v1+json"),
        )]
    })
    .await;

    publish_fixture_manifest(&server.client(), None)
        .await
        .expect("exact manifest already present");

    assert_eq!(server.requests().len(), 1);
    assert_eq!(server.requests()[0].method, "HEAD");
}

#[tokio::test]
async fn immutable_manifest_rejects_a_changed_head_digest() {
    let digest = aos_oci_types::Sha256Digest::digest(b"different manifest");
    let server = FaultServer::start(move |_| {
        vec![Reply::Response(
            TestResponse::head_status(200, "Fixture", FIXTURE_MANIFEST.len())
                .with_header("Docker-Content-Digest", digest.to_string())
                .with_header("Content-Type", "application/vnd.oci.image.manifest.v1+json"),
        )]
    })
    .await;

    let error = publish_fixture_manifest(&server.client(), None)
        .await
        .expect_err("contradictory retained manifest");

    assert!(
        error
            .to_string()
            .contains("registry manifest digest differs")
    );
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn immutable_manifest_unknown_put_is_not_replayed() {
    let server =
        FaultServer::start(|_| vec![Reply::status(404), Reply::Reset, Reply::status(201)]).await;

    let error = publish_fixture_manifest(&server.client(), None)
        .await
        .expect_err("unknown manifest mutation remains an error");

    assert!(error.downcast_ref::<reqwest::Error>().is_some());
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].method, "HEAD");
    assert_eq!(requests[1].method, "PUT");
}

#[tokio::test]
async fn manifest_tag_keeps_its_original_put() {
    let server = FaultServer::start(|_| vec![Reply::status(201)]).await;

    publish_fixture_manifest(&server.client(), Some("latest"))
        .await
        .expect("tag published");

    let requests = server.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].method, "PUT");
    assert_eq!(requests[0].target, "/v2/aos/manifests/latest");
}

const FIXTURE_MANIFEST: &[u8] = b"{\"schemaVersion\":2}";

async fn publish_fixture_manifest(
    client: &RegistryClient,
    manifest_reference: Option<&str>,
) -> anyhow::Result<()> {
    let reference =
        RegistryReference::parse(&format!("{}/aos:latest", client.inner.reference_authority))?;
    let digest = aos_oci_types::Sha256Digest::digest(FIXTURE_MANIFEST).to_string();
    super::push::put_manifest(
        client,
        super::push::ManifestPutRequest {
            #[cfg(unix)]
            direct: None,
            reference: &reference,
            manifest_reference: manifest_reference.unwrap_or(&digest),
            media_type: aos_oci_types::MediaType::OciImageManifest,
            bytes: FIXTURE_MANIFEST.to_vec(),
            scope: "repository:aos:pull,push",
            cancellation: None,
        },
    )
    .await
}

#[tokio::test]
async fn head_cancelled_while_waiting_for_response_is_not_retried() {
    let (consumed, observed) = tokio::sync::oneshot::channel();
    let server = FaultServer::start(|_| vec![Reply::Hold(consumed)]).await;
    let client = server.client();
    let cancellation = CancellationToken::new();
    let request_cancellation = cancellation.clone();
    let request = tokio::spawn(async move {
        client
            .send(
                Method::HEAD,
                client.url("v2/aos/blobs/sha256:fixture").expect("URL"),
                "repository:aos:pull",
                &HeaderMap::new(),
                None,
                &request_cancellation,
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(5), observed)
        .await
        .expect("consumed request deadline")
        .expect("request consumed");

    cancellation.cancel();
    let result = tokio::time::timeout(Duration::from_secs(5), request)
        .await
        .expect("cancellation deadline")
        .expect("request task");

    let error = result.expect_err("cancelled while awaiting response");
    assert_eq!(error.to_string(), "OCI transfer cancelled");
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn head_transport_retry_budget_survives_authentication_exchange() {
    let server = FaultServer::start(|origin| {
        vec![
            Reply::Reset,
            Reply::Response(
                TestResponse::status(401, "Fixture", Vec::new()).with_header(
                    "WWW-Authenticate",
                    format!(
                        "Bearer realm=\"{origin}token\",service=\"fixture\",scope=\"repository:aos:pull\""
                    ),
                ),
            ),
            token_reply(),
            Reply::Reset,
            Reply::status(200),
        ]
    })
    .await;
    let client = server.client();

    let result = tokio::time::timeout(
        Duration::from_secs(5),
        client.send(
            Method::HEAD,
            client.url("v2/aos/blobs/sha256:fixture").expect("URL"),
            "repository:aos:pull",
            &HeaderMap::new(),
            None,
            &CancellationToken::new(),
        ),
    )
    .await
    .expect("request deadline");

    assert!(result.is_err());
    let requests = server.requests();
    assert_eq!(requests.len(), 4);
    assert_eq!(requests[2].method, "GET");
    assert!(requests[2].target.starts_with("/token?"));
    assert_eq!(requests[3].method, "HEAD");
    assert!(requests[3].target.starts_with("/v2/"));
    assert_eq!(
        requests[3].header("authorization"),
        Some("Bearer fixture-authorized-token")
    );
}

#[tokio::test]
async fn head_status_response_is_not_retried() {
    let server = FaultServer::start(|_| vec![Reply::status(503), Reply::status(200)]).await;
    let client = server.client();

    let response = client
        .send(
            Method::HEAD,
            client.url("v2/aos/blobs/sha256:fixture").expect("URL"),
            "repository:aos:pull",
            &HeaderMap::new(),
            None,
            &CancellationToken::new(),
        )
        .await
        .expect("status response");

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn bearer_token_get_recovers_once_with_identical_request() {
    let server = FaultServer::start(|_| vec![Reply::Reset, token_reply()]).await;
    let mut client = server.client();
    Arc::get_mut(&mut client.inner)
        .expect("unshared client")
        .seed_token = Some(zeroize::Zeroizing::new("fixture-seed".into()));

    let token = client
        .authorize(
            &token_challenge(&server.origin),
            &["repository:aos:pull".into()],
            &CancellationToken::new(),
            false,
        )
        .await
        .expect("recovered token exchange");

    assert_eq!(token.as_str(), "fixture-authorized-token");
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0], requests[1]);
    assert_eq!(requests[0].method, "GET");
    assert!(requests[0].target.starts_with("/token?"));
    assert_eq!(
        requests[0].header("authorization"),
        Some("Bearer fixture-seed")
    );
}

#[tokio::test]
async fn bearer_token_get_stops_after_two_resets() {
    let server = FaultServer::start(|_| vec![Reply::Reset, Reply::Reset, token_reply()]).await;

    let result = server
        .client()
        .authorize(
            &token_challenge(&server.origin),
            &["repository:aos:pull".into()],
            &CancellationToken::new(),
            false,
        )
        .await;

    assert!(result.is_err());
    assert_eq!(server.requests().len(), 2);
}

#[tokio::test]
async fn bearer_token_get_does_not_retry_status_responses() {
    let server = FaultServer::start(|_| vec![Reply::status(503), token_reply()]).await;

    let result = server
        .client()
        .authorize(
            &token_challenge(&server.origin),
            &["repository:aos:pull".into()],
            &CancellationToken::new(),
            false,
        )
        .await;

    assert!(result.is_err());
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn bearer_token_get_bounds_resets_during_https_establishment() {
    let server = FaultServer::start(|_| vec![Reply::Reset, Reply::Reset, Reply::status(200)]).await;
    let reference = RegistryReference::parse("fixture.invalid/aos:latest").expect("reference");
    let mut client = RegistryClient::new(&reference, None, None).expect("client");
    Arc::get_mut(&mut client.inner)
        .expect("unshared client")
        .http = reqwest::Client::builder()
        .proxy(reqwest::Proxy::https(&server.origin).expect("fixture proxy"))
        .build()
        .expect("HTTP transport");

    let error = client
        .authorize(
            &token_challenge("https://fixture.invalid/"),
            &["repository:aos:pull".into()],
            &CancellationToken::new(),
            false,
        )
        .await
        .expect_err("repeated establishment resets");

    assert!(
        error
            .downcast_ref::<reqwest::Error>()
            .expect("transport error")
            .is_connect()
    );
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert!(
        requests
            .iter()
            .all(|r| r.request_line() == "CONNECT fixture.invalid:443 HTTP/1.1")
    );
}

#[tokio::test]
async fn bearer_token_get_cancellation_does_not_dispatch_another_request() {
    let (consumed, observed) = tokio::sync::oneshot::channel();
    let server = FaultServer::start(|_| vec![Reply::Hold(consumed), token_reply()]).await;
    let client = server.client();
    let challenge = token_challenge(&server.origin);
    let cancellation = CancellationToken::new();
    let requested_cancellation = cancellation.clone();
    let request = tokio::spawn(async move {
        client
            .authorize(
                &challenge,
                &["repository:aos:pull".into()],
                &requested_cancellation,
                false,
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(5), observed)
        .await
        .expect("request deadline")
        .expect("request consumed");

    cancellation.cancel();
    let error = tokio::time::timeout(Duration::from_secs(5), request)
        .await
        .expect("cancellation deadline")
        .expect("request task")
        .expect_err("cancelled");

    assert_eq!(error.to_string(), "OCI transfer cancelled");
    assert_eq!(server.requests().len(), 1);
}

fn token_challenge(origin: &str) -> String {
    format!("Bearer realm=\"{origin}token\",service=\"fixture\",scope=\"repository:aos:pull\"")
}

fn token_reply() -> Reply {
    Reply::Response(
        TestResponse::status(200, "Fixture", br#"{"token":"fixture-authorized-token"}"#)
            .with_header("Content-Type", "application/json"),
    )
}

enum Reply {
    Reset,
    ResetAfter(Box<dyn FnOnce() + Send>),
    Hold(tokio::sync::oneshot::Sender<()>),
    Response(TestResponse),
}

impl Reply {
    fn status(status: u16) -> Self {
        Self::Response(TestResponse::status(status, "Fixture", Vec::new()))
    }
}

struct FaultServer {
    origin: String,
    requests: Arc<Mutex<Vec<CapturedRequest>>>,
    _server: TestHttpServer,
}

impl FaultServer {
    async fn start(replies: impl FnOnce(&str) -> Vec<Reply>) -> Self {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::clone(&requests);

        let server = TestHttpServer::serve_scripted(
            move |addr| {
                let origin = format!("http://{addr}/");
                replies(&origin)
            },
            move |reply, request, mut stream| {
                let observed = Arc::clone(&observed);
                async move {
                    observed.lock().expect("request observations").push(request);

                    match reply {
                        Reply::Reset => {
                            // Reset only after consuming the whole request, so the
                            // failure cannot be mistaken for an undispatched send.
                            rustix::net::sockopt::set_socket_linger(&stream, Some(Duration::ZERO))
                                .expect("reset linger");
                        }
                        Reply::ResetAfter(before) => {
                            before();
                            rustix::net::sockopt::set_socket_linger(&stream, Some(Duration::ZERO))
                                .expect("reset linger");
                        }
                        Reply::Hold(consumed) => {
                            consumed.send(()).expect("consumed request observer");
                            std::future::pending::<()>().await;
                        }
                        Reply::Response(response) => {
                            let wire = response.into_bytes();
                            stream.write_all(&wire).await.expect("response bytes");
                            let _ = stream.shutdown().await;
                        }
                    }
                }
            },
        )
        .await
        .expect("fault server");

        let origin = format!("{}/", server.base_url());
        Self {
            origin,
            requests,
            _server: server,
        }
    }

    fn client(&self) -> RegistryClient {
        let authority = self
            .origin
            .strip_prefix("http://")
            .expect("HTTP origin")
            .trim_end_matches('/');
        let reference =
            RegistryReference::parse(&format!("{authority}/aos:latest")).expect("reference");
        let mut client = RegistryClient::new(&reference, Some(&self.origin), None).expect("client");
        Arc::get_mut(&mut client.inner)
            .expect("unshared client")
            .http = reqwest::Client::builder()
            .http1_only()
            .redirect(Policy::none())
            .build()
            .expect("HTTP transport");
        client
    }

    fn requests(&self) -> Vec<CapturedRequest> {
        self.requests.lock().expect("request observations").clone()
    }
}

async fn assert_empty_upload_framing(version: Version) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let address = listener.local_addr().expect("listener address");
    let registry = Router::new().route(
        "/v2/aos/blobs/uploads/",
        post(|headers: HeaderMap, body: Bytes| async move {
            // Artifact Registry rejects an unframed empty upload with HTTP 411.
            if headers
                .get(CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok())
                != Some("0")
            {
                return StatusCode::LENGTH_REQUIRED;
            }
            if !body.is_empty() {
                return StatusCode::BAD_REQUEST;
            }

            StatusCode::ACCEPTED
        }),
    );
    let server = tokio::spawn(async move {
        axum::serve(listener, registry)
            .await
            .expect("registry server");
    });

    let reference =
        RegistryReference::parse(&format!("{address}/aos:latest")).expect("loopback reference");
    let origin = format!("http://{address}/");
    let mut client = RegistryClient::new(&reference, Some(&origin), None).expect("registry client");
    let transport = reqwest::Client::builder().redirect(Policy::none());
    let transport = if version == Version::HTTP_2 {
        transport.http2_prior_knowledge()
    } else {
        transport.http1_only()
    };
    Arc::get_mut(&mut client.inner)
        .expect("unshared client")
        .http = transport.build().expect("HTTP transport");

    let response = tokio::time::timeout(
        Duration::from_secs(5),
        client.send(
            Method::POST,
            client.url("v2/aos/blobs/uploads/").expect("upload URL"),
            "repository:aos:pull,push",
            &HeaderMap::new(),
            Some(Bytes::new()),
            &CancellationToken::new(),
        ),
    )
    .await;
    server.abort();

    let response = response.expect("request deadline").expect("upload request");
    assert_eq!(response.version(), version);
    assert_eq!(response.status(), StatusCode::ACCEPTED);
}
