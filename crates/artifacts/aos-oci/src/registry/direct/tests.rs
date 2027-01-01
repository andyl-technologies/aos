//! Actual HTTP allocation replay, credential custody and readiness refusal.

use std::sync::Mutex;

use aos_http::test_server::{CapturedRequest, TestHttpServer, TestResponse};
use aos_transfer::direct_upload::ProviderOptions;
use tokio::io::AsyncWriteExt as _;

use super::*;

const SCOPE: &str = "repository:aos:pull,push";

#[tokio::test]
async fn unsupported_platform_policy_probes_metadata_and_never_admits_direct_marker() {
    for marker in [None, Some("0"), Some("1"), Some("unknown")] {
        let server = Server::start(move |_| {
            let reply = Reply::status(404);
            vec![match marker {
                Some(marker) => reply
                    .header("Aos-Direct-Upload", marker)
                    .header("Aos-Registry-Id", "registry"),
                None => reply,
            }]
        })
        .await;
        let (client, _) = server.client();

        let result = super::super::push::ensure_legacy_policy_on_unsupported_platform(
            &client,
            client.url("v2/aos/blobs/sha256:0000000000000000000000000000000000000000000000000000000000000000").unwrap(),
            SCOPE,
            &tokio_util::sync::CancellationToken::new(),
        ).await;

        assert_eq!(result.is_ok(), marker.is_none());
        let requests = server.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method, "HEAD");
        assert!(requests[0].target.starts_with("/v2/aos/blobs/"));
        assert!(requests[0].body.is_empty());
        assert!(!requests.iter().any(|request| request.method == "POST"));
    }
}

struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    reset: bool,
    before: Option<Box<dyn FnOnce() + Send>>,
}

impl Reply {
    fn status(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
            reset: false,
            before: None,
        }
    }

    fn capabilities(caps: &DirectUploadCapabilities) -> Self {
        Self {
            body: serde_json::to_vec(caps).unwrap(),
            ..Self::status(200)
        }
    }

    fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    fn into_test_response(self) -> TestResponse {
        let mut response = TestResponse::status(self.status, "Fixture", self.body)
            .with_header("Content-Type", "application/json");
        for (name, value) in self.headers {
            response = response.with_header(name, value);
        }
        response
    }
}

struct Server {
    origin: String,
    requests: Arc<Mutex<Vec<CapturedRequest>>>,
    _server: TestHttpServer,
}

impl Server {
    async fn start(replies: impl FnOnce(&str) -> Vec<Reply>) -> Self {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::clone(&requests);

        let server = TestHttpServer::serve_scripted(
            move |addr| {
                let origin = format!("http://{addr}/");
                replies(&origin)
            },
            move |mut reply, request, mut stream| {
                let observed = Arc::clone(&observed);
                async move {
                    observed.lock().unwrap().push(request);
                    if let Some(before) = reply.before.take() {
                        before();
                    }
                    if reply.reset {
                        rustix::net::sockopt::set_socket_linger(&stream, Some(Duration::ZERO))
                            .unwrap();
                        return;
                    }
                    let wire = reply.into_test_response().into_bytes();
                    stream.write_all(&wire).await.unwrap();
                    let _ = stream.shutdown().await;
                }
            },
        )
        .await
        .unwrap();

        let origin = format!("{}/", server.base_url());
        Self {
            origin,
            requests,
            _server: server,
        }
    }

    fn client(&self) -> (RegistryClient, RegistryReference) {
        let authority = self
            .origin
            .trim_start_matches("http://")
            .trim_end_matches('/');
        let reference = RegistryReference::parse(&format!("{authority}/aos:latest")).unwrap();
        let client = RegistryClient::new(&reference, Some(&self.origin), None).unwrap();
        client
            .store_scoped_token(SCOPE, zeroize::Zeroizing::new("original-oci-token".into()))
            .unwrap();
        (client, reference)
    }

    fn requests(&self) -> Vec<CapturedRequest> {
        self.requests.lock().unwrap().clone()
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn capabilities() -> DirectUploadCapabilities {
    DirectUploadCapabilities {
        target: DirectCapabilitiesTarget::OciRepository {
            registry: "registry".into(),
            repository: "aos".into(),
        },
        requested_delivery_url: None,
        deployment_id: "deployment".into(),
        principal_id: "de".repeat(32),
        version: 1,
        capability: DIRECT_UPLOAD_CAPABILITY.into(),
        transfer_mode: DirectAdvertisedTransferMode::DirectRequired,
        config_generation: WireInteger::new(1),
        valid_until: WireInteger::new(now() + 600),
        maximum_control_bytes: MAX_DIRECT_CONTROL_BYTES as u32,
        maximum_batch_items: 64,
        maximum_batch_parts: 64,
        maximum_inline_items: 0,
        maximum_inline_object_bytes: WireInteger::new(0),
        maximum_object_bytes: WireInteger::new(MAX_DIRECT_OBJECT_BYTES),
        minimum_object_bytes: WireInteger::new(0),
        minimum_part_bytes: WireInteger::new(MIN_DIRECT_PART_BYTES),
        maximum_part_bytes: WireInteger::new(MAX_DIRECT_PART_BYTES),
        profiles: vec![DirectProviderProfile {
            placement_id: WireInteger::new(1),
            placement_resource_version: WireInteger::new(1),
            write_spec_version: WireInteger::new(1),
            binding_id: WireInteger::new(1),
            binding_resource_version: WireInteger::new(1),
            binding_write_revision: WireInteger::new(1),
            checksum_algorithm: DirectChecksumAlgorithm::Sha256,
            provider_origin: "https://provider.invalid".into(),
            profile_fingerprint: "af".repeat(32),
            private_policy_digest: "fe".repeat(32),
        }],
    }
}

fn authority(client: &RegistryClient, caps: DirectUploadCapabilities) -> DirectOciAuthority {
    DirectOciAuthority {
        authentication: Arc::new(OciAuthentication {
            client: client.clone(),
            scope: SCOPE.into(),
            probe: client.url("v2/aos/blobs/sha256:fixture").unwrap(),
            cancellation: CancellationToken::new(),
            hub_authentication: client.direct_options.authentication.clone(),
        }),
        proved: tokio::sync::Mutex::new(ProvedAllocationToken {
            token: zeroize::Zeroizing::new("original-oci-token".into()),
            valid_until: caps.valid_until.get(),
            checked: tokio::time::Instant::now(),
        }),
        capabilities: caps,
    }
}

fn descriptor() -> Descriptor {
    serde_json::from_value(serde_json::json!({
        "mediaType":"application/octet-stream", "digest":aos_oci_types::Sha256Digest::digest(b"private-object").to_string(), "size":14,
    })).unwrap()
}

#[tokio::test]
async fn coordinator_checks_object_bounds_before_oci_allocation_or_empty_begin() {
    use std::os::unix::fs::PermissionsExt as _;

    for minimum in [0, 1] {
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let empty_source = directory.path().join("empty-object");
        std::fs::write(&empty_source, []).unwrap();
        let server = Server::start(|_| vec![]).await;
        let hub = HubClient::connect_with_token(&server.origin, "original-oci-token").unwrap();
        let mut capabilities = capabilities();
        capabilities.minimum_object_bytes = WireInteger::new(minimum);
        capabilities.maximum_object_bytes = WireInteger::new(1);
        let coordinator = DirectUploadCoordinator::open(
            &hub,
            capabilities,
            &directory.path().join("direct.sqlite"),
            ProviderOptions::default(),
        )
        .await
        .unwrap();
        let empty_sha = aos_oci_types::Sha256Digest::digest(b"").encoded();

        let allocation = coordinator.prepare_oci_allocation(&empty_sha, 0).await;

        if minimum == 0 {
            assert!(allocation.unwrap().upload_id.is_none());
        } else {
            assert_eq!(allocation.unwrap_err(), DirectClientError::Invalid);
            let result = coordinator
                .stage_paths(vec![aos_hub_client::DirectStagePath {
                    source: empty_source,
                    expected_sha256: Some(empty_sha.clone()),
                    target: DirectUploadTarget::OciBlob {
                        upload_id: "retained-upload".into(),
                    },
                    phase: DirectDependencyPhase::Content,
                }])
                .await;
            assert_eq!(result, Err(DirectClientError::Invalid));
        }
        assert_eq!(
            coordinator
                .prepare_oci_allocation(&empty_sha, 2)
                .await
                .unwrap_err(),
            DirectClientError::Invalid
        );
        assert!(server.requests().is_empty());
    }
}

#[tokio::test]
async fn lost_allocation_reply_restart_replays_original_bodyless_uri_and_owner() {
    use std::os::unix::fs::PermissionsExt as _;

    let server = Server::start(|_| {
        vec![
            Reply {
                reset: true,
                ..Reply::status(202)
            },
            Reply::status(202).header("Docker-Upload-UUID", "retained-upload"),
        ]
    })
    .await;
    let (client, reference) = server.client();
    let caps = capabilities();
    let authority = authority(&client, caps.clone());
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = directory.path().join("direct.sqlite");
    let hub = HubClient::connect_with_token(&server.origin, "original-oci-token").unwrap();
    let coordinator =
        DirectUploadCoordinator::open(&hub, caps.clone(), &path, ProviderOptions::default())
            .await
            .unwrap();
    let descriptor = descriptor();

    assert!(
        allocate(
            &client,
            &reference,
            &descriptor,
            SCOPE,
            &coordinator,
            &authority,
            &CancellationToken::new()
        )
        .await
        .is_err()
    );
    let before = coordinator
        .prepare_oci_allocation(&descriptor.digest.encoded(), descriptor.size)
        .await
        .unwrap();
    assert!(before.upload_id.is_none());
    drop(coordinator);
    let coordinator = DirectUploadCoordinator::open(&hub, caps, &path, ProviderOptions::default())
        .await
        .unwrap();
    let result = allocate(
        &client,
        &reference,
        &descriptor,
        SCOPE,
        &coordinator,
        &authority,
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(result.as_deref(), Some("retained-upload"));
    assert_eq!(
        allocate(
            &client,
            &reference,
            &descriptor,
            SCOPE,
            &coordinator,
            &authority,
            &CancellationToken::new()
        )
        .await
        .unwrap(),
        result
    );
    let after = coordinator
        .prepare_oci_allocation(&descriptor.digest.encoded(), descriptor.size)
        .await
        .unwrap();
    assert_eq!(before.operation_id, after.operation_id);
    assert_eq!(before.byte_size, after.byte_size);

    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0], requests[1]);
    assert_eq!(requests[0].method, "POST");
    assert!(
        requests[0]
            .target
            .starts_with("/v2/aos/blobs/uploads/?digest=sha256%3A")
    );
    assert!(requests[0].target.contains(&format!(
        "&size=14&aos_operation_id={}",
        before.operation_id
    )));
    assert_eq!(requests[0].header("content-length"), Some("0"));
    assert!(
        requests
            .iter()
            .all(|r| r.body.is_empty() && !r.body_text().contains("private-object"))
    );
}

#[tokio::test]
async fn concurrent_shared_token_drift_never_replaces_proved_allocator_bearer() {
    let caps = capabilities();
    let mut changed = caps.clone();
    changed.principal_id = "aa".repeat(32);
    let installed = Arc::new(Mutex::new(None::<RegistryClient>));
    let replacement = installed.clone();
    let caps_for_server = caps.clone();
    let server = Server::start(move |_| {
        let mut proved = Reply::capabilities(&caps_for_server);
        proved.before = Some(Box::new(move || {
            replacement
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .store_scoped_token(
                    SCOPE,
                    zeroize::Zeroizing::new("different-actor-token".into()),
                )
                .unwrap();
        }));
        vec![
            Reply::status(404),
            proved,
            Reply::status(202),
            Reply::status(404),
            Reply::capabilities(&changed),
        ]
    })
    .await;
    let (client, _) = server.client();
    *installed.lock().unwrap() = Some(client.clone());
    let authority = authority(&client, caps);
    client
        .store_scoped_token(
            SCOPE,
            zeroize::Zeroizing::new("renewed-same-actor-token".into()),
        )
        .unwrap();
    let url = client
        .url(&format!(
            "v2/aos/blobs/uploads/?digest=sha256:fixture&size=14&aos_operation_id={}",
            "ab".repeat(32)
        ))
        .unwrap();

    assert_eq!(
        authority
            .post(&client, url.clone(), &CancellationToken::new())
            .await
            .unwrap()
            .0
            .status(),
        StatusCode::ACCEPTED
    );
    assert!(
        authority
            .post(&client, url, &CancellationToken::new())
            .await
            .is_err()
    );
    let requests = server.requests();
    assert_eq!(requests.len(), 5);
    assert_eq!(requests[2].method, "POST");
    assert!(requests[2].target.starts_with("/v2/aos/blobs/uploads/"));
    assert_eq!(
        requests[2].header("authorization"),
        Some("Bearer renewed-same-actor-token")
    );
    assert_ne!(
        requests[2].header("authorization"),
        Some("Bearer different-actor-token")
    );
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.method == "POST" && r.target.starts_with("/v2/"))
            .count(),
        1
    );
}

#[tokio::test]
async fn denied_allocator_reproves_original_actor_then_replays_identical_uri() {
    let caps = capabilities();
    let caps_for_server = caps.clone();
    let server = Server::start(move |origin| {
        let challenge =
            format!("Bearer realm=\"{origin}token\",service=\"registry\",scope=\"{SCOPE}\"");
        vec![
            Reply::status(401),
            Reply::status(401).header("WWW-Authenticate", challenge),
            Reply {
                body: br#"{"token":"renewed-oci-token"}"#.to_vec(),
                ..Reply::status(200)
            },
            Reply::status(404),
            Reply::capabilities(&caps_for_server),
            Reply::status(202),
        ]
    })
    .await;
    let (client, _) = server.client();
    let authority = authority(&client, caps);
    let url = client
        .url(&format!(
            "v2/aos/blobs/uploads/?digest=sha256:fixture&size=14&aos_operation_id={}",
            "ab".repeat(32)
        ))
        .unwrap();

    assert_eq!(
        authority
            .post(&client, url, &CancellationToken::new())
            .await
            .unwrap()
            .0
            .status(),
        StatusCode::ACCEPTED
    );
    let requests = server.requests();
    assert_eq!(requests.len(), 6);
    assert_eq!(requests[0].request_line(), requests[5].request_line());
    assert_eq!(
        requests[0].header("authorization"),
        Some("Bearer original-oci-token")
    );
    assert_eq!(
        requests[4].header("authorization"),
        Some("Bearer renewed-oci-token")
    );
    assert_eq!(
        requests[5].header("authorization"),
        Some("Bearer renewed-oci-token")
    );
    assert!(requests[0].body.is_empty() && requests[5].body.is_empty());
}

#[tokio::test]
async fn positive_readiness_unavailable_capabilities_never_sends_legacy_bytes() {
    let server = Server::start(|_| {
        vec![
            Reply::status(404)
                .header("Aos-Direct-Upload", "1")
                .header("Aos-Registry-Id", "registry"),
            Reply::status(404),
            Reply::status(503),
        ]
    })
    .await;
    let (client, reference) = server.client();
    let directory = tempfile::tempdir().unwrap();
    let options = PushOptions::native(directory.path().to_owned(), directory.path().join("state"));

    assert!(
        upload_blobs_if_required(&client, &reference, &[descriptor()], SCOPE, &options)
            .await
            .is_err()
    );
    let requests = server.requests();
    assert_eq!(requests.len(), 3);
    assert!(
        requests[..2]
            .iter()
            .all(|r| r.method == "HEAD" && r.target.starts_with("/v2/"))
    );
    assert_eq!(requests[2].method, "POST");
    assert_eq!(
        requests[2].target,
        "/aos.hub.v1.DirectUploadService/GetCapabilities"
    );
    assert!(requests.iter().all(|r| r.method != "PATCH"
        && r.method != "PUT"
        && !r.body_text().contains("private-object")));
}

#[tokio::test]
async fn readiness_is_positive_closed_and_registry_stable() {
    let server = Server::start(|_| {
        vec![
            Reply::status(404),
            Reply::status(404)
                .header("Aos-Direct-Upload", "1")
                .header("Aos-Registry-Id", "registry"),
            Reply::status(404)
                .header("Aos-Direct-Upload", "1")
                .header("Aos-Registry-Id", "changed"),
            Reply::status(404)
                .header("Aos-Direct-Upload", "1")
                .header("Aos-Direct-Upload", "1")
                .header("Aos-Registry-Id", "registry"),
        ]
    })
    .await;
    let (client, _) = server.client();
    let url = client.url("v2/aos/blobs/sha256:fixture").unwrap();
    let token = CancellationToken::new();

    client
        .send(
            Method::HEAD,
            url.clone(),
            SCOPE,
            &HeaderMap::new(),
            None,
            &token,
        )
        .await
        .unwrap();
    assert!(client.inner.direct_registry.lock().unwrap().is_none());
    client
        .send(
            Method::HEAD,
            url.clone(),
            SCOPE,
            &HeaderMap::new(),
            None,
            &token,
        )
        .await
        .unwrap();
    assert_eq!(
        client.inner.direct_registry.lock().unwrap().as_deref(),
        Some("registry")
    );
    assert!(
        client
            .send(
                Method::HEAD,
                url.clone(),
                SCOPE,
                &HeaderMap::new(),
                None,
                &token
            )
            .await
            .is_err()
    );
    assert!(
        client
            .send(Method::HEAD, url, SCOPE, &HeaderMap::new(), None, &token)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn manifest_shared_token_drift_preserves_proved_actor_and_refuses_changed_actor() {
    let caps = capabilities();
    let mut changed = caps.clone();
    changed.principal_id = "aa".repeat(32);
    let installed = Arc::new(Mutex::new(None::<RegistryClient>));
    let replacement = installed.clone();
    let caps_for_server = caps.clone();
    let server = Server::start(move |_| {
        let mut proved = Reply::capabilities(&caps_for_server);
        proved.before = Some(Box::new(move || {
            replacement
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .store_scoped_token(
                    SCOPE,
                    zeroize::Zeroizing::new("different-actor-token".into()),
                )
                .unwrap();
        }));
        vec![
            Reply::status(404),
            proved,
            Reply::status(201),
            Reply::status(404),
            Reply::capabilities(&changed),
        ]
    })
    .await;
    let (client, _) = server.client();
    *installed.lock().unwrap() = Some(client.clone());
    let authority = authority(&client, caps);
    client
        .store_scoped_token(
            SCOPE,
            zeroize::Zeroizing::new("renewed-same-actor-token".into()),
        )
        .unwrap();
    let url = client.url("v2/aos/manifests/latest").unwrap();
    let body = Bytes::from_static(b"exact-original-manifest");

    assert_eq!(
        authority
            .put_manifest(
                &client,
                url.clone(),
                &HeaderMap::new(),
                body.clone(),
                &CancellationToken::new()
            )
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
    assert!(
        authority
            .put_manifest(
                &client,
                url,
                &HeaderMap::new(),
                body,
                &CancellationToken::new()
            )
            .await
            .is_err()
    );

    let requests = server.requests();
    assert_eq!(requests.len(), 5);
    assert_eq!(requests[2].method, "PUT");
    assert_eq!(requests[2].target, "/v2/aos/manifests/latest");
    assert_eq!(
        requests[2].header("authorization"),
        Some("Bearer renewed-same-actor-token")
    );
    assert_eq!(requests[2].body, b"exact-original-manifest");
    assert_ne!(
        requests[2].header("authorization"),
        Some("Bearer different-actor-token")
    );
    assert_eq!(requests.iter().filter(|r| r.method == "PUT").count(), 1);
}

#[tokio::test]
async fn denied_manifest_renews_genuine_realm_and_preserves_exact_document_reference() {
    let caps = capabilities();
    let caps_for_server = caps.clone();
    let server = Server::start(move |origin| {
        let challenge =
            format!("Bearer realm=\"{origin}token\",service=\"registry\",scope=\"{SCOPE}\"");
        vec![
            Reply::status(401),
            Reply::status(401).header("WWW-Authenticate", challenge),
            Reply {
                body: br#"{"token":"renewed-oci-token"}"#.to_vec(),
                ..Reply::status(200)
            },
            Reply::status(404),
            Reply::capabilities(&caps_for_server),
            Reply::status(201),
        ]
    })
    .await;
    let (client, _) = server.client();
    let authority = authority(&client, caps);
    let url = client.url("v2/aos/manifests/latest").unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        "content-type",
        "application/vnd.oci.image.index.v1+json".parse().unwrap(),
    );

    assert_eq!(
        authority
            .put_manifest(
                &client,
                url,
                &headers,
                Bytes::from_static(b"exact-original-manifest"),
                &CancellationToken::new()
            )
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );

    let requests = server.requests();
    assert_eq!(requests.len(), 6);
    assert_eq!(requests[0].request_line(), requests[5].request_line());
    assert_eq!(
        requests[0].header("authorization"),
        Some("Bearer original-oci-token")
    );
    assert_eq!(
        requests[5].header("authorization"),
        Some("Bearer renewed-oci-token")
    );
    for request in [&requests[0], &requests[5]] {
        assert_eq!(request.body, b"exact-original-manifest");
        assert_eq!(
            request.header("content-type"),
            Some("application/vnd.oci.image.index.v1+json")
        );
    }
}

#[tokio::test]
async fn manifest_document_bound_is_enforced_before_network_and_accepts_exact_limit() {
    let server = Server::start(|_| vec![Reply::status(201)]).await;
    let (client, _) = server.client();
    let authority = authority(&client, capabilities());
    let url = client.url("v2/aos/manifests/latest").unwrap();
    for path in [
        "v2/other/manifests/latest",
        "v2/aos/manifests/latest?unexpected=1",
    ] {
        assert!(
            authority
                .put_manifest(
                    &client,
                    client.url(path).unwrap(),
                    &HeaderMap::new(),
                    Bytes::from_static(b"document"),
                    &CancellationToken::new()
                )
                .await
                .is_err()
        );
    }

    assert!(
        authority
            .put_manifest(
                &client,
                url.clone(),
                &HeaderMap::new(),
                Bytes::from(vec![b'x'; 4 * 1024 * 1024 + 1]),
                &CancellationToken::new()
            )
            .await
            .is_err()
    );
    assert!(server.requests.lock().unwrap().is_empty());
    assert_eq!(
        authority
            .put_manifest(
                &client,
                url,
                &HeaderMap::new(),
                Bytes::from(vec![b'x'; 4 * 1024 * 1024]),
                &CancellationToken::new()
            )
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );

    let requests = server.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].body.len(), 4 * 1024 * 1024);
}

#[tokio::test]
async fn local_stage_paths_refuses_fifo_before_any_control_or_provider_effect() {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};

    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let fifo = directory.path().join("source.fifo");
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    )
    .unwrap();
    let server = Server::start(|_| vec![]).await;
    let hub = HubClient::connect_with_token(&server.origin, "original-oci-token").unwrap();
    let metrics = Arc::new(aos_transfer::direct_upload::DirectTransferMetrics::default());
    let options = aos_hub_client::DirectUploadOptions {
        journal: Some(directory.path().join("direct.sqlite")),
        metrics: metrics.clone(),
        ..Default::default()
    };
    let opened = options.open(&hub, capabilities()).await;
    if !aos_fs::is_root_ancestor_trusted() {
        // Custody must refuse a foreign sandbox root before opening any source.
        assert_eq!(opened.unwrap_err(), DirectClientError::Checkpoint);
        assert!(!directory.path().join("direct.sqlite").exists());
        assert!(server.requests().is_empty());
        assert_eq!(metrics.snapshot().provider_attempts, 0);
        return;
    }
    let coordinator = opened.unwrap();

    let result = tokio::time::timeout(
        Duration::from_secs(1),
        coordinator.stage_paths(vec![aos_hub_client::DirectStagePath {
            source: fifo.clone(),
            expected_sha256: None,
            target: DirectUploadTarget::OciBlob {
                upload_id: "retained-upload".into(),
            },
            phase: DirectDependencyPhase::Content,
        }]),
    )
    .await;
    if result.is_err() {
        // Permit a defective blocking opener to finish after the timeout.
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
            .open(&fifo);
    }

    assert_eq!(result.unwrap().unwrap_err(), DirectClientError::Invalid);
    assert!(server.requests().is_empty());
    let observed = metrics.snapshot();
    use aos_transfer::direct_upload::DirectControlKind::*;
    for kind in [
        Capabilities,
        Begin,
        Status,
        Grant,
        Report,
        Complete,
        Abort,
        Identity,
        ManifestBegin,
        ManifestAppend,
        ManifestSeal,
        PublicationCommit,
        MetadataRead,
    ] {
        assert_eq!(observed.control_attempts(kind), 0);
    }
    assert_eq!(observed.provider_attempts, 0);
    assert_eq!(observed.acknowledged_payload_bytes, 0);
}

#[tokio::test]
async fn split_distribution_and_hub_control_origins_route_direct_rpcs_to_control_origin() {
    use std::os::unix::fs::PermissionsExt as _;

    let caps = capabilities();
    let caps_for_control = caps.clone();

    // Distribution origin serves /v2/* only and advertises direct readiness.
    let distribution = Server::start(|origin| {
        let challenge =
            format!("Bearer realm=\"{origin}v2/token\",service=\"cdn\",scope=\"{SCOPE}\"");
        vec![
            Reply::status(401).header("WWW-Authenticate", challenge),
            Reply {
                body: br#"{"token":"oci-distribution-token"}"#.to_vec(),
                ..Reply::status(200)
            },
            Reply::status(404)
                .header("Aos-Direct-Upload", "1")
                .header("Aos-Registry-Id", "registry"),
            Reply::status(404)
                .header("Aos-Direct-Upload", "1")
                .header("Aos-Registry-Id", "registry"),
            // Stop at allocation so we inspect both origins without touching R2.
            Reply::status(409),
        ]
    })
    .await;

    // Separate Hub control-plane origin serves DirectUploadService/*.
    let control = Server::start(move |_| vec![Reply::capabilities(&caps_for_control)]).await;

    let authority_str = distribution
        .origin
        .trim_start_matches("http://")
        .trim_end_matches('/');
    let reference = RegistryReference::parse(&format!("{authority_str}/aos:latest")).unwrap();
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let direct_options = aos_hub_client::DirectUploadOptions {
        journal: Some(directory.path().join("split-direct.sqlite")),
        ..Default::default()
    };
    let client = RegistryClient::new(
        &reference,
        Some(&distribution.origin),
        Some("distribution-seed-token".into()),
    )
    .unwrap()
    .with_direct_upload_options(direct_options)
    .with_direct_control_origin(&control.origin, Some("hub-control-jwt".into()))
    .unwrap();
    let options = PushOptions::native(directory.path().to_owned(), directory.path().join("state"));

    let _ = upload_blobs_if_required(&client, &reference, &[descriptor()], SCOPE, &options).await;

    // Hub control origin received GetCapabilities with the Hub control JWT.
    let control_requests = control.requests();
    assert_eq!(control_requests.len(), 1);
    assert_eq!(control_requests[0].method, "POST");
    assert_eq!(
        control_requests[0].target,
        "/aos.hub.v1.DirectUploadService/GetCapabilities"
    );
    assert_eq!(
        control_requests[0].header("authorization"),
        Some("Bearer hub-control-jwt")
    );

    // Distribution origin never received DirectUploadService/*; its /v2/token
    // used the Distribution seed token and its /v2/ blobs/uploads used the OCI
    // bearer token.
    let dist_requests = distribution.requests();
    assert!(
        dist_requests.iter().all(|request| !request
            .target
            .starts_with("/aos.hub.v1.DirectUploadService/")),
        "DirectUploadService RPCs must not hit the Distribution origin"
    );
    assert_eq!(dist_requests[1].method, "GET");
    assert!(dist_requests[1].target.starts_with("/v2/token?"));
    assert_eq!(
        dist_requests[1].header("authorization"),
        Some("Bearer distribution-seed-token")
    );
    if let Some(alloc) = dist_requests.iter().find(|request| {
        request.method == "POST" && request.target.starts_with("/v2/aos/blobs/uploads/")
    }) {
        assert_eq!(
            alloc.header("authorization"),
            Some("Bearer oci-distribution-token")
        );
    }
}

#[tokio::test]
async fn split_control_origin_without_credentials_fails_closed_without_leaking_oci_token() {
    let distribution = Server::start(|_| {
        vec![
            Reply::status(404)
                .header("Aos-Direct-Upload", "1")
                .header("Aos-Registry-Id", "registry"),
            Reply::status(404)
                .header("Aos-Direct-Upload", "1")
                .header("Aos-Registry-Id", "registry"),
        ]
    })
    .await;
    let control = Server::start(|_| vec![]).await;

    let authority_str = distribution
        .origin
        .trim_start_matches("http://")
        .trim_end_matches('/');
    let reference = RegistryReference::parse(&format!("{authority_str}/aos:latest")).unwrap();
    let client = RegistryClient::new(&reference, Some(&distribution.origin), None)
        .unwrap()
        .with_direct_control_origin(&control.origin, None)
        .unwrap();
    client
        .store_scoped_token(SCOPE, zeroize::Zeroizing::new("oci-only-token".into()))
        .unwrap();
    let directory = tempfile::tempdir().unwrap();
    let options = PushOptions::native(directory.path().to_owned(), directory.path().join("state"));

    assert!(
        upload_blobs_if_required(&client, &reference, &[descriptor()], SCOPE, &options)
            .await
            .is_err()
    );
    assert!(
        control.requests().is_empty(),
        "OCI bearer token must never be sent to an uncredentialed split Hub control origin"
    );
}

#[tokio::test]
async fn same_origin_seed_token_authenticates_direct_control_while_scoped_token_authenticates_v2() {
    let caps = capabilities();
    let server = Server::start(move |origin| {
        let challenge =
            format!("Bearer realm=\"{origin}v2/token\",service=\"hub\",scope=\"{SCOPE}\"");
        vec![
            Reply::status(401).header("WWW-Authenticate", challenge),
            Reply {
                body: br#"{"token":"scoped-oci-token"}"#.to_vec(),
                ..Reply::status(200)
            },
            Reply::status(404)
                .header("Aos-Direct-Upload", "1")
                .header("Aos-Registry-Id", "registry"),
            Reply::status(404)
                .header("Aos-Direct-Upload", "1")
                .header("Aos-Registry-Id", "registry"),
            Reply::capabilities(&caps),
            Reply::status(409),
        ]
    })
    .await;

    let authority_str = server
        .origin
        .trim_start_matches("http://")
        .trim_end_matches('/');
    let reference = RegistryReference::parse(&format!("{authority_str}/aos:latest")).unwrap();
    let client = RegistryClient::new(
        &reference,
        Some(&server.origin),
        Some("hub-seed-jwt".into()),
    )
    .unwrap();
    let directory = tempfile::tempdir().unwrap();
    let options = PushOptions::native(directory.path().to_owned(), directory.path().join("state"));

    let _ = upload_blobs_if_required(&client, &reference, &[descriptor()], SCOPE, &options).await;

    let requests = server.requests();
    let caps_request = requests
        .iter()
        .find(|r| r.target == "/aos.hub.v1.DirectUploadService/GetCapabilities")
        .expect("GetCapabilities request");
    assert_eq!(
        caps_request.header("authorization"),
        Some("Bearer hub-seed-jwt")
    );
}

#[tokio::test]
async fn direct_blob_allocation_201_skips_reupload_after_exact_head_verification() {
    use std::os::unix::fs::PermissionsExt as _;

    let desc = descriptor();
    let digest = desc.digest.to_string();
    let size = desc.size.to_string();
    let caps = capabilities();
    let server = Server::start(move |_| {
        vec![
            // Initial readiness probe.
            Reply::status(200)
                .header("Aos-Direct-Upload", "1")
                .header("Aos-Registry-Id", "registry")
                .header("Docker-Content-Digest", digest.clone())
                .header("Content-Length", size.clone()),
            // OciAuthentication::owned_credentials HEAD probe.
            Reply::status(200)
                .header("Aos-Direct-Upload", "1")
                .header("Aos-Registry-Id", "registry")
                .header("Docker-Content-Digest", digest.clone())
                .header("Content-Length", size.clone()),
            // DirectUploadService/GetCapabilities.
            Reply::capabilities(&caps),
            // POST /v2/aos/blobs/uploads/?digest=...&size=...&aos_operation_id=...
            // returns 201 Created because the verified blob already exists.
            Reply::status(201)
                .header("Docker-Content-Digest", digest.clone())
                .header("Content-Length", "0"),
            // Post-201 reuse verification HEAD with the exact same proved token.
            Reply::status(200)
                .header("Docker-Content-Digest", digest)
                .header("Content-Length", size),
        ]
    })
    .await;

    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let (client, reference) = server.client();
    let client = client.with_direct_upload_options(aos_hub_client::DirectUploadOptions {
        journal: Some(directory.path().join("direct.sqlite")),
        ..Default::default()
    });
    let options = PushOptions::native(directory.path().to_owned(), directory.path().join("state"));

    let authority = upload_blobs_if_required(&client, &reference, &[desc], SCOPE, &options)
        .await
        .expect("already-present direct blob must succeed without re-upload");
    assert!(authority.is_some());

    let requests = server.requests();
    assert_eq!(requests.len(), 5);
    assert_eq!(requests[3].method, "POST");
    assert!(requests[3].target.starts_with("/v2/aos/blobs/uploads/"));
    assert_eq!(requests[4].method, "HEAD");
    assert!(requests[4].target.starts_with("/v2/aos/blobs/sha256:"));
    assert_eq!(
        requests[3].header("authorization"),
        requests[4].header("authorization")
    );
    assert!(
        !requests
            .iter()
            .any(|request| request.target.contains("/BeginDirectUpload")
                || request.target.contains("/CompleteDirectUpload")
                || request.method == "PATCH"
                || request.method == "PUT")
    );
}
