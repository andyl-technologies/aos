//! Unit tests for native core-port adapters.

use aos_hub_service::surface_write as core_sw;
use sha2::{Digest as _, Sha256};

use super::*;

#[cfg(test)]
mod cloudflare_control_plane_tests {
    use super::*;
    use aos_hub_service::topology_probe::CloudflareControlPlaneClient as _;

    #[tokio::test]
    async fn cloudflare_api_token_is_never_rendered_in_errors() {
        let token = "super-secret-cloudflare-token";
        let client = CloudflareControlPlaneClient::new(token.to_string())
            .await
            .unwrap();
        let error = client.get("/not-a-cloudflare-api-path").await.unwrap_err();
        assert!(!format!("{error:#}").contains(token));
    }
}

#[cfg(test)]
mod multipart_tests {
    use super::*;
    use core_sw::SurfaceWrite as _;

    #[test]
    fn s3_presigned_redirect_origin_is_exact() {
        let original = url::Url::parse("https://s3.example:443/bucket/key?signature=one").unwrap();
        let same = url::Url::parse("https://s3.example/bucket/other?signature=two").unwrap();
        let changed_host = url::Url::parse("https://other.example/bucket/key").unwrap();
        let changed_scheme = url::Url::parse("http://s3.example/bucket/key").unwrap();
        assert_eq!(url_origin(&original), url_origin(&same));
        assert_ne!(url_origin(&original), url_origin(&changed_host));
        assert_ne!(url_origin(&original), url_origin(&changed_scheme));
    }

    #[tokio::test]
    async fn request_transport_errors_omit_provider_urls() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            drop(stream);
        });
        let marker = "signed-capability-marker";
        let url = format!("http://{address}/object?X-Amz-Signature={marker}");
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let error = send_without_request_url(client.get(url)).await.unwrap_err();
        peer.await.unwrap();

        let request_error = error.downcast_ref::<reqwest::Error>().unwrap();
        assert!(request_error.url().is_none());
        assert!(!format!("{error:#}").contains(marker));
    }

    #[test]
    fn s3_delete_success_is_only_an_if_match_acknowledgment() {
        let outcome = s3_conditional_delete_outcome(
            reqwest::StatusCode::NO_CONTENT,
            "\"inventory-etag\"".into(),
            "oci/blobs/sha256/object",
        )
        .unwrap();
        assert_eq!(
            outcome,
            core_sw::SurfaceDeleteOutcome::ConditionalDeleteAcknowledged {
                etag: "\"inventory-etag\"".into()
            }
        );
    }

    #[test]
    fn native_placement_io_retries_only_known_transient_kinds() {
        use aos_hub_service::placement_read::ReadFailureClass;
        use aos_hub_service::placement_read::classify_read_error;

        for kind in [
            std::io::ErrorKind::Interrupted,
            std::io::ErrorKind::TimedOut,
            std::io::ErrorKind::WouldBlock,
            std::io::ErrorKind::ConnectionReset,
        ] {
            let error = crate::fetch::local_fs_io_error("test read", std::io::Error::from(kind));
            assert_eq!(
                classify_read_error(&native_placement_read_error(error)),
                ReadFailureClass::Retryable,
                "{kind:?}"
            );
        }
        for kind in [
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::InvalidInput,
            std::io::ErrorKind::Other,
        ] {
            let error = crate::fetch::local_fs_io_error("test read", std::io::Error::from(kind));
            assert_eq!(
                classify_read_error(&native_placement_read_error(error)),
                ReadFailureClass::Terminal,
                "{kind:?}"
            );
        }
        assert_eq!(
            classify_read_error(&native_placement_read_error(anyhow::anyhow!("unknown"))),
            ReadFailureClass::Terminal
        );
    }

    #[tokio::test]
    async fn local_fs_multipart_assembles_in_order_and_matches_single_write() {
        let dir = tempfile::tempdir().unwrap();
        let w = LocalFsWrite::new(dir.path().to_path_buf());
        let path = "nar/sha256-test.nar.zst";

        assert_eq!(w.multipart_protocol_version(), Some(1));

        let upload_id = w.create_multipart(path).await.unwrap();
        // Upload out of order; complete must reassemble by part_number.
        let p2 = w.upload_part(path, &upload_id, 2, b"-world").await.unwrap();
        let p1 = w.upload_part(path, &upload_id, 1, b"hello").await.unwrap();
        let p3 = w.upload_part(path, &upload_id, 3, b"-again").await.unwrap();
        w.complete_multipart(path, &upload_id, &[p3, p1, p2])
            .await
            .unwrap();

        let assembled = tokio::fs::read(dir.path().join(path)).await.unwrap();
        assert_eq!(assembled, b"hello-world-again");

        // Parity: a single write() of the same bytes yields identical content.
        let single = "nar/single.nar.zst";
        w.write(single, b"hello-world-again").await.unwrap();
        assert_eq!(
            tokio::fs::read(dir.path().join(single)).await.unwrap(),
            assembled
        );

        // The staging dir is removed on completion.
        assert!(!dir.path().join(".uploads").join(&upload_id).exists());
        assert_eq!(
            w.abort_multipart(path, &upload_id).await.unwrap(),
            aos_hub_model::storage::MultipartAbortOutcome::PossiblyCompleted
        );
        w.settle_multipart(path, &upload_id).await.unwrap();
        assert_eq!(
            w.abort_multipart(path, &upload_id).await.unwrap(),
            aos_hub_model::storage::MultipartAbortOutcome::Absent
        );
    }

    #[tokio::test]
    async fn local_fs_multipart_rejects_non_uuid_upload_id() {
        let dir = tempfile::tempdir().unwrap();
        let w = LocalFsWrite::new(dir.path().to_path_buf());
        // A non-UUID upload id (path-injection attempt) is rejected, not joined.
        assert!(w.upload_part("nar/x", "../escape", 1, b"x").await.is_err());
        assert!(w.abort_multipart("nar/x", "../escape").await.is_err());
    }

    #[tokio::test]
    async fn local_fs_multipart_abort_distinguishes_confirmed_absence() {
        let dir = tempfile::tempdir().unwrap();
        let w = LocalFsWrite::new(dir.path().to_path_buf());
        let upload_id = w.create_multipart("nar/x").await.unwrap();
        assert_eq!(
            w.abort_multipart("nar/x", &upload_id).await.unwrap(),
            aos_hub_model::storage::MultipartAbortOutcome::Aborted
        );
        assert_eq!(
            w.abort_multipart("nar/x", &upload_id).await.unwrap(),
            aos_hub_model::storage::MultipartAbortOutcome::Absent
        );
    }

    #[tokio::test]
    async fn local_fs_completion_marker_is_durable_before_visible_rename() {
        let dir = tempfile::tempdir().unwrap();
        let w = LocalFsWrite::new(dir.path().to_path_buf())
            .with_durability_failure("completion-marker-synced");
        let path = "nar/durable-before-rename.nar";
        let upload_id = w.create_multipart(path).await.unwrap();
        let part = w
            .upload_part(path, &upload_id, 1, b"payload")
            .await
            .unwrap();

        assert!(
            w.complete_multipart(path, &upload_id, &[part])
                .await
                .is_err()
        );
        assert!(!dir.path().join(path).exists());
        assert!(w.multipart_terminal_marker(&upload_id).exists());
        assert_eq!(
            w.abort_multipart(path, &upload_id).await.unwrap(),
            aos_hub_model::storage::MultipartAbortOutcome::PossiblyCompleted
        );
    }

    #[tokio::test]
    async fn local_fs_visible_rename_is_synced_before_staging_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let w = LocalFsWrite::new(dir.path().to_path_buf())
            .with_durability_failure("destination-synced");
        let path = "nar/durable-after-rename.nar";
        let upload_id = w.create_multipart(path).await.unwrap();
        let part = w
            .upload_part(path, &upload_id, 1, b"payload")
            .await
            .unwrap();

        assert!(
            w.complete_multipart(path, &upload_id, &[part])
                .await
                .is_err()
        );
        assert_eq!(
            tokio::fs::read(dir.path().join(path)).await.unwrap(),
            b"payload"
        );
        assert!(w.multipart_terminal_marker(&upload_id).exists());
        assert!(w.parts_dir(&upload_id).exists());
    }

    #[tokio::test]
    async fn http_relay_mailer_posts_json_and_bearer_token() {
        use aos_hub_service::auth::magic::Mailer as _;
        use axum::Router;
        use axum::extract::State;
        use axum::http::{HeaderMap, StatusCode};
        use axum::routing::post;
        use std::sync::Mutex;

        let captured = Arc::new(Mutex::new(Vec::<(Option<String>, serde_json::Value)>::new()));
        let app = Router::new()
            .route(
                "/send",
                post(
                    |State(captured): State<
                        Arc<Mutex<Vec<(Option<String>, serde_json::Value)>>>,
                    >,
                     headers: HeaderMap,
                     axum::Json(payload): axum::Json<serde_json::Value>| async move {
                        let auth = headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        captured.lock().unwrap().push((auth, payload));
                        StatusCode::ACCEPTED
                    },
                ),
            )
            .with_state(Arc::clone(&captured));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mailer = HttpRelayMailer::new(
            reqwest::Client::new(),
            format!("http://{addr}/send"),
            Some("relay-secret-token".into()),
            Some("noreply@hub.example".into()),
        )
        .unwrap();
        mailer
            .send_magic_link("alice@example.com", "https://hub.example/login?token=abc")
            .await
            .unwrap();

        let entries = captured.lock().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0.as_deref(), Some("Bearer relay-secret-token"));
        assert_eq!(entries[0].1["from"], "noreply@hub.example");
        assert_eq!(entries[0].1["to"], "alice@example.com");
        server.abort();
    }

    #[tokio::test]
    async fn native_maintenance_queue_enqueues_and_delivers_jobs() {
        use aos_hub_service::jobs::{Job, Queue as _};

        let (queue, mut rx) = NativeMaintenanceQueue::bounded(4);
        queue.enqueue(&Job::RunTopologyProbes).await.unwrap();
        queue.enqueue(&Job::RunCacheGc).await.unwrap();
        assert_eq!(rx.recv().await, Some(Job::RunTopologyProbes));
        assert_eq!(rx.recv().await, Some(Job::RunCacheGc));
    }

    #[tokio::test]
    async fn s3_credential_probe_detects_if_none_match_conditional_write_support() {
        use aos_hub_service::topology_probe::StorageCredentialProbeProvider as _;
        use axum::Router;
        use axum::extract::{Request, State};
        use axum::http::StatusCode;
        use axum::response::IntoResponse;
        use std::collections::HashSet;
        use std::sync::Mutex;

        struct MockS3 {
            enforce_if_none_match: bool,
            objects: Mutex<HashSet<String>>,
        }

        async fn handler(State(s3): State<Arc<MockS3>>, req: Request) -> impl IntoResponse {
            let method = req.method().clone();
            let path = req.uri().path().to_string();
            let query = req.uri().query().unwrap_or_default().to_string();
            let if_none_match = req
                .headers()
                .get(axum::http::header::IF_NONE_MATCH)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);

            match method {
                axum::http::Method::GET if query.contains("uploads") => (
                    StatusCode::OK,
                    r#"<ListMultipartUploadsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><IsTruncated>false</IsTruncated></ListMultipartUploadsResult>"#,
                )
                    .into_response(),
                axum::http::Method::POST if query.contains("uploads") => (
                    StatusCode::OK,
                    r#"<InitiateMultipartUploadResult><UploadId>up-123</UploadId></InitiateMultipartUploadResult>"#,
                )
                    .into_response(),
                axum::http::Method::DELETE => {
                    s3.objects.lock().unwrap().remove(&path);
                    StatusCode::NO_CONTENT.into_response()
                }
                axum::http::Method::PUT => {
                    let mut guard = s3.objects.lock().unwrap();
                    let exists = guard.contains(&path);
                    if s3.enforce_if_none_match && if_none_match.as_deref() == Some("*") && exists {
                        return StatusCode::PRECONDITION_FAILED.into_response();
                    }
                    guard.insert(path);
                    StatusCode::OK.into_response()
                }
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        }

        struct FixedSecret(String);
        #[async_trait]
        impl SecretVersionResolver for FixedSecret {
            async fn resolve(&self, _version_ref: &str) -> Result<ResolvedSecretVersion> {
                Ok(ResolvedSecretVersion::from_zeroizing(
                    zeroize::Zeroizing::new(self.0.as_bytes().to_vec()),
                ))
            }
        }

        let secret_text = "AKIAEXAMPLE:secretkeyvalue:us-east-1".to_string();
        let fingerprint = hex::encode(Sha256::digest(secret_text.as_bytes()));

        for enforce in [true, false] {
            let mock = Arc::new(MockS3 {
                enforce_if_none_match: enforce,
                objects: Mutex::new(HashSet::new()),
            });
            let app = Router::new()
                .fallback(handler)
                .with_state(Arc::clone(&mock));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });

            let binding = aos_hub_db::db::BindingRecord {
                id: 1,
                org_id: Some(1),
                name: "s3-test".into(),
                kind: "s3".into(),
                is_instance_default: false,
                stable_id: "bind-1".into(),
                owner_scope_key: "org:1".into(),
                local_root_path: None,
                object_bucket: Some("bucket".into()),
                object_prefix: Some("prefix".into()),
                endpoint_scheme: Some("http".into()),
                endpoint_host_kind: Some("ipv4".into()),
                endpoint_host_bytes: Some(vec![127, 0, 0, 1]),
                endpoint_port: Some(i64::from(addr.port())),
                signing_region: Some("us-east-1".into()),
                access_mode: Some("private".into()),
                resource_version: 1,
                created_at: 1,
                updated_at: 1,
            };
            let cred = aos_hub_db::db::BindingCredentialRevisionRecord {
                binding_id: 1,
                purpose: "write".into(),
                generation: 1,
                secret_version_ref: "file://cred-v1".into(),
                validation_state: "pending".into(),
                validated_at: None,
                validation_error: None,
                credential_fingerprint: fingerprint.clone(),
                created_by: "test".into(),
                created_at: 1,
                head_resource_version: 1,
            };

            let provider = NativeStorageCredentialProbeProvider::new(
                reqwest::Client::new(),
                Arc::new(FixedSecret(secret_text.clone())),
            );
            let result = provider
                .probe(&binding, &cred, "op-1", "tok-1")
                .await
                .unwrap();
            assert!(result.valid, "write probe must succeed: {result:?}");
            assert_eq!(result.conditional_writes_supported, enforce);
            server.abort();
        }
    }

    #[tokio::test]
    async fn local_fs_write_conditional_enforces_if_absent_and_if_match() {
        use core_sw::{ConditionalWriteOutcome, ConditionalWritePrecondition, SurfaceWrite as _};

        let dir = tempfile::tempdir().unwrap();
        let writer = LocalFsWrite::new(dir.path().to_path_buf());
        let fetcher = crate::fetch::LocalFsFetch::new(dir.path());
        assert!(writer.supports_conditional_write());

        // PUB-P6: `IfAbsent` creates a new pointer and refuses a second creator.
        assert_eq!(
            writer
                .write_conditional(
                    "HEAD",
                    b"ref: refs/heads/v1\n",
                    &ConditionalWritePrecondition::IfAbsent,
                )
                .await
                .unwrap(),
            ConditionalWriteOutcome::Written
        );
        assert_eq!(
            writer
                .write_conditional(
                    "HEAD",
                    b"ref: refs/heads/stale\n",
                    &ConditionalWritePrecondition::IfAbsent,
                )
                .await
                .unwrap(),
            ConditionalWriteOutcome::PreconditionFailed
        );

        // `IfMatch` succeeds with the current ETag and fails once a newer
        // writer advances the file.
        let etag_v1 = fetcher.strong_version("HEAD").await.unwrap().unwrap();
        assert_eq!(
            writer
                .write_conditional(
                    "HEAD",
                    b"ref: refs/heads/v2\n",
                    &ConditionalWritePrecondition::IfMatch(etag_v1.clone()),
                )
                .await
                .unwrap(),
            ConditionalWriteOutcome::Written
        );
        assert_eq!(
            writer
                .write_conditional(
                    "HEAD",
                    b"ref: refs/heads/clobber\n",
                    &ConditionalWritePrecondition::IfMatch(etag_v1),
                )
                .await
                .unwrap(),
            ConditionalWriteOutcome::PreconditionFailed
        );
        assert_eq!(
            std::fs::read(dir.path().join("HEAD")).unwrap(),
            b"ref: refs/heads/v2\n"
        );
    }
}
