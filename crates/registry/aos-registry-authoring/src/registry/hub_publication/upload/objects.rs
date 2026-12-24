//! Bounded concurrent uploads for immutable publication objects and mutable pointers.

use std::collections::BTreeMap;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_hub_client::hub_types;
use aos_transfer::retry::{RetryConfig, compute_retry_delay};
use aos_transfer::{TransferEngine, TransferEngineConfig};
use futures_util::stream::{self, StreamExt as _, TryStreamExt as _};
use tokio::sync::Semaphore;

use super::super::inventory::snapshot_publication_object;
use super::super::multipart::upload_publication_multipart;
use super::super::{MAX_PUBLICATION_PART_BYTES, PublicationAccess, publication_client};

const CONCURRENT_IMMUTABLE_UPLOADS: usize = 32;
// The first pointer upload opens the durable pointer phase and each placement's
// pointer advance, so it runs alone. Later pointers refresh the same
// publication lease and write independent per-object evidence; watermarks move
// only at commit, which re-verifies every object. Each pointer request costs
// many sequential Hub database round trips, so a few concurrent requests hide
// that latency without crowding the Hub.
const CONCURRENT_POINTER_UPLOADS: usize = 8;
const SNAPSHOT_PERMIT_BYTES: u64 = 1024 * 1024;
// Cloudflare Durable Objects have a 128 MiB isolate limit. A request body
// exists in both the Worker stream and the verified Rust buffer while R2
// accepts it, so bounding client-side snapshots to 32 MiB leaves room for
// the router, database transport, and provider SDK. Request count is also
// bounded independently: even tiny uploads retain a Wasm request context
// until R2 and the publication coordinator confirm the write. The keyed
// publication-object lookup keeps each remote-SQL response constant-sized;
// near-limit objects naturally serialize through the byte budget.
const SNAPSHOT_BUDGET_PERMITS: u32 = 32;
// Each multipart object sends one part at a time, so its Hub-side body is
// one part. Four lanes keep the accounted bytes within the snapshot budget
// while hiding most of the per-part request latency.
const CONCURRENT_MULTIPART_UPLOADS: usize = 4;

struct ObjectClassUploadContext<'a> {
    access: &'a PublicationAccess,
    publication_id: &'a str,
    root: &'a OwnedFd,
    snapshot_budget: Arc<Semaphore>,
    multipart_budget: Arc<Semaphore>,
    progress: &'a aos_cli_ui::output::TransferProgress,
    transfer_manager: Arc<TransferEngine>,
}

/// Fails closed before streaming any unverified publication object strictly
/// larger than [`aos_hub_api::limits::MAX_WORKER_PROXY_OBJECT_BYTES`] (64 MiB)
/// in legacy/proxy upload mode.
pub(super) fn validate_worker_proxy_unverified_objects(
    objects: &[&hub_types::RegistryPublicationObject],
) -> Result<()> {
    for object in objects {
        if object.verified {
            continue;
        }
        let byte_size = u64::try_from(object.byte_size)
            .context("Hub publication response returned a negative object size")?;
        aos_hub_api::limits::validate_worker_proxy_object_bytes(&object.path, byte_size)
            .map_err(anyhow::Error::msg)?;
    }
    Ok(())
}

/// Uploads one publication class with bounded request concurrency.
pub(super) async fn upload_publication_object_class(
    access: &PublicationAccess,
    publication_id: &str,
    root: &OwnedFd,
    inputs: &[hub_types::RegistryPublicationObjectInput],
    objects: &[&hub_types::RegistryPublicationObject],
    printer: &Printer,
    label: &str,
) -> Result<()> {
    validate_worker_proxy_unverified_objects(objects)?;
    let total_bytes = unverified_byte_total(objects)?;
    let progress = printer.transfer(label, total_bytes);
    let (request_concurrency, leading) = select_object_class_schedule(objects);

    let ctx = ObjectClassUploadContext {
        access,
        publication_id,
        root,
        snapshot_budget: Arc::new(Semaphore::new(SNAPSHOT_BUDGET_PERMITS as usize)),
        multipart_budget: Arc::new(Semaphore::new(CONCURRENT_MULTIPART_UPLOADS)),
        progress: &progress,
        transfer_manager: Arc::new(TransferEngine::new(TransferEngineConfig::default())),
    };
    let inputs_by_path = inputs
        .iter()
        .map(|input| (input.path.as_str(), input))
        .collect::<BTreeMap<_, _>>();

    let result = async {
        if let Some(index) = leading {
            let object = objects[index];
            let declared = inputs_by_path.get(object.path.as_str()).copied();
            upload_scheduled_publication_object(&ctx, declared, object).await?;
        }
        stream::iter(
            objects
                .iter()
                .enumerate()
                .filter(|(index, _)| Some(*index) != leading)
                .map(|(_, object)| {
                    let declared = inputs_by_path.get(object.path.as_str()).copied();
                    upload_scheduled_publication_object(&ctx, declared, object)
                }),
        )
        .buffer_unordered(request_concurrency)
        .try_collect::<Vec<()>>()
        .await
    }
    .await;

    progress.finish();
    result.map(|_| ())
}

fn unverified_byte_total(objects: &[&hub_types::RegistryPublicationObject]) -> Result<u64> {
    objects
        .iter()
        .filter(|object| !object.verified)
        .try_fold(0_u64, |total, object| {
            let size = u64::try_from(object.byte_size)
                .context("Hub publication response returned a negative object size")?;
            total
                .checked_add(size)
                .context("publication byte total overflow")
        })
}

fn select_object_class_schedule(
    objects: &[&hub_types::RegistryPublicationObject],
) -> (usize, Option<usize>) {
    let pointers = objects
        .iter()
        .any(|object| object.kind == "mutable_pointer");
    let concurrency = if pointers {
        CONCURRENT_POINTER_UPLOADS
    } else {
        CONCURRENT_IMMUTABLE_UPLOADS
    };
    let leading = if pointers {
        objects.iter().position(|object| !object.verified)
    } else {
        None
    };
    (concurrency, leading)
}

fn verify_declared_object<'a>(
    declared: Option<&'a hub_types::RegistryPublicationObjectInput>,
    object: &hub_types::RegistryPublicationObject,
) -> Result<&'a hub_types::RegistryPublicationObjectInput> {
    let declared = declared.context("Hub publication response introduced an undeclared path")?;
    anyhow::ensure!(
        declared.sha256 == object.sha256
            && declared.byte_size == object.byte_size
            && declared.kind == object.kind
            && declared.media_type == object.media_type,
        "Hub publication response changed the identity of {}",
        object.path
    );
    Ok(declared)
}

fn required_snapshot_permits(object: &hub_types::RegistryPublicationObject) -> Result<u32> {
    let byte_size = u64::try_from(object.byte_size)
        .context("Hub publication response returned a negative object size")?;
    // Multipart snapshots remain on disk. Reserve the one part body a multipart
    // object has in flight at the Hub; its parts are sequential, and the
    // client-side transport copy is local memory.
    let resident_bytes = if object.upload_url.is_empty() {
        byte_size.min(MAX_PUBLICATION_PART_BYTES)
    } else {
        byte_size
    };
    u32::try_from(
        resident_bytes
            .div_ceil(SNAPSHOT_PERMIT_BYTES)
            .max(1)
            .min(u64::from(SNAPSHOT_BUDGET_PERMITS)),
    )
    .context("publication snapshot permit count overflowed")
}

async fn upload_scheduled_publication_object(
    ctx: &ObjectClassUploadContext<'_>,
    declared: Option<&hub_types::RegistryPublicationObjectInput>,
    object: &hub_types::RegistryPublicationObject,
) -> Result<()> {
    let declared = verify_declared_object(declared, object)?;
    if object.verified {
        return Ok(());
    }

    let snapshot_permits = required_snapshot_permits(object)?;
    // Hold the permit across snapshotting and upload so active request buffers
    // remain within the aggregate byte budget.
    let _snapshot_permit = Arc::clone(&ctx.snapshot_budget)
        .acquire_many_owned(snapshot_permits)
        .await
        .context("publication snapshot budget closed unexpectedly")?;
    // Bound independent multipart objects as well as their buffers. Each
    // object's parts remain sequential for its SHA-256 state.
    let _multipart_permit = if object.upload_url.is_empty() {
        Some(
            Arc::clone(&ctx.multipart_budget)
                .acquire_owned()
                .await
                .context("publication multipart budget closed unexpectedly")?,
        )
    } else {
        None
    };

    upload_declared_publication_object(
        ctx.access,
        ctx.publication_id,
        ctx.root,
        declared,
        object,
        ctx.progress,
        ctx.transfer_manager.as_ref(),
    )
    .await
}

async fn upload_declared_publication_object(
    access: &PublicationAccess,
    publication_id: &str,
    root: &OwnedFd,
    declared: &hub_types::RegistryPublicationObjectInput,
    object: &hub_types::RegistryPublicationObject,
    progress: &aos_cli_ui::output::TransferProgress,
    transfer_manager: &TransferEngine,
) -> Result<()> {
    if object.upload_url.is_empty() {
        let file = snapshot_publication_object(root, declared)?;
        upload_publication_multipart(
            transfer_manager,
            access,
            publication_id,
            object,
            file,
            progress,
        )
        .await
        .with_context(|| format!("uploading publication path {}", object.path))
    } else {
        upload_publication_single_object(access, root, declared, object)
            .await
            .with_context(|| format!("uploading publication path {}", object.path))?;
        progress.inc(u64::try_from(object.byte_size)?);
        Ok(())
    }
}

/// Returns whether a failed single-object publication upload should be retried.
///
/// Transport connect/timeout failures and transient HTTP statuses (`429`,
/// `502`, `503`, `504`) are retryable because the declared single-object upload
/// endpoint is idempotent. Non-retryable client rejections (`400`, `401`,
/// `403`, `404`, `409`, `413`, etc.) fail immediately.
fn is_retryable_single_object_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<reqwest::Error>()
            .is_some_and(|err| err.is_connect() || err.is_timeout())
            || cause
                .downcast_ref::<aos_hub_client::PublicationUploadHttpError>()
                .is_some_and(aos_hub_client::PublicationUploadHttpError::is_retryable)
    })
}

/// Dedicated retry budget for idempotent single-object publication uploads.
///
/// Six attempts with a 500 ms initial delay and an 8 s backoff cap absorb
/// transient `503` backpressure during large publication bursts without
/// aborting a multi-thousand-object upload prematurely.
fn single_object_retry_config() -> RetryConfig {
    RetryConfig {
        max_attempts: 6,
        initial_delay: Duration::from_millis(500),
        max_delay: Duration::from_secs(8),
        backoff_factor: 2.0,
        jitter: true,
    }
}

/// Retries transient transport and HTTP failures without changing a declared object's bytes.
async fn upload_publication_single_object(
    access: &PublicationAccess,
    root: &OwnedFd,
    declared: &hub_types::RegistryPublicationObjectInput,
    object: &hub_types::RegistryPublicationObject,
) -> Result<()> {
    upload_publication_single_object_with_retry(
        access,
        root,
        declared,
        object,
        &single_object_retry_config(),
    )
    .await
}

async fn upload_publication_single_object_with_retry(
    access: &PublicationAccess,
    root: &OwnedFd,
    declared: &hub_types::RegistryPublicationObjectInput,
    object: &hub_types::RegistryPublicationObject,
    retry: &RetryConfig,
) -> Result<()> {
    let max_attempts = retry.max_attempts.max(1);
    let mut attempt = 0;

    loop {
        // Each request owns an independent snapshot and resolves the current
        // profile, so retries neither share stream offsets nor reuse old tokens.
        let file = snapshot_publication_object(root, declared)?;
        let result = publication_client(access)
            .await?
            .upload_publication_object(&object.upload_url, file, &object.path)
            .await;

        match result {
            Ok(()) => return Ok(()),
            Err(error) => {
                attempt += 1;
                if !is_retryable_single_object_error(&error) || attempt >= max_attempts {
                    return Err(error);
                }

                // The declared object endpoint is idempotent even if the
                // previous request stored its bytes before the connection or
                // proxy returned a transient error.
                tokio::time::sleep(compute_retry_delay(retry, attempt - 1)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use aos_http::test_server::{TestHttpServer, TestResponse};

    use super::*;
    use crate::registry::hub_publication::inventory;

    fn fixture_publication() -> (
        tempfile::TempDir,
        inventory::PinnedPublication,
        hub_types::RegistryPublicationObjectInput,
    ) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("info")).unwrap();
        std::fs::create_dir_all(dir.path().join("releases/1.0.0")).unwrap();
        std::fs::write(dir.path().join("HEAD"), "ref: refs/heads/stable\n").unwrap();
        std::fs::write(
            dir.path().join("info/refs"),
            format!("{}\trefs/heads/stable\n", "a".repeat(64)),
        )
        .unwrap();
        std::fs::write(dir.path().join("releases/1.0.0/release.json"), b"{}").unwrap();

        let pinned = inventory::publication_from_root(dir.path(), "example/main").unwrap();
        let declared = pinned
            .request
            .objects
            .iter()
            .find(|item| item.path == "releases/1.0.0/release.json")
            .cloned()
            .unwrap();
        (dir, pinned, declared)
    }

    fn object_for_url(
        declared: &hub_types::RegistryPublicationObjectInput,
        upload_url: String,
    ) -> hub_types::RegistryPublicationObject {
        hub_types::RegistryPublicationObject {
            object_id: 1,
            path: declared.path.clone(),
            sha256: declared.sha256.clone(),
            byte_size: declared.byte_size,
            kind: declared.kind.clone(),
            media_type: declared.media_type.clone(),
            upload_url,
            verified: false,
            ..Default::default()
        }
    }

    fn fast_retry(max_attempts: u32) -> RetryConfig {
        RetryConfig {
            max_attempts,
            initial_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(5),
            backoff_factor: 2.0,
            jitter: false,
        }
    }

    #[tokio::test]
    async fn single_object_upload_retries_transient_http_statuses() {
        for (status, reason) in [
            (503, "Service Unavailable"),
            (502, "Bad Gateway"),
            (429, "Too Many Requests"),
            (504, "Gateway Timeout"),
        ] {
            let (_dir, pinned, declared) = fixture_publication();
            let (server, captured) = TestHttpServer::serve_sequence([
                TestResponse::status(status, reason, b"transient failure".to_vec()),
                TestResponse::status(201, "Created", Vec::new()),
            ])
            .await
            .unwrap();
            let upload_url = format!(
                "{}/aos.hub.v1.PublishService/UploadObject/pub-1/obj-1",
                server.base_url()
            );
            let access = PublicationAccess {
                hub: Some(server.base_url()),
                token: Some("fixture-token".into()),
            };
            let object = object_for_url(&declared, upload_url);

            upload_publication_single_object_with_retry(
                &access,
                &pinned.root,
                &declared,
                &object,
                &fast_retry(3),
            )
            .await
            .unwrap_or_else(|err| panic!("expected HTTP {status} to retry and succeed: {err:#}"));

            let requests = captured.await.unwrap();
            assert_eq!(requests.len(), 2, "expected 1 retry after HTTP {status}");
            assert_eq!(requests[0].method, "PUT");
            assert_eq!(requests[1].method, "PUT");
            assert_eq!(requests[0].body, b"{}");
            assert_eq!(requests[1].body, b"{}");
        }
    }

    #[tokio::test]
    async fn single_object_upload_fails_immediately_on_non_retryable_client_errors() {
        for (status, reason) in [
            (400, "Bad Request"),
            (401, "Unauthorized"),
            (403, "Forbidden"),
            (404, "Not Found"),
            (409, "Conflict"),
            (413, "Payload Too Large"),
        ] {
            let (_dir, pinned, declared) = fixture_publication();
            let (server, captured) = TestHttpServer::serve_sequence([TestResponse::status(
                status,
                reason,
                b"permanent rejection".to_vec(),
            )])
            .await
            .unwrap();
            let upload_url = format!(
                "{}/aos.hub.v1.PublishService/UploadObject/pub-1/obj-1",
                server.base_url()
            );
            let access = PublicationAccess {
                hub: Some(server.base_url()),
                token: Some("fixture-token".into()),
            };
            let object = object_for_url(&declared, upload_url);

            let error = upload_publication_single_object_with_retry(
                &access,
                &pinned.root,
                &declared,
                &object,
                &fast_retry(3),
            )
            .await
            .expect_err("non-retryable HTTP status must fail");

            let http_err = error
                .chain()
                .find_map(|cause| {
                    cause.downcast_ref::<aos_hub_client::PublicationUploadHttpError>()
                })
                .expect("structured HTTP status error should be preserved");
            assert_eq!(http_err.status.as_u16(), status);
            assert!(!http_err.is_retryable());

            let requests = captured.await.unwrap();
            assert_eq!(requests.len(), 1, "HTTP {status} must not be retried");
        }
    }

    #[tokio::test]
    async fn single_object_upload_stops_after_max_attempts_on_persistent_503() {
        let (_dir, pinned, declared) = fixture_publication();
        let (server, captured) = TestHttpServer::serve_sequence([
            TestResponse::status(503, "Service Unavailable", b"busy 1".to_vec()),
            TestResponse::status(503, "Service Unavailable", b"busy 2".to_vec()),
            TestResponse::status(503, "Service Unavailable", b"busy 3".to_vec()),
        ])
        .await
        .unwrap();
        let upload_url = format!(
            "{}/aos.hub.v1.PublishService/UploadObject/pub-1/obj-1",
            server.base_url()
        );
        let access = PublicationAccess {
            hub: Some(server.base_url()),
            token: Some("fixture-token".into()),
        };
        let object = object_for_url(&declared, upload_url);

        let error = upload_publication_single_object_with_retry(
            &access,
            &pinned.root,
            &declared,
            &object,
            &fast_retry(3),
        )
        .await
        .expect_err("persistent 503 must fail once retry budget is exhausted");

        let http_err = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<aos_hub_client::PublicationUploadHttpError>())
            .expect("structured HTTP status error should be preserved");
        assert_eq!(http_err.status, reqwest::StatusCode::SERVICE_UNAVAILABLE);

        let requests = captured.await.unwrap();
        assert_eq!(requests.len(), 3);
    }

    #[test]
    fn single_object_retry_config_provides_six_attempts_for_transient_backpressure() {
        let retry = single_object_retry_config();
        assert_eq!(retry.max_attempts, 6);
        assert_eq!(retry.initial_delay, Duration::from_millis(500));
        assert_eq!(retry.max_delay, Duration::from_secs(8));
        assert_eq!(retry.backoff_factor, 2.0);
        assert!(retry.jitter);
    }

    #[tokio::test]
    async fn single_object_upload_recovers_after_five_transient_503_responses() {
        let (_dir, pinned, declared) = fixture_publication();
        let (server, captured) = TestHttpServer::serve_sequence([
            TestResponse::status(503, "Service Unavailable", b"busy 1".to_vec()),
            TestResponse::status(503, "Service Unavailable", b"busy 2".to_vec()),
            TestResponse::status(503, "Service Unavailable", b"busy 3".to_vec()),
            TestResponse::status(503, "Service Unavailable", b"busy 4".to_vec()),
            TestResponse::status(503, "Service Unavailable", b"busy 5".to_vec()),
            TestResponse::status(201, "Created", Vec::new()),
        ])
        .await
        .unwrap();
        let upload_url = format!(
            "{}/aos.hub.v1.PublishService/UploadObject/pub-1/obj-1",
            server.base_url()
        );
        let access = PublicationAccess {
            hub: Some(server.base_url()),
            token: Some("fixture-token".into()),
        };
        let object = object_for_url(&declared, upload_url);

        upload_publication_single_object_with_retry(
            &access,
            &pinned.root,
            &declared,
            &object,
            &fast_retry(single_object_retry_config().max_attempts),
        )
        .await
        .expect("sixth attempt should succeed after five transient 503 responses");

        let requests = captured.await.unwrap();
        assert_eq!(requests.len(), 6);
    }

    #[test]
    fn worker_proxy_pre_stream_check_allows_64_mib_and_fails_closed_at_64_mib_plus_one() {
        let limit = i64::try_from(aos_hub_api::limits::MAX_WORKER_PROXY_OBJECT_BYTES).unwrap();
        let exact = hub_types::RegistryPublicationObject {
            object_id: 1,
            path: "nar/exact.nar.zst".into(),
            sha256: "a".repeat(64),
            byte_size: limit,
            kind: "immutable".into(),
            media_type: "application/octet-stream".into(),
            upload_url: String::new(),
            verified: false,
            ..Default::default()
        };
        validate_worker_proxy_unverified_objects(&[&exact]).unwrap();

        let oversized = hub_types::RegistryPublicationObject {
            byte_size: limit + 1,
            path: "images/oversized.raw.zst".into(),
            ..exact.clone()
        };
        let err = validate_worker_proxy_unverified_objects(&[&oversized]).unwrap_err();
        let rendered = format!("{err:#}");
        assert!(rendered.contains("images/oversized.raw.zst"), "{rendered}");
        assert!(
            rendered.contains("HUB_HYBRID_UPLOAD_MODE=direct"),
            "{rendered}"
        );

        // Already-verified objects are not re-streamed in proxy mode.
        let already_verified = hub_types::RegistryPublicationObject {
            verified: true,
            ..oversized
        };
        validate_worker_proxy_unverified_objects(&[&already_verified]).unwrap();
    }
}
