//! Push resumption, cross-repository mounts, upload cancellation, and state hardening tests.

use std::fs;
use std::sync::atomic::Ordering;

use aos_oci_types::{
    Annotations, Descriptor, ImageIndex, MediaType, Platform, Sha256Digest, to_canonical_json,
};
use tokio_util::sync::CancellationToken;

use crate::harness::TestHarness;
use crate::registry_mock::{find_file_with_extension, has_file_with_extension};

#[tokio::test]
async fn interrupted_push_resumes_and_updates_the_tag_last() {
    let harness = TestHarness::for_push(Some("hub-seed-secret")).await;
    harness
        .registry
        .state
        .fail_patch_once
        .store(true, Ordering::SeqCst);
    let options = harness.push_options(11);

    harness
        .client
        .push(&harness.registry.reference, &options)
        .await
        .expect_err("first PATCH fails after retaining bytes");
    assert!(
        !harness
            .registry
            .state
            .has_event(|event| event == "manifest:latest")
    );

    let published = harness
        .client
        .push(&harness.registry.reference, &options)
        .await
        .expect("resumed push");
    let events = harness.registry.state.events();
    assert!(
        events
            .iter()
            .any(|event| event.starts_with("upload-query:"))
    );
    assert!(
        events
            .iter()
            .any(|event| event.starts_with("upload-hint:sha256:") && event.contains(":size="))
    );
    assert_eq!(events.last().map(String::as_str), Some("manifest:latest"));
    let digest_event = format!("manifest:{}", published.published_index_digest);
    let digest_position = events
        .iter()
        .position(|event| event == &digest_event)
        .expect("immutable index PUT");
    let tag_position = events
        .iter()
        .position(|event| event == "manifest:latest")
        .expect("tag PUT");
    assert!(digest_position < tag_position);
    let tagged = harness
        .registry
        .state
        .manifest_bytes("latest")
        .expect("tagged index");
    assert_eq!(
        Sha256Digest::digest(&tagged),
        published.published_index_digest
    );
}

#[tokio::test]
async fn duplicate_blobs_are_reused_and_cross_repository_mounts_use_both_grants() {
    let harness = TestHarness::for_push(Some("hub-seed-secret")).await;
    {
        let mut sources = harness
            .registry
            .state
            .mount_sources
            .lock()
            .expect("mount source lock");
        for (digest, bytes) in &harness.fixture.blobs {
            if digest != &harness.fixture.manifest_descriptor.digest {
                sources.insert(("base".to_string(), digest.to_string()), bytes.clone());
            }
        }
    }
    let options = harness.push_options(11);
    for _ in 0..2 {
        let source = aos_oci_types::RepositoryName::parse("base").expect("source repository");
        harness
            .client
            .push_with_mounts(&harness.registry.reference, &options, &[source])
            .await
            .expect("mounted or duplicate-reuse push");
    }

    let events = harness.registry.state.events();
    assert_eq!(
        harness.registry.state.count_events("mount:base:"),
        2,
        "events: {events:?}"
    );
    assert!(
        events
            .iter()
            .filter(|event| event.starts_with("mount:base:"))
            .all(|event| !event.ends_with("size=missing")),
        "events: {events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|event| event.starts_with("PATCH:/v2/aos/blobs/uploads/")),
        "events: {events:?}"
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| event.starts_with("manifest:sha256:"))
            .count(),
        2,
        "the immutable manifest and index are each published once: {events:?}"
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| event.as_str() == "manifest:latest")
            .count(),
        2,
        "each publication still commits its tag: {events:?}"
    );

    assert!(harness.registry.state.token_scopes().iter().any(|scopes| {
        scopes
            == &[
                "repository:aos:pull,push".to_string(),
                "repository:base:pull".to_string(),
            ]
    }));
}

#[tokio::test]
async fn exact_noncanonical_manifest_and_index_bytes_are_preserved() {
    let harness = TestHarness::for_push(None).await;
    let source_index = serde_json::to_vec_pretty(
        &serde_json::from_slice::<serde_json::Value>(&harness.fixture.index)
            .expect("fixture index JSON"),
    )
    .expect("pretty index");
    fs::write(harness.fixture.root().join("index.json"), &source_index)
        .expect("replace exact index");

    harness
        .client
        .push(&harness.registry.reference, &harness.push_options(1024))
        .await
        .expect("exact push");

    assert_eq!(
        harness
            .registry
            .state
            .manifest_bytes("latest")
            .expect("tagged exact index"),
        source_index
    );
    assert_eq!(
        harness
            .registry
            .state
            .manifest_bytes(&harness.fixture.manifest_descriptor.digest.to_string())
            .expect("exact child manifest"),
        harness.fixture.manifest
    );
}

#[tokio::test]
async fn multi_platform_push_publishes_only_the_selected_closed_graph() {
    let harness = TestHarness::for_push(None).await;
    let mut index = ImageIndex::from_json(&harness.fixture.index).expect("fixture index");
    let unselected_digest = Sha256Digest::digest(b"unselected-arm64-manifest");
    index.manifests.push(Descriptor {
        media_type: MediaType::OciImageManifest,
        digest: unselected_digest,
        size: 4096,
        urls: Vec::new(),
        annotations: Annotations::new(),
        data: None,
        artifact_type: None,
        platform: Some(Platform {
            architecture: "arm64".to_string(),
            os: "linux".to_string(),
            os_version: None,
            os_features: Vec::new(),
            variant: None,
            features: Vec::new(),
        }),
    });
    index.validate().expect("multi-platform fixture index");
    fs::write(
        harness.fixture.root().join("index.json"),
        to_canonical_json(&index).expect("multi-platform fixture JSON"),
    )
    .expect("multi-platform index");

    harness
        .client
        .push(&harness.registry.reference, &harness.push_options(1024))
        .await
        .expect("selected-platform push");

    let tagged = harness
        .registry
        .state
        .manifest_bytes("latest")
        .expect("tagged index");
    let selected = ImageIndex::from_json(&tagged).expect("selected index");
    assert_eq!(selected.manifests.len(), 1);
    assert_eq!(
        selected.manifests[0].platform.as_ref(),
        Some(&Platform::linux_amd64())
    );
    assert!(
        !harness
            .registry
            .state
            .has_event(|event| event.contains(&unselected_digest.to_string()))
    );
}

#[tokio::test]
async fn digest_delete_and_upload_cancellation_retries_transient_unavailability() {
    let harness = TestHarness::for_push(None).await;
    harness
        .registry
        .state
        .fail_patch_once
        .store(true, Ordering::SeqCst);
    let upload_state = harness.upload_state();
    harness
        .client
        .push(&harness.registry.reference, &harness.push_options(11))
        .await
        .expect_err("interrupted upload fixture");

    harness
        .registry
        .state
        .cancel_failures_remaining
        .store(8, Ordering::SeqCst);
    let cancellation_started = std::time::Instant::now();
    assert_eq!(
        harness
            .client
            .cancel_uploads(
                &harness.registry.reference,
                &upload_state,
                &CancellationToken::new()
            )
            .await
            .expect("cancel upload"),
        1
    );
    assert!(
        cancellation_started.elapsed() >= std::time::Duration::from_secs(2),
        "fixture must exceed the former short cancellation retry budget"
    );
    assert_eq!(
        harness
            .client
            .cancel_uploads(
                &harness.registry.reference,
                &upload_state,
                &CancellationToken::new()
            )
            .await
            .expect("idempotent cancellation"),
        0
    );
    assert_eq!(
        harness
            .registry
            .state
            .count_events("DELETE:/v2/aos/blobs/uploads/"),
        9
    );

    harness
        .client
        .delete_manifest(&harness.registry.reference, &CancellationToken::new())
        .await
        .expect_err("tag deletion is forbidden");
    let digest = Sha256Digest::digest(b"delete-me");
    harness.registry.state.insert_manifest(
        digest.to_string(),
        MediaType::OciImageIndex,
        b"delete-me".to_vec(),
    );
    let digest_reference = harness.registry.digest_reference(&digest);
    harness
        .client
        .delete_manifest(&digest_reference, &CancellationToken::new())
        .await
        .expect("delete digest");
    assert!(!harness.registry.state.has_manifest(&digest.to_string()));
}

#[tokio::test]
async fn upload_cancellation_retries_when_a_committed_response_stalls() {
    let harness = TestHarness::for_push(None).await;
    harness
        .registry
        .state
        .fail_patch_once
        .store(true, Ordering::SeqCst);
    let upload_state = harness.upload_state();
    harness
        .client
        .push(&harness.registry.reference, &harness.push_options(11))
        .await
        .expect_err("interrupted upload fixture");

    harness
        .registry
        .state
        .delay_cancel_response_once
        .store(true, Ordering::SeqCst);
    let cancel_client = harness.client.clone();
    let cancel_reference = harness.registry.reference.clone();
    let cancel_state = upload_state.clone();
    let cancel_task = tokio::spawn(async move {
        cancel_client
            .cancel_uploads(&cancel_reference, &cancel_state, &CancellationToken::new())
            .await
    });
    harness
        .registry
        .state
        .cancel_response_stalled
        .notified()
        .await;
    assert!(
        has_file_with_extension(&upload_state, "json"),
        "an ambiguous committed request must retain its checkpoint"
    );
    assert_eq!(
        cancel_task
            .await
            .expect("cancellation task")
            .expect("retry cancellation after a stalled committed response"),
        1
    );
    assert!(
        !has_file_with_extension(&upload_state, "json"),
        "successful retry must remove the durable checkpoint"
    );
    assert_eq!(
        harness
            .registry
            .state
            .count_events("DELETE:/v2/aos/blobs/uploads/"),
        2,
        "a stalled first response must cause one idempotent retry"
    );
}

#[tokio::test]
async fn upload_cancellation_stops_at_the_retry_deadline_and_preserves_its_checkpoint() {
    let harness = TestHarness::for_push(None).await;
    harness
        .registry
        .state
        .fail_patch_once
        .store(true, Ordering::SeqCst);
    let upload_state = harness.upload_state();
    harness
        .client
        .push(&harness.registry.reference, &harness.push_options(11))
        .await
        .expect_err("interrupted upload fixture");
    assert!(
        has_file_with_extension(&upload_state, "json"),
        "interrupted upload must leave a durable checkpoint"
    );

    harness
        .registry
        .state
        .cancel_failures_remaining
        .store(u64::MAX, Ordering::SeqCst);
    let cancellation_started = std::time::Instant::now();
    let error = harness
        .client
        .cancel_uploads(
            &harness.registry.reference,
            &upload_state,
            &CancellationToken::new(),
        )
        .await
        .expect_err("persistent unavailability must stop at the retry deadline");
    assert!(
        format!("{error:#}").contains("upload cancellation retry window elapsed"),
        "unexpected deadline error: {error:#}"
    );
    assert!(
        format!("{error:#}")
            .contains("last upload cancellation attempt returned HTTP 503 Service Unavailable"),
        "persistent unavailability must identify the last response: {error:#}"
    );
    assert!(
        cancellation_started.elapsed() >= std::time::Duration::from_secs(7),
        "cancellation must retain the bounded retry opportunity"
    );
    assert!(
        has_file_with_extension(&upload_state, "json"),
        "deadline failure must preserve the upload checkpoint"
    );
}

#[tokio::test]
async fn tag_commit_reports_a_definitive_result_after_cancellation() {
    let harness = TestHarness::for_push(None).await;
    harness
        .registry
        .state
        .delay_tag_once
        .store(true, Ordering::SeqCst);
    let options = harness.push_options(1024);
    let cancellation = options.cancellation.clone();
    let pushed_client = harness.client.clone();
    let pushed_reference = harness.registry.reference.clone();
    let task = tokio::spawn(async move { pushed_client.push(&pushed_reference, &options).await });

    harness.registry.state.tag_started.notified().await;
    cancellation.cancel();
    let published = task.await.expect("push task").expect("tag commit outcome");
    let tagged = harness
        .registry
        .state
        .manifest_bytes("latest")
        .expect("tagged index");
    assert_eq!(
        Sha256Digest::digest(&tagged),
        published.published_index_digest
    );
}

#[tokio::test]
async fn upload_rejects_forward_acknowledgements_and_hardlinked_checkpoints() {
    let harness = TestHarness::for_push(None).await;
    harness
        .registry
        .state
        .invalid_ack_once
        .store(true, Ordering::SeqCst);
    let options = harness.push_options(11);
    let error = harness
        .client
        .push(&harness.registry.reference, &options)
        .await
        .expect_err("forward acknowledgement");
    assert!(format!("{error:#}").contains("submitted upload range"));
    assert!(
        !harness
            .registry
            .state
            .has_event(|event| event == "manifest:latest")
    );

    let upload_state = harness.upload_state();
    let checkpoint = find_file_with_extension(&upload_state, "json");
    fs::hard_link(&checkpoint, upload_state.join("checkpoint-hardlink"))
        .expect("checkpoint hardlink");
    let error = harness
        .client
        .push(&harness.registry.reference, &options)
        .await
        .expect_err("hardlinked checkpoint");
    assert!(format!("{error:#}").contains("hard-linked"));
}

#[tokio::test]
async fn upload_state_refuses_unowned_directories_without_mutation() {
    let harness = TestHarness::for_push(None).await;
    let state = tempfile::tempdir().expect("unowned upload state");
    fs::write(state.path().join("sentinel"), b"keep").expect("sentinel");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(state.path(), fs::Permissions::from_mode(0o755))
            .expect("unowned mode fixture");
    }
    let mut options = harness.push_options(11);
    options.state_directory = state.path().to_path_buf();
    harness
        .client
        .push(&harness.registry.reference, &options)
        .await
        .expect_err("unowned upload state must be refused");
    assert_eq!(
        fs::read(state.path().join("sentinel")).expect("preserved sentinel"),
        b"keep"
    );
    assert!(harness.registry.state.events().is_empty());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            fs::metadata(state.path())
                .expect("unowned metadata")
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
    }
}

#[tokio::test]
async fn local_corruption_prevents_every_registry_mutation() {
    let harness = TestHarness::for_push(None).await;
    harness.fixture.corrupt_layer();

    harness
        .client
        .push(&harness.registry.reference, &harness.push_options(16))
        .await
        .expect_err("corrupt source");
    assert!(harness.registry.state.events().is_empty());
}
