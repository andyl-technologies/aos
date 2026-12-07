//! Loopback OCI Distribution fixtures for resumability and ordering.

#![allow(clippy::disallowed_methods, clippy::expect_used)]

mod support;
#[path = "support/registry_mock.rs"]
mod registry_mock;

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use aos_oci::{PlatformSelector, PullOptions, PushOptions, RegistryClient, RegistryReference};
use aos_oci_types::{
    Annotations, Descriptor, ImageIndex, MediaType, Platform, Sha256Digest, to_canonical_json,
};
use axum::Router;
use axum::body::Body;
use axum::http::header::WWW_AUTHENTICATE;
use axum::http::{Response, StatusCode};
use axum::routing::any;
use registry_mock::{
    SpawnedServer, TestHarness, TestRegistry, cancel_when_event_seen, find_file_with_extension,
    has_file_with_extension, redirect_every_request, redirect_upload_chunk, spawn_redirect_sink,
    stall_forever,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[test]
fn verified_release_inventory_is_closed_sorted_and_rejects_missing_layers() {
    let fixture = support::fixture();
    let release = support::add_signed_release_graph(&fixture);
    let graph = aos_oci::registry::verified_release_graph(fixture.root(), &release)
        .expect("complete graph inventory");
    // The signed graph includes the Native abilities manifest and its payload.
    assert_eq!(graph.len(), 20);
    assert!(graph.windows(2).all(|pair| pair[0].digest < pair[1].digest));
    assert!(
        graph
            .iter()
            .any(|descriptor| descriptor.digest == fixture.layer_descriptor.digest)
    );

    fs::remove_file(fixture.layer_path()).expect("remove staged layer");
    aos_oci::registry::verified_release_graph(fixture.root(), &release)
        .expect_err("missing layer must prevent candidate inventory creation");
}

#[tokio::test]
async fn signed_release_missing_layer_fails_before_any_network_request() {
    let harness = TestHarness::for_push(None).await;
    let release = support::add_signed_release_graph(&harness.fixture);
    fs::remove_file(harness.fixture.layer_path()).expect("remove staged layer");
    let reference = harness.registry.digest_reference(&release.oci.index.digest);
    let client = RegistryClient::new(&reference, Some(&harness.registry.origin), None)
        .expect("registry client");
    let options = PushOptions::native(harness.fixture.root().to_path_buf(), harness.upload_state());

    client
        .push_release_graph(&reference, &options, &release, &[])
        .await
        .expect_err("incomplete graph fails before transfer");
    assert!(harness.registry.state.events().is_empty());
}

#[tokio::test]
async fn interrupted_signed_release_graph_resumes_offsets_and_withholds_all_tags() {
    let harness = TestHarness::for_push(None).await;
    harness
        .registry
        .state
        .fail_patch_once
        .store(true, Ordering::SeqCst);
    let release = support::add_signed_release_graph(&harness.fixture);
    let reference = harness.registry.digest_reference(&release.oci.index.digest);
    let client = RegistryClient::new(&reference, Some(&harness.registry.origin), None)
        .expect("registry client");
    let mut options =
        PushOptions::native(harness.fixture.root().to_path_buf(), harness.upload_state());
    options.chunk_bytes = 11;

    client
        .push_release_graph(&reference, &options, &release, &[])
        .await
        .expect_err("first PATCH retains server bytes");
    assert!(
        harness
            .registry
            .state
            .uploads
            .lock()
            .expect("uploads")
            .values()
            .any(|bytes| !bytes.is_empty()),
        "the interruption must occur after the server accepts a prefix"
    );

    let pushed = client
        .push_release_graph(&reference, &options, &release, &[])
        .await
        .expect("resume the exact immutable graph");
    assert_eq!(pushed.root_index_digest, release.oci.index.digest);
    assert_eq!(pushed.object_count, 20);
    assert!(
        harness
            .registry
            .state
            .has_event(|event| event.starts_with("upload-query:"))
    );
    let manifests = harness
        .registry
        .state
        .manifests
        .lock()
        .expect("manifest lock");
    assert!(
        manifests
            .keys()
            .all(|reference| reference.starts_with("sha256:"))
    );
    assert!(!manifests.contains_key(&release.identity.release));
    assert!(!manifests.contains_key("stable"));
}

#[tokio::test]
async fn signed_release_push_uploads_every_evidence_object_by_digest_only() {
    let harness = TestHarness::for_push(None).await;
    harness
        .registry
        .state
        .patch_delay_millis
        .store(20, Ordering::SeqCst);
    let release = support::add_signed_release_graph(&harness.fixture);
    let reference = harness.registry.digest_reference(&release.oci.index.digest);
    let client = RegistryClient::new(&reference, Some(&harness.registry.origin), None)
        .expect("registry client");
    let mut options =
        PushOptions::native(harness.fixture.root().to_path_buf(), harness.upload_state());
    options.chunk_bytes = 17;

    let pushed = client
        .push_release_graph(&reference, &options, &release, &[])
        .await
        .expect("complete signed graph push");
    assert_eq!(pushed.root_index_digest, release.oci.index.digest);
    assert_eq!(pushed.object_count, 20);
    let parallel = harness
        .registry
        .state
        .peak_delayed_patches
        .load(Ordering::SeqCst);
    assert!(parallel >= 2, "independent blobs must overlap");
    assert!(
        parallel <= 4,
        "legacy uploads must respect their slot limit"
    );
    assert_eq!(
        harness
            .registry
            .state
            .active_delayed_patches
            .load(Ordering::SeqCst),
        0
    );

    let events = harness.registry.state.events();
    let first_manifest = events
        .iter()
        .position(|event| event.starts_with("PUT:/v2/aos/manifests/"))
        .expect("immutable documents published");
    assert!(
        events[first_manifest..]
            .iter()
            .all(|event| !event.contains("/blobs/uploads/"))
    );

    for descriptor in [
        &release.oci.index,
        &release.oci.platform_manifests[0],
        &release.nix.closure,
        release
            .evidence
            .abilities
            .as_ref()
            .expect("legacy abilities fixture"),
        &release.evidence.sbom,
        &release.evidence.source,
        &release.evidence.license,
        &release.evidence.provenance,
        &release.evidence.signature,
    ] {
        assert!(
            harness
                .registry
                .state
                .has_manifest(&descriptor.digest.to_string()),
            "missing document {}",
            descriptor.digest
        );
    }
    assert!(!harness.registry.state.has_manifest("latest"));
    assert!(!harness.registry.state.has_manifest("stable"));
}

#[tokio::test]
async fn interrupted_pull_resumes_by_range_and_verifies_the_layout() {
    let harness = TestHarness::for_pull(Some("hub-seed-secret")).await;
    harness
        .registry
        .state
        .interrupt_blob_once
        .store(true, Ordering::SeqCst);
    let (event_sender, mut event_receiver) = mpsc::unbounded_channel();
    let options = harness.pull_options_with("layout", CancellationToken::new(), Some(event_sender));

    let error = harness
        .client
        .pull(&harness.registry.reference, &options)
        .await
        .expect_err("first response is deliberately truncated");
    assert!(error.to_string().contains("ended before descriptor size"));
    assert!(has_file_with_extension(
        &options.destination.join("blobs/sha256"),
        "partial"
    ));

    let verified = harness
        .client
        .pull(&harness.registry.reference, &options)
        .await
        .expect("resumed pull");
    assert_eq!(verified.layers.len(), 1);
    assert!(
        harness
            .registry
            .state
            .has_event(|event| event.starts_with("range:"))
    );
    assert_eq!(harness.registry.state.token_requests(), 1);
    drop(options);
    assert!(
        std::iter::from_fn(|| event_receiver.try_recv().ok())
            .any(|event| matches!(event, aos_oci::TransferEvent::Downloading { .. }))
    );
}

#[tokio::test]
async fn pull_state_refuses_unowned_directories() {
    let harness = TestHarness::for_pull(None).await;
    let destination = tempfile::tempdir().expect("unowned destination");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(destination.path(), fs::Permissions::from_mode(0o755))
            .expect("unowned mode fixture");
    }
    fs::write(destination.path().join("sentinel"), b"keep").expect("sentinel");

    let options = PullOptions::native(destination.path().to_path_buf());
    harness
        .client
        .pull(&harness.registry.reference, &options)
        .await
        .expect_err("unowned directory must be refused");
    assert_eq!(
        fs::read(destination.path().join("sentinel")).expect("preserved sentinel"),
        b"keep"
    );
    assert!(!destination.path().join("blobs").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            fs::metadata(destination.path())
                .expect("unowned metadata")
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
    }
    assert!(harness.registry.state.events().is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn pull_state_refuses_directory_symlinks_and_partial_hardlinks() {
    let harness = TestHarness::for_pull(None).await;
    harness
        .registry
        .state
        .interrupt_blob_once
        .store(true, Ordering::SeqCst);

    let target = harness.pull_dir("target");
    fs::create_dir(&target).expect("symlink target");
    let destination = harness.pull_dir("state");
    std::os::unix::fs::symlink(&target, &destination).expect("state symlink");
    harness
        .client
        .pull(
            &harness.registry.reference,
            &PullOptions::native(destination.clone()),
        )
        .await
        .expect_err("state symlink must be refused");

    fs::remove_file(&destination).expect("remove state symlink");
    let options = PullOptions::native(destination.clone());
    harness
        .client
        .pull(&harness.registry.reference, &options)
        .await
        .expect_err("truncated first pull");
    let partial = find_file_with_extension(&destination.join("blobs/sha256"), "partial");
    fs::hard_link(&partial, harness.pull_dir("external-partial")).expect("hardlink partial");
    let error = harness
        .client
        .pull(&harness.registry.reference, &options)
        .await
        .expect_err("hardlinked partial must be refused");
    assert!(format!("{error:#}").contains("hard-linked"));
}

#[tokio::test]
async fn cancellation_is_observed_before_network_or_pointer_effects() {
    let harness = TestHarness::for_pull(None).await;
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    let options = harness.pull_options_with("layout", cancellation, None);
    let error = harness
        .client
        .pull(&harness.registry.reference, &options)
        .await
        .expect_err("cancelled pull");
    assert!(error.to_string().contains("cancelled"));
    assert!(harness.registry.state.events().is_empty());
}

#[tokio::test]
async fn manifest_redirect_does_not_forward_credentials_or_follow_the_body() {
    let (sink, sink_requests) = spawn_redirect_sink().await;
    let redirect = format!("http://{}/credential-sink", sink.address);
    let registry = SpawnedServer::spawn(
        Router::new()
            .fallback(any(redirect_every_request))
            .with_state(redirect),
    )
    .await;

    let reference = registry.reference("aos:latest");
    let client = RegistryClient::new(
        &reference,
        Some(&registry.origin()),
        Some("credential-that-must-not-be-forwarded".to_string()),
    )
    .expect("redirect client");
    let redirect_output = tempfile::tempdir().expect("redirect output");
    let options = PullOptions::native(redirect_output.path().join("layout"));
    client
        .pull(&reference, &options)
        .await
        .expect_err("manifest redirect must be refused");
    assert_eq!(sink_requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn upload_redirect_does_not_forward_credentials_or_chunk_bodies() {
    let fixture = support::fixture();
    let (sink, sink_requests) = spawn_redirect_sink().await;
    let redirect = format!("http://{}/credential-and-body-sink", sink.address);
    let registry = SpawnedServer::spawn(
        Router::new()
            .fallback(any(redirect_upload_chunk))
            .with_state(redirect),
    )
    .await;

    let reference = registry.reference("aos:latest");
    let client = RegistryClient::new(
        &reference,
        Some(&registry.origin()),
        Some("credential-that-must-not-be-forwarded".to_string()),
    )
    .expect("upload redirect client");
    let state_parent = tempfile::tempdir().expect("upload redirect state");
    let options = PushOptions {
        source: fixture.root().to_path_buf(),
        platform: PlatformSelector::parse("linux/amd64").expect("platform"),
        state_directory: state_parent.path().join("uploads"),
        chunk_bytes: 11,
        cancellation: CancellationToken::new(),
        events: None,
    };
    let error = client
        .push(&reference, &options)
        .await
        .expect_err("cross-origin upload redirect must be refused");
    assert!(format!("{error:#}").contains("HTTP 307"));
    assert_eq!(sink_requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn in_flight_manifest_wait_is_cancellable_and_clients_are_authority_bound() {
    let server = SpawnedServer::spawn(Router::new().fallback(any(stall_forever))).await;
    let reference = server.reference("aos:latest");
    let client = RegistryClient::new(&reference, Some(&server.origin()), Some("token".to_string()))
        .expect("stall client");
    let cancellation = CancellationToken::new();
    let cancel = cancellation.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        cancel.cancel();
    });
    let stall_output = tempfile::tempdir().expect("stall output");
    let options = PullOptions {
        destination: stall_output.path().join("layout"),
        platform: PlatformSelector::parse("linux/amd64").expect("platform"),
        cancellation,
        events: None,
    };
    let error = client
        .pull(&reference, &options)
        .await
        .expect_err("stalled manifest cancellation");
    assert!(format!("{error:#}").contains("cancelled"));

    let other = RegistryReference::parse("127.0.0.1:9/aos:latest").expect("other authority");
    let error = client
        .pull(&other, &PullOptions::native(options.destination.clone()))
        .await
        .expect_err("authority mismatch");
    assert!(format!("{error:#}").contains("different reference authority"));
}

#[tokio::test]
async fn in_flight_blob_and_upload_waits_are_cancellable() {
    let pull_harness = TestHarness::for_pull(None).await;
    pull_harness
        .registry
        .state
        .stall_blob_once
        .store(true, Ordering::SeqCst);
    let pull_cancellation = CancellationToken::new();
    cancel_when_event_seen(
        pull_harness.registry.state.clone(),
        "GET:/v2/aos/blobs/",
        pull_cancellation.clone(),
    );
    let pull_options = pull_harness.pull_options_with("layout", pull_cancellation, None);
    let error = pull_harness
        .client
        .pull(&pull_harness.registry.reference, &pull_options)
        .await
        .expect_err("stalled blob cancellation");
    assert!(format!("{error:#}").contains("cancelled"));

    let push_harness = TestHarness::for_push(None).await;
    push_harness
        .registry
        .state
        .stall_patch_once
        .store(true, Ordering::SeqCst);
    let push_cancellation = CancellationToken::new();
    cancel_when_event_seen(
        push_harness.registry.state.clone(),
        "PATCH:/v2/aos/blobs/uploads/",
        push_cancellation.clone(),
    );
    let push_options = push_harness.push_options_with(11, push_cancellation);
    let error = push_harness
        .client
        .push(&push_harness.registry.reference, &push_options)
        .await
        .expect_err("stalled upload cancellation");
    assert!(format!("{error:#}").contains("cancelled"));

    let resumed = push_harness.push_options(11);
    push_harness
        .client
        .push(&push_harness.registry.reference, &resumed)
        .await
        .expect("resume zero-byte live upload");
    assert!(
        push_harness
            .registry
            .state
            .has_event(|event| event == "upload-query:0")
    );
}

#[tokio::test]
async fn oversized_manifest_bodies_are_rejected_before_buffering() {
    let harness = TestHarness::for_pull(None).await;
    harness.registry.state.insert_manifest(
        "latest",
        MediaType::OciImageIndex,
        vec![b' '; aos_oci_types::limits::MAX_JSON_BYTES + 1],
    );
    let error = harness
        .client
        .pull(&harness.registry.reference, &harness.pull_options("layout"))
        .await
        .expect_err("oversized manifest");
    assert!(format!("{error:#}").contains("oversized"));
}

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
    harness.registry.state.cancel_response_stalled.notified().await;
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
async fn nested_multi_platform_index_selects_the_matching_branch() {
    let harness = TestHarness::for_pull(None).await;
    let nested_amd64 = to_canonical_json(&ImageIndex {
        schema_version: 2,
        media_type: Some(MediaType::OciImageIndex),
        artifact_type: None,
        manifests: vec![harness.fixture.manifest_descriptor.clone()],
        subject: None,
        annotations: Annotations::new(),
    })
    .expect("amd64 nested index");
    let mut arm_annotations = Annotations::new();
    arm_annotations
        .insert("fixture.branch".to_string(), "arm64".to_string())
        .expect("arm annotation");
    let nested_arm64 = to_canonical_json(&ImageIndex {
        schema_version: 2,
        media_type: Some(MediaType::OciImageIndex),
        artifact_type: None,
        manifests: vec![harness.fixture.manifest_descriptor.clone()],
        subject: None,
        annotations: arm_annotations,
    })
    .expect("arm64 nested index");
    let nested_descriptor = |bytes: &[u8], platform: Platform| Descriptor {
        media_type: MediaType::OciImageIndex,
        digest: Sha256Digest::digest(bytes),
        size: bytes.len() as u64,
        urls: Vec::new(),
        annotations: Annotations::new(),
        data: None,
        artifact_type: None,
        platform: Some(platform),
    };
    let root = to_canonical_json(&ImageIndex {
        schema_version: 2,
        media_type: Some(MediaType::OciImageIndex),
        artifact_type: None,
        manifests: vec![
            nested_descriptor(&nested_amd64, Platform::linux_amd64()),
            nested_descriptor(
                &nested_arm64,
                Platform {
                    architecture: "arm64".to_string(),
                    os: "linux".to_string(),
                    os_version: None,
                    os_features: Vec::new(),
                    variant: None,
                    features: Vec::new(),
                },
            ),
        ],
        subject: None,
        annotations: Annotations::new(),
    })
    .expect("root nested index");

    harness
        .registry
        .state
        .insert_manifest("latest", MediaType::OciImageIndex, root);
    harness.registry.state.insert_manifest(
        Sha256Digest::digest(&nested_amd64).to_string(),
        MediaType::OciImageIndex,
        nested_amd64,
    );
    harness.registry.state.insert_manifest(
        Sha256Digest::digest(&nested_arm64).to_string(),
        MediaType::OciImageIndex,
        nested_arm64,
    );

    let verified = harness
        .client
        .pull(&harness.registry.reference, &harness.pull_options("layout"))
        .await
        .expect("nested amd64 pull");
    assert_eq!(verified.platform.architecture, "amd64");
}

#[tokio::test]
async fn child_manifest_media_type_must_match_its_descriptor() {
    let harness = TestHarness::for_pull(None).await;
    harness
        .registry
        .state
        .manifests
        .lock()
        .expect("manifest lock")
        .get_mut(&harness.fixture.manifest_descriptor.digest.to_string())
        .expect("child manifest")
        .0 = MediaType::DockerImageManifest.as_str().to_string();

    let error = harness
        .client
        .pull(&harness.registry.reference, &harness.pull_options("layout"))
        .await
        .expect_err("child media mismatch");
    assert!(format!("{error:#}").contains("Content-Type differs"));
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

#[tokio::test]
async fn deferred_credentials_are_unused_for_public_and_anonymous_bearer_pulls() {
    for anonymous in [true, false] {
        let fixture = support::fixture();
        let registry = TestRegistry::spawn(Some(&fixture)).await;
        registry.state.anonymous.store(anonymous, Ordering::SeqCst);
        let client = RegistryClient::with_credential_provider(
            &registry.reference,
            Some(&registry.origin),
            || async { anyhow::bail!("public requests must not load stored credentials") },
        )
        .expect("deferred client");
        let parent = tempfile::tempdir().expect("pull parent");
        client
            .pull(
                &registry.reference,
                &PullOptions::native(parent.path().join("layout")),
            )
            .await
            .expect("public pull");
        assert_eq!(registry.state.token_requests(), u64::from(!anonymous));
    }
}

#[tokio::test]
async fn deferred_credentials_authenticate_once_and_preserve_provider_errors() {
    for failure in [false, true] {
        let fixture = support::fixture();
        let registry = TestRegistry::spawn(Some(&fixture)).await;
        registry.state.require_seed.store(true, Ordering::SeqCst);
        let calls = Arc::new(AtomicU64::new(0));
        let provider_calls = calls.clone();
        let client = RegistryClient::with_credential_provider(
            &registry.reference,
            Some(&registry.origin),
            move || {
                provider_calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    anyhow::ensure!(!failure, "refreshing matching profile failed");
                    Ok(Some("hub-seed-secret".to_string()))
                }
            },
        )
        .expect("deferred client");
        let parent = tempfile::tempdir().expect("pull parent");
        let result = client
            .pull(
                &registry.reference,
                &PullOptions::native(parent.path().join("layout")),
            )
            .await;
        if failure {
            assert!(
                format!("{:#}", result.expect_err("provider failure"))
                    .contains("refreshing matching profile failed")
            );
        } else {
            result.expect("private pull");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            registry.state.token_requests(),
            if failure { 1 } else { 2 }
        );
    }
}

#[tokio::test]
async fn deferred_credentials_retry_an_anonymous_token_with_insufficient_scope() {
    let fixture = support::fixture();
    let registry = TestRegistry::spawn(Some(&fixture)).await;
    registry
        .state
        .anonymous_token_denied
        .store(true, Ordering::SeqCst);
    let calls = Arc::new(AtomicU64::new(0));
    let provider_calls = calls.clone();
    let client = RegistryClient::with_credential_provider(
        &registry.reference,
        Some(&registry.origin),
        move || {
            provider_calls.fetch_add(1, Ordering::SeqCst);
            async { Ok(Some("hub-seed-secret".to_string())) }
        },
    )
    .expect("deferred client");
    let parent = tempfile::tempdir().expect("pull parent");
    client
        .pull(
            &registry.reference,
            &PullOptions::native(parent.path().join("layout")),
        )
        .await
        .expect("authenticated pull after reduced anonymous grant");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(registry.state.token_requests(), 2);
}

#[tokio::test]
async fn deferred_credentials_are_not_loaded_for_a_cross_origin_plaintext_realm() {
    let server = SpawnedServer::spawn(Router::new().fallback(any(|| async {
        Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(
                WWW_AUTHENTICATE,
                "Bearer realm=\"http://127.0.0.1:9/token\"",
            )
            .body(Body::empty())
            .expect("challenge")
    })))
    .await;
    let reference = server.reference("aos:latest");
    let client = RegistryClient::with_credential_provider(
        &reference,
        Some(&format!("http://{}", server.address)),
        || async { panic!("cross-origin realm must not load credentials") },
    )
    .expect("deferred client");
    let parent = tempfile::tempdir().expect("pull parent");
    let error = client
        .pull(
            &reference,
            &PullOptions::native(parent.path().join("layout")),
        )
        .await
        .expect_err("unsafe realm");
    assert!(format!("{error:#}").contains("plaintext Bearer realm must match"));
}

#[tokio::test]
async fn bearer_failures_never_render_seed_credentials() {
    let secret = "credential-that-must-not-appear";
    let harness = TestHarness::for_pull(Some(secret)).await;
    harness
        .registry
        .state
        .fail_token
        .store(true, Ordering::SeqCst);
    let error = harness
        .client
        .pull(&harness.registry.reference, &harness.pull_options("layout"))
        .await
        .expect_err("token service failure");
    assert!(!format!("{error:#}").contains(secret));
}

#[tokio::test]
async fn bearer_challenge_accepts_only_same_repository_action_subsets() {
    let harness = TestHarness::for_push(Some("hub-seed-secret")).await;
    harness
        .registry
        .state
        .set_challenge_scope("repository:aos:pull");
    let options = PushOptions::native(harness.fixture.root().to_path_buf(), harness.upload_state());

    harness
        .client
        .push(&harness.registry.reference, &options)
        .await
        .expect("same-repository pull challenge must narrow pull,push");
    assert_eq!(
        harness.registry.state.token_scopes(),
        vec![vec!["repository:aos:pull,push".to_string()]]
    );

    assert_push_challenge_rejected("repository:other:pull").await;
    assert_push_challenge_rejected("repository:aos:pull,delete").await;
}

async fn assert_push_challenge_rejected(challenge_scope: &str) {
    let harness = TestHarness::for_push(Some("hub-seed-secret")).await;
    harness.registry.state.set_challenge_scope(challenge_scope);
    let options = PushOptions::native(harness.fixture.root().to_path_buf(), harness.upload_state());

    let error = harness
        .client
        .push(&harness.registry.reference, &options)
        .await
        .expect_err("challenge must not expand the requested repository grant");
    assert!(
        error
            .to_string()
            .contains("different repository or additional action scope")
    );
    assert_eq!(harness.registry.state.token_requests(), 0);
}

#[tokio::test]
async fn an_expired_cached_registry_token_is_refreshed_once() {
    let harness = TestHarness::for_pull(Some("hub-seed-secret")).await;
    harness
        .client
        .pull(&harness.registry.reference, &harness.pull_options("first"))
        .await
        .expect("initial authenticated pull");
    harness
        .registry
        .state
        .reject_registry_token_once
        .store(true, Ordering::SeqCst);
    harness
        .client
        .pull(&harness.registry.reference, &harness.pull_options("second"))
        .await
        .expect("pull after token refresh");
    assert_eq!(harness.registry.state.token_requests(), 2);
}
