//! Pull resumption, filesystem hardening, redirect isolation, cancellation, and manifest checks.

use std::fs;
use std::sync::atomic::Ordering;

use aos_oci::{PlatformSelector, PullOptions, PushOptions, RegistryClient, RegistryReference};
use aos_oci_types::{
    Annotations, Descriptor, ImageIndex, MediaType, Platform, Sha256Digest, to_canonical_json,
};
use axum::Router;
use axum::routing::any;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::harness::TestHarness;
use crate::registry_mock::{
    SpawnedServer, cancel_when_event_seen, find_file_with_extension, has_file_with_extension,
    redirect_every_request, redirect_upload_chunk, spawn_redirect_sink, stall_forever,
};
use crate::support;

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
    let client = RegistryClient::new(
        &reference,
        Some(&server.origin()),
        Some("token".to_string()),
    )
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
