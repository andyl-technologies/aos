//! Signed container release graph inventory, resumability, and digest-only upload tests.

use std::fs;
use std::sync::atomic::Ordering;

use aos_oci::{PushOptions, RegistryClient};

use crate::harness::TestHarness;
use crate::support;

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
