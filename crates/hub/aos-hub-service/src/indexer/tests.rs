//! Unit tests for the Hub registry indexer.

use std::collections::{BTreeMap, BTreeSet};

use aos_hub_db::db::{
    ChannelSummary, Database, IndexSnapshot, ReleaseArtifactSnapshot, ReleaseRow,
    ReleaseSnapshotArtifact,
};
use aos_oci_types::{
    CONTAINER_DSSE_SIGNATURE_NAMESPACE, ContainerDsseEnvelope, ContainerRelease, Descriptor,
    MediaType, Sha256Digest,
};
use aos_registry_format::object::Oid;
use aos_registry_format::refs::Refs;
use aos_registry_format::sshsig;
use sha2::{Digest, Sha256};

use super::channels::{complete_channel_names, default_catalog_release, resolve_channels};
use super::container::{
    descriptor_identity_matches, release_requires_signature, verify_container_dsse,
};
use super::images::{
    ExpectedImageObject, ImageObjectRole, validate_image_publication_receipt,
    verify_system_image_object,
};
use super::releases::{release_snapshot_artifacts, reusable_release_snapshots};
use super::*;
use crate::fetch::StreamedRead;
use crate::fetch::SurfaceFetch;
use crate::fetch::SurfaceObjectEvidence;
use aos_oci_types::{
    Annotations, CONTAINER_RELEASE_SCHEMA_VERSION, CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE,
    CONTAINER_SIGNATURE_INPUT_SCHEMA, ContainerDsseSignature, ContainerNixProvenance,
    ContainerOciRelease, ContainerReferrers, ContainerReleaseIdentity, ContainerSignatureInput,
    ContainerSignatureInputEvidence, NixDefinitionIdentity, NixOutputIdentity, Platform,
    to_canonical_json,
};
use base64::Engine as _;

fn container_descriptor(media_type: MediaType, label: &str) -> Descriptor {
    Descriptor {
        media_type,
        digest: Sha256Digest::digest(label.as_bytes()),
        size: label.len() as u64,
        urls: Vec::new(),
        annotations: Annotations::new(),
        data: None,
        artifact_type: None,
        platform: None,
    }
}

fn container_release_fixture() -> (ContainerRelease, ContainerSignatureInput) {
    let mut platform_manifest =
        container_descriptor(MediaType::OciImageManifest, "platform-manifest");
    platform_manifest.platform = Some(Platform::linux_amd64());
    let evidence = |kind, label| {
        let mut descriptor = container_descriptor(MediaType::OciImageManifest, label);
        descriptor.artifact_type = Some(kind);
        descriptor
    };
    let identity = ContainerReleaseIdentity {
        release: "1.0.0".to_string(),
        package: "aos".to_string(),
        package_version: "0.1.0".to_string(),
        image: "aos".to_string(),
    };
    let oci = ContainerOciRelease {
        index: container_descriptor(MediaType::OciImageIndex, "index"),
        platform_manifests: vec![platform_manifest],
    };
    let nix = ContainerNixProvenance {
        definition: NixDefinitionIdentity {
            attribute: "containerImages.aos".to_string(),
            derivation_path: "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-a.drv".to_string(),
        },
        output: NixOutputIdentity {
            name: "out".to_string(),
            store_path: "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-a".to_string(),
        },
        closure: evidence(MediaType::AosNixClosure, "closure"),
    };
    let release_evidence = ContainerReferrers {
        deployment: None,
        abilities: Some(evidence(
            MediaType::AosContainerStaticAbilities,
            "abilities",
        )),
        sbom: evidence(MediaType::SpdxJson, "sbom"),
        source: evidence(MediaType::AosSourceClosure, "source"),
        license: evidence(MediaType::AosLicenseReport, "license"),
        provenance: evidence(MediaType::InTotoJson, "provenance"),
        signature: evidence(MediaType::DsseEnvelope, "signature"),
    };
    let input = ContainerSignatureInput {
        schema: CONTAINER_SIGNATURE_INPUT_SCHEMA.to_string(),
        identity: identity.clone(),
        oci: oci.clone(),
        nix: nix.clone(),
        evidence: ContainerSignatureInputEvidence {
            deployment: release_evidence.deployment.clone(),
            abilities: release_evidence.abilities.clone(),
            sbom: release_evidence.sbom.clone(),
            source: release_evidence.source.clone(),
            license: release_evidence.license.clone(),
            provenance: release_evidence.provenance.clone(),
        },
    };
    let release = ContainerRelease {
        schema_version: CONTAINER_RELEASE_SCHEMA_VERSION,
        media_type: MediaType::AosContainerRelease,
        identity,
        oci,
        nix,
        evidence: release_evidence,
    };
    (release, input)
}

fn container_dsse_fixture(
    input: &ContainerSignatureInput,
    signing_key: &ed25519_dalek::SigningKey,
) -> (Vec<u8>, String) {
    let payload = to_canonical_json(input).unwrap();
    let trusted = sshsig::trusted_key_line("fixture", &signing_key.verifying_key());
    let keyid = trusted.rsplit(':').next().unwrap().to_string();
    let mut envelope = ContainerDsseEnvelope {
        payload_type: CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE.to_string(),
        payload: base64::engine::general_purpose::STANDARD.encode(payload),
        signatures: vec![ContainerDsseSignature {
            keyid: keyid.clone(),
            sig: base64::engine::general_purpose::STANDARD.encode(b"pending"),
        }],
    };
    let armor = sshsig::sign_armored_namespace(
        &envelope.pae().unwrap(),
        signing_key,
        CONTAINER_DSSE_SIGNATURE_NAMESPACE,
    );
    envelope.signatures[0].sig = base64::engine::general_purpose::STANDARD.encode(armor.as_bytes());
    (to_canonical_json(&envelope).unwrap(), keyid)
}

#[test]
fn container_dsse_binds_exact_input_signature_and_release_signer() {
    let (release, input) = container_release_fixture();
    let signer = ed25519_dalek::SigningKey::from_bytes(&[41; 32]);
    let (bytes, signer_id) = container_dsse_fixture(&input, &signer);
    verify_container_dsse(&release, &bytes, &signer_id).unwrap();

    let wrong = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
    let wrong_id = sshsig::trusted_key_line("wrong", &wrong.verifying_key())
        .rsplit(':')
        .next()
        .unwrap()
        .to_string();
    assert!(verify_container_dsse(&release, &bytes, &wrong_id).is_err());
    assert!(verify_container_dsse(&release, br#"{}"#, &signer_id).is_err());

    let (wrong_signature_bytes, _) = container_dsse_fixture(&input, &wrong);
    let mut wrong_signature: ContainerDsseEnvelope =
        serde_json::from_slice(&wrong_signature_bytes).unwrap();
    wrong_signature.signatures[0].keyid = signer_id.clone();
    assert!(
        verify_container_dsse(
            &release,
            &to_canonical_json(&wrong_signature).unwrap(),
            &signer_id,
        )
        .is_err()
    );

    let mut altered: ContainerDsseEnvelope = serde_json::from_slice(&bytes).unwrap();
    altered.signatures[0].sig = base64::engine::general_purpose::STANDARD.encode(b"malformed");
    assert!(
        verify_container_dsse(&release, &to_canonical_json(&altered).unwrap(), &signer_id).is_err()
    );

    let mut different_input = input;
    different_input.identity.package_version = "0.1.1".to_string();
    let (different_bytes, _) = container_dsse_fixture(&different_input, &signer);
    assert!(verify_container_dsse(&release, &different_bytes, &signer_id).is_err());
}

#[test]
fn pack_path_splits_semver_components() {
    // Mirrors the worked example in docs/engineering/registry/http-layout.md:
    // prerelease/build metadata stays in the third path component.
    let mut parts = "1.0.0-beta+exp.sha.5114f85".splitn(3, '.');
    assert_eq!(parts.next(), Some("1"));
    assert_eq!(parts.next(), Some("0"));
    assert_eq!(parts.next(), Some("0-beta+exp.sha.5114f85"));
}

#[test]
fn transient_backend_errors_are_recognized() {
    let r2_10001 = anyhow::anyhow!(
        "R2 get andyl/demo/info/refs: get: We encountered an internal error. \
         Please try again. (10001)"
    );
    assert!(is_transient_backend_error(&r2_10001));
    // A genuine parse/corruption error is not transient.
    assert!(!is_transient_backend_error(&anyhow::anyhow!(
        "surface advertises no branches"
    )));
    assert!(!is_transient_backend_error(&anyhow::anyhow!(
        "info/refs not UTF-8"
    )));
}

#[test]
fn retention_ref_caps_fail_closed_at_cap_plus_one() {
    let oid = aos_registry_format::object::Oid::from_hex(&"a".repeat(64)).unwrap();
    let mut releases = Refs::default();
    for index in 0..=MAX_RELEASE_TAGS {
        releases.tags.insert(format!("1.0.{index}"), oid);
    }
    assert!(validate_ref_cardinality(&releases).is_err());

    let mut channels = Refs::default();
    for index in 0..=MAX_BRANCHES {
        channels.branches.insert(format!("channel-{index}"), oid);
    }
    assert!(validate_ref_cardinality(&channels).is_err());
}

#[test]
fn draft_branches_are_excluded_from_channel_candidates() {
    let released = Oid::from_hex(&"a".repeat(64)).unwrap();
    let draft = Oid::from_hex(&"b".repeat(64)).unwrap();
    let mut refs = Refs::default();
    refs.branches.insert("stable".into(), released);
    refs.branches.insert("maintainer/work".into(), draft);
    let releases = vec![catalog_release("1.0.0", released.to_hex())];

    assert_eq!(
        complete_channel_names(&refs, &releases).unwrap(),
        ["stable"]
    );
}

fn catalog_release(version: &str, commit_oid: String) -> ReleaseRow {
    ReleaseRow {
        semver: version.into(),
        tag_oid: "c".repeat(64),
        commit_oid,
        signer: None,
        tagged_at: Some(0),
        pack_present: false,
    }
}

#[test]
fn public_catalog_requires_default_channel_release_evidence() {
    let releases = vec![
        catalog_release("1.0.0", "a".repeat(64)),
        catalog_release("2.0.0", "b".repeat(64)),
    ];
    let mut channels = vec![ChannelSummary {
        name: "stable".into(),
        frontier: Some("1.0.0".into()),
        partitions: vec![Some("1.0.0".into()); 256],
    }];

    assert_eq!(
        default_catalog_release(Some("stable"), &channels, &releases)
            .unwrap()
            .semver,
        "1.0.0"
    );
    assert!(default_catalog_release(Some("maintainer/work"), &channels, &releases).is_none());
    assert!(default_catalog_release(None, &channels, &releases).is_none());

    channels[0].frontier = Some("2.0.0".into());
    assert_eq!(
        default_catalog_release(Some("stable"), &channels, &releases)
            .unwrap()
            .semver,
        "2.0.0"
    );
}

#[test]
fn container_sidecar_requires_a_signed_release_even_for_legacy_registries() {
    assert!(release_requires_signature(false, false, false, true));
    assert!(!release_requires_signature(false, false, false, false));
}

#[test]
fn signed_descriptor_identity_rejects_unpersisted_transport_metadata() {
    let admitted = Descriptor::canonical_empty();
    let mut signed = admitted.clone();
    signed
        .urls
        .push("https://example.invalid/object".to_string());

    assert!(!descriptor_identity_matches(&admitted, &signed));
    assert!(signed.validate().is_err());
}

#[test]
fn release_snapshots_retain_every_named_output() {
    let mut package = aos_registry_format::manifest::parse_package_file(
        r#"
[package]
name = "compiler"
description = "test compiler"
license = "MIT"
maintainer = "AOS test"

[[versions]]
version = "1.0.0"

[versions.platforms.x86_64-linux]
store_path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-compiler"
closure_size = 1
source_drv = ""
source_nar_hash = ""

[versions.platforms.x86_64-linux.named_outputs]
dev = { store_path = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-compiler-dev" }
tools = { store_path = "/nix/store/cccccccccccccccccccccccccccccccc-compiler-tools" }
"#,
    )
    .expect("parse multi-output package");

    package.versions[0]
        .platforms
        .get_mut("x86_64-linux")
        .unwrap()
        .named_outputs
        .get_mut("dev")
        .unwrap()
        .deployment = Some(aos_registry_format::manifest::NativeArtifactMeta {
        store_path: "/nix/store/dddddddddddddddddddddddddddddddd-compiler-dev-deployment".into(),
        nar_hash: format!("sha256:{}", "d".repeat(64)),
        nar_size: 1,
        references: Vec::new(),
        document_sha256: format!("sha256:{}", "e".repeat(64)),
        document_size: 1,
    });

    let required_hashes = load::required_package_store_hashes(std::slice::from_ref(&package));
    assert_eq!(
        required_hashes,
        BTreeSet::from([
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            "cccccccccccccccccccccccccccccccc".to_string(),
            "dddddddddddddddddddddddddddddddd".to_string(),
        ])
    );

    let artifacts = release_snapshot_artifacts(&[package]);

    assert_eq!(artifacts.len(), 4);
    assert!(
        artifacts
            .iter()
            .all(|entry| entry.artifact_kind == "output")
    );
    assert_eq!(
        artifacts
            .iter()
            .map(|entry| entry.store_path.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-compiler",
            "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-compiler-dev",
            "/nix/store/cccccccccccccccccccccccccccccccc-compiler-tools",
            "/nix/store/dddddddddddddddddddddddddddddddd-compiler-dev-deployment",
        ])
    );
}

#[tokio::test]
async fn fresh_index_exposes_complete_release_snapshots_for_reuse() {
    let db = Database::open_in_memory().await.unwrap();
    let registry_id = db
        .register_registry("release-reuse", &[], false)
        .await
        .unwrap();
    let artifacts = vec![ReleaseSnapshotArtifact {
        package_name: "minisign".into(),
        package_version: "1.0.0".into(),
        platform: "x86_64-linux".into(),
        artifact_kind: "output".into(),
        store_path: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-minisign".into(),
        store_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
    }];
    let manifest_digest = hex::encode(Sha256::digest(serde_json::to_vec(&artifacts).unwrap()));
    let release = ReleaseRow {
        semver: "1.0.0".into(),
        tag_oid: "a".repeat(64),
        commit_oid: "b".repeat(64),
        signer: Some("release-key".into()),
        tagged_at: Some(1_700_000_000),
        pack_present: true,
    };
    db.apply_snapshot(
        registry_id,
        &IndexSnapshot {
            commit: "c".repeat(64),
            name: "Release reuse".into(),
            releases: vec![release.clone()],
            release_artifact_snapshots: vec![ReleaseArtifactSnapshot {
                release_tag: release.semver.clone(),
                source_commit: release.commit_oid.clone(),
                verified_tag_oid: release.tag_oid.clone(),
                manifest_digest: manifest_digest.clone(),
                artifacts: artifacts.clone(),
                container_release: None,
            }],
            refs_digest: Some("d".repeat(64)),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    assert!(
        reusable_release_snapshots(&db, registry_id)
            .await
            .unwrap()
            .is_empty(),
        "upgraded indexes must rebuild missing browse projections"
    );
    for commit in [&release.commit_oid, &"c".repeat(64)] {
        db.retain_release_browse_catalog(registry_id, commit, &[], None)
            .await
            .unwrap();
    }
    db.retain_release_notes(registry_id, &release.tag_oid, "Release notes")
        .await
        .unwrap();

    let reusable = reusable_release_snapshots(&db, registry_id).await.unwrap();
    let snapshot = reusable.get("1.0.0").unwrap();
    assert_eq!(snapshot.release.semver, release.semver);
    assert_eq!(snapshot.release.tag_oid, release.tag_oid);
    assert_eq!(snapshot.release.commit_oid, release.commit_oid);
    assert_eq!(snapshot.release.signer, release.signer);
    assert_eq!(snapshot.release.tagged_at, release.tagged_at);
    assert_eq!(snapshot.release.pack_present, release.pack_present);
    assert_eq!(snapshot.artifacts.manifest_digest, manifest_digest);
    assert_eq!(snapshot.artifacts.artifacts, artifacts);
    assert!(snapshot.image.is_none());
}

/// A [`SurfaceFetch`] whose `info/refs` read fails with a given error, to
/// exercise the indexer's transient-vs-permanent classification.
struct FailingFetch {
    error: String,
}

#[async_trait::async_trait]
impl SurfaceFetch for FailingFetch {
    async fn fetch(&self, _path: &str) -> Result<Option<Vec<u8>>> {
        Err(anyhow::anyhow!("{}", self.error))
    }
    fn describe(&self) -> String {
        "failing".into()
    }
}

struct MissingFetch;

struct IncompleteMetadataBatch;

#[async_trait::async_trait]
impl SurfaceFetch for IncompleteMetadataBatch {
    async fn fetch(&self, _path: &str) -> Result<Option<Vec<u8>>> {
        panic!("channel reads must use the metadata batch port");
    }

    async fn fetch_metadata_batch(&self, _paths: &[String]) -> Result<Vec<Option<Vec<u8>>>> {
        Ok(Vec::new())
    }

    fn describe(&self) -> String {
        "incomplete-metadata-batch".into()
    }
}

#[tokio::test]
async fn channel_refresh_rejects_an_incomplete_metadata_batch() {
    let db = Database::open_in_memory().await.unwrap();
    let id = db
        .register_registry("metadata-batch", &[], false)
        .await
        .unwrap();
    let registry = db.registry_by_id(id).await.unwrap().unwrap();

    let error = resolve_channels(
        &db,
        &IncompleteMetadataBatch,
        &registry,
        &["stable".into()],
        &[],
        false,
        &BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await
    .unwrap_err();

    assert!(error.to_string().contains("incomplete observation set"));
    assert!(db.channel_floor(id, "stable").await.unwrap().is_none());
}

#[async_trait::async_trait]
impl SurfaceFetch for MissingFetch {
    async fn fetch(&self, _path: &str) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }

    fn describe(&self) -> String {
        "missing-replica".into()
    }
}

#[tokio::test]
async fn missing_replica_cannot_clear_the_authoritative_index() {
    let db = Database::open_in_memory().await.unwrap();
    let registry_id = db
        .register_registry("replica-safety", &[], false)
        .await
        .unwrap();
    let snapshot = IndexSnapshot {
        commit: "c".repeat(64),
        name: "Authoritative registry".into(),
        refs_digest: Some(hex::encode(Sha256::digest(b"authoritative refs"))),
        ..Default::default()
    };
    db.apply_snapshot(registry_id, &snapshot).await.unwrap();
    let registry = db.registry_by_id(registry_id).await.unwrap().unwrap();

    assert!(
        index_registry(&db, &MissingFetch, &registry, Some(999))
            .await
            .is_err()
    );
    assert!(
        reconcile_registry_replica(&db, &MissingFetch, &registry, 999)
            .await
            .is_err()
    );

    let status = db.index_status(registry_id).await.unwrap().unwrap();
    assert_eq!(status.state, "fresh");
    assert_eq!(
        status.last_indexed_commit.as_deref(),
        Some(snapshot.commit.as_str())
    );
    assert_eq!(status.name.as_deref(), Some("Authoritative registry"));
    assert_eq!(
        db.refs_digest(registry_id).await.unwrap(),
        snapshot.refs_digest
    );
}

struct ImageObjectFetch {
    declared_size: u64,
    body: Vec<u8>,
    strong_etag: Option<String>,
}

fn expected_receipt_objects() -> BTreeMap<String, ExpectedImageObject> {
    BTreeMap::from([
        (
            "images/disk".to_string(),
            ExpectedImageObject {
                sha256: "a".repeat(64),
                byte_size: 3,
                role: ImageObjectRole::Disk,
            },
        ),
        (
            "images/info".to_string(),
            ExpectedImageObject {
                sha256: "b".repeat(64),
                byte_size: 2,
                role: ImageObjectRole::ImageInfo,
            },
        ),
    ])
}

fn expected_receipt_digest(registry: &str) -> String {
    let expected = expected_receipt_objects();
    aos_registry_format::manifest::image_catalog_digest(
        registry,
        expected.iter().map(|(key, identity)| {
            (
                key.as_str(),
                match identity.role {
                    ImageObjectRole::Disk => "disk",
                    ImageObjectRole::ImageInfo => "image-info",
                    ImageObjectRole::UpdatePayload => "update-payload",
                },
                identity.byte_size as u64,
                identity.sha256.as_str(),
            )
        }),
    )
}

#[test]
fn publication_receipt_must_exactly_cover_signed_catalog() {
    let commit = "c".repeat(40);
    let registry = "andyl";
    let bytes = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 1,
        "commit": commit.as_str(),
        "registry": registry,
        "catalogDigest": expected_receipt_digest(registry),
        "objects": [
            {
                "key": "images/disk",
                "role": "disk",
                "byteSize": 3,
                "sha256": "a".repeat(64),
            },
            {
                "key": "images/info",
                "role": "image-info",
                "byteSize": 2,
                "sha256": "b".repeat(64),
            }
        ]
    }))
    .unwrap();
    validate_image_publication_receipt(&bytes, &commit, registry, &expected_receipt_objects())
        .unwrap();
}

#[test]
fn publication_receipt_rejects_missing_duplicate_and_wrong_identity() {
    let commit = "c".repeat(40);
    let registry = "andyl";
    for objects in [
        serde_json::json!([{
            "key": "images/disk",
            "role": "disk",
            "byteSize": 3,
            "sha256": "a".repeat(64),
        }]),
        serde_json::json!([
            {
                "key": "images/disk",
                "role": "disk",
                "byteSize": 3,
                "sha256": "a".repeat(64),
            },
            {
                "key": "images/disk",
                "role": "disk",
                "byteSize": 3,
                "sha256": "a".repeat(64),
            }
        ]),
        serde_json::json!([
            {
                "key": "images/disk",
                "role": "disk",
                "byteSize": 4,
                "sha256": "a".repeat(64),
            },
            {
                "key": "images/info",
                "role": "image-info",
                "byteSize": 2,
                "sha256": "b".repeat(64),
            }
        ]),
    ] {
        let bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 1,
            "commit": commit.as_str(),
            "registry": registry,
            "catalogDigest": expected_receipt_digest(registry),
            "objects": objects,
        }))
        .unwrap();
        assert!(
            validate_image_publication_receipt(
                &bytes,
                &commit,
                registry,
                &expected_receipt_objects()
            )
            .is_err()
        );
    }
}

#[test]
fn publication_receipt_cannot_replay_across_commit_registry_or_catalog() {
    let commit = "c".repeat(40);
    let registry = "andyl";
    let value = serde_json::json!({
        "schemaVersion": 1,
        "commit": commit.as_str(),
        "registry": registry,
        "catalogDigest": expected_receipt_digest(registry),
        "objects": [
            {
                "key": "images/disk",
                "role": "disk",
                "byteSize": 3,
                "sha256": "a".repeat(64),
            },
            {
                "key": "images/info",
                "role": "image-info",
                "byteSize": 2,
                "sha256": "b".repeat(64),
            }
        ]
    });
    let bytes = serde_json::to_vec(&value).unwrap();
    assert!(
        validate_image_publication_receipt(
            &bytes,
            &"d".repeat(40),
            registry,
            &expected_receipt_objects(),
        )
        .is_err()
    );
    assert!(
        validate_image_publication_receipt(
            &bytes,
            &commit,
            "different-registry",
            &expected_receipt_objects(),
        )
        .is_err()
    );
    let mut wrong_digest = value;
    wrong_digest["catalogDigest"] = serde_json::json!("f".repeat(64));
    assert!(
        validate_image_publication_receipt(
            &serde_json::to_vec(&wrong_digest).unwrap(),
            &commit,
            registry,
            &expected_receipt_objects(),
        )
        .is_err()
    );
}

#[async_trait::async_trait]
impl SurfaceFetch for ImageObjectFetch {
    async fn fetch(&self, _path: &str) -> Result<Option<Vec<u8>>> {
        unreachable!("signed image verification must use the streaming path")
    }

    async fn fetch_stream(
        &self,
        _path: &str,
        range: Option<(u64, u64)>,
    ) -> Result<Option<StreamedRead>> {
        assert!(range.is_none());
        Ok(Some(StreamedRead {
            body: axum::body::Body::from(self.body.clone()),
            total: self.declared_size,
            range: None,
            strong_etag: self.strong_etag.clone(),
            snapshot_lease_id: None,
        }))
    }

    async fn inventory_strong_etag(&self, _path: &str) -> Result<Option<String>> {
        Ok(self.strong_etag.clone())
    }

    fn describe(&self) -> String {
        "malicious-image-object".into()
    }
}

struct StorageLocalImageFetch {
    evidence: SurfaceObjectEvidence,
}

#[async_trait::async_trait]
impl SurfaceFetch for StorageLocalImageFetch {
    async fn fetch(&self, _path: &str) -> Result<Option<Vec<u8>>> {
        panic!("storage-local image verification must not fetch image bytes")
    }

    fn storage_local_sha256(&self) -> bool {
        true
    }

    async fn inventory_evidence_bounded(
        &self,
        path: &str,
        maximum_bytes: u64,
    ) -> Result<Option<SurfaceObjectEvidence>> {
        assert_eq!(path, "images/raw");
        assert_eq!(maximum_bytes, 3);
        Ok(Some(self.evidence.clone()))
    }

    fn describe(&self) -> String {
        "storage-local-image-fixture".into()
    }
}

#[tokio::test]
async fn signed_image_verifier_uses_storage_local_digest_evidence() {
    let bytes = b"raw";
    let mut leases = Vec::new();
    let verified = verify_system_image_object(
        &StorageLocalImageFetch {
            evidence: SurfaceObjectEvidence {
                provider_version: None,
                sha256: Sha256::digest(bytes).into(),
                size: bytes.len() as i64,
                strong_etag: Some("\"fixture-version\"".into()),
            },
        },
        "images/raw".into(),
        hex::encode(Sha256::digest(bytes)),
        bytes.len() as i64,
        &mut leases,
    )
    .await
    .unwrap();
    assert_eq!(verified.strong_etag, "\"fixture-version\"");
    assert!(leases.is_empty());

    let corrupted = StorageLocalImageFetch {
        evidence: SurfaceObjectEvidence {
            provider_version: None,
            sha256: Sha256::digest(b"other").into(),
            size: bytes.len() as i64,
            strong_etag: Some("\"fixture-version\"".into()),
        },
    };
    assert!(
        verify_system_image_object(
            &corrupted,
            "images/raw".into(),
            hex::encode(Sha256::digest(bytes)),
            bytes.len() as i64,
            &mut leases,
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn signed_image_verifier_accepts_only_exact_bytes() {
    let bytes = b"raw";
    let mut leases = Vec::new();
    let verified = verify_system_image_object(
        &ImageObjectFetch {
            declared_size: bytes.len() as u64,
            body: bytes.to_vec(),
            strong_etag: Some("\"fixture-version\"".into()),
        },
        "images/raw".into(),
        hex::encode(Sha256::digest(bytes)),
        bytes.len() as i64,
        &mut leases,
    )
    .await
    .unwrap();
    assert_eq!(verified.object_key, "images/raw");
    assert_eq!(verified.byte_size, bytes.len() as i64);
}

#[tokio::test]
async fn signed_image_verifier_rejects_backend_without_strong_version() {
    let bytes = b"raw";
    let mut leases = Vec::new();
    let error = verify_system_image_object(
        &ImageObjectFetch {
            declared_size: bytes.len() as u64,
            body: bytes.to_vec(),
            strong_etag: None,
        },
        "images/raw".into(),
        hex::encode(Sha256::digest(bytes)),
        bytes.len() as i64,
        &mut leases,
    )
    .await
    .unwrap_err();
    assert!(format!("{error:#}").contains("strong version"));
}

#[tokio::test]
async fn signed_image_verifier_rejects_oversized_declaration_before_streaming() {
    let mut leases = Vec::new();
    let error = verify_system_image_object(
        &ImageObjectFetch {
            declared_size: u64::MAX,
            body: vec![0; 1024],
            strong_etag: Some("\"fixture-version\"".into()),
        },
        "images/raw".into(),
        hex::encode(Sha256::digest(b"raw")),
        3,
        &mut leases,
    )
    .await
    .unwrap_err();
    assert!(format!("{error:#}").contains("backend declared"));
}

#[tokio::test]
async fn signed_image_verifier_stops_at_oversized_stream() {
    let mut leases = Vec::new();
    let error = verify_system_image_object(
        &ImageObjectFetch {
            declared_size: 3,
            body: b"raw-plus-unbounded-tail".to_vec(),
            strong_etag: Some("\"fixture-version\"".into()),
        },
        "images/raw".into(),
        hex::encode(Sha256::digest(b"raw")),
        3,
        &mut leases,
    )
    .await
    .unwrap_err();
    assert!(format!("{error:#}").contains("exceeded its signed 3 byte size"));
}

#[tokio::test]
async fn transient_surface_error_records_pending_not_failed() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("acme", "Acme").await.unwrap();
    let id = db
        .create_managed_registry(org_id, "", "app", "public", &[], false)
        .await
        .unwrap();
    let registry = db.registry_by_slug("acme/app").await.unwrap().unwrap();
    let fetch = FailingFetch {
        error: "R2 get acme/app/info/refs: get: We encountered an internal error. \
                Please try again. (10001)"
            .into(),
    };

    // A freshly-created registry starts `empty`. A retryable R2 10001 on the
    // surface read must NOT mark it `failed`, and must NOT regress it off the
    // terminal `empty` state — R2 throws this same 10001 for a missing key,
    // so an empty registry's read flaps; the guard keeps it empty.
    let outcome = index_and_record(&db, &fetch, &registry).await.unwrap();
    assert!(
        outcome.pending,
        "a transient backend error is a no-content run"
    );
    let status = db.index_status(id).await.unwrap().unwrap();
    assert_eq!(
        status.state, "empty",
        "empty must survive a transient error"
    );
    assert!(status.error.is_none());

    // From a non-terminal state (here, a prior hard failure), the same
    // transient error records the benign `pending` retry state — still never
    // leaving the index stuck on `failed`.
    db.mark_index_failed(id, "boom").await.unwrap();
    let outcome = index_and_record(&db, &fetch, &registry).await.unwrap();
    assert!(outcome.pending);
    let status = db.index_status(id).await.unwrap().unwrap();
    assert_eq!(status.state, "pending");
    assert!(status.error.is_none(), "pending carries no error message");
}

#[tokio::test]
async fn permanent_surface_error_still_fails() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("acme", "Acme").await.unwrap();
    db.create_managed_registry(org_id, "", "bad", "public", &[], false)
        .await
        .unwrap();
    let registry = db.registry_by_slug("acme/bad").await.unwrap().unwrap();
    // A non-transient error (e.g. a malformed surface) is a real failure.
    let fetch = FailingFetch {
        error: "objects/ab/cd is corrupt".into(),
    };
    let result = index_and_record(&db, &fetch, &registry).await;
    assert!(result.is_err(), "a permanent error propagates");
    let status = db.index_status(registry.id).await.unwrap().unwrap();
    assert!(matches!(status.state.as_str(), "failed" | "stale"));
}
