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
        reusable_release_snapshots(&db, registry_id, None)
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

    let reusable = reusable_release_snapshots(&db, registry_id, None)
        .await
        .unwrap();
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

#[test]
fn transient_index_error_classification_is_conservative_and_fail_closed() {
    for transient in [
        anyhow::anyhow!("sending storage work plan: operation timed out"),
        anyhow::anyhow!("storage Worker returned HTTP 503 Service Unavailable"),
        anyhow::anyhow!("storage Worker returned HTTP 504 Gateway Timeout"),
        anyhow::anyhow!("storage Worker returned HTTP 429 Too Many Requests"),
        anyhow::anyhow!("R2 get demo/info/refs: Please try again. (10001)"),
        anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "connection timed out",
        )),
        anyhow::Error::new(IndexBuildLeaseBusy),
    ] {
        assert!(
            is_transient_index_error(&transient),
            "expected transient error: {transient:#}"
        );
    }

    for integrity_or_permanent in [
        anyhow::anyhow!("signed image object 'images/raw' is unavailable"),
        anyhow::anyhow!("native documentation NAR is unavailable"),
        anyhow::anyhow!("objects/ab/cd is corrupt"),
        anyhow::anyhow!("signed image object 'images/raw' does not match catalog SHA-256"),
        anyhow::anyhow!("signed image object 'images/raw' changed after publication verification"),
        anyhow::anyhow!("invalid signature on release tag '1.0.0'"),
        anyhow::anyhow!("native documentation projection digest differs"),
        anyhow::anyhow!("release catalog signature verification failed"),
        anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "unexpected eof while decompressing loose object",
        )),
        aos_hub_model::url_guard::FetchError("path escapes surface root".into()).into(),
        aos_hub_model::url_guard::FetchError("response exceeds the 1048576-byte cap".into()).into(),
        aos_hub_model::url_guard::FetchError("HTTP 403 Forbidden".into()).into(),
        aos_hub_model::url_guard::FetchError("unsupported scheme ftp".into()).into(),
    ] {
        assert!(
            !is_transient_index_error(&integrity_or_permanent),
            "integrity/missing-object error must fail closed: {integrity_or_permanent:#}"
        );
    }
}

#[tokio::test]
async fn periodic_transient_error_preserves_fresh_state_while_integrity_and_new_commit_fail_closed()
{
    use aos_registry_format::object::{self, ObjectKind, TreeEntry};
    use aos_registry_format::tag::render_tag_payload;
    use ed25519_dalek::SigningKey;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct FlakyPeriodicSurface {
        objects: BTreeMap<String, Vec<u8>>,
        fail_channels_transient: AtomicBool,
        fail_channels_integrity: AtomicBool,
        fetch_count: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl SurfaceFetch for FlakyPeriodicSurface {
        async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
            self.fetch_count.fetch_add(1, Ordering::Relaxed);
            if path.starts_with("channels/") {
                if self.fail_channels_transient.load(Ordering::Relaxed) {
                    anyhow::bail!("storage Worker returned HTTP 503 Service Unavailable");
                }
                if self.fail_channels_integrity.load(Ordering::Relaxed) {
                    return Ok(Some(b"corrupt invalid signature tag".to_vec()));
                }
            }
            Ok(self.objects.get(path).cloned())
        }

        fn describe(&self) -> String {
            "flaky-periodic-surface".into()
        }
    }

    let key = SigningKey::from_bytes(&[55; 32]);
    let trusted = vec![sshsig::trusted_key_line("periodic", &key.verifying_key())];
    let db = Database::open_in_memory().await.unwrap();
    let registry_id = db
        .register_registry("periodic-preserve", &trusted, true)
        .await
        .unwrap();
    let registry = db.registry_by_id(registry_id).await.unwrap().unwrap();

    let mut objects = BTreeMap::new();
    let mut put = |kind: ObjectKind, body: &[u8]| -> Oid {
        let oid = object::hash_object(kind, body);
        objects.insert(oid.loose_path(), object::encode_loose(kind, body).unwrap());
        oid
    };
    let reg_toml = put(ObjectKind::Blob, b"[registry]\nname = \"Periodic\"\n");
    let root = {
        let entries = vec![TreeEntry {
            mode: "100644".into(),
            name: "registry.toml".into(),
            oid: reg_toml,
        }];
        put(ObjectKind::Tree, &object::encode_tree(&entries))
    };
    let headers = format!(
        "tree {root}\nauthor Test <t@example.org> 10 +0000\ncommitter Test <t@example.org> 10 +0000\n"
    );
    let payload = format!("{headers}\nInit\n");
    let sig = sshsig::sign_armored(payload.as_bytes(), &key)
        .trim_end()
        .replace('\n', "\n ");
    let commit1 = put(
        ObjectKind::Commit,
        format!("{headers}gpgsig-sha256 {sig}\n\nInit\n").as_bytes(),
    );
    let tag_body = render_tag_payload("1.0.0", &commit1.to_hex(), "commit", "Test", 10).unwrap();
    let tag_sig = sshsig::sign_armored(tag_body.as_bytes(), &key);
    let tag1 = put(ObjectKind::Tag, format!("{tag_body}{tag_sig}").as_bytes());
    let chan_body = render_tag_payload("stable", &tag1.to_hex(), "tag", "Test", 10).unwrap();
    let chan_sig = sshsig::sign_armored(chan_body.as_bytes(), &key);
    for bucket in 0..=255 {
        objects.insert(
            format!("channels/stable/{bucket:02x}"),
            format!("{chan_body}{chan_sig}").into_bytes(),
        );
    }
    objects.insert(
        "info/refs".into(),
        format!("{commit1}\trefs/heads/stable\n{tag1}\trefs/tags/1.0.0\n").into_bytes(),
    );
    objects.insert("HEAD".into(), b"ref: refs/heads/stable\n".to_vec());

    let surface = FlakyPeriodicSurface {
        objects,
        fail_channels_transient: AtomicBool::new(false),
        fail_channels_integrity: AtomicBool::new(false),
        fetch_count: AtomicUsize::new(0),
    };

    // Initial full index establishes `fresh` state at commit1.
    index_and_record(&db, &surface, &registry).await.unwrap();
    let status = db.index_status(registry_id).await.unwrap().unwrap();
    assert_eq!(status.state, "fresh");
    assert_eq!(
        status.last_indexed_commit.as_deref(),
        Some(commit1.to_hex().as_str())
    );

    // 1. Transient periodic error on unchanged commit preserves `fresh`.
    surface
        .fail_channels_transient
        .store(true, Ordering::Relaxed);
    let periodic_opts = IndexOptions {
        preserve_fresh_on_transient_error: true,
        skip_if_lease_busy: true,
        ..IndexOptions::default()
    };
    assert!(
        index_and_record_with_options(&db, &surface, &registry, None, None, periodic_opts)
            .await
            .is_err()
    );
    let status = db.index_status(registry_id).await.unwrap().unwrap();
    assert_eq!(
        status.state, "fresh",
        "transient periodic error on unchanged commit must preserve fresh state"
    );
    assert!(status.error.is_none());

    // 2. Transient error on info/refs itself also preserves `fresh` during periodic tick.
    let timeout_fetch = FailingFetch {
        error: "sending storage work plan: operation timed out".into(),
    };
    assert!(
        index_and_record_with_options(&db, &timeout_fetch, &registry, None, None, periodic_opts)
            .await
            .is_err()
    );
    let status = db.index_status(registry_id).await.unwrap().unwrap();
    assert_eq!(status.state, "fresh");

    // 3. Explicit `force_full_reindex` still fails closed on transient errors.
    let forced_opts = IndexOptions {
        force_full_reindex: true,
        preserve_fresh_on_transient_error: true,
        ..IndexOptions::default()
    };
    assert!(
        index_and_record_with_options(&db, &surface, &registry, None, None, forced_opts)
            .await
            .is_err()
    );
    assert_eq!(
        db.index_status(registry_id).await.unwrap().unwrap().state,
        "failed"
    );

    // Recover back to fresh.
    surface
        .fail_channels_transient
        .store(false, Ordering::Relaxed);
    index_and_record(&db, &surface, &registry).await.unwrap();
    assert_eq!(
        db.index_status(registry_id).await.unwrap().unwrap().state,
        "fresh"
    );

    // 4. Real cryptographic/integrity error during periodic tick MUST still fail closed.
    surface
        .fail_channels_integrity
        .store(true, Ordering::Relaxed);
    assert!(
        index_and_record_with_options(&db, &surface, &registry, None, None, periodic_opts)
            .await
            .is_err()
    );
    assert_eq!(
        db.index_status(registry_id).await.unwrap().unwrap().state,
        "failed",
        "real signature/integrity failure must fail closed even on periodic tick"
    );

    // Recover back to fresh for scrub and new-commit fail-closed checks.
    surface
        .fail_channels_integrity
        .store(false, Ordering::Relaxed);
    index_and_record(&db, &surface, &registry).await.unwrap();
    assert_eq!(
        db.index_status(registry_id).await.unwrap().unwrap().state,
        "fresh"
    );

    // 5. Explicit `scrub_storage: true` combined with `preserve_fresh_on_transient_error: true`
    //    MUST still fail closed on transient errors.
    surface
        .fail_channels_transient
        .store(true, Ordering::Relaxed);
    let scrub_opts = IndexOptions {
        scrub_storage: true,
        preserve_fresh_on_transient_error: true,
        ..IndexOptions::default()
    };
    assert!(
        index_and_record_with_options(&db, &surface, &registry, None, None, scrub_opts)
            .await
            .is_err()
    );
    assert_eq!(
        db.index_status(registry_id).await.unwrap().unwrap().state,
        "failed",
        "explicit scrub_storage must fail closed even when preserve_fresh_on_transient_error is set"
    );

    // Recover back to fresh, then advertise a NEW commit that hits a transient error.
    surface
        .fail_channels_transient
        .store(false, Ordering::Relaxed);
    index_and_record(&db, &surface, &registry).await.unwrap();
    assert_eq!(
        db.index_status(registry_id).await.unwrap().unwrap().state,
        "fresh"
    );

    // 6. A new advertised commit (`commit2 != commit1`) hitting a transient error
    //    during a periodic tick MUST fail closed rather than silently hiding a
    //    broken new release behind `fresh`.
    let mut new_commit_objects = surface.objects.clone();
    let headers2 = format!(
        "tree {root}\nparent {commit1}\nauthor Test <t@example.org> 20 +0000\ncommitter Test <t@example.org> 20 +0000\n"
    );
    let payload2 = format!("{headers2}\nRelease 2\n");
    let sig2 = sshsig::sign_armored(payload2.as_bytes(), &key)
        .trim_end()
        .replace('\n', "\n ");
    let commit2 = {
        let body = format!("{headers2}gpgsig-sha256 {sig2}\n\nRelease 2\n");
        let oid = object::hash_object(ObjectKind::Commit, body.as_bytes());
        new_commit_objects.insert(
            oid.loose_path(),
            object::encode_loose(ObjectKind::Commit, body.as_bytes()).unwrap(),
        );
        oid
    };
    let tag2_body = render_tag_payload("1.1.0", &commit2.to_hex(), "commit", "Test", 20).unwrap();
    let tag2_sig = sshsig::sign_armored(tag2_body.as_bytes(), &key);
    let tag2 = {
        let body = format!("{tag2_body}{tag2_sig}");
        let oid = object::hash_object(ObjectKind::Tag, body.as_bytes());
        new_commit_objects.insert(
            oid.loose_path(),
            object::encode_loose(ObjectKind::Tag, body.as_bytes()).unwrap(),
        );
        oid
    };
    new_commit_objects.insert(
        "info/refs".into(),
        format!("{commit2}\trefs/heads/stable\n{tag1}\trefs/tags/1.0.0\n{tag2}\trefs/tags/1.1.0\n")
            .into_bytes(),
    );
    let new_commit_surface = FlakyPeriodicSurface {
        objects: new_commit_objects,
        fail_channels_transient: AtomicBool::new(true),
        fail_channels_integrity: AtomicBool::new(false),
        fetch_count: AtomicUsize::new(0),
    };
    assert!(
        index_and_record_with_options(
            &db,
            &new_commit_surface,
            &registry,
            None,
            None,
            periodic_opts
        )
        .await
        .is_err()
    );
    assert_eq!(
        db.index_status(registry_id).await.unwrap().unwrap().state,
        "failed",
        "transient error on a new advertised commit must fail closed"
    );
}

#[tokio::test]
async fn published_image_verification_uses_sql_without_remote_etag_probes_unless_scrubbing() {
    use super::images::{
        ExpectedImageObject, ImageObjectRole, verify_published_system_image_objects,
    };
    use aos_hub_db::db::{
        NewRegistryPublication, NewSurfacePlacementSpec, RegistryPublicationManifestObject,
        SetRegistryPublicationPlacement, SurfaceTarget,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingEtagFetch {
        etag: String,
        etag_probes: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl SurfaceFetch for CountingEtagFetch {
        async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
            panic!("unexpected raw fetch for {path}")
        }

        async fn inventory_strong_etag(&self, _path: &str) -> Result<Option<String>> {
            self.etag_probes.fetch_add(1, Ordering::Relaxed);
            Ok(Some(self.etag.clone()))
        }

        fn describe(&self) -> String {
            "counting-etag-fetch".into()
        }
    }

    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("sql-pub-org", "SQL Pub Org").await.unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", "sql-pub-verify", "public", &[], false)
        .await
        .unwrap();
    let binding_id = db
        .create_topology_binding(
            Some(org_id),
            "sql-pub-binding",
            &org.stable_id,
            "r2-pub",
            "r2",
            None,
            Some("test-bucket"),
            Some("reg"),
            Some("https"),
            Some("dns"),
            Some(b"storage.example.invalid"),
            Some(443),
            Some("auto"),
            Some("private"),
        )
        .await
        .unwrap();
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "primary".into(),
            binding_id,
            prefix: "reg".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();
    db.observe_surface_placement(placement.id, "ready", "complete", 1)
        .await
        .unwrap();

    let payload = b"system-image-disk-bytes";
    let sha = hex::encode(Sha256::digest(payload));
    let size = payload.len() as i64;
    let pub_id = "pub-sql-fast-1";
    let key = "images/sha256/disk.img.zst";
    let strong_etag = "\"pub-etag-v1\"";

    db.create_registry_publication(&NewRegistryPublication {
        publication_id: pub_id.into(),
        registry_id,
        generation: "gen-sql-1".into(),
        manifest_digest: "e".repeat(64),
        refs_digest: "f".repeat(64),
        default_commit: Some("a".repeat(64)),
        parent_publication_id: None,
    })
    .await
    .unwrap();
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: pub_id.into(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: 1,
    })
    .await
    .unwrap();
    db.admit_registry_publication_manifest_objects(
        registry_id,
        pub_id,
        &[RegistryPublicationManifestObject {
            object_key: key.into(),
            expected_hash: sha.clone(),
            expected_size: size,
            object_kind: "immutable".into(),
        }],
    )
    .await
    .unwrap();
    let object = db
        .surface_object_named(SurfaceTarget::Registry(registry_id), key)
        .await
        .unwrap()
        .unwrap();
    db.record_registry_publication_object_presence(
        pub_id,
        object.id,
        placement.id,
        &sha,
        size,
        Some(strong_etag),
        1,
    )
    .await
    .unwrap();
    db.advance_registry_publication(pub_id, "preparing", "writing_pointers", 2)
        .await
        .unwrap();
    let updated_placement = db.surface_placement(placement.id).await.unwrap().unwrap();
    let updated_placement = db
        .begin_registry_pointer_advance(
            pub_id,
            updated_placement.id,
            updated_placement.resource_version,
            updated_placement.watermark_resource_version.unwrap(),
            3,
        )
        .await
        .unwrap();
    db.finalize_registry_pointer_advance(
        pub_id,
        updated_placement.id,
        updated_placement.resource_version,
        updated_placement.watermark_resource_version.unwrap(),
        4,
    )
    .await
    .unwrap();
    let pub_state = db
        .registry_publication_state(registry_id)
        .await
        .unwrap()
        .unwrap();
    db.commit_ready_registry_publication(registry_id, pub_id, pub_state.resource_version, 5)
        .await
        .unwrap();

    let expected = BTreeMap::from([(
        key.to_string(),
        ExpectedImageObject {
            sha256: sha.clone(),
            byte_size: size,
            role: ImageObjectRole::Disk,
        },
    )]);

    // Normal verification uses committed SQL evidence with ZERO remote ETag probes.
    let fetch = CountingEtagFetch {
        etag: strong_etag.into(),
        etag_probes: AtomicUsize::new(0),
    };
    let verified =
        verify_published_system_image_objects(&db, &fetch, pub_id, placement.id, &expected, false)
            .await
            .unwrap();
    assert_eq!(verified.len(), 1);
    assert_eq!(verified[0].strong_etag, strong_etag);
    assert_eq!(
        fetch.etag_probes.load(Ordering::Relaxed),
        0,
        "publication-backed verification must not issue remote ETag probes when not scrubbing"
    );

    // Tampered catalog digest still fails closed even in SQL-only mode.
    let tampered = BTreeMap::from([(
        key.to_string(),
        ExpectedImageObject {
            sha256: "f".repeat(64),
            byte_size: size,
            role: ImageObjectRole::Disk,
        },
    )]);
    assert!(
        verify_published_system_image_objects(&db, &fetch, pub_id, placement.id, &tampered, false)
            .await
            .is_err(),
        "catalog SHA-256 mismatch against registry_publication_objects must fail closed"
    );

    // Explicit scrub probes physical storage and rejects ETag drift.
    let drifted_fetch = CountingEtagFetch {
        etag: "\"drifted-etag-v2\"".into(),
        etag_probes: AtomicUsize::new(0),
    };
    assert!(
        verify_published_system_image_objects(
            &db,
            &drifted_fetch,
            pub_id,
            placement.id,
            &expected,
            true,
        )
        .await
        .is_err(),
        "scrub_storage must probe physical ETag and fail closed on drift"
    );
    assert_eq!(drifted_fetch.etag_probes.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn image_and_doc_bearing_registry_reuses_immutable_releases_with_zero_doc_and_etag_fetches() {
    use aos_hub_db::db::{
        NewRegistryPublication, NewSurfacePlacementSpec, RegistryPublicationManifestObject,
        SetRegistryPublicationPlacement, SurfaceTarget,
    };
    use aos_registry_format::object::{self, ObjectKind, TreeEntry};
    use aos_registry_format::tag::render_tag_payload;
    use ed25519_dalek::SigningKey;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingReleaseSurface {
        objects: BTreeMap<String, Vec<u8>>,
        git_object_reads: AtomicUsize,
        doc_nar_reads: AtomicUsize,
        etag_probes: AtomicUsize,
    }

    impl CountingReleaseSurface {
        fn reset_counts(&self) {
            self.git_object_reads.store(0, Ordering::Relaxed);
            self.doc_nar_reads.store(0, Ordering::Relaxed);
            self.etag_probes.store(0, Ordering::Relaxed);
        }
    }

    #[async_trait::async_trait]
    impl SurfaceFetch for CountingReleaseSurface {
        async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
            if path.starts_with("objects/") {
                self.git_object_reads.fetch_add(1, Ordering::Relaxed);
            }
            if path.starts_with("nar/") && path.ends_with(".nar") {
                self.doc_nar_reads.fetch_add(1, Ordering::Relaxed);
            }
            Ok(self.objects.get(path).cloned())
        }

        async fn size(&self, path: &str) -> Result<Option<u64>> {
            Ok(self.objects.get(path).map(|bytes| bytes.len() as u64))
        }

        async fn inventory_strong_etag(&self, _path: &str) -> Result<Option<String>> {
            self.etag_probes.fetch_add(1, Ordering::Relaxed);
            Ok(Some("\"fixture-etag-v1\"".into()))
        }

        fn describe(&self) -> String {
            "counting-release-surface".into()
        }
    }

    fn make_doc_nar(doc_json: &[u8]) -> Vec<u8> {
        let mut nar = Vec::new();
        let mut push_str = |bytes: &[u8]| {
            nar.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            nar.extend_from_slice(bytes);
            while nar.len() % 8 != 0 {
                nar.push(0);
            }
        };
        for token in [
            b"nix-archive-1".as_slice(),
            b"(",
            b"type",
            b"directory",
            b"entry",
            b"(",
            b"name",
            b"options.json",
            b"node",
            b"(",
            b"type",
            b"regular",
            b"contents",
            doc_json,
            b")",
            b")",
            b")",
        ] {
            push_str(token);
        }
        nar
    }

    let key = SigningKey::from_bytes(&[61; 32]);
    let trusted = vec![sshsig::trusted_key_line("reuse-img", &key.verifying_key())];
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("reuse-org", "Reuse Org").await.unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", "reuse-img", "public", &trusted, true)
        .await
        .unwrap();
    let binding_id = db
        .create_topology_binding(
            Some(org_id),
            "reuse-r2-binding",
            &org.stable_id,
            "r2-reuse",
            "r2",
            None,
            Some("test-bucket"),
            Some("reuse-img"),
            Some("https"),
            Some("dns"),
            Some(b"storage.example.invalid"),
            Some(443),
            Some("auto"),
            Some("private"),
        )
        .await
        .unwrap();
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "primary".into(),
            binding_id,
            prefix: "reuse-img".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();
    db.observe_surface_placement(placement.id, "ready", "complete", 1)
        .await
        .unwrap();

    let mut objects = BTreeMap::new();
    let put_git = |objects: &mut BTreeMap<String, Vec<u8>>, kind: ObjectKind, body: &[u8]| -> Oid {
        let oid = object::hash_object(kind, body);
        objects.insert(oid.loose_path(), object::encode_loose(kind, body).unwrap());
        oid
    };

    // Build doc NAR + disk image + image-info for release 1.0.0.
    let doc1_json = br#"{"schema":"aos.module.documentation","scope":["package","aos-system"],"system":"x86_64-linux","packages":[{"name":"aos-system","version":"1.0.0"}],"options":[],"abilities":{}}"#;
    let doc1_nar = make_doc_nar(doc1_json);
    let doc1_nar_sha = hex::encode(Sha256::digest(&doc1_nar));
    let doc1_json_sha = hex::encode(Sha256::digest(doc1_json));
    let doc1_hash = "1".repeat(32);
    let doc1_store_path = format!("/nix/store/{doc1_hash}-aos-system-docs");
    let doc1_narinfo_key = format!("{doc1_hash}.narinfo");
    let doc1_nar_key = format!("nar/{doc1_nar_sha}.nar");
    let doc1_narinfo = format!(
        "StorePath: {doc1_store_path}\nURL: {doc1_nar_key}\nCompression: none\nFileHash: sha256:{doc1_nar_sha}\nFileSize: {}\nNarHash: sha256:{doc1_nar_sha}\nNarSize: {}\n",
        doc1_nar.len(),
        doc1_nar.len()
    );
    objects.insert(doc1_narinfo_key.clone(), doc1_narinfo.into_bytes());
    objects.insert(doc1_nar_key.clone(), doc1_nar.clone());

    let disk_nar = b"disk-nar-bytes-1.0.0".to_vec();
    let disk_nar_sha = hex::encode(Sha256::digest(&disk_nar));
    let disk_hash = "2".repeat(32);
    let disk_store_path = format!("/nix/store/{disk_hash}-aos-system-raw");
    let disk_narinfo_key = format!("{disk_hash}.narinfo");
    let disk_nar_key = format!("nar/{disk_nar_sha}.nar");
    let disk_narinfo = format!(
        "StorePath: {disk_store_path}\nURL: {disk_nar_key}\nCompression: none\nFileHash: sha256:{disk_nar_sha}\nFileSize: {}\nNarHash: sha256:{disk_nar_sha}\nNarSize: {}\n",
        disk_nar.len(),
        disk_nar.len()
    );
    objects.insert(disk_narinfo_key.clone(), disk_narinfo.into_bytes());
    objects.insert(disk_nar_key.clone(), disk_nar.clone());

    let raw_bytes = b"direct-raw-image-1.0.0".to_vec();
    let raw_sha = hex::encode(Sha256::digest(&raw_bytes));
    let raw_key = aos_registry_format::manifest::immutable_image_object_key(
        &raw_sha,
        "aos-1.0.0-x86_64.img.zst",
    );
    let info_bytes = br#"{"format":"raw"}"#.to_vec();
    let info_sha = hex::encode(Sha256::digest(&info_bytes));
    let info_key = aos_registry_format::manifest::immutable_image_contract_object_key(
        &raw_sha,
        &info_sha,
        "image-info.json",
    );
    objects.insert(raw_key.clone(), raw_bytes.clone());
    objects.insert(info_key.clone(), info_bytes.clone());

    let reg_toml = put_git(
        &mut objects,
        ObjectKind::Blob,
        b"[registry]\nname = \"ReuseImg\"\n",
    );
    let pkg1_toml = format!(
        r#"[package]
name = "aos-system"
description = "System image"
license = "MIT"
maintainer = "test"
sysroot = true

[[versions]]
version = "1.0.0"

[versions.platforms.x86_64-linux]
store_path = "{disk_store_path}"
nar_hash = "sha256:{disk_nar_sha}"
nar_size = {disk_nar_len}
closure_size = {disk_nar_len}
source_drv = ""
source_nar_hash = ""
requires-features = ["native-package-modules-v1"]

[versions.platforms.x86_64-linux.references]
requires-features = ["native-package-modules-v1"]
hashes = []

[versions.platforms.x86_64-linux.deployment]
store_path = "{doc1_store_path}"
nar_hash = "sha256:{doc1_nar_sha}"
nar_size = {doc1_nar_len}
references = []
document_sha256 = "sha256:{doc1_json_sha}"
document_size = {doc1_json_len}

[versions.platforms.x86_64-linux.module_documentation]
store_path = "{doc1_store_path}"
nar_hash = "sha256:{doc1_nar_sha}"
nar_size = {doc1_nar_len}
references = []
document_sha256 = "sha256:{doc1_json_sha}"
document_size = {doc1_json_len}

[[versions.platforms.x86_64-linux.images]]
format = "raw"
store_path = "{disk_store_path}"
nar_hash = "sha256:{disk_nar_sha}"
nar_size = {disk_nar_len}

[versions.platforms.x86_64-linux.images.delivery]
schema_version = 1
release = "1.0.0"
platform = "x86_64-linux"
architecture = "x86_64"
logical_image_id = "{logical_id}"
logical_disk_sha256 = "{raw_sha}"
object_key = "{raw_key}"
sha256 = "{raw_sha}"
byte_size = {raw_len}
filename = "aos-1.0.0-x86_64.img.zst"
media_type = "application/vnd.aos.disk-image.raw+zstd"
compression = "zstd"
compatible_targets = ["bare-metal"]

[versions.platforms.x86_64-linux.images.delivery.artifact_contract]
schema = "aos.test.boot-artifacts/v1"

[versions.platforms.x86_64-linux.images.delivery.artifact_contract.document]
filename = "image-info.json"
object_key = "{info_key}"
sha256 = "{info_sha}"
byte_size = {info_len}
media_type = "application/vnd.aos.image-info+json"
"#,
        logical_id = "d".repeat(64),
        disk_nar_len = disk_nar.len(),
        doc1_nar_len = doc1_nar.len(),
        doc1_json_len = doc1_json.len(),
        raw_len = raw_bytes.len(),
        info_len = info_bytes.len(),
    );
    let pkg1_blob = put_git(&mut objects, ObjectKind::Blob, pkg1_toml.as_bytes());
    let bucket1 = put_git(
        &mut objects,
        ObjectKind::Tree,
        &object::encode_tree(&[TreeEntry {
            mode: "100644".into(),
            name: "aos-system.toml".into(),
            oid: pkg1_blob,
        }]),
    );
    let packages1 = put_git(
        &mut objects,
        ObjectKind::Tree,
        &object::encode_tree(&[TreeEntry {
            mode: "40000".into(),
            name: "00".into(),
            oid: bucket1,
        }]),
    );
    let root1 = put_git(
        &mut objects,
        ObjectKind::Tree,
        &object::encode_tree(&[
            TreeEntry {
                mode: "40000".into(),
                name: "packages".into(),
                oid: packages1,
            },
            TreeEntry {
                mode: "100644".into(),
                name: "registry.toml".into(),
                oid: reg_toml,
            },
        ]),
    );
    let headers1 = format!(
        "tree {root1}\nauthor Test <t@example.org> 10 +0000\ncommitter Test <t@example.org> 10 +0000\n"
    );
    let payload1 = format!("{headers1}\nRelease 1.0.0\n");
    let sig1 = sshsig::sign_armored(payload1.as_bytes(), &key)
        .trim_end()
        .replace('\n', "\n ");
    let commit1 = put_git(
        &mut objects,
        ObjectKind::Commit,
        format!("{headers1}gpgsig-sha256 {sig1}\n\nRelease 1.0.0\n").as_bytes(),
    );
    let tag1_body = render_tag_payload("1.0.0", &commit1.to_hex(), "commit", "Test", 10).unwrap();
    let tag1_sig = sshsig::sign_armored(tag1_body.as_bytes(), &key);
    let tag1 = put_git(
        &mut objects,
        ObjectKind::Tag,
        format!("{tag1_body}{tag1_sig}").as_bytes(),
    );
    let chan1_body = render_tag_payload("stable", &tag1.to_hex(), "tag", "Test", 10).unwrap();
    let chan1_sig = sshsig::sign_armored(chan1_body.as_bytes(), &key);
    for bucket in 0..=255 {
        objects.insert(
            format!("channels/stable/{bucket:02x}"),
            format!("{chan1_body}{chan1_sig}").into_bytes(),
        );
    }
    let receipt_digest = aos_registry_format::manifest::image_catalog_digest(
        "ReuseImg",
        [
            (
                raw_key.as_str(),
                "disk",
                raw_bytes.len() as u64,
                raw_sha.as_str(),
            ),
            (
                info_key.as_str(),
                "image-info",
                info_bytes.len() as u64,
                info_sha.as_str(),
            ),
        ],
    );
    let receipt1 = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 1,
        "commit": commit1.to_hex(),
        "registry": "ReuseImg",
        "catalogDigest": receipt_digest,
        "objects": [
            { "key": raw_key, "role": "disk", "byteSize": raw_bytes.len(), "sha256": raw_sha },
            { "key": info_key, "role": "image-info", "byteSize": info_bytes.len(), "sha256": info_sha },
        ]
    }))
    .unwrap();
    objects.insert(format!("publication-receipts/{commit1}.json"), receipt1);

    let refs1 = format!("{commit1}\trefs/heads/stable\n{tag1}\trefs/tags/1.0.0\n").into_bytes();
    let refs1_digest = hex::encode(Sha256::digest(&refs1));
    objects.insert("info/refs".into(), refs1);
    objects.insert("HEAD".into(), b"ref: refs/heads/stable\n".to_vec());

    // Commit publication 1 in SQL so `registry_publication_objects` backs every image/cache object.
    async fn commit_pub(
        db: &Database,
        registry_id: i64,
        placement_id: i64,
        pub_id: &str,
        generation: &str,
        refs_digest: String,
        default_commit: String,
        parent_publication_id: Option<&str>,
        manifest_objs: &[(String, Vec<u8>)],
    ) {
        db.create_registry_publication(&NewRegistryPublication {
            publication_id: pub_id.into(),
            registry_id,
            generation: generation.into(),
            manifest_digest: hex::encode(Sha256::digest(pub_id.as_bytes())),
            refs_digest,
            default_commit: Some(default_commit),
            parent_publication_id: parent_publication_id.map(str::to_owned),
        })
        .await
        .unwrap();
        db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
            publication_id: pub_id.into(),
            placement_id,
            required: true,
            state: "preparing".into(),
            observed_at: 10,
        })
        .await
        .unwrap();
        let entries: Vec<RegistryPublicationManifestObject> = manifest_objs
            .iter()
            .map(|(k, b)| RegistryPublicationManifestObject {
                object_key: k.clone(),
                expected_hash: hex::encode(Sha256::digest(b)),
                expected_size: b.len() as i64,
                object_kind: "immutable".into(),
            })
            .collect();
        db.admit_registry_publication_manifest_objects(registry_id, pub_id, &entries)
            .await
            .unwrap();
        for (k, b) in manifest_objs {
            let obj = db
                .surface_object_named(SurfaceTarget::Registry(registry_id), k)
                .await
                .unwrap()
                .unwrap();
            db.record_registry_publication_object_presence(
                pub_id,
                obj.id,
                placement_id,
                &hex::encode(Sha256::digest(b)),
                b.len() as i64,
                Some("\"fixture-etag-v1\""),
                10,
            )
            .await
            .unwrap();
        }
        db.advance_registry_publication(pub_id, "preparing", "writing_pointers", 11)
            .await
            .unwrap();
        let updated_placement = db.surface_placement(placement_id).await.unwrap().unwrap();
        let updated_placement = db
            .begin_registry_pointer_advance(
                pub_id,
                updated_placement.id,
                updated_placement.resource_version,
                updated_placement.watermark_resource_version.unwrap(),
                12,
            )
            .await
            .unwrap();
        db.finalize_registry_pointer_advance(
            pub_id,
            updated_placement.id,
            updated_placement.resource_version,
            updated_placement.watermark_resource_version.unwrap(),
            13,
        )
        .await
        .unwrap();
        let pub_state = db
            .registry_publication_state(registry_id)
            .await
            .unwrap()
            .unwrap();
        db.commit_ready_registry_publication(registry_id, pub_id, pub_state.resource_version, 14)
            .await
            .unwrap();
    }

    let pub1_objects = vec![
        (raw_key.clone(), raw_bytes.clone()),
        (info_key.clone(), info_bytes.clone()),
        (disk_narinfo_key.clone(), objects[&disk_narinfo_key].clone()),
        (disk_nar_key.clone(), disk_nar.clone()),
    ];
    commit_pub(
        &db,
        registry_id,
        placement.id,
        "pub-reuse-1",
        "gen-reuse-1",
        refs1_digest,
        commit1.to_hex(),
        None,
        &pub1_objects,
    )
    .await;

    let registry = db.registry_by_id(registry_id).await.unwrap().unwrap();
    let mut surface = CountingReleaseSurface {
        objects,
        git_object_reads: AtomicUsize::new(0),
        doc_nar_reads: AtomicUsize::new(0),
        etag_probes: AtomicUsize::new(0),
    };

    // Pass 1: Initial full index of image+doc bearing release 1.0.0.
    let first = index_and_record_from_placement(&db, &surface, &registry, Some(placement.id))
        .await
        .unwrap();
    assert!(!first.incremental);
    assert_eq!(first.releases, 1);
    assert_eq!(db.list_system_images(registry_id).await.unwrap().len(), 1);
    assert_eq!(
        surface.doc_nar_reads.load(Ordering::Relaxed),
        1,
        "initial cold index reads the release 1.0.0 doc NAR once"
    );
    assert_eq!(
        surface.etag_probes.load(Ordering::Relaxed),
        0,
        "publication-backed image verification uses SQL without remote ETag probes"
    );

    // Pass 2: Unchanged periodic re-check MUST take incremental fast path with
    // 0 Git object reads, 0 doc NAR reads, and 0 ETag probes even though the
    // registry has a system image catalog!
    surface.reset_counts();
    let second = index_and_record_from_placement(&db, &surface, &registry, Some(placement.id))
        .await
        .unwrap();
    assert!(
        second.incremental,
        "unchanged image-bearing registry must take incremental fast path"
    );
    assert_eq!(surface.git_object_reads.load(Ordering::Relaxed), 0);
    assert_eq!(surface.doc_nar_reads.load(Ordering::Relaxed), 0);
    assert_eq!(surface.etag_probes.load(Ordering::Relaxed), 0);

    // Pass 3: Publish a new release 1.1.0 (no new doc NAR changes) alongside
    // immutable 1.0.0 with a new publication. Release 1.0.0 MUST be reused in
    // O(1) with 0 doc NAR reads and 0 ETag probes!
    let headers2 = format!(
        "tree {root1}\nparent {commit1}\nauthor Test <t@example.org> 20 +0000\ncommitter Test <t@example.org> 20 +0000\n"
    );
    let payload2 = format!("{headers2}\nRelease 1.1.0\n");
    let sig2 = sshsig::sign_armored(payload2.as_bytes(), &key)
        .trim_end()
        .replace('\n', "\n ");
    let commit2 = put_git(
        &mut surface.objects,
        ObjectKind::Commit,
        format!("{headers2}gpgsig-sha256 {sig2}\n\nRelease 1.1.0\n").as_bytes(),
    );
    let tag2_body = render_tag_payload("1.1.0", &commit2.to_hex(), "commit", "Test", 20).unwrap();
    let tag2_sig = sshsig::sign_armored(tag2_body.as_bytes(), &key);
    let tag2 = put_git(
        &mut surface.objects,
        ObjectKind::Tag,
        format!("{tag2_body}{tag2_sig}").as_bytes(),
    );
    let refs2 =
        format!("{commit2}\trefs/heads/stable\n{tag1}\trefs/tags/1.0.0\n{tag2}\trefs/tags/1.1.0\n")
            .into_bytes();
    let refs2_digest = hex::encode(Sha256::digest(&refs2));
    surface.objects.insert("info/refs".into(), refs2);
    commit_pub(
        &db,
        registry_id,
        placement.id,
        "pub-reuse-2",
        "gen-reuse-2",
        refs2_digest,
        commit2.to_hex(),
        Some("pub-reuse-1"),
        &pub1_objects,
    )
    .await;

    surface.reset_counts();
    let third = index_and_record_from_placement(&db, &surface, &registry, Some(placement.id))
        .await
        .unwrap();
    assert!(!third.incremental);
    assert_eq!(third.releases, 2);
    assert_eq!(
        surface.doc_nar_reads.load(Ordering::Relaxed),
        0,
        "reused release 1.0.0 and identical-doc 1.1.0 must trigger 0 doc NAR reads"
    );
    assert_eq!(
        surface.etag_probes.load(Ordering::Relaxed),
        0,
        "reused publication-backed image objects must trigger 0 remote ETag probes"
    );
}

#[tokio::test]
async fn signed_release_catalog_ingests_with_zero_nar_decompression_and_fails_closed() {
    use aos_hub_db::db::{
        NewRegistryPublication, NewSurfacePlacementSpec, RegistryPublicationManifestObject,
        SetRegistryPublicationPlacement, SurfaceTarget,
    };
    use aos_registry_format::manifest::parse_package_file;
    use aos_registry_format::object::{self, ObjectKind, Oid, TreeEntry};
    use aos_registry_format::sshsig;
    use aos_release_format::catalog::{
        CatalogImageFormatV1, CatalogNativeDocumentationV1, CatalogObjectRefV1,
        CatalogRegistryMetadataV1, CatalogSearchDocumentV1, CatalogSystemImageV1,
        RELEASE_CATALOG_V1, ReleaseCatalogV1, SignedReleaseCatalogV1, catalog_path,
    };
    use aos_release_format::plan::ReleaseClass;
    use ed25519_dalek::SigningKey;
    use sha2::{Digest as _, Sha256};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CatalogCountingSurface {
        objects: BTreeMap<String, Vec<u8>>,
        forbidden_git_blobs: std::collections::BTreeSet<String>,
        forbidden_blob_reads: AtomicUsize,
        doc_nar_reads: AtomicUsize,
        etag_probes: AtomicUsize,
        catalog_reads: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl SurfaceFetch for CatalogCountingSurface {
        async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
            if self.forbidden_git_blobs.contains(path) {
                self.forbidden_blob_reads.fetch_add(1, Ordering::Relaxed);
            }
            if path.ends_with(".nar") && path.contains("doc-") {
                self.doc_nar_reads.fetch_add(1, Ordering::Relaxed);
            }
            if path.ends_with("/release-catalog.json") {
                self.catalog_reads.fetch_add(1, Ordering::Relaxed);
            }
            Ok(self.objects.get(path).cloned())
        }

        async fn size(&self, path: &str) -> Result<Option<u64>> {
            Ok(self.objects.get(path).map(|bytes| bytes.len() as u64))
        }

        async fn inventory_strong_etag(&self, path: &str) -> Result<Option<String>> {
            self.etag_probes.fetch_add(1, Ordering::Relaxed);
            Ok(self
                .objects
                .contains_key(path)
                .then(|| "\"catalog-etag-v1\"".to_owned()))
        }

        fn describe(&self) -> String {
            "catalog-counting-surface".into()
        }
    }

    fn put_git(objects: &mut BTreeMap<String, Vec<u8>>, kind: ObjectKind, body: &[u8]) -> Oid {
        let oid = object::hash_object(kind, body);
        let loose = object::encode_loose(kind, body).unwrap();
        objects.insert(oid.loose_path(), loose);
        oid
    }

    fn render_tag_payload(
        name: &str,
        target: &str,
        kind: &str,
        tagger: &str,
        ts: i64,
    ) -> Result<String> {
        Ok(format!(
            "object {target}\ntype {kind}\ntag {name}\ntagger {tagger} <t@example.org> {ts} +0000\n\nrelease {name}\n"
        ))
    }

    async fn commit_pub(
        db: &Database,
        registry_id: i64,
        placement_id: i64,
        pub_id: &str,
        generation: &str,
        refs_digest: String,
        default_commit: String,
        parent_publication_id: Option<&str>,
        manifest_objs: &[(String, Vec<u8>)],
    ) {
        db.create_registry_publication(&NewRegistryPublication {
            publication_id: pub_id.into(),
            registry_id,
            generation: generation.into(),
            manifest_digest: hex::encode(Sha256::digest(pub_id.as_bytes())),
            refs_digest,
            default_commit: Some(default_commit),
            parent_publication_id: parent_publication_id.map(str::to_owned),
        })
        .await
        .unwrap();
        db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
            publication_id: pub_id.into(),
            placement_id,
            required: true,
            state: "preparing".into(),
            observed_at: 10,
        })
        .await
        .unwrap();
        let entries: Vec<RegistryPublicationManifestObject> = manifest_objs
            .iter()
            .map(|(k, b)| RegistryPublicationManifestObject {
                object_key: k.clone(),
                expected_hash: hex::encode(Sha256::digest(b)),
                expected_size: b.len() as i64,
                object_kind: "immutable".into(),
            })
            .collect();
        db.admit_registry_publication_manifest_objects(registry_id, pub_id, &entries)
            .await
            .unwrap();
        for (k, b) in manifest_objs {
            let obj = db
                .surface_object_named(SurfaceTarget::Registry(registry_id), k)
                .await
                .unwrap()
                .unwrap();
            db.record_registry_publication_object_presence(
                pub_id,
                obj.id,
                placement_id,
                &hex::encode(Sha256::digest(b)),
                b.len() as i64,
                Some("\"catalog-etag-v1\""),
                10,
            )
            .await
            .unwrap();
        }
        db.advance_registry_publication(pub_id, "preparing", "writing_pointers", 11)
            .await
            .unwrap();
        let updated_placement = db.surface_placement(placement_id).await.unwrap().unwrap();
        let updated_placement = db
            .begin_registry_pointer_advance(
                pub_id,
                updated_placement.id,
                updated_placement.resource_version,
                updated_placement.watermark_resource_version.unwrap(),
                12,
            )
            .await
            .unwrap();
        db.finalize_registry_pointer_advance(
            pub_id,
            updated_placement.id,
            updated_placement.resource_version,
            updated_placement.watermark_resource_version.unwrap(),
            13,
        )
        .await
        .unwrap();
        let pub_state = db
            .registry_publication_state(registry_id)
            .await
            .unwrap()
            .unwrap();
        db.commit_ready_registry_publication(registry_id, pub_id, pub_state.resource_version, 14)
            .await
            .unwrap();
    }

    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("cat-org", "Catalog Org").await.unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    let key = SigningKey::from_bytes(&[91; 32]);
    let wrong_key = SigningKey::from_bytes(&[92; 32]);
    let trusted = vec![sshsig::trusted_key_line("CatalogReg", &key.verifying_key())];
    let registry_id = db
        .create_managed_registry(org_id, "", "catalog-reg", "public", &trusted, true)
        .await
        .unwrap();
    let binding_id = db
        .create_topology_binding(
            Some(org_id),
            "cat-r2-binding",
            &org.stable_id,
            "r2-cat",
            "r2",
            None,
            Some("test-bucket"),
            Some("cat-prefix"),
            Some("https"),
            Some("dns"),
            Some(b"storage.example.invalid"),
            Some(443),
            Some("auto"),
            Some("private"),
        )
        .await
        .unwrap();
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "primary".into(),
            binding_id,
            prefix: "cat".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();
    db.observe_surface_placement(placement.id, "ready", "complete", 1)
        .await
        .unwrap();

    let mut objects = BTreeMap::new();
    let reg_toml = put_git(
        &mut objects,
        ObjectKind::Blob,
        b"[registry]\nname = \"CatalogReg\"\ndescription = \"Catalog test\"\n",
    );

    // Direct disk image + metadata + narinfo for release 1.0.0.
    let raw_bytes = b"catalog-raw-disk-image".to_vec();
    let raw_sha = hex::encode(Sha256::digest(&raw_bytes));
    let info_bytes = br#"{"schema":"aos.image.info","version":"1.0.0"}"#.to_vec();
    let info_sha = hex::encode(Sha256::digest(&info_bytes));
    let raw_key = aos_registry_format::manifest::immutable_image_object_key(
        &raw_sha,
        "aos-system-1.0.0-x86_64-linux.img.zst",
    );
    let info_key = aos_registry_format::manifest::immutable_image_contract_object_key(
        &raw_sha,
        &info_sha,
        "image-info.json",
    );
    objects.insert(raw_key.clone(), raw_bytes.clone());
    objects.insert(info_key.clone(), info_bytes.clone());

    let disk_hash = "3".repeat(32);
    let disk_store_path = format!("/nix/store/{disk_hash}-aos-system-1.0.0-raw");
    let disk_nar = b"disk-nar-bytes".to_vec();
    let disk_nar_sha = hex::encode(Sha256::digest(&disk_nar));
    let disk_nar_key = format!("nar/{disk_nar_sha}.nar");
    let disk_narinfo_key = format!("{disk_hash}.narinfo");
    objects.insert(disk_nar_key.clone(), disk_nar.clone());
    objects.insert(
        disk_narinfo_key.clone(),
        format!(
            "StorePath: {disk_store_path}\nURL: {disk_nar_key}\nCompression: none\nFileHash: sha256:{disk_nar_sha}\nFileSize: {}\nNarHash: sha256:{disk_nar_sha}\nNarSize: {}\n",
            disk_nar.len(),
            disk_nar.len()
        )
        .into_bytes(),
    );

    // Native documentation artifact for release 1.0.0 (notice: NAR is tracked
    // so any decompression or download increments `doc_nar_reads`).
    let doc_json = br#"{"schema":"aos.module.documentation","scope":["package","aos-system"],"system":"x86_64-linux","packages":[{"name":"aos-system","version":"1.0.0"}],"options":[],"abilities":{}}"#;
    let doc_json_sha = hex::encode(Sha256::digest(doc_json));
    let doc_nar = {
        let mut nar = Vec::new();
        let mut push = |bytes: &[u8]| {
            nar.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            nar.extend_from_slice(bytes);
            while nar.len() % 8 != 0 {
                nar.push(0);
            }
        };
        for tok in [
            b"nix-archive-1".as_slice(),
            b"(",
            b"type",
            b"directory",
            b"entry",
            b"(",
            b"name",
            b"options.json",
            b"node",
            b"(",
            b"type",
            b"regular",
            b"contents",
            doc_json,
            b")",
            b")",
            b")",
        ] {
            push(tok);
        }
        nar
    };
    let doc_nar_sha = hex::encode(Sha256::digest(&doc_nar));
    let doc_hash = "4".repeat(32);
    let doc_store_path = format!("/nix/store/{doc_hash}-aos-system-docs");
    let doc_nar_key = format!("nar/doc-{doc_nar_sha}.nar");
    let doc_narinfo_key = format!("{doc_hash}.narinfo");
    objects.insert(doc_nar_key.clone(), doc_nar.clone());
    objects.insert(
        doc_narinfo_key.clone(),
        format!(
            "StorePath: {doc_store_path}\nURL: {doc_nar_key}\nCompression: none\nFileHash: sha256:{doc_nar_sha}\nFileSize: {}\nNarHash: sha256:{doc_nar_sha}\nNarSize: {}\n",
            doc_nar.len(),
            doc_nar.len()
        )
        .into_bytes(),
    );

    let pkg1_toml = format!(
        r#"[package]
name = "aos-system"
description = "AOS System"
license = "Apache-2.0"
maintainer = "test"
sysroot = true

[[versions]]
version = "1.0.0"

[versions.platforms.x86_64-linux]
store_path = "{disk_store_path}"
nar_hash = "sha256:{disk_nar_sha}"
nar_size = {disk_nar_len}
closure_size = {disk_nar_len}
source_drv = ""
source_nar_hash = ""
requires-features = ["native-package-modules-v1"]

[versions.platforms.x86_64-linux.references]
requires-features = ["native-package-modules-v1"]
hashes = []

[versions.platforms.x86_64-linux.deployment]
store_path = "{doc_store_path}"
nar_hash = "sha256:{doc_nar_sha}"
nar_size = {doc_nar_len}
references = []
document_sha256 = "sha256:{doc_json_sha}"
document_size = {doc_json_len}

[versions.platforms.x86_64-linux.module_documentation]
store_path = "{doc_store_path}"
nar_hash = "sha256:{doc_nar_sha}"
nar_size = {doc_nar_len}
references = []
document_sha256 = "sha256:{doc_json_sha}"
document_size = {doc_json_len}

[[versions.platforms.x86_64-linux.images]]
format = "raw"
store_path = "{disk_store_path}"
nar_hash = "sha256:{disk_nar_sha}"
nar_size = {disk_nar_len}

[versions.platforms.x86_64-linux.images.delivery]
schema_version = 1
release = "1.0.0"
platform = "x86_64-linux"
architecture = "x86_64"
logical_image_id = "{logical_id}"
logical_disk_sha256 = "{raw_sha}"
object_key = "{raw_key}"
sha256 = "{raw_sha}"
byte_size = {raw_len}
filename = "aos-system-1.0.0-x86_64-linux.img.zst"
media_type = "application/vnd.aos.disk-image.raw+zstd"
compression = "zstd"
compatible_targets = ["bare-metal"]

[versions.platforms.x86_64-linux.images.delivery.artifact_contract]
schema = "aos.test.boot-artifacts/v1"

[versions.platforms.x86_64-linux.images.delivery.artifact_contract.document]
filename = "image-info.json"
object_key = "{info_key}"
sha256 = "{info_sha}"
byte_size = {info_len}
media_type = "application/vnd.aos.image-info+json"
"#,
        logical_id = "e".repeat(64),
        disk_nar_len = disk_nar.len(),
        doc_nar_len = doc_nar.len(),
        doc_json_len = doc_json.len(),
        raw_len = raw_bytes.len(),
        info_len = info_bytes.len(),
    );
    let pkg1_parsed = parse_package_file(&pkg1_toml).unwrap();
    let pkg1_blob = put_git(&mut objects, ObjectKind::Blob, pkg1_toml.as_bytes());
    let bucket1 = put_git(
        &mut objects,
        ObjectKind::Tree,
        &object::encode_tree(&[TreeEntry {
            mode: "100644".into(),
            name: "aos-system.toml".into(),
            oid: pkg1_blob,
        }]),
    );
    let packages1 = put_git(
        &mut objects,
        ObjectKind::Tree,
        &object::encode_tree(&[TreeEntry {
            mode: "40000".into(),
            name: "00".into(),
            oid: bucket1,
        }]),
    );
    let root1 = put_git(
        &mut objects,
        ObjectKind::Tree,
        &object::encode_tree(&[
            TreeEntry {
                mode: "40000".into(),
                name: "packages".into(),
                oid: packages1,
            },
            TreeEntry {
                mode: "100644".into(),
                name: "registry.toml".into(),
                oid: reg_toml,
            },
        ]),
    );
    let headers1 = format!(
        "tree {root1}\nauthor Test <t@example.org> 10 +0000\ncommitter Test <t@example.org> 10 +0000\n"
    );
    let payload1 = format!("{headers1}\nRelease 1.0.0\n");
    let sig1 = sshsig::sign_armored(payload1.as_bytes(), &key)
        .trim_end()
        .replace('\n', "\n ");
    let commit1 = put_git(
        &mut objects,
        ObjectKind::Commit,
        format!("{headers1}gpgsig-sha256 {sig1}\n\nRelease 1.0.0\n").as_bytes(),
    );
    let tag1_body = render_tag_payload("1.0.0", &commit1.to_hex(), "commit", "Test", 10).unwrap();
    let tag1_sig = sshsig::sign_armored(tag1_body.as_bytes(), &key);
    let tag1 = put_git(
        &mut objects,
        ObjectKind::Tag,
        format!("{tag1_body}{tag1_sig}").as_bytes(),
    );

    // Second commit (HEAD + release 2.0.0) with a simpler package tree so
    // `1.0.0` is a distinct historical commit whose Git blob MUST NOT be read!
    let root2 = put_git(
        &mut objects,
        ObjectKind::Tree,
        &object::encode_tree(&[TreeEntry {
            mode: "100644".into(),
            name: "registry.toml".into(),
            oid: reg_toml,
        }]),
    );
    let headers2 = format!(
        "tree {root2}\nparent {commit1}\nauthor Test <t@example.org> 20 +0000\ncommitter Test <t@example.org> 20 +0000\n"
    );
    let payload2 = format!("{headers2}\nRelease 2.0.0\n");
    let sig2 = sshsig::sign_armored(payload2.as_bytes(), &key)
        .trim_end()
        .replace('\n', "\n ");
    let commit2 = put_git(
        &mut objects,
        ObjectKind::Commit,
        format!("{headers2}gpgsig-sha256 {sig2}\n\nRelease 2.0.0\n").as_bytes(),
    );
    let tag2_body = render_tag_payload("2.0.0", &commit2.to_hex(), "commit", "Test", 20).unwrap();
    let tag2_sig = sshsig::sign_armored(tag2_body.as_bytes(), &key);
    let tag2 = put_git(
        &mut objects,
        ObjectKind::Tag,
        format!("{tag2_body}{tag2_sig}").as_bytes(),
    );

    let chan_body = render_tag_payload("stable", &tag1.to_hex(), "tag", "Test", 20).unwrap();
    let chan_sig = sshsig::sign_armored(chan_body.as_bytes(), &key);
    for bucket in 0..=255 {
        objects.insert(
            format!("channels/stable/{bucket:02x}"),
            format!("{chan_body}{chan_sig}").into_bytes(),
        );
    }

    let receipt_digest = aos_registry_format::manifest::image_catalog_digest(
        "CatalogReg",
        [
            (
                raw_key.as_str(),
                "disk",
                raw_bytes.len() as u64,
                raw_sha.as_str(),
            ),
            (
                info_key.as_str(),
                "image-info",
                info_bytes.len() as u64,
                info_sha.as_str(),
            ),
        ],
    );
    objects.insert(
        format!("publication-receipts/{commit1}.json"),
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 1,
            "commit": commit1.to_hex(),
            "registry": "CatalogReg",
            "catalogDigest": receipt_digest,
            "objects": [
                { "key": raw_key, "role": "disk", "byteSize": raw_bytes.len(), "sha256": raw_sha },
                { "key": info_key, "role": "image-info", "byteSize": info_bytes.len(), "sha256": info_sha },
            ]
        }))
        .unwrap(),
    );

    // Build signed release catalogs for 1.0.0 and 2.0.0.
    let img_delivery = pkg1_parsed.versions[0].platforms["x86_64-linux"].images[0]
        .delivery
        .clone();
    let catalog1 = ReleaseCatalogV1 {
        schema_version: RELEASE_CATALOG_V1.into(),
        registry: "CatalogReg".into(),
        release_id: "release-1.0.0".into(),
        version: "1.0.0".into(),
        release_class: ReleaseClass::Stable,
        registry_commit: commit1.to_hex(),
        default_release: None,
        registry_metadata: Some(CatalogRegistryMetadataV1 {
            name: "CatalogReg".into(),
            description: Some("Catalog test".into()),
            readme: None,
            default_release: None,
        }),
        packages: vec![pkg1_parsed.clone()],
        native_documentation: vec![CatalogNativeDocumentationV1 {
            package: "aos-system".into(),
            version: "1.0.0".into(),
            platform: "x86_64-linux".into(),
            store_path: doc_store_path.clone(),
            nar_hash: format!("sha256:{doc_nar_sha}"),
            nar_size: doc_nar.len() as u64,
            document_sha256: format!("sha256:{doc_json_sha}"),
            document_size: doc_json.len() as u64,
            has_ability_operations: true,
            search_documents: vec![CatalogSearchDocumentV1 {
                kind: "operation".into(),
                key: "aos-system.reload".into(),
                title: "Reload system".into(),
                summary: "Reloads system configuration".into(),
                terms: BTreeMap::from([("reload".into(), 10)]),
            }],
        }],
        container_release: None,
        system_images: vec![CatalogSystemImageV1 {
            system_variant: "aos-system".into(),
            platform: "x86_64-linux".into(),
            logical_disk_sha256: raw_sha.clone(),
            metadata: CatalogObjectRefV1 {
                object_key: info_key.clone(),
                store_path: String::new(),
                sha256: info_sha.clone(),
                byte_size: info_bytes.len() as u64,
                media_type: "application/vnd.aos.image-info+json".into(),
            },
            formats: vec![CatalogImageFormatV1 {
                format: "raw".into(),
                store_path: disk_store_path.clone(),
                nar_hash: format!("sha256:{disk_nar_sha}"),
                nar_size: disk_nar.len() as u64,
                object_key: raw_key.clone(),
                sha256: raw_sha.clone(),
                byte_size: raw_bytes.len() as u64,
                media_type: "application/vnd.aos.disk-image.raw+zstd".into(),
                filename: "aos-system-1.0.0-x86_64-linux.img.zst".into(),
                compression: img_delivery.compression,
                compatible_targets: img_delivery.compatible_targets.clone(),
                delivery: img_delivery,
            }],
        }],
    };
    let signed_catalog1 = SignedReleaseCatalogV1::sign_with_key(catalog1.clone(), &key)
        .unwrap()
        .to_canonical_bytes()
        .unwrap();
    let catalog1_path = catalog_path(ReleaseClass::Stable, "1.0.0");
    objects.insert(catalog1_path.clone(), signed_catalog1.clone());

    let catalog2 = ReleaseCatalogV1 {
        schema_version: RELEASE_CATALOG_V1.into(),
        registry: "CatalogReg".into(),
        release_id: "release-2.0.0".into(),
        version: "2.0.0".into(),
        release_class: ReleaseClass::Stable,
        registry_commit: commit2.to_hex(),
        default_release: None,
        registry_metadata: Some(CatalogRegistryMetadataV1 {
            name: "CatalogReg".into(),
            description: Some("Catalog test".into()),
            readme: None,
            default_release: None,
        }),
        packages: Vec::new(),
        native_documentation: Vec::new(),
        container_release: None,
        system_images: Vec::new(),
    };
    let signed_catalog2 = SignedReleaseCatalogV1::sign_with_key(catalog2, &key)
        .unwrap()
        .to_canonical_bytes()
        .unwrap();
    let catalog2_path = catalog_path(ReleaseClass::Stable, "2.0.0");
    objects.insert(catalog2_path, signed_catalog2);

    let refs =
        format!("{commit2}\trefs/heads/stable\n{tag1}\trefs/tags/1.0.0\n{tag2}\trefs/tags/2.0.0\n")
            .into_bytes();
    let refs_digest = hex::encode(Sha256::digest(&refs));
    objects.insert("info/refs".into(), refs);
    objects.insert("HEAD".into(), b"ref: refs/heads/stable\n".to_vec());

    let pub_objects = vec![
        (raw_key.clone(), raw_bytes.clone()),
        (info_key.clone(), info_bytes.clone()),
        (disk_narinfo_key.clone(), objects[&disk_narinfo_key].clone()),
        (disk_nar_key.clone(), disk_nar.clone()),
        (doc_narinfo_key.clone(), objects[&doc_narinfo_key].clone()),
        (doc_nar_key.clone(), doc_nar.clone()),
    ];
    commit_pub(
        &db,
        registry_id,
        placement.id,
        "pub-cat-1",
        "gen-cat-1",
        refs_digest.clone(),
        commit2.to_hex(),
        None,
        &pub_objects,
    )
    .await;

    let registry = db.registry_by_id(registry_id).await.unwrap().unwrap();
    let mut surface = CatalogCountingSurface {
        objects,
        forbidden_git_blobs: std::collections::BTreeSet::from([pkg1_blob.loose_path()]),
        forbidden_blob_reads: AtomicUsize::new(0),
        doc_nar_reads: AtomicUsize::new(0),
        etag_probes: AtomicUsize::new(0),
        catalog_reads: AtomicUsize::new(0),
    };

    // 1. Positive fast-path ingestion: 0 Git blob walks for 1.0.0, 0 doc NAR
    //    decompressions, 0 remote ETag probes!
    let outcome = index_and_record_from_placement(&db, &surface, &registry, Some(placement.id))
        .await
        .unwrap();
    assert_eq!(outcome.releases, 2);
    assert_eq!(
        surface.forbidden_blob_reads.load(Ordering::Relaxed),
        0,
        "signed release catalog must avoid Git package tree walks for release 1.0.0"
    );
    assert_eq!(
        surface.doc_nar_reads.load(Ordering::Relaxed),
        0,
        "signed release catalog must perform zero remote doc NAR decompressions"
    );
    assert_eq!(
        surface.etag_probes.load(Ordering::Relaxed),
        0,
        "publication-backed catalog ingestion must perform zero remote ETag probes"
    );
    assert_eq!(surface.catalog_reads.load(Ordering::Relaxed), 2);
    assert_eq!(db.list_system_images(registry_id).await.unwrap().len(), 1);
    let indexed_docs = db
        .native_documentation_by_commit(registry_id, &commit1.to_hex())
        .await
        .unwrap();
    let doc_row = indexed_docs
        .get(&("aos-system".into(), "1.0.0".into(), "x86_64-linux".into()))
        .expect("pre-extracted native doc must be persisted to SQL");
    assert_eq!(doc_row.search.len(), 1);
    assert_eq!(doc_row.search[0].kind, "operation");
    assert_eq!(doc_row.search[0].key, "aos-system.reload");

    // 2. Fail-closed negative cases (forced reindex so catalog is re-verified):
    // 2a. Untrusted signer key.
    let bad_sig = SignedReleaseCatalogV1::sign_with_key(catalog1.clone(), &wrong_key)
        .unwrap()
        .to_canonical_bytes()
        .unwrap();
    surface.objects.insert(catalog1_path.clone(), bad_sig);
    let err = index_registry_with_options(
        &db,
        &surface,
        &registry,
        Some(placement.id),
        None,
        IndexOptions {
            force_full_reindex: true,
            ..IndexOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("verifying signed release catalog"));

    // 2b. Mismatched commit OID (valid signature, wrong commit).
    let mut wrong_commit_catalog = catalog1.clone();
    wrong_commit_catalog.registry_commit = "f".repeat(64);
    let wrong_commit_bytes = SignedReleaseCatalogV1::sign_with_key(wrong_commit_catalog, &key)
        .unwrap()
        .to_canonical_bytes()
        .unwrap();
    surface
        .objects
        .insert(catalog1_path.clone(), wrong_commit_bytes);
    let err = index_registry_with_options(
        &db,
        &surface,
        &registry,
        Some(placement.id),
        None,
        IndexOptions {
            force_full_reindex: true,
            ..IndexOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("commit"));

    // 2c. Mismatched registry identity.
    let mut wrong_reg_catalog = catalog1.clone();
    wrong_reg_catalog.registry = "ForeignRegistry".into();
    let wrong_reg_bytes = SignedReleaseCatalogV1::sign_with_key(wrong_reg_catalog, &key)
        .unwrap()
        .to_canonical_bytes()
        .unwrap();
    surface
        .objects
        .insert(catalog1_path.clone(), wrong_reg_bytes);
    let err = index_registry_with_options(
        &db,
        &surface,
        &registry,
        Some(placement.id),
        None,
        IndexOptions {
            force_full_reindex: true,
            ..IndexOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("registry"));

    // 2d. Missing doc narinfo (tampered doc store path absent from SQL & surface).
    let mut missing_doc_catalog = catalog1.clone();
    let missing_store_path = format!("/nix/store/{}-missing-docs", "9".repeat(32));
    missing_doc_catalog.packages[0].versions[0]
        .platforms
        .get_mut("x86_64-linux")
        .unwrap()
        .module_documentation
        .as_mut()
        .unwrap()
        .store_path = missing_store_path.clone();
    missing_doc_catalog.native_documentation[0].store_path = missing_store_path;
    let missing_doc_bytes = SignedReleaseCatalogV1::sign_with_key(missing_doc_catalog, &key)
        .unwrap()
        .to_canonical_bytes()
        .unwrap();
    surface
        .objects
        .insert(catalog1_path.clone(), missing_doc_bytes);
    let err = index_registry_with_options(
        &db,
        &surface,
        &registry,
        Some(placement.id),
        None,
        IndexOptions {
            force_full_reindex: true,
            ..IndexOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("unavailable"));

    // 2e. Mismatched version (valid signature for 1.0.1 served under 1.0.0 path).
    let mut wrong_version_catalog = catalog1.clone();
    wrong_version_catalog.version = "1.0.1".into();
    wrong_version_catalog.packages[0].versions[0].version = "1.0.1".into();
    wrong_version_catalog.packages[0].versions[0]
        .platforms
        .get_mut("x86_64-linux")
        .unwrap()
        .images[0]
        .delivery
        .release = "1.0.1".into();
    wrong_version_catalog.system_images[0].formats[0]
        .delivery
        .release = "1.0.1".into();
    wrong_version_catalog.native_documentation[0].version = "1.0.1".into();
    let wrong_version_bytes = SignedReleaseCatalogV1::sign_with_key(wrong_version_catalog, &key)
        .unwrap()
        .to_canonical_bytes()
        .unwrap();
    surface
        .objects
        .insert(catalog1_path.clone(), wrong_version_bytes);
    let err = index_registry_with_options(
        &db,
        &surface,
        &registry,
        Some(placement.id),
        None,
        IndexOptions {
            force_full_reindex: true,
            ..IndexOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("version"));

    // 2f. Tampered image digest/size disagreeing with committed `registry_publication_objects`.
    let mut tampered_image_catalog = catalog1.clone();
    let bogus_sha = "0".repeat(64);
    let bogus_raw_key = aos_registry_format::manifest::immutable_image_object_key(
        &bogus_sha,
        "aos-system-1.0.0-x86_64-linux.img.zst",
    );
    let bogus_info_key = aos_registry_format::manifest::immutable_image_contract_object_key(
        &bogus_sha,
        &info_sha,
        "image-info.json",
    );
    {
        let img = &mut tampered_image_catalog.packages[0].versions[0]
            .platforms
            .get_mut("x86_64-linux")
            .unwrap()
            .images[0];
        img.delivery.sha256 = bogus_sha.clone();
        img.delivery.logical_disk_sha256 = bogus_sha.clone();
        img.delivery.object_key = bogus_raw_key.clone();
        img.delivery.artifact_contract.document.object_key = bogus_info_key.clone();
    }
    tampered_image_catalog.system_images[0].logical_disk_sha256 = bogus_sha.clone();
    tampered_image_catalog.system_images[0].metadata.object_key = bogus_info_key.clone();
    tampered_image_catalog.system_images[0].formats[0].sha256 = bogus_sha.clone();
    tampered_image_catalog.system_images[0].formats[0].object_key = bogus_raw_key.clone();
    tampered_image_catalog.system_images[0].formats[0]
        .delivery
        .sha256 = bogus_sha.clone();
    tampered_image_catalog.system_images[0].formats[0]
        .delivery
        .logical_disk_sha256 = bogus_sha;
    tampered_image_catalog.system_images[0].formats[0]
        .delivery
        .object_key = bogus_raw_key;
    tampered_image_catalog.system_images[0].formats[0]
        .delivery
        .artifact_contract
        .document
        .object_key = bogus_info_key;
    let tampered_image_bytes = SignedReleaseCatalogV1::sign_with_key(tampered_image_catalog, &key)
        .unwrap()
        .to_canonical_bytes()
        .unwrap();
    surface
        .objects
        .insert(catalog1_path.clone(), tampered_image_bytes);
    let err = index_registry_with_options(
        &db,
        &surface,
        &registry,
        Some(placement.id),
        None,
        IndexOptions {
            force_full_reindex: true,
            ..IndexOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("publication") || format!("{err:#}").contains("digest"),
        "tampered image digest must fail closed: {err:#}"
    );

    // 2g. Wrong release_class path (`releases/edge/1.0.0/release-catalog.json`
    //     carrying a validly signed `ReleaseClass::Stable` catalog) fails closed.
    surface.objects.remove(&catalog1_path);
    let wrong_class_path = catalog_path(ReleaseClass::Edge, "1.0.0");
    surface
        .objects
        .insert(wrong_class_path.clone(), signed_catalog1.clone());
    let err = index_registry_with_options(
        &db,
        &surface,
        &registry,
        Some(placement.id),
        None,
        IndexOptions {
            force_full_reindex: true,
            ..IndexOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("class"),
        "mismatched release_class path must fail closed: {err:#}"
    );
    surface.objects.remove(&wrong_class_path);
    surface
        .objects
        .insert(catalog1_path.clone(), signed_catalog1.clone());

    // 2h. Documentation `.narinfo` present in `registry_publication_objects`
    //     while its underlying `nar/...` object is missing OR has a mismatched
    //     digest/size in committed publication evidence MUST fail closed!
    let missing_nar_pub_objects: Vec<(String, Vec<u8>)> = pub_objects
        .iter()
        .filter(|(k, _)| *k != doc_nar_key)
        .cloned()
        .collect();
    commit_pub(
        &db,
        registry_id,
        placement.id,
        "pub-cat-missing-nar",
        "gen-cat-2",
        refs_digest.clone(),
        commit2.to_hex(),
        Some("pub-cat-1"),
        &missing_nar_pub_objects,
    )
    .await;
    let registry_missing_nar = db.registry_by_id(registry_id).await.unwrap().unwrap();
    let err = index_registry_with_options(
        &db,
        &surface,
        &registry_missing_nar,
        Some(placement.id),
        None,
        IndexOptions {
            force_full_reindex: true,
            ..IndexOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("publication evidence"),
        "missing doc NAR in registry_publication_objects while narinfo is present must fail closed: {err:#}"
    );

    // Now commit a valid `.narinfo` pointing to a `nar/...` object whose
    // committed `(expected_hash, expected_size)` disagrees with the catalog
    // and `.narinfo` — verifying both `.narinfo` AND `nar/...` digest/size checks.
    let bad_doc_hash = "9".repeat(32);
    let bad_doc_store_path = format!("/nix/store/{bad_doc_hash}-aos-system-docs-bad");
    let bad_doc_nar_key = "nar/doc-bad-digest-mismatch.nar".to_string();
    let bad_doc_narinfo_key = format!("{bad_doc_hash}.narinfo");
    let bad_doc_narinfo_bytes = format!(
        "StorePath: {bad_doc_store_path}\nURL: {bad_doc_nar_key}\nCompression: none\nFileHash: sha256:{doc_nar_sha}\nFileSize: {}\nNarHash: sha256:{doc_nar_sha}\nNarSize: {}\n",
        doc_nar.len(),
        doc_nar.len()
    )
    .into_bytes();
    let bad_doc_nar_bytes = b"tampered-doc-nar-bytes".to_vec();
    surface
        .objects
        .insert(bad_doc_narinfo_key.clone(), bad_doc_narinfo_bytes.clone());
    surface
        .objects
        .insert(bad_doc_nar_key.clone(), bad_doc_nar_bytes.clone());
    let mut bad_doc_catalog = catalog1.clone();
    bad_doc_catalog.packages[0].versions[0]
        .platforms
        .get_mut("x86_64-linux")
        .unwrap()
        .module_documentation
        .as_mut()
        .unwrap()
        .store_path = bad_doc_store_path.clone();
    bad_doc_catalog.native_documentation[0].store_path = bad_doc_store_path;
    let signed_bad_doc_catalog = SignedReleaseCatalogV1::sign_with_key(bad_doc_catalog, &key)
        .unwrap()
        .to_canonical_bytes()
        .unwrap();
    surface
        .objects
        .insert(catalog1_path.clone(), signed_bad_doc_catalog);
    let mut bad_nar_pub_objects = pub_objects.clone();
    bad_nar_pub_objects.push((bad_doc_narinfo_key.clone(), bad_doc_narinfo_bytes));
    bad_nar_pub_objects.push((bad_doc_nar_key.clone(), bad_doc_nar_bytes));
    commit_pub(
        &db,
        registry_id,
        placement.id,
        "pub-cat-bad-nar",
        "gen-cat-3",
        refs_digest.clone(),
        commit2.to_hex(),
        Some("pub-cat-missing-nar"),
        &bad_nar_pub_objects,
    )
    .await;
    let registry_bad_nar = db.registry_by_id(registry_id).await.unwrap().unwrap();
    let err = index_registry_with_options(
        &db,
        &surface,
        &registry_bad_nar,
        Some(placement.id),
        None,
        IndexOptions {
            force_full_reindex: true,
            ..IndexOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("publication evidence"),
        "doc NAR size/digest mismatch in registry_publication_objects must fail closed: {err:#}"
    );

    // Restore valid committed publication and catalog so fallback verification succeeds cleanly.
    surface
        .objects
        .insert(catalog1_path.clone(), signed_catalog1.clone());
    commit_pub(
        &db,
        registry_id,
        placement.id,
        "pub-cat-restored",
        "gen-cat-4",
        refs_digest,
        commit2.to_hex(),
        Some("pub-cat-bad-nar"),
        &pub_objects,
    )
    .await;
    let registry = db.registry_by_id(registry_id).await.unwrap().unwrap();

    // 3. Backward-compatible fallback: removing `release-catalog.json` falls
    //    back cleanly to Git-tree + NAR extraction (`doc_nar_reads == 1`).
    surface.objects.remove(&catalog1_path);
    surface.doc_nar_reads.store(0, Ordering::Relaxed);
    surface.forbidden_blob_reads.store(0, Ordering::Relaxed);
    let fallback = index_registry_with_options(
        &db,
        &surface,
        &registry,
        Some(placement.id),
        None,
        IndexOptions {
            force_full_reindex: true,
            ..IndexOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(fallback.releases, 2);
    assert_eq!(
        surface.doc_nar_reads.load(Ordering::Relaxed),
        1,
        "legacy pre-catalog release must fall back to verified NAR extraction"
    );
    assert_eq!(
        surface.forbidden_blob_reads.load(Ordering::Relaxed),
        1,
        "legacy pre-catalog release must fall back to Git package tree walk"
    );
}
