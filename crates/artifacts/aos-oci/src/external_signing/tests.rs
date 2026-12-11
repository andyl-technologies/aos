//! Unit tests for external container signing PAE framing, input validation, and OCI graph checks.

use std::fs;
use std::path::Path;

use aos_oci_types::release::dsse_pae;
use aos_oci_types::{
    Annotations, CONTAINER_RELEASE_SCHEMA_VERSION, CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE,
    ContainerReferrers, ContainerRelease, Descriptor, ImageIndex, ImageManifest, MediaType,
    Sha256Digest, to_canonical_json,
};

use super::exact_signer_key;
use super::graph::{descriptor, validate_finalized_graph, validate_graph};
use super::validate::validate_publication_inputs;

#[test]
fn pae_matches_dsse_v1_length_framing() {
    let payload = br#"{"schema":"aos.container.signature-input/v1"}"#;
    let expected = format!(
        "DSSEv1 {} {} {} ",
        CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE.len(),
        CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE,
        payload.len(),
    )
    .into_bytes();
    let mut expected = expected;
    expected.extend_from_slice(payload);
    assert_eq!(
        dsse_pae(CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE, payload),
        expected
    );
}

#[test]
fn exact_signer_rejects_bare_or_wrong_algorithm_identity() {
    assert!(exact_signer_key("AAAA").is_err());
    assert!(exact_signer_key("release:RSA:AAAA").is_err());
    assert!(exact_signer_key(":Ed25519:AAAA").is_err());
}

fn write_blob(layout: &Path, bytes: &[u8]) -> Sha256Digest {
    let digest = Sha256Digest::digest(bytes);
    let dir = layout.join("blobs/sha256");
    fs::create_dir_all(&dir).expect("create blobs dir");
    fs::write(dir.join(digest.encoded()), bytes).expect("write blob");
    digest
}

fn make_manifest_descriptor(
    layout: &Path,
    artifact_type: Option<MediaType>,
    subject: Option<Descriptor>,
) -> Descriptor {
    let cfg_media = if artifact_type.is_some() {
        MediaType::OciEmptyJson
    } else {
        MediaType::OciImageConfig
    };
    let cfg_bytes = if artifact_type.is_some() {
        b"{}".as_slice()
    } else {
        br#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":["sha256:0000000000000000000000000000000000000000000000000000000000000000"]}}"#
            .as_slice()
    };
    let _ = write_blob(layout, cfg_bytes);
    let cfg_desc = descriptor(cfg_media, cfg_bytes, None);

    let layer_media = artifact_type.unwrap_or(MediaType::OciLayerTar);
    let layer_bytes = format!("{{\"artifact\":\"{}\"}}", layer_media.as_str()).into_bytes();
    let _ = write_blob(layout, &layer_bytes);
    let mut layers = vec![descriptor(layer_media, &layer_bytes, None)];
    if artifact_type == Some(MediaType::AosSourceClosure) {
        let archive_bytes = b"source-archive-tar-gz";
        let _ = write_blob(layout, archive_bytes);
        layers.push(descriptor(MediaType::AosSourceArchive, archive_bytes, None));
    }

    let manifest = ImageManifest {
        schema_version: 2,
        media_type: Some(MediaType::OciImageManifest),
        artifact_type: artifact_type.clone(),
        config: cfg_desc,
        layers,
        subject,
        annotations: Annotations::new(),
    };
    let manifest_bytes = to_canonical_json(&manifest).expect("encode manifest");
    let _ = write_blob(layout, &manifest_bytes);
    descriptor(MediaType::OciImageManifest, &manifest_bytes, artifact_type)
}

#[test]
fn validate_publication_inputs_rejects_missing_non_dir_and_bad_schema() {
    let dir = tempfile::tempdir().expect("tempdir");

    // Regular file instead of directory.
    let file = dir.path().join("not-a-dir");
    fs::write(&file, b"x").expect("write file");
    assert!(validate_publication_inputs(&file).is_err());

    // Empty directory missing signature-input.json.
    let empty = dir.path().join("empty");
    fs::create_dir(&empty).expect("mkdir");
    assert!(validate_publication_inputs(&empty).is_err());

    // Non-canonical JSON or unsupported schema in signature-input.json.
    let bad_schema = dir.path().join("bad-schema");
    fs::create_dir(&bad_schema).expect("mkdir");
    fs::write(
        bad_schema.join("signature-input.json"),
        br#"{"schema":"aos.container.signature-input/v999"}"#,
    )
    .expect("write bad schema");
    assert!(validate_publication_inputs(&bad_schema).is_err());
}

#[test]
fn validate_graph_rejects_missing_blob_subject_mismatch_artifact_mismatch_and_conflict() {
    let dir = tempfile::tempdir().expect("tempdir");
    let layout = dir.path();

    let root_manifest = make_manifest_descriptor(layout, None, None);
    let root_index = ImageIndex {
        schema_version: 2,
        media_type: Some(MediaType::OciImageIndex),
        artifact_type: None,
        manifests: vec![root_manifest.clone()],
        subject: None,
        annotations: Annotations::new(),
    };
    let root_index_bytes = to_canonical_json(&root_index).expect("encode index");
    let _ = write_blob(layout, &root_index_bytes);
    let subject = descriptor(MediaType::OciImageIndex, &root_index_bytes, None);

    // Valid evidence manifest pointing at subject with matching artifact_type.
    let good_evidence =
        make_manifest_descriptor(layout, Some(MediaType::DsseEnvelope), Some(subject.clone()));
    validate_graph(layout, &[subject.clone(), good_evidence.clone()], &subject)
        .expect("valid graph must pass");

    // Evidence manifest with wrong subject must be rejected.
    let wrong_subject_evidence = make_manifest_descriptor(
        layout,
        Some(MediaType::DsseEnvelope),
        Some(root_manifest.clone()),
    );
    let err = validate_graph(layout, &[subject.clone(), wrong_subject_evidence], &subject)
        .expect_err("wrong evidence subject must fail");
    assert!(
        err.to_string()
            .contains("evidence manifest subject differs")
    );

    // Evidence manifest with artifact_type mismatch against its root descriptor must fail.
    let mut wrong_type_desc = good_evidence.clone();
    wrong_type_desc.artifact_type = Some(MediaType::SpdxJson);
    let err = validate_graph(layout, &[subject.clone(), wrong_type_desc], &subject)
        .expect_err("artifact type mismatch must fail");
    assert!(
        err.to_string()
            .contains("evidence manifest artifact type differs")
    );

    // Conflicting descriptor identity for the same digest must fail.
    let mut conflicting_size = good_evidence.clone();
    conflicting_size.size += 1;
    let err = validate_graph(
        layout,
        &[subject.clone(), good_evidence, conflicting_size],
        &subject,
    )
    .expect_err("conflicting descriptor for same digest must fail");
    assert!(err.to_string().contains("conflicting descriptor identity"));

    // Missing blob for an unstored descriptor must fail.
    let missing = descriptor(MediaType::OciLayerTar, b"not-written-to-disk", None);
    assert!(validate_graph(layout, &[subject.clone(), missing], &subject).is_err());
}

#[test]
fn validate_finalized_graph_rejects_missing_signature_root() {
    let dir = tempfile::tempdir().expect("tempdir");
    let layout = dir.path();

    let platform_manifest = make_manifest_descriptor(layout, None, None);
    let root_index = ImageIndex {
        schema_version: 2,
        media_type: Some(MediaType::OciImageIndex),
        artifact_type: None,
        manifests: vec![platform_manifest.clone()],
        subject: None,
        annotations: Annotations::new(),
    };
    let root_index_bytes = to_canonical_json(&root_index).expect("encode root index");
    let _ = write_blob(layout, &root_index_bytes);
    let index_desc = descriptor(MediaType::OciImageIndex, &root_index_bytes, None);

    let ev = |at: MediaType| make_manifest_descriptor(layout, Some(at), Some(index_desc.clone()));
    let sig = ev(MediaType::DsseEnvelope);
    let release = ContainerRelease {
        schema_version: CONTAINER_RELEASE_SCHEMA_VERSION,
        media_type: MediaType::AosContainerRelease,
        identity: aos_oci_types::ContainerReleaseIdentity {
            release: "1.0.0".to_string(),
            package: "demo".to_string(),
            package_version: "1.0.0".to_string(),
            image: "demo".to_string(),
        },
        oci: aos_oci_types::ContainerOciRelease {
            index: index_desc.clone(),
            platform_manifests: vec![platform_manifest],
        },
        nix: aos_oci_types::ContainerNixProvenance {
            definition: aos_oci_types::NixDefinitionIdentity {
                attribute: "containerImages.demo".to_string(),
                derivation_path: "/nix/store/00000000000000000000000000000000-demo.drv".to_string(),
            },
            output: aos_oci_types::NixOutputIdentity {
                name: "out".to_string(),
                store_path: "/nix/store/00000000000000000000000000000000-demo".to_string(),
            },
            closure: ev(MediaType::AosNixClosure),
        },
        evidence: ContainerReferrers {
            deployment: None,
            abilities: Some(ev(MediaType::AosContainerStaticAbilities)),
            sbom: ev(MediaType::SpdxJson),
            source: ev(MediaType::AosSourceClosure),
            license: ev(MediaType::AosLicenseReport),
            provenance: ev(MediaType::InTotoJson),
            signature: sig.clone(),
        },
    };

    validate_finalized_graph(layout, &release).expect("complete finalized graph must pass");

    // Removing the signature referrer blob must fail closed.
    fs::remove_file(layout.join("blobs/sha256").join(sig.digest.encoded()))
        .expect("delete signature blob");
    assert!(validate_finalized_graph(layout, &release).is_err());
}
