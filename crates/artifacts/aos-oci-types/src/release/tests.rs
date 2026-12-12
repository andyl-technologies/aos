//! Unit tests for signed AOS container-release sidecar contracts.

use base64::Engine as _;

use super::*;
use crate::annotations::Annotations;
use crate::digest::Sha256Digest;
use crate::limits::{MAX_CONTAINER_RELEASE_IDENTITY_BYTES, MAX_JSON_BYTES};
use crate::model::Platform;

fn descriptor(media_type: MediaType, label: &str) -> Descriptor {
    Descriptor {
        media_type,
        digest: Sha256Digest::digest(label.as_bytes()),
        size: u64::try_from(label.len()).expect("fixture size"),
        urls: Vec::new(),
        annotations: Annotations::new(),
        data: None,
        artifact_type: None,
        platform: None,
    }
}

fn evidence_descriptor(artifact_type: MediaType, label: &str) -> Descriptor {
    Descriptor {
        artifact_type: Some(artifact_type),
        ..descriptor(MediaType::OciImageManifest, label)
    }
}

fn release_fixture() -> ContainerRelease {
    let mut platform_manifest = descriptor(MediaType::OciImageManifest, "amd64-manifest");
    platform_manifest.platform = Some(Platform::linux_amd64());
    ContainerRelease {
        schema_version: CONTAINER_RELEASE_SCHEMA_VERSION,
        media_type: MediaType::AosContainerRelease,
        identity: ContainerReleaseIdentity {
            release: "1.0.0".to_string(),
            package: "aos".to_string(),
            package_version: "0.1.0".to_string(),
            image: "aos".to_string(),
        },
        oci: ContainerOciRelease {
            index: descriptor(MediaType::OciImageIndex, "index"),
            platform_manifests: vec![platform_manifest],
        },
        nix: ContainerNixProvenance {
            definition: NixDefinitionIdentity {
                attribute: "containerImages.aos".to_string(),
                derivation_path: "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-aos-container.drv"
                    .to_string(),
            },
            output: NixOutputIdentity {
                name: "out".to_string(),
                store_path: "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-aos-container".to_string(),
            },
            closure: evidence_descriptor(MediaType::AosNixClosure, "closure"),
        },
        evidence: ContainerReferrers {
            deployment: None,
            abilities: Some(evidence_descriptor(
                MediaType::AosContainerStaticAbilities,
                "abilities",
            )),
            sbom: evidence_descriptor(MediaType::SpdxJson, "sbom"),
            source: evidence_descriptor(MediaType::AosSourceClosure, "source"),
            license: evidence_descriptor(MediaType::AosLicenseReport, "license"),
            provenance: evidence_descriptor(MediaType::InTotoJson, "provenance"),
            signature: evidence_descriptor(MediaType::DsseEnvelope, "signature"),
        },
    }
}

fn signature_input_fixture() -> ContainerSignatureInput {
    let release = release_fixture();
    ContainerSignatureInput {
        schema: CONTAINER_SIGNATURE_INPUT_SCHEMA.to_string(),
        identity: release.identity,
        oci: release.oci,
        nix: release.nix,
        evidence: ContainerSignatureInputEvidence {
            deployment: release.evidence.deployment,
            abilities: release.evidence.abilities,
            sbom: release.evidence.sbom,
            source: release.evidence.source,
            license: release.evidence.license,
            provenance: release.evidence.provenance,
        },
    }
}

#[test]
fn accepts_and_round_trips_the_complete_required_contract() {
    let release = release_fixture();
    release.validate().expect("valid release");
    let bytes = to_canonical_json(&release).expect("canonical release");
    assert_eq!(
        ContainerRelease::from_json(&bytes).expect("strict release"),
        release
    );
}

#[test]
fn signature_input_binds_every_unsigned_final_release_field() {
    let release = release_fixture();
    let input = signature_input_fixture();
    let bytes = to_canonical_json(&input).expect("canonical signature input");

    assert_eq!(
        ContainerSignatureInput::from_canonical_json(&bytes).expect("strict signature input"),
        input
    );
    input
        .validate_final_release(&release)
        .expect("exact final release binding");

    let mut mismatched = release;
    mismatched.identity.package_version = "0.1.1".to_string();
    assert!(input.validate_final_release(&mismatched).is_err());
}

#[test]
fn native_deployment_is_strict_signed_and_optional_for_older_images() {
    let mut input = signature_input_fixture();
    let mut release = release_fixture();
    let deployment = evidence_descriptor(MediaType::AosArtifactDeployment, "deployment");
    input.evidence.deployment = Some(deployment.clone());
    release.evidence.deployment = Some(deployment);

    let bytes = to_canonical_json(&input).expect("canonical signature input");
    assert_eq!(
        ContainerSignatureInput::from_canonical_json(&bytes).expect("deployment input"),
        input
    );
    input
        .validate_final_release(&release)
        .expect("signed deployment binding");

    release.evidence.deployment = None;
    assert!(input.validate_final_release(&release).is_err());
    let mut malformed = serde_json::to_value(&input).expect("input value");
    malformed["evidence"]["deployment"]["unexpected"] = serde_json::json!(true);
    assert!(
        ContainerSignatureInput::from_json(
            &to_canonical_json(&malformed).expect("malformed bytes")
        )
        .is_err()
    );
}

#[test]
fn native_deployment_can_supply_the_contract_without_a_legacy_report() {
    let mut input = signature_input_fixture();
    let mut release = release_fixture();
    let deployment = evidence_descriptor(MediaType::AosArtifactDeployment, "deployment");
    input.evidence.abilities = None;
    input.evidence.deployment = Some(deployment.clone());
    release.evidence.abilities = None;
    release.evidence.deployment = Some(deployment);

    let bytes = to_canonical_json(&input).expect("canonical signature input");
    assert_eq!(
        ContainerSignatureInput::from_canonical_json(&bytes).expect("native deployment input"),
        input
    );
    input
        .validate_final_release(&release)
        .expect("signed native deployment contract");

    input.evidence.deployment = None;
    release.evidence.deployment = None;
    assert!(input.validate().is_err());
    assert!(release.validate().is_err());
}

#[test]
fn native_deployment_rejects_wrong_roles_and_reused_roots() {
    let mut input = signature_input_fixture();
    input.evidence.deployment = Some(input.evidence.provenance.clone());
    assert!(input.validate().is_err());

    let mut deployment = evidence_descriptor(MediaType::AosArtifactDeployment, "deployment");
    deployment.digest = input.evidence.provenance.digest;
    input.evidence.deployment = Some(deployment);
    assert!(input.validate().is_err());
}

#[test]
fn strict_dsse_envelope_preserves_exact_canonical_input_and_pae() {
    let input = signature_input_fixture();
    let payload = to_canonical_json(&input).expect("canonical signature input");
    let envelope = ContainerDsseEnvelope {
        payload_type: CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE.to_string(),
        payload: base64::engine::general_purpose::STANDARD.encode(&payload),
        signatures: vec![ContainerDsseSignature {
            keyid: base64::engine::general_purpose::STANDARD.encode(b"ssh-key"),
            sig: base64::engine::general_purpose::STANDARD.encode(b"armored signature"),
        }],
    };
    let bytes = to_canonical_json(&envelope).expect("canonical DSSE envelope");
    let parsed = ContainerDsseEnvelope::from_json(&bytes).expect("strict DSSE envelope");
    assert_eq!(
        parsed.signature_input().expect("signature input").0,
        payload
    );

    let mut expected = format!(
        "DSSEv1 {} {} {} ",
        CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE.len(),
        CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE,
        payload.len()
    )
    .into_bytes();
    expected.extend_from_slice(&payload);
    assert_eq!(parsed.pae().expect("DSSE PAE"), expected);
}

#[test]
fn strict_dsse_envelope_rejects_ambiguous_or_noncanonical_encoding() {
    let input = signature_input_fixture();
    let payload = to_canonical_json(&input).expect("canonical signature input");
    let signature = ContainerDsseSignature {
        keyid: base64::engine::general_purpose::STANDARD.encode(b"ssh-key"),
        sig: base64::engine::general_purpose::STANDARD.encode(b"armored signature"),
    };
    let mut envelope = ContainerDsseEnvelope {
        payload_type: CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE.to_string(),
        payload: base64::engine::general_purpose::STANDARD.encode(payload),
        signatures: vec![signature.clone()],
    };

    envelope.signatures.push(signature);
    assert!(envelope.validate().is_err());
    envelope.signatures.truncate(1);
    envelope.payload_type = "application/vnd.in-toto+json".to_string();
    assert!(envelope.validate().is_err());
    envelope.payload_type = CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE.to_string();
    envelope.payload.push('\n');
    assert!(envelope.validate().is_err());
}

#[test]
fn canonical_parsers_reject_semantically_equivalent_pretty_json() {
    let release = release_fixture();
    let bytes = serde_json::to_vec_pretty(&release).expect("pretty release");
    assert!(ContainerRelease::from_json(&bytes).is_ok());
    assert!(ContainerRelease::from_canonical_json(&bytes).is_err());

    let input = signature_input_fixture();
    let bytes = serde_json::to_vec_pretty(&input).expect("pretty input");
    assert!(ContainerSignatureInput::from_json(&bytes).is_ok());
    assert!(ContainerSignatureInput::from_canonical_json(&bytes).is_err());
}

#[test]
fn rejects_unknown_fields_at_every_signed_schema_boundary() {
    let release = release_fixture();
    let mut value = serde_json::to_value(&release).expect("release JSON");
    value
        .as_object_mut()
        .expect("release object")
        .insert("future".to_string(), serde_json::json!(true));
    let bytes = serde_json::to_vec(&value).expect("release bytes");
    assert!(matches!(
        ContainerRelease::from_json(&bytes),
        Err(Error::Json {
            document: "AOS container release",
            ..
        })
    ));

    let mut value = serde_json::to_value(release_fixture()).expect("release JSON");
    value["oci"]["platformManifests"][0]["platform"]["future"] = serde_json::json!(true);
    let bytes = serde_json::to_vec(&value).expect("release bytes");
    assert!(ContainerRelease::from_json(&bytes).is_err());

    let mut value = serde_json::to_value(release_fixture()).expect("release JSON");
    value["evidence"]["sbom"]["future"] = serde_json::json!(true);
    let bytes = serde_json::to_vec(&value).expect("release bytes");
    assert!(ContainerRelease::from_json(&bytes).is_err());
}

#[test]
fn reports_exact_schema_identity_and_media_errors() {
    let mut release = release_fixture();
    release.schema_version = 3;
    assert_eq!(
        release.validate(),
        Err(Error::InvalidValue {
            field: "container release schemaVersion",
            reason: "expected 2, got 3".to_string(),
        })
    );

    let mut release = release_fixture();
    release.media_type = MediaType::OciImageIndex;
    assert_eq!(
        release.validate(),
        Err(Error::InvalidValue {
            field: "container release mediaType",
            reason: format!(
                "expected {}, got {}",
                MediaType::AosContainerRelease,
                MediaType::OciImageIndex
            ),
        })
    );

    let mut input = signature_input_fixture();
    input.schema = "aos.container.signature-input/unsupported".to_string();
    assert!(input.validate().is_err());

    let payload = to_canonical_json(&signature_input_fixture()).expect("signature input");
    let envelope = ContainerDsseEnvelope {
        payload_type: "application/vnd.aos.container.signature-input.unsupported+json".to_string(),
        payload: base64::engine::general_purpose::STANDARD.encode(payload),
        signatures: vec![ContainerDsseSignature {
            keyid: base64::engine::general_purpose::STANDARD.encode(b"ssh-key"),
            sig: base64::engine::general_purpose::STANDARD.encode(b"armored signature"),
        }],
    };
    assert!(envelope.validate().is_err());

    let mut release = serde_json::to_value(release_fixture()).expect("release JSON");
    release["evidence"]
        .as_object_mut()
        .expect("release evidence")
        .remove("abilities");
    assert!(
        ContainerRelease::from_json(&serde_json::to_vec(&release).expect("release bytes")).is_err()
    );

    let mut input = serde_json::to_value(signature_input_fixture()).expect("input JSON");
    input["evidence"]
        .as_object_mut()
        .expect("input evidence")
        .remove("abilities");
    assert!(
        ContainerSignatureInput::from_json(&serde_json::to_vec(&input).expect("input bytes"))
            .is_err()
    );
}

#[test]
fn enforces_identity_and_nix_provenance_bounds() {
    let mut release = release_fixture();
    release.identity.package = "x".repeat(MAX_CONTAINER_RELEASE_IDENTITY_BYTES + 1);
    assert_eq!(
        release.validate(),
        Err(Error::InvalidValue {
            field: "container release identity package",
            reason: format!(
                "value is {} bytes; the limit is {MAX_CONTAINER_RELEASE_IDENTITY_BYTES}",
                MAX_CONTAINER_RELEASE_IDENTITY_BYTES + 1
            ),
        })
    );

    let mut release = release_fixture();
    release.nix.definition.attribute = "containerImages..aos".to_string();
    assert_eq!(
        release.validate(),
        Err(Error::InvalidValue {
            field: "container release Nix definition attribute",
            reason: "value must be dot-separated non-empty ASCII attribute segments".to_string(),
        })
    );

    let mut release = release_fixture();
    release.nix.output.store_path = "/tmp/not-a-store-output".to_string();
    assert_eq!(
        release.validate(),
        Err(Error::InvalidValue {
            field: "container release Nix output storePath",
            reason: "value must be below /nix/store".to_string(),
        })
    );
}

#[test]
fn definition_attribute_matching_is_closed_to_one_system_variant() {
    assert!(definition_attribute_matches_image(
        "containerImages.aos",
        "aos"
    ));
    assert!(definition_attribute_matches_image(
        "systems.server.build.containers.aos",
        "aos"
    ));
    assert!(definition_attribute_matches_image(
        "systems.aos-experimental.build.containers.aos",
        "aos"
    ));
    assert!(!definition_attribute_matches_image(
        "systems.server.build.containers.other",
        "aos"
    ));
    assert!(!definition_attribute_matches_image(
        "systems.nested.server.build.containers.aos",
        "aos"
    ));
}

#[test]
fn requires_exact_oci_index_and_platform_manifest_roles() {
    let mut release = release_fixture();
    release.oci.index.media_type = MediaType::OciImageManifest;
    assert_eq!(
        release.validate(),
        Err(Error::InvalidValue {
            field: "container release OCI index",
            reason: format!(
                "expected mediaType {}, got {}",
                MediaType::OciImageIndex,
                MediaType::OciImageManifest
            ),
        })
    );

    let mut release = release_fixture();
    release.oci.platform_manifests[0].platform = None;
    assert_eq!(
        release.validate(),
        Err(Error::InvalidValue {
            field: "container release platform manifest",
            reason: "a platform manifest descriptor must declare a platform".to_string(),
        })
    );

    let mut release = release_fixture();
    let duplicate = release.oci.platform_manifests[0].clone();
    release.oci.platform_manifests.push(duplicate);
    assert_eq!(
        release.validate(),
        Err(Error::InvalidValue {
            field: "container release platformManifests",
            reason: format!(
                "manifest digest {} is duplicated",
                release.oci.platform_manifests[0].digest
            ),
        })
    );

    let mut release = release_fixture();
    let mut duplicate_platform = release.oci.platform_manifests[0].clone();
    duplicate_platform.digest = Sha256Digest::digest(b"second-manifest");
    release.oci.platform_manifests.push(duplicate_platform);
    assert_eq!(
        release.validate(),
        Err(Error::InvalidValue {
            field: "container release platformManifests",
            reason: "platform linux/amd64 is duplicated".to_string(),
        })
    );
}

#[test]
fn requires_every_evidence_referrer_media_role() {
    let mut release = release_fixture();
    release.evidence.sbom.artifact_type = Some(MediaType::AosLicenseReport);
    assert_eq!(
        release.validate(),
        Err(Error::InvalidValue {
            field: "container release SBOM",
            reason: format!(
                "expected artifactType {}, got {}",
                MediaType::SpdxJson,
                MediaType::AosLicenseReport
            ),
        })
    );

    let mut release = release_fixture();
    release.nix.closure.media_type = MediaType::AosNixClosure;
    assert_eq!(
        release.validate(),
        Err(Error::InvalidValue {
            field: "container release closure",
            reason: format!(
                "evidence referrer must use mediaType {}, got {}",
                MediaType::OciImageManifest,
                MediaType::AosNixClosure
            ),
        })
    );
}

#[test]
fn bounds_platform_collections_and_json_descriptor_sizes() {
    let mut release = release_fixture();
    release.oci.platform_manifests.clear();
    assert_eq!(
        release.validate(),
        Err(Error::InvalidValue {
            field: "container release platformManifests",
            reason: "at least one platform manifest is required".to_string(),
        })
    );

    let mut release = release_fixture();
    let template = release.oci.platform_manifests[0].clone();
    release.oci.platform_manifests = (0..=MAX_PLATFORMS_PER_INDEX)
        .map(|index| Descriptor {
            digest: Sha256Digest::digest(index.to_string().as_bytes()),
            ..template.clone()
        })
        .collect();
    assert_eq!(
        release.validate(),
        Err(Error::TooManyItems {
            field: "container release platformManifests",
            limit: MAX_PLATFORMS_PER_INDEX,
            actual: MAX_PLATFORMS_PER_INDEX + 1,
        })
    );

    let mut release = release_fixture();
    release.oci.index.size = u64::try_from(MAX_JSON_BYTES + 1).expect("fixture size");
    assert_eq!(
        release.validate(),
        Err(Error::InvalidValue {
            field: "container release OCI index",
            reason: format!(
                "descriptor size {} exceeds the {MAX_JSON_BYTES}-byte JSON limit",
                MAX_JSON_BYTES + 1
            ),
        })
    );
}
