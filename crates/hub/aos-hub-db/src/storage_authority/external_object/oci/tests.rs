//! Focused immutable OCI original, ordered manifest and control refusal tests.

use super::control::{ExternalOciRequest, OciControl};
use super::*;
use crate::storage_authority::control::StorageAuthorityObjectScope;
use crate::storage_authority::GuardIncarnation;
use crate::storage_authority::PhysicalStorageAuthorityId;
use crate::storage_work::StorageWorkKey;

pub(super) fn original() -> ExternalOciOriginal {
    ExternalOciOriginal {
        version: 1,
        deployment_id: "oci-test-deployment".into(),
        upload: OciUploadOriginal {
            upload_id: "a".repeat(32),
            resource_version: LeaseInteger::new(2).unwrap(),
            registry_id: LeaseInteger::new(1).unwrap(),
            repository_id: LeaseInteger::new(2).unwrap(),
            writer_id: "actual-writer-slot".into(),
            token_id: "actual-upload-owner".into(),
            quota_reservation_id: "retained-quota".into(),
            publication_id: None,
            created_at: LeaseInteger::new(100).unwrap(),
            expires_at: LeaseInteger::new(200).unwrap(),
            maximum_size: 16 * 1024 * 1024 * 1024,
        },
        actor: OciActorOriginal::from_authenticated(
            crate::direct_upload::DirectActorSlot {
                kind: crate::direct_upload::DirectActorKind::User,
                numeric_id: crate::direct_upload::WireInteger::new(1),
                incarnation: "00000000-0000-4000-8000-000000000001".into(),
            },
            "actual-current-iam-token".into(),
            300,
        )
        .unwrap(),
        writer: OciWriterOriginal {
            placement_id: LeaseInteger::new(3).unwrap(),
            placement_resource_version: LeaseInteger::new(4).unwrap(),
            write_spec_version: LeaseInteger::new(5).unwrap(),
            placement_prefix: "registry".into(),
            binding_prefix: "private".into(),
            binding_id: LeaseInteger::new(6).unwrap(),
            binding_stable_id: "existing-binding-lifetime".into(),
            binding_resource_version: LeaseInteger::new(7).unwrap(),
            binding_write_revision: LeaseInteger::new(8).unwrap(),
            authority_id: LeaseInteger::new(9).unwrap(),
            authority_incarnation: "existing-authority-lifetime".into(),
            authority_resource_version: LeaseInteger::new(10).unwrap(),
            authority_generation: LeaseInteger::new(11).unwrap(),
        },
        binding_spec_revision: "b".repeat(64),
        profile_digest: "c".repeat(64),
        scope: StorageAuthorityObjectScope {
            guard_namespace_id: "permanent-oci-guard".into(),
            physical_authority_id: PhysicalStorageAuthorityId::parse(
                "00000000-0000-4000-8000-000000000001",
            )
            .unwrap(),
            full_key: format!(
                "private/registry/oci/uploads/{}/chunks/0-{}",
                "a".repeat(32),
                "d".repeat(32)
            ),
        },
        object: OciObjectOriginal::Chunk {
            ordinal: 0,
            offset: 0,
            maximum_bytes: MAX_EXTERNAL_OCI_CHUNK_BYTES,
            prior_sha256: OciSha256State::initial(),
            expected: None,
        },
    }
}

fn source(ordinal: usize) -> OciSourceOriginal {
    OciSourceOriginal {
        key: format!(
            "private/registry/oci/uploads/{}/chunks/{ordinal}-{}",
            "a".repeat(32),
            "d".repeat(32)
        ),
        bytes: OciBytes {
            sha256: format!("{ordinal:064x}"),
            size: 1,
        },
        receipt_digest: "e".repeat(64),
        etag: format!("\"source-{ordinal}\""),
        incarnation: OciProviderIncarnation::Versioned {
            provider_version: format!("actual-version-{ordinal}"),
            guard_stamp: StorageGuardStamp {
                physical_authority_id: PhysicalStorageAuthorityId::parse(
                    "00000000-0000-4000-8000-000000000001",
                )
                .unwrap(),
                incarnation: GuardIncarnation::parse("1").unwrap(),
            },
        },
    }
}

#[test]
fn original_freezes_complete_writer_prefix_and_contiguous_chunk_state() {
    let expected = original();
    expected.validate().unwrap();
    let fingerprint = expected.fingerprint().unwrap();

    let mut changed = expected.clone();
    changed.writer.binding_stable_id = "recreated-binding".into();
    assert_ne!(changed.fingerprint().unwrap(), fingerprint);

    for key in [
        format!(
            "another/private/registry/oci/uploads/{}/chunks/0-x",
            "a".repeat(32)
        ),
        format!(
            "private/registry/unrelated/oci/uploads/{}/chunks/0-x",
            "a".repeat(32)
        ),
        format!("private/registry/oci/uploads/{}/chunks/1-x", "a".repeat(32)),
    ] {
        changed = expected.clone();
        changed.scope.full_key = key;
        assert!(changed.validate().is_err());
    }

    changed = expected;
    if let OciObjectOriginal::Chunk { offset, .. } = &mut changed.object {
        *offset = 1;
    }
    assert!(changed.validate().is_err());
}

#[test]
fn full_ordered_source_commitment_supports_4096_without_an_unbounded_original() {
    let sources: Vec<_> = (0..MAX_EXTERNAL_OCI_SOURCE_CHUNKS).map(source).collect();
    let manifest = OciSourceManifest::from_sources(&sources).unwrap();
    assert_eq!(manifest.count, 4096);
    assert_eq!(manifest.bytes, 4096);

    let mut expected = original();
    expected.scope.full_key = format!("private/registry/oci/blobs/sha256/{}", "f".repeat(64));
    expected.object = OciObjectOriginal::Compose {
        expected: OciBytes {
            sha256: "f".repeat(64),
            size: 4096,
        },
        sources: manifest.clone(),
    };
    expected.validate().unwrap();
    assert!(serde_json::to_vec(&expected).unwrap().len() < 4096);

    let mut reordered = sources.clone();
    reordered.swap(0, 1);
    assert_ne!(
        OciSourceManifest::from_sources(&reordered).unwrap(),
        manifest
    );

    let mut substituted = sources;
    substituted[0].incarnation = OciProviderIncarnation::Guarded {
        guard_stamp: StorageGuardStamp {
            physical_authority_id: PhysicalStorageAuthorityId::parse(
                "00000000-0000-4000-8000-000000000001",
            )
            .unwrap(),
            incarnation: GuardIncarnation::parse("2").unwrap(),
        },
    };
    assert_ne!(
        OciSourceManifest::from_sources(&substituted).unwrap(),
        manifest
    );
    substituted.push(source(4096));
    assert!(OciSourceManifest::from_sources(&substituted).is_err());
}

#[test]
fn source_pages_are_ordered_bounded_and_tied_to_the_whole_original() {
    let sources = [source(0), source(1)];
    let mut expected = original();
    expected.scope.full_key = format!("private/registry/oci/blobs/sha256/{}", "f".repeat(64));
    expected.object = OciObjectOriginal::Compose {
        expected: OciBytes {
            sha256: "f".repeat(64),
            size: 2,
        },
        sources: OciSourceManifest::from_sources(&sources).unwrap(),
    };
    let good = ExternalOciRequest::new(
        expected,
        "b".repeat(64),
        original().actor,
        110,
        130,
        "e".repeat(64),
        OciControl::InstallSources {
            first: 0,
            sources: sources.to_vec(),
        },
    )
    .unwrap();

    let mut invalid = good.clone();
    if let OciControl::InstallSources { first, .. } = &mut invalid.operation {
        *first = 1;
    }
    assert!(invalid.validate("oci-test-deployment", 110).is_err());

    invalid = good;
    if let OciControl::InstallSources { sources, .. } = &mut invalid.operation {
        sources[0].key = format!("private/other/oci/uploads/{}/chunks/0-x", "a".repeat(32));
    }
    assert!(invalid.validate("oci-test-deployment", 110).is_err());
}

#[test]
fn short_application_control_cannot_relabel_original_actor_or_upload() {
    let key = StorageWorkKey::new("fixture-application-key-32-bytes-abcdef").unwrap();
    let request = ExternalOciRequest::new(
        original(),
        "b".repeat(64),
        original().actor,
        110,
        130,
        "e".repeat(64),
        OciControl::Stage,
    )
    .unwrap();
    let (body, signature) = request.sign(&key, "oci-test-deployment", 110).unwrap();
    let observed =
        ExternalOciRequest::authenticate(&key, &signature, &body, "oci-test-deployment", 129)
            .unwrap();
    assert_eq!(observed, request);
    assert!(
        ExternalOciRequest::authenticate(&key, &signature, &body, "oci-test-deployment", 130)
            .is_err()
    );
    assert!(
        ExternalOciRequest::authenticate(&key, &signature, &body, "foreign-deployment", 110)
            .is_err()
    );
    assert!(request.validate("oci-test-deployment", 109).is_err());

    let mut relabelled = request.clone();
    relabelled.original.writer.binding_stable_id = "recreated-binding".into();
    assert!(ExternalOciRequest::authenticate(
        &key,
        &signature,
        &serde_json::to_vec(&relabelled).unwrap(),
        "oci-test-deployment",
        110
    )
    .is_err());

    let mut renewed = request;
    renewed.actor.token_id = "another-token".into();
    assert!(renewed.validate("oci-test-deployment", 110).is_err());
    renewed.actor = original().actor;
    renewed.expires_at = 141;
    assert!(renewed.validate("oci-test-deployment", 110).is_err());
}

#[test]
fn provider_version_and_guard_incarnation_remain_distinct_exact_identities() {
    let authority = "00000000-0000-4000-8000-000000000001";
    let mut identity = source(0).incarnation;
    identity.validate(authority).unwrap();
    if let OciProviderIncarnation::Versioned {
        provider_version, ..
    } = &mut identity
    {
        *provider_version = "null".into();
    }
    assert!(identity.validate(authority).is_err());
    assert!(source(0)
        .incarnation
        .validate("00000000-0000-4000-8000-000000000002")
        .is_err());
}

