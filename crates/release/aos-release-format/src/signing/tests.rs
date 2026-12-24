//! Unit tests for release signing requests, signatures, and verification policies.

use ed25519_dalek::SigningKey;

use super::*;

fn request() -> SigningRequest {
    SigningRequest {
        schema_version: SIGNING_REQUEST_DOMAIN.to_owned(),
        request_id: "request-1".to_owned(),
        nonce: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
        registry: crate::registry::MAIN_REGISTRY.to_owned(),
        release_id: "release-2026.09.03".to_owned(),
        plan_digest: Sha256Digest::of_bytes("plan"),
        manifest_digest: Some(Sha256Digest::of_bytes("manifest")),
        role: SignerRole::ReleaseEvidence,
        key_id: "release-key-1".to_owned(),
        provider_revision: "provider-v1".to_owned(),
        algorithm: SignatureAlgorithm::Ed25519,
        operation: SigningOperation::SignPayload,
        context: SigningContext::Payload {
            artifact_kind: "release-manifest".to_owned(),
        },
        payload_digest: Sha256Digest::of_bytes("payload"),
        approval_policy_digest: Sha256Digest::of_bytes("approval"),
    }
}

fn trusted_key(key_id: &str, seed: u8) -> TrustedEd25519Key {
    TrustedEd25519Key {
        key_id: key_id.to_owned(),
        public_key: SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes(),
    }
}

#[test]
fn trusted_key_rosters_require_unique_cryptographic_material() {
    let independent = [
        trusted_key("key-1", 1),
        trusted_key("key-2", 2),
        trusted_key("key-3", 3),
    ];
    assert!(validate_trusted_ed25519_keys(&independent).is_ok());

    let aliases = [trusted_key("key-1", 1), trusted_key("key-2", 1)];
    let error = validate_trusted_ed25519_keys(&aliases).unwrap_err();
    assert!(error.to_string().contains("duplicate public key material"));
}

#[test]
fn surface_receipt_role_signs_only_receipt_payloads() {
    let mut request = request();
    request.role = SignerRole::SurfaceReceipt;
    for kind in SURFACE_RECEIPT_ARTIFACT_KINDS {
        request.context = SigningContext::Payload {
            artifact_kind: kind.to_owned(),
        };
        assert!(request.validate().is_ok(), "{kind}");
    }
    request.context = SigningContext::Payload {
        artifact_kind: "release-manifest".to_owned(),
    };
    assert!(request.validate().is_err());
    request.context = SigningContext::Channel {
        channel: "stable".to_owned(),
        first_partition: 0,
        last_partition: 3,
        prior_generation: 0,
    };
    assert!(request.validate().is_err());
    assert_eq!(
        serde_json::to_string(&SignerRole::SurfaceReceipt).unwrap(),
        "\"surface-receipt\""
    );
}

#[test]
fn channel_context_accepts_per_train_channels_by_kind() {
    let mut request = request();
    request.role = SignerRole::Channel;
    request.context = SigningContext::Channel {
        channel: "stable-2026.3".to_owned(),
        first_partition: 0,
        last_partition: 3,
        prior_generation: 0,
    };
    assert!(request.validate().is_ok());
    request.context = SigningContext::Channel {
        channel: "nightly".to_owned(),
        first_partition: 0,
        last_partition: 3,
        prior_generation: 0,
    };
    assert!(request.validate().is_err());
}

#[test]
fn request_rejects_weak_nonce_and_algorithm_confusion() {
    let mut weak_nonce = request();
    weak_nonce.nonce = "0123456789abcdef".to_owned();
    assert!(weak_nonce.validate().is_err());

    let mut confused = request();
    confused.algorithm = SignatureAlgorithm::Authenticode;
    assert!(confused.validate().is_err());
}

#[test]
fn public_key_payload_signatures_are_detached_operations() {
    let mut request = request();
    request.role = SignerRole::SecureBootDb;
    request.algorithm = SignatureAlgorithm::PublicKeySha256;
    request.context = SigningContext::Payload {
        artifact_kind: "recovery-slot-manifest".to_owned(),
    };
    assert!(request.validate().is_ok());
}

#[test]
fn raw_ed25519_payload_mode_is_confined_to_explicit_wire_formats() {
    let mut request = request();
    request.role = SignerRole::Cache;
    request.algorithm = SignatureAlgorithm::Ed25519Payload;
    request.context = SigningContext::Payload {
        artifact_kind: "narinfo-fingerprint".to_owned(),
    };
    assert!(request.validate().is_ok());

    request.context = SigningContext::Payload {
        artifact_kind: "release-manifest".to_owned(),
    };
    assert!(request.validate().is_err());

    request.role = SignerRole::Qualification;
    request.context = SigningContext::Payload {
        artifact_kind: "qualification-receipt-digest".to_owned(),
    };
    assert!(request.validate().is_ok());
}

#[test]
fn surface_receipt_role_signs_raw_receipt_digests() {
    let mut request = request();
    request.role = SignerRole::SurfaceReceipt;
    request.algorithm = SignatureAlgorithm::Ed25519Payload;
    for kind in SURFACE_RECEIPT_ARTIFACT_KINDS {
        request.context = SigningContext::Payload {
            artifact_kind: kind.to_owned(),
        };
        assert!(request.validate().is_ok(), "{kind}");
    }

    request.context = SigningContext::Payload {
        artifact_kind: "qualification-receipt-digest".to_owned(),
    };
    assert!(request.validate().is_err());

    request.role = SignerRole::Registry;
    request.context = SigningContext::Payload {
        artifact_kind: "publication-receipt".to_owned(),
    };
    assert!(request.validate().is_err());
}

#[test]
fn release_evidence_role_signs_raw_evidence_digests() {
    let mut request = request();
    request.role = SignerRole::ReleaseEvidence;
    request.algorithm = SignatureAlgorithm::Ed25519Payload;
    for kind in RELEASE_EVIDENCE_ARTIFACT_KINDS {
        request.context = SigningContext::Payload {
            artifact_kind: kind.to_owned(),
        };
        assert!(request.validate().is_ok(), "{kind}");
    }
}

#[test]
fn raw_release_evidence_signing_rejects_other_kinds_and_roles() {
    let mut request = request();
    request.role = SignerRole::ReleaseEvidence;
    request.algorithm = SignatureAlgorithm::Ed25519Payload;
    for kind in ["release-manifest", "publication-receipt", "evidence"] {
        request.context = SigningContext::Payload {
            artifact_kind: kind.to_owned(),
        };
        assert!(request.validate().is_err(), "{kind}");
    }

    for role in [
        SignerRole::Qualification,
        SignerRole::SurfaceReceipt,
        SignerRole::Registry,
    ] {
        request.role = role;
        request.context = SigningContext::Payload {
            artifact_kind: "qualification-review".to_owned(),
        };
        assert!(request.validate().is_err(), "{role:?}");
    }
}

#[test]
fn boot_operations_require_linux_platform_context() {
    let mut request = request();
    request.role = SignerRole::SecureBootDb;
    request.algorithm = SignatureAlgorithm::Authenticode;
    request.operation = SigningOperation::SignPe;
    assert!(request.validate().is_err());

    request.context = SigningContext::Pe {
        platform: Platform::Aarch64Darwin,
        system_variant: "production".to_owned(),
        pe_machine: "aa64".to_owned(),
        sbat_generation: 1,
        artifact_kind: "uki".to_owned(),
    };
    assert!(request.validate().is_err());

    request.context = SigningContext::Pe {
        platform: Platform::Aarch64Linux,
        system_variant: "production".to_owned(),
        pe_machine: "aa64".to_owned(),
        sbat_generation: 1,
        artifact_kind: "uki".to_owned(),
    };
    assert!(request.validate().is_ok());
}

#[test]
fn registry_catalog_metadata_is_separate_from_bundle_tuf_authority() -> Result<()> {
    let mut request = request();
    request.role = SignerRole::Registry;
    request.algorithm = SignatureAlgorithm::SshsigEd25519;
    request.context = SigningContext::CatalogTuf {
        catalog_registry: "test".to_owned(),
        metadata_role: "targets".to_owned(),
        metadata_version: 2,
    };
    request.payload_digest = Sha256Digest::of_bytes(b"catalog metadata");
    request.verify_payload_bytes(b"catalog metadata")?;

    request.role = SignerRole::TufTargets;
    assert!(request.validate().is_err());
    request.role = SignerRole::Registry;
    request.algorithm = SignatureAlgorithm::Ed25519;
    assert!(request.validate().is_err());
    request.algorithm = SignatureAlgorithm::SshsigEd25519;
    request.context = SigningContext::CatalogTuf {
        catalog_registry: "test".to_owned(),
        metadata_role: "stable".to_owned(),
        metadata_version: 2,
    };
    assert!(request.validate().is_err());
    Ok(())
}

#[test]
fn role_specific_context_cannot_be_replayed() {
    let mut request = request();
    request.role = SignerRole::TufTimestamp;
    request.context = SigningContext::Tuf {
        metadata_role: "stable".to_owned(),
        metadata_version: 9,
    };
    assert!(request.validate().is_err());

    request.role = SignerRole::TufStable;
    assert!(request.validate().is_ok());
}

#[test]
fn canonical_metadata_payloads_retain_domain_separation() -> Result<()> {
    let mut request = request();
    request.role = SignerRole::TufStable;
    request.context = SigningContext::Tuf {
        metadata_role: "stable".to_owned(),
        metadata_version: 1,
    };
    request.payload_digest = Sha256Digest::separated("aos.release.tuf-stable/v1", b"metadata");
    request.verify_payload_bytes(b"metadata")?;
    assert!(request.verify_payload_bytes(b"changed").is_err());
    assert_ne!(request.payload_digest, Sha256Digest::of_bytes(b"metadata"));
    Ok(())
}

#[test]
fn container_signer_role_and_context_round_trip_and_enforce_policy() -> Result<()> {
    let mut req = request();
    req.role = SignerRole::Container;
    req.algorithm = SignatureAlgorithm::SshsigEd25519;
    req.operation = SigningOperation::SignPayload;
    req.context = SigningContext::Container {
        repository: "aos".to_owned(),
        image: "aos".to_owned(),
        release_tag: "2026.12.0".to_owned(),
    };
    req.payload_digest = Sha256Digest::of_bytes(b"container dsse pae");
    req.validate()?;
    req.verify_payload_bytes(b"container dsse pae")?;

    // Serde round-trip preserves exact kebab-case spellings.
    let encoded = crate::canonical::to_vec(&req)?;
    let text = std::str::from_utf8(&encoded)?;
    assert!(text.contains("\"role\":\"container\""), "{text}");
    assert!(text.contains("\"kind\":\"container\""), "{text}");
    let decoded: SigningRequest = crate::canonical::from_slice(&encoded, "container request")?;
    assert_eq!(decoded, req);

    // Rejects non-SSHSIG algorithm, wrong role, and non-canonical release tag.
    let mut bad_alg = req.clone();
    bad_alg.algorithm = SignatureAlgorithm::Ed25519;
    assert!(bad_alg.validate().is_err());

    let mut bad_role = req.clone();
    bad_role.role = SignerRole::Provenance;
    assert!(bad_role.validate().is_err());

    let mut bad_tag = req.clone();
    bad_tag.context = SigningContext::Container {
        repository: "aos".to_owned(),
        image: "aos".to_owned(),
        release_tag: "v2026.12.0".to_owned(),
    };
    assert!(bad_tag.validate().is_err());

    // SignerRole::Container must not use generic Payload context.
    let mut bad_ctx = req;
    bad_ctx.context = SigningContext::Payload {
        artifact_kind: "container-provenance-dsse".to_owned(),
    };
    assert!(bad_ctx.validate().is_err());
    Ok(())
}
