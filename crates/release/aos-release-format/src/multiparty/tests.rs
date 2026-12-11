//! Unit tests for multi-party threshold signing requests, shares, and aggregation.

use std::collections::BTreeMap;

use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};

use super::*;
use crate::canonical;
use crate::digest::Sha256Digest;
use crate::manifest::MANIFEST_DOMAIN;
use crate::plan::SurfaceRole;
use crate::signing::{
    SignatureAlgorithm, SignatureResponse, SignerRole, SigningContext, TrustedEd25519Key,
};
use crate::tuf::canonical_targets_metadata;

fn keypair(key_id: &str, seed: u8) -> (SigningKey, TrustedEd25519Key, String) {
    let signing = SigningKey::from_bytes(&[seed; 32]);
    let trusted = TrustedEd25519Key {
        key_id: key_id.to_owned(),
        public_key: signing.verifying_key().to_bytes(),
    };
    (signing, trusted, format!("slot-{key_id}"))
}

fn sample_manifest_request() -> SigningRequestV1 {
    let payload = br#"{"example":"manifest"}"#;
    let payload_digest = Sha256Digest::separated(MANIFEST_DOMAIN, payload);
    SigningRequestV1 {
        schema_version: THRESHOLD_SIGNING_REQUEST_V1.to_owned(),
        registry: crate::registry::MAIN_REGISTRY.to_owned(),
        release_id: "release-2026.09.03".to_owned(),
        plan_digest: Sha256Digest::of_bytes("plan"),
        manifest_digest: Some(payload_digest),
        approval_policy_digest: Sha256Digest::of_bytes("approval"),
        artifact_kind: ThresholdArtifactKind::ReleaseManifest,
        role: SignerRole::ReleaseEvidence,
        provider_revision: "provider-v1".to_owned(),
        context: SigningContext::Payload {
            artifact_kind: "release-manifest".to_owned(),
        },
        payload_digest,
        canonical_payload_sha256: Sha256Digest::of_bytes(payload),
        canonical_payload_base64: base64::engine::general_purpose::STANDARD.encode(payload),
        threshold: 2,
        eligible_key_ids: vec![
            "release-1".to_owned(),
            "release-2".to_owned(),
            "release-3".to_owned(),
        ],
        destination: None,
        surface: None,
    }
}

fn sign_share_with_key(
    request: &SigningRequestV1,
    signing: &SigningKey,
    key_id: &str,
    identity: &str,
    nonce_byte: u8,
) -> SignatureShareV1 {
    let nonce = format!("{nonce_byte:02x}").repeat(32);
    let signer_request = request
        .build_signer_request(key_id, format!("req-{key_id}-{nonce_byte}"), nonce)
        .expect("build signer request");
    let req_digest = signer_request.digest().expect("request digest");
    let signature_base64 = base64::engine::general_purpose::STANDARD
        .encode(signing.sign(req_digest.as_bytes()).to_bytes());
    let signer_response = SignatureResponse {
        schema_version: "aos.release.signature-response/v1".to_owned(),
        request_digest: req_digest,
        role: signer_request.role,
        key_id: key_id.to_owned(),
        provider_revision: signer_request.provider_revision.clone(),
        algorithm: SignatureAlgorithm::Ed25519,
        provider_operation_id: format!("op-{key_id}-{nonce_byte}"),
        verification_identity: identity.to_owned(),
        verification_material_digest: Sha256Digest::of_bytes(signing.verifying_key().to_bytes()),
        output_digest: None,
        signature_base64: signature_base64.clone(),
    };
    SignatureShareV1 {
        schema_version: SIGNATURE_SHARE_V1.to_owned(),
        request_digest: request.digest().expect("threshold request digest"),
        artifact_kind: request.artifact_kind,
        role: request.role,
        key_id: key_id.to_owned(),
        verification_identity: identity.to_owned(),
        provider_revision: request.provider_revision.clone(),
        signature_base64,
        signer_request,
        signer_response,
        signed_at: "2026-09-03T14:00:00Z".to_owned(),
    }
}

#[test]
fn two_of_three_manifest_shares_aggregate_deterministically() {
    let request = sample_manifest_request();
    request.validate().expect("valid request");
    let (sk1, tk1, id1) = keypair("release-1", 1);
    let (_, tk2, id2) = keypair("release-2", 2);
    let (sk3, tk3, id3) = keypair("release-3", 3);

    let share_3 = sign_share_with_key(&request, &sk3, "release-3", &id3, 0x33);
    let share_1 = sign_share_with_key(&request, &sk1, "release-1", &id1, 0x11);
    let trusted = vec![tk1, tk2, tk3];
    let identities = BTreeMap::from([
        ("release-1".to_owned(), id1),
        ("release-2".to_owned(), id2),
        ("release-3".to_owned(), id3),
    ]);

    // Regardless of input order, output is sorted by key_id.
    let forward = aggregate_manifest_signatures(
        &request,
        &[share_1.clone(), share_3.clone()],
        &trusted,
        &identities,
    )
    .expect("aggregate forward");
    let reverse =
        aggregate_manifest_signatures(&request, &[share_3, share_1], &trusted, &identities)
            .expect("aggregate reverse");
    assert_eq!(forward, reverse);
    assert_eq!(forward.len(), 2);
    assert_eq!(forward[0].request.key_id, "release-1");
    assert_eq!(forward[1].request.key_id, "release-3");
}

#[test]
fn rejects_below_threshold_duplicate_foreign_and_tampered_shares() {
    let request = sample_manifest_request();
    let (sk1, tk1, id1) = keypair("release-1", 1);
    let (sk2, tk2, id2) = keypair("release-2", 2);
    let (sk_rogue, tk_rogue, id_rogue) = keypair("rogue-9", 9);

    let share_1 = sign_share_with_key(&request, &sk1, "release-1", &id1, 0x11);
    let share_2 = sign_share_with_key(&request, &sk2, "release-2", &id2, 0x22);
    let trusted = vec![tk1.clone(), tk2.clone()];
    let identities = BTreeMap::from([
        ("release-1".to_owned(), id1.clone()),
        ("release-2".to_owned(), id2.clone()),
    ]);

    // Below threshold (1 of 2) fails closed.
    assert!(
        aggregate_manifest_signatures(&request, &[share_1.clone()], &trusted, &identities).is_err()
    );

    // Duplicate key_id fails closed even when count == threshold.
    let share_1_dup = sign_share_with_key(&request, &sk1, "release-1", &id1, 0x12);
    assert!(
        aggregate_manifest_signatures(
            &request,
            &[share_1.clone(), share_1_dup],
            &trusted,
            &identities
        )
        .is_err()
    );

    // Foreign request_digest fails closed.
    let mut foreign_request = request.clone();
    foreign_request.release_id = "release-2026.09.99".to_owned();
    let foreign_share = sign_share_with_key(&foreign_request, &sk2, "release-2", &id2, 0x23);
    assert!(
        aggregate_manifest_signatures(
            &request,
            &[share_1.clone(), foreign_share],
            &trusted,
            &identities
        )
        .is_err()
    );

    // Tampered verification identity fails closed.
    let wrong_id_share = sign_share_with_key(&request, &sk2, "release-2", "wrong-slot", 0x24);
    assert!(
        aggregate_manifest_signatures(
            &request,
            &[share_1.clone(), wrong_id_share],
            &trusted,
            &identities
        )
        .is_err()
    );

    // Unauthorized key fails closed even if placed into trusted_keys.
    let mut rogue_request = request.clone();
    rogue_request.eligible_key_ids.push("rogue-9".to_owned());
    rogue_request.eligible_key_ids.sort();
    let rogue_share = sign_share_with_key(&rogue_request, &sk_rogue, "rogue-9", &id_rogue, 0x99);
    let mut trusted_with_rogue = trusted.clone();
    trusted_with_rogue.push(tk_rogue);
    let mut identities_with_rogue = identities.clone();
    identities_with_rogue.insert("rogue-9".to_owned(), id_rogue);
    assert!(
        aggregate_manifest_signatures(
            &request,
            &[share_1.clone(), rogue_share],
            &trusted_with_rogue,
            &identities_with_rogue
        )
        .is_err()
    );

    // Tampered request payload fails validation.
    let mut tampered = request.clone();
    tampered.canonical_payload_base64 =
        base64::engine::general_purpose::STANDARD.encode(br#"{"example":"tampered"}"#);
    assert!(tampered.validate().is_err());

    // Sanity check: unmodified pair still succeeds.
    assert!(
        aggregate_manifest_signatures(&request, &[share_1, share_2], &trusted, &identities).is_ok()
    );
}

#[test]
fn tuf_targets_request_and_shares_verify_and_aggregate() {
    let metadata = canonical_targets_metadata(
        crate::registry::MAIN_REGISTRY,
        7,
        "2027-09-03T00:00:00Z".to_owned(),
    )
    .expect("targets metadata");
    let payload = canonical::to_vec(&metadata).expect("canonical targets");
    let payload_digest = Sha256Digest::separated("aos.release.tuf-targets/v1", &payload);

    let request = SigningRequestV1 {
        schema_version: THRESHOLD_SIGNING_REQUEST_V1.to_owned(),
        registry: crate::registry::MAIN_REGISTRY.to_owned(),
        release_id: "release-2026.09.03".to_owned(),
        plan_digest: Sha256Digest::of_bytes("plan"),
        manifest_digest: Some(Sha256Digest::of_bytes("manifest")),
        approval_policy_digest: Sha256Digest::of_bytes("approval"),
        artifact_kind: ThresholdArtifactKind::TufTargets,
        role: SignerRole::TufTargets,
        provider_revision: "provider-v1".to_owned(),
        context: SigningContext::Tuf {
            metadata_role: "targets".to_owned(),
            metadata_version: 7,
        },
        payload_digest,
        canonical_payload_sha256: Sha256Digest::of_bytes(&payload),
        canonical_payload_base64: base64::engine::general_purpose::STANDARD.encode(&payload),
        threshold: 2,
        eligible_key_ids: vec![
            "targets-1".to_owned(),
            "targets-2".to_owned(),
            "targets-3".to_owned(),
        ],
        destination: Some("production/stable".to_owned()),
        surface: Some(SurfaceRole::Production),
    };
    request.validate().expect("valid tuf targets request");

    let (sk1, tk1, id1) = keypair("targets-1", 21);
    let (sk2, tk2, id2) = keypair("targets-2", 22);
    let s1 = sign_share_with_key(&request, &sk1, "targets-1", &id1, 0x41);
    let s2 = sign_share_with_key(&request, &sk2, "targets-2", &id2, 0x42);

    let aggregated = aggregate_tuf_signatures(
        &request,
        &[s2, s1],
        &[tk1, tk2],
        &BTreeMap::from([("targets-1".to_owned(), id1), ("targets-2".to_owned(), id2)]),
    )
    .expect("aggregate tuf targets");
    assert_eq!(aggregated.len(), 2);
    assert_eq!(aggregated[0].request.key_id, "targets-1");
    assert_eq!(aggregated[1].request.key_id, "targets-2");
}
