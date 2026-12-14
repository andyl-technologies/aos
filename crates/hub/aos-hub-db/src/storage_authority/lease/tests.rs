//! Unit tests for epoch-lease wire validation, local floors, and verifier bounds.

use ed25519_dalek::SigningKey;

use super::wire::EpochLeaseSigningKey;
use super::*;
use crate::storage_authority::control::StorageAuthorityPublication;
use crate::storage_authority::{
    ApproveStorageAuthorityAlias, AssociateStorageAuthorityBinding,
    AttestStorageAuthorityExclusivity, CreatePhysicalStorageAuthority, PhysicalStorageAuthorityId,
    SetStorageAuthorityAdmission, StorageAuthorityAdmissionState, StorageAuthorityAliasSpec,
    StorageAuthorityCredentialMember, StorageAuthorityHost, canonical_digest,
};

const EXECUTOR: &str = "qualified-executor";
const KEY_ID: &str = "external-issuer-one";
const OBJECT_KEY: &str = "managed/binding/objects/item";

fn integer(value: i64) -> LeaseInteger {
    LeaseInteger::new(value).unwrap()
}

fn clock(observed_at: i64) -> LeaseClock {
    LeaseClock {
        observed_at,
        uncertainty: 2,
    }
}

fn timing_profile() -> LeaseTimingProfile {
    LeaseTimingProfile {
        profile_id: "fixture-reviewed-clock".into(),
        review_digest: "9".repeat(64),
        maximum_lifetime: integer(30),
        maximum_clock_uncertainty: integer(2),
    }
}

fn publication() -> StorageAuthorityPublication {
    let authority_id =
        PhysicalStorageAuthorityId::parse("00000000-0000-4000-8000-000000000001").unwrap();
    let authority = CreatePhysicalStorageAuthority {
        authority_id: authority_id.clone(),
        guard_namespace_id: "permanent-guard-namespace".into(),
        physical_resource_evidence_digest: "1".repeat(64),
        qualification_digest: "2".repeat(64),
        qualified_managed_prefix: "managed".into(),
    };
    let alias = ApproveStorageAuthorityAlias {
        alias_id: "alias-one".into(),
        authority_id: authority_id.clone(),
        spec: StorageAuthorityAliasSpec {
            host: StorageAuthorityHost::Dns("objects.example.invalid".into()),
            port: 443,
            bucket: "qualified-bucket".into(),
        },
        equivalence_evidence_digest: "3".repeat(64),
    };
    let association = AssociateStorageAuthorityBinding {
        association_id: "association-one".into(),
        authority_id: authority_id.clone(),
        alias_id: alias.alias_id.clone(),
        binding_id: 9_007_199_254_740_993,
        binding_stable_id: "binding-one".into(),
        binding_resource_version: 9_007_199_254_740_995,
        binding_write_revision: 9_007_199_254_740_997,
        binding_prefix: "managed/binding".into(),
    };
    let credentials = ["delete", "list", "read", "write"]
        .into_iter()
        .map(|purpose| StorageAuthorityCredentialMember {
            association_id: association.association_id.clone(),
            purpose: purpose.into(),
            generation: 9_007_199_254_741_001,
            secret_version_ref: format!("secret://fixture/{purpose}/immutable-v1"),
            credential_fingerprint: "4".repeat(64),
        })
        .collect();
    let attestation = AttestStorageAuthorityExclusivity {
        attestation_id: "attestation-one".into(),
        authority_id: authority_id.clone(),
        managed_prefix: "managed".into(),
        qualification_digest: authority.qualification_digest.clone(),
        provider_policy_evidence_digest: "5".repeat(64),
        executor_identity: EXECUTOR.into(),
        credentials,
        valid_until: 1000,
    };
    let admission = SetStorageAuthorityAdmission {
        authority_id,
        expected_generation: 0,
        expected_digest: None,
        guard_namespace_id: authority.guard_namespace_id.clone(),
        state: StorageAuthorityAdmissionState::Admitted,
        attestation_id: Some(attestation.attestation_id.clone()),
        association_ids: vec![association.association_id.clone()],
    };
    let digest = canonical_digest(&admission).unwrap();
    let publication = StorageAuthorityPublication {
        authority,
        aliases: vec![alias],
        associations: vec![association],
        attestation: Some(attestation),
        admission,
        generation: 1,
        digest,
    };
    publication
        .validate(&publication.authority.guard_namespace_id, EXECUTOR)
        .unwrap();
    publication
}

fn next_publication(
    previous: &StorageAuthorityPublication,
    state: StorageAuthorityAdmissionState,
) -> StorageAuthorityPublication {
    let mut next = publication();
    next.generation = previous.generation + 1;
    next.admission.expected_generation = previous.generation;
    next.admission.expected_digest = Some(previous.digest.clone());
    next.admission.state = state;
    if state != StorageAuthorityAdmissionState::Admitted {
        next.aliases.clear();
        next.associations.clear();
        next.attestation = None;
        next.admission.attestation_id = None;
        next.admission.association_ids.clear();
    }
    next.digest = canonical_digest(&next.admission).unwrap();
    next.validate(&next.authority.guard_namespace_id, EXECUTOR)
        .unwrap();
    next
}

fn cohort(publication: &StorageAuthorityPublication) -> LeaseCohort {
    LeaseCohort::from_publication(
        publication,
        EXECUTOR,
        "association-one",
        LeasePurpose::Write,
        "managed/binding/objects",
        vec![LeaseEffect::Put, LeaseEffect::MultipartComplete],
    )
    .unwrap()
}

fn keys() -> (EpochLeaseSigningKey, EpochLeaseVerifier) {
    let secret = [7u8; 32];
    let public = SigningKey::from_bytes(&secret).verifying_key().to_bytes();
    (
        EpochLeaseSigningKey::from_bytes(KEY_ID.into(), &secret).unwrap(),
        EpochLeaseVerifier::from_bytes(KEY_ID.into(), &public).unwrap(),
    )
}

#[test]
fn verifier_validates_lease_advances_floor_and_enforces_denial_and_retirement() {
    let pub1 = publication();
    let cohort1 = cohort(&pub1);
    let profile = timing_profile();
    let (signer, verifier) = keys();
    let floor0 = EpochLeaseFloor::initialize_fresh_guard(
        pub1.authority.clone(),
        EXECUTOR.into(),
        OBJECT_KEY.into(),
        &profile,
        clock(100),
    )
    .unwrap();

    let payload = EpochLeasePayload {
        protocol_version: 1,
        issuer_key_id: KEY_ID.into(),
        cohort: cohort1.clone(),
        timing_profile: profile.clone(),
        issued_at: integer(100),
        not_after: integer(125),
        lease_sequence: integer(1),
    };
    let signed = signer.sign(payload).unwrap();

    let validated = verifier
        .validate_lease(
            &signed,
            &cohort1,
            &profile,
            &floor0,
            OBJECT_KEY,
            LeaseEffect::Put,
            clock(110),
        )
        .unwrap();
    assert_eq!(validated.next_floor.generation, integer(1));
    assert_eq!(validated.next_floor.lease_sequence, integer(1));
    assert_eq!(validated.next_floor.clock_floor, integer(110));

    // Clock rollback and expiry under qualified uncertainty fail closed.
    assert!(
        verifier
            .validate_lease(
                &signed,
                &cohort1,
                &profile,
                &validated.next_floor,
                OBJECT_KEY,
                LeaseEffect::Put,
                clock(109),
            )
            .is_err()
    );
    assert!(
        verifier
            .validate_lease(
                &signed,
                &cohort1,
                &profile,
                &validated.next_floor,
                OBJECT_KEY,
                LeaseEffect::Put,
                clock(123),
            )
            .is_err()
    );

    // Observing trusted denial blocks the denied epoch, and retirement is terminal.
    let denied_pub = next_publication(&pub1, StorageAuthorityAdmissionState::Blocked);
    let denied_floor = validated
        .next_floor
        .observe_trusted_denial(&denied_pub, &profile, clock(115))
        .unwrap();
    assert!(denied_floor.denied);
    assert!(!denied_floor.retired);
    assert!(
        verifier
            .validate_lease(
                &signed,
                &cohort1,
                &profile,
                &denied_floor,
                OBJECT_KEY,
                LeaseEffect::Put,
                clock(116),
            )
            .is_err()
    );

    let retired_pub = next_publication(&denied_pub, StorageAuthorityAdmissionState::Retired);
    let retired_floor = denied_floor
        .observe_trusted_denial(&retired_pub, &profile, clock(118))
        .unwrap();
    assert!(retired_floor.retired);
    assert!(
        verifier
            .validate_lease(
                &signed,
                &cohort1,
                &profile,
                &retired_floor,
                OBJECT_KEY,
                LeaseEffect::Put,
                clock(119),
            )
            .is_err()
    );
}
