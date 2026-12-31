//! Shared test fixtures for declarative managed R2 and external profile validation.

use super::*;
use aos_hub_db::storage_authority::ApproveStorageAuthorityAlias;
use aos_hub_db::storage_authority::AssociateStorageAuthorityBinding;
use aos_hub_db::storage_authority::AttestStorageAuthorityExclusivity;
use aos_hub_db::storage_authority::CreatePhysicalStorageAuthority;
use aos_hub_db::storage_authority::PhysicalStorageAuthorityId;
use aos_hub_db::storage_authority::SetStorageAuthorityAdmission;
use aos_hub_db::storage_authority::StorageAuthorityAdmissionState;
use aos_hub_db::storage_authority::StorageAuthorityAliasSpec;
use aos_hub_db::storage_authority::StorageAuthorityCredentialMember;
use aos_hub_db::storage_authority::StorageAuthorityHost;
use aos_hub_db::storage_authority::control::StorageAuthorityPublication;
use aos_hub_db::storage_authority::lease::*;
use sha2::Digest as _;

const EXECUTOR: &str = "qualified-executor";

fn integer(value: i64) -> LeaseInteger {
    LeaseInteger::new(value).unwrap()
}

pub(in crate::direct_upload::authority) fn managed_declarative_fixture()
-> (DeclarativeManagedR2Trust, DirectProtectedProfile) {
    let config: HybridDirectUploadDeployConfig = serde_json::from_str(
        r#"{
            "deployment_id": "deployment-1",
            "bucket_namespace": "r2-ns-1",
            "account_id": "0123456789abcdef0123456789abcdef",
            "bucket_name": "aos-hub-surfaces",
            "credential_id": "r2-direct-1",
            "credential_generation": 1,
            "secret_version_ref": "v1",
            "checksum_algorithm": "sha256",
            "private_policy_id": "deployment-r2-private-stage",
            "clock_uncertainty_seconds": 1
        }"#,
    )
    .unwrap();
    let trust = DeclarativeManagedR2Trust::new(config.clone(), "deployment-1").unwrap();
    let clock_qualification = config.clock_policy_commitment().unwrap();
    let policy = config.private_stage_policy().unwrap();
    let mut managed = DirectManagedR2Profile {
        deployment_id: config.deployment_id.clone(),
        bucket_namespace: config.bucket_namespace.clone(),
        account_id: config.account_id.clone(),
        bucket_name: config.bucket_name.clone(),
        credential_id: config.credential_id.clone(),
        credential_generation: WireInteger::new(config.credential_generation),
        secret_version_ref: config.secret_version_ref.clone(),
        credential_fingerprint: String::new(),
        checksum_algorithm: config.checksum_algorithm_kind().unwrap(),
        clock_qualification,
        clock_uncertainty_seconds: WireInteger::new(config.clock_uncertainty_seconds),
        s3_endpoint_origin: config.s3_endpoint_origin.clone(),
    };
    managed.credential_fingerprint = managed
        .fingerprint_with_credentials("AKIA_FIXTURE_ACCESS_KEY", "fixture-secret-access-key")
        .unwrap();
    let runtime = DirectRuntimeQualification {
        version: 1,
        qualification_digest: direct_runtime_qualification_digest(
            5 * 1024 * 1024 * 1024,
            15,
            5,
            4,
            8,
        ),
        maximum_object_bytes: WireInteger::new(5 * 1024 * 1024 * 1024),
        maximum_verification_seconds: WireInteger::new(15),
        settlement_reserve_seconds: WireInteger::new(5),
        maximum_parallel_objects: WireInteger::new(4),
        maximum_parallel_provider_requests: WireInteger::new(8),
        cache_destination_policy: DirectCacheDestinationPolicy::RetainedOriginalBaseline,
    };
    let profile = DirectProtectedProfile::managed(managed, policy, runtime).unwrap();
    trust
        .verify_discovered(std::slice::from_ref(&profile), "deployment-1")
        .unwrap();
    (trust, profile)
}

fn publication_for_binding(
    binding: Option<&aos_hub_db::db::BindingRecord>,
) -> StorageAuthorityPublication {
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
            host: StorageAuthorityHost::Dns("s3.fleet.test".into()),
            port: 443,
            bucket: "qualified-bucket".into(),
        },
        equivalence_evidence_digest: "3".repeat(64),
    };
    let association = AssociateStorageAuthorityBinding {
        association_id: "association-one".into(),
        authority_id: authority_id.clone(),
        alias_id: alias.alias_id.clone(),
        binding_id: binding.map_or(9_007_199_254_740_993, |binding| binding.id),
        binding_stable_id: binding
            .map_or_else(|| "binding-one".into(), |binding| binding.stable_id.clone()),
        binding_resource_version: binding
            .map_or(9_007_199_254_740_995, |binding| binding.resource_version),
        binding_write_revision: if binding.is_some() {
            1
        } else {
            9_007_199_254_740_997
        },
        binding_prefix: "managed/binding".into(),
    };
    let credentials = ["delete", "list", "presign", "read", "write"]
        .into_iter()
        .map(|purpose| StorageAuthorityCredentialMember {
            association_id: association.association_id.clone(),
            purpose: purpose.into(),
            generation: if binding.is_some() {
                1
            } else {
                9_007_199_254_741_001
            },
            secret_version_ref: format!("secret://fixture/{purpose}/v1"),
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
        valid_until: if binding.is_some() { i64::MAX } else { 1000 },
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
    let digest = hex::encode(sha2::Sha256::digest(
        serde_json::to_vec(&admission).unwrap(),
    ));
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

fn profile_from_publication(
    publication: StorageAuthorityPublication,
) -> DirectExternalStorageCapabilities {
    let write = LeaseCohort::from_publication(
        &publication,
        EXECUTOR,
        "association-one",
        LeasePurpose::Write,
        "managed/binding",
        vec![
            LeaseEffect::Put,
            LeaseEffect::MultipartCreate,
            LeaseEffect::MultipartPart,
            LeaseEffect::MultipartComplete,
            LeaseEffect::MultipartAbort,
        ],
    )
    .unwrap();
    let read = LeaseCohort::from_publication(
        &publication,
        EXECUTOR,
        "association-one",
        LeasePurpose::Read,
        "managed/binding",
        vec![LeaseEffect::Head, LeaseEffect::Read],
    )
    .unwrap();
    let credential = |purpose: &str| DirectCredentialRevision {
        purpose: purpose.into(),
        credential_id: format!("protected-{purpose}"),
        generation: WireInteger::new(write.credential.generation.get() as u64),
        secret_version_ref: format!("secret://fixture/{purpose}/v1"),
        credential_fingerprint: "4".repeat(64),
    };
    DirectExternalStorageCapabilities {
        selector: DirectExternalProfileSelector {
            physical_authority_id: write.authority.authority_id.clone(),
            association: write.association.clone(),
            write_credential: credential("write"),
            read_credential: credential("read"),
            presign_credential: credential("presign"),
        },
        issuer_key_id: "independent-public-verifier".into(),
        issuer_public_key: "ab".repeat(32),
        write_cohort: write,
        read_cohort: read,
        private_stage_policy: DirectPrivateStagePolicyRef {
            policy_id: "fixture-provider-evidence".into(),
            policy_digest: "6".repeat(64),
            namespace: "qualified-bucket".into(),
        },
        staging_prefix: "managed/binding/.aos-direct-upload".into(),
        checksum_algorithm: DirectChecksumAlgorithm::Sha256,
        maximum_grant_lifetime: WireInteger::new(60),
        provider_contract_id: "emulated-test-closure".into(),
        provider_contract_evidence_digest: "7".repeat(64),
        timing_profile: LeaseTimingProfile {
            profile_id: "fixture-reviewed-clock".into(),
            review_digest: "8".repeat(64),
            maximum_lifetime: integer(30),
            maximum_clock_uncertainty: integer(2),
        },
        clock_uncertainty: integer(2),
    }
}

pub(in crate::direct_upload::authority) fn external_profile_fixture(
    binding: &aos_hub_db::db::BindingRecord,
) -> DirectProtectedProfile {
    let runtime = DirectRuntimeQualification {
        version: 1,
        qualification_digest: "f".repeat(64),
        maximum_object_bytes: WireInteger::new(1024 * 1024),
        maximum_verification_seconds: WireInteger::new(10),
        settlement_reserve_seconds: WireInteger::new(8),
        maximum_parallel_objects: WireInteger::new(4),
        maximum_parallel_provider_requests: WireInteger::new(8),
        cache_destination_policy: DirectCacheDestinationPolicy::RetainedOriginalBaseline,
    };
    DirectProtectedProfile::External {
        profile: profile_from_publication(publication_for_binding(Some(binding))),
        runtime_qualification: runtime,
    }
}

#[test]
fn declarative_trust_rejects_external_or_drifted_profiles() {
    let (trust, managed) = managed_declarative_fixture();
    assert!(
        trust
            .verify_discovered(std::slice::from_ref(&managed), "other-deployment")
            .is_err()
    );
    assert!(trust.verify_discovered(&[], "deployment-1").is_err());

    let external = DirectProtectedProfile::External {
        profile: profile_from_publication(publication_for_binding(None)),
        runtime_qualification: DirectRuntimeQualification {
            version: 1,
            qualification_digest: "f".repeat(64),
            maximum_object_bytes: WireInteger::new(1024 * 1024),
            maximum_verification_seconds: WireInteger::new(10),
            settlement_reserve_seconds: WireInteger::new(8),
            maximum_parallel_objects: WireInteger::new(4),
            maximum_parallel_provider_requests: WireInteger::new(8),
            cache_destination_policy: DirectCacheDestinationPolicy::RetainedOriginalBaseline,
        },
    };
    assert!(
        trust
            .verify_discovered(&[external], "deployment-1")
            .is_err()
    );

    let mut bad_digest = managed.clone();
    if let DirectProtectedProfile::Managed {
        runtime_qualification,
        ..
    } = &mut bad_digest
    {
        runtime_qualification.qualification_digest = "0".repeat(64);
    }
    assert!(
        trust
            .verify_discovered(&[bad_digest], "deployment-1")
            .is_err()
    );
}
