//! Unit tests for checked artifact-consumption evidence decoding and queries.

use crate::document::PlatformIdentity;
use crate::{
    ArtifactConsumptionPlatforms, ArtifactRetentionRequirement, ElfSearchPathKind,
    ElfStartupLinkageContract, ElfStartupLinkageObservation, ElfSymbolVersion, LocalKey,
    encode_canonical,
};

use super::*;

const CONSUMER_STORE: &str = "/nix/store/00000000000000000000000000000000-consumer";
const PROVIDER_STORE: &str = "/nix/store/11111111111111111111111111111111-provider";
const LOADER: &str = "/nix/store/22222222222222222222222222222222-glibc/lib/ld-linux-x86-64.so.2";

fn platform() -> PlatformIdentity {
    PlatformIdentity {
        system: LocalKey::new("linux").unwrap(),
        architecture: LocalKey::new("x86_64").unwrap(),
    }
}

fn artifact(store_path: &str, label: &str) -> crate::ArtifactReference {
    crate::ArtifactReference {
        content: Sha256Digest::of_bytes(format!("{label} content")),
        store_path: store_path.to_string(),
        nar_hash: Sha256Digest::of_bytes(format!("{label} nar")),
        closure: Sha256Digest::of_bytes(format!("{label} closure")),
    }
}

fn document() -> ArtifactConsumptionEvidenceDocument {
    let symbols = vec![ElfSymbolVersion {
        name: "aos_core".to_string(),
        version: "AOS_CONTRACT_1".to_string(),
    }];
    let contract = ElfStartupLinkageContract {
        soname: "libaos-contract.so.1".to_string(),
        needed: vec!["libaos-contract.so.1".to_string()],
        search_path: vec![format!("{PROVIDER_STORE}/lib")],
        search_path_kind: ElfSearchPathKind::Runpath,
        loader: LOADER.to_string(),
        symbols: symbols.clone(),
    };

    ArtifactConsumptionEvidenceDocument {
        schema: ARTIFACT_CONSUMPTION_EVIDENCE_SCHEMA.to_string(),
        required_features: vec![RequiredFeature::new(ELF_STARTUP_LINKAGE_FEATURE).unwrap()],
        id: LocalKey::new("consumer-provider-linkage").unwrap(),
        mechanism: ArtifactConsumptionMechanism::ElfStartupLinkage,
        platforms: ArtifactConsumptionPlatforms {
            build: platform(),
            host: platform(),
            target: platform(),
        },
        consumer: ArtifactFileEvidence {
            artifact: artifact(CONSUMER_STORE, "consumer"),
            path: "/bin/consumer".to_string(),
            sha256: Sha256Digest::of_bytes("consumer file"),
        },
        provider: ArtifactFileEvidence {
            artifact: artifact(PROVIDER_STORE, "provider"),
            path: "/lib/libaos-contract.so.1".to_string(),
            sha256: Sha256Digest::of_bytes("provider file"),
        },
        observation: ArtifactConsumptionObservation::ElfStartupLinkage(
            ElfStartupLinkageObservation {
                elf_class: "ELF64".to_string(),
                data_encoding: "2's complement, little endian".to_string(),
                machine: "Advanced Micro Devices X86-64".to_string(),
                os_abi: "UNIX - System V".to_string(),
                abi_version: "0".to_string(),
                soname: contract.soname.clone(),
                needed: contract.needed.clone(),
                search_path: contract.search_path.clone(),
                search_path_kind: contract.search_path_kind,
                loader: contract.loader.clone(),
                symbols,
                provider_elf_compatible: true,
                loader_elf_compatible: true,
                search_resolves_exact_provider: true,
                provider_retained_by_consumer: true,
            },
        ),
        contract: ArtifactConsumptionContract::ElfStartupLinkage(contract),
    }
}

fn observed_helper_document(arguments: Vec<String>) -> ArtifactConsumptionEvidenceDocument {
    let mut document = document();
    let output_sha256 = Sha256Digest::of_bytes("helper output");
    document.required_features = vec![RequiredFeature::new(HELPER_EXECUTION_FEATURE).unwrap()];
    document.mechanism = ArtifactConsumptionMechanism::HelperExecution;
    document.provider.path = "/bin/helper".to_string();
    document.contract =
        ArtifactConsumptionContract::ObservedPath(crate::ObservedPathConsumptionContract {
            arguments: arguments.clone(),
            output_sha256,
            retention: ArtifactRetentionRequirement::Required,
        });
    document.observation =
        ArtifactConsumptionObservation::ObservedPath(crate::ObservedPathConsumptionObservation {
            arguments,
            exit_code: 0,
            output_sha256,
            provider_access_observed: true,
            provider_retained_by_consumer: true,
        });
    document
}

#[test]
fn canonical_evidence_preserves_exact_encoding_and_rejects_duplicate_keys() {
    let bytes = encode_canonical(&document()).unwrap();
    let mut whitespace = bytes.clone();
    whitespace.push(b'\n');

    assert!(CheckedArtifactConsumptionEvidence::decode(&whitespace).is_err());

    let mut duplicate = br#"{"schema":"aos.artifact-consumption.evidence/v1","#.to_vec();
    duplicate.extend_from_slice(&bytes[1..]);

    assert!(matches!(
        CheckedArtifactConsumptionEvidence::decode(&duplicate),
        Err(ArtifactConsumptionEvidenceError::Decode(
            crate::document::DocumentError::Decode { .. }
        ))
    ));
}

#[test]
fn evidence_admission_honors_the_exact_effective_byte_bound() {
    let document = document();
    let bytes = encode_canonical(&document).unwrap();
    let supported = document.required_features.iter().cloned().collect();
    let exact = crate::LimitProfile {
        max_document_bytes: bytes.len() as u64,
        ..EVIDENCE_LIMITS_V1
    };

    let decoded = decode_canonical(&bytes, exact, &supported).unwrap();

    assert_eq!(decoded, document);

    let smaller = crate::LimitProfile {
        max_document_bytes: exact.max_document_bytes - 1,
        ..exact
    };

    assert!(matches!(
        decode_canonical(&bytes, smaller, &supported),
        Err(crate::document::DocumentError::Limit {
            limit: "document byte",
            ..
        })
    ));
}

#[test]
fn checked_evidence_answers_exact_consumer_and_provider_query() {
    let document = document();
    let provider_content = document.provider.artifact.content;
    let bytes = encode_canonical(&document).unwrap();
    let checked = CheckedArtifactConsumptionEvidence::decode(&bytes).unwrap();

    let explanation = checked
        .query(&ArtifactConsumptionQuery::new(
            Some(format!("{CONSUMER_STORE}/bin/consumer")),
            Some(provider_content),
        ))
        .unwrap();

    assert!(matches!(
        explanation.contract,
        ArtifactConsumptionContract::ElfStartupLinkage(ref contract)
            if contract.soname == "libaos-contract.so.1"
    ));
    assert!(explanation.provider_retained_by_consumer);
    assert_eq!(
        explanation.provenance,
        ArtifactConsumptionProvenance::ReportedRealizedBuildGate
    );
    assert!(
        explanation
            .limitations
            .contains(&ArtifactConsumptionLimitation::NoLiveLoaderEnforcement)
    );
    assert!(
        explanation
            .limitations
            .contains(&ArtifactConsumptionLimitation::NoDataInputEvidence)
    );
}

#[test]
fn checked_evidence_accepts_selected_cross_platform_identity() {
    let mut document = document();
    document.platforms.host = PlatformIdentity {
        system: LocalKey::new("test-host-system").unwrap(),
        architecture: LocalKey::new("test-host-architecture").unwrap(),
    };
    document.platforms.target = PlatformIdentity {
        system: LocalKey::new("test-target-system").unwrap(),
        architecture: LocalKey::new("test-target-architecture").unwrap(),
    };
    let ArtifactConsumptionObservation::ElfStartupLinkage(observation) = &mut document.observation
    else {
        panic!("ELF observation fixture");
    };
    observation.machine = "Test target machine".to_string();

    CheckedArtifactConsumptionEvidence::check(document).unwrap();
}

#[test]
fn checked_evidence_rejects_contract_observation_disagreement() {
    let mut document = document();
    let ArtifactConsumptionObservation::ElfStartupLinkage(observation) = &mut document.observation
    else {
        panic!("ELF observation fixture");
    };
    observation.needed = vec!["libsubstituted.so.1".to_string()];
    let bytes = encode_canonical(&document).unwrap();

    assert!(matches!(
        CheckedArtifactConsumptionEvidence::decode(&bytes),
        Err(ArtifactConsumptionEvidenceError::ObservationMismatch)
    ));
}

#[test]
fn checked_evidence_rejects_search_entries_outside_the_store() {
    let mut document = document();
    let ArtifactConsumptionContract::ElfStartupLinkage(contract) = &mut document.contract else {
        panic!("ELF contract fixture");
    };
    contract.search_path.insert(0, "/tmp/shadow".to_string());
    let search_path = contract.search_path.clone();
    let ArtifactConsumptionObservation::ElfStartupLinkage(observation) = &mut document.observation
    else {
        panic!("ELF observation fixture");
    };
    observation.search_path = search_path;

    assert!(matches!(
        CheckedArtifactConsumptionEvidence::check(document),
        Err(ArtifactConsumptionEvidenceError::SearchPath)
    ));
}

#[test]
fn exact_query_rejects_another_provider() {
    let checked = CheckedArtifactConsumptionEvidence::check(document()).unwrap();
    let query =
        ArtifactConsumptionQuery::new(None, Some(Sha256Digest::of_bytes("another provider")));

    assert!(matches!(
        checked.query(&query),
        Err(ArtifactConsumptionEvidenceError::ProviderMismatch)
    ));
}

#[test]
fn observed_helper_evidence_requires_access_output_and_retention() {
    let arguments = vec![format!("{PROVIDER_STORE}/bin/helper")];
    let mut document = observed_helper_document(arguments);

    let checked = CheckedArtifactConsumptionEvidence::check(document.clone()).unwrap();
    let explanation = checked.query(&ArtifactConsumptionQuery::default()).unwrap();
    assert_eq!(explanation.provider_access_observed, Some(true));
    assert!(
        !explanation
            .limitations
            .contains(&ArtifactConsumptionLimitation::NoHelperExecutionEvidence)
    );

    let mut invalid_retention = document.clone();
    let ArtifactConsumptionContract::ObservedPath(contract) = &mut invalid_retention.contract
    else {
        panic!("observed path contract fixture");
    };
    contract.retention = ArtifactRetentionRequirement::Forbidden;
    let ArtifactConsumptionObservation::ObservedPath(observation) =
        &mut invalid_retention.observation
    else {
        panic!("observed path fixture");
    };
    observation.provider_retained_by_consumer = false;
    assert!(matches!(
        CheckedArtifactConsumptionEvidence::check(invalid_retention),
        Err(ArtifactConsumptionEvidenceError::ProviderRetentionMismatch)
    ));

    let ArtifactConsumptionObservation::ObservedPath(observation) = &mut document.observation
    else {
        panic!("observed path fixture");
    };
    observation.provider_access_observed = false;
    assert!(matches!(
        CheckedArtifactConsumptionEvidence::check(document),
        Err(ArtifactConsumptionEvidenceError::ObservationMismatch)
    ));
}

#[test]
fn observed_path_arguments_accept_empty_and_newline_values() {
    let arguments = vec![String::new(), "first line\nsecond line".to_string()];

    CheckedArtifactConsumptionEvidence::check(observed_helper_document(arguments)).unwrap();
}

#[test]
fn observed_path_arguments_reject_nul_values() {
    let arguments = vec!["before\0after".to_string()];

    assert!(matches!(
        CheckedArtifactConsumptionEvidence::check(observed_helper_document(arguments)),
        Err(ArtifactConsumptionEvidenceError::Bound {
            field: "invocation argument"
        })
    ));
}
