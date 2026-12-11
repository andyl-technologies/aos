//! Unit tests for qualification scenario registry selection, resume selection, and report validation.

use std::collections::BTreeMap;

use anyhow::{Context as _, Result};
use aos_release_format::Sha256Digest;
use aos_release_format::canonical;
use aos_release_format::evidence::{Outcome, QualificationExecutorRequest};
use aos_release_format::platform::Platform;
use aos_release_format::qualification::QualificationPhase;
use aos_release_format::release_tests::{
    CheckResult, NATIVE_ADAPTER_MATRIX_CHECK, NATIVE_ADAPTER_MATRIX_REQUIREMENT,
};

use super::super::qualification_run;
use super::execute::resumed_artifact;
use super::registry::{SCENARIO_REGISTRY, ScenarioRegistry, select};
use super::validate::{SCENARIO_REPORT, ScenarioReport, build_response, validate_report_fields};

const MATRIX_REGISTRY_BYTES: &[u8] =
    br#"{"schema_version":"aos.release.qualification-scenarios/v1"}"#;

fn package_case() -> aos_release_format::release_tests::ReleaseTest {
    aos_release_format::release_tests::ReleaseTest {
        schema_version: aos_release_format::release_tests::QUALIFICATION_CASE.into(),
        claim: None,
        measurements: BTreeMap::new(),
        minimum_observed_seconds: None,
        id: "package-function/example/x86_64-linux".into(),
        requirement_id: "package-function".into(),
        policy_digest: Sha256Digest::of_bytes(b"policy"),
        plan_digest: Sha256Digest::of_bytes(b"plan"),
        subjects_digest: Sha256Digest::of_bytes(b"subjects"),
        phase: QualificationPhase::Staging,
        platform: Some(Platform::X86_64Linux),
        package_role: Some(aos_release_format::qualification::PackageRole::GeneralCatalog),
        target: None,
        subjects: vec!["package/example/x86_64-linux".into()],
        checks: vec!["anonymous-download".into(), "functional-behavior".into()],
        native_operation_spec: None,
        method: aos_release_format::qualification::QualificationMethod::Automated,
        predecessor: None,
    }
}

fn package_request() -> Result<QualificationExecutorRequest> {
    let case = package_case();
    Ok(QualificationExecutorRequest {
        schema_version: aos_release_format::evidence::QUALIFICATION_EXECUTOR_REQUEST.into(),
        qualification_case: case.clone(),
        registry: "andyl/experimental".into(),
        release_id: "release-2026.9.0".into(),
        staging_receipt_digest: Sha256Digest::of_bytes(b"receipt"),
        manifest_digest: Sha256Digest::of_bytes(b"manifest"),
        policy_id: case.requirement_id,
        policy_digest: case.policy_digest,
        platform: Platform::X86_64Linux,
        subjects: case.subjects,
        objects: vec![aos_release_format::evidence::QualificationObject {
            artifact_id: "package/example/x86_64-linux".into(),
            url: "https://aos.staging.andyl.org/andyl/experimental/packages/example.nar.zst".into(),
            size_bytes: 42,
            sha256: Sha256Digest::of_bytes(b"nar"),
        }],
        retained_predecessor: None,
        nonce: "a".repeat(64),
    })
}

fn package_report() -> serde_json::Value {
    serde_json::json!({
        "schema_version": SCENARIO_REPORT,
        "registry": "andyl/experimental",
        "release_id": "release-2026.9.0",
        "staging_receipt_digest": Sha256Digest::of_bytes(b"receipt"),
        "manifest_digest": Sha256Digest::of_bytes(b"manifest"),
        "case_digest": package_case().digest().unwrap(),
        "started_at": "2026-09-06T18:00:00Z",
        "finished_at": "2026-09-06T18:01:00Z",
        "observed_seconds": 60,
        "checks": {
            "anonymous-download": {
                "passed": true,
                "detail": "Retained objects match the signed public inventory."
            },
            "functional-behavior": {
                "passed": true,
                "detail": "The package-specific primary and error operations passed."
            }
        },
        "operations": {"error_cases": 1, "primary_operations": 1},
        "environment": {
            "host": "qualification-host-01",
            "platform": "x86_64-linux"
        }
    })
}

fn matrix_spec() -> Result<aos_release_format::release_tests::NativeAdapterMatrixSpec> {
    use aos_release_format::release_tests::NativeAdapterSurfaceSpec;

    let operation = serde_json::json!({"ability":"fixture","name":"ensure"});
    let identity = vec!["fixture", "host", "fixture", "fixture", "ensure", "subject"];
    let identity_digest =
        Sha256Digest::of_bytes(aos_release_format::canonical::to_vec(&identity)?).to_string();
    let effect_id = identity_digest
        .strip_prefix("sha256:")
        .context("effect digest lacks algorithm")?;
    let artifact = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-fixture-handler";
    let surface = serde_json::from_value::<NativeAdapterSurfaceSpec>(serde_json::json!({
        "adapters": [{
            "adapter": "fixture",
            "conformance_families": ["durability-recovery"],
            "operation": {"ability":"fixture","name":"ensure","input_type":{"kind":"submodule","fields":{},"open":false},"result_type":{"kind":"submodule","fields":{},"open":false}},
            "handler": {"kind":"process","artifact":artifact,"executable":format!("{artifact}/bin/handler")},
            "effects": [{"id":effect_id,"identity":identity,"revision":"d".repeat(64),"lifetime":"persistent","dependencies":[]}],
            "actions": ["apply"],
            "state_contract": {"resource_lifetimes":["persistent"],"state_format":null},
            "scope": ["fixture","host"],
        }],
        "families": ["durability-recovery"],
        "invalidation_dimensions": ["subject", "policy", "executor", "environment"],
        "matrix_schema": "aos.qualification.native-operation-matrix",
        "scenarios": [{
            "applicability": {
                "required_actions": [],
                "required_resource_lifetimes": [],
                "requires_state_format": false,
            },
            "boundary": "before-external-effect",
            "candidate": "same",
            "disposition": {
                "kind": "exact",
                "value": "rejected-before-acquisition",
            },
            "failure": "injected-interruption",
            "family": "durability-recovery",
            "id": "interruption",
            "postconditions": [{
                "name": "dependent-effects-not-executed",
                "evidence_kind": "dependency-barrier",
            }],
            "predecessor": "same",
        }],
        "schema": "aos.qualification.native-operation-matrix-surface",
    }))?;
    Ok(serde_json::from_value(serde_json::json!({
        "schema": "aos.qualification.native-operation-matrix-spec",
        "required_operations": [{"ability":"fixture","name":"ensure"}],
        "applicability": {
            "schema": "aos.qualification.native-operation-matrix-applicability",
            "applicable_cell_ids": [
                "fixture/fixture/ensure/apply/durability-recovery/interruption"
            ],
            "inapplicable_cells": [],
        },
        "surface": surface,
        "cells": [{
            "id": "fixture/fixture/ensure/apply/durability-recovery/interruption",
            "matrix_schema": "aos.qualification.native-operation-matrix",
            "adapter": "fixture",
            "operation": operation,
            "action": "apply",
            "scenario": {"family":"durability-recovery","id":"interruption"},
            "scope": ["fixture","host"],
            "boundary": "before-external-effect",
            "failure": "injected-interruption",
            "predecessor": "same",
            "candidate": "same",
            "disposition": {
                "kind": "exact",
                "value": "rejected-before-acquisition",
            },
            "applicability": {
                "required_actions": [],
                "required_resource_lifetimes": [],
                "requires_state_format": false,
            },
            "postconditions": [
                "dependent-effects-not-executed",
            ],
            "postcondition_kinds": {
                "dependent-effects-not-executed": "dependency-barrier",
            },
            "invalidated_by": ["subject", "policy", "executor", "environment"],
        }],
    }))?)
}

fn native_operation_spec(
    matrix_spec: aos_release_format::release_tests::NativeAdapterMatrixSpec,
) -> aos_release_format::release_tests::NativeOperationQualificationSpec {
    use aos_release_format::release_tests::{
        NativeEvaluationRole, NativeOperationCohortSpec, NativeOperationQualificationSpec,
        NativeSelectedEvaluation,
    };
    NativeOperationQualificationSpec {
        schema: "aos.qualification.native-operation-spec".into(),
        required_operations: matrix_spec.required_operations.clone(),
        cohorts: vec![NativeOperationCohortSpec {
            id: "synthetic-cohort".into(),
            matrix_spec,
            selected_evaluation: NativeSelectedEvaluation {
                role: NativeEvaluationRole::CandidateBaseline,
                locator: "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-synthetic-evaluation".into(),
                scenario_sources: Vec::new(),
            },
            adoption_evaluation: NativeSelectedEvaluation {
                role: NativeEvaluationRole::CandidateBaseline,
                locator: "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-synthetic-evaluation".into(),
                scenario_sources: Vec::new(),
            },
        }],
    }
}

fn matrix_case() -> Result<aos_release_format::release_tests::ReleaseTest> {
    let spec = matrix_spec()?;
    let mut case = package_case();
    case.id = "ability-native-adapter-matrix/release".into();
    case.requirement_id = NATIVE_ADAPTER_MATRIX_REQUIREMENT.into();
    case.package_role = None;
    case.subjects = vec!["package/example/x86_64-linux".into()];
    case.checks = vec![NATIVE_ADAPTER_MATRIX_CHECK.into()];
    case.native_operation_spec = Some(native_operation_spec(spec));
    case.predecessor = Some(
        aos_release_format::release_tests::QualificationPredecessor {
            registry: "andyl/testing".into(),
            release_id: "release-2026.8.0".into(),
            manifest_digest: Sha256Digest::of_bytes(b"predecessor manifest"),
        },
    );
    Ok(case)
}

fn matrix_report() -> Result<serde_json::Value> {
    use aos_release_format::release_tests::{
        NATIVE_ADAPTER_MATRIX_OBSERVATION_V1, NativeAdapterCellObservation,
        NativeAdapterMatrixEnvironment, NativeAdapterMatrixEnvironmentStatus,
        NativeAdapterMatrixObservation,
    };

    let case = matrix_case()?;
    let spec = matrix_spec()?;
    let environment = NativeAdapterMatrixEnvironment {
        schema_version: "aos.release.native-adapter-matrix-environment/v1".into(),
        status: NativeAdapterMatrixEnvironmentStatus::Unqualified,
        platform: Platform::X86_64Linux,
        scenario_registry_digest: Sha256Digest::of_bytes(MATRIX_REGISTRY_BYTES),
        candidate_subjects_digest: case.subjects_digest,
        predecessor_manifest_digest: case
            .predecessor
            .as_ref()
            .context("matrix fixture case lacks its predecessor")?
            .manifest_digest,
        unqualified_reason: Some("production cohort unavailable".into()),
        cohort: None,
        qemu: None,
        firmware: None,
        guest_kernel: None,
        fault_injection_tool: None,
        harness: None,
    };
    let environment_digest = Sha256Digest::of_bytes(canonical::to_vec(&environment)?);
    let cells = spec
        .cells
        .iter()
        .map(|cell| {
            Ok(NativeAdapterCellObservation {
                id: cell.id.clone(),
                cell_digest: Sha256Digest::of_bytes(canonical::to_vec(cell)?),
                environment_digest,
                cohort_subject: None,
                postconditions: cell
                    .postconditions
                    .iter()
                    .map(|postcondition| {
                        (
                            postcondition.clone(),
                            CheckResult {
                                passed: false,
                                detail: "unqualified fixture cell".into(),
                            },
                        )
                    })
                    .collect(),
                probes: BTreeMap::new(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let matrix = NativeAdapterMatrixObservation {
        schema_version: NATIVE_ADAPTER_MATRIX_OBSERVATION_V1.into(),
        environment: environment.clone(),
        cohorts: vec![
            aos_release_format::release_tests::NativeOperationCohortObservation {
                id: "synthetic-cohort".into(),
                matrix_spec: spec.clone(),
                selected_evaluation: native_operation_spec(spec.clone()).cohorts[0]
                    .selected_evaluation
                    .clone(),
                spec_digest: Sha256Digest::of_bytes(canonical::to_vec(&spec)?),
                adoption_evaluation: native_operation_spec(spec.clone()).cohorts[0]
                    .adoption_evaluation
                    .clone(),
                adoption_digest: Sha256Digest::of_bytes("synthetic adopted baseline"),
                candidate_digest: Sha256Digest::of_bytes("synthetic candidate bytes"),
                cells,
            },
        ],
    };
    let mut report = package_report();
    report["case_digest"] = serde_json::to_value(case.digest()?)?;
    report["checks"] = serde_json::json!({});
    let postcondition_count = matrix.cohorts[0]
        .cells
        .iter()
        .map(|cell| cell.postconditions.len())
        .sum::<usize>();
    report["operations"] = serde_json::json!({
        "matrix_cells_reported": matrix.cohorts[0].cells.len(),
        "matrix_postconditions_reported": postcondition_count,
    });
    report["environment"] = serde_json::to_value(environment)?;
    report["native_adapter_matrix"] = serde_json::to_value(matrix)?;
    Ok(report)
}

fn matrix_request() -> Result<QualificationExecutorRequest> {
    let case = matrix_case()?;
    let mut request = package_request()?;
    request.policy_id.clone_from(&case.requirement_id);
    request.policy_digest = case.policy_digest;
    request.subjects.clone_from(&case.subjects);
    request.qualification_case = case;
    request.schema_version = aos_release_format::evidence::QUALIFICATION_EXECUTOR_REQUEST.into();
    request.retained_predecessor =
        Some(aos_release_format::evidence::QualificationRetainedBundle {
            bundle_path: "/srv/aos/predecessor".into(),
            objects: vec![
                aos_release_format::evidence::QualificationRetainedObject {
                    artifact_id: "control/release-manifest-envelope".into(),
                    source_path: "/srv/aos/predecessor/release-manifest.json".into(),
                    size_bytes: 40,
                    sha256: Sha256Digest::of_bytes(b"manifest envelope"),
                },
                aos_release_format::evidence::QualificationRetainedObject {
                    artifact_id: "package/example/x86_64-linux".into(),
                    source_path: "/srv/aos/predecessor/example.nar.zst".into(),
                    size_bytes: 42,
                    sha256: Sha256Digest::of_bytes(b"predecessor nar"),
                },
            ],
            trusted_keys: vec![aos_release_format::evidence::QualificationTrustedKey {
                key_id: "release-2026".into(),
                public_key_hex: "11".repeat(32),
            }],
        });
    request.validate()?;
    Ok(request)
}

#[test]
fn scenario_registry_rejects_unknown_platform_and_mutable_executables() -> Result<()> {
    let registry = ScenarioRegistry {
        schema_version: SCENARIO_REGISTRY.into(),
        platform: Platform::X86_64Linux,
        scenarios: BTreeMap::from([(
            "gate".into(),
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-scenario/bin/run".into(),
        )]),
        case_scenarios: BTreeMap::new(),
        fixture_inputs: BTreeMap::new(),
    };
    let mut request = package_request()?;
    request.policy_id = "gate".into();
    assert!(select(&registry, &request).is_ok());
    request.platform = Platform::Aarch64Linux;
    assert!(select(&registry, &request).is_err());
    request.platform = Platform::X86_64Linux;
    request.policy_id = "request-chosen-command".into();
    assert!(select(&registry, &request).is_err());
    request.policy_id = "gate".into();
    let mutable = ScenarioRegistry {
        scenarios: BTreeMap::from([("gate".into(), "/tmp/scenario".into())]),
        ..registry
    };
    assert!(select(&mutable, &request).is_err());
    Ok(())
}

#[test]
fn scenario_registry_prefers_an_exact_case_override() -> Result<()> {
    let request = package_request()?;
    let case_id = request.qualification_case.id.clone();
    let generic = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-generic/bin/run";
    let recovery = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-recovery/bin/run";
    let registry = ScenarioRegistry {
        schema_version: SCENARIO_REGISTRY.into(),
        platform: Platform::X86_64Linux,
        scenarios: BTreeMap::from([("package-function".into(), generic.into())]),
        case_scenarios: BTreeMap::from([(case_id, recovery.into())]),
        fixture_inputs: BTreeMap::new(),
    };

    assert_eq!(select(&registry, &request)?, recovery);

    let fallback = ScenarioRegistry {
        case_scenarios: BTreeMap::new(),
        ..registry.clone()
    };
    assert_eq!(select(&fallback, &request)?, generic);

    // Any other schema string fails closed, including a bumped version.
    let unknown = ScenarioRegistry {
        schema_version: "aos.release.qualification-scenarios/v2".into(),
        ..registry
    };
    assert!(select(&unknown, &request).is_err());
    Ok(())
}

#[test]
fn image_resume_selects_the_largest_subject_object() -> Result<()> {
    let mut request = package_request()?;
    let case = &mut request.qualification_case;
    case.checks = vec!["anonymous-download-and-resume".into()];
    request.subjects = vec![
        "image/aos/x86_64-linux/metadata".into(),
        "image/aos/x86_64-linux/raw".into(),
    ];
    case.subjects.clone_from(&request.subjects);
    request.objects = vec![
        aos_release_format::evidence::QualificationObject {
            artifact_id: "control/release-manifest-envelope".into(),
            url: "https://aos.staging.andyl.org/andyl/experimental/release-manifest.json".into(),
            size_bytes: 4096,
            sha256: Sha256Digest::of_bytes(b"manifest"),
        },
        aos_release_format::evidence::QualificationObject {
            artifact_id: "image/aos/x86_64-linux/metadata".into(),
            url:
                "https://aos.staging.andyl.org/andyl/experimental/images/aos/x86_64-linux/metadata"
                    .into(),
            size_bytes: 8192,
            sha256: Sha256Digest::of_bytes(b"metadata"),
        },
        aos_release_format::evidence::QualificationObject {
            artifact_id: "image/aos/x86_64-linux/raw".into(),
            url: "https://aos.staging.andyl.org/andyl/experimental/images/aos/x86_64-linux/raw"
                .into(),
            size_bytes: 32768,
            sha256: Sha256Digest::of_bytes(b"raw"),
        },
    ];

    assert_eq!(
        resumed_artifact(&request)?,
        Some("image/aos/x86_64-linux/raw".into())
    );

    request.objects[2].size_bytes = 1;
    assert_eq!(
        resumed_artifact(&request)?,
        Some("image/aos/x86_64-linux/metadata".into())
    );
    Ok(())
}

#[test]
fn scenario_report_is_bound_to_the_exact_request_and_executor() -> Result<()> {
    let request = package_request()?;
    request.validate()?;
    let report = package_report();
    let report_bytes = canonical::to_vec(&report)?;
    let fields: ScenarioReport = serde_json::from_value(report.clone())?;
    let registry_bytes = br#"{"schema_version":"aos.release.qualification-scenarios/v1"}"#;

    let response = build_response(
        &request,
        registry_bytes,
        &report_bytes,
        report,
        fields,
        "linux-x86-v1",
    )?;
    let observation = response
        .evidence
        .qualification
        .as_ref()
        .context("test response lacks its observation")?;

    assert_eq!(response.request_digest, request.digest()?);
    assert_eq!(
        observation.executor_digest,
        Sha256Digest::of_bytes(registry_bytes)
    );
    assert_eq!(
        response.evidence.report_digest,
        Sha256Digest::of_bytes(&report_bytes)
    );
    assert_eq!(response.evidence.authority_id, "linux-x86-v1");
    assert_eq!(
        response.evidence.nonce.as_deref(),
        Some(request.nonce.as_str())
    );
    Ok(())
}

#[test]
fn update_request_requires_the_verified_predecessor_graph() -> Result<()> {
    let mut request = package_request()?;
    request.qualification_case.predecessor = Some(
        aos_release_format::release_tests::QualificationPredecessor {
            registry: "andyl/experimental".into(),
            release_id: "qualification-snapshot-2026.9.0".into(),
            manifest_digest: Sha256Digest::of_bytes(b"predecessor-manifest"),
        },
    );
    assert!(request.validate().is_err());

    request.retained_predecessor =
        Some(aos_release_format::evidence::QualificationRetainedBundle {
            bundle_path: "/srv/aos/predecessor".into(),
            objects: vec![
                aos_release_format::evidence::QualificationRetainedObject {
                    artifact_id: "control/release-manifest-envelope".into(),
                    source_path: "/srv/aos/predecessor/release-manifest.json".into(),
                    size_bytes: 40,
                    sha256: Sha256Digest::of_bytes(b"manifest-envelope"),
                },
                aos_release_format::evidence::QualificationRetainedObject {
                    artifact_id: "package/example/x86_64-linux".into(),
                    source_path: "/srv/aos/predecessor/example.nar.zst".into(),
                    size_bytes: 42,
                    sha256: Sha256Digest::of_bytes(b"predecessor-nar"),
                },
            ],
            trusted_keys: vec![aos_release_format::evidence::QualificationTrustedKey {
                key_id: "release-2026".into(),
                public_key_hex: "11".repeat(32),
            }],
        });
    assert!(request.validate().is_ok());

    request
        .retained_predecessor
        .as_mut()
        .context("fixture lacks a retained predecessor")?
        .objects[1]
        .source_path = "relative/example.nar.zst".into();
    assert!(request.validate().is_err());
    Ok(())
}

#[test]
fn scenario_report_rejects_check_time_and_environment_drift() -> Result<()> {
    let case = package_case();
    let report = package_report();
    let mut fields: ScenarioReport = serde_json::from_value(report.clone())?;
    fields.checks.remove("functional-behavior");
    let request = package_request()?;
    assert!(validate_report_fields(&request, &case, &fields).is_err());

    let mut report = package_report();
    report["finished_at"] = serde_json::json!("2026-09-06T17:59:00Z");
    let fields: ScenarioReport = serde_json::from_value(report)?;
    assert!(validate_report_fields(&request, &case, &fields).is_err());

    let mut report = package_report();
    report
        .as_object_mut()
        .context("test report is not an object")?
        .remove("environment");
    let fields: ScenarioReport = serde_json::from_value(report)?;
    assert!(validate_report_fields(&request, &case, &fields).is_err());

    let mut report = package_report();
    report["manifest_digest"] = serde_json::json!(Sha256Digest::of_bytes(b"other"));
    let fields: ScenarioReport = serde_json::from_value(report)?;
    assert!(validate_report_fields(&request, &case, &fields).is_err());
    Ok(())
}

#[test]
fn matrix_report_reserves_the_aggregate_check_for_the_coordinator() -> Result<()> {
    let case = matrix_case()?;
    let request = matrix_request()?;

    let report = matrix_report()?;
    let fields: ScenarioReport = serde_json::from_value(report.clone())?;
    validate_report_fields(&request, &case, &fields)?;

    let mut claimed = report;
    claimed["checks"] = serde_json::to_value(BTreeMap::from([(
        case.checks[0].clone(),
        CheckResult {
            passed: true,
            detail: "producer supplied an aggregate status".into(),
        },
    )]))?;
    let fields: ScenarioReport = serde_json::from_value(claimed)?;
    assert!(validate_report_fields(&request, &case, &fields).is_err());
    Ok(())
}

#[test]
fn failed_matrix_response_is_retained_but_cannot_claim_success() -> Result<()> {
    let request = matrix_request()?;
    let report = matrix_report()?;
    let report_bytes = canonical::to_vec(&report)?;
    let fields: ScenarioReport = serde_json::from_value(report.clone())?;
    let mut response = build_response(
        &request,
        MATRIX_REGISTRY_BYTES,
        &report_bytes,
        report,
        fields,
        "linux-x86-v1",
    )?;

    assert_eq!(response.evidence.result, Outcome::Failed);

    let changed_registry =
        br#"{"schema_version":"aos.release.qualification-scenarios/v1","scenarios":{}}"#;
    assert_ne!(
        Sha256Digest::of_bytes(MATRIX_REGISTRY_BYTES),
        Sha256Digest::of_bytes(changed_registry),
    );
    assert!(
        qualification_run::verify_executor_response(&request, "linux-x86-v1", &response,).is_ok()
    );
    let changed_report = matrix_report()?;
    let changed_report_bytes = canonical::to_vec(&changed_report)?;
    let changed_fields: ScenarioReport = serde_json::from_value(changed_report.clone())?;
    assert!(
        build_response(
            &request,
            changed_registry,
            &changed_report_bytes,
            changed_report,
            changed_fields,
            "linux-x86-v1",
        )
        .is_err()
    );

    response.evidence.result = Outcome::Passed;
    assert!(
        qualification_run::verify_executor_response(&request, "linux-x86-v1", &response,).is_err()
    );
    Ok(())
}

#[test]
fn failed_nonmatrix_blocking_response_remains_rejected() -> Result<()> {
    let request = package_request()?;
    let mut report = package_report();
    report["checks"]["functional-behavior"]["passed"] = serde_json::Value::Bool(false);
    let report_bytes = canonical::to_vec(&report)?;
    let fields: ScenarioReport = serde_json::from_value(report.clone())?;
    let registry_bytes = br#"{"schema_version":"aos.release.qualification-scenarios/v1"}"#;

    assert!(
        build_response(
            &request,
            registry_bytes,
            &report_bytes,
            report,
            fields,
            "linux-x86-v1",
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn scenario_report_rejects_inapplicable_matrix_and_unknown_fields() -> Result<()> {
    let case = package_case();
    let request = package_request()?;

    let mut report = matrix_report()?;
    report["case_digest"] = serde_json::to_value(case.digest()?)?;
    report["checks"] = package_report()["checks"].clone();
    let fields: ScenarioReport = serde_json::from_value(report)?;
    assert!(validate_report_fields(&request, &case, &fields).is_err());

    let mut report = package_report();
    report["passed"] = serde_json::Value::Bool(true);
    assert!(serde_json::from_value::<ScenarioReport>(report).is_err());
    Ok(())
}
