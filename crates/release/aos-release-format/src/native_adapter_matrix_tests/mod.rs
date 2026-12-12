//! Adversarial checks for exact native adapter matrix evidence.

use std::collections::BTreeMap;

use anyhow::{Context as _, Result};
use aos_module_format::graph::Lifetime;

use crate::digest::Sha256Digest;
use crate::evidence::Outcome;
use crate::qualification::{QualificationMethod, QualificationPhase};
use crate::release_tests::{
    CheckResult, NATIVE_ADAPTER_MATRIX_REQUIREMENT, NativeAdapterMatrixEnvironmentStatus,
    NativeAdapterMatrixObservation, QualificationObservation, QualificationPredecessor,
    ReleaseTest, native_adapter_matrix_check, validate_matrix_for_case,
    validate_native_adapter_matrix_observation, validate_native_adapter_matrix_spec,
};

use crate::verify::tests::{STABLE, observations, qualification_fixture};

fn digest(label: &str) -> Sha256Digest {
    Sha256Digest::of_bytes(label)
}

fn matrix_spec(case: &ReleaseTest) -> &crate::release_tests::NativeAdapterMatrixSpec {
    &case
        .native_operation_spec
        .as_ref()
        .expect("matrix fixture case carries its exact specification")
        .cohorts[0]
        .matrix_spec
}

fn matrix_spec_mut(case: &mut ReleaseTest) -> &mut crate::release_tests::NativeAdapterMatrixSpec {
    &mut case
        .native_operation_spec
        .as_mut()
        .expect("matrix fixture case carries its exact specification")
        .cohorts[0]
        .matrix_spec
}

fn fixture() -> Result<(ReleaseTest, Sha256Digest, NativeAdapterMatrixObservation)> {
    let case = ReleaseTest {
        schema_version: crate::release_tests::QUALIFICATION_CASE.into(),
        claim: None,
        measurements: BTreeMap::new(),
        minimum_observed_seconds: None,
        id: "ability-native-adapter-matrix/release".into(),
        requirement_id: NATIVE_ADAPTER_MATRIX_REQUIREMENT.into(),
        native_operation_spec: Some(crate::test_support::qualification::native_operation_spec()?),
        policy_digest: digest("policy"),
        plan_digest: digest("plan"),
        subjects_digest: digest("subjects"),
        phase: QualificationPhase::Staging,
        platform: None,
        package_role: None,
        target: None,
        subjects: vec!["candidate".into()],
        checks: vec![crate::release_tests::NATIVE_ADAPTER_MATRIX_CHECK.into()],
        method: QualificationMethod::Automated,
        predecessor: Some(QualificationPredecessor {
            registry: "main".into(),
            release_id: "prior".into(),
            manifest_digest: digest("predecessor"),
        }),
    };
    let synthetic = crate::test_support::qualification::synthetic_native_adapter_matrix(
        &case,
        digest("executor"),
        "fixture-cohort",
        "observed by the production fixture",
    )?;
    Ok((case, synthetic.environment_digest, synthetic.observation))
}

fn complete_observation(
    case: &ReleaseTest,
    environment_digest: Sha256Digest,
    matrix: NativeAdapterMatrixObservation,
) -> Result<QualificationObservation> {
    let passed = validate_native_adapter_matrix_observation(
        case,
        environment_digest,
        digest("executor"),
        &matrix,
    )?;
    let check = native_adapter_matrix_check(&matrix, passed)?;
    let mut checks = case
        .checks
        .iter()
        .map(|name| {
            (
                name.clone(),
                CheckResult {
                    passed: true,
                    detail: "fixture check".into(),
                },
            )
        })
        .collect::<BTreeMap<_, _>>();
    let matrix_check = case
        .checks
        .iter()
        .find(|name| name.as_str() == crate::release_tests::NATIVE_ADAPTER_MATRIX_CHECK)
        .context("matrix fixture case lacks its policy check")?;
    checks.insert(matrix_check.clone(), check);
    let postcondition_count = matrix.cohorts[0]
        .cells
        .iter()
        .map(|cell| u64::try_from(cell.postconditions.len()))
        .sum::<std::result::Result<u64, _>>()?;

    Ok(QualificationObservation {
        capabilities: None,
        environment: None,
        assessment: None,
        native_adapter_matrix: Some(matrix.clone()),
        case_digest: case.digest()?,
        executor_digest: digest("executor"),
        environment_digest,
        checks,
        observed_seconds: 1,
        operations: BTreeMap::from([
            (
                "matrix_cells_reported".into(),
                u64::try_from(matrix.cohorts[0].cells.len())?,
            ),
            ("matrix_postconditions_reported".into(), postcondition_count),
        ]),
        predecessor: case.predecessor.clone(),
    })
}

fn recommit(
    case: &mut ReleaseTest,
    observation: &mut NativeAdapterMatrixObservation,
) -> Result<Sha256Digest> {
    let authored = &case
        .native_operation_spec
        .as_ref()
        .context("matrix fixture case lacks its exact specification")?
        .cohorts[0];
    let spec = &authored.matrix_spec;
    observation.cohorts[0].matrix_spec = spec.clone();
    observation.cohorts[0].spec_digest = Sha256Digest::of_bytes(crate::canonical::to_vec(spec)?);
    for (spec, result) in spec.cells.iter().zip(&mut observation.cohorts[0].cells) {
        result.id.clone_from(&spec.id);
        result.cell_digest = Sha256Digest::of_bytes(crate::canonical::to_vec(spec)?);
    }
    let environment_digest = recommit_environment(observation)?;
    Ok(environment_digest)
}

fn recommit_environment(observation: &mut NativeAdapterMatrixObservation) -> Result<Sha256Digest> {
    let environment_digest =
        Sha256Digest::of_bytes(crate::canonical::to_vec(&observation.environment)?);
    for result in &mut observation.cohorts[0].cells {
        result.environment_digest = environment_digest;
    }
    Ok(environment_digest)
}

mod cells_and_probes;
mod environment_and_spec;
mod native_operations;
