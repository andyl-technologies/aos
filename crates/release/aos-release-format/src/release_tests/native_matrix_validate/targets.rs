//! Validation of cohort custody, target execution environments, and cell probes.
//!
//! Checks independently authored cohort specifications, production vs.
//! unqualified execution environments, per-cell cohort subject bindings, and
//! replay-free production postcondition probes.

use std::collections::BTreeSet;

use anyhow::{Result, bail};

use crate::digest::Sha256Digest;
use crate::platform::Platform;
use crate::validation::{require_exact_key_set, require_strictly_sorted_unique, require_unique_by};

use super::super::ReleaseTest;
use super::super::native_matrix::{
    NATIVE_ADAPTER_CELL_COHORT_SUBJECT_V1, NATIVE_ADAPTER_MATRIX_CHECK,
    NATIVE_ADAPTER_MATRIX_ENVIRONMENT_V1, NATIVE_ADAPTER_MATRIX_REQUIREMENT,
    NATIVE_ADAPTER_MAX_PROBE_BYTES, NATIVE_ADAPTER_MAX_PROBE_FACTS,
    NATIVE_ADAPTER_POSTCONDITION_PROBE_V1, NativeAdapterCellCohortSubject,
    NativeAdapterCellObservation, NativeAdapterCellSpec, NativeAdapterDispositionPolicy,
    NativeAdapterMatrixEnvironmentStatus, NativeAdapterMatrixObservation, NativeAdapterMatrixSpec,
    NativeAdapterPostconditionProbe, NativeEvaluationRole, NativeOperationQualificationSpec,
    NativeSelectedEvaluation,
};
use super::adapters::valid_required_operations;
use super::capabilities::validate_native_adapter_matrix_spec;
use super::{
    immutable_source_locator, matrix_component_version, matrix_token,
    native_adapter_applicable_cells,
};

/// Validates independently authored cohort custody and required semantic coverage.
///
/// # Errors
///
/// Returns an error for malformed source locators, duplicate cohorts, matrix
/// drift, or a semantic operation absent from all selected cohort policies.
pub fn validate_native_operation_qualification_spec(
    spec: &NativeOperationQualificationSpec,
) -> Result<()> {
    if spec.schema != "aos.qualification.native-operation-spec"
        || spec.cohorts.is_empty()
        || spec.cohorts.len() > 4096
        || require_strictly_sorted_unique(&spec.cohorts, |cohort| cohort.id.as_str(), "cohorts")
            .is_err()
        || !valid_required_operations(&spec.required_operations)
    {
        bail!("native operation qualification specification is malformed");
    }
    let mut selected = BTreeSet::new();
    for cohort in &spec.cohorts {
        validate_native_adapter_matrix_spec(&cohort.matrix_spec)?;
        if !matrix_token(&cohort.id)
            || !valid_evaluation_selection(&cohort.selected_evaluation)
            || !valid_evaluation_selection(&cohort.adoption_evaluation)
        {
            bail!("native cohort source custody is malformed");
        }
        selected.extend(
            cohort
                .matrix_spec
                .required_operations
                .iter()
                .map(|operation| (&operation.ability, &operation.name)),
        );
    }
    if spec
        .required_operations
        .iter()
        .any(|operation| !selected.contains(&(&operation.ability, &operation.name)))
    {
        bail!("required native semantic operation lacks an independently selected cohort");
    }
    Ok(())
}

pub(super) fn native_operation_spec_for_case(
    case: &ReleaseTest,
) -> Result<&NativeOperationQualificationSpec> {
    if case.requirement_id != NATIVE_ADAPTER_MATRIX_REQUIREMENT {
        bail!("native adapter matrix case has the wrong requirement identity");
    }
    if case
        .checks
        .iter()
        .filter(|check| check.as_str() == NATIVE_ADAPTER_MATRIX_CHECK)
        .count()
        != 1
    {
        bail!("native adapter matrix case lacks its stable acceptance check");
    }
    case.native_operation_spec
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("native adapter matrix case lacks its exact specification"))
}

pub(super) fn validate_native_adapter_matrix_environment(
    case: &ReleaseTest,
    executor_digest: Sha256Digest,
    observation: &NativeAdapterMatrixObservation,
) -> Result<()> {
    let environment = &observation.environment;
    let predecessor = case.predecessor.as_ref().ok_or_else(|| {
        anyhow::anyhow!("native adapter matrix case lacks its frozen predecessor")
    })?;
    if environment.schema_version != NATIVE_ADAPTER_MATRIX_ENVIRONMENT_V1
        || environment.platform != Platform::X86_64Linux
        || environment.scenario_registry_digest != executor_digest
        || environment.candidate_subjects_digest != case.subjects_digest
        || environment.predecessor_manifest_digest != predecessor.manifest_digest
    {
        bail!("native adapter matrix environment differs from its case identities");
    }

    let production_components = [
        environment.qemu.as_ref(),
        environment.firmware.as_ref(),
        environment.guest_kernel.as_ref(),
        environment.fault_injection_tool.as_ref(),
        environment.harness.as_ref(),
    ];
    match environment.status {
        NativeAdapterMatrixEnvironmentStatus::Unqualified => {
            if environment
                .unqualified_reason
                .as_ref()
                .is_none_or(|reason| reason.trim().is_empty())
                || environment.cohort.is_some()
                || production_components
                    .iter()
                    .any(|component| component.is_some())
            {
                bail!("unqualified native adapter matrix environment has production identities");
            }
        }
        NativeAdapterMatrixEnvironmentStatus::Production => {
            if environment.unqualified_reason.is_some()
                || environment
                    .cohort
                    .as_ref()
                    .is_none_or(|cohort| !matrix_token(cohort))
                || production_components.iter().any(|component| {
                    component.is_none_or(|component| {
                        !matrix_token(&component.name)
                            || !matrix_component_version(&component.version)
                    })
                })
            {
                bail!("production native adapter matrix environment is incomplete");
            }
        }
    }

    Ok(())
}

pub(super) fn validate_native_cohort_cells(
    case: &ReleaseTest,
    environment_digest: Sha256Digest,
    spec: &NativeAdapterMatrixSpec,
    cells: &[NativeAdapterCellObservation],
    status: NativeAdapterMatrixEnvironmentStatus,
) -> Result<bool> {
    let applicable_cells = native_adapter_applicable_cells(spec);
    if cells.len() != applicable_cells.len() {
        bail!("native adapter matrix result count differs from its specification");
    }

    let mut passed = true;
    let mut probe_digests = BTreeSet::new();
    for (spec, result) in applicable_cells.into_iter().zip(cells) {
        if result.id != spec.id {
            bail!("native adapter matrix cells are missing, extra, duplicated, or reordered");
        }
        let expected_cell_digest = Sha256Digest::of_bytes(crate::canonical::to_vec(spec)?);
        if result.cell_digest != expected_cell_digest {
            bail!("native adapter matrix cell differs from its committed specification");
        }
        if result.environment_digest != environment_digest {
            bail!("native adapter matrix cell differs from its execution environment");
        }
        if require_exact_key_set(
            spec.postconditions.iter().map(String::as_str),
            result.postconditions.keys().map(String::as_str),
            "native adapter matrix cell postconditions are not exact and documented",
        )
        .is_err()
            || result
                .postconditions
                .values()
                .any(|postcondition| postcondition.detail.trim().is_empty())
        {
            bail!("native adapter matrix cell postconditions are not exact and documented");
        }
        let passing_postconditions = result
            .postconditions
            .iter()
            .filter_map(|(name, result)| result.passed.then_some(name.as_str()))
            .collect::<BTreeSet<_>>();
        require_exact_key_set(
            passing_postconditions.iter().copied(),
            result.probes.keys().map(String::as_str),
            "native adapter matrix passing postconditions lack exact production probes",
        )?;
        let cohort_subject_digest = match &result.cohort_subject {
            Some(subject) if !passing_postconditions.is_empty() && subject.is_object() => {
                let subject_bytes = crate::canonical::to_vec(subject)?;
                if subject_bytes.len() > NATIVE_ADAPTER_MAX_PROBE_BYTES {
                    bail!("native adapter matrix cohort subject exceeds its size bound");
                }
                validate_native_adapter_cell_cohort_subject(spec, expected_cell_digest, subject)?;
                Some(Sha256Digest::of_bytes(subject_bytes))
            }
            None if passing_postconditions.is_empty() => None,
            _ => bail!("native adapter matrix cohort subject differs from cell success"),
        };
        if status == NativeAdapterMatrixEnvironmentStatus::Unqualified
            && !passing_postconditions.is_empty()
        {
            bail!("unqualified native adapter matrix cells cannot carry passing postconditions");
        }

        for (postcondition, probe) in &result.probes {
            let cohort_subject_digest = cohort_subject_digest.ok_or_else(|| {
                anyhow::anyhow!("native adapter matrix probe lacks its cohort subject")
            })?;
            validate_native_adapter_postcondition_probe(
                case,
                spec,
                postcondition,
                cohort_subject_digest,
                expected_cell_digest,
                probe,
            )?;
            if !probe_digests.insert(probe.observation_digest) {
                bail!(
                    "native adapter matrix replays a production probe across postconditions or cells"
                );
            }
        }
        passed &= passing_postconditions.len() == result.postconditions.len();
    }

    if passed && status == NativeAdapterMatrixEnvironmentStatus::Unqualified {
        bail!("an unqualified native adapter matrix environment cannot pass");
    }

    Ok(passed)
}

fn validate_native_adapter_postcondition_probe(
    case: &ReleaseTest,
    cell: &NativeAdapterCellSpec,
    postcondition: &str,
    cohort_subject_digest: Sha256Digest,
    cell_digest: Sha256Digest,
    probe: &NativeAdapterPostconditionProbe,
) -> Result<()> {
    let expected_kind = cell
        .postcondition_kinds
        .get(postcondition)
        .ok_or_else(|| anyhow::anyhow!("native adapter matrix postcondition has no probe class"))?;
    let valid_disposition = match &cell.disposition {
        NativeAdapterDispositionPolicy::Exact { value } => probe.disposition == *value,
        NativeAdapterDispositionPolicy::CancellationRoute {
            supported,
            unsupported,
        } => probe.disposition == *supported || probe.disposition == *unsupported,
    };
    if probe.schema_version != NATIVE_ADAPTER_POSTCONDITION_PROBE_V1
        || probe.kind != *expected_kind
        || probe.cell_id != cell.id
        || probe.cell_digest != cell_digest
        || !valid_disposition
        || probe.subject_digest != case.subjects_digest
        || probe.cohort_subject_digest != cohort_subject_digest
        || probe.observations.is_empty()
        || probe.observations.len() > NATIVE_ADAPTER_MAX_PROBE_FACTS
        || probe
            .observations
            .iter()
            .any(|(name, value)| !matrix_token(name) || value.is_null())
    {
        bail!("native adapter matrix postcondition probe is malformed or misbound");
    }

    let observation_bytes = crate::canonical::to_vec(&probe.observations)?;
    if observation_bytes.len() > NATIVE_ADAPTER_MAX_PROBE_BYTES
        || Sha256Digest::of_bytes(observation_bytes) != probe.observation_digest
    {
        bail!("native adapter matrix postcondition probe digest is invalid");
    }
    Ok(())
}

fn validate_native_adapter_cell_cohort_subject(
    cell: &NativeAdapterCellSpec,
    cell_digest: Sha256Digest,
    subject: &serde_json::Value,
) -> Result<()> {
    let binding: NativeAdapterCellCohortSubject = serde_json::from_value(subject.clone())?;
    if binding.schema != NATIVE_ADAPTER_CELL_COHORT_SUBJECT_V1
        || binding.cell_id != cell.id
        || binding.cell_digest != cell_digest
        || binding.boundary != cell.boundary
        || binding.failure != cell.failure
        || binding.candidate != cell.candidate
        || binding.predecessor != cell.predecessor
        || !binding.subject.is_object()
    {
        bail!("native adapter matrix cohort subject is bound to another cell");
    }
    Ok(())
}

fn valid_evaluation_selection(evaluation: &NativeSelectedEvaluation) -> bool {
    immutable_source_locator(&evaluation.locator)
        && evaluation.scenario_sources.len() <= 4096
        && require_unique_by(
            &evaluation.scenario_sources,
            String::as_str,
            "scenario sources",
        )
        .is_ok()
        && evaluation
            .scenario_sources
            .iter()
            .all(|path| immutable_source_locator(path))
        && match evaluation.role {
            NativeEvaluationRole::CandidateBaseline => evaluation.scenario_sources.is_empty(),
            NativeEvaluationRole::Scenario => !evaluation.scenario_sources.is_empty(),
        }
}
