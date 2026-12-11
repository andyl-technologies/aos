//! Fail-closed validation of native adapter qualification matrices and observations.
//!
//! Checks authored matrix specifications, cohort custody, cell partitions,
//! production execution environments, per-cell postcondition probes, and
//! aggregate case denominators.

mod adapters;
mod capabilities;
mod targets;

use std::collections::BTreeSet;

use anyhow::{Result, bail};

use crate::digest::Sha256Digest;
use crate::validation::{require_exact_key_set, require_schema};

use super::native_matrix::{
    NATIVE_ADAPTER_MATRIX_CHECK, NATIVE_ADAPTER_MATRIX_OBSERVATION_V1,
    NATIVE_ADAPTER_MATRIX_REQUIREMENT, NativeAdapterCellSpec, NativeAdapterDispositionPolicy,
    NativeAdapterMatrixObservation, NativeAdapterMatrixSpec,
};
use super::{CheckResult, QualificationObservation, ReleaseTest};

pub use capabilities::validate_native_adapter_matrix_spec;
pub use targets::validate_native_operation_qualification_spec;

use targets::{
    native_operation_spec_for_case, validate_native_adapter_matrix_environment,
    validate_native_cohort_cells,
};

/// Validates exact per-cell results and derives whether the complete matrix passed.
///
/// The release case carries the exact evaluated specification. The observation
/// binds its digest and retains one result for every applicable cell in the same
/// order. No aggregate status is trusted.
///
/// # Errors
///
/// Returns an error when the case is not the native adapter matrix case, the
/// case specification is absent or malformed, the frozen predecessor is
/// absent, the typed environment differs from the case or executor, a cell is
/// missing, duplicated, reordered, or changed, or postconditions are not exact
/// and documented. Every passing postcondition must retain a distinct,
/// subject-bound production probe with a valid canonical observation digest.
pub fn validate_native_adapter_matrix_observation(
    case: &ReleaseTest,
    environment_digest: Sha256Digest,
    executor_digest: Sha256Digest,
    observation: &NativeAdapterMatrixObservation,
) -> Result<bool> {
    let qualification = native_operation_spec_for_case(case)?;
    validate_native_operation_qualification_spec(qualification)?;
    if case.predecessor.is_none() {
        bail!("native adapter matrix case lacks its frozen predecessor");
    }
    require_schema(
        &observation.schema_version,
        NATIVE_ADAPTER_MATRIX_OBSERVATION_V1,
        "native adapter matrix observation",
    )?;

    let actual_environment_digest =
        Sha256Digest::of_bytes(crate::canonical::to_vec(&observation.environment)?);
    if actual_environment_digest != environment_digest {
        bail!("native adapter matrix environment differs from its observation identity");
    }
    validate_native_adapter_matrix_environment(case, executor_digest, observation)?;
    if observation.cohorts.len() != qualification.cohorts.len() {
        bail!("native cohort evidence differs from its authored population");
    }

    let mut passed = true;
    for (authored, observed) in qualification.cohorts.iter().zip(&observation.cohorts) {
        if observed.id != authored.id
            || observed.matrix_spec != authored.matrix_spec
            || observed.selected_evaluation != authored.selected_evaluation
            || observed.adoption_evaluation != authored.adoption_evaluation
            || observed.spec_digest
                != Sha256Digest::of_bytes(crate::canonical::to_vec(&authored.matrix_spec)?)
        {
            bail!("native cohort evidence differs from its exact authored context");
        }
        passed &= validate_native_cohort_cells(
            case,
            environment_digest,
            &authored.matrix_spec,
            &observed.cells,
            observation.environment.status,
        )?;
    }
    Ok(passed)
}

/// Returns the required scenario disposition for one immutable matrix cell.
#[must_use]
pub fn native_adapter_expected_disposition(cell: &NativeAdapterCellSpec) -> Option<&str> {
    match &cell.disposition {
        NativeAdapterDispositionPolicy::Exact { value } => Some(value),
        NativeAdapterDispositionPolicy::CancellationRoute { .. } => None,
    }
}

/// Constructs the deterministic aggregate check derived from exact matrix cells.
///
/// # Errors
///
/// Returns an error if the cell or postcondition count cannot be represented.
pub fn native_adapter_matrix_check(
    observation: &NativeAdapterMatrixObservation,
    passed: bool,
) -> Result<CheckResult> {
    let passed_cells = observation
        .cohorts
        .iter()
        .flat_map(|cohort| &cohort.cells)
        .filter(|cell| cell.postconditions.values().all(|result| result.passed))
        .count();
    let postcondition_count = observation
        .cohorts
        .iter()
        .flat_map(|cohort| &cohort.cells)
        .try_fold(0_usize, |count, cell| {
            count.checked_add(cell.postconditions.len())
        })
        .ok_or_else(|| anyhow::anyhow!("native adapter matrix postcondition count overflows"))?;
    Ok(CheckResult {
        passed,
        detail: format!(
            "derived {passed_cells}/{} native adapter cells and {postcondition_count} exact postconditions",
            observation
                .cohorts
                .iter()
                .map(|cohort| cohort.cells.len())
                .sum::<usize>()
        ),
    })
}

/// Validates the complete matrix-specific portion of one case observation.
///
/// Returns the derived matrix result, or `None` for a non-matrix case. Matrix
/// checks and operation denominators are recomputed from the exact cell results.
///
/// # Errors
///
/// Returns an error for inapplicable matrix evidence or when any specification,
/// environment, cell, aggregate check, or operation denominator is inconsistent.
pub fn validate_matrix_for_case(
    case: &ReleaseTest,
    observation: &QualificationObservation,
) -> Result<Option<bool>> {
    if case.requirement_id != NATIVE_ADAPTER_MATRIX_REQUIREMENT {
        if observation.native_adapter_matrix.is_some() {
            bail!("native adapter matrix evidence is inapplicable to this qualification case");
        }
        return Ok(None);
    }

    let matrix = observation.native_adapter_matrix.as_ref().ok_or_else(|| {
        anyhow::anyhow!("native adapter matrix case lacks exact per-cell evidence")
    })?;
    let passed = validate_native_adapter_matrix_observation(
        case,
        observation.environment_digest,
        observation.executor_digest,
        matrix,
    )?;
    let matrix_check = case
        .checks
        .iter()
        .find(|name| name.as_str() == NATIVE_ADAPTER_MATRIX_CHECK)
        .ok_or_else(|| anyhow::anyhow!("native adapter matrix case lacks its policy check"))?;
    let check = observation
        .checks
        .get(matrix_check)
        .ok_or_else(|| anyhow::anyhow!("native adapter matrix case lacks its derived check"))?;
    let expected_check = native_adapter_matrix_check(matrix, passed)?;
    if check != &expected_check {
        bail!("native adapter matrix aggregate check differs from its derived result");
    }

    let cell_count = u64::try_from(
        matrix
            .cohorts
            .iter()
            .map(|cohort| cohort.cells.len())
            .sum::<usize>(),
    )?;
    let postcondition_count = matrix
        .cohorts
        .iter()
        .flat_map(|cohort| &cohort.cells)
        .try_fold(0_u64, |count, cell| {
            Ok::<_, std::num::TryFromIntError>(count + u64::try_from(cell.postconditions.len())?)
        })?;
    let mut expected_operation_names = case
        .measurements
        .keys()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    expected_operation_names.insert("matrix_cells_reported");
    expected_operation_names.insert("matrix_postconditions_reported");
    if require_exact_key_set(
        expected_operation_names,
        observation.operations.keys().map(String::as_str),
        "native adapter matrix execution denominators differ from its cell results",
    )
    .is_err()
        || observation.operations.get("matrix_cells_reported") != Some(&cell_count)
        || observation.operations.get("matrix_postconditions_reported")
            != Some(&postcondition_count)
    {
        bail!("native adapter matrix execution denominators differ from its cell results");
    }

    Ok(Some(passed))
}

/// Returns the ordered production-applicable cells from a validated matrix spec.
pub fn native_adapter_applicable_cells(
    spec: &NativeAdapterMatrixSpec,
) -> Vec<&NativeAdapterCellSpec> {
    let applicable = spec
        .applicability
        .applicable_cell_ids
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();

    spec.cells
        .iter()
        .filter(|cell| applicable.contains(cell.id.as_str()))
        .collect()
}

pub(super) fn immutable_source_locator(path: &str) -> bool {
    path.len() <= 4096
        && path.starts_with("/nix/store/")
        && !path.contains('\0')
        && !path
            .split('/')
            .any(|component| matches!(component, "." | ".."))
        && path.len() > "/nix/store/".len()
}

pub(super) fn native_identity_part(value: &str) -> bool {
    !value.is_empty() && value.len() <= 4096 && !value.contains('\0')
}

pub(super) fn matrix_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".-".contains(&byte))
}

pub(super) fn matrix_component_version(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'+' | b'_' | b'-'))
}
