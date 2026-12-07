//! Fail-closed validation of native adapter qualification matrices and observations.
//!
//! Checks authored matrix specifications, cohort custody, cell partitions,
//! production execution environments, per-cell postcondition probes, and
//! aggregate case denominators.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};
use aos_module_format::graph::Lifetime;

use crate::digest::Sha256Digest;
use crate::platform::Platform;
use crate::validation::{
    require_exact_key_set, require_lowercase_hex_bytes, require_schema,
    require_strictly_sorted_unique, require_unique_by,
};

use super::native_matrix::{
    NATIVE_ADAPTER_CELL_COHORT_SUBJECT_V1, NATIVE_ADAPTER_MATRIX_APPLICABILITY,
    NATIVE_ADAPTER_MATRIX_CHECK, NATIVE_ADAPTER_MATRIX_ENVIRONMENT_V1,
    NATIVE_ADAPTER_MATRIX_MAX_ADAPTERS, NATIVE_ADAPTER_MATRIX_MAX_CELLS,
    NATIVE_ADAPTER_MATRIX_MAX_SCENARIOS, NATIVE_ADAPTER_MATRIX_OBSERVATION_V1,
    NATIVE_ADAPTER_MATRIX_REQUIREMENT, NATIVE_ADAPTER_MATRIX_SCHEMA, NATIVE_ADAPTER_MATRIX_SPEC,
    NATIVE_ADAPTER_MAX_PROBE_BYTES, NATIVE_ADAPTER_MAX_PROBE_FACTS,
    NATIVE_ADAPTER_POSTCONDITION_PROBE_V1, NATIVE_ADAPTER_SURFACE, NativeAdapterCellCohortSubject,
    NativeAdapterCellObservation, NativeAdapterCellSpec, NativeAdapterDispositionPolicy,
    NativeAdapterMatrixEnvironmentStatus, NativeAdapterMatrixObservation, NativeAdapterMatrixSpec,
    NativeAdapterPostconditionProbe, NativeAdapterSurfaceAdapter, NativeEvaluationRole,
    NativeOperationEffect, NativeOperationHandler, NativeOperationIdentity,
    NativeOperationQualificationSpec, NativeSelectedEvaluation,
};
use super::{CheckResult, QualificationObservation, ReleaseTest};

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

fn validate_native_cohort_cells(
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

fn native_operation_spec_for_case(case: &ReleaseTest) -> Result<&NativeOperationQualificationSpec> {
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

fn validate_native_adapter_matrix_environment(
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

fn valid_evaluation_selection(evaluation: &NativeSelectedEvaluation) -> bool {
    immutable_source_locator(&evaluation.locator)
        && evaluation.scenario_sources.len() <= 4096
        && require_unique_by(&evaluation.scenario_sources, String::as_str, "scenario sources")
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

/// Validates independently authored cohort custody and required semantic coverage.
///
/// # Errors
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

fn immutable_source_locator(path: &str) -> bool {
    path.len() <= 4096
        && path.starts_with("/nix/store/")
        && !path.contains('\0')
        && !path
            .split('/')
            .any(|component| matches!(component, "." | ".."))
        && path.len() > "/nix/store/".len()
}

fn valid_required_operations(operations: &[NativeOperationIdentity]) -> bool {
    !operations.is_empty()
        && operations.len() <= NATIVE_ADAPTER_MATRIX_MAX_ADAPTERS
        && require_strictly_sorted_unique(
            operations,
            |operation| (operation.ability.as_str(), operation.name.as_str()),
            "required operations",
        )
        .is_ok()
        && operations.iter().all(|operation| {
            [&operation.ability, &operation.name].iter().all(|value| {
                value.len() <= 96
                    && value
                        .as_bytes()
                        .first()
                        .is_some_and(u8::is_ascii_alphabetic)
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            })
        })
}

/// Validates native operation subjects, exact scenario cells, and applicability.
///
/// # Errors
/// Returns an error for malformed declarations, inconsistent selected handlers,
/// forged effect identities, cell drift, or an incomplete applicability partition.
pub fn validate_native_adapter_matrix_spec(spec: &NativeAdapterMatrixSpec) -> Result<()> {
    require_schema(
        &spec.schema,
        NATIVE_ADAPTER_MATRIX_SPEC,
        "native adapter matrix specification",
    )?;

    if !valid_required_operations(&spec.required_operations) {
        bail!("native matrix required operations are empty, malformed, or unordered");
    }

    let surface = &spec.surface;
    if surface.schema != NATIVE_ADAPTER_SURFACE
        || surface.matrix_schema != NATIVE_ADAPTER_MATRIX_SCHEMA
        || surface.adapters.is_empty()
        || surface.adapters.len() > NATIVE_ADAPTER_MATRIX_MAX_ADAPTERS
        || surface.scenarios.is_empty()
        || surface.scenarios.len() > NATIVE_ADAPTER_MATRIX_MAX_SCENARIOS
        || require_strictly_sorted_unique(
            &surface.adapters,
            |adapter| adapter.adapter.as_str(),
            "adapters",
        )
        .is_err()
        || surface.families.is_empty()
        || require_unique_by(&surface.families, String::as_str, "families").is_err()
        || surface.families.iter().any(|family| !matrix_token(family))
        || surface.invalidation_dimensions.is_empty()
        || require_unique_by(
            &surface.invalidation_dimensions,
            String::as_str,
            "invalidation dimensions",
        )
        .is_err()
        || surface
            .invalidation_dimensions
            .iter()
            .any(|dimension| !matrix_token(dimension))
        || require_unique_by(
            &surface.scenarios,
            |scenario| (scenario.family.as_str(), scenario.id.as_str()),
            "scenarios",
        )
        .is_err()
    {
        bail!("native adapter matrix surface has inconsistent schemas or ordering");
    }

    for adapter in &surface.adapters {
        if !valid_native_adapter(adapter)
            || adapter
                .conformance_families
                .iter()
                .any(|family| !surface.families.contains(family))
        {
            bail!("native adapter matrix surface contains an invalid adapter");
        }
    }
    for scenario in &surface.scenarios {
        if !matrix_token(&scenario.id)
            || !matrix_token(&scenario.boundary)
            || !matrix_token(&scenario.failure)
            || !matrix_token(&scenario.family)
            || !surface.families.contains(&scenario.family)
            || !matrix_token(&scenario.predecessor)
            || !matrix_token(&scenario.candidate)
            || scenario.postconditions.is_empty()
            || require_unique_by(
                &scenario.postconditions,
                |postcondition| postcondition.name.as_str(),
                "postconditions",
            )
            .is_err()
            || scenario.postconditions.iter().any(|postcondition| {
                !matrix_token(&postcondition.name) || !matrix_token(&postcondition.evidence_kind)
            })
            || require_strictly_sorted_unique(
                &scenario.applicability.required_actions,
                |action| *action,
                "required actions",
            )
            .is_err()
            || require_strictly_sorted_unique(
                &scenario.applicability.required_resource_lifetimes,
                |lifetime| *lifetime,
                "required resource lifetimes",
            )
            .is_err()
            || match &scenario.disposition {
                NativeAdapterDispositionPolicy::Exact { value } => !matrix_token(value),
                NativeAdapterDispositionPolicy::CancellationRoute {
                    supported,
                    unsupported,
                } => {
                    !matrix_token(supported)
                        || !matrix_token(unsupported)
                        || supported == unsupported
                }
            }
        {
            bail!("native adapter matrix surface contains an invalid scenario");
        }
    }

    if spec.cells.is_empty()
        || spec.cells.len() > NATIVE_ADAPTER_MATRIX_MAX_CELLS
        || require_strictly_sorted_unique(&spec.cells, |cell| cell.id.as_str(), "cells").is_err()
    {
        bail!("native adapter matrix cells are empty, oversized, or unordered");
    }
    for cell in &spec.cells {
        let adapter = surface
            .adapters
            .iter()
            .find(|adapter| adapter.adapter == cell.adapter)
            .ok_or_else(|| anyhow::anyhow!("native adapter cell references an absent adapter"))?;
        if !adapter.actions.contains(&cell.action) {
            bail!("native operation cell references an absent handler action");
        }
        let scenario = surface
            .scenarios
            .iter()
            .find(|scenario| {
                scenario.id == cell.scenario.id && scenario.family == cell.scenario.family
            })
            .ok_or_else(|| anyhow::anyhow!("native adapter cell references an absent scenario"))?;
        let expected_id = format!(
            "{}/{}/{}/{}/{}/{}",
            adapter.adapter,
            adapter.operation.ability,
            adapter.operation.name,
            cell.action.as_str(),
            scenario.family,
            scenario.id
        );
        let expected_postconditions = scenario
            .postconditions
            .iter()
            .map(|postcondition| postcondition.name.clone())
            .collect::<Vec<_>>();
        let expected_postcondition_kinds = scenario
            .postconditions
            .iter()
            .map(|postcondition| {
                (
                    postcondition.name.clone(),
                    postcondition.evidence_kind.clone(),
                )
            })
            .collect::<BTreeMap<_, _>>();
        if cell.id != expected_id
            || cell.matrix_schema != surface.matrix_schema
            || cell.operation.ability != adapter.operation.ability
            || cell.operation.name != adapter.operation.name
            || cell.scope != adapter.scope
            || cell.boundary != scenario.boundary
            || cell.failure != scenario.failure
            || cell.predecessor != scenario.predecessor
            || cell.candidate != scenario.candidate
            || cell.disposition != scenario.disposition
            || cell.applicability != scenario.applicability
            || cell.postconditions != expected_postconditions
            || cell.postcondition_kinds != expected_postcondition_kinds
            || cell.invalidated_by != surface.invalidation_dimensions
        {
            bail!("native adapter cell differs from its referenced declarations");
        }
    }

    let applicability = &spec.applicability;
    let applicable_ids = applicability
        .applicable_cell_ids
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let inapplicable_ids = applicability
        .inapplicable_cells
        .iter()
        .map(|entry| entry.cell_id.as_str())
        .collect::<BTreeSet<_>>();
    let cell_ids = spec
        .cells
        .iter()
        .map(|cell| cell.id.as_str())
        .collect::<BTreeSet<_>>();
    let partition = applicable_ids
        .union(&inapplicable_ids)
        .copied()
        .collect::<BTreeSet<_>>();
    if applicability.schema != NATIVE_ADAPTER_MATRIX_APPLICABILITY
        || applicability.applicable_cell_ids.is_empty()
        || require_strictly_sorted_unique(
            &applicability.applicable_cell_ids,
            String::as_str,
            "applicable cell ids",
        )
        .is_err()
        || applicability.applicable_cell_ids.len() != applicable_ids.len()
        || applicability.inapplicable_cells.len() != inapplicable_ids.len()
        || require_strictly_sorted_unique(
            &applicability.inapplicable_cells,
            |entry| entry.cell_id.as_str(),
            "inapplicable cells",
        )
        .is_err()
        || applicability.inapplicable_cells.iter().any(|entry| {
            !matches!(
                entry.reason.as_str(),
                "required-resource-lifetime-unavailable"
                    | "missing-authenticated-state-format"
                    | "unsupported-scenario-action"
            )
        })
        || !applicable_ids.is_disjoint(&inapplicable_ids)
        || partition != cell_ids
    {
        bail!("native adapter applicability is not an exact cell partition");
    }

    for cell in &spec.cells {
        let action_supported = cell.applicability.required_actions.is_empty()
            || cell.applicability.required_actions.contains(&cell.action);
        let exclusion = applicability
            .inapplicable_cells
            .iter()
            .find(|entry| entry.cell_id == cell.id);
        if (!action_supported
            && exclusion.map(|entry| entry.reason.as_str()) != Some("unsupported-scenario-action"))
            || (action_supported
                && exclusion.is_some_and(|entry| entry.reason == "unsupported-scenario-action"))
        {
            bail!("native scenario action applicability contradicts its authored action predicate");
        }
    }

    Ok(())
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

fn valid_native_adapter(adapter: &NativeAdapterSurfaceAdapter) -> bool {
    let NativeOperationHandler::Process {
        artifact,
        executable,
    } = &adapter.handler;
    let expected_lifetimes = adapter
        .effects
        .iter()
        .map(|effect| effect.lifetime)
        .collect::<BTreeSet<_>>();
    let declared_lifetimes = adapter
        .state_contract
        .resource_lifetimes
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();

    matrix_token(&adapter.adapter)
        && native_identity_part(&adapter.operation.ability)
        && native_identity_part(&adapter.operation.name)
        && !adapter.conformance_families.is_empty()
        && require_unique_by(&adapter.conformance_families, String::as_str, "families").is_ok()
        && adapter.scope.iter().all(|part| native_identity_part(part))
        && artifact.starts_with("/nix/store/")
        && artifact.len() <= 4096
        && !artifact.contains(['\n', '\0'])
        && executable.starts_with(&format!("{artifact}/"))
        && executable.len() <= 4096
        && !executable.split('/').any(|part| matches!(part, "." | ".."))
        && !adapter.effects.is_empty()
        && require_strictly_sorted_unique(&adapter.effects, |effect| effect.id.as_str(), "effects")
            .is_ok()
        && adapter
            .effects
            .iter()
            .all(|effect| valid_native_effect(adapter, effect))
        && !adapter.actions.is_empty()
        && require_strictly_sorted_unique(&adapter.actions, |action| *action, "actions").is_ok()
        && adapter
            .state_contract
            .resource_lifetimes
            .windows(2)
            .all(|pair| native_lifetime_name(pair[0]) < native_lifetime_name(pair[1]))
        && expected_lifetimes == declared_lifetimes
}

fn valid_native_effect(
    adapter: &NativeAdapterSurfaceAdapter,
    effect: &NativeOperationEffect,
) -> bool {
    let expected_length = adapter.scope.len() + 4;
    if effect.identity.len() != expected_length
        || effect.identity[..adapter.scope.len()] != adapter.scope
        || effect.identity[expected_length - 3] != adapter.operation.ability
        || effect.identity[expected_length - 2] != adapter.operation.name
        || effect
            .identity
            .iter()
            .any(|part| !native_identity_part(part))
        || require_lowercase_hex_bytes(&effect.id, 32, "effect id").is_err()
        || require_lowercase_hex_bytes(&effect.revision, 32, "effect revision").is_err()
        || effect
            .dependencies
            .iter()
            .any(|id| require_lowercase_hex_bytes(id, 32, "effect dependency").is_err())
        || require_strictly_sorted_unique(&effect.dependencies, String::as_str, "dependencies")
            .is_err()
    {
        return false;
    }

    let Ok(identity_bytes) = crate::canonical::to_vec(&effect.identity) else {
        return false;
    };
    Sha256Digest::of_bytes(identity_bytes).to_string() == format!("sha256:{}", effect.id)
}

fn native_lifetime_name(lifetime: Lifetime) -> &'static str {
    match lifetime {
        Lifetime::Instance => "instance",
        Lifetime::Persistent => "persistent",
        Lifetime::Transaction => "transaction",
    }
}

fn native_identity_part(value: &str) -> bool {
    !value.is_empty() && value.len() <= 4096 && !value.contains('\0')
}

fn matrix_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".-".contains(&byte))
}

fn matrix_component_version(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'+' | b'_' | b'-'))
}
