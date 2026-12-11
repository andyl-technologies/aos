//! Validation of matrix cell declarations and applicability partitions.
//!
//! Ensures every cell in a [`NativeAdapterMatrixSpec`] agrees with its surface
//! adapter and scenario declarations and that the applicability partition
//! divides the cell universe disjointly and consistently with action predicates.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};

use crate::validation::{require_schema, require_strictly_sorted_unique};

use super::super::native_matrix::{
    NATIVE_ADAPTER_MATRIX_APPLICABILITY, NATIVE_ADAPTER_MATRIX_MAX_CELLS,
    NATIVE_ADAPTER_MATRIX_SPEC, NativeAdapterMatrixSpec,
};
use super::adapters::{valid_required_operations, validate_surface};

/// Validates native operation subjects, exact scenario cells, and applicability.
///
/// # Errors
///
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

    validate_surface(&spec.surface)?;
    validate_matrix_cells(spec)?;
    validate_applicability_partition(spec)?;

    Ok(())
}

fn validate_matrix_cells(spec: &NativeAdapterMatrixSpec) -> Result<()> {
    let surface = &spec.surface;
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
    Ok(())
}

fn validate_applicability_partition(spec: &NativeAdapterMatrixSpec) -> Result<()> {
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
