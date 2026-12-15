//! Target selection, campaign resolution, and explicit override application for plans.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use aos_package_maintenance::discovery::DiscoverySnapshotV1;
use aos_package_maintenance::envelope::InventoryEnvelopeV1;
use aos_package_maintenance::identity::{CohortId, UnitId};
use aos_package_maintenance::presentation::CommandCompletion;
use aos_package_maintenance::workflow::DiscoveryDecision;

use crate::options::MaintainPlanArgs;

use super::{StepOutcome, invalid_plan_selection};

pub(super) struct PlanSelection {
    pub(super) cohort: Option<CohortId>,
    pub(super) unit_id: Option<UnitId>,
    pub(super) unit_ids: Vec<UnitId>,
    pub(super) expedite_reason: Option<String>,
}

pub(super) fn resolve_plan_selection(
    envelope: &InventoryEnvelopeV1,
    command: &MaintainPlanArgs,
) -> Result<StepOutcome<PlanSelection>> {
    let cohort = match command.campaign.as_ref().map(CohortId::parse).transpose() {
        Ok(cohort) => cohort,
        Err(error) => {
            return Ok(StepOutcome::stop(invalid_plan_selection(
                "maintain.invalid-campaign",
                &error,
            )?));
        }
    };
    let unit_id = match command.unit.as_ref().map(UnitId::parse).transpose() {
        Ok(unit) => unit,
        Err(error) => {
            return Ok(StepOutcome::stop(invalid_plan_selection(
                "maintain.invalid-unit",
                &error,
            )?));
        }
    };
    let unit_ids = if let Some(cohort) = &cohort {
        let units = envelope
            .inventory
            .units
            .iter()
            .filter(|unit| unit.cohort.as_ref() == Some(cohort))
            .map(|unit| unit.unit_id.clone())
            .collect::<Vec<_>>();
        if units.len() < 2 {
            return Ok(StepOutcome::stop(invalid_plan_selection(
                "maintain.invalid-campaign",
                &anyhow::anyhow!("campaign cohort is absent or does not contain multiple units"),
            )?));
        }
        units
    } else {
        vec![
            unit_id
                .clone()
                .ok_or_else(|| anyhow::anyhow!("plan requires a unit or campaign"))?,
        ]
    };
    let expedite_reason = match parse_expedite_reason(command)? {
        StepOutcome::Continue(reason) => reason,
        StepOutcome::Stop(stopped) => return Ok(StepOutcome::Stop(stopped)),
    };

    Ok(StepOutcome::Continue(PlanSelection {
        cohort,
        unit_id,
        unit_ids,
        expedite_reason,
    }))
}

fn parse_expedite_reason(command: &MaintainPlanArgs) -> Result<StepOutcome<Option<String>>> {
    if !command.expedite {
        return Ok(StepOutcome::Continue(None));
    }
    let Some(reason) = command.reason.as_deref() else {
        return Ok(StepOutcome::stop(invalid_plan_selection(
            "maintain.invalid-expedite-reason",
            &anyhow::anyhow!("--expedite requires --reason TEXT"),
        )?));
    };
    let trimmed = reason.trim();
    if trimmed.is_empty()
        || trimmed.len() > 1024
        || trimmed
            .bytes()
            .any(|byte| byte == 0 || byte.is_ascii_control())
    {
        return Ok(StepOutcome::stop(invalid_plan_selection(
            "maintain.invalid-expedite-reason",
            &anyhow::anyhow!(
                "--reason must be non-empty text (<= 1024 bytes) without control characters"
            ),
        )?));
    }
    Ok(StepOutcome::Continue(Some(trimmed.to_string())))
}

pub(super) fn apply_target_overrides(
    envelope: &InventoryEnvelopeV1,
    snapshot: &mut DiscoverySnapshotV1,
    selection: &PlanSelection,
    command: &MaintainPlanArgs,
    now: u64,
) -> Result<Option<CommandCompletion>> {
    if let Some(target) = &command.target {
        let unit_id = selection
            .unit_id
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("target requires a unit"))?;
        if let Err(error) =
            select_explicit_target(envelope, snapshot, unit_id, target, now, command.expedite)
        {
            return Ok(Some(invalid_plan_selection(
                "maintain.invalid-target",
                &error,
            )?));
        }
    } else if !command.component.is_empty() {
        let selections = match parse_component_selections(&command.component) {
            Ok(selections) => selections,
            Err(error) => {
                return Ok(Some(invalid_plan_selection(
                    "maintain.invalid-component-target",
                    &error,
                )?));
            }
        };
        let unit_id = selection
            .unit_id
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("components require a unit"))?;
        if let Err(error) = select_explicit_components(
            envelope,
            snapshot,
            unit_id,
            &selections,
            now,
            command.expedite,
        ) {
            return Ok(Some(invalid_plan_selection(
                "maintain.invalid-component-target",
                &error,
            )?));
        }
    } else if command.expedite {
        for selected in &selection.unit_ids {
            if let Err(error) = select_expedited_unit(envelope, snapshot, selected, now) {
                return Ok(Some(invalid_plan_selection(
                    "maintain.expedite-selection-failed",
                    &error,
                )?));
            }
        }
    }
    Ok(None)
}

fn select_explicit_target(
    envelope: &InventoryEnvelopeV1,
    snapshot: &mut DiscoverySnapshotV1,
    unit_id: &UnitId,
    target: &str,
    now_unix: u64,
    expedite: bool,
) -> Result<()> {
    let unit = envelope
        .inventory
        .units
        .iter()
        .find(|unit| &unit.unit_id == unit_id)
        .ok_or_else(|| anyhow::anyhow!("unknown update unit {unit_id}"))?;
    if unit.components.len() != 1 {
        anyhow::bail!("--target is valid only for one-component update units");
    }
    let (component_id, _) = unit
        .components
        .first_key_value()
        .ok_or_else(|| anyhow::anyhow!("update unit has no components"))?;
    select_explicit_components(
        envelope,
        snapshot,
        unit_id,
        &BTreeMap::from([(component_id.to_string(), target.to_string())]),
        now_unix,
        expedite,
    )
}

fn select_expedited_unit(
    envelope: &InventoryEnvelopeV1,
    snapshot: &mut DiscoverySnapshotV1,
    unit_id: &UnitId,
    now_unix: u64,
) -> Result<()> {
    let unit = envelope
        .inventory
        .units
        .iter()
        .find(|unit| &unit.unit_id == unit_id)
        .ok_or_else(|| anyhow::anyhow!("unknown update unit {unit_id}"))?;
    let mut observations = BTreeMap::new();
    for component in unit.components.keys() {
        let key = format!("{unit_id}/{component}/primary");
        if let Some(observation) = snapshot.observations.get(&key) {
            observations.insert(component.to_string(), observation.clone());
        }
    }
    let mut selected = aos_package_maintenance::discovery::select_unit_expedited(
        unit,
        &observations,
        now_unix,
        24 * 60 * 60,
        true,
    )?;
    let discovery = snapshot
        .units
        .iter_mut()
        .find(|candidate| candidate.unit_id == unit_id.as_str())
        .ok_or_else(|| anyhow::anyhow!("unit discovery is unavailable"))?;
    selected.advisories = discovery.advisories.clone();
    *discovery = selected;
    Ok(())
}

fn parse_component_selections(values: &[String]) -> Result<BTreeMap<String, String>> {
    let mut output = BTreeMap::new();
    for value in values {
        let (name, identity) = value
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("component target must use NAME=IDENTITY"))?;
        if name.is_empty()
            || identity.is_empty()
            || output
                .insert(name.to_string(), identity.to_string())
                .is_some()
        {
            anyhow::bail!("component targets must be non-empty and unique");
        }
    }
    Ok(output)
}

fn select_explicit_components(
    envelope: &InventoryEnvelopeV1,
    snapshot: &mut DiscoverySnapshotV1,
    unit_id: &UnitId,
    selections: &BTreeMap<String, String>,
    now_unix: u64,
    expedite: bool,
) -> Result<()> {
    let unit = envelope
        .inventory
        .units
        .iter()
        .find(|unit| &unit.unit_id == unit_id)
        .ok_or_else(|| anyhow::anyhow!("unknown update unit {unit_id}"))?;
    let expected = unit
        .components
        .keys()
        .map(ToString::to_string)
        .collect::<BTreeSet<_>>();
    if selections.keys().cloned().collect::<BTreeSet<_>>() != expected {
        anyhow::bail!("--component must select every component in the update unit");
    }
    let mut observations = BTreeMap::new();
    for (component, target) in selections {
        let key = format!("{unit_id}/{component}/primary");
        let observation = snapshot
            .observations
            .get(&key)
            .ok_or_else(|| anyhow::anyhow!("primary observation for {component} is unavailable"))?;
        let matches = observation
            .candidates
            .iter()
            .filter(|candidate| candidate.raw_id == *target || candidate.raw_version == *target)
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            anyhow::bail!("component {component} target must match exactly one observed candidate");
        }
        let matched = matches
            .first()
            .ok_or_else(|| anyhow::anyhow!("component target disappeared during selection"))?;
        let mut exact = observation.clone();
        exact
            .candidates
            .retain(|candidate| candidate.raw_id == matched.raw_id);
        observations.insert(component.clone(), exact);
    }
    let selected = aos_package_maintenance::discovery::select_unit_expedited(
        unit,
        &observations,
        now_unix,
        24 * 60 * 60,
        expedite,
    )?;
    if selected.decision != DiscoveryDecision::UpdateAvailable {
        anyhow::bail!("explicit target is not selectable under current unit policy");
    }
    let discovery = snapshot
        .units
        .iter_mut()
        .find(|unit| unit.unit_id == unit_id.as_str())
        .ok_or_else(|| anyhow::anyhow!("unit discovery is unavailable"))?;
    *discovery = selected;
    Ok(())
}
