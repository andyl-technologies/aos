//! Structural validation helpers for inventories, update units, and paths.
//!
//! Enforces strict identifier ordering, closed classification invariants,
//! cohort platform compatibility, and repository-relative path confinement.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};

use super::artifact::validate_artifacts;
use super::{
    Classification, Component, ComponentVersion, MaintenanceInventoryV1, PackageProjection,
    UpdateUnit, VersionProjection,
};
use crate::MAINTENANCE_INVENTORY_V1;
use crate::identity::{CohortId, ComponentId, UnitId};

pub(super) fn validate_inventory(inventory: &MaintenanceInventoryV1) -> Result<()> {
    if inventory.schema != MAINTENANCE_INVENTORY_V1 {
        bail!(
            "unsupported maintenance inventory schema: {}",
            inventory.schema
        );
    }
    if inventory.units.len() > 10_000 {
        bail!("maintenance inventory exceeds 10000 units");
    }

    let mut unit_ids = BTreeSet::new();
    let mut family_streams = BTreeSet::new();
    let mut previous: Option<&UnitId> = None;
    for unit in &inventory.units {
        if previous.is_some_and(|prior| prior >= &unit.unit_id) {
            bail!("maintenance units must be strictly ordered by unitId");
        }
        previous = Some(&unit.unit_id);
        if !unit_ids.insert(&unit.unit_id) {
            bail!("duplicate update unit: {}", unit.unit_id);
        }
        if !family_streams.insert((&unit.family, unit.stream.as_str())) {
            bail!(
                "duplicate maintained family/stream: {}/{}",
                unit.family,
                unit.stream
            );
        }
        validate_unit(unit)?;
    }
    for unit in &inventory.units {
        if let Some(successor) = &unit.policy.successor_unit {
            let successor = inventory
                .units
                .iter()
                .find(|candidate| &candidate.unit_id == successor)
                .ok_or_else(|| {
                    anyhow::anyhow!("unit {} names missing successor {successor}", unit.unit_id)
                })?;
            if successor.family != unit.family {
                bail!("unit {} successor belongs to another family", unit.unit_id);
            }
        }
        if let Some(owner_unit_id) = &unit.owner_unit {
            let owner_unit = inventory
                .units
                .iter()
                .find(|candidate| &candidate.unit_id == owner_unit_id)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "unit {} names missing owner unit {owner_unit_id}",
                        unit.unit_id
                    )
                })?;
            if unit.owner_member.as_ref().is_some_and(|member| {
                !owner_unit
                    .members
                    .iter()
                    .any(|candidate| candidate == member)
            }) {
                bail!(
                    "unit {} names a member absent from its owner unit",
                    unit.unit_id
                );
            }
        }
    }
    let mut cohorts = BTreeMap::<&CohortId, Vec<&UpdateUnit>>::new();
    for unit in &inventory.units {
        if let Some(cohort) = &unit.cohort {
            cohorts.entry(cohort).or_default().push(unit);
        }
    }
    for (cohort, units) in cohorts {
        if units.len() < 2 || units.len() > 32 {
            bail!("cohort {cohort} must contain between 2 and 32 units");
        }
        let platforms = &units[0].platforms;
        if units.iter().any(|unit| &unit.platforms != platforms) {
            bail!("cohort {cohort} units must have identical platform sets");
        }
    }
    Ok(())
}

fn validate_unit(unit: &UpdateUnit) -> Result<()> {
    validate_owner(&unit.owner)?;
    if unit.stream.is_empty() || unit.stream.len() > 96 {
        bail!("unit {} has an invalid stream", unit.unit_id);
    }
    if unit.members.is_empty() {
        bail!("unit {} has no package members", unit.unit_id);
    }
    if unit.platforms.is_empty() {
        bail!("unit {} has no supported platforms", unit.unit_id);
    }
    require_strict_order(&unit.members, "member", &unit.unit_id)?;
    require_strict_strings(&unit.platforms, "platform", &unit.unit_id)?;
    require_strict_strings(&unit.policy.repair_scope, "repair scope", &unit.unit_id)?;
    if unit.policy.repair_scope.iter().any(|field| {
        field.len() > 128
            || !field.bytes().enumerate().all(|(index, byte)| {
                byte == b'_'
                    || byte == b'-'
                    || byte.is_ascii_alphabetic()
                    || (index > 0 && byte.is_ascii_digit())
            })
    }) {
        bail!("unit {} has an invalid repair-scope field", unit.unit_id);
    }

    let upstream = matches!(
        unit.classification,
        Classification::Automatic
            | Classification::Assisted
            | Classification::Manual
            | Classification::Frozen
    );
    if upstream && (unit.components.is_empty() || unit.package.is_none()) {
        bail!(
            "upstream unit {} lacks components or package projection",
            unit.unit_id
        );
    }
    if matches!(
        unit.classification,
        Classification::Manual | Classification::Frozen
    ) && unit.reason.as_deref().is_none_or(str::is_empty)
    {
        bail!("manual or frozen unit {} requires a reason", unit.unit_id);
    }
    if unit.classification == Classification::Frozen
        && unit.review_after.as_deref().is_none_or(str::is_empty)
    {
        bail!("frozen unit {} requires a review date", unit.unit_id);
    }
    let owned = matches!(
        unit.classification,
        Classification::Generated | Classification::Alias
    );
    if owned && (unit.owner_unit.is_none() || unit.owner_member.is_none()) {
        bail!(
            "generated or alias unit {} requires an owner unit and member",
            unit.unit_id
        );
    }
    if !upstream && (!unit.components.is_empty() || unit.package.is_some()) {
        bail!(
            "non-upstream unit {} cannot declare upstream components",
            unit.unit_id
        );
    }

    if let Some(package) = &unit.package {
        validate_package_projection(package, &unit.components, &unit.unit_id)?;
    }
    for (component_id, component) in &unit.components {
        validate_component(
            component,
            component_id,
            &unit.classification,
            &unit.unit_id,
            &unit.components,
        )?;
    }
    validate_artifacts(&unit.artifacts, &unit.components, &unit.unit_id)?;
    Ok(())
}

fn validate_package_projection(
    package: &PackageProjection,
    components: &BTreeMap<ComponentId, Component>,
    unit_id: &UnitId,
) -> Result<()> {
    if package.current_version.is_empty() || package.current_version.len() > 256 {
        bail!("unit {unit_id} has an invalid package version");
    }
    let VersionProjection::ComponentField { component, .. } = &package.version_projection;
    if !components.contains_key(component) {
        bail!("unit {unit_id} projects from unknown component {component}");
    }
    Ok(())
}

fn validate_component(
    component: &Component,
    component_id: &ComponentId,
    classification: &Classification,
    unit_id: &UnitId,
    components: &BTreeMap<ComponentId, Component>,
) -> Result<()> {
    validate_component_version(&component.current, unit_id, component_id)?;
    if matches!(
        classification,
        Classification::Automatic | Classification::Assisted
    ) && component.primary.is_none()
    {
        bail!("unit {unit_id} component {component_id} lacks primary discovery");
    }
    if matches!(
        classification,
        Classification::Automatic | Classification::Assisted
    ) && component.sources.is_empty()
    {
        bail!("unit {unit_id} component {component_id} has no source slots");
    }
    if component.release_policy.series_minor.is_some()
        && component.release_policy.series_major.is_none()
    {
        bail!(
            "unit {unit_id} component {component_id} declares a minor series without a major series"
        );
    }
    for (slot_id, slot) in &component.sources {
        slot.validate(slot_id, unit_id, component_id, components)?;
    }
    if let Some(security) = &component.security {
        security.validate()?;
    }
    Ok(())
}

fn validate_component_version(
    version: &ComponentVersion,
    unit_id: &UnitId,
    component_id: &ComponentId,
) -> Result<()> {
    if version.upstream_id.is_empty() || version.comparison_version.is_empty() {
        bail!("unit {unit_id} component {component_id} has an empty current identity");
    }
    if version.upstream_id.len() > 512 || version.comparison_version.len() > 256 {
        bail!("unit {unit_id} component {component_id} identity is oversized");
    }
    Ok(())
}

pub(super) fn validate_relative_path(path: &str, label: &str) -> Result<()> {
    if path == "." {
        return Ok(());
    }
    if path.is_empty()
        || path.starts_with('/')
        || path.ends_with('/')
        || path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        bail!("invalid {label}: {path}");
    }
    Ok(())
}

pub(super) fn validate_repository_path(path: &str, label: &str) -> Result<()> {
    validate_relative_path(path, label)?;
    if path.len() > 1024 || path.bytes().any(|byte| byte.is_ascii_control()) {
        bail!("invalid {label}: {path}");
    }
    Ok(())
}

pub(crate) fn validate_owner(owner: &str) -> Result<()> {
    if owner.is_empty()
        || owner.len() > 4096
        || owner.starts_with('/')
        || owner.ends_with('/')
        || owner
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        || !owner.starts_with("pkgs/")
        || !owner.ends_with(".nix")
    {
        bail!("invalid maintenance owner path: {owner}");
    }
    Ok(())
}

pub(super) fn require_strict_order<T>(values: &[T], label: &str, unit_id: &UnitId) -> Result<()>
where
    T: Ord + std::fmt::Display,
{
    for pair in values.windows(2) {
        if pair[0] >= pair[1] {
            bail!("unit {unit_id} {label} values must be unique and strictly ordered");
        }
    }
    Ok(())
}

pub(super) fn require_strict_strings(
    values: &[String],
    label: &str,
    unit_id: &UnitId,
) -> Result<()> {
    for value in values {
        if value.is_empty()
            || value.len() > 256
            || value.bytes().any(|byte| byte.is_ascii_control())
        {
            bail!("unit {unit_id} has an invalid {label}");
        }
    }
    for pair in values.windows(2) {
        if pair[0] >= pair[1] {
            bail!("unit {unit_id} {label} values must be unique and strictly ordered");
        }
    }
    Ok(())
}
