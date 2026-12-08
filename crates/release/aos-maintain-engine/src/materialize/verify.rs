//! Post-mutation inventory and materialized artifact verification.

use std::path::Path;

use anyhow::{Result, bail};
use aos_package_maintenance::plan::PackageUpdatePlanV1;
use aos_package_maintenance::run::MaterializedArtifact;

use super::super::confinement::ConfinementBackend;
use super::artifacts::confined_inventory;

pub(in super::super) fn verify_post_inventory(
    root: &Path,
    plan: &PackageUpdatePlanV1,
    backend: &dyn ConfinementBackend,
    scratch: &Path,
    verbose: u8,
    quiet: bool,
) -> Result<()> {
    let envelope = confined_inventory(root, scratch, backend, verbose, quiet)?;
    for unit_plan in &plan.units {
        let unit = envelope
            .inventory
            .units
            .iter()
            .find(|unit| unit.unit_id == unit_plan.unit_id)
            .ok_or_else(|| {
                anyhow::anyhow!("updated unit disappeared from maintenance inventory")
            })?;
        let package = unit
            .package
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("updated package projection disappeared"))?;
        if package.current_version != unit_plan.target_package_version {
            bail!("updated package version does not match the planned projection");
        }
        for (component_id, target) in &unit_plan.component_targets {
            let component = unit
                .components
                .get(component_id)
                .ok_or_else(|| anyhow::anyhow!("updated component disappeared"))?;
            if &component.current != target {
                bail!("updated component vector does not match the plan");
            }
        }
    }
    Ok(())
}

pub(super) fn verify_post_artifacts(
    root: &Path,
    plan: &PackageUpdatePlanV1,
    materialized: &[MaterializedArtifact],
    backend: &dyn ConfinementBackend,
    scratch: &Path,
    verbose: u8,
    quiet: bool,
) -> Result<()> {
    let envelope = confined_inventory(root, scratch, backend, verbose, quiet)?;
    let expected = plan
        .units
        .iter()
        .map(|unit| unit.artifacts.len())
        .sum::<usize>();
    if materialized.len() != expected {
        bail!("materialized artifact set is incomplete");
    }
    for resolved in materialized {
        let unit = envelope
            .inventory
            .units
            .iter()
            .find(|unit| unit.unit_id == resolved.unit_id)
            .ok_or_else(|| {
                anyhow::anyhow!("updated unit disappeared from maintenance inventory")
            })?;
        let artifact = unit
            .artifacts
            .get(&resolved.slot)
            .ok_or_else(|| anyhow::anyhow!("updated artifact {} disappeared", resolved.slot))?;
        if artifact.hash != resolved.hash {
            bail!(
                "updated artifact {} hash does not match materialization evidence",
                resolved.slot
            );
        }
    }
    Ok(())
}
