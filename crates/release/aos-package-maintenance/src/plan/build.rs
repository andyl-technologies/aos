//! Deterministic plan construction from a clean inventory envelope and discovery snapshot.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};
use aos_core::Sha256Digest;
use serde::Serialize;

use super::gates::{GateSpec, deduplicate_gates, gate_plans};
use super::render::{render_url, render_verification};
use super::{
    ArtifactIntent, PackageUpdatePlanV1, PackageUpdateUnitPlan, SemanticMutation, SourceIntent,
};
use crate::PACKAGE_UPDATE_PLAN_V1;
use crate::discovery::{DiscoverySnapshotV1, UnitDiscovery};
use crate::envelope::{GitObjectId, InventoryEnvelopeV1, RepositoryContent};
use crate::identity::{ArtifactSlotId, CohortId, ComponentId, PlanId, UnitId};
use crate::inventory::{
    ArtifactInput, ComponentVersion, ProjectionField, RiskLevel, UpdateUnit, VersionProjection,
};
use crate::workflow::DiscoveryDecision;

/// Creates one immutable plan from an update-available discovery result.
///
/// # Errors
///
/// Returns an error unless the inventory is bound to a clean base, the
/// snapshot matches that inventory, the selected unit exists, and every
/// component and source can be projected deterministically.
pub fn create_plan(
    envelope: &InventoryEnvelopeV1,
    snapshot: &DiscoverySnapshotV1,
    unit_id: &UnitId,
    created_at_unix: u64,
) -> Result<PackageUpdatePlanV1> {
    create_campaign_plan(
        envelope,
        snapshot,
        None,
        std::slice::from_ref(unit_id),
        created_at_unix,
    )
}

/// Creates one immutable atomic campaign from explicitly associated units.
///
/// # Errors
///
/// Returns an error unless every selected unit belongs to the named cohort,
/// has a complete selectable candidate, and can be projected deterministically.
pub fn create_campaign_plan(
    envelope: &InventoryEnvelopeV1,
    snapshot: &DiscoverySnapshotV1,
    cohort: Option<&CohortId>,
    unit_ids: &[UnitId],
    created_at_unix: u64,
) -> Result<PackageUpdatePlanV1> {
    create_campaign_plan_with_expedite(envelope, snapshot, cohort, unit_ids, created_at_unix, None)
}

/// Creates one immutable atomic campaign, optionally recording an expedite reason.
///
/// # Errors
///
/// Returns an error unless every selected unit belongs to the named cohort,
/// has a complete selectable candidate, has a valid optional expedite reason,
/// and can be projected deterministically.
pub fn create_campaign_plan_with_expedite(
    envelope: &InventoryEnvelopeV1,
    snapshot: &DiscoverySnapshotV1,
    cohort: Option<&CohortId>,
    unit_ids: &[UnitId],
    created_at_unix: u64,
    expedite_reason: Option<&str>,
) -> Result<PackageUpdatePlanV1> {
    envelope.validate()?;
    snapshot.validate()?;
    let inventory_envelope_digest =
        Sha256Digest::of_canonical(crate::MAINTENANCE_INVENTORY_ENVELOPE_V1, envelope)?;
    if snapshot.inventory_envelope_digest != inventory_envelope_digest {
        bail!("discovery snapshot does not match the inventory envelope");
    }
    if created_at_unix < snapshot.evaluated_at_unix
        || created_at_unix >= snapshot.evaluated_at_unix.saturating_add(24 * 60 * 60)
    {
        bail!("discovery snapshot is not fresh enough to plan");
    }
    let (base_commit, base_tree) = match &envelope.content {
        RepositoryContent::Clean { commit, tree } => (commit.clone(), tree.clone()),
        RepositoryContent::Dirty { .. } => bail!("a dirty inventory cannot produce a write plan"),
    };
    if unit_ids.is_empty()
        || (unit_ids.len() == 1 && cohort.is_some())
        || (unit_ids.len() > 1 && cohort.is_none())
    {
        bail!("campaign selection does not match its cohort identity");
    }
    let mut selected = unit_ids.to_vec();
    selected.sort();
    if selected.windows(2).any(|pair| pair[0] == pair[1]) {
        bail!("campaign contains duplicate update units");
    }

    let mut units = Vec::with_capacity(selected.len());
    let mut risks = Vec::with_capacity(selected.len());
    let mut quick_gates = Vec::new();
    let mut final_gates = Vec::new();
    for unit_id in &selected {
        let unit = envelope
            .inventory
            .units
            .iter()
            .find(|unit| &unit.unit_id == unit_id)
            .ok_or_else(|| anyhow::anyhow!("update unit is not present in inventory"))?;
        if unit.cohort.as_ref() != cohort {
            bail!("selected update unit does not belong to the requested cohort");
        }
        let discovery = snapshot
            .units
            .iter()
            .find(|unit| unit.unit_id == unit_id.as_str())
            .ok_or_else(|| anyhow::anyhow!("update unit is not present in discovery snapshot"))?;
        if discovery.decision != DiscoveryDecision::UpdateAvailable {
            bail!("campaign unit does not have a selectable candidate");
        }
        units.push(create_unit_plan(unit, discovery)?);
        risks.push(unit.policy.risk_floor);
        let (quick, final_plan) = gate_plans(unit);
        quick_gates.extend(quick);
        final_gates.extend(final_plan);
    }
    deduplicate_gates(&mut quick_gates)?;
    deduplicate_gates(&mut final_gates)?;

    let risk = risks
        .into_iter()
        .max_by_key(|risk| risk_rank(*risk))
        .ok_or_else(|| anyhow::anyhow!("campaign has no risk policy"))?;
    let discovery_snapshot_digest =
        Sha256Digest::of_canonical(crate::DISCOVERY_SNAPSHOT_V1, snapshot)?;
    let expedite_reason = expedite_reason.map(|reason| reason.trim().to_string());
    let seed = PlanSeed {
        cohort,
        units: &units,
        base_commit: &base_commit,
        base_tree: &base_tree,
        inventory_envelope_digest,
        discovery_snapshot_digest,
        quick_gates: &quick_gates,
        final_gates: &final_gates,
        expedite_reason: expedite_reason.as_deref(),
    };
    let plan_seed = Sha256Digest::of_canonical("aos.package-update-plan-seed/v1", &seed)?;
    let plan_id = PlanId::parse(format!("plan-{}", &plan_seed.hex()[..24]))?;
    let plan = PackageUpdatePlanV1 {
        schema: PACKAGE_UPDATE_PLAN_V1.to_string(),
        plan_id,
        cohort: cohort.cloned(),
        units,
        base_commit,
        base_tree,
        inventory_envelope_digest,
        discovery_snapshot_digest,
        quick_gates,
        final_gates,
        risk,
        expedite_reason,
        controller: envelope.controller.clone(),
        created_at_unix,
        expires_at_unix: snapshot.evaluated_at_unix.saturating_add(24 * 60 * 60),
    };
    plan.validate()?;
    Ok(plan)
}

fn create_unit_plan(unit: &UpdateUnit, discovery: &UnitDiscovery) -> Result<PackageUpdateUnitPlan> {
    let component_targets = component_targets(unit, discovery)?;
    let package = unit
        .package
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("selected unit has no package projection"))?;
    let target_package_version =
        project_package_version(&package.version_projection, &component_targets)?;
    let mut semantic_mutations = Vec::new();
    if package.current_version != target_package_version {
        semantic_mutations.push(SemanticMutation {
            owner: unit.owner.clone(),
            field_path: vec!["package".to_string(), "currentVersion".to_string()],
            expected: package.current_version.clone(),
            replacement: target_package_version.clone(),
        });
    }
    let mut sources = Vec::new();
    for (component_id, component) in &unit.components {
        let target = component_targets
            .get(component_id)
            .ok_or_else(|| anyhow::anyhow!("plan target vector is incomplete"))?;
        if target != &component.current {
            semantic_mutations.push(component_mutation(
                &unit.owner,
                component_id,
                ProjectionField::UpstreamId,
                &component.current.upstream_id,
                &target.upstream_id,
            ));
            semantic_mutations.push(component_mutation(
                &unit.owner,
                component_id,
                ProjectionField::ComparisonVersion,
                &component.current.comparison_version,
                &target.comparison_version,
            ));
        }
        for (slot_id, slot) in &component.sources {
            let urls = slot
                .url_templates
                .iter()
                .map(|template| render_url(template, &component_targets))
                .collect::<Result<Vec<_>>>()?;
            let verification = slot
                .verification
                .as_ref()
                .map(|spec| render_verification(spec, &component_targets))
                .transpose()?;
            sources.push(SourceIntent {
                component: component_id.clone(),
                slot: slot_id.clone(),
                upstream_id: target.upstream_id.clone(),
                fetcher: slot.fetcher,
                hash_mode: slot.hash_mode,
                urls,
                expected_hash: slot.hash.clone(),
                allowed_redirect_hosts: slot.allowed_redirect_hosts.clone(),
                verification,
            });
        }
    }
    semantic_mutations.sort_by(|left, right| left.field_path.cmp(&right.field_path));
    sources
        .sort_by(|left, right| (&left.component, &left.slot).cmp(&(&right.component, &right.slot)));
    let artifacts = ordered_artifact_intents(unit)?;
    Ok(PackageUpdateUnitPlan {
        unit_id: unit.unit_id.clone(),
        current_package_version: package.current_version.clone(),
        target_package_version,
        component_targets,
        semantic_mutations,
        sources,
        artifacts,
        repair_scope: unit.policy.repair_scope.clone(),
    })
}

fn ordered_artifact_intents(unit: &UpdateUnit) -> Result<Vec<ArtifactIntent>> {
    fn visit<'a>(
        id: &'a ArtifactSlotId,
        unit: &'a UpdateUnit,
        visited: &mut BTreeSet<&'a ArtifactSlotId>,
        output: &mut Vec<ArtifactIntent>,
    ) -> Result<()> {
        if visited.contains(id) {
            return Ok(());
        }
        let artifact = unit
            .artifacts
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("artifact dependency disappeared after validation"))?;
        for input in &artifact.inputs {
            if let ArtifactInput::Artifact {
                artifact: dependency,
            } = input
            {
                visit(dependency, unit, visited, output)?;
            }
        }
        visited.insert(id);
        output.push(ArtifactIntent {
            slot: id.clone(),
            inputs: artifact.inputs.clone(),
            expected_hash: artifact.hash.clone(),
            expected_derivation: artifact.derivation.clone(),
            materializer: artifact.materializer.clone(),
            outputs: artifact.outputs.clone(),
        });
        Ok(())
    }

    let mut visited = BTreeSet::new();
    let mut output = Vec::with_capacity(unit.artifacts.len());
    for id in unit.artifacts.keys() {
        visit(id, unit, &mut visited, &mut output)?;
    }
    Ok(output)
}

const fn risk_rank(risk: RiskLevel) -> u8 {
    match risk {
        RiskLevel::Low => 0,
        RiskLevel::Normal => 1,
        RiskLevel::High => 2,
        RiskLevel::Critical => 3,
    }
}

fn component_targets(
    unit: &UpdateUnit,
    discovery: &UnitDiscovery,
) -> Result<BTreeMap<ComponentId, ComponentVersion>> {
    let discovered = discovery
        .components
        .iter()
        .map(|component| (component.component.as_str(), component))
        .collect::<BTreeMap<_, _>>();
    unit.components
        .iter()
        .map(|(component_id, component)| {
            let selected = discovered
                .get(component_id.as_str())
                .and_then(|result| result.selected.clone())
                .unwrap_or_else(|| component.current.clone());
            Ok((component_id.clone(), selected))
        })
        .collect()
}

fn project_package_version(
    projection: &VersionProjection,
    targets: &BTreeMap<ComponentId, ComponentVersion>,
) -> Result<String> {
    match projection {
        VersionProjection::ComponentField { component, field } => {
            let target = targets
                .get(component)
                .ok_or_else(|| anyhow::anyhow!("package projection references absent component"))?;
            Ok(match field {
                ProjectionField::ComparisonVersion => target.comparison_version.clone(),
                ProjectionField::UpstreamId => target.upstream_id.clone(),
            })
        }
    }
}

fn component_mutation(
    owner: &str,
    component: &ComponentId,
    field: ProjectionField,
    expected: &str,
    replacement: &str,
) -> SemanticMutation {
    let field = match field {
        ProjectionField::ComparisonVersion => "comparisonVersion",
        ProjectionField::UpstreamId => "upstreamId",
    };
    SemanticMutation {
        owner: owner.to_string(),
        field_path: vec![
            "components".to_string(),
            component.to_string(),
            "current".to_string(),
            field.to_string(),
        ],
        expected: expected.to_string(),
        replacement: replacement.to_string(),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PlanSeed<'a> {
    cohort: Option<&'a CohortId>,
    units: &'a [PackageUpdateUnitPlan],
    base_commit: &'a GitObjectId,
    base_tree: &'a GitObjectId,
    inventory_envelope_digest: Sha256Digest,
    discovery_snapshot_digest: Sha256Digest,
    quick_gates: &'a [GateSpec],
    final_gates: &'a [GateSpec],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expedite_reason: Option<&'a str>,
}
