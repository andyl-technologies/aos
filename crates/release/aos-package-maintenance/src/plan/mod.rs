//! Immutable update plans, typed URL materialization, and semantic edit scope.
//!
//! A plan closes one selected update unit against exact inventory, discovery,
//! Git, controller, source-slot, and owner-path identities. Source downloads
//! may fill planned hash mutations later, but cannot expand their paths or
//! semantic field scope.

mod gates;
mod render;
mod validate;

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};
use aos_core::Sha256Digest;
use serde::{Deserialize, Serialize};

pub use self::gates::{GateKind, GateSpec};
use self::gates::{deduplicate_gates, gate_plans};
pub use self::render::{render_url, render_verification};
use crate::PACKAGE_UPDATE_PLAN_V1;
use crate::discovery::{DiscoverySnapshotV1, UnitDiscovery};
use crate::envelope::{ControllerIdentity, GitObjectId, InventoryEnvelopeV1, RepositoryContent};
use crate::identity::{ArtifactSlotId, CohortId, ComponentId, PlanId, SourceSlotId, UnitId};
use crate::inventory::{
    ArtifactInput, ArtifactMaterializer, ArtifactOutput, ComponentVersion, HashMode,
    ManifestSignatureFormat, ProjectionField, RiskLevel, SourceFetcher, UpdateUnit,
    VersionProjection,
};
use crate::workflow::DiscoveryDecision;

/// Names a literal field whose exact old value may be replaced.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SemanticMutation {
    /// Normalized repository-relative owner path.
    pub owner: String,
    /// Attribute path relative to the unit's `mkUpstream` argument.
    pub field_path: Vec<String>,
    /// Exact literal value required before mutation.
    pub expected: String,
    /// Exact literal value written by deterministic materialization.
    pub replacement: String,
}

/// Describes one planned source download whose hash is resolved later.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SourceIntent {
    /// Component owning this source.
    pub component: ComponentId,
    /// Source-slot identity within the component.
    pub slot: SourceSlotId,
    /// Exact selected upstream identity bound to the downloaded bytes.
    pub upstream_id: String,
    /// Fetcher and hash semantics frozen from inventory.
    pub fetcher: SourceFetcher,
    /// Hash mode frozen from inventory.
    pub hash_mode: HashMode,
    /// Ordered structurally rendered candidate URLs.
    pub urls: Vec<String>,
    /// Exact old SRI hash required at mutation time.
    pub expected_hash: String,
    /// Complete redirect-host allowlist.
    pub allowed_redirect_hosts: Vec<String>,
    /// Optional rendered upstream cryptographic signature verification plan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<SourceVerificationIntent>,
}

/// Rendered upstream cryptographic verification parameters frozen into a plan.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum SourceVerificationIntent {
    /// Verifies a detached OpenSSH SSHSIG signature over exact downloaded source bytes.
    DetachedSshsig {
        /// Ordered candidate HTTPS URLs for the detached `.sshsig` signature.
        signature_urls: Vec<String>,
        /// Required SSHSIG namespace.
        namespace: String,
        /// Pinned trusted Ed25519 public keys.
        trusted_keys: Vec<String>,
    },
    /// Verifies a detached Ed25519 signature over exact downloaded source bytes.
    DetachedEd25519 {
        /// Ordered candidate HTTPS URLs for the detached Ed25519 signature.
        signature_urls: Vec<String>,
        /// Pinned trusted Ed25519 public keys.
        trusted_keys: Vec<String>,
    },
    /// Verifies a detached OpenPGP signature over exact downloaded source bytes via `gpgv`.
    DetachedOpenpgp {
        /// Ordered candidate HTTPS URLs for the detached `.asc`/`.sig` signature.
        signature_urls: Vec<String>,
        /// Normalized repository-relative path to the pinned OpenPGP key file.
        keyring_path: String,
    },
    /// Verifies a signed SHA-256 checksum manifest (`SHA256SUMS`) and checks the source digest.
    SignedSha256Sums {
        /// Ordered candidate HTTPS URLs for the checksum manifest.
        manifest_urls: Vec<String>,
        /// Ordered candidate HTTPS URLs for the detached manifest signature.
        signature_urls: Vec<String>,
        /// Detached signature format authenticating the checksum manifest.
        signature_format: ManifestSignatureFormat,
        /// Required SSHSIG namespace when `signature_format` is `sshsig`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        namespace: Option<String>,
        /// Pinned trusted Ed25519 public keys when `signature_format` is `sshsig` or `ed25519`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        trusted_keys: Vec<String>,
        /// Normalized repository-relative OpenPGP key file when `signature_format` is `openpgp`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keyring_path: Option<String>,
        /// Exact filename expected inside the checksum manifest (defaults to source URL basename).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        artifact_name: Option<String>,
    },
}

/// Describes one planned generated fixed-output artifact.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ArtifactIntent {
    /// Stable artifact identity within the update unit.
    pub slot: ArtifactSlotId,
    /// Ordered source/artifact dependency edges.
    pub inputs: Vec<ArtifactInput>,
    /// Exact old SRI hash required at mutation time.
    pub expected_hash: String,
    /// Exact current artifact derivation replaced by materialization.
    pub expected_derivation: String,
    /// Closed kind-specific builder parameters.
    pub materializer: ArtifactMaterializer,
    /// Complete generated repository output contract.
    pub outputs: Vec<ArtifactOutput>,
}

/// Freezes one unit's candidate vector and deterministic materialization scope.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PackageUpdateUnitPlan {
    /// Exact independently scheduled update-unit identity.
    pub unit_id: UnitId,
    /// Current package version visible to maintainers.
    pub current_package_version: String,
    /// Projected target package version.
    pub target_package_version: String,
    /// Complete selected component vector, including unchanged components.
    pub component_targets: BTreeMap<ComponentId, ComponentVersion>,
    /// Exact author-owned literal mutations.
    pub semantic_mutations: Vec<SemanticMutation>,
    /// Planned sources whose content hashes are materialized by the controller.
    pub sources: Vec<SourceIntent>,
    /// Planned generated fixed-output artifacts in dependency order.
    #[serde(default)]
    pub artifacts: Vec<ArtifactIntent>,
    /// Explicit package-builder attribute values eligible for repair proposals.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repair_scope: Vec<String>,
}

/// Freezes a one- or multi-unit campaign before any worktree mutation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PackageUpdatePlanV1 {
    /// Selects the exact closed plan schema.
    pub schema: String,
    /// Deterministic identifier derived from every selection input.
    pub plan_id: PlanId,
    /// Explicit inventory cohort for a multi-unit campaign.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cohort: Option<CohortId>,
    /// Strictly ordered unit transactions in this atomic campaign.
    pub units: Vec<PackageUpdateUnitPlan>,
    /// Exact clean base commit.
    pub base_commit: GitObjectId,
    /// Exact clean base tree.
    pub base_tree: GitObjectId,
    /// Repository-bound inventory envelope identity.
    pub inventory_envelope_digest: Sha256Digest,
    /// Immutable discovery snapshot identity.
    pub discovery_snapshot_digest: Sha256Digest,
    /// Fast deterministic checks required after every accepted attempt.
    pub quick_gates: Vec<GateSpec>,
    /// Complete repository checks required for the exact accepted commit.
    pub final_gates: Vec<GateSpec>,
    /// Highest deterministic risk class across campaign package policy.
    pub risk: RiskLevel,
    /// Recorded maintainer justification when `minimumAgeDays` was bypassed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expedite_reason: Option<String>,
    /// Controller executable and policy identity frozen by the plan.
    pub controller: ControllerIdentity,
    /// Observational creation time in Unix seconds.
    pub created_at_unix: u64,
    /// Last time this plan may begin execution.
    pub expires_at_unix: u64,
}

impl PackageUpdatePlanV1 {
    /// Validates identity, base, mutation scope, source bounds, and expiry.
    ///
    /// # Errors
    ///
    /// Returns an error for an incompatible schema, malformed identity,
    /// duplicate semantic field, unsafe owner/URL, empty target vector, or
    /// invalid lifetime.
    pub fn validate(&self) -> Result<()> {
        validate::validate_plan(self)
    }

    /// Returns the only unit in a single-unit campaign.
    ///
    /// # Errors
    ///
    /// Returns an error when the plan is an explicit multi-unit campaign.
    pub fn single_unit(&self) -> Result<&PackageUpdateUnitPlan> {
        if self.units.len() != 1 {
            bail!("operation supports only a single-unit campaign");
        }
        self.units
            .first()
            .ok_or_else(|| anyhow::anyhow!("plan has no units"))
    }
}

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

#[cfg(test)]
mod tests {
    use super::gates::validate_gates;
    use super::validate::{validate_artifact_name, validate_verification_intent};
    use super::*;
    use crate::inventory::{
        ProjectionField, SourceVerificationSpec, UrlPart, UrlScheme, UrlSegment, UrlTemplate,
        validate_owner,
    };

    #[test]
    fn url_rendering_encodes_component_values_inside_one_segment() -> Result<()> {
        let component = ComponentId::parse("main")?;
        let template = UrlTemplate {
            scheme: UrlScheme::Https,
            authority: "downloads.example.org".to_string(),
            path: vec![
                UrlSegment::Literal {
                    value: "releases".to_string(),
                },
                UrlSegment::Parts {
                    parts: vec![
                        UrlPart::Literal {
                            value: "source-".to_string(),
                        },
                        UrlPart::ComponentField {
                            component: component.clone(),
                            field: ProjectionField::UpstreamId,
                        },
                        UrlPart::Literal {
                            value: ".tar.xz".to_string(),
                        },
                    ],
                },
            ],
        };
        let targets = BTreeMap::from([(
            component,
            ComponentVersion {
                upstream_id: "release/1.2.3?mirror=bad".to_string(),
                comparison_version: "1.2.3".to_string(),
            },
        )]);

        assert_eq!(
            render_url(&template, &targets)?,
            "https://downloads.example.org/releases/source-release%2F1.2.3%3Fmirror=bad.tar.xz"
        );
        Ok(())
    }

    #[test]
    fn invalid_plan_owner_paths_fail_closed() {
        assert!(validate_owner("../pkgs/zlib.nix").is_err());
        assert!(validate_owner("modules/zlib.nix").is_err());
        assert!(validate_owner("pkgs/compression/zlib.nix").is_ok());
    }

    #[test]
    fn risk_tiered_final_gates_use_nix_build_check_for_high_risk() -> Result<()> {
        use crate::identity::{FamilyId, MemberId};
        use crate::inventory::{Classification, Lifecycle, UnitPolicy, UpdateUnit};

        let make_unit = |risk_floor: RiskLevel| -> Result<UpdateUnit> {
            Ok(UpdateUnit {
                cohort: None,
                unit_id: UnitId::parse("zlib-1")?,
                family: FamilyId::parse("zlib")?,
                stream: "1".to_string(),
                classification: Classification::Automatic,
                package: None,
                components: BTreeMap::new(),
                artifacts: BTreeMap::new(),
                owner: "pkgs/compression/zlib.nix".to_string(),
                members: vec![MemberId::parse("zlib")?],
                platforms: vec!["x86_64-linux".to_string()],
                policy: UnitPolicy {
                    lifecycle: Lifecycle::Supported,
                    risk_floor,
                    successor_unit: None,
                    repair_scope: Vec::new(),
                },
                reason: None,
                owner_unit: None,
                owner_member: None,
                review_after: None,
            })
        };

        let (_low_quick, low_final) = gate_plans(&make_unit(RiskLevel::Low)?);
        let low_ids = low_final
            .iter()
            .map(|gate| gate.id.as_str())
            .collect::<BTreeSet<_>>();
        assert!(low_ids.contains("build-zlib-x86_64-linux"));
        assert!(low_ids.contains("checks-eval"));
        assert!(low_ids.contains("lint-zlib"));
        assert!(low_ids.contains("repository-rust"));
        assert!(!low_ids.contains("repository-build-all-x86_64-linux"));
        assert!(!low_ids.contains("repeat-build-zlib-x86_64-linux"));
        assert!(!low_ids.contains("repository-vm"));
        assert!(!low_ids.contains("repository-fleet"));

        let (_normal_quick, normal_final) = gate_plans(&make_unit(RiskLevel::Normal)?);
        assert_eq!(normal_final, low_final);

        let (_high_quick, high_final) = gate_plans(&make_unit(RiskLevel::High)?);
        validate_gates(&high_final, "final")?;
        let high_ids = high_final
            .iter()
            .map(|gate| gate.id.as_str())
            .collect::<BTreeSet<_>>();
        assert!(high_ids.contains("repository-build-all-x86_64-linux"));
        assert!(high_ids.contains("repository-rust"));
        assert!(high_ids.contains("repository-build"));
        assert!(high_ids.contains("repository-vm"));
        assert!(high_ids.contains("repository-fleet"));

        let repeat = high_final
            .iter()
            .find(|gate| gate.id == "repeat-build-zlib-x86_64-linux")
            .ok_or_else(|| anyhow::anyhow!("high-risk final gates must include repeat-build"))?;
        assert_eq!(repeat.argv.first().map(String::as_str), Some("nix-build"));
        assert!(repeat.argv.iter().any(|arg| arg == "--check"));
        assert!(repeat.argv.iter().any(|arg| arg == "pkgs.zlib"));
        Ok(())
    }

    #[test]
    fn renders_and_validates_source_verification_intents() -> Result<()> {
        let component = ComponentId::parse("main")?;
        let targets = BTreeMap::from([(
            component.clone(),
            ComponentVersion {
                upstream_id: "v1.3.2".to_string(),
                comparison_version: "1.3.2".to_string(),
            },
        )]);
        let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyMaterial0123456789".to_string();
        let spec = SourceVerificationSpec::SignedSha256Sums {
            manifest_url_templates: vec![UrlTemplate {
                scheme: UrlScheme::Https,
                authority: "releases.example.org".to_string(),
                path: vec![
                    UrlSegment::Parts {
                        parts: vec![UrlPart::ComponentField {
                            component: component.clone(),
                            field: ProjectionField::UpstreamId,
                        }],
                    },
                    UrlSegment::Literal {
                        value: "SHA256SUMS".to_string(),
                    },
                ],
            }],
            signature_url_templates: vec![UrlTemplate {
                scheme: UrlScheme::Https,
                authority: "releases.example.org".to_string(),
                path: vec![
                    UrlSegment::Parts {
                        parts: vec![UrlPart::ComponentField {
                            component: component.clone(),
                            field: ProjectionField::UpstreamId,
                        }],
                    },
                    UrlSegment::Literal {
                        value: "SHA256SUMS.sshsig".to_string(),
                    },
                ],
            }],
            signature_format: ManifestSignatureFormat::Sshsig,
            namespace: Some("file".to_string()),
            trusted_keys: vec![key.clone()],
            keyring_path: None,
            artifact_name: Some(UrlSegment::Parts {
                parts: vec![
                    UrlPart::Literal {
                        value: "zlib-".to_string(),
                    },
                    UrlPart::ComponentField {
                        component,
                        field: ProjectionField::ComparisonVersion,
                    },
                    UrlPart::Literal {
                        value: ".tar.xz".to_string(),
                    },
                ],
            }),
        };

        let intent = render_verification(&spec, &targets)?;
        let unit_id = UnitId::parse("zlib-1")?;
        validate_verification_intent(&intent, &unit_id)?;
        assert_eq!(
            intent,
            SourceVerificationIntent::SignedSha256Sums {
                manifest_urls: vec!["https://releases.example.org/v1.3.2/SHA256SUMS".to_string()],
                signature_urls: vec![
                    "https://releases.example.org/v1.3.2/SHA256SUMS.sshsig".to_string()
                ],
                signature_format: ManifestSignatureFormat::Sshsig,
                namespace: Some("file".to_string()),
                trusted_keys: vec![key],
                keyring_path: None,
                artifact_name: Some("zlib-1.3.2.tar.xz".to_string()),
            }
        );

        // Plain HTTP signature URL must fail closed.
        let unsafe_intent = SourceVerificationIntent::DetachedEd25519 {
            signature_urls: vec!["http://releases.example.org/zlib.sig".to_string()],
            trusted_keys: vec!["ed25519:deadbeef".to_string()],
        };
        assert!(validate_verification_intent(&unsafe_intent, &unit_id).is_err());

        // Traversal in artifact_name must fail closed.
        assert!(validate_artifact_name("../zlib.tar.xz").is_err());
        Ok(())
    }
}
