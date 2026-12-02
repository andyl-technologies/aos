//! Immutable update plans, typed URL materialization, and semantic edit scope.
//!
//! A plan closes one selected update unit against exact inventory, discovery,
//! Git, controller, source-slot, and owner-path identities. Source downloads
//! may fill planned hash mutations later, but cannot expand their paths or
//! semantic field scope.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result, bail};
use aos_core::Sha256Digest;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::PACKAGE_UPDATE_PLAN_V1;
use crate::discovery::{DiscoverySnapshotV1, UnitDiscovery};
use crate::envelope::{ControllerIdentity, GitObjectId, InventoryEnvelopeV1, RepositoryContent};
use crate::identity::{ArtifactSlotId, CohortId, ComponentId, PlanId, SourceSlotId, UnitId};
use crate::inventory::{
    ArtifactInput, ArtifactMaterializer, ArtifactOutput, ComponentVersion, HashMode,
    ManifestSignatureFormat, ProjectionField, RiskLevel, SourceFetcher, SourceVerificationSpec,
    UrlPart, UrlScheme, UrlSegment, UrlTemplate, VersionProjection, validate_keyring_path,
    validate_sshsig_namespace, validate_trusted_ed25519_keys,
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

/// Classifies one deterministic validation action frozen into a plan.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GateKind {
    /// Verifies formatting of the exact owner path.
    Format,
    /// Runs package-aware static validation.
    Lint,
    /// Evaluates the repository and its checks without building the candidate.
    Eval,
    /// Builds an exact package member for one target.
    PackageBuild,
    /// Runs one complete repository test layer.
    RepositoryTest,
}

/// Defines one exact local gate invocation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct GateSpec {
    /// Stable identity within its gate plan.
    pub id: String,
    /// Semantic gate class.
    pub kind: GateKind,
    /// Exact argument vector beginning with `aos`.
    pub argv: Vec<String>,
    /// Target platform when the gate is platform-specific.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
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
        if self.schema != PACKAGE_UPDATE_PLAN_V1 {
            bail!("unsupported package update plan schema");
        }
        self.base_commit.validate()?;
        self.base_tree.validate()?;
        if self.base_commit.algorithm != self.base_tree.algorithm {
            bail!("plan base commit and tree use different object formats");
        }
        if self.units.is_empty()
            || self.units.len() > 32
            || self.expires_at_unix <= self.created_at_unix
            || (self.units.len() == 1 && self.cohort.is_some())
            || (self.units.len() > 1 && self.cohort.is_none())
        {
            bail!("plan version or lifetime is invalid");
        }
        let mut fields = BTreeSet::new();
        let mut unit_ids = BTreeSet::new();
        let mut previous = None;
        for unit in &self.units {
            if !unit_ids.insert(&unit.unit_id)
                || previous.is_some_and(|prior: &UnitId| prior >= &unit.unit_id)
                || unit.component_targets.is_empty()
                || unit.component_targets.len() > 64
                || unit.current_package_version.is_empty()
                || unit.target_package_version.is_empty()
            {
                bail!("plan unit set or version vector is invalid");
            }
            previous = Some(&unit.unit_id);
            validate_unit_plan(unit, &mut fields)?;
        }
        validate_gates(&self.quick_gates, "quick")?;
        validate_gates(&self.final_gates, "final")?;
        let final_ids = self
            .final_gates
            .iter()
            .map(|gate| gate.id.as_str())
            .collect::<BTreeSet<_>>();
        if self
            .quick_gates
            .iter()
            .any(|gate| !final_ids.contains(gate.id.as_str()))
        {
            bail!("final gate plan does not contain every quick gate");
        }
        if let Some(reason) = &self.expedite_reason
            && (reason.trim().is_empty()
                || reason.len() > 1024
                || reason
                    .bytes()
                    .any(|byte| byte == 0 || byte.is_ascii_control()))
        {
            bail!("plan expedite reason is empty, oversized, or contains control characters");
        }
        Ok(())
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

fn validate_unit_plan(
    unit: &PackageUpdateUnitPlan,
    fields: &mut BTreeSet<(UnitId, String, Vec<String>)>,
) -> Result<()> {
    if unit.repair_scope.len() > 64
        || unit.repair_scope.windows(2).any(|pair| pair[0] >= pair[1])
        || unit.repair_scope.iter().any(|field| {
            field.is_empty()
                || field.len() > 128
                || !field.bytes().enumerate().all(|(index, byte)| {
                    byte == b'_'
                        || byte == b'-'
                        || byte.is_ascii_alphabetic()
                        || (index > 0 && byte.is_ascii_digit())
                })
        })
    {
        bail!("plan contains an invalid repair scope");
    }
    for mutation in &unit.semantic_mutations {
        validate_owner(&mutation.owner)?;
        if mutation.field_path.is_empty()
            || mutation.field_path.len() > 12
            || mutation.expected == mutation.replacement
            || !fields.insert((
                unit.unit_id.clone(),
                mutation.owner.clone(),
                mutation.field_path.clone(),
            ))
        {
            bail!("plan contains invalid or duplicate semantic mutation");
        }
    }
    if unit.sources.len() > 128 {
        bail!("plan source set is oversized");
    }
    for source in &unit.sources {
        if source.urls.is_empty()
            || source.urls.len() > 16
            || source.upstream_id.is_empty()
            || source.upstream_id.len() > 512
        {
            bail!("plan source URL set is empty or oversized");
        }
        for value in &source.urls {
            let url = Url::parse(value).context("parsing planned source URL")?;
            if url.scheme() != "https"
                || !url.username().is_empty()
                || url.password().is_some()
                || url.fragment().is_some()
            {
                bail!("planned source URL is unsafe");
            }
        }
        for host in &source.allowed_redirect_hosts {
            if host.is_empty()
                || host.len() > 253
                || host.starts_with('.')
                || host.ends_with('.')
                || !host.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'-' | b'.')
                })
            {
                bail!("planned redirect host is invalid");
            }
        }
        if let Some(verification) = &source.verification {
            validate_verification_intent(verification, &unit.unit_id)?;
        }
    }
    if unit.artifacts.len() > 128 {
        bail!("plan artifact set is oversized");
    }
    let mut artifact_ids = BTreeSet::new();
    for artifact in &unit.artifacts {
        if !artifact_ids.insert(&artifact.slot)
            || artifact.inputs.is_empty()
            || !artifact.expected_hash.starts_with("sha256-")
            || !artifact.expected_derivation.starts_with("/nix/store/")
            || !artifact.expected_derivation.ends_with(".drv")
        {
            bail!("plan contains an invalid or duplicate artifact intent");
        }
        for input in &artifact.inputs {
            if let ArtifactInput::Artifact {
                artifact: dependency,
            } = input
                && !artifact_ids.contains(dependency)
            {
                bail!("plan artifacts are not ordered by their dependency graph");
            }
        }
    }
    Ok(())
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

fn create_unit_plan(
    unit: &crate::inventory::UpdateUnit,
    discovery: &UnitDiscovery,
) -> Result<PackageUpdateUnitPlan> {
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

fn ordered_artifact_intents(unit: &crate::inventory::UpdateUnit) -> Result<Vec<ArtifactIntent>> {
    fn visit<'a>(
        id: &'a ArtifactSlotId,
        unit: &'a crate::inventory::UpdateUnit,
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

fn gate_plans(unit: &crate::inventory::UpdateUnit) -> (Vec<GateSpec>, Vec<GateSpec>) {
    let mut quick = vec![
        GateSpec {
            id: format!("format-{}", unit.unit_id),
            kind: GateKind::Format,
            argv: vec![
                "aos".to_string(),
                "fmt".to_string(),
                "--check".to_string(),
                unit.owner.clone(),
            ],
            target: None,
        },
        GateSpec {
            id: "checks-eval".to_string(),
            kind: GateKind::Eval,
            argv: vec!["aos".to_string(), "test".to_string(), "eval".to_string()],
            target: None,
        },
    ];
    for member in &unit.members {
        quick.push(GateSpec {
            id: format!("lint-{member}"),
            kind: GateKind::Lint,
            argv: vec!["aos".to_string(), "lint".to_string(), member.to_string()],
            target: None,
        });
        for target in &unit.platforms {
            quick.push(GateSpec {
                id: format!("build-{member}-{target}"),
                kind: GateKind::PackageBuild,
                argv: vec![
                    "aos".to_string(),
                    "build".to_string(),
                    member.to_string(),
                    "--target".to_string(),
                    target.clone(),
                ],
                target: Some(target.clone()),
            });
        }
    }
    quick.sort_by(|left, right| left.id.cmp(&right.id));

    // Final gates are risk-tiered: Low/Normal units verify member builds across
    // all eligible targets, repository eval, lint, and Rust tests; High/Critical
    // units additionally verify deterministic rebuilds via `nix-build --check`,
    // full repository builds across targets, and build/vm/fleet test layers.
    let mut final_gates = quick.clone();
    final_gates.push(GateSpec {
        id: "repository-rust".to_string(),
        kind: GateKind::RepositoryTest,
        argv: vec!["aos".to_string(), "test".to_string(), "rust".to_string()],
        target: None,
    });
    if matches!(
        unit.policy.risk_floor,
        RiskLevel::High | RiskLevel::Critical
    ) {
        for member in &unit.members {
            for target in &unit.platforms {
                final_gates.push(GateSpec {
                    id: format!("repeat-build-{member}-{target}"),
                    kind: GateKind::PackageBuild,
                    argv: vec![
                        "nix-build".to_string(),
                        "default.nix".to_string(),
                        "-A".to_string(),
                        format!("pkgs.{member}"),
                        "--argstr".to_string(),
                        "crossSystem".to_string(),
                        target.clone(),
                        "--no-out-link".to_string(),
                        "--check".to_string(),
                    ],
                    target: Some(target.clone()),
                });
            }
        }
        for target in &unit.platforms {
            final_gates.push(GateSpec {
                id: format!("repository-build-all-{target}"),
                kind: GateKind::RepositoryTest,
                argv: vec![
                    "aos".to_string(),
                    "build".to_string(),
                    "--all".to_string(),
                    "--target".to_string(),
                    target.clone(),
                ],
                target: Some(target.clone()),
            });
        }
        for layer in ["build", "vm", "fleet"] {
            final_gates.push(GateSpec {
                id: format!("repository-{layer}"),
                kind: GateKind::RepositoryTest,
                argv: vec!["aos".to_string(), "test".to_string(), layer.to_string()],
                target: None,
            });
        }
    }
    final_gates.sort_by(|left, right| left.id.cmp(&right.id));
    (quick, final_gates)
}

fn deduplicate_gates(gates: &mut Vec<GateSpec>) -> Result<()> {
    gates.sort_by(|left, right| left.id.cmp(&right.id));
    let mut unique: Vec<GateSpec> = Vec::with_capacity(gates.len());
    for gate in gates.drain(..) {
        if let Some(previous) = unique.last()
            && previous.id == gate.id
        {
            if previous != &gate {
                bail!("campaign assigns one gate identity to different commands");
            }
            continue;
        }
        unique.push(gate);
    }
    *gates = unique;
    Ok(())
}

const fn risk_rank(risk: RiskLevel) -> u8 {
    match risk {
        RiskLevel::Low => 0,
        RiskLevel::Normal => 1,
        RiskLevel::High => 2,
        RiskLevel::Critical => 3,
    }
}

fn validate_gates(gates: &[GateSpec], label: &str) -> Result<()> {
    if gates.is_empty() || gates.len() > 256 {
        bail!("{label} gate plan is empty or oversized");
    }
    let mut ids = BTreeSet::new();
    for gate in gates {
        let valid_program = match gate.argv.first().map(String::as_str) {
            Some("aos") => true,
            Some("nix-build") => gate.argv.iter().any(|arg| arg == "--check"),
            _ => false,
        };
        if gate.id.is_empty()
            || gate.id.len() > 128
            || !ids.insert(gate.id.as_str())
            || gate.argv.len() < 2
            || gate.argv.len() > 16
            || !valid_program
            || gate.argv.iter().any(|value| {
                value.is_empty()
                    || value.len() > 4096
                    || value
                        .bytes()
                        .any(|byte| byte == 0 || byte.is_ascii_control())
            })
        {
            bail!("{label} gate plan contains an invalid gate");
        }
    }
    Ok(())
}

/// Renders a structured source URL with per-segment percent encoding.
///
/// # Errors
///
/// Returns an error when a referenced component is absent or URL construction
/// cannot preserve the fixed HTTPS authority.
pub fn render_url(
    template: &UrlTemplate,
    targets: &BTreeMap<ComponentId, ComponentVersion>,
) -> Result<String> {
    let scheme = match template.scheme {
        UrlScheme::Https => "https",
    };
    let mut url = Url::parse(&format!("{scheme}://{}/", template.authority))?;
    let mut segments = url
        .path_segments_mut()
        .map_err(|()| anyhow::anyhow!("source URL cannot accept path segments"))?;
    segments.pop_if_empty();
    for segment in &template.path {
        let value = render_segment(segment, targets)?;
        segments.push(&value);
    }
    drop(segments);
    Ok(url.to_string())
}

fn render_segment(
    segment: &UrlSegment,
    targets: &BTreeMap<ComponentId, ComponentVersion>,
) -> Result<String> {
    match segment {
        UrlSegment::Literal { value } => Ok(value.clone()),
        UrlSegment::Parts { parts } => {
            let mut value = String::new();
            for part in parts {
                match part {
                    UrlPart::Literal { value: literal } => value.push_str(literal),
                    UrlPart::ComponentField { component, field } => {
                        let target = targets.get(component).ok_or_else(|| {
                            anyhow::anyhow!("URL references an absent component target")
                        })?;
                        value.push_str(match field {
                            ProjectionField::ComparisonVersion => &target.comparison_version,
                            ProjectionField::UpstreamId => &target.upstream_id,
                        });
                    }
                }
            }
            Ok(value)
        }
    }
}

/// Renders a [`SourceVerificationSpec`] into a frozen [`SourceVerificationIntent`].
///
/// # Errors
///
/// Returns an error when any URL template or artifact-name segment references
/// an absent component or produces an unsafe filename.
pub fn render_verification(
    spec: &SourceVerificationSpec,
    targets: &BTreeMap<ComponentId, ComponentVersion>,
) -> Result<SourceVerificationIntent> {
    match spec {
        SourceVerificationSpec::DetachedSshsig {
            signature_url_templates,
            namespace,
            trusted_keys,
        } => Ok(SourceVerificationIntent::DetachedSshsig {
            signature_urls: signature_url_templates
                .iter()
                .map(|template| render_url(template, targets))
                .collect::<Result<Vec<_>>>()?,
            namespace: namespace.clone(),
            trusted_keys: trusted_keys.clone(),
        }),
        SourceVerificationSpec::DetachedEd25519 {
            signature_url_templates,
            trusted_keys,
        } => Ok(SourceVerificationIntent::DetachedEd25519 {
            signature_urls: signature_url_templates
                .iter()
                .map(|template| render_url(template, targets))
                .collect::<Result<Vec<_>>>()?,
            trusted_keys: trusted_keys.clone(),
        }),
        SourceVerificationSpec::DetachedOpenpgp {
            signature_url_templates,
            keyring_path,
        } => Ok(SourceVerificationIntent::DetachedOpenpgp {
            signature_urls: signature_url_templates
                .iter()
                .map(|template| render_url(template, targets))
                .collect::<Result<Vec<_>>>()?,
            keyring_path: keyring_path.clone(),
        }),
        SourceVerificationSpec::SignedSha256Sums {
            manifest_url_templates,
            signature_url_templates,
            signature_format,
            namespace,
            trusted_keys,
            keyring_path,
            artifact_name,
        } => {
            let rendered_name = artifact_name
                .as_ref()
                .map(|segment| render_segment(segment, targets))
                .transpose()?;
            if let Some(name) = &rendered_name {
                validate_artifact_name(name)?;
            }
            Ok(SourceVerificationIntent::SignedSha256Sums {
                manifest_urls: manifest_url_templates
                    .iter()
                    .map(|template| render_url(template, targets))
                    .collect::<Result<Vec<_>>>()?,
                signature_urls: signature_url_templates
                    .iter()
                    .map(|template| render_url(template, targets))
                    .collect::<Result<Vec<_>>>()?,
                signature_format: *signature_format,
                namespace: namespace.clone(),
                trusted_keys: trusted_keys.clone(),
                keyring_path: keyring_path.clone(),
                artifact_name: rendered_name,
            })
        }
    }
}

fn validate_https_url_list(urls: &[String], label: &str) -> Result<()> {
    if urls.is_empty() || urls.len() > 16 {
        bail!("planned {label} URL set is empty or oversized");
    }
    for value in urls {
        let url = Url::parse(value).with_context(|| format!("parsing planned {label} URL"))?;
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            bail!("planned {label} URL is unsafe");
        }
    }
    Ok(())
}

fn validate_artifact_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 512
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.bytes().any(|byte| byte.is_ascii_control())
    {
        bail!("planned verification artifactName is invalid: {name:?}");
    }
    Ok(())
}

fn validate_verification_intent(intent: &SourceVerificationIntent, unit_id: &UnitId) -> Result<()> {
    match intent {
        SourceVerificationIntent::DetachedSshsig {
            signature_urls,
            namespace,
            trusted_keys,
        } => {
            validate_https_url_list(signature_urls, "signature")?;
            validate_sshsig_namespace(namespace, unit_id)?;
            validate_trusted_ed25519_keys(trusted_keys, unit_id)?;
        }
        SourceVerificationIntent::DetachedEd25519 {
            signature_urls,
            trusted_keys,
        } => {
            validate_https_url_list(signature_urls, "signature")?;
            validate_trusted_ed25519_keys(trusted_keys, unit_id)?;
        }
        SourceVerificationIntent::DetachedOpenpgp {
            signature_urls,
            keyring_path,
        } => {
            validate_https_url_list(signature_urls, "signature")?;
            validate_keyring_path(keyring_path, unit_id)?;
        }
        SourceVerificationIntent::SignedSha256Sums {
            manifest_urls,
            signature_urls,
            signature_format,
            namespace,
            trusted_keys,
            keyring_path,
            artifact_name,
        } => {
            validate_https_url_list(manifest_urls, "manifest")?;
            validate_https_url_list(signature_urls, "signature")?;
            match signature_format {
                ManifestSignatureFormat::Sshsig => {
                    let ns = namespace.as_deref().ok_or_else(|| {
                        anyhow::anyhow!(
                            "unit {unit_id} signed-sha256-sums with sshsig requires namespace"
                        )
                    })?;
                    validate_sshsig_namespace(ns, unit_id)?;
                    validate_trusted_ed25519_keys(trusted_keys, unit_id)?;
                    if keyring_path.is_some() {
                        bail!(
                            "unit {unit_id} signed-sha256-sums with sshsig cannot declare keyringPath"
                        );
                    }
                }
                ManifestSignatureFormat::Ed25519 => {
                    if namespace.is_some() || keyring_path.is_some() {
                        bail!(
                            "unit {unit_id} signed-sha256-sums with ed25519 cannot declare namespace or keyringPath"
                        );
                    }
                    validate_trusted_ed25519_keys(trusted_keys, unit_id)?;
                }
                ManifestSignatureFormat::Openpgp => {
                    if namespace.is_some() || !trusted_keys.is_empty() {
                        bail!(
                            "unit {unit_id} signed-sha256-sums with openpgp cannot declare namespace or trustedKeys"
                        );
                    }
                    let path = keyring_path.as_deref().ok_or_else(|| {
                        anyhow::anyhow!(
                            "unit {unit_id} signed-sha256-sums with openpgp requires keyringPath"
                        )
                    })?;
                    validate_keyring_path(path, unit_id)?;
                }
            }
            if let Some(name) = artifact_name {
                validate_artifact_name(name)?;
            }
        }
    }
    Ok(())
}

fn component_targets(
    unit: &crate::inventory::UpdateUnit,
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

fn validate_owner(owner: &str) -> Result<()> {
    let path = std::path::Path::new(owner);
    if owner.is_empty()
        || owner.len() > 4096
        || path.is_absolute()
        || !owner.starts_with("pkgs/")
        || path.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir
                    | std::path::Component::CurDir
                    | std::path::Component::RootDir
            )
        })
    {
        bail!("plan owner path is unsafe");
    }
    Ok(())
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
    use crate::inventory::{ProjectionField, UrlPart, UrlSegment};

    use super::*;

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
