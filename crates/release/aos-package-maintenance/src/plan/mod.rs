//! Immutable update plans, typed URL materialization, and semantic edit scope.
//!
//! A plan closes one selected update unit against exact inventory, discovery,
//! Git, controller, source-slot, and owner-path identities. Source downloads
//! may fill planned hash mutations later, but cannot expand their paths or
//! semantic field scope.

mod build;
mod gates;
mod render;
mod validate;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use anyhow::{Result, bail};
use aos_core::Sha256Digest;
use serde::{Deserialize, Serialize};

pub use self::build::{create_campaign_plan, create_campaign_plan_with_expedite, create_plan};
pub use self::gates::{GateKind, GateSpec};
pub use self::render::{render_url, render_verification};
use crate::envelope::{ControllerIdentity, GitObjectId};
use crate::identity::{ArtifactSlotId, CohortId, ComponentId, PlanId, SourceSlotId, UnitId};
use crate::inventory::{
    ArtifactInput, ArtifactMaterializer, ArtifactOutput, ComponentVersion, HashMode,
    ManifestSignatureFormat, RiskLevel, SourceFetcher,
};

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
