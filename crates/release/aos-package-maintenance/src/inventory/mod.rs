//! Closed package-maintenance inventory and structural validation.
//!
//! The canonical JSON shape is rooted at `aos.maintenance-inventory/v1` and
//! contains only primitive policy data. It cannot contain executable hooks,
//! derivations, filesystem paths outside the repository, or ambient state.

mod artifact;
mod source;
mod url;
mod validate;

use std::collections::BTreeMap;

use anyhow::Result;
use aos_core::limits::JsonLimits;
use serde::{Deserialize, Serialize};

pub use self::artifact::{
    ArtifactInput, ArtifactMaterializer, ArtifactOutput, ArtifactOutputFormat, ArtifactSlot,
    ArtifactTransformation,
};
pub use self::source::{
    HashMode, ManifestSignatureFormat, SourceFetcher, SourceSlot, SourceVerificationSpec,
    validate_keyring_path, validate_sshsig_namespace, validate_trusted_ed25519_keys,
};
pub use self::url::{UrlPart, UrlScheme, UrlSegment, UrlTemplate};
pub(crate) use self::validate::validate_owner;
use crate::identity::{ArtifactSlotId, CohortId, ComponentId, FamilyId, MemberId, SourceSlotId, UnitId};

/// Resource limits for one canonical maintenance inventory.
pub const INVENTORY_LIMITS: JsonLimits = JsonLimits {
    max_bytes: 16 * 1024 * 1024,
    max_depth: 32,
    max_items: 250_000,
    max_string_bytes: 64 * 1024,
};

/// Contains every maintenance unit emitted by pure Nix evaluation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MaintenanceInventoryV1 {
    /// Selects the exact closed inventory schema.
    pub schema: String,
    /// Lists update units in canonical identifier order.
    pub units: Vec<UpdateUnit>,
}

impl MaintenanceInventoryV1 {
    /// Decodes and validates a bounded inventory document.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, ambiguous, oversized, incompatible, or
    /// structurally invalid inventory data.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let inventory: Self = INVENTORY_LIMITS.decode(bytes, "maintenance inventory")?;
        inventory.validate()?;
        Ok(inventory)
    }

    /// Validates schema identity, ordering, uniqueness, and unit references.
    ///
    /// # Errors
    ///
    /// Returns an error when the schema is incompatible or any unit violates
    /// the closed structural contract.
    pub fn validate(&self) -> Result<()> {
        validate::validate_inventory(self)
    }
}

/// Describes one independently scheduled update unit.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UpdateUnit {
    /// Stable unit identity, including a concurrent stream suffix when needed.
    pub unit_id: UnitId,
    /// Stable upstream family identity shared by concurrent streams.
    pub family: FamilyId,
    /// Maintained major, minor, LTS, channel, or VCS lineage.
    pub stream: String,
    /// Explicit atomic campaign association; never inferred from family names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cohort: Option<CohortId>,
    /// Determines whether and how the controller may schedule the unit.
    pub classification: Classification,
    /// Maps component versions to the package version exposed by AOS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<PackageProjection>,
    /// Independently versioned upstream components keyed by stable identity.
    pub components: BTreeMap<ComponentId, Component>,
    /// Generated fixed-output artifacts updated after their declared inputs.
    #[serde(default)]
    pub artifacts: BTreeMap<ArtifactSlotId, ArtifactSlot>,
    /// Normalized repository-relative source file owning the contract.
    pub owner: String,
    /// AOS package outputs updated atomically by this unit.
    pub members: Vec<MemberId>,
    /// Explicit supported Nix platforms.
    pub platforms: Vec<String>,
    /// Lifecycle and minimum-risk policy.
    pub policy: UnitPolicy,
    /// Human reason required for manual and frozen units.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Owning update unit required for generated and alias roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_unit: Option<UnitId>,
    /// Owning package member required for generated and alias roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_member: Option<MemberId>,
    /// Review date required for an intentionally frozen unit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_after: Option<String>,
}

/// Classifies the controller authority available for an update unit.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Classification {
    /// Deterministic materialization may proceed within the approved contract.
    Automatic,
    /// Deterministic work may proceed but repair or review is expected.
    Assisted,
    /// The controller reports the unit but does not schedule writes.
    Manual,
    /// The unit intentionally remains pinned until an explicit review.
    Frozen,
    /// The package is generated by another declared owner unit.
    Generated,
    /// The package is an alias of another declared owner unit.
    Alias,
    /// The package is AOS-owned without an independent upstream release.
    Local,
}

/// Projects a complete component vector to one AOS package version.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PackageProjection {
    /// Current AOS derivation and registry version.
    pub current_version: String,
    /// Closed projection rule for candidate component vectors.
    pub version_projection: VersionProjection,
}

/// Selects the component field used as the package version.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum VersionProjection {
    /// Copies one component's comparison or upstream identity field.
    ComponentField {
        /// Component providing the projected value.
        component: ComponentId,
        /// Exact component field selected for projection.
        field: ProjectionField,
    },
}

/// Names a component value that may become the package version.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ProjectionField {
    /// Uses the normalized value consumed by version ordering.
    ComparisonVersion,
    /// Uses the exact provider release, tag, or ref identity.
    UpstreamId,
}

/// Describes one independently discovered and selected upstream component.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Component {
    /// Current exact and comparison identities.
    pub current: ComponentVersion,
    /// Authoritative direct-provider discovery adapter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary: Option<DiscoveryProvider>,
    /// Non-authoritative advisory provider adapters.
    #[serde(default)]
    pub advisors: Vec<DiscoveryProvider>,
    /// Candidate selection and ordering policy.
    pub release_policy: ReleasePolicy,
    /// Source slots updated atomically for this component.
    pub sources: BTreeMap<SourceSlotId, SourceSlot>,
    /// Optional declarative security identities and advisory source preferences.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<aos_assessment::model::ComponentSecurity>,
}

/// Preserves exact and normalized forms of one upstream version.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ComponentVersion {
    /// Exact release, tag, revision, or ref identity supplied by upstream.
    pub upstream_id: String,
    /// Normalized value interpreted by the declared version scheme.
    pub comparison_version: String,
}

/// Selects a deterministic upstream discovery adapter.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "provider",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum DiscoveryProvider {
    /// Enumerates stable source releases from Go's official download feed.
    GoReleases,
    /// Enumerates published releases from one GitHub repository.
    GithubReleases {
        /// Repository in `owner/name` form.
        repository: String,
        /// Literal prefix removed before version normalization.
        #[serde(default)]
        tag_prefix: String,
    },
    /// Enumerates tags from one GitHub repository with pagination proof.
    GithubTags {
        /// Repository in `owner/name` form.
        repository: String,
        /// Literal prefix removed before version normalization.
        #[serde(default)]
        tag_prefix: String,
    },
    /// Advises using an explicitly mapped Repology project.
    Repology {
        /// Exact Repology project identifier.
        project: String,
    },
}

/// Determines how a newer component candidate is selected.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ReleasePolicy {
    /// Stream selection strategy.
    pub strategy: ReleaseStrategy,
    /// Version parser and ordering scheme.
    pub version_scheme: VersionScheme,
    /// Optional required major series for concurrent streams.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub series_major: Option<u64>,
    /// Optional required minor series for packages with minor compatibility lines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub series_minor: Option<u64>,
    /// Allows prerelease candidates when true.
    #[serde(default)]
    pub allow_prerelease: bool,
    /// Minimum elapsed days since provider publication or first observation.
    #[serde(default)]
    pub minimum_age_days: u32,
}

/// Selects the release window applied to provider records.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReleaseStrategy {
    /// Selects the newest accepted version within the declared series.
    LatestInSeries,
    /// Selects the newest accepted version from an exact provider channel.
    Channel,
    /// Selects a descendant revision within a pinned VCS lineage.
    VcsLineage,
}

/// Selects the parser and ordering semantics for comparison versions.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VersionScheme {
    /// Uses Semantic Versioning precedence.
    Semver,
    /// Uses dotted numeric component ordering without SemVer metadata.
    Numeric,
    /// Uses an adapter-defined opaque channel order.
    Provider,
}

/// Defines lifecycle and minimum risk for one unit.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UnitPolicy {
    /// Current maintenance lifecycle.
    pub lifecycle: Lifecycle,
    /// Minimum risk classification before derived escalation.
    pub risk_floor: RiskLevel,
    /// Optional succeeding unit for concurrent-stream reporting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub successor_unit: Option<UnitId>,
    /// Package-builder attribute values an accepted repair may change.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repair_scope: Vec<String>,
}

/// Describes the supported lifetime of an update stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Lifecycle {
    /// Receives normal upstream updates.
    Supported,
    /// Receives only security-relevant updates.
    SecurityOnly,
    /// Is pinned pending an explicit review.
    Frozen,
    /// Is being removed through a human-planned migration.
    Retiring,
}

/// Orders minimum review and validation scrutiny.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RiskLevel {
    /// Conventional leaf update with limited impact.
    Low,
    /// Ordinary update requiring standard review and gates.
    Normal,
    /// Broad or sensitive update requiring expanded gates.
    High,
    /// Exceptional update requiring named specialist review.
    Critical,
}

#[cfg(test)]
mod tests {
    use aos_core::json;
    use serde_json::json;

    use super::*;
    use crate::MAINTENANCE_INVENTORY_V1;

    fn canary() -> serde_json::Value {
        json!({
            "schema": MAINTENANCE_INVENTORY_V1,
            "units": [{
                "unitId": "zlib-1",
                "family": "zlib",
                "stream": "1",
                "classification": "automatic",
                "package": {
                    "currentVersion": "1.3.1",
                    "versionProjection": {
                        "kind": "component-field",
                        "component": "main",
                        "field": "comparisonVersion"
                    }
                },
                "components": {
                    "main": {
                        "current": {"upstreamId": "v1.3.1", "comparisonVersion": "1.3.1"},
                        "primary": {"provider": "github-tags", "repository": "madler/zlib", "tagPrefix": "v"},
                        "advisors": [{"provider": "repology", "project": "zlib"}],
                        "releasePolicy": {
                            "strategy": "latest-in-series",
                            "versionScheme": "semver",
                            "seriesMajor": 1,
                            "allowPrerelease": false,
                            "minimumAgeDays": 3
                        },
                        "sources": {
                            "source": {
                                "fetcher": "fetchurl",
                                "derivation": "/nix/store/00000000000000000000000000000000-source.drv",
                                "urlTemplates": [{
                                    "scheme": "https",
                                    "authority": "zlib.net",
                                    "path": [
                                        {"kind": "literal", "value": "fossils"},
                                        {"kind": "parts", "parts": [
                                            {"kind": "literal", "value": "zlib-"},
                                            {"kind": "component-field", "component": "main", "field": "comparisonVersion"},
                                            {"kind": "literal", "value": ".tar.gz"}
                                        ]}
                                    ]
                                }],
                                "hash": "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                                "hashMode": "flat",
                                "allowedRedirectHosts": ["zlib.net"]
                            }
                        }
                    }
                },
                "artifacts": {},
                "owner": "pkgs/compression/zlib.nix",
                "members": ["zlib"],
                "platforms": ["aarch64-linux", "x86_64-linux"],
                "policy": {"lifecycle": "supported", "riskFloor": "normal"}
            }]
        })
    }

    #[test]
    fn conventional_inventory_round_trips_canonically() -> Result<()> {
        let bytes = json::canonical_json(&canary())?;
        let inventory = MaintenanceInventoryV1::from_slice(&bytes)?;
        assert_eq!(json::to_vec(&inventory)?, bytes);
        Ok(())
    }

    #[test]
    fn inventory_rejects_unknown_fields_and_incompatible_schema() -> Result<()> {
        let mut unknown = canary();
        unknown["extra"] = json!(true);
        assert!(MaintenanceInventoryV1::from_slice(&json::canonical_json(&unknown)?).is_err());

        let mut incompatible = canary();
        incompatible["schema"] = json!("aos.maintenance-inventory/v2");
        assert!(MaintenanceInventoryV1::from_slice(&json::canonical_json(&incompatible)?).is_err());
        Ok(())
    }

    #[test]
    fn concurrent_streams_are_distinct_but_duplicate_streams_fail() -> Result<()> {
        let mut inventory = canary();
        let mut second = inventory["units"][0].clone();
        second["unitId"] = json!("zlib-2");
        second["stream"] = json!("2");
        inventory["units"]
            .as_array_mut()
            .ok_or_else(|| anyhow::anyhow!("units fixture"))?
            .push(second.clone());
        assert!(MaintenanceInventoryV1::from_slice(&json::canonical_json(&inventory)?).is_ok());

        second["unitId"] = json!("zlib-3");
        second["stream"] = json!("1");
        inventory["units"]
            .as_array_mut()
            .ok_or_else(|| anyhow::anyhow!("units fixture"))?[1] = second;
        assert!(MaintenanceInventoryV1::from_slice(&json::canonical_json(&inventory)?).is_err());
        Ok(())
    }

    #[test]
    fn cohorts_are_explicit_multi_unit_platform_compatible_sets() -> Result<()> {
        let mut singleton = canary();
        singleton["units"][0]["cohort"] = json!("zlib-suite");
        assert!(MaintenanceInventoryV1::from_slice(&json::canonical_json(&singleton)?).is_err());

        let mut campaign = singleton;
        let mut second = campaign["units"][0].clone();
        second["unitId"] = json!("zlib-2");
        second["stream"] = json!("2");
        campaign["units"]
            .as_array_mut()
            .ok_or_else(|| anyhow::anyhow!("units fixture"))?
            .push(second);
        assert!(MaintenanceInventoryV1::from_slice(&json::canonical_json(&campaign)?).is_ok());

        campaign["units"][1]["platforms"] = json!(["x86_64-linux"]);
        assert!(MaintenanceInventoryV1::from_slice(&json::canonical_json(&campaign)?).is_err());
        Ok(())
    }

    #[test]
    fn automatic_units_require_primary_source_and_safe_owner() -> Result<()> {
        let mut missing = canary();
        missing["units"][0]["components"]["main"]
            .as_object_mut()
            .ok_or_else(|| anyhow::anyhow!("component fixture"))?
            .remove("primary");
        assert!(MaintenanceInventoryV1::from_slice(&json::canonical_json(&missing)?).is_err());

        let mut escaped = canary();
        escaped["units"][0]["owner"] = json!("pkgs/../secrets.nix");
        assert!(MaintenanceInventoryV1::from_slice(&json::canonical_json(&escaped)?).is_err());
        Ok(())
    }

    #[test]
    fn minor_series_requires_an_explicit_major_series() -> Result<()> {
        let mut inventory = canary();
        let policy = &mut inventory["units"][0]["components"]["main"]["releasePolicy"];
        policy
            .as_object_mut()
            .ok_or_else(|| anyhow::anyhow!("release policy fixture"))?
            .remove("seriesMajor");
        policy["seriesMinor"] = json!(27);

        assert!(MaintenanceInventoryV1::from_slice(&json::canonical_json(&inventory)?).is_err());
        Ok(())
    }

    #[test]
    fn artifact_graph_is_closed_acyclic_and_script_safe() -> Result<()> {
        let mut inventory = canary();
        inventory["units"][0]["artifacts"] = json!({
            "goModules": {
                "inputs": [{"kind": "source", "component": "main", "slot": "source"}],
                "hash": "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "derivation": "/nix/store/11111111111111111111111111111111-go-modules.drv",
                "materializer": {
                    "kind": "go-modules",
                    "sourceRoot": ".",
                    "moduleRoots": ["."],
                    "builder": "fetchGoModules/v1"
                },
                "outputs": []
            },
            "npmModules": {
                "inputs": [{"kind": "artifact", "artifact": "goModules"}],
                "hash": "sha256-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
                "derivation": "/nix/store/22222222222222222222222222222222-npm-modules.drv",
                "materializer": {
                    "kind": "npm-deps",
                    "sourceRoot": ".",
                    "manifest": "pkgs/example/package.json",
                    "lockfile": "pkgs/example/package-lock.json",
                    "lifecycleScripts": false,
                    "builder": "fetchNpmDeps/v1"
                },
                "outputs": []
            }
        });
        assert!(MaintenanceInventoryV1::from_slice(&json::canonical_json(&inventory)?).is_ok());

        inventory["units"][0]["artifacts"]["goModules"]["inputs"] =
            json!([{"kind": "artifact", "artifact": "npmModules"}]);
        assert!(MaintenanceInventoryV1::from_slice(&json::canonical_json(&inventory)?).is_err());

        inventory["units"][0]["artifacts"]["goModules"]["inputs"] =
            json!([{"kind": "source", "component": "main", "slot": "source"}]);
        inventory["units"][0]["artifacts"]["npmModules"]["materializer"]["lifecycleScripts"] =
            json!(true);
        assert!(MaintenanceInventoryV1::from_slice(&json::canonical_json(&inventory)?).is_err());
        Ok(())
    }

    #[test]
    fn frozen_local_and_alias_roles_are_explicit() -> Result<()> {
        let mut frozen = canary();
        frozen["units"][0]["classification"] = json!("frozen");
        frozen["units"][0]["reason"] = json!("bootstrap compatibility");
        assert!(MaintenanceInventoryV1::from_slice(&json::canonical_json(&frozen)?).is_err());
        frozen["units"][0]["reviewAfter"] = json!("2027-01-01");
        assert!(MaintenanceInventoryV1::from_slice(&json::canonical_json(&frozen)?).is_ok());

        let mut local = canary();
        local["units"][0]["classification"] = json!("local");
        local["units"][0]
            .as_object_mut()
            .ok_or_else(|| anyhow::anyhow!("unit fixture"))?
            .remove("package");
        local["units"][0]["components"] = json!({});
        assert!(MaintenanceInventoryV1::from_slice(&json::canonical_json(&local)?).is_ok());

        let mut alias_inventory = canary();
        let mut alias = alias_inventory["units"][0].clone();
        alias["unitId"] = json!("zlib-alias");
        alias["stream"] = json!("alias-default");
        alias["classification"] = json!("alias");
        alias["members"] = json!(["zlib-default"]);
        alias["ownerUnit"] = json!("zlib-1");
        alias["ownerMember"] = json!("zlib");
        alias["components"] = json!({});
        alias
            .as_object_mut()
            .ok_or_else(|| anyhow::anyhow!("alias fixture"))?
            .remove("package");
        alias_inventory["units"]
            .as_array_mut()
            .ok_or_else(|| anyhow::anyhow!("units fixture"))?
            .push(alias);
        assert!(
            MaintenanceInventoryV1::from_slice(&json::canonical_json(&alias_inventory)?).is_ok()
        );
        Ok(())
    }

    #[test]
    fn source_verification_specs_validate_and_fail_closed_on_malformed_inputs() -> Result<()> {
        let sig_template = json!({
            "scheme": "https",
            "authority": "zlib.net",
            "path": [
                {"kind": "literal", "value": "fossils"},
                {"kind": "parts", "parts": [
                    {"kind": "literal", "value": "zlib-"},
                    {"kind": "component-field", "component": "main", "field": "comparisonVersion"},
                    {"kind": "literal", "value": ".tar.gz.sshsig"}
                ]}
            ]
        });
        let manifest_template = json!({
            "scheme": "https",
            "authority": "zlib.net",
            "path": [{"kind": "literal", "value": "SHA256SUMS"}]
        });
        let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockTestKeyMaterial0123456789ABCDEF";

        // Valid detached SSHSIG.
        let mut sshsig = canary();
        sshsig["units"][0]["components"]["main"]["sources"]["source"]["verification"] = json!({
            "kind": "detached-sshsig",
            "signatureUrlTemplates": [sig_template],
            "namespace": "file",
            "trustedKeys": [key]
        });
        let bytes = json::canonical_json(&sshsig)?;
        let decoded = MaintenanceInventoryV1::from_slice(&bytes)?;
        assert_eq!(json::to_vec(&decoded)?, bytes);

        // Valid signed SHA256SUMS manifest with explicit artifactName segment.
        let mut sums = canary();
        sums["units"][0]["components"]["main"]["sources"]["source"]["verification"] = json!({
            "kind": "signed-sha256-sums",
            "manifestUrlTemplates": [manifest_template],
            "signatureUrlTemplates": [sig_template],
            "signatureFormat": "sshsig",
            "namespace": "file",
            "trustedKeys": [key],
            "artifactName": {
                "kind": "parts",
                "parts": [
                    {"kind": "literal", "value": "zlib-"},
                    {"kind": "component-field", "component": "main", "field": "comparisonVersion"},
                    {"kind": "literal", "value": ".tar.gz"}
                ]
            }
        });
        assert!(MaintenanceInventoryV1::from_slice(&json::canonical_json(&sums)?).is_ok());

        // Valid detached OpenPGP.
        let mut openpgp = canary();
        openpgp["units"][0]["components"]["main"]["sources"]["source"]["verification"] = json!({
            "kind": "detached-openpgp",
            "signatureUrlTemplates": [sig_template],
            "keyringPath": "pkgs/compression/zlib-release.asc"
        });
        assert!(MaintenanceInventoryV1::from_slice(&json::canonical_json(&openpgp)?).is_ok());

        // Empty trustedKeys must fail closed.
        let mut bad_keys = sshsig.clone();
        bad_keys["units"][0]["components"]["main"]["sources"]["source"]["verification"]["trustedKeys"] =
            json!([]);
        assert!(MaintenanceInventoryV1::from_slice(&json::canonical_json(&bad_keys)?).is_err());

        // Escaping keyringPath must fail closed.
        let mut bad_keyring = openpgp.clone();
        bad_keyring["units"][0]["components"]["main"]["sources"]["source"]["verification"]["keyringPath"] =
            json!("../secrets.asc");
        assert!(MaintenanceInventoryV1::from_slice(&json::canonical_json(&bad_keyring)?).is_err());

        // Mismatched SignedSha256Sums fields (openpgp with trustedKeys) must fail closed.
        let mut mismatched = sums;
        mismatched["units"][0]["components"]["main"]["sources"]["source"]["verification"]["signatureFormat"] =
            json!("openpgp");
        assert!(MaintenanceInventoryV1::from_slice(&json::canonical_json(&mismatched)?).is_err());
        Ok(())
    }
}
