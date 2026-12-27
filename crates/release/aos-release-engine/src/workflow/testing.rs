//! Shared fixtures for porcelain unit tests.

use std::fs;
use std::path::PathBuf;

use anyhow::Result;
use aos_release_format::qualification::QualificationContract;

use super::super::config::MaintainerConfig;

/// A maintainer configuration whose referenced files live in a temporary directory.
pub(super) struct ConfigFixture {
    /// Owns every referenced file.
    pub(super) directory: tempfile::TempDir,
    /// Path of the written configuration.
    pub(super) path: PathBuf,
    /// Parsed configuration.
    pub(super) config: MaintainerConfig,
}

/// Writes a complete `andyl/experimental` configuration with a Hub staging
/// surface and a static production surface.
pub(super) fn config_fixture() -> Result<ConfigFixture> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    fs::create_dir_all(root.join("keys"))?;
    fs::create_dir_all(root.join("releases"))?;
    fs::create_dir_all(root.join("fitness"))?;
    fs::write(root.join("authorization.json"), b"{\"authorized\":true}\n")?;
    fs::write(root.join("retention.md"), b"# Retention\n")?;
    fs::write(root.join("operator.md"), b"# Operator policy\n")?;

    let single = |role: &str, key: &str| {
        format!(
            "[signer.roles.{role}]\nkey_id = \"{key}\"\npublic_key = \"{root}/keys/{key}.pub\"\n\
             verification_identity = \"slot-{key}\"\n\n",
            root = root.display()
        )
    };
    let mut text = format!(
        r#"schema_version = "aos.release.maintainer-config/v1"
work_root = "{root}/releases"
fitness_root = "{root}/fitness"
registry = "andyl/experimental"
protected_branch = "master"
contributor_authorization = "{root}/authorization.json"
retention_policy = "{root}/retention.md"
restricted_operator_policy = "{root}/operator.md"
trusted_keys = ["evidence-1={root}/keys/evidence-1.pub", "evidence-2={root}/keys/evidence-2.pub"]

[git]
name = "AOS Release"
email = "release@aos.example"

[surfaces.staging]
kind = "hub"
origin = "https://aos.staging.example"
identity = "staging-2026-09"
receipt_keys = ["staging-publication-v1={root}/keys/staging-publication-v1.pub"]
token_credential = "{root}/keys/staging-token"

[surfaces.production]
kind = "static"
origin = "file://{root}/production"
identity = "cdn-2026-09"

[signer]
executable = "/etc/aos-release/bin/signer"
provider_revision = "provider-2026-09"

[signer.roles.release-evidence]
threshold = 2
keys = [
  {{ key_id = "evidence-1", public_key = "{root}/keys/evidence-1.pub", verification_identity = "slot-1" }},
  {{ key_id = "evidence-2", public_key = "{root}/keys/evidence-2.pub", verification_identity = "slot-2" }},
]

[reviewer]
key_id = "evidence-1"
public_key = "{root}/keys/evidence-1.pub"

[alert]
program = "/etc/aos-release/bin/alert"
destination = "oncall@example.org"

"#,
        root = root.display()
    );
    for (role, key) in [
        ("registry", "registry-v1"),
        ("cache", "cache-v1"),
        ("provenance", "provenance-v1"),
        ("qualification", "qualification-v1"),
        ("channel", "channel-v1"),
        ("surface-receipt", "surface-v1"),
        ("tuf-root", "root-v1"),
        ("tuf-targets", "targets-v1"),
        ("tuf-edge", "edge-v1"),
        ("tuf-snapshot", "snapshot-v1"),
        ("tuf-timestamp", "timestamp-v1"),
    ] {
        text.push_str(&single(role, key));
    }
    let path = root.join("maintainer.toml");
    fs::write(&path, &text)?;
    let config = MaintainerConfig::parse(text.as_bytes())?;
    Ok(ConfigFixture {
        directory,
        path,
        config,
    })
}

/// Returns the repository's current qualification contract fixture.
pub(crate) fn contract() -> Result<QualificationContract> {
    let contract = qualification_fixture::contract()?;
    contract.validate()?;
    Ok(contract)
}

/// Builds a minimal valid frozen [`aos_release_format::plan::ReleasePlan`]
/// against the repository's qualification contract fixture.
pub(crate) fn sample_plan(release_id: &str) -> Result<aos_release_format::plan::ReleasePlan> {
    use aos_release_format::digest::Sha256Digest;
    use aos_release_format::inventory::{
        DERIVATION_INVENTORY_V1, DerivationInventoryV1, InventoryDecision, InventoryPackage,
        InventoryPlatformCell, PACKAGE_INVENTORY_V1, PackageInventoryV1,
    };
    use aos_release_format::plan::{
        ImagePlan, PLAN_REQUEST, PlannedArtifact, PlannedArtifactSet, PlannedSurface,
        PlanningSource, PlatformCell, ReleaseClass, ReleasePlanRequest, RequestedDestination,
        RetentionPolicy, SourceIdentity, SurfaceKind, SurfaceRole,
    };
    use aos_release_format::platform::{MatrixCell, Platform};
    use aos_release_format::qualification::change_scope::{CHANGE_SCOPE, ChangeScope};
    use aos_release_format::release_tests::QualificationPredecessor;
    use aos_release_format::signing::{SignerRequirement, SignerRole};

    let contract = contract()?;
    let signers = [
        SignerRole::Registry,
        SignerRole::Cache,
        SignerRole::Provenance,
        SignerRole::ReleaseEvidence,
        SignerRole::Qualification,
        SignerRole::Channel,
        SignerRole::SurfaceReceipt,
        SignerRole::TufRoot,
        SignerRole::TufTargets,
        SignerRole::TufEdge,
        SignerRole::TufSnapshot,
        SignerRole::TufTimestamp,
    ]
    .into_iter()
    .enumerate()
    .map(|(index, role)| SignerRequirement {
        role,
        threshold: 1,
        key_ids: vec![format!("key-{index}")],
        provider_revision: "provider-v1".to_owned(),
    })
    .collect();
    let images = vec![ImagePlan {
        system_variant: "server".to_owned(),
        platforms: Platform::LINUX
            .into_iter()
            .map(|platform| PlatformCell {
                platform,
                decision: if contract.is_deferred(platform) {
                    MatrixCell::NotApplicable {
                        rule: "deferred-platform".to_owned(),
                        reason: "deferred in contract fixture".to_owned(),
                    }
                } else {
                    MatrixCell::Artifact {
                        artifact: PlannedArtifactSet {
                            artifacts: vec![PlannedArtifact {
                                id: format!("image:server:{platform}"),
                                derivation: Some(format!(
                                    "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-aos-server-{platform}.drv"
                                )),
                                output: Some("out".to_owned()),
                                store_path: Some(format!(
                                    "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-aos-server-{platform}"
                                )),
                                source_store_paths: Vec::new(),
                            }],
                        },
                    }
                },
            })
            .collect(),
    }];
    let parsed_id = aos_release_format::version::ReleaseId::parse(release_id)?;
    let version = parsed_id.version().to_string();
    let source_tag = parsed_id.version().source_tag().to_string();
    let release_class = ReleaseClass::from_release_version(parsed_id.version());
    let request = ReleasePlanRequest {
        schema_version: PLAN_REQUEST.to_owned(),
        qualification_predecessor: Some(QualificationPredecessor {
            registry: "andyl/experimental".to_owned(),
            release_id: "release-2026.9.0-dev.20260928.1".to_owned(),
            manifest_digest: Sha256Digest::of_bytes("predecessor-manifest"),
        }),
        release_id: parsed_id.to_string(),
        version,
        release_class,
        registry: "andyl/experimental".to_owned(),
        registry_tier: None,
        registry_base_commit: "0".repeat(64),
        registry_base_generation: 1,
        first_release: false,
        source: PlanningSource {
            protected_branch: "master".to_owned(),
            source_tag: source_tag.clone(),
            contributor_authorization_digest: Sha256Digest::of_bytes("auth"),
        },
        images,
        containers: Vec::new(),
        signers,
        surfaces: vec![
            PlannedSurface {
                role: SurfaceRole::Staging,
                kind: SurfaceKind::Static,
                origin: "file:///tmp/staging".to_owned(),
                readback_origin: None,
                identity: "staging-id".to_owned(),
            },
            PlannedSurface {
                role: SurfaceRole::Production,
                kind: SurfaceKind::Static,
                origin: "file:///tmp/production".to_owned(),
                readback_origin: None,
                identity: "prod-id".to_owned(),
            },
        ],
        destinations: vec![
            RequestedDestination {
                surface: SurfaceRole::Staging,
                channel: "edge".to_owned(),
                effective: None,
            },
            RequestedDestination {
                surface: SurfaceRole::Production,
                channel: "edge".to_owned(),
                effective: None,
            },
        ],
        change_scope: Some(ChangeScope {
            schema_version: CHANGE_SCOPE.to_owned(),
            predecessor_manifest_digest: Some(Sha256Digest::of_bytes("predecessor-manifest")),
            image_affecting: true,
            container_affecting: true,
            changed_package_cells: Vec::new(),
            reason: "test fixture".to_owned(),
        }),
        profile_overrides: Vec::new(),
        retention: RetentionPolicy {
            policy_id: "retention".to_owned(),
            policy_digest: Sha256Digest::of_bytes("retention"),
            require_corresponding_source: true,
        },
        public_evidence_policy_digest: contract.digest()?,
        restricted_operator_policy_digest: Sha256Digest::of_bytes("operator"),
    };
    let inventory = PackageInventoryV1 {
        schema_version: PACKAGE_INVENTORY_V1.to_owned(),
        platforms: Platform::ALL.to_vec(),
        packages: contract
            .package_rules
            .iter()
            .map(|rule| InventoryPackage {
                name: rule.name.clone(),
                platforms: Platform::ALL
                    .into_iter()
                    .map(|platform| InventoryPlatformCell {
                        platform,
                        decision: InventoryDecision::NotApplicable {
                            rule: "test-fixture".to_owned(),
                            reason: "fixture".to_owned(),
                        },
                    })
                    .collect(),
            })
            .collect(),
    };
    let derivations = Platform::ALL
        .into_iter()
        .map(|platform| DerivationInventoryV1 {
            schema_version: DERIVATION_INVENTORY_V1.to_owned(),
            platform,
            packages: Vec::new(),
        })
        .collect::<Vec<_>>();
    request.materialize(
        &inventory,
        &derivations,
        SourceIdentity {
            commit: "a".repeat(40),
            tree_digest: Sha256Digest::of_bytes("tree"),
            protected_branch: "master".to_owned(),
            source_tag,
            contributor_authorization_digest: Sha256Digest::of_bytes("auth"),
        },
        contract,
    )
}

use aos_release_format::test_support::qualification as qualification_fixture;
