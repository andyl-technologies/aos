//! Unit tests for option conflict validation, cached inbox filtering, and scan diagnostics.

use std::collections::BTreeMap;

use anyhow::Result;
use aos_core::Sha256Digest;
use aos_package_maintenance::discovery::{
    AdvisoryFinding, AdvisoryKind, ComponentDiscovery, DiscoverySnapshotV1, UnitDiscovery,
};
use aos_package_maintenance::envelope::{
    ControllerIdentity, GitObjectFormat, GitObjectId, InventoryEnvelopeV1, RepositoryContent,
};
use aos_package_maintenance::identity::{ComponentId, FamilyId, MemberId, UnitId};
use aos_package_maintenance::inventory::{
    Classification, Component, ComponentVersion, DiscoveryProvider, Lifecycle,
    MaintenanceInventoryV1, PackageProjection, ProjectionField, ReleasePolicy, ReleaseStrategy,
    RiskLevel, UnitPolicy, UpdateUnit, VersionProjection, VersionScheme,
};
use aos_package_maintenance::presentation::CommandDisposition;
use aos_package_maintenance::workflow::DiscoveryDecision;

use super::super::{MAX_SCAN_DIAGNOSTICS, state};
use super::cache_completion::cached_completion_from_store;
use super::option_conflict;
use super::scan_completion::scan_diagnostics;
use crate::options::{
    Cli, ColorChoice, MaintainArgs, MaintainCommand, MaintainDiffArgs, MaintainReportArgs,
    MaintainStatusArgs, ProgressChoice,
};

fn sample_envelope() -> Result<InventoryEnvelopeV1> {
    let inventory = MaintenanceInventoryV1 {
        schema: aos_package_maintenance::MAINTENANCE_INVENTORY_V1.to_string(),
        units: vec![UpdateUnit {
            unit_id: UnitId::parse("zlib-1")?,
            family: FamilyId::parse("zlib")?,
            stream: "1".to_string(),
            cohort: None,
            classification: Classification::Manual,
            package: Some(PackageProjection {
                current_version: "1.3.1".to_string(),
                version_projection: VersionProjection::ComponentField {
                    component: ComponentId::parse("main")?,
                    field: ProjectionField::ComparisonVersion,
                },
            }),
            components: BTreeMap::from([(
                ComponentId::parse("main")?,
                Component {
                    current: ComponentVersion {
                        upstream_id: "v1.3.1".to_string(),
                        comparison_version: "1.3.1".to_string(),
                    },
                    primary: Some(DiscoveryProvider::GoReleases),
                    advisors: Vec::new(),
                    release_policy: ReleasePolicy {
                        strategy: ReleaseStrategy::LatestInSeries,
                        version_scheme: VersionScheme::Semver,
                        series_major: Some(1),
                        series_minor: None,
                        allow_prerelease: false,
                        minimum_age_days: 0,
                    },
                    sources: BTreeMap::new(),
                    security: None,
                },
            )]),
            artifacts: BTreeMap::new(),
            owner: "pkgs/compression/zlib.nix".to_string(),
            members: vec![MemberId::parse("zlib")?],
            platforms: vec!["x86_64-linux".to_string()],
            policy: UnitPolicy {
                lifecycle: Lifecycle::Supported,
                risk_floor: RiskLevel::Normal,
                successor_unit: None,
                repair_scope: Vec::new(),
            },
            reason: Some("manual test fixture".to_string()),
            owner_unit: None,
            owner_member: None,
            review_after: None,
        }],
    };
    let inventory_digest = Sha256Digest::of_canonical(
        aos_package_maintenance::MAINTENANCE_INVENTORY_V1,
        &inventory,
    )?;
    Ok(InventoryEnvelopeV1 {
        schema: aos_package_maintenance::MAINTENANCE_INVENTORY_ENVELOPE_V1.to_string(),
        canonical_remote: "https://github.com/example/aos.git".to_string(),
        repository_root: "/tmp/aos".to_string(),
        git_common_dir: "/tmp/aos/.git".to_string(),
        content: RepositoryContent::Clean {
            commit: GitObjectId {
                algorithm: GitObjectFormat::Sha1,
                value: "a".repeat(40),
            },
            tree: GitObjectId {
                algorithm: GitObjectFormat::Sha1,
                value: "b".repeat(40),
            },
        },
        target_evaluations: vec![aos_package_maintenance::envelope::TargetEvaluation {
            target: "x86_64-linux".to_string(),
            inventory_digest,
        }],
        controller: ControllerIdentity {
            version: "0.1.0".to_string(),
            executable_digest: Sha256Digest::of_bytes(b"aos"),
            policy_digest: Sha256Digest::of_bytes(b"policy"),
        },
        inventory_digest,
        inventory,
    })
}

#[test]
fn option_conflict_catches_incompatible_flag_combinations() {
    let mut cli = Cli {
        json: true,
        ..Cli::default()
    };
    let mut args = MaintainArgs {
        jsonl: true,
        ..MaintainArgs::default()
    };
    assert!(option_conflict(&cli, &args).is_some_and(|m| m.contains("--json")));

    cli.json = false;
    args.jsonl = false;
    args.command = Some(MaintainCommand::Report(MaintainReportArgs {
        outdated: true,
        unknown: true,
        advisory: false,
        vulnerable: false,
        license_change: false,
        family: None,
    }));
    assert!(option_conflict(&cli, &args).is_some_and(|m| m.contains("--outdated")));

    args.command = Some(MaintainCommand::Status(MaintainStatusArgs {
        run: Some("run-1".to_string()),
        active: true,
    }));
    assert!(option_conflict(&cli, &args).is_some_and(|m| m.contains("--active")));

    cli.json = true;
    args.command = Some(MaintainCommand::Diff(MaintainDiffArgs {
        run: "run-1".to_string(),
        semantic: false,
        patch: true,
    }));
    assert!(option_conflict(&cli, &args).is_some_and(|m| m.contains("--patch")));

    cli.json = false;
    args.command = None;
    args.screen_reader = true;
    cli.color = ColorChoice::Always;
    assert!(option_conflict(&cli, &args).is_some_and(|m| m.contains("--color always")));

    cli.color = ColorChoice::Never;
    cli.progress = ProgressChoice::Tty;
    assert!(option_conflict(&cli, &args).is_some_and(|m| m.contains("--progress tty")));

    cli.progress = ProgressChoice::Off;
    assert_eq!(option_conflict(&cli, &args), None);
}

#[test]
fn cached_completion_reports_missing_inventory_and_filters_cached_inbox() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = state::StateStore::open_fixture(dir.path())?;

    // Missing cached inventory requests explicit `aos maintain inventory --check`.
    let uncached = cached_completion_from_store("home", &store, None)?;
    assert_eq!(
        uncached.result.disposition,
        CommandDisposition::ActionRequired
    );
    assert_eq!(
        uncached.result.diagnostics[0].code,
        "maintain.inventory-not-cached"
    );
    assert!(!uncached.result.next_actions.is_empty());

    let envelope = sample_envelope()?;
    store.write_inventory(&envelope)?;
    let inv_digest = Sha256Digest::of_canonical(
        aos_package_maintenance::MAINTENANCE_INVENTORY_ENVELOPE_V1,
        &envelope,
    )?;
    let now = state::now_unix()?;
    let snapshot = DiscoverySnapshotV1 {
        schema: aos_package_maintenance::DISCOVERY_SNAPSHOT_V1.to_string(),
        inventory_envelope_digest: inv_digest,
        evaluated_at_unix: now,
        units: vec![UnitDiscovery {
            unit_id: "zlib-1".to_string(),
            decision: DiscoveryDecision::UpdateAvailable,
            components: vec![ComponentDiscovery {
                component: "main".to_string(),
                decision: DiscoveryDecision::UpdateAvailable,
                selected: Some(ComponentVersion {
                    upstream_id: "v1.3.2".to_string(),
                    comparison_version: "1.3.2".to_string(),
                }),
                rejected: Vec::new(),
            }],
            advisories: vec![AdvisoryFinding {
                component: "main".to_string(),
                provider: "repology".to_string(),
                project: "zlib".to_string(),
                kind: AdvisoryKind::VulnerableCurrent,
                current_version: "1.3.1".to_string(),
                candidate_versions: vec!["1.3.2".to_string()],
                current_licenses: Vec::new(),
                candidate_licenses: Vec::new(),
            }],
        }],
        observations: BTreeMap::new(),
    };
    store.write_discovery(&snapshot)?;

    let home = cached_completion_from_store("home", &store, None)?;
    assert_eq!(home.result.disposition, CommandDisposition::Success);
    assert_eq!(
        home.result
            .data
            .values
            .get("updateAvailable")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        home.result
            .data
            .values
            .get("advisoryVulnerable")
            .map(String::as_str),
        Some("1")
    );

    let filtered = cached_completion_from_store(
        "report",
        &store,
        Some(&MaintainReportArgs {
            outdated: false,
            unknown: false,
            advisory: false,
            vulnerable: true,
            license_change: false,
            family: Some("other".to_string()),
        }),
    )?;
    assert_eq!(
        filtered
            .result
            .data
            .values
            .get("unitCount")
            .map(String::as_str),
        Some("0")
    );
    Ok(())
}

#[test]
fn scan_diagnostics_caps_warnings_and_appends_limit_notice() {
    let warnings: Vec<String> = (0..=MAX_SCAN_DIAGNOSTICS + 5)
        .map(|i| format!("warning-{i}"))
        .collect();
    let diags = scan_diagnostics(&warnings);
    assert_eq!(diags.len(), MAX_SCAN_DIAGNOSTICS);
    assert_eq!(
        diags.last().map(|d| d.code.as_str()),
        Some("maintain.advisory-warning-limit")
    );
}
