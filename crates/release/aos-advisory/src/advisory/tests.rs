//! Unit tests for advisory status, checks, and rendering.

use aos_release_format::test_support::qualification as qualification_fixture;

use std::fs;
use super::*;
use super::disposition::{
    AdvisoryDispositionV1, generate_disposition, verify_disposition_files,
};
use super::inventory::{
    NativeComponentFile, NativeInventoryFile, NativePatchFile, refresh_native_inventory,
    resolve_repo_relative_path,
};
use super::nix_recipe::parse_nix_backports;
use super::snapshot::{
    AdvisoryExceptionFile, AdvisoryExceptionsFile, AdvisorySnapshotFile, NativeFindingFile,
    refresh_snapshot,
};
use crate::scan::LiveQueryConfig;
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::plan::ReleasePlan;
use aos_release_format::registry::registry_policy;
use aos_release_format::sbom::SpdxDocument;
use sha2::{Digest as _, Sha256};
use aos_package_maintenance::discovery::{AdvisoryFinding, UnitDiscovery};
use aos_package_maintenance::workflow::DiscoveryDecision;
use aos_release_format::build::{BUILD_REPORT_V1, BuildOutputEvidence, ReproducibilityResult};
use aos_release_format::inventory::PackagePublicationMetadata;
use aos_release_format::plan::{
    ImagePlan, PackagePlan, PlannedArtifact, PlannedArtifactSet, PlannedSurface, PlatformCell,
    ReleaseClass, RetentionPolicy, SourceIdentity, SurfaceKind, SurfaceRole,
};
use aos_release_format::platform::{MatrixCell, Platform};
use aos_release_format::qualification::change_scope::{CHANGE_SCOPE, ChangedPackageCell};
use aos_release_format::qualification::{ChangeScope, PackageRule};
use aos_release_format::registry::{EXPERIMENTAL_REGISTRY, MAIN_REGISTRY};
use aos_release_format::signing::{SignerRequirement, SignerRole};

struct AdvisoryFixture {
    _temp: tempfile::TempDir,
    root: PathBuf,
    patch_hash: String,
}

impl AdvisoryFixture {
    fn new() -> Result<Self> {
        let temp = tempfile::TempDir::new()?;
        let root = temp.path().to_path_buf();
        fs::create_dir_all(root.join("security/advisories"))?;
        fs::create_dir_all(root.join("pkgs/networking"))?;
        fs::create_dir_all(root.join("crates"))?;

        let patch_bytes =
            b"--- a/src/transport.c\n+++ b/src/transport.c\n@@ -1 +1 @@\n-old\n+new\n";
        let patch_hash = hex::encode(Sha256::digest(patch_bytes));
        fs::write(root.join("pkgs/networking/libssh2-fix.patch"), patch_bytes)?;
        fs::write(
            root.join("pkgs/networking/libssh2.nix"),
            format!(
                "let\n  version = \"1.11.1\";\n  backports = [\n    {{\n      identity = \"aos/fix-1\";\n      file = ./libssh2-fix.patch;\n      sha256 = \"{patch_hash}\";\n    }}\n  ];\nin version\n"
            ),
        )?;
        fs::write(
            root.join("crates/Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"libgit2-sys\"\nversion = \"0.18.8+1.9.7\"\n",
        )?;

        let fixture = Self {
            _temp: temp,
            root,
            patch_hash,
        };
        fixture.write_snapshot("2026-10-22", Vec::new())?;
        fixture.write_exceptions(vec![AdvisoryExceptionFile {
            id: "RUSTSEC-2023-0071".to_string(),
            component: "rsa@0.9.10".to_string(),
            owner: "Hub maintainers".to_string(),
            reason: "Upstream fix unavailable".to_string(),
            remediation: "Migrate off RSA".to_string(),
            expires_on: "2026-12-15".to_string(),
        }])?;
        fixture.write_inventory(&fixture.patch_hash)?;
        Ok(fixture)
    }

    fn write_snapshot(
        &self,
        generated_on: &str,
        native_findings: Vec<NativeFindingFile>,
    ) -> Result<()> {
        let snapshot = AdvisorySnapshotFile {
            schema: SNAPSHOT_SCHEMA.to_string(),
            generated_on: generated_on.to_string(),
            maximum_age_days: 31,
            rustsec_revision: "640bf5a9f06e66d8721e8772766531fe77c8630d".to_string(),
            native_findings,
        };
        fs::write(
            self.root.join(SNAPSHOT_REL_PATH),
            serde_json::to_vec_pretty(&snapshot)?,
        )?;
        Ok(())
    }

    fn write_exceptions(&self, exceptions: Vec<AdvisoryExceptionFile>) -> Result<()> {
        let file = AdvisoryExceptionsFile {
            schema: EXCEPTIONS_SCHEMA.to_string(),
            exceptions,
        };
        fs::write(
            self.root.join(EXCEPTIONS_REL_PATH),
            serde_json::to_vec_pretty(&file)?,
        )?;
        Ok(())
    }

    fn write_inventory(&self, patch_hash: &str) -> Result<()> {
        let inventory = NativeInventoryFile {
            schema: NATIVE_INVENTORY_SCHEMA.to_string(),
            components: vec![
                NativeComponentFile {
                    name: "libssh2".to_string(),
                    version: "1.11.1".to_string(),
                    kind: "nix-literal".to_string(),
                    path: Some("pkgs/networking/libssh2.nix".to_string()),
                    field: Some("version".to_string()),
                    occurrence: None,
                    lock: None,
                    package: None,
                    package_version: None,
                    patches: vec![NativePatchFile {
                        identity: "aos/fix-1".to_string(),
                        path: Some("pkgs/networking/libssh2-fix.patch".to_string()),
                        sha256: patch_hash.to_string(),
                    }],
                },
                NativeComponentFile {
                    name: "libgit2".to_string(),
                    version: "1.9.7".to_string(),
                    kind: "cargo-package".to_string(),
                    path: None,
                    field: None,
                    occurrence: None,
                    lock: Some("crates/Cargo.lock".to_string()),
                    package: Some("libgit2-sys".to_string()),
                    package_version: Some("0.18.8+1.9.7".to_string()),
                    patches: Vec::new(),
                },
            ],
        };
        fs::write(
            self.root.join(NATIVE_INVENTORY_REL_PATH),
            serde_json::to_vec_pretty(&inventory)?,
        )?;
        Ok(())
    }
}

fn test_plan_and_sbom(
    dir: &Path,
    registry: &str,
) -> Result<(PathBuf, PathBuf, Sha256Digest, Sha256Digest)> {
    let oid = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef".to_string();
    let d = |label: &str| Sha256Digest::of_bytes(label.as_bytes());
    let planned = |ids: &[String]| PlannedArtifactSet {
        artifacts: ids
            .iter()
            .map(|id| PlannedArtifact {
                id: id.clone(),
                derivation: None,
                output: None,
                store_path: None,
                source_store_paths: Vec::new(),
            })
            .collect(),
    };
    let package_cells: Vec<PlatformCell<PlannedArtifactSet>> = Platform::ALL
        .into_iter()
        .map(|platform| {
            let ids = vec![format!("package/example/{platform}")];
            PlatformCell {
                platform,
                decision: MatrixCell::Artifact {
                    artifact: planned(&ids),
                },
            }
        })
        .collect();
    let image_cells: Vec<PlatformCell<PlannedArtifactSet>> = Platform::LINUX
        .into_iter()
        .map(|platform| {
            let ids = [
                "logical-disk",
                "raw",
                "qcow2",
                "vmdk",
                "vhd",
                "uki",
                "recovery-uki",
                "recovery-bundle",
                "metadata",
            ]
            .into_iter()
            .map(|kind| format!("image/server/{platform}/{kind}"))
            .collect::<Vec<_>>();
            PlatformCell {
                platform,
                decision: MatrixCell::Artifact {
                    artifact: planned(&ids),
                },
            }
        })
        .collect();

    let mut qualification = qualification_fixture::contract()?;
    qualification.package_rules = vec![PackageRule {
        name: "example".to_string(),
        role: aos_release_format::qualification::PackageRole::GeneralCatalog,
        inherit_dependency_obligations: true,
        execution: None,
    }];

    let is_main = registry == MAIN_REGISTRY;
    let release_class = if is_main {
        ReleaseClass::Stable
    } else {
        ReleaseClass::Edge
    };
    let version = if is_main {
        "2026.10.0".to_string()
    } else {
        "2026.10.0-dev.20261022.1".to_string()
    };
    let change_scope = if is_main {
        None
    } else {
        Some(ChangeScope {
            schema_version: CHANGE_SCOPE.to_string(),
            predecessor_manifest_digest: Some(d("predecessor")),
            image_affecting: false,
            container_affecting: true,
            changed_package_cells: vec![ChangedPackageCell {
                package: "example".to_string(),
                platform: Platform::X86_64Linux,
            }],
            reason: "fixture: one package cell changed".to_string(),
        })
    };
    let tier = registry_policy(registry)?.tier();
    let requested = qualification
        .destinations_for(tier)
        .filter(|cell| {
            if is_main {
                cell.channel == "candidate" || cell.channel == "stable"
            } else {
                cell.channel == "edge"
            }
        })
        .map(|cell| aos_release_format::plan::RequestedDestination {
            surface: cell.surface,
            channel: cell.channel.clone(),
            effective: None,
        })
        .collect::<Vec<_>>();
    let destinations = aos_release_format::plan::planned_destinations(
        &qualification,
        registry,
        &requested,
        change_scope.as_ref(),
    )?;
    let channel_tuf_role = if is_main {
        SignerRole::TufStable
    } else {
        SignerRole::TufEdge
    };
    let signers = [
        SignerRole::Registry,
        SignerRole::Cache,
        SignerRole::Provenance,
        SignerRole::ReleaseEvidence,
        SignerRole::Qualification,
        SignerRole::TufRoot,
        SignerRole::TufTargets,
        channel_tuf_role,
        SignerRole::TufSnapshot,
        SignerRole::TufTimestamp,
        SignerRole::SecureBootDb,
        SignerRole::KernelModule,
        SignerRole::PcrPolicy,
        SignerRole::Channel,
    ]
    .into_iter()
    .map(|role| SignerRequirement {
        role,
        threshold: 1,
        key_ids: vec![format!("key-{role:?}").to_ascii_lowercase()],
        provider_revision: "provider-v1".to_string(),
    })
    .collect();
    let surfaces = vec![
        PlannedSurface {
            role: SurfaceRole::Staging,
            kind: SurfaceKind::Hub,
            origin: "https://aos.staging.andyl.org".to_string(),
            readback_origin: None,
            identity: "hub-staging-v1".to_string(),
        },
        PlannedSurface {
            role: SurfaceRole::Production,
            kind: SurfaceKind::Hub,
            origin: "https://aos.andyl.org".to_string(),
            readback_origin: None,
            identity: "hub-production-v1".to_string(),
        },
    ];

    let public_evidence_policy_digest = qualification.digest()?;
    let plan = ReleasePlan {
        schema_version: aos_release_format::RELEASE_PLAN.to_string(),
        qualification,
        qualification_predecessor: Some(
            aos_release_format::release_tests::QualificationPredecessor {
                registry: registry.to_string(),
                release_id: "preceding-snapshot".to_string(),
                manifest_digest: d("predecessor"),
            },
        ),
        release_id: "release-2026.10.0".to_string(),
        version: version.clone(),
        release_class,
        registry: registry.to_string(),
        registry_base_commit: oid.clone(),
        registry_base_generation: 1,
        source: SourceIdentity {
            commit: oid.clone(),
            tree_digest: d("tree"),
            protected_branch: "master".to_string(),
            source_tag: format!("release/{version}"),
            contributor_authorization_digest: d("authorization"),
        },
        packages: vec![PackagePlan {
            platform_versions: BTreeMap::new(),
            name: "example".to_string(),
            publication: Some(PackagePublicationMetadata {
                output_packages: BTreeMap::new(),
                version: "1.0.0".to_string(),
                description: "Example package".to_string(),
                homepage: None,
                license_expression: "Apache-2.0".to_string(),
                maintainers: vec!["Maintainer".to_string()],
            }),
            platforms: package_cells,
        }],
        images: vec![ImagePlan {
            system_variant: "server".to_string(),
            platforms: image_cells,
        }],
        signers,
        surfaces,
        destinations,
        change_scope,
        profile_overrides: Vec::new(),
        retention: RetentionPolicy {
            policy_id: "retention-v1".to_string(),
            policy_digest: d("retention"),
            require_corresponding_source: true,
        },
        public_evidence_policy_digest,
        restricted_operator_policy_digest: d("operator-policy"),
    };
    plan.validate()?;
    let plan_bytes = canonical::to_vec(&plan)?;
    let plan_digest = Sha256Digest::of_bytes(&plan_bytes);
    let plan_path = dir.join("plan.json");
    fs::write(&plan_path, &plan_bytes)?;

    let report = aos_release_format::build::BuildReportV1 {
        schema_version: BUILD_REPORT_V1.to_string(),
        plan_digest,
        source_commit: oid,
        outputs: vec![BuildOutputEvidence {
            id: "package/example/x86_64-linux".to_string(),
            package: "example".to_string(),
            version: "1.0.0".to_string(),
            license_expression: "Apache-2.0".to_string(),
            source_store_paths: Vec::new(),
            platform: Platform::X86_64Linux,
            derivation: "/nix/store/22222222222222222222222222222222-example.drv".to_string(),
            output: "out".to_string(),
            store_path: "/nix/store/11111111111111111111111111111111-example".to_string(),
            nar_hash: format!("sha256:{}", "a".repeat(64)),
            nar_size: 128,
            closure_size: 128,
            references: Vec::new(),
            reproducibility: ReproducibilityResult::Reproduced,
        }],
        sources: Vec::new(),
        completed_at: "2026-10-22T00:00:00Z".to_string(),
    };
    let sbom = SpdxDocument::from_build(&report);
    sbom.validate()?;
    let sbom_bytes = canonical::to_vec(&sbom)?;
    let sbom_digest = Sha256Digest::of_bytes(&sbom_bytes);
    let sbom_path = dir.join("sbom.spdx.json");
    fs::write(&sbom_path, &sbom_bytes)?;

    Ok((plan_path, sbom_path, plan_digest, sbom_digest))
}

#[test]
fn calendar_date_handles_leap_years_and_day_diffs() -> Result<()> {
    let feb_28 = CalendarDate::parse_iso("2024-02-28")?;
    let mar_01 = CalendarDate::parse_iso("2024-03-01")?;
    assert_eq!(mar_01.days_since(feb_28), 2);

    let non_leap_feb_28 = CalendarDate::parse_iso("2026-02-28")?;
    let non_leap_mar_01 = CalendarDate::parse_iso("2026-03-01")?;
    assert_eq!(non_leap_mar_01.days_since(non_leap_feb_28), 1);

    assert!(CalendarDate::parse_iso("2026-02-29").is_err());
    assert!(CalendarDate::parse_iso("2024-02-29").is_ok());
    assert!(CalendarDate::parse_iso("2026-13-01").is_err());

    let round_trip = CalendarDate::from_days_since_epoch(feb_28.days_since_epoch());
    assert_eq!(round_trip, feb_28);
    Ok(())
}

#[test]
fn status_reports_health_staleness_and_cached_repology_findings() -> Result<()> {
    let fixture = AdvisoryFixture::new()?;
    let discovery = DiscoverySnapshotV1 {
        schema: aos_package_maintenance::DISCOVERY_SNAPSHOT_V1.to_string(),
        inventory_envelope_digest: aos_core::Sha256Digest::of_bytes("inv"),
        evaluated_at_unix: 1_700_000_000,
        observations: BTreeMap::new(),
        units: vec![UnitDiscovery {
            unit_id: "openssl-4".to_string(),
            decision: DiscoveryDecision::UpdateAvailable,
            components: Vec::new(),
            advisories: vec![AdvisoryFinding {
                component: "main".to_string(),
                provider: "repology".to_string(),
                project: "openssl".to_string(),
                kind: AdvisoryKind::VulnerableCurrent,
                current_version: "4.0.3".to_string(),
                candidate_versions: vec!["4.0.4".to_string()],
                current_licenses: Vec::new(),
                candidate_licenses: Vec::new(),
            }],
        }],
    };

    let report = evaluate_status(
        &fixture.root,
        CalendarDate::parse_iso("2026-10-25")?,
        Some(&discovery),
    )?;
    assert!(!report.snapshot.stale);
    assert_eq!(report.snapshot.age_days, 3);
    assert_eq!(report.native_inventory.tracked_components, 2);
    assert_eq!(report.native_inventory.verified_patches, 1);
    assert_eq!(report.exceptions.active, 1);
    assert_eq!(report.repology_vulnerable.len(), 1);
    assert!(!report.healthy);

    // Clean discovery -> healthy.
    let clean = evaluate_status(&fixture.root, CalendarDate::parse_iso("2026-10-25")?, None)?;
    assert!(clean.healthy);

    // Stale snapshot (>31 days).
    let stale = evaluate_status(&fixture.root, CalendarDate::parse_iso("2026-11-30")?, None)?;
    assert!(stale.snapshot.stale);
    assert!(!stale.healthy);
    Ok(())
}

#[test]
fn check_enforces_freshness_expiry_and_patch_hashes() -> Result<()> {
    let fixture = AdvisoryFixture::new()?;

    // Fresh snapshot, active exception, valid patch hash.
    let ok = evaluate_check(&fixture.root, CalendarDate::parse_iso("2026-10-25")?, true);
    assert!(ok.passed, "unexpected check failures: {:?}", ok.failures);

    // Stale snapshot fails closed.
    let stale = evaluate_check(&fixture.root, CalendarDate::parse_iso("2026-11-23")?, true);
    assert!(!stale.passed);
    assert!(
        stale
            .failures
            .iter()
            .any(|f| f.code == "advisory.snapshot-stale")
    );

    // Expired exception fails closed.
    let expired = evaluate_check(&fixture.root, CalendarDate::parse_iso("2026-12-20")?, true);
    assert!(!expired.passed);
    assert!(
        expired
            .failures
            .iter()
            .any(|f| f.code == "advisory.exception-expired")
    );

    // Tampered patch file fails closed.
    fs::write(
        fixture.root.join("pkgs/networking/libssh2-fix.patch"),
        b"tampered patch bytes\n",
    )?;
    let tampered = evaluate_check(&fixture.root, CalendarDate::parse_iso("2026-10-25")?, true);
    assert!(!tampered.passed);
    assert!(
        tampered
            .failures
            .iter()
            .any(|f| f.code == "advisory.native-patch-mismatch")
    );
    Ok(())
}

#[test]
fn refresh_inventory_detects_and_updates_version_and_patch_drift() -> Result<()> {
    let fixture = AdvisoryFixture::new()?;

    // Clean check passes with no drift.
    let clean = refresh_native_inventory(&fixture.root, true)?;
    assert!(!clean.drifted);
    assert!(!clean.updated);

    // Modify patch file and Cargo.lock version.
    let new_patch_bytes = b"updated patch contents\n";
    let new_patch_hash = hex::encode(Sha256::digest(new_patch_bytes));
    fs::write(
        fixture.root.join("pkgs/networking/libssh2-fix.patch"),
        new_patch_bytes,
    )?;
    fs::write(
        fixture.root.join("pkgs/networking/libssh2.nix"),
        format!(
            "let\n  version = \"1.11.2\";\n  backports = [\n    {{\n      identity = \"aos/fix-1\";\n      file = ./libssh2-fix.patch;\n      sha256 = \"{new_patch_hash}\";\n    }}\n  ];\nin version\n"
        ),
    )?;
    fs::write(
        fixture.root.join("crates/Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"libgit2-sys\"\nversion = \"0.19.0+1.9.8\"\n",
    )?;

    // --check detects drift without modifying file.
    let drifted = refresh_native_inventory(&fixture.root, true)?;
    assert!(drifted.drifted);
    assert!(!drifted.updated);
    assert!(
        drifted
            .changes
            .iter()
            .any(|c| c.component == "libssh2" && c.field == "version")
    );
    assert!(
        drifted
            .changes
            .iter()
            .any(|c| c.component == "libssh2" && c.field.contains("sha256"))
    );
    assert!(
        drifted
            .changes
            .iter()
            .any(|c| c.component == "libgit2" && c.field == "package_version")
    );
    assert!(
        drifted
            .changes
            .iter()
            .any(|c| c.component == "libgit2" && c.field == "version" && c.observed == "1.9.8")
    );

    // Refresh in place writes updated native-inventory.json; subsequent check is clean.
    let updated = refresh_native_inventory(&fixture.root, false)?;
    assert!(updated.drifted);
    assert!(updated.updated);

    let after = refresh_native_inventory(&fixture.root, true)?;
    assert!(!after.drifted);
    Ok(())
}

#[tokio::test]
async fn generate_and_verify_disposition_round_trips_canonically() -> Result<()> {
    let fixture = AdvisoryFixture::new()?;
    let (plan_path, sbom_path, plan_digest, sbom_digest) =
        test_plan_and_sbom(&fixture.root, MAIN_REGISTRY)?;
    let output_path = fixture.root.join("advisory-disposition.json");

    // Stale snapshot must fail closed.
    let stale_err = generate_disposition(
        &fixture.root,
        &plan_path,
        &sbom_path,
        &output_path,
        CalendarDate::parse_iso("2026-11-30")?,
        "2026-11-30T00:00:00Z",
        "release-security-review",
        None,
        None,
        false,
    )
    .await;
    assert!(stale_err.is_err());
    assert!(!output_path.exists());

    // Fresh snapshot generates canonical disposition verified by both
    // `verify-disposition` and the exact `aos-release-format` canonical parser.
    let generated = generate_disposition(
        &fixture.root,
        &plan_path,
        &sbom_path,
        &output_path,
        CalendarDate::parse_iso("2026-10-25")?,
        "2026-10-25T00:00:00Z",
        "release-security-review",
        None,
        None,
        false,
    )
    .await?;
    assert_eq!(generated.plan_digest, plan_digest.to_string());
    assert_eq!(generated.sbom_digest, sbom_digest.to_string());
    assert!(generated.unresolved_advisories.is_empty());

    let raw_bytes = fs::read(&output_path)?;
    canonical::require_canonical(&raw_bytes, "advisory disposition")?;
    let parsed: AdvisoryDispositionV1 =
        canonical::from_slice(&raw_bytes, "advisory disposition")?;
    assert_eq!(parsed.schema_version, ADVISORY_DISPOSITION_V1);
    assert_eq!(parsed.plan_digest, plan_digest);
    assert_eq!(parsed.sbom_digest, sbom_digest);
    assert_eq!(parsed.sources.len(), 2);

    let verified = verify_disposition_files(&plan_path, &sbom_path, &output_path);
    assert!(
        verified.valid,
        "unexpected verify error: {:?}",
        verified.error
    );
    Ok(())
}

#[tokio::test]
async fn unresolved_advisories_fail_closed_unless_allowed_and_tier_enforced() -> Result<()> {
    let fixture = AdvisoryFixture::new()?;
    let (prod_plan, sbom_path, _, _) = test_plan_and_sbom(&fixture.root, MAIN_REGISTRY)?;
    let exp_dir = fixture.root.join("exp");
    fs::create_dir_all(&exp_dir)?;
    let (exp_plan, exp_sbom, _, _) = test_plan_and_sbom(&exp_dir, EXPERIMENTAL_REGISTRY)?;

    let osv_path = fixture.root.join("osv.json");
    fs::write(
        &osv_path,
        serde_json::to_vec(&serde_json::json!({
            "results": [{
                "packages": [{
                    "package": {
                        "name": "example",
                        "version": "1.0.0",
                        "ecosystem": "crates.io"
                    },
                    "vulnerabilities": [{
                        "id": "GHSA-0000-0000-0000"
                    }]
                }]
            }]
        }))?,
    )?;

    let output_path = fixture.root.join("draft-disposition.json");

    // Refuses without --allow-unresolved.
    assert!(
        generate_disposition(
            &fixture.root,
            &prod_plan,
            &sbom_path,
            &output_path,
            CalendarDate::parse_iso("2026-10-25")?,
            "2026-10-25T00:00:00Z",
            "release-security-review",
            Some(&osv_path),
            None,
            false,
        )
        .await
        .is_err()
    );
    assert!(!output_path.exists());

    // Succeeds as draft with --allow-unresolved, but production verify rejects it.
    let draft = generate_disposition(
        &fixture.root,
        &prod_plan,
        &sbom_path,
        &output_path,
        CalendarDate::parse_iso("2026-10-25")?,
        "2026-10-25T00:00:00Z",
        "release-security-review",
        Some(&osv_path),
        None,
        true,
    )
    .await?;
    assert!(draft.draft_with_unresolved);
    assert_eq!(
        draft.unresolved_advisories,
        vec!["crates.io:example@1.0.0: GHSA-0000-0000-0000".to_string()]
    );

    let prod_verify = verify_disposition_files(&prod_plan, &sbom_path, &output_path);
    assert!(!prod_verify.valid);
    assert!(
        prod_verify
            .error
            .as_deref()
            .is_some_and(|msg| msg.contains("unresolved"))
    );

    // On Testing tier (andyl/experimental), unresolved advisories pass verification.
    let exp_output = exp_dir.join("exp-disposition.json");
    let _ = generate_disposition(
        &fixture.root,
        &exp_plan,
        &exp_sbom,
        &exp_output,
        CalendarDate::parse_iso("2026-10-25")?,
        "2026-10-25T00:00:00Z",
        "release-security-review",
        Some(&osv_path),
        None,
        true,
    )
    .await?;
    let exp_verify = verify_disposition_files(&exp_plan, &exp_sbom, &exp_output);
    assert!(
        exp_verify.valid,
        "unexpected exp verify error: {:?}",
        exp_verify.error
    );

    // Non-canonical JSON or mismatched SBOM fails verify-disposition closed.
    let pretty_path = exp_dir.join("pretty.json");
    let parsed: serde_json::Value = serde_json::from_slice(&fs::read(&exp_output)?)?;
    fs::write(&pretty_path, serde_json::to_vec_pretty(&parsed)?)?;
    assert!(!verify_disposition_files(&exp_plan, &exp_sbom, &pretty_path).valid);
    assert!(!verify_disposition_files(&prod_plan, &exp_sbom, &exp_output).valid);
    Ok(())
}

#[test]
fn refresh_snapshot_validates_sha_exceptions_and_writes_cleanly() -> Result<()> {
    let fixture = AdvisoryFixture::new()?;
    let new_rev = "1111111111111111111111111111111111111111";

    // Invalid commit SHA fails closed.
    assert!(
        refresh_snapshot(
            &fixture.root,
            CalendarDate::parse_iso("2026-10-25")?,
            Some("not-a-sha"),
            None,
            true,
        )
        .is_err()
    );

    // --check detects date & rev changes without modifying snapshot.json.
    let checked = refresh_snapshot(
        &fixture.root,
        CalendarDate::parse_iso("2026-10-25")?,
        Some(new_rev),
        None,
        true,
    )?;
    assert!(checked.changed);
    assert!(!checked.updated);
    assert!(checked.issues.is_empty());
    assert!(
        checked
            .warnings
            .iter()
            .any(|w| w.contains("tests/advisory-gate/default.nix"))
    );

    // Applying refresh updates snapshot.json atomically.
    let applied = refresh_snapshot(
        &fixture.root,
        CalendarDate::parse_iso("2026-10-25")?,
        Some(new_rev),
        None,
        false,
    )?;
    assert!(applied.updated);
    let (reloaded, _) = load_snapshot(&fixture.root)?;
    assert_eq!(reloaded.generated_on, "2026-10-25");
    assert_eq!(reloaded.rustsec_revision, new_rev);

    // Target date after an exception's expiry reports consistency issue and refuses write.
    let conflicted = refresh_snapshot(
        &fixture.root,
        CalendarDate::parse_iso("2026-12-20")?,
        None,
        None,
        false,
    )?;
    assert!(!conflicted.issues.is_empty());
    assert!(!conflicted.updated);
    let (unchanged, _) = load_snapshot(&fixture.root)?;
    assert_eq!(unchanged.generated_on, "2026-10-25");
    Ok(())
}

#[tokio::test]
async fn generate_disposition_live_merges_osv_and_self_verifies() -> Result<()> {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let fixture = AdvisoryFixture::new()?;
    let (plan_path, sbom_path, plan_digest, sbom_digest) =
        test_plan_and_sbom(&fixture.root, MAIN_REGISTRY)?;

    let report_vuln = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&report_vuln);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let osv_base = format!("http://{}", listener.local_addr()?);
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let flag = Arc::clone(&flag);
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let body = if first.starts_with("POST /v1/querybatch") {
                    if flag.load(Ordering::SeqCst) {
                        serde_json::json!({
                            "results": [{ "vulns": [{ "id": "OSV-2026-LIVE-1" }] }]
                        })
                        .to_string()
                    } else {
                        serde_json::json!({ "results": [{}] }).to_string()
                    }
                } else if first.starts_with("GET /v1/vulns/OSV-2026-LIVE-1") {
                    serde_json::json!({
                        "id": "OSV-2026-LIVE-1",
                        "aliases": ["CVE-2026-8888"],
                        "summary": "Live OSV finding on example@1.0.0",
                        "database_specific": {"severity": "HIGH"},
                        "affected": [{
                            "package": {"name": "example", "ecosystem": "crates.io"},
                            "ranges": [{"events": [{"fixed": "1.0.1"}]}]
                        }]
                    })
                    .to_string()
                } else {
                    "{}".to_string()
                };
                let raw = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(raw.as_bytes()).await;
            });
        }
    });

    let live = LiveQueryConfig::new(Some(&osv_base), false, None, "AOS_GITHUB_READ_TOKEN");
    let output_path = fixture.root.join("live-disposition.json");

    // 1. Clean live scan generates canonical verified disposition with `osv-live` source.
    let generated = generate_disposition(
        &fixture.root,
        &plan_path,
        &sbom_path,
        &output_path,
        CalendarDate::parse_iso("2026-10-25")?,
        "2026-10-25T00:00:00Z",
        "release-security-review",
        None,
        Some(&live),
        false,
    )
    .await?;
    assert_eq!(generated.plan_digest, plan_digest.to_string());
    assert_eq!(generated.sbom_digest, sbom_digest.to_string());
    assert!(generated.sources.iter().any(|s| s.name == "osv-live"));
    let verified = verify_disposition_files(&plan_path, &sbom_path, &output_path);
    assert!(
        verified.valid,
        "unexpected verify error: {:?}",
        verified.error
    );

    // 2. Live vulnerability without exception fails closed.
    report_vuln.store(true, Ordering::SeqCst);
    let blocked_out = fixture.root.join("blocked-live-disposition.json");
    assert!(
        generate_disposition(
            &fixture.root,
            &plan_path,
            &sbom_path,
            &blocked_out,
            CalendarDate::parse_iso("2026-10-25")?,
            "2026-10-25T00:00:00Z",
            "release-security-review",
            None,
            Some(&live),
            false,
        )
        .await
        .is_err()
    );
    assert!(!blocked_out.exists());

    // 3. Adding a bounded exception matching the CVE alias allows generation to pass.
    fixture.write_exceptions(vec![AdvisoryExceptionFile {
        id: "CVE-2026-8888".to_string(),
        component: "example@1.0.0".to_string(),
        owner: "Security team".to_string(),
        reason: "Mitigated pending upstream release".to_string(),
        remediation: "Upgrade example to 1.0.1".to_string(),
        expires_on: "2026-12-15".to_string(),
    }])?;
    let excepted = generate_disposition(
        &fixture.root,
        &plan_path,
        &sbom_path,
        &blocked_out,
        CalendarDate::parse_iso("2026-10-25")?,
        "2026-10-25T00:00:00Z",
        "release-security-review",
        None,
        Some(&live),
        false,
    )
    .await?;
    assert!(excepted.unresolved_advisories.is_empty());
    assert!(verify_disposition_files(&plan_path, &sbom_path, &blocked_out).valid);

    server.abort();
    Ok(())
}

#[cfg(unix)]
#[test]
fn resolve_repo_relative_path_rejects_broken_and_parent_escaping_symlinks() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let repo = dir.path().join("repo");
    let outside = dir.path().join("outside");
    fs::create_dir_all(repo.join("pkgs"))?;
    fs::create_dir_all(&outside)?;

    // Broken symlink directly pointing outside the repo.
    std::os::unix::fs::symlink(outside.join("missing.patch"), repo.join("pkgs/broken.patch"))?;
    assert!(resolve_repo_relative_path(&repo, "pkgs/broken.patch", "patch").is_err());

    // Symlinked directory pointing outside the repo with a nonexistent child file.
    std::os::unix::fs::symlink(&outside, repo.join("pkgs/escape-dir"))?;
    assert!(resolve_repo_relative_path(&repo, "pkgs/escape-dir/new.patch", "patch").is_err());

    // Nonexistent regular path inside the repo is allowed.
    let inside = resolve_repo_relative_path(&repo, "pkgs/future.patch", "patch")?;
    assert!(inside.starts_with(repo.canonicalize()?));
    Ok(())
}

#[test]
fn parse_nix_backports_handles_nested_attrsets_and_interpolations() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let repo = dir.path();
    fs::create_dir_all(repo.join("pkgs/demo"))?;
    fs::write(repo.join("pkgs/demo/fix.patch"), b"patch")?;
    let recipe = repo.join("pkgs/demo/default.nix");
    fs::write(
        &recipe,
        r#"
let
  tag = "v1";
  backports = [
{
  identity = "aos/nested-fix";
  file = ./fix.patch;
  sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  meta = {
    note = "applies to ${tag}";
  };
}
  ];
in backports
"#,
    )?;

    let parsed = parse_nix_backports(&recipe, repo)?;
    let bp = parsed
        .get("aos/nested-fix")
        .expect("nested attrset backport should be parsed");
    assert_eq!(bp.relative_path, "pkgs/demo/fix.patch");
    assert_eq!(
        bp.sha256.as_deref(),
        Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    );

    // Escaping backport path must fail closed even when nonexistent.
    let escaping_recipe = repo.join("pkgs/demo/escape.nix");
    fs::write(
        &escaping_recipe,
        r#"[ { identity = "aos/escape"; file = ../../../outside.patch; } ]"#,
    )?;
    assert!(parse_nix_backports(&escaping_recipe, repo).is_err());
    Ok(())
}
