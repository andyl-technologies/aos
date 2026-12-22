//! Unit tests for calendar dates, advisory status/checks, inventory refresh, and Nix backport parsing.

use super::*;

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

#[cfg(unix)]
#[test]
fn resolve_repo_relative_path_rejects_broken_and_parent_escaping_symlinks() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let repo = dir.path().join("repo");
    let outside = dir.path().join("outside");
    fs::create_dir_all(repo.join("pkgs"))?;
    fs::create_dir_all(&outside)?;

    // Broken symlink directly pointing outside the repo.
    std::os::unix::fs::symlink(
        outside.join("missing.patch"),
        repo.join("pkgs/broken.patch"),
    )?;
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
