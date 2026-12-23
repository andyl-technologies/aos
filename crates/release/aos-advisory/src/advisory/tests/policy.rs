//! Unit tests for the pinned advisory policy gate (`checks.advisories`).

use super::*;

/// Fixture mirroring the pinned gate input layout used by `checks.advisories`.
struct PinnedGateFixture {
    _temp: tempfile::TempDir,
    repo: PathBuf,
}

impl PinnedGateFixture {
    fn new() -> Result<Self> {
        let temp = tempfile::TempDir::new()?;
        let repo = temp.path().to_path_buf();
        fs::create_dir_all(repo.join("crates"))?;
        fs::create_dir_all(repo.join("pkgs"))?;
        fs::write(
            repo.join("crates/Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"native-sys\"\nversion = \"1.0.0\"\n",
        )?;
        fs::write(
            repo.join("crates/secondary.lock"),
            "version = 4\n\n[[package]]\nname = \"clean\"\nversion = \"2.0.0\"\n",
        )?;
        fs::write(
            repo.join("pkgs/native.nix"),
            "let\n  version = \"1.0.0\";\nin version\n",
        )?;
        let fixture = Self { _temp: temp, repo };
        fixture.write_json(
            "inventory.json",
            &serde_json::json!({
                "schema": NATIVE_INVENTORY_SCHEMA,
                "components": [
                    {
                        "name": "native",
                        "version": "1.0.0",
                        "kind": "nix-literal",
                        "path": "pkgs/native.nix",
                        "field": "version"
                    },
                    {
                        "name": "bundled",
                        "version": "7.0.0",
                        "kind": "cargo-package",
                        "lock": "crates/Cargo.lock",
                        "package": "native-sys",
                        "package_version": "1.0.0"
                    }
                ]
            }),
        )?;
        fixture.write_json(
            "snapshot.json",
            &serde_json::json!({
                "schema": SNAPSHOT_SCHEMA,
                "generated_on": "2026-10-22",
                "maximum_age_days": 31,
                "rustsec_revision": "fixture-revision",
                "native_findings": []
            }),
        )?;
        fixture.write_json(
            "exceptions.json",
            &serde_json::json!({
                "schema": EXCEPTIONS_SCHEMA,
                "exceptions": []
            }),
        )?;
        fs::write(fixture.repo.join("cargo-report.jsonl"), "")?;
        Ok(fixture)
    }

    fn write_json(&self, name: &str, value: &serde_json::Value) -> Result<()> {
        fs::write(self.repo.join(name), serde_json::to_vec_pretty(value)?)?;
        Ok(())
    }

    fn options(&self, today: Option<&str>, hermetic: bool) -> Result<CheckOptions> {
        let parsed_today = today.map(CalendarDate::parse_iso).transpose()?;
        Ok(CheckOptions {
            repository: self.repo.clone(),
            snapshot: Some(self.repo.join("snapshot.json")),
            exceptions: Some(self.repo.join("exceptions.json")),
            native_inventory: Some(self.repo.join("inventory.json")),
            locks: vec![
                "crates/Cargo.lock".to_string(),
                "crates/secondary.lock".to_string(),
            ],
            cargo_reports: vec![self.repo.join("cargo-report.jsonl")],
            today: parsed_today,
            hermetic,
            offline: true,
        })
    }
}

#[test]
fn pinned_gate_consistent_current_inputs_pass() -> Result<()> {
    let fixture = PinnedGateFixture::new()?;
    let report = evaluate_check_with_options(&fixture.options(Some("2026-10-22"), false)?);
    assert!(report.passed, "unexpected failures: {:?}", report.failures);
    Ok(())
}

#[test]
fn pinned_gate_affected_native_component_fails_without_disposition() -> Result<()> {
    let fixture = PinnedGateFixture::new()?;
    fixture.write_json(
        "snapshot.json",
        &serde_json::json!({
            "schema": SNAPSHOT_SCHEMA,
            "generated_on": "2026-10-22",
            "maximum_age_days": 31,
            "rustsec_revision": "fixture-revision",
            "native_findings": [
                {
                    "id": "FIXTURE-1",
                    "component": "native@1.0.0",
                    "fixed_version": "1.0.1",
                    "source": "https://example.invalid/FIXTURE-1"
                }
            ]
        }),
    )?;

    let report = evaluate_check_with_options(&fixture.options(Some("2026-10-22"), false)?);
    assert!(!report.passed);
    assert!(report.failures.iter().any(|f| {
        f.code == "advisory.native-finding-undisposed"
            && f.summary.contains("findings lack active dispositions")
    }));
    Ok(())
}

#[test]
fn pinned_gate_rejects_fixed_version_equal_to_version_and_duplicate_native_findings() -> Result<()>
{
    let fixture = PinnedGateFixture::new()?;

    // fixed_version == version fails closed.
    fixture.write_json(
        "snapshot.json",
        &serde_json::json!({
            "schema": SNAPSHOT_SCHEMA,
            "generated_on": "2026-10-22",
            "maximum_age_days": 31,
            "rustsec_revision": "fixture-revision",
            "native_findings": [
                {
                    "id": "FIXTURE-SAME",
                    "component": "native@1.0.0",
                    "fixed_version": "1.0.0",
                    "source": "https://example.invalid/FIXTURE-SAME"
                }
            ]
        }),
    )?;
    let same_ver = evaluate_check_with_options(&fixture.options(Some("2026-10-22"), false)?);
    assert!(!same_ver.passed);
    assert!(same_ver.failures.iter().any(|f| {
        f.code == "advisory.native-finding-invalid" && f.summary.contains("does not advance")
    }));

    // Duplicate native finding fails closed even when an exception exists.
    fixture.write_json(
        "snapshot.json",
        &serde_json::json!({
            "schema": SNAPSHOT_SCHEMA,
            "generated_on": "2026-10-22",
            "maximum_age_days": 31,
            "rustsec_revision": "fixture-revision",
            "native_findings": [
                {
                    "id": "FIXTURE-DUP",
                    "component": "native@1.0.0",
                    "fixed_version": "1.0.1",
                    "source": "https://example.invalid/FIXTURE-DUP"
                },
                {
                    "id": "FIXTURE-DUP",
                    "component": "native@1.0.0",
                    "fixed_version": "1.0.2",
                    "source": "https://example.invalid/FIXTURE-DUP"
                }
            ]
        }),
    )?;
    fixture.write_json(
        "exceptions.json",
        &serde_json::json!({
            "schema": EXCEPTIONS_SCHEMA,
            "exceptions": [
                {
                    "id": "FIXTURE-DUP",
                    "component": "native@1.0.0",
                    "owner": "fixture",
                    "reason": "fixture",
                    "remediation": "fixture",
                    "expires_on": "2026-11-01"
                }
            ]
        }),
    )?;
    let dup = evaluate_check_with_options(&fixture.options(Some("2026-10-22"), false)?);
    assert!(!dup.passed);
    assert!(dup.failures.iter().any(|f| {
        f.code == "advisory.native-finding-duplicate"
            && f.summary.contains("duplicate native finding")
    }));
    Ok(())
}

#[test]
fn pinned_gate_expired_unused_and_mismatched_cargo_dispositions_fail() -> Result<()> {
    let fixture = PinnedGateFixture::new()?;
    let cargo_diag = serde_json::json!({
        "type": "diagnostic",
        "fields": {
            "code": "vulnerability",
            "advisory": { "id": "RUSTSEC-FIXTURE" },
            "graphs": [{ "Krate": { "name": "clean", "version": "2.0.0" } }]
        }
    });

    // 1. Expired disposition fails.
    fs::write(
        fixture.repo.join("cargo-report.jsonl"),
        format!("{cargo_diag}\n"),
    )?;
    fixture.write_json(
        "exceptions.json",
        &serde_json::json!({
            "schema": EXCEPTIONS_SCHEMA,
            "exceptions": [{
                "id": "RUSTSEC-FIXTURE",
                "component": "clean@2.0.0",
                "owner": "fixture",
                "reason": "fixture",
                "remediation": "fixture",
                "expires_on": "2026-10-21"
            }]
        }),
    )?;
    let expired = evaluate_check_with_options(&fixture.options(Some("2026-10-22"), false)?);
    assert!(!expired.passed);
    assert!(
        expired
            .failures
            .iter()
            .any(|f| f.code == "advisory.exception-expired")
    );

    // 2. Resolved component cannot keep an unused disposition.
    fs::write(fixture.repo.join("cargo-report.jsonl"), "")?;
    fixture.write_json(
        "exceptions.json",
        &serde_json::json!({
            "schema": EXCEPTIONS_SCHEMA,
            "exceptions": [{
                "id": "RUSTSEC-FIXTURE",
                "component": "clean@2.0.0",
                "owner": "fixture",
                "reason": "fixture",
                "remediation": "fixture",
                "expires_on": "2026-10-23"
            }]
        }),
    )?;
    let unused = evaluate_check_with_options(&fixture.options(Some("2026-10-22"), false)?);
    assert!(!unused.passed);
    assert!(unused.failures.iter().any(|f| {
        f.code == "advisory.exception-unused"
            && f.summary
                .contains("dispositions do not match a current finding")
    }));

    // 3. Disposition is bound to exact crate@version coordinate.
    fs::write(
        fixture.repo.join("cargo-report.jsonl"),
        format!("{cargo_diag}\n"),
    )?;
    fixture.write_json(
        "exceptions.json",
        &serde_json::json!({
            "schema": EXCEPTIONS_SCHEMA,
            "exceptions": [{
                "id": "RUSTSEC-FIXTURE",
                "component": "clean@1.9.0",
                "owner": "fixture",
                "reason": "fixture",
                "remediation": "fixture",
                "expires_on": "2026-10-23"
            }]
        }),
    )?;
    let wrong_ver = evaluate_check_with_options(&fixture.options(Some("2026-10-22"), false)?);
    assert!(!wrong_ver.passed);
    assert!(wrong_ver.failures.iter().any(|f| {
        f.code == "advisory.cargo-finding-undisposed"
            && f.summary
                .contains("findings lack active dispositions: RUSTSEC-FIXTURE for clean@2.0.0")
    }));
    Ok(())
}

#[test]
fn pinned_gate_duplicate_target_cargo_findings_need_one_disposition() -> Result<()> {
    let fixture = PinnedGateFixture::new()?;
    let diag = serde_json::json!({
        "type": "diagnostic",
        "fields": {
            "code": "vulnerability",
            "advisory": { "id": "RUSTSEC-FIXTURE" },
            "graphs": [{ "Krate": { "name": "clean", "version": "2.0.0" } }]
        }
    });
    fs::write(fixture.repo.join("cargo-report.jsonl"), format!("{diag}\n"))?;
    fs::write(
        fixture.repo.join("second-report.jsonl"),
        format!("{diag}\n"),
    )?;
    fixture.write_json(
        "exceptions.json",
        &serde_json::json!({
            "schema": EXCEPTIONS_SCHEMA,
            "exceptions": [{
                "id": "RUSTSEC-FIXTURE",
                "component": "clean@2.0.0",
                "owner": "fixture",
                "reason": "fixture",
                "remediation": "fixture",
                "expires_on": "2026-10-23"
            }]
        }),
    )?;
    let mut opts = fixture.options(Some("2026-10-22"), false)?;
    opts.cargo_reports
        .push(fixture.repo.join("second-report.jsonl"));
    let report = evaluate_check_with_options(&opts);
    assert!(report.passed, "unexpected failures: {:?}", report.failures);
    Ok(())
}

#[test]
fn pinned_gate_stale_snapshot_and_scanner_errors_fail() -> Result<()> {
    let fixture = PinnedGateFixture::new()?;

    // Stale snapshot (> 31 days).
    let stale = evaluate_check_with_options(&fixture.options(Some("2026-11-23"), false)?);
    assert!(!stale.passed);
    assert!(
        stale
            .failures
            .iter()
            .any(|f| f.code == "advisory.snapshot-stale" && f.summary.contains("days old"))
    );

    // Scanner execution ERROR log fails closed.
    fs::write(
        fixture.repo.join("cargo-report.jsonl"),
        format!(
            "{}\n",
            serde_json::json!({
                "type": "log",
                "fields": {
                    "level": "ERROR",
                    "message": "injected scanner failure"
                }
            })
        ),
    )?;
    let log_err = evaluate_check_with_options(&fixture.options(Some("2026-10-22"), false)?);
    assert!(!log_err.passed);
    assert!(log_err.failures.iter().any(|f| {
        f.code == "advisory.cargo-report-error" && f.summary.contains("injected scanner failure")
    }));

    // Non-advisory diagnostic with severity == "error" fails closed.
    fs::write(
        fixture.repo.join("cargo-report.jsonl"),
        format!(
            "{}\n",
            serde_json::json!({
                "type": "diagnostic",
                "fields": {
                    "code": "yanked",
                    "severity": "error",
                    "message": "crate version was yanked"
                }
            })
        ),
    )?;
    let diag_err = evaluate_check_with_options(&fixture.options(Some("2026-10-22"), false)?);
    assert!(!diag_err.passed);
    assert!(diag_err.failures.iter().any(|f| {
        f.code == "advisory.cargo-report-error" && f.summary.contains("crate version was yanked")
    }));
    Ok(())
}

#[test]
fn pinned_gate_native_source_drift_unknown_lock_and_lock_traversal_fail() -> Result<()> {
    let fixture = PinnedGateFixture::new()?;

    // Lock path traversal fails closed.
    let mut traversal = fixture.options(Some("2026-10-22"), false)?;
    traversal.locks = vec!["../outside.lock".to_string()];
    let traversal_report = evaluate_check_with_options(&traversal);
    assert!(!traversal_report.passed);
    assert!(traversal_report.failures.iter().any(|f| {
        f.code == "advisory.cargo-lock-invalid"
            && f.summary.contains("normalized repository-relative")
    }));

    // Component naming a lockfile omitted from --lock fails closed.
    let mut missing_lock = fixture.options(Some("2026-10-22"), false)?;
    missing_lock.locks = vec!["crates/secondary.lock".to_string()];
    let missing_report = evaluate_check_with_options(&missing_lock);
    assert!(!missing_report.passed);
    assert!(
        missing_report
            .failures
            .iter()
            .any(|f| f.summary.contains("names unknown lockfile"))
    );

    // Native source package drift fails closed.
    fs::write(
        fixture.repo.join("crates/Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"native-sys\"\nversion = \"1.0.1\"\n",
    )?;
    let drift = evaluate_check_with_options(&fixture.options(Some("2026-10-22"), false)?);
    assert!(!drift.passed);
    assert!(
        drift
            .failures
            .iter()
            .any(|f| f.summary.contains("source package drifted"))
    );
    Ok(())
}

#[test]
fn pinned_gate_patch_verification_passes_and_rejects_tampering_missing_and_traversal() -> Result<()>
{
    let fixture = PinnedGateFixture::new()?;
    let patch_bytes = b"--- a/foo.c\n+++ b/foo.c\n@@ -1 +1 @@\n-bad\n+good\n";
    let patch_hash = hex::encode(Sha256::digest(patch_bytes));
    fs::write(fixture.repo.join("pkgs/native-fix.patch"), patch_bytes)?;
    fs::write(
        fixture.repo.join("pkgs/native.nix"),
        format!(
            "let\n  version = \"1.0.0\";\n  backports = [\n    {{\n      identity = \"aos/fix-1\";\n      file = ./native-fix.patch;\n      sha256 = \"{patch_hash}\";\n    }}\n  ];\nin version\n"
        ),
    )?;

    // Case 1: Explicit path in inventory passes.
    fixture.write_json(
        "inventory.json",
        &serde_json::json!({
            "schema": NATIVE_INVENTORY_SCHEMA,
            "components": [{
                "name": "native",
                "version": "1.0.0",
                "kind": "nix-literal",
                "path": "pkgs/native.nix",
                "field": "version",
                "patches": [{
                    "identity": "aos/fix-1",
                    "path": "pkgs/native-fix.patch",
                    "sha256": patch_hash
                }]
            }]
        }),
    )?;
    let explicit_ok = evaluate_check_with_options(&fixture.options(Some("2026-10-22"), false)?);
    assert!(
        explicit_ok.passed,
        "unexpected failures: {:?}",
        explicit_ok.failures
    );

    // Case 2: Path omitted in inventory resolves from recipe backports and passes.
    fixture.write_json(
        "inventory.json",
        &serde_json::json!({
            "schema": NATIVE_INVENTORY_SCHEMA,
            "components": [{
                "name": "native",
                "version": "1.0.0",
                "kind": "nix-literal",
                "path": "pkgs/native.nix",
                "field": "version",
                "patches": [{
                    "identity": "aos/fix-1",
                    "sha256": patch_hash
                }]
            }]
        }),
    )?;
    let recipe_ok = evaluate_check_with_options(&fixture.options(Some("2026-10-22"), false)?);
    assert!(
        recipe_ok.passed,
        "unexpected failures: {:?}",
        recipe_ok.failures
    );

    // Case 3: Tampered patch bytes fail with sha256 mismatch.
    fs::write(
        fixture.repo.join("pkgs/native-fix.patch"),
        b"tampered patch contents\n",
    )?;
    let tampered = evaluate_check_with_options(&fixture.options(Some("2026-10-22"), false)?);
    assert!(!tampered.passed);
    assert!(
        tampered
            .failures
            .iter()
            .any(|f| f.summary.contains("sha256 mismatch"))
    );

    // Case 4: Missing patch file fails.
    fixture.write_json(
        "inventory.json",
        &serde_json::json!({
            "schema": NATIVE_INVENTORY_SCHEMA,
            "components": [{
                "name": "native",
                "version": "1.0.0",
                "kind": "nix-literal",
                "path": "pkgs/native.nix",
                "field": "version",
                "patches": [{
                    "identity": "aos/missing-fix",
                    "path": "pkgs/does-not-exist.patch",
                    "sha256": patch_hash
                }]
            }]
        }),
    )?;
    let missing = evaluate_check_with_options(&fixture.options(Some("2026-10-22"), false)?);
    assert!(!missing.passed);
    assert!(
        missing
            .failures
            .iter()
            .any(|f| f.summary.contains("file is missing"))
    );

    // Case 5: Patch path traversal fails.
    fixture.write_json(
        "inventory.json",
        &serde_json::json!({
            "schema": NATIVE_INVENTORY_SCHEMA,
            "components": [{
                "name": "native",
                "version": "1.0.0",
                "kind": "nix-literal",
                "path": "pkgs/native.nix",
                "field": "version",
                "patches": [{
                    "identity": "aos/escape",
                    "path": "../outside.patch",
                    "sha256": patch_hash
                }]
            }]
        }),
    )?;
    let traversal = evaluate_check_with_options(&fixture.options(Some("2026-10-22"), false)?);
    assert!(!traversal.passed);
    assert!(
        traversal
            .failures
            .iter()
            .any(|f| f.summary.contains("normalized repository-relative"))
    );
    Ok(())
}

#[test]
fn pinned_gate_hermetic_mode_bounds_and_option_conflicts() -> Result<()> {
    let fixture = PinnedGateFixture::new()?;
    fixture.write_json(
        "snapshot.json",
        &serde_json::json!({
            "schema": SNAPSHOT_SCHEMA,
            "generated_on": "2020-01-01",
            "maximum_age_days": 31,
            "rustsec_revision": "fixture-revision",
            "native_findings": [{
                "id": "FIXTURE-1",
                "component": "native@1.0.0",
                "fixed_version": "1.0.1",
                "source": "https://example.invalid/FIXTURE-1"
            }]
        }),
    )?;
    fixture.write_json(
        "exceptions.json",
        &serde_json::json!({
            "schema": EXCEPTIONS_SCHEMA,
            "exceptions": [{
                "id": "FIXTURE-1",
                "component": "native@1.0.0",
                "owner": "fixture",
                "reason": "fixture",
                "remediation": "fixture",
                "expires_on": "2020-03-01"
            }]
        }),
    )?;

    // Passes hermetically even with an old snapshot date.
    let ok = evaluate_check_with_options(&fixture.options(None, true)?);
    assert!(ok.passed, "unexpected failures: {:?}", ok.failures);
    assert!(ok.hermetic);

    // Rejects missing both --today and --hermetic.
    let missing_mode = evaluate_check_with_options(&fixture.options(None, false)?);
    assert!(!missing_mode.passed);
    assert!(missing_mode.failures.iter().any(|f| {
        f.code == "advisory.invalid-options"
            && f.summary
                .contains("specify either --today YYYY-MM-DD or --hermetic")
    }));

    // Rejects combining --today and --hermetic.
    let conflict = evaluate_check_with_options(&fixture.options(Some("2026-10-22"), true)?);
    assert!(!conflict.passed);
    assert!(conflict.failures.iter().any(|f| {
        f.code == "advisory.invalid-options" && f.summary.contains("cannot be combined")
    }));

    // Rejects exception exceeding 90 days from snapshot date.
    fixture.write_json(
        "exceptions.json",
        &serde_json::json!({
            "schema": EXCEPTIONS_SCHEMA,
            "exceptions": [{
                "id": "FIXTURE-1",
                "component": "native@1.0.0",
                "owner": "fixture",
                "reason": "fixture",
                "remediation": "fixture",
                "expires_on": "2020-05-01"
            }]
        }),
    )?;
    let oversized = evaluate_check_with_options(&fixture.options(None, true)?);
    assert!(!oversized.passed);
    assert!(oversized.failures.iter().any(|f| {
        f.code == "advisory.exception-oversized"
            && f.summary.contains("exceeds 90 days from snapshot date")
    }));

    // Rejects exception expiring before snapshot date.
    fixture.write_json(
        "exceptions.json",
        &serde_json::json!({
            "schema": EXCEPTIONS_SCHEMA,
            "exceptions": [{
                "id": "FIXTURE-1",
                "component": "native@1.0.0",
                "owner": "fixture",
                "reason": "fixture",
                "remediation": "fixture",
                "expires_on": "2019-12-31"
            }]
        }),
    )?;
    let before_snap = evaluate_check_with_options(&fixture.options(None, true)?);
    assert!(!before_snap.passed);
    assert!(before_snap.failures.iter().any(|f| {
        f.code == "advisory.exception-expired" && f.summary.contains("before snapshot date")
    }));
    Ok(())
}
