//! Unit tests for native-inventory verification, lockfile drift, and path containment.

use std::collections::BTreeSet;
use std::os::unix::fs::symlink;

use super::*;

fn write_repo_file(repo: &Path, rel: &str, contents: &str) -> Result<PathBuf> {
    let path = repo.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&path, contents)?;
    Ok(path)
}

#[test]
fn verify_component_integrity_rejects_malformed_patches_and_path_traversal() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let repo = dir.path();
    write_repo_file(repo, "pkgs/zlib.nix", "{\n  version = \"1.3.1\";\n}\n")?;
    let patch_path = write_repo_file(repo, "pkgs/fix.patch", "diff --git a/x b/x\n")?;
    let valid_hash = sha256_file_hex(&patch_path)?;

    let mut lock_cache = BTreeMap::new();
    let component = NativeComponentFile {
        name: "zlib".to_string(),
        version: "1.3.1".to_string(),
        kind: "nix-literal".to_string(),
        path: Some("pkgs/zlib.nix".to_string()),
        field: Some("version".to_string()),
        occurrence: Some(1),
        lock: None,
        package: None,
        package_version: None,
        patches: vec![
            NativePatchFile {
                identity: "CVE-2025-0001".to_string(),
                path: Some("pkgs/fix.patch".to_string()),
                sha256: valid_hash.clone(),
            },
            NativePatchFile {
                identity: "CVE-2025-0001".to_string(),
                path: Some("pkgs/fix.patch".to_string()),
                sha256: valid_hash.clone(),
            },
            NativePatchFile {
                identity: "   ".to_string(),
                path: Some("pkgs/fix.patch".to_string()),
                sha256: valid_hash.clone(),
            },
            NativePatchFile {
                identity: "CVE-2025-0002".to_string(),
                path: Some("pkgs/fix.patch".to_string()),
                sha256: "NOT-A-VALID-HEX".to_string(),
            },
            NativePatchFile {
                identity: "CVE-2025-0003".to_string(),
                path: Some("../escape.patch".to_string()),
                sha256: valid_hash.clone(),
            },
            NativePatchFile {
                identity: "CVE-2025-0004".to_string(),
                path: Some("pkgs/fix.patch".to_string()),
                sha256: "0".repeat(64),
            },
        ],
    };

    let status = verify_component_integrity(repo, &component, &mut lock_cache);
    assert!(status.version_ok);
    assert_eq!(status.patches_total, 6);
    assert_eq!(status.patches_verified, 1);
    assert!(
        status
            .issues
            .iter()
            .any(|i| i.contains("duplicate patch identity"))
    );
    assert!(status.issues.iter().any(|i| i.contains("empty identity")));
    assert!(
        status
            .issues
            .iter()
            .any(|i| i.contains("64 lowercase hex digits"))
    );
    assert!(
        status
            .issues
            .iter()
            .any(|i| i.contains("normalized repository-relative path"))
    );
    assert!(status.issues.iter().any(|i| i.contains("sha256 mismatch")));
    Ok(())
}

#[test]
fn resolve_repo_relative_path_blocks_live_and_broken_escaping_symlinks() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let outside = tempfile::tempdir()?;
    let repo = dir.path();
    fs::create_dir_all(repo.join("pkgs"))?;

    let escaped_file = outside.path().join("secret.txt");
    fs::write(&escaped_file, "secret")?;
    symlink(&escaped_file, repo.join("pkgs/live-escape.patch"))?;
    symlink(
        outside.path().join("nonexistent.patch"),
        repo.join("pkgs/broken-escape.patch"),
    )?;

    assert!(resolve_repo_relative_path(repo, "pkgs/live-escape.patch", "patch").is_err());
    assert!(resolve_repo_relative_path(repo, "pkgs/broken-escape.patch", "patch").is_err());
    assert!(resolve_repo_relative_path(repo, "/etc/passwd", "patch").is_err());
    assert!(resolve_repo_relative_path(repo, "   ", "patch").is_err());
    Ok(())
}

#[test]
fn verify_component_integrity_detects_cargo_package_drift_and_undeclared_lock() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let repo = dir.path();
    write_repo_file(
        repo,
        "crates/Cargo.lock",
        "[[package]]\nname = \"libz-sys\"\nversion = \"1.1.20+1.3.1\"\n",
    )?;

    let component = NativeComponentFile {
        name: "zlib-rs".to_string(),
        version: "1.3.0".to_string(),
        kind: "cargo-package".to_string(),
        path: None,
        field: None,
        occurrence: None,
        lock: Some("crates/Cargo.lock".to_string()),
        package: Some("libz-sys".to_string()),
        package_version: Some("1.1.19+1.3.0".to_string()),
        patches: Vec::new(),
    };

    let mut lock_cache = BTreeMap::new();
    let allowed = BTreeSet::from(["other/Cargo.lock".to_string()]);
    let disallowed =
        verify_component_integrity_with_locks(repo, &component, &mut lock_cache, Some(&allowed));
    assert!(!disallowed.version_ok);
    assert!(
        disallowed
            .issues
            .iter()
            .any(|i| i.contains("unknown lockfile"))
    );

    let drifted = verify_component_integrity(repo, &component, &mut lock_cache);
    assert!(!drifted.version_ok);
    assert_eq!(drifted.observed_version.as_deref(), Some("1.1.20+1.3.1"));
    assert!(
        drifted
            .issues
            .iter()
            .any(|i| i.contains("drifted from libz-sys@1.1.19+1.3.0"))
    );
    Ok(())
}

#[test]
fn refresh_native_inventory_detects_and_applies_nix_cargo_and_patch_drift() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let repo = dir.path();
    write_repo_file(repo, "pkgs/foo.nix", "{\n  version = \"2.0.1\";\n}\n")?;
    let patch_path = write_repo_file(repo, "pkgs/foo.patch", "updated patch body\n")?;
    let expected_hash = sha256_file_hex(&patch_path)?;
    write_repo_file(
        repo,
        "crates/Cargo.lock",
        "[[package]]\nname = \"zstd-sys\"\nversion = \"2.0.13+zstd.1.5.6\"\n\n[[package]]\nname = \"opaque-sys\"\nversion = \"0.9.0\"\n",
    )?;

    let inventory = NativeInventoryFile {
        schema: NATIVE_INVENTORY_SCHEMA.to_string(),
        components: vec![
            NativeComponentFile {
                name: "foo".to_string(),
                version: "2.0.0".to_string(),
                kind: "nix-literal".to_string(),
                path: Some("pkgs/foo.nix".to_string()),
                field: Some("version".to_string()),
                occurrence: Some(1),
                lock: None,
                package: None,
                package_version: None,
                patches: vec![NativePatchFile {
                    identity: "CVE-2025-1111".to_string(),
                    path: Some("pkgs/foo.patch".to_string()),
                    sha256: "a".repeat(64),
                }],
            },
            NativeComponentFile {
                name: "zstd".to_string(),
                version: "1.5.5".to_string(),
                kind: "cargo-package".to_string(),
                path: None,
                field: None,
                occurrence: None,
                lock: Some("crates/Cargo.lock".to_string()),
                package: Some("zstd-sys".to_string()),
                package_version: Some("2.0.12+zstd.1.5.5".to_string()),
                patches: Vec::new(),
            },
            NativeComponentFile {
                name: "opaque".to_string(),
                version: "3.1.4".to_string(),
                kind: "cargo-package".to_string(),
                path: None,
                field: None,
                occurrence: None,
                lock: Some("crates/Cargo.lock".to_string()),
                package: Some("opaque-sys".to_string()),
                package_version: Some("0.8.0".to_string()),
                patches: Vec::new(),
            },
        ],
    };
    write_repo_file(
        repo,
        NATIVE_INVENTORY_REL_PATH,
        &serde_json::to_string_pretty(&inventory)?,
    )?;

    let check_report = refresh_native_inventory(repo, true)?;
    assert!(check_report.drifted);
    assert!(!check_report.updated);
    assert_eq!(check_report.warnings.len(), 1);
    assert!(
        check_report
            .changes
            .iter()
            .any(|c| c.component == "foo" && c.field == "version")
    );
    assert!(
        check_report
            .changes
            .iter()
            .any(|c| c.component == "zstd" && c.observed == "1.5.6")
    );

    let update_report = refresh_native_inventory(repo, false)?;
    assert!(update_report.drifted);
    assert!(update_report.updated);

    let (reloaded, _) = load_native_inventory(repo)?;
    assert_eq!(reloaded.components[0].version, "2.0.1");
    assert_eq!(reloaded.components[0].patches[0].sha256, expected_hash);
    assert_eq!(reloaded.components[1].version, "1.5.6");
    assert_eq!(
        reloaded.components[1].package_version.as_deref(),
        Some("2.0.13+zstd.1.5.6")
    );
    Ok(())
}

#[test]
fn refresh_native_inventory_rejects_ambiguous_multi_version_cargo_package() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let repo = dir.path();
    write_repo_file(
        repo,
        "crates/Cargo.lock",
        "[[package]]\nname = \"dup\"\nversion = \"1.0.0\"\n\n[[package]]\nname = \"dup\"\nversion = \"2.0.0\"\n",
    )?;
    let inventory = NativeInventoryFile {
        schema: NATIVE_INVENTORY_SCHEMA.to_string(),
        components: vec![NativeComponentFile {
            name: "dup".to_string(),
            version: "0.9.0".to_string(),
            kind: "cargo-package".to_string(),
            path: None,
            field: None,
            occurrence: None,
            lock: Some("crates/Cargo.lock".to_string()),
            package: Some("dup".to_string()),
            package_version: Some("0.9.0".to_string()),
            patches: Vec::new(),
        }],
    };
    write_repo_file(
        repo,
        NATIVE_INVENTORY_REL_PATH,
        &serde_json::to_string_pretty(&inventory)?,
    )?;

    let err = refresh_native_inventory(repo, true)
        .expect_err("multiple drifted lockfile versions must fail closed");
    assert!(err.to_string().contains("has multiple versions"));
    Ok(())
}
