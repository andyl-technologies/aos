//! Unit tests for package removal planning, hold checks, and profile pruning.

use super::*;
use std::fs;
use std::os::unix::fs::symlink;
use tempfile::TempDir;

use crate::profile::Generation;
use crate::profile::meta::write_meta;
use aos_deployment_format::inventory::PackageInventoryDetails;
use aos_registry_client::types::ProfileScope;
use aos_registry_format::consumer::NativeArtifactMeta;

fn test_profile(tmp: &TempDir) -> Profile {
    Profile::open_at(tmp.path().to_path_buf(), ProfileScope::User).unwrap()
}

fn sample_installed(name: &str, hash: &str, explicit: bool) -> InstalledPackageRecord {
    InstalledPackageRecord {
        store_path: format!("/var/lib/store/{hash}-{name}-1.0"),
        pushed_at: 1707800000,
        pushed_by: "apm".into(),
        expires_at: None,
        is_root: true,
        last_accessed: 1707800000,
        access_count: 0,
        apm: Some(PackageInventoryDetails {
            name: name.into(),
            version: "1.0".into(),
            explicit,
            registry: "aos-core".into(),
            installed_at: "2026-02-16T00:00:00Z".into(),
            held: false,
            source_drv: String::new(),
            source_nar_hash: String::new(),
            deployment: None,
            module_documentation: None,
            qualification: None,
            attestation: Default::default(),
        }),
    }
}
fn sample_installed_from_registry(
    name: &str,
    hash: &str,
    registry: &str,
    explicit: bool,
) -> InstalledPackageRecord {
    let mut installed = sample_installed(name, hash, explicit);
    installed.apm.as_mut().unwrap().registry = registry.into();
    installed
}

fn with_documentation(mut installed: InstalledPackageRecord, hash: &str) -> InstalledPackageRecord {
    installed.apm.as_mut().unwrap().module_documentation = Some(NativeArtifactMeta {
        store_path: format!("/nix/store/{hash}-package-module-docs"),
        nar_hash: format!("sha256:{}", "a".repeat(64)),
        nar_size: 1024,
        document_sha256: format!("sha256:{}", "b".repeat(64)),
        document_size: 900,
        references: Vec::new(),
    });
    installed
}

// 1. find_installed finds matching packages
#[test]
fn find_installed_finds_matching() {
    let tmp = TempDir::new().unwrap();
    let profile = test_profile(&tmp);

    write_meta(
        &profile,
        "abc123",
        &sample_installed("curl", "abc123", true),
    )
    .unwrap();
    write_meta(
        &profile,
        "def456",
        &sample_installed("zlib", "def456", false),
    )
    .unwrap();
    write_meta(&profile, "ghi789", &sample_installed("jq", "ghi789", true)).unwrap();

    let installed = list_meta(&profile).unwrap();
    let found = select_installed_for_removal(&installed, &["curl".into(), "jq".into()]).unwrap();
    assert_eq!(found.len(), 2);

    let names: HashSet<String> = found
        .iter()
        .filter_map(|m| m.apm.as_ref().map(|a| a.name.clone()))
        .collect();
    assert!(names.contains("curl"));
    assert!(names.contains("jq"));
}

// 2. find_installed returns error for unknown package
#[test]
fn find_installed_error_for_unknown() {
    let tmp = TempDir::new().unwrap();
    let profile = test_profile(&tmp);

    write_meta(
        &profile,
        "abc123",
        &sample_installed("curl", "abc123", true),
    )
    .unwrap();

    let installed = list_meta(&profile).unwrap();
    let result = select_installed_for_removal(&installed, &["nonexistent".into()]);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("nonexistent"), "error was: {err}");
}

#[test]
fn select_installed_for_removal_prefers_explicit_duplicate_name() {
    let installed = vec![
        sample_installed_from_registry("priority-client", "aaa111", "low-priority", true),
        sample_installed_from_registry("priority-tool", "bbb222", "low-priority", false),
        sample_installed_from_registry("priority-tool", "ccc333", "high-priority", true),
    ];

    let selected = select_installed_for_removal(&installed, &["priority-tool".into()]).unwrap();

    assert_eq!(selected.len(), 1);
    let apm = selected[0].apm.as_ref().unwrap();
    assert_eq!(apm.name, "priority-tool");
    assert_eq!(apm.registry, "high-priority");
    assert!(apm.explicit);
}

#[test]
fn select_installed_for_removal_keeps_implicit_only_behavior() {
    let installed = vec![sample_installed_from_registry(
        "priority-tool",
        "bbb222",
        "low-priority",
        false,
    )];

    let selected = select_installed_for_removal(&installed, &["priority-tool".into()]).unwrap();

    assert_eq!(selected.len(), 1);
    let apm = selected[0].apm.as_ref().unwrap();
    assert_eq!(apm.registry, "low-priority");
    assert!(!apm.explicit);
}

// 3. find_orphans returns auto-installed packages
#[test]
fn find_orphans_returns_auto_installed() {
    let tmp = TempDir::new().unwrap();
    let profile = test_profile(&tmp);

    write_meta(
        &profile,
        "abc123",
        &sample_installed("curl", "abc123", true),
    )
    .unwrap();
    write_meta(
        &profile,
        "def456",
        &sample_installed("zlib", "def456", false),
    )
    .unwrap();
    write_meta(
        &profile,
        "ghi789",
        &sample_installed("openssl", "ghi789", false),
    )
    .unwrap();

    let empty: HashSet<String> = HashSet::new();
    let needed: HashSet<String> = HashSet::new();
    let installed = list_meta(&profile).unwrap();
    let orphans = find_orphans_from_meta(&installed, &empty, &needed);
    assert_eq!(orphans.len(), 2);

    let names: HashSet<String> = orphans
        .iter()
        .filter_map(|m| m.apm.as_ref().map(|a| a.name.clone()))
        .collect();
    assert!(names.contains("zlib"));
    assert!(names.contains("openssl"));
}

// 4. find_orphans doesn't return explicit packages
#[test]
fn find_orphans_excludes_explicit() {
    let tmp = TempDir::new().unwrap();
    let profile = test_profile(&tmp);

    write_meta(
        &profile,
        "abc123",
        &sample_installed("curl", "abc123", true),
    )
    .unwrap();
    write_meta(&profile, "def456", &sample_installed("jq", "def456", true)).unwrap();

    let empty: HashSet<String> = HashSet::new();
    let needed: HashSet<String> = HashSet::new();
    let installed = list_meta(&profile).unwrap();
    let orphans = find_orphans_from_meta(&installed, &empty, &needed);
    assert!(orphans.is_empty());
}

// 5. copy_roots_except copies all but excluded hashes
#[test]
fn copy_roots_except_excludes_correctly() {
    let tmp = TempDir::new().unwrap();

    // Set up "from" generation with two usr roots.
    let from_path = tmp.path().join("gen-1");
    let from_usr = from_path.join("usr");
    fs::create_dir_all(&from_usr).unwrap();
    symlink("/var/lib/store/abc123-curl-1.0", from_usr.join("abc123")).unwrap();
    symlink("/var/lib/store/def456-zlib-1.0", from_usr.join("def456")).unwrap();

    let from_gen = Generation {
        number: 1,
        path: from_path,
    };

    let to_path = tmp.path().join("gen-2");
    fs::create_dir_all(&to_path).unwrap();
    let to_gen = Generation {
        number: 2,
        path: to_path.clone(),
    };

    // Exclude abc123 (curl).
    let mut exclude = HashSet::new();
    exclude.insert("abc123".to_string());

    copy_roots_except(&from_gen, &to_gen, &exclude).unwrap();

    // def456 should be copied, abc123 should NOT.
    assert!(to_path.join("usr/def456").symlink_metadata().is_ok());
    assert!(to_path.join("usr/abc123").symlink_metadata().is_err());
}

// 6. copy_roots_except with empty exclusion copies all
#[test]
fn copy_roots_except_empty_exclusion_copies_all() {
    let tmp = TempDir::new().unwrap();

    let from_path = tmp.path().join("gen-1");
    let from_usr = from_path.join("usr");
    fs::create_dir_all(&from_usr).unwrap();
    symlink("/var/lib/store/abc123-curl-1.0", from_usr.join("abc123")).unwrap();
    symlink("/var/lib/store/def456-zlib-1.0", from_usr.join("def456")).unwrap();

    let from_gen = Generation {
        number: 1,
        path: from_path,
    };

    let to_path = tmp.path().join("gen-2");
    fs::create_dir_all(&to_path).unwrap();
    let to_gen = Generation {
        number: 2,
        path: to_path.clone(),
    };

    let exclude: HashSet<String> = HashSet::new();
    copy_roots_except(&from_gen, &to_gen, &exclude).unwrap();

    assert!(to_path.join("usr/abc123").symlink_metadata().is_ok());
    assert!(to_path.join("usr/def456").symlink_metadata().is_ok());
}

// 7. Removal summary format is correct
#[test]
fn removal_summary_format() {
    let removals = vec![sample_installed("curl", "abc123", true)];
    let orphans = vec![sample_installed("zlib", "def456", false)];

    // Just verify it doesn't panic. The output goes to stderr via Printer.
    let printer = Printer::new(0, true, false);
    print_removal_summary(&removals, &orphans, &printer);
}

// 8. find_installed with empty profile returns not-found error
#[test]
fn find_installed_empty_profile_errors() {
    let tmp = TempDir::new().unwrap();
    let profile = test_profile(&tmp);

    let installed = list_meta(&profile).unwrap();
    let result = select_installed_for_removal(&installed, &["curl".into()]);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("curl"), "error was: {err}");
}

// 9. find_orphans excludes packages already pending removal
#[test]
fn find_orphans_excludes_pending_removal() {
    let tmp = TempDir::new().unwrap();
    let profile = test_profile(&tmp);

    write_meta(
        &profile,
        "abc123",
        &sample_installed("curl", "abc123", true),
    )
    .unwrap();
    write_meta(
        &profile,
        "def456",
        &sample_installed("zlib", "def456", false),
    )
    .unwrap();
    write_meta(
        &profile,
        "ghi789",
        &sample_installed("openssl", "ghi789", false),
    )
    .unwrap();

    // Pretend zlib is already being removed.
    let mut pending: HashSet<String> = HashSet::new();
    pending.insert("def456".to_string());

    let needed: HashSet<String> = HashSet::new();
    let installed = list_meta(&profile).unwrap();
    let orphans = find_orphans_from_meta(&installed, &pending, &needed);
    assert_eq!(orphans.len(), 1);
    assert_eq!(orphans[0].apm.as_ref().unwrap().name, "openssl");
}
#[test]
fn root_hashes_for_installed_includes_source_roots() {
    let mut installed = with_documentation(sample_installed("sourceful", "aaa111", true), "doc333");
    installed.apm.as_mut().unwrap().source_drv =
        "/var/lib/store/src222-sourceful-src.drv".to_string();

    let hashes = root_hashes_for_installed(&[installed]);

    assert!(hashes.contains("aaa111"));
    assert!(hashes.contains("src222"));
    assert!(hashes.contains("doc333"));
}

// 10. copy_roots_except also handles src/ roots
#[test]
fn copy_roots_except_handles_src() {
    let tmp = TempDir::new().unwrap();

    let from_path = tmp.path().join("gen-1");
    let from_usr = from_path.join("usr");
    let from_src = from_path.join("src");
    fs::create_dir_all(&from_usr).unwrap();
    fs::create_dir_all(&from_src).unwrap();
    symlink("/var/lib/store/abc123-curl-1.0", from_usr.join("abc123")).unwrap();
    symlink(
        "/var/lib/store/src111-curl-1.0.drv",
        from_src.join("src111"),
    )
    .unwrap();
    symlink("/var/lib/store/def456-zlib-1.0", from_usr.join("def456")).unwrap();
    symlink(
        "/var/lib/store/src222-zlib-1.0.drv",
        from_src.join("src222"),
    )
    .unwrap();

    let from_gen = Generation {
        number: 1,
        path: from_path,
    };

    let to_path = tmp.path().join("gen-2");
    fs::create_dir_all(&to_path).unwrap();
    let to_gen = Generation {
        number: 2,
        path: to_path.clone(),
    };

    // Exclude abc123 and its src hash.
    let mut exclude = HashSet::new();
    exclude.insert("abc123".to_string());
    exclude.insert("src111".to_string());

    copy_roots_except(&from_gen, &to_gen, &exclude).unwrap();

    // curl should be excluded from both usr and src.
    assert!(to_path.join("usr/abc123").symlink_metadata().is_err());
    assert!(to_path.join("src/src111").symlink_metadata().is_err());

    // zlib should be copied.
    assert!(to_path.join("usr/def456").symlink_metadata().is_ok());
    assert!(to_path.join("src/src222").symlink_metadata().is_ok());
}

#[test]
fn copy_roots_except_retains_only_selected_documentation_roots() {
    let tmp = TempDir::new().unwrap();

    let from_path = tmp.path().join("gen-1");
    let from_docs = from_path.join("docs");
    fs::create_dir_all(&from_docs).unwrap();
    symlink(
        "/var/lib/store/doc111-removed-aos-docs.json",
        from_docs.join("doc111"),
    )
    .unwrap();
    symlink(
        "/var/lib/store/doc222-retained-aos-docs.json",
        from_docs.join("doc222"),
    )
    .unwrap();

    let from_gen = Generation {
        number: 1,
        path: from_path,
    };
    let to_path = tmp.path().join("gen-2");
    fs::create_dir_all(&to_path).unwrap();
    let to_gen = Generation {
        number: 2,
        path: to_path.clone(),
    };

    copy_roots_except(
        &from_gen,
        &to_gen,
        &["doc111".to_string()].into_iter().collect(),
    )
    .unwrap();

    assert!(to_path.join("docs/doc111").symlink_metadata().is_err());
    assert!(to_path.join("docs/doc222").symlink_metadata().is_ok());
}
