//! Closure planning, reinstall source preservation, and root-copying tests.

use super::*;

fn package_toml(name: &str, version: &str, store_path: &str) -> String {
    format!(
        r#"[package]
name = "{name}"
description = "test package"
license = "MIT"
maintainer = "test"

[[versions]]
version = "{version}"

[versions.platforms.x86_64-linux]
store_path = "{store_path}"
nar_hash = "sha256-test"
nar_size = 1
closure_size = 1
references = []
source_drv = ""
source_nar_hash = ""
"#
    )
}

#[test]
fn reinstall_resolution_preserves_installed_source_registry() {
    let tmp = TempDir::new().unwrap();
    let high_path = "/nix/store/hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh-switch-tool-1.0.0";
    let low_path = "/nix/store/llllllllllllllllllllllllllllllll-switch-tool-1.0.0";
    let high_toml = package_toml("switch-tool", "1.0.0", high_path);
    let low_toml = package_toml("switch-tool", "1.0.0", low_path);
    let high = aos_registry_client::registry::test_support::make_registry(
        &tmp,
        "high-priority",
        900,
        &[("switch-tool", high_toml.as_str())],
    );
    let low = aos_registry_client::registry::test_support::make_registry(
        &tmp,
        "low-priority",
        100,
        &[("switch-tool", low_toml.as_str())],
    );
    let registries = RegistrySet::new(vec![high, low]);
    let installed = vec![sample_installed_from_registry(
        "switch-tool",
        "1.0.0",
        "low-priority",
        low_path,
    )];
    let packages = vec!["switch-tool".to_string()];

    let closures =
        resolve_install_closures(&registries, &packages, None, true, &installed).unwrap();

    assert_eq!(closures.len(), 1);
    assert_eq!(closures[0].registry_name, "low-priority");
    assert_eq!(closures[0].root.store_path, low_path);
}

#[test]
fn reinstall_resolution_prefers_explicit_duplicate_source_registry() {
    let tmp = TempDir::new().unwrap();
    let high_path = "/nix/store/hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh-priority-tool-2.0.0";
    let low_path = "/nix/store/llllllllllllllllllllllllllllllll-priority-tool-9.0.0";
    let high_toml = package_toml("priority-tool", "2.0.0", high_path);
    let low_toml = package_toml("priority-tool", "9.0.0", low_path);
    let high = aos_registry_client::registry::test_support::make_registry(
        &tmp,
        "high-priority",
        900,
        &[("priority-tool", high_toml.as_str())],
    );
    let low = aos_registry_client::registry::test_support::make_registry(
        &tmp,
        "low-priority",
        100,
        &[("priority-tool", low_toml.as_str())],
    );
    let registries = RegistrySet::new(vec![high, low]);
    let installed = vec![
        sample_installed_from_registry_with_flags(
            "priority-tool",
            "9.0.0",
            "low-priority",
            low_path,
            false,
            false,
        ),
        sample_installed_from_registry_with_flags(
            "priority-tool",
            "2.0.0",
            "high-priority",
            high_path,
            true,
            true,
        ),
    ];
    let packages = vec!["priority-tool".to_string()];

    let closures =
        resolve_install_closures(&registries, &packages, None, true, &installed).unwrap();

    assert_eq!(closures.len(), 1);
    assert_eq!(closures[0].registry_name, "high-priority");
    assert_eq!(closures[0].root.store_path, high_path);
}

#[test]
fn requested_closures_already_installed_matches_exact_closure() {
    let root_path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-idempkg-1.0.0";
    let dep_path = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-libdep-1.0.0";
    let root = sample_package("idempkg", "1.0.0", root_path);
    let dep = sample_package("libdep", "1.0.0", dep_path);
    let closure = sample_closure(root.clone(), vec![dep.clone(), root]);
    let installed = vec![
        sample_installed("idempkg", "1.0.0", root_path),
        sample_installed("libdep", "1.0.0", dep_path),
    ];

    assert!(requested_closures_already_installed(&[closure], &installed));
}

#[test]
fn requested_closures_already_installed_requires_dependencies() {
    let root_path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-idempkg-1.0.0";
    let dep_path = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-libdep-1.0.0";
    let root = sample_package("idempkg", "1.0.0", root_path);
    let dep = sample_package("libdep", "1.0.0", dep_path);
    let closure = sample_closure(root.clone(), vec![dep, root]);
    let installed = vec![sample_installed("idempkg", "1.0.0", root_path)];

    assert!(!requested_closures_already_installed(
        &[closure],
        &installed
    ));
}

#[test]
fn requested_closures_already_installed_requires_explicit_root() {
    let root_path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-idempkg-1.0.0";
    let root = sample_package("idempkg", "1.0.0", root_path);
    let closure = sample_closure(root.clone(), vec![root]);
    let installed = vec![sample_installed_with_explicit(
        "idempkg", "1.0.0", root_path, false,
    )];

    assert!(!requested_closures_already_installed(
        &[closure],
        &installed
    ));
}

#[test]
fn requested_closures_already_installed_detects_changed_store_hash() {
    let old_path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-idempkg-1.0.0";
    let new_path = "/nix/store/cccccccccccccccccccccccccccccccc-idempkg-1.0.0";
    let root = sample_package("idempkg", "1.0.0", new_path);
    let closure = sample_closure(root.clone(), vec![root]);
    let installed = vec![sample_installed("idempkg", "1.0.0", old_path)];

    assert!(!requested_closures_already_installed(
        &[closure],
        &installed
    ));
}

#[test]
fn installed_flags_by_hash_preserves_explicit_and_held_state() {
    let installed = vec![sample_installed_with_flags(
        "idempkg",
        "1.0.0",
        "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-idempkg-1.0.0",
        true,
        true,
    )];

    let flags = installed_flags_by_hash(&installed);
    let entry = flags.get("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
    assert!(entry.explicit);
    assert!(entry.held);
}

#[test]
fn installed_flags_by_name_preserves_explicit_and_held_state() {
    let installed = vec![sample_installed_with_flags(
        "switch-tool",
        "1.0.0",
        "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-switch-tool-1.0.0",
        true,
        true,
    )];

    let flags = installed_flags_by_name(&installed);
    let entry = flags.get("switch-tool").unwrap();
    assert!(entry.explicit);
    assert!(entry.held);
}

#[test]
fn installed_flags_by_name_prefers_explicit_duplicate_name() {
    let installed = vec![
        sample_installed_from_registry_with_flags(
            "priority-tool",
            "9.0.0",
            "low-priority",
            "/nix/store/llllllllllllllllllllllllllllllll-priority-tool-9.0.0",
            false,
            false,
        ),
        sample_installed_from_registry_with_flags(
            "priority-tool",
            "2.0.0",
            "high-priority",
            "/nix/store/hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh-priority-tool-2.0.0",
            true,
            true,
        ),
    ];

    let flags = installed_flags_by_name(&installed);
    let entry = flags.get("priority-tool").unwrap();
    assert!(entry.explicit);
    assert!(entry.held);
}

#[test]
fn prune_dependency_members_keeps_only_requested_roots() {
    let root_path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-wrapper-1.0.0";
    let dep_path = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-libdep-1.0.0";
    let root = sample_package("wrapper", "1.0.0", root_path);
    let dep = sample_package("libdep", "1.0.0", dep_path);
    let mut closures = vec![sample_closure(root.clone(), vec![dep, root])];

    prune_dependency_members(&mut closures);

    assert_eq!(closures[0].closure.len(), 1);
    assert_eq!(closures[0].closure[0].name, "wrapper");
    assert_eq!(closures[0].total_nar_size, 1);
}

#[test]
fn obsolete_installed_hashes_drops_entries_outside_needed_set() {
    let mut old_switch_tool = sample_installed(
        "switch-tool",
        "1.0.0",
        "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-switch-tool-1.0.0",
    );
    old_switch_tool.apm.as_mut().unwrap().source_drv =
        "/nix/store/cccccccccccccccccccccccccccccccc-switch-tool-src.drv".to_string();

    let installed = vec![
        sample_installed(
            "switch-lib",
            "1.0.0",
            "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-switch-lib-1.0.0",
        ),
        old_switch_tool,
        sample_installed(
            "kept-tool",
            "1.0.0",
            "/nix/store/dddddddddddddddddddddddddddddddd-kept-tool-1.0.0",
        ),
    ];
    let needed = HashSet::from([
        "dddddddddddddddddddddddddddddddd".to_string(),
        "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_string(),
    ]);
    let hashes = obsolete_installed_hashes(&installed, &needed);

    assert!(hashes.contains("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    assert!(hashes.contains("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));
    assert!(hashes.contains("cccccccccccccccccccccccccccccccc"));
    assert!(!hashes.contains("dddddddddddddddddddddddddddddddd"));
    assert!(!hashes.contains("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"));
}

#[test]
fn copy_roots_copies_symlinks() {
    let tmp = TempDir::new().unwrap();

    // Set up "from" generation with usr/ and src/ symlinks.
    let from_path = tmp.path().join("gen-1");
    let from_usr = from_path.join("usr");
    let from_src = from_path.join("src");
    std::fs::create_dir_all(&from_usr).unwrap();
    std::fs::create_dir_all(&from_src).unwrap();
    symlink("/var/lib/store/abc123-curl-8.5.0", from_usr.join("abc123")).unwrap();
    symlink(
        "/var/lib/store/def456-curl-8.5.0.drv",
        from_src.join("def456"),
    )
    .unwrap();

    let from_gen = Generation {
        number: 1,
        path: from_path,
    };

    // Set up "to" generation (empty).
    let to_path = tmp.path().join("gen-2");
    std::fs::create_dir_all(&to_path).unwrap();

    let to_gen = Generation {
        number: 2,
        path: to_path.clone(),
    };

    copy_roots_except_hashes(&from_gen, &to_gen, &HashSet::new()).unwrap();

    // Verify usr/ root was copied.
    let usr_link = to_path.join("usr/abc123");
    assert!(
        usr_link
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        std::fs::read_link(&usr_link).unwrap().to_string_lossy(),
        "/var/lib/store/abc123-curl-8.5.0"
    );

    // Verify src/ root was copied.
    let src_link = to_path.join("src/def456");
    assert!(
        src_link
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        std::fs::read_link(&src_link).unwrap().to_string_lossy(),
        "/var/lib/store/def456-curl-8.5.0.drv"
    );
}

#[test]
fn copy_roots_from_empty_generation() {
    let tmp = TempDir::new().unwrap();

    let from_path = tmp.path().join("gen-1");
    std::fs::create_dir_all(&from_path).unwrap();
    let from_gen = Generation {
        number: 1,
        path: from_path,
    };

    let to_path = tmp.path().join("gen-2");
    std::fs::create_dir_all(&to_path).unwrap();
    let to_gen = Generation {
        number: 2,
        path: to_path.clone(),
    };

    // Should succeed even when from has no usr/ or src/ dirs.
    copy_roots_except_hashes(&from_gen, &to_gen, &HashSet::new()).unwrap();

    // to should have empty usr/ and src/ dirs.
    assert!(to_path.join("usr").is_dir());
    assert!(to_path.join("src").is_dir());
}

#[test]
fn copy_roots_does_not_overwrite_existing() {
    let tmp = TempDir::new().unwrap();

    // From generation: abc123 -> /store/old
    let from_path = tmp.path().join("gen-1");
    let from_usr = from_path.join("usr");
    std::fs::create_dir_all(&from_usr).unwrap();
    symlink("/var/lib/store/old-target", from_usr.join("abc123")).unwrap();

    let from_gen = Generation {
        number: 1,
        path: from_path,
    };

    // To generation already has abc123 -> /store/new
    let to_path = tmp.path().join("gen-2");
    let to_usr = to_path.join("usr");
    std::fs::create_dir_all(&to_usr).unwrap();
    symlink("/var/lib/store/new-target", to_usr.join("abc123")).unwrap();

    let to_gen = Generation {
        number: 2,
        path: to_path.clone(),
    };

    copy_roots_except_hashes(&from_gen, &to_gen, &HashSet::new()).unwrap();

    // Existing symlink in "to" should NOT be overwritten.
    let target = std::fs::read_link(to_path.join("usr/abc123")).unwrap();
    assert_eq!(target.to_string_lossy(), "/var/lib/store/new-target");
}

#[test]
fn copy_roots_except_hashes_skips_replaced_roots() {
    let tmp = TempDir::new().unwrap();

    let from_path = tmp.path().join("gen-1");
    let from_usr = from_path.join("usr");
    let from_src = from_path.join("src");
    std::fs::create_dir_all(&from_usr).unwrap();
    std::fs::create_dir_all(&from_src).unwrap();
    symlink(
        "/var/lib/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-switch-tool-1.0.0",
        from_usr.join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
    )
    .unwrap();
    symlink(
        "/var/lib/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-kept-tool-1.0.0",
        from_usr.join("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
    )
    .unwrap();
    symlink(
        "/var/lib/store/cccccccccccccccccccccccccccccccc-switch-tool.drv",
        from_src.join("cccccccccccccccccccccccccccccccc"),
    )
    .unwrap();

    let from_gen = Generation {
        number: 1,
        path: from_path,
    };
    let to_path = tmp.path().join("gen-2");
    std::fs::create_dir_all(&to_path).unwrap();
    let to_gen = Generation {
        number: 2,
        path: to_path.clone(),
    };
    let skip_hashes = HashSet::from(["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()]);

    copy_roots_except_hashes(&from_gen, &to_gen, &skip_hashes).unwrap();

    assert!(
        to_path
            .join("usr/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .symlink_metadata()
            .is_err()
    );
    assert!(
        to_path
            .join("usr/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
            .symlink_metadata()
            .is_ok()
    );
    assert!(
        to_path
            .join("src/cccccccccccccccccccccccccccccccc")
            .symlink_metadata()
            .is_ok()
    );
}
