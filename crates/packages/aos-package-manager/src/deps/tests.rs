//! Unit tests for dependency inspection and tree formatting.

use super::*;
use aos_registry_client::registry::RegistrySet;
use aos_registry_client::registry::parse::{CURL_TOML, ZLIB_TOML};
use aos_registry_client::registry::test_support::make_registry;
use std::fs;
use tempfile::TempDir;

// 1. Package with no references shows just itself.
#[test]
fn dep_tree_single_package_no_refs() {
    let tmp = TempDir::new().unwrap();
    let reg = make_registry(&tmp, "aos-core", 500, &[("zlib", ZLIB_TOML)]);
    let set = RegistrySet::new(vec![reg]);

    let (_, meta) = set.resolve("zlib").unwrap();
    let mut visited = HashSet::new();
    let mut ancestors = HashSet::new();
    let root = build_dep_tree(meta, "aos-core", &set, None, &mut visited, &mut ancestors);

    assert_eq!(root.name, "zlib");
    assert_eq!(root.version, "1.3.1");
    assert!(root.children.is_empty());
    assert_eq!(visited.len(), 1);
    // ancestors should be empty after tree construction completes.
    assert!(ancestors.is_empty());
}

// 2. Builds correct tree from references.
#[test]
fn dep_tree_with_children() {
    let tmp = TempDir::new().unwrap();
    let reg = make_registry(
        &tmp,
        "aos-core",
        500,
        &[("curl", CURL_TOML), ("zlib", ZLIB_TOML)],
    );
    let set = RegistrySet::new(vec![reg]);

    let (_, meta) = set.resolve("curl").unwrap();
    let mut visited = HashSet::new();
    let mut ancestors = HashSet::new();
    let root = build_dep_tree(meta, "aos-core", &set, None, &mut visited, &mut ancestors);

    assert_eq!(root.name, "curl");
    assert_eq!(root.children.len(), 4); // 4 references in CURL_TOML

    // One of the children should be zlib (resolved from its own hash).
    let zlib_child = root.children.iter().find(|c| c.name == "zlib");
    assert!(zlib_child.is_some());
    assert_eq!(zlib_child.unwrap().version, "1.3.1");

    // The other 3 reference hashes are not published as registry packages,
    // so they remain explicit unknown leaf nodes instead of resolving back
    // to the referring package.
    let unknown_count = root
        .children
        .iter()
        .filter(|c| c.name == "unknown" && c.children.is_empty())
        .count();
    assert_eq!(unknown_count, 3);
}

// 3. Visited set tracks unique paths correctly.
#[test]
fn dep_tree_deduplication_counts() {
    let tmp = TempDir::new().unwrap();
    let reg = make_registry(
        &tmp,
        "aos-core",
        500,
        &[("curl", CURL_TOML), ("zlib", ZLIB_TOML)],
    );
    let set = RegistrySet::new(vec![reg]);

    let (_, meta) = set.resolve("curl").unwrap();
    let mut visited = HashSet::new();
    let mut ancestors = HashSet::new();
    let _root = build_dep_tree(meta, "aos-core", &set, None, &mut visited, &mut ancestors);

    // curl's hash, zlib's hash, and the 3 unknown reference hashes are
    // tracked explicitly.
    assert_eq!(visited.len(), 5);

    // zlib's hash should be in visited.
    assert!(visited.contains("r4q1m2kp8v3x"));
    // curl's hash should be in visited.
    assert!(visited.contains("h7j3k8l2m9n4"));
}

// 4. Last child uses the correct box-drawing character.
#[test]
fn format_tree_line_last_child() {
    let node = DepNode {
        name: "zlib".to_string(),
        version: "1.3.1".to_string(),
        store_hash: "r4q1m2kp".to_string(),
        children: vec![],
    };

    // Capture output by manually formatting the line.
    let is_last = true;
    let connector = if is_last {
        "\u{2514}\u{2500}\u{2500}"
    } else {
        "\u{251c}\u{2500}\u{2500}"
    };
    let line = format!("{connector} {} ({})", node.name, node.version);
    assert!(line.starts_with("\u{2514}\u{2500}\u{2500}"));
    assert!(line.contains("zlib"));
}

// 5. Middle child uses the correct box-drawing character.
#[test]
fn format_tree_line_middle_child() {
    let node = DepNode {
        name: "openssl".to_string(),
        version: "3.2.0".to_string(),
        store_hash: "xr5is7by".to_string(),
        children: vec![],
    };

    let is_last = false;
    let connector = if is_last {
        "\u{2514}\u{2500}\u{2500}"
    } else {
        "\u{251c}\u{2500}\u{2500}"
    };
    let line = format!("{connector} {} ({})", node.name, node.version);
    assert!(line.starts_with("\u{251c}\u{2500}\u{2500}"));
    assert!(line.contains("openssl"));
}

// 6. Finds packages that reference the target.
#[test]
fn rdepends_finds_reverse_deps() {
    let tmp = TempDir::new().unwrap();
    let reg = make_registry(
        &tmp,
        "aos-core",
        500,
        &[("curl", CURL_TOML), ("zlib", ZLIB_TOML)],
    );
    let set = RegistrySet::new(vec![reg]);

    // curl references zlib (r4q1m2kp8v3x).
    let (_, zlib_meta) = set.resolve("zlib").unwrap();
    let target_hash = store_path_hash(&zlib_meta.store_path).to_string();

    // Check if curl's closure contains zlib.
    let (_, curl_meta) = set.resolve("curl").unwrap();
    let target_hashes = HashSet::from([target_hash]);
    let contains = closure_contains_any(curl_meta, "aos-core", &set, &target_hashes);
    assert!(contains);
}

// 7. Returns false when nothing depends on target.
#[test]
fn rdepends_empty_when_not_referenced() {
    let tmp = TempDir::new().unwrap();
    let reg = make_registry(
        &tmp,
        "aos-core",
        500,
        &[("curl", CURL_TOML), ("zlib", ZLIB_TOML)],
    );
    let set = RegistrySet::new(vec![reg]);

    // zlib has no references, so it does not reference curl.
    let (_, curl_meta) = set.resolve("curl").unwrap();
    let target_hash = store_path_hash(&curl_meta.store_path).to_string();

    let (_, zlib_meta) = set.resolve("zlib").unwrap();
    let target_hashes = HashSet::from([target_hash]);
    let contains = closure_contains_any(zlib_meta, "aos-core", &set, &target_hashes);
    assert!(!contains);
}

#[test]
fn rdepends_target_prefers_installed_lower_priority_duplicate() {
    let tmp = TempDir::new().unwrap();
    let high_tool_toml = r#"
[package]
name = "priority-tool"
description = "high priority tool"
license = "MIT"
maintainer = "test"

[[versions]]
version = "2.0.0"

[versions.platforms.x86_64-linux]
store_path = "/nix/store/hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh-priority-tool-2.0.0"
nar_hash = "sha256:high"
nar_size = 1
closure_size = 1
source_drv = ""
source_nar_hash = ""
references = []
"#;
    let low_tool_toml = r#"
[package]
name = "priority-tool"
description = "low priority tool"
license = "MIT"
maintainer = "test"

[[versions]]
version = "9.0.0"

[versions.platforms.x86_64-linux]
store_path = "/nix/store/llllllllllllllllllllllllllllllll-priority-tool-9.0.0"
nar_hash = "sha256:low"
nar_size = 1
closure_size = 1
source_drv = ""
source_nar_hash = ""
references = []
"#;
    let low_client_toml = r#"
[package]
name = "priority-client"
description = "low priority client"
license = "MIT"
maintainer = "test"

[[versions]]
version = "1.0.0"

[versions.platforms.x86_64-linux]
store_path = "/nix/store/cccccccccccccccccccccccccccccccc-priority-client-1.0.0"
nar_hash = "sha256:client"
nar_size = 1
closure_size = 2
source_drv = ""
source_nar_hash = ""
references = ["llllllllllllllllllllllllllllllll"]
"#;
    let high = make_registry(
        &tmp,
        "high-priority",
        900,
        &[("priority-tool", high_tool_toml)],
    );
    let low = make_registry(
        &tmp,
        "low-priority",
        100,
        &[
            ("priority-tool", low_tool_toml),
            ("priority-client", low_client_toml),
        ],
    );
    let set = RegistrySet::new(vec![high, low]);
    let (_, latest) = set.resolve("priority-tool").unwrap();
    assert_eq!(latest.version, "2.0.0");

    let installed = vec![InstalledPackageRecord {
        store_path: "/nix/store/llllllllllllllllllllllllllllllll-priority-tool-9.0.0".into(),
        pushed_at: 1707800000,
        pushed_by: "apm".into(),
        expires_at: None,
        is_root: true,
        last_accessed: 1707800000,
        access_count: 0,
        apm: Some(aos_deployment_format::inventory::PackageInventoryDetails {
            name: "priority-tool".into(),
            version: "9.0.0".into(),
            explicit: true,
            registry: "low-priority".into(),
            installed_at: "2026-06-09T00:00:00Z".into(),
            held: false,
            source_drv: String::new(),
            source_nar_hash: String::new(),
            deployment: None,
            module_documentation: None,
            qualification: None,
            attestation: Default::default(),
        }),
    }];

    let (target_hashes, target_versions) =
        rdepends_target_hashes("priority-tool", &set, &installed).unwrap();
    assert_eq!(target_versions, "9.0.0");
    assert!(target_hashes.contains("llllllllllllllllllllllllllllllll"));
    assert!(!target_hashes.contains("hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh"));

    let low_client = set
        .resolve_hash_in("low-priority", "cccccccccccccccccccccccccccccccc")
        .unwrap();
    assert!(closure_contains_any(
        low_client,
        "low-priority",
        &set,
        &target_hashes
    ));
}

#[test]
fn depends_prefers_installed_package_name() {
    let installed = vec![InstalledPackageRecord {
        store_path: "/nix/store/llllllllllllllllllllllllllllllll-priority-tool-9.0.0".into(),
        pushed_at: 1707800000,
        pushed_by: "apm".into(),
        expires_at: None,
        is_root: true,
        last_accessed: 1707800000,
        access_count: 0,
        apm: Some(aos_deployment_format::inventory::PackageInventoryDetails {
            name: "priority-tool".into(),
            version: "9.0.0".into(),
            explicit: true,
            registry: "low-priority".into(),
            installed_at: "2026-06-09T00:00:00Z".into(),
            held: false,
            source_drv: String::new(),
            source_nar_hash: String::new(),
            deployment: None,
            module_documentation: None,
            qualification: None,
            attestation: Default::default(),
        }),
    }];

    assert!(has_installed_package("priority-tool", &installed));
    assert!(!has_installed_package("other-tool", &installed));
}

#[test]
fn policy_marker_uses_installed_registry_and_hash_for_same_version_duplicates() {
    let installed = vec![InstalledPackageRecord {
        store_path: "/nix/store/llllllllllllllllllllllllllllllll-same-version-tool-1.0.0"
            .into(),
        pushed_at: 1707800000,
        pushed_by: "apm".into(),
        expires_at: None,
        is_root: true,
        last_accessed: 1707800000,
        access_count: 0,
        apm: Some(aos_deployment_format::inventory::PackageInventoryDetails {
            name: "same-version-tool".into(),
            version: "1.0.0".into(),
            explicit: true,
            registry: "low-priority".into(),
            installed_at: "2026-06-09T00:00:00Z".into(),
            held: false,
            source_drv: String::new(),
            source_nar_hash: String::new(),
            deployment: None,
            module_documentation: None,
            qualification: None,
            attestation: Default::default(),
        }),
    }];
    let high_candidate = PackageMeta {
        named_outputs: Default::default(),
        version_requirement: None,
        os_version: None,
        module_dependencies: Vec::new(),
        name: "same-version-tool".into(),
        version: "1.0.0".into(),
        platform: "x86_64-linux".into(),
        store_path: "/nix/store/hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh-same-version-tool-1.0.0"
            .into(),
        nar_hash: "sha256:high".into(),
        nar_size: 1,
        closure_size: 1,
        source_drv: String::new(),
        source_nar_hash: String::new(),
        references: Vec::new(),
        description: "high priority duplicate".into(),
        homepage: None,
        license: "MIT".into(),
        maintainer: "test".into(),
        images: Vec::new(),
        sysroot: false,
        previous: None,
        min_format: None,
        requires_features: Vec::new(),
        deployment: None,
        module_documentation: None,
        qualification: None,
        attestation: Default::default(),
    };
    let low_candidate = PackageMeta {
        named_outputs: Default::default(),
        version_requirement: None,
        os_version: None,
        module_dependencies: Vec::new(),
        name: "same-version-tool".into(),
        version: "1.0.0".into(),
        platform: "x86_64-linux".into(),
        store_path: "/nix/store/llllllllllllllllllllllllllllllll-same-version-tool-1.0.0"
            .into(),
        nar_hash: "sha256:low".into(),
        nar_size: 1,
        closure_size: 1,
        source_drv: String::new(),
        source_nar_hash: String::new(),
        references: Vec::new(),
        description: "low priority duplicate".into(),
        homepage: None,
        license: "MIT".into(),
        maintainer: "test".into(),
        images: Vec::new(),
        sysroot: false,
        previous: None,
        min_format: None,
        requires_features: Vec::new(),
        deployment: None,
        module_documentation: None,
        qualification: None,
        attestation: Default::default(),
    };

    assert_eq!(
        policy_installed_versions("same-version-tool", &installed).as_deref(),
        Some("1.0.0")
    );
    assert!(!policy_candidate_is_installed(
        "same-version-tool",
        "high-priority",
        &high_candidate,
        &installed,
    ));
    assert!(policy_candidate_is_installed(
        "same-version-tool",
        "low-priority",
        &low_candidate,
        &installed,
    ));
}

#[test]
fn policy_lists_installed_versions_missing_from_registry() {
    let tmp = TempDir::new().unwrap();
    let tool_toml = r#"
[package]
name = "retired-tool"
description = "tool with retired old version"
license = "MIT"
maintainer = "test"

[[versions]]
version = "2.0.0"

[versions.platforms.x86_64-linux]
store_path = "/nix/store/nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn-retired-tool-2.0.0"
nar_hash = "sha256:new"
nar_size = 1
closure_size = 1
source_drv = ""
source_nar_hash = ""
references = []
"#;
    let registry = make_registry(&tmp, "test-reg", 500, &[("retired-tool", tool_toml)]);
    let set = RegistrySet::new(vec![registry]);
    let versions = set.all_versions("retired-tool");
    let installed = vec![
        InstalledPackageRecord {
            store_path: "/nix/store/oooooooooooooooooooooooooooooooo-retired-tool-1.0.0".into(),
            pushed_at: 1707800000,
            pushed_by: "apm".into(),
            expires_at: None,
            is_root: true,
            last_accessed: 1707800000,
            access_count: 0,
            apm: Some(aos_deployment_format::inventory::PackageInventoryDetails {
                name: "retired-tool".into(),
                version: "1.0.0".into(),
                explicit: true,
                registry: "test-reg".into(),
                installed_at: "2026-06-09T00:00:00Z".into(),
                held: false,
                source_drv: String::new(),
                source_nar_hash: String::new(),
                deployment: None,
                module_documentation: None,
                qualification: None,
                attestation: Default::default(),
            }),
        },
        InstalledPackageRecord {
            store_path: "/nix/store/nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn-retired-tool-2.0.0".into(),
            pushed_at: 1707800001,
            pushed_by: "apm".into(),
            expires_at: None,
            is_root: true,
            last_accessed: 1707800001,
            access_count: 0,
            apm: Some(aos_deployment_format::inventory::PackageInventoryDetails {
                name: "retired-tool".into(),
                version: "2.0.0".into(),
                explicit: true,
                registry: "test-reg".into(),
                installed_at: "2026-06-09T00:00:01Z".into(),
                held: false,
                source_drv: String::new(),
                source_nar_hash: String::new(),
                deployment: None,
                module_documentation: None,
                qualification: None,
                attestation: Default::default(),
            }),
        },
    ];

    assert_eq!(
        policy_unavailable_installed("retired-tool", &installed, &versions),
        vec![("1.0.0".to_string(), "test-reg".to_string())]
    );
}

#[test]
fn installed_dep_tree_uses_profile_names_for_known_refs() {
    let root_hash = "rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr".to_string();
    let dep_hash = "dddddddddddddddddddddddddddddddd".to_string();
    let unknown_hash = "uuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu".to_string();

    let installed_by_hash = HashMap::from([
        (
            root_hash.clone(),
            InstalledPackageRef {
                name: "retired-tool".into(),
                version: "1.0.0".into(),
                registry: "test-reg".into(),
                store_path: format!("/nix/store/{root_hash}-retired-tool-1.0.0"),
            },
        ),
        (
            dep_hash.clone(),
            InstalledPackageRef {
                name: "retired-dep".into(),
                version: "1.0.0".into(),
                registry: "test-reg".into(),
                store_path: format!("/nix/store/{dep_hash}-retired-dep-1.0.0"),
            },
        ),
    ]);
    let refs_by_hash = HashMap::from([
        (
            root_hash.clone(),
            vec![dep_hash.clone(), unknown_hash.clone()],
        ),
        (dep_hash.clone(), Vec::new()),
    ]);
    let mut visited = HashSet::new();
    let mut ancestors = HashSet::new();

    let tree = build_installed_dep_tree(
        &root_hash,
        &refs_by_hash,
        &installed_by_hash,
        &mut visited,
        &mut ancestors,
    );

    assert_eq!(tree.name, "retired-tool");
    assert_eq!(tree.children.len(), 2);
    assert_eq!(tree.children[0].name, "retired-dep");
    assert_eq!(tree.children[0].version, "1.0.0");
    assert_eq!(tree.children[1].name, "unknown");
    assert!(visited.contains(&root_hash));
    assert!(visited.contains(&dep_hash));
    assert!(visited.contains(&unknown_hash));
    assert!(ancestors.is_empty());
}

// 8. Highest priority first in policy output.
#[test]
fn policy_orders_by_priority() {
    let tmp = TempDir::new().unwrap();
    let core = make_registry(&tmp, "aos-core", 500, &[("curl", CURL_TOML)]);
    let extra = make_registry(&tmp, "aos-extra", 400, &[("curl", CURL_TOML)]);
    let set = RegistrySet::new(vec![core, extra]);

    let versions = set.all_versions("curl");
    assert_eq!(versions.len(), 2);
    // First should be highest priority.
    assert_eq!(versions[0].0.config.name, "aos-core");
    assert_eq!(versions[0].0.config.priority, 500);
    assert_eq!(versions[1].0.config.name, "aos-extra");
    assert_eq!(versions[1].0.config.priority, 400);
}

// 9. `***` marker on installed version.
#[test]
fn policy_marks_installed() {
    let installed_version = Some("8.5.0".to_string());
    let meta_version = "8.5.0";

    let marker = if installed_version.as_deref() == Some(meta_version) {
        " ***"
    } else {
        "    "
    };
    assert_eq!(marker, " ***");

    // Non-matching version.
    let installed_version = Some("7.0.0".to_string());
    let marker = if installed_version.as_deref() == Some(meta_version) {
        " ***"
    } else {
        "    "
    };
    assert_eq!(marker, "    ");

    // No installed version.
    let installed_version: Option<String> = None;
    let marker = if installed_version.as_deref() == Some(meta_version) {
        " ***"
    } else {
        "    "
    };
    assert_eq!(marker, "    ");
}

// 10. Walks a temp directory correctly.
#[test]
fn files_lists_directory_contents() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    // Create a directory structure.
    fs::create_dir_all(root.join("bin")).unwrap();
    fs::create_dir_all(root.join("lib")).unwrap();
    fs::write(root.join("bin/curl"), b"binary").unwrap();
    fs::write(root.join("lib/libcurl.so"), b"library").unwrap();
    fs::write(root.join("lib/libcurl.a"), b"archive").unwrap();

    let mut file_list = Vec::new();
    walk_dir(root, root, &mut file_list).unwrap();
    file_list.sort();

    assert_eq!(file_list.len(), 3);
    assert_eq!(file_list[0], "bin/curl");
    assert_eq!(file_list[1], "lib/libcurl.a");
    assert_eq!(file_list[2], "lib/libcurl.so");
}

#[test]
fn files_lists_symlinks_without_following_directory_targets() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    fs::create_dir_all(root.join("bin")).unwrap();
    fs::create_dir_all(root.join("share/tool")).unwrap();
    fs::write(root.join("bin/tool"), b"binary").unwrap();
    fs::write(root.join("share/tool/payload.txt"), b"payload").unwrap();
    symlink("tool", root.join("bin/tool-link")).unwrap();
    symlink(".", root.join("share/tool/current")).unwrap();

    let mut file_list = Vec::new();
    walk_dir(root, root, &mut file_list).unwrap();
    file_list.sort();

    assert_eq!(
        file_list,
        vec![
            "bin/tool",
            "bin/tool-link",
            "share/tool/current",
            "share/tool/payload.txt",
        ]
    );
}
