//! Tests for nix store introspection, release-policy checks, and realisation graph publication.

use super::{
    RELEASE_POLICY_RELATIVE_PATH, extract_hash, first_letter, parse_store_path,
    read_release_policy, resolve_publish_platform, store_dir_from_store_path,
    validate_package_release_policy_in_closures, validate_store_path_release_policy_in_closure,
};
use crate::registry_ops::test_support::{release_policy_info, write_internal_release_policy};
use aos_registry_format::platform::native_platform;
use std::fs;
use tempfile::TempDir;

#[test]
fn publish_platform_uses_cross_target_marker() {
    let output = TempDir::new().unwrap();
    let support = output.path().join("nix-support");
    fs::create_dir(&support).unwrap();
    fs::write(support.join("aos-target-platform"), "aarch64-darwin\n").unwrap();

    assert_eq!(
        resolve_publish_platform(output.path().to_str().unwrap(), None).unwrap(),
        "aarch64-darwin"
    );
}

#[test]
fn publish_platform_accepts_matching_explicit_target() {
    let output = TempDir::new().unwrap();
    let support = output.path().join("nix-support");
    fs::create_dir(&support).unwrap();
    fs::write(support.join("aos-target-platform"), "x86_64-darwin\n").unwrap();

    assert_eq!(
        resolve_publish_platform(output.path().to_str().unwrap(), Some("x86_64-darwin")).unwrap(),
        "x86_64-darwin"
    );
}

#[test]
fn publish_platform_rejects_mismatched_explicit_target() {
    let output = TempDir::new().unwrap();
    let support = output.path().join("nix-support");
    fs::create_dir(&support).unwrap();
    fs::write(support.join("aos-target-platform"), "aarch64-darwin\n").unwrap();

    let error = resolve_publish_platform(output.path().to_str().unwrap(), Some("x86_64-linux"))
        .unwrap_err();
    assert!(format!("{error:#}").contains("disagrees with target platform marker"));
}

#[test]
fn publish_platform_preserves_native_fallback_for_legacy_outputs() {
    let output = TempDir::new().unwrap();

    assert_eq!(
        resolve_publish_platform(output.path().to_str().unwrap(), None).unwrap(),
        native_platform()
    );
}

#[test]
fn publish_platform_treats_single_file_store_path_as_unmarked() {
    let tmp = TempDir::new().unwrap();
    let single_file = tmp
        .path()
        .join("0000000000000000000000000000000a-aos-sbx-init-0.1.0");
    fs::write(&single_file, b"#!/bin/sh\n").unwrap();

    assert_eq!(
        resolve_publish_platform(single_file.to_str().unwrap(), None).unwrap(),
        native_platform()
    );
    assert_eq!(
        resolve_publish_platform(single_file.to_str().unwrap(), Some("aarch64-linux")).unwrap(),
        "aarch64-linux"
    );
}

#[test]
fn release_policy_treats_single_file_store_path_as_unmarked() {
    let tmp = TempDir::new().unwrap();
    let root = tmp
        .path()
        .join("0000000000000000000000000000000a-aos-sandbox-0.1.0");
    let single_file = tmp
        .path()
        .join("0000000000000000000000000000000b-aos-sbx-init-0.1.0");
    fs::create_dir_all(&root).unwrap();
    fs::write(&single_file, b"#!/bin/sh\n").unwrap();

    assert_eq!(read_release_policy(&single_file).unwrap(), None);

    validate_store_path_release_policy_in_closure(
        &release_policy_info(
            &root,
            vec![extract_hash(single_file.to_str().unwrap()).to_owned()],
        ),
        &[
            root.to_string_lossy().into_owned(),
            single_file.to_string_lossy().into_owned(),
        ],
    )
    .unwrap();
}

#[test]
fn raw_internal_component_publication_is_rejected() {
    let tmp = TempDir::new().unwrap();
    let component = tmp
        .path()
        .join("0000000000000000000000000000000a-internal-component");
    write_internal_release_policy(&component, "build-1");

    let error = validate_store_path_release_policy_in_closure(
        &release_policy_info(&component, vec![]),
        &[component.to_string_lossy().into_owned()],
    )
    .unwrap_err();
    let rendered = format!("{error:#}");
    assert!(rendered.contains("is not an aggregate release root"));
}

#[test]
fn unmarked_wrapper_around_internal_component_is_rejected() {
    let tmp = TempDir::new().unwrap();
    let wrapper = tmp.path().join("0000000000000000000000000000000a-wrapper");
    let component = tmp
        .path()
        .join("0000000000000000000000000000000b-component");
    fs::create_dir_all(&wrapper).unwrap();
    write_internal_release_policy(&component, "build-1");
    let error = validate_store_path_release_policy_in_closure(
        &release_policy_info(
            &wrapper,
            vec![extract_hash(component.to_str().unwrap()).to_owned()],
        ),
        &[
            wrapper.to_string_lossy().into_owned(),
            component.to_string_lossy().into_owned(),
        ],
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("has no aggregate release policy"));
}

#[test]
fn plugin_shaped_wrapper_around_internal_component_is_rejected() {
    let tmp = TempDir::new().unwrap();
    let plugin = tmp
        .path()
        .join("0000000000000000000000000000000a-component-plugin");
    let component = tmp
        .path()
        .join("0000000000000000000000000000000b-component");
    fs::create_dir_all(&plugin).unwrap();
    write_internal_release_policy(&component, "build-1");
    let error = validate_store_path_release_policy_in_closure(
        &release_policy_info(
            &plugin,
            vec![extract_hash(component.to_str().unwrap()).to_owned()],
        ),
        &[
            plugin.to_string_lossy().into_owned(),
            component.to_string_lossy().into_owned(),
        ],
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("has no aggregate release policy"));
}

#[test]
fn complete_aggregate_publication_retains_matching_source() {
    let tmp = TempDir::new().unwrap();
    let suite = tmp
        .path()
        .join("0000000000000000000000000000000a-aggregate-suite");
    let component = tmp
        .path()
        .join("0000000000000000000000000000000b-internal-component");
    let source = tmp
        .path()
        .join("0000000000000000000000000000000c-corresponding-source");
    fs::create_dir_all(suite.join("nix-support")).unwrap();
    write_internal_release_policy(&component, "build-1");
    fs::create_dir_all(source.join("nix-support")).unwrap();
    fs::write(
        source.join("nix-support/aos-corresponding-source-info"),
        "build_id=build-1\n",
    )
    .unwrap();
    fs::write(
        suite.join(RELEASE_POLICY_RELATIVE_PATH),
        format!(
            "policy_version=1\nartifact_role=aggregate-release-root\nstandalone_release=true\npair_count=1\npair_1_component_path={}\npair_1_corresponding_source_path={}\npair_1_identity=build-1\n",
            component.display(),
            source.display()
        ),
    )
    .unwrap();
    let paired = release_policy_info(
        &suite,
        vec![
            extract_hash(component.to_str().unwrap()).to_string(),
            extract_hash(source.to_str().unwrap()).to_string(),
        ],
    );
    validate_store_path_release_policy_in_closure(
        &paired,
        &[
            suite.to_string_lossy().into_owned(),
            component.to_string_lossy().into_owned(),
            source.to_string_lossy().into_owned(),
        ],
    )
    .unwrap();
}

#[test]
fn aggregate_root_authorizes_co_retained_runtime_dependency_closures() {
    let tmp = TempDir::new().unwrap();
    let suite = tmp.path().join("0000000000000000000000000000000a-suite");
    let helper = tmp
        .path()
        .join("0000000000000000000000000000000b-suite-helper");
    let component = tmp
        .path()
        .join("0000000000000000000000000000000c-restricted-component");
    let source = tmp
        .path()
        .join("0000000000000000000000000000000d-restricted-component-source");

    fs::create_dir_all(suite.join("nix-support")).unwrap();
    fs::create_dir_all(&helper).unwrap();
    write_internal_release_policy(&component, "build-1");
    fs::create_dir_all(source.join("nix-support")).unwrap();
    fs::write(
        source.join("nix-support/aos-corresponding-source-info"),
        "build_id=build-1\n",
    )
    .unwrap();
    fs::write(
        suite.join(RELEASE_POLICY_RELATIVE_PATH),
        format!(
            "policy_version=1\nartifact_role=aggregate-release-root\nstandalone_release=true\npair_count=1\npair_1_component_path={}\npair_1_corresponding_source_path={}\npair_1_identity=build-1\n",
            component.display(),
            source.display()
        ),
    )
    .unwrap();

    let suite_path = suite.to_string_lossy().into_owned();
    let helper_path = helper.to_string_lossy().into_owned();
    let component_path = component.to_string_lossy().into_owned();
    let source_path = source.to_string_lossy().into_owned();
    let closures = vec![
        vec![
            suite_path.clone(),
            helper_path.clone(),
            component_path.clone(),
            source_path.clone(),
        ],
        vec![helper_path.clone(), component_path.clone()],
        vec![component_path.clone()],
        vec![source_path.clone()],
    ];

    let suite_info = release_policy_info(
        &suite,
        vec![
            extract_hash(&helper_path).to_owned(),
            extract_hash(&component_path).to_owned(),
            extract_hash(&source_path).to_owned(),
        ],
    );
    validate_package_release_policy_in_closures(&suite_info, &closures).unwrap();

    // Publishing the helper or raw internal component directly still fails closed.
    let helper_info = release_policy_info(&helper, vec![extract_hash(&component_path).to_owned()]);
    let helper_error = validate_package_release_policy_in_closures(
        &helper_info,
        &[vec![helper_path, component_path.clone()]],
    )
    .unwrap_err();
    assert!(format!("{helper_error:#}").contains("has no aggregate release policy"));

    let component_info = release_policy_info(&component, vec![]);
    let component_error =
        validate_package_release_policy_in_closures(&component_info, &[vec![component_path]])
            .unwrap_err();
    assert!(format!("{component_error:#}").contains("is not an aggregate release root"));
}

#[test]
fn non_aggregate_root_rejects_restricted_component_in_co_retained_dependency() {
    let tmp = TempDir::new().unwrap();
    let package = tmp.path().join("0000000000000000000000000000000a-unmarked");
    let helper = tmp
        .path()
        .join("0000000000000000000000000000000b-suite-helper");
    let component = tmp
        .path()
        .join("0000000000000000000000000000000c-restricted-component");

    fs::create_dir_all(&package).unwrap();
    fs::create_dir_all(&helper).unwrap();
    write_internal_release_policy(&component, "build-1");

    let error = validate_package_release_policy_in_closures(
        &release_policy_info(&package, vec![]),
        &[
            vec![package.to_string_lossy().into_owned()],
            vec![
                helper.to_string_lossy().into_owned(),
                component.to_string_lossy().into_owned(),
            ],
        ],
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("has no aggregate release policy"));
}

#[test]
fn aggregate_root_rejects_uncovered_restricted_component_in_co_retained_dependency() {
    let tmp = TempDir::new().unwrap();
    let suite = tmp.path().join("0000000000000000000000000000000a-suite");
    let component_covered = tmp
        .path()
        .join("0000000000000000000000000000000b-restricted-component");
    let source = tmp
        .path()
        .join("0000000000000000000000000000000c-restricted-component-source");
    let component_uncovered = tmp
        .path()
        .join("0000000000000000000000000000000d-restricted-component-other");

    fs::create_dir_all(suite.join("nix-support")).unwrap();
    write_internal_release_policy(&component_covered, "build-1");
    write_internal_release_policy(&component_uncovered, "build-2");
    fs::create_dir_all(source.join("nix-support")).unwrap();
    fs::write(
        source.join("nix-support/aos-corresponding-source-info"),
        "build_id=build-1\n",
    )
    .unwrap();
    fs::write(
        suite.join(RELEASE_POLICY_RELATIVE_PATH),
        format!(
            "policy_version=1\nartifact_role=aggregate-release-root\nstandalone_release=true\npair_count=1\npair_1_component_path={}\npair_1_corresponding_source_path={}\npair_1_identity=build-1\n",
            component_covered.display(),
            source.display()
        ),
    )
    .unwrap();

    let suite_info = release_policy_info(
        &suite,
        vec![
            extract_hash(component_covered.to_str().unwrap()).to_owned(),
            extract_hash(source.to_str().unwrap()).to_owned(),
        ],
    );
    let error = validate_package_release_policy_in_closures(
        &suite_info,
        &[
            vec![
                suite.to_string_lossy().into_owned(),
                component_covered.to_string_lossy().into_owned(),
                source.to_string_lossy().into_owned(),
            ],
            vec![component_uncovered.to_string_lossy().into_owned()],
        ],
    )
    .unwrap_err();
    assert!(
        format!("{error:#}")
            .contains("aggregate release policy declares 1 pair(s), but closure contains 2 restricted component(s)")
    );
}

#[test]
fn generic_unmarked_qemu_publication_remains_allowed() {
    let tmp = TempDir::new().unwrap();
    let qemu = tmp.path().join("0000000000000000000000000000000a-qemu");
    fs::create_dir_all(&qemu).unwrap();
    validate_store_path_release_policy_in_closure(
        &release_policy_info(&qemu, vec![]),
        &[qemu.to_string_lossy().into_owned()],
    )
    .unwrap();
}

#[test]
fn parse_store_path_standard() {
    let (name, version) =
        parse_store_path("/nix/store/k7j3m8abc123def456ghijklmnopqrst-curl-8.5.0");
    assert_eq!(name, "curl");
    assert_eq!(version, "8.5.0");
}

#[test]
fn parse_store_path_multi_dash_name() {
    let (name, version) =
        parse_store_path("/nix/store/k7j3m8abc123def456ghijklmnopqrst-my-cool-package-1.2.3");
    assert_eq!(name, "my-cool-package");
    assert_eq!(version, "1.2.3");
}

#[test]
fn parse_store_path_no_version() {
    let (name, version) = parse_store_path("/nix/store/k7j3m8abc123def456ghijklmnopqrst-just-name");
    assert_eq!(name, "just-name");
    assert_eq!(version, "0.0.0");
}

#[test]
fn parse_store_path_multibyte_utf8_never_panics() {
    let path = format!("/nix/store/{}-1.2.3", "é".repeat(20));
    let (name, version) = parse_store_path(&path);
    assert_eq!(name, "é".repeat(20));
    assert_eq!(version, "1.2.3");
}

#[test]
fn first_letter_basic() {
    assert_eq!(first_letter("curl"), "c");
    assert_eq!(first_letter("Zlib"), "z");
}

#[test]
fn store_dir_from_store_path_accepts_alternate_stores() {
    assert_eq!(
        store_dir_from_store_path("/nix/store/0123456789abcdfghijklmnpqrsvwxyz-curl-8.5.0"),
        Some("/nix/store"),
    );
    assert_eq!(
        store_dir_from_store_path(
            "/build/aos-root/store/0123456789abcdfghijklmnpqrsvwxyz-curl-8.5.0.drv",
        ),
        Some("/build/aos-root/store"),
    );
    assert_eq!(store_dir_from_store_path("unknown-deriver"), None);
    assert_eq!(
        store_dir_from_store_path("/nix/store/not-a-store-path"),
        None
    );
}
