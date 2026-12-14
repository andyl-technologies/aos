//! Unit tests for user-scope package installation.

use super::*;
use std::os::unix::fs::symlink;
use tempfile::TempDir;

use crate::profile::Generation;
use crate::registry::keys;
use aos_registry_format::consumer::AttestationMeta;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const TEST_PROVENANCE_KEY_ID: &str = "builder";

fn summary_download(store_path: &str, file_size: Option<u64>) -> ResolvedDownload {
    let mut info = narinfo::parse(&format!(
        "StorePath: {store_path}\nURL: nar/test.nar\nNarHash: sha256:test\nNarSize: 656\n"
    ))
    .unwrap();
    info.file_size = file_size;
    ResolvedDownload {
        req: DownloadRequest {
            store_path: store_path.to_string(),
            mirror_url: "https://cache.example.test".to_string(),
            fallback_mirrors: Vec::new(),
        },
        narinfo: info,
    }
}

#[test]
fn base_provided_root_does_not_skip_other_requested_roots_or_split_json() {
    let base = sample_package("curl", "1.0.0", "/nix/store/base-curl");
    let added = sample_package("nginx", "1.0.0", "/nix/store/added-nginx");
    let mut closures = vec![
        sample_closure(base.clone(), vec![base]),
        sample_closure(added.clone(), vec![added]),
    ];

    let provided = partition_base_provided_closures(&mut closures, |closure| {
        (closure.root.name == "curl").then(|| ("aos".into(), "1".into()))
    });

    assert_eq!(provided.len(), 1);
    assert_eq!(closures.len(), 1);
    assert_eq!(closures[0].root.name, "nginx");
    let options = InstallOptions::default();
    let result = install_result_json(&InstallResultSummary {
        status: "installed",
        packages: &["curl".into(), "nginx".into()],
        closures: &closures,
        options: &options,
        dry_run: false,
        resolved_downloads: &[],
        downloaded: 0,
        imported: 0,
        generation: None,
    });
    let encoded = serde_json::to_string(&result).expect("one install result");
    let decoded: serde_json::Value = serde_json::from_str(&encoded).expect("one JSON document");
    assert_eq!(decoded["requested"], serde_json::json!(["curl", "nginx"]));
}

#[test]
fn install_summary_explains_documentation_only_downloads_and_local_reuse() {
    let mut package = sample_package("xz", "5.8.3", "/nix/store/root-xz");
    package.nar_size = 993336;
    let docs = summary_download("/nix/store/docs-xz.json", Some(656));

    let summary = install_size_summary(&[docs], &[&package]);

    assert_eq!(
        summary,
        "Need to download 656 B.\nPackage size including dependencies: 970.1 KiB.\nReusing 1 package(s) already available locally.",
    );
}

#[test]
fn install_summary_does_not_claim_downloaded_packages_are_reused() {
    let package = sample_package("xz", "5.8.3", "/nix/store/root-xz");
    let download = summary_download(&package.store_path, Some(332180));

    let summary = install_size_summary(&[download], &[&package]);

    assert!(summary.starts_with("Need to download 324.4 KiB."));
    assert!(!summary.contains("Reusing"));
}

#[test]
fn install_summary_reports_unknown_download_sizes_instead_of_zero() {
    let download = summary_download("/nix/store/root-xz", None);

    assert!(install_size_summary(&[download], &[]).starts_with("Need to download unknown."));
}

#[test]
fn platform_returns_valid() {
    let p = native_platform();
    aos_registry_format::consumer::validate_platform_name(&p).unwrap();
}

fn sample_package(name: &str, version: &str, store_path: &str) -> PackageMeta {
    PackageMeta {
        name: name.to_string(),
        version: version.to_string(),
        description: String::new(),
        homepage: None,
        license: "MIT".to_string(),
        maintainer: "test".to_string(),
        platform: "x86_64-linux".to_string(),
        store_path: store_path.to_string(),
        nar_hash: "sha256:test".to_string(),
        nar_size: 1,
        references: Vec::new(),
        source_drv: String::new(),
        source_nar_hash: String::new(),
        named_outputs: std::collections::BTreeMap::new(),
        version_requirement: None,
        os_version: None,
        module_dependencies: Vec::new(),
        closure_size: 1,
        sysroot: false,
        previous: None,
        images: Vec::new(),
        min_format: None,
        requires_features: Vec::new(),
        deployment: None,
        module_documentation: None,
        qualification: None,
        attestation: Default::default(),
    }
}

fn sample_installed(name: &str, version: &str, store_path: &str) -> InstalledPackageRecord {
    sample_installed_with_explicit(name, version, store_path, true)
}

fn sample_installed_with_explicit(
    name: &str,
    version: &str,
    store_path: &str,
    explicit: bool,
) -> InstalledPackageRecord {
    InstalledPackageRecord {
        store_path: store_path.to_string(),
        pushed_at: 1,
        pushed_by: "apm".to_string(),
        expires_at: None,
        is_root: true,
        last_accessed: 1,
        access_count: 0,
        apm: Some(PackageInventoryDetails {
            name: name.to_string(),
            version: version.to_string(),
            explicit,
            registry: "test-reg".to_string(),
            installed_at: "2026-06-09T00:00:00Z".to_string(),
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

fn sample_installed_with_flags(
    name: &str,
    version: &str,
    store_path: &str,
    explicit: bool,
    held: bool,
) -> InstalledPackageRecord {
    let mut meta = sample_installed_with_explicit(name, version, store_path, explicit);
    meta.apm.as_mut().unwrap().held = held;
    meta
}

fn sample_installed_from_registry(
    name: &str,
    version: &str,
    registry: &str,
    store_path: &str,
) -> InstalledPackageRecord {
    sample_installed_from_registry_with_flags(name, version, registry, store_path, true, false)
}

fn sample_installed_from_registry_with_flags(
    name: &str,
    version: &str,
    registry: &str,
    store_path: &str,
    explicit: bool,
    held: bool,
) -> InstalledPackageRecord {
    let mut meta = sample_installed_with_flags(name, version, store_path, explicit, held);
    meta.apm.as_mut().unwrap().registry = registry.to_string();
    meta
}

fn sample_closure(root: PackageMeta, closure: Vec<PackageMeta>) -> ResolvedClosure {
    ResolvedClosure {
        registry_name: "test-reg".to_string(),
        root,
        closure,
        total_nar_size: 1,
    }
}

mod closure;
mod provenance;
