//! Tests for hTTP cache reachability validation and removal of missing catalog entries.

use super::{
    CacheValidationEntry, collect_cache_validation_entries, remove_missing_cache_entries,
    validate_cache_entry,
};
use aos_registry_format::consumer::CacheEntry;
use std::fs;
use tempfile::TempDir;

#[test]
fn cache_validation_entries_honor_package_and_platform_filters() {
    let tmp = TempDir::new().unwrap();
    let pkg_dir = tmp.path().join("packages").join("t");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(
        pkg_dir.join("tool.toml"),
        r#"[package]
name = "tool"
description = "test"
license = "MIT"
maintainer = "test"

[[versions]]
version = "1.0.0"

[versions.platforms.x86_64-linux]
store_path = "/nix/store/aaa111-tool-1.0.0"
nar_hash = "sha256:x86"
nar_size = 1
closure_size = 1
references = []

[versions.platforms.aarch64-linux]
store_path = "/nix/store/bbb222-tool-1.0.0"
nar_hash = "sha256:arm"
nar_size = 1
closure_size = 1
references = []

[[versions.platforms.aarch64-linux.images]]
format = "raw"
store_path = "/nix/store/ccc333-tool-image-1.0.0"
nar_hash = "sha256:image"
nar_size = 1
"#,
    )
    .unwrap();

    let entries =
        collect_cache_validation_entries(tmp.path(), Some("tool"), Some("aarch64-linux")).unwrap();
    assert_eq!(
        entries,
        vec![
            CacheValidationEntry {
                name: "tool".into(),
                platform: "aarch64-linux".into(),
                store_path: "/nix/store/bbb222-tool-1.0.0".into(),
                store_hash: "bbb222".into(),
                nar_hashes: vec!["sha256:arm".into()],
            },
            CacheValidationEntry {
                name: "tool".into(),
                platform: "aarch64-linux".into(),
                store_path: "/nix/store/ccc333-tool-image-1.0.0".into(),
                store_hash: "ccc333".into(),
                nar_hashes: vec!["sha256:image".into()],
            },
        ]
    );
    assert!(
        collect_cache_validation_entries(tmp.path(), Some("missing"), None)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn remove_missing_cache_entries_prunes_platforms_and_images() {
    let tmp = TempDir::new().unwrap();
    let pkg_dir = tmp.path().join("packages/t");
    fs::create_dir_all(&pkg_dir).unwrap();
    let toml_path = pkg_dir.join("tool.toml");
    fs::write(
        &toml_path,
        r#"[package]
name = "tool"
description = "test"
license = "MIT"
maintainer = "test"

[[versions]]
version = "1.0.0"

[versions.platforms.x86_64-linux]
store_path = "/nix/store/aaa111-tool-1.0.0"
nar_hash = "sha256:x86"
nar_size = 1
closure_size = 1
references = []

[versions.platforms.aarch64-linux]
store_path = "/nix/store/bbb222-tool-1.0.0"
nar_hash = "sha256:arm"
nar_size = 1
closure_size = 1
references = []

[[versions.platforms.aarch64-linux.images]]
format = "raw"
store_path = "/nix/store/ccc333-tool-image-1.0.0"
nar_hash = "sha256:image"
nar_size = 1
"#,
    )
    .unwrap();

    let mut missing = std::collections::HashSet::new();
    missing.insert("/nix/store/ccc333-tool-image-1.0.0".to_string());
    assert_eq!(
        remove_missing_cache_entries(tmp.path(), &missing).unwrap(),
        1
    );
    let toml_val: toml::Value = toml::from_str(&fs::read_to_string(&toml_path).unwrap()).unwrap();
    let aarch64 = toml_val
        .get("versions")
        .and_then(|versions| versions.as_array())
        .and_then(|versions| versions.first())
        .and_then(|version| version.get("platforms"))
        .and_then(|platforms| platforms.get("aarch64-linux"))
        .unwrap();
    assert!(aarch64.get("images").is_none());

    missing.clear();
    missing.insert("/nix/store/bbb222-tool-1.0.0".to_string());
    assert_eq!(
        remove_missing_cache_entries(tmp.path(), &missing).unwrap(),
        1
    );
    let toml_val: toml::Value = toml::from_str(&fs::read_to_string(&toml_path).unwrap()).unwrap();
    let platforms = toml_val
        .get("versions")
        .and_then(|versions| versions.as_array())
        .and_then(|versions| versions.first())
        .and_then(|version| version.get("platforms"))
        .and_then(|platforms| platforms.as_table())
        .unwrap();
    assert!(platforms.contains_key("x86_64-linux"));
    assert!(!platforms.contains_key("aarch64-linux"));

    missing.clear();
    missing.insert("/nix/store/aaa111-tool-1.0.0".to_string());
    assert_eq!(
        remove_missing_cache_entries(tmp.path(), &missing).unwrap(),
        1
    );
    assert!(!toml_path.exists());
}

#[tokio::test]
async fn cache_validation_entry_follows_narinfo_url() {
    use aos_http::test_server::{TestHttpServer, TestResponse};

    let narinfo = concat!(
        "StorePath: /nix/store/abc123-tool-1.0.0\n",
        "URL: nar/abc123-sha256-test.nar.zst\n",
        "Compression: zstd\n",
        "NarHash: sha256:test\n",
        "NarSize: 1\n",
    );
    let server = TestHttpServer::serve_handler(move |req| {
        if req.method == "GET" && req.target == "/abc123.narinfo" {
            TestResponse::status(200, "OK", narinfo)
        } else if req.method == "HEAD" && req.target == "/nar/abc123-sha256-test.nar.zst" {
            TestResponse::status(200, "OK", Vec::new())
        } else {
            TestResponse::status(404, "Not Found", Vec::new())
        }
    })
    .await
    .unwrap();

    let result = validate_cache_entry(
        &reqwest::Client::new(),
        &[CacheEntry {
            url: server.base_url(),
            priority: 100,
        }],
        CacheValidationEntry {
            name: "tool".into(),
            platform: "x86_64-linux".into(),
            store_path: "/nix/store/abc123-tool-1.0.0".into(),
            store_hash: "abc123".into(),
            nar_hashes: vec!["sha256:test".into()],
        },
    )
    .await;

    assert!(result.found, "{result:?}");
}
