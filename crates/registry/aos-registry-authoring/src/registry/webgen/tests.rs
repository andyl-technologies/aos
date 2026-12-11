//! Unit tests for static web-surface generation, SPA staging, and uploads.

use std::path::Path;

use aos_cli_ui::output::Printer;
use aos_nix_cache::backend::AuthOptions;
use aos_registry_client::registry::parse::{CURL_TOML, MULTI_VERSION_TOML, ZLIB_TOML};
use serde_json::Value;
use tempfile::TempDir;

use super::upload::web_content_type;
use super::{WebConfig, generate_web_surface, upload_web_surface_to_all};

/// Build a registry fixture directory: a `registry.toml` plus the given
/// `packages/<first-letter>/<name>.toml` files.
fn make_registry(meta: &str, packages: &[(&str, &str)]) -> TempDir {
    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("registry.toml"), meta).unwrap();
    for (name, content) in packages {
        let dir = tmp.path().join("packages").join(&name[..1]);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("{name}.toml")), content).unwrap();
    }
    tmp
}

const REGISTRY_META: &str =
    "[registry]\nname = \"aos-core\"\ndescription = \"The core AOS registry\"\n";

fn read(out: &Path, rel: &str) -> String {
    std::fs::read_to_string(out.join(rel)).unwrap()
}

#[test]
fn generates_full_surface_with_expected_files() {
    let reg = make_registry(REGISTRY_META, &[("curl", CURL_TOML), ("zlib", ZLIB_TOML)]);
    let out = TempDir::new().unwrap();

    let written = generate_web_surface(reg.path(), out.path(), WebConfig::default()).unwrap();

    // Every promised file exists and is in the returned set.
    for rel in [
        "index.html",
        "web/config.json",
        "web/index.json",
        "web/packages/curl.json",
        "web/packages/zlib.json",
        "browse/curl.html",
        "browse/zlib.html",
    ] {
        assert!(out.path().join(rel).is_file(), "missing {rel}");
        assert!(
            written.iter().any(|p| p.ends_with(rel)),
            "{rel} not returned"
        );
    }
}

#[test]
fn index_json_lists_packages_with_latest_version() {
    let reg = make_registry(REGISTRY_META, &[("curl", CURL_TOML)]);
    let out = TempDir::new().unwrap();
    generate_web_surface(reg.path(), out.path(), WebConfig::default()).unwrap();

    let index: Value = serde_json::from_str(&read(out.path(), "web/index.json")).unwrap();
    assert_eq!(index["name"], "aos-core");
    assert_eq!(index["description"], "The core AOS registry");
    assert_eq!(index["generator"], "apr web generate");
    let pkgs = index["packages"].as_array().unwrap();
    assert_eq!(pkgs.len(), 1);
    assert_eq!(pkgs[0]["name"], "curl");
    assert_eq!(pkgs[0]["latest_version"], "8.5.0");
    assert_eq!(pkgs[0]["license"], "MIT");
}

#[test]
fn package_json_has_versions_and_platforms() {
    let reg = make_registry(REGISTRY_META, &[("curl", CURL_TOML)]);
    let out = TempDir::new().unwrap();
    generate_web_surface(reg.path(), out.path(), WebConfig::default()).unwrap();

    let pkg: Value = serde_json::from_str(&read(out.path(), "web/packages/curl.json")).unwrap();
    assert_eq!(pkg["name"], "curl");
    assert_eq!(pkg["homepage"], "https://curl.se");
    assert!(pkg.get("options").is_none());
    assert!(pkg.get("methods").is_none());
    let versions = pkg["versions"].as_array().unwrap();
    assert_eq!(versions.len(), 1);
    assert_eq!(versions[0]["version"], "8.5.0");
    // CURL_TOML carries both x86_64-linux and aarch64-linux blocks.
    let platforms = versions[0]["platforms"].as_array().unwrap();
    let names: Vec<&str> = platforms
        .iter()
        .map(|p| p["platform"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"x86_64-linux"));
    assert!(names.contains(&"aarch64-linux"));
}

#[test]
fn package_json_includes_darwin_platforms() {
    let darwin_toml = CURL_TOML
        .replace("x86_64-linux", "x86_64-darwin")
        .replace("aarch64-linux", "aarch64-darwin");
    let reg = make_registry(REGISTRY_META, &[("curl", &darwin_toml)]);
    let out = TempDir::new().unwrap();
    generate_web_surface(reg.path(), out.path(), WebConfig::default()).unwrap();

    let package: Value = serde_json::from_str(&read(out.path(), "web/packages/curl.json")).unwrap();
    let platforms = package["versions"][0]["platforms"].as_array().unwrap();
    let names: Vec<&str> = platforms
        .iter()
        .map(|platform| platform["platform"].as_str().unwrap())
        .collect();

    assert!(names.contains(&"x86_64-darwin"));
    assert!(names.contains(&"aarch64-darwin"));
}

#[test]
fn package_json_orders_versions_newest_first() {
    let reg = make_registry(REGISTRY_META, &[("tool", MULTI_VERSION_TOML)]);
    let out = TempDir::new().unwrap();
    generate_web_surface(reg.path(), out.path(), WebConfig::default()).unwrap();

    let pkg: Value = serde_json::from_str(&read(out.path(), "web/packages/tool.json")).unwrap();
    let versions = pkg["versions"].as_array().unwrap();
    assert_eq!(versions.len(), 2);
    assert_eq!(versions[0]["version"], "2.0.0");
    assert_eq!(versions[1]["version"], "1.0.0");

    let index: Value = serde_json::from_str(&read(out.path(), "web/index.json")).unwrap();
    assert_eq!(index["packages"][0]["latest_version"], "2.0.0");
}

#[test]
fn index_html_is_content_bearing_and_first_party() {
    let reg = make_registry(REGISTRY_META, &[("curl", CURL_TOML)]);
    let out = TempDir::new().unwrap();
    generate_web_surface(reg.path(), out.path(), WebConfig::default()).unwrap();

    let html = read(out.path(), "index.html");
    assert!(html.contains("aos-core"));
    assert!(html.contains("curl"));
    assert!(html.contains("browse/curl.html"));
    // No external asset references: every http(s) URL would be off-origin.
    assert!(
        !html.contains("http://") && !html.contains("https://"),
        "index.html must not reference any external URL"
    );
    // No external script/stylesheet tags.
    assert!(!html.contains("<script"));
    assert!(!html.contains("<link"));
}

#[test]
fn browse_html_has_platform_table_and_narinfo_links() {
    let reg = make_registry(REGISTRY_META, &[("curl", CURL_TOML)]);
    let out = TempDir::new().unwrap();
    generate_web_surface(reg.path(), out.path(), WebConfig::default()).unwrap();

    let html = read(out.path(), "browse/curl.html");
    assert!(html.contains("x86_64-linux"));
    assert!(html.contains("aarch64-linux"));
    assert!(html.contains("MIT"));
    // narinfo permalink uses the store-path hash.
    assert!(html.contains("/h7j3k8l2m9n4.narinfo"));
    // The package homepage is the only external URL allowed (declared
    // data, rendered as an escaped link).
    assert!(html.contains("https://curl.se"));
}

#[test]
fn browse_homepage_requires_http_scheme() {
    // A `javascript:` homepage must never become a clickable link —
    // HTML-attribute escaping does not neutralize the scheme.
    let evil = r#"
[package]
name = "evil"
description = "no markup here"
license = "MIT"
maintainer = "aos-team"
homepage = "javascript:alert(document.cookie)"

[[versions]]
version = "1.0.0"

[versions.platforms.x86_64-linux]
store_path = "/var/lib/store/evilhash00001-evil-1.0.0"
nar_hash = "sha256:abc"
nar_size = 1
closure_size = 1
source_drv = ""
source_nar_hash = ""
references = []
"#;
    let reg = make_registry(REGISTRY_META, &[("evil", evil)]);
    let out = TempDir::new().unwrap();
    generate_web_surface(reg.path(), out.path(), WebConfig::default()).unwrap();

    let html = read(out.path(), "browse/evil.html");
    // Rendered as escaped plain text, not inside an href attribute.
    assert!(
        !html.contains("href=\"javascript:"),
        "javascript: homepage must not become a link: {html}"
    );
    assert!(
        html.contains("javascript:alert(document.cookie)"),
        "still shown as text: {html}"
    );

    // A normal https homepage IS rendered as a link.
    let good = r#"
[package]
name = "good"
description = "safe"
license = "MIT"
maintainer = "aos-team"
homepage = "https://curl.se"

[[versions]]
version = "1.0.0"

[versions.platforms.x86_64-linux]
store_path = "/var/lib/store/goodhash00001-good-1.0.0"
nar_hash = "sha256:abc"
nar_size = 1
closure_size = 1
source_drv = ""
source_nar_hash = ""
references = []
"#;
    let reg = make_registry(REGISTRY_META, &[("good", good)]);
    let out = TempDir::new().unwrap();
    generate_web_surface(reg.path(), out.path(), WebConfig::default()).unwrap();

    let html = read(out.path(), "browse/good.html");
    assert!(
        html.contains("<a href=\"https://curl.se\">https://curl.se</a>"),
        "https homepage must be a link: {html}"
    );
}

#[test]
fn package_description_is_html_escaped() {
    let xss = r#"
[package]
name = "evil"
description = "<script>alert('xss')</script> & <b>bold</b>"
license = "MIT"
maintainer = "aos-team"

[[versions]]
version = "1.0.0"

[versions.platforms.x86_64-linux]
store_path = "/var/lib/store/evilhash00001-evil-1.0.0"
nar_hash = "sha256:abc"
nar_size = 1
closure_size = 1
source_drv = ""
source_nar_hash = ""
references = []
"#;
    let reg = make_registry(REGISTRY_META, &[("evil", xss)]);
    let out = TempDir::new().unwrap();
    generate_web_surface(reg.path(), out.path(), WebConfig::default()).unwrap();

    let index_html = read(out.path(), "index.html");
    assert!(!index_html.contains("<script>alert"));
    assert!(index_html.contains("&lt;script&gt;alert"));
    assert!(index_html.contains("&amp;"));

    let browse_html = read(out.path(), "browse/evil.html");
    assert!(!browse_html.contains("<script>alert"));
    assert!(browse_html.contains("&lt;script&gt;"));

    // The JSON snapshot carries the raw text (JSON has no markup hazard).
    let pkg: Value = serde_json::from_str(&read(out.path(), "web/packages/evil.json")).unwrap();
    assert_eq!(
        pkg["description"],
        "<script>alert('xss')</script> & <b>bold</b>"
    );
}

#[test]
fn config_json_carries_branding_defaults() {
    let reg = make_registry(REGISTRY_META, &[]);
    let out = TempDir::new().unwrap();
    let config = WebConfig {
        name: "Acme Registry".to_string(),
        accent: Some("#3366ff".to_string()),
        hub_url: Some("https://hub.example.com".to_string()),
        spa_dist: None,
    };
    generate_web_surface(reg.path(), out.path(), config).unwrap();

    let cfg: Value = serde_json::from_str(&read(out.path(), "web/config.json")).unwrap();
    assert_eq!(cfg["name"], "Acme Registry");
    assert_eq!(cfg["accent"], "#3366ff");
    assert_eq!(cfg["hub_url"], "https://hub.example.com");
}

#[test]
fn config_name_defaults_to_registry_name() {
    let reg = make_registry(REGISTRY_META, &[]);
    let out = TempDir::new().unwrap();
    generate_web_surface(reg.path(), out.path(), WebConfig::default()).unwrap();

    let cfg: Value = serde_json::from_str(&read(out.path(), "web/config.json")).unwrap();
    assert_eq!(cfg["name"], "aos-core");
    // Optional fields are omitted when unset.
    assert!(cfg.get("accent").is_none());
    assert!(cfg.get("hub_url").is_none());
}

#[test]
fn empty_registry_still_generates_valid_surface() {
    let reg = make_registry(REGISTRY_META, &[]);
    let out = TempDir::new().unwrap();
    let written = generate_web_surface(reg.path(), out.path(), WebConfig::default()).unwrap();

    // index.html, config.json, index.json — three files, no packages.
    assert_eq!(written.len(), 3);
    let index: Value = serde_json::from_str(&read(out.path(), "web/index.json")).unwrap();
    assert!(index["packages"].as_array().unwrap().is_empty());
    assert!(read(out.path(), "index.html").contains("No packages published yet"));
}

#[tokio::test]
async fn upload_web_surface_writes_filesystem_destination() {
    let reg = make_registry(REGISTRY_META, &[("curl", CURL_TOML)]);
    let out = TempDir::new().unwrap();
    generate_web_surface(reg.path(), out.path(), WebConfig::default()).unwrap();

    let dest = TempDir::new().unwrap();
    let printer = Printer::new(0, true, false);
    upload_web_surface_to_all(
        out.path(),
        &[format!("file://{}", dest.path().display())],
        &AuthOptions::default(),
        &printer,
    )
    .await
    .unwrap();

    for rel in [
        "index.html",
        "web/config.json",
        "web/index.json",
        "web/packages/curl.json",
        "browse/curl.html",
    ] {
        assert!(dest.path().join(rel).is_file(), "missing uploaded {rel}");
    }
    assert_eq!(
        read(out.path(), "web/index.json"),
        read(dest.path(), "web/index.json"),
    );
}

#[test]
fn spa_dist_is_staged_and_pages_load_it() {
    let reg = make_registry(REGISTRY_META, &[("curl", CURL_TOML)]);
    let out = TempDir::new().unwrap();

    // A fake `trunk build` dist: the three hash-named artifacts.
    let dist = TempDir::new().unwrap();
    std::fs::write(
        dist.path().join("aos-registry-web-deadbeef_bg.wasm"),
        b"\0asm",
    )
    .unwrap();
    std::fs::write(
        dist.path().join("aos-registry-web-deadbeef.js"),
        "export default 1;",
    )
    .unwrap();
    std::fs::write(dist.path().join("app-cafef00d.css"), "body{}").unwrap();

    let config = WebConfig {
        spa_dist: Some(dist.path().to_path_buf()),
        ..WebConfig::default()
    };
    let written = generate_web_surface(reg.path(), out.path(), config).unwrap();

    // The three assets are staged into web/ with normalized names.
    for rel in [
        "web/app-deadbeef_bg.wasm",
        "web/app-deadbeef.js",
        "web/style-cafef00d.css",
    ] {
        assert!(out.path().join(rel).is_file(), "missing staged {rel}");
        assert!(
            written.iter().any(|p| p.ends_with(rel)),
            "{rel} not returned"
        );
    }

    // index.html still carries real content AND now loads the SPA from
    // same-origin web/ assets (no off-origin URL).
    let index = read(out.path(), "index.html");
    assert!(index.contains("curl"), "no-JS content preserved");
    assert!(index.contains("<script type=\"module\">"));
    assert!(index.contains("/web/app-deadbeef.js"));
    assert!(index.contains("/web/app-deadbeef_bg.wasm"));
    assert!(index.contains("/web/style-cafef00d.css"));
    // First-party only: the loader references no off-origin URL.
    assert!(!index.contains("http://") && !index.contains("https://"));

    // Browse pages get the loader too.
    let browse = read(out.path(), "browse/curl.html");
    assert!(browse.contains("/web/app-deadbeef.js"));
    assert!(browse.contains("curl"));
}

#[test]
fn no_spa_dist_keeps_pure_no_js_floor() {
    let reg = make_registry(REGISTRY_META, &[("curl", CURL_TOML)]);
    let out = TempDir::new().unwrap();
    generate_web_surface(reg.path(), out.path(), WebConfig::default()).unwrap();
    let index = read(out.path(), "index.html");
    // No SPA loader and no stylesheet link when no dist is provided.
    assert!(!index.contains("<script"));
    assert!(!index.contains("<link"));
}

#[test]
fn web_content_type_maps_extensions() {
    assert_eq!(web_content_type("index.html"), "text/html; charset=utf-8");
    assert_eq!(web_content_type("web/index.json"), "application/json");
    assert_eq!(web_content_type("web/style.css"), "text/css");
}

#[test]
fn missing_registry_toml_falls_back_to_dir_name() {
    let tmp = TempDir::new().unwrap();
    let reg = tmp.path().join("my-registry");
    std::fs::create_dir_all(reg.join("packages")).unwrap();
    let out = TempDir::new().unwrap();

    generate_web_surface(&reg, out.path(), WebConfig::default()).unwrap();
    let cfg: Value = serde_json::from_str(&read(out.path(), "web/config.json")).unwrap();
    assert_eq!(cfg["name"], "my-registry");
}
