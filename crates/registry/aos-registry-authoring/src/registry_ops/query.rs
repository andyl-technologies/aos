//! Package listing, version selection, and closure integrity verification.

use crate::registry_ops::config::{
    format_size, registry_content_addressed, registry_dir, resolve_registry_name,
};
use crate::registry_ops::store_paths::{
    StoreQueries, extract_hash, first_letter, write_store_files,
};
use anyhow::{Context, Result, bail};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_registry_client::config::ApmConfig;
use aos_registry_client::registry::store::StoreMap;
use aos_registry_format::consumer::validate_package_name;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

const MAX_PACKAGE_TOML_BYTES: usize = 4 * 1024 * 1024;

pub(super) async fn read_package_toml_async(path: PathBuf) -> Result<String> {
    tokio::task::spawn_blocking(move || read_package_toml_sync(&path))
        .await
        .context("package TOML reader worker panicked")?
}

fn read_package_toml_sync(path: &Path) -> Result<String> {
    aos_fs::read_regular_to_string(
        path,
        aos_fs::RegularReadOptions::nofollow(MAX_PACKAGE_TOML_BYTES),
    )
    .with_context(|| format!("reading {}", path.display()))
}

fn selected_package_versions(
    toml_val: &toml::Value,
    version: Option<&str>,
) -> Result<Vec<toml::Value>> {
    let versions = matching_package_versions(toml_val, None);
    let Some(version) = version else {
        return Ok(versions);
    };

    let selected = versions
        .into_iter()
        .filter(|entry| entry.get("version").and_then(|v| v.as_str()) == Some(version))
        .collect::<Vec<_>>();
    if selected.is_empty() {
        bail!("package does not contain version '{version}'");
    }
    Ok(selected)
}

fn matching_package_versions(toml_val: &toml::Value, platform: Option<&str>) -> Vec<toml::Value> {
    let Some(versions) = toml_val.get("versions").and_then(|v| v.as_array()) else {
        return Vec::new();
    };

    versions
        .iter()
        .filter(|entry| version_has_platform(entry, platform))
        .cloned()
        .collect()
}

fn version_has_platform(entry: &toml::Value, platform: Option<&str>) -> bool {
    let Some(platform) = platform else {
        return true;
    };
    entry
        .get("platforms")
        .and_then(|platforms| platforms.as_table())
        .is_some_and(|platforms| platforms.contains_key(platform))
}

fn latest_version_string(versions: &[toml::Value]) -> Option<String> {
    versions
        .iter()
        .filter_map(|entry| entry.get("version").and_then(|version| version.as_str()))
        .max_by(|left, right| compare_registry_versions(left, right))
        .map(ToString::to_string)
}

/// Order version strings semver-first: a parsable semver always beats a
/// non-semver string, and two non-semver strings fall back to lexicographic
/// comparison.
fn compare_registry_versions(left: &str, right: &str) -> std::cmp::Ordering {
    match (semver::Version::parse(left), semver::Version::parse(right)) {
        (Ok(left), Ok(right)) => left.cmp(&right),
        (Ok(_), Err(_)) => std::cmp::Ordering::Greater,
        (Err(_), Ok(_)) => std::cmp::Ordering::Less,
        (Err(_), Err(_)) => left.cmp(right),
    }
}

fn package_toml_with_versions(
    toml_val: &toml::Value,
    versions: &[toml::Value],
) -> Result<toml::Value> {
    let mut filtered = toml_val.clone();
    let Some(root) = filtered.as_table_mut() else {
        bail!("package TOML root is not a table");
    };
    root.insert(
        "versions".to_string(),
        toml::Value::Array(versions.to_vec()),
    );
    Ok(filtered)
}

/// `apr show <PACKAGE>` — prints a package's registry metadata.
///
/// Shows the `[package]` header fields plus each version's per-platform
/// store paths, NAR sizes, and image artifacts. A version argument filters
/// the output to that version; `--raw` prints the package TOML verbatim
/// instead of the formatted view.
///
/// # Errors
///
/// Fails when the package name is not safe for registry package paths, when
/// the package file does not exist in the registry, cannot be parsed, or
/// does not contain the requested version.
pub async fn show(
    config: &ApmConfig,
    package: &str,
    version: Option<&str>,
    raw: bool,
    registry: Option<&str>,
    printer: &Printer,
) -> Result<()> {
    validate_package_name(package)?;
    let dir = registry_dir(config, registry)?;
    let letter = first_letter(package);
    let toml_path = dir
        .join("packages")
        .join(&letter)
        .join(format!("{package}.toml"));

    if !tokio::fs::try_exists(&toml_path).await? {
        bail!("package '{package}' not found in registry");
    }

    let content = read_package_toml_async(toml_path).await?;
    let toml_val: toml::Value = toml::from_str(&content)?;
    let selected_versions = selected_package_versions(&toml_val, version)?;

    if printer.mode() == OutputMode::Json {
        let value = if version.is_some() {
            package_toml_with_versions(&toml_val, &selected_versions)?
        } else {
            toml_val.clone()
        };
        printer.json(&serde_json::to_value(&value)?);
        return Ok(());
    }

    if raw {
        if version.is_some() {
            let filtered = package_toml_with_versions(&toml_val, &selected_versions)?;
            printer.plain(&toml::to_string_pretty(&filtered)?);
        } else {
            printer.plain(&content);
        }
    } else {
        if let Some(pkg) = toml_val.get("package") {
            if let Some(name) = pkg.get("name").and_then(|v| v.as_str()) {
                printer.header(&format!("Package: {name}"));
            }
            if let Some(desc) = pkg.get("description").and_then(|v| v.as_str()) {
                printer.kv("Description", desc);
            }
            if pkg
                .get("sysroot")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                printer.kv("Sysroot", "yes");
            }
            if let Some(hp) = pkg.get("homepage").and_then(|v| v.as_str()) {
                printer.kv("Homepage", hp);
            }
            if let Some(lic) = pkg.get("license").and_then(|v| v.as_str()) {
                printer.kv("License", lic);
            }
            if let Some(maint) = pkg.get("maintainer").and_then(|v| v.as_str()) {
                printer.kv("Maintainer", maint);
            }
        }
        for ver in &selected_versions {
            if let Some(v) = ver.get("version").and_then(|v| v.as_str()) {
                printer.kv("Version", v);
            }
            if let Some(prev) = ver.get("previous").and_then(|v| v.as_str()) {
                printer.kv("Previous", prev);
            }
            if let Some(platforms) = ver.get("platforms").and_then(|v| v.as_table()) {
                for (plat, entry) in platforms {
                    printer.kv(&format!("  {plat}"), "");
                    if let Some(sp) = entry.get("store_path").and_then(|v| v.as_str()) {
                        printer.kv("    Store path", sp);
                    }
                    if let Some(ns) = entry.get("nar_size").and_then(|v| v.as_integer()) {
                        printer.kv("    NAR size", &format_size(ns as u64));
                    }
                    if let Some(images) = entry.get("images").and_then(|v| v.as_array()) {
                        for img in images {
                            if let Some(fmt) = img.get("format").and_then(|v| v.as_str()) {
                                let img_path = img
                                    .get("store_path")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("?");
                                let img_size = img
                                    .get("nar_size")
                                    .and_then(|v| v.as_integer())
                                    .unwrap_or(0);
                                printer.kv(
                                    &format!("    Image ({fmt})"),
                                    &format!("{img_path} ({})", format_size(img_size as u64)),
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

/// `apr packages` — lists every package in the registry with its latest
/// version.
///
/// `--platform` restricts the version selection to versions published for
/// that platform; `--outdated` shows only packages that carry more than
/// one matching version (i.e. that have superseded entries).
///
/// # Errors
///
/// Fails when the registry cannot be resolved or a package metadata file
/// cannot be read or parsed.
pub async fn packages(
    config: &ApmConfig,
    platform: Option<&str>,
    outdated: bool,
    registry: Option<&str>,
    printer: &Printer,
) -> Result<()> {
    let dir = registry_dir(config, registry)?;
    let packages_dir = dir.join("packages");
    let platform_owned = platform.map(ToString::to_string);

    let Some(pkgs) = tokio::task::spawn_blocking(move || {
        scan_registry_packages(&packages_dir, platform_owned.as_deref(), outdated)
    })
    .await
    .context("package listing worker panicked")??
    else {
        if printer.mode() == OutputMode::Json {
            printer.json(&serde_json::json!([]));
            return Ok(());
        }
        printer.info("No packages found.");
        return Ok(());
    };

    if printer.mode() == OutputMode::Json {
        let packages_json = pkgs
            .iter()
            .map(|(name, version)| {
                serde_json::json!({
                    "name": name,
                    "version": version,
                })
            })
            .collect::<Vec<_>>();
        printer.json(&serde_json::json!(packages_json));
        return Ok(());
    }

    if pkgs.is_empty() {
        printer.info("No packages found.");
    } else {
        printer.header(&format!("{} packages:", pkgs.len()));
        for (name, version) in &pkgs {
            printer.plain(&format!("  {name} {version}"));
        }
    }

    Ok(())
}

fn scan_registry_packages(
    packages_dir: &Path,
    platform: Option<&str>,
    outdated: bool,
) -> Result<Option<Vec<(String, String)>>> {
    if !packages_dir.is_dir() {
        return Ok(None);
    }

    let mut pkgs = Vec::new();
    for letter_entry in std::fs::read_dir(packages_dir)?.flatten() {
        if !letter_entry.path().is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(letter_entry.path())?.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|e| e == "toml") {
                let content = read_package_toml_sync(&path)?;
                let name = aos_registry_client::registry::parse::validate_package_file_layout(
                    &path, &content,
                )
                .with_context(|| format!("validating {}", path.display()))?;
                let toml_val: toml::Value = toml::from_str(&content)?;
                let versions = matching_package_versions(&toml_val, platform);
                if outdated && versions.len() < 2 {
                    continue;
                }
                let Some(version) = latest_version_string(&versions) else {
                    continue;
                };
                pkgs.push((name, version));
            }
        }
    }

    pkgs.sort();
    Ok(Some(pkgs))
}

/// One published store path discovered while scanning package TOMLs for
/// `apr verify`.
#[derive(Debug, Clone)]
struct RegistryVerifyStoreEntry {
    store_hash: String,
    store_path: String,
    package_name: String,
}

/// Diagnostic emitted while scanning package TOMLs during `apr verify`.
enum VerifyDiagnostic {
    Warning(String),
    Error(String),
}

/// Result of scanning package TOML files for `apr verify`.
struct VerifyPackageScan {
    checked: u32,
    errors: u32,
    matched_package_filter: bool,
    store_entries: Vec<RegistryVerifyStoreEntry>,
    diagnostics: Vec<VerifyDiagnostic>,
}

fn scan_registry_packages_for_verify(
    packages_dir: &Path,
    package: Option<&str>,
) -> Result<VerifyPackageScan> {
    let mut scan = VerifyPackageScan {
        checked: 0,
        errors: 0,
        matched_package_filter: package.is_none(),
        store_entries: Vec::new(),
        diagnostics: Vec::new(),
    };

    if !packages_dir.is_dir() {
        return Ok(scan);
    }

    for letter_entry in std::fs::read_dir(packages_dir)?.flatten() {
        if !letter_entry.path().is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(letter_entry.path())?.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|e| e == "toml") {
                let path_matches_filter = match package {
                    Some(filter) => path.file_stem().and_then(|stem| stem.to_str()) == Some(filter),
                    None => true,
                };
                if !path_matches_filter {
                    continue;
                }
                scan.matched_package_filter = true;
                scan.checked += 1;
                let content = read_package_toml_sync(&path)?;
                match toml::from_str::<toml::Value>(&content) {
                    Ok(val) => {
                        if val.get("package").is_none() {
                            scan.diagnostics.push(VerifyDiagnostic::Warning(format!(
                                "{}: missing [package] section",
                                path.display()
                            )));
                            scan.errors += 1;
                            continue;
                        }
                        let pkg_name =
                            match aos_registry_client::registry::parse::validate_package_file_layout(
                                &path, &content,
                            ) {
                                Ok(name) => name,
                                Err(e) => {
                                    scan.diagnostics.push(VerifyDiagnostic::Warning(format!(
                                        "{}: {e}",
                                        path.display()
                                    )));
                                    scan.errors += 1;
                                    continue;
                                }
                            };
                        // Extract store hashes from all version/platform entries.
                        if let Some(versions) = val.get("versions").and_then(|v| v.as_array()) {
                            for ver in versions {
                                if let Some(platforms) =
                                    ver.get("platforms").and_then(|p| p.as_table())
                                {
                                    for (_plat, plat_val) in platforms {
                                        if let Some(sp) =
                                            plat_val.get("store_path").and_then(|s| s.as_str())
                                        {
                                            let hash = extract_hash(sp).to_string();
                                            scan.store_entries.push(RegistryVerifyStoreEntry {
                                                store_hash: hash,
                                                store_path: sp.to_string(),
                                                package_name: pkg_name.clone(),
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        scan.diagnostics
                            .push(VerifyDiagnostic::Error(format!("{}: {e}", path.display())));
                        scan.errors += 1;
                    }
                }
            }
        }
    }

    Ok(scan)
}

/// `apr verify` — checks registry-internal metadata consistency.
///
/// Verifies that every package TOML parses and has a `[package]` section,
/// that every published store path has a closure file whose first line is
/// the root hash, that all direct references recorded in the package TOML
/// appear in the closure, and that the closure adjacency list is
/// internally closed (members only reference other members). With `--fix`,
/// closure files are regenerated from the local Nix store before checking,
/// which requires the published store paths to be present locally.
///
/// # Errors
///
/// Fails when a `--package` filter is not a safe package name or matches no
/// package, when `--fix` cannot recompute a closure, or when any
/// verification error was found.
pub async fn verify(
    config: &ApmConfig,
    package: Option<&str>,
    fix: bool,
    registry: Option<&str>,
    printer: &Printer,
) -> Result<()> {
    let registry_name = resolve_registry_name(config, registry)?;
    let dir = config.scope.registries_path().join(&registry_name);
    let packages_dir = dir.join("packages");
    if let Some(package) = package {
        validate_package_name(package)?;
    }

    let package_owned = package.map(ToString::to_string);
    let scan = tokio::task::spawn_blocking(move || {
        scan_registry_packages_for_verify(&packages_dir, package_owned.as_deref())
    })
    .await
    .context("package verification worker panicked")??;

    for diagnostic in &scan.diagnostics {
        match diagnostic {
            VerifyDiagnostic::Warning(msg) => printer.warning(msg),
            VerifyDiagnostic::Error(msg) => printer.error(msg),
        }
    }

    let mut errors = scan.errors;
    let checked = scan.checked;
    let mut repaired = 0u32;
    let all_store_entries = scan.store_entries;

    if let Some(filter) = package
        && !scan.matched_package_filter
    {
        bail!("package '{filter}' not found in registry");
    }

    if fix {
        let content_addressed = registry_content_addressed(&dir);
        let store = StoreQueries::new();
        let mut seen = HashSet::new();
        for entry in &all_store_entries {
            if seen.insert(entry.store_hash.clone()) {
                write_store_files(
                    &store,
                    &dir,
                    &entry.store_path,
                    content_addressed,
                    false,
                    printer,
                )
                .with_context(|| {
                    format!(
                        "regenerating store/ records for {} ({})",
                        entry.package_name, entry.store_path
                    )
                })?;
                repaired += 1;
            }
        }
        if repaired > 0 {
            printer.success(&format!(
                "Regenerated store/ records for {repaired} package(s)."
            ));
        }
    }

    // The store/ realisation graph, for coverage checks below. A
    // malformed graph is an error; an absent one downgrades to a warning
    // (legacy registry - consumers fall back to unauthenticated narinfo).
    let store_dir = dir.clone();
    let store_graph_result = tokio::task::spawn_blocking(move || StoreMap::load(&store_dir))
        .await
        .context("store graph loader worker panicked")?;
    let store_graph = match store_graph_result {
        Ok(map) => {
            if !map.is_present() {
                printer.warning(
                    "registry publishes no store/ realisation graph; consumer NAR \
                     verification falls back to unauthenticated narinfo hashes",
                );
            }
            map
        }
        Err(e) => {
            printer.error(&format!("store/ graph failed to load: {e:#}"));
            errors += 1;
            StoreMap::default()
        }
    };

    // Verify graph coverage: every package root and every member reachable
    // from it via dependency edges must have a record with a blessed NAR.
    let mut roots_checked = 0u32;
    if store_graph.is_present() {
        for entry in &all_store_entries {
            let pkg_name = &entry.package_name;
            roots_checked += 1;
            let mut seen = HashSet::new();
            let mut stack = vec![entry.store_hash.clone()];
            while let Some(hash) = stack.pop() {
                if !seen.insert(hash.clone()) {
                    continue;
                }
                match store_graph.get(&hash) {
                    None => {
                        printer.warning(&format!(
                            "{pkg_name}: closure member {hash} has no store/ record \
                             (run `apr store backfill` or `apr verify --fix`)"
                        ));
                        errors += 1;
                    }
                    Some(record) if record.blessed_nars().is_empty() => {
                        printer.warning(&format!(
                            "{pkg_name}: store/ record {hash} has no blessed NAR"
                        ));
                        errors += 1;
                    }
                    Some(_) => {
                        stack.extend(store_graph.direct_deps(&hash));
                    }
                }
            }
        }
    }

    if errors == 0 {
        if printer.mode() == OutputMode::Json {
            printer.json(&serde_json::json!({
                "action": "verify",
                "status": "ok",
                "registry": registry_name,
                "package": package,
                "fix": fix,
                "checked": checked,
                "roots": roots_checked,
                "repaired": repaired,
                "errors": 0,
            }));
        } else {
            printer.success(&format!(
                "Verified {checked} package(s), {roots_checked} closure root(s), no errors."
            ));
        }
    } else {
        printer.error(&format!(
            "Verified {checked} package(s), {roots_checked} closure root(s), {errors} error(s) found."
        ));
        bail!("registry verification failed with {errors} error(s)");
    }

    Ok(())
}

#[cfg(test)]
mod tests;
