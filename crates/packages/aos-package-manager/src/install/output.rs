//! Human-readable summary formatting and JSON result serialization for `apm install`.

use std::collections::HashSet;

use aos_cli_ui::format_size;
use aos_cli_ui::output::Printer;
use aos_registry_format::consumer::PackageMeta;

use crate::download::{ResolvedDownload, resolved_downloads_json};
use crate::registry::store_path_hash;
use crate::resolve::ResolvedClosure;

use super::InstallOptions;

/// Inputs for serializing a machine-readable `apm install` / `apm reinstall` result.
pub(super) struct InstallResultSummary<'a> {
    pub(super) status: &'a str,
    pub(super) packages: &'a [String],
    pub(super) closures: &'a [ResolvedClosure],
    pub(super) options: &'a InstallOptions<'a>,
    pub(super) dry_run: bool,
    pub(super) resolved_downloads: &'a [ResolvedDownload],
    pub(super) downloaded: usize,
    pub(super) imported: usize,
    pub(super) generation: Option<u32>,
}

/// Build the machine-readable result object emitted in JSON output mode:
/// action/status, the requested roots, the deduplicated closure, and
/// download/import counters.
pub(super) fn install_result_json(summary: &InstallResultSummary<'_>) -> serde_json::Value {
    serde_json::json!({
        "action": if summary.options.reinstall { "reinstall" } else { "install" },
        "status": summary.status,
        "requested": summary.packages,
        "reinstall": summary.options.reinstall,
        "download_only": summary.options.download_only,
        "no_deps": summary.options.no_deps,
        "dry_run": summary.dry_run,
        "generation": summary.generation,
        "roots": install_roots_json(summary.closures),
        "closure": install_closure_json(summary.packages, summary.closures),
        "downloads": {
            "planned": summary.resolved_downloads.len(),
            "downloaded": summary.downloaded,
            "imported": summary.imported,
            "paths": resolved_downloads_json(summary.resolved_downloads),
        },
    })
}

/// JSON entries for the explicitly requested root packages.
fn install_roots_json(closures: &[ResolvedClosure]) -> Vec<serde_json::Value> {
    closures
        .iter()
        .map(|closure| install_package_json(&closure.registry_name, &closure.root, true))
        .collect()
}

/// JSON entries for every closure member, deduplicated by store hash, with
/// each entry flagged `explicit` when its name was requested directly.
fn install_closure_json(
    packages: &[String],
    closures: &[ResolvedClosure],
) -> Vec<serde_json::Value> {
    let explicit_names: HashSet<&str> = packages.iter().map(String::as_str).collect();
    let mut seen = HashSet::new();
    let mut entries = Vec::new();

    for closure in closures {
        for meta in &closure.closure {
            let hash = store_path_hash(&meta.store_path).to_string();
            if !seen.insert(hash) {
                continue;
            }
            entries.push(install_package_json(
                &closure.registry_name,
                meta,
                explicit_names.contains(meta.name.as_str()),
            ));
        }
    }

    entries
}

/// JSON object for a single package (name, version, registry, store path,
/// hashes, sizes, explicit/sysroot flags).
pub(super) fn install_package_json(
    registry: &str,
    meta: &PackageMeta,
    explicit: bool,
) -> serde_json::Value {
    serde_json::json!({
        "name": meta.name.as_str(),
        "version": meta.version.as_str(),
        "registry": registry,
        "platform": meta.platform.as_str(),
        "store_path": meta.store_path.as_str(),
        "nar_hash": meta.nar_hash.as_str(),
        "nar_size": meta.nar_size,
        "closure_size": meta.closure_size,
        "explicit": explicit,
        "sysroot": meta.sysroot,
    })
}

/// Print the install summary showing what will be installed.
pub(super) fn print_summary(
    closures: &[ResolvedClosure],
    explicit_names: &[String],
    resolved: &[ResolvedDownload],
    all_metas: &[&PackageMeta],
    reinstall: bool,
    download_only: bool,
    printer: &Printer,
) {
    let explicit_set: HashSet<&str> = explicit_names.iter().map(|s| s.as_str()).collect();

    let mut new_packages: Vec<String> = Vec::new();
    let mut dep_packages: Vec<String> = Vec::new();

    for closure in closures {
        for meta in &closure.closure {
            let label = format!(
                "{} ({}, {})",
                meta.name, meta.version, closure.registry_name
            );
            if explicit_set.contains(meta.name.as_str()) {
                if !new_packages.iter().any(|s| s.starts_with(&meta.name)) {
                    new_packages.push(label);
                }
            } else if !dep_packages.iter().any(|s| s.starts_with(&meta.name)) {
                dep_packages.push(label);
            }
        }
    }

    if download_only {
        printer.header("The following packages will be downloaded:");
    } else if reinstall {
        printer.header("The following packages will be reinstalled:");
    } else {
        printer.header("The following NEW packages will be installed:");
    }
    for pkg in &new_packages {
        printer.plain(&format!("  {pkg}"));
    }

    if !dep_packages.is_empty() {
        printer.header("Additional dependencies:");
        for pkg in &dep_packages {
            printer.plain(&format!("  {pkg}"));
        }
    }

    printer.plain(&install_size_summary(resolved, all_metas));
}

/// Distinguish transfer bytes from total package size and local package reuse.
pub(super) fn install_size_summary(
    resolved: &[ResolvedDownload],
    all_metas: &[&PackageMeta],
) -> String {
    let download_size: Option<u64> = resolved.iter().map(|item| item.narinfo.file_size).sum();
    let download_size = download_size
        .map(format_size)
        .unwrap_or_else(|| "unknown".to_string());
    let package_size: u64 = all_metas.iter().map(|meta| meta.nar_size).sum();
    let downloads: HashSet<&str> = resolved
        .iter()
        .map(|item| item.req.store_path.as_str())
        .collect();
    let reused = all_metas
        .iter()
        .filter(|meta| !downloads.contains(meta.store_path.as_str()))
        .count();

    let mut summary = format!(
        "Need to download {download_size}.\nPackage size including dependencies: {}.",
        format_size(package_size),
    );
    if reused > 0 {
        summary.push_str(&format!(
            "\nReusing {reused} package(s) already available locally."
        ));
    }
    summary
}
