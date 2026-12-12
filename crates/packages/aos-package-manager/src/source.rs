//! `apm verify` and `apm source` commands.
//!
//! - `verify <pkg>`: compare the installed NAR hash against the registry
//!   entry for the *installed* store path (not the latest candidate, which
//!   may differ after a rollback) — detects on-disk tampering.
//! - `source <pkg>`: inspect a package's source provenance. Every registry
//!   package records the derivation it was built from (`source_drv`) and the
//!   hash of that source (`source_nar_hash`). The command can print those
//!   fields, realise the derivation locally (`--fetch`), or rebuild from
//!   source and compare the rebuilt NAR hash against the installed binary
//!   (`--verify`) for reproducibility auditing.
//!
//! Source metadata for installed packages is preferred from the profile's
//! own [`PackageInventoryDetails`](aos_deployment_format::inventory::PackageInventoryDetails) record (which survives registry
//! churn), falling back to the registry entry matched by store-path hash.

use std::sync::Arc;

use anyhow::{Context, Result, bail};

use super::config::ApmConfig;
use super::download::{
    DownloadRequest, default_engine, download_nars, fetch_narinfo_closure, resolve_mirror_chain,
    split_mirror_chain,
};
use super::platform::native_platform;
use super::profile::Profile;
use super::profile::meta;
use super::registry::{RegistrySet, store_path_hash};
use super::store::filter_missing;
use super::verify as hash_verify;
use crate::error::PackageError;
use aos_cli_ui::output::{OutputMode, Printer};
use aos_deployment_format::inventory::InstalledPackageRecord;
use aos_nix::aos_nix_env;
use aos_registry_format::consumer::PackageMeta;

// apm verify <package>

/// Verify an installed package's NAR hash against the registry.
///
/// 1. Look up the package in the profile metadata.
/// 2. Look up the package in the registry to get `nar_hash`.
/// 3. Run `nix-store --dump` on the installed store path.
/// 4. Hash the NAR content with SHA-256.
/// 5. Compare against the registry's `nar_hash`.
///
/// # Errors
///
/// Returns [`PackageError::PackageNotFound`] if `package` is not installed, an
/// error if the installed store-path hash cannot be matched in its
/// registry, a hash-mismatch error if the on-disk contents have been
/// modified, or any failure from loading registries / running
/// `nix-store --dump`.
pub async fn run_verify(config: &ApmConfig, package: &str, printer: &Printer) -> Result<()> {
    printer.header(&format!("Verifying package '{package}'..."));

    // 1. Open profile and find installed metadata.
    let profile = Profile::open_readonly(config.scope);
    let all_meta = meta::list_meta(&profile)?;

    let installed = all_meta
        .iter()
        .find(|m| m.apm.as_ref().is_some_and(|a| a.name == package))
        .ok_or_else(|| PackageError::PackageNotFound {
            name: package.to_string(),
        })?;

    let store_path = &installed.store_path;
    let installed_apm = installed
        .apm
        .as_ref()
        .ok_or_else(|| PackageError::PackageNotFound {
            name: package.to_string(),
        })?;

    // 2. Load registries and resolve the exact installed package entry for
    // its NAR hash. The latest registry candidate may differ after rollback.
    let enabled = config.enabled_registries();
    let reg_set = RegistrySet::load_for_package_operations(
        &config.cache_path(),
        &enabled,
        &native_platform(),
    )?;
    let pkg_meta = resolve_installed_package_meta(&reg_set, package, installed)?;

    // Prefer the signed store/ graph: a path may have multiple blessed NARs,
    // and an honest install matching any of them is intact. Fall back to the
    // (legacy or enriched) single TOML nar_hash only when the registry
    // publishes no graph for this path.
    let installed_hash = store_path_hash(&pkg_meta.store_path);
    let source_graph_present = reg_set
        .get_registry(&installed_apm.registry)
        .is_some_and(|reg| reg.store_map().is_present());
    let blessed = reg_set
        .get_registry(&installed_apm.registry)
        .map(|reg| reg.store_map().blessed_nars(installed_hash))
        .unwrap_or_default();

    // The source registry publishes a graph but has no record for this path:
    // same stripped/malformed condition the install path rejects
    // (verify_downloads) - surface it clearly rather than verifying against an
    // empty enriched hash.
    if blessed.is_empty() && source_graph_present {
        bail!(
            "no store/ record for installed '{package}' ({installed_hash}); the registry \
             '{}' may be malformed or its realisation graph stripped",
            installed_apm.registry,
        );
    }

    printer.kv("Store path", store_path);
    let expected_hash = pkg_meta.nar_hash.clone();
    if blessed.is_empty() {
        printer.kv("Expected NAR hash", &expected_hash);
    } else {
        printer.kv(
            "Expected NAR hash",
            &blessed
                .iter()
                .map(|nar| nar.nar_hash())
                .collect::<Vec<_>>()
                .join(", "),
        );
    }

    // 3-4. Run nix-store --dump and hash the output.
    let verify_result = if blessed.is_empty() {
        hash_verify::verify_installed(store_path, &expected_hash).await
    } else {
        hash_verify::verify_installed_blessed(store_path, &blessed).await
    };
    match verify_result {
        Ok(actual_hash) => {
            if printer.mode() == OutputMode::Json {
                printer.json(&serde_json::json!({
                    "package": package,
                    "registry": &installed_apm.registry,
                    "version": &installed_apm.version,
                    "store_path": store_path,
                    "expected_nar_hash": expected_hash,
                    "actual_nar_hash": &actual_hash,
                    "verified": true,
                }));
            } else {
                printer.success(&format!("OK: '{package}' integrity verified"));
            }
            Ok(())
        }
        Err(e) => {
            if let Some(PackageError::HashMismatch { expected, actual }) =
                e.downcast_ref::<PackageError>()
            {
                printer.error(&format!("MISMATCH: '{package}' has been modified on disk"));
                printer.kv("Expected", expected);
                printer.kv("Actual", actual);
                bail!(
                    "package '{package}' failed integrity verification: expected {expected}, got {actual}"
                );
            }
            Err(e)
        }
    }
}

/// Look up the registry entry matching the *installed* store path of a
/// package (by store-path hash, in the registry recorded at install time).
///
/// This deliberately avoids `RegistrySet::resolve`, which returns the
/// latest candidate — after a rollback the installed version may be older
/// than the registry's newest entry.
fn resolve_installed_package_meta<'a>(
    reg_set: &'a RegistrySet,
    package: &str,
    installed: &InstalledPackageRecord,
) -> Result<&'a PackageMeta> {
    let installed_apm = installed
        .apm
        .as_ref()
        .ok_or_else(|| PackageError::PackageNotFound {
            name: package.to_string(),
        })?;
    let installed_hash = store_path_hash(&installed.store_path);

    reg_set
        .resolve_hash_in(&installed_apm.registry, installed_hash)
        .filter(|meta| meta.name == package)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "installed package '{package}' ({}) is not present in registry '{}' by store hash {installed_hash}",
                installed_apm.version,
                installed_apm.registry,
            )
        })
}

/// Source provenance for an installed package: where it came from and the
/// derivation that produced it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SourceMetadata {
    registry_name: String,
    source_drv: String,
    source_nar_hash: String,
}

/// Resolve a package's source metadata, preferring the profile's own
/// `PackageInventoryDetails` record (set at install time) and falling back to the registry
/// entry matched by installed store-path hash.
fn resolve_installed_source_metadata(
    reg_set: &RegistrySet,
    package: &str,
    installed: &InstalledPackageRecord,
) -> Result<SourceMetadata> {
    let installed_apm = installed
        .apm
        .as_ref()
        .ok_or_else(|| PackageError::PackageNotFound {
            name: package.to_string(),
        })?;

    if !installed_apm.source_drv.is_empty() {
        return Ok(SourceMetadata {
            registry_name: installed_apm.registry.clone(),
            source_drv: installed_apm.source_drv.clone(),
            source_nar_hash: installed_apm.source_nar_hash.clone(),
        });
    }

    let pkg_meta = resolve_installed_package_meta(reg_set, package, installed)?;
    Ok(SourceMetadata {
        registry_name: installed_apm.registry.clone(),
        source_drv: pkg_meta.source_drv.clone(),
        source_nar_hash: pkg_meta.source_nar_hash.clone(),
    })
}

// apm source <package>

/// Show or fetch the source derivation for a package.
///
/// Flags:
/// - `--show-drv`: Print the `source_drv` path from the registry.
/// - `--fetch`: Download the source derivation NAR.
/// - `--verify`: Rebuild from source and compare hash.
/// - (default, no flags): Print the `source_drv` field.
///
/// For `--verify` the expected hash is the freshly dumped NAR hash of the
/// *installed* store path, so the comparison is rebuild-vs-installed rather
/// than rebuild-vs-registry.
///
/// # Errors
///
/// Returns [`PackageError::PackageNotFound`] if the package is neither
/// installed nor in any enabled registry (or, with `--verify`, not
/// installed), an error if the package records no source derivation, if the
/// source path cannot be realised from the local store or registry cache,
/// if `nix-store --dump` fails, or if the rebuilt hash does not match the
/// installed binary.
pub async fn run_source(
    config: &ApmConfig,
    package: &str,
    show_drv: bool,
    fetch: bool,
    verify_source: bool,
    printer: &Printer,
) -> Result<()> {
    let enabled = config.enabled_registries();
    let reg_set = RegistrySet::load_for_package_operations(
        &config.cache_path(),
        &enabled,
        &native_platform(),
    )?;

    let target = resolve_source_target(config, &reg_set, package, verify_source)?;

    if target.source_drv.is_empty() {
        bail!(
            "package '{package}' has no source derivation recorded in registry '{}'",
            target.registry_name
        );
    }

    // Default or --show-drv: just print the source derivation path.
    if show_drv || (!fetch && !verify_source) {
        print_source_drv(package, &target, printer);
        return Ok(());
    }

    let realised_path = if fetch {
        Some(fetch_source_target(config, package, &target, verify_source, printer).await?)
    } else {
        None
    };

    if verify_source {
        verify_source_rebuild(config, package, &target, realised_path, printer).await?;
    }

    Ok(())
}

/// Resolved package source provenance used across `--show-drv`, `--fetch`, and `--verify`.
struct ResolvedSourceTarget {
    registry_name: String,
    source_drv: String,
    source_nar_hash: String,
    installed_store_path: Option<String>,
}

/// Resolves source metadata for `package` from the active profile (required for
/// `--verify`) or falls back to the enabled registry catalog.
fn resolve_source_target(
    config: &ApmConfig,
    reg_set: &RegistrySet,
    package: &str,
    require_installed: bool,
) -> Result<ResolvedSourceTarget> {
    let profile = Profile::open_readonly(config.scope);
    let all_meta = meta::list_meta(&profile)?;

    if let Some(installed) = find_installed_package(&all_meta, package) {
        let source_meta = resolve_installed_source_metadata(reg_set, package, installed)?;
        return Ok(ResolvedSourceTarget {
            registry_name: source_meta.registry_name,
            source_drv: source_meta.source_drv,
            source_nar_hash: source_meta.source_nar_hash,
            installed_store_path: Some(installed.store_path.clone()),
        });
    }

    if require_installed {
        return Err(PackageError::PackageNotFound {
            name: package.to_string(),
        }
        .into());
    }

    let (reg, pkg_meta) =
        reg_set
            .resolve(package)
            .ok_or_else(|| PackageError::PackageNotFound {
                name: package.to_string(),
            })?;

    Ok(ResolvedSourceTarget {
        registry_name: reg.config.name.clone(),
        source_drv: pkg_meta.source_drv.clone(),
        source_nar_hash: pkg_meta.source_nar_hash.clone(),
        installed_store_path: None,
    })
}

/// Renders the package's source derivation metadata to JSON or terminal output.
fn print_source_drv(package: &str, target: &ResolvedSourceTarget, printer: &Printer) {
    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "package": package,
            "registry": &target.registry_name,
            "source_drv": &target.source_drv,
            "source_nar_hash": &target.source_nar_hash,
            "installed": target.installed_store_path.is_some(),
            "installed_store_path": target.installed_store_path.as_deref(),
        }));
    } else {
        printer.header(&format!("Source derivation for '{package}':"));
        printer.kv("Source drv", &target.source_drv);
        printer.kv("Source NAR hash", &target.source_nar_hash);
        printer.kv("Registry", &target.registry_name);
    }
}

/// Realises the source derivation locally (fetching from the registry cache if needed).
async fn fetch_source_target(
    config: &ApmConfig,
    package: &str,
    target: &ResolvedSourceTarget,
    verify_follows: bool,
    printer: &Printer,
) -> Result<String> {
    printer.header(&format!("Fetching source derivation for '{package}'..."));
    printer.kv("Source drv", &target.source_drv);

    let path =
        realise_source_path(config, &target.registry_name, &target.source_drv, printer).await?;
    if printer.mode() == OutputMode::Json && !verify_follows {
        printer.json(&serde_json::json!({
            "package": package,
            "registry": &target.registry_name,
            "source_drv": &target.source_drv,
            "source_nar_hash": &target.source_nar_hash,
            "installed": target.installed_store_path.is_some(),
            "installed_store_path": target.installed_store_path.as_deref(),
            "realised_path": &path,
        }));
    } else {
        printer.success(&format!("Source realised: {path}"));
    }
    Ok(path)
}

/// Rebuilds the package from its source derivation and compares its NAR hash
/// against the installed store path.
async fn verify_source_rebuild(
    config: &ApmConfig,
    package: &str,
    target: &ResolvedSourceTarget,
    realised_path: Option<String>,
    printer: &Printer,
) -> Result<()> {
    let store_path = target
        .installed_store_path
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("missing installed store path for source verification"))?;
    let expected_hash = hash_verify::store_path_nar_hash(store_path)
        .await
        .with_context(|| format!("hashing installed package {store_path}"))?;

    printer.header(&format!("Rebuilding '{package}' from source..."));
    printer.kv("Source drv", &target.source_drv);

    let built_path = match realised_path {
        Some(path) => path,
        None => {
            realise_source_path(config, &target.registry_name, &target.source_drv, printer).await?
        }
    };

    printer.info("Hashing rebuilt output...");
    let owned_path = built_path.clone();
    let (actual_hash, _) = tokio::task::spawn_blocking(move || {
        aos_nix::NarDumpPipeline::new(owned_path).dump_and_hash()
    })
    .await
    .context("nix-store --dump hashing task panicked")??;

    printer.kv("Expected NAR hash", &expected_hash);
    printer.kv("Rebuilt NAR hash", &actual_hash);

    if aos_nar::verify::sha256_hashes_equal(&actual_hash, &expected_hash)? {
        if printer.mode() == OutputMode::Json {
            printer.json(&serde_json::json!({
                "package": package,
                "registry": &target.registry_name,
                "source_drv": &target.source_drv,
                "source_nar_hash": &target.source_nar_hash,
                "installed": target.installed_store_path.is_some(),
                "installed_store_path": target.installed_store_path.as_deref(),
                "built_path": &built_path,
                "expected_nar_hash": &expected_hash,
                "actual_nar_hash": &actual_hash,
                "verified": true,
            }));
        } else {
            printer.success(&format!(
                "OK: source rebuild of '{package}' matches installed binary"
            ));
        }
        return Ok(());
    }

    printer.error(&format!(
        "MISMATCH: source rebuild of '{package}' differs from installed binary"
    ));
    bail!("source verification failed: expected {expected_hash}, got {actual_hash}")
}

/// Realise a source path locally, importing it from the registry cache when
/// the local Nix store does not already have it.
async fn realise_source_path(
    config: &ApmConfig,
    registry_name: &str,
    source_drv: &str,
    printer: &Printer,
) -> Result<String> {
    match realise_with_nix_store(source_drv).await {
        Ok(path) => Ok(path),
        Err(first_error) => {
            fetch_source_from_registry_cache(config, registry_name, source_drv, printer)
                .await
                .with_context(|| {
                    format!(
                        "fetching source path {source_drv} from registry cache after local realisation failed: {first_error}"
                    )
                })?;
            realise_with_nix_store(source_drv)
                .await
                .with_context(|| format!("realising fetched source path {source_drv}"))
        }
    }
}

/// Run `nix-store --realise` and return its realised path.
async fn realise_with_nix_store(source_drv: &str) -> Result<String> {
    let drv = source_drv.to_owned();
    let output = tokio::task::spawn_blocking(move || {
        let mut command = std::process::Command::new("nix-store");
        command.envs(aos_nix_env()).args(["--realise", &drv]);
        aos_proc::run_bounded(command, &aos_proc::CommandLimits::new())
    })
    .await
    .context("nix-store --realise task failed")?
    .context("running nix-store --realise")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "nix-store --realise failed for {source_drv}: {}",
            stderr.trim()
        );
    }

    let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if path.is_empty() {
        Ok(source_drv.to_string())
    } else {
        Ok(path)
    }
}

/// Download and import a recorded source path from the registry's binary cache.
async fn fetch_source_from_registry_cache(
    config: &ApmConfig,
    registry_name: &str,
    source_drv: &str,
    printer: &Printer,
) -> Result<()> {
    let registry = config
        .registries
        .iter()
        .find(|(registry, _)| registry.name == registry_name)
        .map(|(registry, _)| registry)
        .ok_or_else(|| {
            anyhow::anyhow!("registry '{registry_name}' is not configured for source fetch")
        })?;

    let chain = resolve_mirror_chain(&config.scope.registries_path(), registry);
    let (mirror_url, fallback_mirrors) = split_mirror_chain(&chain);
    let request = DownloadRequest {
        store_path: source_drv.to_string(),
        mirror_url,
        fallback_mirrors,
    };

    let engine = Arc::new(default_engine());
    let resolved = fetch_narinfo_closure(
        engine,
        std::slice::from_ref(&request),
        config.settings.parallel_downloads,
        printer,
    )
    .await
    .with_context(|| format!("fetching narinfo closure for source path {source_drv}"))?;

    let missing = filter_missing(
        &resolved
            .iter()
            .map(|item| item.req.store_path.clone())
            .collect::<Vec<_>>(),
    )
    .await?;
    let missing = missing
        .into_iter()
        .collect::<std::collections::HashSet<_>>();
    let resolved = resolved
        .into_iter()
        .filter(|item| missing.contains(&item.req.store_path))
        .collect::<Vec<_>>();

    if resolved.is_empty() {
        return Ok(());
    }

    printer.info("Downloading source NAR(s) from registry cache...");
    let results = download_nars(
        &resolved,
        &config.nar_cache_path(),
        config.settings.parallel_downloads,
        printer,
    )
    .await?;

    for result in &results {
        hash_verify::verify_download_hash(&result.local_path, &result.download_hash)
            .with_context(|| format!("verifying download for {}", result.store_path))?;
        hash_verify::verify_nar_hash_with_compression(
            &result.local_path,
            &result.nar_hash,
            &result.compression,
        )
        .with_context(|| format!("verifying NAR hash for {}", result.store_path))?;
    }

    for result in &results {
        crate::store::import_nar(&result.local_path, &result.narinfo)
            .await
            .with_context(|| format!("importing source path {}", result.store_path))?;
    }

    Ok(())
}

/// Find the profile metadata entry whose APM name matches `package`.
fn find_installed_package<'a>(
    installed: &'a [InstalledPackageRecord],
    package: &str,
) -> Option<&'a InstalledPackageRecord> {
    installed
        .iter()
        .find(|meta| meta.apm.as_ref().is_some_and(|apm| apm.name == package))
}

#[cfg(test)]
#[path = "source_tests.rs"]
mod tests;
