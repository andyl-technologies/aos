//! Package removal (`apr unpublish`) for local registry authoring clones.

use anyhow::{Context, Result, bail};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_registry_client::config::ApmConfig;
use aos_registry_format::consumer::validate_package_name;

use crate::registry_ops::config::{registry_dir, resolve_registry_name};
use crate::registry_ops::git::{commit_registry, current_git_head, refresh_registry_object_store};
use crate::registry_ops::publish::RegistryPublishLock;
use crate::registry_ops::query::read_package_toml_async;
use crate::registry_ops::signing::resolve_producer_signing_key;
use crate::registry_ops::store_paths::first_letter;
use crate::registry_ops::workflow::{current_git_branch, git_branch_entries};

/// Parameters for [`unpublish`].
#[derive(Clone, Copy, Debug)]
pub struct UnpublishRequest<'a> {
    /// Package name to remove or trim from the registry catalog.
    pub package: &'a str,
    /// Optional specific version to remove; removes every version when `None`.
    pub version: Option<&'a str>,
    /// Optional platform filter; removes every platform when `None`.
    pub platform: Option<&'a str>,
    /// When `true`, modify working-tree files without committing or refreshing origin metadata.
    pub no_commit: bool,
    /// Optional explicit git commit message.
    pub message: Option<&'a str>,
    /// Optional SSH signing key path or literal key override.
    pub key: Option<&'a str>,
    /// Optional signing key identifier resolved from the registry roster.
    pub key_id: Option<&'a str>,
    /// Optional registry name override when more than one authoring clone exists.
    pub registry: Option<&'a str>,
}

/// `apr unpublish <PACKAGE> [VERSION]` — removes package metadata from the
/// registry.
///
/// With neither a version nor `--platform`, the whole package file is
/// deleted. With a version (and optionally a platform) only the matching
/// entries are removed; specifying only `--platform` removes that platform
/// from every version. The file is deleted once no versions remain.
/// Unless `--no-commit` is set, the change is committed (SSH-signed when
/// `--key`/`--key-id` is given) and the dumb-HTTP object store is
/// refreshed. Closure files are left in place.
///
/// # Errors
///
/// Fails when the package name is not safe for registry package paths, when
/// the package, the requested version, or the requested platform does not
/// exist in the registry, or when a file write, the commit, or the
/// object-store refresh fails.
pub async fn unpublish(
    config: &ApmConfig,
    request: &UnpublishRequest<'_>,
    printer: &Printer,
) -> Result<()> {
    let UnpublishRequest {
        package,
        version,
        platform,
        no_commit,
        message,
        key,
        key_id,
        registry,
    } = *request;
    validate_package_name(package)?;
    let dir = registry_dir(config, registry)?;
    let registry_name = resolve_registry_name(config, registry)?;
    let signing_key = if key.is_some() || key_id.is_some() {
        Some(resolve_producer_signing_key(
            config,
            &dir,
            &registry_name,
            key,
            key_id,
        )?)
    } else {
        None
    };
    let _publish_lock = RegistryPublishLock::acquire(&dir)?;
    let letter = first_letter(package);
    let toml_path = dir
        .join("packages")
        .join(&letter)
        .join(format!("{package}.toml"));

    if !tokio::fs::try_exists(&toml_path).await? {
        bail!("package '{package}' not found in registry");
    }

    if aos_registry_client::dry_run::active() {
        let scope = match (version, platform) {
            (None, None) => format!("all of package '{package}'"),
            (Some(version), None) => format!("{package} {version} (every platform)"),
            (Some(version), Some(platform)) => format!("{package} {version} ({platform})"),
            (None, Some(platform)) => format!("{package} ({platform}, every version)"),
        };
        printer.info(&format!(
            "Would unpublish {scope} from registry '{registry_name}'"
        ));
        printer.kv(
            if version.is_none() && platform.is_none() {
                "Would remove"
            } else {
                "Would rewrite"
            },
            &toml_path.display().to_string(),
        );
        printer.info("Dry run: nothing was removed or committed.");
        return Ok(());
    }

    let mut package_file_removed = false;
    let mut status = "updated";
    if version.is_none() && platform.is_none() {
        // Remove the entire file.
        tokio::fs::remove_file(&toml_path).await?;
        package_file_removed = true;
        status = "removed";
        printer.info(&format!("Removed package '{package}' entirely."));
    } else {
        // Parse and selectively remove.
        let content = read_package_toml_async(toml_path.clone()).await?;
        let mut toml_val: toml::Value = toml::from_str(&content)?;

        if let Some(versions) = toml_val.get_mut("versions").and_then(|v| v.as_array_mut()) {
            if let Some(ver) = version {
                let idx = versions
                    .iter()
                    .position(|v| v.get("version").and_then(|s| s.as_str()) == Some(ver))
                    .ok_or_else(|| {
                        anyhow::anyhow!("package '{package}' does not contain version '{ver}'")
                    })?;
                if let Some(plat) = platform {
                    // Remove specific platform from specific version.
                    let remove_version = {
                        let platforms = versions[idx]
                            .as_table_mut()
                            .and_then(|t| t.get_mut("platforms"))
                            .and_then(|p| p.as_table_mut())
                            .ok_or_else(|| {
                                anyhow::anyhow!(
                                    "package '{package}' version '{ver}' has no platform entries"
                                )
                            })?;
                        if !platforms.contains_key(plat) {
                            bail!(
                                "package '{package}' version '{ver}' does not contain platform '{plat}'"
                            );
                        }
                        platforms.remove(plat);
                        platforms.is_empty()
                    };
                    if remove_version {
                        versions.remove(idx);
                    }
                } else {
                    // Remove entire version.
                    versions.remove(idx);
                }
            } else if let Some(plat) = platform {
                // Remove platform from all versions.
                let mut removed = false;
                for ver in versions.iter_mut() {
                    if let Some(platforms) = ver
                        .as_table_mut()
                        .and_then(|t| t.get_mut("platforms"))
                        .and_then(|p| p.as_table_mut())
                    {
                        removed |= platforms.remove(plat).is_some();
                    }
                }
                if !removed {
                    bail!("package '{package}' does not contain platform '{plat}'");
                }
                // Remove empty versions.
                versions.retain(|v| {
                    v.get("platforms")
                        .and_then(|p| p.as_table())
                        .is_some_and(|t| !t.is_empty())
                });
            }

            if versions.is_empty() {
                tokio::fs::remove_file(&toml_path).await?;
                package_file_removed = true;
                status = "removed";
                printer.info(&format!(
                    "Removed package '{package}' (no versions remaining)."
                ));
            } else {
                let rendered = toml::to_string_pretty(&toml_val)?;
                let write_path = toml_path.clone();
                tokio::task::spawn_blocking(move || {
                    aos_fs::write_atomic(
                        &write_path,
                        rendered.as_bytes(),
                        aos_fs::AtomicWriteOptions::new().mode(0o644),
                    )
                })
                .await
                .context("package TOML writer worker panicked")??;
                printer.info(&format!("Updated package '{package}'."));
            }
        }
    }

    let mut committed = false;
    let mut commit_message = None;
    if !no_commit {
        let default_msg = format!("unpublish {package}");
        let msg = message.unwrap_or(&default_msg);
        commit_registry(&dir, msg, signing_key.as_ref().map(|k| k.path()))?;
        refresh_registry_object_store(&dir)
            .context("refreshing dumb-HTTP object store after unpublish")?;
        committed = true;
        commit_message = Some(msg.to_string());
        printer.success(&format!("Committed: {msg}"));
    }

    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "action": "unpublish",
            "registry": registry_name,
            "package": package,
            "version": version,
            "platform": platform,
            "status": status,
            "package_file": toml_path
                .strip_prefix(&dir)
                .unwrap_or(&toml_path)
                .display()
                .to_string(),
            "package_file_removed": package_file_removed,
            "committed": committed,
            "commit_message": commit_message,
            "current": current_git_branch(&dir)?,
            "head": current_git_head(&dir)?,
            "branches": git_branch_entries(&dir)?,
        }));
    }

    Ok(())
}
