//! Input validation, store introspection, and atomic package TOML authoring for publication.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use aos_registry_format::consumer::{validate_package_name, validate_registry_name};

use crate::provenance::ProvenanceSigner;
use crate::registry_ops::PackageCoordinate;
use crate::registry_ops::images::{
    PublishedImage, PublishedImageStorePaths, inspect_published_image,
};
use crate::registry_ops::metadata::{PackageTomlInput, build_package_toml};
use crate::registry_ops::provenance::validate_external_provenance_signer;
use crate::registry_ops::signing::{ResolvedSigningKey, resolve_producer_signing_key};
use crate::registry_ops::store_paths::{
    StorePathInfo, first_letter, introspect_deriver, parse_store_path, resolve_publish_platform,
    validate_store_path_release_policy,
};

use super::{PublishRequest, RegistryPublishTarget};

pub(super) const MAX_PACKAGE_TOML_BYTES: usize = 4 * 1024 * 1024;

/// Validated metadata, signing identity, and introspected Nix store artifacts
/// ready for package catalog authoring.
pub(super) struct ValidatedPublishInputs<'a> {
    pub(super) description: &'a str,
    pub(super) license: &'a str,
    pub(super) maintainer: &'a str,
    pub(super) signing_key: Option<ResolvedSigningKey>,
    pub(super) info: StorePathInfo,
    pub(super) source_info: Option<StorePathInfo>,
    pub(super) pkg_name: String,
    pub(super) pkg_version: String,
    pub(super) platform: String,
    pub(super) image_infos: Vec<PublishedImage>,
    pub(super) pkg_dir: PathBuf,
    pub(super) toml_path: PathBuf,
}

/// Validates publication arguments, checks target clone preconditions, and
/// introspects the store path, source derivation, and optional image artifacts.
pub(super) fn validate_and_introspect_publish_inputs<'a>(
    target: &RegistryPublishTarget<'_>,
    request: &PublishRequest<'a>,
    external_provenance_signer: Option<&dyn ProvenanceSigner>,
    signer_prevalidated: bool,
) -> Result<ValidatedPublishInputs<'a>> {
    let RegistryPublishTarget {
        config,
        dir,
        name,
        store,
        printer,
    } = *target;
    let PublishRequest {
        store_path,
        name_override,
        version_override,
        platform_override,
        description,
        license,
        maintainer,
        sysroot,
        source_drv,
        image_payload_paths,
        image_disk_paths,
        image_info_paths,
        image_formats,
        image_contract_schemas,
        key,
        key_id,
        ..
    } = *request;

    let description = required_publish_metadata(description, "--description", "No description")?;
    let license = required_publish_metadata(license, "--license", "unknown")?;
    let maintainer = required_publish_metadata(maintainer, "--maintainer", "unknown")?;

    validate_registry_name(name)?;
    ensure_writable_registry_clone(name, dir)?;
    if let Some(signer) = external_provenance_signer
        && !signer_prevalidated
    {
        validate_external_provenance_signer(dir, signer)?;
    }
    if let Some(name) = name_override {
        validate_package_name(name)?;
    }
    let signing_key = if key.is_some() || key_id.is_some() {
        Some(resolve_producer_signing_key(
            config, dir, name, key, key_id,
        )?)
    } else {
        None
    };

    // Validate explicit image artifact groups.
    if image_payload_paths.len() != image_disk_paths.len()
        || image_payload_paths.len() != image_info_paths.len()
        || image_payload_paths.len() != image_formats.len()
        || image_payload_paths.len() != image_contract_schemas.len()
    {
        bail!(
            "--image-payload, --image-disk, --image-info, --image-format, and --image-contract-schema must be specified in groups ({} payloads, {} disks, {} metadata files, {} formats, {} schemas)",
            image_payload_paths.len(),
            image_disk_paths.len(),
            image_info_paths.len(),
            image_formats.len(),
            image_contract_schemas.len()
        );
    }
    if !image_payload_paths.is_empty() && !sysroot {
        bail!("image artifact options are valid only with --sysroot");
    }

    printer.step(1, 4, "Introspecting store path...");
    let info = store.introspect(store_path)?;
    validate_store_path_release_policy(store, &info)?;
    let source_info = if let Some(source_drv) = source_drv {
        Some(
            store
                .introspect(source_drv)
                .with_context(|| format!("introspecting source derivation {source_drv}"))?,
        )
    } else {
        introspect_deriver(store, &info.path)?
    };

    let (parsed_name, parsed_version) = parse_store_path(&info.path);
    let pkg_name = name_override.unwrap_or(&parsed_name).to_string();
    let pkg_version = version_override.unwrap_or(&parsed_version).to_string();
    validate_package_name(&pkg_name)?;
    let platform = resolve_publish_platform(&info.path, platform_override)?;

    // Bind the exact disk and provider-owned contract without interpreting
    // the selected provider's boot artifact schema.
    let mut image_infos: Vec<PublishedImage> = Vec::new();
    for ((((payload_path, disk_path), info_path), img_fmt), contract_schema) in image_payload_paths
        .iter()
        .zip(image_disk_paths.iter())
        .zip(image_info_paths.iter())
        .zip(image_formats.iter())
        .zip(image_contract_schemas.iter())
    {
        let payload_info = store.introspect(payload_path)?;
        let disk_info = store.introspect(disk_path)?;
        let metadata_info = store.introspect(info_path)?;
        image_infos.push(inspect_published_image(
            img_fmt,
            contract_schema,
            PackageCoordinate {
                name: &pkg_name,
                version: &pkg_version,
                platform: &platform,
            },
            PublishedImageStorePaths {
                payload: payload_info,
                disk: disk_info,
                info: metadata_info,
            },
        )?);
    }

    let letter = first_letter(&pkg_name);
    let pkg_dir = dir.join("packages").join(&letter);
    let toml_path = pkg_dir.join(format!("{pkg_name}.toml"));

    Ok(ValidatedPublishInputs {
        description,
        license,
        maintainer,
        signing_key,
        info,
        source_info,
        pkg_name,
        pkg_version,
        platform,
        image_infos,
        pkg_dir,
        toml_path,
    })
}

/// Reads any existing package TOML with bounded regular-file I/O, merges the
/// new release entry, and persists the updated catalog file atomically.
pub(super) async fn write_package_catalog_toml(
    inputs: &ValidatedPublishInputs<'_>,
    request: &PublishRequest<'_>,
) -> Result<()> {
    let read_path = inputs.toml_path.clone();
    let content = tokio::task::spawn_blocking(move || -> Result<String> {
        let Some(bytes) = aos_fs::read_regular_optional(
            &read_path,
            aos_fs::RegularReadOptions::nofollow(MAX_PACKAGE_TOML_BYTES),
        )
        .with_context(|| format!("reading package metadata {}", read_path.display()))?
        else {
            return Ok(String::new());
        };
        String::from_utf8(bytes)
            .with_context(|| format!("reading package metadata {} as UTF-8", read_path.display()))
    })
    .await
    .context("package TOML reader worker panicked")??;

    let new_content = build_package_toml(
        &content,
        &PackageTomlInput {
            coordinate: PackageCoordinate {
                name: &inputs.pkg_name,
                version: &inputs.pkg_version,
                platform: &inputs.platform,
            },
            info: &inputs.info,
            description: Some(inputs.description),
            homepage: request.homepage,
            license: Some(inputs.license),
            maintainer: Some(inputs.maintainer),
            sysroot: request.sysroot,
            previous: request.previous,
            image_infos: &inputs.image_infos,
            source_info: inputs.source_info.as_ref(),
        },
    )?;

    let write_path = inputs.toml_path.clone();
    tokio::task::spawn_blocking(move || {
        aos_fs::write_atomic(
            &write_path,
            new_content.as_bytes(),
            aos_fs::AtomicWriteOptions::new()
                .mode(0o644)
                .create_parents(true),
        )
        .with_context(|| format!("writing package metadata {}", write_path.display()))
    })
    .await
    .context("package TOML writer worker panicked")??;
    Ok(())
}

/// Returns required package distribution metadata after rejecting historical
/// placeholders that do not describe a package.
pub(super) fn required_publish_metadata<'a>(
    value: Option<&'a str>,
    flag: &str,
    legacy_placeholder: &str,
) -> Result<&'a str> {
    let value = value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .with_context(|| format!("{flag} is required and must not be empty"))?;
    if value.eq_ignore_ascii_case(legacy_placeholder) {
        bail!(
            "{flag} must describe the package, not use the legacy placeholder '{legacy_placeholder}'"
        );
    }
    Ok(value)
}

/// Validates metadata for the optional package attached to a release plan.
pub(in crate::registry_ops) fn validate_release_publish_metadata(
    store_path: Option<&str>,
    description: Option<&str>,
    license: Option<&str>,
    maintainer: Option<&str>,
) -> Result<()> {
    if store_path.is_some() {
        required_publish_metadata(description, "--description", "No description")?;
        required_publish_metadata(license, "--license", "unknown")?;
        required_publish_metadata(maintainer, "--maintainer", "unknown")?;
    }
    Ok(())
}

/// Requires an authenticated roster identity for a package-bearing release.
pub(in crate::registry_ops) fn validate_release_publish_signing_identity(
    store_path: Option<&str>,
    key_id: Option<&str>,
) -> Result<()> {
    if store_path.is_some() && key_id.is_none() {
        bail!(
            "releasing a store path requires --key-id so package provenance is tied to keys.toml"
        );
    }
    Ok(())
}

/// Require `dir` to be a git authoring clone; consumer-extracted registry
/// trees (plain files synced by `apm update`) cannot host publish commits
/// and are rejected with remediation steps.
pub(in crate::registry_ops) fn ensure_writable_registry_clone(
    name: &str,
    dir: &Path,
) -> Result<()> {
    if dir.join(".git").is_dir() {
        return Ok(());
    }

    bail!(
        "registry '{name}' has no writable local clone at {path}.\n\
         `{pkg} update --registry {name}` only syncs consumer metadata; it cannot create an \
         APR publishing worktree.\n\
         To publish, remove and re-add the registry without `--no-clone`, or author a new \
         local registry with `{reg} create {name}`.",
        path = dir.display(),
        reg = aos_cli_ui::invocation::package_registry_command(),
        pkg = aos_cli_ui::invocation::package_manager_command(),
    );
}
