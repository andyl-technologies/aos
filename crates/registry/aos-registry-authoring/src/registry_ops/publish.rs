//! Package publication orchestration and its exclusive authoring-clone lock.

use crate::provenance::ProvenanceSigner;
use crate::registry::{objectstore, store};
use crate::registry_ops::PackageCoordinate;
use crate::registry_ops::config::{format_size, registry_content_addressed, resolve_registry_name};
use crate::registry_ops::git::{
    commit_registry_paths, current_git_head, refresh_registry_object_store,
};
use crate::registry_ops::images::{
    PublishedImage, PublishedImageStorePaths, inspect_published_image,
};
use crate::registry_ops::metadata::{PackageTomlInput, build_package_toml, record_named_output};
use crate::registry_ops::provenance::validate_external_provenance_signer;
use crate::registry_ops::signing::resolve_producer_signing_key;
use crate::registry_ops::store_paths::{
    StoreQueries, first_letter, introspect_deriver, local_deriver, parse_store_path,
    resolve_publish_platform, validate_store_path_release_policy, write_store_files,
};
use crate::registry_ops::workflow::{current_git_branch, git_branch_entries};
use anyhow::{Context, Result, bail};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_registry_client::config::ApmConfig;
use aos_registry_format::consumer::{validate_package_name, validate_registry_name};
use std::collections::BTreeSet;
use std::fs;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};

/// Inputs describing one store-path publication into a local registry clone.
#[derive(Debug, Clone)]
pub struct PublishRequest<'a> {
    /// Nix store path to publish.
    pub store_path: &'a str,
    /// Optional explicit package name override (sysroot only).
    pub name_override: Option<&'a str>,
    /// Optional explicit package version override (sysroot only).
    pub version_override: Option<&'a str>,
    /// Optional explicit target platform override.
    pub platform_override: Option<&'a str>,
    /// Package description (required for sysroot publication).
    pub description: Option<&'a str>,
    /// Optional project homepage URL.
    pub homepage: Option<&'a str>,
    /// SPDX license expression (required for sysroot publication).
    pub license: Option<&'a str>,
    /// Maintainer contact string (required for sysroot publication).
    pub maintainer: Option<&'a str>,
    /// Whether this entry is an operating-system sysroot image.
    pub sysroot: bool,
    /// Optional predecessor version for delta upgrades.
    pub previous: Option<&'a str>,
    /// Optional explicit source derivation store path.
    pub source_drv: Option<&'a str>,
    /// Image payload store paths paired 1:1 with `image_disk_paths` etc.
    pub image_payload_paths: &'a [String],
    /// Encoded image disk store paths.
    pub image_disk_paths: &'a [String],
    /// Provider-owned image metadata store paths.
    pub image_info_paths: &'a [String],
    /// Image format identifiers (e.g. `raw`, `qcow2`).
    pub image_formats: &'a [String],
    /// Provider-owned image artifact-contract schema identifiers.
    pub image_contract_schemas: &'a [String],
    /// Whether to bless existing store-graph entries when rewriting.
    pub bless: bool,
    /// Disable content-address rewriting for this publication.
    pub no_ca: bool,
    /// Write files without creating a Git commit (sysroot only).
    pub no_commit: bool,
    /// Optional custom Git commit message.
    pub message: Option<&'a str>,
    /// Optional explicit signing key file path.
    pub key: Option<&'a str>,
    /// Optional signing key ID from `keys.toml`.
    pub key_id: Option<&'a str>,
    /// Optional target registry name override.
    pub registry: Option<&'a str>,
}

/// Registry target and shared store/output handles for authoring into a clone.
pub(crate) struct RegistryPublishTarget<'a> {
    pub(crate) config: &'a ApmConfig,
    pub(crate) dir: &'a Path,
    pub(crate) name: &'a str,
    pub(crate) store: &'a StoreQueries,
    pub(crate) printer: &'a Printer,
}

/// Inputs for authoring one canonical package-platform release entry.
pub(crate) struct CanonicalReleaseEntry<'a> {
    pub(crate) store_path: &'a str,
    pub(crate) package: &'a str,
    pub(crate) version: &'a str,
    pub(crate) platform: &'a str,
    pub(crate) description: &'a str,
    pub(crate) homepage: Option<&'a str>,
    pub(crate) license: &'a str,
    pub(crate) maintainer: &'a str,
}

/// Inputs for authoring one supplemental named output on a canonical entry.
pub(crate) struct CanonicalNamedOutput<'a> {
    pub(crate) dir: &'a Path,
    pub(crate) registry: &'a str,
    pub(crate) store_path: &'a str,
    pub(crate) package: &'a str,
    pub(crate) version: &'a str,
    pub(crate) platform: &'a str,
    pub(crate) output: &'a str,
}

/// `apr publish <STORE_PATH>` — records a built Nix store path in the
/// registry.
///
/// Ordinary package publication selects the exact primary output from the
/// target's evaluated derivation inventory. Package metadata, generated
/// documentation and named outputs are authored from
/// that one record and committed atomically with the complete realization
/// graph.
///
/// Manual metadata, source overrides, and `--no-commit` apply only to sysroot
/// image entries. `--image-payload`, `--image-disk`,
/// `--image-info`, `--image-format`, and `--image-contract-schema` groups attach
/// disk bytes and an opaque provider-owned artifact contract to the platform entry;
/// `--sysroot` marks the package as a system root, and `--previous` records the
/// predecessor version for delta upgrades.
///
/// # Errors
///
/// Fails when the requested ordinary path is absent from the evaluated target
/// inventory, authenticated publication metadata is incomplete, the registry
/// has no writable authoring clone, or the registry tree is dirty. Sysroot
/// publication also fails when required manual metadata is absent or its image
/// argument groups disagree. Both modes fail when Nix introspection, file
/// authoring, signing, committing, or object-store refresh fails.
/// Policy-bearing internal components also fail
/// when published directly, and aggregate roots fail unless their restricted
/// component and corresponding source are direct runtime references.
pub async fn publish(
    config: &ApmConfig,
    request: &PublishRequest<'_>,
    printer: &Printer,
) -> Result<()> {
    let registry_name = resolve_registry_name(config, request.registry)?;
    let registry_dir = config.scope.registries_path().join(&registry_name);

    if !request.sysroot {
        return super::inventory_publish::publish_evaluated_package(
            config,
            &registry_dir,
            &registry_name,
            request,
            printer,
        )
        .await;
    }

    let store = StoreQueries::new();
    let target = RegistryPublishTarget {
        config,
        dir: &registry_dir,
        name: &registry_name,
        store: &store,
        printer,
    };
    publish_to_registry_directory(&target, request, None).await
}

/// Publishes one store output into an explicitly selected registry directory.
///
/// This is the package-materialization primitive used by an isolated release
/// transaction. The ordinary CLI resolves its configured authoring clone
/// before entering this function; release orchestration instead supplies its
/// private clone and a [`StoreQueries`] shared by every entry of the release.
/// Callers must hold the appropriate outer transaction lock.
pub(crate) async fn publish_to_registry_directory(
    target: &RegistryPublishTarget<'_>,
    request: &PublishRequest<'_>,
    external_provenance_signer: Option<&mut dyn ProvenanceSigner>,
) -> Result<()> {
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
        homepage,
        license,
        maintainer,
        sysroot,
        previous,
        source_drv,
        image_payload_paths,
        image_disk_paths,
        image_info_paths,
        image_formats,
        image_contract_schemas,
        bless,
        no_ca,
        no_commit,
        message,
        key,
        key_id,
        ..
    } = *request;

    let description = required_publish_metadata(description, "--description", "No description")?;
    let license = required_publish_metadata(license, "--license", "unknown")?;
    let maintainer = required_publish_metadata(maintainer, "--maintainer", "unknown")?;

    validate_registry_name(name)?;
    ensure_writable_registry_clone(name, dir)?;
    if let Some(signer) = external_provenance_signer.as_deref() {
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
    let pkg_name = name_override.unwrap_or(&parsed_name);
    let pkg_version = version_override.unwrap_or(&parsed_version);
    validate_package_name(pkg_name)?;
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
                name: pkg_name,
                version: pkg_version,
                platform: &platform,
            },
            PublishedImageStorePaths {
                payload: payload_info,
                disk: disk_info,
                info: metadata_info,
            },
        )?);
    }
    let letter = first_letter(pkg_name);
    let pkg_dir = dir.join("packages").join(&letter);

    // A preview has completed all derivation and validation work. Stop before
    // taking the publication lock or writing any registry state.
    if aos_registry_client::dry_run::active() {
        let toml_path = pkg_dir.join(format!("{pkg_name}.toml"));
        printer.info(&format!(
            "Would publish {pkg_name} {pkg_version} ({platform}) to registry '{}'",
            dir.display()
        ));
        printer.kv("Would write", &toml_path.display().to_string());
        printer.kv(
            "Entry",
            if toml_path.exists() {
                "added to the existing package TOML"
            } else {
                "a new package TOML"
            },
        );
        printer.info("Dry run: nothing was written, signed, or committed.");
        return Ok(());
    }

    let _publish_lock = RegistryPublishLock::acquire_or_join_current_process(dir)?;

    printer.step(2, 4, "Writing package TOML...");
    std::fs::create_dir_all(&pkg_dir)?;

    let toml_path = pkg_dir.join(format!("{pkg_name}.toml"));

    // Read existing TOML if it exists, or create a new one.
    let content = if toml_path.exists() {
        std::fs::read_to_string(&toml_path)?
    } else {
        String::new()
    };

    let new_content = build_package_toml(
        &content,
        &PackageTomlInput {
            coordinate: PackageCoordinate {
                name: pkg_name,
                version: pkg_version,
                platform: &platform,
            },
            info: &info,
            description: Some(description),
            homepage,
            license: Some(license),
            maintainer: Some(maintainer),
            sysroot,
            previous,
            image_infos: &image_infos,
            source_info: source_info.as_ref(),
        },
    )?;

    std::fs::write(&toml_path, &new_content)?;

    printer.step(3, 4, "Computing realisation graph...");
    let content_addressed = registry_content_addressed(dir) && !no_ca;
    let store_report = write_store_files(store, dir, &info.path, content_addressed, bless, printer)
        .with_context(|| format!("writing store/ realisation graph for {}", info.path))?;
    let mut image_store_reports = Vec::with_capacity(image_infos.len() * 3);
    for image in &image_infos {
        for artifact in [&image.payload, &image.store, &image.info_store] {
            image_store_reports.push(
                write_store_files(
                    store,
                    dir,
                    &artifact.path,
                    content_addressed,
                    bless,
                    printer,
                )
                .with_context(|| {
                    format!("writing store/ realisation graph for {}", artifact.path)
                })?,
            );
        }
    }

    printer.step(4, 4, "Done.");
    printer.kv("Package", pkg_name);
    printer.kv("Version", pkg_version);
    printer.kv("Platform", &platform);
    printer.kv("Store path", &info.path);
    printer.kv("NAR hash", &info.nar_hash);
    printer.kv("NAR size", &format_size(info.nar_size));
    printer.kv("Closure size", &format_size(info.closure_size));
    printer.kv("Store graph", &store_report.summary());
    for (index, report) in image_store_reports.iter().enumerate() {
        printer.kv(
            &format!("Image artifact graph {}", index + 1),
            &report.summary(),
        );
    }
    if let Some(source_info) = &source_info {
        printer.kv("Source drv", &source_info.path);
    }
    if sysroot {
        printer.kv("Sysroot", "true");
    }
    if let Some(prev) = previous {
        printer.kv("Previous", prev);
    }
    for image in &image_infos {
        printer.kv(&format!("Image ({})", image.format), &image.store.path);
        printer.kv("  File", &image.delivery.filename);
        printer.kv("  SHA-256", &image.delivery.sha256);
        printer.kv(
            "  Artifact contract",
            &image.delivery.artifact_contract.schema,
        );
    }

    let mut committed = false;
    let mut commit_message = None;
    if !no_commit {
        let default_msg = format!("publish {pkg_name} {pkg_version} ({platform})");
        let msg = message.unwrap_or(&default_msg);
        let staged_paths = vec![toml_path.clone(), dir.join(store::STORE_DIR)];
        commit_registry_paths(
            dir,
            msg,
            &staged_paths,
            signing_key.as_ref().map(|k| k.path()),
        )?;
        refresh_registry_object_store(dir)
            .context("refreshing dumb-HTTP object store after publish")?;
        committed = true;
        commit_message = Some(msg.to_string());
        printer.success(&format!("Committed: {msg}"));
    } else {
        printer.info("Skipped commit (--no-commit).");
    }

    if printer.mode() == OutputMode::Json {
        let source = source_info.as_ref().map(|source| {
            serde_json::json!({
                "store_path": source.path.as_str(),
                "nar_hash": source.nar_hash.as_str(),
                "nar_size": source.nar_size,
            })
        });
        let images = image_infos
            .iter()
            .map(|image| {
                serde_json::json!({
                    "format": image.format.as_str(),
                    "store_path": image.store.path.as_str(),
                    "nar_hash": image.store.nar_hash.as_str(),
                    "nar_size": image.store.nar_size,
                    "delivery": &image.delivery,
                    "artifact_contract": &image.delivery.artifact_contract,
                })
            })
            .collect::<Vec<_>>();
        printer.json(&serde_json::json!({
            "action": "publish",
            "registry": name,
            "package": pkg_name,
            "version": pkg_version,
            "platform": platform,
            "store_path": info.path,
            "nar_hash": info.nar_hash,
            "nar_size": info.nar_size,
            "closure_size": info.closure_size,
            "store_graph": {
                "created": store_report.created,
                "blessed": store_report.blessed,
                "unchanged": store_report.unchanged,
                "content_addressed": store_report.content_addressed,
            },
            "references": info.references,
            "source": source,
            "sysroot": sysroot,
            "previous": previous,
            "images": images,
            "package_file": toml_path
                .strip_prefix(dir)
                .unwrap_or(&toml_path)
                .display()
                .to_string(),
            "committed": committed,
            "commit_message": commit_message,
            "current": current_git_branch(dir)?,
            "head": current_git_head(dir)?,
            "branches": git_branch_entries(dir)?,
        }));
    }

    Ok(())
}

/// Materializes one canonical package-platform entry without committing it.
///
/// This is the narrow bridge used by an isolated registry release transaction.
/// It deliberately exposes neither producer key paths nor ordinary authoring
/// clone discovery; provenance is supplied by the caller's external adapter.
///
/// # Errors
///
/// Returns an error when package introspection, metadata validation,
/// provenance signing, documentation generation, or store-graph authoring
/// fails.
pub(crate) async fn publish_canonical_release_entry(
    target: &RegistryPublishTarget<'_>,
    entry: &CanonicalReleaseEntry<'_>,
    provenance_signer: &mut dyn ProvenanceSigner,
) -> Result<()> {
    let request = PublishRequest {
        store_path: entry.store_path,
        name_override: Some(entry.package),
        version_override: Some(entry.version),
        platform_override: Some(entry.platform),
        description: Some(entry.description),
        homepage: entry.homepage,
        license: Some(entry.license),
        maintainer: Some(entry.maintainer),
        sysroot: false,
        previous: None,
        source_drv: None,
        image_payload_paths: &[],
        image_disk_paths: &[],
        image_info_paths: &[],
        image_formats: &[],
        image_contract_schemas: &[],
        bless: false,
        no_ca: false,
        no_commit: true,
        message: None,
        key: None,
        key_id: None,
        registry: None,
    };
    publish_to_registry_directory(target, &request, Some(provenance_signer)).await
}

/// Loads the store metadata that authoring a release's entries will query.
///
/// Release entries share most of their closures. Loading every runtime root,
/// source derivation, and content-address rewrite here, in a few batched and
/// concurrent store invocations, lets each entry answer those questions from
/// `store` instead of starting store subprocesses for its whole closure.
///
/// This only warms `store`: it writes nothing to `dir`, and every entry still
/// performs all of its own publication checks. Paths authoring never asks
/// about are not loaded.
///
/// # Errors
///
/// Returns an error when an entry's store path or local
/// source derivation cannot be introspected, or when content-address batches
/// disagree. A failed content-address batch only warns; affected entries
/// retry it individually while authoring.
pub(crate) fn preload_canonical_release_entries(
    store: &StoreQueries,
    dir: &Path,
    entries: &[aos_registry_format::release::RegistryReleaseEntry],
    printer: &Printer,
) -> Result<()> {
    // Frozen entries include payloads and native publication companions.
    // Embedded JSON roots are loaded when their native documents are verified.
    let mut introspected = BTreeSet::new();
    let mut graphed = BTreeSet::new();
    for entry in entries {
        introspected.insert(entry.store_path.as_str());
        // Native companions retain their exact evaluated input-addressed roots.
        if entry.output != "module"
            && !matches!(
                entry.output.as_str(),
                "deploymentArtifact" | "documentationArtifact" | "qualificationArtifact"
            )
            && !entry.output.starts_with("deploymentArtifact.")
        {
            graphed.insert(entry.store_path.as_str());
        }
    }
    let introspected = introspected.into_iter().collect::<Vec<_>>();
    let graphed = graphed.into_iter().collect::<Vec<_>>();

    printer.info(&format!(
        "Loading store metadata for {} release root(s)...",
        introspected.len()
    ));
    store
        .load_closures(&introspected)
        .context("loading store metadata for release entries")?;

    // Primary outputs record their source derivation's closure size.
    let mut derivers = BTreeSet::new();
    for entry in entries.iter().filter(|entry| entry.output == "out") {
        if let Some(deriver) = local_deriver(store, &entry.store_path)? {
            derivers.insert(deriver);
        }
    }
    let derivers = derivers.iter().map(String::as_str).collect::<Vec<_>>();
    store
        .load_closures(&derivers)
        .context("loading store metadata for release source derivations")?;

    if registry_content_addressed(dir) {
        printer.info(&format!(
            "Content-addressing the closures of {} release root(s)...",
            graphed.len()
        ));
        store
            .load_content_addresses(&graphed, printer)
            .context("content-addressing release closures")?;
    }
    Ok(())
}

/// Retains one supplemental output for an already-authored canonical entry.
///
/// Adds the named path binding and its complete realization graph. Native
/// companions and output-specific provenance are authored after every payload
/// path is recorded, before the atomic publication commits.
///
/// # Errors
///
/// Returns an error when the package coordinate is absent or mismatched, the
/// output path fails publication policy, its target marker disagrees with the
/// release platform, or catalog/store-graph authoring fails.
pub(crate) fn publish_canonical_named_output(
    entry: &CanonicalNamedOutput<'_>,
    store: &StoreQueries,
    printer: &Printer,
) -> Result<()> {
    let CanonicalNamedOutput {
        dir,
        registry,
        store_path,
        package,
        version,
        platform,
        output,
    } = *entry;

    validate_registry_name(registry)?;
    validate_package_name(package)?;
    ensure_writable_registry_clone(registry, dir)?;

    let info = store.introspect(store_path)?;
    validate_store_path_release_policy(store, &info)?;
    resolve_publish_platform(&info.path, Some(platform))?;

    let _publish_lock = RegistryPublishLock::acquire_or_join_current_process(dir)?;
    let letter = first_letter(package);
    let toml_path = dir
        .join("packages")
        .join(letter)
        .join(format!("{package}.toml"));
    let content = fs::read_to_string(&toml_path)
        .with_context(|| format!("reading primary package entry {}", toml_path.display()))?;
    let new_content =
        record_named_output(&content, package, version, platform, output, store_path)?;
    fs::write(&toml_path, new_content)
        .with_context(|| format!("writing supplemental output to {}", toml_path.display()))?;

    let content_addressed = registry_content_addressed(dir);
    write_store_files(store, dir, &info.path, content_addressed, false, printer).with_context(
        || format!("writing store/ realisation graph for named output {store_path}"),
    )?;
    Ok(())
}

/// Returns required package distribution metadata after rejecting historical
/// placeholders that do not describe a package.
fn required_publish_metadata<'a>(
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

/// Exclusive on-disk lock (`.git/apr-publish.lock`) serializing publication
/// critical sections that update append-only registry state.
pub(in crate::registry_ops) struct RegistryPublishLock {
    pub(in crate::registry_ops) path: PathBuf,
    pub(in crate::registry_ops) owned: bool,
}

impl RegistryPublishLock {
    pub(in crate::registry_ops) fn acquire(dir: &Path) -> Result<Self> {
        Self::acquire_inner(dir, false)
    }

    pub(in crate::registry_ops) fn acquire_or_join_current_process(dir: &Path) -> Result<Self> {
        Self::acquire_inner(dir, true)
    }

    pub(in crate::registry_ops) fn acquire_inner(
        dir: &Path,
        join_current_process: bool,
    ) -> Result<Self> {
        let git_dir = objectstore::repo_git_dir(dir)?;
        let path = git_dir.join("apr-publish.lock");
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .or_else(|err| {
                if join_current_process && err.kind() == std::io::ErrorKind::AlreadyExists {
                    let content = fs::read_to_string(&path)?;
                    if content
                        .lines()
                        .any(|line| line.trim() == format!("pid={}", std::process::id()))
                    {
                        return OpenOptions::new().read(true).open(&path);
                    }
                }
                Err(err)
            })
            .with_context(|| {
                format!(
                    "acquiring publish lock {}; another publisher may be running",
                    path.display()
                )
            })?;
        let owned = file
            .metadata()
            .map(|metadata| metadata.len() == 0)
            .unwrap_or(false);
        if !owned {
            return Ok(Self { path, owned });
        }
        writeln!(file, "pid={}", std::process::id())
            .with_context(|| format!("writing {}", path.display()))?;
        Ok(Self { path, owned })
    }
}

impl Drop for RegistryPublishLock {
    fn drop(&mut self) {
        if self.owned {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests;
