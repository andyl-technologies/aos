//! Package publication orchestration and its exclusive authoring-clone lock.

mod commit;
mod metadata;

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context, Result};
use aos_cli_ui::output::Printer;
use aos_registry_client::config::ApmConfig;
use aos_registry_format::consumer::{validate_package_name, validate_registry_name};

use crate::provenance::ProvenanceSigner;
use crate::registry::store::StoreGraphBatch;
use crate::registry_ops::config::{registry_content_addressed, resolve_registry_name};
pub(in crate::registry_ops) use crate::registry_ops::lock::RegistryPublishLock;
use crate::registry_ops::metadata::record_named_output;
use crate::registry_ops::provenance::TransparencyLogBatch;
use crate::registry_ops::store_paths::{
    StoreQueries, first_letter, local_deriver, resolve_publish_platform,
    validate_store_path_release_policy, write_store_files_with_batch,
};

#[cfg(test)]
use metadata::required_publish_metadata;
pub(in crate::registry_ops) use metadata::{
    ensure_writable_registry_clone, validate_release_publish_metadata,
    validate_release_publish_signing_identity,
};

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

/// Shared batch-authoring handles held across concurrent package entries in an
/// isolated release preparation run.
///
/// The caller acquires [`RegistryPublishLock`] once for the whole batch and
/// pre-validates the external provenance signer against `HEAD:keys.toml`. Shared
/// `store/` and `transparency/package-provenance.jsonl` mutations accumulate in
/// memory and flush deterministically after all concurrent entries complete.
pub(crate) struct BatchAuthoringContext<'a> {
    pub(crate) store_batch: &'a StoreGraphBatch,
    pub(crate) transparency_batch: &'a TransparencyLogBatch,
    pub(crate) content_addressed: bool,
    pub(crate) signer_prevalidated: bool,
    pub(crate) lock_held: bool,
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
    external_provenance_signer: Option<&dyn ProvenanceSigner>,
) -> Result<()> {
    publish_to_registry_directory_with_batch(target, request, external_provenance_signer, None)
        .await
}

async fn publish_to_registry_directory_with_batch(
    target: &RegistryPublishTarget<'_>,
    request: &PublishRequest<'_>,
    external_provenance_signer: Option<&dyn ProvenanceSigner>,
    batch: Option<&BatchAuthoringContext<'_>>,
) -> Result<()> {
    let inputs = metadata::validate_and_introspect_publish_inputs(
        target,
        request,
        external_provenance_signer,
        batch.is_some_and(|ctx| ctx.signer_prevalidated),
    )?;

    // A preview has completed all derivation and validation work. Stop before
    // taking the publication lock or writing any registry state.
    if aos_registry_client::dry_run::active() {
        return commit::print_publish_dry_run(target, &inputs).await;
    }

    let _publish_lock = if batch.is_some_and(|ctx| ctx.lock_held) {
        None
    } else {
        Some(RegistryPublishLock::acquire_or_join_current_process(
            target.dir,
        )?)
    };

    target.printer.step(2, 4, "Writing package TOML...");
    tokio::fs::create_dir_all(&inputs.pkg_dir).await?;
    metadata::write_package_catalog_toml(&inputs, request).await?;

    target.printer.step(3, 4, "Computing realisation graph...");
    let (store_report, image_store_reports) = commit::write_publication_store_graphs(
        target,
        &inputs,
        request,
        batch.map(|ctx| ctx.content_addressed),
        batch.map(|ctx| ctx.store_batch),
    )?;

    commit::commit_and_report_publication(
        target,
        &inputs,
        request,
        &store_report,
        &image_store_reports,
    )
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
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn publish_canonical_release_entry(
    target: &RegistryPublishTarget<'_>,
    entry: &CanonicalReleaseEntry<'_>,
    provenance_signer: &dyn ProvenanceSigner,
) -> Result<()> {
    publish_canonical_release_entry_with_batch(target, entry, provenance_signer, None).await
}

/// Materializes one canonical package-platform entry using an optional
/// batch-authoring context.
pub(crate) async fn publish_canonical_release_entry_with_batch(
    target: &RegistryPublishTarget<'_>,
    entry: &CanonicalReleaseEntry<'_>,
    provenance_signer: &dyn ProvenanceSigner,
    batch: Option<&BatchAuthoringContext<'_>>,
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
    publish_to_registry_directory_with_batch(target, &request, Some(provenance_signer), batch).await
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
    publish_canonical_named_output_with_batch(entry, store, None, printer)
}

/// Retains one supplemental output using an optional batch-authoring context.
pub(crate) fn publish_canonical_named_output_with_batch(
    entry: &CanonicalNamedOutput<'_>,
    store: &StoreQueries,
    batch: Option<&BatchAuthoringContext<'_>>,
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

    let _publish_lock = if batch.is_some_and(|ctx| ctx.lock_held) {
        None
    } else {
        Some(RegistryPublishLock::acquire_or_join_current_process(dir)?)
    };
    let letter = first_letter(package);
    let toml_path = dir
        .join("packages")
        .join(letter)
        .join(format!("{package}.toml"));
    let content = aos_fs::read_regular_to_string(
        &toml_path,
        aos_fs::RegularReadOptions::nofollow(metadata::MAX_PACKAGE_TOML_BYTES),
    )
    .with_context(|| format!("reading primary package entry {}", toml_path.display()))?;
    let new_content =
        record_named_output(&content, package, version, platform, output, store_path)?;
    aos_fs::write_atomic(
        &toml_path,
        new_content.as_bytes(),
        aos_fs::AtomicWriteOptions::new().mode(0o644),
    )
    .with_context(|| format!("writing supplemental output to {}", toml_path.display()))?;

    let content_addressed = batch.map_or_else(
        || registry_content_addressed(dir),
        |ctx| ctx.content_addressed,
    );
    write_store_files_with_batch(
        store,
        dir,
        &info.path,
        content_addressed,
        false,
        batch.map(|ctx| ctx.store_batch),
        printer,
    )
    .with_context(|| format!("writing store/ realisation graph for named output {store_path}"))?;
    Ok(())
}

#[cfg(test)]
mod tests;
