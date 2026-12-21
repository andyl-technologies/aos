//! Signed release orchestration, container attachments, and static pack artifacts.
//!
//! This module keeps the ordered release transaction together: validation, tag
//! creation, metadata signing, pack generation, and distribution. Filesystem and
//! signing primitives belong to their dedicated modules. Release artifacts use
//! the registry object store layouts owned by `aos_registry_client::registry::pack`,
//! `aos_registry_client::registry::tuf`, and `crate::registry::nixcache`.

use crate::CacheUploadAuthArgs;
use crate::registry::membership::HeadMembership;
use crate::registry::{keys, nixcache, objectstore, tuf};
use crate::registry_ops::channels::{
    channel_advance_dir, channel_init_dir, select_partitions_for_advance,
};
use crate::registry_ops::config::{
    format_size, registry_cache_max_age_days, registry_upload_auth_config,
    resolve_effective_release_cache_url, resolve_registry_name, resolve_upload_urls,
    warn_on_cache_gc,
};
use crate::registry_ops::git::{
    current_git_head, git2_identity, is_bare_repo, log_commits, rev_parse_optional, status_entries,
};
use crate::registry_ops::lock::ReleaseLock;
use crate::registry_ops::publish::{
    PublishRequest, RegistryPublishTarget, publish_to_registry_directory,
    validate_release_publish_metadata, validate_release_publish_signing_identity,
};
use crate::registry_ops::signing::{
    ResolvedSigningKey, registry_config_by_name, resolve_producer_signing_key,
    resolve_signing_key_source,
};
use crate::registry_ops::store_paths::{StoreQueries, validate_store_path_release_policy};
use crate::registry_ops::tags::release_commit;
use crate::registry_ops::trust::derive_trust_key;
use anyhow::{Context, Result, bail};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_nix_cache::AuthOptions;
use aos_oci_types::limits::MAX_JSON_BYTES;
use aos_oci_types::{
    CONTAINER_RELEASE_SIDECAR_PATH, ContainerRelease, ContainerSignatureInput,
    definition_attribute_matches_image,
};
use aos_registry_client::config::ApmConfig;
use aos_registry_client::registry::channel::PartitionMap;
use aos_registry_client::security::{key_fingerprint, parse_signing_key};
use sha2::{Digest as _, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Options controlling [`release_registry_tree`].
///
/// Mirrors the flags of `apr release` once the optional `--store-path`
/// publish step has been handled by [`release`].
#[derive(Debug, Clone)]
pub struct ReleaseTreeOptions {
    /// Release version; doubles as the git tag name.
    pub version: semver::Version,
    /// Path to the OpenSSH Ed25519 private key used for tags and commits.
    pub signing_key: String,
    /// OpenSSH keys available for TUF role signatures.
    pub tuf_signing_keys: Vec<tuf::MetadataSigningKey>,
    /// Channel to initialize or advance after tagging, if any.
    pub channel: Option<String>,
    /// Initialize all 256 channel partitions instead of advancing a subset.
    pub init_channel: bool,
    /// Number of partitions to advance (ascending fill).
    pub count: Option<usize>,
    /// Explicit partition list to advance (decimal or hex buckets).
    pub partitions: Option<String>,
    /// Internal directory to stage static Nix cache files into.
    pub cache_dir: PathBuf,
    /// Nix cache signing key for the generated narinfos.
    pub cache_key: Option<PathBuf>,
    /// Effective public cache URL to upsert into the registry cache stack.
    pub cache_url: Option<String>,
    /// Whether `cache_url` came from an explicit `--cache-url`.
    pub cache_url_explicit: bool,
    /// Priority recorded for the cache pointer.
    pub cache_priority: u32,
    /// Whether `cache_priority` came from an explicit `--cache-priority`.
    pub cache_priority_explicit: bool,
    /// Whether the registry already has store roots or this release will
    /// publish one.
    pub has_store_roots: bool,
    /// Regenerate/reupload paths even if local or remote entries exist.
    pub no_skip: bool,
    /// Static-origin upload destinations.
    pub upload_urls: Vec<String>,
    /// Authentication used for cache and origin uploads.
    pub upload_auth: AuthOptions,
    /// Print the release plan without executing it.
    pub dry_run: bool,
    /// Reuse an existing tag and pack artifacts at HEAD instead of failing.
    pub resume: bool,
    /// Parallel compression jobs for the static cache (default: CPU count).
    pub jobs: Option<usize>,
    /// Optional package publish payload to run under the release lock.
    pub store_publish: Option<ReleaseStorePublish>,
    /// Canonical signed container sidecar validated against its Nix input.
    pub container_release: Option<ContainerReleaseAttachment>,
    /// Staged cache retention after a successful release.
    pub cache_max_age_days: u64,
}

/// Validated final container sidecar bytes to attach to one signed release.
#[derive(Debug, Clone)]
pub struct ContainerReleaseAttachment {
    /// Strict parsed sidecar used for release identity checks and reporting.
    pub release: ContainerRelease,
    /// Exact canonical bytes committed to [`CONTAINER_RELEASE_SIDECAR_PATH`].
    pub canonical_bytes: Vec<u8>,
}

/// Optional `--store-path` publish payload carried into the locked release.
#[derive(Debug, Clone)]
pub struct ReleaseStorePublish {
    pub config: ApmConfig,
    pub store_path: String,
    pub name: Option<String>,
    pub version: Option<String>,
    pub platform: Option<String>,
    pub description: Option<String>,
    pub homepage: Option<String>,
    pub license: Option<String>,
    pub maintainer: Option<String>,
    pub sysroot: bool,
    pub previous: Option<String>,
    pub source_drv: Option<String>,
    pub image_payload_paths: Vec<String>,
    pub image_disk_paths: Vec<String>,
    pub image_info_paths: Vec<String>,
    pub image_formats: Vec<String>,
    pub image_contract_schemas: Vec<String>,
    pub bless: bool,
    pub message: Option<String>,
    pub registry: String,
    /// Stable roster identity corresponding to the resolved release key.
    pub signing_key_id: Option<String>,
}

impl ReleaseStorePublish {
    pub(in crate::registry_ops) fn publish_signing_args(&self) -> (Option<&str>, Option<&str>) {
        (None, self.signing_key_id.as_deref())
    }
}

impl ReleaseTreeOptions {
    pub(in crate::registry_ops) fn publishing(&self) -> bool {
        !self.upload_urls.is_empty()
    }

    pub(in crate::registry_ops) fn should_publish_cache(&self) -> bool {
        self.publishing() && self.has_store_roots
    }
}

/// Summary of the artifacts produced by [`release_registry_tree`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReleaseReport {
    /// Filename of the primary (first sorted) full pack, when the release kind
    /// needs one.
    pub full_pack: Option<String>,
    /// Filenames of all full packs in sorted order, when the release kind needs
    /// them.
    pub full_packs: Vec<String>,
    /// Filenames of the generated compressed thin-delta packs.
    pub deltas: Vec<String>,
    /// Static Nix cache generation report, when one was requested.
    pub cache: Option<nixcache::StaticCacheReport>,
    /// Whether the `registry.toml` cache pointer was updated and committed.
    pub cache_pointer_updated: bool,
    /// Number of channel partitions touched, when a channel was given.
    pub channel_partitions: Option<usize>,
    /// Files uploaded to the static origin, when uploads ran.
    pub uploaded_files: Option<usize>,
    /// Bytes uploaded to the static origin, when uploads ran.
    pub uploaded_bytes: Option<u64>,
}

/// Parameters for [`release`].
pub struct ReleaseRequest<'a> {
    /// Semantic version for the release tag.
    pub semver: &'a str,
    /// Optional externally finalized canonical container release file.
    pub container_release: Option<&'a Path>,
    /// Optional container signature input paired with `container_release`.
    pub container_signature_input: Option<&'a Path>,
    /// Optional Nix store path to publish into the release before tagging.
    pub store_path: Option<&'a str>,
    /// Optional package name override for `store_path`.
    pub name: Option<&'a str>,
    /// Optional package version override for `store_path`.
    pub version_override: Option<&'a str>,
    /// Optional target platform override.
    pub platform: Option<&'a str>,
    /// Optional package description metadata.
    pub description: Option<&'a str>,
    /// Optional package homepage metadata.
    pub homepage: Option<&'a str>,
    /// Optional package license metadata.
    pub license: Option<&'a str>,
    /// Optional package maintainer metadata.
    pub maintainer: Option<&'a str>,
    /// Whether the published store path is an OS sysroot image package.
    pub sysroot: bool,
    /// Optional previous release commit or tag reference.
    pub previous: Option<&'a str>,
    /// Optional explicit source derivation path for provenance.
    pub source_drv: Option<&'a str>,
    /// Image payload paths attached to a sysroot release.
    pub image_payload_paths: &'a [String],
    /// Image disk paths attached to a sysroot release.
    pub image_disk_paths: &'a [String],
    /// Image info metadata paths attached to a sysroot release.
    pub image_info_paths: &'a [String],
    /// Image format labels paired with attached image paths.
    pub image_formats: &'a [String],
    /// Image contract schema versions paired with attached image paths.
    pub image_contract_schemas: &'a [String],
    /// Whether to bless closure store realisations during publication.
    pub bless: bool,
    /// Optional tag and commit message override.
    pub message: Option<&'a str>,
    /// Optional rollout channel name to initialize or advance.
    pub channel: Option<&'a str>,
    /// Whether to initialize `channel` when absent.
    pub init_channel: bool,
    /// Optional partition count for channel advance.
    pub count: Option<usize>,
    /// Optional explicit partition specification for channel advance.
    pub partitions: Option<&'a str>,
    /// Optional SSH signing key path or literal key.
    pub key: Option<&'a str>,
    /// Optional signing key identifier from the registry roster.
    pub key_id: Option<&'a str>,
    /// Optional previous key path when rotating signing keys.
    pub rotate_from: Option<&'a Path>,
    /// Optional binary-cache Ed25519 signing key path.
    pub cache_key: Option<&'a Path>,
    /// Optional binary-cache public URL recorded in `registry.toml`.
    pub cache_url: Option<&'a str>,
    /// Optional `nix-cache-info` priority value.
    pub cache_priority: Option<u32>,
    /// Whether to disable remote membership skipping during cache generation/upload.
    pub no_skip: bool,
    /// Destination upload URLs for generated origin and binary cache artifacts.
    pub upload_urls: &'a [String],
    /// Upload authentication configuration.
    pub auth: &'a CacheUploadAuthArgs,
    /// When `true`, print the release plan without mutating repository or remotes.
    pub dry_run: bool,
    /// Whether to resume an interrupted staged preparation.
    pub resume: bool,
    /// Optional registry name override.
    pub registry: Option<&'a str>,
    /// Optional worker parallelism cap for cache compression.
    pub jobs: Option<usize>,
    /// Optional OCI container layout directory to stage alongside the release.
    pub container_layout: Option<&'a Path>,
    /// Optional target container repository name paired with `container_layout`.
    pub container_repository: Option<&'a str>,
    /// Optional local stage candidate ID to capture into instead of publishing directly.
    pub stage: Option<&'a str>,
    /// Optional expected stage revision for compare-and-swap capture or publish.
    pub stage_revision: Option<u64>,
    /// Optional local stage candidate ID to publish an already-staged revision from.
    pub from_stage: Option<&'a str>,
}

enum ExistingStageOutcome {
    Handled,
    Continue {
        expected_stage_revision: Option<u64>,
    },
}

/// `apr release <SEMVER>` — runs the end-to-end registry release workflow.
///
/// When `--store-path` is given, first publishes that store path into the
/// release metadata under the release version (committed and SSH-signed),
/// including explicit `--source-drv` provenance when provided. Paired
/// `--container-release` and `--container-signature-input` paths bind and
/// attach one externally finalized canonical container sidecar. The command
/// then delegates to [`release_registry_tree`] to create the signed
/// release tag, generate pack artifacts, and run the optional cache,
/// channel, and upload steps. `--dry-run` prints the plan without changing
/// anything.
///
/// # Errors
///
/// Fails when the semver does not parse, the registry directory is
/// missing, the signing key cannot be resolved, the working tree is dirty,
/// a policy-bearing internal component is supplied as the store-path root,
/// an aggregate root does not directly retain its required corresponding
/// source, the publish step fails, or any delegated release step fails (see
/// [`release_registry_tree`]).
pub async fn release(
    config: &ApmConfig,
    request: &ReleaseRequest<'_>,
    printer: &Printer,
) -> Result<()> {
    validate_stage_flags(request)?;
    let expected_stage_revision = match try_handle_existing_stage(config, request, printer).await? {
        ExistingStageOutcome::Handled => return Ok(()),
        ExistingStageOutcome::Continue {
            expected_stage_revision,
        } => expected_stage_revision,
    };

    validate_release_publish_metadata(
        request.store_path,
        request.description,
        request.license,
        request.maintainer,
    )?;
    validate_release_publish_signing_identity(request.store_path, request.key_id)?;

    let version = semver::Version::parse(request.semver)
        .with_context(|| format!("parsing release semver '{}'", request.semver))?;
    let container_release = load_container_release_attachment(
        &version,
        request.container_release,
        request.container_signature_input,
    )?;
    let container_graph = prepare_release_container_graph(&container_release, request)?;

    if let Some(store_path) = request.store_path {
        let store = StoreQueries::new();
        let info = store.introspect(store_path)?;
        validate_store_path_release_policy(&store, &info)?;
    }

    let registry_name = resolve_registry_name(config, request.registry)?;
    let dir = config.scope.registries_path().join(&registry_name);
    if !dir.exists() {
        bail!("registry directory does not exist: {}", dir.display());
    }
    let signing_key =
        resolve_producer_signing_key(config, &dir, &registry_name, request.key, request.key_id)?;
    let (_tuf_key_owners, tuf_signing_keys) = resolve_tuf_metadata_signing_keys(
        config,
        &dir,
        &registry_name,
        &signing_key,
        request.rotate_from,
    )?;

    let options = build_release_tree_options(
        config,
        &dir,
        &registry_name,
        request,
        ResolvedReleaseInputs {
            version,
            signing_key: &signing_key,
            tuf_signing_keys,
            container_release,
        },
    )?;

    if let Some(id) = request.stage {
        stage_registry_release(
            stage::StageReleaseRequest {
                dir: &dir,
                registry: &registry_name,
                id,
                expected_revision: expected_stage_revision,
                options: &options,
                container_layout: request.container_layout,
                container_graph: container_graph.as_ref(),
            },
            printer,
        )
        .await?;
    } else {
        release_registry_tree(&dir, &registry_name, &options, printer).await?;
    }
    Ok(())
}

fn validate_stage_flags(request: &ReleaseRequest<'_>) -> Result<()> {
    if request.stage.is_some() && request.from_stage.is_some() {
        bail!("--stage and --from-stage cannot be combined");
    }
    if (request.stage.is_some() || request.from_stage.is_some())
        && (request.channel.is_some()
            || request.init_channel
            || request.count.is_some()
            || request.partitions.is_some())
    {
        bail!(
            "staged releases preserve channel assignments; publish the candidate, then use apr channel init or apr channel advance"
        );
    }
    if request.stage_revision.is_some() && request.stage.is_none() && request.from_stage.is_none() {
        bail!("--stage-revision requires --stage or --from-stage");
    }
    Ok(())
}

async fn try_handle_existing_stage(
    config: &ApmConfig,
    request: &ReleaseRequest<'_>,
    printer: &Printer,
) -> Result<ExistingStageOutcome> {
    let Some(id) = request
        .from_stage
        .or(request.stage.filter(|_| request.resume))
    else {
        return Ok(ExistingStageOutcome::Continue {
            expected_stage_revision: request.stage_revision,
        });
    };

    let registry_name = resolve_registry_name(config, request.registry)?;
    let dir = config.scope.registries_path().join(&registry_name);
    let stages = if request.dry_run {
        crate::registry::staging::LocalStageStore::open_read_only(&dir)?
    } else {
        crate::registry::staging::LocalStageStore::open(&dir)?
    };
    let revision = request
        .stage_revision
        .context("an exact --stage-revision is required")?;
    let candidate = stages.find(id)?;
    if candidate
        .as_ref()
        .is_none_or(|candidate| candidate.revision.revision != revision)
    {
        if request.from_stage.is_some() {
            bail!("the exact requested stage revision is not available for publication");
        }
        let workspace = stages.workspace(id, revision)?;
        if !preparation_checkpoint_path(&workspace)?.is_file() {
            bail!("the requested stage revision has no preparation checkpoint");
        }
        let expected_stage_revision = revision.checked_sub(1).filter(|value| *value > 0);
        return Ok(ExistingStageOutcome::Continue {
            expected_stage_revision,
        });
    }

    let candidate = candidate.context("stage disappeared while selecting its revision")?;
    if candidate.revision.release_id != request.semver {
        bail!("requested release version differs from the staged candidate");
    }
    let destinations = resolve_upload_urls(config, &registry_name, request.upload_urls);
    let auth = request
        .auth
        .auth_options_with_config(registry_upload_auth_config(config, &registry_name));
    if request.dry_run {
        printer.json(&serde_json::to_value(candidate)?);
        return Ok(ExistingStageOutcome::Handled);
    }
    let record = if request.from_stage.is_some() {
        if request.store_path.is_some()
            || request.container_release.is_some()
            || request.channel.is_some()
        {
            bail!("candidate publication uses its exact prepared catalog and channel pointers");
        }
        stages.publish(id, revision, &destinations, &auth).await?
    } else {
        stages.upload(id, revision, &destinations, &auth).await?
    };
    print_stage_record(&record, printer)?;
    Ok(ExistingStageOutcome::Handled)
}

fn prepare_release_container_graph(
    container_release: &Option<ContainerReleaseAttachment>,
    request: &ReleaseRequest<'_>,
) -> Result<Option<aos_registry_format::staging::StageContainerGraph>> {
    match (container_release, request.container_layout) {
        (Some(attachment), Some(layout)) => Ok(Some(
            crate::registry::container_stage::prepare_container_stage(
                layout,
                request
                    .container_repository
                    .unwrap_or(&attachment.release.identity.image),
                &attachment.release,
            )?,
        )),
        (None, Some(_)) => bail!("--container-layout requires a validated container release"),
        (Some(_), None) if request.stage.is_some() => {
            bail!("container staging requires --container-layout")
        }
        _ => Ok(None),
    }
}

struct ResolvedReleaseInputs<'a> {
    version: semver::Version,
    signing_key: &'a ResolvedSigningKey,
    tuf_signing_keys: Vec<tuf::MetadataSigningKey>,
    container_release: Option<ContainerReleaseAttachment>,
}

fn build_release_tree_options(
    config: &ApmConfig,
    dir: &Path,
    registry_name: &str,
    request: &ReleaseRequest<'_>,
    resolved: ResolvedReleaseInputs<'_>,
) -> Result<ReleaseTreeOptions> {
    let ResolvedReleaseInputs {
        version,
        signing_key,
        tuf_signing_keys,
        container_release,
    } = resolved;
    let upload_auth = request
        .auth
        .auth_options_with_config(registry_upload_auth_config(config, registry_name));
    let resolved_upload_urls = resolve_upload_urls(config, registry_name, request.upload_urls);
    let has_store_roots = request.store_path.is_some() || nixcache::registry_has_store_roots(dir)?;
    let cache_url_explicit = request.cache_url.is_some();
    // The preceding published catalog is composed in the isolated workspace.
    // Resolve implicit cache policy there, where inherited roots are visible.
    let effective_cache_url =
        resolve_effective_release_cache_url(request.cache_url, &resolved_upload_urls, false)?;
    let store_publish = request.store_path.map(|store_path| ReleaseStorePublish {
        config: config.clone(),
        store_path: store_path.to_string(),
        name: request.name.map(ToString::to_string),
        version: request.version_override.map(ToString::to_string),
        platform: request.platform.map(ToString::to_string),
        description: request.description.map(ToString::to_string),
        homepage: request.homepage.map(ToString::to_string),
        license: request.license.map(ToString::to_string),
        maintainer: request.maintainer.map(ToString::to_string),
        sysroot: request.sysroot,
        previous: request.previous.map(ToString::to_string),
        source_drv: request.source_drv.map(ToString::to_string),
        image_payload_paths: request.image_payload_paths.to_vec(),
        image_disk_paths: request.image_disk_paths.to_vec(),
        image_info_paths: request.image_info_paths.to_vec(),
        image_formats: request.image_formats.to_vec(),
        image_contract_schemas: request.image_contract_schemas.to_vec(),
        bless: request.bless,
        message: request.message.map(ToString::to_string),
        registry: registry_name.to_string(),
        signing_key_id: request.key_id.map(ToString::to_string),
    });

    Ok(ReleaseTreeOptions {
        version,
        signing_key: signing_key.path().to_string(),
        tuf_signing_keys,
        channel: request.channel.map(ToString::to_string),
        init_channel: request.init_channel,
        count: request.count,
        partitions: request.partitions.map(ToString::to_string),
        cache_dir: config.registry_cache_path(registry_name),
        cache_key: request.cache_key.map(Path::to_path_buf),
        cache_url: effective_cache_url,
        cache_url_explicit,
        cache_priority: request.cache_priority.unwrap_or(40),
        cache_priority_explicit: request.cache_priority.is_some(),
        has_store_roots,
        no_skip: request.no_skip,
        upload_urls: resolved_upload_urls,
        upload_auth,
        dry_run: request.dry_run,
        resume: request.resume,
        jobs: request.jobs,
        store_publish,
        container_release,
        cache_max_age_days: registry_cache_max_age_days(config, registry_name),
    })
}

mod helpers;
mod prepare;
mod stage;
#[cfg(test)]
mod tests;

use helpers::*;
pub use prepare::release_registry_tree;
use prepare::*;
pub use stage::load_container_release_attachment;
use stage::*;
