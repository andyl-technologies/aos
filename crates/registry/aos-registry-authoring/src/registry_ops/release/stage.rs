//! Registry release staging, preparation checkpoints, and container release attachments.

use super::*;

const MAX_PREPARATION_CHECKPOINT_BYTES: usize = 1024 * 1024;

pub(super) fn print_stage_record(
    record: &crate::registry::staging::StageRecord,
    printer: &Printer,
) -> Result<()> {
    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::to_value(record)?);
    } else {
        printer.success(&format!(
            "Stage {} revision {} {:?}: {} at {}.",
            record.revision.id,
            record.revision.revision,
            record.state,
            record.revision.release_id,
            record.revision.commit
        ));
    }
    Ok(())
}

pub(super) struct StageReleaseRequest<'a> {
    pub dir: &'a Path,
    pub registry: &'a str,
    pub id: &'a str,
    pub expected_revision: Option<u64>,
    pub options: &'a ReleaseTreeOptions,
    pub container_layout: Option<&'a Path>,
    pub container_graph: Option<&'a aos_registry_format::staging::StageContainerGraph>,
}

struct PreparedStageWorkspace {
    stages: crate::registry::staging::LocalStageStore,
    _source_lock: ReleaseLock,
    source_branch: String,
    workspace: PathBuf,
    prepared: ReleaseTreeOptions,
}

fn prepare_stage_workspace(
    dir: &Path,
    registry: &str,
    id: &str,
    expected_revision: Option<u64>,
    options: &ReleaseTreeOptions,
    container_graph: Option<&aos_registry_format::staging::StageContainerGraph>,
) -> Result<PreparedStageWorkspace> {
    let stages = crate::registry::staging::LocalStageStore::open(dir)?;
    let _source_lock = ReleaseLock::acquire(dir)?;
    let source_branch = git2::Repository::open(dir)?
        .head()?
        .shorthand()
        .context("stage authoring HEAD is not a named branch")?
        .to_string();
    stages.require_authoring_branch(&source_branch)?;
    ensure_release_worktree_clean(dir)?;
    let revision = expected_revision
        .map_or(Some(1), |value| value.checked_add(1))
        .context("stage revision overflow")?;
    if let Some(current) = stages.find(id)? {
        if Some(current.revision.revision) != expected_revision {
            bail!(
                "stage revision changed; supply --stage-revision with the exact current revision"
            );
        }
    } else if expected_revision.is_some() {
        bail!("stage does not exist; omit --stage-revision for its first revision");
    }
    let workspace = stages.workspace(id, revision)?;
    let parent = workspace
        .parent()
        .context("candidate workspace lacks a parent")?;
    fs::create_dir_all(parent)?;
    let mut prepared = options.clone();
    prepared.cache_dir = stages.cache_path(id, revision)?;
    let checkpoint =
        PreparationCheckpoint::new(dir, registry, &source_branch, options, container_graph)?;
    let signed_candidate = restore_preparation_checkpoint(&workspace, &checkpoint, options)?;
    if !signed_candidate {
        git2::build::RepoBuilder::new()
            .clone_local(git2::build::CloneLocal::NoLinks)
            .clone(dir.to_str().context("non-UTF-8 registry path")?, &workspace)?;
        let mut private_config = git2::Repository::open(&workspace)?.config()?;
        private_config.set_str("user.name", &checkpoint.author_name)?;
        private_config.set_str("user.email", &checkpoint.author_email)?;
        if current_git_head(&workspace)? != checkpoint.source_commit {
            bail!("source branch moved while creating the candidate workspace");
        }
        for relative in ["aos-image-staging", "channels"] {
            let source = objectstore::repo_git_dir(dir)?.join(relative);
            if source.is_dir() {
                copy_stage_directory(
                    &source,
                    &objectstore::repo_git_dir(&workspace)?.join(relative),
                )?;
            }
        }
    }
    prepared.resume = signed_candidate;
    if signed_candidate {
        // The signed tree already contains the reviewed catalog and cache
        // pointer. Retrying artifact generation must never reauthor it.
        prepared.store_publish = None;
    }
    Ok(PreparedStageWorkspace {
        stages,
        _source_lock,
        source_branch,
        workspace,
        prepared,
    })
}

pub(super) async fn stage_registry_release(
    request: StageReleaseRequest<'_>,
    printer: &Printer,
) -> Result<()> {
    let StageReleaseRequest {
        dir,
        registry,
        id,
        expected_revision,
        options,
        container_layout,
        container_graph,
    } = request;
    if options.dry_run {
        print_release_plan(dir, registry, options, printer);
        return Ok(());
    }
    let dir_owned = dir.to_path_buf();
    let registry_owned = registry.to_string();
    let id_owned = id.to_string();
    let options_owned = options.clone();
    let container_graph_owned = container_graph.cloned();
    let PreparedStageWorkspace {
        stages,
        _source_lock,
        source_branch,
        workspace,
        prepared,
    } = tokio::task::spawn_blocking(move || {
        prepare_stage_workspace(
            &dir_owned,
            &registry_owned,
            &id_owned,
            expected_revision,
            &options_owned,
            container_graph_owned.as_ref(),
        )
    })
    .await
    .context("joining stage workspace preparation task")??;

    let preparation_printer = Printer::new(0, printer.mode() == OutputMode::Quiet, false);
    prepare_release_registry_tree(&workspace, registry, &prepared, false, &preparation_printer)
        .await?;
    let graph_objects = container_graph
        .map(crate::registry::container_stage::graph_objects)
        .unwrap_or_default();
    if let (Some(layout), Some(graph)) = (container_layout, container_graph) {
        let layout_owned = layout.to_path_buf();
        let graph_owned = graph.clone();
        let objects_path = stages.objects_path();
        tokio::task::spawn_blocking(move || {
            crate::registry::container_stage::capture_layout_objects(
                &layout_owned,
                &graph_owned,
                &objects_path,
            )
        })
        .await
        .context("joining container layout capture task")??;
    }
    let mut canonical_registry = registry.to_string();
    for destination in &options.upload_urls {
        if let Some(target) = crate::registry::staging::hub::target(destination, registry).await? {
            if canonical_registry != registry && canonical_registry != target.registry {
                bail!("stage destinations resolve to different canonical registries");
            }
            canonical_registry = target.registry;
        }
    }
    let release_id = options.version.to_string();
    let captured = stages
        .capture(&crate::registry::staging::StageCaptureRequest {
            id,
            registry: &canonical_registry,
            release_id: &release_id,
            source_branch: &source_branch,
            workspace: &workspace,
            expected_revision,
            cache_dir: Some(&prepared.cache_dir),
            destinations: &options.upload_urls,
            auth: &options.upload_auth,
            container_graph,
            graph_objects: &graph_objects,
        })
        .await?;
    let record = stages
        .upload(
            id,
            captured.revision.revision,
            &options.upload_urls,
            &options.upload_auth,
        )
        .await?;
    print_stage_record(&record, printer)
}

pub(super) fn copy_stage_directory(source: &Path, target: &Path) -> Result<()> {
    fs::create_dir_all(target)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        let destination = target.join(entry.file_name());
        if metadata.is_dir() {
            copy_stage_directory(&path, &destination)?;
        } else if metadata.is_file() {
            fs::copy(path, destination)?;
        } else {
            bail!("candidate staging contains a symlink or special file");
        }
    }
    Ok(())
}

/// Binds an interrupted private preparation to its exact authoring inputs.
#[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct PreparationCheckpoint {
    registry: String,
    source_branch: String,
    source_commit: String,
    release_id: String,
    input_digest: String,
    author_name: String,
    author_email: String,
}

impl PreparationCheckpoint {
    fn new(
        directory: &Path,
        registry: &str,
        source_branch: &str,
        options: &ReleaseTreeOptions,
        container: Option<&aos_registry_format::staging::StageContainerGraph>,
    ) -> Result<Self> {
        // Credentials and transfer concurrency are effects, so changes to
        // those inputs do not change the prepared release's identity.
        let inputs = serde_json::json!({
            "signing_key": options.signing_key,
            "metadata_keys": format!("{:?}", options.tuf_signing_keys),
            "store_publish": options.store_publish.as_ref().map(|publish| serde_json::json!({
                "store_path": publish.store_path,
                "name": publish.name,
                "version": publish.version,
                "platform": publish.platform,
                "description": publish.description,
                "homepage": publish.homepage,
                "license": publish.license,
                "maintainer": publish.maintainer,
                "sysroot": publish.sysroot,
                "previous": publish.previous,
                "source_drv": publish.source_drv,
                "image_payload_paths": publish.image_payload_paths,
                "image_disk_paths": publish.image_disk_paths,
                "image_info_paths": publish.image_info_paths,
                "image_formats": publish.image_formats,
                "image_contract_schemas": publish.image_contract_schemas,
                "bless": publish.bless,
                "message": publish.message,
                "registry": publish.registry,
                "signing_key_id": publish.signing_key_id,
            })),
            "container": container,
            "container_release": options.container_release.as_ref().map(|value| &value.canonical_bytes),
            "cache_key": options.cache_key,
            "cache_url": options.cache_url,
            "cache_priority": options.cache_priority,
            "cache_url_explicit": options.cache_url_explicit,
            "cache_priority_explicit": options.cache_priority_explicit,
            "destinations": options.upload_urls,
        });
        let input_digest = format!(
            "sha256:{}",
            hex::encode(Sha256::digest(serde_json::to_vec(&inputs)?))
        );
        let repository = git2::Repository::open(directory)?;
        // Resolve the identity like every other registry commit, so hermetic
        // environments may supply it through GIT_AUTHOR_*/GIT_COMMITTER_*.
        let author = git2_identity(&repository)?;
        Ok(Self {
            registry: registry.to_string(),
            source_branch: source_branch.to_string(),
            source_commit: current_git_head(directory)?,
            release_id: options.version.to_string(),
            input_digest,
            author_name: author
                .name()
                .context("registry author lacks a name")?
                .to_string(),
            author_email: author
                .email()
                .context("registry author lacks an email")?
                .to_string(),
        })
    }
}

pub(super) fn preparation_checkpoint_path(workspace: &Path) -> Result<PathBuf> {
    let parent = workspace
        .parent()
        .context("candidate workspace lacks a parent")?;
    let name = workspace
        .file_name()
        .context("candidate workspace lacks a revision")?;
    Ok(parent.join(format!("{}.preparation.json", name.to_string_lossy())))
}

/// Recovers only checkpoint-owned private bytes, retaining signed identities.
pub(super) fn restore_preparation_checkpoint(
    workspace: &Path,
    checkpoint: &PreparationCheckpoint,
    options: &ReleaseTreeOptions,
) -> Result<bool> {
    let path = preparation_checkpoint_path(workspace)?;
    match aos_fs::read_regular_optional(
        &path,
        aos_fs::RegularReadOptions::nofollow(MAX_PREPARATION_CHECKPOINT_BYTES),
    ) {
        Ok(Some(bytes)) => {
            let saved: PreparationCheckpoint = serde_json::from_slice(&bytes)?;
            if saved != *checkpoint {
                bail!(
                    "interrupted preparation has different authoring inputs; restore its exact source commit and release options before resuming"
                );
            }
        }
        Ok(None) => {
            if workspace.exists() {
                bail!(
                    "candidate workspace exists without a preparation checkpoint; inspect it before reuse"
                );
            }
            crate::registry::publication_surface::write_new_durable(
                &path,
                &serde_json::to_vec(checkpoint)?,
            )?;
        }
        Err(aos_fs::FsError::ExceedsLimit { .. }) => {
            bail!("stage preparation checkpoint exceeds its size limit");
        }
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", path.display()));
        }
    }

    if !workspace.exists() {
        return Ok(false);
    }
    if let Ok(repository) = git2::Repository::open(workspace) {
        if crate::registry::release::RegistryReleaseLifecycle::restore_signed_candidate(
            workspace,
            &checkpoint.registry,
            &checkpoint.release_id,
            &checkpoint.source_commit,
        )? {
            return Ok(true);
        }
        let reference = format!("refs/tags/{}", options.version);
        if repository.find_reference(&reference).is_ok() {
            bail!("interrupted signed candidate lacks its original provider receipt");
        }
    }

    // No signed identity exists yet. Recreate only this private workspace from
    // the checkpoint's unchanged source; partial authoring is never published.
    fs::remove_dir_all(workspace)?;
    Ok(false)
}

/// Loads and binds an optional externally signed container-release attachment.
///
/// Both paths must be supplied together. The canonical sidecar must match its
/// Nix-produced signature input, the requested release version, and the
/// initial `aos` package/image publication policy.
///
/// # Errors
///
/// Returns an error when only one path is supplied, either input is malformed
/// or noncanonical, their signed identities differ, or the release, package,
/// image, or Nix definition identity violates policy.
pub fn load_container_release_attachment(
    version: &semver::Version,
    release_path: Option<&Path>,
    signature_input_path: Option<&Path>,
) -> Result<Option<ContainerReleaseAttachment>> {
    let (release_path, signature_input_path) = match (release_path, signature_input_path) {
        (None, None) => return Ok(None),
        (Some(_), None) => {
            bail!("--container-release requires the paired --container-signature-input")
        }
        (None, Some(_)) => {
            bail!("--container-signature-input requires the paired --container-release")
        }
        (Some(release_path), Some(signature_input_path)) => (release_path, signature_input_path),
    };

    let canonical_bytes = read_bounded_container_json(release_path, "container release sidecar")?;
    let release = ContainerRelease::from_canonical_json(&canonical_bytes)
        .context("validating --container-release")?;
    let signature_input_bytes =
        read_bounded_container_json(signature_input_path, "container signature input")?;
    let signature_input = ContainerSignatureInput::from_canonical_json(&signature_input_bytes)
        .context("validating --container-signature-input")?;
    signature_input
        .validate_final_release(&release)
        .context("binding container release to its Nix signature input")?;

    let release_version = version.to_string();
    if release.identity.release != release_version {
        bail!(
            "container release identity '{}' does not match apr release semver '{}'",
            release.identity.release,
            release_version,
        );
    }
    if release.identity.package != "aos" || release.identity.image != "aos" {
        bail!("the initial container release policy requires package 'aos' and image 'aos'");
    }
    if !definition_attribute_matches_image(&release.nix.definition.attribute, "aos") {
        bail!(
            "the initial container release policy requires the system-owned 'aos' Nix definition attribute"
        );
    }

    Ok(Some(ContainerReleaseAttachment {
        release,
        canonical_bytes,
    }))
}

pub(super) fn read_bounded_container_json(path: &Path, label: &str) -> Result<Vec<u8>> {
    aos_fs::read_regular(path, aos_fs::RegularReadOptions::nofollow(MAX_JSON_BYTES)).map_err(
        |error| match error {
            aos_fs::FsError::ExceedsLimit { max_bytes } => anyhow::anyhow!(
                "{label} exceeds the {max_bytes} byte limit: {}",
                path.display()
            ),
            aos_fs::FsError::NotRegularFile => anyhow::anyhow!(
                "{label} is not a non-symlink regular file: {}",
                path.display()
            ),
            aos_fs::FsError::Io { source, .. }
                if rustix::io::Errno::from_io_error(&source) == Some(rustix::io::Errno::LOOP) =>
            {
                anyhow::anyhow!(
                    "{label} is not a non-symlink regular file: {}",
                    path.display()
                )
            }
            other => {
                anyhow::Error::new(other).context(format!("reading {label} {}", path.display()))
            }
        },
    )
}

/// Publish a release's `--store-path` into the registry tree.
///
/// The published package version is **not** the release tag. Like a plain
/// `apr publish`, it defaults to the store-path basename and can be overridden
/// explicitly, so a registry release tag and the package versions it snapshots
/// remain independent.
pub(super) async fn publish_release_store_path(
    publish_opts: &ReleaseStorePublish,
    dir: &Path,
    printer: &Printer,
) -> Result<()> {
    let (key, key_id) = publish_opts.publish_signing_args();
    let store = StoreQueries::new();
    let target = RegistryPublishTarget {
        config: &publish_opts.config,
        dir,
        name: &publish_opts.registry,
        store: &store,
        printer,
    };
    let request = PublishRequest {
        store_path: &publish_opts.store_path,
        name_override: publish_opts.name.as_deref(),
        version_override: publish_opts.version.as_deref(),
        platform_override: publish_opts.platform.as_deref(),
        description: publish_opts.description.as_deref(),
        homepage: publish_opts.homepage.as_deref(),
        license: publish_opts.license.as_deref(),
        maintainer: publish_opts.maintainer.as_deref(),
        sysroot: publish_opts.sysroot,
        previous: publish_opts.previous.as_deref(),
        source_drv: publish_opts.source_drv.as_deref(),
        image_payload_paths: &publish_opts.image_payload_paths,
        image_disk_paths: &publish_opts.image_disk_paths,
        image_info_paths: &publish_opts.image_info_paths,
        image_formats: &publish_opts.image_formats,
        image_contract_schemas: &publish_opts.image_contract_schemas,
        bless: publish_opts.bless,
        no_ca: false,
        no_commit: true,
        message: publish_opts.message.as_deref(),
        key,
        key_id,
        registry: None,
    };
    publish_to_registry_directory(&target, &request, None).await
}
