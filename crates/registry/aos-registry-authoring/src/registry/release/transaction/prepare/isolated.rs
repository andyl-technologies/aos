//! Isolated release clone setup, grouped entry authoring, and atomic directory publication.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_registry_format::release::RegistryReleaseEntry;
use git2::Repository;

use crate::registry::{support, tuf};

use super::super::super::RegistryReleaseLifecycle;
use super::super::super::verify_surface::{
    RegistrySurfaceDigests, registry_surface_digests, require_head, require_worktree_changes,
    set_container_release, validate_materialized_entries, validate_source, verify_catalog_metadata,
};
use super::super::lock::AuthoringLock;
use super::super::{
    PREPARED_SCHEMA, PreparedRegistryRelease, RegistryEntryAuthor, RegistryReleaseIntent,
    is_native_companion,
};
use super::reuse::ReuseIndex;

pub(super) struct PrepareRegistryRequest<'a> {
    pub intent: &'a RegistryReleaseIntent,
    pub source_registry: &'a Path,
    pub output: &'a Path,
    pub container_release: Option<&'a [u8]>,
    pub expected: Option<&'a RegistrySurfaceDigests>,
    pub expected_predecessor: Option<&'a Option<String>>,
}

pub(super) async fn prepare_registry(
    request: PrepareRegistryRequest<'_>,
    author: &mut dyn RegistryEntryAuthor,
    metadata_signer: Option<&mut dyn tuf::RegistryMetadataSigner>,
) -> Result<PreparedRegistryRelease> {
    let PrepareRegistryRequest {
        intent,
        source_registry,
        output,
        container_release,
        expected,
        expected_predecessor,
    } = request;

    if tokio::fs::try_exists(output).await? {
        bail!(
            "isolated registry output already exists: {}",
            output.display()
        );
    }
    let output_parent = output
        .parent()
        .context("isolated registry output has no parent")?;
    tokio::fs::create_dir_all(output_parent)
        .await
        .with_context(|| format!("creating {}", output_parent.display()))?;

    let _lock = AuthoringLock::acquire(source_registry)?;
    validate_source(source_registry, &intent.base_commit, &intent.release)?;

    let (_temporary, isolated, source_branch, predecessor_commit) = clone_isolated_base(
        source_registry,
        output,
        output_parent,
        intent,
        expected_predecessor,
    )?;

    author_grouped_entries(&isolated, intent, author).await?;

    set_container_release(&isolated, container_release)?;
    require_head(&isolated, &intent.base_commit)
        .context("container sidecar selection moved the isolated registry ref")?;
    // Support is section-owned: the release writes its own train's table and,
    // only from the newest train, the default without rewriting another line.
    if let Some(support) = &intent.support {
        support::apply_support_section(&isolated, support)
            .context("applying the release's support policy tables")?;
        require_head(&isolated, &intent.base_commit)
            .context("support policy write moved the isolated registry ref")?;
    }

    validate_materialized_entries(&isolated, &intent.entries)?;
    require_head(&isolated, &intent.base_commit)?;

    if let Some(signer) = metadata_signer {
        let catalog_registry = crate::registry_ops::local_registry_name(&isolated)?;
        tuf::write_release_metadata_worktree_with_signer(
            &isolated,
            &catalog_registry,
            &semver::Version::parse(&intent.release)?,
            signer,
        )
        .await?;
    }
    require_worktree_changes(&isolated)?;
    verify_catalog_metadata(&isolated)?;

    let surfaces = registry_surface_digests(&isolated)?;
    if expected.is_some_and(|expected| expected != &surfaces) {
        bail!(
            "prepared registry surface digests do not match the release transaction: expected {:?}, found {:?}",
            expected,
            surfaces
        );
    }

    publish_isolated_directory(&isolated, output, output_parent).await?;

    Ok(PreparedRegistryRelease {
        schema: PREPARED_SCHEMA.to_string(),
        registry: intent.registry.clone(),
        base_commit: intent.base_commit.clone(),
        release: intent.release.clone(),
        plan_digest: intent.plan_digest.clone(),
        entry_count: intent.entries.len(),
        surfaces,
        directory: output.to_path_buf(),
        source_branch,
        container: None,
        predecessor_commit,
    })
}

fn clone_isolated_base(
    source_registry: &Path,
    output: &Path,
    output_parent: &Path,
    intent: &RegistryReleaseIntent,
    expected_predecessor: Option<&Option<String>>,
) -> Result<(tempfile::TempDir, PathBuf, String, Option<String>)> {
    let temporary = tempfile::Builder::new()
        .prefix(".aos-registry-release-")
        .tempdir_in(output_parent)
        .with_context(|| format!("creating isolated clone beside {}", output.display()))?;
    let isolated = temporary.path().join("registry");
    let source = source_registry
        .to_str()
        .context("source registry path is not valid UTF-8")?;
    // Publication capture requires independent files, including Git packs.
    git2::build::RepoBuilder::new()
        .clone_local(git2::build::CloneLocal::NoLinks)
        .clone(source, &isolated)
        .with_context(|| {
            format!(
                "cloning exact registry base from {}",
                source_registry.display()
            )
        })?;
    require_head(&isolated, &intent.base_commit)?;

    let source_branch = format!("maintainer/release-{}", intent.release);
    let isolated_repository = Repository::open(&isolated)?;
    let base = isolated_repository.head()?.peel_to_commit()?;
    isolated_repository.branch(&source_branch, &base, false)?;
    isolated_repository.set_head(&format!("refs/heads/{source_branch}"))?;
    drop(base);
    drop(isolated_repository);

    let predecessor_commit = RegistryReleaseLifecycle::prepare_lineage(
        &isolated,
        &semver::Version::parse(&intent.release)?,
    )?;
    if expected_predecessor.is_some_and(|expected| expected != &predecessor_commit) {
        bail!("published predecessor differs from the reviewed transaction");
    }

    Ok((temporary, isolated, source_branch, predecessor_commit))
}

async fn author_grouped_entries(
    isolated: &Path,
    intent: &RegistryReleaseIntent,
    author: &mut dyn RegistryEntryAuthor,
) -> Result<()> {
    let mut entry_groups = BTreeMap::<(String, String, String), Vec<RegistryReleaseEntry>>::new();
    for entry in &intent.entries {
        entry_groups
            .entry((
                entry.name.clone(),
                entry.version.clone(),
                entry.platform.clone(),
            ))
            .or_default()
            .push(entry.clone());
    }

    let mut reuse = ReuseIndex::load(isolated);
    let mut pending_groups = Vec::new();
    let mut pending_entries = Vec::new();
    for ((name, version, platform), mut entries) in entry_groups {
        entries.sort_by(|left, right| {
            let order = |output: &str| {
                if output == "out" {
                    0
                } else if is_native_companion(output) {
                    2
                } else {
                    1
                }
            };
            (order(&left.output), left.output.as_str())
                .cmp(&(order(&right.output), right.output.as_str()))
        });
        if reuse.group_is_reusable(
            &name,
            &version,
            &platform,
            &entries,
            author.package_publication(&name),
        ) {
            continue;
        }
        pending_entries.extend(entries.iter().cloned());
        pending_groups.push((name, version, platform, entries));
    }

    if pending_entries.is_empty() {
        return Ok(());
    }

    author
        .prepare_entries(isolated, &pending_entries)
        .context("preparing release entry authoring")?;
    require_head(isolated, &intent.base_commit)
        .context("entry preparation moved the isolated registry ref")?;

    for (name, version, platform, entries) in pending_groups {
        for entry in entries {
            author
                .author_entry(isolated, &entry)
                .await
                .with_context(|| format!("authoring release entry '{}'", entry.id))?;
            require_head(isolated, &intent.base_commit).with_context(|| {
                format!(
                    "entry author moved the isolated registry ref for {name}/{version}/{platform}"
                )
            })?;
        }
    }
    Ok(())
}

async fn publish_isolated_directory(
    isolated: &Path,
    output: &Path,
    output_parent: &Path,
) -> Result<()> {
    let isolated_publish = isolated.to_path_buf();
    let output_publish = output.to_path_buf();
    let output_parent_sync = output_parent.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<()> {
        rustix::fs::renameat_with(
            rustix::fs::CWD,
            &isolated_publish,
            rustix::fs::CWD,
            &output_publish,
            rustix::fs::RenameFlags::NOREPLACE,
        )
        .with_context(|| {
            format!(
                "publishing prepared isolated registry {} to {} without replacement",
                isolated_publish.display(),
                output_publish.display()
            )
        })?;
        std::fs::File::open(&output_parent_sync)?
            .sync_all()
            .with_context(|| {
                format!(
                    "syncing prepared registry parent {}",
                    output_parent_sync.display()
                )
            })?;
        Ok(())
    })
    .await
    .context("isolated registry publish worker panicked")?
}
