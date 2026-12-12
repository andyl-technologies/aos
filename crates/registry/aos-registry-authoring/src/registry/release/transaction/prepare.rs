//! Intent and transaction validation and isolated release-clone preparation.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_registry_format::consumer::validate_package_name;
use aos_registry_format::release::RegistryReleaseEntry;
use aos_release_format::platform::Platform;
use git2::Repository;

use crate::registry::{support, tuf};

use super::super::RegistryReleaseLifecycle;
use super::super::verify_surface::{
    RegistrySurfaceDigests, is_identifier_byte, is_output_name_byte, registry_surface_digests,
    require_git_oid, require_head, require_sha256, require_worktree_changes, set_container_release,
    validate_container_graph, validate_materialized_entries, validate_registry_identity,
    validate_source, verify_catalog_metadata,
};
use super::lock::AuthoringLock;
use super::{
    INTENT_SCHEMA, PREPARED_SCHEMA, PreparedRegistryRelease, RegistryEntryAuthor,
    RegistryReleaseIntent, RegistryReleaseTransaction, TRANSACTION_SCHEMA, is_native_companion,
};

struct PrepareRegistryRequest<'a> {
    intent: &'a RegistryReleaseIntent,
    source_registry: &'a Path,
    output: &'a Path,
    container_release: Option<&'a [u8]>,
    expected: Option<&'a RegistrySurfaceDigests>,
    expected_predecessor: Option<&'a Option<String>>,
}

impl RegistryReleaseIntent {
    /// Authors the intent and returns the exact transaction to review.
    ///
    /// The output tree is retained at `output` with its branch still at the
    /// frozen base commit. The returned transaction contains the surface
    /// digests calculated from those exact authored bytes.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid intent, dirty or mismatched source
    /// clone, existing release tag, pre-existing output, author failure, ref
    /// movement, invalid catalog or store data, or an incomplete entry.
    pub async fn prepare(
        &self,
        source_registry: &Path,
        output: &Path,
        author: &mut dyn RegistryEntryAuthor,
    ) -> Result<(RegistryReleaseTransaction, PreparedRegistryRelease)> {
        self.prepare_with_container_release(source_registry, output, author, None)
            .await
    }

    /// Authors the intent with an exact externally validated container sidecar.
    ///
    /// # Errors
    ///
    /// Returns the errors from [`Self::prepare`], or an error when the
    /// container surface cannot be installed as a regular file.
    pub async fn prepare_with_container_release(
        &self,
        source_registry: &Path,
        output: &Path,
        author: &mut dyn RegistryEntryAuthor,
        container_release: Option<&[u8]>,
    ) -> Result<(RegistryReleaseTransaction, PreparedRegistryRelease)> {
        self.validate()?;
        let prepared = prepare_registry(
            PrepareRegistryRequest {
                intent: self,
                source_registry,
                output,
                container_release,
                expected: None,
                expected_predecessor: None,
            },
            author,
            None,
        )
        .await?;
        let transaction = self.to_transaction(&prepared)?;

        Ok((transaction, prepared))
    }

    /// Authors a candidate and signs catalog TUF metadata before review freezes it.
    ///
    /// # Errors
    ///
    /// Returns preparation errors or an error from the metadata signing authority.
    pub async fn prepare_with_metadata_signer(
        &self,
        source_registry: &Path,
        output: &Path,
        author: &mut dyn RegistryEntryAuthor,
        container_release: Option<&[u8]>,
        signer: &mut dyn tuf::RegistryMetadataSigner,
    ) -> Result<(RegistryReleaseTransaction, PreparedRegistryRelease)> {
        self.validate()?;
        let prepared = prepare_registry(
            PrepareRegistryRequest {
                intent: self,
                source_registry,
                output,
                container_release,
                expected: None,
                expected_predecessor: None,
            },
            author,
            Some(signer),
        )
        .await?;
        let transaction = self.to_transaction(&prepared)?;

        Ok((transaction, prepared))
    }

    /// Authors a reviewed catalog with an exact complete signed container graph.
    ///
    /// # Errors
    ///
    /// Returns preparation errors or an error for a mismatched container graph.
    pub async fn prepare_with_metadata_signer_and_container_graph(
        &self,
        source_registry: &Path,
        output: &Path,
        author: &mut dyn RegistryEntryAuthor,
        container_release: Option<&[u8]>,
        signer: &mut dyn tuf::RegistryMetadataSigner,
        graph: Option<&aos_registry_format::staging::StageContainerGraph>,
    ) -> Result<(RegistryReleaseTransaction, PreparedRegistryRelease)> {
        let (mut transaction, mut prepared) = self
            .prepare_with_metadata_signer(
                source_registry,
                output,
                author,
                container_release,
                signer,
            )
            .await?;
        if let Some(graph) = graph {
            validate_container_graph(&prepared.directory, &prepared.release, graph)?;
            transaction.container = Some(graph.clone());
            prepared.container = Some(graph.clone());
        }
        Ok((transaction, prepared))
    }

    fn to_transaction(
        &self,
        prepared: &PreparedRegistryRelease,
    ) -> Result<RegistryReleaseTransaction> {
        let transaction = RegistryReleaseTransaction {
            schema: TRANSACTION_SCHEMA.to_string(),
            registry: self.registry.clone(),
            base_commit: self.base_commit.clone(),
            release: self.release.clone(),
            plan_digest: self.plan_digest.clone(),
            entries: self.entries.clone(),
            expected: prepared.surfaces.clone(),
            support: self.support.clone(),
            container: prepared.container.clone(),
            predecessor_commit: prepared.predecessor_commit.clone(),
        };
        transaction.validate()?;
        Ok(transaction)
    }

    pub(in crate::registry::release) fn validate(&self) -> Result<()> {
        if self.schema != INTENT_SCHEMA {
            bail!("unsupported registry release intent schema");
        }
        validate_release_identity_and_entries(
            &self.registry,
            &self.base_commit,
            &self.release,
            &self.plan_digest,
            &self.entries,
        )
    }
}

impl RegistryReleaseTransaction {
    /// Prepares the complete transaction in a new isolated registry clone.
    ///
    /// The output becomes visible only after every entry, deep catalog check,
    /// store-graph check, and expected digest comparison succeeds. Its `HEAD`
    /// remains at `base_commit`; a later role-bound signing phase creates the
    /// sole release commit and tag.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid or duplicate request, dirty or
    /// mismatched source clone, existing release tag, pre-existing output,
    /// entry-author failure, ref movement, invalid catalog or store data, an
    /// incomplete entry, or a surface digest mismatch.
    pub async fn prepare(
        &self,
        source_registry: &Path,
        output: &Path,
        author: &mut dyn RegistryEntryAuthor,
    ) -> Result<PreparedRegistryRelease> {
        self.prepare_with_container_release(source_registry, output, author, None)
            .await
    }

    /// Prepares the transaction and commits an exact container sidecar surface.
    ///
    /// This is the canonical container-aware form of [`Self::prepare`]. The
    /// sidecar bytes have already been validated against their external
    /// signature input by the caller and are included in the transaction's
    /// expected catalog digest before the isolated tree becomes visible.
    ///
    /// # Errors
    ///
    /// Returns the errors from [`Self::prepare`], or an error when the
    /// container surface cannot be installed as a regular file.
    pub async fn prepare_with_container_release(
        &self,
        source_registry: &Path,
        output: &Path,
        author: &mut dyn RegistryEntryAuthor,
        container_release: Option<&[u8]>,
    ) -> Result<PreparedRegistryRelease> {
        self.validate()?;
        let intent = self.intent();
        prepare_registry(
            PrepareRegistryRequest {
                intent: &intent,
                source_registry,
                output,
                container_release,
                expected: Some(&self.expected),
                expected_predecessor: Some(&self.predecessor_commit),
            },
            author,
            None,
        )
        .await
    }

    /// Verifies and binds an already authored tree to this reviewed transaction.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid transaction, moved base ref, existing
    /// release tag, missing entry, invalid store graph, clean tree, or surface
    /// bytes whose digests differ from the reviewed transaction.
    pub fn verify_prepared(&self, directory: &Path) -> Result<PreparedRegistryRelease> {
        self.validate()?;
        require_head(directory, &self.base_commit)?;
        let repository = Repository::open(directory)
            .with_context(|| format!("opening prepared registry {}", directory.display()))?;
        if repository
            .find_reference(&format!("refs/tags/{}", self.release))
            .is_ok()
        {
            bail!("prepared registry release tag already exists");
        }
        validate_materialized_entries(directory, &self.entries)?;
        if let Some(graph) = &self.container {
            validate_container_graph(directory, &self.release, graph)?;
        }
        require_worktree_changes(directory)?;
        let surfaces = registry_surface_digests(directory)?;
        if surfaces != self.expected {
            bail!("prepared registry surfaces differ from the reviewed transaction");
        }

        Ok(PreparedRegistryRelease {
            schema: PREPARED_SCHEMA.to_string(),
            registry: self.registry.clone(),
            base_commit: self.base_commit.clone(),
            release: self.release.clone(),
            plan_digest: self.plan_digest.clone(),
            entry_count: self.entries.len(),
            surfaces,
            directory: directory.to_path_buf(),
            source_branch: repository
                .head()?
                .shorthand()
                .context("prepared registry has no branch")?
                .to_string(),
            container: self.container.clone(),
            predecessor_commit: self.predecessor_commit.clone(),
        })
    }

    pub(in crate::registry::release) fn intent(&self) -> RegistryReleaseIntent {
        RegistryReleaseIntent {
            schema: INTENT_SCHEMA.to_string(),
            registry: self.registry.clone(),
            base_commit: self.base_commit.clone(),
            release: self.release.clone(),
            plan_digest: self.plan_digest.clone(),
            entries: self.entries.clone(),
            support: self.support.clone(),
        }
    }

    pub(in crate::registry::release) fn validate(&self) -> Result<()> {
        if self.schema != TRANSACTION_SCHEMA {
            bail!("unsupported registry release transaction schema");
        }
        self.intent().validate()?;
        require_sha256(&self.expected.catalog, "catalog digest")?;
        require_sha256(&self.expected.store_graph, "store-graph digest")?;
        require_sha256(&self.expected.policy, "policy digest")?;
        if let Some(predecessor) = &self.predecessor_commit {
            require_git_oid(predecessor)?;
        }
        if let Some(graph) = &self.container {
            graph.validate(
                &crate::registry::container_stage::graph_objects(graph),
                &self.release,
            )?;
        }
        Ok(())
    }
}

async fn prepare_registry(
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
    require_worktree_changes(&isolated)?;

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
    author
        .prepare_entries(isolated, &intent.entries)
        .context("preparing release entry authoring")?;
    require_head(isolated, &intent.base_commit)
        .context("entry preparation moved the isolated registry ref")?;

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

fn validate_release_identity_and_entries(
    registry: &str,
    base_commit: &str,
    release: &str,
    plan_digest: &str,
    entries: &[RegistryReleaseEntry],
) -> Result<()> {
    validate_registry_identity(registry)?;
    require_git_oid(base_commit)?;
    semver::Version::parse(release).context("invalid registry release version")?;
    require_sha256(plan_digest, "plan digest")?;
    if entries.is_empty() {
        bail!("registry release intent has no entries");
    }

    let mut ids = BTreeSet::new();
    let mut coordinates = BTreeSet::new();
    let mut coordinate_paths = BTreeSet::new();
    let mut primary_outputs = BTreeMap::new();
    let mut previous_id: Option<&str> = None;
    for entry in entries {
        if entry.id.is_empty() || !entry.id.bytes().all(is_identifier_byte) {
            bail!("invalid registry release entry id '{}'", entry.id);
        }
        validate_package_name(&entry.name)?;
        aos_registry_format::package_version::validate_package_version(&entry.version)
            .with_context(|| format!("invalid version for entry '{}'", entry.id))?;
        if entry.platform.parse::<Platform>().is_err() {
            bail!("entry '{}' has unsupported platform", entry.id);
        }
        if !entry.store_path.starts_with("/nix/store/") {
            bail!("entry '{}' has invalid store path", entry.id);
        }
        if entry.output.is_empty()
            || entry.output.len() > 256
            || !entry.output.bytes().all(is_output_name_byte)
        {
            bail!("entry '{}' has invalid Nix output name", entry.id);
        }
        if !ids.insert(&entry.id) {
            bail!("duplicate registry release entry id '{}'", entry.id);
        }
        if previous_id.is_some_and(|previous| previous >= entry.id.as_str()) {
            bail!("registry release entries must be strictly ordered by id");
        }
        previous_id = Some(&entry.id);
        if !coordinates.insert((&entry.name, &entry.version, &entry.platform, &entry.output)) {
            bail!(
                "duplicate registry release output {}/{}/{}/{}",
                entry.name,
                entry.version,
                entry.platform,
                entry.output
            );
        }
        if !coordinate_paths.insert((
            &entry.name,
            &entry.version,
            &entry.platform,
            &entry.store_path,
        )) {
            bail!(
                "registry release coordinate {}/{}/{} repeats store path {}",
                entry.name,
                entry.version,
                entry.platform,
                entry.store_path
            );
        }
        primary_outputs
            .entry((&entry.name, &entry.version, &entry.platform))
            .and_modify(|has_primary| *has_primary |= entry.output == "out")
            .or_insert(entry.output == "out");
    }
    for ((name, version, platform), has_primary) in primary_outputs {
        if !has_primary {
            bail!("registry release coordinate {name}/{version}/{platform} has no out output");
        }
    }
    Ok(())
}
