//! Isolated release transactions, canonical entry authoring, and preparation state.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_release_format::platform::Platform;
use async_trait::async_trait;
use git2::Repository;
use serde::{Deserialize, Serialize};

use crate::provenance::ProvenanceSigner;
use crate::registry::{parse, support, tuf};
use aos_registry_client::config::ApmConfig;
use aos_registry_format::consumer::{validate_package_name, validate_registry_name};

use super::recovery;
use super::sign::{
    RegistryCommitIdentity, RegistryGitObjectKind, RegistryObjectSigner, build_tag_payload,
    request_signature,
};
use super::verify_surface::{
    RegistryStaticSurfaceFile, RegistrySurfaceDigests, collect_static_surface,
    is_identifier_byte, is_output_name_byte, registry_surface_digests, require_git_oid,
    require_head, require_sha256, require_worktree_changes, set_container_release,
    validate_container_graph, validate_materialized_entries, validate_registry_identity,
    validate_source, verify_catalog_metadata,
};
use super::RegistryReleaseLifecycle;

/// Schema identifier for an atomic registry authoring request.
pub const TRANSACTION_SCHEMA: &str = "aos.registry-release-transaction/v1";
/// Schema identifier for a registry authoring intent before surface review.
pub const INTENT_SCHEMA: &str = "aos.registry-release-intent/v1";
/// Schema identifier for a successfully prepared registry result.
pub const PREPARED_SCHEMA: &str = "aos.prepared-registry-release/v1";

use aos_registry_format::release::RegistryReleaseEntry;

pub(super) fn is_native_companion(output: &str) -> bool {
    matches!(
        output,
        "deploymentArtifact" | "documentationArtifact" | "qualificationArtifact"
    ) || output.starts_with("deploymentArtifact.")
}

/// Public catalog metadata used to author every platform entry for a package.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryPackagePublication {
    /// Human-readable package purpose.
    pub description: String,
    /// Optional canonical project home page.
    pub homepage: Option<String>,
    /// SPDX-compatible license expression.
    pub license_expression: String,
    /// Nonempty public maintainer identities.
    pub maintainers: Vec<String>,
}

/// Authors planned package entries through externally backed provenance.
pub struct CanonicalRegistryEntryAuthor<'a> {
    config: &'a ApmConfig,
    registry: &'a str,
    publications: &'a BTreeMap<String, RegistryPackagePublication>,
    entries: Vec<RegistryReleaseEntry>,
    signer: &'a mut dyn ProvenanceSigner,
    printer: &'a aos_cli_ui::output::Printer,
    /// Store metadata shared by every entry, whose closures overlap heavily.
    store: crate::registry_ops::StoreQueries,
}

impl<'a> CanonicalRegistryEntryAuthor<'a> {
    /// Creates an author bound to one registry and closed metadata map.
    #[must_use]
    pub fn new(
        config: &'a ApmConfig,
        registry: &'a str,
        publications: &'a BTreeMap<String, RegistryPackagePublication>,
        entries: &[RegistryReleaseEntry],
        signer: &'a mut dyn ProvenanceSigner,
        printer: &'a aos_cli_ui::output::Printer,
    ) -> Self {
        Self {
            config,
            registry,
            publications,
            entries: entries.to_vec(),
            signer,
            printer,
            store: crate::registry_ops::StoreQueries::new(),
        }
    }
}

#[async_trait]
impl RegistryEntryAuthor for CanonicalRegistryEntryAuthor<'_> {
    fn prepare_entries(
        &mut self,
        isolated_registry: &Path,
        entries: &[RegistryReleaseEntry],
    ) -> Result<()> {
        crate::registry_ops::preload_canonical_release_entries(
            &self.store,
            isolated_registry,
            entries,
            self.printer,
        )
    }

    async fn author_entry(
        &mut self,
        isolated_registry: &Path,
        entry: &RegistryReleaseEntry,
    ) -> Result<()> {
        if is_native_companion(&entry.output) {
            let coordinate = self
                .entries
                .iter()
                .filter(|candidate| {
                    candidate.name == entry.name
                        && candidate.version == entry.version
                        && candidate.platform == entry.platform
                })
                .collect::<Vec<_>>();
            let selected_output = entry
                .output
                .strip_prefix("deploymentArtifact.")
                .unwrap_or("out");
            let deployment_output = if selected_output == "out" {
                "deploymentArtifact".to_string()
            } else {
                format!("deploymentArtifact.{selected_output}")
            };
            let deployment = coordinate
                .iter()
                .find(|candidate| candidate.output == deployment_output)
                .context("native release documentation lacks its deployment artifact")?;
            let documentation = coordinate
                .iter()
                .find(|candidate| candidate.output == "documentationArtifact");
            let qualification = coordinate
                .iter()
                .find(|candidate| candidate.output == "qualificationArtifact");
            let outputs = coordinate
                .iter()
                .filter(|candidate| {
                    !is_native_companion(&candidate.output) && candidate.output != "module"
                })
                .map(|candidate| (candidate.output.clone(), candidate.store_path.clone()))
                .collect();
            crate::registry_ops::publish_native_documents(
                isolated_registry,
                &entry.name,
                &entry.version,
                &entry.platform,
                &outputs,
                &deployment.store_path,
                documentation.map(|candidate| candidate.store_path.as_str()),
                qualification.map(|candidate| candidate.store_path.as_str()),
                &self.store,
                self.printer,
            )?;
            if entry.output.starts_with("deploymentArtifact") {
                crate::registry_ops::publish_output_evidence(
                    isolated_registry,
                    self.registry,
                    &entry.name,
                    &entry.version,
                    &entry.platform,
                    selected_output,
                    self.signer,
                    &self.store,
                )
                .await?;
            }
            let path = isolated_registry
                .join("packages")
                .join(aos_registry_format::consumer::package_name_bucket(
                    &entry.name,
                ))
                .join(format!("{}.toml", entry.name));
            let content = fs::read_to_string(&path)?;
            let package = aos_registry_format::manifest::parse_package_file(&content)?;
            if let Some(metadata) = package
                .versions
                .iter()
                .find(|version| version.version == entry.version)
                .and_then(|version| version.platforms.get(&entry.platform))
                .and_then(|platform| platform.qualification.as_ref())
            {
                let document = aos_deployment::artifact::read_qualification(
                    metadata,
                    &entry.name,
                    &entry.version,
                )?;
                for binding in document.artifacts() {
                    let candidates = self
                        .entries
                        .iter()
                        .filter(|candidate| {
                            candidate.name == binding.selector.package
                                && candidate.output == binding.selector.output
                                && candidate.platform == entry.platform
                        })
                        .collect::<Vec<_>>();
                    // Dependencies retained only through the companion NAR are
                    // already fixed by its evaluated selector bindings. Explicit
                    // release entries must agree with those same frozen roots.
                    if !candidates.is_empty() {
                        anyhow::ensure!(
                            candidates
                                .iter()
                                .all(|candidate| candidate.store_path == binding.path),
                            "qualification selector differs from the frozen release output"
                        );
                    }
                }
            }
            let content = crate::registry_ops::record_named_output(
                &content,
                &entry.name,
                &entry.version,
                &entry.platform,
                &entry.output,
                &entry.store_path,
            )?;
            fs::write(&path, content)?;
            return Ok(());
        }
        if entry.output != "out" {
            let named_output = crate::registry_ops::CanonicalNamedOutput {
                dir: isolated_registry,
                registry: self.registry,
                store_path: &entry.store_path,
                package: &entry.name,
                version: &entry.version,
                platform: &entry.platform,
                output: &entry.output,
            };
            return crate::registry_ops::publish_canonical_named_output(
                &named_output,
                &self.store,
                self.printer,
            )
            .with_context(|| format!("authoring release entry '{}'", entry.id));
        }
        let publication = self
            .publications
            .get(&entry.name)
            .with_context(|| format!("missing publication metadata for {}", entry.name))?;
        validate_publication(publication, &entry.name)?;
        let maintainer = publication.maintainers.join(", ");
        let target = crate::registry_ops::RegistryPublishTarget {
            config: self.config,
            dir: isolated_registry,
            name: self.registry,
            store: &self.store,
            printer: self.printer,
        };
        let canonical_entry = crate::registry_ops::CanonicalReleaseEntry {
            store_path: &entry.store_path,
            package: &entry.name,
            version: &entry.version,
            platform: &entry.platform,
            description: &publication.description,
            homepage: publication.homepage.as_deref(),
            license: &publication.license_expression,
            maintainer: &maintainer,
        };
        crate::registry_ops::publish_canonical_release_entry(&target, &canonical_entry, self.signer)
            .await
    }
}

pub(super) fn validate_publication(publication: &RegistryPackagePublication, package: &str) -> Result<()> {
    if publication.description.trim().is_empty()
        || publication.license_expression.trim().is_empty()
        || publication.maintainers.is_empty()
        || publication.maintainers.iter().any(|maintainer| {
            maintainer.trim().is_empty() || maintainer.chars().any(char::is_control)
        })
        || publication.description.chars().any(char::is_control)
        || publication.license_expression.chars().any(char::is_control)
        || publication.homepage.as_ref().is_some_and(|homepage| {
            homepage.trim().is_empty() || homepage.chars().any(char::is_control)
        })
    {
        bail!("invalid publication metadata for package {package}");
    }
    Ok(())
}


/// Complete registry authoring intent before the resulting surfaces exist.
///
/// The release coordinator derives this value from a frozen release plan and
/// its validated build report. Preparing it authors provenance exactly once,
/// retains the resulting tree, and returns the reviewable transaction whose
/// expected digests bind that tree.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryReleaseIntent {
    /// Exact intent schema.
    pub schema: String,
    /// Canonical registry identity.
    pub registry: String,
    /// Exact commit from which the isolated clone must start.
    pub base_commit: String,
    /// Release version reserved for the later signed tag.
    pub release: String,
    /// Canonical SHA-256 identity of the enclosing release plan.
    pub plan_digest: String,
    /// Every catalog entry to materialize in deterministic order.
    pub entries: Vec<RegistryReleaseEntry>,
    /// The release's own support tables, when selected by its contract.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support: Option<support::SupportSectionWrite>,
}

/// Complete all-or-nothing authoring request.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryReleaseTransaction {
    /// Exact transaction schema.
    pub schema: String,
    /// Canonical registry identity.
    pub registry: String,
    /// Exact commit from which the isolated clone must start.
    pub base_commit: String,
    /// Release version reserved for the later signed tag.
    pub release: String,
    /// Canonical SHA-256 identity of the enclosing release plan.
    pub plan_digest: String,
    /// Every catalog entry to materialize in deterministic order.
    pub entries: Vec<RegistryReleaseEntry>,
    /// Expected identities of all authored registry surfaces.
    pub expected: RegistrySurfaceDigests,
    /// The release's own `[support]` tables, applied to `registry.toml` before
    /// the policy surface is digested; absent when the contract states none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support: Option<support::SupportSectionWrite>,
    /// Exact complete signed OCI graph included in the reviewed candidate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<aos_registry_format::staging::StageContainerGraph>,
    /// Exact authenticated preceding release included in the signed ancestry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor_commit: Option<String>,
}

/// Auditable result of a successfully prepared registry tree.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedRegistryRelease {
    /// Exact result schema.
    pub schema: String,
    /// Canonical registry identity.
    pub registry: String,
    /// Base commit still checked out in the prepared, uncommitted tree.
    pub base_commit: String,
    /// Release reserved by the transaction.
    pub release: String,
    /// Enclosing release-plan digest.
    pub plan_digest: String,
    /// Number of named package outputs validated.
    pub entry_count: usize,
    /// Verified identities of the prepared registry surfaces.
    pub surfaces: RegistrySurfaceDigests,
    /// Durable isolated authoring directory.
    pub directory: PathBuf,
    /// Ordinary isolated maintainer branch retaining the candidate commit.
    #[serde(default)]
    pub source_branch: String,
    /// Exact reviewed container graph retained alongside the candidate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<aos_registry_format::staging::StageContainerGraph>,
    /// Exact authenticated predecessor retained by the reviewed transaction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor_commit: Option<String>,
}


/// Identities emitted by single-commit registry finalization.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FinalizedRegistryRelease {
    /// Canonical registry identity.
    pub registry: String,
    /// Final release version.
    pub release: String,
    /// Enclosing release-plan identity.
    pub plan_digest: String,
    /// Exact signed registry commit id.
    pub commit: String,
    /// Exact signed annotated tag-object id.
    pub tag_object: String,
    /// Registry-role key ids used for commit and tag in order.
    pub signer_key_ids: Vec<String>,
    /// Provider operation ids used for commit and tag in order.
    pub provider_operation_ids: Vec<String>,
    /// Closed authored surface digests inherited from preparation.
    pub surfaces: RegistrySurfaceDigests,
    /// Exact static-origin files generated without uploading them.
    pub static_surface: Vec<RegistryStaticSurfaceFile>,
    /// Ordinary maintainer branch retaining the prepared signed candidate.
    #[serde(default)]
    pub source_branch: String,
    /// Exact reviewed container graph inherited from preparation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<aos_registry_format::staging::StageContainerGraph>,
    /// Full anchor pack generated by the shared lifecycle, when required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_pack: Option<String>,
    /// Optimized compressed thin packs generated by the shared lifecycle.
    #[serde(default)]
    pub deltas: Vec<String>,
}


/// Materializes one planned entry without committing or moving a ref.
#[async_trait]
pub trait RegistryEntryAuthor {
    /// Prepares to author `entries`, which follow in a deterministic order.
    ///
    /// Implementations may load shared, read-only state such as store
    /// metadata, but must not write to `isolated_registry`. The default does
    /// nothing.
    ///
    /// # Errors
    ///
    /// Returns an error when shared state that every entry requires cannot be
    /// prepared.
    fn prepare_entries(
        &mut self,
        _isolated_registry: &Path,
        _entries: &[RegistryReleaseEntry],
    ) -> Result<()> {
        Ok(())
    }

    /// Writes exactly one entry into `isolated_registry`.
    ///
    /// Implementations may update package, store, documentation, provenance,
    /// and transparency files, but must not commit, tag, or upload anything.
    ///
    /// # Errors
    ///
    /// Returns an error when the planned entry cannot be fully materialized.
    async fn author_entry(
        &mut self,
        isolated_registry: &Path,
        entry: &RegistryReleaseEntry,
    ) -> Result<()>;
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
            self,
            source_registry,
            output,
            author,
            container_release,
            None,
            None,
            None,
        )
        .await?;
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
            self,
            source_registry,
            output,
            author,
            container_release,
            None,
            None,
            Some(signer),
        )
        .await?;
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

    pub(super) fn validate(&self) -> Result<()> {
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
            &intent,
            source_registry,
            output,
            author,
            container_release,
            Some(&self.expected),
            Some(&self.predecessor_commit),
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

    pub(super) fn intent(&self) -> RegistryReleaseIntent {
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

    pub(super) fn validate(&self) -> Result<()> {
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

#[allow(clippy::too_many_arguments)]
pub(super) async fn prepare_registry(
    intent: &RegistryReleaseIntent,
    source_registry: &Path,
    output: &Path,
    author: &mut dyn RegistryEntryAuthor,
    container_release: Option<&[u8]>,
    expected: Option<&RegistrySurfaceDigests>,
    expected_predecessor: Option<&Option<String>>,
    metadata_signer: Option<&mut dyn tuf::RegistryMetadataSigner>,
) -> Result<PreparedRegistryRelease> {
    if output.exists() {
        bail!(
            "isolated registry output already exists: {}",
            output.display()
        );
    }
    let output_parent = output
        .parent()
        .context("isolated registry output has no parent")?;
    fs::create_dir_all(output_parent)
        .with_context(|| format!("creating {}", output_parent.display()))?;

    let _lock = AuthoringLock::acquire(source_registry)?;
    validate_source(source_registry, &intent.base_commit, &intent.release)?;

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

    author
        .prepare_entries(&isolated, &intent.entries)
        .context("preparing release entry authoring")?;
    require_head(&isolated, &intent.base_commit)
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
                .author_entry(&isolated, &entry)
                .await
                .with_context(|| format!("authoring release entry '{}'", entry.id))?;
            require_head(&isolated, &intent.base_commit).with_context(|| {
                format!(
                    "entry author moved the isolated registry ref for {name}/{version}/{platform}"
                )
            })?;
        }
    }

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

    rustix::fs::renameat_with(
        rustix::fs::CWD,
        &isolated,
        rustix::fs::CWD,
        output,
        rustix::fs::RenameFlags::NOREPLACE,
    )
    .with_context(|| {
        format!(
            "publishing prepared isolated registry {} to {} without replacement",
            isolated.display(),
            output.display()
        )
    })?;
    File::open(output_parent)?.sync_all().with_context(|| {
        format!(
            "syncing prepared registry parent {}",
            output_parent.display()
        )
    })?;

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

pub(super) fn validate_release_identity_and_entries(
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

impl PreparedRegistryRelease {
    /// Binds a locally authored tree to the same finalizer used by release plans.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid identity, moved base, or invalid catalog.
    pub fn from_authored_tree(
        directory: &Path,
        registry: &str,
        release: &str,
        plan_digest: &str,
        base_commit: &str,
        predecessor_commit: Option<String>,
    ) -> Result<Self> {
        let repository = Repository::open(directory)?;
        require_head(directory, base_commit)?;
        let source_branch = repository
            .head()?
            .shorthand()
            .context("registry authoring HEAD is not a branch")?
            .to_string();
        Ok(Self {
            schema: PREPARED_SCHEMA.to_string(),
            registry: registry.to_string(),
            base_commit: base_commit.to_string(),
            release: release.to_string(),
            plan_digest: plan_digest.to_string(),
            entry_count: parse::parse_registry_all_platforms(directory)?.len(),
            surfaces: registry_surface_digests(directory)?,
            directory: directory.to_path_buf(),
            source_branch,
            container: None,
            predecessor_commit,
        })
    }
    /// Creates the transaction's sole signed commit and annotated release tag.
    ///
    /// The method stages the complete prepared tree, obtains two independently
    /// bound registry-role signatures, writes the commit and tag objects, and
    /// moves only the isolated clone's branch and release-tag refs. It does not
    /// generate cache bytes, upload objects, or advance a channel.
    ///
    /// # Errors
    ///
    /// Returns an error if the prepared tree changed, the base ref moved, the
    /// release tag appeared, identity data is invalid, staging yields no tree
    /// change, either signer response is unbound or malformed, or Git cannot
    /// write the objects and isolated refs.
    pub async fn finalize(
        &self,
        identity: &RegistryCommitIdentity,
        signer: &mut dyn RegistryObjectSigner,
    ) -> Result<FinalizedRegistryRelease> {
        RegistryReleaseLifecycle::finalize_prepared(self, identity, signer).await
    }

    pub(super) async fn finalize_signed_tree(
        &self,
        identity: &RegistryCommitIdentity,
        signer: &mut dyn RegistryObjectSigner,
    ) -> Result<FinalizedRegistryRelease> {
        self.validate_for_finalization(identity)?;
        verify_catalog_metadata(&self.directory)?;
        let repository = Repository::open(&self.directory)
            .with_context(|| format!("opening prepared registry {}", self.directory.display()))?;
        let head = repository.head()?;
        let head_ref = head
            .name()
            .context("prepared registry HEAD is not a named branch")?
            .to_string();
        drop(head);
        if repository
            .find_reference(&format!("refs/tags/{}", self.release))
            .is_ok()
        {
            bail!("prepared registry release tag already exists");
        }

        let mut index = repository
            .index()
            .context("opening prepared registry index")?;
        index.update_all(["*"], None)?;
        index.add_all(["*"], git2::IndexAddOption::DEFAULT, None)?;
        index.write()?;
        crate::registry_ops::validate_canonical_release_registry_index(&self.directory)
            .context("validating complete staged registry release")?;
        let tree_oid = index.write_tree()?;
        let tree = repository.find_tree(tree_oid)?;
        let parent = repository
            .revparse_single(&self.base_commit)
            .context("resolving prepared registry base commit")?
            .peel_to_commit()
            .context("reading prepared registry base commit")?;
        if parent.tree_id() == tree_oid {
            bail!("prepared registry finalization has no tree change");
        }
        let signature = identity.signature()?;
        let message = format!(
            "release {}\n\nAOS-Release-Plan: {}",
            self.release, self.plan_digest
        );
        let predecessor = self
            .predecessor_commit
            .as_ref()
            .map(|commit| {
                repository.find_commit(git2::Oid::from_str_ext(commit, repository.object_format())?)
            })
            .transpose()?;
        let mut parents = vec![&parent];
        if let Some(predecessor) = &predecessor
            && parent.id() != predecessor.id()
                && !repository.graph_descendant_of(parent.id(), predecessor.id())?
            {
                parents.push(predecessor);
            }
        let commit_buffer = repository
            .commit_create_buffer(&signature, &signature, &message, &tree, &parents)
            .context("building unsigned registry release commit")?;
        let commit_payload = commit_buffer.to_vec();
        let commit_response = request_signature(
            signer,
            self,
            RegistryGitObjectKind::Commit,
            commit_payload.clone(),
        )
        .await?;
        let commit_payload = std::str::from_utf8(&commit_payload)
            .context("registry commit payload is not valid UTF-8")?;
        let commit_oid = repository
            .commit_signed(
                commit_payload,
                &commit_response.armored_signature,
                Some("gpgsig-sha256"),
            )
            .context("writing signed registry release commit")?;

        let tag_payload =
            build_tag_payload(commit_oid, &self.release, &self.plan_digest, &signature);
        let tag_response = request_signature(
            signer,
            self,
            RegistryGitObjectKind::Tag,
            tag_payload.clone(),
        )
        .await?;
        let mut signed_tag = tag_payload;
        signed_tag.extend_from_slice(tag_response.armored_signature.as_bytes());
        let tag_oid = repository
            .odb()?
            .write(git2::ObjectType::Tag, &signed_tag)
            .context("writing signed registry release tag")?;

        // Persist honest provider evidence before installing either ref so a
        // retry can reuse the exact signatures and audit operation identities.
        recovery::write(&recovery::SignedFinalizationReceipt {
            prepared: self.clone(),
            identity: identity.clone(),
            commit: commit_oid.to_string(),
            tag_object: tag_oid.to_string(),
            signer_key_ids: vec![commit_response.key_id.clone(), tag_response.key_id.clone()],
            provider_operation_ids: vec![
                commit_response.provider_operation_id.clone(),
                tag_response.provider_operation_id.clone(),
            ],
        })?;

        require_head(&self.directory, &self.base_commit)?;
        if let Some(predecessor) = &self.predecessor_commit {
            require_git_oid(predecessor)?;
            repository.find_commit(git2::Oid::from_str_ext(
                predecessor,
                repository.object_format(),
            )?)?;
        }
        let tag_ref = format!("refs/tags/{}", self.release);
        if repository.find_reference(&tag_ref).is_ok() {
            bail!("prepared registry release tag appeared during signing");
        }
        repository.reference(
            &tag_ref,
            tag_oid,
            false,
            "aos canonical registry release tag",
        )?;
        let mut branch = repository.find_reference(&head_ref)?;
        if branch.target().map(|target| target.to_string()).as_deref()
            != Some(self.base_commit.as_str())
        {
            bail!("prepared registry branch moved during signing");
        }
        branch.set_target(commit_oid, "aos canonical registry release commit")?;

        let version = semver::Version::parse(&self.release)?;
        let artifacts = RegistryReleaseLifecycle::complete_signed_release(
            &self.directory,
            &version,
            false,
            &aos_cli_ui::output::Printer::new(0, true, false),
        )
        .await
        .context("generating finalized registry static surface")?;
        let static_surface = collect_static_surface(&self.directory)?;

        Ok(FinalizedRegistryRelease {
            registry: self.registry.clone(),
            release: self.release.clone(),
            plan_digest: self.plan_digest.clone(),
            commit: commit_oid.to_string(),
            tag_object: tag_oid.to_string(),
            signer_key_ids: vec![commit_response.key_id, tag_response.key_id],
            provider_operation_ids: vec![
                commit_response.provider_operation_id,
                tag_response.provider_operation_id,
            ],
            surfaces: self.surfaces.clone(),
            static_surface,
            source_branch: self.source_branch.clone(),
            container: self.container.clone(),
            full_pack: artifacts.full_pack,
            deltas: artifacts.deltas,
        })
    }

    pub(super) fn validate_for_finalization(&self, identity: &RegistryCommitIdentity) -> Result<()> {
        if self.schema != PREPARED_SCHEMA {
            bail!("unsupported prepared registry release schema");
        }
        if self.registry.contains('/') {
            validate_registry_identity(&self.registry)?;
        } else {
            validate_registry_name(&self.registry)?;
        }
        require_git_oid(&self.base_commit)?;
        require_sha256(&self.plan_digest, "plan digest")?;
        semver::Version::parse(&self.release).context("invalid prepared release version")?;
        identity.validate()?;
        if let Some(graph) = &self.container {
            validate_container_graph(&self.directory, &self.release, graph)?;
        }
        require_head(&self.directory, &self.base_commit)?;
        if registry_surface_digests(&self.directory)? != self.surfaces {
            bail!("prepared registry surfaces changed before finalization");
        }
        require_worktree_changes(&self.directory)
    }
}


pub(super) struct AuthoringLock {
    _lock: aos_fs::FileLock,
}

impl AuthoringLock {
    pub(super) fn acquire(source_registry: &Path) -> Result<Self> {
        let repository = Repository::open(source_registry)?;
        let path = repository.path().join("aos-release-authoring.lock");
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .with_context(|| {
                format!(
                    "acquiring {}; another canonical release author may be active",
                    path.display()
                )
            })?;
        let mut lock = aos_fs::FileLock::try_lock_exclusive(file)
            .context("another registry author holds the advisory lock")?;
        lock.file_mut().set_len(0)?;
        writeln!(lock.file_mut(), "pid={}", std::process::id())?;
        Ok(Self { _lock: lock })
    }
}

