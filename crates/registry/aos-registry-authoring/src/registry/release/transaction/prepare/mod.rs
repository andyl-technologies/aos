//! Intent and transaction validation and isolated release-clone preparation.

mod isolated;
mod reuse;
mod reuse_materialize;
mod validate;

pub use reuse_materialize::extract_predecessor_registry_commit_tree;

use std::path::Path;

use anyhow::{Context as _, Result, bail};
use git2::Repository;

use crate::registry::tuf;

use super::super::verify_surface::{
    registry_surface_digests, require_git_oid, require_head, require_sha256,
    require_worktree_changes, validate_container_graph, validate_materialized_entries,
};
use super::{
    INTENT_SCHEMA, PREPARED_SCHEMA, PreparedRegistryRelease, RegistryEntryAuthor,
    RegistryReleaseIntent, RegistryReleaseTransaction, TRANSACTION_SCHEMA,
};

use isolated::{PrepareRegistryRequest, prepare_registry};
use validate::validate_release_identity_and_entries;

/// Optional inputs controlling isolated release preparation.
#[derive(Clone, Copy, Debug, Default)]
pub struct PrepareRegistryOptions<'a> {
    /// Exact externally validated container release sidecar bytes.
    pub container_release: Option<&'a [u8]>,
    /// Exact complete signed container graph validated after preparation.
    pub container_graph: Option<&'a aos_registry_format::staging::StageContainerGraph>,
    /// Verified predecessor registry tree whose unchanged package entries may
    /// be cryptographically verified and carried forward without re-signing.
    pub predecessor_registry: Option<&'a Path>,
    /// Optional explicit worker concurrency override; defaults to a sensible
    /// bounded multiple of host parallelism.
    pub authoring_concurrency: Option<usize>,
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
                predecessor_registry: None,
                authoring_concurrency: None,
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
                predecessor_registry: None,
                authoring_concurrency: None,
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
        self.prepare_with_options(
            source_registry,
            output,
            author,
            Some(signer),
            PrepareRegistryOptions {
                container_release,
                container_graph: graph,
                predecessor_registry: None,
                authoring_concurrency: None,
            },
        )
        .await
    }

    /// Authors the intent with optional metadata signing, container binding,
    /// verified predecessor memoization, and concurrency control.
    ///
    /// # Errors
    ///
    /// Returns preparation errors, metadata signing errors, or container-graph
    /// validation errors.
    pub async fn prepare_with_options(
        &self,
        source_registry: &Path,
        output: &Path,
        author: &mut dyn RegistryEntryAuthor,
        metadata_signer: Option<&mut dyn tuf::RegistryMetadataSigner>,
        options: PrepareRegistryOptions<'_>,
    ) -> Result<(RegistryReleaseTransaction, PreparedRegistryRelease)> {
        self.validate()?;
        let mut prepared = prepare_registry(
            PrepareRegistryRequest {
                intent: self,
                source_registry,
                output,
                container_release: options.container_release,
                predecessor_registry: options.predecessor_registry,
                authoring_concurrency: options.authoring_concurrency,
                expected: None,
                expected_predecessor: None,
            },
            author,
            metadata_signer,
        )
        .await?;
        let mut transaction = self.to_transaction(&prepared)?;
        if let Some(graph) = options.container_graph {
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
                predecessor_registry: None,
                authoring_concurrency: None,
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
