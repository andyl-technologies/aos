//! Prepared-tree binding, validation, and single-commit role-bound finalization.

use std::path::Path;

use anyhow::{Context as _, Result, bail};
use aos_registry_format::consumer::validate_registry_name;
use git2::Repository;

use crate::registry::parse;

use super::super::RegistryReleaseLifecycle;
use super::super::recovery;
use super::super::sign::{
    RegistryCommitIdentity, RegistryGitObjectKind, RegistryObjectSigner, build_tag_payload,
    request_signature,
};
use super::super::verify_surface::{
    collect_static_surface, registry_surface_digests, require_git_oid, require_head,
    require_sha256, require_worktree_changes, validate_container_graph, validate_registry_identity,
    verify_catalog_metadata,
};
use super::{FinalizedRegistryRelease, PREPARED_SCHEMA, PreparedRegistryRelease};

struct StagedReleaseTree<'repo> {
    tree: git2::Tree<'repo>,
    parent: git2::Commit<'repo>,
    predecessor: Option<git2::Commit<'repo>>,
}

struct SignedReleaseObjects {
    commit_oid: git2::Oid,
    tag_oid: git2::Oid,
    signer_key_ids: Vec<String>,
    provider_operation_ids: Vec<String>,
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

    pub(in crate::registry::release) async fn finalize_signed_tree(
        &self,
        identity: &RegistryCommitIdentity,
        signer: &mut dyn RegistryObjectSigner,
    ) -> Result<FinalizedRegistryRelease> {
        self.validate_for_finalization(identity)?;
        verify_catalog_metadata(&self.directory)?;
        let repository = Repository::open(&self.directory)
            .with_context(|| format!("opening prepared registry {}", self.directory.display()))?;
        let head_ref = self.prepared_branch_ref(&repository)?;

        let staged = self.stage_release_tree(&repository)?;
        let signed = self
            .sign_release_commit_and_tag(&repository, &staged, identity, signer)
            .await?;

        // Persist honest provider evidence before installing either ref so a
        // retry can reuse the exact signatures and audit operation identities.
        recovery::write(&recovery::SignedFinalizationReceipt {
            prepared: self.clone(),
            identity: identity.clone(),
            commit: signed.commit_oid.to_string(),
            tag_object: signed.tag_oid.to_string(),
            signer_key_ids: signed.signer_key_ids.clone(),
            provider_operation_ids: signed.provider_operation_ids.clone(),
        })?;

        self.install_finalized_refs(&repository, &head_ref, signed.commit_oid, signed.tag_oid)?;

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
            commit: signed.commit_oid.to_string(),
            tag_object: signed.tag_oid.to_string(),
            signer_key_ids: signed.signer_key_ids,
            provider_operation_ids: signed.provider_operation_ids,
            surfaces: self.surfaces.clone(),
            static_surface,
            source_branch: self.source_branch.clone(),
            container: self.container.clone(),
            full_pack: artifacts.full_pack,
            full_packs: artifacts.full_packs,
            deltas: artifacts.deltas,
        })
    }

    fn prepared_branch_ref(&self, repository: &Repository) -> Result<String> {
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
        Ok(head_ref)
    }

    fn stage_release_tree<'repo>(
        &self,
        repository: &'repo Repository,
    ) -> Result<StagedReleaseTree<'repo>> {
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
        let predecessor = self
            .predecessor_commit
            .as_ref()
            .map(|commit| {
                repository.find_commit(git2::Oid::from_str_ext(commit, repository.object_format())?)
            })
            .transpose()?;
        let include_predecessor = match &predecessor {
            Some(predecessor) if parent.id() != predecessor.id() => {
                !repository.graph_descendant_of(parent.id(), predecessor.id())?
            }
            _ => false,
        };
        Ok(StagedReleaseTree {
            tree,
            parent,
            predecessor: include_predecessor.then_some(predecessor).flatten(),
        })
    }

    async fn sign_release_commit_and_tag(
        &self,
        repository: &Repository,
        staged: &StagedReleaseTree<'_>,
        identity: &RegistryCommitIdentity,
        signer: &mut dyn RegistryObjectSigner,
    ) -> Result<SignedReleaseObjects> {
        let signature = identity.signature()?;
        let message = format!(
            "release {}\n\nAOS-Release-Plan: {}",
            self.release, self.plan_digest
        );
        let mut parents = vec![&staged.parent];
        if let Some(predecessor) = &staged.predecessor {
            parents.push(predecessor);
        }
        let commit_buffer = repository
            .commit_create_buffer(&signature, &signature, &message, &staged.tree, &parents)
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

        Ok(SignedReleaseObjects {
            commit_oid,
            tag_oid,
            signer_key_ids: vec![commit_response.key_id, tag_response.key_id],
            provider_operation_ids: vec![
                commit_response.provider_operation_id,
                tag_response.provider_operation_id,
            ],
        })
    }

    fn install_finalized_refs(
        &self,
        repository: &Repository,
        head_ref: &str,
        commit_oid: git2::Oid,
        tag_oid: git2::Oid,
    ) -> Result<()> {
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
        let mut branch = repository.find_reference(head_ref)?;
        if branch.target().map(|target| target.to_string()).as_deref()
            != Some(self.base_commit.as_str())
        {
            bail!("prepared registry branch moved during signing");
        }
        branch.set_target(commit_oid, "aos canonical registry release commit")?;
        Ok(())
    }

    fn validate_for_finalization(&self, identity: &RegistryCommitIdentity) -> Result<()> {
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
