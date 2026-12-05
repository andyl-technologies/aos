//! Atomic, isolated registry authoring for canonical releases.
//!
//! A release transaction clones an exact clean registry base into a private
//! temporary directory, materializes every requested entry there, validates
//! the resulting catalog and store graph, and only then renames the prepared
//! tree to its caller-selected output. It never edits or advances a ref in the
//! maintainer's authoring clone.


pub(crate) mod artifacts;
mod lineage;
mod recovery;
mod root_base;
mod sign;
mod transaction;
mod verify_surface;

pub use artifacts::RegistryReleaseArtifacts;
pub use root_base::{RootRegistryBase, inspect_root_base};
pub use sign::{
    KeyPathRegistryObjectSigner, RegistryCommitIdentity, RegistryGitObjectKind,
    RegistryGitSignature, RegistryGitSigningRequest, RegistryObjectSigner,
    require_active_signing_key,
};
pub use transaction::{
    CanonicalRegistryEntryAuthor, FinalizedRegistryRelease, INTENT_SCHEMA, PREPARED_SCHEMA,
    PreparedRegistryRelease, RegistryEntryAuthor, RegistryPackagePublication,
    RegistryReleaseIntent, RegistryReleaseTransaction, TRANSACTION_SCHEMA,
};
pub use verify_surface::{
    RegistryStaticSurfaceFile, RegistrySurfaceDigests, collect_static_surface,
    verify_release_entries,
};

use std::path::Path;

use anyhow::{Result, bail};

use sign::build_tag_payload;
use verify_surface::{
    registry_surface_digests, require_clean, require_git_oid, require_sha256, sha256_file,
    validate_container_graph, validate_materialized_entries, verify_catalog_metadata,
};

#[cfg(test)]
use sign::request_signature;
#[cfg(test)]
use transaction::{
    AuthoringLock, is_native_companion, prepare_registry, validate_publication,
    validate_release_identity_and_entries,
};
#[cfg(test)]
use verify_surface::{
    collect_files, container_release_parent, digest_roots, is_identifier_byte, is_lower_hex,
    is_output_name_byte, require_head, require_single_link, require_worktree_changes,
    set_container_release, sha256_bytes, validate_registry_identity, validate_source,
};

/// Coordinates shared pack generation and publication after role-bound signing.
pub struct RegistryReleaseLifecycle;

impl RegistryReleaseLifecycle {
    /// Composes authored changes with the authenticated preceding release tree.
    ///
    /// The caller supplies a clean isolated workspace. Its branch stays at the
    /// authored base, while the composed tree is reviewed before signing.
    ///
    /// # Errors
    ///
    /// Returns an error for untrusted predecessor tags, unrelated histories,
    /// conflicting changes, or failed worktree updates.
    pub fn prepare_lineage(directory: &Path, release: &semver::Version) -> Result<Option<String>> {
        lineage::compose(directory, release)
    }

    /// Signs and completes one reviewed candidate through the shared finalizer.
    ///
    /// # Errors
    ///
    /// Returns an error when review validation, metadata policy, role signing,
    /// immutable tag creation, or optimized pack generation fails.
    pub async fn finalize_prepared(
        prepared: &PreparedRegistryRelease,
        identity: &RegistryCommitIdentity,
        signer: &mut dyn RegistryObjectSigner,
    ) -> Result<FinalizedRegistryRelease> {
        if let Some(receipt) = recovery::read(&prepared.directory, &prepared.release)? {
            if receipt.prepared != *prepared || receipt.identity != *identity {
                bail!("signed finalization receipt differs from the prepared review or identity");
            }
            return recovery::complete(receipt).await;
        }
        prepared.finalize_signed_tree(identity, signer).await
    }

    /// Resumes a reviewed transaction after its signed objects were persisted.
    ///
    /// Returns `None` when signing has not produced a durable receipt. Recovery
    /// verifies the original provider evidence, signatures, exact tree, and
    /// ancestry before restoring candidate refs and completing artifacts.
    ///
    /// # Errors
    ///
    /// Returns an error for changed review inputs, inactive signer identities,
    /// changed candidate bytes or refs, or failed artifact generation.
    pub async fn resume_transaction(
        transaction: &RegistryReleaseTransaction,
        directory: &Path,
    ) -> Result<Option<FinalizedRegistryRelease>> {
        recovery::resume_transaction(transaction, directory).await
    }

    /// Restores an interrupted local candidate's exact signed refs.
    ///
    /// This verifies the full signed tree before updating its original branch.
    /// It never resets the caller's index or working tree and never requests
    /// new signatures. Returns `false` when no signed receipt exists yet.
    ///
    /// # Errors
    ///
    /// Returns an error for mismatched checkpoint identity, changed bytes or
    /// refs, invalid signatures, or an inactive signing authority.
    pub fn restore_signed_candidate(
        directory: &Path,
        registry: &str,
        release: &str,
        base_commit: &str,
    ) -> Result<bool> {
        let Some(receipt) = recovery::read(directory, release)? else {
            return Ok(false);
        };
        if receipt.prepared.directory != directory
            || receipt.prepared.registry != registry
            || receipt.prepared.release != release
            || receipt.prepared.base_commit != base_commit
        {
            bail!("signed candidate differs from the original preparation checkpoint");
        }
        recovery::restore_refs(&receipt)?;
        Ok(true)
    }

    /// Completes the optimized immutable transfer surface for a signed release.
    ///
    /// # Errors
    ///
    /// Returns an error for missing signed tags, failed pack generation, or
    /// invalid static-origin metadata.
    pub async fn complete_signed_release(
        directory: &Path,
        version: &semver::Version,
        resume: bool,
        printer: &aos_cli_ui::output::Printer,
    ) -> Result<RegistryReleaseArtifacts> {
        let published = crate::registry_ops::semver_tag_versions(directory)?
            .into_iter()
            .filter(|prior| prior != version)
            .collect::<Vec<_>>();
        let artifacts =
            artifacts::write_release_artifacts(directory, &published, version, resume, printer)
                .await?;
        crate::registry_ops::refresh_registry_object_store(directory)?;
        Ok(artifacts)
    }

    /// Uploads an exact generated publication through the common origin adapter.
    ///
    /// # Errors
    ///
    /// Returns an error if any selected surface byte changed or upload fails.
    pub async fn upload(
        directory: &Path,
        surface: &[RegistryStaticSurfaceFile],
        destinations: &[String],
        auth: &aos_nix_cache::AuthOptions,
        no_skip: bool,
        printer: &aos_cli_ui::output::Printer,
    ) -> Result<super::static_upload::StaticOriginUploadReport> {
        if collect_static_surface(directory)? != surface {
            bail!("prepared registry publication surface changed before upload");
        }
        super::static_upload::upload_static_origin_to_all(
            directory,
            destinations,
            auth,
            no_skip,
            printer,
        )
        .await
    }
}


#[cfg(test)]
mod tests;
