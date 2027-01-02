//! Isolated release transactions, canonical entry authoring, and preparation state.
//!
//! This module decomposes atomic registry release authoring into five focused
//! responsibilities:
//! - schema types and the [`RegistryEntryAuthor`] trait in this module;
//! - [`author`] for [`CanonicalRegistryEntryAuthor`];
//! - [`prepare`] for intent/transaction validation and isolated clone preparation;
//! - [`finalize`] for single-commit role-bound signing and static-surface generation;
//! - [`lock`] for the source-clone advisory lock.

mod author;
mod finalize;
mod lock;
mod prepare;

pub use author::CanonicalRegistryEntryAuthor;
pub use prepare::{PrepareRegistryOptions, extract_predecessor_registry_commit_tree};

use std::path::{Path, PathBuf};

use anyhow::Result;
use aos_registry_format::release::RegistryReleaseEntry;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::registry::support;

use super::verify_surface::{RegistryStaticSurfaceFile, RegistrySurfaceDigests};

/// Schema identifier for an atomic registry authoring request.
pub const TRANSACTION_SCHEMA: &str = "aos.registry-release-transaction/v1";
/// Schema identifier for a registry authoring intent before surface review.
pub const INTENT_SCHEMA: &str = "aos.registry-release-intent/v1";
/// Schema identifier for a successfully prepared registry result.
pub const PREPARED_SCHEMA: &str = "aos.prepared-registry-release/v1";

fn is_native_companion(output: &str) -> bool {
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
    /// Primary (first sorted) full anchor pack generated by the shared
    /// lifecycle, when required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_pack: Option<String>,
    /// All full anchor packs generated by the shared lifecycle in sorted order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub full_packs: Vec<String>,
    /// Optimized compressed thin packs generated by the shared lifecycle.
    #[serde(default)]
    pub deltas: Vec<String>,
}

/// Materializes planned entries concurrently without committing or moving a ref.
#[async_trait]
pub trait RegistryEntryAuthor: Send + Sync {
    /// Returns the expected publication metadata for `package` when the author
    /// supports skipping unchanged `(package, version, platform)` groups.
    ///
    /// Returning `None` (the default) disables incremental skipping for that
    /// package so every entry is authored unconditionally.
    fn package_publication(&self, _package: &str) -> Option<&RegistryPackagePublication> {
        None
    }

    /// Returns the active provenance signing key id when the author signs
    /// provenance externally.
    ///
    /// When present, reuse checks require existing or predecessor provenance
    /// statements to be signed by this exact active key id so key rotation
    /// always forces re-signing.
    fn provenance_key_id(&self) -> Option<&str> {
        None
    }

    /// Returns the expected `(nar_hash, nar_size)` for `store_path` when known
    /// from the frozen build report, allowing fail-closed reuse checks to verify
    /// exact NAR identity without invoking Nix.
    fn expected_nar_identity(&self, _store_path: &str) -> Option<(&str, u64)> {
        None
    }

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
    /// Distinct package names may be authored concurrently; entries belonging
    /// to the same package execute in deterministic `(version, platform)`
    /// order. Implementations may update package, store, documentation,
    /// provenance, and transparency files, but must not commit, tag, or upload
    /// anything.
    ///
    /// # Errors
    ///
    /// Returns an error when the planned entry cannot be fully materialized.
    async fn author_entry(
        &self,
        isolated_registry: &Path,
        entry: &RegistryReleaseEntry,
    ) -> Result<()>;

    /// Flushes any batched shared state (such as deduplicated `store/` records
    /// and deterministically ordered transparency-log entries) after all
    /// concurrent entry authoring completes.
    ///
    /// # Errors
    ///
    /// Returns an error when batched registry records fail validation or
    /// atomic persistence.
    fn finish_entries(&mut self, _isolated_registry: &Path) -> Result<()> {
        Ok(())
    }
}
