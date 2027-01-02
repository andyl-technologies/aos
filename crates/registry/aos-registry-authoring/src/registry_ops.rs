//! Registry management operations (`apr` / `apm registry`).
//!
//! This module implements the producer-side `apr` command surface for
//! maintaining AOS package registries. A registry is a git repository
//! (SHA-256 object format) whose working tree holds `registry.toml`,
//! per-package metadata under `packages/<letter>/<name>.toml`, closure
//! adjacency lists under `closures/`, and the committed signing-key roster
//! `keys.toml`. Commands operate on local authoring clones stored at
//! `~/.local/share/apm/registries/<name>/`.
//!
//! The subcommand families map onto the registry git workflow as follows:
//!
//! - **Lifecycle**: [`create`] initializes a new authoring clone;
//!   [`local_registries`] and [`authoring_clone_precious`] support
//!   `apr list`/`apr remove` over clones that have no consumer config.
//! - **Publishing**: [`publish()`] introspects a Nix store path and records it
//!   in package TOML and `store/` realisation records for every
//!   closure member; [`unpublish`] removes packages, versions, or platform
//!   entries. Both commit the change (optionally SSH-signed) unless
//!   `--no-commit` is given. [`run_store`] maintains the realisation graph
//!   directly (bless/revoke/verify/backfill).
//! - **Query and integrity**: [`show`], [`packages`], [`verify`] (closure
//!   consistency), and [`validate`] (cache reachability over HTTP).
//! - **Git workflow**: [`status`], [`log`], [`diff`], [`run_branch`],
//!   [`push`], [`pull`], and [`merge`] wrap git in the registry clone.
//!   Network transports keep the host git configuration visible while all
//!   other operations run hermetically via `libgit2` (see `registry_ops::git`).
//! - **Releases**: [`release()`] / [`release_registry_tree`] create the signed
//!   semver release tag and generate full/delta pack artifacts for the
//!   static dumb-HTTP origin; [`tag`] and [`sign`] manage signed tags
//!   directly.
//! - **Channels**: [`run_channel`] initializes and advances 256-partition
//!   rollout channels whose partitions are signed tag payloads stored under
//!   `.git/channels/`.
//! - **Keys and trust**: [`run_keys`] manages the committed `keys.toml`
//!   roster (generate/register/add/retire, including re-signing tags after
//!   a retirement); [`run_trust`] manages the consumer-side pinned trust
//!   store.
//! - **Distribution**: [`run_cache`] generates and uploads the static Nix
//!   binary cache; [`run_origin`] uploads the static git origin files;
//!   [`run_web`] generates and uploads the static no-JS web surface.
//!
//! After any operation that adds commits or moves refs, the static
//! dumb-HTTP object store metadata is refreshed so plain-file origins stay
//! cloneable.

mod attestation;
mod cache_validation;
mod channels;
mod config;
mod distribution;
mod git;
mod images;
mod inventory_publish;
mod lifecycle;
mod lock;
mod metadata;
mod native_artifacts;
mod output_evidence;
pub(crate) use output_evidence::{OutputEvidenceTarget, publish_output_evidence_with_batch};
mod provenance;
mod publication_inventory;
mod publish;
mod query;
mod release;
mod signing;
mod staging;
mod store_commands;
mod store_paths;
mod tags;
#[cfg(test)]
pub(crate) mod test_support;
mod trust;
mod unpublish;
mod workflow;

pub use cache_validation::validate;
pub use channels::run_channel;
pub use config::local_registry_name;
pub(crate) use config::registry_content_addressed;
pub use distribution::{run_cache, run_origin, run_web};
pub(crate) use git::{
    refresh_registry_object_store, semver_tag_versions, validate_canonical_release_registry_index,
};
pub use lifecycle::{
    InitialRoster, LocalRegistry, authoring_clone_precious, create, local_registries,
};
pub(crate) use lock::RegistryPublishLock;
pub(crate) use metadata::record_named_output;
pub(crate) use native_artifacts::{NativeDocumentsInput, publish_native_documents_with_batch};

/// Identifies one package version on a target platform within a registry.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PackageCoordinate<'a> {
    /// Package name within the registry catalog.
    pub name: &'a str,
    /// Package version string.
    pub version: &'a str,
    /// Target Nix/AOS platform identifier.
    pub platform: &'a str,
}

pub(crate) use provenance::{
    PackageProvenanceTransparencyLogBody, PackageProvenanceTransparencySource,
    PackageProvenanceTransparencyStatement, PendingTransparencyRecord, TransparencyLogBatch,
    require_active_registry_key, validate_external_provenance_signer,
};
pub(crate) use publish::{
    BatchAuthoringContext, CanonicalNamedOutput, CanonicalReleaseEntry, RegistryPublishTarget,
    preload_canonical_release_entries, publish_canonical_named_output_with_batch,
    publish_canonical_release_entry_with_batch,
};
pub use publish::{PublishRequest, publish};
pub use query::{packages, show, verify};
pub use release::{
    ContainerReleaseAttachment, ReleaseReport, ReleaseRequest, ReleaseStorePublish,
    ReleaseTreeOptions, load_container_release_attachment, release, release_registry_tree,
};
pub use staging::run_stage;
pub use store_commands::run_store;
pub(crate) use store_paths::StoreQueries;
pub(crate) use tags::release_commit;
pub use tags::{sign, tag};
pub use trust::{run_keys, run_trust};
pub use unpublish::{UnpublishRequest, unpublish};

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    aos_core::digest::sha256_hex(bytes)
}
pub use workflow::{commit_changes, diff, log, merge, pull, push, run_branch, run_change, status};
