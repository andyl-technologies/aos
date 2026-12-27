//! Pure contracts and offline verification for canonical AOS releases.
//!
//! This crate defines the signed data that crosses the release pipeline's
//! trust boundaries. It performs no filesystem, process, network, clock, or
//! key-provider I/O, so producers, the Hub, native clients, Workers, and
//! offline verifiers can share the same fail-closed interpretation.
//!
//! # Module map
//!
//! - [`canonical`] parses strict JSON and produces canonical bytes.
//! - [`digest`] defines typed, domain-separated SHA-256 identities.
//! - [`platform`] defines the closed package and image matrix.
//! - [`advisory`] defines the canonical release advisory-disposition contract.
//! - [`artifact`] defines immutable bundle members and relationships.
//! - [`catalog`] defines the canonical signed release catalog
//!   (`aos.release.catalog/v1`) published at
//!   `releases/<class>/<version>/release-catalog.json`.
//! - [`registry`] classifies registry identities, tiers, and channel kinds.
//! - [`pcr_policy`] defines measured-boot TPM PCR policy and `.pcrsig` wire contracts.
//! - [`plan`] freezes release intent, publication surfaces, and destinations
//!   before build effects begin.
//! - [`artifact_profile`] binds baked client settings to the release registry.
//! - [`manifest`] binds finalized artifacts to the frozen plan.
//! - [`evidence`] records public test results and qualification reports.
//! - [`qualification`] defines the shared contract: typed scopes, assurance
//!   claims, destination profiles, change scope, and fixed admission limits.
//! - [`release_tests`] expands the tests each destination requires and
//!   checks their results.
//! - [`qualification_admission`] defines signed ring and completion approvals
//!   and independent reviews for one destination.
//! - [`fitness`] validates signed environment-exercise attestations.
//! - [`profile_override`] validates threshold-signed soak and ring relaxations.
//! - [`inventory`] validates the Nix-derived four-target package inventory.
//! - [`signing`] defines role-bound signing requests and responses.
//! - [`multiparty`] defines asynchronous multi-party threshold signing requests
//!   and signature shares.
//! - [`state`] defines the append-only, per-destination release journal.
//! - [`receipt`] binds publication, qualification, and channel operations on
//!   Hub and static surfaces.
//! - [`validation`] provides shared RFC 3339 UTC and structural validators.
//! - [`verify`] verifies complete release values, captured bundle bytes, and
//!   journals.
//!
//! # How the pieces fit
//!
//! A release starts from a [`plan::ReleasePlan`] that embeds the
//! [`qualification::QualificationContract`]. The contract's destination table
//! selects a profile for each `<surface>/<channel>` destination; the plan
//! freezes each destination's gates, soak, and rollout rings. The build
//! produces a [`manifest::ReleaseManifestV1`]; publication, qualification, and
//! channel operations append [`state::JournalEntry`] records whose
//! per-destination state [`verify::verify_journal`] recomputes. Fitness
//! attestations and profile overrides are separately signed inputs checked
//! against the destination's profile at publication time.

#![forbid(unsafe_code)]

#[cfg(any(test, feature = "test-support"))]
extern crate self as aos_release_format;

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

#[cfg(test)]
mod assurance_tests;

#[cfg(test)]
mod native_adapter_matrix_tests;

pub mod advisory;
pub mod artifact;
pub mod artifact_profile;
pub mod build;
pub mod catalog;
pub use aos_core::{digest, json as canonical, version};
mod crypto;
pub mod fitness;
pub mod inventory;
pub mod manifest;
pub mod multiparty;
pub mod pcr_policy;
pub mod plan;
pub mod platform;
pub mod profile_override;
pub mod qualification;
pub mod qualification_admission;
pub mod qualification_document;
pub mod qualification_io;
pub use qualification_io as evidence;
pub mod receipt;
pub mod record;
pub mod registry;
pub mod release_tests;
pub mod sbom;
pub mod signing;
pub mod state;
pub mod tuf;
pub mod validation;
pub mod verify;

pub use digest::Sha256Digest;

/// Schema for release plans with surfaces, destinations, and profiles.
pub const RELEASE_PLAN: &str = "aos.release.plan/v1";

/// Schema identifier for the finalized release-manifest contract.
///
/// Manifests carry no build-phase test results: assembly checks the build
/// report, advisory disposition, and repeat-build policy directly and refuses
/// to produce a manifest when any of them fails. Version 1 manifests, which
/// carried such results, are no longer accepted.
pub const RELEASE_MANIFEST_V2: &str = "aos.release.manifest/v2";

/// Schema identifier for per-destination journal entries.
pub const RELEASE_JOURNAL_ENTRY: &str = "aos.release.journal-entry/v1";
