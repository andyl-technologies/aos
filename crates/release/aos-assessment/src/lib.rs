//! Pure deterministic package update and vulnerability assessment engine for AOS.
//!
//! This crate is **I/O-free and wasm-clean**: it performs no network,
//! filesystem, database, Git, clock, or credential I/O. Both local
//! `aos maintain` workflows and hosted AOS Hub deployments (native server and
//! Cloudflare Worker) evaluate identical frozen inputs through this crate and
//! produce byte-identical canonical assessments.
//!
//! # Module map
//!
//! - [`model`] defines validated timestamps, profiles, declarative security
//!   identities, advisory records, upstream candidates, coverage states, and
//!   reviewed security dispositions.
//! - [`ranges`] compares package versions against semver, numeric, and
//!   advisory range bounds without falling back to ambiguous lexical ordering.
//! - [`providers`] parses upstream release/tag feeds (GitHub, Go) and
//!   vulnerability feeds (OSV, NVD, CISA KEV) into normalized records.
//! - [`evaluator`] deterministically reduces a frozen [`evaluator::AssessmentInput`]
//!   into a canonical [`evaluator::PackageAssessmentV1`] with explicit coverage
//!   accounting and content-addressed identity.
//! - [`policy`] evaluates automation exit policy (`--fail-on`) over an
//!   immutable assessment result.
//! - [`bundle`] defines portable offline-reproducible evidence bundles
//!   ([`bundle::AssessmentBundleV1`]) and update handoff intents
//!   ([`bundle::UpdateIntentV1`]).

#![forbid(unsafe_code)]

pub mod bundle;
pub mod evaluator;
pub mod model;
pub mod policy;
pub mod providers;
pub mod ranges;

/// Schema identifier for canonical package assessment results.
pub const PACKAGE_ASSESSMENT_V1: &str = "aos.package-assessment/v1";

/// Schema identifier for portable offline assessment bundles.
pub const ASSESSMENT_BUNDLE_V1: &str = "aos.assessment-bundle/v1";

/// Schema identifier for portable update handoff intents.
pub const ASSESSMENT_UPDATE_INTENT_V1: &str = "aos.assessment-update-intent/v1";

/// Standard non-zero exit code emitted when `--fail-on` policy conditions match.
pub const POLICY_FAILURE_EXIT_CODE: i32 = 20;
