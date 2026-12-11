//! Unified two-mark catalog garbage collection protocol wrapper and
//! lease-fenced collector engine for Terrane (`Terrane.Collect.Catalog`,
//! `Terrane.Collect.Check`).
//!
//! # Module map
//!
//! - [`error`]: [`GcError`] covering lease contention, monotonic fencing
//!   expiry, Phase 1 mark budget exhaustion, catalog decode failures, and store
//!   errors.
//! - [`protocol`]: thin re-exports of the verified pure state machine in
//!   [`terrane_catalog::gc_model`] (`CatalogTiming`, `CatalogState`,
//!   `CatalogEvent`, `CatalogMark`, `Refusal`, `catalog_apply`), plus
//!   trace-level [`Input`] and reachability helpers.
//! - [`mod@check`]: executable guard checker (`check`, `compute_mark`,
//!   `replay`, `replay_inputs`, `ObjectGraph`).
//! - [`runner`]: production [`Collector`], [`GcConfig`], [`ActiveLease`], and
//!   [`GcReport`] implementing `gc/lease` fencing, two-phase mark, two-phase
//!   pack & `StoredMeta` GC, normal & evidence-based quarantined WAL deletion,
//!   manifest reclamation, safe token-recall draining, and stale probe cleanup.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod check;
pub mod error;
pub mod protocol;
pub mod runner;

pub use check::{ObjectGraph, check, compute_mark, replay, replay_inputs, resolve_input};
pub use error::GcError;
pub use protocol::{
    ActiveReader, ActiveWriter, CatalogEvent, CatalogMark, CatalogState, CatalogTiming,
    DEFAULT_VARIANT_TTL, Input, Pack, Refusal, StoredManifest, StoredMeta, StoredWal,
    accepted_manifests_in, catalog_apply, catalog_variant_objects, closure_bounded,
    domain_variants, effective_recalls_for, is_evictable, latest_accepted_manifest_in,
    manifest_live, max_epoch_in, readable_objects, resolvable_in, resolvable_objects,
    uncompacted_valid_wal,
};
pub use runner::{ActiveLease, Collector, GcConfig, GcReport};
