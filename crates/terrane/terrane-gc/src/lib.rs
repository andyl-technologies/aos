//! Two-mark garbage collection protocol state machine and lease-fenced
//! collector engine for Terrane (`Terrane.Collect`).
//!
//! # Module map
//!
//! - [`error`]: [`GcError`] covering lease contention, monotonic fencing
//!   expiry, Phase 1 mark budget exhaustion, and store errors.
//! - [`protocol`]: pure protocol state, [`Timing`] (`Timing::standard`,
//!   `Timing::is_valid`, `Timing::mark_budget`), [`CollectState`], [`Event`],
//!   [`Input`], [`Refusal`], and [`apply`] (`Terrane.Collect.Protocol`).
//! - [`mod@check`]: O(V + E) [`closure_bfs`], [`check()`], [`resolve_input`], and
//!   [`replay`] (`Terrane.Collect.Check`).
//! - [`runner`]: production [`Collector`], [`GcConfig`], [`ActiveLease`], and
//!   [`GcReport`] implementing lease-margin fencing, orphan tombstone sweep,
//!   2-phase Mark, sequential `Spare` tracking, `.idx -> .pack -> gc/trash`
//!   delete ordering, and class-preserving pack compaction.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod check;
pub mod error;
pub mod protocol;
pub mod runner;

pub use check::{ObjectGraph, check, closure_bfs, listed_roots, replay, resolve_input};
pub use error::GcError;
pub use protocol::{
    CollectState, Event, Input, MarkSnapshot, PackRecord, RefState, Refusal, Timing, WriterSession,
    apply, expects_ref, is_spare, is_young, readable, readable_objects, resolvable,
    resolvable_objects, waited,
};
pub use runner::{ActiveLease, Collector, GcConfig, GcReport};
