//! Content-addressed storage primitives for Crucible.
//!
//! `crucible-store` provides the streaming, domain-separated immutable-blob
//! and mutable-reference storage layer shared by `crucible-campaign`,
//! `crucible-daemon`, `crucible-store-s3`, and `crucible-cli`.
//!
//! Module map:
//! - [`content_store`] owns immutable-blob backends, mutable-reference
//!   backends, composition-graph validation, and storage durability contracts.
//! - [`content_envelope`] owns the generic canonical child-bearing object
//!   format used by storage, transfer, and closure walkers without depending
//!   on campaign semantics.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod content_envelope;
pub mod content_store;
pub mod decode_budget;

pub use decode_budget::{BudgetedReader, DecodeBudget, DecodeBudgetError};
