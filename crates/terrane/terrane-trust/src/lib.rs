//! Disclosure domain isolation, commit trust selectors, verified commit stores,
//! and filtered tree views for Terrane.
//!
//! This crate is WebAssembly-clean and performs no filesystem or network I/O.
//!
//! # Module map
//!
//! - [`error`]: [`TrustError`] for signature verification and history errors.
//! - [`domains`]: [`Shelf`], [`DomainStore`], O(V + E) [`resolves`] and
//!   [`closure`], [`fold_members`], and non-interfering [`observe`]
//!   (`Terrane.Domains`).
//! - [`trust`]: [`Origin`], [`Selector`], [`TrustHistory`], and O(V + E)
//!   [`CompiledSelector`] checking both `introduced` and `carried_by`
//!   (`Terrane.Trust`).
//! - [`view`]: [`VerifiedCommitStore`], Merkle-pruned [`blame_origin`], and
//!   single-pass bottom-up canonical [`view_tree`] (`Terrane.Trust.View`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod domains;
pub mod error;
pub mod trust;
pub mod view;

pub use domains::{
    Answer, DomainStore, Query, Shelf, answer, closure, fold_members, observe, resolves,
};
pub use error::TrustError;
pub use trust::{
    CompiledSelector, Origin, Selector, TrustCommit, TrustHistory, TrustKey, view_items,
};
pub use view::{
    VerifiedCommitStore, blame_origin, blame_tree_origins, entry_at, filter_entries, filter_node,
    shallow, tree_view, trust_history_from_ancestors, view_tree,
};
