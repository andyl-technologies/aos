//! Terrane formal-specification conformance test support.
//!
//! Provides deterministic vector discovery under `formal/terrane/vectors/`,
//! program-table loading from `vectors/programs/table.expected.json`,
//! canonical JSON comparison with readable diffs, and shared JSON translators
//! matching `formal/terrane/Reference/{Tree,Content}.lean`.
//!
//! # Module map
//!
//! - [`vectors`]: vector discovery, [`ProgramTable`], and canonical JSON assertions.
//! - [`tree_json`]: shared name, path, digest, content-ref, tree-node, and
//!   SplitMix64 byte/profile JSON helpers.
//! - [`history_json`]: shared commit-graph and ref-record JSON helpers.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod history_json;
pub mod tree_json;
pub mod vectors;

pub use vectors::{
    ConformanceError, ProgramEntry, ProgramTable, VectorPair, assert_json_eq, canonicalize_json,
    discover_vectors, load_program_table, vectors_root,
};
