//! Portable core primitives and algorithms for Terrane.
//!
//! This crate implements the WebAssembly-clean core of the Terrane formal
//! specification without performing filesystem or network I/O. Every module
//! corresponds directly to its Lean 4 specification module under
//! `formal/terrane/Terrane/`.
//!
//! # Module map
//!
//! - [`base`]: digests, object kinds, content references, validated entry and
//!   protocol names, and paths (`Terrane.Base`).
//! - [`ident`]: domain-separated BLAKE3 object and sealed-file identifiers,
//!   BLAKE3 XOF, SHA-256, and strict lowercase hex/digest parsing
//!   (`Terrane.Ident`, `Terrane.Blake3`, `Terrane.Sha256`).
//! - [`chunker`]: FastCDC gear-hash chunker and production gear table
//!   (`Terrane.Chunker`, `Terrane.Format.Gear`).
//! - [`content`]: chunked file manifests, verified storage/read/range-read,
//!   and generic hash/codec traits (`Terrane.Content`).
//! - [`tree`]: canonical filesystem trees and path edits (`Terrane.Tree`).
//! - [`prolly`]: stateless Prolly directory shaping and production boundary
//!   rule (`Terrane.Prolly`, `Terrane.Format.TreeId`).
//! - [`algebra`]: pure tree `diff`, `apply`, and three-way `merge`
//!   (`Terrane.Algebra`).
//! - [`history`]: acyclic commit graphs, O(V + E) ancestry/merge-base
//!   computation, folding, and blame (`Terrane.History`).
//! - [`refs`]: ref names, compare-and-swap validation, retirement tracking,
//!   and lost-reply reconciliation (`Terrane.Refs`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod algebra;
pub mod base;
pub mod chunker;
pub mod content;
pub mod history;
pub mod ident;
pub mod prolly;
pub mod refs;
pub mod tree;

pub use base::{
    ContentRef, Digest, EntryName, Kind, NameError, Path, Utf8Name, valid_name, valid_utf8,
    valid_utf8_name,
};
