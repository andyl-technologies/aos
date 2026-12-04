//! Canonical wire formats, tree codecs, commit signing, store keys, and records for Terrane.
//!
//! This crate is WebAssembly-clean and performs no filesystem or network I/O.
//! Every module implements its corresponding Lean 4 specification module under
//! `formal/terrane/Terrane/Format/` (plus `Terrane.Domains.Domain`).
//!
//! # Module map
//!
//! - [`error`]: [`FormatError`] describing all layout, signing, key, and tree-loading refusals.
//! - [`domain`]: disclosure [`Domain`] values (`public` and `private/<name>`) (`Terrane.Domains`).
//! - [`manifest`]: CBOR file manifest encoding and production content store helpers
//!   (`Terrane.Format.Manifest`).
//! - [`node`]: CBOR Prolly directory node encoding and decoding (`Terrane.Format.Node`).
//! - [`tree_id`]: bottom-up Prolly tree node generation and root identifiers
//!   (`Terrane.Format.TreeId`).
//! - [`tree_load`]: streaming canonical tree verification and loading
//!   (`Terrane.Format.TreeLoad`).
//! - [`commit`]: CBOR commit encoding, signing preimage, [`commit::SignatureScheme`], and strict
//!   RFC 8032 [`commit::Ed25519StrictScheme`] (`Terrane.Format.Commit`).
//! - [`ref_record`]: CBOR ref record encoding and decimal HTTP entity tags
//!   (`Terrane.Format.RefRecord`).
//! - [`keys`]: store key grammar, request key classes, and exact round-trip parser
//!   (`Terrane.Format.Keys`).
//! - [`key_listing`]: domain/refs/packs/trash/logs listing prefixes and delimiter filtering
//!   (`Terrane.Format.KeyListing`).
//! - [`records`]: `STORE`, `gc/lease`, tombstones, ref log entries, collector lease decisions,
//!   and restore planning (`Terrane.Format.Records`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod commit;
pub mod domain;
pub mod error;
pub mod key_listing;
pub mod keys;
pub mod manifest;
pub mod node;
pub mod records;
pub mod ref_record;
pub mod tree_id;
pub mod tree_load;

pub use domain::Domain;
pub use error::FormatError;
