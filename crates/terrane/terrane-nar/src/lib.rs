//! Canonical Nix archive (NAR), Nix base-32, Nix store path, and narinfo
//! codecs for Terrane.
//!
//! This crate is WebAssembly-clean and performs no filesystem, network, or
//! wall-clock I/O. Every module mirrors its Lean 4 specification under
//! `formal/terrane/Terrane/`:
//!
//! # Module map
//!
//! - [`nar`]: strict canonical `nix-archive-1` parser and serializer
//!   (`Terrane.Nar`).
//! - [`base32`]: Nix base-32 digest codec with strict leftover top-bit
//!   validation (`Terrane.Nix.Base32`).
//! - [`store_path`]: validated Nix store path base names and full paths
//!   (`Terrane.Nix.StorePath`).
//! - [`narinfo`]: strict narinfo parser, validation, deterministic signature
//!   fingerprinting, serving rewrite, and signature appending
//!   (`Terrane.Nix.Narinfo`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod base32;
pub mod nar;
pub mod narinfo;
pub mod store_path;

pub use nar::{
    Lit, NarDigestSummary, NarStreamError, deserialize, encode, parse, serialize,
    serialize_nar_stream, validate_nar_stream,
};
pub use narinfo::{Facts, Line, Narinfo, Problem};
pub use store_path::{DEFAULT_STORE_DIR, StorePath};
