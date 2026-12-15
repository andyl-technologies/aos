//! Shared cache content storage, canonical sorted-directory entry helpers,
//! and hex/line codecs for Terrane cache surfaces.
//!
//! All modules mirror `formal/terrane/Terrane/Cache/{Layout,Store}.lean`.
//! Legacy mutable-tree `.terrane/used` side-file retention (`side.rs` and
//! `retention.rs`) is retired; unified compaction-driven retention lives in
//! `terrane_catalog::retention`.
//!
//! # Module map
//!
//! - [`layout`]: [`CacheContents`], [`InMemoryContents`], [`StoredContents`],
//!   canonical sorted-entry helpers (`find_entry`, `insert_entry`,
//!   `erase_entry`), and hex/line codecs.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod layout;

pub use layout::{
    CacheContents, InMemoryContents, StoredContents, blake3_hex, erase_entry, find_entry,
    insert_entry, is_hex, lines, sha256_hex, unlines, valid_hash,
};
