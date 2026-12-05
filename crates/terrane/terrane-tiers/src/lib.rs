//! Verified content cache tier stack for Terrane (`Terrane.Tiers`).
//!
//! # Module map
//!
//! - [`error`]: [`TierError`] for cache-tier and home-store failures.
//! - [`model`]: pure specification model (`Tier`, `TierState`, `read_through`,
//!   `read`, `read_fill`, `write`, `read_ref`, `swap_ref`, `Blake3Hash`,
//!   `PlainHash`) matching `Terrane.Tiers`.
//! - [`stack`]: async production stack ([`BlobTier`], [`HomeStore`],
//!   [`MemoryBlobTier`], [`FsBlobTier`], [`PackHomeStore`], [`TieredReader`],
//!   [`TieredWriter`]).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod error;
pub mod model;
pub mod stack;

pub use error::TierError;
pub use model::{
    Blake3Hash, DigestHash, PlainHash, Tier, TierState, home_put, read, read_fill, read_ref,
    read_through, swap_ref, verified, write,
};
pub use stack::{
    BlobTier, FsBlobTier, HomeStore, MemoryBlobTier, PackHomeStore, TieredReader, TieredWriter,
};
