//! Verified content cache tier stack for Terrane (`Terrane.Tiers`).
//!
//! # Module map
//!
//! - [`error`]: [`TierError`] for cache-tier and home-store failures.
//! - [`model`]: pure specification model ([`Tier`], [`TierState`],
//!   [`read_through`], [`read`], [`read_fill`], [`write()`], [`read_wal`],
//!   [`resolve_catalog`], [`append_wal`], [`Blake3Hash`], [`PlainHash`])
//!   matching `Terrane.Tiers`.
//! - [`stack`]: async production stack ([`BlobTier`], [`HomeStore`],
//!   [`MemoryBlobTier`], [`FsBlobTier`], [`SdkHomeStore`], [`PackHomeStore`],
//!   [`TieredReader`], [`TieredWriter`]).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod error;
pub mod model;
pub mod stack;

pub use error::TierError;
pub use model::{
    Blake3Hash, DigestHash, PlainHash, Tier, TierState, append_wal, home_put, read, read_fill,
    read_through, read_wal, resolve_catalog, verified, write,
};
pub use stack::{
    BlobTier, DEFAULT_FS_TIER_MAX_BLOB_BYTES, DEFAULT_FS_TIER_MAX_BYTES,
    DEFAULT_MEMORY_TIER_MAX_BYTES, FsBlobTier, HomeStore, MemoryBlobTier, PackHomeStore,
    SdkHomeStore, TieredReader, TieredWriter,
};
