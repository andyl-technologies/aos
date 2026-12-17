//! Non-deleting L0 WAL to L1 Prolly labeled-multimap compactor, retention
//! engine, and `Snapshot`/`Timestamp` signing authority (`terrane-compact`,
//! `Terrane.Programs.compactor`).
//!
//! # Structural no-delete guarantee
//!
//! `terrane-compact` opens its object store strictly in
//! [`terrane_store::OpenMode::CreateSwap`] via the 9-step
//! [`terrane_store::probe_create_swap`] probe and never issues `DELETE`
//! requests. All reclamation belongs exclusively to `terrane-gc`.
//!
//! # Module map
//!
//! - [`error`]: [`CompactError`] covering key separation, lease fencing, store
//!   capability checks, and compaction errors.
//! - [`engine`]: [`Compactor`], [`CompactorConfig`], [`ActiveCompactLease`],
//!   [`CompactReport`], [`CompactorKeys`], and [`load_ed25519_seed`].
//! - [`repack`]: online, non-deleting sparse-pack defragmentation
//!   ([`repack_sparse_packs`], [`RepackConfig`], [`RepackReport`]).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod engine;
pub mod error;
pub mod repack;

pub use engine::{
    ActiveCompactLease, CompactReport, Compactor, CompactorConfig, CompactorKeys,
    DEFAULT_BLOOM_BITS, DEFAULT_LEASE_MARGIN_SECS, DEFAULT_LEASE_TERM_SECS,
    DEFAULT_REPACK_INTERVAL_SECS, DEFAULT_RETENTION_INTERVAL_SECS, DEFAULT_TIMESTAMP_TTL_SECS,
    MAX_BLOOM_BITS, compute_bloom_bits, load_ed25519_seed,
};
pub use error::CompactError;
pub use repack::{DEFAULT_REPACK_THRESHOLD, RepackConfig, RepackReport, repack_sparse_packs};
