//! Error types for the Terrane unified catalog garbage collector engine.

use terrane_catalog::CatalogError;
use terrane_format::FormatError;
use terrane_pack::PackRefusal;
use terrane_store::StoreError;
use thiserror::Error;

/// Failure returned by [`crate::runner::Collector`] during a collection cycle.
#[derive(Debug, Error)]
pub enum GcError {
    /// Underlying object store failure.
    #[error(transparent)]
    Store(#[from] StoreError),

    /// Canonical format decoding/encoding failure.
    #[error(transparent)]
    Format(#[from] FormatError),

    /// Catalog decoding or validation failure.
    #[error(transparent)]
    Catalog(#[from] CatalogError),

    /// Pack framing or verification refusal.
    #[error("pack refusal: {0}")]
    Pack(#[from] PackRefusal),

    /// The store was opened without full `ReadWrite` capability.
    #[error("store is not opened ReadWrite; garbage collection requires ReadWrite mode")]
    ReadOnlyStore,

    /// Configured [`crate::protocol::CatalogTiming`] violates `CatalogTiming::is_valid`
    /// (`max(writer_ttl, reader_ttl) + 2 * list_lag < grace`).
    #[error("collector timing constants are invalid")]
    InvalidTiming,

    /// Collector configuration parameters (holder, lease term, or safety margin) are invalid.
    #[error("invalid collector configuration: {reason}")]
    InvalidConfig {
        /// Diagnostic reason.
        reason: &'static str,
    },

    /// The `STORE` descriptor record is missing from the bucket.
    #[error("STORE record is missing")]
    MissingStoreRecord,

    /// Another active collector currently holds an unexpired lease on this store.
    #[error("gc/lease is held by `{holder}` until {expiry}")]
    LeaseHeldByOther {
        /// Current lease holder name.
        holder: String,
        /// Current lease expiry timestamp in seconds.
        expiry: u64,
    },

    /// A concurrent collector raced and won the `gc/lease` compare-and-swap.
    #[error("gc/lease compare-and-swap lost to a concurrent collector")]
    LeaseLost,

    /// The monotonic `CLOCK_BOOTTIME` fencing deadline was reached before a
    /// destructive operation could be issued; the collector fenced itself off.
    #[error("lease fencing deadline reached; aborting destructive step")]
    LeaseFencingExpired,

    /// Phase 1 (Root Snapshot) of Mark exceeded `CatalogTiming::mark_budget`
    /// and was aborted to preserve listing and grace invariants.
    #[error("mark Phase 1 exceeded mark_budget ({elapsed_secs}s >= {budget_secs}s)")]
    MarkBudgetExceeded {
        /// Observed Phase 1 duration in seconds.
        elapsed_secs: u64,
        /// Strict upper bound (`CatalogTiming::mark_budget`).
        budget_secs: u64,
    },

    /// A reachable object referenced by a live manifest or WAL could not be
    /// loaded or verified.
    #[error("missing or corrupted reachable object `{id}` during Phase 2 mark walk")]
    MissingReachableObject {
        /// Digest text of the missing object.
        id: String,
    },

    /// A listed catalog or collector metadata object was missing, corrupt, or
    /// failed digest verification during mark; collection aborts fail-closed.
    #[error("corrupt or missing store object `{key}` during mark: {detail}")]
    CorruptStoreObject {
        /// Canonical store key that failed verification.
        key: String,
        /// Diagnostic failure detail.
        detail: String,
    },
}
