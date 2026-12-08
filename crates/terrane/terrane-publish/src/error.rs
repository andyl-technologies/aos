//! Error types for Terrane commit publication.

use terrane_format::FormatError;
use terrane_pack::PackRefusal;
use terrane_store::StoreError;
use thiserror::Error;

/// Failure returned during pack sharding or commit publication.
#[derive(Debug, Error)]
pub enum PublishError {
    /// Underlying object store error.
    #[error(transparent)]
    Store(#[from] StoreError),

    /// Wire format encoding/decoding failure.
    #[error(transparent)]
    Format(#[from] FormatError),

    /// Pack framing or validation refusal.
    #[error("pack build refused: {0}")]
    Pack(#[from] PackRefusal),

    /// The writer's commit window expired before the ref swap could land
    /// (measured by suspend-aware `CLOCK_BOOTTIME` and/or server `store_now`).
    #[error(
        "publish session window expired ({clock}): elapsed {elapsed_secs}s exceeds window {window_secs}s"
    )]
    WindowExpired {
        /// Which clock detected expiration (`"boottime"` or `"store_now"`).
        clock: &'static str,
        /// Elapsed seconds observed on that clock.
        elapsed_secs: u64,
        /// Configured commit window in seconds.
        window_secs: u64,
    },

    /// The target ref moved or was created concurrently before the swap landed.
    #[error("ref swap conflict: target ref moved concurrently")]
    RefConflict,

    /// No authoritative store clock (`store_now` from `has`, ref `GET`, or pack
    /// upload) was anchored before attempting `swapRef`.
    #[error("cannot issue swapRef without an authoritative store_now timestamp")]
    MissingStoreClock,

    /// Incrementing the ref's monotonic sequence number would overflow `u64::MAX`.
    #[error("ref sequence number reached u64::MAX and cannot be incremented")]
    SequenceOverflow,

    /// An object payload did not match its declared identifier or kind.
    #[error("object `{id}` failed digest or kind validation")]
    InvalidObject {
        /// Human-readable identifier description.
        id: String,
    },

    /// The store is opened read-only and cannot accept a publish session.
    #[error("cannot publish to a read-only store")]
    ReadOnlyStore,

    /// A fault-injection hook intentionally aborted execution at step `step`.
    #[error("injected crash after step {step}")]
    InjectedCrash {
        /// Zero-based step index where the crash occurred.
        step: usize,
    },
}
