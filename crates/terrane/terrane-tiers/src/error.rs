//! Error types for tiered content reads and writes.

use terrane_store::StoreError;
use thiserror::Error;

/// Failure returned by a cache tier or home store operation in `terrane-tiers`.
#[derive(Debug, Error)]
pub enum TierError {
    /// Underlying object store failure.
    #[error(transparent)]
    Store(#[from] StoreError),

    /// Underlying `terrane-sdk` client failure.
    #[error(transparent)]
    Sdk(#[from] terrane_sdk::Error),

    /// Filesystem I/O failure in a local cache tier.
    #[error("tier I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// A `rustix` syscall failed inside a local cache tier.
    #[error("tier syscall `{operation}` failed with errno {code}")]
    Errno {
        /// Syscall name.
        operation: &'static str,
        /// Raw errno code.
        code: i32,
    },

    /// Attempted to write directly to a read-only cache tier (`writable == false`).
    #[error("tier is read-only and refuses writes")]
    ReadOnlyTier,

    /// Blob exceeds the cache tier's configured single-blob or total byte cap.
    #[error("blob size {size} exceeds tier limit {max_bytes}")]
    BlobTooLarge {
        /// Size of the rejected blob in bytes.
        size: u64,
        /// Configured tier limit in bytes.
        max_bytes: u64,
    },

    /// Home store rejected or failed to persist a write.
    #[error("home store write failed: {message}")]
    HomeUnavailable {
        /// Diagnostic detail.
        message: String,
    },
}
