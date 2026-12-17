//! Error types for the `terrane-compact` daemon and compaction engine.

use terrane_catalog::CatalogError;
use terrane_format::FormatError;
use terrane_store::StoreError;
use thiserror::Error;

/// Failure returned by [`crate::engine::Compactor`] or key/config loading.
#[derive(Debug, Error)]
pub enum CompactError {
    /// Underlying object store failure.
    #[error(transparent)]
    Store(#[from] StoreError),

    /// Canonical format encoding/decoding failure.
    #[error(transparent)]
    Format(#[from] FormatError),

    /// Catalog encoding, validation, or signing failure.
    #[error(transparent)]
    Catalog(#[from] CatalogError),

    /// Local I/O error while reading key or config files.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Store does not provide `CreateSwap` capability (failed 9-step probe).
    #[error("store lacks CreateSwap capability required by terrane-compact")]
    UnsupportedStoreMode,

    /// Invalid compactor configuration or separated-key violation.
    #[error("invalid compactor configuration: {reason}")]
    InvalidConfig {
        /// Diagnostic reason.
        reason: &'static str,
    },

    /// `STORE` descriptor record is missing from the bucket.
    #[error("STORE record is missing")]
    MissingStoreRecord,

    /// `STORE` UUID rotated mid-cycle (e.g., due to `terrane restore`).
    #[error("STORE UUID changed during compaction; aborting immediately")]
    StoreUuidRotated,

    /// Another compactor holds an unexpired `<domain>/leases/compact` lease.
    #[error("compaction lease for `{domain}` is held by `{holder}` until {expiry}")]
    LeaseHeldByOther {
        /// Rendered domain name.
        domain: String,
        /// Current lease holder identity.
        holder: String,
        /// Current lease expiry timestamp in seconds.
        expiry: u64,
    },

    /// Compare-and-swap on `<domain>/leases/compact` lost to a peer compactor.
    #[error("compaction lease compare-and-swap lost to a concurrent compactor")]
    LeaseLost,

    /// Monotonic `CLOCK_BOOTTIME` fencing deadline reached before commit.
    #[error("compaction lease fencing deadline reached; aborting commit")]
    LeaseFencingExpired,

    /// Immutable L1 manifest slot was already claimed by another writer.
    #[error("L1 manifest slot ({epoch}, {seq}) already exists")]
    ManifestSlotTaken {
        /// Compactor lease epoch.
        epoch: u64,
        /// Manifest sequence number.
        seq: u64,
    },

    /// A listed historical L1 manifest vanished before it could be loaded
    /// (for example, reclaimed concurrently by `terrane-gc`); callers may retry.
    #[error("listed L1 manifest `{key}` vanished before load")]
    ManifestVanished {
        /// Canonical store key of the vanished manifest.
        key: String,
    },

    /// Existing L1 catalog state failed cryptographic or structural
    /// verification (e.g. manifest equivocation, missing hotcache/shard, or
    /// digest mismatch); compaction aborts fail-closed.
    #[error("existing L1 catalog state failed verification: {detail}")]
    CorruptCatalogState {
        /// Diagnostic failure detail.
        detail: String,
    },
}
