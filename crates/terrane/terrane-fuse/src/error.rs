//! Error types for `terrane-fuse`.

use std::io;

use terrane_index::IndexError;
use terrane_sdk::host_cache::HostCacheError;
use thiserror::Error;

/// Failure returned while loading an index, framing FUSE packets, registering
/// passthrough backings, or serving `/dev/fuse`.
#[derive(Debug, Error)]
pub enum FuseError {
    /// Structural index loading, fs-verity enforcement, or validation failed via `terrane-sdk`.
    #[error(transparent)]
    Sdk(#[from] terrane_sdk::Error),

    /// Structural index validation failed (or entry 0 is not a directory).
    #[error("invalid structural index: {0}")]
    Index(#[from] IndexError),

    /// Malformed or truncated FUSE wire frame read from `/dev/fuse`.
    #[error("invalid FUSE wire message: {detail}")]
    Protocol {
        /// Reason the wire frame was rejected.
        detail: &'static str,
    },

    /// Host-cache IPC communication with `terrane-cached` failed.
    #[error("host cache IPC failed: {0}")]
    HostCache(#[from] HostCacheError),

    /// `FUSE_DEV_IOC_BACKING_OPEN` or `FUSE_DEV_IOC_BACKING_CLOSE` ioctl failed.
    #[error("FUSE passthrough ioctl `{op}` failed: {source}")]
    Passthrough {
        /// Ioctl name.
        op: &'static str,
        /// Underlying OS error.
        #[source]
        source: io::Error,
    },

    /// General operating-system I/O error.
    #[error("{op} failed: {source}")]
    Io {
        /// Operation label.
        op: &'static str,
        /// Underlying OS error.
        #[source]
        source: io::Error,
    },
}
