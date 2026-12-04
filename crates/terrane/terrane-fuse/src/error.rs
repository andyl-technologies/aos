//! Error types for `terrane-fuse`.

use std::io;

use aos_linux_fsverity::FsVerityError;
use terrane_host_ipc::IpcError;
use terrane_index::IndexError;
use thiserror::Error;

/// Failure returned while loading an index, framing FUSE packets, registering
/// passthrough backings, or serving `/dev/fuse`.
#[derive(Debug, Error)]
pub enum FuseError {
    /// Structural index validation failed (or entry 0 is not a directory).
    #[error("invalid structural index: {0}")]
    Index(#[from] IndexError),

    /// Required kernel fs-verity verification failed on the index file.
    #[error("index fs-verity check failed: {0}")]
    FsVerity(#[from] FsVerityError),

    /// Index file does not have kernel fs-verity enabled when required.
    #[error("index file is not protected by kernel fs-verity")]
    IndexNotVerityProtected,

    /// Malformed or truncated FUSE wire frame read from `/dev/fuse`.
    #[error("invalid FUSE wire message: {detail}")]
    Protocol {
        /// Reason the wire frame was rejected.
        detail: &'static str,
    },

    /// `terrane-host-ipc` communication with `terrane-cached` failed.
    #[error("host cache IPC failed: {0}")]
    Ipc(#[from] IpcError),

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
