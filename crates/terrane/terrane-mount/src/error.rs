//! Error types for Terrane mount configuration, upper-directory scanning, and
//! Linux mount realization.

use std::io;
use std::path::PathBuf;

use thiserror::Error;

/// Failure returned by Terrane mount operations.
#[derive(Debug, Error)]
pub enum MountError {
    /// A path or mount parameter contained an interior NUL byte or was not absolute.
    #[error("invalid mount parameter: {detail}")]
    InvalidParameter {
        /// Human-readable description of the rejected parameter.
        detail: String,
    },

    /// Legacy `mount(2)` option data exceeded the 4095-byte page limit.
    #[error("mount data length {len} exceeds 4095-byte limit")]
    DataTooLong {
        /// Actual encoded byte length.
        len: usize,
    },

    /// Upper-directory scan encountered a forbidden overlayfs extended
    /// attribute (`redirect`, `metacopy`, or `whiteout` on a non-empty file).
    #[error("unexpected overlayfs xattr `{xattr}` on `{path}`")]
    UnexpectedOverlayXattr {
        /// Path of the offending upper-layer entry.
        path: PathBuf,
        /// Name of the forbidden extended attribute.
        xattr: &'static str,
    },

    /// Extended attribute inspection failed with an error other than
    /// `ENODATA` / `ENOATTR` (for example `EACCES`, `EPERM`, or `EOPNOTSUPP`),
    /// failing closed so opaque/whiteout markers are never silently missed.
    #[error("xattr read failed for `{xattr}` on `{path}`: {source}")]
    XattrUnreadable {
        /// Path of the inspected upper-layer entry.
        path: PathBuf,
        /// Name of the queried extended attribute.
        xattr: &'static str,
        /// Underlying OS error.
        #[source]
        source: io::Error,
    },

    /// Upper-directory commit refused unsupported special files.
    #[error("upper directory contains {} unsupported special node(s)", paths.len())]
    UnsupportedNodes {
        /// Paths of every non-whiteout special node encountered.
        paths: Vec<Vec<Vec<u8>>>,
    },

    /// `mkcomposefs` subprocess exited with non-zero status.
    #[error("mkcomposefs failed with status {code:?}: {stderr}")]
    MkcomposefsFailed {
        /// Process exit code, if not terminated by signal.
        code: Option<i32>,
        /// Captured standard error output.
        stderr: String,
    },

    /// Operating-system syscall or I/O failure.
    #[error("{op} failed: {source}")]
    Io {
        /// Operation name (for example `fsopen`, `move_mount`, `flock`).
        op: &'static str,
        /// Underlying OS error.
        #[source]
        source: io::Error,
    },
}
