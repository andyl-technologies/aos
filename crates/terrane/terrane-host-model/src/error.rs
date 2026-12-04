//! Error types for pure host-cache model validation.

use thiserror::Error;

/// Failure returned when validating host-cache paths or quota parameters.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HostModelError {
    /// A sealed or chunk filename was not exactly 64 lowercase hexadecimal digits.
    #[error("invalid 64-character lowercase hex identifier: {input:?}")]
    InvalidHexId {
        /// The rejected identifier string.
        input: String,
    },

    /// A project-quota setup violated domain uniqueness, nonzero project ID, or
    /// positive inode/block-size requirements.
    #[error("invalid project-quota setup")]
    InvalidQuotaSetup,
}
