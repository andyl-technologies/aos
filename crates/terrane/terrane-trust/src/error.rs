//! Error types for Terrane disclosure domains and trust evaluation.

use terrane_format::FormatError;
use thiserror::Error;

/// Error returned when verifying commits or evaluating trust views.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TrustError {
    /// A commit carried an empty signer public key.
    #[error("commit carries an empty signer key")]
    EmptySigner,

    /// A commit's cryptographic signature failed verification.
    #[error("commit signature verification failed")]
    InvalidSignature,

    /// The supplied commit identifier did not match the canonical hash of the commit.
    #[error("commit identifier does not match canonical commit hash")]
    CommitIdMismatch,

    /// Inserting a commit violated history acyclicity or uniqueness.
    #[error("commit could not be added to acyclic history")]
    InvalidHistoryEntry,

    /// Formatting or hashing a commit for verification failed.
    #[error("commit format error: {0}")]
    Format(#[from] FormatError),
}
