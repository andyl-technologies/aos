//! Error types and store-graph admission violations for the content store.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use thiserror::Error;

use super::types::ContentId;

/// Failure returned by immutable/ref store components.
#[derive(Debug, Error)]
pub enum StoreError {
    /// The requested logical object does not exist in this store.
    #[error("content object {id} was not found")]
    NotFound {
        /// Missing logical object.
        id: ContentId,
    },
    /// Logical or physical bytes failed authentication.
    #[error("content object {id} is corrupt")]
    Corrupt {
        /// Logical object whose bytes failed authentication.
        id: ContentId,
    },
    /// A content ID string was malformed.
    #[error("content id is invalid")]
    InvalidId,
    /// A mutable reference name was unsafe.
    #[error("reference name is invalid: {value}")]
    InvalidRefName {
        /// Rejected reference name.
        value: String,
    },
    /// A requested byte range overflowed or exceeded the object.
    #[error("byte range offset={offset} length={length} is invalid")]
    InvalidRange {
        /// Requested starting byte.
        offset: u64,
        /// Requested byte count.
        length: u64,
    },
    /// A composition graph had no route or usable child.
    #[error("store composition is invalid: {reason}")]
    InvalidComposition {
        /// Stable validation reason.
        reason: &'static str,
    },
    /// A closed store graph failed admission.
    #[error("store graph node {node} is invalid: {violation}")]
    InvalidGraph {
        /// Validated node name or `<graph>` for a graph-wide failure.
        node: String,
        /// Stable validation category.
        violation: GraphViolation,
    },
    /// A successful child put did not meet its admitted durability policy.
    #[error(
        "content object {id} has {observed_durable_placements} durable placements; {minimum_durable_placements} required"
    )]
    DurabilityUnsatisfied {
        /// Logical object whose placement evidence was insufficient.
        id: ContentId,
        /// Minimum distinct durable placements required by policy.
        minimum_durable_placements: u16,
        /// Distinct durable placements present in the returned receipt.
        observed_durable_placements: u16,
    },
    /// The operation was not authorized by the backend.
    #[error("store operation is unauthorized")]
    Unauthorized,
    /// The requested object or ref schema is incompatible.
    #[error("store object or operation is incompatible")]
    Incompatible,
    /// A configured quota rejected the operation.
    #[error("store quota was exceeded")]
    Quota,
    /// A reopened source produced a length other than its declaration.
    #[error("blob source declared {declared} bytes but produced {observed}")]
    InvalidSourceLength {
        /// Length declared by the source.
        declared: u64,
        /// Bytes observed, capped at one byte beyond the declaration.
        observed: u64,
    },
    /// The backend was temporarily unavailable.
    #[error("store backend is unavailable")]
    Unavailable,
    /// A backend lacks a required capability.
    #[error("store backend lacks required capability: {capability}")]
    Unsupported {
        /// Stable capability name.
        capability: &'static str,
    },
    /// An internal synchronization primitive was poisoned.
    #[error("store lock was poisoned during {operation}")]
    Poisoned {
        /// Operation that attempted to acquire the lock.
        operation: &'static str,
    },
    /// A filesystem operation failed.
    #[error("store filesystem operation {operation} failed")]
    Io {
        /// Operation being attempted.
        operation: &'static str,
        /// Affected path.
        path: PathBuf,
        /// Underlying I/O failure.
        #[source]
        source: io::Error,
    },
    /// A source or sink stream failed independently of a physical backend path.
    #[error("store stream operation {operation} failed")]
    StreamIo {
        /// Operation being attempted.
        operation: &'static str,
        /// Underlying stream failure.
        #[source]
        source: io::Error,
    },
    /// An interrupted multipart upload could not be durably aborted.
    #[error("store multipart upload cleanup remains pending")]
    MultipartCleanupRequired,
}

impl StoreError {
    pub(crate) fn from_fs_error(
        operation: &'static str,
        path: &Path,
        error: aos_fs::FsError,
    ) -> Self {
        let source = match error {
            aos_fs::FsError::Io { source, .. } => source,
            other => io::Error::other(other),
        };
        Self::Io {
            operation,
            path: path.to_path_buf(),
            source,
        }
    }
}

/// Stable reason that a closed store graph failed admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraphViolation {
    /// The graph contains no nodes.
    Empty,
    /// No logical object kinds were admitted.
    NoAdmittedKinds,
    /// A node identifier is malformed.
    InvalidNodeId,
    /// A referenced node does not exist.
    MissingNode,
    /// The graph contains a directed cycle.
    Cycle,
    /// A configured node is unreachable from the root.
    UnreachableNode,
    /// The graph exceeds its node-count limit.
    TooManyNodes,
    /// A path through the graph exceeds its depth limit.
    TooDeep,
    /// A composition has no required child or route.
    EmptyChildren,
    /// A routed node does not cover exactly the kinds that can reach it.
    RouteCoverage,
    /// A durability-policy node does not cover exactly its demanded kinds.
    DurabilityCoverage,
    /// A graph declares namespace authorization below an unprotected root.
    InvalidNamespaceBoundary,
    /// A graph declares profile validation below an unvalidated root.
    InvalidProfileBoundary,
    /// A tiered node has no readable or writable child or an invalid child role.
    InvalidTierPolicy,
    /// A child lacks a capability required by its parent layer.
    UnsupportedChild,
    /// A write-back node has invalid pending-transfer bounds.
    InvalidWriteBackBounds,
    /// A compressed directory leaf has a zero plaintext-object bound.
    InvalidCompressedObjectLimit,
    /// An encrypted directory leaf has an invalid plaintext-object bound.
    InvalidEncryptedObjectLimit,
    /// A logical quota has a zero aggregate bound.
    InvalidLogicalQuotaBounds,
    /// A logical quota does not exclusively own one physical leaf.
    InvalidLogicalQuotaChild,
    /// A physical quota has a zero or invalid hard limit or project ID.
    InvalidPhysicalQuotaBounds,
    /// A physical quota does not exclusively own one persistent physical leaf.
    InvalidPhysicalQuotaChild,
    /// An S3 leaf has an invalid bucket, prefix, object bound, or part geometry.
    InvalidS3Configuration,
    /// A journal and another persistent graph path overlap lexically.
    OverlappingAdministrativePath,
    /// A persistent graph path is relative to ambient process state.
    RelativeAdministrativePath,
    /// An administrative path cannot be represented by the frozen graph schema.
    AdministrativePathTooLong,
}

impl fmt::Display for GraphViolation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Empty => "empty graph",
            Self::NoAdmittedKinds => "no admitted object kinds",
            Self::InvalidNodeId => "invalid node identifier",
            Self::MissingNode => "missing referenced node",
            Self::Cycle => "directed cycle",
            Self::UnreachableNode => "unreachable node",
            Self::TooManyNodes => "node-count limit exceeded",
            Self::TooDeep => "graph-depth limit exceeded",
            Self::EmptyChildren => "empty child set",
            Self::RouteCoverage => "incomplete or extraneous route coverage",
            Self::DurabilityCoverage => "incomplete or extraneous durability-policy coverage",
            Self::InvalidNamespaceBoundary => {
                "namespace authorization must dominate the graph root"
            }
            Self::InvalidProfileBoundary => {
                "object-profile validation must dominate the graph root"
            }
            Self::InvalidTierPolicy => "invalid tier policy",
            Self::UnsupportedChild => "unsupported child capability",
            Self::InvalidWriteBackBounds => "invalid write-back bounds",
            Self::InvalidCompressedObjectLimit => "invalid compressed-object limit",
            Self::InvalidEncryptedObjectLimit => "invalid encrypted-object limit",
            Self::InvalidLogicalQuotaBounds => "invalid logical-quota bounds",
            Self::InvalidLogicalQuotaChild => "logical quota must exclusively own a physical leaf",
            Self::InvalidPhysicalQuotaBounds => "invalid physical-quota bounds",
            Self::InvalidPhysicalQuotaChild => {
                "physical quota must exclusively own a persistent physical leaf"
            }
            Self::InvalidS3Configuration => "invalid S3 leaf configuration",
            Self::OverlappingAdministrativePath => "overlapping administrative path",
            Self::RelativeAdministrativePath => "relative administrative path",
            Self::AdministrativePathTooLong => "administrative path is too long",
        })
    }
}
