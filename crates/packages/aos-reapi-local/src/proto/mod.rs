//! REAPI v2, ByteStream, LongRunning, and RPC Status protobuf wire definitions.
//!
//! Field tags match the upstream `remote_execution.proto`, `bytestream.proto`,
//! `operations.proto`, `status.proto`, `any.proto`, and `semver.proto`
//! definitions so Bazel clients can talk directly over gRPC/HTTP2 without
//! external code generation.
//!
//! Submodules:
//! - `capabilities`: `ServerCapabilities`, `CacheCapabilities`, `ExecutionCapabilities`, and `SemVer`.
//! - `cas`: ByteStream read/write messages, CAS batch/tree RPCs, Merkle directory nodes, and resource parsers.
//! - `execution`: ActionCache, `Action`/`Command`, `ActionResult`, and `LongRunning` operation envelopes.

mod capabilities;
mod cas;
mod execution;

#[cfg(test)]
mod tests;

use prost::Message;
use sha2::{Digest as Sha2Digest, Sha256};
use thiserror::Error;

pub use capabilities::{
    ActionCacheUpdateCapabilities, CacheCapabilities, ExecutionCapabilities,
    GetCapabilitiesRequest, SemVer, ServerCapabilities,
};
pub use cas::{
    BatchReadBlobsRequest, BatchReadBlobsResponse, BatchReadBlobsResponseEntry,
    BatchUpdateBlobsRequest, BatchUpdateBlobsRequestEntry, BatchUpdateBlobsResponse,
    BatchUpdateBlobsResponseEntry, Directory, DirectoryNode, FileNode, FindMissingBlobsRequest,
    FindMissingBlobsResponse, GetTreeRequest, GetTreeResponse, QueryWriteStatusRequest,
    QueryWriteStatusResponse, ReadRequest, ReadResponse, SymlinkNode, Tree, WriteRequest,
    WriteResponse, parse_read_resource, parse_write_resource,
};
pub use execution::{
    Action, ActionResult, Command, EnvironmentVariable, ExecuteOperationMetadata, ExecuteRequest,
    ExecuteResponse, ExecutedActionMetadata, GetActionResultRequest, Operation, OperationResult,
    OutputDirectory, OutputFile, OutputSymlink, UpdateActionResultRequest, WaitExecutionRequest,
};

/// REAPI `DigestFunction.Value.SHA256`.
pub const DIGEST_FUNCTION_SHA256: i32 = 1;

/// REAPI `Compressor.Value.IDENTITY`.
pub const COMPRESSOR_IDENTITY: i32 = 0;

/// REAPI `SymlinkAbsolutePathStrategy.Value.ALLOWED`.
///
/// AOS Bazel workspaces reference immutable Nix store toolchains via absolute
/// symlinks under `/nix/store/`, so absolute symlink targets are permitted.
pub const SYMLINK_ABSOLUTE_PATH_ALLOWED: i32 = 2;

/// REAPI `ExecutionStage.Value.COMPLETED`.
pub const EXECUTION_STAGE_COMPLETED: i32 = 4;

/// Maximum batch transfer size advertised in `ServerCapabilities`.
pub const MAX_BATCH_TOTAL_SIZE_BYTES: i64 = 4 * 1024 * 1024;

/// Validation error for a content digest or ByteStream resource name.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtoError {
    /// Digest hash is not 64 lowercase hexadecimal characters.
    #[error("invalid SHA-256 digest hash: {0:?}")]
    InvalidHash(String),
    /// Digest byte length is negative.
    #[error("invalid negative digest size: {0}")]
    NegativeSize(i64),
    /// A required protobuf field was absent.
    #[error("missing required field: {0}")]
    MissingField(&'static str),
    /// A ByteStream resource name did not match the expected REAPI pattern.
    #[error("invalid ByteStream resource name: {0:?}")]
    InvalidResourceName(String),
    /// An unsupported digest function or compressor was requested.
    #[error("unsupported protocol parameter: {0}")]
    Unsupported(&'static str),
}

/// Content digest identifying an immutable blob by SHA-256 hash and byte size.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Message)]
pub struct Digest {
    /// Lowercase 64-character hexadecimal SHA-256 hash.
    #[prost(string, tag = "1")]
    pub hash: String,
    /// Exact blob length in bytes.
    #[prost(int64, tag = "2")]
    pub size_bytes: i64,
}

impl Digest {
    /// Computes the SHA-256 digest for `bytes`.
    #[must_use]
    pub fn of_bytes(bytes: &[u8]) -> Self {
        let hash = hex::encode(Sha256::digest(bytes));
        let size_bytes = i64::try_from(bytes.len()).unwrap_or(i64::MAX);
        Self { hash, size_bytes }
    }

    /// Validates that `hash` is 64 lowercase hex characters and `size_bytes >= 0`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidHash`] or [`ProtoError::NegativeSize`] if
    /// the digest is malformed.
    pub fn validate(&self) -> Result<u64, ProtoError> {
        if self.hash.len() != 64
            || !self
                .hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ProtoError::InvalidHash(self.hash.clone()));
        }
        u64::try_from(self.size_bytes).map_err(|_| ProtoError::NegativeSize(self.size_bytes))
    }
}

/// `google.rpc.Status` embedded in batch and operation responses.
#[derive(Clone, PartialEq, Message)]
pub struct RpcStatus {
    /// gRPC canonical status code (`0` = OK).
    #[prost(int32, tag = "1")]
    pub code: i32,
    /// Human-readable error message.
    #[prost(string, tag = "2")]
    pub message: String,
    /// Optional structured error details.
    #[prost(message, repeated, tag = "3")]
    pub details: Vec<Any>,
}

impl RpcStatus {
    /// Constructs an `OK` (`code = 0`) status.
    #[must_use]
    pub fn ok() -> Self {
        Self {
            code: 0,
            message: String::new(),
            details: Vec::new(),
        }
    }

    /// Constructs an error status with the given canonical gRPC code and message.
    #[must_use]
    pub fn error(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            details: Vec::new(),
        }
    }
}

/// `google.protobuf.Any` wrapper used by `google.longrunning.Operation`.
#[derive(Clone, PartialEq, Message)]
pub struct Any {
    /// Fully qualified protobuf type URL.
    #[prost(string, tag = "1")]
    pub type_url: String,
    /// Wire-encoded protobuf message bytes.
    #[prost(bytes = "vec", tag = "2")]
    pub value: Vec<u8>,
}

/// `google.protobuf.Duration` for action execution timeouts.
#[derive(Clone, PartialEq, Message)]
pub struct DurationProto {
    /// Whole seconds.
    #[prost(int64, tag = "1")]
    pub seconds: i64,
    /// Fractional nanoseconds.
    #[prost(int32, tag = "2")]
    pub nanos: i32,
}

/// Validates that a requested digest function is SHA-256 (or omitted/0).
///
/// # Errors
///
/// Returns [`ProtoError::Unsupported`] for non-SHA-256 digest functions.
pub fn validate_digest_function(digest_function: i32) -> Result<(), ProtoError> {
    if digest_function == 0 || digest_function == DIGEST_FUNCTION_SHA256 {
        Ok(())
    } else {
        Err(ProtoError::Unsupported(
            "only SHA-256 digest function is supported",
        ))
    }
}
