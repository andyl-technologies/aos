//! REAPI v2, ByteStream, LongRunning, and RPC Status protobuf wire definitions.
//!
//! Field tags match the upstream `remote_execution.proto`, `bytestream.proto`,
//! `operations.proto`, `status.proto`, `any.proto`, and `semver.proto`
//! definitions so Bazel clients can talk directly over gRPC/HTTP2 without
//! external code generation.

use prost::Message;
use sha2::{Digest as Sha2Digest, Sha256};
use thiserror::Error;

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

/// `build.bazel.semver.SemVer` advertised in `ServerCapabilities`.
#[derive(Clone, PartialEq, Message)]
pub struct SemVer {
    /// Major API version.
    #[prost(int32, tag = "1")]
    pub major: i32,
    /// Minor API version.
    #[prost(int32, tag = "2")]
    pub minor: i32,
    /// Patch API version.
    #[prost(int32, tag = "3")]
    pub patch: i32,
    /// Optional prerelease label.
    #[prost(string, tag = "4")]
    pub prerelease: String,
}

/// `Capabilities/GetCapabilities` request.
#[derive(Clone, PartialEq, Message)]
pub struct GetCapabilitiesRequest {
    /// Optional REAPI instance name.
    #[prost(string, tag = "1")]
    pub instance_name: String,
}

/// `ActionCacheUpdateCapabilities` nested under `CacheCapabilities`.
#[derive(Clone, PartialEq, Message)]
pub struct ActionCacheUpdateCapabilities {
    /// Whether clients may call `ActionCache/UpdateActionResult`.
    #[prost(bool, tag = "1")]
    pub update_enabled: bool,
}

/// `CacheCapabilities` advertised to Bazel clients.
#[derive(Clone, PartialEq, Message)]
pub struct CacheCapabilities {
    /// Supported digest functions (`SHA256 = 1`).
    #[prost(int32, repeated, tag = "1")]
    pub digest_functions: Vec<i32>,
    /// Action cache update permissions.
    #[prost(message, optional, tag = "2")]
    pub action_cache_update_capabilities: Option<ActionCacheUpdateCapabilities>,
    /// Maximum combined payload bytes in batch RPCs.
    #[prost(int64, tag = "4")]
    pub max_batch_total_size_bytes: i64,
    /// Absolute symlink acceptance policy.
    #[prost(int32, tag = "5")]
    pub symlink_absolute_path_strategy: i32,
    /// Supported ByteStream compressors (`IDENTITY = 0`).
    #[prost(int32, repeated, tag = "6")]
    pub supported_compressors: Vec<i32>,
    /// Supported batch-update compressors (`IDENTITY = 0`).
    #[prost(int32, repeated, tag = "7")]
    pub supported_batch_update_compressors: Vec<i32>,
}

/// `ExecutionCapabilities` advertised to Bazel clients.
#[derive(Clone, PartialEq, Message)]
pub struct ExecutionCapabilities {
    /// Primary digest function (`SHA256 = 1`).
    #[prost(int32, tag = "1")]
    pub digest_function: i32,
    /// Whether `Execution/Execute` is enabled on this daemon.
    #[prost(bool, tag = "2")]
    pub exec_enabled: bool,
    /// All supported execution digest functions.
    #[prost(int32, repeated, tag = "5")]
    pub digest_functions: Vec<i32>,
}

/// `Capabilities/GetCapabilities` response.
#[derive(Clone, PartialEq, Message)]
pub struct ServerCapabilities {
    /// Cache capabilities.
    #[prost(message, optional, tag = "1")]
    pub cache_capabilities: Option<CacheCapabilities>,
    /// Execution capabilities.
    #[prost(message, optional, tag = "2")]
    pub execution_capabilities: Option<ExecutionCapabilities>,
    /// Lowest supported REAPI version.
    #[prost(message, optional, tag = "4")]
    pub low_api_version: Option<SemVer>,
    /// Highest supported REAPI version.
    #[prost(message, optional, tag = "5")]
    pub high_api_version: Option<SemVer>,
}

/// `google.bytestream.ReadRequest`.
#[derive(Clone, PartialEq, Message)]
pub struct ReadRequest {
    /// Resource path (`[<instance>/]blobs/<hash>/<size>`).
    #[prost(string, tag = "1")]
    pub resource_name: String,
    /// Byte offset into the blob.
    #[prost(int64, tag = "2")]
    pub read_offset: i64,
    /// Maximum number of bytes to return (`0` means read to EOF).
    #[prost(int64, tag = "3")]
    pub read_limit: i64,
}

/// `google.bytestream.ReadResponse`.
#[derive(Clone, PartialEq, Message)]
pub struct ReadResponse {
    /// Raw chunk payload (field tag 10 per `bytestream.proto`).
    #[prost(bytes = "vec", tag = "10")]
    pub data: Vec<u8>,
}

/// `google.bytestream.WriteRequest`.
#[derive(Clone, PartialEq, Message)]
pub struct WriteRequest {
    /// Resource path (`[<instance>/]uploads/<uuid>/blobs/<hash>/<size>`).
    #[prost(string, tag = "1")]
    pub resource_name: String,
    /// Byte offset of this chunk.
    #[prost(int64, tag = "2")]
    pub write_offset: i64,
    /// True on the final chunk of the upload.
    #[prost(bool, tag = "3")]
    pub finish_write: bool,
    /// Chunk payload bytes (field tag 10 per `bytestream.proto`).
    #[prost(bytes = "vec", tag = "10")]
    pub data: Vec<u8>,
}

/// `google.bytestream.WriteResponse`.
#[derive(Clone, PartialEq, Message)]
pub struct WriteResponse {
    /// Total committed blob length in bytes.
    #[prost(int64, tag = "1")]
    pub committed_size: i64,
}

/// `google.bytestream.QueryWriteStatusRequest`.
#[derive(Clone, PartialEq, Message)]
pub struct QueryWriteStatusRequest {
    /// Upload resource name.
    #[prost(string, tag = "1")]
    pub resource_name: String,
}

/// `google.bytestream.QueryWriteStatusResponse`.
#[derive(Clone, PartialEq, Message)]
pub struct QueryWriteStatusResponse {
    /// Number of committed bytes.
    #[prost(int64, tag = "1")]
    pub committed_size: i64,
    /// Whether the write has finished and the blob is present in CAS.
    #[prost(bool, tag = "2")]
    pub complete: bool,
}

/// `ContentAddressableStorage/FindMissingBlobs` request.
#[derive(Clone, PartialEq, Message)]
pub struct FindMissingBlobsRequest {
    /// Optional instance name.
    #[prost(string, tag = "1")]
    pub instance_name: String,
    /// Digests to probe.
    #[prost(message, repeated, tag = "2")]
    pub blob_digests: Vec<Digest>,
    /// Optional digest function selector (`0` or `1` = SHA-256).
    #[prost(int32, tag = "3")]
    pub digest_function: i32,
}

/// `ContentAddressableStorage/FindMissingBlobs` response.
#[derive(Clone, PartialEq, Message)]
pub struct FindMissingBlobsResponse {
    /// Digests absent from CAS (field tag 2 per `remote_execution.proto`).
    #[prost(message, repeated, tag = "2")]
    pub missing_blob_digests: Vec<Digest>,
}

/// Single entry in `BatchUpdateBlobsRequest`.
#[derive(Clone, PartialEq, Message)]
pub struct BatchUpdateBlobsRequestEntry {
    /// Expected blob digest.
    #[prost(message, optional, tag = "1")]
    pub digest: Option<Digest>,
    /// Raw blob bytes.
    #[prost(bytes = "vec", tag = "2")]
    pub data: Vec<u8>,
    /// Compressor (`0` = identity).
    #[prost(int32, tag = "3")]
    pub compressor: i32,
}

/// `ContentAddressableStorage/BatchUpdateBlobs` request.
#[derive(Clone, PartialEq, Message)]
pub struct BatchUpdateBlobsRequest {
    /// Optional instance name.
    #[prost(string, tag = "1")]
    pub instance_name: String,
    /// Blobs to upload.
    #[prost(message, repeated, tag = "2")]
    pub requests: Vec<BatchUpdateBlobsRequestEntry>,
    /// Optional digest function selector.
    #[prost(int32, tag = "5")]
    pub digest_function: i32,
}

/// Single entry in `BatchUpdateBlobsResponse`.
#[derive(Clone, PartialEq, Message)]
pub struct BatchUpdateBlobsResponseEntry {
    /// Blob digest.
    #[prost(message, optional, tag = "1")]
    pub digest: Option<Digest>,
    /// Per-blob result status.
    #[prost(message, optional, tag = "2")]
    pub status: Option<RpcStatus>,
}

/// `ContentAddressableStorage/BatchUpdateBlobs` response.
#[derive(Clone, PartialEq, Message)]
pub struct BatchUpdateBlobsResponse {
    /// Per-blob statuses.
    #[prost(message, repeated, tag = "1")]
    pub responses: Vec<BatchUpdateBlobsResponseEntry>,
}

/// `ContentAddressableStorage/BatchReadBlobs` request.
#[derive(Clone, PartialEq, Message)]
pub struct BatchReadBlobsRequest {
    /// Optional instance name.
    #[prost(string, tag = "1")]
    pub instance_name: String,
    /// Digests to fetch.
    #[prost(message, repeated, tag = "2")]
    pub digests: Vec<Digest>,
    /// Acceptable compressors.
    #[prost(int32, repeated, tag = "3")]
    pub acceptable_compressors: Vec<i32>,
    /// Optional digest function selector.
    #[prost(int32, tag = "4")]
    pub digest_function: i32,
}

/// Single entry in `BatchReadBlobsResponse`.
#[derive(Clone, PartialEq, Message)]
pub struct BatchReadBlobsResponseEntry {
    /// Blob digest.
    #[prost(message, optional, tag = "1")]
    pub digest: Option<Digest>,
    /// Blob bytes (empty if status is non-OK).
    #[prost(bytes = "vec", tag = "2")]
    pub data: Vec<u8>,
    /// Per-blob result status (field tag 3 per `remote_execution.proto`).
    #[prost(message, optional, tag = "3")]
    pub status: Option<RpcStatus>,
    /// Compressor used for `data` (field tag 4 per `remote_execution.proto`).
    #[prost(int32, tag = "4")]
    pub compressor: i32,
}

/// `ContentAddressableStorage/BatchReadBlobs` response.
#[derive(Clone, PartialEq, Message)]
pub struct BatchReadBlobsResponse {
    /// Per-blob responses.
    #[prost(message, repeated, tag = "1")]
    pub responses: Vec<BatchReadBlobsResponseEntry>,
}

/// `ContentAddressableStorage/GetTree` request.
#[derive(Clone, PartialEq, Message)]
pub struct GetTreeRequest {
    /// Optional instance name.
    #[prost(string, tag = "1")]
    pub instance_name: String,
    /// Root `Directory` digest.
    #[prost(message, optional, tag = "2")]
    pub root_digest: Option<Digest>,
    /// Maximum directories per page.
    #[prost(int32, tag = "3")]
    pub page_size: i32,
    /// Pagination token.
    #[prost(string, tag = "4")]
    pub page_token: String,
    /// Optional digest function selector.
    #[prost(int32, tag = "5")]
    pub digest_function: i32,
}

/// `ContentAddressableStorage/GetTree` response.
#[derive(Clone, PartialEq, Message)]
pub struct GetTreeResponse {
    /// Traversed `Directory` messages.
    #[prost(message, repeated, tag = "1")]
    pub directories: Vec<Directory>,
    /// Next pagination token (empty on final page).
    #[prost(string, tag = "2")]
    pub next_page_token: String,
}

/// `ActionCache/GetActionResult` request.
#[derive(Clone, PartialEq, Message)]
pub struct GetActionResultRequest {
    /// Optional instance name.
    #[prost(string, tag = "1")]
    pub instance_name: String,
    /// Digest of the serialized `Action`.
    #[prost(message, optional, tag = "2")]
    pub action_digest: Option<Digest>,
    /// Whether to inline stdout bytes into the returned `ActionResult`.
    #[prost(bool, tag = "3")]
    pub inline_stdout: bool,
    /// Whether to inline stderr bytes into the returned `ActionResult`.
    #[prost(bool, tag = "4")]
    pub inline_stderr: bool,
    /// Output file paths requested to be inlined.
    #[prost(string, repeated, tag = "5")]
    pub inline_output_files: Vec<String>,
    /// Optional digest function selector.
    #[prost(int32, tag = "6")]
    pub digest_function: i32,
}

/// `ActionCache/UpdateActionResult` request.
#[derive(Clone, PartialEq, Message)]
pub struct UpdateActionResultRequest {
    /// Optional instance name.
    #[prost(string, tag = "1")]
    pub instance_name: String,
    /// Digest of the serialized `Action`.
    #[prost(message, optional, tag = "2")]
    pub action_digest: Option<Digest>,
    /// Result to record.
    #[prost(message, optional, tag = "3")]
    pub action_result: Option<ActionResult>,
    /// Optional digest function selector.
    #[prost(int32, tag = "5")]
    pub digest_function: i32,
}

/// REAPI `Action` describing a cacheable build step.
#[derive(Clone, PartialEq, Message)]
pub struct Action {
    /// Digest of the serialized `Command`.
    #[prost(message, optional, tag = "1")]
    pub command_digest: Option<Digest>,
    /// Digest of the root input `Directory`.
    #[prost(message, optional, tag = "2")]
    pub input_root_digest: Option<Digest>,
    /// Optional execution timeout.
    #[prost(message, optional, tag = "6")]
    pub timeout: Option<DurationProto>,
    /// If true, never consult or populate the ActionCache.
    #[prost(bool, tag = "7")]
    pub do_not_cache: bool,
}

/// Environment variable key/value entry inside `Command`.
#[derive(Clone, PartialEq, Message)]
pub struct EnvironmentVariable {
    /// Variable name.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Variable value.
    #[prost(string, tag = "2")]
    pub value: String,
}

/// REAPI `Command` describing the executable, arguments, env, and outputs.
#[derive(Clone, PartialEq, Message)]
pub struct Command {
    /// Executable path followed by arguments.
    #[prost(string, repeated, tag = "1")]
    pub arguments: Vec<String>,
    /// Exact environment variables visible to the command.
    #[prost(message, repeated, tag = "2")]
    pub environment_variables: Vec<EnvironmentVariable>,
    /// Declared output files (REAPI v2.0).
    #[prost(string, repeated, tag = "3")]
    pub output_files: Vec<String>,
    /// Declared output directories (REAPI v2.0).
    #[prost(string, repeated, tag = "4")]
    pub output_directories: Vec<String>,
    /// Working directory relative to the execution root.
    #[prost(string, tag = "6")]
    pub working_directory: String,
    /// Declared output paths (REAPI v2.1+).
    #[prost(string, repeated, tag = "7")]
    pub output_paths: Vec<String>,
}

/// File node inside a REAPI `Directory`.
#[derive(Clone, PartialEq, Message)]
pub struct FileNode {
    /// Entry filename.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Blob digest in CAS.
    #[prost(message, optional, tag = "2")]
    pub digest: Option<Digest>,
    /// Whether the file has executable permissions.
    #[prost(bool, tag = "4")]
    pub is_executable: bool,
}

/// Subdirectory reference inside a REAPI `Directory`.
#[derive(Clone, PartialEq, Message)]
pub struct DirectoryNode {
    /// Subdirectory name.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Digest of the serialized child `Directory`.
    #[prost(message, optional, tag = "2")]
    pub digest: Option<Digest>,
}

/// Symlink node inside a REAPI `Directory`.
#[derive(Clone, PartialEq, Message)]
pub struct SymlinkNode {
    /// Entry name.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Symlink target path.
    #[prost(string, tag = "2")]
    pub target: String,
}

/// REAPI `Directory` merkle node.
#[derive(Clone, PartialEq, Message)]
pub struct Directory {
    /// Regular files sorted by name.
    #[prost(message, repeated, tag = "1")]
    pub files: Vec<FileNode>,
    /// Child directories sorted by name.
    #[prost(message, repeated, tag = "2")]
    pub directories: Vec<DirectoryNode>,
    /// Symbolic links sorted by name.
    #[prost(message, repeated, tag = "3")]
    pub symlinks: Vec<SymlinkNode>,
}

/// REAPI `Tree` packaging a root directory and all transitive child directories.
#[derive(Clone, PartialEq, Message)]
pub struct Tree {
    /// Root directory of the output directory tree.
    #[prost(message, optional, tag = "1")]
    pub root: Option<Directory>,
    /// All transitive child directories.
    #[prost(message, repeated, tag = "2")]
    pub children: Vec<Directory>,
}

/// Captured regular file in an `ActionResult`.
#[derive(Clone, PartialEq, Message)]
pub struct OutputFile {
    /// Output path relative to the working directory.
    #[prost(string, tag = "1")]
    pub path: String,
    /// Content digest in CAS.
    #[prost(message, optional, tag = "2")]
    pub digest: Option<Digest>,
    /// Executable bit.
    #[prost(bool, tag = "4")]
    pub is_executable: bool,
    /// Optional inlined bytes.
    #[prost(bytes = "vec", tag = "5")]
    pub contents: Vec<u8>,
}

/// Captured directory in an `ActionResult`.
#[derive(Clone, PartialEq, Message)]
pub struct OutputDirectory {
    /// Output directory path relative to the working directory.
    #[prost(string, tag = "1")]
    pub path: String,
    /// Digest of the serialized `Tree` in CAS (field tag 3 per `remote_execution.proto`).
    #[prost(message, optional, tag = "3")]
    pub tree_digest: Option<Digest>,
    /// Whether `Tree.children` are topologically sorted.
    #[prost(bool, tag = "4")]
    pub is_topologically_sorted: bool,
    /// Digest of the root `Directory` in CAS.
    #[prost(message, optional, tag = "5")]
    pub root_directory_digest: Option<Digest>,
}

/// Captured symlink in an `ActionResult`.
#[derive(Clone, PartialEq, Message)]
pub struct OutputSymlink {
    /// Symlink path relative to the working directory.
    #[prost(string, tag = "1")]
    pub path: String,
    /// Symlink target path.
    #[prost(string, tag = "2")]
    pub target: String,
}

/// Execution metadata attached to an `ActionResult`.
#[derive(Clone, PartialEq, Message)]
pub struct ExecutedActionMetadata {
    /// Worker identifier string.
    #[prost(string, tag = "1")]
    pub worker: String,
}

/// REAPI `ActionResult` capturing outputs, exit status, and stdio.
#[derive(Clone, PartialEq, Message)]
pub struct ActionResult {
    /// Regular file outputs.
    #[prost(message, repeated, tag = "2")]
    pub output_files: Vec<OutputFile>,
    /// Directory outputs.
    #[prost(message, repeated, tag = "3")]
    pub output_directories: Vec<OutputDirectory>,
    /// Process exit code.
    #[prost(int32, tag = "4")]
    pub exit_code: i32,
    /// Optional inlined stdout bytes.
    #[prost(bytes = "vec", tag = "5")]
    pub stdout_raw: Vec<u8>,
    /// Digest of stdout blob in CAS.
    #[prost(message, optional, tag = "6")]
    pub stdout_digest: Option<Digest>,
    /// Optional inlined stderr bytes.
    #[prost(bytes = "vec", tag = "7")]
    pub stderr_raw: Vec<u8>,
    /// Digest of stderr blob in CAS.
    #[prost(message, optional, tag = "8")]
    pub stderr_digest: Option<Digest>,
    /// Worker execution metadata.
    #[prost(message, optional, tag = "9")]
    pub execution_metadata: Option<ExecutedActionMetadata>,
    /// Deprecated file symlinks (retained for compatibility).
    #[prost(message, repeated, tag = "10")]
    pub output_file_symlinks: Vec<OutputSymlink>,
    /// Deprecated directory symlinks (retained for compatibility).
    #[prost(message, repeated, tag = "11")]
    pub output_directory_symlinks: Vec<OutputSymlink>,
    /// Output symlinks (REAPI v2.1+).
    #[prost(message, repeated, tag = "12")]
    pub output_symlinks: Vec<OutputSymlink>,
}

/// `Execution/Execute` request.
#[derive(Clone, PartialEq, Message)]
pub struct ExecuteRequest {
    /// Optional instance name.
    #[prost(string, tag = "1")]
    pub instance_name: String,
    /// Skip ActionCache lookup before executing.
    #[prost(bool, tag = "3")]
    pub skip_cache_lookup: bool,
    /// Digest of the serialized `Action` (field tag 6 per `remote_execution.proto`).
    #[prost(message, optional, tag = "6")]
    pub action_digest: Option<Digest>,
    /// Optional digest function selector.
    #[prost(int32, tag = "9")]
    pub digest_function: i32,
}

/// `Execution/WaitExecution` request.
#[derive(Clone, PartialEq, Message)]
pub struct WaitExecutionRequest {
    /// Operation name returned by `Execute`.
    #[prost(string, tag = "1")]
    pub name: String,
}

/// Metadata attached to a `google.longrunning.Operation` for execution.
#[derive(Clone, PartialEq, Message)]
pub struct ExecuteOperationMetadata {
    /// Current `ExecutionStage.Value`.
    #[prost(int32, tag = "1")]
    pub stage: i32,
    /// Action digest being executed.
    #[prost(message, optional, tag = "2")]
    pub action_digest: Option<Digest>,
}

/// Final response embedded inside `google.longrunning.Operation.response`.
#[derive(Clone, PartialEq, Message)]
pub struct ExecuteResponse {
    /// Completed action result.
    #[prost(message, optional, tag = "1")]
    pub result: Option<ActionResult>,
    /// True if served from ActionCache without re-executing.
    #[prost(bool, tag = "2")]
    pub cached_result: bool,
    /// Execution status (`code = 0` on normal command completion).
    #[prost(message, optional, tag = "3")]
    pub status: Option<RpcStatus>,
    /// Optional informational message.
    #[prost(string, tag = "5")]
    pub message: String,
}

/// Terminal result payload of a `google.longrunning.Operation`.
#[derive(Clone, PartialEq, prost::Oneof)]
pub enum OperationResult {
    /// Failure status.
    #[prost(message, tag = "4")]
    Error(RpcStatus),
    /// Success response wrapped in `Any`.
    #[prost(message, tag = "5")]
    Response(Any),
}

/// `google.longrunning.Operation` streamed by `Execution/Execute`.
#[derive(Clone, PartialEq, Message)]
pub struct Operation {
    /// Unique operation identifier.
    #[prost(string, tag = "1")]
    pub name: String,
    /// `ExecuteOperationMetadata` packed in `Any`.
    #[prost(message, optional, tag = "2")]
    pub metadata: Option<Any>,
    /// True once execution has terminated.
    #[prost(bool, tag = "3")]
    pub done: bool,
    /// Terminal error or `ExecuteResponse` payload.
    #[prost(oneof = "OperationResult", tags = "4, 5")]
    pub result: Option<OperationResult>,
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
        Err(ProtoError::Unsupported("only SHA-256 digest function is supported"))
    }
}

/// Parses a ByteStream read resource name (`[<instance>/]blobs/<hash>/<size>`).
///
/// # Errors
///
/// Returns [`ProtoError::InvalidResourceName`] or digest validation errors if
/// the resource path is malformed or requests compressed blobs.
pub fn parse_read_resource(resource_name: &str) -> Result<Digest, ProtoError> {
    let parts: Vec<&str> = resource_name.split('/').collect();
    let blobs_pos = parts
        .iter()
        .position(|segment| *segment == "blobs")
        .ok_or_else(|| ProtoError::InvalidResourceName(resource_name.to_owned()))?;
    if parts.len() != blobs_pos + 3 {
        return Err(ProtoError::InvalidResourceName(resource_name.to_owned()));
    }
    let hash = parts[blobs_pos + 1].to_owned();
    let size_bytes = parts[blobs_pos + 2]
        .parse::<i64>()
        .map_err(|_| ProtoError::InvalidResourceName(resource_name.to_owned()))?;
    let digest = Digest { hash, size_bytes };
    digest.validate()?;
    Ok(digest)
}

/// Parses a ByteStream write resource name (`[<instance>/]uploads/<uuid>/blobs/<hash>/<size>[/<extra>]`).
///
/// # Errors
///
/// Returns [`ProtoError::InvalidResourceName`] or digest validation errors if
/// the resource path is malformed.
pub fn parse_write_resource(resource_name: &str) -> Result<Digest, ProtoError> {
    let parts: Vec<&str> = resource_name.split('/').collect();
    let uploads_pos = parts
        .iter()
        .position(|segment| *segment == "uploads")
        .ok_or_else(|| ProtoError::InvalidResourceName(resource_name.to_owned()))?;
    if parts.len() < uploads_pos + 5 || parts[uploads_pos + 2] != "blobs" {
        return Err(ProtoError::InvalidResourceName(resource_name.to_owned()));
    }
    let hash = parts[uploads_pos + 3].to_owned();
    let size_bytes = parts[uploads_pos + 4]
        .parse::<i64>()
        .map_err(|_| ProtoError::InvalidResourceName(resource_name.to_owned()))?;
    let digest = Digest { hash, size_bytes };
    digest.validate()?;
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_HASH: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn digest_validate_checks_length_lowercase_hex_and_non_negative_size() {
        let valid = Digest {
            hash: VALID_HASH.to_owned(),
            size_bytes: 0,
        };
        assert_eq!(valid.validate(), Ok(0));

        let computed = Digest::of_bytes(b"hello");
        assert_eq!(computed.validate(), Ok(5));

        let uppercase = Digest {
            hash: VALID_HASH.to_ascii_uppercase(),
            size_bytes: 0,
        };
        assert!(matches!(uppercase.validate(), Err(ProtoError::InvalidHash(_))));

        let short = Digest {
            hash: "deadbeef".to_owned(),
            size_bytes: 4,
        };
        assert!(matches!(short.validate(), Err(ProtoError::InvalidHash(_))));

        let non_hex = Digest {
            hash: "z".repeat(64),
            size_bytes: 1,
        };
        assert!(matches!(non_hex.validate(), Err(ProtoError::InvalidHash(_))));

        let negative = Digest {
            hash: VALID_HASH.to_owned(),
            size_bytes: -1,
        };
        assert_eq!(negative.validate(), Err(ProtoError::NegativeSize(-1)));
    }

    #[test]
    fn validate_digest_function_accepts_zero_and_sha256_only() {
        assert_eq!(validate_digest_function(0), Ok(()));
        assert_eq!(validate_digest_function(DIGEST_FUNCTION_SHA256), Ok(()));
        assert!(matches!(
            validate_digest_function(2),
            Err(ProtoError::Unsupported(_))
        ));
        assert!(matches!(
            validate_digest_function(-1),
            Err(ProtoError::Unsupported(_))
        ));
    }

    #[test]
    fn parse_read_resource_accepts_valid_and_rejects_malformed() {
        let bare = parse_read_resource(&format!("blobs/{VALID_HASH}/42")).expect("bare read");
        assert_eq!(bare.hash, VALID_HASH);
        assert_eq!(bare.size_bytes, 42);

        let with_instance =
            parse_read_resource(&format!("team/prod/blobs/{VALID_HASH}/0")).expect("instanced");
        assert_eq!(with_instance.size_bytes, 0);

        for invalid in [
            "",
            "compressed-blobs/zstd/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855/0",
            &format!("blobs/{VALID_HASH}"),
            &format!("blobs/{VALID_HASH}/10/extra"),
            &format!("blobs/{VALID_HASH}/notanumber"),
            &format!("blobs/{VALID_HASH}/-5"),
            "blobs/short/10",
        ] {
            assert!(
                parse_read_resource(invalid).is_err(),
                "expected invalid read resource: {invalid}"
            );
        }
    }

    #[test]
    fn parse_write_resource_accepts_valid_and_rejects_malformed() {
        let bare =
            parse_write_resource(&format!("uploads/uuid-1/blobs/{VALID_HASH}/12")).expect("bare");
        assert_eq!(bare.hash, VALID_HASH);
        assert_eq!(bare.size_bytes, 12);

        let with_instance_and_suffix =
            parse_write_resource(&format!("inst/uploads/uuid-2/blobs/{VALID_HASH}/7/extra/meta"))
                .expect("with instance and trailing metadata");
        assert_eq!(with_instance_and_suffix.size_bytes, 7);

        for invalid in [
            "",
            &format!("blobs/{VALID_HASH}/12"),
            &format!("uploads/uuid-1/compressed-blobs/zstd/{VALID_HASH}/12"),
            &format!("uploads/uuid-1/blobs/{VALID_HASH}"),
            &format!("uploads/uuid-1/blobs/{VALID_HASH}/abc"),
            &format!("uploads/uuid-1/blobs/{VALID_HASH}/-1"),
            "uploads/uuid-1/blobs/badhash/12",
        ] {
            assert!(
                parse_write_resource(invalid).is_err(),
                "expected invalid write resource: {invalid}"
            );
        }
    }
}
