//! Wire-compatible `prost::Message` definitions for Bazel Remote Execution API
//! v2 (`build.bazel.remote.execution.v2`), `google.bytestream`, and
//! `google.rpc.Status`.
//!
//! Field numbers match the upstream protobuf definitions so standard REAPI v2
//! gRPC clients (Bazel, Buck2, Buildbarn, Reclient) interoperate directly.

use prost::Message;

use crate::reapi::{BlobDigest, Capabilities, Compressor, DigestAlg};

/// `build.bazel.remote.execution.v2.DigestFunction.Value.SHA256`.
pub const DIGEST_FUNCTION_SHA256: i32 = 1;

/// `build.bazel.remote.execution.v2.DigestFunction.Value.BLAKE3`.
pub const DIGEST_FUNCTION_BLAKE3: i32 = 9;

/// `build.bazel.remote.execution.v2.Compressor.Value.IDENTITY`.
pub const COMPRESSOR_IDENTITY: i32 = 0;

/// `build.bazel.remote.execution.v2.Compressor.Value.ZSTD`.
pub const COMPRESSOR_ZSTD: i32 = 1;

/// `build.bazel.remote.execution.v2.SymlinkAbsolutePathStrategy.Value.ALLOWED`.
pub const SYMLINK_ABSOLUTE_PATH_ALLOWED: i32 = 2;

/// `google.rpc.Code.OK`.
pub const GRPC_OK: i32 = 0;

/// `google.rpc.Code.INVALID_ARGUMENT`.
pub const GRPC_INVALID_ARGUMENT: i32 = 3;

/// `google.rpc.Code.NOT_FOUND`.
pub const GRPC_NOT_FOUND: i32 = 5;

/// `google.rpc.Code.PERMISSION_DENIED`.
pub const GRPC_PERMISSION_DENIED: i32 = 7;

/// `google.rpc.Code.FAILED_PRECONDITION`.
pub const GRPC_FAILED_PRECONDITION: i32 = 9;

/// `google.rpc.Code.UNIMPLEMENTED`.
pub const GRPC_UNIMPLEMENTED: i32 = 12;

/// `google.rpc.Code.INTERNAL`.
pub const GRPC_INTERNAL: i32 = 13;

/// `google.rpc.Code.UNAUTHENTICATED`.
pub const GRPC_UNAUTHENTICATED: i32 = 16;

/// Converts a REAPI `DigestFunction.Value` enum integer into [`DigestAlg`].
///
/// Unspecified (`0`) defaults to [`DigestAlg::Sha256`] per REAPI v2.
#[must_use]
pub const fn digest_alg_from_proto(code: i32) -> Option<DigestAlg> {
    match code {
        0 | DIGEST_FUNCTION_SHA256 => Some(DigestAlg::Sha256),
        DIGEST_FUNCTION_BLAKE3 => Some(DigestAlg::Blake3),
        _ => None,
    }
}

/// Converts [`DigestAlg`] into its REAPI `DigestFunction.Value` integer.
#[must_use]
pub const fn digest_alg_to_proto(alg: DigestAlg) -> i32 {
    match alg {
        DigestAlg::Sha256 => DIGEST_FUNCTION_SHA256,
        DigestAlg::Blake3 => DIGEST_FUNCTION_BLAKE3,
    }
}

/// Converts [`Compressor`] into its REAPI `Compressor.Value` integer.
#[must_use]
pub const fn compressor_to_proto(comp: Compressor) -> i32 {
    match comp {
        Compressor::Identity => COMPRESSOR_IDENTITY,
        Compressor::Zstd => COMPRESSOR_ZSTD,
    }
}

/// `build.bazel.remote.execution.v2.Digest`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ProtoDigest {
    /// Hex-encoded digest hash.
    #[prost(string, tag = "1")]
    pub hash: String,
    /// Size of the referenced blob in bytes.
    #[prost(int64, tag = "2")]
    pub size_bytes: i64,
}

impl ProtoDigest {
    /// Converts a [`BlobDigest`] into its wire protobuf representation.
    #[must_use]
    pub fn from_blob(digest: &BlobDigest) -> Self {
        Self {
            hash: String::from_utf8_lossy(&digest.hash).into_owned(),
            size_bytes: i64::try_from(digest.size).unwrap_or(i64::MAX),
        }
    }

    /// Converts this wire digest into a [`BlobDigest`] under `alg`, returning
    /// `None` if `size_bytes` is negative.
    #[must_use]
    pub fn into_blob(self, alg: DigestAlg) -> Option<BlobDigest> {
        let size = u64::try_from(self.size_bytes).ok()?;
        Some(BlobDigest {
            alg,
            hash: self.hash.into_bytes(),
            size,
        })
    }
}

/// `google.rpc.Status`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ProtoStatus {
    /// gRPC status code (`google.rpc.Code`).
    #[prost(int32, tag = "1")]
    pub code: i32,
    /// Human-readable diagnostic message.
    #[prost(string, tag = "2")]
    pub message: String,
}

impl ProtoStatus {
    /// Constructs an `OK` status (`code = 0`).
    #[must_use]
    pub fn ok() -> Self {
        Self {
            code: GRPC_OK,
            message: String::new(),
        }
    }

    /// Constructs a non-OK status with `code` and `message`.
    #[must_use]
    pub fn error(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// `build.bazel.remote.execution.v2.SemVer`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct SemVer {
    /// Major version number.
    #[prost(int32, tag = "1")]
    pub major: i32,
    /// Minor version number.
    #[prost(int32, tag = "2")]
    pub minor: i32,
    /// Patch version number.
    #[prost(int32, tag = "3")]
    pub patch: i32,
    /// Pre-release label, if any.
    #[prost(string, tag = "4")]
    pub prerelease: String,
}

/// `google.protobuf.Timestamp`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ProtoTimestamp {
    /// Seconds of UTC time since Unix epoch.
    #[prost(int64, tag = "1")]
    pub seconds: i64,
    /// Non-negative fractions of a second at nanosecond resolution.
    #[prost(int32, tag = "2")]
    pub nanos: i32,
}

/// `google.protobuf.Duration`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ProtoDuration {
    /// Signed seconds of the span of time.
    #[prost(int64, tag = "1")]
    pub seconds: i64,
    /// Signed fractions of a second at nanosecond resolution.
    #[prost(int32, tag = "2")]
    pub nanos: i32,
}

/// `google.protobuf.UInt32Value`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ProtoUInt32Value {
    /// Wrapped unsigned 32-bit integer value.
    #[prost(uint32, tag = "1")]
    pub value: u32,
}

/// `google.protobuf.Any`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ProtoAny {
    /// URL/resource name uniquely identifying the type of the serialized message.
    #[prost(string, tag = "1")]
    pub type_url: String,
    /// Valid serialized protocol buffer bytes of the specified type.
    #[prost(bytes = "vec", tag = "2")]
    pub value: Vec<u8>,
}

/// `build.bazel.remote.execution.v2.NodeProperty`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct NodeProperty {
    /// Property name.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Property value.
    #[prost(string, tag = "2")]
    pub value: String,
}

/// `build.bazel.remote.execution.v2.NodeProperties`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct NodeProperties {
    /// Additional key-value properties attached to a node.
    #[prost(message, repeated, tag = "1")]
    pub properties: Vec<NodeProperty>,
    /// File modification timestamp.
    #[prost(message, optional, tag = "2")]
    pub mtime: Option<ProtoTimestamp>,
    /// Unix file mode bits.
    #[prost(message, optional, tag = "3")]
    pub unix_mode: Option<ProtoUInt32Value>,
}

/// `build.bazel.remote.execution.v2.OutputFile`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct OutputFile {
    /// Output file path relative to the action working directory.
    #[prost(string, tag = "1")]
    pub path: String,
    /// CAS digest of the output file contents.
    #[prost(message, optional, tag = "2")]
    pub digest: Option<ProtoDigest>,
    /// Whether the executable permission bit is set.
    #[prost(bool, tag = "4")]
    pub is_executable: bool,
    /// Optional inlined file bytes.
    #[prost(bytes = "vec", tag = "5")]
    pub contents: Vec<u8>,
    /// Optional extended node properties.
    #[prost(message, optional, tag = "7")]
    pub node_properties: Option<NodeProperties>,
}

/// `build.bazel.remote.execution.v2.OutputSymlink`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct OutputSymlink {
    /// Output symlink path relative to the action working directory.
    #[prost(string, tag = "1")]
    pub path: String,
    /// Symlink target path.
    #[prost(string, tag = "2")]
    pub target: String,
    /// Optional extended node properties.
    #[prost(message, optional, tag = "4")]
    pub node_properties: Option<NodeProperties>,
}

/// `build.bazel.remote.execution.v2.ExecutedActionMetadata`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExecutedActionMetadata {
    /// Name of the worker that executed the action.
    #[prost(string, tag = "1")]
    pub worker: String,
    /// When the action was added to the execution queue.
    #[prost(message, optional, tag = "2")]
    pub queued_timestamp: Option<ProtoTimestamp>,
    /// When the worker received the action.
    #[prost(message, optional, tag = "3")]
    pub worker_start_timestamp: Option<ProtoTimestamp>,
    /// When the worker completed the action.
    #[prost(message, optional, tag = "4")]
    pub worker_completed_timestamp: Option<ProtoTimestamp>,
    /// When the worker began fetching action inputs.
    #[prost(message, optional, tag = "5")]
    pub input_fetch_start_timestamp: Option<ProtoTimestamp>,
    /// When the worker finished fetching action inputs.
    #[prost(message, optional, tag = "6")]
    pub input_fetch_completed_timestamp: Option<ProtoTimestamp>,
    /// When the worker began executing the action command.
    #[prost(message, optional, tag = "7")]
    pub execution_start_timestamp: Option<ProtoTimestamp>,
    /// When the worker finished executing the action command.
    #[prost(message, optional, tag = "8")]
    pub execution_completed_timestamp: Option<ProtoTimestamp>,
    /// When the worker began uploading action outputs.
    #[prost(message, optional, tag = "9")]
    pub output_upload_start_timestamp: Option<ProtoTimestamp>,
    /// When the worker finished uploading action outputs.
    #[prost(message, optional, tag = "10")]
    pub output_upload_completed_timestamp: Option<ProtoTimestamp>,
    /// Optional implementation-specific auxiliary metadata payloads.
    #[prost(message, repeated, tag = "11")]
    pub auxiliary_metadata: Vec<ProtoAny>,
    /// Optional virtual execution duration reported by the worker.
    #[prost(message, optional, tag = "12")]
    pub virtual_execution_duration: Option<ProtoDuration>,
}

/// `build.bazel.remote.execution.v2.OutputDirectory`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct OutputDirectory {
    /// Output directory path relative to the action working directory.
    #[prost(string, tag = "1")]
    pub path: String,
    /// Digest of a [`Tree`] protobuf in CAS.
    #[prost(message, optional, tag = "3")]
    pub tree_digest: Option<ProtoDigest>,
    /// Whether the tree's children are topologically sorted.
    #[prost(bool, tag = "4")]
    pub is_topologically_sorted: bool,
    /// Digest of a root [`Directory`] protobuf in CAS (REAPI v2.2+).
    #[prost(message, optional, tag = "5")]
    pub root_directory_digest: Option<ProtoDigest>,
}

/// `build.bazel.remote.execution.v2.ActionResult`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ActionResult {
    /// Regular output files produced by the action.
    #[prost(message, repeated, tag = "2")]
    pub output_files: Vec<OutputFile>,
    /// Output directories produced by the action.
    #[prost(message, repeated, tag = "3")]
    pub output_directories: Vec<OutputDirectory>,
    /// Action process exit code.
    #[prost(int32, tag = "4")]
    pub exit_code: i32,
    /// Optional inlined standard output bytes.
    #[prost(bytes = "vec", tag = "5")]
    pub stdout_raw: Vec<u8>,
    /// Optional CAS digest of standard output.
    #[prost(message, optional, tag = "6")]
    pub stdout_digest: Option<ProtoDigest>,
    /// Optional inlined standard error bytes.
    #[prost(bytes = "vec", tag = "7")]
    pub stderr_raw: Vec<u8>,
    /// Optional CAS digest of standard error.
    #[prost(message, optional, tag = "8")]
    pub stderr_digest: Option<ProtoDigest>,
    /// Optional execution timing and worker metadata.
    #[prost(message, optional, tag = "9")]
    pub execution_metadata: Option<ExecutedActionMetadata>,
    /// Deprecated file symlinks (REAPI v2.0 compatibility, tag 10).
    #[prost(message, repeated, tag = "10")]
    pub output_file_symlinks: Vec<OutputSymlink>,
    /// Deprecated directory symlinks (REAPI v2.0 compatibility, tag 11).
    #[prost(message, repeated, tag = "11")]
    pub output_directory_symlinks: Vec<OutputSymlink>,
    /// Output symlinks (REAPI v2.1+, tag 12).
    #[prost(message, repeated, tag = "12")]
    pub output_symlinks: Vec<OutputSymlink>,
}

/// `build.bazel.remote.execution.v2.FileNode`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct FileNode {
    /// Entry name within its parent directory.
    #[prost(string, tag = "1")]
    pub name: String,
    /// CAS digest of the file contents.
    #[prost(message, optional, tag = "2")]
    pub digest: Option<ProtoDigest>,
    /// Whether the file is executable.
    #[prost(bool, tag = "4")]
    pub is_executable: bool,
    /// Optional extended node properties.
    #[prost(message, optional, tag = "6")]
    pub node_properties: Option<NodeProperties>,
}

/// `build.bazel.remote.execution.v2.DirectoryNode`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct DirectoryNode {
    /// Subdirectory name within its parent directory.
    #[prost(string, tag = "1")]
    pub name: String,
    /// CAS digest of the child [`Directory`] message.
    #[prost(message, optional, tag = "2")]
    pub digest: Option<ProtoDigest>,
}

/// `build.bazel.remote.execution.v2.SymlinkNode`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct SymlinkNode {
    /// Symlink name within its parent directory.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Symlink target path.
    #[prost(string, tag = "2")]
    pub target: String,
    /// Optional extended node properties.
    #[prost(message, optional, tag = "4")]
    pub node_properties: Option<NodeProperties>,
}

/// `build.bazel.remote.execution.v2.Directory`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Directory {
    /// Files directly contained in this directory.
    #[prost(message, repeated, tag = "1")]
    pub files: Vec<FileNode>,
    /// Subdirectories directly contained in this directory.
    #[prost(message, repeated, tag = "2")]
    pub directories: Vec<DirectoryNode>,
    /// Symlinks directly contained in this directory.
    #[prost(message, repeated, tag = "3")]
    pub symlinks: Vec<SymlinkNode>,
    /// Optional extended node properties.
    #[prost(message, optional, tag = "5")]
    pub node_properties: Option<NodeProperties>,
}

/// `build.bazel.remote.execution.v2.Tree`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Tree {
    /// Root directory of the tree.
    #[prost(message, optional, tag = "1")]
    pub root: Option<Directory>,
    /// All descendant directories referenced by `root`.
    #[prost(message, repeated, tag = "2")]
    pub children: Vec<Directory>,
}

/// `build.bazel.remote.execution.v2.FindMissingBlobsRequest`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct FindMissingBlobsRequest {
    /// Target REAPI `instance_name`.
    #[prost(string, tag = "1")]
    pub instance_name: String,
    /// Blobs whose presence is being queried.
    #[prost(message, repeated, tag = "2")]
    pub blob_digests: Vec<ProtoDigest>,
    /// Digest function enum value (`0` or `1` = SHA-256, `9` = BLAKE3).
    #[prost(int32, tag = "3")]
    pub digest_function: i32,
}

/// `build.bazel.remote.execution.v2.FindMissingBlobsResponse`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct FindMissingBlobsResponse {
    /// Blobs absent from the CAS.
    #[prost(message, repeated, tag = "2")]
    pub missing_blob_digests: Vec<ProtoDigest>,
}

/// `build.bazel.remote.execution.v2.BatchReadBlobsRequest`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct BatchReadBlobsRequest {
    /// Target REAPI `instance_name`.
    #[prost(string, tag = "1")]
    pub instance_name: String,
    /// Digests of blobs to fetch.
    #[prost(message, repeated, tag = "2")]
    pub digests: Vec<ProtoDigest>,
    /// Compressors the client can decode.
    #[prost(int32, repeated, tag = "3")]
    pub acceptable_compressors: Vec<i32>,
    /// Digest function enum value.
    #[prost(int32, tag = "4")]
    pub digest_function: i32,
}

/// `build.bazel.remote.execution.v2.BatchReadBlobsResponse.Response`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct BatchReadBlobsResponseEntry {
    /// Requested blob digest.
    #[prost(message, optional, tag = "1")]
    pub digest: Option<ProtoDigest>,
    /// Raw (or compressed) blob bytes.
    #[prost(bytes = "vec", tag = "2")]
    pub data: Vec<u8>,
    /// Per-blob status.
    #[prost(message, optional, tag = "3")]
    pub status: Option<ProtoStatus>,
    /// Compressor applied to `data`.
    #[prost(int32, tag = "4")]
    pub compressor: i32,
}

/// `build.bazel.remote.execution.v2.BatchReadBlobsResponse`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct BatchReadBlobsResponse {
    /// Per-digest read outcomes.
    #[prost(message, repeated, tag = "1")]
    pub responses: Vec<BatchReadBlobsResponseEntry>,
}

/// `build.bazel.remote.execution.v2.BatchUpdateBlobsRequest.Request`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct BatchUpdateBlobsRequestEntry {
    /// Expected blob digest.
    #[prost(message, optional, tag = "1")]
    pub digest: Option<ProtoDigest>,
    /// Raw (or compressed) blob bytes.
    #[prost(bytes = "vec", tag = "2")]
    pub data: Vec<u8>,
    /// Compressor applied to `data`.
    #[prost(int32, tag = "3")]
    pub compressor: i32,
}

/// `build.bazel.remote.execution.v2.BatchUpdateBlobsRequest`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct BatchUpdateBlobsRequest {
    /// Target REAPI `instance_name`.
    #[prost(string, tag = "1")]
    pub instance_name: String,
    /// Individual blob upload requests.
    #[prost(message, repeated, tag = "2")]
    pub requests: Vec<BatchUpdateBlobsRequestEntry>,
    /// Digest function enum value.
    #[prost(int32, tag = "5")]
    pub digest_function: i32,
}

/// `build.bazel.remote.execution.v2.BatchUpdateBlobsResponse.Response`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct BatchUpdateBlobsResponseEntry {
    /// Uploaded blob digest.
    #[prost(message, optional, tag = "1")]
    pub digest: Option<ProtoDigest>,
    /// Per-blob upload status.
    #[prost(message, optional, tag = "2")]
    pub status: Option<ProtoStatus>,
}

/// `build.bazel.remote.execution.v2.BatchUpdateBlobsResponse`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct BatchUpdateBlobsResponse {
    /// Per-blob upload outcomes.
    #[prost(message, repeated, tag = "1")]
    pub responses: Vec<BatchUpdateBlobsResponseEntry>,
}

/// `build.bazel.remote.execution.v2.GetTreeRequest`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct GetTreeRequest {
    /// Target REAPI `instance_name`.
    #[prost(string, tag = "1")]
    pub instance_name: String,
    /// Digest of the root [`Directory`] protobuf in CAS.
    #[prost(message, optional, tag = "2")]
    pub root_digest: Option<ProtoDigest>,
    /// Optional maximum number of directories to return (`0` = server default / stream all).
    #[prost(int32, tag = "3")]
    pub page_size: i32,
    /// Opaque pagination token returned by a previous [`GetTreeResponse`].
    #[prost(string, tag = "4")]
    pub page_token: String,
    /// Digest function enum value (`0` or `1` = SHA-256, `9` = BLAKE3).
    #[prost(int32, tag = "5")]
    pub digest_function: i32,
}

/// `build.bazel.remote.execution.v2.GetTreeResponse`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct GetTreeResponse {
    /// Batch of [`Directory`] messages reachable from `root_digest`.
    #[prost(message, repeated, tag = "1")]
    pub directories: Vec<Directory>,
    /// Pagination token to resume listing remaining directories, if any.
    #[prost(string, tag = "2")]
    pub next_page_token: String,
}

/// `build.bazel.remote.execution.v2.GetActionResultRequest`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct GetActionResultRequest {
    /// Target REAPI `instance_name`.
    #[prost(string, tag = "1")]
    pub instance_name: String,
    /// Action digest whose result is queried.
    #[prost(message, optional, tag = "2")]
    pub action_digest: Option<ProtoDigest>,
    /// Hint requesting stdout inlining.
    #[prost(bool, tag = "3")]
    pub inline_stdout: bool,
    /// Hint requesting stderr inlining.
    #[prost(bool, tag = "4")]
    pub inline_stderr: bool,
    /// Hint requesting output file inlining.
    #[prost(string, repeated, tag = "5")]
    pub inline_output_files: Vec<String>,
    /// Digest function enum value.
    #[prost(int32, tag = "6")]
    pub digest_function: i32,
}

/// `build.bazel.remote.execution.v2.UpdateActionResultRequest`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct UpdateActionResultRequest {
    /// Target REAPI `instance_name`.
    #[prost(string, tag = "1")]
    pub instance_name: String,
    /// Action digest being stored.
    #[prost(message, optional, tag = "2")]
    pub action_digest: Option<ProtoDigest>,
    /// Action result payload.
    #[prost(message, optional, tag = "3")]
    pub action_result: Option<ActionResult>,
    /// Digest function enum value.
    #[prost(int32, tag = "5")]
    pub digest_function: i32,
}

/// `build.bazel.remote.execution.v2.GetCapabilitiesRequest`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct GetCapabilitiesRequest {
    /// Target REAPI `instance_name`.
    #[prost(string, tag = "1")]
    pub instance_name: String,
}

/// `build.bazel.remote.execution.v2.ActionCacheUpdateCapabilities`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ActionCacheUpdateCapabilities {
    /// Whether `UpdateActionResult` is permitted.
    #[prost(bool, tag = "1")]
    pub update_enabled: bool,
}

/// `build.bazel.remote.execution.v2.CacheCapabilities`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct CacheCapabilities {
    /// Supported digest function enum values.
    #[prost(int32, repeated, tag = "1")]
    pub digest_functions: Vec<i32>,
    /// Action cache update permissions.
    #[prost(message, optional, tag = "2")]
    pub action_cache_update_capabilities: Option<ActionCacheUpdateCapabilities>,
    /// Maximum aggregate byte size of a batch CAS RPC.
    #[prost(int64, tag = "4")]
    pub max_batch_total_size_bytes: i64,
    /// Policy for absolute symlinks.
    #[prost(int32, tag = "5")]
    pub symlink_absolute_path_strategy: i32,
    /// Supported compressors for CAS reads.
    #[prost(int32, repeated, tag = "6")]
    pub supported_compressors: Vec<i32>,
    /// Supported compressors for batch CAS updates.
    #[prost(int32, repeated, tag = "7")]
    pub supported_batch_update_compressors: Vec<i32>,
}

/// `build.bazel.remote.execution.v2.ServerCapabilities`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ServerCapabilities {
    /// CAS and Action Cache capabilities.
    #[prost(message, optional, tag = "1")]
    pub cache_capabilities: Option<CacheCapabilities>,
    /// Lowest supported REAPI semantic version.
    #[prost(message, optional, tag = "4")]
    pub low_api_version: Option<SemVer>,
    /// Highest supported REAPI semantic version.
    #[prost(message, optional, tag = "5")]
    pub high_api_version: Option<SemVer>,
}

impl ServerCapabilities {
    /// Builds a wire [`ServerCapabilities`] message from domain [`Capabilities`].
    #[must_use]
    pub fn from_domain(caps: &Capabilities, max_batch_total_size_bytes: i64) -> Self {
        let compressors: Vec<i32> = caps
            .supported_compressors
            .iter()
            .copied()
            .map(compressor_to_proto)
            .collect();
        Self {
            cache_capabilities: Some(CacheCapabilities {
                digest_functions: caps
                    .digest_functions
                    .iter()
                    .copied()
                    .map(digest_alg_to_proto)
                    .collect(),
                action_cache_update_capabilities: Some(ActionCacheUpdateCapabilities {
                    update_enabled: caps.action_cache_update_enabled,
                }),
                max_batch_total_size_bytes,
                symlink_absolute_path_strategy: SYMLINK_ABSOLUTE_PATH_ALLOWED,
                supported_compressors: compressors.clone(),
                supported_batch_update_compressors: compressors,
            }),
            low_api_version: Some(SemVer {
                major: 2,
                minor: 0,
                patch: 0,
                prerelease: String::new(),
            }),
            high_api_version: Some(SemVer {
                major: 2,
                minor: 3,
                patch: 0,
                prerelease: String::new(),
            }),
        }
    }
}

/// `google.bytestream.ReadRequest`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ReadRequest {
    /// Resource name (`[<instance>/]blobs/<hash>/<size>` or `compressed-blobs/zstd/<hash>/<size>`).
    #[prost(string, tag = "1")]
    pub resource_name: String,
    /// Starting byte offset.
    #[prost(int64, tag = "2")]
    pub read_offset: i64,
    /// Maximum bytes to return (`0` means read to end).
    #[prost(int64, tag = "3")]
    pub read_limit: i64,
}

/// `google.bytestream.ReadResponse`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ReadResponse {
    /// Chunk of response bytes (field tag 10 per `bytestream.proto`).
    #[prost(bytes = "vec", tag = "10")]
    pub data: Vec<u8>,
}

/// `google.bytestream.WriteRequest`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct WriteRequest {
    /// Resource name (`[<instance>/]uploads/<uuid>/blobs/<hash>/<size>`).
    #[prost(string, tag = "1")]
    pub resource_name: String,
    /// Byte offset of `data` within the upload stream.
    #[prost(int64, tag = "2")]
    pub write_offset: i64,
    /// `true` on the final chunk of the upload.
    #[prost(bool, tag = "3")]
    pub finish_write: bool,
    /// Chunk bytes (field tag 10 per `bytestream.proto`).
    #[prost(bytes = "vec", tag = "10")]
    pub data: Vec<u8>,
}

/// `google.bytestream.WriteResponse`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct WriteResponse {
    /// Total committed uncompressed byte length.
    #[prost(int64, tag = "1")]
    pub committed_size: i64,
}

/// `google.bytestream.QueryWriteStatusRequest`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct QueryWriteStatusRequest {
    /// Resource name of an in-progress or completed upload.
    #[prost(string, tag = "1")]
    pub resource_name: String,
}

/// `google.bytestream.QueryWriteStatusResponse`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct QueryWriteStatusResponse {
    /// Bytes committed so far.
    #[prost(int64, tag = "1")]
    pub committed_size: i64,
    /// Whether the upload has finished.
    #[prost(bool, tag = "2")]
    pub complete: bool,
}
