//! Wire-compatible `prost::Message` definitions for REAPI v2 (`Capabilities`,
//! `ContentAddressableStorage`, `ActionCache`, `Execution`),
//! `google.bytestream`, `google.longrunning.Operations`, `google.rpc.Status`,
//! and Bazel Remote Asset API v1 (`build.bazel.remote.asset.v1.Fetch/FetchBlob`),
//! plus 5-byte gRPC framing.

use bytes::{BufMut, BytesMut};
use prost::Message;

/// `build.bazel.remote.execution.v2.DigestFunction.Value.SHA256`.
pub const DIGEST_FUNCTION_SHA256: i32 = 1;

/// `build.bazel.remote.execution.v2.DigestFunction.Value.BLAKE3`.
pub const DIGEST_FUNCTION_BLAKE3: i32 = 9;

/// `build.bazel.remote.execution.v2.Compressor.Value.IDENTITY`.
pub const COMPRESSOR_IDENTITY: i32 = 0;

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

/// `google.bytestream.ReadRequest`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ReadRequest {
    /// Resource name (`[<instance>/]blobs/<hash>/<size>`).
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

/// Maximum decoded gRPC request body buffered for unary RPCs (`64 MiB`).
pub const MAX_GRPC_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Raw-bytes wire-equivalent of `UpdateActionResultRequest` (tag 3 encoded as
/// length-delimited bytes, wire-identical to an embedded `ActionResult` message)
/// so unknown or canonical protobuf fields round-trip byte-for-byte for `accache`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct RawUpdateActionResultRequest {
    /// Target REAPI `instance_name`.
    #[prost(string, tag = "1")]
    pub instance_name: String,
    /// Action digest being stored.
    #[prost(message, optional, tag = "2")]
    pub action_digest: Option<ProtoDigest>,
    /// Raw canonical serialized `ActionResult` protobuf bytes.
    #[prost(bytes = "vec", tag = "3")]
    pub action_result: Vec<u8>,
    /// Digest function enum value.
    #[prost(int32, tag = "5")]
    pub digest_function: i32,
}

/// `google.protobuf.Any`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ProtoAny {
    /// Type URL (e.g. `"type.googleapis.com/build.bazel.remote.execution.v2.ExecuteResponse"`).
    #[prost(string, tag = "1")]
    pub type_url: String,
    /// Serialized protobuf payload.
    #[prost(bytes = "vec", tag = "2")]
    pub value: Vec<u8>,
}

/// `build.bazel.remote.execution.v2.Action`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Action {
    /// Digest of the serialized [`Command`] message in CAS.
    #[prost(message, optional, tag = "1")]
    pub command_digest: Option<ProtoDigest>,
    /// Digest of the root [`Directory`] message in CAS.
    #[prost(message, optional, tag = "2")]
    pub input_root_digest: Option<ProtoDigest>,
    /// When `true`, the result must not be served from or written to the Action Cache.
    #[prost(bool, tag = "7")]
    pub do_not_cache: bool,
}

/// `build.bazel.remote.execution.v2.Command.EnvironmentVariable`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct EnvironmentVariable {
    /// Environment variable name.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Environment variable value.
    #[prost(string, tag = "2")]
    pub value: String,
}

/// `build.bazel.remote.execution.v2.Command`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Command {
    /// Executable arguments (`argv`).
    #[prost(string, repeated, tag = "1")]
    pub arguments: Vec<String>,
    /// Environment variables.
    #[prost(message, repeated, tag = "2")]
    pub environment_variables: Vec<EnvironmentVariable>,
    /// Legacy output file paths relative to working directory.
    #[prost(string, repeated, tag = "3")]
    pub output_files: Vec<String>,
    /// Legacy output directory paths relative to working directory.
    #[prost(string, repeated, tag = "4")]
    pub output_directories: Vec<String>,
    /// Working directory relative to input root.
    #[prost(string, tag = "6")]
    pub working_directory: String,
    /// REAPI v2.1 unified output paths relative to working directory.
    #[prost(string, repeated, tag = "7")]
    pub output_paths: Vec<String>,
}

/// `build.bazel.remote.execution.v2.FileNode`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct FileNode {
    /// File basename within its parent directory.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Content digest in CAS.
    #[prost(message, optional, tag = "2")]
    pub digest: Option<ProtoDigest>,
    /// Whether the file has executable permission.
    #[prost(bool, tag = "4")]
    pub is_executable: bool,
}

/// `build.bazel.remote.execution.v2.DirectoryNode`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct DirectoryNode {
    /// Subdirectory basename.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Digest of the child [`Directory`] proto in CAS.
    #[prost(message, optional, tag = "2")]
    pub digest: Option<ProtoDigest>,
}

/// `build.bazel.remote.execution.v2.SymlinkNode`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct SymlinkNode {
    /// Symlink basename.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Symlink target path.
    #[prost(string, tag = "2")]
    pub target: String,
}

/// `build.bazel.remote.execution.v2.Directory`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Directory {
    /// Regular files in this directory.
    #[prost(message, repeated, tag = "1")]
    pub files: Vec<FileNode>,
    /// Subdirectories in this directory.
    #[prost(message, repeated, tag = "2")]
    pub directories: Vec<DirectoryNode>,
    /// Symbolic links in this directory.
    #[prost(message, repeated, tag = "3")]
    pub symlinks: Vec<SymlinkNode>,
}

/// `build.bazel.remote.execution.v2.OutputFile`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct OutputFile {
    /// Relative path of the produced output file.
    #[prost(string, tag = "1")]
    pub path: String,
    /// Content digest in CAS.
    #[prost(message, optional, tag = "2")]
    pub digest: Option<ProtoDigest>,
    /// Whether the produced file is executable.
    #[prost(bool, tag = "4")]
    pub is_executable: bool,
    /// Optional inline file contents.
    #[prost(bytes = "vec", tag = "5")]
    pub contents: Vec<u8>,
}

/// `build.bazel.remote.execution.v2.ActionResult`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ActionResult {
    /// Output files produced by the action.
    #[prost(message, repeated, tag = "2")]
    pub output_files: Vec<OutputFile>,
    /// Process exit code (`0` = success).
    #[prost(int32, tag = "4")]
    pub exit_code: i32,
    /// Optional inline standard output.
    #[prost(bytes = "vec", tag = "5")]
    pub stdout_raw: Vec<u8>,
    /// Optional CAS digest of standard output.
    #[prost(message, optional, tag = "6")]
    pub stdout_digest: Option<ProtoDigest>,
    /// Optional inline standard error.
    #[prost(bytes = "vec", tag = "7")]
    pub stderr_raw: Vec<u8>,
    /// Optional CAS digest of standard error.
    #[prost(message, optional, tag = "8")]
    pub stderr_digest: Option<ProtoDigest>,
}

/// `build.bazel.remote.execution.v2.ExecuteRequest`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExecuteRequest {
    /// REAPI instance name (ignored for domain escalation; broker scope domain is authoritative).
    #[prost(string, tag = "1")]
    pub instance_name: String,
    /// When `true`, skip Action Cache lookup.
    #[prost(bool, tag = "3")]
    pub skip_cache_lookup: bool,
    /// Digest of the [`Action`] proto in CAS.
    #[prost(message, optional, tag = "6")]
    pub action_digest: Option<ProtoDigest>,
    /// Digest function enum (`0` or `1` = SHA-256).
    #[prost(int32, tag = "9")]
    pub digest_function: i32,
}

/// `build.bazel.remote.execution.v2.WaitExecutionRequest`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct WaitExecutionRequest {
    /// Operation name returned by `Execute`.
    #[prost(string, tag = "1")]
    pub name: String,
}

/// `build.bazel.remote.execution.v2.ExecuteResponse`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExecuteResponse {
    /// Execution result produced by the action.
    #[prost(message, optional, tag = "1")]
    pub result: Option<ActionResult>,
    /// Whether `result` was served from the Action Cache.
    #[prost(bool, tag = "2")]
    pub cached_result: bool,
    /// Execution status.
    #[prost(message, optional, tag = "3")]
    pub status: Option<ProtoStatus>,
    /// Diagnostic message.
    #[prost(string, tag = "5")]
    pub message: String,
}

/// `google.longrunning.GetOperationRequest`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct GetOperationRequest {
    /// Operation resource name.
    #[prost(string, tag = "1")]
    pub name: String,
}

/// `google.longrunning.Operation`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Operation {
    /// Unique operation resource name (e.g. `"operations/1"`).
    #[prost(string, tag = "1")]
    pub name: String,
    /// Optional metadata (`Any`).
    #[prost(message, optional, tag = "2")]
    pub metadata: Option<ProtoAny>,
    /// `true` once execution has finished.
    #[prost(bool, tag = "3")]
    pub done: bool,
    /// Error status when execution failed.
    #[prost(message, optional, tag = "4")]
    pub error: Option<ProtoStatus>,
    /// Packed [`ExecuteResponse`] when `done == true` and `error` is unset.
    #[prost(message, optional, tag = "5")]
    pub response: Option<ProtoAny>,
}

/// `build.bazel.remote.asset.v1.Qualifier`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Qualifier {
    /// Qualifier key (e.g. `"checksum.sri"`).
    #[prost(string, tag = "1")]
    pub name: String,
    /// Qualifier value (e.g. `"sha256-..."`).
    #[prost(string, tag = "2")]
    pub value: String,
}

/// `build.bazel.remote.asset.v1.FetchBlobRequest`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct FetchBlobRequest {
    /// REAPI instance name.
    #[prost(string, tag = "1")]
    pub instance_name: String,
    /// Candidate upstream URIs tried in order.
    #[prost(string, repeated, tag = "4")]
    pub uris: Vec<String>,
    /// Qualifiers (MUST include `"checksum.sri"` — fail closed without it).
    #[prost(message, repeated, tag = "5")]
    pub qualifiers: Vec<Qualifier>,
    /// Optional requested digest function (`0` or `1` = SHA-256).
    #[prost(int32, tag = "6")]
    pub digest_function: i32,
}

/// `build.bazel.remote.asset.v1.FetchBlobResponse`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct FetchBlobResponse {
    /// Result status (`code = 0` on success).
    #[prost(message, optional, tag = "1")]
    pub status: Option<ProtoStatus>,
    /// Canonical URI that satisfied the request.
    #[prost(string, tag = "2")]
    pub uri: String,
    /// Effective qualifiers applied.
    #[prost(message, repeated, tag = "3")]
    pub qualifiers: Vec<Qualifier>,
    /// Content-addressed digest of the verified blob in CAS.
    #[prost(message, optional, tag = "5")]
    pub blob_digest: Option<ProtoDigest>,
    /// Digest function used for `blob_digest`.
    #[prost(int32, tag = "6")]
    pub digest_function: i32,
}

/// Encodes one protobuf message into a 5-byte uncompressed gRPC frame
/// (`[0x00][u32 BE len][payload]`).
#[must_use]
pub fn encode_grpc_frame<M: Message>(msg: &M) -> Vec<u8> {
    let body = msg.encode_to_vec();
    encode_raw_grpc_frame(&body)
}

/// Wraps raw protobuf bytes in a 5-byte uncompressed gRPC frame.
#[must_use]
pub fn encode_raw_grpc_frame(body: &[u8]) -> Vec<u8> {
    let mut out = BytesMut::with_capacity(5 + body.len());
    out.put_u8(0);
    out.put_u32(u32::try_from(body.len()).unwrap_or(u32::MAX));
    out.put_slice(body);
    out.to_vec()
}

/// Decodes one or more uncompressed 5-byte length-prefixed gRPC frames from `buf`.
///
/// # Errors
/// Returns an error string on truncated frames or compressed frames (`flag != 0`).
pub fn decode_grpc_frames(mut buf: &[u8]) -> Result<Vec<&[u8]>, String> {
    let mut frames = Vec::new();
    while !buf.is_empty() {
        if buf.len() < 5 {
            return Err("truncated gRPC frame header".to_string());
        }
        let compressed = buf[0];
        if compressed != 0 {
            return Err(format!(
                "compressed gRPC frames unsupported (flag={compressed})"
            ));
        }
        let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
        buf = &buf[5..];
        if buf.len() < len {
            return Err(format!(
                "truncated gRPC frame body: expected {len} bytes, have {}",
                buf.len()
            ));
        }
        frames.push(&buf[..len]);
        buf = &buf[len..];
    }
    Ok(frames)
}
