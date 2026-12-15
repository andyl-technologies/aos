//! Wire-compatible `prost::Message` definitions for REAPI v2 Execution,
//! `google.longrunning.Operations`, and Bazel Remote Asset API v1
//! (`build.bazel.remote.asset.v1.Fetch/FetchBlob`), plus 5-byte gRPC framing.
//!
//! Re-exports CAS, ActionCache, Capabilities, and `google.bytestream` messages
//! directly from [`terrane_surfaces::reapi_proto`].

use bytes::{BufMut, BytesMut};
use prost::Message;

pub use terrane_surfaces::reapi_proto::{
    BatchReadBlobsRequest, BatchReadBlobsResponse, BatchReadBlobsResponseEntry,
    BatchUpdateBlobsRequest, BatchUpdateBlobsResponse, BatchUpdateBlobsResponseEntry,
    COMPRESSOR_IDENTITY, DIGEST_FUNCTION_BLAKE3, DIGEST_FUNCTION_SHA256, FindMissingBlobsRequest,
    FindMissingBlobsResponse, GRPC_FAILED_PRECONDITION, GRPC_INTERNAL, GRPC_INVALID_ARGUMENT,
    GRPC_NOT_FOUND, GRPC_OK, GRPC_PERMISSION_DENIED, GRPC_UNAUTHENTICATED, GRPC_UNIMPLEMENTED,
    GetActionResultRequest, GetCapabilitiesRequest, ProtoDigest, ProtoStatus, ReadRequest,
    ReadResponse, ServerCapabilities, UpdateActionResultRequest, WriteRequest, WriteResponse,
};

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
