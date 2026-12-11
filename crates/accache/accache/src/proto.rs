//! REAPI v2 and ByteStream wire definitions.
//!
//! Field numbers match upstream `remote_execution.proto`, `bytestream.proto`,
//! and `status.proto` so `accache` speaks both Bazel's on-disk cache layout
//! and the REAPI v2 gRPC protocol over Unix domain sockets.
//!
//! Only regular-file outputs are accepted. Unsupported protobuf fields on
//! `ActionResult` cause an entry to be rejected through canonical re-encoding
//! before restoration. The local action input is an inventory, not a
//! remote-executable filesystem; remote execution will require a separate
//! platform and input-tree adapter.

use prost::Message;

/// REAPI `DigestFunction.Value.SHA256`.
pub const DIGEST_FUNCTION_SHA256: i32 = 1;

/// REAPI `Compressor.Value.IDENTITY`.
pub const COMPRESSOR_IDENTITY: i32 = 0;

/// Identifies content by SHA-256 and byte length.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Digest {
    /// Lowercase hexadecimal SHA-256 digest.
    #[prost(string, tag = "1")]
    pub hash: String,
    /// Exact content length.
    #[prost(int64, tag = "2")]
    pub size_bytes: i64,
}

/// References the command and local inventory tree for an action.
#[derive(Clone, PartialEq, Message)]
pub struct Action {
    /// Digest of the serialized command.
    #[prost(message, optional, tag = "1")]
    pub command_digest: Option<Digest>,
    /// Digest of the local inventory directory.
    #[prost(message, optional, tag = "2")]
    pub input_root_digest: Option<Digest>,
}

/// Records arguments, environment digests, and encoded output names.
#[derive(Clone, PartialEq, Message)]
pub struct Command {
    /// Compiler executable followed by its original arguments.
    #[prost(string, repeated, tag = "1")]
    pub arguments: Vec<String>,
    /// Effective environment names and value digests for action identity.
    #[prost(message, repeated, tag = "2")]
    pub environment_variables: Vec<EnvironmentVariable>,
    /// Working directory encoded relative to the filesystem root.
    #[prost(string, tag = "6")]
    pub working_directory: String,
    /// Encoded output names mapped through the current invocation.
    #[prost(string, repeated, tag = "7")]
    pub output_paths: Vec<String>,
}

/// Stores an effective environment name and value digest in the command blob.
#[derive(Clone, PartialEq, Message)]
pub struct EnvironmentVariable {
    /// Entry name within its containing message.
    #[prost(string, tag = "1")]
    pub name: String,
    /// SHA-256 digest of the environment value visible to the compiler.
    #[prost(string, tag = "2")]
    pub value: String,
}

/// Contains the files of the local inventory root.
#[derive(Clone, PartialEq, Message)]
pub struct Directory {
    /// Regular files contained by this directory.
    #[prost(message, repeated, tag = "1")]
    pub files: Vec<FileNode>,
}

/// References a named inventory file in the CAS.
#[derive(Clone, PartialEq, Message)]
pub struct FileNode {
    /// Entry name within its containing message.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Content digest of this file.
    #[prost(message, optional, tag = "2")]
    pub digest: Option<Digest>,
    /// Whether any executable mode bit is present.
    #[prost(bool, tag = "4")]
    pub is_executable: bool,
}

/// References an output blob through an invocation-validated wire name.
#[derive(Clone, PartialEq, Message)]
pub struct OutputFile {
    /// Encoded output name; never used directly as a destination.
    #[prost(string, tag = "1")]
    pub path: String,
    /// Content digest of this file.
    #[prost(message, optional, tag = "2")]
    pub digest: Option<Digest>,
    /// Whether any executable mode bit is present.
    #[prost(bool, tag = "4")]
    pub is_executable: bool,
}

/// References the command and local inventory tree for an action.
/// Stores successful output references and replayable compiler diagnostics.
#[derive(Clone, PartialEq, Message)]
pub struct ActionResult {
    /// Complete set of present regular outputs.
    #[prost(message, repeated, tag = "2")]
    pub output_files: Vec<OutputFile>,
    /// Compiler exit code; local publication only stores success.
    #[prost(int32, tag = "4")]
    pub exit_code: i32,
    /// Exact captured standard output.
    #[prost(bytes = "vec", tag = "5")]
    pub stdout_raw: Vec<u8>,
    /// Exact captured standard error.
    #[prost(bytes = "vec", tag = "7")]
    pub stderr_raw: Vec<u8>,
}

/// Embedded `google.rpc.Status` returned in batch responses.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct RpcStatus {
    /// Canonical gRPC status code (`0` means OK).
    #[prost(int32, tag = "1")]
    pub code: i32,
    /// Human-readable error detail.
    #[prost(string, tag = "2")]
    pub message: String,
}

/// `ActionCache/GetActionResult` request.
#[derive(Clone, PartialEq, Message)]
pub struct GetActionResultRequest {
    /// Optional REAPI instance name.
    #[prost(string, tag = "1")]
    pub instance_name: String,
    /// Digest of the serialized [`Action`].
    #[prost(message, optional, tag = "2")]
    pub action_digest: Option<Digest>,
    /// Requests inlined stdout bytes when the server stores stdout in CAS.
    #[prost(bool, tag = "3")]
    pub inline_stdout: bool,
    /// Requests inlined stderr bytes when the server stores stderr in CAS.
    #[prost(bool, tag = "4")]
    pub inline_stderr: bool,
    /// Output paths requested to be inlined into the returned [`ActionResult`].
    #[prost(string, repeated, tag = "5")]
    pub inline_output_files: Vec<String>,
    /// Digest function selector (`1` = SHA-256).
    #[prost(int32, tag = "6")]
    pub digest_function: i32,
}

/// `ActionCache/UpdateActionResult` request.
#[derive(Clone, PartialEq, Message)]
pub struct UpdateActionResultRequest {
    /// Optional REAPI instance name.
    #[prost(string, tag = "1")]
    pub instance_name: String,
    /// Digest of the serialized [`Action`].
    #[prost(message, optional, tag = "2")]
    pub action_digest: Option<Digest>,
    /// Result to record for the action.
    #[prost(message, optional, tag = "3")]
    pub action_result: Option<ActionResult>,
    /// Digest function selector (`1` = SHA-256).
    #[prost(int32, tag = "5")]
    pub digest_function: i32,
}

/// `ContentAddressableStorage/FindMissingBlobs` request.
#[derive(Clone, PartialEq, Message)]
pub struct FindMissingBlobsRequest {
    /// Optional REAPI instance name.
    #[prost(string, tag = "1")]
    pub instance_name: String,
    /// Digests to probe in CAS.
    #[prost(message, repeated, tag = "2")]
    pub blob_digests: Vec<Digest>,
    /// Digest function selector (`1` = SHA-256).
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

/// Single upload entry in [`BatchUpdateBlobsRequest`].
#[derive(Clone, PartialEq, Message)]
pub struct BatchUpdateBlobsRequestEntry {
    /// Expected content digest.
    #[prost(message, optional, tag = "1")]
    pub digest: Option<Digest>,
    /// Raw blob bytes.
    #[prost(bytes = "vec", tag = "2")]
    pub data: Vec<u8>,
    /// Compressor selector (`0` = identity).
    #[prost(int32, tag = "3")]
    pub compressor: i32,
}

/// `ContentAddressableStorage/BatchUpdateBlobs` request.
#[derive(Clone, PartialEq, Message)]
pub struct BatchUpdateBlobsRequest {
    /// Optional REAPI instance name.
    #[prost(string, tag = "1")]
    pub instance_name: String,
    /// Blobs to upload in one batch.
    #[prost(message, repeated, tag = "2")]
    pub requests: Vec<BatchUpdateBlobsRequestEntry>,
    /// Digest function selector (`1` = SHA-256).
    #[prost(int32, tag = "5")]
    pub digest_function: i32,
}

/// Single status entry in [`BatchUpdateBlobsResponse`].
#[derive(Clone, PartialEq, Message)]
pub struct BatchUpdateBlobsResponseEntry {
    /// Digest of the uploaded blob.
    #[prost(message, optional, tag = "1")]
    pub digest: Option<Digest>,
    /// Per-blob status (`code == 0` on success).
    #[prost(message, optional, tag = "2")]
    pub status: Option<RpcStatus>,
}

/// `ContentAddressableStorage/BatchUpdateBlobs` response.
#[derive(Clone, PartialEq, Message)]
pub struct BatchUpdateBlobsResponse {
    /// Per-blob upload statuses.
    #[prost(message, repeated, tag = "1")]
    pub responses: Vec<BatchUpdateBlobsResponseEntry>,
}

/// `ContentAddressableStorage/BatchReadBlobs` request.
#[derive(Clone, PartialEq, Message)]
pub struct BatchReadBlobsRequest {
    /// Optional REAPI instance name.
    #[prost(string, tag = "1")]
    pub instance_name: String,
    /// Digests to fetch in one batch.
    #[prost(message, repeated, tag = "2")]
    pub digests: Vec<Digest>,
    /// Acceptable compressors (`0` = identity).
    #[prost(int32, repeated, tag = "3")]
    pub acceptable_compressors: Vec<i32>,
    /// Digest function selector (`1` = SHA-256).
    #[prost(int32, tag = "4")]
    pub digest_function: i32,
}

/// Single blob entry in [`BatchReadBlobsResponse`].
#[derive(Clone, PartialEq, Message)]
pub struct BatchReadBlobsResponseEntry {
    /// Requested blob digest.
    #[prost(message, optional, tag = "1")]
    pub digest: Option<Digest>,
    /// Raw blob bytes when `status` is OK.
    #[prost(bytes = "vec", tag = "2")]
    pub data: Vec<u8>,
    /// Per-blob result status (field tag 3 per `remote_execution.proto`).
    #[prost(message, optional, tag = "3")]
    pub status: Option<RpcStatus>,
    /// Compressor applied to `data` (field tag 4 per `remote_execution.proto`).
    #[prost(int32, tag = "4")]
    pub compressor: i32,
}

/// `ContentAddressableStorage/BatchReadBlobs` response.
#[derive(Clone, PartialEq, Message)]
pub struct BatchReadBlobsResponse {
    /// Per-blob read results.
    #[prost(message, repeated, tag = "1")]
    pub responses: Vec<BatchReadBlobsResponseEntry>,
}

/// `google.bytestream.ReadRequest`.
#[derive(Clone, PartialEq, Message)]
pub struct ReadRequest {
    /// Resource path (`[<instance>/]blobs/<hash>/<size>`).
    #[prost(string, tag = "1")]
    pub resource_name: String,
    /// Byte offset to start reading from.
    #[prost(int64, tag = "2")]
    pub read_offset: i64,
    /// Maximum bytes to return (`0` reads to EOF).
    #[prost(int64, tag = "3")]
    pub read_limit: i64,
}

/// `google.bytestream.ReadResponse`.
#[derive(Clone, PartialEq, Message)]
pub struct ReadResponse {
    /// Raw blob chunk bytes (field tag 10 per `bytestream.proto`).
    #[prost(bytes = "vec", tag = "10")]
    pub data: Vec<u8>,
}

/// `google.bytestream.WriteRequest`.
#[derive(Clone, PartialEq, Message)]
pub struct WriteRequest {
    /// Upload resource path (`[<instance>/]uploads/<uuid>/blobs/<hash>/<size>`).
    #[prost(string, tag = "1")]
    pub resource_name: String,
    /// Cumulative byte offset of `data`.
    #[prost(int64, tag = "2")]
    pub write_offset: i64,
    /// Marks the final chunk of the upload stream.
    #[prost(bool, tag = "3")]
    pub finish_write: bool,
    /// Raw blob chunk bytes (field tag 10 per `bytestream.proto`).
    #[prost(bytes = "vec", tag = "10")]
    pub data: Vec<u8>,
}

/// `google.bytestream.WriteResponse`.
#[derive(Clone, PartialEq, Message)]
pub struct WriteResponse {
    /// Total number of bytes committed by the server.
    #[prost(int64, tag = "1")]
    pub committed_size: i64,
}
