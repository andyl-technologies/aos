//! REAPI v2 ActionCache, Action/Command, ActionResult, and LongRunning execution messages.

use prost::Message;

use super::{Any, Digest, DurationProto, RpcStatus};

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
