//! REAPI v2 capability discovery and SemVer protobuf wire messages.

use prost::Message;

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
