//! REAPI v2 ByteStream, ContentAddressableStorage, and Merkle directory wire messages.

use prost::Message;

use super::{Digest, ProtoError, RpcStatus};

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
