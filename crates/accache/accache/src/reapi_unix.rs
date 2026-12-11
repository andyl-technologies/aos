//! Synchronous REAPI v2 gRPC client over a local Unix domain socket.
//!
//! Speaks minimal HTTP/2 (RFC 9113), HPACK (RFC 7541), and 5-byte gRPC message
//! framing directly over [`std::os::unix::net::UnixStream`] with no async
//! runtime or external HTTP dependencies.
//!
//! ```text
//! Client -> Server:
//!   PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n
//!   SETTINGS (empty)
//!   HEADERS  (:method=POST :scheme=http :authority=localhost :path=<rpc>
//!             content-type=application/grpc te=trailers)
//!   DATA     ([compressed:1][len:4][protobuf:len]... END_STREAM)
//!
//! Server -> Client:
//!   SETTINGS / PING / WINDOW_UPDATE
//!   HEADERS  (:status=200 content-type=application/grpc [grpc-status=...])
//!   DATA     ([compressed:1][len:4][protobuf:len]...)
//!   HEADERS  (grpc-status=0 [grpc-message=...] END_STREAM)
//! ```
//!
//! Blobs up to [`BATCH_BLOB_THRESHOLD`] (1 MiB) use `BatchReadBlobs` and
//! `BatchUpdateBlobs`; larger blobs stream over `ByteStream/Read` and
//! `ByteStream/Write`. Every read verifies exact length and SHA-256 digest
//! before returning bytes to callers.

mod hpack;

use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::PathBuf,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use prost::Message;

use self::hpack::{DEFAULT_HPACK_TABLE_SIZE, HpackDecoder, encode_headers_literal};

use crate::{
    model::hash,
    proto::{
        ActionResult, BatchReadBlobsRequest, BatchReadBlobsResponse, BatchUpdateBlobsRequest,
        BatchUpdateBlobsRequestEntry, BatchUpdateBlobsResponse, COMPRESSOR_IDENTITY,
        DIGEST_FUNCTION_SHA256, Digest, FindMissingBlobsRequest, FindMissingBlobsResponse,
        GetActionResultRequest, ReadRequest, ReadResponse, UpdateActionResultRequest, WriteRequest,
        WriteResponse,
    },
};

/// Blobs up to this size use REAPI batch RPCs; larger blobs use `ByteStream`.
pub const BATCH_BLOB_THRESHOLD: usize = 1024 * 1024;

/// Maximum payload carried in a single `ByteStream/Write` message.
const BYTESTREAM_WRITE_CHUNK_BYTES: usize = 256 * 1024;

/// Default RFC 9113 HTTP/2 max frame payload length before peer `SETTINGS`.
const DEFAULT_MAX_FRAME_SIZE: usize = 16_384;

/// RFC 9113 upper bound for `SETTINGS_MAX_FRAME_SIZE`.
const MAX_ALLOWED_FRAME_SIZE: usize = 16_777_215;

/// Default RFC 9113 flow-control window size (64 KiB - 1).
const DEFAULT_INITIAL_WINDOW_SIZE: i64 = 65_535;

/// HTTP/2 client connection preface (RFC 9113 section 3.4).
const H2_CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

// HTTP/2 frame type identifiers (RFC 9113 section 6).
const FRAME_DATA: u8 = 0x00;
const FRAME_HEADERS: u8 = 0x01;
const FRAME_PRIORITY: u8 = 0x02;
const FRAME_RST_STREAM: u8 = 0x03;
const FRAME_SETTINGS: u8 = 0x04;
const FRAME_PING: u8 = 0x06;
const FRAME_GOAWAY: u8 = 0x07;
const FRAME_WINDOW_UPDATE: u8 = 0x08;
const FRAME_CONTINUATION: u8 = 0x09;

// HTTP/2 frame flag bits.
const FLAG_END_STREAM: u8 = 0x01;
const FLAG_ACK: u8 = 0x01;
const FLAG_END_HEADERS: u8 = 0x04;
const FLAG_PADDED: u8 = 0x08;
const FLAG_PRIORITY: u8 = 0x20;

// HTTP/2 SETTINGS parameter identifiers.
const SETTINGS_INITIAL_WINDOW_SIZE: u16 = 0x04;
const SETTINGS_MAX_FRAME_SIZE: u16 = 0x05;

// Canonical gRPC status codes.
const GRPC_STATUS_OK: i32 = 0;
const GRPC_STATUS_NOT_FOUND: i32 = 5;

// REAPI v2 and ByteStream gRPC paths.
const PATH_GET_ACTION_RESULT: &str = "/build.bazel.remote.execution.v2.ActionCache/GetActionResult";
const PATH_UPDATE_ACTION_RESULT: &str =
    "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult";
const PATH_FIND_MISSING_BLOBS: &str =
    "/build.bazel.remote.execution.v2.ContentAddressableStorage/FindMissingBlobs";
const PATH_BATCH_READ_BLOBS: &str =
    "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs";
const PATH_BATCH_UPDATE_BLOBS: &str =
    "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs";
const PATH_BYTESTREAM_READ: &str = "/google.bytestream.ByteStream/Read";
const PATH_BYTESTREAM_WRITE: &str = "/google.bytestream.ByteStream/Write";

static UPLOAD_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Synchronous REAPI v2 client speaking gRPC-over-HTTP/2 on a Unix socket.
///
/// Connections are established lazily and reused across RPCs on the same
/// client instance. A broken idle connection is transparently re-established
/// when backed by a socket path.
pub struct ReapiUnixClient {
    socket_path: Option<PathBuf>,
    instance_name: String,
    connection: Mutex<Option<H2Connection>>,
}

impl ReapiUnixClient {
    /// Creates a client targeting the REAPI v2 Unix socket at `socket_path`.
    pub fn new(socket_path: PathBuf, instance_name: String) -> Self {
        Self {
            socket_path: Some(socket_path),
            instance_name,
            connection: Mutex::new(None),
        }
    }

    /// Creates a client over a pre-connected Unix stream (used in tests).
    #[cfg(test)]
    pub(crate) fn from_stream(stream: UnixStream, instance_name: String) -> Result<Self> {
        let conn = H2Connection::handshake(stream)?;
        Ok(Self {
            socket_path: None,
            instance_name,
            connection: Mutex::new(Some(conn)),
        })
    }

    /// Fetches an [`ActionResult`] from the remote `ActionCache`.
    ///
    /// Returns `Ok(None)` when the server responds with gRPC `NOT_FOUND`.
    /// Rejects results containing unsupported protobuf fields via canonical
    /// re-encoding, matching `accache`'s local disk contract.
    ///
    /// # Errors
    /// Returns an error for invalid digests, transport failures, non-`NOT_FOUND`
    /// gRPC errors, or malformed/unsupported `ActionResult` payloads.
    pub fn get_action_result(&self, action_digest: &Digest) -> Result<Option<ActionResult>> {
        validate_digest(action_digest)?;
        let request = GetActionResultRequest {
            instance_name: self.instance_name.clone(),
            action_digest: Some(action_digest.clone()),
            inline_stdout: true,
            inline_stderr: true,
            inline_output_files: Vec::new(),
            digest_function: DIGEST_FUNCTION_SHA256,
        };
        let payload = encode_grpc_frame(&request)?;
        match self.call_raw(PATH_GET_ACTION_RESULT, &payload)? {
            GrpcOutcome::NotFound => Ok(None),
            GrpcOutcome::Ok(body) => {
                let raw = decode_single_grpc_frame(&body)?;
                let decoded = ActionResult::decode(raw)?;
                ensure!(
                    decoded.encode_to_vec() == raw,
                    "unsupported protobuf fields in remote ActionResult"
                );
                Ok(Some(decoded))
            }
        }
    }

    /// Publishes an [`ActionResult`] in the remote `ActionCache`.
    ///
    /// # Errors
    /// Returns an error for invalid digests, transport failures, or non-OK gRPC
    /// responses.
    pub fn update_action_result(
        &self,
        action_digest: &Digest,
        result: &ActionResult,
    ) -> Result<ActionResult> {
        validate_digest(action_digest)?;
        let request = UpdateActionResultRequest {
            instance_name: self.instance_name.clone(),
            action_digest: Some(action_digest.clone()),
            action_result: Some(result.clone()),
            digest_function: DIGEST_FUNCTION_SHA256,
        };
        let payload = encode_grpc_frame(&request)?;
        match self.call_raw(PATH_UPDATE_ACTION_RESULT, &payload)? {
            GrpcOutcome::NotFound => bail!("UpdateActionResult returned NOT_FOUND"),
            GrpcOutcome::Ok(body) => {
                let raw = decode_single_grpc_frame(&body)?;
                Ok(ActionResult::decode(raw)?)
            }
        }
    }

    /// Queries the remote CAS for digests that are currently absent.
    ///
    /// # Errors
    /// Returns an error for invalid digests, transport failures, or non-OK gRPC
    /// responses.
    pub fn find_missing_blobs(&self, digests: &[Digest]) -> Result<Vec<Digest>> {
        if digests.is_empty() {
            return Ok(Vec::new());
        }
        for digest in digests {
            validate_digest(digest)?;
        }
        let request = FindMissingBlobsRequest {
            instance_name: self.instance_name.clone(),
            blob_digests: digests.to_vec(),
            digest_function: DIGEST_FUNCTION_SHA256,
        };
        let payload = encode_grpc_frame(&request)?;
        match self.call_raw(PATH_FIND_MISSING_BLOBS, &payload)? {
            GrpcOutcome::NotFound => bail!("FindMissingBlobs returned NOT_FOUND"),
            GrpcOutcome::Ok(body) => {
                let raw = decode_single_grpc_frame(&body)?;
                let response = FindMissingBlobsResponse::decode(raw)?;
                Ok(response.missing_blob_digests)
            }
        }
    }

    /// Reads one or more small blobs via `ContentAddressableStorage/BatchReadBlobs`.
    ///
    /// Every returned blob is verified against its requested length and SHA-256
    /// digest. Entries whose per-blob status is `NOT_FOUND` are returned as `None`.
    ///
    /// # Errors
    /// Returns an error for invalid digests, transport or RPC failures,
    /// unsupported compression, or SHA-256/length verification mismatches.
    pub fn batch_read_blobs(&self, digests: &[Digest]) -> Result<Vec<(Digest, Option<Vec<u8>>)>> {
        if digests.is_empty() {
            return Ok(Vec::new());
        }
        for digest in digests {
            validate_digest(digest)?;
        }
        let request = BatchReadBlobsRequest {
            instance_name: self.instance_name.clone(),
            digests: digests.to_vec(),
            acceptable_compressors: vec![COMPRESSOR_IDENTITY],
            digest_function: DIGEST_FUNCTION_SHA256,
        };
        let payload = encode_grpc_frame(&request)?;
        let body = match self.call_raw(PATH_BATCH_READ_BLOBS, &payload)? {
            GrpcOutcome::NotFound => bail!("BatchReadBlobs returned NOT_FOUND"),
            GrpcOutcome::Ok(body) => body,
        };
        let raw = decode_single_grpc_frame(&body)?;
        let response = BatchReadBlobsResponse::decode(raw)?;

        let mut results = Vec::with_capacity(response.responses.len());
        for entry in response.responses {
            let entry_digest = entry
                .digest
                .ok_or_else(|| anyhow!("BatchReadBlobs response entry missing digest"))?;
            validate_digest(&entry_digest)?;
            let code = entry.status.as_ref().map_or(GRPC_STATUS_OK, |s| s.code);
            if code == GRPC_STATUS_NOT_FOUND {
                results.push((entry_digest, None));
                continue;
            }
            if code != GRPC_STATUS_OK {
                let message = entry
                    .status
                    .map(|s| s.message)
                    .unwrap_or_else(|| "unknown error".into());
                bail!(
                    "BatchReadBlobs failed for {}: gRPC status {code}: {message}",
                    entry_digest.hash
                );
            }
            ensure!(
                entry.compressor == COMPRESSOR_IDENTITY,
                "unsupported BatchReadBlobs compressor: {}",
                entry.compressor
            );
            verify_blob_digest(&entry_digest, &entry.data)?;
            results.push((entry_digest, Some(entry.data)));
        }
        Ok(results)
    }

    /// Uploads one or more small blobs via `ContentAddressableStorage/BatchUpdateBlobs`.
    ///
    /// # Errors
    /// Returns an error for invalid digests, transport failures, or any non-OK
    /// per-blob status returned by the server.
    pub fn batch_update_blobs(&self, blobs: &[(Digest, Vec<u8>)]) -> Result<()> {
        if blobs.is_empty() {
            return Ok(());
        }
        let mut requests = Vec::with_capacity(blobs.len());
        for (digest, data) in blobs {
            validate_digest(digest)?;
            verify_blob_digest(digest, data)?;
            requests.push(BatchUpdateBlobsRequestEntry {
                digest: Some(digest.clone()),
                data: data.clone(),
                compressor: COMPRESSOR_IDENTITY,
            });
        }
        let request = BatchUpdateBlobsRequest {
            instance_name: self.instance_name.clone(),
            requests,
            digest_function: DIGEST_FUNCTION_SHA256,
        };
        let payload = encode_grpc_frame(&request)?;
        let body = match self.call_raw(PATH_BATCH_UPDATE_BLOBS, &payload)? {
            GrpcOutcome::NotFound => bail!("BatchUpdateBlobs returned NOT_FOUND"),
            GrpcOutcome::Ok(body) => body,
        };
        let raw = decode_single_grpc_frame(&body)?;
        let response = BatchUpdateBlobsResponse::decode(raw)?;
        ensure!(
            response.responses.len() == blobs.len(),
            "BatchUpdateBlobs returned {} responses for {} blobs",
            response.responses.len(),
            blobs.len()
        );
        for entry in response.responses {
            if let Some(status) = entry.status
                && status.code != GRPC_STATUS_OK
            {
                let digest_hash = entry
                    .digest
                    .map(|d| d.hash)
                    .unwrap_or_else(|| "<unknown>".into());
                bail!(
                    "BatchUpdateBlobs rejected {digest_hash}: gRPC status {}: {}",
                    status.code,
                    status.message
                );
            }
        }
        Ok(())
    }

    /// Streams a blob from CAS via `google.bytestream.ByteStream/Read`.
    ///
    /// Returns `Ok(None)` when the server responds with gRPC `NOT_FOUND`.
    /// Verifies exact length and SHA-256 digest before returning the payload.
    ///
    /// # Errors
    /// Returns an error for invalid digests, transport or RPC failures, or
    /// SHA-256/length verification mismatches.
    pub fn bytestream_read(&self, digest: &Digest) -> Result<Option<Vec<u8>>> {
        validate_digest(digest)?;
        let request = ReadRequest {
            resource_name: self.read_resource_name(digest),
            read_offset: 0,
            read_limit: 0,
        };
        let payload = encode_grpc_frame(&request)?;
        let body = match self.call_raw(PATH_BYTESTREAM_READ, &payload)? {
            GrpcOutcome::NotFound => return Ok(None),
            GrpcOutcome::Ok(body) => body,
        };

        let expected_len = usize::try_from(digest.size_bytes)
            .context("blob size cannot be represented in memory")?;
        let mut assembled = Vec::with_capacity(expected_len);
        for frame in decode_stream_grpc_frames(&body)? {
            let chunk = ReadResponse::decode(frame)?;
            assembled.extend_from_slice(&chunk.data);
        }
        verify_blob_digest(digest, &assembled)?;
        Ok(Some(assembled))
    }

    /// Streams a blob into CAS via `google.bytestream.ByteStream/Write`.
    ///
    /// # Errors
    /// Returns an error for invalid digests, digest mismatch, transport or RPC
    /// failures, or a `committed_size` mismatch in [`WriteResponse`].
    pub fn bytestream_write(&self, digest: &Digest, bytes: &[u8]) -> Result<()> {
        validate_digest(digest)?;
        verify_blob_digest(digest, bytes)?;
        let resource_name = self.write_resource_name(digest);

        let mut payload = Vec::new();
        if bytes.is_empty() {
            let req = WriteRequest {
                resource_name,
                write_offset: 0,
                finish_write: true,
                data: Vec::new(),
            };
            append_grpc_frame(&mut payload, &req)?;
        } else {
            let mut offset = 0usize;
            while offset < bytes.len() {
                let end = (offset + BYTESTREAM_WRITE_CHUNK_BYTES).min(bytes.len());
                let is_last = end == bytes.len();
                let req = WriteRequest {
                    resource_name: if offset == 0 {
                        resource_name.clone()
                    } else {
                        String::new()
                    },
                    write_offset: i64::try_from(offset)?,
                    finish_write: is_last,
                    data: bytes[offset..end].to_vec(),
                };
                append_grpc_frame(&mut payload, &req)?;
                offset = end;
            }
        }

        let body = match self.call_raw(PATH_BYTESTREAM_WRITE, &payload)? {
            GrpcOutcome::NotFound => bail!("ByteStream/Write returned NOT_FOUND"),
            GrpcOutcome::Ok(body) => body,
        };
        let raw = decode_single_grpc_frame(&body)?;
        let response = WriteResponse::decode(raw)?;
        ensure!(
            response.committed_size == digest.size_bytes,
            "ByteStream/Write committed {} bytes, expected {}",
            response.committed_size,
            digest.size_bytes
        );
        Ok(())
    }

    /// Reads and verifies a CAS blob, selecting batch or `ByteStream` by size.
    ///
    /// Blobs up to [`BATCH_BLOB_THRESHOLD`] use `BatchReadBlobs`; larger blobs
    /// stream through `ByteStream/Read`.
    ///
    /// # Errors
    /// Returns an error for invalid digests, transport/RPC errors, or SHA-256
    /// verification mismatches.
    pub fn get_blob(&self, digest: &Digest) -> Result<Option<Vec<u8>>> {
        validate_digest(digest)?;
        let size = usize::try_from(digest.size_bytes)
            .context("blob size cannot be represented in memory")?;
        if size <= BATCH_BLOB_THRESHOLD {
            let entries = self.batch_read_blobs(std::slice::from_ref(digest))?;
            for (returned_digest, data) in entries {
                if returned_digest == *digest {
                    return Ok(data);
                }
            }
            return Ok(None);
        }
        self.bytestream_read(digest)
    }

    /// Uploads immutable bytes to CAS, selecting batch or `ByteStream` by size.
    ///
    /// Blobs up to [`BATCH_BLOB_THRESHOLD`] use `BatchUpdateBlobs`; larger blobs
    /// check `FindMissingBlobs` first and stream through `ByteStream/Write` only
    /// when absent.
    ///
    /// # Errors
    /// Returns an error if the length cannot be represented or the RPC fails.
    pub fn put_blob(&self, bytes: &[u8]) -> Result<Digest> {
        let digest = Digest {
            hash: hash(bytes),
            size_bytes: bytes.len().try_into()?,
        };
        if bytes.len() <= BATCH_BLOB_THRESHOLD {
            self.batch_update_blobs(&[(digest.clone(), bytes.to_vec())])?;
        } else if !self
            .find_missing_blobs(std::slice::from_ref(&digest))?
            .is_empty()
        {
            self.bytestream_write(&digest, bytes)?;
        }
        Ok(digest)
    }

    fn read_resource_name(&self, digest: &Digest) -> String {
        let prefix = self.instance_name.trim_matches('/');
        if prefix.is_empty() {
            format!("blobs/{}/{}", digest.hash, digest.size_bytes)
        } else {
            format!("{prefix}/blobs/{}/{}", digest.hash, digest.size_bytes)
        }
    }

    fn write_resource_name(&self, digest: &Digest) -> String {
        let uuid = next_upload_id();
        let prefix = self.instance_name.trim_matches('/');
        if prefix.is_empty() {
            format!("uploads/{uuid}/blobs/{}/{}", digest.hash, digest.size_bytes)
        } else {
            format!(
                "{prefix}/uploads/{uuid}/blobs/{}/{}",
                digest.hash, digest.size_bytes
            )
        }
    }

    fn call_raw(&self, path: &str, grpc_body: &[u8]) -> Result<GrpcOutcome> {
        let mut guard = self
            .connection
            .lock()
            .map_err(|_| anyhow!("REAPI Unix connection lock poisoned"))?;

        for attempt in 0..2 {
            let (conn, reused) = match guard.as_mut() {
                Some(existing) if existing.is_reusable() => (existing, true),
                _ => {
                    *guard = None;
                    let socket_path = self
                        .socket_path
                        .as_ref()
                        .ok_or_else(|| anyhow!("REAPI Unix connection closed"))?;
                    let stream = UnixStream::connect(socket_path).with_context(|| {
                        format!("connecting to REAPI Unix socket {}", socket_path.display())
                    })?;
                    let fresh = H2Connection::handshake(stream)?;
                    (guard.insert(fresh), false)
                }
            };

            match conn.call_grpc(path, grpc_body) {
                Ok(outcome) => {
                    if !conn.is_reusable() {
                        *guard = None;
                    }
                    return Ok(outcome);
                }
                Err(error) => {
                    *guard = None;
                    // Retry once if a previously idle pooled connection broke.
                    if attempt == 0 && reused && self.socket_path.is_some() {
                        continue;
                    }
                    return Err(error);
                }
            }
        }
        unreachable!("retry loop returns on attempt 1")
    }
}

fn next_upload_id() -> String {
    let seq = UPLOAD_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{pid:08x}-{seq:08x}-{nanos:016x}")
}

/// Validates that `digest` has a canonical 64-character lowercase SHA-256 hex
/// hash and a non-negative byte length.
pub(crate) fn validate_digest(digest: &Digest) -> Result<()> {
    ensure!(
        digest.hash.len() == 64
            && digest
                .hash
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "invalid SHA-256 digest hash: {:?}",
        digest.hash
    );
    ensure!(
        digest.size_bytes >= 0,
        "negative digest size: {}",
        digest.size_bytes
    );
    Ok(())
}

fn verify_blob_digest(expected: &Digest, bytes: &[u8]) -> Result<()> {
    let actual_size = i64::try_from(bytes.len())?;
    let actual_hash = hash(bytes);
    ensure!(
        actual_size == expected.size_bytes && actual_hash == expected.hash,
        "CAS blob digest mismatch: expected {}/{}, got {actual_hash}/{actual_size}",
        expected.hash,
        expected.size_bytes
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// 5-byte gRPC message framing
// ---------------------------------------------------------------------------

enum GrpcOutcome {
    Ok(Vec<u8>),
    NotFound,
}

fn encode_grpc_frame<M: Message>(message: &M) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    append_grpc_frame(&mut out, message)?;
    Ok(out)
}

fn append_grpc_frame<M: Message>(out: &mut Vec<u8>, message: &M) -> Result<()> {
    let encoded = message.encode_to_vec();
    let length = u32::try_from(encoded.len()).context("gRPC message exceeds 4 GiB")?;
    out.push(0); // Compressed-Flag = 0 (identity)
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(&encoded);
    Ok(())
}

fn decode_single_grpc_frame(body: &[u8]) -> Result<&[u8]> {
    ensure!(
        body.len() >= 5,
        "truncated gRPC response frame ({} bytes)",
        body.len()
    );
    ensure!(
        body[0] == 0,
        "unsupported gRPC compression flag {}",
        body[0]
    );
    let length = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
    ensure!(
        body.len() == 5 + length,
        "unexpected gRPC response length: header says {length}, received {} payload bytes",
        body.len().saturating_sub(5)
    );
    Ok(&body[5..])
}

fn decode_stream_grpc_frames(mut body: &[u8]) -> Result<Vec<&[u8]>> {
    let mut frames = Vec::new();
    while !body.is_empty() {
        ensure!(
            body.len() >= 5,
            "truncated streamed gRPC frame ({} trailing bytes)",
            body.len()
        );
        ensure!(
            body[0] == 0,
            "unsupported gRPC compression flag {}",
            body[0]
        );
        let length = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
        ensure!(
            body.len() >= 5 + length,
            "truncated streamed gRPC message: need {length} bytes, have {}",
            body.len() - 5
        );
        frames.push(&body[5..5 + length]);
        body = &body[5 + length..];
    }
    Ok(frames)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%'
            && idx + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[idx + 1]), hex_nibble(bytes[idx + 2]))
        {
            decoded.push((hi << 4) | lo);
            idx += 3;
            continue;
        }
        decoded.push(bytes[idx]);
        idx += 1;
    }
    String::from_utf8(decoded).unwrap_or_else(|_| input.to_owned())
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Synchronous HTTP/2 client connection
// ---------------------------------------------------------------------------

struct H2Connection {
    stream: UnixStream,
    next_stream_id: u32,
    peer_max_frame_size: usize,
    peer_initial_window_size: i64,
    conn_send_window: i64,
    goaway: bool,
    hpack: HpackDecoder,
}

#[derive(Default)]
struct StreamRecvState {
    got_initial_headers: bool,
    http_status: Option<String>,
    grpc_status: Option<String>,
    grpc_message: Option<String>,
    body: Vec<u8>,
    ended: bool,
}

impl H2Connection {
    fn handshake(mut stream: UnixStream) -> Result<Self> {
        stream.write_all(H2_CLIENT_PREFACE)?;
        // Empty client SETTINGS frame (type=0x04, flags=0x00, stream_id=0).
        write_frame(&mut stream, FRAME_SETTINGS, 0, 0, &[])?;
        stream.flush()?;

        Ok(Self {
            stream,
            next_stream_id: 1,
            peer_max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            peer_initial_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
            conn_send_window: DEFAULT_INITIAL_WINDOW_SIZE,
            goaway: false,
            hpack: HpackDecoder::new(DEFAULT_HPACK_TABLE_SIZE),
        })
    }

    fn is_reusable(&self) -> bool {
        !self.goaway && self.next_stream_id <= 0x7fff_fffd
    }

    fn call_grpc(&mut self, path: &str, body: &[u8]) -> Result<GrpcOutcome> {
        ensure!(
            self.is_reusable(),
            "HTTP/2 connection cannot open another stream"
        );
        let stream_id = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.saturating_add(2);

        let headers = [
            (b":method".as_slice(), b"POST".as_slice()),
            (b":scheme".as_slice(), b"http".as_slice()),
            (b":authority".as_slice(), b"localhost".as_slice()),
            (b":path".as_slice(), path.as_bytes()),
            (b"content-type".as_slice(), b"application/grpc".as_slice()),
            (b"te".as_slice(), b"trailers".as_slice()),
        ];
        let encoded_headers = encode_headers_literal(&headers);
        self.send_header_block(stream_id, &encoded_headers, false)?;

        let mut stream_send_window = self.peer_initial_window_size;
        let mut recv = StreamRecvState::default();
        self.send_data_body(stream_id, body, &mut stream_send_window, &mut recv)?;

        while !recv.ended {
            self.read_one_frame(stream_id, &mut stream_send_window, &mut recv)?;
        }

        let http_status = recv.http_status.as_deref().unwrap_or("");
        ensure!(
            http_status == "200",
            "unexpected HTTP/2 status {http_status:?} for {path}"
        );
        let grpc_status_raw = recv
            .grpc_status
            .as_deref()
            .ok_or_else(|| anyhow!("missing grpc-status header/trailer for {path}"))?;
        let grpc_status: i32 = grpc_status_raw
            .parse()
            .with_context(|| format!("invalid grpc-status {grpc_status_raw:?} for {path}"))?;

        if grpc_status == GRPC_STATUS_OK {
            return Ok(GrpcOutcome::Ok(recv.body));
        }
        if grpc_status == GRPC_STATUS_NOT_FOUND {
            return Ok(GrpcOutcome::NotFound);
        }
        let message = recv
            .grpc_message
            .as_deref()
            .map(percent_decode)
            .unwrap_or_default();
        bail!("gRPC call {path} failed with status {grpc_status}: {message}");
    }

    fn send_header_block(&mut self, stream_id: u32, block: &[u8], end_stream: bool) -> Result<()> {
        let max_chunk = self.peer_max_frame_size.max(DEFAULT_MAX_FRAME_SIZE);
        if block.len() <= max_chunk {
            let flags = FLAG_END_HEADERS | if end_stream { FLAG_END_STREAM } else { 0 };
            write_frame(&mut self.stream, FRAME_HEADERS, flags, stream_id, block)?;
            return Ok(());
        }

        let mut offset = 0usize;
        while offset < block.len() {
            let end = (offset + max_chunk).min(block.len());
            let is_first = offset == 0;
            let is_last = end == block.len();
            let frame_type = if is_first {
                FRAME_HEADERS
            } else {
                FRAME_CONTINUATION
            };
            let mut flags = 0u8;
            if is_first && end_stream {
                flags |= FLAG_END_STREAM;
            }
            if is_last {
                flags |= FLAG_END_HEADERS;
            }
            write_frame(
                &mut self.stream,
                frame_type,
                flags,
                stream_id,
                &block[offset..end],
            )?;
            offset = end;
        }
        Ok(())
    }

    fn send_data_body(
        &mut self,
        stream_id: u32,
        body: &[u8],
        stream_send_window: &mut i64,
        recv: &mut StreamRecvState,
    ) -> Result<()> {
        if body.is_empty() {
            write_frame(
                &mut self.stream,
                FRAME_DATA,
                FLAG_END_STREAM,
                stream_id,
                &[],
            )?;
            self.stream.flush()?;
            return Ok(());
        }

        let mut offset = 0usize;
        while offset < body.len() {
            // Wait for peer flow-control credit (or an early server error).
            while self.conn_send_window <= 0 || *stream_send_window <= 0 {
                self.stream.flush()?;
                self.read_one_frame(stream_id, stream_send_window, recv)?;
                if recv.ended {
                    return Ok(());
                }
            }

            let available = self.conn_send_window.min(*stream_send_window);
            let max_chunk = usize::try_from(available)
                .unwrap_or(self.peer_max_frame_size)
                .min(self.peer_max_frame_size);
            let send_len = (body.len() - offset).min(max_chunk);
            let is_last = offset + send_len == body.len();
            let flags = if is_last { FLAG_END_STREAM } else { 0 };
            write_frame(
                &mut self.stream,
                FRAME_DATA,
                flags,
                stream_id,
                &body[offset..offset + send_len],
            )?;
            let sent_i64 = i64::try_from(send_len)?;
            self.conn_send_window -= sent_i64;
            *stream_send_window -= sent_i64;
            offset += send_len;
        }

        self.stream.flush()?;
        Ok(())
    }

    fn read_one_frame(
        &mut self,
        active_stream_id: u32,
        stream_send_window: &mut i64,
        recv: &mut StreamRecvState,
    ) -> Result<()> {
        let frame = read_frame(&mut self.stream)?;
        match frame.frame_type {
            FRAME_SETTINGS => self.handle_settings(frame, stream_send_window)?,
            FRAME_PING => self.handle_ping(frame)?,
            FRAME_WINDOW_UPDATE => {
                self.handle_window_update(frame, active_stream_id, stream_send_window)?;
            }
            FRAME_GOAWAY => self.handle_goaway(frame, active_stream_id)?,
            FRAME_RST_STREAM => {
                if frame.stream_id == active_stream_id {
                    let code = if frame.payload.len() == 4 {
                        u32::from_be_bytes([
                            frame.payload[0],
                            frame.payload[1],
                            frame.payload[2],
                            frame.payload[3],
                        ])
                    } else {
                        0
                    };
                    bail!("HTTP/2 stream {active_stream_id} reset by peer (error code {code})");
                }
            }
            FRAME_HEADERS => {
                if frame.stream_id == active_stream_id {
                    self.handle_headers(frame, recv)?;
                } else {
                    self.drain_continuations(frame.stream_id, frame.flags)?;
                }
            }
            FRAME_DATA => {
                if frame.stream_id == active_stream_id {
                    self.handle_data(frame, recv)?;
                } else if !frame.payload.is_empty() {
                    self.send_window_update(0, frame.payload.len())?;
                    self.stream.flush()?;
                }
            }
            FRAME_PRIORITY => {}
            _ => {
                // RFC 9113 section 4.1: ignore unknown extension frame types.
            }
        }
        Ok(())
    }

    fn handle_settings(&mut self, frame: H2Frame, stream_send_window: &mut i64) -> Result<()> {
        ensure!(frame.stream_id == 0, "SETTINGS frame on non-zero stream");
        if (frame.flags & FLAG_ACK) != 0 {
            ensure!(frame.payload.is_empty(), "non-empty SETTINGS ACK");
            return Ok(());
        }
        ensure!(
            frame.payload.len().is_multiple_of(6),
            "malformed SETTINGS payload length {}",
            frame.payload.len()
        );
        for chunk in frame.payload.as_chunks::<6>().0 {
            let id = u16::from_be_bytes([chunk[0], chunk[1]]);
            let value = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
            match id {
                SETTINGS_INITIAL_WINDOW_SIZE => {
                    ensure!(
                        value <= 0x7fff_ffff,
                        "peer SETTINGS_INITIAL_WINDOW_SIZE overflow"
                    );
                    let new_window = i64::from(value);
                    let delta = new_window - self.peer_initial_window_size;
                    self.peer_initial_window_size = new_window;
                    *stream_send_window += delta;
                }
                SETTINGS_MAX_FRAME_SIZE => {
                    let size = value as usize;
                    ensure!(
                        (DEFAULT_MAX_FRAME_SIZE..=MAX_ALLOWED_FRAME_SIZE).contains(&size),
                        "invalid peer SETTINGS_MAX_FRAME_SIZE {size}"
                    );
                    self.peer_max_frame_size = size;
                }
                _ => {}
            }
        }
        write_frame(&mut self.stream, FRAME_SETTINGS, FLAG_ACK, 0, &[])?;
        self.stream.flush()?;
        Ok(())
    }

    fn handle_ping(&mut self, frame: H2Frame) -> Result<()> {
        ensure!(
            frame.stream_id == 0 && frame.payload.len() == 8,
            "malformed PING frame"
        );
        if (frame.flags & FLAG_ACK) == 0 {
            write_frame(&mut self.stream, FRAME_PING, FLAG_ACK, 0, &frame.payload)?;
            self.stream.flush()?;
        }
        Ok(())
    }

    fn handle_window_update(
        &mut self,
        frame: H2Frame,
        active_stream_id: u32,
        stream_send_window: &mut i64,
    ) -> Result<()> {
        ensure!(frame.payload.len() == 4, "malformed WINDOW_UPDATE frame");
        let increment = u32::from_be_bytes([
            frame.payload[0],
            frame.payload[1],
            frame.payload[2],
            frame.payload[3],
        ]) & 0x7fff_ffff;
        ensure!(increment > 0, "zero WINDOW_UPDATE increment");
        if frame.stream_id == 0 {
            self.conn_send_window += i64::from(increment);
        } else if frame.stream_id == active_stream_id {
            *stream_send_window += i64::from(increment);
        }
        Ok(())
    }

    fn handle_goaway(&mut self, frame: H2Frame, active_stream_id: u32) -> Result<()> {
        ensure!(frame.payload.len() >= 8, "malformed GOAWAY frame");
        let last_stream_id = u32::from_be_bytes([
            frame.payload[0],
            frame.payload[1],
            frame.payload[2],
            frame.payload[3],
        ]) & 0x7fff_ffff;
        let error_code = u32::from_be_bytes([
            frame.payload[4],
            frame.payload[5],
            frame.payload[6],
            frame.payload[7],
        ]);
        self.goaway = true;
        if active_stream_id > last_stream_id {
            bail!(
                "HTTP/2 peer sent GOAWAY (last_stream_id={last_stream_id}, error_code={error_code})"
            );
        }
        Ok(())
    }

    fn handle_headers(&mut self, frame: H2Frame, recv: &mut StreamRecvState) -> Result<()> {
        let mut fragment = strip_padding(&frame.payload, frame.flags)?;
        if (frame.flags & FLAG_PRIORITY) != 0 {
            ensure!(fragment.len() >= 5, "truncated PRIORITY fields in HEADERS");
            fragment = &fragment[5..];
        }

        let mut header_block = fragment.to_vec();
        let mut end_headers = (frame.flags & FLAG_END_HEADERS) != 0;
        while !end_headers {
            let cont = read_frame(&mut self.stream)?;
            ensure!(
                cont.frame_type == FRAME_CONTINUATION && cont.stream_id == frame.stream_id,
                "expected CONTINUATION frame for stream {}",
                frame.stream_id
            );
            header_block.extend_from_slice(&cont.payload);
            end_headers = (cont.flags & FLAG_END_HEADERS) != 0;
        }

        let headers = self
            .hpack
            .decode(&header_block)
            .map_err(|()| anyhow!("failed to decode HPACK response headers"))?;
        for (name, value) in headers {
            if !recv.got_initial_headers && name == b":status" {
                recv.http_status = Some(String::from_utf8_lossy(&value).into_owned());
            } else if name == b"grpc-status" {
                recv.grpc_status = Some(String::from_utf8_lossy(&value).into_owned());
            } else if name == b"grpc-message" {
                recv.grpc_message = Some(String::from_utf8_lossy(&value).into_owned());
            }
        }
        recv.got_initial_headers = true;
        if (frame.flags & FLAG_END_STREAM) != 0 {
            recv.ended = true;
        }
        Ok(())
    }

    fn drain_continuations(&mut self, stream_id: u32, initial_flags: u8) -> Result<()> {
        let mut end_headers = (initial_flags & FLAG_END_HEADERS) != 0;
        while !end_headers {
            let cont = read_frame(&mut self.stream)?;
            ensure!(
                cont.frame_type == FRAME_CONTINUATION && cont.stream_id == stream_id,
                "expected CONTINUATION frame for stream {stream_id}"
            );
            end_headers = (cont.flags & FLAG_END_HEADERS) != 0;
        }
        Ok(())
    }

    fn handle_data(&mut self, frame: H2Frame, recv: &mut StreamRecvState) -> Result<()> {
        let flow_len = frame.payload.len();
        let data = strip_padding(&frame.payload, frame.flags)?;
        recv.body.extend_from_slice(data);

        let end_stream = (frame.flags & FLAG_END_STREAM) != 0;
        if flow_len > 0 {
            // Replenish connection window even on END_STREAM so reused streams never stall.
            self.send_window_update(0, flow_len)?;
            if !end_stream {
                self.send_window_update(frame.stream_id, flow_len)?;
            }
            self.stream.flush()?;
        }
        if end_stream {
            recv.ended = true;
        }
        Ok(())
    }

    fn send_window_update(&mut self, stream_id: u32, increment: usize) -> Result<()> {
        let increment_u32 =
            u32::try_from(increment).context("WINDOW_UPDATE increment overflow")? & 0x7fff_ffff;
        if increment_u32 == 0 {
            return Ok(());
        }
        write_frame(
            &mut self.stream,
            FRAME_WINDOW_UPDATE,
            0,
            stream_id,
            &increment_u32.to_be_bytes(),
        )
    }
}

struct H2Frame {
    frame_type: u8,
    flags: u8,
    stream_id: u32,
    payload: Vec<u8>,
}

fn read_frame<R: Read>(reader: &mut R) -> Result<H2Frame> {
    let mut header = [0u8; 9];
    reader
        .read_exact(&mut header)
        .context("reading HTTP/2 frame header")?;
    let length = ((header[0] as usize) << 16) | ((header[1] as usize) << 8) | (header[2] as usize);
    let frame_type = header[3];
    let flags = header[4];
    let stream_id = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7fff_ffff;
    let mut payload = vec![0u8; length];
    if length > 0 {
        reader
            .read_exact(&mut payload)
            .context("reading HTTP/2 frame payload")?;
    }
    Ok(H2Frame {
        frame_type,
        flags,
        stream_id,
        payload,
    })
}

fn write_frame<W: Write>(
    writer: &mut W,
    frame_type: u8,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
) -> Result<()> {
    ensure!(
        payload.len() <= MAX_ALLOWED_FRAME_SIZE,
        "HTTP/2 frame payload exceeds maximum frame size"
    );
    let len = payload.len();
    let sid = (stream_id & 0x7fff_ffff).to_be_bytes();
    let header = [
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
        frame_type,
        flags,
        sid[0],
        sid[1],
        sid[2],
        sid[3],
    ];
    writer.write_all(&header)?;
    if !payload.is_empty() {
        writer.write_all(payload)?;
    }
    Ok(())
}

fn strip_padding(payload: &[u8], flags: u8) -> Result<&[u8]> {
    if (flags & FLAG_PADDED) == 0 {
        return Ok(payload);
    }
    let (&pad_len, rest) = payload
        .split_first()
        .ok_or_else(|| anyhow!("missing HTTP/2 pad length byte"))?;
    let pad_len = usize::from(pad_len);
    ensure!(pad_len <= rest.len(), "HTTP/2 padding exceeds frame length");
    Ok(&rest[..rest.len() - pad_len])
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::{
        collections::BTreeMap,
        io::{Read, Write},
        os::unix::net::{UnixListener, UnixStream},
        path::{Path, PathBuf},
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
        thread::{self, JoinHandle},
    };

    use anyhow::{Result, anyhow, bail};
    use prost::Message;

    use super::{
        COMPRESSOR_IDENTITY, DEFAULT_HPACK_TABLE_SIZE, FLAG_ACK, FLAG_END_HEADERS, FLAG_END_STREAM,
        FRAME_CONTINUATION, FRAME_DATA, FRAME_HEADERS, FRAME_PING, FRAME_SETTINGS,
        FRAME_WINDOW_UPDATE, GRPC_STATUS_NOT_FOUND, GRPC_STATUS_OK, H2_CLIENT_PREFACE,
        HpackDecoder, PATH_BATCH_READ_BLOBS, PATH_BATCH_UPDATE_BLOBS, PATH_BYTESTREAM_READ,
        PATH_BYTESTREAM_WRITE, PATH_FIND_MISSING_BLOBS, PATH_GET_ACTION_RESULT,
        PATH_UPDATE_ACTION_RESULT, append_grpc_frame, decode_single_grpc_frame,
        decode_stream_grpc_frames, encode_grpc_frame, encode_headers_literal, read_frame,
        write_frame,
    };
    use crate::{
        model::hash,
        proto::{
            BatchReadBlobsRequest, BatchReadBlobsResponse, BatchReadBlobsResponseEntry,
            BatchUpdateBlobsRequest, BatchUpdateBlobsResponse, BatchUpdateBlobsResponseEntry,
            FindMissingBlobsRequest, FindMissingBlobsResponse, GetActionResultRequest, ReadRequest,
            ReadResponse, RpcStatus, UpdateActionResultRequest, WriteRequest, WriteResponse,
        },
    };

    /// Shared in-memory REAPI v2 state used by the HTTP/2 mock server in tests.
    #[derive(Default)]
    pub(crate) struct MockReapiState {
        pub(crate) cas: BTreeMap<String, Vec<u8>>,
        pub(crate) ac: BTreeMap<String, Vec<u8>>,
        pub(crate) corrupt_next_read: bool,
        pub(crate) bytestream_reads: usize,
        pub(crate) bytestream_writes: usize,
        pub(crate) batch_reads: usize,
        pub(crate) batch_writes: usize,
        pub(crate) last_instance: Option<String>,
    }

    /// Background in-process HTTP/2 REAPI v2 server over a Unix domain socket.
    pub(crate) struct MockReapiServer {
        pub(crate) socket_path: PathBuf,
        pub(crate) state: Arc<Mutex<MockReapiState>>,
        stop: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl MockReapiServer {
        pub(crate) fn start(socket_path: &Path) -> Result<Self> {
            let listener = UnixListener::bind(socket_path)?;
            let state = Arc::new(Mutex::new(MockReapiState::default()));
            let stop = Arc::new(AtomicBool::new(false));
            let server_state = Arc::clone(&state);
            let server_stop = Arc::clone(&stop);

            let handle = thread::spawn(move || {
                for incoming in listener.incoming() {
                    if server_stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let Ok(stream) = incoming else {
                        break;
                    };
                    let conn_state = Arc::clone(&server_state);
                    thread::spawn(move || {
                        let _ = serve_connection(stream, conn_state);
                    });
                }
            });

            Ok(Self {
                socket_path: socket_path.to_owned(),
                state,
                stop,
                handle: Some(handle),
            })
        }
    }

    impl Drop for MockReapiServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            let _ = UnixStream::connect(&self.socket_path);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    pub(crate) fn serve_connection(
        mut stream: UnixStream,
        state: Arc<Mutex<MockReapiState>>,
    ) -> Result<()> {
        let mut preface = [0u8; 24];
        stream.read_exact(&mut preface)?;
        if preface != H2_CLIENT_PREFACE {
            bail!("bad HTTP/2 client preface");
        }

        // Advertise larger window & frame sizes (just like h2/terraned).
        let mut settings_payload = Vec::new();
        settings_payload.extend_from_slice(&0x0004u16.to_be_bytes());
        settings_payload.extend_from_slice(&(4u32 * 1024 * 1024).to_be_bytes());
        settings_payload.extend_from_slice(&0x0005u16.to_be_bytes());
        settings_payload.extend_from_slice(&(256u32 * 1024).to_be_bytes());
        write_frame(&mut stream, FRAME_SETTINGS, 0, 0, &settings_payload)?;
        write_frame(
            &mut stream,
            FRAME_WINDOW_UPDATE,
            0,
            0,
            &(8u32 * 1024 * 1024).to_be_bytes(),
        )?;
        // Also send a PING to verify client replies with PING ACK.
        write_frame(&mut stream, FRAME_PING, 0, 0, b"accache!")?;
        stream.flush()?;

        let mut hpack = HpackDecoder::new(DEFAULT_HPACK_TABLE_SIZE);
        let mut pending_paths: BTreeMap<u32, String> = BTreeMap::new();
        let mut pending_bodies: BTreeMap<u32, Vec<u8>> = BTreeMap::new();

        while let Ok(frame) = read_frame(&mut stream) {
            match frame.frame_type {
                FRAME_SETTINGS => {
                    if (frame.flags & FLAG_ACK) == 0 {
                        write_frame(&mut stream, FRAME_SETTINGS, FLAG_ACK, 0, &[])?;
                        stream.flush()?;
                    }
                }
                FRAME_PING => {
                    if (frame.flags & FLAG_ACK) == 0 {
                        write_frame(&mut stream, FRAME_PING, FLAG_ACK, 0, &frame.payload)?;
                        stream.flush()?;
                    }
                }
                FRAME_WINDOW_UPDATE => {}
                FRAME_HEADERS => {
                    let mut block = frame.payload;
                    let mut end_headers = (frame.flags & FLAG_END_HEADERS) != 0;
                    while !end_headers {
                        let cont = read_frame(&mut stream)?;
                        if cont.frame_type != FRAME_CONTINUATION {
                            bail!("expected CONTINUATION");
                        }
                        block.extend_from_slice(&cont.payload);
                        end_headers = (cont.flags & FLAG_END_HEADERS) != 0;
                    }
                    let headers = hpack
                        .decode(&block)
                        .map_err(|()| anyhow!("server HPACK decode error"))?;
                    let path = headers
                        .iter()
                        .find(|(k, _)| k == b":path")
                        .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
                        .unwrap_or_default();
                    pending_paths.insert(frame.stream_id, path);
                    pending_bodies.insert(frame.stream_id, Vec::new());
                    if (frame.flags & FLAG_END_STREAM) != 0 {
                        dispatch_stream(
                            &mut stream,
                            frame.stream_id,
                            &mut pending_paths,
                            &mut pending_bodies,
                            &state,
                        )?;
                    }
                }
                FRAME_DATA => {
                    let len = frame.payload.len();
                    if let Some(buf) = pending_bodies.get_mut(&frame.stream_id) {
                        buf.extend_from_slice(&frame.payload);
                    }
                    if len > 0 {
                        let inc = u32::try_from(len)?;
                        write_frame(&mut stream, FRAME_WINDOW_UPDATE, 0, 0, &inc.to_be_bytes())?;
                        if (frame.flags & FLAG_END_STREAM) == 0 {
                            write_frame(
                                &mut stream,
                                FRAME_WINDOW_UPDATE,
                                0,
                                frame.stream_id,
                                &inc.to_be_bytes(),
                            )?;
                        }
                        stream.flush()?;
                    }
                    if (frame.flags & FLAG_END_STREAM) != 0 {
                        dispatch_stream(
                            &mut stream,
                            frame.stream_id,
                            &mut pending_paths,
                            &mut pending_bodies,
                            &state,
                        )?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn dispatch_stream(
        stream: &mut UnixStream,
        stream_id: u32,
        paths: &mut BTreeMap<u32, String>,
        bodies: &mut BTreeMap<u32, Vec<u8>>,
        state: &Arc<Mutex<MockReapiState>>,
    ) -> Result<()> {
        let path = paths.remove(&stream_id).unwrap_or_default();
        let body = bodies.remove(&stream_id).unwrap_or_default();

        match path.as_str() {
            PATH_GET_ACTION_RESULT => {
                let req = GetActionResultRequest::decode(decode_single_grpc_frame(&body)?)?;
                let mut guard = state
                    .lock()
                    .map_err(|_| anyhow!("mock state lock poisoned"))?;
                guard.last_instance = Some(req.instance_name);
                let hash_key = req
                    .action_digest
                    .as_ref()
                    .map(|d| d.hash.clone())
                    .unwrap_or_default();
                let found = guard.ac.get(&hash_key).cloned();
                drop(guard);

                match found {
                    Some(raw_ar) => {
                        let mut framed = Vec::with_capacity(5 + raw_ar.len());
                        framed.push(0);
                        framed.extend_from_slice(&u32::try_from(raw_ar.len())?.to_be_bytes());
                        framed.extend_from_slice(&raw_ar);
                        send_ok_response(stream, stream_id, &framed)?;
                    }
                    None => send_trailers_only(
                        stream,
                        stream_id,
                        GRPC_STATUS_NOT_FOUND,
                        "action result not found",
                    )?,
                }
            }
            PATH_UPDATE_ACTION_RESULT => {
                let req = UpdateActionResultRequest::decode(decode_single_grpc_frame(&body)?)?;
                let digest = req
                    .action_digest
                    .ok_or_else(|| anyhow!("missing action_digest"))?;
                let result = req
                    .action_result
                    .ok_or_else(|| anyhow!("missing action_result"))?;
                let mut guard = state
                    .lock()
                    .map_err(|_| anyhow!("mock state lock poisoned"))?;
                guard.last_instance = Some(req.instance_name);
                guard.ac.insert(digest.hash, result.encode_to_vec());
                drop(guard);

                let framed = encode_grpc_frame(&result)?;
                send_ok_response(stream, stream_id, &framed)?;
            }
            PATH_FIND_MISSING_BLOBS => {
                let req = FindMissingBlobsRequest::decode(decode_single_grpc_frame(&body)?)?;
                let mut guard = state
                    .lock()
                    .map_err(|_| anyhow!("mock state lock poisoned"))?;
                guard.last_instance = Some(req.instance_name);
                let missing = req
                    .blob_digests
                    .into_iter()
                    .filter(|d| {
                        guard
                            .cas
                            .get(&d.hash)
                            .is_none_or(|b| b.len() as i64 != d.size_bytes)
                    })
                    .collect();
                drop(guard);

                let framed = encode_grpc_frame(&FindMissingBlobsResponse {
                    missing_blob_digests: missing,
                })?;
                send_ok_response(stream, stream_id, &framed)?;
            }
            PATH_BATCH_UPDATE_BLOBS => {
                let req = BatchUpdateBlobsRequest::decode(decode_single_grpc_frame(&body)?)?;
                let mut guard = state
                    .lock()
                    .map_err(|_| anyhow!("mock state lock poisoned"))?;
                guard.last_instance = Some(req.instance_name);
                guard.batch_writes += 1;
                let mut responses = Vec::new();
                for entry in req.requests {
                    let digest = entry.digest.ok_or_else(|| anyhow!("missing digest"))?;
                    guard.cas.insert(digest.hash.clone(), entry.data);
                    responses.push(BatchUpdateBlobsResponseEntry {
                        digest: Some(digest),
                        status: Some(RpcStatus {
                            code: GRPC_STATUS_OK,
                            message: String::new(),
                        }),
                    });
                }
                drop(guard);

                let framed = encode_grpc_frame(&BatchUpdateBlobsResponse { responses })?;
                send_ok_response(stream, stream_id, &framed)?;
            }
            PATH_BATCH_READ_BLOBS => {
                let req = BatchReadBlobsRequest::decode(decode_single_grpc_frame(&body)?)?;
                let mut guard = state
                    .lock()
                    .map_err(|_| anyhow!("mock state lock poisoned"))?;
                guard.last_instance = Some(req.instance_name);
                guard.batch_reads += 1;
                let mut responses = Vec::new();
                for digest in req.digests {
                    if let Some(mut data) = guard.cas.get(&digest.hash).cloned() {
                        if guard.corrupt_next_read {
                            guard.corrupt_next_read = false;
                            if let Some(first) = data.first_mut() {
                                *first ^= 0xff;
                            }
                        }
                        responses.push(BatchReadBlobsResponseEntry {
                            digest: Some(digest),
                            data,
                            status: Some(RpcStatus {
                                code: GRPC_STATUS_OK,
                                message: String::new(),
                            }),
                            compressor: COMPRESSOR_IDENTITY,
                        });
                    } else {
                        responses.push(BatchReadBlobsResponseEntry {
                            digest: Some(digest),
                            data: Vec::new(),
                            status: Some(RpcStatus {
                                code: GRPC_STATUS_NOT_FOUND,
                                message: "blob not found".into(),
                            }),
                            compressor: COMPRESSOR_IDENTITY,
                        });
                    }
                }
                drop(guard);

                let framed = encode_grpc_frame(&BatchReadBlobsResponse { responses })?;
                send_ok_response(stream, stream_id, &framed)?;
            }
            PATH_BYTESTREAM_WRITE => {
                let frames = decode_stream_grpc_frames(&body)?;
                let mut resource_name = String::new();
                let mut data = Vec::new();
                for raw in frames {
                    let req = WriteRequest::decode(raw)?;
                    if !req.resource_name.is_empty() {
                        resource_name = req.resource_name;
                    }
                    data.extend_from_slice(&req.data);
                }
                let parts: Vec<&str> = resource_name.split('/').collect();
                let blobs_pos = parts
                    .iter()
                    .position(|s| *s == "blobs")
                    .ok_or_else(|| anyhow!("bad write resource {resource_name}"))?;
                let expected_hash = parts[blobs_pos + 1].to_owned();
                let actual_hash = hash(&data);
                if actual_hash != expected_hash {
                    send_trailers_only(stream, stream_id, 3, "digest mismatch")?;
                    return Ok(());
                }
                let committed_size = i64::try_from(data.len())?;
                let mut guard = state
                    .lock()
                    .map_err(|_| anyhow!("mock state lock poisoned"))?;
                guard.bytestream_writes += 1;
                guard.cas.insert(expected_hash, data);
                drop(guard);

                let framed = encode_grpc_frame(&WriteResponse { committed_size })?;
                send_ok_response(stream, stream_id, &framed)?;
            }
            PATH_BYTESTREAM_READ => {
                let req = ReadRequest::decode(decode_single_grpc_frame(&body)?)?;
                let parts: Vec<&str> = req.resource_name.split('/').collect();
                let blobs_pos = parts
                    .iter()
                    .position(|s| *s == "blobs")
                    .ok_or_else(|| anyhow!("bad read resource {}", req.resource_name))?;
                let hash_key = parts[blobs_pos + 1];
                let mut guard = state
                    .lock()
                    .map_err(|_| anyhow!("mock state lock poisoned"))?;
                guard.bytestream_reads += 1;
                let mut found = guard.cas.get(hash_key).cloned();
                if guard.corrupt_next_read
                    && let Some(bytes) = found.as_mut()
                {
                    guard.corrupt_next_read = false;
                    if let Some(first) = bytes.first_mut() {
                        *first ^= 0xff;
                    }
                }
                drop(guard);

                let Some(bytes) = found else {
                    send_trailers_only(stream, stream_id, GRPC_STATUS_NOT_FOUND, "blob not found")?;
                    return Ok(());
                };

                // Stream multiple 64 KiB ReadResponse messages to exercise chunking
                // and HTTP/2 flow-control WINDOW_UPDATE handling.
                let mut framed = Vec::new();
                for chunk in bytes.chunks(64 * 1024) {
                    append_grpc_frame(
                        &mut framed,
                        &ReadResponse {
                            data: chunk.to_vec(),
                        },
                    )?;
                }
                send_ok_response(stream, stream_id, &framed)?;
            }
            other => {
                send_trailers_only(stream, stream_id, 12, &format!("unknown RPC {other}"))?;
            }
        }
        Ok(())
    }

    fn send_ok_response(stream: &mut UnixStream, stream_id: u32, body: &[u8]) -> Result<()> {
        // Use static-table indexed `:status: 200` (0x88) + literal content-type.
        let mut init_headers = vec![0x88];
        init_headers.extend_from_slice(&encode_headers_literal(&[(
            b"content-type",
            b"application/grpc",
        )]));
        write_frame(
            stream,
            FRAME_HEADERS,
            FLAG_END_HEADERS,
            stream_id,
            &init_headers,
        )?;

        for chunk in body.chunks(16_384) {
            write_frame(stream, FRAME_DATA, 0, stream_id, chunk)?;
        }

        let trailers = encode_headers_literal(&[(b"grpc-status", b"0")]);
        write_frame(
            stream,
            FRAME_HEADERS,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            stream_id,
            &trailers,
        )?;
        stream.flush()?;
        Ok(())
    }

    fn send_trailers_only(
        stream: &mut UnixStream,
        stream_id: u32,
        grpc_status: i32,
        grpc_message: &str,
    ) -> Result<()> {
        let status_str = grpc_status.to_string();
        let mut block = vec![0x88]; // :status: 200
        block.extend_from_slice(&encode_headers_literal(&[
            (b"content-type", b"application/grpc"),
            (b"grpc-status", status_str.as_bytes()),
            (b"grpc-message", grpc_message.as_bytes()),
        ]));
        write_frame(
            stream,
            FRAME_HEADERS,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            stream_id,
            &block,
        )?;
        stream.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::{
        os::unix::net::UnixStream,
        sync::{Arc, Mutex},
        thread,
    };

    use anyhow::Result;

    use super::{
        BATCH_BLOB_THRESHOLD, DEFAULT_HPACK_TABLE_SIZE, HpackDecoder, ReapiUnixClient,
        test_support::{MockReapiServer, MockReapiState, serve_connection},
    };
    use crate::{
        model::hash,
        proto::{ActionResult, Digest, OutputFile},
    };

    #[test]
    fn hpack_decodes_static_dynamic_and_huffman_headers() -> Result<()> {
        // Static :status 200 (0x88) + incremental-indexed Huffman "www.example.com" + indexed dynamic 62.
        let mut block = vec![0x88, 0x41, 0x8c];
        block.extend_from_slice(&[
            0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ]);
        block.push(0xbe);

        let mut decoder = HpackDecoder::new(DEFAULT_HPACK_TABLE_SIZE);
        let headers = decoder
            .decode(&block)
            .map_err(|()| anyhow::anyhow!("HPACK decode failed"))?;
        assert_eq!(
            headers,
            vec![
                (b":status".to_vec(), b"200".to_vec()),
                (b":authority".to_vec(), b"www.example.com".to_vec()),
                (b":authority".to_vec(), b"www.example.com".to_vec()),
            ]
        );
        Ok(())
    }

    #[test]
    fn round_trips_small_and_large_blobs_and_action_results_over_unix_pair() -> Result<()> {
        let (client_stream, server_stream) = UnixStream::pair()?;
        let state = Arc::new(Mutex::new(MockReapiState::default()));
        let server_state = Arc::clone(&state);
        let server_thread = thread::spawn(move || serve_connection(server_stream, server_state));

        let client = ReapiUnixClient::from_stream(client_stream, "aos-test".into())?;

        // Small blob uses BatchUpdateBlobs / BatchReadBlobs.
        let small_bytes = b"hello small REAPI blob".to_vec();
        let small_digest = client.put_blob(&small_bytes)?;
        assert_eq!(
            client.find_missing_blobs(std::slice::from_ref(&small_digest))?,
            vec![]
        );
        assert_eq!(client.get_blob(&small_digest)?, Some(small_bytes.clone()));

        // Missing blob returns Ok(None) and appears in FindMissingBlobs.
        let absent_digest = Digest {
            hash: hash(b"not-present"),
            size_bytes: 11,
        };
        assert_eq!(
            client.find_missing_blobs(std::slice::from_ref(&absent_digest))?,
            vec![absent_digest.clone()]
        );
        assert_eq!(client.get_blob(&absent_digest)?, None);

        // Large blob (> 1 MiB) routes through ByteStream/Write and ByteStream/Read.
        let large_len = BATCH_BLOB_THRESHOLD + 200_000;
        let large_bytes: Vec<u8> = (0..large_len).map(|i| (i % 251) as u8).collect();
        let large_digest = client.put_blob(&large_bytes)?;
        // Second upload of the same large blob is skipped via FindMissingBlobs.
        assert_eq!(client.put_blob(&large_bytes)?, large_digest);
        let fetched_large = client.get_blob(&large_digest)?;
        assert_eq!(fetched_large.as_deref(), Some(large_bytes.as_slice()));

        // ActionResult NOT_FOUND, UpdateActionResult, and GetActionResult round-trip.
        let action_digest = Digest {
            hash: hash(b"synthetic-action"),
            size_bytes: 16,
        };
        assert_eq!(client.get_action_result(&action_digest)?, None);

        let expected_ar = ActionResult {
            output_files: vec![OutputFile {
                path: "outputs/abc".into(),
                digest: Some(small_digest),
                is_executable: true,
            }],
            exit_code: 0,
            stdout_raw: b"compiler stdout".to_vec(),
            stderr_raw: b"compiler stderr".to_vec(),
        };
        client.update_action_result(&action_digest, &expected_ar)?;
        assert_eq!(client.get_action_result(&action_digest)?, Some(expected_ar));

        {
            let guard = state
                .lock()
                .map_err(|_| anyhow::anyhow!("mock state lock poisoned"))?;
            assert_eq!(guard.last_instance.as_deref(), Some("aos-test"));
            assert_eq!(guard.batch_writes, 1);
            assert_eq!(guard.batch_reads, 2);
            assert_eq!(guard.bytestream_writes, 1);
            assert_eq!(guard.bytestream_reads, 1);
        }

        drop(client);
        server_thread
            .join()
            .map_err(|_| anyhow::anyhow!("mock server thread panicked"))??;
        Ok(())
    }

    #[test]
    fn rejects_sha256_mismatch_on_batch_and_bytestream_reads() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let socket_path = dir.path().join("reapi.sock");
        let server = MockReapiServer::start(&socket_path)?;
        let client = ReapiUnixClient::new(socket_path, String::new());

        // Small blob corruption (BatchReadBlobs).
        let small = client.put_blob(b"integrity-checked-small")?;
        server
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("lock poisoned"))?
            .corrupt_next_read = true;
        let small_err = client.get_blob(&small);
        assert!(
            small_err.is_err(),
            "corrupt batch blob must fail SHA-256 verification"
        );

        // Large blob corruption (ByteStream/Read).
        let large_payload = vec![0x5a_u8; BATCH_BLOB_THRESHOLD + 65_536];
        let large = client.put_blob(&large_payload)?;
        server
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("lock poisoned"))?
            .corrupt_next_read = true;
        let large_err = client.get_blob(&large);
        assert!(
            large_err.is_err(),
            "corrupt ByteStream blob must fail SHA-256 verification"
        );
        Ok(())
    }
}
