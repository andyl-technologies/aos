//! Minimal gRPC-over-HTTP/2 framing over Unix domain sockets.
//!
//! Each gRPC message on the wire is prefixed by a 5-byte header:
//! `[compressed: u8][length: u32 big-endian][protobuf payload]`.
//! Responses carry HTTP/2 status `200`, `content-type: application/grpc`,
//! zero or more framed response messages, and trailing `grpc-status` /
//! `grpc-message` headers.

use bytes::{BufMut, Bytes, BytesMut};
use h2::RecvStream;
use h2::server::SendResponse;
use http::{HeaderMap, HeaderValue, Response, StatusCode};
use prost::Message;

/// Canonical gRPC status codes used by REAPI v2 handlers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum GrpcCode {
    /// Request succeeded.
    Ok = 0,
    /// Client supplied invalid arguments or malformed digests.
    InvalidArgument = 3,
    /// Execution exceeded its declared timeout.
    DeadlineExceeded = 4,
    /// Requested blob or action result does not exist.
    NotFound = 5,
    /// Action references missing input blobs or disabled capability.
    FailedPrecondition = 9,
    /// Requested RPC method or feature is not implemented.
    Unimplemented = 12,
    /// Unexpected internal I/O or framing error.
    Internal = 13,
}

/// Structured gRPC error returned by service handlers.
#[derive(Debug, Clone)]
pub struct GrpcError {
    /// Canonical gRPC status code.
    pub code: GrpcCode,
    /// Human-readable error message.
    pub message: String,
}

impl GrpcError {
    /// Constructs a gRPC error with the given status code and message.
    #[must_use]
    pub fn new(code: GrpcCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// Encodes a protobuf message into a single uncompressed 5-byte gRPC frame.
///
/// # Errors
///
/// Returns [`GrpcError`] if the encoded message exceeds `u32::MAX` bytes.
pub fn encode_frame<M: Message>(message: &M) -> Result<Bytes, GrpcError> {
    let payload_len = message.encoded_len();
    let len_u32 = u32::try_from(payload_len)
        .map_err(|_| GrpcError::new(GrpcCode::Internal, "response exceeds 4 GiB gRPC frame limit"))?;
    let mut buf = BytesMut::with_capacity(5 + payload_len);
    buf.put_u8(0);
    buf.put_u32(len_u32);
    message
        .encode(&mut buf)
        .map_err(|err| GrpcError::new(GrpcCode::Internal, format!("protobuf encode error: {err}")))?;
    Ok(buf.freeze())
}

/// Incremental gRPC frame reader wrapping an `h2::RecvStream`.
pub struct GrpcFrameReader {
    stream: RecvStream,
    buffer: BytesMut,
    eof: bool,
}

impl GrpcFrameReader {
    /// Creates a frame reader over an incoming HTTP/2 request body stream.
    #[must_use]
    pub fn new(stream: RecvStream) -> Self {
        Self {
            stream,
            buffer: BytesMut::new(),
            eof: false,
        }
    }

    /// Reads the next framed protobuf message, or `Ok(None)` at clean EOF.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcError`] if the stream terminates mid-frame, requests
    /// compressed frames, or fails protobuf decoding.
    pub async fn next_message<M: Message + Default>(&mut self) -> Result<Option<M>, GrpcError> {
        loop {
            if self.buffer.len() >= 5 {
                let compressed = self.buffer[0];
                if compressed != 0 {
                    return Err(GrpcError::new(
                        GrpcCode::Unimplemented,
                        "compressed gRPC frames are not supported",
                    ));
                }
                let len = u32::from_be_bytes([
                    self.buffer[1],
                    self.buffer[2],
                    self.buffer[3],
                    self.buffer[4],
                ]) as usize;
                if self.buffer.len() >= 5 + len {
                    let _header = self.buffer.split_to(5);
                    let payload = self.buffer.split_to(len);
                    let msg = M::decode(payload.as_ref()).map_err(|err| {
                        GrpcError::new(
                            GrpcCode::InvalidArgument,
                            format!("invalid protobuf request: {err}"),
                        )
                    })?;
                    return Ok(Some(msg));
                }
            }

            if self.eof {
                if self.buffer.is_empty() {
                    return Ok(None);
                }
                return Err(GrpcError::new(
                    GrpcCode::InvalidArgument,
                    "truncated gRPC frame at end of stream",
                ));
            }

            match self.stream.data().await {
                Some(Ok(chunk)) => {
                    let _ = self.stream.flow_control().release_capacity(chunk.len());
                    self.buffer.extend_from_slice(&chunk);
                }
                Some(Err(err)) => {
                    return Err(GrpcError::new(
                        GrpcCode::Internal,
                        format!("HTTP/2 receive error: {err}"),
                    ));
                }
                None => {
                    self.eof = true;
                }
            }
        }
    }

    /// Reads exactly one unary protobuf request message from the stream.
    ///
    /// Drains any trailing empty `END_STREAM` frame so dropping the HTTP/2
    /// receive stream does not emit an unnecessary `RST_STREAM(CANCEL)`.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcError`] if zero frames were received or decoding fails.
    pub async fn read_unary<M: Message + Default>(&mut self) -> Result<M, GrpcError> {
        let msg = self.next_message().await?.ok_or_else(|| {
            GrpcError::new(GrpcCode::InvalidArgument, "missing unary gRPC request frame")
        })?;
        while !self.eof && !self.stream.is_end_stream() {
            match self.stream.data().await {
                Some(Ok(chunk)) => {
                    let _ = self.stream.flow_control().release_capacity(chunk.len());
                    if !chunk.is_empty() {
                        break;
                    }
                }
                Some(Err(_)) | None => {
                    self.eof = true;
                }
            }
        }
        Ok(msg)
    }
}

/// Percent-encodes a gRPC status message according to the gRPC-over-HTTP/2 spec.
#[must_use]
pub fn percent_encode_grpc_message(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    for byte in message.bytes() {
        if (0x20..=0x7e).contains(&byte) && byte != b'%' {
            out.push(char::from(byte));
        } else {
            out.push('%');
            let hex_chars = b"0123456789ABCDEF";
            out.push(char::from(hex_chars[usize::from(byte >> 4)]));
            out.push(char::from(hex_chars[usize::from(byte & 0x0f)]));
        }
    }
    out
}

fn grpc_response_headers() -> Result<Response<()>, GrpcError> {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .body(())
        .map_err(|err| GrpcError::new(GrpcCode::Internal, format!("response header error: {err}")))
}

fn grpc_trailers(code: GrpcCode, message: Option<&str>) -> HeaderMap {
    let mut trailers = HeaderMap::new();
    let code_str = (code as i32).to_string();
    if let Ok(value) = HeaderValue::from_str(&code_str) {
        trailers.insert("grpc-status", value);
    }
    if let Some(msg) = message {
        let encoded = percent_encode_grpc_message(msg);
        if let Ok(value) = HeaderValue::from_str(&encoded) {
            trailers.insert("grpc-message", value);
        }
    }
    trailers
}

/// Sends a single unary protobuf response followed by `grpc-status: 0` trailers.
///
/// Uses HTTP/2 flow-controlled streaming so large responses such as multi-MiB
/// `BatchReadBlobs` payloads respect peer window sizes.
pub async fn send_unary_ok<M: Message>(respond: SendResponse<Bytes>, message: &M) {
    let mut send_stream = match open_server_stream(respond) {
        Ok(stream) => stream,
        Err(_) => return,
    };
    if let Err(err) = send_stream_message(&mut send_stream, message).await {
        finish_server_stream(&mut send_stream, err.code, Some(&err.message));
        return;
    }
    finish_server_stream(&mut send_stream, GrpcCode::Ok, None);
}

/// Sends a trailers-only gRPC error response on `respond`.
pub fn send_error(mut respond: SendResponse<Bytes>, error: GrpcError) {
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .header("grpc-status", (error.code as i32).to_string());
    let encoded = percent_encode_grpc_message(&error.message);
    if !encoded.is_empty() {
        builder = builder.header("grpc-message", encoded);
    }
    if let Ok(response) = builder.body(()) {
        let _ = respond.send_response(response, true);
    }
}

/// Opens a server-streaming gRPC response and returns its `SendStream`.
///
/// # Errors
///
/// Returns [`GrpcError`] if HTTP/2 headers could not be sent.
pub fn open_server_stream(
    mut respond: SendResponse<Bytes>,
) -> Result<h2::SendStream<Bytes>, GrpcError> {
    let response = grpc_response_headers()?;
    respond
        .send_response(response, false)
        .map_err(|err| GrpcError::new(GrpcCode::Internal, format!("HTTP/2 send error: {err}")))
}

/// Writes a single protobuf message onto an already-opened server stream.
///
/// # Errors
///
/// Returns [`GrpcError`] if encoding or HTTP/2 flow-controlled transmission fails.
pub async fn send_stream_message<M: Message>(
    send_stream: &mut h2::SendStream<Bytes>,
    message: &M,
) -> Result<(), GrpcError> {
    let mut remaining = encode_frame(message)?;
    while !remaining.is_empty() {
        send_stream.reserve_capacity(remaining.len());
        let capacity = std::future::poll_fn(|cx| send_stream.poll_capacity(cx))
            .await
            .ok_or_else(|| GrpcError::new(GrpcCode::Internal, "HTTP/2 stream closed by peer"))?
            .map_err(|err| GrpcError::new(GrpcCode::Internal, format!("HTTP/2 capacity error: {err}")))?;
        let chunk_len = capacity.min(remaining.len());
        let chunk = remaining.split_to(chunk_len);
        send_stream
            .send_data(chunk, false)
            .map_err(|err| GrpcError::new(GrpcCode::Internal, format!("HTTP/2 send error: {err}")))?;
    }
    Ok(())
}

/// Closes an open server stream with a final gRPC status trailer.
pub fn finish_server_stream(
    send_stream: &mut h2::SendStream<Bytes>,
    code: GrpcCode,
    message: Option<&str>,
) {
    let _ = send_stream.send_trailers(grpc_trailers(code, message));
}
