//! HTTP/2 Unix-domain-socket authority normalization for `h2`.
//!
//! Bazel's `grpc-java-netty` client connects to `--remote_cache=unix://<path>`
//! and `--remote_executor=unix://<path>` by setting the HTTP/2 `:authority`
//! pseudo-header to the socket path (for example `///build/reapi.sock`).
//! Strict URI authority parsers such as `http::uri::Authority` inside
//! `h2::server` reject `/` characters in `:authority` with
//! `RST_STREAM(PROTOCOL_ERROR)` before application handlers run.
//!
//! [`UnixH2Stream`] wraps an incoming Unix stream, passes `DATA` and control
//! frames straight through without buffering their payloads, decodes incoming
//! client `HEADERS` / `CONTINUATION` blocks using `super::hpack`, normalizes
//! any non-URI `:authority` to `localhost`, and re-encodes the header block as
//! literal-without-indexing frames for `h2::server`.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::hpack::{
    DEFAULT_DYNAMIC_TABLE_SIZE, HpackDecoder, encode_headers_literal, normalize_authority_headers,
};

const HTTP2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_TYPE_HEADERS: u8 = 0x01;
const FRAME_TYPE_CONTINUATION: u8 = 0x09;
const FLAG_END_STREAM: u8 = 0x01;
const FLAG_END_HEADERS: u8 = 0x04;
const FLAG_PADDED: u8 = 0x08;
const FLAG_PRIORITY: u8 = 0x20;
const MAX_EMITTED_HEADER_FRAME_LEN: usize = 16_384;
const MAX_BUFFERED_HEADER_BLOCK_LEN: usize = 1024 * 1024;

/// Wraps a Unix domain socket stream so HTTP/2 `:authority` values containing
/// filesystem paths (such as `///path/to/reapi.sock`) are normalized to
/// `localhost` before reaching `h2::server`.
pub struct UnixH2Stream<S> {
    inner: S,
    hpack: HpackDecoder,
    out_buf: BytesMut,
    state: ReadState,
}

impl<S> UnixH2Stream<S> {
    /// Creates a new HTTP/2 Unix-socket stream wrapper around `inner`.
    #[must_use]
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            hpack: HpackDecoder::new(DEFAULT_DYNAMIC_TABLE_SIZE),
            out_buf: BytesMut::new(),
            state: ReadState::Preface {
                buf: [0; 24],
                filled: 0,
            },
        }
    }
}

enum ReadState {
    Preface {
        buf: [u8; 24],
        filled: usize,
    },
    FrameHeader {
        buf: [u8; 9],
        filled: usize,
    },
    PassthroughPayload {
        remaining: usize,
    },
    ReadHeaderFrame {
        stream_id: u32,
        end_stream: bool,
        end_headers: bool,
        padded: bool,
        priority: bool,
        raw_header: [u8; 9],
        frame_remaining: usize,
        current_frame: Vec<u8>,
        block: Vec<u8>,
    },
    ReadContinuationHeader {
        stream_id: u32,
        end_stream: bool,
        block: Vec<u8>,
        buf: [u8; 9],
        filled: usize,
    },
    RawPassthrough,
}

enum StepAction {
    Continue,
    Return(Poll<io::Result<()>>),
}

impl<S: AsyncRead + Unpin> UnixH2Stream<S> {
    fn reset_frame_header(&mut self) {
        self.state = ReadState::FrameHeader {
            buf: [0; 9],
            filled: 0,
        };
    }

    fn poll_passthrough_payload(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> StepAction {
        let ReadState::PassthroughPayload { remaining } = &mut self.state else {
            return StepAction::Continue;
        };
        if *remaining == 0 {
            self.reset_frame_header();
            return StepAction::Continue;
        }
        let mut tmp = [0u8; 8192];
        let limit = (*remaining).min(buf.remaining()).min(tmp.len());
        if limit == 0 {
            return StepAction::Return(Poll::Ready(Ok(())));
        }
        let mut read_buf = ReadBuf::new(&mut tmp[..limit]);
        match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
            Poll::Pending => StepAction::Return(Poll::Pending),
            Poll::Ready(Err(err)) => StepAction::Return(Poll::Ready(Err(err))),
            Poll::Ready(Ok(())) => {
                let filled = read_buf.filled();
                let n = filled.len();
                buf.put_slice(filled);
                *remaining -= n;
                if *remaining == 0 {
                    self.reset_frame_header();
                }
                StepAction::Return(Poll::Ready(Ok(())))
            }
        }
    }

    fn poll_preface(&mut self, cx: &mut Context<'_>) -> StepAction {
        let ReadState::Preface {
            buf: preface_buf,
            filled,
        } = &mut self.state
        else {
            return StepAction::Continue;
        };
        let n = match poll_read_exact_step(
            Pin::new(&mut self.inner),
            cx,
            &mut preface_buf[*filled..],
        ) {
            Poll::Pending => return StepAction::Return(Poll::Pending),
            Poll::Ready(Err(err)) => return StepAction::Return(Poll::Ready(Err(err))),
            Poll::Ready(Ok(n)) => n,
        };
        if n == 0 {
            if *filled == 0 {
                return StepAction::Return(Poll::Ready(Ok(())));
            }
            self.out_buf.extend_from_slice(&preface_buf[..*filled]);
            self.state = ReadState::RawPassthrough;
            return StepAction::Continue;
        }
        *filled += n;
        if *filled == HTTP2_PREFACE.len() {
            let matched = preface_buf == HTTP2_PREFACE;
            self.out_buf.extend_from_slice(preface_buf);
            if matched {
                self.reset_frame_header();
            } else {
                self.state = ReadState::RawPassthrough;
            }
        }
        StepAction::Continue
    }

    fn poll_frame_header(&mut self, cx: &mut Context<'_>) -> StepAction {
        let ReadState::FrameHeader {
            buf: hdr_buf,
            filled,
        } = &mut self.state
        else {
            return StepAction::Continue;
        };
        let n = match poll_read_exact_step(Pin::new(&mut self.inner), cx, &mut hdr_buf[*filled..]) {
            Poll::Pending => return StepAction::Return(Poll::Pending),
            Poll::Ready(Err(err)) => return StepAction::Return(Poll::Ready(Err(err))),
            Poll::Ready(Ok(n)) => n,
        };
        if n == 0 {
            if *filled == 0 {
                return StepAction::Return(Poll::Ready(Ok(())));
            }
            self.out_buf.extend_from_slice(&hdr_buf[..*filled]);
            self.state = ReadState::RawPassthrough;
            return StepAction::Continue;
        }
        *filled += n;
        if *filled == 9 {
            let raw_header = *hdr_buf;
            let (length, frame_type, flags, stream_id) = parse_frame_header(&raw_header);
            if frame_type == FRAME_TYPE_HEADERS && length <= MAX_BUFFERED_HEADER_BLOCK_LEN {
                self.state = ReadState::ReadHeaderFrame {
                    stream_id,
                    end_stream: (flags & FLAG_END_STREAM) != 0,
                    end_headers: (flags & FLAG_END_HEADERS) != 0,
                    padded: (flags & FLAG_PADDED) != 0,
                    priority: (flags & FLAG_PRIORITY) != 0,
                    raw_header,
                    frame_remaining: length,
                    current_frame: Vec::with_capacity(length),
                    block: Vec::new(),
                };
            } else {
                self.out_buf.extend_from_slice(&raw_header);
                self.state = ReadState::PassthroughPayload { remaining: length };
            }
        }
        StepAction::Continue
    }

    fn poll_header_frame(&mut self, cx: &mut Context<'_>) -> StepAction {
        let ReadState::ReadHeaderFrame {
            stream_id,
            end_stream,
            end_headers,
            padded,
            priority,
            raw_header,
            frame_remaining,
            current_frame,
            block,
        } = &mut self.state
        else {
            return StepAction::Continue;
        };

        if *frame_remaining > 0 {
            let start = current_frame.len();
            let to_read = (*frame_remaining).min(8192);
            current_frame.resize(start + to_read, 0);
            let poll = poll_read_exact_step(
                Pin::new(&mut self.inner),
                cx,
                &mut current_frame[start..start + to_read],
            );
            match poll {
                Poll::Pending => {
                    current_frame.truncate(start);
                    return StepAction::Return(Poll::Pending);
                }
                Poll::Ready(Err(err)) => {
                    current_frame.truncate(start);
                    return StepAction::Return(Poll::Ready(Err(err)));
                }
                Poll::Ready(Ok(0)) => {
                    current_frame.truncate(start);
                    self.out_buf.extend_from_slice(raw_header);
                    self.out_buf.extend_from_slice(current_frame);
                    self.state = ReadState::RawPassthrough;
                    return StepAction::Continue;
                }
                Poll::Ready(Ok(n)) => {
                    current_frame.truncate(start + n);
                    *frame_remaining -= n;
                    return StepAction::Continue;
                }
            }
        }

        let Some(frag) = strip_header_frame_framing(current_frame, *padded, *priority) else {
            // Malformed framing; pass original bytes through so h2 rejects it.
            self.out_buf.extend_from_slice(raw_header);
            self.out_buf.extend_from_slice(current_frame);
            self.reset_frame_header();
            return StepAction::Continue;
        };
        if block.len() + frag.len() > MAX_BUFFERED_HEADER_BLOCK_LEN {
            self.out_buf.extend_from_slice(raw_header);
            self.out_buf.extend_from_slice(current_frame);
            self.reset_frame_header();
            return StepAction::Continue;
        }
        block.extend_from_slice(frag);

        let sid = *stream_id;
        let is_end_stream = *end_stream;
        let is_end_headers = *end_headers;
        let raw_hdr = *raw_header;
        let taken_block = std::mem::take(block);
        let taken_frame = std::mem::take(current_frame);

        if !is_end_headers {
            self.state = ReadState::ReadContinuationHeader {
                stream_id: sid,
                end_stream: is_end_stream,
                block: taken_block,
                buf: [0; 9],
                filled: 0,
            };
            return StepAction::Continue;
        }

        if let Ok(mut headers) = self.hpack.decode(&taken_block) {
            normalize_authority_headers(&mut headers);
            let encoded = encode_headers_literal(&headers);
            emit_header_frames(&mut self.out_buf, sid, is_end_stream, &encoded);
        } else {
            // Fall back to forwarding the raw frame on HPACK error.
            self.out_buf.extend_from_slice(&raw_hdr);
            self.out_buf.extend_from_slice(&taken_frame);
        }
        self.reset_frame_header();
        StepAction::Continue
    }

    fn poll_continuation_header(&mut self, cx: &mut Context<'_>) -> StepAction {
        let ReadState::ReadContinuationHeader {
            stream_id,
            end_stream,
            block,
            buf: hdr_buf,
            filled,
        } = &mut self.state
        else {
            return StepAction::Continue;
        };
        let n = match poll_read_exact_step(Pin::new(&mut self.inner), cx, &mut hdr_buf[*filled..]) {
            Poll::Pending => return StepAction::Return(Poll::Pending),
            Poll::Ready(Err(err)) => return StepAction::Return(Poll::Ready(Err(err))),
            Poll::Ready(Ok(n)) => n,
        };
        if n == 0 {
            return StepAction::Return(Poll::Ready(Ok(())));
        }
        *filled += n;
        if *filled == 9 {
            let raw_header = *hdr_buf;
            let (length, frame_type, flags, cont_stream_id) = parse_frame_header(&raw_header);
            let sid = *stream_id;
            let is_end_stream = *end_stream;
            let taken_block = std::mem::take(block);

            if frame_type == FRAME_TYPE_CONTINUATION
                && cont_stream_id == sid
                && taken_block.len() + length <= MAX_BUFFERED_HEADER_BLOCK_LEN
            {
                self.state = ReadState::ReadHeaderFrame {
                    stream_id: sid,
                    end_stream: is_end_stream,
                    end_headers: (flags & FLAG_END_HEADERS) != 0,
                    padded: false,
                    priority: false,
                    raw_header,
                    frame_remaining: length,
                    current_frame: Vec::with_capacity(length),
                    block: taken_block,
                };
            } else {
                // Unexpected frame mid-header-block; let h2 reject it.
                emit_header_frames(&mut self.out_buf, sid, is_end_stream, &taken_block);
                self.out_buf.extend_from_slice(&raw_header);
                self.state = ReadState::PassthroughPayload { remaining: length };
            }
        }
        StepAction::Continue
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for UnixH2Stream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.out_buf.is_empty() {
                let to_copy = this.out_buf.len().min(buf.remaining());
                let chunk = this.out_buf.split_to(to_copy);
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }

            let step = match this.state {
                ReadState::RawPassthrough => return Pin::new(&mut this.inner).poll_read(cx, buf),
                ReadState::PassthroughPayload { .. } => this.poll_passthrough_payload(cx, buf),
                ReadState::Preface { .. } => this.poll_preface(cx),
                ReadState::FrameHeader { .. } => this.poll_frame_header(cx),
                ReadState::ReadHeaderFrame { .. } => this.poll_header_frame(cx),
                ReadState::ReadContinuationHeader { .. } => this.poll_continuation_header(cx),
            };
            if let StepAction::Return(poll) = step {
                return poll;
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for UnixH2Stream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

fn parse_frame_header(raw_header: &[u8; 9]) -> (usize, u8, u8, u32) {
    let length = (usize::from(raw_header[0]) << 16)
        | (usize::from(raw_header[1]) << 8)
        | usize::from(raw_header[2]);
    let frame_type = raw_header[3];
    let flags = raw_header[4];
    let stream_id = u32::from_be_bytes([
        raw_header[5] & 0x7f,
        raw_header[6],
        raw_header[7],
        raw_header[8],
    ]);
    (length, frame_type, flags, stream_id)
}

fn poll_read_exact_step<S: AsyncRead + Unpin>(
    inner: Pin<&mut S>,
    cx: &mut Context<'_>,
    dest: &mut [u8],
) -> Poll<io::Result<usize>> {
    let mut read_buf = ReadBuf::new(dest);
    match inner.poll_read(cx, &mut read_buf) {
        Poll::Pending => Poll::Pending,
        Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
        Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
    }
}

fn strip_header_frame_framing(payload: &[u8], padded: bool, priority: bool) -> Option<&[u8]> {
    let mut slice = payload;
    let pad_len = if padded {
        let (&first, rest) = slice.split_first()?;
        slice = rest;
        usize::from(first)
    } else {
        0
    };
    if priority {
        if slice.len() < 5 {
            return None;
        }
        slice = &slice[5..];
    }
    if pad_len > slice.len() {
        return None;
    }
    Some(&slice[..slice.len() - pad_len])
}

fn emit_header_frames(out: &mut BytesMut, stream_id: u32, end_stream: bool, encoded: &[u8]) {
    if encoded.is_empty() {
        let flags = FLAG_END_HEADERS | if end_stream { FLAG_END_STREAM } else { 0 };
        write_frame_header(out, 0, FRAME_TYPE_HEADERS, flags, stream_id);
        return;
    }
    let chunks: Vec<&[u8]> = encoded.chunks(MAX_EMITTED_HEADER_FRAME_LEN).collect();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_first = idx == 0;
        let is_last = idx + 1 == chunks.len();
        let frame_type = if is_first {
            FRAME_TYPE_HEADERS
        } else {
            FRAME_TYPE_CONTINUATION
        };
        let mut flags = 0u8;
        if is_first && end_stream {
            flags |= FLAG_END_STREAM;
        }
        if is_last {
            flags |= FLAG_END_HEADERS;
        }
        write_frame_header(out, chunk.len(), frame_type, flags, stream_id);
        out.extend_from_slice(chunk);
    }
}

fn write_frame_header(
    out: &mut BytesMut,
    length: usize,
    frame_type: u8,
    flags: u8,
    stream_id: u32,
) {
    let len_u32 = u32::try_from(length).unwrap_or(0);
    let sid = stream_id & 0x7fff_ffff;
    out.extend_from_slice(&[
        ((len_u32 >> 16) & 0xff) as u8,
        ((len_u32 >> 8) & 0xff) as u8,
        (len_u32 & 0xff) as u8,
        frame_type,
        flags,
        ((sid >> 24) & 0xff) as u8,
        ((sid >> 16) & 0xff) as u8,
        ((sid >> 8) & 0xff) as u8,
        (sid & 0xff) as u8,
    ]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn h2_server_accepts_unix_path_authority_through_wrapper() {
        let (mut client_io, server_io) = tokio::io::duplex(64 * 1024);
        let wrapped = UnixH2Stream::new(server_io);

        let server_task = tokio::spawn(async move {
            let mut conn = h2::server::handshake(wrapped)
                .await
                .unwrap_or_else(|e| panic!("server handshake: {e}"));
            let (req, _respond) = conn
                .accept()
                .await
                .unwrap_or_else(|| panic!("stream"))
                .unwrap_or_else(|e| panic!("request accepted: {e}"));
            req.uri().to_string()
        });

        client_io
            .write_all(HTTP2_PREFACE)
            .await
            .unwrap_or_else(|e| panic!("preface: {e}"));
        // Empty client SETTINGS frame.
        client_io
            .write_all(&[0, 0, 0, 0x04, 0, 0, 0, 0, 0])
            .await
            .unwrap_or_else(|e| panic!("settings: {e}"));

        // Send HEADERS frame with Bazel's unix-socket :authority (`///build/reapi.sock`).
        let mut hdr_block = vec![
            0x83, // :method POST
            0x86, // :scheme http
            0x01, // :authority (literal without indexing)
            19,
        ];
        hdr_block.extend_from_slice(b"///build/reapi.sock");
        hdr_block.push(0x04); // :path
        hdr_block.push(13);
        hdr_block.extend_from_slice(b"/test.Svc/Rpc");

        let mut frame = BytesMut::new();
        write_frame_header(
            &mut frame,
            hdr_block.len(),
            FRAME_TYPE_HEADERS,
            FLAG_END_STREAM | FLAG_END_HEADERS,
            1,
        );
        frame.extend_from_slice(&hdr_block);
        client_io
            .write_all(&frame)
            .await
            .unwrap_or_else(|e| panic!("headers: {e}"));
        client_io
            .flush()
            .await
            .unwrap_or_else(|e| panic!("flush: {e}"));

        // Drain server SETTINGS while server parses our request.
        let mut sink = [0u8; 256];
        let _ = client_io.read(&mut sink).await;

        let uri = server_task
            .await
            .unwrap_or_else(|e| panic!("server join: {e}"));
        assert_eq!(uri, "http://localhost/test.Svc/Rpc");
    }
}
