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
//! client `HEADERS` / `CONTINUATION` blocks using RFC 7541 HPACK, normalizes
//! any non-URI `:authority` to `localhost`, and re-encodes the header block as
//! literal-without-indexing frames for `h2::server`.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll};

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const HTTP2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_TYPE_HEADERS: u8 = 0x01;
const FRAME_TYPE_CONTINUATION: u8 = 0x09;
const FLAG_END_STREAM: u8 = 0x01;
const FLAG_END_HEADERS: u8 = 0x04;
const FLAG_PADDED: u8 = 0x08;
const FLAG_PRIORITY: u8 = 0x20;
const MAX_EMITTED_HEADER_FRAME_LEN: usize = 16_384;
const MAX_BUFFERED_HEADER_BLOCK_LEN: usize = 1024 * 1024;
const DEFAULT_DYNAMIC_TABLE_SIZE: usize = 4096;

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

            match &mut this.state {
                ReadState::RawPassthrough => {
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
                ReadState::PassthroughPayload { remaining } => {
                    if *remaining == 0 {
                        this.state = ReadState::FrameHeader {
                            buf: [0; 9],
                            filled: 0,
                        };
                        continue;
                    }
                    let mut tmp = [0u8; 8192];
                    let limit = (*remaining).min(buf.remaining()).min(tmp.len());
                    if limit == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    let mut read_buf = ReadBuf::new(&mut tmp[..limit]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut read_buf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Ready(Ok(())) => {
                            let filled = read_buf.filled();
                            let n = filled.len();
                            buf.put_slice(filled);
                            *remaining -= n;
                            if *remaining == 0 {
                                this.state = ReadState::FrameHeader {
                                    buf: [0; 9],
                                    filled: 0,
                                };
                            }
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
                ReadState::Preface {
                    buf: preface_buf,
                    filled,
                } => {
                    let n = match poll_read_exact_step(
                        Pin::new(&mut this.inner),
                        cx,
                        &mut preface_buf[*filled..],
                    ) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Ready(Ok(n)) => n,
                    };
                    if n == 0 {
                        if *filled == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        this.out_buf.extend_from_slice(&preface_buf[..*filled]);
                        this.state = ReadState::RawPassthrough;
                        continue;
                    }
                    *filled += n;
                    if *filled == HTTP2_PREFACE.len() {
                        this.out_buf.extend_from_slice(preface_buf);
                        if preface_buf == HTTP2_PREFACE {
                            this.state = ReadState::FrameHeader {
                                buf: [0; 9],
                                filled: 0,
                            };
                        } else {
                            this.state = ReadState::RawPassthrough;
                        }
                    }
                }
                ReadState::FrameHeader {
                    buf: hdr_buf,
                    filled,
                } => {
                    let n = match poll_read_exact_step(
                        Pin::new(&mut this.inner),
                        cx,
                        &mut hdr_buf[*filled..],
                    ) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Ready(Ok(n)) => n,
                    };
                    if n == 0 {
                        if *filled == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        this.out_buf.extend_from_slice(&hdr_buf[..*filled]);
                        this.state = ReadState::RawPassthrough;
                        continue;
                    }
                    *filled += n;
                    if *filled == 9 {
                        let raw_header = *hdr_buf;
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

                        if frame_type == FRAME_TYPE_HEADERS
                            && length <= MAX_BUFFERED_HEADER_BLOCK_LEN
                        {
                            this.state = ReadState::ReadHeaderFrame {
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
                            this.out_buf.extend_from_slice(&raw_header);
                            this.state = ReadState::PassthroughPayload { remaining: length };
                        }
                    }
                }
                ReadState::ReadHeaderFrame {
                    stream_id,
                    end_stream,
                    end_headers,
                    padded,
                    priority,
                    raw_header,
                    frame_remaining,
                    current_frame,
                    block,
                } => {
                    if *frame_remaining > 0 {
                        let start = current_frame.len();
                        let to_read = (*frame_remaining).min(8192);
                        current_frame.resize(start + to_read, 0);
                        let poll = poll_read_exact_step(
                            Pin::new(&mut this.inner),
                            cx,
                            &mut current_frame[start..start + to_read],
                        );
                        match poll {
                            Poll::Pending => {
                                current_frame.truncate(start);
                                return Poll::Pending;
                            }
                            Poll::Ready(Err(err)) => {
                                current_frame.truncate(start);
                                return Poll::Ready(Err(err));
                            }
                            Poll::Ready(Ok(0)) => {
                                current_frame.truncate(start);
                                this.out_buf.extend_from_slice(raw_header);
                                this.out_buf.extend_from_slice(current_frame);
                                this.state = ReadState::RawPassthrough;
                                continue;
                            }
                            Poll::Ready(Ok(n)) => {
                                current_frame.truncate(start + n);
                                *frame_remaining -= n;
                                continue;
                            }
                        }
                    }

                    let fragment = strip_header_frame_framing(current_frame, *padded, *priority);
                    if let Some(frag) = fragment {
                        if block.len() + frag.len() <= MAX_BUFFERED_HEADER_BLOCK_LEN {
                            block.extend_from_slice(frag);
                        } else {
                            this.out_buf.extend_from_slice(raw_header);
                            this.out_buf.extend_from_slice(current_frame);
                            this.state = ReadState::FrameHeader {
                                buf: [0; 9],
                                filled: 0,
                            };
                            continue;
                        }
                    } else {
                        // Malformed framing; pass original bytes through so h2 rejects it.
                        this.out_buf.extend_from_slice(raw_header);
                        this.out_buf.extend_from_slice(current_frame);
                        this.state = ReadState::FrameHeader {
                            buf: [0; 9],
                            filled: 0,
                        };
                        continue;
                    }

                    let sid = *stream_id;
                    let is_end_stream = *end_stream;
                    let is_end_headers = *end_headers;
                    let raw_hdr = *raw_header;
                    let taken_block = std::mem::take(block);
                    let taken_frame = std::mem::take(current_frame);

                    if !is_end_headers {
                        this.state = ReadState::ReadContinuationHeader {
                            stream_id: sid,
                            end_stream: is_end_stream,
                            block: taken_block,
                            buf: [0; 9],
                            filled: 0,
                        };
                        continue;
                    }

                    if let Ok(mut headers) = this.hpack.decode(&taken_block) {
                        normalize_authority_headers(&mut headers);
                        let encoded = encode_headers_literal(&headers);
                        emit_header_frames(&mut this.out_buf, sid, is_end_stream, &encoded);
                    } else {
                        // Fall back to forwarding the raw frame on HPACK error.
                        this.out_buf.extend_from_slice(&raw_hdr);
                        this.out_buf.extend_from_slice(&taken_frame);
                    }
                    this.state = ReadState::FrameHeader {
                        buf: [0; 9],
                        filled: 0,
                    };
                }
                ReadState::ReadContinuationHeader {
                    stream_id,
                    end_stream,
                    block,
                    buf: hdr_buf,
                    filled,
                } => {
                    let n = match poll_read_exact_step(
                        Pin::new(&mut this.inner),
                        cx,
                        &mut hdr_buf[*filled..],
                    ) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Ready(Ok(n)) => n,
                    };
                    if n == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    *filled += n;
                    if *filled == 9 {
                        let raw_header = *hdr_buf;
                        let length = (usize::from(raw_header[0]) << 16)
                            | (usize::from(raw_header[1]) << 8)
                            | usize::from(raw_header[2]);
                        let frame_type = raw_header[3];
                        let flags = raw_header[4];
                        let cont_stream_id = u32::from_be_bytes([
                            raw_header[5] & 0x7f,
                            raw_header[6],
                            raw_header[7],
                            raw_header[8],
                        ]);
                        let sid = *stream_id;
                        let is_end_stream = *end_stream;
                        let taken_block = std::mem::take(block);

                        if frame_type == FRAME_TYPE_CONTINUATION
                            && cont_stream_id == sid
                            && taken_block.len() + length <= MAX_BUFFERED_HEADER_BLOCK_LEN
                        {
                            this.state = ReadState::ReadHeaderFrame {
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
                            emit_header_frames(&mut this.out_buf, sid, is_end_stream, &taken_block);
                            this.out_buf.extend_from_slice(&raw_header);
                            this.state = ReadState::PassthroughPayload { remaining: length };
                        }
                    }
                }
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

fn normalize_authority_headers(headers: &mut [(Vec<u8>, Vec<u8>)]) {
    for (name, value) in headers {
        if name == b":authority" && http::uri::Authority::try_from(value.as_slice()).is_err() {
            *value = b"localhost".to_vec();
        }
    }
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

fn encode_headers_literal(headers: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in headers {
        // RFC 7541 section 6.2.2: Literal Header Field without Indexing (new name).
        // Avoids mutating h2's HPACK dynamic table on the server side.
        out.push(0x00);
        encode_string_raw(&mut out, name);
        encode_string_raw(&mut out, value);
    }
    out
}

fn encode_string_raw(out: &mut Vec<u8>, bytes: &[u8]) {
    encode_int(out, 0x00, 7, bytes.len());
    out.extend_from_slice(bytes);
}

fn encode_int(out: &mut Vec<u8>, prefix_bits: u8, prefix_len: u8, mut value: usize) {
    let max_prefix = (1usize << prefix_len) - 1;
    if value < max_prefix {
        out.push(prefix_bits | (value as u8));
        return;
    }
    out.push(prefix_bits | (max_prefix as u8));
    value -= max_prefix;
    while value >= 128 {
        out.push(((value & 0x7f) as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

type HeaderEntry = (Vec<u8>, Vec<u8>);
type HeaderList = Vec<HeaderEntry>;

/// Stateful RFC 7541 HPACK decoder for a single HTTP/2 client connection.
struct HpackDecoder {
    dynamic: VecDeque<HeaderEntry>,
    dynamic_size: usize,
    max_dynamic_size: usize,
}

impl HpackDecoder {
    fn new(max_dynamic_size: usize) -> Self {
        Self {
            dynamic: VecDeque::new(),
            dynamic_size: 0,
            max_dynamic_size,
        }
    }

    fn decode(&mut self, mut input: &[u8]) -> Result<HeaderList, ()> {
        let mut headers = Vec::new();
        while let Some(&first) = input.first() {
            if (first & 0x80) != 0 {
                // RFC 7541 section 6.1: Indexed Header Field.
                let index = decode_int(&mut input, 7)?;
                let (name, value) = self.lookup(index)?;
                headers.push((name, value));
            } else if (first & 0xc0) == 0x40 {
                // RFC 7541 section 6.2.1: Literal with Incremental Indexing.
                let name_index = decode_int(&mut input, 6)?;
                let name = if name_index == 0 {
                    decode_string(&mut input)?
                } else {
                    self.lookup(name_index)?.0
                };
                let value = decode_string(&mut input)?;
                self.insert_dynamic(name.clone(), value.clone());
                headers.push((name, value));
            } else if (first & 0xe0) == 0x20 {
                // RFC 7541 section 6.3: Dynamic Table Size Update.
                let new_size = decode_int(&mut input, 5)?;
                self.max_dynamic_size = new_size;
                self.evict_to_limit();
            } else {
                // RFC 7541 sections 6.2.2 / 6.2.3: Literal without Indexing / Never Indexed.
                let name_index = decode_int(&mut input, 4)?;
                let name = if name_index == 0 {
                    decode_string(&mut input)?
                } else {
                    self.lookup(name_index)?.0
                };
                let value = decode_string(&mut input)?;
                headers.push((name, value));
            }
        }
        Ok(headers)
    }

    fn lookup(&self, index: usize) -> Result<(Vec<u8>, Vec<u8>), ()> {
        if index == 0 {
            return Err(());
        }
        if index <= STATIC_TABLE.len() {
            let (name, value) = STATIC_TABLE[index - 1];
            return Ok((name.as_bytes().to_vec(), value.as_bytes().to_vec()));
        }
        let dyn_idx = index - STATIC_TABLE.len() - 1;
        let (name, value) = self.dynamic.get(dyn_idx).ok_or(())?;
        Ok((name.clone(), value.clone()))
    }

    fn insert_dynamic(&mut self, name: Vec<u8>, value: Vec<u8>) {
        let entry_size = name.len().saturating_add(value.len()).saturating_add(32);
        if entry_size > self.max_dynamic_size {
            self.dynamic.clear();
            self.dynamic_size = 0;
            return;
        }
        while self.dynamic_size + entry_size > self.max_dynamic_size {
            if let Some((old_name, old_val)) = self.dynamic.pop_back() {
                self.dynamic_size = self
                    .dynamic_size
                    .saturating_sub(old_name.len() + old_val.len() + 32);
            } else {
                break;
            }
        }
        self.dynamic.push_front((name, value));
        self.dynamic_size += entry_size;
    }

    fn evict_to_limit(&mut self) {
        while self.dynamic_size > self.max_dynamic_size {
            if let Some((old_name, old_val)) = self.dynamic.pop_back() {
                self.dynamic_size = self
                    .dynamic_size
                    .saturating_sub(old_name.len() + old_val.len() + 32);
            } else {
                break;
            }
        }
    }
}

fn decode_int(input: &mut &[u8], prefix_len: u8) -> Result<usize, ()> {
    let (&first, rest) = input.split_first().ok_or(())?;
    *input = rest;
    let mask = (1u8 << prefix_len) - 1;
    let mut value = usize::from(first & mask);
    if value < usize::from(mask) {
        return Ok(value);
    }
    let mut shift = 0u32;
    loop {
        let (&byte, rest) = input.split_first().ok_or(())?;
        *input = rest;
        if shift >= 28 {
            return Err(());
        }
        let added = usize::from(byte & 0x7f).checked_shl(shift).ok_or(())?;
        value = value.checked_add(added).ok_or(())?;
        if (byte & 0x80) == 0 {
            return Ok(value);
        }
        shift += 7;
    }
}

fn decode_string(input: &mut &[u8]) -> Result<Vec<u8>, ()> {
    let huffman = (*input.first().ok_or(())? & 0x80) != 0;
    let len = decode_int(input, 7)?;
    if input.len() < len {
        return Err(());
    }
    let (raw, rest) = input.split_at(len);
    *input = rest;
    if huffman {
        huffman_decode(raw)
    } else {
        Ok(raw.to_vec())
    }
}

#[derive(Clone, Copy)]
struct HuffmanNode {
    children: [u16; 2],
    symbol: Option<u8>,
}

fn huffman_trie() -> &'static [HuffmanNode] {
    static TRIE: OnceLock<Vec<HuffmanNode>> = OnceLock::new();
    TRIE.get_or_init(|| {
        let mut nodes = vec![HuffmanNode {
            children: [0, 0],
            symbol: None,
        }];
        for (sym, &(bits, code)) in HUFFMAN_CODES.iter().enumerate() {
            let mut cur = 0usize;
            for bit_idx in (0..bits).rev() {
                let bit = usize::from(((code >> bit_idx) & 1) as u8);
                let next = usize::from(nodes[cur].children[bit]);
                if next == 0 {
                    let new_idx = nodes.len();
                    nodes.push(HuffmanNode {
                        children: [0, 0],
                        symbol: None,
                    });
                    nodes[cur].children[bit] = u16::try_from(new_idx).unwrap_or(0);
                    cur = new_idx;
                } else {
                    cur = next;
                }
            }
            nodes[cur].symbol = u8::try_from(sym).ok();
        }
        nodes
    })
}

fn huffman_decode(bytes: &[u8]) -> Result<Vec<u8>, ()> {
    let trie = huffman_trie();
    let mut out = Vec::with_capacity(bytes.len());
    let mut node = 0usize;
    let mut bits_since_symbol = 0u32;
    let mut pending_bits = 0u64;

    for &byte in bytes {
        for bit_pos in (0..8).rev() {
            let bit = usize::from((byte >> bit_pos) & 1);
            pending_bits = (pending_bits << 1) | (bit as u64);
            bits_since_symbol += 1;
            let next = usize::from(trie[node].children[bit]);
            if next == 0 {
                return Err(());
            }
            node = next;
            if let Some(sym) = trie[node].symbol {
                out.push(sym);
                node = 0;
                bits_since_symbol = 0;
                pending_bits = 0;
            }
        }
    }

    // RFC 7541 section 5.2: trailing padding must be <= 7 all-1 bits.
    if bits_since_symbol > 7 {
        return Err(());
    }
    if bits_since_symbol > 0 {
        let expected_ones = (1u64 << bits_since_symbol) - 1;
        if pending_bits != expected_ones {
            return Err(());
        }
    }
    Ok(out)
}

/// RFC 7541 Appendix A static table (1-indexed).
const STATIC_TABLE: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

/// RFC 7541 Appendix B canonical Huffman codes `(bit_len, code)` for bytes 0..=255.
const HUFFMAN_CODES: [(u8, u32); 256] = [
    (13, 0x1ff8),
    (23, 0x7fffd8),
    (28, 0xfffffe2),
    (28, 0xfffffe3),
    (28, 0xfffffe4),
    (28, 0xfffffe5),
    (28, 0xfffffe6),
    (28, 0xfffffe7),
    (28, 0xfffffe8),
    (24, 0xffffea),
    (30, 0x3ffffffc),
    (28, 0xfffffe9),
    (28, 0xfffffea),
    (30, 0x3ffffffd),
    (28, 0xfffffeb),
    (28, 0xfffffec),
    (28, 0xfffffed),
    (28, 0xfffffee),
    (28, 0xfffffef),
    (28, 0xffffff0),
    (28, 0xffffff1),
    (28, 0xffffff2),
    (30, 0x3ffffffe),
    (28, 0xffffff3),
    (28, 0xffffff4),
    (28, 0xffffff5),
    (28, 0xffffff6),
    (28, 0xffffff7),
    (28, 0xffffff8),
    (28, 0xffffff9),
    (28, 0xffffffa),
    (28, 0xffffffb),
    (6, 0x14),
    (10, 0x3f8),
    (10, 0x3f9),
    (12, 0xffa),
    (13, 0x1ff9),
    (6, 0x15),
    (8, 0xf8),
    (11, 0x7fa),
    (10, 0x3fa),
    (10, 0x3fb),
    (8, 0xf9),
    (11, 0x7fb),
    (8, 0xfa),
    (6, 0x16),
    (6, 0x17),
    (6, 0x18),
    (5, 0x0),
    (5, 0x1),
    (5, 0x2),
    (6, 0x19),
    (6, 0x1a),
    (6, 0x1b),
    (6, 0x1c),
    (6, 0x1d),
    (6, 0x1e),
    (6, 0x1f),
    (7, 0x5c),
    (8, 0xfb),
    (15, 0x7ffc),
    (6, 0x20),
    (12, 0xffb),
    (10, 0x3fc),
    (13, 0x1ffa),
    (6, 0x21),
    (7, 0x5d),
    (7, 0x5e),
    (7, 0x5f),
    (7, 0x60),
    (7, 0x61),
    (7, 0x62),
    (7, 0x63),
    (7, 0x64),
    (7, 0x65),
    (7, 0x66),
    (7, 0x67),
    (7, 0x68),
    (7, 0x69),
    (7, 0x6a),
    (7, 0x6b),
    (7, 0x6c),
    (7, 0x6d),
    (7, 0x6e),
    (7, 0x6f),
    (7, 0x70),
    (7, 0x71),
    (7, 0x72),
    (8, 0xfc),
    (7, 0x73),
    (8, 0xfd),
    (13, 0x1ffb),
    (19, 0x7fff0),
    (13, 0x1ffc),
    (14, 0x3ffc),
    (6, 0x22),
    (15, 0x7ffd),
    (5, 0x3),
    (6, 0x23),
    (5, 0x4),
    (6, 0x24),
    (5, 0x5),
    (6, 0x25),
    (6, 0x26),
    (6, 0x27),
    (5, 0x6),
    (7, 0x74),
    (7, 0x75),
    (6, 0x28),
    (6, 0x29),
    (6, 0x2a),
    (5, 0x7),
    (6, 0x2b),
    (7, 0x76),
    (6, 0x2c),
    (5, 0x8),
    (5, 0x9),
    (6, 0x2d),
    (7, 0x77),
    (7, 0x78),
    (7, 0x79),
    (7, 0x7a),
    (7, 0x7b),
    (15, 0x7ffe),
    (11, 0x7fc),
    (14, 0x3ffd),
    (13, 0x1ffd),
    (28, 0xffffffc),
    (20, 0xfffe6),
    (22, 0x3fffd2),
    (20, 0xfffe7),
    (20, 0xfffe8),
    (22, 0x3fffd3),
    (22, 0x3fffd4),
    (22, 0x3fffd5),
    (23, 0x7fffd9),
    (22, 0x3fffd6),
    (23, 0x7fffda),
    (23, 0x7fffdb),
    (23, 0x7fffdc),
    (23, 0x7fffdd),
    (23, 0x7fffde),
    (24, 0xffffeb),
    (23, 0x7fffdf),
    (24, 0xffffec),
    (24, 0xffffed),
    (22, 0x3fffd7),
    (23, 0x7fffe0),
    (24, 0xffffee),
    (23, 0x7fffe1),
    (23, 0x7fffe2),
    (23, 0x7fffe3),
    (23, 0x7fffe4),
    (21, 0x1fffdc),
    (22, 0x3fffd8),
    (23, 0x7fffe5),
    (22, 0x3fffd9),
    (23, 0x7fffe6),
    (23, 0x7fffe7),
    (24, 0xffffef),
    (22, 0x3fffda),
    (21, 0x1fffdd),
    (20, 0xfffe9),
    (22, 0x3fffdb),
    (22, 0x3fffdc),
    (23, 0x7fffe8),
    (23, 0x7fffe9),
    (21, 0x1fffde),
    (23, 0x7fffea),
    (22, 0x3fffdd),
    (22, 0x3fffde),
    (24, 0xfffff0),
    (21, 0x1fffdf),
    (22, 0x3fffdf),
    (23, 0x7fffeb),
    (23, 0x7fffec),
    (21, 0x1fffe0),
    (21, 0x1fffe1),
    (22, 0x3fffe0),
    (21, 0x1fffe2),
    (23, 0x7fffed),
    (22, 0x3fffe1),
    (23, 0x7fffee),
    (23, 0x7fffef),
    (20, 0xfffea),
    (22, 0x3fffe2),
    (22, 0x3fffe3),
    (22, 0x3fffe4),
    (23, 0x7ffff0),
    (22, 0x3fffe5),
    (22, 0x3fffe6),
    (23, 0x7ffff1),
    (26, 0x3ffffe0),
    (26, 0x3ffffe1),
    (20, 0xfffeb),
    (19, 0x7fff1),
    (22, 0x3fffe7),
    (23, 0x7ffff2),
    (22, 0x3fffe8),
    (25, 0x1ffffec),
    (26, 0x3ffffe2),
    (26, 0x3ffffe3),
    (26, 0x3ffffe4),
    (27, 0x7ffffde),
    (27, 0x7ffffdf),
    (26, 0x3ffffe5),
    (24, 0xfffff1),
    (25, 0x1ffffed),
    (19, 0x7fff2),
    (21, 0x1fffe3),
    (26, 0x3ffffe6),
    (27, 0x7ffffe0),
    (27, 0x7ffffe1),
    (26, 0x3ffffe7),
    (27, 0x7ffffe2),
    (24, 0xfffff2),
    (21, 0x1fffe4),
    (21, 0x1fffe5),
    (26, 0x3ffffe8),
    (26, 0x3ffffe9),
    (28, 0xffffffd),
    (27, 0x7ffffe3),
    (27, 0x7ffffe4),
    (27, 0x7ffffe5),
    (20, 0xfffec),
    (24, 0xfffff3),
    (20, 0xfffed),
    (21, 0x1fffe6),
    (22, 0x3fffe9),
    (21, 0x1fffe7),
    (21, 0x1fffe8),
    (23, 0x7ffff3),
    (22, 0x3fffea),
    (22, 0x3fffeb),
    (25, 0x1ffffee),
    (25, 0x1ffffef),
    (24, 0xfffff4),
    (24, 0xfffff5),
    (26, 0x3ffffea),
    (23, 0x7ffff4),
    (26, 0x3ffffeb),
    (27, 0x7ffffe6),
    (26, 0x3ffffec),
    (26, 0x3ffffed),
    (27, 0x7ffffe7),
    (27, 0x7ffffe8),
    (27, 0x7ffffe9),
    (27, 0x7ffffea),
    (27, 0x7ffffeb),
    (28, 0xffffffe),
    (27, 0x7ffffec),
    (27, 0x7ffffed),
    (27, 0x7ffffee),
    (27, 0x7ffffef),
    (27, 0x7fffff0),
    (26, 0x3ffffee),
];

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn normalizes_bazel_netty_unix_authority_block() {
        // Real HPACK block emitted by Bazel grpc-java-netty on unix:///tmp/reapi_probe.sock.
        let mut block = Vec::new();
        block.push(0x20); // Dynamic table size update = 0
        block.push(0x01); // Literal without indexing, name = :authority
        block.push(23);
        block.extend_from_slice(b"///tmp/reapi_probe.sock");
        block.push(0x04); // Literal without indexing, name = :path
        block.push(61);
        block.extend_from_slice(b"/build.bazel.remote.execution.v2.Capabilities/GetCapabilities");
        block.push(0x83); // :method = POST
        block.push(0x86); // :scheme = http

        let mut decoder = HpackDecoder::new(DEFAULT_DYNAMIC_TABLE_SIZE);
        let mut headers = decoder.decode(&block).expect("decode bazel headers");
        normalize_authority_headers(&mut headers);

        assert_eq!(headers[0], (b":authority".to_vec(), b"localhost".to_vec()));
        assert_eq!(
            headers[1],
            (
                b":path".to_vec(),
                b"/build.bazel.remote.execution.v2.Capabilities/GetCapabilities".to_vec()
            )
        );
        assert_eq!(headers[2], (b":method".to_vec(), b"POST".to_vec()));
        assert_eq!(headers[3], (b":scheme".to_vec(), b"http".to_vec()));
    }

    #[test]
    fn decodes_huffman_and_dynamic_table_entries() {
        // RFC 7541 Appendix C.4.1: "www.example.com" Huffman encoded = f1e3 c2e5 f23a 6ba0 ab90 f4ff.
        let mut block = Vec::new();
        block.push(0x41); // Literal with incremental indexing, name = :authority
        block.push(0x8c); // Huffman=1, len=12
        block.extend_from_slice(&[
            0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ]);
        block.push(0xbe); // Indexed header field 62 (first dynamic table entry)

        let mut decoder = HpackDecoder::new(DEFAULT_DYNAMIC_TABLE_SIZE);
        let headers = decoder.decode(&block).expect("decode huffman + dynamic");
        assert_eq!(
            headers,
            vec![
                (b":authority".to_vec(), b"www.example.com".to_vec()),
                (b":authority".to_vec(), b"www.example.com".to_vec()),
            ]
        );
    }

    #[tokio::test]
    async fn h2_server_accepts_unix_path_authority_through_wrapper() {
        let (mut client_io, server_io) = tokio::io::duplex(64 * 1024);
        let wrapped = UnixH2Stream::new(server_io);

        let server_task = tokio::spawn(async move {
            let mut conn = h2::server::handshake(wrapped)
                .await
                .expect("server handshake");
            let (req, _respond) = conn
                .accept()
                .await
                .expect("stream")
                .expect("request accepted");
            req.uri().to_string()
        });

        client_io.write_all(HTTP2_PREFACE).await.expect("preface");
        // Empty client SETTINGS frame.
        client_io
            .write_all(&[0, 0, 0, 0x04, 0, 0, 0, 0, 0])
            .await
            .expect("settings");

        // Send HEADERS frame with Bazel's unix-socket :authority (`///build/reapi.sock`).
        let mut hdr_block = Vec::new();
        hdr_block.push(0x83); // :method POST
        hdr_block.push(0x86); // :scheme http
        hdr_block.push(0x01); // :authority (literal without indexing)
        hdr_block.push(19);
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
        client_io.write_all(&frame).await.expect("headers");
        client_io.flush().await.expect("flush");

        // Drain server SETTINGS while server parses our request.
        let mut sink = [0u8; 256];
        let _ = client_io.read(&mut sink).await;

        let uri = server_task.await.expect("server join");
        assert_eq!(uri, "http://localhost/test.Svc/Rpc");
    }
}
