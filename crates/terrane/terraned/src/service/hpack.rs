//! Minimal RFC 7541 HPACK decoder, literal encoder, and `:authority` rewriter.
//!
//! Used by [`super::h2_unix::UnixH2Stream`] to decode incoming HTTP/2
//! `HEADERS` / `CONTINUATION` blocks, normalize filesystem-path `:authority`
//! pseudo-headers emitted by Unix-socket gRPC clients (for example
//! `///build/reapi.sock` -> `localhost`), and re-encode headers as literal
//! fields without indexing so `h2::server`'s own HPACK dynamic table is never
//! desynchronized.

use std::collections::VecDeque;
use std::sync::LazyLock;

pub(crate) const DEFAULT_DYNAMIC_TABLE_SIZE: usize = 4096;

pub(crate) type HeaderEntry = (Vec<u8>, Vec<u8>);
pub(crate) type HeaderList = Vec<HeaderEntry>;

/// Rewrites any `:authority` pseudo-header that is not a valid RFC 3986 URI
/// authority (such as Bazel's `///path/to/reapi.sock`) to `localhost`.
pub(crate) fn normalize_authority_headers(headers: &mut [HeaderEntry]) {
    for (name, value) in headers {
        if name == b":authority" && http::uri::Authority::try_from(value.as_slice()).is_err() {
            *value = b"localhost".to_vec();
        }
    }
}

/// Encodes headers using RFC 7541 section 6.2.2 literal-without-indexing
/// framing (new name) so `h2::server`'s HPACK dynamic table stays untouched.
pub(crate) fn encode_headers_literal(headers: &[HeaderEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in headers {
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

/// Stateful RFC 7541 HPACK decoder for a single HTTP/2 client connection.
pub(crate) struct HpackDecoder {
    dynamic: VecDeque<HeaderEntry>,
    dynamic_size: usize,
    max_dynamic_size: usize,
    protocol_max_dynamic_size: usize,
}

impl HpackDecoder {
    pub(crate) fn new(max_dynamic_size: usize) -> Self {
        Self {
            dynamic: VecDeque::new(),
            dynamic_size: 0,
            max_dynamic_size,
            protocol_max_dynamic_size: max_dynamic_size,
        }
    }

    pub(crate) fn decode(&mut self, mut input: &[u8]) -> Result<HeaderList, ()> {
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
                // RFC 7541 sections 4.2 & 6.3: Dynamic Table Size Update must
                // not exceed SETTINGS_HEADER_TABLE_SIZE.
                let new_size = decode_int(&mut input, 5)?;
                if new_size > self.protocol_max_dynamic_size {
                    return Err(());
                }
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

    fn lookup(&self, index: usize) -> Result<HeaderEntry, ()> {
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
            let Some((old_name, old_val)) = self.dynamic.pop_back() else {
                break;
            };
            self.dynamic_size = self
                .dynamic_size
                .saturating_sub(old_name.len() + old_val.len() + 32);
        }
        self.dynamic.push_front((name, value));
        self.dynamic_size += entry_size;
    }

    fn evict_to_limit(&mut self) {
        while self.dynamic_size > self.max_dynamic_size {
            let Some((old_name, old_val)) = self.dynamic.pop_back() else {
                break;
            };
            self.dynamic_size = self
                .dynamic_size
                .saturating_sub(old_name.len() + old_val.len() + 32);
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
    static TRIE: LazyLock<Vec<HuffmanNode>> = LazyLock::new(|| {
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
    });
    &TRIE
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
        let mut headers = decoder
            .decode(&block)
            .unwrap_or_else(|()| panic!("decode bazel headers"));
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
        let headers = decoder
            .decode(&block)
            .unwrap_or_else(|()| panic!("decode huffman + dynamic"));
        assert_eq!(
            headers,
            vec![
                (b":authority".to_vec(), b"www.example.com".to_vec()),
                (b":authority".to_vec(), b"www.example.com".to_vec()),
            ]
        );
    }

    #[test]
    fn rejects_dynamic_table_size_update_above_protocol_limit() {
        let mut decoder = HpackDecoder::new(DEFAULT_DYNAMIC_TABLE_SIZE);
        // Encode dynamic table size update = 4097 (> DEFAULT_DYNAMIC_TABLE_SIZE = 4096).
        let mut oversized = Vec::new();
        encode_int(&mut oversized, 0x20, 5, DEFAULT_DYNAMIC_TABLE_SIZE + 1);
        assert_eq!(decoder.decode(&oversized), Err(()));

        // Exact limit 4096 is accepted.
        let mut exact = Vec::new();
        encode_int(&mut exact, 0x20, 5, DEFAULT_DYNAMIC_TABLE_SIZE);
        assert_eq!(decoder.decode(&exact), Ok(Vec::new()));
    }
}
