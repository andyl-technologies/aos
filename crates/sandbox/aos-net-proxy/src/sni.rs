//! Strict, zero-`unsafe`, bounded TLS `ClientHello` SNI parser (RFC 5246 / RFC 8446).
//!
//! Used by the `HTTP CONNECT` handler to peek the client's initial TLS
//! handshake record(s) before splicing and verify `SNI == CONNECT host`
//! (blocking domain fronting and CONNECT-host spoofing without terminating TLS
//! or holding private keys).
//!
//! # Hardening properties
//!
//! - Reassembles multi-record TLS handshake fragments (`ContentType::Handshake`,
//!   `0x16`) up to [`MAX_CLIENT_HELLO_BYTES`] so valid post-quantum hybrid
//!   `ClientHello` messages work cleanly.
//! - Enforces exact framing lengths at every layer: record/handshake payload
//!   (`4 + hs_len == hs.len()`), extensions list (`pos + ext_total == body.len()`
//!   and `exts.is_empty()`), and `server_name_list` (`2 + list_len == data.len()`
//!   and `list.is_empty()`).
//! - Parses **all** extensions and **all** `server_name_list` entries to
//!   completion, rejecting duplicate `0x0000` (`server_name`) extensions and
//!   duplicate `0x00` (`host_name`) entries as [`SniParseOutcome::NotTlsClientHello`].
//! - Validates record version (`0x03`, minor `<= 0x03`), non-empty even-length
//!   cipher suites (`cs_len >= 2 && cs_len % 2 == 0`), and non-empty compression
//!   methods (`comp_len >= 1`).

/// Maximum TLS `ClientHello` bytes buffered across reassembled records (`16 KiB`).
pub const MAX_CLIENT_HELLO_BYTES: usize = 16 * 1024;

/// Result of attempting to parse SNI from a buffered prefix of a TLS stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniParseOutcome {
    /// Complete `ClientHello` parsed and `server_name` (`host_name`) extracted.
    Found(String),
    /// Complete `ClientHello` parsed, but no SNI extension was present.
    Absent,
    /// More bytes are needed before the TLS `ClientHello` handshake is complete.
    NeedMore(usize),
    /// Prefix is not a valid TLS `ClientHello` record.
    NotTlsClientHello,
}

/// Inspects `buf` for a TLS `ClientHello` (single or multi-record handshake
/// fragments) and extracts its `server_name` extension (`host_name`, type `0x00`)
/// when present.
#[must_use]
pub fn parse_client_hello_sni(buf: &[u8]) -> SniParseOutcome {
    let mut hs = Vec::new();
    let mut off = 0usize;
    let mut expected_hs_total: Option<usize> = None;

    loop {
        let Some(rem) = buf.get(off..) else {
            return SniParseOutcome::NotTlsClientHello;
        };
        if rem.len() < 5 {
            let needed = off.saturating_add(5);
            if needed > MAX_CLIENT_HELLO_BYTES {
                return SniParseOutcome::NotTlsClientHello;
            }
            return SniParseOutcome::NeedMore(needed);
        }

        // TLS record header: [content_type=0x16, major=0x03, minor<=0x03, len_hi, len_lo]
        if rem[0] != 0x16 || rem[1] != 0x03 || rem[2] > 0x03 {
            return SniParseOutcome::NotTlsClientHello;
        }
        let record_len = u16::from_be_bytes([rem[3], rem[4]]) as usize;
        if record_len == 0 {
            return SniParseOutcome::NotTlsClientHello;
        }
        let record_end = match off.checked_add(5).and_then(|v| v.checked_add(record_len)) {
            Some(end) if end <= MAX_CLIENT_HELLO_BYTES => end,
            _ => return SniParseOutcome::NotTlsClientHello,
        };
        if buf.len() < record_end {
            return SniParseOutcome::NeedMore(record_end);
        }

        let payload = &buf[off + 5..record_end];
        if hs.len().saturating_add(payload.len()) > MAX_CLIENT_HELLO_BYTES {
            return SniParseOutcome::NotTlsClientHello;
        }
        hs.extend_from_slice(payload);
        off = record_end;

        // Once we have the 4-byte handshake header, validate msg_type == ClientHello (0x01)
        // and determine the exact expected handshake length.
        if expected_hs_total.is_none() && hs.len() >= 4 {
            if hs[0] != 0x01 {
                return SniParseOutcome::NotTlsClientHello;
            }
            let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
            let total = match 4usize.checked_add(hs_len) {
                Some(t) if t <= MAX_CLIENT_HELLO_BYTES => t,
                _ => return SniParseOutcome::NotTlsClientHello,
            };
            expected_hs_total = Some(total);
        }

        if let Some(total) = expected_hs_total {
            if hs.len() < total {
                continue;
            }
            // Enforce exact framing: no trailing bytes or coalesced second handshake
            // message inside the reassembled ClientHello record(s), and no unexpected
            // trailing bytes after the TLS ClientHello record(s) (prevents fake
            // ClientHello + cleartext smuggling in pipelined CONNECT payloads).
            if hs.len() != total || off != buf.len() {
                return SniParseOutcome::NotTlsClientHello;
            }
            break;
        }
    }

    parse_client_hello_body(&hs[4..])
}

fn parse_client_hello_body(body: &[u8]) -> SniParseOutcome {
    // ClientHello body:
    //   legacy_version (2) + random (32) = 34 bytes
    if body.len() < 34 || body[0] != 0x03 || body[1] > 0x03 {
        return SniParseOutcome::NotTlsClientHello;
    }
    let mut pos = 34usize;

    // legacy_session_id: 1-byte length (<= 32) + bytes
    let Some(&sid_len) = body.get(pos) else {
        return SniParseOutcome::NotTlsClientHello;
    };
    if sid_len > 32 {
        return SniParseOutcome::NotTlsClientHello;
    }
    let Some(next_pos) = pos
        .checked_add(1)
        .and_then(|v| v.checked_add(sid_len as usize))
    else {
        return SniParseOutcome::NotTlsClientHello;
    };
    if next_pos > body.len() {
        return SniParseOutcome::NotTlsClientHello;
    }
    pos = next_pos;

    // cipher_suites: 2-byte length (>= 2 and even) + bytes
    let Some(cs_hdr) = body.get(pos..pos.saturating_add(2)) else {
        return SniParseOutcome::NotTlsClientHello;
    };
    let cs_len = u16::from_be_bytes([cs_hdr[0], cs_hdr[1]]) as usize;
    if cs_len < 2 || !cs_len.is_multiple_of(2) {
        return SniParseOutcome::NotTlsClientHello;
    }
    let Some(next_pos) = pos.checked_add(2).and_then(|v| v.checked_add(cs_len)) else {
        return SniParseOutcome::NotTlsClientHello;
    };
    if next_pos > body.len() {
        return SniParseOutcome::NotTlsClientHello;
    }
    pos = next_pos;

    // legacy_compression_methods: 1-byte length (>= 1) + bytes
    let Some(&comp_len) = body.get(pos) else {
        return SniParseOutcome::NotTlsClientHello;
    };
    if comp_len < 1 {
        return SniParseOutcome::NotTlsClientHello;
    }
    let Some(next_pos) = pos
        .checked_add(1)
        .and_then(|v| v.checked_add(comp_len as usize))
    else {
        return SniParseOutcome::NotTlsClientHello;
    };
    if next_pos > body.len() {
        return SniParseOutcome::NotTlsClientHello;
    }
    pos = next_pos;

    // extensions (optional): 2-byte length + exact extension list filling the body.
    if pos == body.len() {
        return SniParseOutcome::Absent;
    }
    let Some(ext_hdr) = body.get(pos..pos.saturating_add(2)) else {
        return SniParseOutcome::NotTlsClientHello;
    };
    let ext_total = u16::from_be_bytes([ext_hdr[0], ext_hdr[1]]) as usize;
    pos = pos.saturating_add(2);
    if pos.checked_add(ext_total) != Some(body.len()) {
        return SniParseOutcome::NotTlsClientHello;
    }

    let mut exts = &body[pos..];
    let mut saw_sni_ext = false;
    let mut found_sni: Option<String> = None;

    while !exts.is_empty() {
        if exts.len() < 4 {
            return SniParseOutcome::NotTlsClientHello;
        }
        let ext_type = u16::from_be_bytes([exts[0], exts[1]]);
        let ext_len = u16::from_be_bytes([exts[2], exts[3]]) as usize;
        let Some(ext_end) = 4usize.checked_add(ext_len) else {
            return SniParseOutcome::NotTlsClientHello;
        };
        let Some(ext_data) = exts.get(4..ext_end) else {
            return SniParseOutcome::NotTlsClientHello;
        };
        if ext_type == 0x0000 {
            if saw_sni_ext {
                return SniParseOutcome::NotTlsClientHello;
            }
            saw_sni_ext = true;
            match parse_sni_extension(ext_data) {
                SniParseOutcome::Found(sni) => found_sni = Some(sni),
                SniParseOutcome::Absent => {}
                other => return other,
            }
        }
        exts = &exts[ext_end..];
    }

    if !exts.is_empty() {
        return SniParseOutcome::NotTlsClientHello;
    }

    match found_sni {
        Some(sni) => SniParseOutcome::Found(sni),
        None => SniParseOutcome::Absent,
    }
}

fn parse_sni_extension(data: &[u8]) -> SniParseOutcome {
    if data.len() < 2 {
        return SniParseOutcome::NotTlsClientHello;
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    if 2usize.checked_add(list_len) != Some(data.len()) {
        return SniParseOutcome::NotTlsClientHello;
    }

    let mut list = &data[2..];
    let mut found: Option<String> = None;

    while !list.is_empty() {
        if list.len() < 3 {
            return SniParseOutcome::NotTlsClientHello;
        }
        let name_type = list[0];
        let name_len = u16::from_be_bytes([list[1], list[2]]) as usize;
        let Some(entry_end) = 3usize.checked_add(name_len) else {
            return SniParseOutcome::NotTlsClientHello;
        };
        let Some(name_bytes) = list.get(3..entry_end) else {
            return SniParseOutcome::NotTlsClientHello;
        };
        if name_type == 0x00 {
            if found.is_some() {
                return SniParseOutcome::NotTlsClientHello;
            }
            match std::str::from_utf8(name_bytes) {
                Ok(s) if !s.is_empty() => found = Some(s.to_string()),
                _ => return SniParseOutcome::NotTlsClientHello,
            }
        }
        list = &list[entry_end..];
    }

    if !list.is_empty() {
        return SniParseOutcome::NotTlsClientHello;
    }

    match found {
        Some(s) => SniParseOutcome::Found(s),
        None => SniParseOutcome::Absent,
    }
}
