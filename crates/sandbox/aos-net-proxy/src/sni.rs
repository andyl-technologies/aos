//! Minimal, zero-`unsafe`, bounded TLS `ClientHello` SNI parser (RFC 5246 / RFC 8446).
//!
//! Used by the `HTTP CONNECT` handler to peek the client's first TLS record
//! before splicing and verify `SNI == CONNECT host` (blocking domain fronting
//! and CONNECT-host spoofing without terminating TLS or holding private keys).

/// Maximum TLS `ClientHello` record bytes buffered while peeking SNI (`16 KiB`).
pub const MAX_CLIENT_HELLO_BYTES: usize = 16 * 1024;

/// Result of attempting to parse SNI from a buffered prefix of a TLS stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniParseOutcome {
    /// Complete `ClientHello` parsed and `server_name` (`host_name`) extracted.
    Found(String),
    /// Complete `ClientHello` parsed, but no SNI extension was present.
    Absent,
    /// More bytes are needed before the TLS record is complete.
    NeedMore(usize),
    /// Prefix is not a valid TLS `ClientHello` record.
    NotTlsClientHello,
}

/// Inspects `buf` for a TLS `ClientHello` record and extracts its `server_name`
/// extension (`host_name`, type `0x00`) when present.
#[must_use]
pub fn parse_client_hello_sni(buf: &[u8]) -> SniParseOutcome {
    // TLS record header: 5 bytes [content_type=0x16, major=0x03, minor, len_hi, len_lo]
    if buf.len() < 5 {
        return SniParseOutcome::NeedMore(5);
    }
    if buf[0] != 0x16 || buf[1] != 0x03 {
        return SniParseOutcome::NotTlsClientHello;
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let total_needed = 5usize.saturating_add(record_len);
    if total_needed > MAX_CLIENT_HELLO_BYTES {
        return SniParseOutcome::NotTlsClientHello;
    }
    if buf.len() < total_needed {
        return SniParseOutcome::NeedMore(total_needed);
    }

    let hs = &buf[5..total_needed];
    // Handshake header: 4 bytes [msg_type=0x01 (ClientHello), len(3)]
    if hs.len() < 4 || hs[0] != 0x01 {
        return SniParseOutcome::NotTlsClientHello;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let Some(body) = hs.get(4..4usize.saturating_add(hs_len)) else {
        return SniParseOutcome::NotTlsClientHello;
    };

    // ClientHello body:
    //   legacy_version (2) + random (32) = 34 bytes
    let mut pos = 34usize;
    //   legacy_session_id: 1-byte length + bytes
    let Some(&sid_len) = body.get(pos) else {
        return SniParseOutcome::NotTlsClientHello;
    };
    pos = pos.saturating_add(1).saturating_add(sid_len as usize);

    //   cipher_suites: 2-byte length + bytes
    let Some(cs_hdr) = body.get(pos..pos.saturating_add(2)) else {
        return SniParseOutcome::NotTlsClientHello;
    };
    let cs_len = u16::from_be_bytes([cs_hdr[0], cs_hdr[1]]) as usize;
    pos = pos.saturating_add(2).saturating_add(cs_len);

    //   legacy_compression_methods: 1-byte length + bytes
    let Some(&comp_len) = body.get(pos) else {
        return SniParseOutcome::NotTlsClientHello;
    };
    pos = pos.saturating_add(1).saturating_add(comp_len as usize);

    //   extensions (optional): 2-byte length + extension list
    if pos == body.len() {
        return SniParseOutcome::Absent;
    }
    let Some(ext_hdr) = body.get(pos..pos.saturating_add(2)) else {
        return SniParseOutcome::NotTlsClientHello;
    };
    let ext_total = u16::from_be_bytes([ext_hdr[0], ext_hdr[1]]) as usize;
    pos = pos.saturating_add(2);
    let Some(mut exts) = body.get(pos..pos.saturating_add(ext_total)) else {
        return SniParseOutcome::NotTlsClientHello;
    };

    while exts.len() >= 4 {
        let ext_type = u16::from_be_bytes([exts[0], exts[1]]);
        let ext_len = u16::from_be_bytes([exts[2], exts[3]]) as usize;
        let Some(ext_data) = exts.get(4..4usize.saturating_add(ext_len)) else {
            return SniParseOutcome::NotTlsClientHello;
        };
        if ext_type == 0x0000 {
            return parse_sni_extension(ext_data);
        }
        exts = &exts[4 + ext_len..];
    }

    SniParseOutcome::Absent
}

fn parse_sni_extension(data: &[u8]) -> SniParseOutcome {
    if data.len() < 2 {
        return SniParseOutcome::NotTlsClientHello;
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let Some(mut list) = data.get(2..2usize.saturating_add(list_len)) else {
        return SniParseOutcome::NotTlsClientHello;
    };
    while list.len() >= 3 {
        let name_type = list[0];
        let name_len = u16::from_be_bytes([list[1], list[2]]) as usize;
        let Some(name_bytes) = list.get(3..3usize.saturating_add(name_len)) else {
            return SniParseOutcome::NotTlsClientHello;
        };
        if name_type == 0x00 {
            return match std::str::from_utf8(name_bytes) {
                Ok(s) if !s.is_empty() => SniParseOutcome::Found(s.to_string()),
                _ => SniParseOutcome::NotTlsClientHello,
            };
        }
        list = &list[3 + name_len..];
    }
    SniParseOutcome::Absent
}
