//! Shared canonical binary and hex encoding helpers for fault-signal codecs.

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Encodes `bytes` as lowercase hexadecimal without separators.
pub(super) fn hex_bytes(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
        output.push(char::from(HEX_DIGITS[usize::from(byte & 0x0f)]));
    }
    output
}

/// Appends lowercase hexadecimal ASCII bytes for `bytes` directly to `output`.
pub(super) fn push_hex_bytes(output: &mut Vec<u8>, bytes: &[u8]) {
    output.reserve(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX_DIGITS[usize::from(byte >> 4)]);
        output.push(HEX_DIGITS[usize::from(byte & 0x0f)]);
    }
}

/// Appends a big-endian `u16` to `output`.
pub(super) fn put_u16(output: &mut Vec<u8>, value: u16) {
    output.extend_from_slice(&value.to_be_bytes());
}

/// Appends a big-endian `u32` to `output`.
pub(super) fn put_u32(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_be_bytes());
}

/// Appends a big-endian `u64` to `output`.
pub(super) fn put_u64(output: &mut Vec<u8>, value: u64) {
    output.extend_from_slice(&value.to_be_bytes());
}

/// Appends a big-endian `i64` to `output`.
pub(super) fn put_i64(output: &mut Vec<u8>, value: i64) {
    output.extend_from_slice(&value.to_be_bytes());
}
