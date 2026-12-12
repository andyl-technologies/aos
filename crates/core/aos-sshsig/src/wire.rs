//! OpenSSH SSHSIG wire-format encoding and decoding primitives.

use ed25519_dalek::VerifyingKey;

use crate::SshSigError;

pub(crate) const KEY_TYPE: &str = "ssh-ed25519";

/// Encodes a verifying key as the canonical SSH wire public-key blob
/// (`string "ssh-ed25519" || string key(32)`).
#[must_use]
pub fn ed25519_key_blob(key: &VerifyingKey) -> Vec<u8> {
    let mut blob = Vec::with_capacity(4 + KEY_TYPE.len() + 4 + 32);
    write_string(&mut blob, KEY_TYPE.as_bytes());
    write_string(&mut blob, key.as_bytes());
    blob
}

/// Decodes a canonical SSH wire `ssh-ed25519` public-key blob, rejecting
/// wrong key types, wrong lengths, and trailing bytes.
///
/// # Errors
///
/// Returns [`SshSigError`] if `blob` is truncated, has trailing bytes, uses an
/// algorithm other than `ssh-ed25519`, or does not contain a 32-byte key.
pub fn decode_ed25519_key_blob(blob: &[u8]) -> Result<[u8; 32], SshSigError> {
    let mut cursor = blob;
    let key_type = read_string(&mut cursor, "public key type")?;
    if key_type != KEY_TYPE.as_bytes() {
        return Err(SshSigError::UnsupportedWireType {
            kind: "public key",
            found: String::from_utf8_lossy(key_type).into_owned(),
        });
    }
    let key_bytes = read_string(&mut cursor, "public key bytes")?;
    if !cursor.is_empty() {
        return Err(SshSigError::TrailingBytes {
            context: "SSHSIG public key blob",
        });
    }
    key_bytes
        .try_into()
        .map_err(|_| SshSigError::InvalidByteLength {
            kind: "public key",
            expected: 32,
            actual: key_bytes.len(),
        })
}

pub(crate) fn decode_ed25519_sig_blob(blob: &[u8]) -> Result<[u8; 64], SshSigError> {
    let mut cursor = blob;
    let sig_type = read_string(&mut cursor, "signature type")?;
    if sig_type != KEY_TYPE.as_bytes() {
        return Err(SshSigError::UnsupportedWireType {
            kind: "signature",
            found: String::from_utf8_lossy(sig_type).into_owned(),
        });
    }
    let sig_bytes = read_string(&mut cursor, "signature bytes")?;
    if !cursor.is_empty() {
        return Err(SshSigError::TrailingBytes {
            context: "SSHSIG signature blob",
        });
    }
    sig_bytes
        .try_into()
        .map_err(|_| SshSigError::InvalidByteLength {
            kind: "signature",
            expected: 64,
            actual: sig_bytes.len(),
        })
}

pub(crate) fn take<'a>(
    cursor: &mut &'a [u8],
    n: usize,
    field: &'static str,
) -> Result<&'a [u8], SshSigError> {
    if cursor.len() < n {
        return Err(SshSigError::Truncated { field });
    }
    let (head, rest) = cursor.split_at(n);
    *cursor = rest;
    Ok(head)
}

pub(crate) fn read_u32(cursor: &mut &[u8], field: &'static str) -> Result<u32, SshSigError> {
    let bytes = take(cursor, 4, field)?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

pub(crate) fn read_string<'a>(
    cursor: &mut &'a [u8],
    field: &'static str,
) -> Result<&'a [u8], SshSigError> {
    let len = read_u32(cursor, field)? as usize;
    take(cursor, len, field)
}

pub(crate) fn write_string(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}
