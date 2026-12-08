//! Canonical CBOR request and response bodies (`Terrane.Wire.Body`).
//!
//! ```text
//! has request        [bytes id, ...]
//! has response       bytes bitmap (LSB-first packed, zero-padded final byte)
//! presign request    [[bytes pack id, uint offset, uint length], ...]
//! presign response   [[] | [text url, uint expires], ...]
//! ref listing        [[[text component, ...], bytes commit id], ...]
//! log response       [bytes ref_record, ...]
//! ref GET / PUT      RefRecord canonical CBOR bytes
//! pack / index       raw object bytes
//! ```

use terrane_cbor::{CborValue, decode as cbor_decode, encode as cbor_encode};
use terrane_core::base::Digest;
use terrane_core::refs::RefRecord;
use terrane_format::ref_record::{decode_ref_record, encode_ref_record};

use crate::error::WireError;

// ---------------------------------------------------------------------------
// `has` request and LSB-first packed bitmap response
// ---------------------------------------------------------------------------

/// Encodes a `has` request body (`[bytes id, ...]`) (`Terrane.Wire.idsValue`).
///
/// # Errors
///
/// Returns [`WireError::Cbor`] if encoding fails.
pub fn encode_has_request(ids: &[Digest]) -> Result<Vec<u8>, WireError> {
    let value = CborValue::Array(
        ids.iter()
            .map(|id| CborValue::Bytes(id.as_bytes().to_vec()))
            .collect(),
    );
    Ok(cbor_encode(&value)?)
}

/// Decodes a `has` request body (`Terrane.Wire.idsOf`).
///
/// Returns raw byte slices so non-32-byte identifiers decode cleanly and are
/// answered as absent (matching `Terrane.Wire.Body`).
///
/// # Errors
///
/// Returns [`WireError`] on invalid CBOR or non-bytes array elements.
pub fn decode_has_request(bytes: &[u8]) -> Result<Vec<Vec<u8>>, WireError> {
    let value = cbor_decode(bytes)?;
    let items = value.as_array().ok_or(WireError::InvalidLayout {
        kind: "has request",
    })?;
    let mut ids = Vec::with_capacity(items.len());
    for item in items {
        let raw = item.as_bytes().ok_or(WireError::InvalidLayout {
            kind: "has request",
        })?;
        ids.push(raw.to_vec());
    }
    Ok(ids)
}

/// Packs booleans into LSB-first bytes, zero-padding the final partial byte
/// (`Terrane.Wire.Bitmap.pack`).
#[must_use]
pub fn pack_bitmap(bits: &[bool]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bits.len().div_ceil(8));
    for chunk in bits.chunks(8) {
        let mut byte = 0u8;
        for (i, &bit) in chunk.iter().enumerate() {
            if bit {
                byte |= 1u8 << i;
            }
        }
        out.push(byte);
    }
    out
}

/// Unpacks the first `count` bits from LSB-first bytes (`Terrane.Wire.Bitmap.unpack`).
#[must_use]
pub fn unpack_bitmap(count: usize, bytes: &[u8]) -> Vec<bool> {
    let mut out = Vec::with_capacity(count);
    for &byte in bytes {
        for bit in 0..8 {
            if out.len() == count {
                return out;
            }
            out.push(((byte >> bit) & 1) == 1);
        }
    }
    out
}

/// Encodes a `has` response bitmap as a CBOR byte string (`Terrane.Wire.bitsValue`).
///
/// # Errors
///
/// Returns [`WireError::Cbor`] if encoding fails.
pub fn encode_has_response(present: &[bool]) -> Result<Vec<u8>, WireError> {
    let value = CborValue::Bytes(pack_bitmap(present));
    Ok(cbor_encode(&value)?)
}

/// Strictly decodes a `has` response bitmap for `expected_count` identifiers
/// (`Terrane.Wire.bitsOf`), rejecting wrong byte length or non-zero padding bits.
///
/// # Errors
///
/// Returns [`WireError::InvalidBitmap`] if length or padding bits are invalid,
/// or another [`WireError`] on CBOR/layout failures.
pub fn decode_has_response(expected_count: usize, bytes: &[u8]) -> Result<Vec<bool>, WireError> {
    let value = cbor_decode(bytes)?;
    let raw = value.as_bytes().ok_or(WireError::InvalidLayout {
        kind: "has response",
    })?;
    let present = unpack_bitmap(expected_count, raw);
    if present.len() == expected_count && pack_bitmap(&present) == raw {
        Ok(present)
    } else {
        Err(WireError::InvalidBitmap { expected_count })
    }
}

// ---------------------------------------------------------------------------
// `presign` request and response
// ---------------------------------------------------------------------------

/// One requested pack byte range in a `POST /v1/<domain>/presign` body
/// (`Terrane.Wire.Range`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresignRange {
    /// Raw pack identifier bytes (a non-32-byte value is answered `None`).
    pub pack: Vec<u8>,
    /// Starting byte offset.
    pub offset: u64,
    /// Byte length.
    pub length: u64,
}

impl PresignRange {
    /// Constructs a presign range for a validated 32-byte pack [`Digest`].
    #[must_use]
    pub fn for_digest(pack: Digest, offset: u64, length: u64) -> Self {
        Self {
            pack: pack.as_bytes().to_vec(),
            offset,
            length,
        }
    }

    /// Returns `Some(Digest)` if `self.pack` is 32 bytes.
    #[must_use]
    pub fn pack_digest(&self) -> Option<Digest> {
        Digest::try_from(self.pack.as_slice()).ok()
    }
}

/// One presigned bucket URL answer (`Terrane.Wire.Link`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresignLink {
    /// Presigned URL bytes.
    pub url: Vec<u8>,
    /// Expiry Unix timestamp in seconds.
    pub expires: u64,
}

/// Encodes a `presign` request body (`Terrane.Wire.rangesValue`).
///
/// # Errors
///
/// Returns [`WireError::Cbor`] if encoding fails.
pub fn encode_presign_request(ranges: &[PresignRange]) -> Result<Vec<u8>, WireError> {
    let value = CborValue::Array(
        ranges
            .iter()
            .map(|r| {
                CborValue::Array(vec![
                    CborValue::Bytes(r.pack.clone()),
                    CborValue::Uint(r.offset),
                    CborValue::Uint(r.length),
                ])
            })
            .collect(),
    );
    Ok(cbor_encode(&value)?)
}

/// Decodes a `presign` request body (`Terrane.Wire.rangesOf`).
///
/// # Errors
///
/// Returns [`WireError`] on CBOR or schema violations.
pub fn decode_presign_request(bytes: &[u8]) -> Result<Vec<PresignRange>, WireError> {
    let value = cbor_decode(bytes)?;
    let items = value.as_array().ok_or(WireError::InvalidLayout {
        kind: "presign request",
    })?;
    let mut ranges = Vec::with_capacity(items.len());
    for item in items {
        let fields = item.as_array().ok_or(WireError::InvalidLayout {
            kind: "presign range",
        })?;
        if fields.len() != 3 {
            return Err(WireError::InvalidLayout {
                kind: "presign range",
            });
        }
        let pack = fields[0]
            .as_bytes()
            .ok_or(WireError::InvalidLayout {
                kind: "presign range",
            })?
            .to_vec();
        let offset = fields[1].as_uint().ok_or(WireError::InvalidLayout {
            kind: "presign range",
        })?;
        let length = fields[2].as_uint().ok_or(WireError::InvalidLayout {
            kind: "presign range",
        })?;
        ranges.push(PresignRange {
            pack,
            offset,
            length,
        });
    }
    Ok(ranges)
}

/// Encodes a `presign` response body (`Terrane.Wire.linksValue`).
///
/// # Errors
///
/// Returns [`WireError::Cbor`] if encoding fails.
pub fn encode_presign_response(links: &[Option<PresignLink>]) -> Result<Vec<u8>, WireError> {
    let value = CborValue::Array(
        links
            .iter()
            .map(|item| match item {
                None => CborValue::Array(Vec::new()),
                Some(link) => CborValue::Array(vec![
                    CborValue::Text(link.url.clone()),
                    CborValue::Uint(link.expires),
                ]),
            })
            .collect(),
    );
    Ok(cbor_encode(&value)?)
}

/// Decodes a `presign` response body (`Terrane.Wire.linksOf`).
///
/// # Errors
///
/// Returns [`WireError`] on CBOR or schema violations.
pub fn decode_presign_response(bytes: &[u8]) -> Result<Vec<Option<PresignLink>>, WireError> {
    let value = cbor_decode(bytes)?;
    let items = value.as_array().ok_or(WireError::InvalidLayout {
        kind: "presign response",
    })?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let fields = item.as_array().ok_or(WireError::InvalidLayout {
            kind: "presign link",
        })?;
        match fields.len() {
            0 => out.push(None),
            2 => {
                let url = fields[0]
                    .as_text_bytes()
                    .ok_or(WireError::InvalidLayout {
                        kind: "presign link",
                    })?
                    .to_vec();
                let expires = fields[1].as_uint().ok_or(WireError::InvalidLayout {
                    kind: "presign link",
                })?;
                out.push(Some(PresignLink { url, expires }));
            }
            _ => {
                return Err(WireError::InvalidLayout {
                    kind: "presign link",
                });
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Ref listing, ref records, and log responses
// ---------------------------------------------------------------------------

/// One decoded row of a ref listing: `(path_components, commit_digest)`.
pub type RefListingRow = (Vec<Vec<u8>>, Digest);

/// Encodes a ref listing response (`Terrane.Wire.listingValue`).
///
/// # Errors
///
/// Returns [`WireError::Cbor`] if encoding fails.
pub fn encode_ref_listing(rows: &[RefListingRow]) -> Result<Vec<u8>, WireError> {
    let value = CborValue::Array(
        rows.iter()
            .map(|(path, commit)| {
                CborValue::Array(vec![
                    CborValue::Array(path.iter().cloned().map(CborValue::Text).collect()),
                    CborValue::Bytes(commit.as_bytes().to_vec()),
                ])
            })
            .collect(),
    );
    Ok(cbor_encode(&value)?)
}

/// Decodes a ref listing response (`Terrane.Wire.listingOf`).
///
/// # Errors
///
/// Returns [`WireError`] on CBOR, schema, or digest-length violations.
pub fn decode_ref_listing(bytes: &[u8]) -> Result<Vec<RefListingRow>, WireError> {
    let value = cbor_decode(bytes)?;
    let items = value.as_array().ok_or(WireError::InvalidLayout {
        kind: "ref listing",
    })?;
    let mut rows = Vec::with_capacity(items.len());
    for item in items {
        let fields = item
            .as_array()
            .ok_or(WireError::InvalidLayout { kind: "ref row" })?;
        if fields.len() != 2 {
            return Err(WireError::InvalidLayout { kind: "ref row" });
        }
        let raw_comps = fields[0]
            .as_array()
            .ok_or(WireError::InvalidLayout { kind: "ref row" })?;
        let mut path = Vec::with_capacity(raw_comps.len());
        for comp in raw_comps {
            let text = comp
                .as_text_bytes()
                .ok_or(WireError::InvalidLayout { kind: "ref row" })?;
            path.push(text.to_vec());
        }
        let commit_bytes = fields[1]
            .as_bytes()
            .ok_or(WireError::InvalidLayout { kind: "ref row" })?;
        let commit = Digest::try_from(commit_bytes)
            .map_err(|_| WireError::InvalidLayout { kind: "ref row" })?;
        rows.push((path, commit));
    }
    Ok(rows)
}

/// Encodes a ref GET / ref PUT body (`Terrane.Format.RefRecord.encode`).
///
/// # Errors
///
/// Returns [`WireError::Format`] if encoding fails.
pub fn encode_ref_body(record: &RefRecord) -> Result<Vec<u8>, WireError> {
    Ok(encode_ref_record(record)?)
}

/// Decodes a ref GET / ref PUT body (`Terrane.Format.RefRecord.decode`).
///
/// # Errors
///
/// Returns [`WireError::Format`] if decoding fails.
pub fn decode_ref_body(bytes: &[u8]) -> Result<RefRecord, WireError> {
    Ok(decode_ref_record(bytes)?)
}

/// Encodes a ref log response (`[bytes ref_record, ...]`).
///
/// # Errors
///
/// Returns [`WireError`] if encoding any record or the outer array fails.
pub fn encode_log_response(records: &[RefRecord]) -> Result<Vec<u8>, WireError> {
    let mut items = Vec::with_capacity(records.len());
    for record in records {
        items.push(CborValue::Bytes(encode_ref_record(record)?));
    }
    Ok(cbor_encode(&CborValue::Array(items))?)
}

/// Decodes a ref log response (`[bytes ref_record, ...]`).
///
/// # Errors
///
/// Returns [`WireError`] on CBOR, schema, or inner record decoding failure.
pub fn decode_log_response(bytes: &[u8]) -> Result<Vec<RefRecord>, WireError> {
    let value = cbor_decode(bytes)?;
    let items = value.as_array().ok_or(WireError::InvalidLayout {
        kind: "log response",
    })?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let raw = item
            .as_bytes()
            .ok_or(WireError::InvalidLayout { kind: "log entry" })?;
        out.push(decode_ref_record(raw)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitmap_roundtrip_and_padding_check() {
        let bits = vec![true, false, true, true, false, false, true, false, true];
        let Ok(encoded) = encode_has_response(&bits) else {
            panic!("encode bitmap");
        };
        assert_eq!(decode_has_response(bits.len(), &encoded), Ok(bits));

        // Setting an unused padding bit in the final byte must be rejected.
        let bad = cbor_encode(&CborValue::Bytes(vec![0b0000_0010]));
        let Ok(bad_bytes) = bad else {
            panic!("cbor encode");
        };
        assert_eq!(
            decode_has_response(1, &bad_bytes),
            Err(WireError::InvalidBitmap { expected_count: 1 })
        );
    }
}
