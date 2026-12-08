//! Canonical CBOR ref record layout and decimal entity tags
//! (`Terrane.Format.RefRecord`).
//!
//! # Wire format
//!
//! ```text
//! record  = [target, seq, epoch, [retired, ...]]
//! target  = [0, commitId]       the ref points at this commit; commitId is bytes (32)
//!         | [1]                 the ref was deleted
//! seq     = uint                the number of writes to this name, this one included
//! epoch   = uint                the fencing epoch
//! retired = [commitId, time]    a commit the ref stopped reaching, and when; newest first
//! ```

use terrane_cbor::{CborValue, decode as cbor_decode, encode as cbor_encode};
use terrane_core::base::Digest;
use terrane_core::refs::{RefRecord, RefTarget};

use crate::error::FormatError;

/// Converts a [`RefRecord`] into its canonical [`CborValue`] representation.
#[must_use]
pub fn ref_record_to_cbor(record: &RefRecord) -> CborValue {
    let target = match &record.target {
        RefTarget::Commit(id) => CborValue::Array(vec![
            CborValue::Uint(0),
            CborValue::Bytes(id.as_bytes().to_vec()),
        ]),
        RefTarget::Deleted => CborValue::Array(vec![CborValue::Uint(1)]),
    };

    let retired = record
        .retired
        .iter()
        .map(|(id, time)| {
            CborValue::Array(vec![
                CborValue::Bytes(id.as_bytes().to_vec()),
                CborValue::Uint(*time),
            ])
        })
        .collect();

    CborValue::Array(vec![
        target,
        CborValue::Uint(record.seq),
        CborValue::Uint(record.epoch),
        CborValue::Array(retired),
    ])
}

/// Decodes a [`RefRecord`] from a canonical [`CborValue`].
///
/// # Errors
///
/// Returns [`FormatError::InvalidLayout`] if `value` does not match the exact
/// `[target, seq, epoch, [[commitId(32), time], ...]]` schema.
pub fn ref_record_from_cbor(value: &CborValue) -> Result<RefRecord, FormatError> {
    let items = value
        .as_array()
        .ok_or(FormatError::InvalidLayout { kind: "ref record" })?;
    if items.len() != 4 {
        return Err(FormatError::InvalidLayout { kind: "ref record" });
    }

    let raw_target = items[0]
        .as_array()
        .ok_or(FormatError::InvalidLayout { kind: "ref record" })?;
    let target = match raw_target.first().and_then(CborValue::as_uint) {
        Some(0) if raw_target.len() == 2 => {
            let id_bytes = raw_target[1]
                .as_bytes()
                .ok_or(FormatError::InvalidLayout { kind: "ref record" })?;
            let id = Digest::try_from(id_bytes)
                .map_err(|_| FormatError::InvalidLayout { kind: "ref record" })?;
            RefTarget::Commit(id)
        }
        Some(1) if raw_target.len() == 1 => RefTarget::Deleted,
        _ => return Err(FormatError::InvalidLayout { kind: "ref record" }),
    };

    let seq = items[1]
        .as_uint()
        .ok_or(FormatError::InvalidLayout { kind: "ref record" })?;
    let epoch = items[2]
        .as_uint()
        .ok_or(FormatError::InvalidLayout { kind: "ref record" })?;
    let raw_retired = items[3]
        .as_array()
        .ok_or(FormatError::InvalidLayout { kind: "ref record" })?;

    let mut retired = Vec::with_capacity(raw_retired.len());
    for entry in raw_retired {
        let pair = entry
            .as_array()
            .ok_or(FormatError::InvalidLayout { kind: "ref record" })?;
        if pair.len() != 2 {
            return Err(FormatError::InvalidLayout { kind: "ref record" });
        }
        let id_bytes = pair[0]
            .as_bytes()
            .ok_or(FormatError::InvalidLayout { kind: "ref record" })?;
        let id = Digest::try_from(id_bytes)
            .map_err(|_| FormatError::InvalidLayout { kind: "ref record" })?;
        let time = pair[1]
            .as_uint()
            .ok_or(FormatError::InvalidLayout { kind: "ref record" })?;
        retired.push((id, time));
    }

    Ok(RefRecord {
        target,
        seq,
        epoch,
        retired,
    })
}

/// Encodes `record` into canonical CBOR bytes (`Terrane.Format.RefRecord.encode`).
///
/// # Errors
///
/// Returns [`FormatError::Cbor`] if encoding fails.
pub fn encode_ref_record(record: &RefRecord) -> Result<Vec<u8>, FormatError> {
    Ok(cbor_encode(&ref_record_to_cbor(record))?)
}

/// Decodes canonical CBOR bytes into a [`RefRecord`] (`Terrane.Format.RefRecord.decode`).
///
/// # Errors
///
/// Returns [`FormatError`] on any CBOR or layout violation.
pub fn decode_ref_record(bytes: &[u8]) -> Result<RefRecord, FormatError> {
    let value = cbor_decode(bytes)?;
    ref_record_from_cbor(&value)
}

/// Returns the HTTP entity tag of `record`: its `seq` in canonical decimal
/// ASCII digits with no sign and no leading zeros (`Terrane.Format.RefRecord.tag`).
#[must_use]
pub fn etag(record: &RefRecord) -> String {
    record.seq.to_string()
}

/// Returns the raw ASCII bytes of [`etag`].
#[must_use]
pub fn etag_bytes(record: &RefRecord) -> Vec<u8> {
    etag(record).into_bytes()
}
