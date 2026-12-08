//! RAM-image parsing and byte helpers for the checkpoint-delta live flight.

#![cfg(test)]

use std::error::Error;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

use crucible_engine::ContentHash;
use sha2::{Digest as _, Sha256};

use super::{PAGE_BYTES, QmpCheckpointIdentity, RamLayer, RamRecord, RamRegion};

pub(super) fn parse_ram_layer(bytes: &[u8]) -> Result<RamLayer, Box<dyn Error>> {
    let layer = crate::qmp::parse_crucram_layer(bytes, u64::MAX)?;
    Ok(RamLayer {
        kind: layer.kind,
        page_size: layer.page_size,
        regions: layer
            .regions
            .into_iter()
            .map(|region| RamRegion {
                name: region.name,
                length: region.length,
            })
            .collect(),
        records: layer
            .records
            .into_iter()
            .map(|record| RamRecord {
                region: record.region,
                offset: record.offset,
                bytes: record.bytes,
            })
            .collect(),
    })
}

#[test]
fn prior_nanosecond_ram_sidecar_is_rejected() {
    let mut header = Vec::from(&b"CRUCRAM1"[..]);
    header.extend_from_slice(&1_u32.to_le_bytes());

    assert!(parse_ram_layer(&header).is_err());
}

pub(super) fn read_all(file: &mut File) -> Result<Vec<u8>, Box<dyn Error>> {
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

pub(super) fn sha256_hash(bytes: &[u8]) -> ContentHash {
    ContentHash {
        bytes: Sha256::digest(bytes).into(),
    }
}

pub(super) fn identity(byte: u8) -> QmpCheckpointIdentity {
    QmpCheckpointIdentity::new(
        ContentHash { bytes: [byte; 32] },
        ContentHash {
            bytes: [byte.wrapping_add(1); 32],
        },
        ContentHash {
            bytes: [byte.wrapping_add(2); 32],
        },
    )
}

pub(super) fn patterned_page(seed: u8) -> Vec<u8> {
    (0..PAGE_BYTES)
        .map(|offset| seed.wrapping_add(offset as u8))
        .collect()
}

pub(super) fn hex_bytes(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";

    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(char::from(DIGITS[usize::from(byte >> 4)]));
        encoded.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    encoded
}

pub(super) fn decode_hex(encoded: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    if !encoded.len().is_multiple_of(2) {
        return Err("qtest returned an odd-length hexadecimal payload".into());
    }
    encoded
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|digits| {
            let digits = std::str::from_utf8(digits)?;
            Ok(u8::from_str_radix(digits, 16)?)
        })
        .collect()
}
