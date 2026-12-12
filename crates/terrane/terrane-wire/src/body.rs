//! Canonical CBOR request and response bodies (`Terrane.Wire.Body`).
//!
//! ```text
//! has request             [bytes id, ...]
//! has response            bytes bitmap (LSB-first packed, zero-padded final byte)
//! presign request         [[bytes pack id, uint offset, uint length], ...]
//! presign response        [[] | [text url, uint expires], ...]
//! catalog row             [bytes key, bytes contentId, bytes variantId, bytes metadata]
//! catalog variants        [[bytes variantId, bytes contentId, uint kind, uint attestedAt,
//!                           bytes metadata, [scoped_label, ...]], ...]
//! catalog scan            [[catalog_row, ...], [] | [bytes nextAfter]]
//! manifest summary        [uint epoch, uint seq, bytes hotcacheDigest, uint snapshotSeq,
//!                          [] | [uint tsNow]]
//! recall request          [recall_entry, [] | [root_block]]
//! selector                [[tier, ...], [scoped_label, ...], freshness_mode, uint localFloorSeq]
//! wal pack put response   [bytes nonce(16B)]
//! wal head response       [uint nextSeq, bytes expectedPrevWalHash(32B)]
//! ```

use terrane_authz::token::{
    encode_selector_header_bytes, parse_selector_header_bytes, root_from_cbor_strict, root_to_cbor,
};
use terrane_authz::{MAX_SELECTOR_BYTES, RootBlock};
use terrane_catalog::{EntryKind, RecallEntry, ScopedLabel, Selector};
use terrane_cbor::{CborValue, decode as cbor_decode, encode as cbor_encode};
use terrane_core::base::Digest;
use terrane_format::keys::NONCE_BYTES;

use crate::error::WireError;

pub use terrane_authz::{MAX_SELECTOR_HEADER_CHARS, SELECTOR_HEADER};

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
// Catalog lookup, multi-variant lookup, prefix scan, and manifest summary
// ---------------------------------------------------------------------------

/// One resolved catalog entry returned by `catalogGet` or `catalogScan`
/// (`Terrane.Wire.CatalogRow`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogRow {
    /// Namespace-scoped catalog key bytes.
    pub key: Vec<u8>,
    /// Content-addressed payload digest.
    pub content_id: Digest,
    /// Deterministic variant identifier.
    pub variant_id: Digest,
    /// Opaque surface metadata bytes.
    pub metadata: Vec<u8>,
}

impl CatalogRow {
    /// Converts this row to its canonical 4-item CBOR value.
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Bytes(self.key.clone()),
            CborValue::Bytes(self.content_id.as_bytes().to_vec()),
            CborValue::Bytes(self.variant_id.as_bytes().to_vec()),
            CborValue::Bytes(self.metadata.clone()),
        ])
    }

    /// Decodes a [`CatalogRow`] from its canonical 4-item CBOR value.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::InvalidLayout`] if the array shape or digest lengths are invalid.
    pub fn from_cbor(value: &CborValue) -> Result<Self, WireError> {
        let items = value.as_array().ok_or(WireError::InvalidLayout {
            kind: "catalog row",
        })?;
        if items.len() != 4 {
            return Err(WireError::InvalidLayout {
                kind: "catalog row",
            });
        }
        let key = items[0]
            .as_bytes()
            .ok_or(WireError::InvalidLayout {
                kind: "catalog row",
            })?
            .to_vec();
        let content_id = Digest::try_from(items[1].as_bytes().ok_or(WireError::InvalidLayout {
            kind: "catalog row",
        })?)
        .map_err(|_| WireError::InvalidLayout {
            kind: "catalog row",
        })?;
        let variant_id = Digest::try_from(items[2].as_bytes().ok_or(WireError::InvalidLayout {
            kind: "catalog row",
        })?)
        .map_err(|_| WireError::InvalidLayout {
            kind: "catalog row",
        })?;
        let metadata = items[3]
            .as_bytes()
            .ok_or(WireError::InvalidLayout {
                kind: "catalog row",
            })?
            .to_vec();
        Ok(Self {
            key,
            content_id,
            variant_id,
            metadata,
        })
    }
}

/// Encodes a single `catalogGet` response body (`Terrane.Wire.catalogRowValue`).
///
/// # Errors
///
/// Returns [`WireError::Cbor`] on encoding failure.
pub fn encode_catalog_row(row: &CatalogRow) -> Result<Vec<u8>, WireError> {
    Ok(cbor_encode(&row.to_cbor())?)
}

/// Decodes a single `catalogGet` response body (`Terrane.Wire.catalogRowOf`).
///
/// # Errors
///
/// Returns [`WireError`] on invalid CBOR or layout.
pub fn decode_catalog_row(bytes: &[u8]) -> Result<CatalogRow, WireError> {
    let value = cbor_decode(bytes)?;
    CatalogRow::from_cbor(&value)
}

/// One variant row returned by multi-variant `GET /v1/<domain>/catalog/<ns>/<key>?all=1`
/// (`Terrane.Wire.CatalogVariantRow`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogVariantRow {
    /// Deterministic 32-byte variant identifier.
    pub variant_id: Digest,
    /// Content-addressed payload digest (or `GENESIS_HASH` for tombstones).
    pub content_id: Digest,
    /// Whether this variant is live or a tombstone.
    pub kind: EntryKind,
    /// Bounded effective attestation timestamp.
    pub attested_at: u64,
    /// Surface-specific metadata bytes.
    pub metadata: Vec<u8>,
    /// Effective scoped provenance labels attached to this variant.
    pub labels: Vec<ScopedLabel>,
}

impl CatalogVariantRow {
    /// Converts this variant row to its canonical 6-item CBOR value.
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Bytes(self.variant_id.as_bytes().to_vec()),
            CborValue::Bytes(self.content_id.as_bytes().to_vec()),
            CborValue::Uint(self.kind.tag()),
            CborValue::Uint(self.attested_at),
            CborValue::Bytes(self.metadata.clone()),
            CborValue::Array(self.labels.iter().map(ScopedLabel::to_cbor).collect()),
        ])
    }

    /// Decodes a [`CatalogVariantRow`] from its canonical 6-item CBOR value.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] if the array shape, digests, kind tag, or labels are invalid.
    pub fn from_cbor(value: &CborValue) -> Result<Self, WireError> {
        let items = value.as_array().ok_or(WireError::InvalidLayout {
            kind: "catalog variant row",
        })?;
        if items.len() != 6 {
            return Err(WireError::InvalidLayout {
                kind: "catalog variant row",
            });
        }
        let variant_id = Digest::try_from(items[0].as_bytes().ok_or(WireError::InvalidLayout {
            kind: "catalog variant row",
        })?)
        .map_err(|_| WireError::InvalidLayout {
            kind: "catalog variant row",
        })?;
        let content_id = Digest::try_from(items[1].as_bytes().ok_or(WireError::InvalidLayout {
            kind: "catalog variant row",
        })?)
        .map_err(|_| WireError::InvalidLayout {
            kind: "catalog variant row",
        })?;
        let kind_tag = items[2].as_uint().ok_or(WireError::InvalidLayout {
            kind: "catalog variant row",
        })?;
        let kind = EntryKind::from_tag(kind_tag).ok_or(WireError::InvalidLayout {
            kind: "catalog variant row",
        })?;
        let attested_at = items[3].as_uint().ok_or(WireError::InvalidLayout {
            kind: "catalog variant row",
        })?;
        let metadata = items[4]
            .as_bytes()
            .ok_or(WireError::InvalidLayout {
                kind: "catalog variant row",
            })?
            .to_vec();
        let raw_labels = items[5].as_array().ok_or(WireError::InvalidLayout {
            kind: "catalog variant row",
        })?;
        let mut labels = Vec::with_capacity(raw_labels.len());
        for raw in raw_labels {
            labels.push(ScopedLabel::from_cbor(raw)?);
        }
        Ok(Self {
            variant_id,
            content_id,
            kind,
            attested_at,
            metadata,
            labels,
        })
    }
}

/// Encodes a multi-variant `catalogGet?all=1` response body
/// (`Terrane.Wire.encodeCatalogVariants`).
///
/// # Errors
///
/// Returns [`WireError::Cbor`] on encoding failure.
pub fn encode_catalog_variants(rows: &[CatalogVariantRow]) -> Result<Vec<u8>, WireError> {
    let value = CborValue::Array(rows.iter().map(CatalogVariantRow::to_cbor).collect());
    Ok(cbor_encode(&value)?)
}

/// Decodes a multi-variant `catalogGet?all=1` response body
/// (`Terrane.Wire.decodeCatalogVariants`).
///
/// # Errors
///
/// Returns [`WireError`] on invalid CBOR or layout.
pub fn decode_catalog_variants(bytes: &[u8]) -> Result<Vec<CatalogVariantRow>, WireError> {
    let value = cbor_decode(bytes)?;
    let items = value.as_array().ok_or(WireError::InvalidLayout {
        kind: "catalog variants",
    })?;
    let mut rows = Vec::with_capacity(items.len());
    for item in items {
        rows.push(CatalogVariantRow::from_cbor(item)?);
    }
    Ok(rows)
}

/// Encodes one page of a `catalogScan` response (`Terrane.Wire.catalogScanValue`).
///
/// # Errors
///
/// Returns [`WireError::Cbor`] on encoding failure.
pub fn encode_catalog_scan(
    rows: &[CatalogRow],
    next_after: Option<&[u8]>,
) -> Result<Vec<u8>, WireError> {
    let cursor_val = match next_after {
        None => CborValue::Array(Vec::new()),
        Some(k) => CborValue::Array(vec![CborValue::Bytes(k.to_vec())]),
    };
    let value = CborValue::Array(vec![
        CborValue::Array(rows.iter().map(CatalogRow::to_cbor).collect()),
        cursor_val,
    ]);
    Ok(cbor_encode(&value)?)
}

/// Decodes one page of a `catalogScan` response (`Terrane.Wire.catalogScanOf`).
///
/// # Errors
///
/// Returns [`WireError`] on invalid CBOR or layout.
pub fn decode_catalog_scan(bytes: &[u8]) -> Result<(Vec<CatalogRow>, Option<Vec<u8>>), WireError> {
    let value = cbor_decode(bytes)?;
    let items = value.as_array().ok_or(WireError::InvalidLayout {
        kind: "catalog scan",
    })?;
    if items.len() != 2 {
        return Err(WireError::InvalidLayout {
            kind: "catalog scan",
        });
    }
    let raw_rows = items[0].as_array().ok_or(WireError::InvalidLayout {
        kind: "catalog scan",
    })?;
    let mut rows = Vec::with_capacity(raw_rows.len());
    for raw in raw_rows {
        rows.push(CatalogRow::from_cbor(raw)?);
    }
    let cursor_arr = items[1].as_array().ok_or(WireError::InvalidLayout {
        kind: "catalog scan",
    })?;
    let next_after = match cursor_arr {
        [] => None,
        [CborValue::Bytes(k)] => Some(k.clone()),
        _ => {
            return Err(WireError::InvalidLayout {
                kind: "catalog scan",
            });
        }
    };
    Ok((rows, next_after))
}

/// Summary returned by `GET /v1/<domain>/catalog/_manifest`
/// (`Terrane.Wire.ManifestSummary`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestSummary {
    /// Compactor fencing epoch of the active L1 manifest.
    pub epoch: u64,
    /// Sequence number of the active L1 manifest.
    pub seq: u64,
    /// Authenticated BLAKE3 digest of the L1 hotcache (`Manifest.hotcache_hash`).
    pub hotcache_digest: Digest,
    /// Sequence number authenticated by the active signed `Snapshot`.
    pub snapshot_seq: u64,
    /// Verified `Timestamp.issued_at`, if a valid fresh timestamp is present.
    pub timestamp_now: Option<u64>,
}

/// Encodes a `ManifestSummary` into canonical CBOR (`Terrane.Wire.manifestSummaryValue`).
///
/// # Errors
///
/// Returns [`WireError::Cbor`] on encoding failure.
pub fn encode_manifest_summary(summary: &ManifestSummary) -> Result<Vec<u8>, WireError> {
    let ts_val = match summary.timestamp_now {
        None => CborValue::Array(Vec::new()),
        Some(t) => CborValue::Array(vec![CborValue::Uint(t)]),
    };
    let value = CborValue::Array(vec![
        CborValue::Uint(summary.epoch),
        CborValue::Uint(summary.seq),
        CborValue::Bytes(summary.hotcache_digest.as_bytes().to_vec()),
        CborValue::Uint(summary.snapshot_seq),
        ts_val,
    ]);
    Ok(cbor_encode(&value)?)
}

/// Decodes a `ManifestSummary` from canonical CBOR (`Terrane.Wire.manifestSummaryOf`).
///
/// # Errors
///
/// Returns [`WireError`] on invalid CBOR or layout.
pub fn decode_manifest_summary(bytes: &[u8]) -> Result<ManifestSummary, WireError> {
    let value = cbor_decode(bytes)?;
    let items = value.as_array().ok_or(WireError::InvalidLayout {
        kind: "manifest summary",
    })?;
    if items.len() != 5 {
        return Err(WireError::InvalidLayout {
            kind: "manifest summary",
        });
    }
    let epoch = items[0].as_uint().ok_or(WireError::InvalidLayout {
        kind: "manifest summary",
    })?;
    let seq = items[1].as_uint().ok_or(WireError::InvalidLayout {
        kind: "manifest summary",
    })?;
    let hotcache_digest =
        Digest::try_from(items[2].as_bytes().ok_or(WireError::InvalidLayout {
            kind: "manifest summary",
        })?)
        .map_err(|_| WireError::InvalidLayout {
            kind: "manifest summary",
        })?;
    let snapshot_seq = items[3].as_uint().ok_or(WireError::InvalidLayout {
        kind: "manifest summary",
    })?;
    let ts_arr = items[4].as_array().ok_or(WireError::InvalidLayout {
        kind: "manifest summary",
    })?;
    let timestamp_now = match ts_arr {
        [] => None,
        [CborValue::Uint(ts)] => Some(*ts),
        _ => {
            return Err(WireError::InvalidLayout {
                kind: "manifest summary",
            });
        }
    };
    Ok(ManifestSummary {
        epoch,
        seq,
        hotcache_digest,
        snapshot_seq,
        timestamp_now,
    })
}

// ---------------------------------------------------------------------------
// Recall requests, provenance selectors, WAL pack nonce, and WAL head
// ---------------------------------------------------------------------------

/// Encodes a `POST /v1/[<domain>/]provenance/recall` request body
/// (`[RecallEntry, [] | [RootBlock]]`) (`Terrane.Wire.encodeRecallRequest`).
///
/// # Errors
///
/// Returns [`WireError::Cbor`] on encoding failure.
pub fn encode_recall_request(
    entry: &RecallEntry,
    root: Option<&RootBlock>,
) -> Result<Vec<u8>, WireError> {
    let root_val = match root {
        None => CborValue::Array(Vec::new()),
        Some(r) => CborValue::Array(vec![root_to_cbor(r)]),
    };
    let value = CborValue::Array(vec![entry.to_cbor(), root_val]);
    Ok(cbor_encode(&value)?)
}

/// Decodes a `POST /v1/[<domain>/]provenance/recall` request body strictly
/// (`Terrane.Wire.decodeRecallRequest`).
///
/// # Errors
///
/// Returns [`WireError`] if CBOR, `RecallEntry`, or canonical `RootBlock` decoding fails.
pub fn decode_recall_request(bytes: &[u8]) -> Result<(RecallEntry, Option<RootBlock>), WireError> {
    let value = cbor_decode(bytes)?;
    let items = value.as_array().ok_or(WireError::InvalidLayout {
        kind: "recall request",
    })?;
    if items.len() != 2 {
        return Err(WireError::InvalidLayout {
            kind: "recall request",
        });
    }
    let entry = RecallEntry::from_cbor(&items[0])?;
    let root_arr = items[1].as_array().ok_or(WireError::InvalidLayout {
        kind: "recall request",
    })?;
    let root = match root_arr {
        [] => None,
        [root_val] => {
            let parsed = root_from_cbor_strict(root_val)?;
            let reencoded = root_to_cbor(&parsed);
            if !root_val.is_well_formed()
                || !reencoded.is_well_formed()
                || cbor_encode(&reencoded)? != cbor_encode(root_val)?
            {
                return Err(WireError::InvalidLayout {
                    kind: "recall request",
                });
            }
            Some(parsed)
        }
        _ => {
            return Err(WireError::InvalidLayout {
                kind: "recall request",
            });
        }
    };
    Ok((entry, root))
}

/// Encodes a [`Selector`] into canonical CBOR bytes (`Terrane.Wire.encodeSelector`).
///
/// # Errors
///
/// Returns [`WireError::Catalog`] if encoding fails.
pub fn encode_selector(selector: &Selector) -> Result<Vec<u8>, WireError> {
    Ok(selector.encode()?)
}

/// Decodes a [`Selector`] from canonical CBOR bytes, enforcing the
/// [`MAX_SELECTOR_BYTES`] pre-decode cap (`Terrane.Wire.decodeSelector`).
///
/// # Errors
///
/// Returns [`WireError::InvalidLayout`] if `bytes.len() > MAX_SELECTOR_BYTES`,
/// or [`WireError::Catalog`] on malformed CBOR or schema.
pub fn decode_selector(bytes: &[u8]) -> Result<Selector, WireError> {
    if bytes.len() > MAX_SELECTOR_BYTES {
        return Err(WireError::InvalidLayout { kind: "selector" });
    }
    Ok(Selector::decode(bytes)?)
}

/// Encodes a [`Selector`] into its unpadded base64url `Terrane-Selector` HTTP
/// header value (`Terrane.Wire.encodeSelectorHeader`).
///
/// # Errors
///
/// Returns [`WireError`] if CBOR encoding fails.
pub fn encode_selector_header(selector: &Selector) -> Result<Vec<u8>, WireError> {
    let raw = encode_selector(selector)?;
    Ok(encode_selector_header_bytes(&raw))
}

/// Parses an unpadded base64url `Terrane-Selector` HTTP header value into a
/// canonical [`Selector`] (`Terrane.Wire.parseSelectorHeaderValue`).
///
/// # Errors
///
/// Returns [`WireError`] if base64url framing, size limits, or CBOR decoding fails.
pub fn parse_selector_header_value(header: &[u8]) -> Result<Selector, WireError> {
    let raw = parse_selector_header_bytes(header)?;
    decode_selector(&raw)
}

/// Encodes a `PUT /v1/<domain>/wal/<writer>/packs/<id>` response body carrying
/// the server-assigned 16-byte delta-pack nonce (`Terrane.Wire.encodeWalPackPutResponse`).
///
/// # Errors
///
/// Returns [`WireError::Cbor`] on encoding failure.
pub fn encode_wal_pack_put_response(nonce: [u8; NONCE_BYTES]) -> Result<Vec<u8>, WireError> {
    let value = CborValue::Array(vec![CborValue::Bytes(nonce.to_vec())]);
    Ok(cbor_encode(&value)?)
}

/// Decodes a `PUT /v1/<domain>/wal/<writer>/packs/<id>` response body
/// (`Terrane.Wire.decodeWalPackPutResponse`).
///
/// # Errors
///
/// Returns [`WireError`] if CBOR decoding fails or the nonce is not 16 bytes.
pub fn decode_wal_pack_put_response(bytes: &[u8]) -> Result<[u8; NONCE_BYTES], WireError> {
    let value = cbor_decode(bytes)?;
    let items = value.as_array().ok_or(WireError::InvalidLayout {
        kind: "wal pack put response",
    })?;
    if items.len() != 1 {
        return Err(WireError::InvalidLayout {
            kind: "wal pack put response",
        });
    }
    let raw = items[0].as_bytes().ok_or(WireError::InvalidLayout {
        kind: "wal pack put response",
    })?;
    <[u8; NONCE_BYTES]>::try_from(raw).map_err(|_| WireError::InvalidLayout {
        kind: "wal pack put response",
    })
}

/// Encodes a `GET /v1/<domain>/wal/<writer>` WAL head response body
/// (`[nextSeq, expectedPrevWalHash]`) (`Terrane.Wire.encodeWalHead`).
///
/// # Errors
///
/// Returns [`WireError::Cbor`] on encoding failure.
pub fn encode_wal_head(
    next_seq: u64,
    expected_prev_wal_hash: Digest,
) -> Result<Vec<u8>, WireError> {
    let value = CborValue::Array(vec![
        CborValue::Uint(next_seq),
        CborValue::Bytes(expected_prev_wal_hash.as_bytes().to_vec()),
    ]);
    Ok(cbor_encode(&value)?)
}

/// Decodes a `GET /v1/<domain>/wal/<writer>` WAL head response body
/// (`Terrane.Wire.decodeWalHead`), rejecting `next_seq == 0`.
///
/// # Errors
///
/// Returns [`WireError`] on invalid CBOR, `next_seq == 0`, or invalid digest length.
pub fn decode_wal_head(bytes: &[u8]) -> Result<(u64, Digest), WireError> {
    let value = cbor_decode(bytes)?;
    let items = value
        .as_array()
        .ok_or(WireError::InvalidLayout { kind: "wal head" })?;
    if items.len() != 2 {
        return Err(WireError::InvalidLayout { kind: "wal head" });
    }
    let next_seq = items[0]
        .as_uint()
        .ok_or(WireError::InvalidLayout { kind: "wal head" })?;
    if next_seq == 0 {
        return Err(WireError::InvalidLayout { kind: "wal head" });
    }
    let hash = Digest::try_from(
        items[1]
            .as_bytes()
            .ok_or(WireError::InvalidLayout { kind: "wal head" })?,
    )
    .map_err(|_| WireError::InvalidLayout { kind: "wal head" })?;
    Ok((next_seq, hash))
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

    #[test]
    fn wal_head_and_nonce_roundtrip() {
        let nonce = [0xAB; NONCE_BYTES];
        let Ok(enc_nonce) = encode_wal_pack_put_response(nonce) else {
            panic!("encode nonce");
        };
        assert_eq!(decode_wal_pack_put_response(&enc_nonce), Ok(nonce));

        let digest = Digest::new([0x22; 32]);
        let Ok(enc_head) = encode_wal_head(7, digest) else {
            panic!("encode wal head");
        };
        assert_eq!(decode_wal_head(&enc_head), Ok((7, digest)));

        let Ok(zero_head) = encode_wal_head(0, digest) else {
            panic!("encode zero wal head");
        };
        assert!(decode_wal_head(&zero_head).is_err());
    }
}
