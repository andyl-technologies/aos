//! Canonical CBOR file manifest layout and production file store helpers
//! (`Terrane.Format.Manifest`).
//!
//! # Wire format
//!
//! ```text
//! manifest = [size, [[chunkId, length], ...]]
//! size     = uint          the file's total size in bytes
//! chunkId  = bytes (32)    the chunk's BLAKE3 identifier
//! length   = uint          the chunk's length in bytes
//! ```

use terrane_cbor::{CborError, CborValue, Decoder, Encoder};
use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::chunker::ChunkerProfile;
use terrane_core::content::{
    ContentError, Manifest, ManifestCodec, ProductionHash, StoredContent, read as content_read,
    read_range as content_read_range, store as content_store,
};
use terrane_core::ident::object_id;

use crate::error::FormatError;

/// Maximum number of chunks a single manifest may list (`381,300`), matching
/// `Terrane.Format.Manifest.maxChunks` so every representable manifest fits
/// inside the 16 MiB decompressed object cap.
pub const MAX_CHUNKS: usize = 381_300;

/// Maximum file size guaranteed to chunk into at most [`MAX_CHUNKS`] chunks
/// under the production chunker profile (`381,300 * 262,144` bytes), matching
/// `Terrane.Format.Manifest.maxFileSize`.
pub const MAX_FILE_SIZE: u64 = (MAX_CHUNKS as u64) * 262_144;

struct FormatManifestCodec;

impl ManifestCodec<Digest> for FormatManifestCodec {
    fn encode(&self, manifest: &Manifest<Digest>) -> Result<Vec<u8>, ContentError> {
        encode_manifest(manifest).map_err(|_| ContentError::InvalidManifestEncoding)
    }

    fn decode(&self, bytes: &[u8]) -> Result<Manifest<Digest>, ContentError> {
        decode_manifest(bytes).map_err(|_| ContentError::InvalidManifestEncoding)
    }
}

/// Converts a [`Manifest`] into its canonical [`CborValue`] representation.
#[must_use]
pub fn manifest_to_cbor(manifest: &Manifest) -> CborValue {
    let chunks = manifest
        .chunks
        .iter()
        .map(|(id, length)| {
            CborValue::Array(vec![
                CborValue::Bytes(id.as_bytes().to_vec()),
                CborValue::Uint(*length),
            ])
        })
        .collect();

    CborValue::Array(vec![
        CborValue::Uint(manifest.size),
        CborValue::Array(chunks),
    ])
}

/// Decodes a [`Manifest`] from a canonical [`CborValue`].
///
/// # Errors
///
/// Returns [`FormatError::InvalidLayout`] if `value` does not have the exact
/// `[size, [[chunkId(32), length], ...]]` shape.
pub fn manifest_from_cbor(value: &CborValue) -> Result<Manifest, FormatError> {
    let items = value
        .as_array()
        .ok_or(FormatError::InvalidLayout { kind: "manifest" })?;
    if items.len() != 2 {
        return Err(FormatError::InvalidLayout { kind: "manifest" });
    }

    let size = items[0]
        .as_uint()
        .ok_or(FormatError::InvalidLayout { kind: "manifest" })?;
    let raw_chunks = items[1]
        .as_array()
        .ok_or(FormatError::InvalidLayout { kind: "manifest" })?;
    if raw_chunks.len() > MAX_CHUNKS {
        return Err(FormatError::InvalidLayout { kind: "manifest" });
    }

    let mut chunks = Vec::with_capacity(raw_chunks.len());
    for raw_chunk in raw_chunks {
        let pair = raw_chunk
            .as_array()
            .ok_or(FormatError::InvalidLayout { kind: "manifest" })?;
        if pair.len() != 2 {
            return Err(FormatError::InvalidLayout { kind: "manifest" });
        }
        let id_bytes = pair[0]
            .as_bytes()
            .ok_or(FormatError::InvalidLayout { kind: "manifest" })?;
        let id = Digest::try_from(id_bytes)
            .map_err(|_| FormatError::InvalidLayout { kind: "manifest" })?;
        let length = pair[1]
            .as_uint()
            .ok_or(FormatError::InvalidLayout { kind: "manifest" })?;
        chunks.push((id, length));
    }

    Ok(Manifest { size, chunks })
}

/// Encodes `manifest` as canonical CBOR bytes (`Terrane.Format.Manifest.encode`).
///
/// # Errors
///
/// Returns [`FormatError::InvalidLayout`] if `manifest.chunks.len() > MAX_CHUNKS`,
/// or [`FormatError::Cbor`] if the underlying CBOR encoder fails.
pub fn encode_manifest(manifest: &Manifest) -> Result<Vec<u8>, FormatError> {
    if manifest.chunks.len() > MAX_CHUNKS {
        return Err(FormatError::InvalidLayout { kind: "manifest" });
    }
    let mut enc = Encoder::with_capacity(16 + manifest.chunks.len().saturating_mul(40));
    enc.write_array_header(2);
    enc.write_uint(manifest.size);
    enc.write_array_header(manifest.chunks.len() as u64);
    for (id, length) in &manifest.chunks {
        enc.write_array_header(2);
        enc.write_bytes(id.as_bytes());
        enc.write_uint(*length);
    }
    Ok(enc.into_bytes())
}

fn map_manifest_cbor_err(err: CborError) -> FormatError {
    match err {
        CborError::UnexpectedMajorType { .. } => FormatError::InvalidLayout { kind: "manifest" },
        other => FormatError::Cbor(other),
    }
}

/// Decodes canonical CBOR bytes into a [`Manifest`] (`Terrane.Format.Manifest.decode`).
///
/// # Errors
///
/// Returns [`FormatError::Cbor`] if `bytes` are not valid canonical CBOR or
/// [`FormatError::InvalidLayout`] if the decoded value does not match the
/// manifest schema.
pub fn decode_manifest(bytes: &[u8]) -> Result<Manifest, FormatError> {
    let mut dec = Decoder::new(bytes);
    let top_len = dec.read_array_len().map_err(map_manifest_cbor_err)?;
    if top_len != 2 {
        return Err(FormatError::InvalidLayout { kind: "manifest" });
    }
    let size = dec.read_uint().map_err(map_manifest_cbor_err)?;
    let chunk_count = dec.read_array_len().map_err(map_manifest_cbor_err)?;
    if chunk_count > MAX_CHUNKS {
        return Err(FormatError::InvalidLayout { kind: "manifest" });
    }

    let mut chunks = Vec::with_capacity(chunk_count);
    for _ in 0..chunk_count {
        let pair_len = dec.read_array_len().map_err(map_manifest_cbor_err)?;
        if pair_len != 2 {
            return Err(FormatError::InvalidLayout { kind: "manifest" });
        }
        let id_bytes = dec.read_bytes_borrowed().map_err(map_manifest_cbor_err)?;
        let id = Digest::try_from(id_bytes)
            .map_err(|_| FormatError::InvalidLayout { kind: "manifest" })?;
        let length = dec.read_uint().map_err(map_manifest_cbor_err)?;
        chunks.push((id, length));
    }

    dec.finish().map_err(map_manifest_cbor_err)?;
    Ok(Manifest { size, chunks })
}

/// Computes the domain-separated object identifier for `manifest`.
///
/// # Errors
///
/// Returns [`FormatError`] if encoding fails.
pub fn manifest_id(manifest: &Manifest) -> Result<Digest, FormatError> {
    Ok(object_id(Kind::Manifest, &encode_manifest(manifest)?))
}

/// Stores file bytes using the production chunker profile, BLAKE3 identifiers,
/// and canonical CBOR manifests (`Terrane.Format.Manifest.store`).
///
/// # Errors
///
/// Returns [`ContentError`] if the manifest cannot be constructed or encoded.
pub fn store_file(bytes: &[u8]) -> Result<StoredContent, ContentError> {
    let profile = ChunkerProfile::production_ref();
    content_store(profile, &ProductionHash, &FormatManifestCodec, bytes)
}

/// Reads and verifies file bytes from `fetch` using production parameters
/// (`Terrane.Format.Manifest.read`).
///
/// # Errors
///
/// Returns [`ContentError`] if any referenced object is missing, corrupt,
/// malformed, or violates canonical chunking.
pub fn read_file<F>(fetch: F, content_ref: &ContentRef) -> Result<Vec<u8>, ContentError>
where
    F: FnMut(&Digest) -> Option<Vec<u8>>,
{
    let profile = ChunkerProfile::production_ref();
    content_read(
        profile,
        &ProductionHash,
        &FormatManifestCodec,
        fetch,
        content_ref,
    )
}

/// Reads and verifies a byte range of a file from `fetch` using production
/// parameters (`Terrane.Format.Manifest.readRange`).
///
/// # Errors
///
/// Returns [`ContentError`] if the manifest or any overlapping chunk fails
/// verification.
pub fn read_file_range<F>(
    fetch: F,
    content_ref: &ContentRef,
    offset: u64,
    length: u64,
) -> Result<Vec<u8>, ContentError>
where
    F: FnMut(&Digest) -> Option<Vec<u8>>,
{
    let profile = ChunkerProfile::production_ref();
    content_read_range(
        profile,
        &ProductionHash,
        &FormatManifestCodec,
        fetch,
        content_ref,
        offset,
        length,
    )
}
