//! File content manifests, verified storage, and range reads (`Terrane.Content`).
//!
//! Files no larger than `profile.min()` are stored as one inline chunk object.
//! Larger files are cut with [`ChunkerProfile`], written as chunks plus a
//! [`Manifest`], and verified on read against both object digests and canonical
//! chunk boundaries.
//!
//! All core operations are parameterized over [`HashFn`] and [`ManifestCodec`]
//! so production BLAKE3/CBOR and symbolic conformance-test codecs share the
//! exact same verified implementation.

use std::io::{Read, Write};

use terrane_cbor::{CborError, CborValue, decode as cbor_decode, encode as cbor_encode};
use thiserror::Error;

use crate::base::{ContentRef, Digest, Kind};
use crate::chunker::{ChunkerProfile, StreamingChunker};
use crate::ident::object_id;

/// Failure returned when storing, encoding, decoding, or reading file content.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ContentError {
    /// Total file size or chunk lengths overflowed `u64`.
    #[error("file or manifest size overflowed u64")]
    SizeOverflow,

    /// Requested object was not found in the backing fetch source.
    #[error("referenced content object not found")]
    NotFound,

    /// Fetched object bytes did not hash to the requested identifier.
    #[error("fetched object body failed digest verification")]
    DigestMismatch,

    /// Fetched chunk length did not match the length recorded in the manifest.
    #[error("chunk length mismatch: expected {expected}, got {actual}")]
    ChunkLengthMismatch {
        /// Length recorded in the manifest.
        expected: u64,
        /// Actual fetched chunk byte length.
        actual: u64,
    },

    /// An inline chunk exceeded `profile.min()`.
    #[error("inline chunk length {len} exceeds chunker min {min}")]
    InlineTooLarge {
        /// Actual inline chunk length.
        len: usize,
        /// Configured chunker `min`.
        min: usize,
    },

    /// Manifest bytes failed canonical decoding or structural validation.
    #[error("invalid manifest encoding")]
    InvalidManifestEncoding,

    /// Manifest violated shape invariants (empty, size <= min, sum mismatch, or
    /// out-of-bounds chunk lengths).
    #[error("manifest failed shape validation")]
    InvalidManifestShape,

    /// Fetched chunks violated canonical FastCDC chunk boundaries.
    #[error("manifest chunk boundaries are not canonical")]
    NonCanonicalChunking,

    /// Underlying CBOR codec failure.
    #[error("CBOR codec error: {0}")]
    Cbor(#[from] CborError),

    /// Streaming reader, writer, or emit callback failure.
    #[error("streaming I/O error: {0}")]
    Io(String),
}

/// Abstract domain-separated hash function (`Terrane.Hash`).
pub trait HashFn {
    /// Digest type produced by this hash function.
    type Digest: Clone + Eq;

    /// Hashes `bytes` under object `kind`.
    fn hash(&self, kind: Kind, bytes: &[u8]) -> Self::Digest;
}

/// Production BLAKE3 domain-separated hash function (`Terrane.Ident.id`).
#[derive(Debug, Default, Clone, Copy)]
pub struct ProductionHash;

impl HashFn for ProductionHash {
    type Digest = Digest;

    fn hash(&self, kind: Kind, bytes: &[u8]) -> Digest {
        object_id(kind, bytes)
    }
}

/// Ordered chunk list describing a chunked file (`Terrane.Content.Manifest`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest<D = Digest> {
    /// Total file size in bytes.
    pub size: u64,
    /// Ordered `(chunk_id, chunk_length)` pairs in file order.
    pub chunks: Vec<(D, u64)>,
}

impl<D> Manifest<D> {
    /// Builds the manifest for an ordered list of chunk byte slices.
    ///
    /// # Errors
    ///
    /// Returns [`ContentError::SizeOverflow`] if the total byte length overflows `u64`.
    pub fn of<H: HashFn<Digest = D>>(hash: &H, chunks: &[&[u8]]) -> Result<Self, ContentError> {
        let mut size = 0u64;
        let mut entries = Vec::with_capacity(chunks.len());

        for chunk in chunks {
            let len = u64::try_from(chunk.len()).map_err(|_| ContentError::SizeOverflow)?;
            size = size.checked_add(len).ok_or(ContentError::SizeOverflow)?;
            entries.push((hash.hash(Kind::Chunk, chunk), len));
        }

        Ok(Self {
            size,
            chunks: entries,
        })
    }

    /// Validates manifest-local shape invariants without fetching chunks.
    ///
    /// Checks:
    /// - `self.size > profile.min()`
    /// - `!self.chunks.is_empty()`
    /// - Every chunk length satisfies `0 < len <= profile.max()`, and every
    ///   non-final chunk satisfies `len > profile.min()`
    /// - The overflow-checked sum of chunk lengths equals `self.size`.
    #[must_use]
    pub fn shaped(&self, profile: &ChunkerProfile) -> bool {
        let min = profile.min() as u64;
        let max = profile.max() as u64;

        if self.size <= min {
            return false;
        }
        let Some(((_, last_len), interior)) = self.chunks.split_last() else {
            return false;
        };

        let mut total = 0u64;
        for (_, len) in interior {
            if *len <= min || *len > max {
                return false;
            }
            let Some(next) = total.checked_add(*len) else {
                return false;
            };
            total = next;
        }

        if *last_len == 0 || *last_len > max {
            return false;
        }
        let Some(final_total) = total.checked_add(*last_len) else {
            return false;
        };

        final_total == self.size
    }

    /// Validates that `self` is the canonical manifest for the fetched `chunks`
    /// (`Terrane.Content.Manifest.wellFormed`).
    #[must_use]
    pub fn well_formed<H: HashFn<Digest = D>>(
        &self,
        profile: &ChunkerProfile,
        hash: &H,
        chunks: &[&[u8]],
    ) -> bool
    where
        D: Eq,
    {
        if !self.shaped(profile) || self.chunks.len() != chunks.len() {
            return false;
        }

        for ((id, len), chunk) in self.chunks.iter().zip(chunks.iter()) {
            let Ok(chunk_len) = u64::try_from(chunk.len()) else {
                return false;
            };
            if *len != chunk_len || *id != hash.hash(Kind::Chunk, chunk) {
                return false;
            }
        }

        profile.valid_chunking(chunks)
    }
}

/// Canonical manifest byte codec (`Terrane.Content.Codec`).
pub trait ManifestCodec<D> {
    /// Encodes a manifest into canonical bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ContentError`] if the manifest cannot be encoded.
    fn encode(&self, manifest: &Manifest<D>) -> Result<Vec<u8>, ContentError>;

    /// Decodes canonical manifest bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ContentError`] if the bytes are not a valid canonical manifest.
    fn decode(&self, bytes: &[u8]) -> Result<Manifest<D>, ContentError>;
}

/// Production CBOR manifest codec (`Terrane.Format.Manifest`).
///
/// Encodes `[size, [[chunk_id_bytes_32, length], ...]]`.
#[derive(Debug, Default, Clone, Copy)]
pub struct CborManifestCodec;

impl ManifestCodec<Digest> for CborManifestCodec {
    fn encode(&self, manifest: &Manifest<Digest>) -> Result<Vec<u8>, ContentError> {
        let chunks = manifest
            .chunks
            .iter()
            .map(|(id, len)| {
                CborValue::Array(vec![
                    CborValue::Bytes(id.as_bytes().to_vec()),
                    CborValue::Uint(*len),
                ])
            })
            .collect();
        let value = CborValue::Array(vec![
            CborValue::Uint(manifest.size),
            CborValue::Array(chunks),
        ]);
        Ok(cbor_encode(&value)?)
    }

    fn decode(&self, bytes: &[u8]) -> Result<Manifest<Digest>, ContentError> {
        let value = cbor_decode(bytes)?;
        let CborValue::Array(top) = value else {
            return Err(ContentError::InvalidManifestEncoding);
        };
        if top.len() != 2 {
            return Err(ContentError::InvalidManifestEncoding);
        }
        let size = top[0]
            .as_uint()
            .ok_or(ContentError::InvalidManifestEncoding)?;
        let raw_chunks = top[1]
            .as_array()
            .ok_or(ContentError::InvalidManifestEncoding)?;

        let mut chunks = Vec::with_capacity(raw_chunks.len());
        for entry in raw_chunks {
            let pair = entry
                .as_array()
                .ok_or(ContentError::InvalidManifestEncoding)?;
            if pair.len() != 2 {
                return Err(ContentError::InvalidManifestEncoding);
            }
            let id_bytes = pair[0]
                .as_bytes()
                .ok_or(ContentError::InvalidManifestEncoding)?;
            let id =
                Digest::try_from(id_bytes).map_err(|_| ContentError::InvalidManifestEncoding)?;
            let len = pair[1]
                .as_uint()
                .ok_or(ContentError::InvalidManifestEncoding)?;
            chunks.push((id, len));
        }

        Ok(Manifest { size, chunks })
    }
}

/// An object produced by [`store`]: kind, identifier, and identity body bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentObject<D = Digest> {
    /// Object kind (`Kind::Chunk` or `Kind::Manifest`).
    pub kind: Kind,
    /// Object identifier (`hash(kind, body)`).
    pub id: D,
    /// Raw identity body bytes.
    pub body: Vec<u8>,
}

impl<D> ContentObject<D> {
    /// Constructs a [`ContentObject`] by hashing `body` under `kind`.
    #[must_use]
    pub fn of<H: HashFn<Digest = D>>(hash: &H, kind: Kind, body: Vec<u8>) -> Self {
        let id = hash.hash(kind, &body);
        Self { kind, id, body }
    }
}

/// Result of [`store`]: the file's canonical content reference and the objects
/// that must exist in storage for it to be readable.
pub type StoredContent<D = Digest> = (ContentRef<D>, Vec<ContentObject<D>>);

/// Computes the canonical [`ContentRef`] and objects required to store `bytes`
/// (`Terrane.Content.store`).
///
/// # Errors
///
/// Returns [`ContentError`] if the manifest cannot be constructed or encoded.
pub fn store<H, C>(
    profile: &ChunkerProfile,
    hash: &H,
    codec: &C,
    bytes: &[u8],
) -> Result<StoredContent<H::Digest>, ContentError>
where
    H: HashFn,
    C: ManifestCodec<H::Digest>,
{
    if bytes.len() <= profile.min() {
        let object = ContentObject::of(hash, Kind::Chunk, bytes.to_vec());
        let content_ref = ContentRef::Inline(object.id.clone());
        return Ok((content_ref, vec![object]));
    }

    let chunks = profile.chunk(bytes);
    let manifest = Manifest::of(hash, &chunks)?;
    let manifest_bytes = codec.encode(&manifest)?;
    let manifest_obj = ContentObject::of(hash, Kind::Manifest, manifest_bytes);
    let content_ref = ContentRef::Chunked(manifest_obj.id.clone());

    let mut objects = Vec::with_capacity(chunks.len() + 1);
    objects.push(manifest_obj);
    for (chunk, (id, _)) in chunks.into_iter().zip(&manifest.chunks) {
        objects.push(ContentObject {
            kind: Kind::Chunk,
            id: id.clone(),
            body: chunk.to_vec(),
        });
    }

    Ok((content_ref, objects))
}

/// Fetches a body from `fetch` and verifies its digest under `kind`.
fn fetch_verified<H, F>(
    hash: &H,
    fetch: &mut F,
    kind: Kind,
    id: &H::Digest,
) -> Result<Vec<u8>, ContentError>
where
    H: HashFn,
    F: FnMut(&H::Digest) -> Option<Vec<u8>>,
{
    let body = fetch(id).ok_or(ContentError::NotFound)?;
    if hash.hash(kind, &body) != *id {
        return Err(ContentError::DigestMismatch);
    }
    Ok(body)
}

/// Fetches a chunk and verifies both its digest and declared length.
fn fetch_chunk<H, F>(
    hash: &H,
    fetch: &mut F,
    id: &H::Digest,
    expected_len: u64,
) -> Result<Vec<u8>, ContentError>
where
    H: HashFn,
    F: FnMut(&H::Digest) -> Option<Vec<u8>>,
{
    let body = fetch_verified(hash, fetch, Kind::Chunk, id)?;
    let actual_len = u64::try_from(body.len()).map_err(|_| ContentError::SizeOverflow)?;
    if actual_len != expected_len {
        return Err(ContentError::ChunkLengthMismatch {
            expected: expected_len,
            actual: actual_len,
        });
    }
    Ok(body)
}

/// Reads and fully verifies a file referenced by `content_ref` (`Terrane.Content.read`).
///
/// Verifies every fetched object's digest, checks inline size `<= profile.min()`,
/// and for chunked manifests checks manifest shape, chunk lengths, and
/// canonical chunk boundaries.
///
/// # Errors
///
/// Returns [`ContentError`] if any object is missing, fails digest or length
/// verification, decodes invalidly, or violates canonical chunk boundaries.
pub fn read<H, C, F>(
    profile: &ChunkerProfile,
    hash: &H,
    codec: &C,
    mut fetch: F,
    content_ref: &ContentRef<H::Digest>,
) -> Result<Vec<u8>, ContentError>
where
    H: HashFn,
    C: ManifestCodec<H::Digest>,
    F: FnMut(&H::Digest) -> Option<Vec<u8>>,
{
    match content_ref {
        ContentRef::Inline(id) => {
            let body = fetch_verified(hash, &mut fetch, Kind::Chunk, id)?;
            if body.len() > profile.min() {
                return Err(ContentError::InlineTooLarge {
                    len: body.len(),
                    min: profile.min(),
                });
            }
            Ok(body)
        }
        ContentRef::Chunked(id) => {
            let manifest_body = fetch_verified(hash, &mut fetch, Kind::Manifest, id)?;
            let manifest = codec.decode(&manifest_body)?;
            if !manifest.shaped(profile) {
                return Err(ContentError::InvalidManifestShape);
            }

            let mut fetched = Vec::with_capacity(manifest.chunks.len());
            for (chunk_id, chunk_len) in &manifest.chunks {
                fetched.push(fetch_chunk(hash, &mut fetch, chunk_id, *chunk_len)?);
            }

            // `manifest.shaped(profile)` plus every chunk's digest and declared
            // length have already been verified above; avoid re-hashing chunks
            // and verify only canonical FastCDC cut boundaries here.
            let slices: Vec<&[u8]> = fetched.iter().map(Vec::as_slice).collect();
            if !profile.valid_chunking(&slices) {
                return Err(ContentError::NonCanonicalChunking);
            }

            let total_len =
                usize::try_from(manifest.size).map_err(|_| ContentError::SizeOverflow)?;
            let mut out = Vec::with_capacity(total_len);
            for chunk in fetched {
                out.extend_from_slice(&chunk);
            }
            Ok(out)
        }
    }
}

/// Returns the manifest chunk entries overlapping `[offset, offset + length)`, in manifest order
/// (`Terrane.Content.overlapping`).
#[must_use]
pub fn overlapping<D>(entries: &[(D, u64)], offset: u64, length: u64) -> Vec<&(D, u64)> {
    let mut rem_offset = offset;
    let mut rem_length = length;
    let mut result = Vec::new();

    for entry in entries {
        if rem_length == 0 {
            break;
        }
        let chunk_len = entry.1;
        if chunk_len <= rem_offset {
            rem_offset -= chunk_len;
            continue;
        }
        result.push(entry);
        let covered = chunk_len - rem_offset;
        rem_length = rem_length.saturating_sub(covered);
        rem_offset = 0;
    }

    result
}

/// Reads `length` bytes starting at `offset` (clamped at EOF) (`Terrane.Content.readRange`).
///
/// For chunked files, checks manifest shape and fetches only the chunks
/// overlapping the requested byte range, verifying each fetched chunk's digest
/// and length.
///
/// # Errors
///
/// Returns [`ContentError`] if the manifest or any overlapping chunk is
/// missing, fails verification, or violates shape invariants.
pub fn read_range<H, C, F>(
    profile: &ChunkerProfile,
    hash: &H,
    codec: &C,
    mut fetch: F,
    content_ref: &ContentRef<H::Digest>,
    offset: u64,
    length: u64,
) -> Result<Vec<u8>, ContentError>
where
    H: HashFn,
    C: ManifestCodec<H::Digest>,
    F: FnMut(&H::Digest) -> Option<Vec<u8>>,
{
    match content_ref {
        ContentRef::Inline(id) => {
            let body = read(profile, hash, codec, fetch, &ContentRef::Inline(id.clone()))?;
            let start = usize::try_from(offset)
                .unwrap_or(body.len())
                .min(body.len());
            let available = body.len() - start;
            let take = usize::try_from(length).unwrap_or(available).min(available);
            Ok(body[start..start + take].to_vec())
        }
        ContentRef::Chunked(id) => {
            let manifest_body = fetch_verified(hash, &mut fetch, Kind::Manifest, id)?;
            let manifest = codec.decode(&manifest_body)?;
            if !manifest.shaped(profile) {
                return Err(ContentError::InvalidManifestShape);
            }

            let mut rem_offset = offset;
            let mut rem_length = length;
            let mut out = Vec::new();

            for (chunk_id, chunk_len) in &manifest.chunks {
                if rem_length == 0 {
                    break;
                }
                if *chunk_len <= rem_offset {
                    rem_offset -= *chunk_len;
                    continue;
                }

                let chunk = fetch_chunk(hash, &mut fetch, chunk_id, *chunk_len)?;
                let start = usize::try_from(rem_offset)
                    .unwrap_or(chunk.len())
                    .min(chunk.len());
                let available = chunk.len() - start;
                let take = usize::try_from(rem_length)
                    .unwrap_or(available)
                    .min(available);
                out.extend_from_slice(&chunk[start..start + take]);

                rem_length -= take as u64;
                rem_offset = 0;
            }

            Ok(out)
        }
    }
}

/// Streams bytes from `reader`, cuts them incrementally with [`StreamingChunker`],
/// emits each content object (`Kind::Chunk` and, when chunked, `Kind::Manifest`)
/// to `emit` without buffering the full file in RAM, and returns
/// `(content_ref, total_bytes)`.
///
/// Produces the exact same [`ContentRef`] and object set as [`store`] while
/// holding at most one chunk (`<= profile.max()`) in memory at a time.
///
/// # Errors
///
/// Returns [`ContentError::Io`] on stream read or emit failure,
/// [`ContentError::SizeOverflow`] if total length overflows `u64`, or any
/// manifest encoding error from `codec`.
pub fn store_stream<H, C, R, F>(
    profile: &ChunkerProfile,
    hash: &H,
    codec: &C,
    mut reader: R,
    mut emit: F,
) -> Result<(ContentRef<H::Digest>, u64), ContentError>
where
    H: HashFn,
    C: ManifestCodec<H::Digest>,
    R: Read,
    F: FnMut(ContentObject<H::Digest>) -> Result<(), ContentError>,
{
    let mut chunker = StreamingChunker::new(profile);
    let mut entries: Vec<(H::Digest, u64)> = Vec::new();
    let mut total_size = 0u64;
    let mut scratch = vec![0u8; 64 * 1024];

    let mut handle_chunk = |chunk: Vec<u8>| -> Result<(), ContentError> {
        let len = u64::try_from(chunk.len()).map_err(|_| ContentError::SizeOverflow)?;
        total_size = total_size
            .checked_add(len)
            .ok_or(ContentError::SizeOverflow)?;
        let obj = ContentObject::of(hash, Kind::Chunk, chunk);
        entries.push((obj.id.clone(), len));
        emit(obj)
    };

    loop {
        match reader.read(&mut scratch) {
            Ok(0) => break,
            Ok(n) => {
                chunker.try_push(&scratch[..n], &mut handle_chunk)?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(ContentError::Io(err.to_string())),
        }
    }
    chunker.try_finish(&mut handle_chunk)?;

    let min_u64 = u64::try_from(profile.min()).map_err(|_| ContentError::SizeOverflow)?;
    if entries.len() == 1 && total_size <= min_u64 {
        let (id, _) = entries.pop().ok_or(ContentError::InvalidManifestShape)?;
        return Ok((ContentRef::Inline(id), total_size));
    }

    let manifest = Manifest {
        size: total_size,
        chunks: entries,
    };
    let manifest_bytes = codec.encode(&manifest)?;
    let manifest_obj = ContentObject::of(hash, Kind::Manifest, manifest_bytes);
    let manifest_id = manifest_obj.id.clone();
    emit(manifest_obj)?;
    Ok((ContentRef::Chunked(manifest_id), total_size))
}

/// Streams a verified file referenced by `content_ref` into `writer` one chunk
/// at a time, verifying every digest, declared length, and canonical FastCDC
/// chunk boundary without buffering the full file in RAM.
///
/// Returns the exact total number of bytes written.
///
/// # Errors
///
/// Returns [`ContentError`] if any object is missing, corrupt, non-canonical,
/// or if writing to `writer` fails.
pub fn read_stream<H, C, F, W>(
    profile: &ChunkerProfile,
    hash: &H,
    codec: &C,
    mut fetch: F,
    content_ref: &ContentRef<H::Digest>,
    writer: &mut W,
) -> Result<u64, ContentError>
where
    H: HashFn,
    C: ManifestCodec<H::Digest>,
    F: FnMut(&H::Digest) -> Option<Vec<u8>>,
    W: Write,
{
    match content_ref {
        ContentRef::Inline(id) => {
            let body = fetch_verified(hash, &mut fetch, Kind::Chunk, id)?;
            if body.len() > profile.min() {
                return Err(ContentError::InlineTooLarge {
                    len: body.len(),
                    min: profile.min(),
                });
            }
            writer
                .write_all(&body)
                .map_err(|err| ContentError::Io(err.to_string()))?;
            u64::try_from(body.len()).map_err(|_| ContentError::SizeOverflow)
        }
        ContentRef::Chunked(id) => {
            let manifest_body = fetch_verified(hash, &mut fetch, Kind::Manifest, id)?;
            let manifest = codec.decode(&manifest_body)?;
            if !manifest.shaped(profile) {
                return Err(ContentError::InvalidManifestShape);
            }

            let last_idx = manifest.chunks.len().saturating_sub(1);
            for (idx, (chunk_id, chunk_len)) in manifest.chunks.iter().enumerate() {
                let chunk = fetch_chunk(hash, &mut fetch, chunk_id, *chunk_len)?;

                if idx < last_idx {
                    if profile.cut_point(&chunk) != Some(chunk.len()) {
                        return Err(ContentError::NonCanonicalChunking);
                    }
                } else {
                    if last_idx > 0 && chunk.is_empty() {
                        return Err(ContentError::NonCanonicalChunking);
                    }
                    let last_cut = profile.cut_point(&chunk);
                    if last_cut.is_some() && last_cut != Some(chunk.len()) {
                        return Err(ContentError::NonCanonicalChunking);
                    }
                }

                writer
                    .write_all(&chunk)
                    .map_err(|err| ContentError::Io(err.to_string()))?;
            }

            Ok(manifest.size)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::chunker::production_gear_table;

    #[test]
    fn production_cbor_manifest_store_read_and_range() {
        let profile = ChunkerProfile::new(
            4,
            8,
            16,
            0x0000_0000_0003_0000,
            0x0000_0000_0001_0000,
            production_gear_table(),
        );
        let Ok(profile) = profile else {
            panic!("profile must be well-formed");
        };

        let payload: Vec<u8> = (0u8..64).collect();
        let Ok((content_ref, objects)) =
            store(&profile, &ProductionHash, &CborManifestCodec, &payload)
        else {
            panic!("store must succeed");
        };
        assert!(matches!(content_ref, ContentRef::Chunked(_)));

        let map: BTreeMap<Digest, Vec<u8>> = objects.into_iter().map(|o| (o.id, o.body)).collect();
        let fetched = read(
            &profile,
            &ProductionHash,
            &CborManifestCodec,
            |id| map.get(id).cloned(),
            &content_ref,
        );
        assert_eq!(fetched, Ok(payload.clone()));

        let sliced = read_range(
            &profile,
            &ProductionHash,
            &CborManifestCodec,
            |id| map.get(id).cloned(),
            &content_ref,
            10,
            17,
        );
        assert_eq!(sliced, Ok(payload[10..27].to_vec()));
    }

    #[test]
    fn manifest_shaped_rejects_overflow_and_invalid_chunk_sizes() {
        let Ok(profile) = ChunkerProfile::new(4, 8, 16, 1, 1, production_gear_table()) else {
            panic!("profile");
        };

        let overflow = Manifest {
            size: u64::MAX,
            chunks: vec![(Digest::ZERO, u64::MAX), (Digest::ZERO, 1)],
        };
        assert!(!overflow.shaped(&profile));

        let zero_chunk = Manifest {
            size: 10,
            chunks: vec![(Digest::ZERO, 10), (Digest::ZERO, 0)],
        };
        assert!(!zero_chunk.shaped(&profile));

        let tiny_interior = Manifest {
            size: 10,
            chunks: vec![(Digest::ZERO, 4), (Digest::ZERO, 6)],
        };
        assert!(!tiny_interior.shaped(&profile));
    }

    #[test]
    fn content_read_hashes_each_chunk_exactly_once() {
        use std::cell::Cell;

        struct CountingHash {
            chunk_hashes: Cell<usize>,
            manifest_hashes: Cell<usize>,
        }

        impl HashFn for CountingHash {
            type Digest = Digest;

            fn hash(&self, kind: Kind, bytes: &[u8]) -> Digest {
                match kind {
                    Kind::Chunk => self.chunk_hashes.set(self.chunk_hashes.get() + 1),
                    Kind::Manifest => self.manifest_hashes.set(self.manifest_hashes.get() + 1),
                    _ => {}
                }
                object_id(kind, bytes)
            }
        }

        let Ok(profile) = ChunkerProfile::new(
            4,
            8,
            16,
            0x0000_0000_0003_0000,
            0x0000_0000_0001_0000,
            production_gear_table(),
        ) else {
            panic!("profile");
        };
        let payload: Vec<u8> = (0u8..128).collect();
        let store_counter = CountingHash {
            chunk_hashes: Cell::new(0),
            manifest_hashes: Cell::new(0),
        };
        let Ok((content_ref, objects)) =
            store(&profile, &store_counter, &CborManifestCodec, &payload)
        else {
            panic!("store");
        };
        let chunk_count = objects.len() - 1;
        assert!(chunk_count > 1);
        assert_eq!(store_counter.chunk_hashes.get(), chunk_count);
        assert_eq!(store_counter.manifest_hashes.get(), 1);

        let map: BTreeMap<Digest, Vec<u8>> = objects.into_iter().map(|o| (o.id, o.body)).collect();
        let read_counter = CountingHash {
            chunk_hashes: Cell::new(0),
            manifest_hashes: Cell::new(0),
        };
        let fetched = read(
            &profile,
            &read_counter,
            &CborManifestCodec,
            |id| map.get(id).cloned(),
            &content_ref,
        );
        assert_eq!(fetched, Ok(payload));
        assert_eq!(read_counter.manifest_hashes.get(), 1);
        assert_eq!(read_counter.chunk_hashes.get(), chunk_count);
    }

    #[test]
    fn store_stream_and_read_stream_match_in_memory_store_and_read() {
        let Ok(profile) = ChunkerProfile::new(
            8,
            16,
            32,
            0x0000_0000_0003_0000,
            0x0000_0000_0001_0000,
            production_gear_table(),
        ) else {
            panic!("profile");
        };

        for len in [0usize, 1, 7, 8, 9, 16, 32, 33, 250] {
            let payload: Vec<u8> = (0..len).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
            let Ok((expected_ref, expected_objs)) =
                store(&profile, &ProductionHash, &CborManifestCodec, &payload)
            else {
                panic!("in-memory store len={len}");
            };

            let mut streamed_map: BTreeMap<Digest, Vec<u8>> = BTreeMap::new();
            let Ok((stream_ref, total)) = store_stream(
                &profile,
                &ProductionHash,
                &CborManifestCodec,
                std::io::Cursor::new(&payload),
                |obj| {
                    streamed_map.insert(obj.id, obj.body);
                    Ok(())
                },
            ) else {
                panic!("stream store len={len}");
            };

            assert_eq!(total, len as u64);
            assert_eq!(stream_ref, expected_ref);

            let expected_map: BTreeMap<Digest, Vec<u8>> =
                expected_objs.into_iter().map(|o| (o.id, o.body)).collect();
            assert_eq!(streamed_map, expected_map);

            let mut out = Vec::new();
            let Ok(read_bytes) = read_stream(
                &profile,
                &ProductionHash,
                &CborManifestCodec,
                |id| streamed_map.get(id).cloned(),
                &stream_ref,
                &mut out,
            ) else {
                panic!("read_stream len={len}");
            };
            assert_eq!(read_bytes, len as u64);
            assert_eq!(out, payload);
        }
    }
}
