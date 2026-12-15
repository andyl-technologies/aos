//! Shared cache content storage, canonical sorted-directory entry helpers,
//! and hex/line codecs (`Terrane.Cache.Layout`, `Terrane.Cache.Store`).
//!
//! Cache surfaces (Nix, REAPI, OCI, GitHub Actions) read and write blob bytes
//! through [`CacheContents`] and use the hex/line/directory-entry helpers here
//! for wire digests and projected read-only trees.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::chunker::ChunkerProfile;
use terrane_core::content::{CborManifestCodec, ContentError, ManifestCodec};
use terrane_core::ident::{blake3_hash, hex_encode, object_id, sha256_hash};
use terrane_core::tree::Node;
use terrane_format::manifest::{read_file, store_file};

/// Abstract file-content store used by all Terrane cache surfaces
/// (`Terrane.Cache.Contents`).
///
/// The single invariant required by every surface is round-trip consistency:
/// bytes stored via [`Self::write`] read back verbatim through [`Self::read`].
pub trait CacheContents {
    /// Reads the raw bytes referenced by `content`, or returns `None` if absent
    /// or corrupt.
    fn read(&self, content: &ContentRef) -> Option<Vec<u8>>;

    /// Stores `bytes` and returns its canonical [`ContentRef`].
    fn write(&mut self, bytes: &[u8]) -> ContentRef;

    /// Fallible variant of [`Self::write`] that propagates chunking or manifest
    /// encoding failures without silently substituting a corrupt reference.
    ///
    /// # Errors
    ///
    /// Returns [`ContentError`] if storing `bytes` fails.
    fn try_write(&mut self, bytes: &[u8]) -> Result<ContentRef, ContentError> {
        Ok(self.write(bytes))
    }

    /// Returns whether `content` is readable without necessarily decoding its
    /// full payload when an implementation can verify availability cheaply.
    fn exists(&self, content: &ContentRef) -> bool {
        self.read(content).is_some()
    }

    /// Constructs a regular non-executable [`Node::File`] holding `bytes`
    /// (`Terrane.Cache.Contents.file`).
    fn file(&mut self, bytes: &[u8]) -> Node {
        Node::File {
            executable: false,
            size: bytes.len() as u64,
            content: self.write(bytes),
        }
    }

    /// Fallible variant of [`Self::file`] backed by [`Self::try_write`].
    ///
    /// # Errors
    ///
    /// Returns [`ContentError`] if storing `bytes` fails.
    fn try_file(&mut self, bytes: &[u8]) -> Result<Node, ContentError> {
        Ok(Node::File {
            executable: false,
            size: bytes.len() as u64,
            content: self.try_write(bytes)?,
        })
    }
}

/// Deterministic in-memory [`CacheContents`] keyed by Terrane chunk object IDs.
///
/// Ideal for unit tests, conformance replay, and small ephemeral caches.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct InMemoryContents {
    objects: BTreeMap<Digest, Vec<u8>>,
}

impl InMemoryContents {
    /// Creates an empty in-memory content store.
    #[must_use]
    pub fn new() -> Self {
        Self {
            objects: BTreeMap::new(),
        }
    }

    /// Inserts raw bytes directly under `digest` (useful for negative tests).
    pub fn insert_raw(&mut self, digest: Digest, bytes: Vec<u8>) {
        self.objects.insert(digest, bytes);
    }

    /// Returns the number of stored byte blobs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.objects.len()
    }

    /// Returns whether no byte blobs are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }
}

impl CacheContents for InMemoryContents {
    fn read(&self, content: &ContentRef) -> Option<Vec<u8>> {
        let digest = match content {
            ContentRef::Inline(id) | ContentRef::Chunked(id) => id,
        };
        self.objects.get(digest).cloned()
    }

    fn write(&mut self, bytes: &[u8]) -> ContentRef {
        let id = object_id(Kind::Chunk, bytes);
        self.objects.insert(id, bytes.to_vec());
        ContentRef::Inline(id)
    }

    fn exists(&self, content: &ContentRef) -> bool {
        let digest = match content {
            ContentRef::Inline(id) | ContentRef::Chunked(id) => id,
        };
        self.objects.contains_key(digest)
    }
}

/// Production-format [`CacheContents`] backed by Terrane FastCDC chunking and
/// canonical CBOR manifests (`Terrane.Cache.Store.stored`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StoredContents {
    objects: BTreeMap<Digest, Vec<u8>>,
    last_error: Option<ContentError>,
}

impl StoredContents {
    /// Creates an empty chunk-and-manifest content store.
    #[must_use]
    pub fn new() -> Self {
        Self {
            objects: BTreeMap::new(),
            last_error: None,
        }
    }

    /// Returns the number of stored chunk and manifest objects.
    #[must_use]
    pub fn object_count(&self) -> usize {
        self.objects.len()
    }

    /// Returns a read-only view of all stored object bodies keyed by digest.
    #[must_use]
    pub fn objects(&self) -> &BTreeMap<Digest, Vec<u8>> {
        &self.objects
    }

    /// Inserts a pre-verified raw object body under `id` (for loading persisted
    /// objects from disk or object storage).
    pub fn insert_object(&mut self, id: Digest, body: Vec<u8>) {
        self.objects.insert(id, body);
    }

    /// Returns the most recent write error recorded during an infallible
    /// [`CacheContents::write`] call, if any.
    #[must_use]
    pub fn last_error(&self) -> Option<&ContentError> {
        self.last_error.as_ref()
    }

    /// Takes and clears the most recent write error recorded during an
    /// infallible [`CacheContents::write`] call.
    pub fn take_error(&mut self) -> Option<ContentError> {
        self.last_error.take()
    }

    /// Stores `bytes` using production FastCDC chunking and CBOR manifests,
    /// returning the resulting [`ContentRef`].
    ///
    /// # Errors
    ///
    /// Returns [`ContentError`] if manifest construction or CBOR encoding fails.
    pub fn try_write(&mut self, bytes: &[u8]) -> Result<ContentRef, ContentError> {
        match store_file(bytes) {
            Ok((content_ref, objects)) => {
                for object in objects {
                    self.objects.insert(object.id, object.body);
                }
                Ok(content_ref)
            }
            Err(err) => {
                self.last_error = Some(err.clone());
                Err(err)
            }
        }
    }

    /// Reads and verifies `content` using production chunk and manifest checks.
    ///
    /// # Errors
    ///
    /// Returns [`ContentError`] if any referenced object is missing, corrupt,
    /// malformed, or violates canonical chunk boundaries.
    pub fn try_read(&self, content: &ContentRef) -> Result<Vec<u8>, ContentError> {
        read_file(|id| self.objects.get(id).cloned(), content)
    }
}

impl CacheContents for StoredContents {
    fn read(&self, content: &ContentRef) -> Option<Vec<u8>> {
        self.try_read(content).ok()
    }

    fn try_write(&mut self, bytes: &[u8]) -> Result<ContentRef, ContentError> {
        StoredContents::try_write(self, bytes)
    }

    fn write(&mut self, bytes: &[u8]) -> ContentRef {
        match StoredContents::try_write(self, bytes) {
            Ok(content_ref) => content_ref,
            Err(err) => {
                self.last_error = Some(err);
                ContentRef::Chunked(Digest::ZERO)
            }
        }
    }

    fn exists(&self, content: &ContentRef) -> bool {
        let min = ChunkerProfile::production().min();
        match content {
            ContentRef::Inline(id) => self
                .objects
                .get(id)
                .is_some_and(|body| body.len() <= min && object_id(Kind::Chunk, body) == *id),
            ContentRef::Chunked(id) => {
                let Some(manifest_bytes) = self.objects.get(id) else {
                    return false;
                };
                if object_id(Kind::Manifest, manifest_bytes) != *id {
                    return false;
                }
                let Ok(manifest) = CborManifestCodec.decode(manifest_bytes) else {
                    return false;
                };
                manifest
                    .chunks
                    .iter()
                    .all(|(chunk_id, _)| self.objects.contains_key(chunk_id))
            }
        }
    }
}

/// Finds the first entry named `name` in `entries` (`Terrane.Tree.find`).
#[must_use]
pub fn find_entry<'a>(entries: &'a [(Vec<u8>, Node)], name: &[u8]) -> Option<&'a Node> {
    entries
        .iter()
        .find(|(entry_name, _)| entry_name.as_slice() == name)
        .map(|(_, node)| node)
}

/// Inserts or replaces `(name, node)` in `entries`, maintaining strictly
/// ascending unsigned byte order (`Terrane.Tree.insert`).
#[must_use]
pub fn insert_entry(entries: &[(Vec<u8>, Node)], name: &[u8], node: Node) -> Vec<(Vec<u8>, Node)> {
    let mut out = Vec::with_capacity(entries.len() + 1);
    let mut inserted = false;

    for (entry_name, entry_node) in entries {
        if !inserted {
            match name.cmp(entry_name.as_slice()) {
                Ordering::Less => {
                    out.push((name.to_vec(), node.clone()));
                    out.push((entry_name.clone(), entry_node.clone()));
                    inserted = true;
                }
                Ordering::Equal => {
                    out.push((name.to_vec(), node.clone()));
                    inserted = true;
                }
                Ordering::Greater => {
                    out.push((entry_name.clone(), entry_node.clone()));
                }
            }
        } else {
            out.push((entry_name.clone(), entry_node.clone()));
        }
    }

    if !inserted {
        out.push((name.to_vec(), node));
    }

    out
}

/// Removes every entry named `name` from `entries` while preserving order
/// (`Terrane.Tree.erase`).
#[must_use]
pub fn erase_entry(entries: &[(Vec<u8>, Node)], name: &[u8]) -> Vec<(Vec<u8>, Node)> {
    entries
        .iter()
        .filter(|(entry_name, _)| entry_name.as_slice() != name)
        .cloned()
        .collect()
}

/// Returns whether `b` is a lowercase hexadecimal ASCII digit (`0`-`9`, `a`-`f`)
/// (`Terrane.Cache.isHex`).
#[must_use]
pub const fn is_hex(b: u8) -> bool {
    b.is_ascii_digit() || (b'a' <= b && b <= b'f')
}

/// Returns whether `text` is exactly 64 lowercase hexadecimal digits
/// (`Terrane.Cache.validHash`).
#[must_use]
pub fn valid_hash(text: &[u8]) -> bool {
    text.len() == 64 && text.iter().copied().all(is_hex)
}

/// Computes the SHA-256 digest of `bytes` as 64 lowercase ASCII hex bytes
/// (`Terrane.Cache.sha256Hex`).
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> Vec<u8> {
    hex_encode(&sha256_hash(bytes)).into_bytes()
}

/// Computes the unkeyed BLAKE3-256 digest of `bytes` as 64 lowercase ASCII hex
/// bytes (`Terrane.Cache.Reapi.hashHex .blake3`).
#[must_use]
pub fn blake3_hex(bytes: &[u8]) -> Vec<u8> {
    hex_encode(&blake3_hash(bytes)).into_bytes()
}

/// Joins byte strings into `\n`-terminated lines (`Terrane.Cache.unlines`).
#[must_use]
pub fn unlines(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for item in items {
        out.extend_from_slice(item);
        out.push(b'\n');
    }
    out
}

/// Splits `bytes` at line feeds (`0x0A`) (`Terrane.Cache.lines`).
///
/// An empty slice produces an empty vector; a trailing `\n` terminates the last
/// line without producing a trailing empty element; non-empty trailing bytes
/// without a `\n` become the final line.
#[must_use]
pub fn lines(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut current = Vec::new();

    for &b in bytes {
        if b == b'\n' {
            out.push(std::mem::take(&mut current));
        } else {
            current.push(b);
        }
    }

    if !current.is_empty() {
        out.push(current);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_contents_round_trips_inline_and_chunked_files() {
        let mut store = StoredContents::new();
        let small = b"hello world";
        let small_ref = store.write(small);
        assert!(matches!(small_ref, ContentRef::Inline(_)));
        assert_eq!(store.read(&small_ref), Some(small.to_vec()));

        let min = terrane_core::chunker::ChunkerProfile::production().min();
        let large: Vec<u8> = (0..min + 1024).map(|i| (i % 251) as u8).collect();
        let large_ref = store.write(&large);
        assert!(matches!(large_ref, ContentRef::Chunked(_)));
        assert_eq!(store.read(&large_ref), Some(large));
    }

    #[test]
    fn lines_and_unlines_exact_spec_semantics() {
        assert_eq!(lines(b""), Vec::<Vec<u8>>::new());
        assert_eq!(lines(b"\n"), vec![Vec::<u8>::new()]);
        assert_eq!(lines(b"a\nb\n"), vec![b"a".to_vec(), b"b".to_vec()]);
        assert_eq!(lines(b"a\nb"), vec![b"a".to_vec(), b"b".to_vec()]);
        assert_eq!(
            lines(&unlines(&[b"one".to_vec(), b"two".to_vec()])),
            vec![b"one".to_vec(), b"two".to_vec()]
        );
    }
}
