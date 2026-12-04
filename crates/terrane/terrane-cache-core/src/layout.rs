//! Shared cache content storage and canonical tree layout operations
//! (`Terrane.Cache.Layout`, `Terrane.Cache.Store`).
//!
//! Every cache surface (Nix, REAPI, OCI, GitHub Actions) lays files out at
//! fixed canonical paths inside one Terrane tree and reads/writes file bytes
//! through [`CacheContents`].

use std::cmp::Ordering;
use std::collections::BTreeMap;

use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::chunker::ChunkerProfile;
use terrane_core::content::{CborManifestCodec, ContentError, ManifestCodec};
use terrane_core::ident::{blake3_hash, hex_encode, object_id, sha256_hash};
use terrane_core::tree::Node;
use terrane_format::manifest::{read_file, store_file};
use terrane_mount::surface::View;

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
                // Never fall back to inserting an invalid `ContentRef::Inline`
                // that violates `ChunkerProfile::min()`. Record the error so
                // callers can inspect/propagate it via `take_error()` and return
                // an unbacked reference that fails closed on read.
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

/// Creates a confined [`View`] rooted at `subdir` inside `tree` for read-only
/// path traversal without escaping the cache subtree.
#[must_use]
pub fn confined_view(tree: Node, subdir: Vec<Vec<u8>>) -> View {
    View::new(tree, subdir)
}

/// Reads the bytes of a node when it is a readable regular file
/// (`Terrane.Cache.bytesOf`).
#[must_use]
pub fn bytes_of<C: CacheContents + ?Sized>(contents: &C, node: Option<&Node>) -> Option<Vec<u8>> {
    match node {
        Some(Node::File { content, .. }) => contents.read(content),
        _ => None,
    }
}

/// Reads the bytes of the regular file at `path` (`Terrane.Cache.fileAt`).
#[must_use]
pub fn file_at<C, S>(contents: &C, tree: &Node, path: &[S]) -> Option<Vec<u8>>
where
    C: CacheContents + ?Sized,
    S: AsRef<[u8]>,
{
    bytes_of(contents, tree.lookup(path))
}

/// Returns the directory entries at `path`, or an empty slice if `path` does
/// not name a directory (`Terrane.Cache.dirAt`).
#[must_use]
pub fn dir_at<'a, S: AsRef<[u8]>>(tree: &'a Node, path: &[S]) -> &'a [(Vec<u8>, Node)] {
    match tree.lookup(path) {
        Some(Node::Dir(entries)) => entries.as_slice(),
        _ => &[],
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

/// Returns `tree` with top-level directory `top` replaced by `entries`
/// (`Terrane.Cache.setDir`).
///
/// A non-directory root is treated as an empty directory.
#[must_use]
pub fn set_dir(tree: &Node, top: &[u8], entries: Vec<(Vec<u8>, Node)>) -> Node {
    let root = dir_at::<&[u8]>(tree, &[]);
    Node::Dir(insert_entry(root, top, Node::Dir(entries)))
}

/// Returns `tree` with `top/name` set to `node` (`Terrane.Cache.setEntry`).
#[must_use]
pub fn set_entry(tree: &Node, top: &[u8], name: &[u8], node: Node) -> Node {
    let inner = dir_at(tree, &[top]);
    set_dir(tree, top, insert_entry(inner, name, node))
}

/// Returns `tree` with `top/name` removed (`Terrane.Cache.dropEntry`).
#[must_use]
pub fn drop_entry(tree: &Node, top: &[u8], name: &[u8]) -> Node {
    let inner = dir_at(tree, &[top]);
    set_dir(tree, top, erase_entry(inner, name))
}

fn child_or_empty(tree: &Node, name: &[u8]) -> Node {
    find_entry(dir_at::<&[u8]>(tree, &[]), name)
        .cloned()
        .unwrap_or_else(Node::empty_dir)
}

/// Writes `node` at `path`, creating intermediate directories as needed and
/// replacing any non-directory along the way (`Terrane.Cache.place`).
#[must_use]
pub fn place<S: AsRef<[u8]>>(path: &[S], node: Node, tree: &Node) -> Node {
    let Some((first, rest)) = path.split_first() else {
        return node;
    };
    let name = first.as_ref();
    let updated_child = place(rest, node, &child_or_empty(tree, name));
    Node::Dir(insert_entry(
        dir_at::<&[u8]>(tree, &[]),
        name,
        updated_child,
    ))
}

/// Removes the entry at `path`, keeping intermediate directories in place and
/// leaving `tree` unchanged if `path` does not exist (`Terrane.Cache.unplace`).
#[must_use]
pub fn unplace<S: AsRef<[u8]>>(path: &[S], tree: &Node) -> Node {
    let Some((first, rest)) = path.split_first() else {
        return tree.clone();
    };
    let name = first.as_ref();
    let root = dir_at::<&[u8]>(tree, &[]);
    if rest.is_empty() {
        return Node::Dir(erase_entry(root, name));
    }
    match find_entry(root, name) {
        Some(child) => {
            let updated_child = unplace(rest, child);
            Node::Dir(insert_entry(root, name, updated_child))
        }
        None => tree.clone(),
    }
}

/// Enumerates every readable file within `depth` path components below `node`,
/// in canonical tree order (`Terrane.Cache.files`).
#[must_use]
pub fn files<C: CacheContents + ?Sized>(
    contents: &C,
    depth: usize,
    node: &Node,
) -> Vec<(Vec<Vec<u8>>, Vec<u8>)> {
    if depth == 0 {
        return Vec::new();
    }

    let mut out = Vec::new();
    for (name, child) in dir_at::<&[u8]>(node, &[]) {
        match bytes_of(contents, Some(child)) {
            Some(bytes) => out.push((vec![name.clone()], bytes)),
            None => {
                for (mut sub_path, bytes) in files(contents, depth - 1, child) {
                    let mut full_path = Vec::with_capacity(sub_path.len() + 1);
                    full_path.push(name.clone());
                    full_path.append(&mut sub_path);
                    out.push((full_path, bytes));
                }
            }
        }
    }
    out
}

/// Metadata for a regular file discovered by [`files_metadata`] without
/// fetching or decoding its blob contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMetadata {
    /// Path components relative to the traversal root.
    pub path: Vec<Vec<u8>>,
    /// Whether the file's executable bit is set.
    pub executable: bool,
    /// Recorded file size in bytes.
    pub size: u64,
    /// Inline or chunked content reference.
    pub content: ContentRef,
}

/// Enumerates every [`Node::File`] within `depth` path components below `node`
/// in canonical tree order **without reading any blob contents**.
#[must_use]
pub fn files_metadata(depth: usize, node: &Node) -> Vec<FileMetadata> {
    if depth == 0 {
        return Vec::new();
    }

    let mut out = Vec::new();
    for (name, child) in dir_at::<&[u8]>(node, &[]) {
        match child {
            Node::File {
                executable,
                size,
                content,
            } => out.push(FileMetadata {
                path: vec![name.clone()],
                executable: *executable,
                size: *size,
                content: *content,
            }),
            Node::Dir(_) => {
                for mut meta in files_metadata(depth - 1, child) {
                    let mut full_path = Vec::with_capacity(meta.path.len() + 1);
                    full_path.push(name.clone());
                    full_path.append(&mut meta.path);
                    meta.path = full_path;
                    out.push(meta);
                }
            }
            Node::Symlink(_) => {}
        }
    }
    out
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

        // Anything strictly larger than `ChunkerProfile::production().min()` forces a chunked manifest.
        let min = terrane_core::chunker::ChunkerProfile::production().min();
        let large: Vec<u8> = (0..min + 1024).map(|i| (i % 251) as u8).collect();
        let large_ref = store.write(&large);
        assert!(matches!(large_ref, ContentRef::Chunked(_)));
        assert_eq!(store.read(&large_ref), Some(large));
    }

    #[test]
    fn files_metadata_enumerates_without_reading_blobs() {
        let missing_ref = ContentRef::Inline(Digest::new([0xAB; 32]));
        let file_node = Node::File {
            executable: false,
            size: 123,
            content: missing_ref,
        };
        let tree = place(&[b"v1".as_slice(), b"k1."], file_node, &Node::empty_dir());

        let meta = files_metadata(4, &tree);
        assert_eq!(meta.len(), 1);
        assert_eq!(meta[0].path, vec![b"v1".to_vec(), b"k1.".to_vec()]);
        assert_eq!(meta[0].size, 123);
        assert_eq!(meta[0].content, missing_ref);

        // `files` with an empty store cannot read `missing_ref`, whereas `files_metadata` succeeds.
        let empty = InMemoryContents::new();
        assert!(files(&empty, 4, &tree).is_empty());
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
