//! Canonical Nix archive (`nix-archive-1`) parser and serializer (`Terrane.Nar`).
//!
//! # Wire format
//!
//! Every item is built from the 8-byte-aligned NAR string primitive: an 8-byte
//! little-endian byte length, followed by the raw bytes, followed by 0 to 7
//! zero bytes padding to the next multiple of 8:
//!
//! ```text
//! archive = str "nix-archive-1" node
//! node    = str "(" body str ")"
//! body    = str "type" str "regular" [ str "executable" str "" ] str "contents" str BYTES
//!         | str "type" str "symlink" str "target" str BYTES
//!         | str "type" str "directory" entry*
//! entry   = str "entry" str "(" str "name" str NAME str "node" node str ")"
//! ```
//!
//! Directory entries must satisfy [`terrane_core::base::valid_name`] and appear
//! in strictly ascending unsigned byte order. [`parse`] accepts *only* the exact
//! canonical encoding produced by [`encode`]: non-zero padding bytes, invalid
//! or out-of-order names, unexpected tokens, and trailing bytes are all refused.

use std::io::{self, Read, Write};

use sha2::{Digest as _, Sha256};
use terrane_core::base::{ContentRef, Digest, valid_name};
use terrane_core::tree::Node;
use thiserror::Error;

/// Leading magic token of every NAR archive (`nix-archive-1`).
pub const TOK_MAGIC: &[u8] = b"nix-archive-1";

/// Opening delimiter token (`(`).
pub const TOK_OPEN: &[u8] = b"(";

/// Closing delimiter token (`)`).
pub const TOK_CLOSE: &[u8] = b")";

/// Node type field tag (`type`).
pub const TOK_TYPE: &[u8] = b"type";

/// Regular file type value (`regular`).
pub const TOK_REGULAR: &[u8] = b"regular";

/// Symbolic link type value (`symlink`).
pub const TOK_SYMLINK: &[u8] = b"symlink";

/// Directory type value (`directory`).
pub const TOK_DIRECTORY: &[u8] = b"directory";

/// Executable regular file attribute tag (`executable`).
pub const TOK_EXECUTABLE: &[u8] = b"executable";

/// Regular file body tag (`contents`).
pub const TOK_CONTENTS: &[u8] = b"contents";

/// Symbolic link target tag (`target`).
pub const TOK_TARGET: &[u8] = b"target";

/// Directory entry tag (`entry`).
pub const TOK_ENTRY: &[u8] = b"entry";

/// Directory entry name tag (`name`).
pub const TOK_NAME: &[u8] = b"name";

/// Directory entry node tag (`node`).
pub const TOK_NODE: &[u8] = b"node";

/// Maximum directory nesting depth accepted by [`parse`] to bound parser
/// worklist growth on adversarial archives.
pub const MAX_NAR_DEPTH: usize = 512;

/// Returns the number of zero padding bytes needed after a string of `len`
/// bytes to reach the next 8-byte boundary (`Terrane.Nar.pad`).
#[must_use]
pub const fn pad(len: usize) -> usize {
    (8 - (len % 8)) % 8
}

/// Appends one NAR string (8-byte little-endian length, payload, zero padding)
/// to `out` (`Terrane.Nar.str`).
pub fn write_str(out: &mut Vec<u8>, text: &[u8]) {
    let len = text.len() as u64;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(text);
    let padding = pad(text.len());
    out.resize(out.len() + padding, 0u8);
}

/// Encodes one NAR string into a fresh byte vector (`Terrane.Nar.str`).
#[must_use]
pub fn encode_str(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + text.len() + pad(text.len()));
    write_str(&mut out, text);
    out
}

/// Reads one NAR string from the front of `bytes`, returning `(payload, rest)`
/// (`Terrane.Nar.takeStr`).
///
/// Refuses truncated headers, lengths exceeding remaining bytes (or `usize`),
/// and any non-zero padding byte.
#[must_use]
pub fn take_str(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    if bytes.len() < 8 {
        return None;
    }
    let header: [u8; 8] = bytes[..8].try_into().ok()?;
    let length_u64 = u64::from_le_bytes(header);
    let length = usize::try_from(length_u64).ok()?;
    let padding = pad(length);
    let padded = length.checked_add(padding)?;
    let body = &bytes[8..];
    if padded > body.len() {
        return None;
    }
    if body[length..padded].iter().any(|&b| b != 0) {
        return None;
    }
    Some((&body[..length], &body[padded..]))
}

/// Reads one NAR string that must equal `token`, returning the remaining bytes
/// (`Terrane.Nar.expect`).
#[must_use]
pub fn expect<'a>(token: &[u8], bytes: &'a [u8]) -> Option<&'a [u8]> {
    let (text, rest) = take_str(bytes)?;
    if text == token { Some(rest) } else { None }
}

/// A filesystem tree with literal file bytes, as represented in a NAR archive
/// (`Terrane.Nar.Lit`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lit {
    /// A regular file with its executable bit and literal byte contents.
    File {
        /// Whether the executable bit is set.
        executable: bool,
        /// Literal file bytes.
        contents: Vec<u8>,
    },
    /// A symbolic link holding uninterpreted target bytes.
    Symlink(Vec<u8>),
    /// A directory holding `(name, child)` pairs.
    Dir(Vec<(Vec<u8>, Lit)>),
}

impl Drop for Lit {
    fn drop(&mut self) {
        let Self::Dir(entries) = self else {
            return;
        };
        if entries.is_empty() {
            return;
        }
        let mut stack = vec![std::mem::take(entries)];
        while let Some(dir_entries) = stack.pop() {
            for (_, mut child) in dir_entries {
                if let Self::Dir(child_entries) = &mut child
                    && !child_entries.is_empty()
                {
                    stack.push(std::mem::take(child_entries));
                }
            }
        }
    }
}

impl Lit {
    /// Returns whether every directory in this tree has valid entry names in
    /// strictly ascending unsigned byte order (`Terrane.Nar.canonical`).
    #[must_use]
    pub fn is_canonical(&self) -> bool {
        let mut stack = vec![self];

        while let Some(node) = stack.pop() {
            if let Self::Dir(entries) = node {
                let mut previous: Option<&[u8]> = None;
                for (name, child) in entries {
                    if !valid_name(name) {
                        return false;
                    }
                    if let Some(prev) = previous
                        && prev >= name.as_slice()
                    {
                        return false;
                    }
                    previous = Some(name.as_slice());
                    stack.push(child);
                }
            }
        }

        true
    }
}

/// Encodes a literal node (without the leading `nix-archive-1` magic string)
/// into `out` (`Terrane.Nar.encodeNode`) using an explicit heap stack so deeply
/// nested trees cannot overflow the call stack.
fn encode_node(out: &mut Vec<u8>, tree: &Lit) {
    enum Task<'a> {
        Node(&'a Lit),
        Entry { name: &'a [u8], child: &'a Lit },
        Close,
    }

    let mut stack = vec![Task::Node(tree)];

    while let Some(task) = stack.pop() {
        match task {
            Task::Node(node) => {
                write_str(out, TOK_OPEN);
                write_str(out, TOK_TYPE);
                match node {
                    Lit::File {
                        executable,
                        contents,
                    } => {
                        write_str(out, TOK_REGULAR);
                        if *executable {
                            write_str(out, TOK_EXECUTABLE);
                            write_str(out, b"");
                        }
                        write_str(out, TOK_CONTENTS);
                        write_str(out, contents);
                        write_str(out, TOK_CLOSE);
                    }
                    Lit::Symlink(target) => {
                        write_str(out, TOK_SYMLINK);
                        write_str(out, TOK_TARGET);
                        write_str(out, target);
                        write_str(out, TOK_CLOSE);
                    }
                    Lit::Dir(entries) => {
                        write_str(out, TOK_DIRECTORY);
                        stack.push(Task::Close);
                        for (name, child) in entries.iter().rev() {
                            stack.push(Task::Entry { name, child });
                        }
                    }
                }
            }
            Task::Entry { name, child } => {
                write_str(out, TOK_ENTRY);
                write_str(out, TOK_OPEN);
                write_str(out, TOK_NAME);
                write_str(out, name);
                write_str(out, TOK_NODE);
                stack.push(Task::Close);
                stack.push(Task::Node(child));
            }
            Task::Close => {
                write_str(out, TOK_CLOSE);
            }
        }
    }
}

/// Encodes a literal tree as a complete NAR archive (`Terrane.Nar.encode`).
#[must_use]
pub fn encode(tree: &Lit) -> Vec<u8> {
    let mut out = Vec::new();
    write_str(&mut out, TOK_MAGIC);
    encode_node(&mut out, tree);
    out
}

/// One directory entry list of `(name, child_node)` pairs.
pub type LitEntries = Vec<(Vec<u8>, Lit)>;

/// Parses one NAR node from the front of `bytes` (`Terrane.Nar.parseNode`,
/// `Terrane.Nar.parseEntries`) using an explicit heap stack so deeply nested
/// NAR archives cannot overflow the call stack.
fn parse_node(mut bytes: &[u8]) -> Option<(Lit, &[u8])> {
    enum State {
        ExpectNode,
        NextEntry,
    }

    struct DirFrame {
        entries: LitEntries,
        previous: Option<Vec<u8>>,
        current_name: Option<Vec<u8>>,
    }

    let mut frames: Vec<DirFrame> = Vec::new();
    let mut state = State::ExpectNode;

    loop {
        match state {
            State::ExpectNode => {
                bytes = expect(TOK_OPEN, bytes)?;
                bytes = expect(TOK_TYPE, bytes)?;
                let (kind, rest) = take_str(bytes)?;
                bytes = rest;

                let completed = if kind == TOK_REGULAR {
                    let (tag, rest) = take_str(bytes)?;
                    if tag == TOK_EXECUTABLE {
                        let rest = expect(b"", rest)?;
                        let rest = expect(TOK_CONTENTS, rest)?;
                        let (contents, rest) = take_str(rest)?;
                        bytes = expect(TOK_CLOSE, rest)?;
                        Some(Lit::File {
                            executable: true,
                            contents: contents.to_vec(),
                        })
                    } else if tag == TOK_CONTENTS {
                        let (contents, rest) = take_str(rest)?;
                        bytes = expect(TOK_CLOSE, rest)?;
                        Some(Lit::File {
                            executable: false,
                            contents: contents.to_vec(),
                        })
                    } else {
                        return None;
                    }
                } else if kind == TOK_SYMLINK {
                    let rest = expect(TOK_TARGET, bytes)?;
                    let (target, rest) = take_str(rest)?;
                    bytes = expect(TOK_CLOSE, rest)?;
                    Some(Lit::Symlink(target.to_vec()))
                } else if kind == TOK_DIRECTORY {
                    if frames.len() >= MAX_NAR_DEPTH {
                        return None;
                    }
                    frames.push(DirFrame {
                        entries: Vec::new(),
                        previous: None,
                        current_name: None,
                    });
                    state = State::NextEntry;
                    None
                } else {
                    return None;
                };

                if let Some(node) = completed {
                    if let Some(frame) = frames.last_mut() {
                        bytes = expect(TOK_CLOSE, bytes)?;
                        let name = frame.current_name.take()?;
                        frame.previous = Some(name.clone());
                        frame.entries.push((name, node));
                        state = State::NextEntry;
                    } else {
                        return Some((node, bytes));
                    }
                }
            }
            State::NextEntry => {
                let (tag, rest) = take_str(bytes)?;
                bytes = rest;

                if tag == TOK_CLOSE {
                    let frame = frames.pop()?;
                    let node = Lit::Dir(frame.entries);
                    if let Some(parent) = frames.last_mut() {
                        bytes = expect(TOK_CLOSE, bytes)?;
                        let name = parent.current_name.take()?;
                        parent.previous = Some(name.clone());
                        parent.entries.push((name, node));
                        state = State::NextEntry;
                    } else {
                        return Some((node, bytes));
                    }
                } else if tag == TOK_ENTRY {
                    let rest = expect(TOK_OPEN, bytes)?;
                    let rest = expect(TOK_NAME, rest)?;
                    let (name, rest) = take_str(rest)?;

                    if !valid_name(name) {
                        return None;
                    }
                    let frame = frames.last_mut()?;
                    if let Some(prev) = &frame.previous
                        && prev.as_slice() >= name
                    {
                        return None;
                    }

                    bytes = expect(TOK_NODE, rest)?;
                    frame.current_name = Some(name.to_vec());
                    state = State::ExpectNode;
                } else {
                    return None;
                }
            }
        }
    }
}

/// Parses a complete canonical NAR archive (`Terrane.Nar.parse`).
///
/// Accepts *only* canonical encodings: refuses wrong magic strings, malformed
/// or non-zero-padded strings, invalid or unsorted directory entry names,
/// unexpected tokens, and trailing bytes.
#[must_use]
pub fn parse(bytes: &[u8]) -> Option<Lit> {
    let body = expect(TOK_MAGIC, bytes)?;
    let (tree, rest) = parse_node(body)?;
    if rest.is_empty() { Some(tree) } else { None }
}

/// Alias for [`parse`]: deserializes a canonical NAR archive into a [`Lit`] tree.
#[must_use]
pub fn deserialize(bytes: &[u8]) -> Option<Lit> {
    parse(bytes)
}

/// Returns whether `node` is canonical and expressible as a NAR archive
/// (`Terrane.Nar.expressible`).
#[must_use]
pub fn expressible<D>(node: &Node<D>) -> bool {
    node.is_canonical()
}

/// Loads all file bytes of `node` via `read`, returning a literal [`Lit`] tree
/// (`Terrane.Nar.literal`) using an explicit heap stack.
///
/// Returns `None` if `read` fails to supply any file or returns bytes whose
/// length disagrees with the file node's recorded `size`.
pub fn literal<D, F>(read: &mut F, node: &Node<D>) -> Option<Lit>
where
    F: FnMut(&ContentRef<D>) -> Option<Vec<u8>>,
{
    struct Frame<'a, D> {
        entries: &'a [(Vec<u8>, Node<D>)],
        built: LitEntries,
    }

    let mut frames: Vec<Frame<'_, D>> = Vec::new();
    let mut current: Option<&Node<D>> = Some(node);

    loop {
        let completed = if let Some(cur) = current.take() {
            match cur {
                Node::File {
                    executable,
                    size,
                    content,
                } => {
                    let bytes = read(content)?;
                    let actual_size = u64::try_from(bytes.len()).ok()?;
                    if actual_size != *size {
                        return None;
                    }
                    Some(Lit::File {
                        executable: *executable,
                        contents: bytes,
                    })
                }
                Node::Symlink(target) => Some(Lit::Symlink(target.clone())),
                Node::Dir(entries) => {
                    frames.push(Frame {
                        entries,
                        built: Vec::with_capacity(entries.len()),
                    });
                    None
                }
            }
        } else {
            let frame = frames.last()?;
            if frame.built.len() < frame.entries.len() {
                current = Some(&frame.entries[frame.built.len()].1);
                None
            } else {
                let finished = frames.pop()?;
                Some(Lit::Dir(finished.built))
            }
        };

        if let Some(lit) = completed {
            if let Some(parent) = frames.last_mut() {
                let idx = parent.built.len();
                let name = parent.entries[idx].0.clone();
                parent.built.push((name, lit));
            } else {
                return Some(lit);
            }
        }
    }
}

/// Converts a literal [`Lit`] tree into a [`Node`] by storing every file's
/// bytes through `put` (`Terrane.Nar.store`) using an explicit heap stack.
pub fn store<D, F>(put: &mut F, lit: &Lit) -> Node<D>
where
    F: FnMut(&[u8]) -> ContentRef<D>,
{
    struct Frame<'a, D> {
        entries: &'a [(Vec<u8>, Lit)],
        built: Vec<(Vec<u8>, Node<D>)>,
    }

    let mut frames: Vec<Frame<'_, D>> = Vec::new();
    let mut current: Option<&Lit> = Some(lit);

    loop {
        let completed = if let Some(cur) = current.take() {
            match cur {
                Lit::File {
                    executable,
                    contents,
                } => Some(Node::File {
                    executable: *executable,
                    size: contents.len() as u64,
                    content: put(contents),
                }),
                Lit::Symlink(target) => Some(Node::Symlink(target.clone())),
                Lit::Dir(entries) => {
                    frames.push(Frame {
                        entries,
                        built: Vec::with_capacity(entries.len()),
                    });
                    None
                }
            }
        } else if let Some(frame) = frames.last() {
            if frame.built.len() < frame.entries.len() {
                current = Some(&frame.entries[frame.built.len()].1);
                None
            } else if let Some(finished) = frames.pop() {
                Some(Node::Dir(finished.built))
            } else {
                return Node::empty_dir();
            }
        } else {
            return Node::empty_dir();
        };

        if let Some(node) = completed {
            if let Some(parent) = frames.last_mut() {
                let idx = parent.built.len();
                let name = parent.entries[idx].0.clone();
                parent.built.push((name, node));
            } else {
                return node;
            }
        }
    }
}

/// Serializes a canonical [`Node`] into NAR archive bytes by reading file
/// contents through `read` (`Terrane.Nar.serialize`).
///
/// Returns `None` if `node` is not canonical, if `read` cannot supply a file's
/// bytes, or if a supplied file's length differs from the node's recorded size.
pub fn serialize<D, F>(mut read: F, node: &Node<D>) -> Option<Vec<u8>>
where
    F: FnMut(&ContentRef<D>) -> Option<Vec<u8>>,
{
    if !expressible(node) {
        return None;
    }
    let lit = literal(&mut read, node)?;
    Some(encode(&lit))
}

/// Fixed scratch buffer size (64 KiB) used by [`validate_nar_stream`] when
/// skipping regular file contents and symlink targets without buffering them.
const NAR_STREAM_BUF_SIZE: usize = 64 * 1024;

/// Maximum byte length of a NAR structural token or directory entry name read
/// into memory during streaming validation (4 KiB).
const MAX_NAR_TOKEN_LEN: u64 = 4096;

/// Error returned by [`validate_nar_stream`] or [`serialize_nar_stream`].
#[derive(Debug, Error)]
pub enum NarStreamError {
    /// Underlying reader or writer I/O error.
    #[error("NAR stream I/O error: {0}")]
    Io(#[from] io::Error),

    /// Stream ended unexpectedly before completing the NAR archive.
    #[error("unexpected EOF while reading NAR stream")]
    UnexpectedEof,

    /// Leading token was not `nix-archive-1`.
    #[error("invalid NAR magic header")]
    InvalidMagic,

    /// Encountered an unexpected structural token in the NAR grammar.
    #[error("unexpected NAR structural token")]
    UnexpectedToken,

    /// One or more 8-byte alignment padding bytes were non-zero.
    #[error("non-zero padding byte in NAR string")]
    NonZeroPadding,

    /// A directory entry name violated [`valid_name`].
    #[error("invalid directory entry name in NAR")]
    InvalidName,

    /// Directory entries were duplicate or not in strictly ascending byte order.
    #[error("directory entries in NAR are not strictly sorted")]
    UnsortedEntries,

    /// Directory nesting exceeded [`MAX_NAR_DEPTH`].
    #[error("NAR directory nesting exceeds MAX_NAR_DEPTH ({MAX_NAR_DEPTH})")]
    DepthLimitExceeded,

    /// Extra bytes appeared after the closing `)` of the root node.
    #[error("trailing bytes after end of NAR archive")]
    TrailingBytes,

    /// Total archive byte length overflowed `u64`.
    #[error("NAR byte length overflowed u64")]
    SizeOverflow,

    /// Input [`Node`] was not canonical and cannot be serialized as a NAR.
    #[error("tree node is not canonical")]
    NotCanonical,

    /// Streamed file callback wrote a different byte count than declared.
    #[error("streamed file size mismatch: expected {expected} bytes, wrote {actual}")]
    SizeMismatch {
        /// Declared file byte length in [`Node::File`].
        expected: u64,
        /// Actual byte count written by the file streamer.
        actual: u64,
    },

    /// File content provider failed to supply bytes for a referenced file.
    #[error("content stream failed: {0}")]
    Content(String),
}

/// Cryptographic digests and exact byte length computed in a single streaming
/// pass by [`validate_nar_stream`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarDigestSummary {
    /// Exact total byte length of the validated NAR stream.
    pub size: u64,
    /// SHA-256 digest of the complete NAR byte stream (as used by `.narinfo` `NarHash`).
    pub sha256: [u8; 32],
    /// BLAKE3 digest of the complete NAR byte stream.
    pub blake3: Digest,
}

const fn pad_u64(len: u64) -> usize {
    ((8 - (len % 8)) % 8) as usize
}

struct HashingNarReader<R> {
    inner: R,
    sha256: Sha256,
    blake3: blake3::Hasher,
    total_bytes: u64,
}

impl<R: Read> HashingNarReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            sha256: Sha256::new(),
            blake3: blake3::Hasher::new(),
            total_bytes: 0,
        }
    }

    fn read_exact_bytes(&mut self, buf: &mut [u8]) -> Result<(), NarStreamError> {
        let mut filled = 0usize;
        while filled < buf.len() {
            match self.inner.read(&mut buf[filled..]) {
                Ok(0) => return Err(NarStreamError::UnexpectedEof),
                Ok(n) => {
                    self.sha256.update(&buf[filled..filled + n]);
                    self.blake3.update(&buf[filled..filled + n]);
                    self.total_bytes = self
                        .total_bytes
                        .checked_add(n as u64)
                        .ok_or(NarStreamError::SizeOverflow)?;
                    filled += n;
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(NarStreamError::Io(err)),
            }
        }
        Ok(())
    }

    fn read_u64_le(&mut self) -> Result<u64, NarStreamError> {
        let mut hdr = [0u8; 8];
        self.read_exact_bytes(&mut hdr)?;
        Ok(u64::from_le_bytes(hdr))
    }

    fn read_padding(&mut self, len: u64) -> Result<(), NarStreamError> {
        let padding = pad_u64(len);
        if padding == 0 {
            return Ok(());
        }
        let mut pad_buf = [0u8; 7];
        self.read_exact_bytes(&mut pad_buf[..padding])?;
        if pad_buf[..padding].iter().any(|&b| b != 0) {
            return Err(NarStreamError::NonZeroPadding);
        }
        Ok(())
    }

    fn read_small_str(&mut self) -> Result<Vec<u8>, NarStreamError> {
        let len = self.read_u64_le()?;
        if len > MAX_NAR_TOKEN_LEN {
            return Err(NarStreamError::UnexpectedToken);
        }
        let len_usize = usize::try_from(len).map_err(|_| NarStreamError::UnexpectedToken)?;
        let mut out = vec![0u8; len_usize];
        self.read_exact_bytes(&mut out)?;
        self.read_padding(len)?;
        Ok(out)
    }

    fn expect_str(&mut self, expected: &[u8]) -> Result<(), NarStreamError> {
        let len = self.read_u64_le()?;
        if len != expected.len() as u64 {
            return Err(NarStreamError::UnexpectedToken);
        }
        let mut buf = [0u8; 32];
        let slice = if expected.len() <= buf.len() {
            &mut buf[..expected.len()]
        } else {
            return Err(NarStreamError::UnexpectedToken);
        };
        self.read_exact_bytes(slice)?;
        if slice != expected {
            return Err(NarStreamError::UnexpectedToken);
        }
        self.read_padding(len)?;
        Ok(())
    }

    fn skip_str(&mut self, scratch: &mut [u8]) -> Result<(), NarStreamError> {
        let len = self.read_u64_le()?;
        let mut rem = len;
        while rem > 0 {
            let chunk = usize::try_from(rem.min(scratch.len() as u64)).unwrap_or(scratch.len());
            self.read_exact_bytes(&mut scratch[..chunk])?;
            rem -= chunk as u64;
        }
        self.read_padding(len)?;
        Ok(())
    }

    fn verify_eof(&mut self) -> Result<(), NarStreamError> {
        let mut probe = [0u8; 1];
        loop {
            match self.inner.read(&mut probe) {
                Ok(0) => return Ok(()),
                Ok(_) => return Err(NarStreamError::TrailingBytes),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(NarStreamError::Io(err)),
            }
        }
    }

    fn finish(self) -> NarDigestSummary {
        let sha256: [u8; 32] = self.sha256.finalize().into();
        let blake3 = Digest::new(*self.blake3.finalize().as_bytes());
        NarDigestSummary {
            size: self.total_bytes,
            sha256,
            blake3,
        }
    }
}

/// Validates a canonical `nix-archive-1` stream in a single pass with
/// `O(depth)` memory (bounded by [`MAX_NAR_DEPTH`]) while simultaneously
/// computing its exact byte length, SHA-256 digest, and BLAKE3 digest.
///
/// Unlike [`parse`], this function never materializes file contents or a full
/// [`Lit`] tree in RAM, making it safe for multi-GiB Nix store paths.
///
/// # Errors
///
/// Returns [`NarStreamError`] if the stream violates canonical NAR framing,
/// has non-zero padding bytes, unsorted or invalid entry names, exceeds
/// [`MAX_NAR_DEPTH`], has trailing bytes, or encounters an I/O failure.
pub fn validate_nar_stream<R: Read>(reader: R) -> Result<NarDigestSummary, NarStreamError> {
    enum State {
        ExpectNode,
        NextEntry,
    }

    struct DirFrame {
        previous: Option<Vec<u8>>,
        current_name: Option<Vec<u8>>,
    }

    let mut r = HashingNarReader::new(reader);
    let mut scratch = vec![0u8; NAR_STREAM_BUF_SIZE];

    r.expect_str(TOK_MAGIC).map_err(|err| match err {
        NarStreamError::UnexpectedToken => NarStreamError::InvalidMagic,
        other => other,
    })?;

    let mut frames: Vec<DirFrame> = Vec::new();
    let mut state = State::ExpectNode;

    loop {
        match state {
            State::ExpectNode => {
                r.expect_str(TOK_OPEN)?;
                r.expect_str(TOK_TYPE)?;
                let kind = r.read_small_str()?;

                let node_finished = if kind == TOK_REGULAR {
                    let tag = r.read_small_str()?;
                    if tag == TOK_EXECUTABLE {
                        r.expect_str(b"")?;
                        r.expect_str(TOK_CONTENTS)?;
                        r.skip_str(&mut scratch)?;
                        r.expect_str(TOK_CLOSE)?;
                    } else if tag == TOK_CONTENTS {
                        r.skip_str(&mut scratch)?;
                        r.expect_str(TOK_CLOSE)?;
                    } else {
                        return Err(NarStreamError::UnexpectedToken);
                    }
                    true
                } else if kind == TOK_SYMLINK {
                    r.expect_str(TOK_TARGET)?;
                    r.skip_str(&mut scratch)?;
                    r.expect_str(TOK_CLOSE)?;
                    true
                } else if kind == TOK_DIRECTORY {
                    if frames.len() >= MAX_NAR_DEPTH {
                        return Err(NarStreamError::DepthLimitExceeded);
                    }
                    frames.push(DirFrame {
                        previous: None,
                        current_name: None,
                    });
                    state = State::NextEntry;
                    false
                } else {
                    return Err(NarStreamError::UnexpectedToken);
                };

                if node_finished {
                    if let Some(frame) = frames.last_mut() {
                        r.expect_str(TOK_CLOSE)?;
                        let name = frame
                            .current_name
                            .take()
                            .ok_or(NarStreamError::UnexpectedToken)?;
                        frame.previous = Some(name);
                        state = State::NextEntry;
                    } else {
                        break;
                    }
                }
            }
            State::NextEntry => {
                let tag = r.read_small_str()?;
                if tag == TOK_CLOSE {
                    let _ = frames.pop().ok_or(NarStreamError::UnexpectedToken)?;
                    if let Some(parent) = frames.last_mut() {
                        r.expect_str(TOK_CLOSE)?;
                        let name = parent
                            .current_name
                            .take()
                            .ok_or(NarStreamError::UnexpectedToken)?;
                        parent.previous = Some(name);
                        state = State::NextEntry;
                    } else {
                        break;
                    }
                } else if tag == TOK_ENTRY {
                    r.expect_str(TOK_OPEN)?;
                    r.expect_str(TOK_NAME)?;
                    let name = r.read_small_str()?;
                    if !valid_name(&name) {
                        return Err(NarStreamError::InvalidName);
                    }
                    let frame = frames.last_mut().ok_or(NarStreamError::UnexpectedToken)?;
                    if let Some(prev) = &frame.previous
                        && prev.as_slice() >= name.as_slice()
                    {
                        return Err(NarStreamError::UnsortedEntries);
                    }
                    r.expect_str(TOK_NODE)?;
                    frame.current_name = Some(name);
                    state = State::ExpectNode;
                } else {
                    return Err(NarStreamError::UnexpectedToken);
                }
            }
        }
    }

    r.verify_eof()?;
    Ok(r.finish())
}

struct CountingWriter<'a, W: ?Sized> {
    inner: &'a mut W,
    written: u64,
}

impl<W: Write + ?Sized> Write for CountingWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.written = self
            .written
            .checked_add(n as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "NAR length overflow"))?;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn write_str_stream<W: Write>(
    writer: &mut CountingWriter<'_, W>,
    text: &[u8],
) -> Result<(), NarStreamError> {
    let len = text.len() as u64;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(text)?;
    let padding = pad(text.len());
    if padding > 0 {
        let zeros = [0u8; 7];
        writer.write_all(&zeros[..padding])?;
    }
    Ok(())
}

/// Streams a canonical [`Node`] directly into `writer` as a `nix-archive-1`
/// archive with `O(depth)` memory, avoiding materialization of an intermediate
/// [`Lit`] tree.
///
/// For each regular file, `stream_file` receives the file's [`ContentRef`] and
/// a writable sink and must write exactly `size` bytes into the sink. Returns
/// the total number of NAR bytes written.
///
/// # Errors
///
/// Returns [`NarStreamError::NotCanonical`] if `node` is not canonical,
/// [`NarStreamError::SizeMismatch`] if `stream_file` writes a byte count
/// different from the node's declared `size`, or any I/O or callback error.
pub fn serialize_nar_stream<D, W, F>(
    node: &Node<D>,
    writer: &mut W,
    mut stream_file: F,
) -> Result<u64, NarStreamError>
where
    W: Write,
    F: FnMut(&ContentRef<D>, &mut dyn Write) -> Result<(), NarStreamError>,
{
    if !expressible(node) {
        return Err(NarStreamError::NotCanonical);
    }

    enum Task<'a, D> {
        Node(&'a Node<D>),
        Entry { name: &'a [u8], child: &'a Node<D> },
        Close,
    }

    let mut out = CountingWriter {
        inner: writer,
        written: 0,
    };
    write_str_stream(&mut out, TOK_MAGIC)?;

    let mut stack = vec![Task::Node(node)];
    while let Some(task) = stack.pop() {
        match task {
            Task::Node(cur) => {
                write_str_stream(&mut out, TOK_OPEN)?;
                write_str_stream(&mut out, TOK_TYPE)?;
                match cur {
                    Node::File {
                        executable,
                        size,
                        content,
                    } => {
                        write_str_stream(&mut out, TOK_REGULAR)?;
                        if *executable {
                            write_str_stream(&mut out, TOK_EXECUTABLE)?;
                            write_str_stream(&mut out, b"")?;
                        }
                        write_str_stream(&mut out, TOK_CONTENTS)?;
                        out.write_all(&size.to_le_bytes())?;

                        let before = out.written;
                        stream_file(content, &mut out)?;
                        let actual = out.written.saturating_sub(before);
                        if actual != *size {
                            return Err(NarStreamError::SizeMismatch {
                                expected: *size,
                                actual,
                            });
                        }

                        let padding = pad_u64(*size);
                        if padding > 0 {
                            let zeros = [0u8; 7];
                            out.write_all(&zeros[..padding])?;
                        }
                        write_str_stream(&mut out, TOK_CLOSE)?;
                    }
                    Node::Symlink(target) => {
                        write_str_stream(&mut out, TOK_SYMLINK)?;
                        write_str_stream(&mut out, TOK_TARGET)?;
                        write_str_stream(&mut out, target)?;
                        write_str_stream(&mut out, TOK_CLOSE)?;
                    }
                    Node::Dir(entries) => {
                        write_str_stream(&mut out, TOK_DIRECTORY)?;
                        stack.push(Task::Close);
                        for (name, child) in entries.iter().rev() {
                            stack.push(Task::Entry { name, child });
                        }
                    }
                }
            }
            Task::Entry { name, child } => {
                write_str_stream(&mut out, TOK_ENTRY)?;
                write_str_stream(&mut out, TOK_OPEN)?;
                write_str_stream(&mut out, TOK_NAME)?;
                write_str_stream(&mut out, name)?;
                write_str_stream(&mut out, TOK_NODE)?;
                stack.push(Task::Close);
                stack.push(Task::Node(child));
            }
            Task::Close => {
                write_str_stream(&mut out, TOK_CLOSE)?;
            }
        }
    }

    Ok(out.written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_strict_rejections() {
        let tree = Lit::Dir(vec![
            (
                b"a".to_vec(),
                Lit::File {
                    executable: true,
                    contents: b"#!/bin/sh\n".to_vec(),
                },
            ),
            (b"b".to_vec(), Lit::Symlink(b"a".to_vec())),
        ]);
        assert!(tree.is_canonical());

        let encoded = encode(&tree);
        assert_eq!(parse(&encoded), Some(tree.clone()));

        // Trailing byte rejected.
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(parse(&trailing), None);

        // Non-zero padding byte in magic header rejected (`nix-archive-1` is 13 bytes -> 3 pad bytes).
        let mut bad_pad = encoded;
        bad_pad[8 + 13] = 1;
        assert_eq!(parse(&bad_pad), None);

        // Unsorted directory entries rejected.
        let unsorted = Lit::Dir(vec![
            (b"z".to_vec(), Lit::Symlink(b"x".to_vec())),
            (b"a".to_vec(), Lit::Symlink(b"x".to_vec())),
        ]);
        assert!(!unsorted.is_canonical());
        assert_eq!(parse(&encode(&unsorted)), None);
    }

    #[test]
    fn deeply_nested_500_level_nar_round_trips_iteratively() {
        let depth = 500usize;
        let mut tree = Lit::File {
            executable: false,
            contents: b"deep leaf".to_vec(),
        };
        for level in 0..depth {
            let name = format!("d{level:04}").into_bytes();
            tree = Lit::Dir(vec![(name, tree)]);
        }

        assert!(tree.is_canonical());
        let encoded = encode(&tree);
        let parsed = parse(&encoded);
        assert_eq!(parsed.as_ref(), Some(&tree));

        let mut blobs = std::collections::BTreeMap::new();
        let stored: Node<usize> = store(
            &mut |bytes| {
                let id = blobs.len();
                blobs.insert(id, bytes.to_vec());
                ContentRef::Inline(id)
            },
            &tree,
        );
        let restored = literal(
            &mut |content| match content {
                ContentRef::Inline(id) | ContentRef::Chunked(id) => blobs.get(id).cloned(),
            },
            &stored,
        );
        assert_eq!(restored, Some(tree));
    }

    #[test]
    fn parse_enforces_max_nar_depth_and_iterative_drop_handles_very_deep_trees() {
        let mut at_limit = Lit::File {
            executable: false,
            contents: b"ok".to_vec(),
        };
        for _ in 0..MAX_NAR_DEPTH {
            at_limit = Lit::Dir(vec![(b"d".to_vec(), at_limit)]);
        }
        let encoded_at_limit = encode(&at_limit);
        assert_eq!(parse(&encoded_at_limit), Some(at_limit));

        let mut over_limit = Lit::File {
            executable: false,
            contents: b"too-deep".to_vec(),
        };
        for _ in 0..=MAX_NAR_DEPTH {
            over_limit = Lit::Dir(vec![(b"d".to_vec(), over_limit)]);
        }
        let encoded_over_limit = encode(&over_limit);
        assert_eq!(parse(&encoded_over_limit), None);

        // Dropping a 20,000-level tree must not overflow the call stack.
        let mut very_deep = Lit::Symlink(b"leaf".to_vec());
        for _ in 0..20_000 {
            very_deep = Lit::Dir(vec![(b"x".to_vec(), very_deep)]);
        }
        drop(very_deep);
    }

    #[test]
    fn streaming_nar_validator_and_serializer_match_in_memory_and_reject_corrupt() {
        let tree = Lit::Dir(vec![
            (
                b"bin".to_vec(),
                Lit::Dir(vec![(
                    b"run".to_vec(),
                    Lit::File {
                        executable: true,
                        contents: b"#!/bin/sh\necho hello\n".to_vec(),
                    },
                )]),
            ),
            (
                b"data.bin".to_vec(),
                Lit::File {
                    executable: false,
                    contents: vec![0x5Au8; 150_000],
                },
            ),
            (b"link".to_vec(), Lit::Symlink(b"bin/run".to_vec())),
        ]);

        let expected_nar = encode(&tree);
        let expected_sha256: [u8; 32] = Sha256::digest(&expected_nar).into();
        let expected_blake3 = Digest::new(*blake3::hash(&expected_nar).as_bytes());

        let Ok(summary) = validate_nar_stream(io::Cursor::new(&expected_nar)) else {
            panic!("validate_nar_stream");
        };
        assert_eq!(summary.size, expected_nar.len() as u64);
        assert_eq!(summary.sha256, expected_sha256);
        assert_eq!(summary.blake3, expected_blake3);

        // Stream-serialize from Node and confirm bit-for-bit equality with `encode(&tree)`.
        let mut blobs = std::collections::BTreeMap::new();
        let node: Node<usize> = store(
            &mut |bytes| {
                let id = blobs.len();
                blobs.insert(id, bytes.to_vec());
                ContentRef::Inline(id)
            },
            &tree,
        );
        let mut streamed_nar = Vec::new();
        let Ok(written) = serialize_nar_stream(&node, &mut streamed_nar, |cref, sink| {
            let id = match cref {
                ContentRef::Inline(i) | ContentRef::Chunked(i) => i,
            };
            let bytes = blobs
                .get(id)
                .ok_or_else(|| NarStreamError::Content("missing blob".to_owned()))?;
            sink.write_all(bytes)?;
            Ok(())
        }) else {
            panic!("serialize_nar_stream");
        };
        assert_eq!(written, expected_nar.len() as u64);
        assert_eq!(streamed_nar, expected_nar);

        // Trailing byte rejected.
        let mut with_trailing = expected_nar.clone();
        with_trailing.push(0);
        assert!(matches!(
            validate_nar_stream(io::Cursor::new(&with_trailing)),
            Err(NarStreamError::TrailingBytes)
        ));

        // Non-zero padding rejected (`nix-archive-1` is 13 bytes -> padding at 8+13).
        let mut bad_pad = expected_nar.clone();
        bad_pad[8 + 13] = 0x01;
        assert!(matches!(
            validate_nar_stream(io::Cursor::new(&bad_pad)),
            Err(NarStreamError::NonZeroPadding)
        ));

        // Unsorted entries rejected.
        let unsorted = Lit::Dir(vec![
            (b"z".to_vec(), Lit::Symlink(b"a".to_vec())),
            (b"a".to_vec(), Lit::Symlink(b"b".to_vec())),
        ]);
        assert!(matches!(
            validate_nar_stream(io::Cursor::new(encode(&unsorted))),
            Err(NarStreamError::UnsortedEntries)
        ));

        // Size mismatch in `serialize_nar_stream` fails closed.
        let mut bad_out = Vec::new();
        let size_err = serialize_nar_stream(&node, &mut bad_out, |_cref, sink| {
            sink.write_all(b"short")?;
            Ok(())
        });
        assert!(matches!(size_err, Err(NarStreamError::SizeMismatch { .. })));
    }
}
