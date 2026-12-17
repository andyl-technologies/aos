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

use terrane_core::base::{ContentRef, valid_name};
use terrane_core::tree::Node;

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
}
