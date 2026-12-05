//! Deterministic 11-field `mkcomposefs --from-file` dump generator and parser
//! (`Terrane.Composefs`).
//!
//! Each node in depth-first ascending-path order emits one line of 11
//! space-separated fields terminated by `\n`:
//!
//! ```text
//! PATH SIZE MODE NLINK UID GID RDEV MTIME PAYLOAD CONTENT DIGEST
//! ```
//!
//! Non-empty regular files redirect to `<aa>/<64-hex>` under the host's
//! `sealed/` directory and carry their 32-byte SHA-256 fs-verity digest as 64
//! lowercase hex digits. Empty regular files carry `-` for both `PAYLOAD` and
//! `DIGEST`.

use terrane_core::base::{ContentRef, Digest};
use terrane_core::ident::hex_encode;
use terrane_core::tree::Node;

use crate::mount::{FileKind, MountAttr, attr_of_node, join_bytes};

/// Exclusive upper bound on file size accepted by Linux signed `loff_t` and
/// `mkcomposefs` (`2^63`).
pub const MAX_FILE_SIZE: u64 = 1u64 << 63;

/// Exclusive upper bound on symlink target length accepted by `mkcomposefs`.
pub const MAX_SYMLINK_LEN: usize = 4096;

/// Required byte length of an fs-verity SHA-256 digest.
pub const VERITY_DIGEST_LEN: usize = 32;

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

fn is_plain(byte: u8) -> bool {
    byte > 0x20 && byte < 0x7F && byte != b'\\'
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Escapes raw bytes for a composefs dump field (`Terrane.Composefs.escape`).
///
/// Printable ASCII bytes other than space (`0x20`) and backslash (`0x5C`) pass
/// through unchanged; all other bytes encode as `\xHH` in lowercase hex.
#[must_use]
pub fn escape(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len());
    for &byte in value {
        if is_plain(byte) {
            out.push(byte);
        } else {
            out.push(b'\\');
            out.push(b'x');
            out.push(HEX_DIGITS[usize::from(byte >> 4)]);
            out.push(HEX_DIGITS[usize::from(byte & 0x0F)]);
        }
    }
    out
}

/// Escapes a required dump field, encoding a lone `-` as `\x2d`
/// (`Terrane.Composefs.field`).
#[must_use]
pub fn field(value: &[u8]) -> Vec<u8> {
    if value == b"-" {
        b"\\x2d".to_vec()
    } else {
        escape(value)
    }
}

/// Escapes an optional dump field (`-` when `None`, `Terrane.Composefs.optional`).
#[must_use]
pub fn optional(value: Option<&[u8]>) -> Vec<u8> {
    match value {
        None => b"-".to_vec(),
        Some(bytes) => field(bytes),
    }
}

/// Unescapes a composefs dump field, accepting `\\`, `\n`, `\r`, `\t`, and
/// `\xHH` (`Terrane.Composefs.unescape`).
#[must_use]
pub fn unescape(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0usize;
    while i < text.len() {
        let byte = text[i];
        if byte != b'\\' {
            out.push(byte);
            i += 1;
            continue;
        }
        i += 1;
        let esc = *text.get(i)?;
        i += 1;
        match esc {
            b'\\' => out.push(b'\\'),
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'x' => {
                let hi = hex_value(*text.get(i)?)?;
                let lo = hex_value(*text.get(i + 1)?)?;
                out.push((hi << 4) | lo);
                i += 2;
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Parses an optional dump field where a lone `-` denotes `None`
/// (`Terrane.Composefs.parseOptional`).
#[must_use]
pub fn parse_optional(text: &[u8]) -> Option<Option<Vec<u8>>> {
    if text == b"-" {
        Some(None)
    } else {
        unescape(text).map(Some)
    }
}

/// Formats a path as `/` for root or `/a/b/c` (`Terrane.Composefs.pathText`).
#[must_use]
pub fn path_text(path: &[Vec<u8>]) -> Vec<u8> {
    if path.is_empty() {
        return b"/".to_vec();
    }
    let mut out = Vec::new();
    for component in path {
        out.push(b'/');
        out.extend_from_slice(component);
    }
    out
}

/// Returns the relative sealed-directory payload path `<aa>/<64-hex>` for a
/// sealed-file identifier (`Terrane.Composefs.payloadPath`).
#[must_use]
pub fn payload_path(id: &Digest) -> Vec<u8> {
    let hex = hex_encode(id.as_bytes());
    let mut out = Vec::with_capacity(2 + 1 + hex.len());
    out.extend_from_slice(&hex.as_bytes()[..2]);
    out.push(b'/');
    out.extend_from_slice(hex.as_bytes());
    out
}

/// One structured dump line before text serialization (`Terrane.Composefs.Line`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// Path from the tree root.
    pub path: Vec<Vec<u8>>,
    /// Node attributes (`MountAttr`).
    pub attr: MountAttr,
    /// Relative sealed-file payload path, symlink target, or `None`.
    pub payload: Option<Vec<u8>>,
    /// Lowercase hex fs-verity digest for non-empty regular files, or `None`.
    pub digest: Option<Vec<u8>>,
}

impl Line {
    /// Builds one dump [`Line`] from a node and its host metadata
    /// (`Terrane.Composefs.line`).
    #[must_use]
    pub fn from_node<S, V>(sealing: &S, verity: &V, path: Vec<Vec<u8>>, node: &Node) -> Self
    where
        S: Fn(&ContentRef) -> Digest,
        V: Fn(&Digest) -> Vec<u8>,
    {
        let attr = attr_of_node(node);
        let (payload, digest) = match node {
            Node::File { size, content, .. } => {
                if *size == 0 {
                    (None, None)
                } else {
                    let sealed = sealing(content);
                    let raw_verity = verity(&sealed);
                    (
                        Some(payload_path(&sealed)),
                        Some(hex_encode(&raw_verity).into_bytes()),
                    )
                }
            }
            Node::Symlink(target) => (Some(target.clone()), None),
            Node::Dir(_) => (None, None),
        };
        Self {
            path,
            attr,
            payload,
            digest,
        }
    }

    /// Returns the 7 numeric fields of this line (`Terrane.Composefs.Line.numbers`).
    #[must_use]
    pub fn numbers(&self) -> Vec<Vec<u8>> {
        let mode_val = self.attr.kind.mode_type_bits() + self.attr.mode;
        vec![
            self.attr.size.to_string().into_bytes(),
            format!("{mode_val:o}").into_bytes(),
            self.attr.nlink.to_string().into_bytes(),
            self.attr.uid.to_string().into_bytes(),
            self.attr.gid.to_string().into_bytes(),
            b"0".to_vec(),
            format!("{}.0", self.attr.time).into_bytes(),
        ]
    }

    /// Returns the 11 space-separated fields of this line
    /// (`Terrane.Composefs.Line.fields`).
    #[must_use]
    pub fn fields(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::with_capacity(11);
        out.push(escape(&path_text(&self.path)));
        out.extend(self.numbers());
        out.push(optional(self.payload.as_deref()));
        out.push(b"-".to_vec());
        out.push(optional(self.digest.as_deref()));
        out
    }

    /// Renders this line without its trailing newline (`Terrane.Composefs.Line.text`).
    #[must_use]
    pub fn text(&self) -> Vec<u8> {
        join_bytes(b' ', &self.fields())
    }
}

/// Result of parsing one composefs dump line (`Terrane.Composefs.Parsed`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLine {
    /// Unescaped path bytes.
    pub path: Vec<u8>,
    /// Seven numeric fields as raw text.
    pub numbers: Vec<Vec<u8>>,
    /// Optional unescaped payload field.
    pub payload: Option<Vec<u8>>,
    /// Optional inline content field (always `None` for Terrane dumps).
    pub content: Option<Vec<u8>>,
    /// Optional digest hex text.
    pub digest: Option<Vec<u8>>,
}

/// Parses one space-delimited 11-field composefs dump line
/// (`Terrane.Composefs.parse`).
#[must_use]
pub fn parse_line(text: &[u8]) -> Option<ParsedLine> {
    let parts: Vec<&[u8]> = text.split(|&b| b == b' ').collect();
    if parts.len() != 11 {
        return None;
    }
    let path = unescape(parts[0])?;
    let payload = parse_optional(parts[8])?;
    let content = parse_optional(parts[9])?;
    let digest = parse_optional(parts[10])?;
    let numbers = parts[1..8].iter().map(|p| p.to_vec()).collect();
    Some(ParsedLine {
        path,
        numbers,
        payload,
        content,
        digest,
    })
}

/// Walks every node of `tree` in depth-first pre-order using an explicit heap
/// stack (`Terrane.Composefs.walk`).
#[must_use]
pub fn walk(tree: &Node) -> Vec<(Vec<Vec<u8>>, &Node)> {
    let mut out = Vec::new();
    let mut stack: Vec<(Vec<Vec<u8>>, &Node)> = vec![(Vec::new(), tree)];

    while let Some((path, node)) = stack.pop() {
        out.push((path.clone(), node));
        if let Node::Dir(entries) = node {
            for (name, child) in entries.iter().rev() {
                let mut child_path = path.clone();
                child_path.push(name.clone());
                stack.push((child_path, child));
            }
        }
    }

    out
}

/// Produces all [`Line`] records for `tree` in ascending path order
/// (`Terrane.Composefs.lines`).
#[must_use]
pub fn lines<S, V>(sealing: S, verity: V, tree: &Node) -> Vec<Line>
where
    S: Fn(&ContentRef) -> Digest,
    V: Fn(&Digest) -> Vec<u8>,
{
    walk(tree)
        .into_iter()
        .map(|(path, node)| Line::from_node(&sealing, &verity, path, node))
        .collect()
}

/// Renders a list of [`Line`]s into a newline-terminated dump buffer
/// (`Terrane.Composefs.render`).
#[must_use]
pub fn render(entries: &[Line]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        out.extend_from_slice(&entry.text());
        out.push(b'\n');
    }
    out
}

/// Renders the complete `mkcomposefs --from-file` dump for `tree`
/// (`Terrane.Composefs.dump`).
#[must_use]
pub fn dump<S, V>(sealing: S, verity: V, tree: &Node) -> Vec<u8>
where
    S: Fn(&ContentRef) -> Digest,
    V: Fn(&Digest) -> Vec<u8>,
{
    render(&lines(sealing, verity, tree))
}

/// Returns whether every non-empty regular file in `tree` is resident as a
/// sealed file with a 32-byte fs-verity digest (`Terrane.Composefs.resident`).
#[must_use]
pub fn resident<P, S, V>(present: P, sealing: S, verity: V, tree: &Node) -> bool
where
    P: Fn(&Digest) -> bool,
    S: Fn(&ContentRef) -> Digest,
    V: Fn(&Digest) -> Vec<u8>,
{
    walk(tree).into_iter().all(|(_, node)| match node {
        Node::File { size, content, .. } => {
            if *size == 0 {
                true
            } else {
                let sealed = sealing(content);
                present(&sealed) && verity(&sealed).len() == VERITY_DIGEST_LEN
            }
        }
        Node::Symlink(_) | Node::Dir(_) => true,
    })
}

/// Returns whether `tree` can be represented by `mkcomposefs`: directory root,
/// every file size `< 2^63`, and every symlink target non-empty, NUL-free, and
/// `< 4096` bytes (`Terrane.Composefs.expressible`).
#[must_use]
pub fn expressible(tree: &Node) -> bool {
    if !matches!(tree, Node::Dir(_)) {
        return false;
    }
    walk(tree).into_iter().all(|(_, node)| match node {
        Node::File { size, .. } => *size < MAX_FILE_SIZE,
        Node::Symlink(target) => {
            !target.is_empty() && !target.contains(&0x00) && target.len() < MAX_SYMLINK_LEN
        }
        Node::Dir(_) => true,
    })
}

/// Produces the composefs dump for `tree` if and only if [`resident`] and
/// [`expressible`] both hold (`Terrane.Composefs.image`).
#[must_use]
pub fn image<P, S, V>(present: P, sealing: S, verity: V, tree: &Node) -> Option<Vec<u8>>
where
    P: Fn(&Digest) -> bool,
    S: Fn(&ContentRef) -> Digest,
    V: Fn(&Digest) -> Vec<u8>,
{
    if resident(present, &sealing, &verity, tree) && expressible(tree) {
        Some(dump(&sealing, &verity, tree))
    } else {
        None
    }
}

/// Helper returning whether a [`Line`] describes a regular file.
#[must_use]
pub const fn is_regular(line: &Line) -> bool {
    matches!(line.attr.kind, FileKind::Regular)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expressible_rejects_large_file_and_resident_requires_32_byte_verity() {
        let big = Node::Dir(vec![(
            b"big".to_vec(),
            Node::File {
                executable: false,
                size: MAX_FILE_SIZE,
                content: ContentRef::Inline(Digest::new([1; 32])),
            },
        )]);
        assert!(!expressible(&big));

        let ok_tree = Node::Dir(vec![(
            b"ok".to_vec(),
            Node::File {
                executable: false,
                size: 10,
                content: ContentRef::Inline(Digest::new([2; 32])),
            },
        )]);
        assert!(expressible(&ok_tree));
        assert!(!resident(
            |_| true,
            |_| Digest::new([3; 32]),
            |_| vec![0u8; 16],
            &ok_tree
        ));
        assert!(resident(
            |_| true,
            |_| Digest::new([3; 32]),
            |_| vec![0u8; 32],
            &ok_tree
        ));
    }
}
