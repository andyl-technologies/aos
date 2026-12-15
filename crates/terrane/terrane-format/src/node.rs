//! Canonical CBOR Prolly directory node layout (`Terrane.Format.Node`).
//!
//! # Wire format
//!
//! ```text
//! node     = [0, [[name, entry], ...]]                  a leaf: level 0
//!          | [L, [[lastName, childId, count], ...]]     an inner node at level L >= 1
//! entry    = [0, executable, size, content]             a file; executable is 0 or 1
//!          | [1, target]                                a symbolic link
//!          | [2, rootId]                                a directory, by its root node
//! content  = [0, chunkId]                               a file of one chunk
//!          | [1, manifestId]                            a file with a manifest
//! ```
//!
//! Every node carries at most [`MAX_NODE_ITEMS`] (`1024`) items, every inner
//! node has `level >= 1`, and inner child `count` sums are checked against
//! `u64` overflow.

use terrane_cbor::{CborError, CborValue, Decoder, Encoder};
use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::ident::object_id;
use terrane_core::prolly::PRODUCTION_LIMIT;

use crate::error::FormatError;

/// Maximum number of items permitted in a single stored directory node (`1024`).
pub const MAX_NODE_ITEMS: usize = PRODUCTION_LIMIT;

/// Maximum byte length of a stored symbolic-link target (`4095`, matching POSIX `PATH_MAX - 1`).
pub const MAX_SYMLINK_TARGET: usize = 4095;

/// Maximum allowed Prolly inner-node level (`16`).
pub const MAX_PROLLY_LEVEL: u64 = 16;

/// Maximum decompressed byte length of a stored directory node (`16 MiB`).
pub const MAX_DECOMPRESSED_NODE_BYTES: usize = 16 * 1024 * 1024;

/// A directory entry stored inside a level-0 leaf node (`Terrane.Format.Node.Entry`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredEntry {
    /// A regular file entry.
    File {
        /// Whether the executable bit is set (`0` or `1` on the wire).
        executable: bool,
        /// File size in bytes.
        size: u64,
        /// Inline chunk or chunked manifest content reference.
        content: ContentRef,
    },
    /// A symbolic link holding raw uninterpreted target bytes.
    Symlink(Vec<u8>),
    /// A subdirectory referenced by the root node identifier of its Prolly tree.
    Dir(Digest),
}

/// One child summary stored inside an inner directory node (`Terrane.Format.Node.Child`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildSummary {
    /// The last entry name held beneath this child node.
    pub last_name: Vec<u8>,
    /// The child node's domain-separated BLAKE3 identifier.
    pub id: Digest,
    /// Number of directory entries beneath this child node.
    pub count: u64,
}

/// One stored directory node (`Terrane.Format.Node.Stored`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredNode {
    /// A level-0 leaf holding `(entry_name, entry)` pairs.
    Leaf(Vec<(Vec<u8>, StoredEntry)>),
    /// An inner node at `level >= 1` holding summaries of its level-`level - 1` children.
    Inner {
        /// Node level (must be at least `1`).
        level: u64,
        /// Ordered child node summaries.
        children: Vec<ChildSummary>,
    },
}

impl StoredNode {
    /// Returns the node's level (`0` for leaves, `level` for inner nodes).
    #[must_use]
    pub const fn level(&self) -> u64 {
        match self {
            Self::Leaf(_) => 0,
            Self::Inner { level, .. } => *level,
        }
    }

    /// Returns the number of direct items (leaf entries or inner children) in this node.
    #[must_use]
    pub fn item_count(&self) -> usize {
        match self {
            Self::Leaf(items) => items.len(),
            Self::Inner { children, .. } => children.len(),
        }
    }

    /// Returns the item names in order: entry names for a leaf, child `last_name`s for an inner node.
    #[must_use]
    pub fn names(&self) -> Vec<&[u8]> {
        match self {
            Self::Leaf(items) => items.iter().map(|(name, _)| name.as_slice()).collect(),
            Self::Inner { children, .. } => {
                children.iter().map(|c| c.last_name.as_slice()).collect()
            }
        }
    }

    /// Returns the last item name in this node, or an empty slice if the node has no items.
    #[must_use]
    pub fn last_name(&self) -> &[u8] {
        match self {
            Self::Leaf(items) => items.last().map_or(&[], |(name, _)| name.as_slice()),
            Self::Inner { children, .. } => children.last().map_or(&[], |c| c.last_name.as_slice()),
        }
    }

    /// Computes the total number of directory entries covered by this node,
    /// returning `None` if summing inner child counts overflows `u64`.
    #[must_use]
    pub fn checked_count(&self) -> Option<u64> {
        match self {
            Self::Leaf(items) => u64::try_from(items.len()).ok(),
            Self::Inner { children, .. } => children
                .iter()
                .try_fold(0u64, |acc, child| acc.checked_add(child.count)),
        }
    }
}

fn validate_node_invariants(node: &StoredNode) -> Result<(), FormatError> {
    let count = node.item_count();
    if count > MAX_NODE_ITEMS {
        return Err(FormatError::NodeTooLarge {
            count,
            max: MAX_NODE_ITEMS,
        });
    }

    match node {
        StoredNode::Leaf(items) => {
            let mut prev: Option<&[u8]> = None;
            for (name, entry) in items {
                if let Some(p) = prev
                    && p >= name.as_slice()
                {
                    return Err(FormatError::InvalidLayout { kind: "node" });
                }
                prev = Some(name.as_slice());

                if let StoredEntry::Symlink(target) = entry
                    && target.len() > MAX_SYMLINK_TARGET
                {
                    return Err(FormatError::InvalidLayout { kind: "node" });
                }
            }
        }
        StoredNode::Inner { level, children } => {
            if *level == 0 || *level > MAX_PROLLY_LEVEL {
                return Err(FormatError::InvalidNodeLevel);
            }
            if children.is_empty() {
                return Err(FormatError::InvalidLayout { kind: "node" });
            }
            let mut prev: Option<&[u8]> = None;
            for child in children {
                if child.count == 0 {
                    return Err(FormatError::InvalidLayout { kind: "node" });
                }
                if let Some(p) = prev
                    && p >= child.last_name.as_slice()
                {
                    return Err(FormatError::InvalidLayout { kind: "node" });
                }
                prev = Some(child.last_name.as_slice());
            }
            if node.checked_count().is_none() {
                return Err(FormatError::Overflow {
                    context: "inner node child count sum",
                });
            }
        }
    }

    Ok(())
}

/// Encodes a [`ContentRef`] as canonical 2-element CBOR (`Format.Node.contentValue`):
/// `[0, bytes(id)]` for inline chunks and `[1, bytes(id)]` for chunked manifests.
#[must_use]
pub fn content_to_cbor(content: &ContentRef) -> CborValue {
    match content {
        ContentRef::Inline(id) => CborValue::Array(vec![
            CborValue::Uint(0),
            CborValue::Bytes(id.as_bytes().to_vec()),
        ]),
        ContentRef::Chunked(id) => CborValue::Array(vec![
            CborValue::Uint(1),
            CborValue::Bytes(id.as_bytes().to_vec()),
        ]),
    }
}

/// Decodes a [`ContentRef`] from canonical 2-element CBOR (`Format.Node.readContent`).
///
/// # Errors
///
/// Returns [`FormatError::InvalidLayout`] if `value` is not `[0|1, bytes(32)]`.
pub fn content_from_cbor(value: &CborValue) -> Result<ContentRef, FormatError> {
    let items = value
        .as_array()
        .ok_or(FormatError::InvalidLayout { kind: "node" })?;
    if items.len() != 2 {
        return Err(FormatError::InvalidLayout { kind: "node" });
    }
    let tag = items[0]
        .as_uint()
        .ok_or(FormatError::InvalidLayout { kind: "node" })?;
    let id_bytes = items[1]
        .as_bytes()
        .ok_or(FormatError::InvalidLayout { kind: "node" })?;
    let id = Digest::try_from(id_bytes).map_err(|_| FormatError::InvalidLayout { kind: "node" })?;

    match tag {
        0 => Ok(ContentRef::Inline(id)),
        1 => Ok(ContentRef::Chunked(id)),
        _ => Err(FormatError::InvalidLayout { kind: "node" }),
    }
}

fn entry_to_cbor(entry: &StoredEntry) -> CborValue {
    match entry {
        StoredEntry::File {
            executable,
            size,
            content,
        } => CborValue::Array(vec![
            CborValue::Uint(0),
            CborValue::Uint(u64::from(*executable)),
            CborValue::Uint(*size),
            content_to_cbor(content),
        ]),
        StoredEntry::Symlink(target) => {
            CborValue::Array(vec![CborValue::Uint(1), CborValue::Bytes(target.clone())])
        }
        StoredEntry::Dir(root) => CborValue::Array(vec![
            CborValue::Uint(2),
            CborValue::Bytes(root.as_bytes().to_vec()),
        ]),
    }
}

fn entry_from_cbor(value: &CborValue) -> Result<StoredEntry, FormatError> {
    let items = value
        .as_array()
        .ok_or(FormatError::InvalidLayout { kind: "node" })?;
    let tag = items
        .first()
        .and_then(CborValue::as_uint)
        .ok_or(FormatError::InvalidLayout { kind: "node" })?;

    match tag {
        0 => {
            if items.len() != 4 {
                return Err(FormatError::InvalidLayout { kind: "node" });
            }
            let executable = match items[1].as_uint() {
                Some(0) => false,
                Some(1) => true,
                _ => return Err(FormatError::InvalidLayout { kind: "node" }),
            };
            let size = items[2]
                .as_uint()
                .ok_or(FormatError::InvalidLayout { kind: "node" })?;
            let content = content_from_cbor(&items[3])?;
            Ok(StoredEntry::File {
                executable,
                size,
                content,
            })
        }
        1 => {
            if items.len() != 2 {
                return Err(FormatError::InvalidLayout { kind: "node" });
            }
            let target = items[1]
                .as_bytes()
                .ok_or(FormatError::InvalidLayout { kind: "node" })?;
            if target.len() > MAX_SYMLINK_TARGET {
                return Err(FormatError::InvalidLayout { kind: "node" });
            }
            Ok(StoredEntry::Symlink(target.to_vec()))
        }
        2 => {
            if items.len() != 2 {
                return Err(FormatError::InvalidLayout { kind: "node" });
            }
            let root_bytes = items[1]
                .as_bytes()
                .ok_or(FormatError::InvalidLayout { kind: "node" })?;
            let root = Digest::try_from(root_bytes)
                .map_err(|_| FormatError::InvalidLayout { kind: "node" })?;
            Ok(StoredEntry::Dir(root))
        }
        _ => Err(FormatError::InvalidLayout { kind: "node" }),
    }
}

/// Converts a [`StoredNode`] into its canonical [`CborValue`] representation.
///
/// # Errors
///
/// Returns [`FormatError::InvalidNodeLevel`] if an inner node has `level == 0`,
/// [`FormatError::NodeTooLarge`] if item count exceeds [`MAX_NODE_ITEMS`], or
/// [`FormatError::Overflow`] if child counts overflow `u64`.
pub fn node_to_cbor(node: &StoredNode) -> Result<CborValue, FormatError> {
    validate_node_invariants(node)?;

    let value = match node {
        StoredNode::Leaf(items) => {
            let encoded_items = items
                .iter()
                .map(|(name, entry)| {
                    CborValue::Array(vec![CborValue::Bytes(name.clone()), entry_to_cbor(entry)])
                })
                .collect();
            CborValue::Array(vec![CborValue::Uint(0), CborValue::Array(encoded_items)])
        }
        StoredNode::Inner { level, children } => {
            let encoded_children = children
                .iter()
                .map(|c| {
                    CborValue::Array(vec![
                        CborValue::Bytes(c.last_name.clone()),
                        CborValue::Bytes(c.id.as_bytes().to_vec()),
                        CborValue::Uint(c.count),
                    ])
                })
                .collect();
            CborValue::Array(vec![
                CborValue::Uint(*level),
                CborValue::Array(encoded_children),
            ])
        }
    };

    Ok(value)
}

/// Decodes a [`StoredNode`] from a canonical [`CborValue`].
///
/// # Errors
///
/// Returns [`FormatError`] if the CBOR shape does not match a valid leaf or
/// inner node, exceeds [`MAX_NODE_ITEMS`], or overflows child counts.
pub fn node_from_cbor(value: &CborValue) -> Result<StoredNode, FormatError> {
    let top = value
        .as_array()
        .ok_or(FormatError::InvalidLayout { kind: "node" })?;
    if top.len() != 2 {
        return Err(FormatError::InvalidLayout { kind: "node" });
    }

    let level = top[0]
        .as_uint()
        .ok_or(FormatError::InvalidLayout { kind: "node" })?;
    let raw_items = top[1]
        .as_array()
        .ok_or(FormatError::InvalidLayout { kind: "node" })?;

    if raw_items.len() > MAX_NODE_ITEMS {
        return Err(FormatError::NodeTooLarge {
            count: raw_items.len(),
            max: MAX_NODE_ITEMS,
        });
    }

    let node = if level == 0 {
        let mut items = Vec::with_capacity(raw_items.len());
        for raw_item in raw_items {
            let pair = raw_item
                .as_array()
                .ok_or(FormatError::InvalidLayout { kind: "node" })?;
            if pair.len() != 2 {
                return Err(FormatError::InvalidLayout { kind: "node" });
            }
            let name = pair[0]
                .as_bytes()
                .ok_or(FormatError::InvalidLayout { kind: "node" })?;
            let entry = entry_from_cbor(&pair[1])?;
            items.push((name.to_vec(), entry));
        }
        StoredNode::Leaf(items)
    } else {
        let mut children = Vec::with_capacity(raw_items.len());
        for raw_child in raw_items {
            let triple = raw_child
                .as_array()
                .ok_or(FormatError::InvalidLayout { kind: "node" })?;
            if triple.len() != 3 {
                return Err(FormatError::InvalidLayout { kind: "node" });
            }
            let last_name = triple[0]
                .as_bytes()
                .ok_or(FormatError::InvalidLayout { kind: "node" })?;
            let id_bytes = triple[1]
                .as_bytes()
                .ok_or(FormatError::InvalidLayout { kind: "node" })?;
            let id = Digest::try_from(id_bytes)
                .map_err(|_| FormatError::InvalidLayout { kind: "node" })?;
            let count = triple[2]
                .as_uint()
                .ok_or(FormatError::InvalidLayout { kind: "node" })?;
            children.push(ChildSummary {
                last_name: last_name.to_vec(),
                id,
                count,
            });
        }
        StoredNode::Inner { level, children }
    };

    validate_node_invariants(&node)?;
    Ok(node)
}

fn write_content_cbor(enc: &mut Encoder, content: &ContentRef) {
    enc.write_array_header(2);
    match content {
        ContentRef::Inline(id) => {
            enc.write_uint(0);
            enc.write_bytes(id.as_bytes());
        }
        ContentRef::Chunked(id) => {
            enc.write_uint(1);
            enc.write_bytes(id.as_bytes());
        }
    }
}

fn write_entry_cbor(enc: &mut Encoder, entry: &StoredEntry) {
    match entry {
        StoredEntry::File {
            executable,
            size,
            content,
        } => {
            enc.write_array_header(4);
            enc.write_uint(0);
            enc.write_uint(u64::from(*executable));
            enc.write_uint(*size);
            write_content_cbor(enc, content);
        }
        StoredEntry::Symlink(target) => {
            enc.write_array_header(2);
            enc.write_uint(1);
            enc.write_bytes(target);
        }
        StoredEntry::Dir(root) => {
            enc.write_array_header(2);
            enc.write_uint(2);
            enc.write_bytes(root.as_bytes());
        }
    }
}

fn map_node_cbor_err(err: CborError) -> FormatError {
    match err {
        CborError::UnexpectedMajorType { .. } => FormatError::InvalidLayout { kind: "node" },
        other => FormatError::Cbor(other),
    }
}

fn read_content_cbor(dec: &mut Decoder<'_>) -> Result<ContentRef, FormatError> {
    let len = dec.read_array_len().map_err(map_node_cbor_err)?;
    if len != 2 {
        return Err(FormatError::InvalidLayout { kind: "node" });
    }
    let tag = dec.read_uint().map_err(map_node_cbor_err)?;
    let id_bytes = dec.read_bytes_borrowed().map_err(map_node_cbor_err)?;
    let id = Digest::try_from(id_bytes).map_err(|_| FormatError::InvalidLayout { kind: "node" })?;
    match tag {
        0 => Ok(ContentRef::Inline(id)),
        1 => Ok(ContentRef::Chunked(id)),
        _ => Err(FormatError::InvalidLayout { kind: "node" }),
    }
}

fn read_entry_cbor(dec: &mut Decoder<'_>) -> Result<StoredEntry, FormatError> {
    let len = dec.read_array_len().map_err(map_node_cbor_err)?;
    if len == 0 {
        return Err(FormatError::InvalidLayout { kind: "node" });
    }
    let tag = dec.read_uint().map_err(map_node_cbor_err)?;
    match tag {
        0 => {
            if len != 4 {
                return Err(FormatError::InvalidLayout { kind: "node" });
            }
            let executable = match dec.read_uint().map_err(map_node_cbor_err)? {
                0 => false,
                1 => true,
                _ => return Err(FormatError::InvalidLayout { kind: "node" }),
            };
            let size = dec.read_uint().map_err(map_node_cbor_err)?;
            let content = read_content_cbor(dec)?;
            Ok(StoredEntry::File {
                executable,
                size,
                content,
            })
        }
        1 => {
            if len != 2 {
                return Err(FormatError::InvalidLayout { kind: "node" });
            }
            let target = dec.read_bytes_borrowed().map_err(map_node_cbor_err)?;
            if target.len() > MAX_SYMLINK_TARGET {
                return Err(FormatError::InvalidLayout { kind: "node" });
            }
            Ok(StoredEntry::Symlink(target.to_vec()))
        }
        2 => {
            if len != 2 {
                return Err(FormatError::InvalidLayout { kind: "node" });
            }
            let root_bytes = dec.read_bytes_borrowed().map_err(map_node_cbor_err)?;
            let root = Digest::try_from(root_bytes)
                .map_err(|_| FormatError::InvalidLayout { kind: "node" })?;
            Ok(StoredEntry::Dir(root))
        }
        _ => Err(FormatError::InvalidLayout { kind: "node" }),
    }
}

/// Encodes `node` into canonical CBOR bytes (`Terrane.Format.Node.encode`).
///
/// # Errors
///
/// Returns [`FormatError`] if `node` violates level, size, ordering, symlink
/// target length, or count invariants, if the encoded node exceeds
/// [`MAX_DECOMPRESSED_NODE_BYTES`], or if CBOR encoding fails.
pub fn encode_node(node: &StoredNode) -> Result<Vec<u8>, FormatError> {
    validate_node_invariants(node)?;
    let estimated = 16 + node.item_count().saturating_mul(64);
    let mut enc = Encoder::with_capacity(estimated);
    enc.write_array_header(2);
    match node {
        StoredNode::Leaf(items) => {
            enc.write_uint(0);
            enc.write_array_header(items.len() as u64);
            for (name, entry) in items {
                enc.write_array_header(2);
                enc.write_bytes(name);
                write_entry_cbor(&mut enc, entry);
            }
        }
        StoredNode::Inner { level, children } => {
            enc.write_uint(*level);
            enc.write_array_header(children.len() as u64);
            for child in children {
                enc.write_array_header(3);
                enc.write_bytes(&child.last_name);
                enc.write_bytes(child.id.as_bytes());
                enc.write_uint(child.count);
            }
        }
    }
    let encoded = enc.into_bytes();
    if encoded.len() > MAX_DECOMPRESSED_NODE_BYTES {
        return Err(FormatError::InvalidLayout { kind: "node" });
    }
    Ok(encoded)
}

/// Decodes canonical CBOR bytes into a [`StoredNode`] (`Terrane.Format.Node.decode`).
///
/// # Errors
///
/// Returns [`FormatError`] if `bytes` exceeds [`MAX_DECOMPRESSED_NODE_BYTES`] or
/// on any CBOR, schema, ordering, item-limit, symlink-length, or count-overflow
/// violation.
pub fn decode_node(bytes: &[u8]) -> Result<StoredNode, FormatError> {
    if bytes.len() > MAX_DECOMPRESSED_NODE_BYTES {
        return Err(FormatError::InvalidLayout { kind: "node" });
    }
    let mut dec = Decoder::new(bytes);
    let top_len = dec.read_array_len().map_err(map_node_cbor_err)?;
    if top_len != 2 {
        return Err(FormatError::InvalidLayout { kind: "node" });
    }
    let level = dec.read_uint().map_err(map_node_cbor_err)?;
    let count = dec.read_array_len().map_err(map_node_cbor_err)?;
    if count > MAX_NODE_ITEMS {
        return Err(FormatError::NodeTooLarge {
            count,
            max: MAX_NODE_ITEMS,
        });
    }

    let node = if level == 0 {
        let mut items = Vec::with_capacity(count);
        for _ in 0..count {
            let pair_len = dec.read_array_len().map_err(map_node_cbor_err)?;
            if pair_len != 2 {
                return Err(FormatError::InvalidLayout { kind: "node" });
            }
            let name = dec.read_bytes_borrowed().map_err(map_node_cbor_err)?;
            let entry = read_entry_cbor(&mut dec)?;
            items.push((name.to_vec(), entry));
        }
        StoredNode::Leaf(items)
    } else {
        let mut children = Vec::with_capacity(count);
        for _ in 0..count {
            let triple_len = dec.read_array_len().map_err(map_node_cbor_err)?;
            if triple_len != 3 {
                return Err(FormatError::InvalidLayout { kind: "node" });
            }
            let last_name = dec.read_bytes_borrowed().map_err(map_node_cbor_err)?;
            let id_bytes = dec.read_bytes_borrowed().map_err(map_node_cbor_err)?;
            let id = Digest::try_from(id_bytes)
                .map_err(|_| FormatError::InvalidLayout { kind: "node" })?;
            let child_count = dec.read_uint().map_err(map_node_cbor_err)?;
            children.push(ChildSummary {
                last_name: last_name.to_vec(),
                id,
                count: child_count,
            });
        }
        StoredNode::Inner { level, children }
    };

    dec.finish().map_err(map_node_cbor_err)?;
    validate_node_invariants(&node)?;
    Ok(node)
}

/// Computes the domain-separated BLAKE3 identifier of `node` (`Terrane.Format.Node.idOf`).
///
/// # Errors
///
/// Returns [`FormatError`] if `node` cannot be encoded.
pub fn node_id(node: &StoredNode) -> Result<Digest, FormatError> {
    Ok(object_id(Kind::Node, &encode_node(node)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_inner_level_item_limit_and_count_overflow() {
        let zero_inner = StoredNode::Inner {
            level: 0,
            children: vec![],
        };
        assert_eq!(encode_node(&zero_inner), Err(FormatError::InvalidNodeLevel));

        let overflow_inner = StoredNode::Inner {
            level: 1,
            children: vec![
                ChildSummary {
                    last_name: b"a".to_vec(),
                    id: Digest::ZERO,
                    count: u64::MAX,
                },
                ChildSummary {
                    last_name: b"b".to_vec(),
                    id: Digest::ZERO,
                    count: 1,
                },
            ],
        };
        assert_eq!(
            encode_node(&overflow_inner),
            Err(FormatError::Overflow {
                context: "inner node child count sum"
            })
        );

        let oversized_leaf = StoredNode::Leaf(
            (0..=MAX_NODE_ITEMS)
                .map(|i| {
                    (
                        format!("k{i:04}").into_bytes(),
                        StoredEntry::Symlink(vec![]),
                    )
                })
                .collect(),
        );
        assert_eq!(
            encode_node(&oversized_leaf),
            Err(FormatError::NodeTooLarge {
                count: MAX_NODE_ITEMS + 1,
                max: MAX_NODE_ITEMS,
            })
        );
    }
}
