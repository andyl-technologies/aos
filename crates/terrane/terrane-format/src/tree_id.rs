//! Bottom-up Prolly directory node serialization and root identifiers
//! (`Terrane.Format.TreeId`).
//!
//! Converts a canonical filesystem [`Node`] tree into the deterministic ordered
//! sequence of [`StoredNode`] objects (children before parents, leaves before
//! inner nodes, root last) and computes its Merkle [`root_id`].

use terrane_core::base::{Digest, Kind};
use terrane_core::content::{ContentObject, ProductionHash};
use terrane_core::prolly::{PRODUCTION_LIMIT, ProllyProfile, cut};
use terrane_core::tree::Node;

use crate::error::FormatError;
use crate::node::{ChildSummary, StoredEntry, StoredNode, encode_node, node_id};

/// Builds the [`ChildSummary`] that a parent inner node records for `node`
/// (`Terrane.Format.Node.summary`).
///
/// # Errors
///
/// Returns [`FormatError`] if `node` cannot be encoded or its count overflows `u64`.
pub fn summary(node: &StoredNode) -> Result<ChildSummary, FormatError> {
    let id = node_id(node)?;
    let count = node.checked_count().ok_or(FormatError::Overflow {
        context: "node summary count",
    })?;
    Ok(ChildSummary {
        last_name: node.last_name().to_vec(),
        id,
        count,
    })
}

/// Builds every level of one directory's Prolly tree from ordered leaf items,
/// leaves first and single-node root last (`Terrane.Format.Node.levels`).
///
/// # Errors
///
/// Returns [`FormatError`] if encoding any intermediate node or computing a
/// child summary fails.
pub fn dir_levels(items: Vec<(Vec<u8>, StoredEntry)>) -> Result<Vec<Vec<StoredNode>>, FormatError> {
    let profile = ProllyProfile::production();

    let leaves = if items.is_empty() {
        vec![StoredNode::Leaf(Vec::new())]
    } else {
        let groups = cut(
            PRODUCTION_LIMIT,
            |(name, _): &(Vec<u8>, StoredEntry)| profile.ends(0, name),
            items,
        )
        .map_err(|_| FormatError::InvalidLayout {
            kind: "prolly profile",
        })?;
        groups.into_iter().map(StoredNode::Leaf).collect()
    };

    let mut all_levels = Vec::new();
    let mut current = leaves;
    let mut level: usize = 0;

    loop {
        if current.len() <= 1 {
            all_levels.push(current);
            break;
        }

        let mut summaries = Vec::with_capacity(current.len());
        for node in &current {
            summaries.push(summary(node)?);
        }

        all_levels.push(current);
        level += 1;

        let level_u64 = u64::try_from(level).map_err(|_| FormatError::Overflow {
            context: "directory tree level",
        })?;
        let groups = cut(
            PRODUCTION_LIMIT,
            |child: &ChildSummary| profile.ends(level, &child.last_name),
            summaries,
        )
        .map_err(|_| FormatError::InvalidLayout {
            kind: "prolly profile",
        })?;
        current = groups
            .into_iter()
            .map(|children| StoredNode::Inner {
                level: level_u64,
                children,
            })
            .collect();
    }

    Ok(all_levels)
}

/// Computes the root node identifier for a single directory's ordered leaf items
/// (`Terrane.Format.Node.rootOf`).
///
/// # Errors
///
/// Returns [`FormatError`] if encoding any node fails.
pub fn dir_root_id(items: Vec<(Vec<u8>, StoredEntry)>) -> Result<Digest, FormatError> {
    let levels = dir_levels(items)?;
    let root = levels
        .last()
        .and_then(|top| top.first())
        .ok_or(FormatError::InvalidLayout { kind: "node" })?;
    node_id(root)
}

/// Walks `tree` bottom-up, emitting every [`StoredNode`] into `out` (children
/// before parents, leaves before inner levels, root last) and returning the
/// directory's root identifier.
fn emit_tree_nodes(tree: &Node, out: &mut Vec<StoredNode>) -> Result<Digest, FormatError> {
    let Node::Dir(entries) = tree else {
        return node_id(&StoredNode::Leaf(Vec::new()));
    };

    let mut items = Vec::with_capacity(entries.len());
    for (name, child) in entries {
        let entry = match child {
            Node::File {
                executable,
                size,
                content,
            } => StoredEntry::File {
                executable: *executable,
                size: *size,
                content: *content,
            },
            Node::Symlink(target) => StoredEntry::Symlink(target.clone()),
            Node::Dir(_) => StoredEntry::Dir(emit_tree_nodes(child, out)?),
        };
        items.push((name.clone(), entry));
    }

    let levels = dir_levels(items)?;
    let root = levels
        .last()
        .and_then(|top| top.first())
        .ok_or(FormatError::InvalidLayout { kind: "node" })?;
    let id = node_id(root)?;

    for level in levels {
        out.extend(level);
    }

    Ok(id)
}

/// Returns every [`StoredNode`] of `tree` in post-order: child directories in
/// entry order, then the directory's own levels from leaves up, with the root
/// node last (`Terrane.Format.Node.nodesOf`).
///
/// Returns an empty vector for non-directory nodes.
///
/// # Errors
///
/// Returns [`FormatError`] if any node cannot be encoded.
pub fn tree_nodes(tree: &Node) -> Result<Vec<StoredNode>, FormatError> {
    let mut out = Vec::new();
    if matches!(tree, Node::Dir(_)) {
        emit_tree_nodes(tree, &mut out)?;
    }
    Ok(out)
}

/// Returns every encoded [`ContentObject`] of `tree` in dependency order, root last
/// (`Terrane.Format.Node.written`).
///
/// # Errors
///
/// Returns [`FormatError`] if any node cannot be encoded.
pub fn written_nodes(tree: &Node) -> Result<Vec<ContentObject>, FormatError> {
    let nodes = tree_nodes(tree)?;
    let mut objects = Vec::with_capacity(nodes.len());
    for stored in &nodes {
        let body = encode_node(stored)?;
        objects.push(ContentObject::of(&ProductionHash, Kind::Node, body));
    }
    Ok(objects)
}

/// Computes the root node identifier of `tree` (`Terrane.Format.Node.rootId`).
///
/// For non-directory nodes, returns the empty directory's root identifier,
/// matching `Terrane.Format.Node.rootId`.
///
/// # Errors
///
/// Returns [`FormatError`] if any node cannot be encoded.
pub fn root_id(tree: &Node) -> Result<Digest, FormatError> {
    match tree {
        Node::Dir(entries) => {
            let mut items = Vec::with_capacity(entries.len());
            for (name, child) in entries {
                let entry = match child {
                    Node::File {
                        executable,
                        size,
                        content,
                    } => StoredEntry::File {
                        executable: *executable,
                        size: *size,
                        content: *content,
                    },
                    Node::Symlink(target) => StoredEntry::Symlink(target.clone()),
                    Node::Dir(_) => StoredEntry::Dir(root_id(child)?),
                };
                items.push((name.clone(), entry));
            }
            dir_root_id(items)
        }
        Node::File { .. } | Node::Symlink(_) => node_id(&StoredNode::Leaf(Vec::new())),
    }
}

/// Returns the directory nesting depth of `tree` (`Terrane.Format.Node.depth`):
/// `0` for a file or symlink, `1 + max(child depths)` for a directory.
#[must_use]
pub fn tree_depth(tree: &Node) -> usize {
    match tree {
        Node::File { .. } | Node::Symlink(_) => 0,
        Node::Dir(entries) => entries
            .iter()
            .map(|(_, child)| tree_depth(child))
            .max()
            .unwrap_or(0)
            .saturating_add(1),
    }
}
