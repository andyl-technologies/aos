//! Structural index compiler (`Terrane.Format.Index.compile`,
//! `Terrane.Format.Index.Limits.Bounded`).
//!
//! Compiles a canonical Terrane tree into its deterministic binary structural
//! index using explicit heap stacks (zero call-stack recursion) and checked
//! arithmetic.

use terrane_core::base::{ContentRef, Digest};
use terrane_core::tree::Node;

use crate::attr::subdirectories;
use crate::error::IndexError;
use crate::format::{
    HEADER_SIZE, MAGIC, MAX_ARENA_BYTES, MAX_NON_ROOT_ENTRIES, Payload, ROW_SIZE, Row,
    encode_row_into, pad8,
};

/// Compiler producing canonical binary structural indexes from Terrane trees.
#[derive(Debug, Default, Clone, Copy)]
pub struct IndexBuilder;

/// Pre-indexed metadata for one node during iterative compilation.
struct MeasuredNode<'a> {
    node: &'a Node,
    below: u64,
    first_child_meta: usize,
    child_count: usize,
}

impl IndexBuilder {
    /// Compiles a canonical `tree` into its exact structural index byte buffer
    /// (`Terrane.Format.Index.compile`).
    ///
    /// Enforces both [`Node::is_canonical`] and `Terrane.Format.Index.Limits.Bounded`:
    /// - at most `2^32 - 3` entries below the root,
    /// - total names + symlink targets strictly below `2^32` bytes,
    /// - all file sizes below `2^64` and all digests 32 bytes (enforced by types).
    ///
    /// # Errors
    ///
    /// Returns [`IndexError::NotCanonical`] if `tree` is not canonical, or
    /// [`IndexError::TooLarge`] if `tree` exceeds `Limits::Bounded`.
    pub fn compile<F>(tree: &Node, sealing: F) -> Result<Vec<u8>, IndexError>
    where
        F: Fn(&ContentRef) -> Digest,
    {
        if !tree.is_canonical() {
            return Err(IndexError::NotCanonical);
        }

        let (measured, text_size) = measure_tree(tree)?;
        let root_below = measured[0].below;

        if root_below > MAX_NON_ROOT_ENTRIES || text_size > MAX_ARENA_BYTES {
            return Err(IndexError::TooLarge);
        }

        let total_entries = root_below.checked_add(1).ok_or(IndexError::TooLarge)?;
        let total_entries_usize =
            usize::try_from(total_entries).map_err(|_| IndexError::TooLarge)?;
        let arena_len_usize = usize::try_from(text_size).map_err(|_| IndexError::TooLarge)?;

        let rows = flatten_measured(&measured, total_entries_usize, &sealing)?;
        encode_table(&rows, arena_len_usize)
    }

    /// Computes whether a canonical `tree` fits within `Limits::Bounded`
    /// without allocating the full binary output.
    ///
    /// # Errors
    ///
    /// Returns [`IndexError::NotCanonical`] if `tree` is not canonical.
    pub fn check_bounds(tree: &Node) -> Result<bool, IndexError> {
        if !tree.is_canonical() {
            return Err(IndexError::NotCanonical);
        }

        match measure_tree(tree) {
            Ok((measured, text_size)) => {
                Ok(measured[0].below <= MAX_NON_ROOT_ENTRIES && text_size <= MAX_ARENA_BYTES)
            }
            Err(IndexError::TooLarge) => Ok(false),
            Err(other) => Err(other),
        }
    }
}

/// Measures `below` and total arena `text_size` for every node in `tree`
/// iteratively using an explicit heap stack.
fn measure_tree(tree: &Node) -> Result<(Vec<MeasuredNode<'_>>, u64), IndexError> {
    let mut nodes: Vec<MeasuredNode<'_>> = Vec::new();
    let mut text_size = 0u64;

    // BFS-like slot allocation records every node and its contiguous child
    // slice in `nodes`, then a reverse pass accumulates `below` bottom-up.
    let initial_own_text = match tree {
        Node::Symlink(target) => u64::try_from(target.len()).map_err(|_| IndexError::TooLarge)?,
        Node::File { .. } | Node::Dir(_) => 0,
    };
    text_size = text_size
        .checked_add(initial_own_text)
        .ok_or(IndexError::TooLarge)?;
    if text_size > MAX_ARENA_BYTES {
        return Err(IndexError::TooLarge);
    }

    nodes.push(MeasuredNode {
        node: tree,
        below: 0,
        first_child_meta: 0,
        child_count: 0,
    });

    let mut cursor = 0usize;
    while cursor < nodes.len() {
        let current = nodes[cursor].node;
        if let Node::Dir(entries) = current {
            let first_child_meta = nodes.len();
            let child_count = entries.len();
            nodes[cursor].first_child_meta = first_child_meta;
            nodes[cursor].child_count = child_count;

            for (name, child) in entries {
                let name_len = u64::try_from(name.len()).map_err(|_| IndexError::TooLarge)?;
                let own_len = match child {
                    Node::Symlink(target) => {
                        u64::try_from(target.len()).map_err(|_| IndexError::TooLarge)?
                    }
                    Node::File { .. } | Node::Dir(_) => 0,
                };
                text_size = text_size
                    .checked_add(name_len)
                    .and_then(|v| v.checked_add(own_len))
                    .ok_or(IndexError::TooLarge)?;
                if text_size > MAX_ARENA_BYTES {
                    return Err(IndexError::TooLarge);
                }

                nodes.push(MeasuredNode {
                    node: child,
                    below: 0,
                    first_child_meta: 0,
                    child_count: 0,
                });

                // Early exit if total non-root entries already exceed format limit.
                let non_root = u64::try_from(nodes.len().saturating_sub(1))
                    .map_err(|_| IndexError::TooLarge)?;
                if non_root > MAX_NON_ROOT_ENTRIES {
                    return Err(IndexError::TooLarge);
                }
            }
        }
        cursor += 1;
    }

    // Bottom-up accumulation: because every child has a strictly larger index
    // than its parent in `nodes`, iterating in reverse computes exact `below`.
    for idx in (0..nodes.len()).rev() {
        let first = nodes[idx].first_child_meta;
        let count = nodes[idx].child_count;
        if count > 0 {
            let mut sum = u64::try_from(count).map_err(|_| IndexError::TooLarge)?;
            for child in &nodes[first..(first + count)] {
                sum = sum.checked_add(child.below).ok_or(IndexError::TooLarge)?;
            }
            nodes[idx].below = sum;
        }
    }

    Ok((nodes, text_size))
}

fn make_row<F>(
    parent: u32,
    name: &[u8],
    first: u32,
    node: &Node,
    sealing: &F,
) -> Result<Row, IndexError>
where
    F: Fn(&ContentRef) -> Digest,
{
    let payload = match node {
        Node::File {
            executable,
            size,
            content,
        } => Payload::File {
            executable: *executable,
            size: *size,
            content: *content,
            sealed: sealing(content),
        },
        Node::Symlink(target) => Payload::Symlink {
            target: target.clone(),
        },
        Node::Dir(entries) => {
            let count = u32::try_from(entries.len()).map_err(|_| IndexError::TooLarge)?;
            let links = subdirectories(entries)
                .checked_add(2)
                .and_then(|v| u32::try_from(v).ok())
                .ok_or(IndexError::TooLarge)?;
            Payload::Dir {
                first,
                count,
                links,
            }
        }
    };

    Ok(Row {
        parent,
        name: name.to_vec(),
        payload,
    })
}

/// Flattens the measured tree into depth-first directory-run order matching
/// `Terrane.Format.Index.flatten` using an explicit heap stack.
fn flatten_measured<F>(
    measured: &[MeasuredNode<'_>],
    total_entries: usize,
    sealing: &F,
) -> Result<Vec<Row>, IndexError>
where
    F: Fn(&ContentRef) -> Digest,
{
    let mut rows = Vec::with_capacity(total_entries);
    rows.push(make_row(0, &[], 1, measured[0].node, sealing)?);

    // Explicit DFS stack of `(meta_idx, self_row_idx, run_base_row_idx)`.
    let mut stack: Vec<(usize, u32, u32)> = vec![(0, 0, 1)];

    while let Some((meta_idx, self_idx, base_idx)) = stack.pop() {
        let Node::Dir(entries) = measured[meta_idx].node else {
            continue;
        };

        let count_u32 = u32::try_from(entries.len()).map_err(|_| IndexError::TooLarge)?;
        let mut child_base = base_idx
            .checked_add(count_u32)
            .ok_or(IndexError::TooLarge)?;
        let first_meta = measured[meta_idx].first_child_meta;

        // Emit this directory's contiguous child run and record work items.
        let mut children_work: Vec<(usize, u32, u32)> = Vec::with_capacity(entries.len());
        for (offset, (name, child)) in entries.iter().enumerate() {
            let child_meta = first_meta + offset;
            let offset_u32 = u32::try_from(offset).map_err(|_| IndexError::TooLarge)?;
            let child_row_idx = base_idx
                .checked_add(offset_u32)
                .ok_or(IndexError::TooLarge)?;

            rows.push(make_row(self_idx, name, child_base, child, sealing)?);

            let child_below_u32 =
                u32::try_from(measured[child_meta].below).map_err(|_| IndexError::TooLarge)?;
            if matches!(child, Node::Dir(_)) {
                children_work.push((child_meta, child_row_idx, child_base));
            }
            child_base = child_base
                .checked_add(child_below_u32)
                .ok_or(IndexError::TooLarge)?;
        }

        // Push in reverse so children are descended in ascending name order.
        for work in children_work.into_iter().rev() {
            stack.push(work);
        }
    }

    Ok(rows)
}

/// Serializes `rows` into header + entry table + tightly packed arena + zero
/// padding to 8-byte alignment (`Terrane.Format.Index.encode`).
fn encode_table(rows: &[Row], arena_len: usize) -> Result<Vec<u8>, IndexError> {
    let count_u64 = u64::try_from(rows.len()).map_err(|_| IndexError::TooLarge)?;
    let header_size_u64 = u64::try_from(HEADER_SIZE).map_err(|_| IndexError::TooLarge)?;
    let row_size_u64 = u64::try_from(ROW_SIZE).map_err(|_| IndexError::TooLarge)?;
    let table_bytes_u64 = count_u64
        .checked_mul(row_size_u64)
        .ok_or(IndexError::TooLarge)?;
    let arena_offset_u64 = header_size_u64
        .checked_add(table_bytes_u64)
        .ok_or(IndexError::TooLarge)?;
    let arena_len_u64 = u64::try_from(arena_len).map_err(|_| IndexError::TooLarge)?;
    let unpadded_u64 = arena_offset_u64
        .checked_add(arena_len_u64)
        .ok_or(IndexError::TooLarge)?;
    let pad_u64 = pad8(unpadded_u64);
    let total_u64 = unpadded_u64
        .checked_add(pad_u64)
        .ok_or(IndexError::TooLarge)?;
    let total_usize = usize::try_from(total_u64).map_err(|_| IndexError::TooLarge)?;

    let mut out = Vec::with_capacity(total_usize);
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&count_u64.to_le_bytes());
    out.extend_from_slice(&header_size_u64.to_le_bytes());
    out.extend_from_slice(&arena_offset_u64.to_le_bytes());
    out.extend_from_slice(&arena_len_u64.to_le_bytes());

    let mut arena_cursor = 0u32;
    let mut row_buf = [0u8; ROW_SIZE];
    for row in rows {
        encode_row_into(arena_cursor, row, &mut row_buf);
        out.extend_from_slice(&row_buf);
        let text_len_u32 = u32::try_from(row.text_len()).map_err(|_| IndexError::TooLarge)?;
        arena_cursor = arena_cursor
            .checked_add(text_len_u32)
            .ok_or(IndexError::TooLarge)?;
    }

    for row in rows {
        out.extend_from_slice(&row.name);
        if let Payload::Symlink { target } = &row.payload {
            out.extend_from_slice(target);
        }
    }

    let pad_usize = usize::try_from(pad_u64).map_err(|_| IndexError::TooLarge)?;
    out.resize(out.len() + pad_usize, 0);

    Ok(out)
}
