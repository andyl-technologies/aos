//! Streaming canonical directory tree loading and verification
//! (`Terrane.Format.TreeLoad`).
//!
//! Verifies untrusted node bodies node-by-node as they are fetched, without
//! needing to re-encode the entire tree to prove canonicality:
//!
//! - Every fetched body hashes to the requested node digest and decodes strictly.
//! - Every child node sits exactly one level below its parent and matches the
//!   parent's [`ChildSummary`] (`last_name`, `id`, and `count > 0`).
//! - An inner root node must have at least 2 children (1-child inner roots and
//!   empty inner nodes are rejected).
//! - Every non-root leaf and every inner node must be non-empty.
//! - Every node obeys the production Prolly cut rule at its level: no interior
//!   natural cuts, and every non-last node at its level closes on either a
//!   natural cut or the forced-cut limit (`1024`).
//! - Every entry name satisfies [`valid_name`] and leaf entry names are strictly
//!   ascending across the whole directory.

use terrane_core::base::{ContentRef, Digest, Kind, valid_name};
use terrane_core::chunker::ChunkerProfile;
use terrane_core::ident::object_id;
use terrane_core::prolly::{PRODUCTION_LIMIT, PRODUCTION_NATURAL_LEVELS, production_boundary};
use terrane_core::tree::Node;

use crate::error::FormatError;
use crate::node::{ChildSummary, StoredEntry, StoredNode, decode_node};

/// Default maximum number of materialized [`Node`] values permitted by
/// [`tree_load`] before failing closed against shared-subdirectory DAG expansion.
pub const DEFAULT_MAX_TREE_NODES: usize = 1_000_000;

/// Remaining materialized-node budget shared across a recursive tree load.
struct NodeBudget {
    remaining: usize,
    max: usize,
}

impl NodeBudget {
    const fn new(max: usize) -> Self {
        Self {
            remaining: max,
            max,
        }
    }

    fn charge(&mut self, count: usize) -> Result<(), FormatError> {
        let Some(next) = self.remaining.checked_sub(count) else {
            return Err(FormatError::TreeNodeLimitExceeded { max: self.max });
        };
        self.remaining = next;
        Ok(())
    }
}

/// Returns whether `name` triggers a natural Prolly cut at `level` under the
/// production profile (`level < 8 && production_boundary(level, name)`).
fn production_ends(level: u64, name: &[u8]) -> bool {
    if level >= PRODUCTION_NATURAL_LEVELS as u64 {
        return false;
    }
    let Ok(level_usize) = usize::try_from(level) else {
        return false;
    };
    production_boundary(level_usize, name)
}

/// Fetches a node by `id`, verifies `object_id(Kind::Node, &body) == id`, and
/// decodes it strictly (`Terrane.Format.Node.node`).
///
/// # Errors
///
/// Returns [`FormatError::NodeNotFound`] if `fetch` returns `None`,
/// [`FormatError::NodeDigestMismatch`] if the digest disagrees, or a decode
/// error if the node bytes are malformed.
pub fn fetch_verified_node<F>(fetch: &mut F, id: &Digest) -> Result<StoredNode, FormatError>
where
    F: FnMut(&Digest) -> Option<Vec<u8>>,
{
    let body = fetch(id).ok_or(FormatError::NodeNotFound)?;
    if object_id(Kind::Node, &body) != *id {
        return Err(FormatError::NodeDigestMismatch);
    }
    decode_node(&body)
}

/// Validates local Prolly cut rules for one node at `level`.
///
/// - No non-final item may trigger a natural cut at `level`.
/// - If `!is_last_at_level`, the node must be non-empty and its last item must
///   either trigger a natural cut at `level` or fill the node to `PRODUCTION_LIMIT`.
fn check_node_cuts(
    node: &StoredNode,
    level: u64,
    is_last_at_level: bool,
) -> Result<(), FormatError> {
    let names = node.names();
    let Some((last_name, interior)) = names.split_last() else {
        if is_last_at_level {
            return Ok(());
        }
        return Err(FormatError::NonCanonicalTree {
            reason: "empty non-final node",
        });
    };

    for name in interior {
        if production_ends(level, name) {
            return Err(FormatError::NonCanonicalTree {
                reason: "interior item triggers natural Prolly cut",
            });
        }
    }

    if !is_last_at_level && !production_ends(level, last_name) && names.len() != PRODUCTION_LIMIT {
        return Err(FormatError::NonCanonicalTree {
            reason: "non-final node closed without natural or forced cut",
        });
    }

    Ok(())
}

/// Returns whether key `k` lies strictly above optional lower bound `lo` and
/// at or below optional upper bound `hi` (half-open interval `(lo, hi]`,
/// matching `Terrane.Format.Node.keyInBounds`).
#[must_use]
pub fn key_in_bounds(lo: Option<&[u8]>, hi: Option<&[u8]>, k: &[u8]) -> bool {
    lo.is_none_or(|l| l < k) && hi.is_none_or(|h| k <= h)
}

/// Streams and verifies every entry of one directory rooted at `root_id`,
/// checking all Prolly canonicality invariants on the fly using an explicit
/// stack (`O(tree height)` stack space).
///
/// # Errors
///
/// Returns [`FormatError`] if any node is missing, fails digest verification or
/// decoding, or violates canonical Prolly shaping, ordering, or summary checks.
pub fn load_dir_items<F>(
    fetch: &mut F,
    root_id: &Digest,
) -> Result<Vec<(Vec<u8>, StoredEntry)>, FormatError>
where
    F: FnMut(&Digest) -> Option<Vec<u8>>,
{
    load_dir_items_with_budget(fetch, root_id, None)
}

struct ChildFrame {
    expected: ChildSummary,
    expected_level: u64,
    is_last: bool,
    lo: Option<Vec<u8>>,
    hi: Option<Vec<u8>>,
}

fn push_inner_children(
    stack: &mut Vec<ChildFrame>,
    child_level: u64,
    children: Vec<ChildSummary>,
    parent_is_last: bool,
    lo: Option<Vec<u8>>,
    hi: Option<Vec<u8>>,
) -> Result<(), FormatError> {
    // Verify every child's last_name fits inside (lo, hi] BEFORE descending
    // into any child, blocking cross-sibling shared-child DAG bombs early.
    for child in &children {
        if !key_in_bounds(lo.as_deref(), hi.as_deref(), &child.last_name) {
            return Err(FormatError::NonCanonicalTree {
                reason: "child last_name outside key interval bounds",
            });
        }
    }

    let child_count = children.len();
    let mut frames = Vec::with_capacity(child_count);
    let mut cur_lo = lo;

    for (idx, child) in children.into_iter().enumerate() {
        if child.count == 0 {
            return Err(FormatError::NonCanonicalTree {
                reason: "child summary count must be positive",
            });
        }
        let child_hi = Some(child.last_name.clone());
        let next_lo = child_hi.clone();
        let is_last = parent_is_last && (idx + 1 == child_count);
        frames.push(ChildFrame {
            expected: child,
            expected_level: child_level,
            is_last,
            lo: cur_lo,
            hi: child_hi,
        });
        cur_lo = next_lo;
    }

    for frame in frames.into_iter().rev() {
        stack.push(frame);
    }
    Ok(())
}

fn load_dir_items_with_budget<F>(
    fetch: &mut F,
    root_id: &Digest,
    mut budget: Option<&mut NodeBudget>,
) -> Result<Vec<(Vec<u8>, StoredEntry)>, FormatError>
where
    F: FnMut(&Digest) -> Option<Vec<u8>>,
{
    let root = fetch_verified_node(fetch, root_id)?;

    if let StoredNode::Inner { children, .. } = &root
        && children.len() < 2
    {
        // An inner root must cover at least two child nodes; a 0-child or
        // 1-child inner root is never produced by `Prolly.build`.
        return Err(FormatError::NonCanonicalTree {
            reason: "inner root must have at least two children",
        });
    }

    check_node_cuts(&root, root.level(), true)?;

    match root {
        StoredNode::Leaf(items) => {
            if let Some(budget) = budget.as_deref_mut() {
                budget.charge(items.len())?;
            }

            let mut prev: Option<&[u8]> = None;
            for (name, _) in &items {
                if !valid_name(name) {
                    return Err(FormatError::NonCanonicalTree {
                        reason: "invalid entry name",
                    });
                }
                if let Some(p) = prev
                    && p >= name.as_slice()
                {
                    return Err(FormatError::NonCanonicalTree {
                        reason: "entry names are not strictly ascending",
                    });
                }
                prev = Some(name.as_slice());
            }
            Ok(items)
        }
        StoredNode::Inner { level, children } => {
            let mut stack: Vec<ChildFrame> = Vec::with_capacity(children.len());
            push_inner_children(&mut stack, level - 1, children, true, None, None)?;

            let mut entries = Vec::new();
            let mut prev_name: Option<Vec<u8>> = None;

            while let Some(ChildFrame {
                expected,
                expected_level,
                is_last,
                lo,
                hi,
            }) = stack.pop()
            {
                let found = fetch_verified_node(fetch, &expected.id)?;

                if found.level() != expected_level {
                    return Err(FormatError::NonCanonicalTree {
                        reason: "child node level mismatch",
                    });
                }
                if found.item_count() == 0 {
                    return Err(FormatError::NonCanonicalTree {
                        reason: "non-root node must be non-empty",
                    });
                }
                if found.last_name() != expected.last_name.as_slice() {
                    return Err(FormatError::NonCanonicalTree {
                        reason: "child summary last_name mismatch",
                    });
                }
                if found.checked_count() != Some(expected.count) {
                    return Err(FormatError::NonCanonicalTree {
                        reason: "child summary count mismatch",
                    });
                }

                check_node_cuts(&found, expected_level, is_last)?;

                match found {
                    StoredNode::Leaf(items) => {
                        for (name, _) in &items {
                            if !key_in_bounds(lo.as_deref(), hi.as_deref(), name) {
                                return Err(FormatError::NonCanonicalTree {
                                    reason: "leaf entry name outside key interval bounds",
                                });
                            }
                        }

                        if let Some(budget) = budget.as_deref_mut() {
                            budget.charge(items.len())?;
                        }

                        for (name, entry) in items {
                            if !valid_name(&name) {
                                return Err(FormatError::NonCanonicalTree {
                                    reason: "invalid entry name",
                                });
                            }
                            if let Some(prev) = &prev_name
                                && prev.as_slice() >= name.as_slice()
                            {
                                return Err(FormatError::NonCanonicalTree {
                                    reason: "entry names are not strictly ascending",
                                });
                            }
                            prev_name = Some(name.clone());
                            entries.push((name, entry));
                        }
                    }
                    StoredNode::Inner {
                        level: child_level,
                        children,
                    } => {
                        push_inner_children(
                            &mut stack,
                            child_level - 1,
                            children,
                            is_last,
                            lo,
                            hi,
                        )?;
                    }
                }
            }

            Ok(entries)
        }
    }
}

fn tree_load_inner<F>(
    fetch: &mut F,
    root_id: &Digest,
    max_depth: usize,
    budget: &mut NodeBudget,
) -> Result<Node, FormatError>
where
    F: FnMut(&Digest) -> Option<Vec<u8>>,
{
    if max_depth == 0 {
        return Err(FormatError::TreeDepthExceeded);
    }

    let items = load_dir_items_with_budget(fetch, root_id, Some(budget))?;
    let mut entries = Vec::with_capacity(items.len());

    for (name, stored_entry) in items {
        let child = match stored_entry {
            StoredEntry::File {
                executable,
                size,
                content,
            } => Node::File {
                executable,
                size,
                content,
            },
            StoredEntry::Symlink(target) => Node::Symlink(target),
            StoredEntry::Dir(sub_root) => tree_load_inner(fetch, &sub_root, max_depth - 1, budget)?,
        };
        entries.push((name, child));
    }

    Ok(Node::Dir(entries))
}

/// Loads and verifies a complete canonical directory tree rooted at `root_id`,
/// enforcing both a nesting limit (`max_depth`) and a total materialized-node
/// budget (`max_nodes`).
///
/// `max_nodes` counts every materialized [`Node`] in the returned tree (the root
/// directory plus every descendant file, symlink, and subdirectory). This
/// protects callers against content-addressed shared-subdirectory DAGs that
/// expand exponentially from a tiny set of stored nodes.
///
/// # Errors
///
/// Returns [`FormatError::TreeDepthExceeded`] if `max_depth == 0` or nesting
/// exceeds `max_depth`, [`FormatError::TreeNodeLimitExceeded`] if the
/// materialized tree would exceed `max_nodes` nodes, or any verification error
/// from [`load_dir_items`].
pub fn tree_load_bounded<F>(
    fetch: &mut F,
    root_id: &Digest,
    max_depth: usize,
    max_nodes: usize,
) -> Result<Node, FormatError>
where
    F: FnMut(&Digest) -> Option<Vec<u8>>,
{
    if max_depth == 0 {
        return Err(FormatError::TreeDepthExceeded);
    }

    let mut budget = NodeBudget::new(max_nodes);
    budget.charge(1)?;
    tree_load_inner(fetch, root_id, max_depth, &mut budget)
}

/// Loads and verifies a complete canonical directory tree rooted at `root_id`
/// (`Terrane.Format.Node.load`), bounded by `max_depth` and
/// [`DEFAULT_MAX_TREE_NODES`].
///
/// `max_depth` bounds directory nesting (a single directory of files has depth
/// `1`). Every node is verified in streaming fashion against its digest,
/// canonical Prolly cut rules, summary counts, and strict entry-name ordering.
///
/// # Errors
///
/// Returns [`FormatError::TreeDepthExceeded`] if `max_depth == 0` or nesting
/// exceeds `max_depth`, [`FormatError::TreeNodeLimitExceeded`] if the
/// materialized tree exceeds [`DEFAULT_MAX_TREE_NODES`], or any verification
/// error from [`load_dir_items`].
pub fn tree_load<F>(fetch: &mut F, root_id: &Digest, max_depth: usize) -> Result<Node, FormatError>
where
    F: FnMut(&Digest) -> Option<Vec<u8>>,
{
    tree_load_bounded(fetch, root_id, max_depth, DEFAULT_MAX_TREE_NODES)
}

/// Returns whether a file entry's declared `size` is consistent with its
/// [`ContentRef`] variant under a chunker's `min_chunk_size`.
///
/// Files with `size <= min_chunk_size` must use [`ContentRef::Inline`]; larger
/// files must use [`ContentRef::Chunked`].
#[must_use]
pub const fn file_entry_consistent(size: u64, content: &ContentRef, min_chunk_size: usize) -> bool {
    let min = min_chunk_size as u64;
    match content {
        ContentRef::Inline(_) => size <= min,
        ContentRef::Chunked(_) => size > min,
    }
}

/// Returns whether a file entry's declared `size` is consistent with its
/// [`ContentRef`] variant under the production chunker profile (`min = 256 KiB`).
#[must_use]
pub fn file_entry_consistent_production(size: u64, content: &ContentRef) -> bool {
    file_entry_consistent(size, content, ChunkerProfile::production().min())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use terrane_core::base::Digest;

    use super::*;
    use crate::node::{encode_node, node_id};
    use crate::tree_id::{root_id, summary, tree_depth, written_nodes};

    fn insert_node(store: &mut BTreeMap<Digest, Vec<u8>>, node: &StoredNode) -> Digest {
        let Ok(bytes) = encode_node(node) else {
            panic!("encode node");
        };
        let Ok(id) = node_id(node) else {
            panic!("node id");
        };
        store.insert(id, bytes);
        id
    }

    #[test]
    fn round_trip_multi_level_directory() {
        let entries: Vec<(Vec<u8>, Node)> = (0..300)
            .map(|i| {
                (
                    format!("f{i:03}").into_bytes(),
                    Node::Symlink(b"target".to_vec()),
                )
            })
            .collect();
        let tree = Node::Dir(entries);
        let Ok(root) = root_id(&tree) else {
            panic!("root id");
        };
        let Ok(objects) = written_nodes(&tree) else {
            panic!("written nodes");
        };
        let store: BTreeMap<Digest, Vec<u8>> =
            objects.into_iter().map(|o| (o.id, o.body)).collect();

        let loaded = tree_load(&mut |id| store.get(id).cloned(), &root, tree_depth(&tree));
        assert_eq!(loaded, Ok(tree));
    }

    #[test]
    fn rejects_single_child_inner_root() {
        let mut store = BTreeMap::new();
        let leaf = StoredNode::Leaf(vec![(b"a".to_vec(), StoredEntry::Symlink(b"x".to_vec()))]);
        insert_node(&mut store, &leaf);
        let Ok(child) = summary(&leaf) else {
            panic!("summary");
        };
        let bad_root = StoredNode::Inner {
            level: 1,
            children: vec![child],
        };
        let root_digest = insert_node(&mut store, &bad_root);

        let err = tree_load(&mut |id| store.get(id).cloned(), &root_digest, 4);
        assert_eq!(
            err,
            Err(FormatError::NonCanonicalTree {
                reason: "inner root must have at least two children"
            })
        );
    }

    #[test]
    fn rejects_empty_non_root_leaf_and_zero_count() {
        let mut store = BTreeMap::new();
        let empty_leaf = StoredNode::Leaf(vec![]);
        let valid_leaf =
            StoredNode::Leaf(vec![(b"a".to_vec(), StoredEntry::Symlink(b"x".to_vec()))]);
        insert_node(&mut store, &empty_leaf);
        insert_node(&mut store, &valid_leaf);
        let Ok(c0) = summary(&empty_leaf) else {
            panic!("summary");
        };
        let Ok(c1) = summary(&valid_leaf) else {
            panic!("summary");
        };
        let bad_root = StoredNode::Inner {
            level: 1,
            children: vec![c0.clone(), c1.clone()],
        };
        assert!(encode_node(&bad_root).is_err());

        // Inject raw CBOR bypassing encode_node to verify tree_load rejects it too.
        let raw_cbor = terrane_cbor::CborValue::Array(vec![
            terrane_cbor::CborValue::Uint(1),
            terrane_cbor::CborValue::Array(vec![
                terrane_cbor::CborValue::Array(vec![
                    terrane_cbor::CborValue::Bytes(c0.last_name),
                    terrane_cbor::CborValue::Bytes(c0.id.as_bytes().to_vec()),
                    terrane_cbor::CborValue::Uint(0),
                ]),
                terrane_cbor::CborValue::Array(vec![
                    terrane_cbor::CborValue::Bytes(c1.last_name),
                    terrane_cbor::CborValue::Bytes(c1.id.as_bytes().to_vec()),
                    terrane_cbor::CborValue::Uint(c1.count),
                ]),
            ]),
        ]);
        let Ok(raw_bytes) = terrane_cbor::encode(&raw_cbor) else {
            panic!("raw cbor encode");
        };
        let root_digest = object_id(Kind::Node, &raw_bytes);
        store.insert(root_digest, raw_bytes);

        let err = tree_load(&mut |id| store.get(id).cloned(), &root_digest, 4);
        assert!(err.is_err());
    }

    #[test]
    fn rejects_non_canonical_split_without_boundary_cut() {
        // Find two adjacent names where the first does NOT trigger a level-0 natural cut.
        let mut a = b"a000".to_vec();
        let mut idx = 0u32;
        while production_ends(0, &a) {
            idx += 1;
            a = format!("a{idx:03}").into_bytes();
        }
        let b = b"zzzz".to_vec();

        let mut store = BTreeMap::new();
        let leaf0 = StoredNode::Leaf(vec![(a, StoredEntry::Symlink(b"1".to_vec()))]);
        let leaf1 = StoredNode::Leaf(vec![(b, StoredEntry::Symlink(b"2".to_vec()))]);
        insert_node(&mut store, &leaf0);
        insert_node(&mut store, &leaf1);
        let Ok(c0) = summary(&leaf0) else {
            panic!("summary");
        };
        let Ok(c1) = summary(&leaf1) else {
            panic!("summary");
        };
        let root = StoredNode::Inner {
            level: 1,
            children: vec![c0, c1],
        };
        let root_digest = insert_node(&mut store, &root);

        let err = tree_load(&mut |id| store.get(id).cloned(), &root_digest, 4);
        assert_eq!(
            err,
            Err(FormatError::NonCanonicalTree {
                reason: "non-final node closed without natural or forced cut"
            })
        );
    }

    #[test]
    fn rejects_interior_natural_cut_in_single_leaf() {
        // Find a name that DOES trigger a level-0 natural cut.
        let mut cut_name = Vec::new();
        for i in 0..10_000u32 {
            let candidate = format!("a{i:04}").into_bytes();
            if production_ends(0, &candidate) {
                cut_name = candidate;
                break;
            }
        }
        assert!(!cut_name.is_empty());

        let mut store = BTreeMap::new();
        let bad_leaf = StoredNode::Leaf(vec![
            (cut_name, StoredEntry::Symlink(b"1".to_vec())),
            (b"zzzz".to_vec(), StoredEntry::Symlink(b"2".to_vec())),
        ]);
        let root_digest = insert_node(&mut store, &bad_leaf);

        let err = tree_load(&mut |id| store.get(id).cloned(), &root_digest, 4);
        assert_eq!(
            err,
            Err(FormatError::NonCanonicalTree {
                reason: "interior item triggers natural Prolly cut"
            })
        );
    }

    #[test]
    fn file_entry_consistency_checks_production_min() {
        let min = ChunkerProfile::production().min() as u64;
        assert!(file_entry_consistent_production(
            0,
            &ContentRef::Inline(Digest::ZERO)
        ));
        assert!(file_entry_consistent_production(
            min,
            &ContentRef::Inline(Digest::ZERO)
        ));
        assert!(!file_entry_consistent_production(
            min + 1,
            &ContentRef::Inline(Digest::ZERO)
        ));
        assert!(!file_entry_consistent_production(
            min,
            &ContentRef::Chunked(Digest::ZERO)
        ));
        assert!(file_entry_consistent_production(
            min + 1,
            &ContentRef::Chunked(Digest::ZERO)
        ));
    }

    #[test]
    fn tree_load_bounded_rejects_shared_dag_explosion() {
        // Pick two sorted names where the first does not trigger a level-0 natural cut.
        let mut left = b"a000".to_vec();
        let mut idx = 0u32;
        while production_ends(0, &left) {
            idx += 1;
            left = format!("a{idx:03}").into_bytes();
        }
        let right = b"zzzz".to_vec();

        // Build a 20-level binary shared-subdirectory DAG from only 21 stored nodes.
        // Expanding the full tree would materialize 2^21 - 1 + 2^20 = 3,145,727 nodes.
        let mut store = BTreeMap::new();
        let bottom = StoredNode::Leaf(vec![(
            b"leaf".to_vec(),
            StoredEntry::Symlink(b"x".to_vec()),
        )]);
        let mut current = insert_node(&mut store, &bottom);
        for _ in 0..20 {
            let level_node = StoredNode::Leaf(vec![
                (left.clone(), StoredEntry::Dir(current)),
                (right.clone(), StoredEntry::Dir(current)),
            ]);
            current = insert_node(&mut store, &level_node);
        }
        assert_eq!(store.len(), 21);

        let err = tree_load_bounded(&mut |id| store.get(id).cloned(), &current, 32, 100);
        assert_eq!(err, Err(FormatError::TreeNodeLimitExceeded { max: 100 }));
    }

    #[test]
    fn tree_load_bounded_enforces_exact_node_budget() {
        let tree = Node::Dir(vec![
            (b"a".to_vec(), Node::Symlink(b"1".to_vec())),
            (
                b"sub".to_vec(),
                Node::Dir(vec![(b"b".to_vec(), Node::Symlink(b"2".to_vec()))]),
            ),
        ]);
        // Total materialized nodes: root dir (1) + "a" (1) + "sub" dir (1) + "b" (1) = 4.
        let Ok(root) = root_id(&tree) else {
            panic!("root id");
        };
        let Ok(objects) = written_nodes(&tree) else {
            panic!("written nodes");
        };
        let store: BTreeMap<Digest, Vec<u8>> =
            objects.into_iter().map(|o| (o.id, o.body)).collect();

        assert_eq!(
            tree_load_bounded(&mut |id| store.get(id).cloned(), &root, 4, 4),
            Ok(tree)
        );
        assert_eq!(
            tree_load_bounded(&mut |id| store.get(id).cloned(), &root, 4, 3),
            Err(FormatError::TreeNodeLimitExceeded { max: 3 })
        );
    }
}
