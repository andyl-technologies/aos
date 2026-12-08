//! Pure tree algebra: `diff`, `apply`, and three-way `merge` (`Terrane.Algebra`).
//!
//! All operations traverse directories in ascending unsigned-byte name order,
//! yielding deterministic component-wise path ordering and never descending
//! into equal subtrees.

use std::cmp::Ordering;

use crate::base::Digest;
use crate::tree::{Node, find_entry};

/// A single difference between two trees (`Terrane.Algebra.Change`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change<D = Digest> {
    /// The new tree has `node` at `path` where the old tree had nothing.
    Added {
        /// Path from the diff root.
        path: Vec<Vec<u8>>,
        /// Added node.
        node: Node<D>,
    },
    /// The old tree had an entry at `path` and the new tree does not.
    Removed {
        /// Path from the diff root.
        path: Vec<Vec<u8>>,
    },
    /// Both trees have differing entries at `path` and at least one is not a directory.
    Changed {
        /// Path from the diff root.
        path: Vec<Vec<u8>>,
        /// Replacement node from the new tree.
        node: Node<D>,
    },
}

/// How [`merge`] resolves diverging non-directory slots (`Terrane.Algebra.Policy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergePolicy {
    /// Resolve every conflict by keeping `ours` whole.
    Ours,
    /// Resolve every conflict by keeping `theirs` whole.
    Theirs,
    /// Refuse the merge and report all conflicting paths in ascending order.
    Fail,
}

#[derive(Debug, Clone, Copy)]
enum Side {
    Ours,
    Theirs,
}

impl Side {
    fn pick<'a, D>(
        self,
        ours: Option<&'a Node<D>>,
        theirs: Option<&'a Node<D>>,
    ) -> Option<&'a Node<D>> {
        match self {
            Self::Ours => ours,
            Self::Theirs => theirs,
        }
    }
}

/// Returns the strictly ascending union of names from two sorted directory entry slices.
fn union_names<'a, D>(
    left: &'a [(Vec<u8>, Node<D>)],
    right: &'a [(Vec<u8>, Node<D>)],
) -> Vec<&'a [u8]> {
    let mut result = Vec::with_capacity(left.len().max(right.len()));
    let mut i = 0;
    let mut j = 0;

    while i < left.len() && j < right.len() {
        let a = left[i].0.as_slice();
        let b = right[j].0.as_slice();
        match a.cmp(b) {
            Ordering::Less => {
                result.push(a);
                i += 1;
            }
            Ordering::Greater => {
                result.push(b);
                j += 1;
            }
            Ordering::Equal => {
                result.push(a);
                i += 1;
                j += 1;
            }
        }
    }

    while i < left.len() {
        result.push(left[i].0.as_slice());
        i += 1;
    }
    while j < right.len() {
        result.push(right[j].0.as_slice());
        j += 1;
    }

    result
}

/// Looks up `name` inside `parent` if `parent` holds a directory.
fn slot<'a, D>(parent: Option<&'a Node<D>>, name: &[u8]) -> Option<&'a Node<D>> {
    match parent {
        Some(Node::Dir(entries)) => find_entry(entries, name),
        _ => None,
    }
}

/// Iteratively compares two optional tree nodes for structural equality without
/// deep call-stack recursion.
fn nodes_equal<D: PartialEq>(left: Option<&Node<D>>, right: Option<&Node<D>>) -> bool {
    let (Some(a), Some(b)) = (left, right) else {
        return left.is_none() && right.is_none();
    };
    let mut stack = vec![(a, b)];
    while let Some((x, y)) = stack.pop() {
        match (x, y) {
            (
                Node::File {
                    executable: e1,
                    size: s1,
                    content: c1,
                },
                Node::File {
                    executable: e2,
                    size: s2,
                    content: c2,
                },
            ) => {
                if e1 != e2 || s1 != s2 || c1 != c2 {
                    return false;
                }
            }
            (Node::Symlink(t1), Node::Symlink(t2)) => {
                if t1 != t2 {
                    return false;
                }
            }
            (Node::Dir(d1), Node::Dir(d2)) => {
                if d1.len() != d2.len() {
                    return false;
                }
                for ((n1, c1), (n2, c2)) in d1.iter().zip(d2.iter()) {
                    if n1 != n2 {
                        return false;
                    }
                    stack.push((c1, c2));
                }
            }
            _ => return false,
        }
    }
    true
}

fn diff_at<D: Clone + PartialEq>(
    prefix: &mut Vec<Vec<u8>>,
    old: Option<&Node<D>>,
    new: Option<&Node<D>>,
    out: &mut Vec<Change<D>>,
) {
    enum Task<'a, D> {
        Visit {
            old: Option<&'a Node<D>>,
            new: Option<&'a Node<D>>,
        },
        PushName(&'a [u8]),
        PopName,
    }

    let mut stack = vec![Task::Visit { old, new }];
    while let Some(task) = stack.pop() {
        match task {
            Task::PushName(name) => prefix.push(name.to_vec()),
            Task::PopName => {
                prefix.pop();
            }
            Task::Visit { old, new } => {
                if nodes_equal(old, new) {
                    continue;
                }

                match (old, new) {
                    (Some(Node::Dir(old_entries)), Some(Node::Dir(new_entries))) => {
                        let names = union_names(old_entries, new_entries);
                        for name in names.into_iter().rev() {
                            stack.push(Task::PopName);
                            stack.push(Task::Visit {
                                old: find_entry(old_entries, name),
                                new: find_entry(new_entries, name),
                            });
                            stack.push(Task::PushName(name));
                        }
                    }
                    (_, None) => out.push(Change::Removed {
                        path: prefix.clone(),
                    }),
                    (None, Some(node)) => out.push(Change::Added {
                        path: prefix.clone(),
                        node: node.clone(),
                    }),
                    (Some(_), Some(node)) => out.push(Change::Changed {
                        path: prefix.clone(),
                        node: node.clone(),
                    }),
                }
            }
        }
    }
}

/// Computes the ordered list of [`Change`] values transforming `old` into `new`
/// (`Terrane.Algebra.diff`).
#[must_use]
pub fn diff<D: Clone + PartialEq>(old: &Node<D>, new: &Node<D>) -> Vec<Change<D>> {
    let mut prefix = Vec::new();
    let mut out = Vec::new();
    diff_at(&mut prefix, Some(old), Some(new), &mut out);
    out
}

/// Replays `changes` sequentially onto `root` (`Terrane.Algebra.apply`).
///
/// Returns `None` if any change is refused by [`Node::put`] or [`Node::remove`].
#[must_use]
pub fn apply<D: Clone>(root: &Node<D>, changes: &[Change<D>]) -> Option<Node<D>> {
    let mut current = root.clone();
    for change in changes {
        current = match change {
            Change::Added { path, node } | Change::Changed { path, node } => {
                current.put(path, node.clone())?
            }
            Change::Removed { path } => current.remove(path)?,
        };
    }
    Some(current)
}

fn conflicts_at<D: PartialEq>(
    prefix: &mut Vec<Vec<u8>>,
    base: Option<&Node<D>>,
    ours: Option<&Node<D>>,
    theirs: Option<&Node<D>>,
    out: &mut Vec<Vec<Vec<u8>>>,
) {
    enum Task<'a, D> {
        Visit {
            base: Option<&'a Node<D>>,
            ours: Option<&'a Node<D>>,
            theirs: Option<&'a Node<D>>,
        },
        PushName(&'a [u8]),
        PopName,
    }

    let mut stack = vec![Task::Visit { base, ours, theirs }];
    while let Some(task) = stack.pop() {
        match task {
            Task::PushName(name) => prefix.push(name.to_vec()),
            Task::PopName => {
                prefix.pop();
            }
            Task::Visit { base, ours, theirs } => {
                if nodes_equal(ours, theirs) || nodes_equal(ours, base) || nodes_equal(theirs, base)
                {
                    continue;
                }

                match (ours, theirs) {
                    (Some(Node::Dir(ours_entries)), Some(Node::Dir(theirs_entries))) => {
                        let names = union_names(ours_entries, theirs_entries);
                        for name in names.into_iter().rev() {
                            stack.push(Task::PopName);
                            stack.push(Task::Visit {
                                base: slot(base, name),
                                ours: find_entry(ours_entries, name),
                                theirs: find_entry(theirs_entries, name),
                            });
                            stack.push(Task::PushName(name));
                        }
                    }
                    _ => out.push(prefix.clone()),
                }
            }
        }
    }
}

/// Returns all conflicting paths between `ours` and `theirs` relative to `base`,
/// in ascending component-wise path order (`Terrane.Algebra.conflicts`).
#[must_use]
pub fn conflicts<D: PartialEq>(
    base: &Node<D>,
    ours: &Node<D>,
    theirs: &Node<D>,
) -> Vec<Vec<Vec<u8>>> {
    let mut prefix = Vec::new();
    let mut out = Vec::new();
    conflicts_at(&mut prefix, Some(base), Some(ours), Some(theirs), &mut out);
    out
}

fn merge_at<D: Clone + PartialEq>(
    side: Side,
    base: Option<&Node<D>>,
    ours: Option<&Node<D>>,
    theirs: Option<&Node<D>>,
) -> Option<Node<D>> {
    struct Frame<'a, D> {
        base: Option<&'a Node<D>>,
        ours_entries: &'a [(Vec<u8>, Node<D>)],
        theirs_entries: &'a [(Vec<u8>, Node<D>)],
        names: Vec<&'a [u8]>,
        next_index: usize,
        merged: Vec<(Vec<u8>, Node<D>)>,
    }

    enum Step<'a, D> {
        Done(Option<Node<D>>),
        Descend(Frame<'a, D>),
    }

    fn eval_slot<'a, D: Clone + PartialEq>(
        side: Side,
        base: Option<&'a Node<D>>,
        ours: Option<&'a Node<D>>,
        theirs: Option<&'a Node<D>>,
    ) -> Step<'a, D> {
        if nodes_equal(ours, theirs) {
            return Step::Done(ours.cloned());
        }
        if nodes_equal(ours, base) {
            return Step::Done(theirs.cloned());
        }
        if nodes_equal(theirs, base) {
            return Step::Done(ours.cloned());
        }

        match (ours, theirs) {
            (Some(Node::Dir(ours_entries)), Some(Node::Dir(theirs_entries))) => {
                let names = union_names(ours_entries, theirs_entries);
                let merged = Vec::with_capacity(names.len());
                Step::Descend(Frame {
                    base,
                    ours_entries,
                    theirs_entries,
                    names,
                    next_index: 0,
                    merged,
                })
            }
            _ => Step::Done(side.pick(ours, theirs).cloned()),
        }
    }

    let mut frames = match eval_slot(side, base, ours, theirs) {
        Step::Done(result) => return result,
        Step::Descend(frame) => vec![frame],
    };

    while let Some(frame) = frames.last_mut() {
        if frame.next_index < frame.names.len() {
            let name = frame.names[frame.next_index];
            frame.next_index += 1;
            let child_base = slot(frame.base, name);
            let child_ours = find_entry(frame.ours_entries, name);
            let child_theirs = find_entry(frame.theirs_entries, name);

            match eval_slot(side, child_base, child_ours, child_theirs) {
                Step::Done(Some(node)) => frame.merged.push((name.to_vec(), node)),
                Step::Done(None) => {}
                Step::Descend(child_frame) => frames.push(child_frame),
            }
        } else {
            let Some(finished) = frames.pop() else {
                break;
            };
            let dir = Node::Dir(finished.merged);
            if let Some(parent) = frames.last_mut() {
                let parent_name = parent.names[parent.next_index - 1];
                parent.merged.push((parent_name.to_vec(), dir));
            } else {
                return Some(dir);
            }
        }
    }

    None
}

/// Performs a three-way merge of `ours` and `theirs` from `base` under `policy`
/// (`Terrane.Algebra.merge`).
///
/// # Errors
///
/// Under [`MergePolicy::Fail`], returns `Err(paths)` containing every
/// conflicting path in ascending component-wise order when at least one
/// conflict exists. Policies [`MergePolicy::Ours`] and [`MergePolicy::Theirs`]
/// never fail.
pub fn merge<D: Clone + PartialEq>(
    policy: MergePolicy,
    base: &Node<D>,
    ours: &Node<D>,
    theirs: &Node<D>,
) -> Result<Node<D>, Vec<Vec<Vec<u8>>>> {
    match policy {
        MergePolicy::Ours => Ok(merge_at(Side::Ours, Some(base), Some(ours), Some(theirs))
            .unwrap_or_else(|| ours.clone())),
        MergePolicy::Theirs => Ok(merge_at(Side::Theirs, Some(base), Some(ours), Some(theirs))
            .unwrap_or_else(|| theirs.clone())),
        MergePolicy::Fail => {
            let found = conflicts(base, ours, theirs);
            if found.is_empty() {
                Ok(merge_at(Side::Ours, Some(base), Some(ours), Some(theirs))
                    .unwrap_or_else(|| ours.clone()))
            } else {
                Err(found)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::ContentRef;

    fn file(byte: u8) -> Node {
        Node::File {
            executable: false,
            size: 1,
            content: ContentRef::Inline(Digest::new([byte; 32])),
        }
    }

    #[test]
    fn apply_diff_reconstructs_target() {
        let a = Node::Dir(vec![
            (b"keep".to_vec(), file(1)),
            (b"old".to_vec(), file(2)),
            (b"sub".to_vec(), Node::Dir(vec![(b"x".to_vec(), file(3))])),
        ]);
        let b = Node::Dir(vec![
            (b"keep".to_vec(), file(1)),
            (b"new".to_vec(), file(4)),
            (b"sub".to_vec(), Node::Dir(vec![(b"x".to_vec(), file(5))])),
        ]);

        let changes = diff(&a, &b);
        assert_eq!(apply(&a, &changes), Some(b));
        assert!(diff(&a, &a).is_empty());
    }

    #[test]
    fn deep_diff_conflicts_and_merge_operate_iteratively() {
        let depth = 256;
        let mut base = file(1);
        let mut ours = file(2);
        let mut theirs = file(3);
        let mut expected_path = Vec::with_capacity(depth);
        for level in (0..depth).rev() {
            let name = format!("d{level}").into_bytes();
            base = Node::Dir(vec![(name.clone(), base)]);
            ours = Node::Dir(vec![(name.clone(), ours)]);
            theirs = Node::Dir(vec![(name, theirs)]);
        }
        for level in 0..depth {
            expected_path.push(format!("d{level}").into_bytes());
        }

        let changes = diff(&base, &ours);
        assert_eq!(
            changes,
            vec![Change::Changed {
                path: expected_path.clone(),
                node: file(2),
            }]
        );
        assert_eq!(apply(&base, &changes), Some(ours.clone()));

        assert_eq!(
            conflicts(&base, &ours, &theirs),
            vec![expected_path.clone()]
        );
        assert_eq!(
            merge(MergePolicy::Fail, &base, &ours, &theirs),
            Err(vec![expected_path])
        );
        assert_eq!(
            merge(MergePolicy::Ours, &base, &ours, &theirs),
            Ok(ours.clone())
        );
        assert_eq!(
            merge(MergePolicy::Theirs, &base, &ours, &theirs),
            Ok(theirs)
        );
    }
}
