//! Canonical filesystem trees and path edits (`Terrane.Tree`).
//!
//! A tree is a [`Node`]. A directory stores `(name, node)` pairs as raw byte
//! names so non-canonical inputs can be represented and explicitly rejected by
//! [`Node::is_canonical`]. A directory is canonical when every entry name
//! satisfies [`valid_name`], names are strictly ascending by unsigned byte
//! order, and every child node is canonical.

use crate::base::{ContentRef, Digest, valid_name};

/// A filesystem tree node (`Terrane.Node`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node<D = Digest> {
    /// A regular file.
    File {
        /// Whether the executable bit is set.
        executable: bool,
        /// File size in bytes.
        size: u64,
        /// Inline chunk or chunked manifest content reference.
        content: ContentRef<D>,
    },
    /// A symbolic link holding uninterpreted target bytes.
    Symlink(Vec<u8>),
    /// A directory holding `(entry_name, child_node)` entries.
    Dir(Vec<(Vec<u8>, Node<D>)>),
}

impl<D> Drop for Node<D> {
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

impl<D> Node<D> {
    /// Returns an empty canonical directory node.
    #[must_use]
    pub fn empty_dir() -> Self {
        Self::Dir(Vec::new())
    }

    /// Returns whether this tree is canonical at every depth (`Terrane.Tree.canonical`).
    ///
    /// Uses an explicit heap stack to avoid call-stack overflow on deep trees.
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

    /// Returns the immediate child entry named `name` if `self` is a directory containing it.
    #[must_use]
    pub fn child(&self, name: &[u8]) -> Option<&Self> {
        match self {
            Self::Dir(entries) => find_entry(entries, name),
            Self::File { .. } | Self::Symlink(_) => None,
        }
    }

    /// Looks up the node at `path` descending from `self` (`Terrane.Tree.lookup`).
    ///
    /// An empty path returns `Some(self)`. Symlinks are leaf nodes and are never
    /// dereferenced.
    #[must_use]
    pub fn lookup<S: AsRef<[u8]>>(&self, path: &[S]) -> Option<&Self> {
        let mut current = self;
        for component in path {
            current = current.child(component.as_ref())?;
        }
        Some(current)
    }

    /// Writes `new` at `path`, replacing any existing node (`Terrane.Tree.put`).
    ///
    /// An empty path replaces the root. Otherwise every component on `path`
    /// must satisfy [`valid_name`], and every proper prefix of `path` must
    /// already hold a directory. Returns `None` on refusal. Runs iteratively
    /// to avoid call-stack overflow on deep paths.
    #[must_use]
    pub fn put<S: AsRef<[u8]>>(&self, path: &[S], new: Self) -> Option<Self>
    where
        D: Clone,
    {
        if path.is_empty() {
            return Some(new);
        }

        let mut frames = Vec::with_capacity(path.len());
        let mut current = self;
        for (idx, component) in path.iter().enumerate() {
            let Self::Dir(entries) = current else {
                return None;
            };
            let name = component.as_ref();
            if !valid_name(name) {
                return None;
            }
            frames.push((entries.as_slice(), name));
            if idx + 1 < path.len() {
                current = find_entry(entries, name)?;
            }
        }

        let mut rebuilt = new;
        while let Some((entries, name)) = frames.pop() {
            rebuilt = Self::Dir(insert_entry(entries, name, rebuilt));
        }
        Some(rebuilt)
    }

    /// Deletes the entry at `path` and everything beneath it (`Terrane.Tree.remove`).
    ///
    /// Refuses the empty path (the root cannot be removed) and any path that
    /// does not exist. Runs iteratively to avoid call-stack overflow on deep
    /// paths.
    #[must_use]
    pub fn remove<S: AsRef<[u8]>>(&self, path: &[S]) -> Option<Self>
    where
        D: Clone,
    {
        if path.is_empty() {
            return None;
        }

        let mut frames = Vec::with_capacity(path.len());
        let mut current = self;
        for (idx, component) in path.iter().enumerate() {
            let Self::Dir(entries) = current else {
                return None;
            };
            let name = component.as_ref();
            let next = find_entry(entries, name)?;
            frames.push((entries.as_slice(), name));
            if idx + 1 < path.len() {
                current = next;
            }
        }

        let (leaf_entries, leaf_name) = frames.pop()?;
        let mut rebuilt = Self::Dir(erase_entry(leaf_entries, leaf_name));
        while let Some((entries, name)) = frames.pop() {
            rebuilt = Self::Dir(insert_entry(entries, name, rebuilt));
        }
        Some(rebuilt)
    }
}

/// Finds the first entry matching `name` in `entries`.
pub(crate) fn find_entry<'a, D>(
    entries: &'a [(Vec<u8>, Node<D>)],
    name: &[u8],
) -> Option<&'a Node<D>> {
    entries
        .iter()
        .find(|(entry_name, _)| entry_name.as_slice() == name)
        .map(|(_, node)| node)
}

/// Inserts or replaces `(name, node)` while maintaining ascending name order.
pub(crate) fn insert_entry<D: Clone>(
    entries: &[(Vec<u8>, Node<D>)],
    name: &[u8],
    node: Node<D>,
) -> Vec<(Vec<u8>, Node<D>)> {
    let mut out = Vec::with_capacity(entries.len() + 1);
    let mut inserted = false;

    for (entry_name, entry_node) in entries {
        if !inserted {
            match name.cmp(entry_name.as_slice()) {
                std::cmp::Ordering::Less => {
                    out.push((name.to_vec(), node.clone()));
                    out.push((entry_name.clone(), entry_node.clone()));
                    inserted = true;
                }
                std::cmp::Ordering::Equal => {
                    out.push((name.to_vec(), node.clone()));
                    inserted = true;
                }
                std::cmp::Ordering::Greater => {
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

/// Removes all entries matching `name` while preserving the order of remaining entries.
pub(crate) fn erase_entry<D: Clone>(
    entries: &[(Vec<u8>, Node<D>)],
    name: &[u8],
) -> Vec<(Vec<u8>, Node<D>)> {
    entries
        .iter()
        .filter(|(entry_name, _)| entry_name.as_slice() != name)
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_file(size: u64) -> Node {
        Node::File {
            executable: false,
            size,
            content: ContentRef::Inline(Digest::ZERO),
        }
    }

    #[test]
    fn put_lookup_remove_keep_canonical() {
        let root = Node::empty_dir();
        let Some(root) = root.put(&[b"b".as_slice()], dummy_file(1)) else {
            panic!("put b");
        };
        let Some(root) = root.put(&[b"a".as_slice()], Node::empty_dir()) else {
            panic!("put a");
        };
        let Some(root) = root.put(&[b"a".as_slice(), b"x".as_slice()], dummy_file(2)) else {
            panic!("put a/x");
        };

        assert!(root.is_canonical());
        assert_eq!(
            root.lookup(&[b"a".as_slice(), b"x".as_slice()]),
            Some(&dummy_file(2))
        );
        assert_eq!(
            root.put(&[b"missing".as_slice(), b"y".as_slice()], dummy_file(3)),
            None
        );
        assert_eq!(root.put(&[b"..".as_slice()], dummy_file(3)), None);
        assert_eq!(root.remove::<&[u8]>(&[]), None);

        let Some(removed) = root.remove(&[b"a".as_slice(), b"x".as_slice()]) else {
            panic!("remove a/x");
        };
        assert!(removed.is_canonical());
        assert_eq!(removed.lookup(&[b"a".as_slice(), b"x".as_slice()]), None);
        assert_eq!(removed.lookup(&[b"a".as_slice()]), Some(&Node::empty_dir()));
    }

    #[test]
    fn deep_put_and_remove_operate_iteratively() {
        let depth = 256;
        let mut root = Node::empty_dir();
        let mut path: Vec<Vec<u8>> = Vec::with_capacity(depth);
        for level in 0..depth {
            path.push(format!("d{level}").into_bytes());
            let Some(next) = root.put(&path, Node::empty_dir()) else {
                panic!("put dir at level {level}");
            };
            root = next;
        }
        path.push(b"leaf".to_vec());
        let Some(with_leaf) = root.put(&path, dummy_file(9)) else {
            panic!("put deep leaf");
        };
        assert!(with_leaf.is_canonical());
        assert_eq!(with_leaf.lookup(&path), Some(&dummy_file(9)));

        let Some(without_leaf) = with_leaf.remove(&path) else {
            panic!("remove deep leaf");
        };
        assert!(without_leaf.is_canonical());
        assert_eq!(without_leaf.lookup(&path), None);
    }

    #[test]
    fn dropping_very_deep_node_tree_does_not_overflow_stack() {
        let mut root = dummy_file(1);
        for _ in 0..20_000 {
            root = Node::Dir(vec![(b"d".to_vec(), root)]);
        }
        drop(root);
    }
}
