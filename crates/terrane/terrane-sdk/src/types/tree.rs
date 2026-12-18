//! Canonical filesystem tree data model ([`TreeNode`] and [`TreeEntry`]).
//!
//! Represents Terrane's deterministic, content-addressed directory tree
//! without exposing internal `terrane-core` or `terrane-format` types.
//! Directories store entries sorted strictly ascending by byte name; regular
//! files reference their content via opaque [`BlobId`]; symlinks store raw
//! POSIX target bytes.

use std::collections::BTreeMap;

use terrane_core::base::valid_name;
use terrane_core::tree::Node;
use terrane_format::tree_id::root_id;

use crate::error::{Error, ErrorKind, Result};
use crate::types::ids::{BlobId, TreeId};
use crate::types::naming::EntryPath;

/// One named child inside a [`TreeNode::Dir`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TreeEntry {
    /// Entry name bytes (valid POSIX single path component, no `/` or NUL).
    pub name: Vec<u8>,
    /// Child node at `name`.
    pub node: TreeNode,
}

impl TreeEntry {
    /// Constructs a validated [`TreeEntry`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `name` is empty, `.`, `..`,
    /// longer than 255 bytes, or contains `/` or NUL bytes.
    pub fn new(name: impl Into<Vec<u8>>, node: TreeNode) -> Result<Self> {
        let name = name.into();
        if !valid_name(&name) {
            return Err(Error::invalid_input(format!(
                "invalid tree entry name `{}`",
                String::from_utf8_lossy(&name)
            )));
        }
        Ok(Self { name, node })
    }

    /// Returns the entry name as UTF-8 when valid.
    #[must_use]
    pub fn name_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.name).ok()
    }
}

/// Canonical filesystem tree node (directory, regular file, or symbolic link).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TreeNode {
    /// Directory containing child entries in strictly ascending byte-name order.
    Dir {
        /// Canonical sorted child entries.
        entries: Vec<TreeEntry>,
    },
    /// Regular file referencing content stored via [`BlobId`].
    File {
        /// Whether the file carries the executable permission bit (`0o555` vs `0o444`).
        executable: bool,
        /// Logical uncompressed byte length of the file.
        size: u64,
        /// Opaque content reference (`Inline` chunk or `Chunked` manifest).
        blob_id: BlobId,
    },
    /// Symbolic link storing verbatim POSIX target bytes.
    Symlink {
        /// Raw symlink target path bytes (must be non-empty and NUL-free).
        target: Vec<u8>,
    },
}

impl TreeNode {
    /// Returns an empty canonical directory node.
    #[must_use]
    pub const fn empty_dir() -> Self {
        Self::Dir {
            entries: Vec::new(),
        }
    }

    /// Constructs a canonical [`TreeNode::Dir`], validating entry names and
    /// sorting children strictly ascending while rejecting duplicate names.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if any entry name is invalid, if
    /// duplicate entry names occur, or if any child node is non-canonical.
    pub fn dir(entries: Vec<TreeEntry>) -> Result<Self> {
        let mut sorted: BTreeMap<Vec<u8>, TreeNode> = BTreeMap::new();
        for entry in entries {
            if !valid_name(&entry.name) {
                return Err(Error::invalid_input(format!(
                    "invalid directory entry name `{}`",
                    String::from_utf8_lossy(&entry.name)
                )));
            }
            if !entry.node.is_canonical() {
                return Err(Error::invalid_input(format!(
                    "non-canonical child node at `{}`",
                    String::from_utf8_lossy(&entry.name)
                )));
            }
            if sorted.insert(entry.name, entry.node).is_some() {
                return Err(Error::invalid_input("duplicate directory entry name"));
            }
        }
        Ok(Self::Dir {
            entries: sorted
                .into_iter()
                .map(|(name, node)| TreeEntry { name, node })
                .collect(),
        })
    }

    /// Constructs a regular file node.
    #[must_use]
    pub const fn file(executable: bool, size: u64, blob_id: BlobId) -> Self {
        Self::File {
            executable,
            size,
            blob_id,
        }
    }

    /// Constructs a validated symbolic link node.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `target` is empty or contains NUL bytes.
    pub fn symlink(target: impl Into<Vec<u8>>) -> Result<Self> {
        let target = target.into();
        if target.is_empty() || target.contains(&0) {
            return Err(Error::invalid_input(
                "symlink target must be non-empty and contain no NUL bytes",
            ));
        }
        Ok(Self::Symlink { target })
    }

    /// Returns `true` when this node is a directory.
    #[must_use]
    pub const fn is_dir(&self) -> bool {
        matches!(self, Self::Dir { .. })
    }

    /// Returns `true` when this node is a regular file.
    #[must_use]
    pub const fn is_file(&self) -> bool {
        matches!(self, Self::File { .. })
    }

    /// Returns `true` when this node is a symbolic link.
    #[must_use]
    pub const fn is_symlink(&self) -> bool {
        matches!(self, Self::Symlink { .. })
    }

    /// Returns the sorted child entries when this node is a directory.
    #[must_use]
    pub fn entries(&self) -> Option<&[TreeEntry]> {
        match self {
            Self::Dir { entries } => Some(entries),
            Self::File { .. } | Self::Symlink { .. } => None,
        }
    }

    /// Looks up an immediate child by exact byte name when this node is a directory.
    #[must_use]
    pub fn child(&self, name: &[u8]) -> Option<&Self> {
        let entries = self.entries()?;
        entries
            .binary_search_by(|e| e.name.as_slice().cmp(name))
            .ok()
            .map(|idx| &entries[idx].node)
    }

    /// Resolves a relative [`EntryPath`] descending from this node.
    #[must_use]
    pub fn lookup(&self, path: &EntryPath) -> Option<&Self> {
        let mut current = self;
        for component in path.components() {
            current = current.child(component.as_bytes())?;
        }
        Some(current)
    }

    /// Returns `true` when this node satisfies Terrane's canonical tree invariants
    /// (valid entry names, strictly sorted unique directory children, valid symlink targets).
    #[must_use]
    pub fn is_canonical(&self) -> bool {
        self.to_core().is_canonical()
    }

    /// Computes the canonical Prolly-tree root [`TreeId`] for this node.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if the tree is non-canonical or
    /// exceeds encoding limits.
    pub fn tree_id(&self) -> Result<TreeId> {
        let core = self.to_core();
        let digest = root_id(&core).map_err(|err| {
            Error::new(
                ErrorKind::InvalidInput,
                format!("compute canonical tree ID: {err}"),
            )
            .with_operation("tree_id")
        })?;
        Ok(TreeId::from_core(digest))
    }

    /// Counts all regular files recursively under this node.
    #[must_use]
    pub fn file_count(&self) -> u64 {
        let mut count = 0u64;
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            match node {
                Self::File { .. } => count = count.saturating_add(1),
                Self::Dir { entries } => {
                    for entry in entries {
                        stack.push(&entry.node);
                    }
                }
                Self::Symlink { .. } => {}
            }
        }
        count
    }

    /// Sums logical byte sizes of all regular files recursively under this node.
    #[must_use]
    pub fn total_file_bytes(&self) -> u64 {
        let mut total = 0u64;
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            match node {
                Self::File { size, .. } => total = total.saturating_add(*size),
                Self::Dir { entries } => {
                    for entry in entries {
                        stack.push(&entry.node);
                    }
                }
                Self::Symlink { .. } => {}
            }
        }
        total
    }

    #[allow(dead_code)]
    pub(crate) fn from_core(node: Node) -> Self {
        Self::from_core_ref(&node)
    }

    pub(crate) fn from_core_ref(node: &Node) -> Self {
        match node {
            Node::Dir(entries) => Self::Dir {
                entries: entries
                    .iter()
                    .map(|(name, child)| TreeEntry {
                        name: name.clone(),
                        node: Self::from_core_ref(child),
                    })
                    .collect(),
            },
            Node::File {
                executable,
                size,
                content,
            } => Self::File {
                executable: *executable,
                size: *size,
                blob_id: BlobId::from_core(*content),
            },
            Node::Symlink(target) => Self::Symlink {
                target: target.clone(),
            },
        }
    }

    pub(crate) fn to_core(&self) -> Node {
        match self {
            Self::Dir { entries } => Node::Dir(
                entries
                    .iter()
                    .map(|entry| (entry.name.clone(), entry.node.to_core()))
                    .collect(),
            ),
            Self::File {
                executable,
                size,
                blob_id,
            } => Node::File {
                executable: *executable,
                size: *size,
                content: blob_id.to_core(),
            },
            Self::Symlink { target } => Node::Symlink(target.clone()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ids::ObjectKind;

    #[test]
    fn tree_node_dir_sorts_entries_and_rejects_duplicates() {
        let blob = BlobId::inline(ObjectKind::Chunk.digest_of(b"abc"));
        let e1 = TreeEntry::new(b"z.txt", TreeNode::file(false, 3, blob))
            .unwrap_or_else(|e| panic!("{e}"));
        let e2 = TreeEntry::new(b"a.txt", TreeNode::file(true, 3, blob))
            .unwrap_or_else(|e| panic!("{e}"));
        let dir = TreeNode::dir(vec![e1.clone(), e2.clone()]).unwrap_or_else(|e| panic!("{e}"));
        assert!(dir.is_canonical());
        assert_eq!(dir.file_count(), 2);
        assert_eq!(dir.total_file_bytes(), 6);
        let entries = dir.entries().unwrap_or(&[]);
        assert_eq!(entries[0].name, b"a.txt");
        assert_eq!(entries[1].name, b"z.txt");
        assert!(dir.child(b"a.txt").is_some());
        assert!(dir.tree_id().is_ok());

        // Duplicate names fail closed.
        let dup = TreeNode::dir(vec![e1.clone(), e1]);
        assert!(dup.is_err());
    }
}
