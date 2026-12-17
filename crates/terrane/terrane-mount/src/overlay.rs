//! Writable overlayfs upper-directory model, merge, edit walk, and commit
//! (`Terrane.Overlay`).
//!
//! Models both traditional character-device `0:0` whiteouts
//! ([`Special::WHITEOUT`]) and Linux 6.7+ `user.overlay.whiteout` regular
//! 0-byte xwhiteouts ([`Upper::XWhiteout`]), opaque directories
//! (`user.overlay.opaque = "y"`), and fail-closed refusal of non-whiteout
//! special files (other devices, FIFOs, sockets).

use std::collections::BTreeMap;

use terrane_core::base::{ContentRef, Digest, valid_name};
use terrane_core::tree::Node;

/// A non-tree filesystem node encountered in an upper directory
/// (`Terrane.Overlay.Special`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Special {
    /// Character device with `(major, minor)`.
    CharDevice {
        /// Major device number.
        major: u64,
        /// Minor device number.
        minor: u64,
    },
    /// Block device with `(major, minor)`.
    BlockDevice {
        /// Major device number.
        major: u64,
        /// Minor device number.
        minor: u64,
    },
    /// Named pipe (FIFO).
    Fifo,
    /// Unix-domain socket.
    Socket,
}

impl Special {
    /// Traditional overlayfs whiteout: character device `0:0`
    /// (`Terrane.Overlay.Special.whiteout`).
    pub const WHITEOUT: Self = Self::CharDevice { major: 0, minor: 0 };

    /// Returns whether this special node is a character-device `0:0` whiteout.
    #[must_use]
    pub const fn is_whiteout(self) -> bool {
        matches!(self, Self::CharDevice { major: 0, minor: 0 })
    }
}

/// One node read from an overlayfs upper directory (`Terrane.Overlay.Upper`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Upper<D = Digest> {
    /// Regular file with POSIX permission bits, byte size, and content reference.
    File {
        /// File permission bits (owner-execute bit `0o100` determines executability).
        mode: u32,
        /// Logical byte length.
        size: u64,
        /// Content reference for the file's bytes.
        content: ContentRef<D>,
    },
    /// Symbolic link with uninterpreted target bytes.
    Symlink(Vec<u8>),
    /// Directory (`replaces == true` when carrying `overlay.opaque = "y"`).
    Dir {
        /// Whether this directory is opaque (replaces rather than merges with lower).
        replaces: bool,
        /// Unsorted child entries in `readdir` order.
        entries: Layer<D>,
    },
    /// Linux 6.7+ xattr whiteout: 0-byte regular file with `user.overlay.whiteout`
    /// (or `trusted.overlay.whiteout`).
    XWhiteout,
    /// Any special node (including character device `0:0` whiteout).
    Special(Special),
}

impl<D> Drop for Upper<D> {
    fn drop(&mut self) {
        let Self::Dir { entries, .. } = self else {
            return;
        };
        if entries.is_empty() {
            return;
        }
        let mut stack = vec![std::mem::take(entries)];
        while let Some(dir_entries) = stack.pop() {
            for (_, mut child) in dir_entries {
                if let Self::Dir {
                    entries: child_entries,
                    ..
                } = &mut child
                    && !child_entries.is_empty()
                {
                    stack.push(std::mem::take(child_entries));
                }
            }
        }
    }
}

/// Entries of an upper directory in the order returned by `readdir`
/// (`Terrane.Overlay.Layer`).
pub type Layer<D = Digest> = Vec<(Vec<u8>, Upper<D>)>;

/// Returns whether a file permission mode has the owner-execute bit (`0o100`)
/// set (`Terrane.Overlay.executable`).
#[must_use]
pub const fn executable(mode: u32) -> bool {
    (mode / 64) % 2 == 1
}

/// Tree change emitted by one step of the commit walk (`Terrane.Overlay.Change`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change<D = Digest> {
    /// Remove the name and anything below it.
    Remove,
    /// Replace the name with `node`.
    Put(Node<D>),
    /// Ensure a directory exists at the name (keeping an existing lower
    /// directory, or replacing a non-directory/absent slot with an empty one).
    Mkdir,
}

/// One operation emitted by the commit walk (`Terrane.Overlay.Edit`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edit<D = Digest> {
    /// Enclosing directory path from the tree root.
    pub dir: Vec<Vec<u8>>,
    /// Target entry name inside `dir`.
    pub name: Vec<u8>,
    /// Operation to apply to `name`.
    pub change: Change<D>,
}

impl<D> Edit<D> {
    /// Returns the full path (`dir ++ [name]`) modified by this edit.
    #[must_use]
    pub fn path(&self) -> Vec<Vec<u8>> {
        let mut full = self.dir.clone();
        full.push(self.name.clone());
        full
    }
}

fn entries_of<D: Clone>(slot: Option<&Node<D>>) -> Vec<(Vec<u8>, Node<D>)> {
    match slot {
        Some(Node::Dir(entries)) => entries.clone(),
        _ => Vec::new(),
    }
}

/// Iterative O(N log K) merge of `upper` over sorted `base` directory entries
/// using an explicit heap stack and per-directory `BTreeMap`s (zero call-stack
/// recursion and no O(K^2) directory cloning).
fn merged_entries<D: Clone>(
    base: Vec<(Vec<u8>, Node<D>)>,
    upper: &Layer<D>,
) -> Vec<(Vec<u8>, Node<D>)> {
    struct MergeFrame<'a, D> {
        map: BTreeMap<Vec<u8>, Node<D>>,
        upper: &'a Layer<D>,
        cursor: usize,
        name_in_parent: Option<Vec<u8>>,
    }

    let mut stack = vec![MergeFrame {
        map: base.into_iter().collect(),
        upper,
        cursor: 0,
        name_in_parent: None,
    }];

    while let Some(mut frame) = stack.pop() {
        if frame.cursor >= frame.upper.len() {
            let sorted: Vec<(Vec<u8>, Node<D>)> = frame.map.into_iter().collect();
            if let Some(name) = frame.name_in_parent {
                if let Some(parent) = stack.last_mut() {
                    parent.map.insert(name, Node::Dir(sorted));
                }
            } else {
                return sorted;
            }
            continue;
        }

        let (name, node) = &frame.upper[frame.cursor];
        frame.cursor += 1;

        match node {
            Upper::File {
                mode,
                size,
                content,
            } => {
                frame.map.insert(
                    name.clone(),
                    Node::File {
                        executable: executable(*mode),
                        size: *size,
                        content: content.clone(),
                    },
                );
                stack.push(frame);
            }
            Upper::Symlink(target) => {
                frame
                    .map
                    .insert(name.clone(), Node::Symlink(target.clone()));
                stack.push(frame);
            }
            Upper::Dir { replaces, entries } => {
                let child_base: BTreeMap<Vec<u8>, Node<D>> = if *replaces {
                    BTreeMap::new()
                } else {
                    match frame.map.remove(name) {
                        Some(mut existing_node) => {
                            if let Node::Dir(existing) = &mut existing_node {
                                std::mem::take(existing).into_iter().collect()
                            } else {
                                BTreeMap::new()
                            }
                        }
                        None => BTreeMap::new(),
                    }
                };
                let child_name = name.clone();
                stack.push(frame);
                stack.push(MergeFrame {
                    map: child_base,
                    upper: entries,
                    cursor: 0,
                    name_in_parent: Some(child_name),
                });
            }
            Upper::XWhiteout | Upper::Special(_) => {
                frame.map.remove(name);
                stack.push(frame);
            }
        }
    }

    Vec::new()
}

/// Computes what overlayfs presents: `upper` merged over `lower`
/// (`Terrane.Overlay.merged`).
#[must_use]
pub fn merged<D: Clone>(lower: &Node<D>, upper: &Layer<D>) -> Node<D> {
    Node::Dir(merged_entries(entries_of(Some(lower)), upper))
}

/// Produces the ordered commit-walk edits for an upper directory without
/// inspecting the lower tree (`Terrane.Overlay.edits`), using an explicit heap
/// stack so deep directories never overflow the call stack.
#[must_use]
pub fn edits<D: Clone>(upper: &Layer<D>) -> Vec<Edit<D>> {
    struct EditFrame<'a, D> {
        dir: Vec<Vec<u8>>,
        upper: &'a Layer<D>,
        cursor: usize,
    }

    let mut out = Vec::new();
    let mut stack = vec![EditFrame {
        dir: Vec::new(),
        upper,
        cursor: 0,
    }];

    while let Some(mut frame) = stack.pop() {
        if frame.cursor >= frame.upper.len() {
            continue;
        }
        let (name, node) = &frame.upper[frame.cursor];
        frame.cursor += 1;

        match node {
            Upper::File {
                mode,
                size,
                content,
            } => {
                out.push(Edit {
                    dir: frame.dir.clone(),
                    name: name.clone(),
                    change: Change::Put(Node::File {
                        executable: executable(*mode),
                        size: *size,
                        content: content.clone(),
                    }),
                });
                stack.push(frame);
            }
            Upper::Symlink(target) => {
                out.push(Edit {
                    dir: frame.dir.clone(),
                    name: name.clone(),
                    change: Change::Put(Node::Symlink(target.clone())),
                });
                stack.push(frame);
            }
            Upper::Dir {
                replaces: true,
                entries,
            } => {
                out.push(Edit {
                    dir: frame.dir.clone(),
                    name: name.clone(),
                    change: Change::Put(Node::Dir(merged_entries(Vec::new(), entries))),
                });
                stack.push(frame);
            }
            Upper::Dir {
                replaces: false,
                entries,
            } => {
                out.push(Edit {
                    dir: frame.dir.clone(),
                    name: name.clone(),
                    change: Change::Mkdir,
                });
                let mut child_dir = frame.dir.clone();
                child_dir.push(name.clone());
                stack.push(frame);
                stack.push(EditFrame {
                    dir: child_dir,
                    upper: entries,
                    cursor: 0,
                });
            }
            Upper::XWhiteout | Upper::Special(_) => {
                out.push(Edit {
                    dir: frame.dir.clone(),
                    name: name.clone(),
                    change: Change::Remove,
                });
                stack.push(frame);
            }
        }
    }

    out
}

/// Internal `BTreeMap`-backed directory node allowing O(log K) iterative
/// mutation in [`apply_all`] without call-stack recursion or O(K^2) directory
/// clones.
enum MapNode<D> {
    Leaf(Node<D>),
    Dir(BTreeMap<Vec<u8>, Self>),
}

impl<D> Drop for MapNode<D> {
    fn drop(&mut self) {
        let Self::Dir(map) = self else {
            return;
        };
        if map.is_empty() {
            return;
        }
        let mut stack = vec![std::mem::take(map)];
        while let Some(dir_map) = stack.pop() {
            for (_, mut child) in dir_map {
                if let Self::Dir(child_map) = &mut child
                    && !child_map.is_empty()
                {
                    stack.push(std::mem::take(child_map));
                }
            }
        }
    }
}

fn node_to_map<D>(root: Node<D>) -> MapNode<D> {
    enum Step<D> {
        Expand(Option<Vec<u8>>, Node<D>),
        FinishDir(Option<Vec<u8>>, usize),
    }

    let mut stack = vec![Step::Expand(None, root)];
    let mut results: Vec<(Option<Vec<u8>>, MapNode<D>)> = Vec::new();

    while let Some(step) = stack.pop() {
        match step {
            Step::Expand(key, mut node) => {
                if let Node::Dir(children) = &mut node {
                    let drained = std::mem::take(children);
                    let count = drained.len();
                    stack.push(Step::FinishDir(key, count));
                    for (child_name, child_node) in drained.into_iter().rev() {
                        stack.push(Step::Expand(Some(child_name), child_node));
                    }
                } else {
                    results.push((key, MapNode::Leaf(node)));
                }
            }
            Step::FinishDir(key, count) => {
                let split_at = results.len().saturating_sub(count);
                let mut map = BTreeMap::new();
                for (child_key, child_val) in results.drain(split_at..) {
                    if let Some(name) = child_key {
                        map.insert(name, child_val);
                    }
                }
                results.push((key, MapNode::Dir(map)));
            }
        }
    }

    results
        .into_iter()
        .next()
        .map(|(_, node)| node)
        .unwrap_or_else(|| MapNode::Dir(BTreeMap::new()))
}

fn map_to_node<D>(root: MapNode<D>) -> Node<D> {
    enum Step<D> {
        Expand(Option<Vec<u8>>, MapNode<D>),
        FinishDir(Option<Vec<u8>>, usize),
    }

    let mut stack = vec![Step::Expand(None, root)];
    let mut results: Vec<(Option<Vec<u8>>, Node<D>)> = Vec::new();

    while let Some(step) = stack.pop() {
        match step {
            Step::Expand(key, mut node) => match &mut node {
                MapNode::Dir(map) => {
                    let drained = std::mem::take(map);
                    let count = drained.len();
                    stack.push(Step::FinishDir(key, count));
                    for (child_name, child_node) in drained.into_iter().rev() {
                        stack.push(Step::Expand(Some(child_name), child_node));
                    }
                }
                MapNode::Leaf(leaf) => {
                    results.push((key, std::mem::replace(leaf, Node::empty_dir())));
                }
            },
            Step::FinishDir(key, count) => {
                let split_at = results.len().saturating_sub(count);
                let mut entries = Vec::with_capacity(count);
                for (child_key, child_val) in results.drain(split_at..) {
                    if let Some(name) = child_key {
                        entries.push((name, child_val));
                    }
                }
                results.push((key, Node::Dir(entries)));
            }
        }
    }

    results
        .into_iter()
        .next()
        .map(|(_, node)| node)
        .unwrap_or_else(Node::empty_dir)
}

fn apply_edit_in_place<D: Clone>(root: &mut BTreeMap<Vec<u8>, MapNode<D>>, edit: &Edit<D>) {
    let mut cur = root;
    for step in &edit.dir {
        match cur.get_mut(step) {
            Some(MapNode::Dir(children)) => cur = children,
            _ => return,
        }
    }

    match &edit.change {
        Change::Remove => {
            cur.remove(&edit.name);
        }
        Change::Put(node) => {
            cur.insert(edit.name.clone(), node_to_map(node.clone()));
        }
        Change::Mkdir => {
            let keep_existing_dir = matches!(cur.get(&edit.name), Some(MapNode::Dir(_)));
            if !keep_existing_dir {
                cur.insert(edit.name.clone(), MapNode::Dir(BTreeMap::new()));
            }
        }
    }
}

/// Applies a slice of [`Edit`]s in order to a directory's entries
/// (`Terrane.Overlay.applyAll`) iteratively in O((K + M) log K) time.
#[must_use]
pub fn apply_all<D: Clone>(
    edit_list: &[Edit<D>],
    entries: Vec<(Vec<u8>, Node<D>)>,
) -> Vec<(Vec<u8>, Node<D>)> {
    let mut root_map_node = node_to_map(Node::Dir(entries));
    let mut root_map = match &mut root_map_node {
        MapNode::Dir(map) => std::mem::take(map),
        MapNode::Leaf(_) => BTreeMap::new(),
    };
    for edit in edit_list {
        apply_edit_in_place(&mut root_map, edit);
    }
    let mut out_node = map_to_node(MapNode::Dir(root_map));
    match &mut out_node {
        Node::Dir(out) => std::mem::take(out),
        _ => Vec::new(),
    }
}

/// Returns the paths of every non-whiteout special node at any depth in
/// `upper`, including inside opaque directories (`Terrane.Overlay.unsupported`),
/// using an explicit heap stack.
#[must_use]
pub fn unsupported<D>(upper: &Layer<D>) -> Vec<Vec<Vec<u8>>> {
    struct ScanFrame<'a, D> {
        parent: Vec<Vec<u8>>,
        layer: &'a Layer<D>,
        cursor: usize,
    }

    let mut out = Vec::new();
    let mut stack = vec![ScanFrame {
        parent: Vec::new(),
        layer: upper,
        cursor: 0,
    }];

    while let Some(mut frame) = stack.pop() {
        if frame.cursor >= frame.layer.len() {
            continue;
        }
        let (name, node) = &frame.layer[frame.cursor];
        frame.cursor += 1;

        let mut path = frame.parent.clone();
        path.push(name.clone());
        match node {
            Upper::Special(kind) if !kind.is_whiteout() => {
                out.push(path);
                stack.push(frame);
            }
            Upper::Dir { entries, .. } => {
                stack.push(frame);
                stack.push(ScanFrame {
                    parent: path,
                    layer: entries,
                    cursor: 0,
                });
            }
            Upper::File { .. } | Upper::Symlink(_) | Upper::XWhiteout | Upper::Special(_) => {
                stack.push(frame);
            }
        }
    }

    out
}

/// Commits `upper` over `lower`, returning the merged tree or the complete list
/// of unsupported special-node paths (`Terrane.Overlay.commit`).
///
/// # Errors
///
/// Returns `Err(paths)` if `upper` contains any non-whiteout special file.
pub fn commit<D: Clone>(lower: &Node<D>, upper: &Layer<D>) -> Result<Node<D>, Vec<Vec<Vec<u8>>>> {
    let refused = unsupported(upper);
    if !refused.is_empty() {
        return Err(refused);
    }
    let edit_list = edits(upper);
    Ok(Node::Dir(apply_all(&edit_list, entries_of(Some(lower)))))
}

/// Returns whether every entry name in `upper` at every depth satisfies
/// [`valid_name`] (`Terrane.Overlay.wellNamedIn`).
#[must_use]
pub fn well_named<D>(upper: &Layer<D>) -> bool {
    let mut stack: Vec<&Layer<D>> = vec![upper];
    while let Some(layer) = stack.pop() {
        for (name, node) in layer {
            if !valid_name(name) {
                return false;
            }
            if let Upper::Dir { entries, .. } = node {
                stack.push(entries);
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deeply_nested_overlay_merge_edits_and_commit_do_not_overflow_stack() {
        let depth = 1500;
        let mut upper_layer: Layer<u64> = vec![(
            b"leaf.txt".to_vec(),
            Upper::File {
                mode: 0o644,
                size: 4,
                content: ContentRef::Inline(1),
            },
        )];
        for _ in 0..depth {
            upper_layer = vec![(
                b"d".to_vec(),
                Upper::Dir {
                    replaces: false,
                    entries: upper_layer,
                },
            )];
        }

        let lower = Node::<u64>::empty_dir();
        let merged_tree = merged(&lower, &upper_layer);
        let committed_tree = commit(&lower, &upper_layer)
            .unwrap_or_else(|e| panic!("unexpected unsupported nodes: {e:?}"));
        assert_eq!(merged_tree, committed_tree);
        assert!(unsupported(&upper_layer).is_empty());
    }

    #[test]
    fn dropping_very_deep_upper_tree_does_not_overflow_stack() {
        let mut node: Upper<u64> = Upper::Symlink(b"leaf".to_vec());
        for _ in 0..20_000 {
            node = Upper::Dir {
                replaces: false,
                entries: vec![(b"d".to_vec(), node)],
            };
        }
        drop(node);
    }
}
