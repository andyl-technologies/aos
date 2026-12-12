//! Surfaces, views, confined path resolution, and reader/writer modes
//! (`Terrane.Surface`).
//!
//! A [`View`] narrows a tree to a subdirectory. [`View::resolve`] confines
//! every path lookup to that subdirectory: `..` clamps at the view root,
//! absolute symbolic links rebase to the view root, and at most [`MAX_LINKS`]
//! (40) symbolic links are followed.

use std::collections::VecDeque;

use terrane_core::base::Digest;
use terrane_core::tree::Node;

/// Maximum number of symbolic links followed in a single path resolution
/// (`Terrane.Surface.maxLinks`).
pub const MAX_LINKS: usize = 40;

/// Current-directory path component (`.`).
pub const DOT: &[u8] = b".";

/// Parent-directory path component (`..`).
pub const DOT_DOT: &[u8] = b"..";

/// Reason a confined path resolution failed (`Terrane.Surface.ResolveError`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolveError {
    /// A component does not exist (or the view's subdirectory is not a directory).
    NotFound,
    /// A non-final component resolved to a regular file.
    NotDirectory,
    /// More than [`MAX_LINKS`] symbolic links were traversed.
    TooManyLinks,
}

impl ResolveError {
    /// Returns the canonical error name used in formal conformance vectors.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotFound => "notFound",
            Self::NotDirectory => "notDirectory",
            Self::TooManyLinks => "tooManyLinks",
        }
    }
}

/// Splits raw path bytes on `/` (`0x2F`), discarding empty components
/// (`Terrane.Surface.components`).
#[must_use]
pub fn components(text: &[u8]) -> Vec<Vec<u8>> {
    text.split(|&b| b == b'/')
        .filter(|part| !part.is_empty())
        .map(|part| part.to_vec())
        .collect()
}

/// Returns whether raw path bytes begin with `/` (`Terrane.Surface.absolute`).
#[must_use]
pub fn is_absolute(text: &[u8]) -> bool {
    text.first() == Some(&b'/')
}

/// Resolves `todo` components against `root` starting from `here` with at most
/// `max_links` symlink expansions (`Terrane.Surface.resolve`).
///
/// Uses an explicit queue so long symlink chains never recurse on the call stack.
///
/// # Errors
///
/// Returns whether `path` ends with `/` (`Terrane.Surface.trailingSlash`).
#[must_use]
pub fn has_trailing_slash(path: &[u8]) -> bool {
    path.last() == Some(&b'/')
}

/// Resolves `todo` components starting from `here` within `root`, enforcing
/// `must_be_dir` on the final target (`Terrane.Surface.resolve`).
///
/// # Errors
///
/// Returns [`ResolveError::NotFound`], [`ResolveError::NotDirectory`], or
/// [`ResolveError::TooManyLinks`].
pub fn resolve_with_dir_flag<D: Clone>(
    root: &Node<D>,
    max_links: usize,
    mut must_be_dir: bool,
    here: &[Vec<u8>],
    todo: &[Vec<u8>],
) -> Result<(Vec<Vec<u8>>, Node<D>), ResolveError> {
    let mut links = max_links;
    let mut current: Vec<Vec<u8>> = here.to_vec();
    let mut queue: VecDeque<Vec<u8>> = todo.iter().cloned().collect();

    while let Some(component) = queue.pop_front() {
        if component.as_slice() == DOT {
            continue;
        }
        if component.as_slice() == DOT_DOT {
            current.pop();
            continue;
        }

        let mut candidate = current.clone();
        candidate.push(component);

        match root.lookup(&candidate) {
            None => return Err(ResolveError::NotFound),
            Some(Node::Dir(_)) => {
                current = candidate;
            }
            Some(file @ Node::File { .. }) => {
                if queue.is_empty() && !must_be_dir {
                    return Ok((candidate, file.clone()));
                }
                return Err(ResolveError::NotDirectory);
            }
            Some(Node::Symlink(target)) => {
                if target.is_empty() {
                    return Err(ResolveError::NotFound);
                }
                if links == 0 {
                    return Err(ResolveError::TooManyLinks);
                }
                links -= 1;
                if queue.is_empty() && has_trailing_slash(target) {
                    must_be_dir = true;
                }
                if is_absolute(target) {
                    current.clear();
                }
                for part in components(target).into_iter().rev() {
                    queue.push_front(part);
                }
            }
        }
    }

    match root.lookup(&current) {
        Some(dir @ Node::Dir(_)) => Ok((current, dir.clone())),
        Some(node) => {
            if must_be_dir {
                Err(ResolveError::NotDirectory)
            } else {
                Ok((current, node.clone()))
            }
        }
        None => Err(ResolveError::NotFound),
    }
}

/// Resolves `todo` components starting from `here` within `root`
/// (`Terrane.Surface.resolve` with `mustBeDir = false`).
///
/// # Errors
///
/// Returns [`ResolveError::NotFound`], [`ResolveError::NotDirectory`], or
/// [`ResolveError::TooManyLinks`].
pub fn resolve<D: Clone>(
    root: &Node<D>,
    max_links: usize,
    here: &[Vec<u8>],
    todo: &[Vec<u8>],
) -> Result<(Vec<Vec<u8>>, Node<D>), ResolveError> {
    resolve_with_dir_flag(root, max_links, false, here, todo)
}

/// A tree narrowed to a subdirectory (`Terrane.Surface.View`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View<D = Digest> {
    /// Complete tree of the commit.
    pub tree: Node<D>,
    /// Subdirectory path from the tree root (empty shows the whole tree).
    pub subdir: Vec<Vec<u8>>,
}

impl<D> View<D> {
    /// Creates a new view of `tree` narrowed to `subdir`.
    #[must_use]
    pub const fn new(tree: Node<D>, subdir: Vec<Vec<u8>>) -> Self {
        Self { tree, subdir }
    }

    /// Returns the directory node at `subdir`, or `None` if `subdir` does not
    /// name a directory (`Terrane.Surface.View.root`).
    #[must_use]
    pub fn root(&self) -> Option<&Node<D>> {
        match self.tree.lookup(&self.subdir) {
            Some(dir @ Node::Dir(_)) => Some(dir),
            _ => None,
        }
    }

    /// Replaces the view's subdirectory with `root` via one `Node::put`
    /// (`Terrane.Surface.View.replace`).
    ///
    /// If `put` is refused, leaves the view unchanged.
    #[must_use]
    pub fn replace(&self, root: Node<D>) -> Self
    where
        D: Clone,
    {
        let tree = self
            .tree
            .put(&self.subdir, root)
            .unwrap_or_else(|| self.tree.clone());
        Self {
            tree,
            subdir: self.subdir.clone(),
        }
    }

    /// Resolves client `path` text within this view's subdirectory
    /// (`Terrane.Surface.View.resolve`).
    ///
    /// Returns `(place, node)` where `place` is relative to the tree's root
    /// and guaranteed to have `self.subdir` as a prefix.
    ///
    /// # Errors
    ///
    /// Returns [`ResolveError`] if the view's subdirectory is not a directory
    /// or path resolution fails.
    pub fn resolve(&self, path: &[u8]) -> Result<(Vec<Vec<u8>>, Node<D>), ResolveError>
    where
        D: Clone,
    {
        if path.is_empty() {
            return Err(ResolveError::NotFound);
        }
        let root = self.root().ok_or(ResolveError::NotFound)?;
        let (inner_place, node) = resolve_with_dir_flag(
            root,
            MAX_LINKS,
            has_trailing_slash(path),
            &[],
            &components(path),
        )?;
        let mut full_place = self.subdir.clone();
        full_place.extend(inner_place);
        Ok((full_place, node))
    }
}

/// How a reader selects the commit it presents (`Terrane.Surface.ReaderMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReaderMode {
    /// Fixed to one commit for the lifetime of the reader.
    Pinned,
    /// Advances monotonically as the ref's sequence number increases.
    Following,
}

impl ReaderMode {
    /// Returns the canonical lowercase name used in conformance vectors.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pinned => "pinned",
            Self::Following => "following",
        }
    }
}

/// A reader showing one published commit (`Terrane.Surface.Reader`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reader<C> {
    /// Reader mode (immutable for the reader's lifetime).
    pub mode: ReaderMode,
    /// Sequence number of the ref record supplying `commit`.
    pub seq: u64,
    /// Commit currently presented.
    pub commit: C,
}

impl<C: Clone> Reader<C> {
    /// Observes a ref record `(seq, head)` (`Terrane.Surface.Reader.observe`).
    ///
    /// A [`ReaderMode::Following`] reader advances only when `head` is `Some`
    /// and `seq > self.seq`; a [`ReaderMode::Pinned`] reader never moves.
    #[must_use]
    pub fn observe(&self, seq: u64, head: Option<C>) -> Self {
        match (self.mode, head) {
            (ReaderMode::Following, Some(commit)) if self.seq < seq => Self {
                mode: self.mode,
                seq,
                commit,
            },
            _ => self.clone(),
        }
    }
}

/// When a writable surface publishes its working tree (`Terrane.Surface.WriterMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WriterMode {
    /// Publish only on an explicit commit.
    Manual,
    /// Publish on an explicit commit and on every `fsync`.
    OnFsync,
}

/// One event observed by a writer (`Terrane.Surface.WriterEvent`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriterEvent<Op> {
    /// A write applied to the working tree.
    Write(Op),
    /// An `fsync` of a file or directory in the view.
    Fsync,
    /// An explicit commit request.
    Commit,
}

/// Returns whether `event` publishes the working tree in `mode`
/// (`Terrane.Surface.publishes`).
#[must_use]
pub const fn publishes<Op>(mode: WriterMode, event: &WriterEvent<Op>) -> bool {
    matches!(
        (mode, event),
        (_, WriterEvent::Commit) | (WriterMode::OnFsync, WriterEvent::Fsync)
    )
}

/// A writer tracking its last committed tree and private working tree
/// (`Terrane.Surface.Writer`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Writer<D = Digest> {
    /// Last published tree visible to readers of the ref.
    pub committed: Node<D>,
    /// Private working tree with uncommitted writes applied.
    pub working: Node<D>,
}

impl<D: Clone> Writer<D> {
    /// Advances the writer by one [`WriterEvent`] (`Terrane.Surface.Writer.step`).
    #[must_use]
    pub fn step<Op, F>(&self, change: F, mode: WriterMode, event: WriterEvent<Op>) -> Self
    where
        F: FnOnce(Op, &Node<D>) -> Node<D>,
    {
        match event {
            WriterEvent::Write(op) => Self {
                committed: self.committed.clone(),
                working: change(op, &self.working),
            },
            other => {
                if publishes(mode, &other) {
                    Self {
                        committed: self.working.clone(),
                        working: self.working.clone(),
                    }
                } else {
                    self.clone()
                }
            }
        }
    }
}
