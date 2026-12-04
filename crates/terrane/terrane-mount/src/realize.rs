//! Realizing read-only exposures as composefs image mounts or FUSE mounts, and
//! atomic mount-stack replacement (`Terrane.Realize`).

use terrane_core::base::{ContentRef, Digest};
use terrane_core::tree::Node;
use terrane_index::IndexView;

use crate::composefs::{self, Line};
use crate::mount::{FileKind, MountAttr, attr_of_node};
use crate::surface::{ReaderMode, View};

/// How a read-only exposure is realized on the host (`Terrane.Realize.How`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum How {
    /// Composefs EROFS image over the host's sealed directory.
    Image,
    /// `terrane-fuse` server over the validated structural index.
    Fuse,
}

impl How {
    /// Returns the canonical lowercase name used in conformance vectors.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::Fuse => "fuse",
        }
    }
}

/// Host capabilities and resident sealed-file state governing [`RealizeHost::choose`]
/// (`Terrane.Realize.Host`).
pub struct RealizeHost<P, V> {
    /// Whether the kernel supports EROFS, overlayfs data-only layers with
    /// `verity=require`, and fs-verity on the cache filesystem.
    pub image_supported: bool,
    /// Predicate reporting whether a sealed-file id is currently resident.
    pub present: P,
    /// Function returning a sealed file's raw fs-verity digest (32 bytes when valid).
    pub verity: V,
}

impl<P, V> RealizeHost<P, V>
where
    P: Fn(&Digest) -> bool,
    V: Fn(&Digest) -> Vec<u8>,
{
    /// Chooses [`How::Image`] when the kernel supports image mounts, every
    /// non-empty file is resident with a 32-byte fs-verity digest, and the
    /// tree is composefs-expressible; otherwise chooses [`How::Fuse`]
    /// (`Terrane.Realize.choose`).
    #[must_use]
    pub fn choose<S>(&self, sealing: S, tree: &Node) -> How
    where
        S: Fn(&ContentRef) -> Digest,
    {
        if self.image_supported
            && composefs::resident(&self.present, &sealing, &self.verity, tree)
            && composefs::expressible(tree)
        {
            How::Image
        } else {
            How::Fuse
        }
    }

    /// Realizes a [`View`] on this host in `mode`, returning `None` if
    /// `view.subdir` does not name a directory (`Terrane.Realize.expose`).
    #[must_use]
    pub fn expose<S>(&self, sealing: S, mode: ReaderMode, view: View) -> Option<Exposure>
    where
        S: Fn(&ContentRef) -> Digest,
    {
        let how = {
            let root = view.root()?;
            self.choose(sealing, root)
        };
        Some(Exposure { view, mode, how })
    }

    /// Advances an [`Exposure`] to a new tree (`Terrane.Realize.advance`).
    ///
    /// A [`ReaderMode::Pinned`] exposure is returned unchanged; a
    /// [`ReaderMode::Following`] exposure is re-realized with a fresh choice.
    #[must_use]
    pub fn advance<S>(&self, sealing: S, exposure: &Exposure, tree: Node) -> Option<Exposure>
    where
        S: Fn(&ContentRef) -> Digest,
    {
        match exposure.mode {
            ReaderMode::Pinned => Some(exposure.clone()),
            ReaderMode::Following => self.expose(
                sealing,
                ReaderMode::Following,
                View::new(tree, exposure.view.subdir.clone()),
            ),
        }
    }
}

/// Realization-independent attributes shared by both FUSE and image mounts
/// (`Terrane.Realize.Portable`).
///
/// Omits block counts and directory sizes, which legitimately differ between
/// `terrane-fuse` and EROFS composefs images.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortableAttr {
    /// File type.
    pub kind: FileKind,
    /// Permission bits.
    pub mode: u32,
    /// Owner UID.
    pub uid: u32,
    /// Group GID.
    pub gid: u32,
    /// Link count.
    pub nlink: u32,
    /// File size or symlink target length; `None` for directories.
    pub size: Option<u64>,
    /// Timestamp in seconds.
    pub time: u64,
}

impl PortableAttr {
    /// Projects a [`MountAttr`] onto its realization-independent subset
    /// (`Terrane.Realize.portable`).
    #[must_use]
    pub const fn from_attr(attr: &MountAttr) -> Self {
        Self {
            kind: attr.kind,
            mode: attr.mode,
            uid: attr.uid,
            gid: attr.gid,
            nlink: attr.nlink,
            size: match attr.kind {
                FileKind::Directory => None,
                FileKind::Regular | FileKind::Symlink => Some(attr.size),
            },
            time: attr.time,
        }
    }
}

/// Observation at one path under a realization (`Terrane.Realize.Seen`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// Realization-independent attributes.
    pub attr: PortableAttr,
    /// Symlink target, if a symbolic link.
    pub target: Option<Vec<u8>>,
    /// File bytes, if a regular file whose content is available.
    pub bytes: Option<Vec<u8>>,
}

/// Computes what the tree model says a reader observes at `path`
/// (`Terrane.Realize.treeSees`).
#[must_use]
pub fn tree_sees<S, St>(sealing: S, store: St, tree: &Node, path: &[Vec<u8>]) -> Option<Seen>
where
    S: Fn(&ContentRef) -> Digest,
    St: Fn(&Digest) -> Option<Vec<u8>>,
{
    let node = tree.lookup(path)?;
    let attr = PortableAttr::from_attr(&attr_of_node(node));
    let (target, bytes) = match node {
        Node::File { content, .. } => (None, store(&sealing(content))),
        Node::Symlink(t) => (Some(t.clone()), None),
        Node::Dir(_) => (None, None),
    };
    Some(Seen {
        attr,
        target,
        bytes,
    })
}

/// Computes what `terrane-fuse` presents at `path` from a validated structural
/// index (`Terrane.Realize.fuseSees`).
#[must_use]
pub fn fuse_sees<St>(index: &IndexView<'_>, store: St, path: &[Vec<u8>]) -> Option<Seen>
where
    St: Fn(&Digest) -> Option<Vec<u8>>,
{
    let entry = index.locate(path)?;
    let attr = PortableAttr::from_attr(&index.attr_of(entry)?);
    let target = index.readlink(entry).map(|t| t.to_vec());
    let bytes = index.sealed_of(entry).and_then(|id| store(&id));
    Some(Seen {
        attr,
        target,
        bytes,
    })
}

/// Computes what a composefs image mount presents at `path`
/// (`Terrane.Realize.imageSees`).
#[must_use]
pub fn image_sees<Sd>(entries: &[Line], sealed_dir: Sd, path: &[Vec<u8>]) -> Option<Seen>
where
    Sd: Fn(&[u8]) -> Option<Vec<u8>>,
{
    let entry = entries.iter().find(|line| line.path.as_slice() == path)?;
    let attr = PortableAttr::from_attr(&entry.attr);
    let target = if entry.attr.kind == FileKind::Symlink {
        entry.payload.clone()
    } else {
        None
    };
    let bytes = if entry.attr.kind == FileKind::Regular {
        match &entry.payload {
            None => Some(Vec::new()),
            Some(backing) => sealed_dir(backing),
        }
    } else {
        None
    };
    Some(Seen {
        attr,
        target,
        bytes,
    })
}

/// A realized read-only exposure (`Terrane.Realize.Exposure`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exposure {
    /// Exposed tree and subdirectory view.
    pub view: View,
    /// Pinned or following reader mode.
    pub mode: ReaderMode,
    /// Host-local realization choice.
    pub how: How,
}

/// Stack of mounts installed on one mount point, top-first
/// (`Terrane.Realize.Stack`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountStack<T = Node> {
    mounts: Vec<T>,
}

impl<T: Clone> MountStack<T> {
    /// Creates a mount stack from a top-first list of mounted entries.
    #[must_use]
    pub const fn new(mounts: Vec<T>) -> Self {
        Self { mounts }
    }

    /// Returns the underlying top-first slice of mounts.
    #[must_use]
    pub fn as_slice(&self) -> &[T] {
        &self.mounts
    }

    /// Returns the top mount visible to path resolution (`Terrane.Realize.visible`).
    #[must_use]
    pub fn visible(&self) -> Option<&T> {
        self.mounts.first()
    }

    /// Installs `new` directly beneath the top mount (`MOVE_MOUNT_BENEATH`),
    /// or as the sole mount when empty (`Terrane.Realize.mountBeneath`).
    #[must_use]
    pub fn mount_beneath(&self, new: T) -> Self {
        let mut next = Vec::with_capacity(self.mounts.len() + 1);
        if let Some((top, rest)) = self.mounts.split_first() {
            next.push(top.clone());
            next.push(new);
            next.extend_from_slice(rest);
        } else {
            next.push(new);
        }
        Self { mounts: next }
    }

    /// Detaches the top mount (`umount2(..., MNT_DETACH)`), revealing the one
    /// beneath (`Terrane.Realize.unmountTop`).
    #[must_use]
    pub fn unmount_top(&self) -> Self {
        if self.mounts.is_empty() {
            Self { mounts: Vec::new() }
        } else {
            Self {
                mounts: self.mounts[1..].to_vec(),
            }
        }
    }

    /// Returns the sequence of mount-stack states traversed during an atomic
    /// replacement (`Terrane.Realize.replace`).
    #[must_use]
    pub fn replace(&self, new: T) -> Vec<Self> {
        if self.mounts.is_empty() {
            vec![self.clone(), Self::new(vec![new])]
        } else {
            let beneath = self.mount_beneath(new);
            let swapped = beneath.unmount_top();
            vec![self.clone(), beneath, swapped]
        }
    }
}
