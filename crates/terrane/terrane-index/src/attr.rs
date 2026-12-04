//! File types and fixed POSIX attributes derived from Terrane nodes
//! (`Terrane.Mount.FileKind`, `Terrane.Mount.Attr`).

use terrane_core::tree::Node;

/// File type reported by Terrane mounts and structural index entries
/// (`Terrane.Mount.FileKind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileKind {
    /// Regular file (`S_IFREG`).
    Regular,
    /// Symbolic link (`S_IFLNK`).
    Symlink,
    /// Directory (`S_IFDIR`).
    Directory,
}

impl FileKind {
    /// Returns the canonical lowercase string name used in conformance vectors.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Regular => "regular",
            Self::Symlink => "symlink",
            Self::Directory => "directory",
        }
    }

    /// Returns the POSIX `S_IFMT` file-type bits for `st_mode`.
    #[must_use]
    pub const fn mode_type_bits(self) -> u32 {
        match self {
            Self::Regular => 0o100_000,
            Self::Symlink => 0o120_000,
            Self::Directory => 0o040_000,
        }
    }

    /// Returns the POSIX `d_type` (`DT_*`) directory-entry constant.
    #[must_use]
    pub const fn dirent_type(self) -> u32 {
        match self {
            Self::Regular => 8,   // DT_REG
            Self::Symlink => 10,  // DT_LNK
            Self::Directory => 4, // DT_DIR
        }
    }
}

/// Deterministic `stat` attributes of a node, excluding its connection-local
/// inode number (`Terrane.Mount.Attr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MountAttr {
    /// File type.
    pub kind: FileKind,
    /// Permission bits (`0o444`, `0o555`, or `0o777`).
    pub mode: u32,
    /// Owner UID (always `0`).
    pub uid: u32,
    /// Group GID (always `0`).
    pub gid: u32,
    /// Link count (`1` for files/links, `2 + subdirectories` for directories).
    pub nlink: u32,
    /// Logical byte length (`0` for directories, target length for symlinks).
    pub size: u64,
    /// Allocated 512-byte block count (`size.div_ceil(512)` for regular files, `0` otherwise).
    pub blocks: u64,
    /// Timestamp in seconds (`atime`/`mtime`/`ctime`, always `1`; nsec is `0`).
    pub time: u64,
}

impl MountAttr {
    /// Constructs deterministic attributes for a regular file.
    #[must_use]
    pub const fn regular(executable: bool, size: u64) -> Self {
        Self {
            kind: FileKind::Regular,
            mode: if executable { 0o555 } else { 0o444 },
            uid: 0,
            gid: 0,
            nlink: 1,
            size,
            blocks: size.div_ceil(512),
            time: 1,
        }
    }

    /// Constructs deterministic attributes for a symbolic link with target byte
    /// length `target_len`.
    #[must_use]
    pub const fn symlink(target_len: u64) -> Self {
        Self {
            kind: FileKind::Symlink,
            mode: 0o777,
            uid: 0,
            gid: 0,
            nlink: 1,
            size: target_len,
            blocks: 0,
            time: 1,
        }
    }

    /// Constructs deterministic attributes for a directory with link count `nlink`.
    #[must_use]
    pub const fn directory(nlink: u32) -> Self {
        Self {
            kind: FileKind::Directory,
            mode: 0o555,
            uid: 0,
            gid: 0,
            nlink,
            size: 0,
            blocks: 0,
            time: 1,
        }
    }

    /// Returns the combined POSIX `st_mode` (`S_IFMT | mode`).
    #[must_use]
    pub const fn st_mode(self) -> u32 {
        self.kind.mode_type_bits() | self.mode
    }
}

/// Counts the immediate subdirectory children of a directory entry slice
/// (`Terrane.Mount.subdirectories`).
#[must_use]
pub fn subdirectories<D>(entries: &[(Vec<u8>, Node<D>)]) -> usize {
    entries
        .iter()
        .filter(|(_, node)| matches!(node, Node::Dir(_)))
        .count()
}

/// Computes the deterministic [`MountAttr`] for a tree [`Node`]
/// (`Terrane.Mount.attr`).
#[must_use]
pub fn attr_of_node<D>(node: &Node<D>) -> MountAttr {
    match node {
        Node::File {
            executable, size, ..
        } => MountAttr::regular(*executable, *size),
        Node::Symlink(target) => MountAttr::symlink(target.len() as u64),
        Node::Dir(entries) => {
            let subdirs = subdirectories(entries);
            let nlink = u32::try_from(subdirs.saturating_add(2)).unwrap_or(u32::MAX);
            MountAttr::directory(nlink)
        }
    }
}
