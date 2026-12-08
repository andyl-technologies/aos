//! Sanitized tree copying for workspace seeds and immutable exports (`Sandbox.Tree`).
//!
//! Reduces any filesystem tree crossing the trust boundary to directories,
//! regular files with a single executable bit, and verbatim symbolic links.

/// Filesystem node kind reported by `lstat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Node {
    /// Directory.
    Directory,
    /// Regular file with its permission/special mode bits (`st_mode & 0o7777`).
    File(u32),
    /// Symbolic link.
    Symlink,
    /// Block or character device node (dropped).
    Device,
    /// Named pipe / FIFO (dropped).
    Fifo,
    /// Unix domain socket (dropped).
    Socket,
}

/// Sanitized node emitted into an immutable export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Copied {
    /// Read-only directory (`0o555` = 365).
    Directory(u32),
    /// Read-only regular file (`0o555` = 365 if executable, else `0o444` = 292).
    File(u32),
    /// Verbatim symbolic link.
    Symlink,
}

/// Returns whether `mode` has the owner execute bit (`0o100`).
#[must_use]
pub const fn executable(mode: u32) -> bool {
    (mode / 64) % 2 == 1
}

/// Maps an `lstat` node to what an export keeps, or `None` when dropped.
#[must_use]
pub const fn export_node(node: Node) -> Option<Copied> {
    match node {
        Node::Directory => Some(Copied::Directory(0o555)),
        Node::File(mode) => Some(Copied::File(if executable(mode) { 0o555 } else { 0o444 })),
        Node::Symlink => Some(Copied::Symlink),
        Node::Device | Node::Fifo | Node::Socket => None,
    }
}

/// File mode written by `aos-sbx-tree seed` for a NAR file entry.
#[must_use]
pub const fn seed_mode(is_executable: bool) -> u32 {
    if is_executable { 0o755 } else { 0o644 }
}

/// Validates a directory entry name while unpacking a workspace seed NAR.
#[must_use]
pub fn valid_entry(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\0')
        && name.chars().count() <= 255
}
