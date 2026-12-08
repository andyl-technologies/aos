//! Mount attributes, connection-local inode tables, `fsopen`/`fsconfig` mount
//! configurations, and legacy `mount(2)` option escaping (`Terrane.Mount`).

use std::collections::BTreeMap;

use terrane_core::tree::Node;

pub use terrane_index::{FileKind, MountAttr, attr_of_node, subdirectories};

use crate::surface::{DOT, DOT_DOT};

/// Root inode number fixed by FUSE (`Terrane.Mount.rootIno`).
pub const ROOT_INO: u64 = 1;

/// First non-root inode number allocated on a FUSE connection
/// (`Terrane.Mount.firstIno`).
pub const FIRST_INO: u64 = 16;

/// Sentinel inode number (`FUSE_UNKNOWN_INO`, `0xFFFFFFFF`) skipped by
/// [`MountConn::lookup`] so no live node ever collides with it
/// (`Terrane.Mount.unknownIno`).
pub const UNKNOWN_INO: u64 = 0xFFFF_FFFF;

/// Maximum byte length of a legacy `mount(2)` data argument (one 4 KiB page
/// minus the terminating NUL byte, `Terrane.Mount.dataLimit`).
pub const DATA_LIMIT: usize = 4095;

/// Returns the next candidate inode number strictly above `n`, skipping
/// [`UNKNOWN_INO`].
#[must_use]
pub const fn next_ino(n: u64) -> u64 {
    let candidate = n + 1;
    if candidate == UNKNOWN_INO {
        n + 2
    } else {
        candidate
    }
}

/// Returns the deterministic directory listing of `node`: `.`, `..`, followed
/// by every child's `(name, kind)` in stored order (`Terrane.Mount.listing`).
///
/// Non-directory nodes have an empty listing.
#[must_use]
pub fn listing<D>(node: &Node<D>) -> Vec<(Vec<u8>, FileKind)> {
    let Node::Dir(entries) = node else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(entries.len() + 2);
    out.push((DOT.to_vec(), FileKind::Directory));
    out.push((DOT_DOT.to_vec(), FileKind::Directory));
    for (name, child) in entries {
        out.push((name.clone(), attr_of_node(child).kind));
    }
    out
}

/// Per-connection inode number assignment table (`Terrane.Mount.Conn`).
///
/// Root (`[]`) is always [`ROOT_INO`] (`1`). Non-root nodes receive sequential
/// numbers starting at [`FIRST_INO`] (`16`), skipping [`UNKNOWN_INO`]
/// (`0xFFFFFFFF`), and keep their assigned numbers for the lifetime of the
/// connection even after kernel `FORGET`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountConn {
    next: u64,
    assigned: BTreeMap<Vec<Vec<u8>>, u64>,
}

impl MountConn {
    /// Opens a fresh connection inode table (`Terrane.Mount.Conn.open`).
    #[must_use]
    pub fn open() -> Self {
        Self {
            next: FIRST_INO,
            assigned: BTreeMap::new(),
        }
    }

    /// Returns the inode number already assigned to `path`, if any
    /// (`Terrane.Mount.Conn.ino`).
    #[must_use]
    pub fn ino(&self, path: &[Vec<u8>]) -> Option<u64> {
        if path.is_empty() {
            Some(ROOT_INO)
        } else {
            self.assigned.get(path).copied()
        }
    }

    /// Looks up or assigns an inode number for `path`, skipping [`UNKNOWN_INO`]
    /// (`Terrane.Mount.Conn.lookup`).
    pub fn lookup(&mut self, path: &[Vec<u8>]) -> u64 {
        if let Some(ino) = self.ino(path) {
            return ino;
        }
        let ino = if self.next == UNKNOWN_INO {
            self.next + 1
        } else {
            self.next
        };
        self.next = next_ino(ino);
        self.assigned.insert(path.to_vec(), ino);
        ino
    }

    /// Returns the `stat` result for `path` in `tree`, assigning its inode
    /// number if needed (`Terrane.Mount.stat`).
    pub fn stat<D>(&mut self, tree: &Node<D>, path: &[Vec<u8>]) -> Option<MountStat> {
        let node = tree.lookup(path)?;
        let ino = self.lookup(path);
        Some(MountStat {
            ino,
            attr: attr_of_node(node),
        })
    }

    /// Returns the path assigned to `ino` (other than the root), if any.
    #[must_use]
    pub fn path_of_assigned(&self, ino: u64) -> Option<&[Vec<u8>]> {
        self.assigned
            .iter()
            .find_map(|(path, &id)| (id == ino).then_some(path.as_slice()))
    }
}

/// Complete `stat` report combining a connection-local inode number with
/// deterministic [`MountAttr`] (`Terrane.Mount.Stat`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MountStat {
    /// Connection-local inode number.
    pub ino: u64,
    /// Deterministic attributes.
    pub attr: MountAttr,
}

/// Legacy `mount(2)` mount flags (`Terrane.Mount.Flag`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Flag {
    /// `MS_RDONLY` (`ro`).
    ReadOnly,
    /// `MS_NOSUID` (`nosuid`).
    NoSuid,
    /// `MS_NODEV` (`nodev`).
    NoDev,
}

impl Flag {
    /// Returns the option-list name of this flag (`Terrane.Mount.Flag.text`).
    #[must_use]
    pub const fn text(self) -> &'static [u8] {
        match self {
            Self::ReadOnly => b"ro",
            Self::NoSuid => b"nosuid",
            Self::NoDev => b"nodev",
        }
    }

    /// Returns the UTF-8 name of this flag.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "ro",
            Self::NoSuid => "nosuid",
            Self::NoDev => "nodev",
        }
    }
}

/// Legacy `mount(2)` call parameters (`Terrane.Mount.MountCall`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountCall {
    /// Filesystem type (`fuse.terrane` or `overlay`).
    pub fstype: Vec<u8>,
    /// Source string (`terrane` or `overlay`).
    pub source: Vec<u8>,
    /// Mount flags (`ro`, `nosuid`, `nodev`).
    pub flags: Vec<Flag>,
    /// Individual comma-separated data options in order.
    pub options: Vec<Vec<u8>>,
}

impl MountCall {
    /// Joins [`Self::options`] with commas to form the `mount(2)` data string
    /// (`Terrane.Mount.MountCall.data`).
    #[must_use]
    pub fn data(&self) -> Vec<u8> {
        join_bytes(b',', &self.options)
    }
}

/// One `fsconfig(2)` step on an `fsopen("overlay")` or `fsopen("fuse")`
/// context (`Terrane.Mount.Config`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Config {
    /// `FSCONFIG_SET_FD`: layer directory opened with `O_PATH | O_DIRECTORY | O_CLOEXEC`.
    Descriptor {
        /// Option key (for example `lowerdir+`, `datadir+`, `upperdir`, `workdir`).
        key: Vec<u8>,
        /// Absolute directory path to open.
        path: Vec<u8>,
    },
    /// `FSCONFIG_SET_STRING`: fixed string key/value option.
    String {
        /// Option key.
        key: Vec<u8>,
        /// Option value.
        value: Vec<u8>,
    },
    /// `FSCONFIG_SET_FLAG`: boolean flag option.
    Flag {
        /// Option key.
        key: Vec<u8>,
    },
}

impl Config {
    /// Returns `(key, path)` if this entry is a [`Self::Descriptor`] layer.
    #[must_use]
    pub fn layer(&self) -> Option<(&[u8], &[u8])> {
        match self {
            Self::Descriptor { key, path } => Some((key.as_slice(), path.as_slice())),
            Self::String { .. } | Self::Flag { .. } => None,
        }
    }
}

fn needs_escape(byte: u8) -> bool {
    matches!(byte, b'\\' | b',' | b':')
}

/// Escapes `\`, `,`, and `:` in a path for legacy `mount(2)` overlayfs option
/// strings (`Terrane.Mount.escape`).
#[must_use]
pub fn escape_mount_path(path: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(path.len());
    for &byte in path {
        if needs_escape(byte) {
            out.push(b'\\');
        }
        out.push(byte);
    }
    out
}

/// Undoes overlayfs backslash escaping (`Terrane.Mount.unescape`).
#[must_use]
pub fn unescape_mount_path(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut escaped = false;
    for &byte in text {
        if escaped {
            out.push(byte);
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else {
            out.push(byte);
        }
    }
    out
}

/// Splits `text` on unescaped occurrences of `separator`, preserving escape
/// backslashes (`Terrane.Mount.split`).
#[must_use]
pub fn split_escaped(separator: u8, text: &[u8]) -> Vec<Vec<u8>> {
    let mut pieces = vec![Vec::new()];
    let mut escaped = false;
    for &byte in text {
        if escaped {
            if let Some(last) = pieces.last_mut() {
                last.push(byte);
            }
            escaped = false;
        } else if byte == separator {
            pieces.push(Vec::new());
        } else {
            if let Some(last) = pieces.last_mut() {
                last.push(byte);
            }
            escaped = byte == b'\\';
        }
    }
    pieces
}

/// Joins byte slices with `separator` (`Terrane.Mount.join`).
#[must_use]
pub fn join_bytes(separator: u8, pieces: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, piece) in pieces.iter().enumerate() {
        if i > 0 {
            out.push(separator);
        }
        out.extend_from_slice(piece);
    }
    out
}

/// Returns whether `path` is acceptable to pass to Linux mount syscalls:
/// absolute (starts with `/`) and contains no NUL byte (`Terrane.Mount.acceptable`).
#[must_use]
pub fn acceptable_path(path: &[u8]) -> bool {
    path.first() == Some(&b'/') && !path.contains(&0x00)
}

/// Returns the `fsconfig` call sequence for `fsopen("fuse")` of a read-only
/// Terrane FUSE mount (`Terrane.Mount.readOnlyConfig`).
///
/// Using `fsopen`/`fsconfig`/`fsmount` produces a detached mount descriptor
/// suitable for atomic `move_mount(..., MOVE_MOUNT_BENEATH)` replacement.
#[must_use]
pub fn read_only_config(fd: u64, uid: u64, gid: u64) -> Vec<Config> {
    vec![
        Config::String {
            key: b"source".to_vec(),
            value: b"terrane".to_vec(),
        },
        Config::String {
            key: b"subtype".to_vec(),
            value: b"terrane".to_vec(),
        },
        Config::String {
            key: b"fd".to_vec(),
            value: fd.to_string().into_bytes(),
        },
        Config::String {
            key: b"rootmode".to_vec(),
            value: b"40000".to_vec(),
        },
        Config::String {
            key: b"user_id".to_vec(),
            value: uid.to_string().into_bytes(),
        },
        Config::String {
            key: b"group_id".to_vec(),
            value: gid.to_string().into_bytes(),
        },
        Config::Flag {
            key: b"default_permissions".to_vec(),
        },
        Config::Flag {
            key: b"allow_other".to_vec(),
        },
        Config::Flag {
            key: b"ro".to_vec(),
        },
    ]
}

/// Returns the `fsconfig` call sequence for `fsopen("overlay")` of an image
/// mount (`Terrane.Mount.imageConfig`).
#[must_use]
pub fn image_config(image: &[u8], sealed_dir: &[u8]) -> Vec<Config> {
    vec![
        Config::Descriptor {
            key: b"lowerdir+".to_vec(),
            path: image.to_vec(),
        },
        Config::Descriptor {
            key: b"datadir+".to_vec(),
            path: sealed_dir.to_vec(),
        },
        Config::String {
            key: b"metacopy".to_vec(),
            value: b"on".to_vec(),
        },
        Config::String {
            key: b"redirect_dir".to_vec(),
            value: b"follow".to_vec(),
        },
        Config::String {
            key: b"verity".to_vec(),
            value: b"require".to_vec(),
        },
        Config::Flag {
            key: b"ro".to_vec(),
        },
    ]
}

/// Returns the `fsconfig` call sequence for `fsopen("overlay")` of a writable
/// mount (`Terrane.Mount.writableConfig`), including mandatory `userxattr`.
#[must_use]
pub fn writable_config(lower: &[u8], upper: &[u8], work: &[u8]) -> Vec<Config> {
    vec![
        Config::Descriptor {
            key: b"lowerdir+".to_vec(),
            path: lower.to_vec(),
        },
        Config::Descriptor {
            key: b"upperdir".to_vec(),
            path: upper.to_vec(),
        },
        Config::Descriptor {
            key: b"workdir".to_vec(),
            path: work.to_vec(),
        },
        Config::String {
            key: b"redirect_dir".to_vec(),
            value: b"nofollow".to_vec(),
        },
        Config::String {
            key: b"metacopy".to_vec(),
            value: b"off".to_vec(),
        },
        Config::String {
            key: b"index".to_vec(),
            value: b"off".to_vec(),
        },
        Config::Flag {
            key: b"userxattr".to_vec(),
        },
    ]
}

/// Validates paths and builds the `fsconfig` call list for an image mount
/// (`Terrane.Mount.imageSetup`).
#[must_use]
pub fn image_setup(image: &[u8], sealed_dir: &[u8]) -> Option<Vec<Config>> {
    if acceptable_path(image) && acceptable_path(sealed_dir) {
        Some(image_config(image, sealed_dir))
    } else {
        None
    }
}

/// Validates paths and builds the `fsconfig` call list for a writable mount
/// (`Terrane.Mount.writableSetup`).
#[must_use]
pub fn writable_setup(lower: &[u8], upper: &[u8], work: &[u8]) -> Option<Vec<Config>> {
    if acceptable_path(lower) && acceptable_path(upper) && acceptable_path(work) {
        Some(writable_config(lower, upper, work))
    } else {
        None
    }
}

/// Builds the legacy `mount(2)` call for a read-only Terrane FUSE mount
/// (`Terrane.Mount.readOnlyMount`).
#[must_use]
pub fn read_only_mount(fd: u64, uid: u64, gid: u64) -> MountCall {
    MountCall {
        fstype: b"fuse.terrane".to_vec(),
        source: b"terrane".to_vec(),
        flags: vec![Flag::ReadOnly, Flag::NoSuid, Flag::NoDev],
        options: vec![
            format!("fd={fd}").into_bytes(),
            b"rootmode=40000".to_vec(),
            format!("user_id={uid}").into_bytes(),
            format!("group_id={gid}").into_bytes(),
            b"default_permissions".to_vec(),
            b"allow_other".to_vec(),
        ],
    }
}

/// Builds the legacy `mount(2)` call for an image mount with escaped layer
/// paths (`Terrane.Mount.imageCall`).
#[must_use]
pub fn image_call(image: &[u8], sealed_dir: &[u8]) -> MountCall {
    let mut lowerdir = b"lowerdir=".to_vec();
    lowerdir.extend_from_slice(&escape_mount_path(image));
    lowerdir.extend_from_slice(b"::");
    lowerdir.extend_from_slice(&escape_mount_path(sealed_dir));

    MountCall {
        fstype: b"overlay".to_vec(),
        source: b"overlay".to_vec(),
        flags: vec![Flag::ReadOnly, Flag::NoSuid, Flag::NoDev],
        options: vec![
            lowerdir,
            b"metacopy=on".to_vec(),
            b"redirect_dir=follow".to_vec(),
            b"verity=require".to_vec(),
        ],
    }
}

/// Builds the legacy `mount(2)` call for a writable mount with escaped layer
/// paths and `userxattr` (`Terrane.Mount.writableCall`).
#[must_use]
pub fn writable_call(lower: &[u8], upper: &[u8], work: &[u8]) -> MountCall {
    let mut lower_opt = b"lowerdir=".to_vec();
    lower_opt.extend_from_slice(&escape_mount_path(lower));

    let mut upper_opt = b"upperdir=".to_vec();
    upper_opt.extend_from_slice(&escape_mount_path(upper));

    let mut work_opt = b"workdir=".to_vec();
    work_opt.extend_from_slice(&escape_mount_path(work));

    MountCall {
        fstype: b"overlay".to_vec(),
        source: b"overlay".to_vec(),
        flags: vec![Flag::NoSuid, Flag::NoDev],
        options: vec![
            lower_opt,
            upper_opt,
            work_opt,
            b"redirect_dir=nofollow".to_vec(),
            b"metacopy=off".to_vec(),
            b"index=off".to_vec(),
            b"userxattr".to_vec(),
        ],
    }
}

/// Validates paths and the 4095-byte data limit for a legacy image mount
/// (`Terrane.Mount.imageMount`).
#[must_use]
pub fn image_mount(image: &[u8], sealed_dir: &[u8]) -> Option<MountCall> {
    if !acceptable_path(image) || !acceptable_path(sealed_dir) {
        return None;
    }
    let call = image_call(image, sealed_dir);
    (call.data().len() <= DATA_LIMIT).then_some(call)
}

/// Validates paths and the 4095-byte data limit for a legacy writable mount
/// (`Terrane.Mount.writableMount`).
#[must_use]
pub fn writable_mount(lower: &[u8], upper: &[u8], work: &[u8]) -> Option<MountCall> {
    if !acceptable_path(lower) || !acceptable_path(upper) || !acceptable_path(work) {
        return None;
    }
    let call = writable_call(lower, upper, work);
    (call.data().len() <= DATA_LIMIT).then_some(call)
}

/// Kind of filesystem access checked by `default_permissions`
/// (`Terrane.Mount.Access`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Access {
    /// Read file bytes or list a directory.
    Read,
    /// Modify a file or directory.
    Write,
    /// Execute a file or traverse a directory.
    Execute,
}

impl Access {
    const fn bit(self) -> u32 {
        match self {
            Self::Read => 4,
            Self::Write => 2,
            Self::Execute => 1,
        }
    }
}

/// Returns whether the POSIX permission bits of `attr` grant `access` to
/// `(uid, groups)` (`Terrane.Mount.permits`).
#[must_use]
pub fn permits(attr: &MountAttr, uid: u32, groups: &[u32], access: Access) -> bool {
    let class_bits = if uid == attr.uid {
        (attr.mode / 64) % 8
    } else if groups.contains(&attr.gid) {
        (attr.mode / 8) % 8
    } else {
        attr.mode % 8
    };
    (class_bits / access.bit()) % 2 == 1
}

/// Returns whether a caller with `(uid, groups)` may perform `access` on a
/// node with `attr` through `call` served by `server_uid`
/// (`Terrane.Mount.mayAccess`).
#[must_use]
pub fn may_access(
    call: &MountCall,
    server_uid: u32,
    attr: &MountAttr,
    uid: u32,
    groups: &[u32],
    access: Access,
) -> bool {
    let reaches = uid == server_uid
        || call
            .options
            .iter()
            .any(|opt| opt.as_slice() == b"allow_other");
    let blocked_write = access == Access::Write && call.flags.contains(&Flag::ReadOnly);
    reaches && !blocked_write && permits(attr, uid, groups, access)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_conn_skips_unknown_ino_sentinel() {
        let mut conn = MountConn {
            next: UNKNOWN_INO - 1,
            assigned: BTreeMap::new(),
        };
        let a = conn.lookup(&[b"a".to_vec()]);
        let b = conn.lookup(&[b"b".to_vec()]);
        assert_eq!(a, UNKNOWN_INO - 1);
        assert_eq!(b, UNKNOWN_INO + 1);
        assert_ne!(a, UNKNOWN_INO);
        assert_ne!(b, UNKNOWN_INO);
    }

    #[test]
    fn escape_unescape_and_split_roundtrip() {
        let path = br"/var/lib/a,b:c\d/upper";
        let escaped = escape_mount_path(path);
        assert_eq!(unescape_mount_path(&escaped), path);
        let call = writable_call(path, b"/tmp/u,1", b"/tmp/w:2");
        assert_eq!(split_escaped(b',', &call.data()), call.options);
    }
}
