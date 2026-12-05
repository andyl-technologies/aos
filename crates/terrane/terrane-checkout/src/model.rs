//! Pure specification model of directory checkout and tree ingestion
//! (`Terrane.Checkout`).

use std::collections::BTreeMap;

use terrane_core::base::{ContentRef, valid_name};
use terrane_core::tree::Node;

/// Path of raw byte components relative to a checkout root (`Terrane.Base.Path`).
pub type RawPath = Vec<Vec<u8>>;

/// Permission bits written for a non-executable regular file (`0644`).
pub const FILE_MODE: u32 = 0o644;

/// Permission bits written for an executable regular file (`0755`).
pub const EXEC_MODE: u32 = 0o755;

/// Permission bits written for a checked-out directory (`0755`).
pub const DIR_MODE: u32 = 0o755;

/// Returns the permission mode of a checked-out regular file (`Terrane.Checkout.fileMode`).
#[must_use]
pub const fn file_mode(executable: bool) -> u32 {
    if executable { EXEC_MODE } else { FILE_MODE }
}

/// Returns whether `mode` has the owner-execute bit `0100` set
/// (`Terrane.Checkout.executableBit`).
#[must_use]
pub const fn executable_bit(mode: u32) -> bool {
    (mode / 0o100) % 2 == 1
}

/// A filesystem node as `lstat` and `readlink` observe it (`Terrane.Checkout.Found`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// A regular file with its permission bits, byte length, and content reference.
    File {
        /// File permission bits.
        mode: u32,
        /// File size in bytes.
        size: u64,
        /// Content reference for the file bytes.
        content: ContentRef,
    },
    /// A symbolic link with its raw uninterpreted target bytes.
    Symlink {
        /// Symlink target bytes.
        target: Vec<u8>,
    },
    /// A directory with entries in arbitrary `readdir` order.
    Dir {
        /// Immediate child entries `(name, child)`.
        entries: Vec<(Vec<u8>, Found)>,
    },
    /// Anything else: FIFO, socket, block/char device.
    Other,
}

/// Converts a tree [`Node`] into the [`Found`] directory node a checkout writes
/// (`Terrane.Checkout.materialize`).
#[must_use]
pub fn materialize(node: &Node) -> Found {
    match node {
        Node::File {
            executable,
            size,
            content,
        } => Found::File {
            mode: file_mode(*executable),
            size: *size,
            content: *content,
        },
        Node::Symlink(target) => Found::Symlink {
            target: target.clone(),
        },
        Node::Dir(entries) => Found::Dir {
            entries: entries
                .iter()
                .map(|(name, child)| (name.clone(), materialize(child)))
                .collect(),
        },
    }
}

/// One filesystem operation of a checkout (`Terrane.Checkout.Op`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckoutOp {
    /// Create a directory with mode `0755` (`path` empty creates the target itself).
    Mkdir {
        /// Entry-name components from the target directory down.
        path: RawPath,
    },
    /// Create a regular file exclusively, write its bytes, and set `mode`.
    WriteFile {
        /// Entry-name components from the target directory down.
        path: RawPath,
        /// Permission mode (`0644` or `0755`).
        mode: u32,
        /// File size in bytes.
        size: u64,
        /// Content reference to read bytes from.
        content: ContentRef,
    },
    /// Create a symbolic link with raw `target` bytes.
    Symlink {
        /// Entry-name components from the target directory down.
        path: RawPath,
        /// Uninterpreted symlink target bytes.
        target: Vec<u8>,
    },
}

impl CheckoutOp {
    /// Returns the path this operation creates (`Terrane.Checkout.Op.path`).
    #[must_use]
    pub fn path(&self) -> &[Vec<u8>] {
        match self {
            Self::Mkdir { path } | Self::WriteFile { path, .. } | Self::Symlink { path, .. } => {
                path
            }
        }
    }

    /// Returns whether this operation creates a directory (`Terrane.Checkout.Op.isMkdir`).
    #[must_use]
    pub const fn is_mkdir(&self) -> bool {
        matches!(self, Self::Mkdir { .. })
    }
}

/// What is at the checkout target path before execution (`Terrane.Checkout.Target`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Target {
    /// Nothing exists at the target path.
    Absent,
    /// An existing directory containing no entries.
    Empty,
    /// Anything else: a non-empty directory, regular file, symlink, or special file.
    Occupied,
}

/// Why a checkout is refused before executing any operation
/// (`Terrane.Checkout.Refusal`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Refusal {
    /// The target exists and is not an empty directory.
    TargetNotEmpty,
    /// The checked-out view is a file or symlink rather than a directory.
    NotDirectory,
}

impl Refusal {
    /// Returns the canonical specification name of this refusal.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TargetNotEmpty => "targetNotEmpty",
            Self::NotDirectory => "notDirectory",
        }
    }
}

fn push_creation(base: &RawPath, found: &Found, out: &mut Vec<CheckoutOp>) {
    match found {
        Found::File {
            mode,
            size,
            content,
        } => out.push(CheckoutOp::WriteFile {
            path: base.clone(),
            mode: *mode,
            size: *size,
            content: *content,
        }),
        Found::Symlink { target } => out.push(CheckoutOp::Symlink {
            path: base.clone(),
            target: target.clone(),
        }),
        Found::Dir { entries } => {
            out.push(CheckoutOp::Mkdir { path: base.clone() });
            push_creation_entries(base, entries, out);
        }
        Found::Other => {}
    }
}

fn push_creation_entries(base: &RawPath, entries: &[(Vec<u8>, Found)], out: &mut Vec<CheckoutOp>) {
    for (name, child) in entries {
        let mut child_path = Vec::with_capacity(base.len() + 1);
        child_path.extend_from_slice(base);
        child_path.push(name.clone());
        push_creation(&child_path, child, out);
    }
}

/// Plans the ordered filesystem operations of a checkout (`Terrane.Checkout.checkout`).
///
/// # Errors
///
/// Returns [`Refusal::TargetNotEmpty`] when `target` is [`Target::Occupied`],
/// or [`Refusal::NotDirectory`] when `tree` is not a [`Node::Dir`].
pub fn plan(target: Target, tree: &Node) -> Result<Vec<CheckoutOp>, Refusal> {
    if target == Target::Occupied {
        return Err(Refusal::TargetNotEmpty);
    }
    let Node::Dir(entries) = tree else {
        return Err(Refusal::NotDirectory);
    };

    let mut ops = Vec::new();
    let materialized = materialize(&Node::Dir(entries.clone()));
    match (target, materialized) {
        (Target::Absent, found) => push_creation(&Vec::new(), &found, &mut ops),
        (
            Target::Empty,
            Found::Dir {
                entries: mat_entries,
            },
        ) => {
            push_creation_entries(&Vec::new(), &mat_entries, &mut ops);
        }
        _ => return Err(Refusal::NotDirectory),
    }
    Ok(ops)
}

/// Verifies that every operation's parent directory is already in `made` or was
/// created by an earlier [`CheckoutOp::Mkdir`] (`Terrane.Checkout.parentsFirst`).
#[must_use]
pub fn parents_first(initial_made: &[RawPath], ops: &[CheckoutOp]) -> bool {
    let mut made: Vec<RawPath> = initial_made.to_vec();
    for op in ops {
        let path = op.path();
        if !path.is_empty() {
            let parent = path[..path.len() - 1].to_vec();
            if !made.contains(&parent) {
                return false;
            }
        }
        if op.is_mkdir() {
            made.push(path.to_vec());
        }
    }
    true
}

/// Ingests a [`Found`] node at `base` into a canonical tree [`Node`], or returns
/// the path of the first invalid or non-storable entry (`Terrane.Checkout.ingest`).
///
/// # Errors
///
/// Returns the [`RawPath`] of the first entry with an invalid name or [`Found::Other`].
pub fn ingest(base: &[Vec<u8>], found: &Found) -> Result<Node, RawPath> {
    match found {
        Found::File {
            mode,
            size,
            content,
        } => Ok(Node::File {
            executable: executable_bit(*mode),
            size: *size,
            content: *content,
        }),
        Found::Symlink { target } => Ok(Node::Symlink(target.clone())),
        Found::Dir { entries } => {
            // Check and ingest entries in the exact order given so the first
            // failing path matches `Terrane.Checkout.ingestEntries` verbatim.
            // Duplicate names (if any) keep the first occurrence, matching
            // right-recursive `Tree.insert name node (ingestEntries base rest)`.
            let mut ingested: Vec<(Vec<u8>, Node)> = Vec::with_capacity(entries.len());
            for (name, child) in entries {
                let mut child_path = Vec::with_capacity(base.len() + 1);
                child_path.extend_from_slice(base);
                child_path.push(name.clone());
                if !valid_name(name) {
                    return Err(child_path);
                }
                let node = ingest(&child_path, child)?;
                ingested.push((name.clone(), node));
            }

            let mut sorted: BTreeMap<Vec<u8>, Node> = BTreeMap::new();
            for (name, node) in ingested.into_iter().rev() {
                sorted.insert(name, node);
            }
            Ok(Node::Dir(sorted.into_iter().collect()))
        }
        Found::Other => Err(base.to_vec()),
    }
}

/// Ingests a checkout root directory into a canonical tree [`Node`], refusing
/// any non-directory root with `Err(Vec::new())` (`Terrane.Checkout.ingestRoot`).
///
/// # Errors
///
/// Returns `Err(Vec::new())` if `found` is not [`Found::Dir`], or the failing
/// entry [`RawPath`] from [`ingest`].
pub fn ingest_root(found: &Found) -> Result<Node, RawPath> {
    match found {
        Found::Dir { .. } => ingest(&[], found),
        Found::File { .. } | Found::Symlink { .. } | Found::Other => Err(Vec::new()),
    }
}
