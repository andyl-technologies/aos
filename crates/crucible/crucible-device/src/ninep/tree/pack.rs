//! Deterministic packing of host files and directories into canonical [`FsTree`]s.
//!
//! Host filesystem state carries nondeterministic metadata (inodes, timestamps,
//! uid/gid, `readdir` order, writable permission bits) and security hazards
//! (escaping symlinks, FIFOs, sockets, device nodes, unbounded files). This
//! module translates a host file or directory into a pure, bounded,
//! content-addressed [`FsTree`] whose canonical bytes depend solely on relative
//! paths, node kinds, file contents, and in-root symlink targets.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

use super::{BadComponent, FsTree, Node, validate_component};

/// Default cumulative payload byte limit when packing a host path (64 MiB).
pub const DEFAULT_PACK_MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
/// Default maximum number of filesystem entries when packing a host path.
pub const DEFAULT_PACK_MAX_ENTRIES: usize = 4_096;
/// Default maximum directory nesting depth when packing a host path.
pub const DEFAULT_PACK_MAX_DEPTH: usize = 32;

#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0o0100_000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0o0400_000;
#[cfg(target_os = "macos")]
const UNIX_O_NOFOLLOW: i32 = 0x0100;

/// Hard resource bounds enforced while packing a host path into an [`FsTree`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FsTreePackLimits {
    /// Maximum cumulative file payload bytes packed across the entire tree.
    pub max_total_bytes: u64,
    /// Maximum total filesystem entries (files, directories, and symlinks).
    pub max_entries: usize,
    /// Maximum directory recursion depth relative to the packed root.
    pub max_depth: usize,
}

impl Default for FsTreePackLimits {
    fn default() -> Self {
        Self {
            max_total_bytes: DEFAULT_PACK_MAX_TOTAL_BYTES,
            max_entries: DEFAULT_PACK_MAX_ENTRIES,
            max_depth: DEFAULT_PACK_MAX_DEPTH,
        }
    }
}

/// Error returned while packing a host file or directory into a canonical [`FsTree`].
#[derive(Debug, thiserror::Error)]
pub enum FsTreeError {
    /// A filesystem operation on a host path failed.
    #[error("pack 9p tree {operation} `{path}`: {source}")]
    Io {
        /// Closed filesystem operation name.
        operation: &'static str,
        /// Host path involved in the failure.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The host path or one of its entries is not a regular file, directory, or safe symlink.
    #[error("pack 9p tree rejected unsupported file type at `{path}`")]
    UnsupportedFileType {
        /// Host path of the rejected entry (for example FIFO, socket, device, or top-level symlink).
        path: PathBuf,
    },
    /// A symlink target is absolute, empty, or climbs above the packed root directory.
    #[error("pack 9p tree rejected symlink `{path}` pointing outside root (`{target}`)")]
    SymlinkEscapesRoot {
        /// Host path of the offending symlink.
        path: PathBuf,
        /// Recorded symlink target string.
        target: String,
    },
    /// A host filename or symlink target is not valid UTF-8.
    #[error("pack 9p tree encountered non-UTF-8 name or target at `{path}`")]
    InvalidUtf8 {
        /// Host path with invalid UTF-8 metadata.
        path: PathBuf,
    },
    /// A packed path component failed [`validate_component`].
    #[error("pack 9p tree rejected invalid path component: {0}")]
    InvalidComponent(#[from] BadComponent),
    /// Packing exceeded [`FsTreePackLimits::max_total_bytes`].
    #[error("pack 9p tree exceeded maximum total bytes ({limit})")]
    TotalBytesLimitExceeded {
        /// Configured byte ceiling.
        limit: u64,
    },
    /// Packing exceeded [`FsTreePackLimits::max_entries`].
    #[error("pack 9p tree exceeded maximum entry count ({limit})")]
    EntryLimitExceeded {
        /// Configured entry ceiling.
        limit: usize,
    },
    /// Packing exceeded [`FsTreePackLimits::max_depth`].
    #[error("pack 9p tree exceeded maximum directory depth ({limit})")]
    DepthLimitExceeded {
        /// Configured depth ceiling.
        limit: usize,
    },
}

impl FsTree {
    /// Packs a host regular file or directory into a deterministic read-only [`FsTree`].
    ///
    /// # Layout
    ///
    /// - **Single regular file**: produces a root directory containing both
    ///   `/entrypoint` and `/bin/<filename>` with the exact host file bytes:
    ///
    ///   ```text
    ///   /
    ///   ├── entrypoint        (regular file, 0o555)
    ///   └── bin/
    ///       └── <filename>    (regular file, 0o555)
    ///   ```
    ///
    /// - **Directory**: recursively walks entries in sorted UTF-8 filename
    ///   order using `O_NOFOLLOW` on Unix. Regular files, subdirectories, and
    ///   relative symlinks that remain within the packed root are preserved;
    ///   escaping/absolute symlinks and special files (FIFOs, sockets, devices)
    ///   are rejected.
    ///
    /// Host timestamps, ownership, inodes, and writable mode bits are stripped
    /// by [`FsTree`]; every served node has fixed `0o555` permissions and
    /// path-hashed QIDs.
    ///
    /// # Errors
    ///
    /// Returns [`FsTreeError`] when `path` cannot be opened, contains an
    /// unsupported file type or escaping symlink, has non-UTF-8 or illegal path
    /// components, or exceeds any bound in `limits`.
    pub fn from_host_path(path: &Path, limits: FsTreePackLimits) -> Result<Self, FsTreeError> {
        let metadata = fs::symlink_metadata(path).map_err(|source| FsTreeError::Io {
            operation: "stat",
            path: path.to_path_buf(),
            source,
        })?;
        let file_type = metadata.file_type();

        if file_type.is_file() {
            return pack_single_file(path, limits);
        }
        if file_type.is_dir() {
            return pack_directory_root(path, limits);
        }

        Err(FsTreeError::UnsupportedFileType {
            path: path.to_path_buf(),
        })
    }
}

fn pack_single_file(path: &Path, limits: FsTreePackLimits) -> Result<FsTree, FsTreeError> {
    if limits.max_entries == 0 {
        return Err(FsTreeError::EntryLimitExceeded {
            limit: limits.max_entries,
        });
    }
    let raw_name = path
        .file_name()
        .ok_or_else(|| FsTreeError::UnsupportedFileType {
            path: path.to_path_buf(),
        })?;
    let filename = raw_name
        .to_str()
        .ok_or_else(|| FsTreeError::InvalidUtf8 {
            path: path.to_path_buf(),
        })?
        .to_owned();
    validate_component(&filename)?;

    let mut total_bytes = 0_u64;
    let content = read_regular_file_nofollow(path, &mut total_bytes, limits.max_total_bytes)?;

    let mut bin_children = BTreeMap::new();
    bin_children.insert(
        filename,
        Node::File {
            content: content.clone(),
        },
    );

    let mut root_children = BTreeMap::new();
    root_children.insert(String::from("entrypoint"), Node::File { content });
    root_children.insert(
        String::from("bin"),
        Node::Directory {
            children: bin_children,
        },
    );

    FsTree::try_new(Node::Directory {
        children: root_children,
    })
    .map_err(FsTreeError::InvalidComponent)
}

fn pack_directory_root(root: &Path, limits: FsTreePackLimits) -> Result<FsTree, FsTreeError> {
    verify_directory_nofollow(root)?;
    let mut state = PackWalkState {
        limits,
        entries: 0,
        total_bytes: 0,
    };
    let children = walk_directory(root, 0, &mut state)?;
    FsTree::try_new(Node::Directory { children }).map_err(FsTreeError::InvalidComponent)
}

struct PackWalkState {
    limits: FsTreePackLimits,
    entries: usize,
    total_bytes: u64,
}

impl PackWalkState {
    fn record_entry(&mut self) -> Result<(), FsTreeError> {
        let next = self
            .entries
            .checked_add(1)
            .ok_or(FsTreeError::EntryLimitExceeded {
                limit: self.limits.max_entries,
            })?;
        if next > self.limits.max_entries {
            return Err(FsTreeError::EntryLimitExceeded {
                limit: self.limits.max_entries,
            });
        }
        self.entries = next;
        Ok(())
    }
}

fn walk_directory(
    dir_path: &Path,
    depth: usize,
    state: &mut PackWalkState,
) -> Result<BTreeMap<String, Node>, FsTreeError> {
    let read_dir = fs::read_dir(dir_path).map_err(|source| FsTreeError::Io {
        operation: "read directory",
        path: dir_path.to_path_buf(),
        source,
    })?;

    let mut named_entries = Vec::new();
    for entry_result in read_dir {
        let entry = entry_result.map_err(|source| FsTreeError::Io {
            operation: "read directory entry",
            path: dir_path.to_path_buf(),
            source,
        })?;
        let entry_path = entry.path();
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| FsTreeError::InvalidUtf8 {
                path: entry_path.clone(),
            })?;
        validate_component(&name)?;
        named_entries.push((name, entry_path));
    }
    // Sort before descending so both tree construction and fail-closed errors
    // are independent of host `readdir` order.
    named_entries.sort_by(|left, right| left.0.cmp(&right.0));

    let mut children = BTreeMap::new();
    for (name, entry_path) in named_entries {
        state.record_entry()?;
        let metadata = fs::symlink_metadata(&entry_path).map_err(|source| FsTreeError::Io {
            operation: "stat",
            path: entry_path.clone(),
            source,
        })?;
        let file_type = metadata.file_type();

        let node = if file_type.is_file() {
            let content = read_regular_file_nofollow(
                &entry_path,
                &mut state.total_bytes,
                state.limits.max_total_bytes,
            )?;
            Node::File { content }
        } else if file_type.is_dir() {
            let child_depth = depth
                .checked_add(1)
                .ok_or(FsTreeError::DepthLimitExceeded {
                    limit: state.limits.max_depth,
                })?;
            if child_depth > state.limits.max_depth {
                return Err(FsTreeError::DepthLimitExceeded {
                    limit: state.limits.max_depth,
                });
            }
            verify_directory_nofollow(&entry_path)?;
            let sub_children = walk_directory(&entry_path, child_depth, state)?;
            Node::Directory {
                children: sub_children,
            }
        } else if file_type.is_symlink() {
            let target = read_contained_symlink(&entry_path, depth)?;
            Node::Symlink { target }
        } else {
            return Err(FsTreeError::UnsupportedFileType { path: entry_path });
        };

        children.insert(name, node);
    }

    Ok(children)
}

fn open_nofollow(path: &Path) -> Result<File, FsTreeError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(UNIX_O_NOFOLLOW);
    }
    options.open(path).map_err(|source| FsTreeError::Io {
        operation: "open",
        path: path.to_path_buf(),
        source,
    })
}

fn verify_directory_nofollow(path: &Path) -> Result<(), FsTreeError> {
    let dir = open_nofollow(path)?;
    let metadata = dir.metadata().map_err(|source| FsTreeError::Io {
        operation: "fstat",
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_dir() {
        return Err(FsTreeError::UnsupportedFileType {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

fn read_regular_file_nofollow(
    path: &Path,
    total_bytes: &mut u64,
    max_total_bytes: u64,
) -> Result<Vec<u8>, FsTreeError> {
    let file = open_nofollow(path)?;
    let metadata = file.metadata().map_err(|source| FsTreeError::Io {
        operation: "fstat",
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_file() {
        return Err(FsTreeError::UnsupportedFileType {
            path: path.to_path_buf(),
        });
    }

    let remaining = max_total_bytes.saturating_sub(*total_bytes);
    let read_cap = remaining.saturating_add(1);
    let mut content = Vec::new();
    file.take(read_cap)
        .read_to_end(&mut content)
        .map_err(|source| FsTreeError::Io {
            operation: "read",
            path: path.to_path_buf(),
            source,
        })?;

    let read_len =
        u64::try_from(content.len()).map_err(|_| FsTreeError::TotalBytesLimitExceeded {
            limit: max_total_bytes,
        })?;
    let next_total =
        total_bytes
            .checked_add(read_len)
            .ok_or(FsTreeError::TotalBytesLimitExceeded {
                limit: max_total_bytes,
            })?;
    if next_total > max_total_bytes {
        return Err(FsTreeError::TotalBytesLimitExceeded {
            limit: max_total_bytes,
        });
    }
    *total_bytes = next_total;
    Ok(content)
}

/// Reads a symlink target and rejects empty, NUL-containing, absolute, or
/// root-escaping targets.
///
/// `parent_depth` is the number of directory components from the packed root
/// to the directory containing the symlink (`0` for links directly under `/`).
fn read_contained_symlink(path: &Path, parent_depth: usize) -> Result<String, FsTreeError> {
    let raw_target = fs::read_link(path).map_err(|source| FsTreeError::Io {
        operation: "readlink",
        path: path.to_path_buf(),
        source,
    })?;
    let target =
        raw_target
            .into_os_string()
            .into_string()
            .map_err(|_| FsTreeError::InvalidUtf8 {
                path: path.to_path_buf(),
            })?;
    if target.is_empty() || target.contains('\0') {
        return Err(FsTreeError::SymlinkEscapesRoot {
            path: path.to_path_buf(),
            target,
        });
    }

    let mut depth = isize::try_from(parent_depth).map_err(|_| FsTreeError::SymlinkEscapesRoot {
        path: path.to_path_buf(),
        target: target.clone(),
    })?;
    for component in Path::new(&target).components() {
        match component {
            Component::CurDir => {}
            Component::Normal(_) => {
                depth = depth
                    .checked_add(1)
                    .ok_or_else(|| FsTreeError::SymlinkEscapesRoot {
                        path: path.to_path_buf(),
                        target: target.clone(),
                    })?;
            }
            Component::ParentDir => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| FsTreeError::SymlinkEscapesRoot {
                        path: path.to_path_buf(),
                        target: target.clone(),
                    })?;
                if depth < 0 {
                    return Err(FsTreeError::SymlinkEscapesRoot {
                        path: path.to_path_buf(),
                        target,
                    });
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(FsTreeError::SymlinkEscapesRoot {
                    path: path.to_path_buf(),
                    target,
                });
            }
        }
    }

    Ok(target)
}

#[cfg(test)]
// crucible-lint: allow panic-shortcut -- unit-test fixtures and assertions fail loudly.
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn unique_temp_dir(label: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "crucible-fs-tree-pack-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn pack_single_regular_file_populates_entrypoint_and_bin_entry() {
        let dir = unique_temp_dir("single-file");
        let binary = dir.join("my-server");
        let payload = b"#!/bin/sh\necho hello\n";
        fs::write(&binary, payload).expect("write binary");

        let tree =
            FsTree::from_host_path(&binary, FsTreePackLimits::default()).expect("pack single file");
        assert_eq!(
            tree.resolve(&[String::from("entrypoint")]),
            Some(&Node::File {
                content: payload.to_vec(),
            })
        );
        assert_eq!(
            tree.resolve(&[String::from("bin"), String::from("my-server")]),
            Some(&Node::File {
                content: payload.to_vec(),
            })
        );
        let attr = tree
            .getattr(&[String::from("entrypoint")], 0)
            .expect("entrypoint getattr");
        assert_eq!(attr.mode & 0o777, 0o555);
        assert_eq!(attr.uid, 0);
        assert_eq!(attr.gid, 0);

        // Packing an identically named file from a different directory yields the
        // exact same canonical bytes and BLAKE3 content hash.
        let other_dir = unique_temp_dir("single-file-other");
        let other_binary = other_dir.join("my-server");
        fs::write(&other_binary, payload).expect("write second binary");
        let other_tree = FsTree::from_host_path(&other_binary, FsTreePackLimits::default())
            .expect("pack second single file");
        assert_eq!(tree.canonical_bytes(), other_tree.canonical_bytes());
        assert_eq!(tree.content_hash(), other_tree.content_hash());

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&other_dir);
    }

    #[test]
    fn pack_directory_is_deterministic_and_preserves_contained_symlinks() {
        let dir_a = unique_temp_dir("dir-a");
        let dir_b = unique_temp_dir("dir-b");

        // Populate in opposite orders to prove host readdir/inode independence.
        fs::create_dir_all(dir_a.join("bin")).expect("mkdir bin a");
        fs::create_dir_all(dir_a.join("lib")).expect("mkdir lib a");
        fs::write(dir_a.join("bin/app"), b"app-bytes").expect("write app a");
        fs::write(dir_a.join("lib/libfoo.so"), b"lib-bytes").expect("write lib a");
        #[cfg(unix)]
        std::os::unix::fs::symlink("bin/app", dir_a.join("entrypoint")).expect("symlink a");
        #[cfg(unix)]
        std::os::unix::fs::symlink("../lib/libfoo.so", dir_a.join("bin/foo.so"))
            .expect("nested relative symlink a");

        fs::create_dir_all(dir_b.join("lib")).expect("mkdir lib b");
        fs::create_dir_all(dir_b.join("bin")).expect("mkdir bin b");
        fs::write(dir_b.join("lib/libfoo.so"), b"lib-bytes").expect("write lib b");
        fs::write(dir_b.join("bin/app"), b"app-bytes").expect("write app b");
        #[cfg(unix)]
        std::os::unix::fs::symlink("../lib/libfoo.so", dir_b.join("bin/foo.so"))
            .expect("nested relative symlink b");
        #[cfg(unix)]
        std::os::unix::fs::symlink("bin/app", dir_b.join("entrypoint")).expect("symlink b");

        let tree_a =
            FsTree::from_host_path(&dir_a, FsTreePackLimits::default()).expect("pack dir a");
        let tree_b =
            FsTree::from_host_path(&dir_b, FsTreePackLimits::default()).expect("pack dir b");
        assert_eq!(tree_a.canonical_bytes(), tree_b.canonical_bytes());
        assert_eq!(tree_a.content_hash(), tree_b.content_hash());
        assert_eq!(
            FsTree::from_canonical_bytes(&tree_a.canonical_bytes()).expect("round-trip decode"),
            tree_a
        );

        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);
    }

    #[cfg(unix)]
    #[test]
    fn pack_rejects_escaping_symlinks_top_level_symlinks_and_sockets() {
        let dir = unique_temp_dir("reject-unsafe");
        fs::create_dir_all(dir.join("sub")).expect("mkdir sub");

        // Top-level symlink is rejected.
        let top_file = dir.join("real");
        fs::write(&top_file, b"ok").expect("write real");
        let top_link = dir.join("top-link");
        std::os::unix::fs::symlink(&top_file, &top_link).expect("create top symlink");
        assert!(matches!(
            FsTree::from_host_path(&top_link, FsTreePackLimits::default()),
            Err(FsTreeError::UnsupportedFileType { .. })
        ));
        fs::remove_file(&top_link).expect("remove top link");

        // Relative symlink climbing above root is rejected.
        let escape_dir = unique_temp_dir("escape-rel");
        fs::create_dir_all(escape_dir.join("sub")).expect("mkdir sub");
        std::os::unix::fs::symlink("../../etc/passwd", escape_dir.join("sub/leak"))
            .expect("create escaping symlink");
        assert!(matches!(
            FsTree::from_host_path(&escape_dir, FsTreePackLimits::default()),
            Err(FsTreeError::SymlinkEscapesRoot { .. })
        ));

        // Absolute symlink is rejected.
        let abs_dir = unique_temp_dir("escape-abs");
        std::os::unix::fs::symlink("/etc/passwd", abs_dir.join("abs"))
            .expect("create absolute symlink");
        assert!(matches!(
            FsTree::from_host_path(&abs_dir, FsTreePackLimits::default()),
            Err(FsTreeError::SymlinkEscapesRoot { .. })
        ));

        // Unix domain socket is rejected.
        let sock_dir = unique_temp_dir("reject-sock");
        let _listener = std::os::unix::net::UnixListener::bind(sock_dir.join("demo.sock"))
            .expect("bind unix socket");
        assert!(matches!(
            FsTree::from_host_path(&sock_dir, FsTreePackLimits::default()),
            Err(FsTreeError::UnsupportedFileType { .. })
        ));

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&escape_dir);
        let _ = fs::remove_dir_all(&abs_dir);
        let _ = fs::remove_dir_all(&sock_dir);
    }

    #[test]
    fn pack_enforces_bytes_entries_and_depth_limits() {
        let dir = unique_temp_dir("limits");
        fs::create_dir_all(dir.join("a/b/c")).expect("mkdir nested");
        fs::write(dir.join("a/one"), b"123456").expect("write one");
        fs::write(dir.join("a/b/two"), b"123456").expect("write two");

        assert!(matches!(
            FsTree::from_host_path(
                &dir,
                FsTreePackLimits {
                    max_total_bytes: 10,
                    max_entries: 100,
                    max_depth: 10,
                }
            ),
            Err(FsTreeError::TotalBytesLimitExceeded { limit: 10 })
        ));

        assert!(matches!(
            FsTree::from_host_path(
                &dir,
                FsTreePackLimits {
                    max_total_bytes: 1_024,
                    max_entries: 2,
                    max_depth: 10,
                }
            ),
            Err(FsTreeError::EntryLimitExceeded { limit: 2 })
        ));

        assert!(matches!(
            FsTree::from_host_path(
                &dir,
                FsTreePackLimits {
                    max_total_bytes: 1_024,
                    max_entries: 100,
                    max_depth: 2,
                }
            ),
            Err(FsTreeError::DepthLimitExceeded { limit: 2 })
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
