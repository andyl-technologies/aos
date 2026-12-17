//! Host-side build output promoter: `openat2`-confined scanning, canonical NAR
//! serialization, independent hashing, reference scanning, FOD verification,
//! and Terrane catalog binding emission.
//!
//! # Security invariants
//!
//! 1. **Kernel-enforced path confinement**: every directory traversal and file
//!    open under `<worker>/output` uses Linux `openat2(2)` with
//!    `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`, probing
//!    with `O_PATH | O_NOFOLLOW` before opening for reading so FIFOs cannot
//!    block the broker and device nodes are never opened.
//! 2. **Symlink escape rejection**: symlinks pointing outside the output root
//!    (via `..` underflow or absolute paths outside `/nix/store/<allowed>`)
//!    are rejected with [`PromoteError::SymlinkEscape`].
//! 3. **Host-computed provenance**: the broker independently computes
//!    SHA-256 `nar_hash`, BLAKE3 `content_digest`, `nar_size`, and store-path
//!    references strictly restricted to `allowed_refs`, never trusting
//!    guest-claimed hashes or reference lists.
//! 4. **Disclosure lattice monotonicity**: promoting an output tainted with
//!    `private/<name>` into `"public"` or a disjoint `"private/<other>"`
//!    fails closed with [`PromoteError::DomainDowngradeForbidden`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io::{self, Read as _};
use std::os::fd::{
    AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, IntoRawFd as _, OwnedFd, RawFd,
};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use sha2::{Digest as _, Sha256, Sha512};
use terrane_catalog::provenance::{ScopedLabel, TrustScope, Variant};
use terrane_catalog::wal::{EntryKind, WalEntry};
use terrane_core::base::Digest;
use terrane_format::manifest::store_file;
use terrane_nar::{DEFAULT_STORE_DIR, Lit, StorePath, base32};
use terrane_surfaces::nix::catalog::{
    Config as NixCatalogConfig, NIX_NAMESPACE, NixBinding, NixBindingPayload, NixBindingWalMeta,
    binding_valid, nar_content_id, nix_binding_metadata_digest,
};
use thiserror::Error;

use crate::scope::{domain_leq, validate_domain};

/// Linux `openat2(2)` `resolve` flag: forbid escaping beneath `dirfd`.
const RESOLVE_BENEATH: u64 = 0x08;
/// Linux `openat2(2)` `resolve` flag: forbid traversing any symlink.
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
/// Linux `openat2(2)` `resolve` flag: forbid traversing `/proc` magiclinks.
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;

/// Combined `openat2` resolve mask enforced on every output-tree open.
const STRICT_RESOLVE_FLAGS: u64 = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;

/// Maximum directory nesting depth permitted during `<worker>/output` scanning.
pub const MAX_OUTPUT_SCAN_DEPTH: usize = 128;

/// Maximum symlink target length accepted during scanning (`4096` bytes).
const MAX_SYMLINK_TARGET_BYTES: usize = 4096;

/// Maximum chained symlink hops resolved during tree-aware validation
/// (matches Linux `MAXSYMLINKS` = 40, rejecting cycles and excessive chains).
pub const MAX_SYMLINK_HOPS: usize = 40;

/// Default maximum total file payload scanned per promoted output (`256 MiB`).
pub const DEFAULT_MAX_PROMOTE_BYTES: u64 = 256 * 1024 * 1024;

/// Default maximum total filesystem entries (files + directories + symlinks)
/// scanned per promoted output.
pub const DEFAULT_MAX_PROMOTE_ENTRIES: usize = 65_536;

/// Fixed per-entry metadata overhead charged against `remaining_bytes` during
/// output scanning so metadata-only trees (millions of empty files/symlinks)
/// cannot exhaust swapless host memory.
const ENTRY_METADATA_OVERHEAD_BYTES: u64 = 128;

/// Kernel ABI structure passed to Linux `openat2(2)`.
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// Errors returned by host-side build output promotion.
#[derive(Debug, Error)]
pub enum PromoteError {
    /// Output store path is not a valid `/nix/store/<32-nixbase32>-<name>`.
    #[error("invalid output store path `{path}`")]
    InvalidStorePath {
        /// Offending path string.
        path: String,
    },

    /// Output or target Terrane disclosure domain is malformed.
    #[error("invalid disclosure domain `{domain}`")]
    InvalidDomain {
        /// Offending domain string.
        domain: String,
    },

    /// Attempted to promote an output into a lower or disjoint domain
    /// (for example `private/team-a` into `public`).
    #[error("cannot promote `{output_domain}` output into target domain `{target_domain}`")]
    DomainDowngradeForbidden {
        /// Taint domain of the built output.
        output_domain: String,
        /// Requested publication domain.
        target_domain: String,
    },

    /// Output root or a child symlink attempted to escape `<worker>/output`.
    #[error("symlink escape rejected at `{path}`: {reason}")]
    SymlinkEscape {
        /// Relative path inside the output tree.
        path: String,
        /// Reason the symlink was refused.
        reason: String,
    },

    /// Output tree contained a disallowed filesystem object (FIFO, device node,
    /// or Unix socket).
    #[error("unsupported file type at `{path}` (mode 0o{mode:o})")]
    UnsupportedFileType {
        /// Relative path inside the output tree.
        path: String,
        /// Raw `st_mode` file type bits.
        mode: u32,
    },

    /// Output tree exceeded the configured byte or directory depth budget.
    #[error("output tree exceeded promotion limit: {reason}")]
    LimitExceeded {
        /// Human-readable limit description.
        reason: String,
    },

    /// Fixed-output derivation hash did not match the declared `outputHash`.
    #[error("FOD hash mismatch for `{algo}`: expected `{expected}`, got `{actual}`")]
    FodHashMismatch {
        /// Declared hash algorithm.
        algo: String,
        /// Expected digest string.
        expected: String,
        /// Actual computed digest string.
        actual: String,
    },

    /// Fixed-output derivation declared an unsupported algorithm or malformed
    /// expected hash encoding.
    #[error("invalid FOD hash declaration `{algo}:{expected}`")]
    InvalidFodHash {
        /// Declared hash algorithm.
        algo: String,
        /// Declared expected hash string.
        expected: String,
    },

    /// Canonical NAR serialization or Terrane catalog binding check failed.
    #[error("catalog binding construction failed: {0}")]
    Catalog(String),

    /// Underlying filesystem or syscall I/O error.
    #[error("I/O error while promoting `{path}`: {source}")]
    Io {
        /// Path associated with the error.
        path: String,
        /// Underlying OS error.
        #[source]
        source: io::Error,
    },
}

/// Inputs to [`promote_output`].
#[derive(Debug)]
pub struct PromoteRequest<'a> {
    /// Host path to `<worker>/output` produced by the ephemeral build sandbox.
    pub output_dir: &'a Path,
    /// Target full Nix store path (`/nix/store/<32-nixbase32>-<name>`).
    pub store_path: &'a str,
    /// Taint domain `D_drv` computed from the derivation's inputs.
    pub output_domain: &'a str,
    /// Target catalog publication domain (must satisfy `output_domain <= target_domain`).
    pub target_domain: &'a str,
    /// Terrane provenance selector tier label recorded on the emitted variant.
    pub selector_tier: &'a str,
    /// Complete set of in-scope store paths allowed to be recorded as references.
    pub allowed_refs: &'a BTreeSet<String>,
    /// Optional content-pinned NAR digests for known `allowed_refs` paths.
    pub ref_nar_hashes: &'a BTreeMap<String, Digest>,
    /// Optional FOD `(hash_algo, expected_hash)` to verify before promotion.
    pub fod_hash: Option<(&'a str, &'a str)>,
    /// Attestation timestamp (Unix seconds) written into [`WalEntry`].
    pub attested_at: u64,
    /// Maximum scanned payload bytes permitted for this output.
    pub max_bytes: u64,
}

/// Verified host-promoted build output ready to record in `SessionBuilt(S)`
/// and append to Terrane's writer WAL.
#[derive(Debug, Clone)]
pub struct PromotedOutput {
    /// Full `/nix/store/<hash>-<name>` store path.
    pub store_path: String,
    /// Provenance disclosure domain taint `D_drv`.
    pub domain: String,
    /// Verified in-memory canonical filesystem tree scanned under `openat2`
    /// (used to materialize `.broker-store` without re-reading worker `/work`).
    pub tree: Lit,
    /// Deterministic canonical uncompressed NAR bytes.
    pub nar_bytes: Vec<u8>,
    /// Independently computed SHA-256 digest of `nar_bytes`.
    pub nar_hash_sha256: [u8; 32],
    /// Independently computed BLAKE3 content digest of `nar_bytes`.
    pub content_digest: [u8; 32],
    /// Byte length of `nar_bytes`.
    pub nar_size: u64,
    /// Verified direct Nix store references restricted to `allowed_refs`.
    pub references: Vec<String>,
    /// Validated Terrane [`NixBinding`] ready for catalog indexing.
    pub nix_binding: NixBinding,
    /// Terrane [`WalEntry`] ready for writer WAL submission in `target_domain`.
    pub wal_entry: WalEntry,
}

/// RAII guard for a `libc::DIR` handle created by `fdopendir`.
struct DirGuard(*mut libc::DIR);

impl DirGuard {
    fn fd(&self) -> BorrowedFd<'_> {
        // SAFETY: `self.0` is a live `DIR*` owned by `DirGuard` until `Drop`.
        let raw = unsafe { libc::dirfd(self.0) };
        // SAFETY: `dirfd` returns the open underlying descriptor owned by `self.0`.
        unsafe { BorrowedFd::borrow_raw(raw) }
    }
}

impl Drop for DirGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` was created by `libc::fdopendir` and is closed once here.
        unsafe {
            libc::closedir(self.0);
        }
    }
}

fn openat2_strict(
    dir_fd: BorrowedFd<'_>,
    c_rel: &CStr,
    open_flags: libc::c_int,
) -> io::Result<OwnedFd> {
    let how = OpenHow {
        flags: u64::from(open_flags as u32),
        mode: 0,
        resolve: STRICT_RESOLVE_FLAGS,
    };
    // SAFETY: Raw Linux `openat2(2)` syscall with a valid open `dir_fd`, NUL-terminated
    // `c_rel`, and properly initialized `OpenHow` struct and size.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir_fd.as_raw_fd(),
            c_rel.as_ptr(),
            &raw const how,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `openat2` returned a newly opened non-negative file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

fn fstat_fd(fd: BorrowedFd<'_>) -> io::Result<libc::stat> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `fd` is a valid open file descriptor and `st` points to writable `stat` memory.
    let rc = unsafe { libc::fstat(fd.as_raw_fd(), st.as_mut_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstat` succeeded and initialized `st`.
    Ok(unsafe { st.assume_init() })
}

fn fstatat_nofollow(dir_fd: BorrowedFd<'_>, c_name: &CStr) -> io::Result<libc::stat> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `dir_fd` is valid, `c_name` is NUL-terminated, and `st` is writable.
    let rc = unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstatat` succeeded and initialized `st`.
    Ok(unsafe { st.assume_init() })
}

fn readlinkat_bytes(dir_fd: BorrowedFd<'_>, c_name: &CStr) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; MAX_SYMLINK_TARGET_BYTES + 1];
    // SAFETY: `dir_fd` is valid, `c_name` is NUL-terminated, and `buf` is writable for `buf.len()`.
    let n = unsafe {
        libc::readlinkat(
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let len = usize::try_from(n).map_err(|_| io::Error::other("negative readlinkat length"))?;
    if len > MAX_SYMLINK_TARGET_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "symlink target exceeds maximum length",
        ));
    }
    buf.truncate(len);
    Ok(buf)
}

fn open_dir_anchor(path: &Path) -> io::Result<OwnedFd> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in anchor path"))?;
    // SAFETY: `c_path` is a valid NUL-terminated path string; flags require a non-symlink directory.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `open` returned a valid newly opened descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

enum AbsoluteSymlinkKind {
    /// Absolute symlink targeting `/nix/store/<self>/...`; carries relative segments inside `self`.
    SelfTree(Vec<Vec<u8>>),
    /// Absolute symlink targeting an external allowed `/nix/store/<dep>/...`; carries relative segments inside `<dep>`.
    ExternalAllowed(Vec<Vec<u8>>),
}

fn classify_absolute_symlink(
    rel_path: &str,
    target: &[u8],
    allowed_refs: &BTreeSet<String>,
    self_store_path: &str,
) -> Result<AbsoluteSymlinkKind, PromoteError> {
    let target_str = std::str::from_utf8(target).map_err(|_| PromoteError::SymlinkEscape {
        path: rel_path.to_string(),
        reason: "non-UTF-8 absolute symlink target".to_string(),
    })?;
    let rest =
        target_str
            .strip_prefix("/nix/store/")
            .ok_or_else(|| PromoteError::SymlinkEscape {
                path: rel_path.to_string(),
                reason: format!("absolute symlink `{target_str}` escapes /nix/store"),
            })?;
    let mut components = rest.split('/');
    let base = components.next().unwrap_or("");
    let store_root = format!("/nix/store/{base}");
    if StorePath::parse(base.as_bytes()).is_none()
        || (store_root != self_store_path && !allowed_refs.contains(&store_root))
    {
        return Err(PromoteError::SymlinkEscape {
            path: rel_path.to_string(),
            reason: format!("absolute symlink `{target_str}` targets out-of-scope store path"),
        });
    }
    let subpath: Vec<Vec<u8>> = components
        .filter(|seg| !seg.is_empty())
        .map(|seg| seg.as_bytes().to_vec())
        .collect();
    if store_root == self_store_path {
        Ok(AbsoluteSymlinkKind::SelfTree(subpath))
    } else {
        Ok(AbsoluteSymlinkKind::ExternalAllowed(subpath))
    }
}

fn check_external_subpath_confined(
    rel_path: &str,
    subpath: &[Vec<u8>],
    trailing: &VecDeque<Vec<u8>>,
) -> Result<(), PromoteError> {
    let mut sub_depth: isize = 0;
    for seg in subpath.iter().chain(trailing.iter()) {
        if seg.is_empty() || seg == b"." {
            continue;
        }
        if seg == b".." {
            sub_depth -= 1;
            if sub_depth < 0 {
                return Err(PromoteError::SymlinkEscape {
                    path: rel_path.to_string(),
                    reason: "symlink chain traverses above allowed store path root".to_string(),
                });
            }
        } else {
            sub_depth += 1;
        }
    }
    Ok(())
}

fn lookup_in_lit<'a>(root: &'a Lit, dir_path: &[Vec<u8>], name: &[u8]) -> Option<&'a Lit> {
    let mut current = root;
    for comp in dir_path {
        let Lit::Dir(entries) = current else {
            return None;
        };
        let idx = entries
            .binary_search_by(|(entry_name, _)| entry_name.as_slice().cmp(comp.as_slice()))
            .ok()?;
        current = &entries[idx].1;
    }
    let Lit::Dir(entries) = current else {
        return None;
    };
    let idx = entries
        .binary_search_by(|(entry_name, _)| entry_name.as_slice().cmp(name))
        .ok()?;
    Some(&entries[idx].1)
}

fn validate_symlink_syntax(rel_path: &str, target: &[u8]) -> Result<(), PromoteError> {
    if target.is_empty() || target.contains(&0) {
        return Err(PromoteError::SymlinkEscape {
            path: rel_path.to_string(),
            reason: "empty or NUL-containing symlink target".to_string(),
        });
    }
    Ok(())
}

fn resolve_symlink_in_tree(
    root: &Lit,
    start_dir: &[Vec<u8>],
    initial_target: &[u8],
    rel_path: &str,
    allowed_refs: &BTreeSet<String>,
    self_store_path: &str,
) -> Result<(), PromoteError> {
    validate_symlink_syntax(rel_path, initial_target)?;

    let mut cur_dir: Vec<Vec<u8>> = start_dir.to_vec();
    let mut pending: VecDeque<Vec<u8>> = VecDeque::new();
    let mut hops: usize = 0;

    if initial_target[0] == b'/' {
        match classify_absolute_symlink(rel_path, initial_target, allowed_refs, self_store_path)? {
            AbsoluteSymlinkKind::SelfTree(subpath) => {
                cur_dir.clear();
                pending.extend(subpath);
            }
            AbsoluteSymlinkKind::ExternalAllowed(subpath) => {
                return check_external_subpath_confined(rel_path, &subpath, &pending);
            }
        }
    } else {
        for seg in initial_target.split(|&b| b == b'/') {
            if !seg.is_empty() {
                pending.push_back(seg.to_vec());
            }
        }
    }

    while let Some(seg) = pending.pop_front() {
        if seg.is_empty() || seg == b"." {
            continue;
        }
        if seg == b".." {
            if cur_dir.pop().is_none() {
                return Err(PromoteError::SymlinkEscape {
                    path: rel_path.to_string(),
                    reason: "relative symlink chain escapes output root via `..`".to_string(),
                });
            }
            continue;
        }

        if let Some(Lit::Symlink(next_target)) = lookup_in_lit(root, &cur_dir, &seg) {
            hops += 1;
            if hops > MAX_SYMLINK_HOPS {
                return Err(PromoteError::SymlinkEscape {
                    path: rel_path.to_string(),
                    reason: format!(
                        "symlink chain exceeded {MAX_SYMLINK_HOPS}-hop limit (cycle or excessive indirection)"
                    ),
                });
            }
            validate_symlink_syntax(rel_path, next_target)?;
            if next_target[0] == b'/' {
                match classify_absolute_symlink(
                    rel_path,
                    next_target,
                    allowed_refs,
                    self_store_path,
                )? {
                    AbsoluteSymlinkKind::SelfTree(subpath) => {
                        cur_dir.clear();
                        for part in subpath.into_iter().rev() {
                            pending.push_front(part);
                        }
                    }
                    AbsoluteSymlinkKind::ExternalAllowed(subpath) => {
                        return check_external_subpath_confined(rel_path, &subpath, &pending);
                    }
                }
            } else {
                let parts: Vec<Vec<u8>> = next_target
                    .split(|&b| b == b'/')
                    .filter(|p| !p.is_empty())
                    .map(<[u8]>::to_vec)
                    .collect();
                for part in parts.into_iter().rev() {
                    pending.push_front(part);
                }
            }
        } else {
            cur_dir.push(seg);
        }
    }

    Ok(())
}

/// Validates every symlink in `root` with full tree-aware POSIX resolution
/// (up to [`MAX_SYMLINK_HOPS`] = 40 hops), rejecting cycles, chained relative
/// symlink escapes, and out-of-scope absolute store-path targets.
fn validate_tree_symlinks(
    root: &Lit,
    allowed_refs: &BTreeSet<String>,
    self_store_path: &str,
) -> Result<(), PromoteError> {
    fn walk(
        root: &Lit,
        node: &Lit,
        dir_path: &mut Vec<Vec<u8>>,
        rel_prefix: &str,
        allowed_refs: &BTreeSet<String>,
        self_store_path: &str,
    ) -> Result<(), PromoteError> {
        match node {
            Lit::Dir(entries) => {
                for (name, child) in entries {
                    let child_rel = if rel_prefix.is_empty() {
                        String::from_utf8_lossy(name).into_owned()
                    } else {
                        format!("{rel_prefix}/{}", String::from_utf8_lossy(name))
                    };
                    match child {
                        Lit::Symlink(target) => {
                            resolve_symlink_in_tree(
                                root,
                                dir_path,
                                target,
                                &child_rel,
                                allowed_refs,
                                self_store_path,
                            )?;
                        }
                        Lit::Dir(_) => {
                            dir_path.push(name.clone());
                            walk(
                                root,
                                child,
                                dir_path,
                                &child_rel,
                                allowed_refs,
                                self_store_path,
                            )?;
                            dir_path.pop();
                        }
                        Lit::File { .. } => {}
                    }
                }
                Ok(())
            }
            Lit::Symlink(target) => resolve_symlink_in_tree(
                root,
                dir_path,
                target,
                rel_prefix,
                allowed_refs,
                self_store_path,
            ),
            Lit::File { .. } => Ok(()),
        }
    }

    let mut dir_path = Vec::new();
    walk(root, root, &mut dir_path, "", allowed_refs, self_store_path)
}

struct ScanState {
    remaining_bytes: u64,
    remaining_entries: usize,
}

impl ScanState {
    fn charge_bytes(&mut self, bytes: u64, rel_path: &str) -> Result<(), PromoteError> {
        if bytes > self.remaining_bytes {
            return Err(PromoteError::LimitExceeded {
                reason: format!("entry `{rel_path}` exceeds remaining output byte budget"),
            });
        }
        self.remaining_bytes -= bytes;
        Ok(())
    }

    fn charge_entry(
        &mut self,
        name_len: usize,
        extra_bytes: u64,
        rel_path: &str,
    ) -> Result<(), PromoteError> {
        if self.remaining_entries == 0 {
            return Err(PromoteError::LimitExceeded {
                reason: format!("output tree exceeded maximum entry count at `{rel_path}`"),
            });
        }
        self.remaining_entries -= 1;

        let name_u64 = u64::try_from(name_len).unwrap_or(u64::MAX);
        let cost = ENTRY_METADATA_OVERHEAD_BYTES
            .saturating_add(name_u64)
            .saturating_add(extra_bytes);
        self.charge_bytes(cost, rel_path)
    }

    fn read_regular_file(
        &mut self,
        dir_fd: BorrowedFd<'_>,
        c_name: &CStr,
        rel_path: &str,
        expected_dev: libc::dev_t,
        expected_ino: libc::ino_t,
    ) -> Result<Lit, PromoteError> {
        let fd = openat2_strict(
            dir_fd,
            c_name,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
        .map_err(|source| PromoteError::Io {
            path: rel_path.to_string(),
            source,
        })?;
        let st = fstat_fd(fd.as_fd()).map_err(|source| PromoteError::Io {
            path: rel_path.to_string(),
            source,
        })?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || st.st_dev != expected_dev
            || st.st_ino != expected_ino
        {
            return Err(PromoteError::SymlinkEscape {
                path: rel_path.to_string(),
                reason: "file identity changed between probe and open".to_string(),
            });
        }
        let executable = (st.st_mode & 0o111) != 0;
        let file = File::from(fd);
        let read_cap = self.remaining_bytes.saturating_add(1);
        let mut contents = Vec::new();
        file.take(read_cap)
            .read_to_end(&mut contents)
            .map_err(|source| PromoteError::Io {
                path: rel_path.to_string(),
                source,
            })?;
        let len = u64::try_from(contents.len()).unwrap_or(u64::MAX);
        if len > self.remaining_bytes {
            return Err(PromoteError::LimitExceeded {
                reason: format!("file `{rel_path}` exceeds remaining output byte budget"),
            });
        }
        self.remaining_bytes -= len;
        Ok(Lit::File {
            executable,
            contents,
        })
    }

    fn scan_dir(
        &mut self,
        dir_fd: OwnedFd,
        rel_prefix: &str,
        depth: usize,
    ) -> Result<Lit, PromoteError> {
        if depth > MAX_OUTPUT_SCAN_DEPTH {
            return Err(PromoteError::LimitExceeded {
                reason: format!(
                    "directory depth exceeds {MAX_OUTPUT_SCAN_DEPTH} at `{rel_prefix}`"
                ),
            });
        }

        // SAFETY: `into_raw_fd` transfers ownership of the valid open directory descriptor to
        // `fdopendir`; if `fdopendir` fails we close the raw fd explicitly.
        let raw_fd = dir_fd.into_raw_fd();
        let dir_ptr = unsafe { libc::fdopendir(raw_fd) };
        if dir_ptr.is_null() {
            let err = io::Error::last_os_error();
            // SAFETY: `fdopendir` failed and did not assume ownership of `raw_fd`.
            unsafe {
                libc::close(raw_fd);
            }
            return Err(PromoteError::Io {
                path: rel_prefix.to_string(),
                source: err,
            });
        }
        let guard = DirGuard(dir_ptr);

        let mut names: Vec<Vec<u8>> = Vec::new();
        loop {
            // Reset errno before `readdir` so EOF (`null` with errno==0) is distinguishable
            // from an I/O error.
            // SAFETY: `__errno_location` returns the thread-local errno pointer on Linux.
            unsafe {
                *libc::__errno_location() = 0;
            }
            // SAFETY: `guard.0` is a live `DIR*` exclusively owned by this loop.
            let entry = unsafe { libc::readdir(guard.0) };
            if entry.is_null() {
                let err = io::Error::last_os_error();
                if err.raw_os_error().unwrap_or(0) != 0 {
                    return Err(PromoteError::Io {
                        path: rel_prefix.to_string(),
                        source: err,
                    });
                }
                break;
            }
            // SAFETY: `readdir` returned a valid `dirent*` whose `d_name` is NUL-terminated.
            let name_bytes = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()).to_bytes() };
            if name_bytes == b"." || name_bytes == b".." {
                continue;
            }
            if name_bytes.is_empty() || name_bytes.contains(&b'/') || name_bytes.contains(&0) {
                return Err(PromoteError::SymlinkEscape {
                    path: rel_prefix.to_string(),
                    reason: "invalid directory entry name".to_string(),
                });
            }
            // Charge entry count and filename/metadata overhead BEFORE buffering
            // filenames so million-entry directories cannot OOM the host.
            let child_rel = if rel_prefix.is_empty() {
                String::from_utf8_lossy(name_bytes).into_owned()
            } else {
                format!("{rel_prefix}/{}", String::from_utf8_lossy(name_bytes))
            };
            self.charge_entry(name_bytes.len(), 0, &child_rel)?;
            names.push(name_bytes.to_vec());
        }

        // Canonical NAR requires strictly ascending unsigned byte order.
        names.sort();

        let dir_borrowed = guard.fd();
        let mut children: Vec<(Vec<u8>, Lit)> = Vec::with_capacity(names.len());
        for name in names {
            let child_rel = if rel_prefix.is_empty() {
                String::from_utf8_lossy(&name).into_owned()
            } else {
                format!("{rel_prefix}/{}", String::from_utf8_lossy(&name))
            };
            let c_name =
                CString::new(name.as_slice()).map_err(|_| PromoteError::SymlinkEscape {
                    path: child_rel.clone(),
                    reason: "NUL byte in entry name".to_string(),
                })?;

            match openat2_strict(
                dir_borrowed,
                &c_name,
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            ) {
                Ok(probe_fd) => {
                    let st = fstat_fd(probe_fd.as_fd()).map_err(|source| PromoteError::Io {
                        path: child_rel.clone(),
                        source,
                    })?;
                    let ftype = st.st_mode & libc::S_IFMT;
                    match ftype {
                        libc::S_IFREG => {
                            let lit = self.read_regular_file(
                                dir_borrowed,
                                &c_name,
                                &child_rel,
                                st.st_dev,
                                st.st_ino,
                            )?;
                            children.push((name, lit));
                        }
                        libc::S_IFDIR => {
                            let child_dir = openat2_strict(
                                dir_borrowed,
                                &c_name,
                                libc::O_RDONLY
                                    | libc::O_DIRECTORY
                                    | libc::O_NOFOLLOW
                                    | libc::O_CLOEXEC,
                            )
                            .map_err(|source| PromoteError::Io {
                                path: child_rel.clone(),
                                source,
                            })?;
                            let lit = self.scan_dir(child_dir, &child_rel, depth + 1)?;
                            children.push((name, lit));
                        }
                        libc::S_IFLNK => {
                            // `O_PATH | O_NOFOLLOW` opens the symlink inode itself without
                            // traversing it; `readlinkat(probe_fd, "")` reads the target
                            // directly from the pinned inode with zero TOCTOU.
                            let target =
                                readlinkat_bytes(probe_fd.as_fd(), c"").map_err(|source| {
                                    PromoteError::Io {
                                        path: child_rel.clone(),
                                        source,
                                    }
                                })?;
                            self.charge_bytes(
                                u64::try_from(target.len()).unwrap_or(u64::MAX),
                                &child_rel,
                            )?;
                            validate_symlink_syntax(&child_rel, &target)?;
                            children.push((name, Lit::Symlink(target)));
                        }
                        other => {
                            return Err(PromoteError::UnsupportedFileType {
                                path: child_rel,
                                mode: other,
                            });
                        }
                    }
                }
                Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
                    // `RESOLVE_NO_SYMLINKS` returns ELOOP for trailing symlinks. Confirm
                    // via `fstatat(AT_SYMLINK_NOFOLLOW)` and inspect target without following.
                    let st = fstatat_nofollow(dir_borrowed, &c_name).map_err(|source| {
                        PromoteError::Io {
                            path: child_rel.clone(),
                            source,
                        }
                    })?;
                    if (st.st_mode & libc::S_IFMT) != libc::S_IFLNK {
                        return Err(PromoteError::SymlinkEscape {
                            path: child_rel,
                            reason: "ELOOP on non-symlink entry".to_string(),
                        });
                    }
                    let target = readlinkat_bytes(dir_borrowed, &c_name).map_err(|source| {
                        PromoteError::Io {
                            path: child_rel.clone(),
                            source,
                        }
                    })?;
                    self.charge_bytes(u64::try_from(target.len()).unwrap_or(u64::MAX), &child_rel)?;
                    validate_symlink_syntax(&child_rel, &target)?;
                    children.push((name, Lit::Symlink(target)));
                }
                Err(source) => {
                    return Err(PromoteError::Io {
                        path: child_rel,
                        source,
                    });
                }
            }
        }

        Ok(Lit::Dir(children))
    }
}

fn validate_single_component(comp: &str, display_path: &str) -> Result<CString, PromoteError> {
    if comp.is_empty() || comp == "." || comp == ".." || comp.contains('/') || comp.contains('\0') {
        return Err(PromoteError::SymlinkEscape {
            path: display_path.to_string(),
            reason: format!("invalid traversal component `{comp}`"),
        });
    }
    CString::new(comp.as_bytes()).map_err(|_| PromoteError::SymlinkEscape {
        path: display_path.to_string(),
        reason: "NUL byte in traversal component".to_string(),
    })
}

/// Scans an output rooted beneath a non-guest root-owned `anchor_dir` (for
/// example `/var/lib/aos-sandbox/sandboxes/<child_id>`) by traversing every
/// component in `rel_components` (such as `["work", ".aos-out", out_name]`)
/// exclusively with Linux `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
/// RESOLVE_NO_MAGICLINKS)`.
///
/// Rejects symlinks on `anchor_dir`, on every intermediate component, on the
/// output root itself, and on any escaping symlink inside the output tree.
///
/// # Errors
///
/// Returns [`PromoteError`] on confinement violations, symlink escapes,
/// unsupported file types, entry/byte/depth limit exhaustion, or OS I/O errors.
pub fn scan_output_tree_under_anchor(
    anchor_dir: &Path,
    rel_components: &[&str],
    allowed_refs: &BTreeSet<String>,
    self_store_path: &str,
    max_bytes: u64,
) -> Result<Lit, PromoteError> {
    scan_output_tree_under_anchor_with_limits(
        anchor_dir,
        rel_components,
        allowed_refs,
        self_store_path,
        max_bytes,
        DEFAULT_MAX_PROMOTE_ENTRIES,
    )
}

fn scan_output_tree_under_anchor_with_limits(
    anchor_dir: &Path,
    rel_components: &[&str],
    allowed_refs: &BTreeSet<String>,
    self_store_path: &str,
    max_bytes: u64,
    max_entries: usize,
) -> Result<Lit, PromoteError> {
    let display_full = if rel_components.is_empty() {
        anchor_dir.display().to_string()
    } else {
        format!("{}/{}", anchor_dir.display(), rel_components.join("/"))
    };

    let mut current_fd = match open_dir_anchor(anchor_dir) {
        Ok(fd) => fd,
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
            return Err(PromoteError::SymlinkEscape {
                path: anchor_dir.display().to_string(),
                reason: "anchor directory is a symlink".to_string(),
            });
        }
        Err(source) => {
            return Err(PromoteError::Io {
                path: anchor_dir.display().to_string(),
                source,
            });
        }
    };

    if rel_components.is_empty() {
        let mut state = ScanState {
            remaining_bytes: max_bytes,
            remaining_entries: max_entries,
        };
        let tree = state.scan_dir(current_fd, "", 0)?;
        validate_tree_symlinks(&tree, allowed_refs, self_store_path)?;
        return Ok(tree);
    }

    let (&last_comp, intermediate) =
        rel_components
            .split_last()
            .ok_or_else(|| PromoteError::Io {
                path: display_full.clone(),
                source: io::Error::new(io::ErrorKind::InvalidInput, "empty rel_components"),
            })?;

    let mut traversed = anchor_dir.display().to_string();
    for &comp in intermediate {
        traversed.push('/');
        traversed.push_str(comp);
        let c_comp = validate_single_component(comp, &traversed)?;
        current_fd = match openat2_strict(
            current_fd.as_fd(),
            &c_comp,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        ) {
            Ok(fd) => fd,
            Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
                return Err(PromoteError::SymlinkEscape {
                    path: traversed,
                    reason: format!("intermediate component `{comp}` is a symlink"),
                });
            }
            Err(err)
                if err.raw_os_error() == Some(libc::ENOTDIR)
                    && fstatat_nofollow(current_fd.as_fd(), &c_comp)
                        .is_ok_and(|st| (st.st_mode & libc::S_IFMT) == libc::S_IFLNK) =>
            {
                return Err(PromoteError::SymlinkEscape {
                    path: traversed,
                    reason: format!("intermediate component `{comp}` is a symlink"),
                });
            }
            Err(source) => {
                return Err(PromoteError::Io {
                    path: traversed,
                    source,
                });
            }
        };
    }

    let c_last = validate_single_component(last_comp, &display_full)?;
    let probe_fd = match openat2_strict(
        current_fd.as_fd(),
        &c_last,
        libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    ) {
        Ok(fd) => fd,
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
            return Err(PromoteError::SymlinkEscape {
                path: display_full,
                reason: "output root itself is a symlink".to_string(),
            });
        }
        Err(source) => {
            return Err(PromoteError::Io {
                path: display_full,
                source,
            });
        }
    };

    let st = fstat_fd(probe_fd.as_fd()).map_err(|source| PromoteError::Io {
        path: display_full.clone(),
        source,
    })?;

    let mut state = ScanState {
        remaining_bytes: max_bytes,
        remaining_entries: max_entries,
    };

    let tree = match st.st_mode & libc::S_IFMT {
        libc::S_IFREG => {
            state.charge_entry(last_comp.len(), 0, &display_full)?;
            state.read_regular_file(current_fd.as_fd(), &c_last, "", st.st_dev, st.st_ino)?
        }
        libc::S_IFDIR => {
            let dir_fd = openat2_strict(
                current_fd.as_fd(),
                &c_last,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
            .map_err(|source| PromoteError::Io {
                path: display_full,
                source,
            })?;
            state.scan_dir(dir_fd, "", 0)?
        }
        libc::S_IFLNK => {
            return Err(PromoteError::SymlinkEscape {
                path: display_full,
                reason: "output root itself is a symlink".to_string(),
            });
        }
        other => {
            return Err(PromoteError::UnsupportedFileType {
                path: display_full,
                mode: other,
            });
        }
    };

    validate_tree_symlinks(&tree, allowed_refs, self_store_path)?;
    Ok(tree)
}

/// Scans `output_root` strictly using Linux `openat2(RESOLVE_BENEATH |
/// RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` into a canonical
/// [`terrane_nar::Lit`] tree.
///
/// Rejects symlink escapes, `..` traversal, FIFOs, device nodes, and sockets.
/// Production callers scanning guest-writable worker trees should prefer
/// [`scan_output_tree_under_anchor`] anchored on the root-owned sandbox dir.
///
/// # Errors
///
/// Returns [`PromoteError`] on confinement violations, unsupported file types,
/// size/depth limit exhaustion, or OS I/O errors.
pub fn scan_output_tree(
    output_root: &Path,
    allowed_refs: &BTreeSet<String>,
    self_store_path: &str,
    max_bytes: u64,
) -> Result<Lit, PromoteError> {
    let parent = output_root.parent().ok_or_else(|| PromoteError::Io {
        path: output_root.display().to_string(),
        source: io::Error::new(io::ErrorKind::InvalidInput, "output_root has no parent"),
    })?;
    let name: &OsStr = output_root.file_name().ok_or_else(|| PromoteError::Io {
        path: output_root.display().to_string(),
        source: io::Error::new(io::ErrorKind::InvalidInput, "output_root has no file name"),
    })?;
    let name_str = name.to_str().ok_or_else(|| PromoteError::SymlinkEscape {
        path: output_root.display().to_string(),
        reason: "non-UTF-8 output root name".to_string(),
    })?;
    scan_output_tree_under_anchor(
        parent,
        &[name_str],
        allowed_refs,
        self_store_path,
        max_bytes,
    )
}

/// Deterministically serializes `tree` into canonical `nix-archive-1` NAR bytes.
///
/// # Errors
///
/// Returns [`PromoteError::Catalog`] if `tree` is not canonical (unsorted or
/// invalid directory entry names).
pub fn serialize_canonical_nar(tree: &Lit) -> Result<Vec<u8>, PromoteError> {
    if !tree.is_canonical() {
        return Err(PromoteError::Catalog(
            "scanned output tree is not canonical".to_string(),
        ));
    }
    Ok(terrane_nar::encode(tree))
}

/// Scans `bytes` for Nix store path references (`/nix/store/<32-nixbase32>-...`)
/// strictly restricted to `allowed_refs`.
///
/// Guest-claimed references are never trusted; only store paths whose
/// 32-character Nix base-32 hash prefix matches an entry in `allowed_refs` and
/// appears literally in `bytes` are returned (sorted and deduplicated).
#[must_use]
pub fn scan_store_references(bytes: &[u8], allowed_refs: &BTreeSet<String>) -> Vec<String> {
    let mut allowed_by_hash: BTreeMap<[u8; 32], String> = BTreeMap::new();
    for path in allowed_refs {
        if let Some(sp) = StorePath::parse_full(DEFAULT_STORE_DIR, path.as_bytes())
            && let Ok(hash_arr) = <[u8; 32]>::try_from(sp.hash.as_slice())
        {
            allowed_by_hash.insert(hash_arr, path.clone());
        }
    }

    if allowed_by_hash.is_empty() {
        return Vec::new();
    }

    let prefix = b"/nix/store/";
    let mut found: BTreeSet<String> = BTreeSet::new();
    let mut idx = 0usize;
    while idx + prefix.len() + 33 <= bytes.len() {
        if bytes[idx..].starts_with(prefix) {
            let hash_start = idx + prefix.len();
            let hash_slice = &bytes[hash_start..hash_start + 32];
            if bytes.get(hash_start + 32) == Some(&b'-')
                && hash_slice.iter().copied().all(base32::is_char)
                && let Ok(hash_arr) = <[u8; 32]>::try_from(hash_slice)
                && let Some(full_path) = allowed_by_hash.get(&hash_arr)
            {
                found.insert(full_path.clone());
            }
            idx += prefix.len();
        } else {
            idx += 1;
        }
    }

    found.into_iter().collect()
}

/// Parses an expected 32-byte digest formatted as lowercase hex (64 chars),
/// Nix base-32 (52 chars), `<alg>:<hex|nixbase32>`, or SRI `<alg>-<base64>`.
///
/// # Errors
///
/// Returns [`PromoteError::InvalidFodHash`] if `raw` cannot be decoded into a
/// 32-byte digest matching `expected_alg` (`"sha256"` or `"blake3"`).
pub fn parse_expected_digest(expected_alg: &str, raw: &str) -> Result<[u8; 32], PromoteError> {
    let sri_prefix = format!("{expected_alg}-");
    if let Some(b64) = raw.strip_prefix(&sri_prefix) {
        let decoded = BASE64_STANDARD
            .decode(b64)
            .map_err(|_| PromoteError::InvalidFodHash {
                algo: expected_alg.to_string(),
                expected: raw.to_string(),
            })?;
        return decoded
            .try_into()
            .map_err(|_| PromoteError::InvalidFodHash {
                algo: expected_alg.to_string(),
                expected: raw.to_string(),
            });
    }

    let colon_prefix = format!("{expected_alg}:");
    let body = raw.strip_prefix(&colon_prefix).unwrap_or(raw);

    if body.len() == 64 {
        let decoded = hex::decode(body).map_err(|_| PromoteError::InvalidFodHash {
            algo: expected_alg.to_string(),
            expected: raw.to_string(),
        })?;
        return decoded
            .try_into()
            .map_err(|_| PromoteError::InvalidFodHash {
                algo: expected_alg.to_string(),
                expected: raw.to_string(),
            });
    }

    if body.len() == 52 {
        let decoded =
            base32::decode(32, body.as_bytes()).ok_or_else(|| PromoteError::InvalidFodHash {
                algo: expected_alg.to_string(),
                expected: raw.to_string(),
            })?;
        return decoded
            .try_into()
            .map_err(|_| PromoteError::InvalidFodHash {
                algo: expected_alg.to_string(),
                expected: raw.to_string(),
            });
    }

    Err(PromoteError::InvalidFodHash {
        algo: expected_alg.to_string(),
        expected: raw.to_string(),
    })
}

/// Verifies a fixed-output derivation hash (`sha256`, `r:sha256`, `sha512`,
/// `r:sha512`, `blake3`, or `r:blake3`) in hex, Nix base-32, or SRI
/// (`<alg>-<base64>`) encoding.
///
/// For flat hashes (`sha256` / `sha512` / `blake3`), strictly requires a single
/// regular file (`flat_bytes = Some(...)`) and rejects directories or symlinks
/// fail-closed (never falling back to `nar_bytes`).
/// For recursive hashes (`r:sha256` / `r:sha512` / `r:blake3`), hashes `nar_bytes`.
///
/// # Errors
///
/// Returns [`PromoteError::InvalidFodHash`] for unsupported algorithms or
/// malformed digests, or [`PromoteError::FodHashMismatch`] on digest mismatch
/// or when a flat hash is verified against a non-regular-file output.
pub fn verify_fod_hash(
    nar_bytes: &[u8],
    flat_bytes: Option<&[u8]>,
    hash_algo: &str,
    expected_hash: &str,
) -> Result<(), PromoteError> {
    let (recursive, alg) = match hash_algo {
        "sha256" => (false, aos_net_proxy::FetchHashAlg::Sha256),
        "r:sha256" => (true, aos_net_proxy::FetchHashAlg::Sha256),
        "sha512" => (false, aos_net_proxy::FetchHashAlg::Sha512),
        "r:sha512" => (true, aos_net_proxy::FetchHashAlg::Sha512),
        "blake3" => (false, aos_net_proxy::FetchHashAlg::Blake3),
        "r:blake3" => (true, aos_net_proxy::FetchHashAlg::Blake3),
        _ => {
            return Err(PromoteError::InvalidFodHash {
                algo: hash_algo.to_string(),
                expected: expected_hash.to_string(),
            });
        }
    };

    let expected = aos_net_proxy::parse_expected_digest(alg, expected_hash).map_err(|_| {
        PromoteError::InvalidFodHash {
            algo: hash_algo.to_string(),
            expected: expected_hash.to_string(),
        }
    })?;
    let target = if recursive {
        nar_bytes
    } else {
        flat_bytes.ok_or_else(|| PromoteError::FodHashMismatch {
            algo: hash_algo.to_string(),
            expected: expected.to_hex(),
            actual: "non-regular-file (flat FOD hash requires a single regular file)".to_string(),
        })?
    };

    let actual = match alg {
        aos_net_proxy::FetchHashAlg::Sha256 => {
            aos_net_proxy::FetchDigest::Sha256(Sha256::digest(target).into())
        }
        aos_net_proxy::FetchHashAlg::Sha512 => {
            aos_net_proxy::FetchDigest::Sha512(Sha512::digest(target).into())
        }
        aos_net_proxy::FetchHashAlg::Blake3 => {
            aos_net_proxy::FetchDigest::Blake3(*blake3::hash(target).as_bytes())
        }
    };

    if actual != expected {
        return Err(PromoteError::FodHashMismatch {
            algo: hash_algo.to_string(),
            expected: expected.to_hex(),
            actual: actual.to_hex(),
        });
    }
    Ok(())
}

/// Scans an output rooted beneath root-owned `anchor_dir` along `rel_components`
/// strictly using `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
/// RESOLVE_NO_MAGICLINKS)`, verifies confinement and optional FOD digest,
/// serializes canonical NAR bytes, scans allowed store references, enforces
/// Terrane disclosure lattice monotonicity, and emits a validated
/// [`NixBinding`] and [`WalEntry`].
///
/// # Errors
///
/// Returns [`PromoteError`] if domain lattice rules, path confinement, FOD
/// hash verification, or catalog binding validation fail.
pub fn promote_output_under_anchor(
    anchor_dir: &Path,
    rel_components: &[&str],
    req: PromoteRequest<'_>,
) -> Result<PromotedOutput, PromoteError> {
    promote_output_inner(req, |allowed_refs, store_path, max_bytes| {
        scan_output_tree_under_anchor(
            anchor_dir,
            rel_components,
            allowed_refs,
            store_path,
            max_bytes,
        )
    })
}

/// Scans `<worker>/output`, verifies confinement and optional FOD digest,
/// serializes canonical NAR bytes, scans allowed store references, enforces
/// Terrane disclosure lattice monotonicity, and emits a validated
/// [`NixBinding`] and [`WalEntry`].
///
/// Production callers scanning guest-writable worker trees should prefer
/// [`promote_output_under_anchor`] anchored on the root-owned sandbox directory.
///
/// # Errors
///
/// Returns [`PromoteError`] if domain lattice rules, path confinement, FOD
/// hash verification, or catalog binding validation fail.
pub fn promote_output(req: PromoteRequest<'_>) -> Result<PromotedOutput, PromoteError> {
    let output_dir = req.output_dir;
    promote_output_inner(req, |allowed_refs, store_path, max_bytes| {
        scan_output_tree(output_dir, allowed_refs, store_path, max_bytes)
    })
}

fn promote_output_inner<F>(
    req: PromoteRequest<'_>,
    scan_tree: F,
) -> Result<PromotedOutput, PromoteError>
where
    F: FnOnce(&BTreeSet<String>, &str, u64) -> Result<Lit, PromoteError>,
{
    validate_domain(req.output_domain).map_err(|_| PromoteError::InvalidDomain {
        domain: req.output_domain.to_string(),
    })?;
    validate_domain(req.target_domain).map_err(|_| PromoteError::InvalidDomain {
        domain: req.target_domain.to_string(),
    })?;
    if !domain_leq(req.output_domain, req.target_domain) {
        return Err(PromoteError::DomainDowngradeForbidden {
            output_domain: req.output_domain.to_string(),
            target_domain: req.target_domain.to_string(),
        });
    }

    let store_path = StorePath::parse_full(DEFAULT_STORE_DIR, req.store_path.as_bytes())
        .ok_or_else(|| PromoteError::InvalidStorePath {
            path: req.store_path.to_string(),
        })?;

    let tree = scan_tree(req.allowed_refs, req.store_path, req.max_bytes)?;
    let flat_bytes = match &tree {
        Lit::File { contents, .. } => Some(contents.as_slice()),
        _ => None,
    };

    let nar_bytes = serialize_canonical_nar(&tree)?;
    let nar_size = u64::try_from(nar_bytes.len()).unwrap_or(u64::MAX);
    let nar_hash_sha256: [u8; 32] = Sha256::digest(&nar_bytes).into();
    let content_digest: [u8; 32] = *blake3::hash(&nar_bytes).as_bytes();

    if let Some((algo, expected)) = req.fod_hash {
        verify_fod_hash(&nar_bytes, flat_bytes, algo, expected)?;
    }

    let references = scan_store_references(&nar_bytes, req.allowed_refs);

    let mut pinned_refs: Vec<(StorePath, Digest)> = Vec::with_capacity(references.len());
    let mut ref_bases: Vec<String> = Vec::with_capacity(references.len());
    for ref_path in &references {
        if let Some(sp) = StorePath::parse_full(DEFAULT_STORE_DIR, ref_path.as_bytes()) {
            let digest = req
                .ref_nar_hashes
                .get(ref_path)
                .copied()
                .unwrap_or(Digest::ZERO);
            ref_bases.push(String::from_utf8_lossy(&sp.base()).into_owned());
            pinned_refs.push((sp, digest));
        }
    }

    let nar_hash_b32 = base32::encode_string(&nar_hash_sha256);
    let narinfo_text = format!(
        "StorePath: {}\n\
         URL: nar/{nar_hash_b32}.nar\n\
         Compression: none\n\
         NarHash: sha256:{nar_hash_b32}\n\
         NarSize: {nar_size}\n\
         References: {}\n",
        req.store_path,
        ref_bases.join(" "),
    );
    let narinfo = narinfo_text.into_bytes();

    let catalog_nar_id = nar_content_id(&nar_bytes);
    let meta_digest_bytes = nix_binding_metadata_digest(&store_path, &narinfo, &pinned_refs);
    let meta_digest = Digest::try_from(meta_digest_bytes.as_slice())
        .map_err(|_| PromoteError::Catalog("invalid 32-byte metadata digest".to_string()))?;

    let (nar_content_ref, _) = store_file(&nar_bytes)
        .map_err(|e| PromoteError::Catalog(format!("chunk NAR for Terrane manifest: {e}")))?;
    let payload_bytes = NixBindingPayload {
        store_path: store_path.clone(),
        narinfo: narinfo.clone(),
        refs: pinned_refs.clone(),
        nar_content_ref,
    }
    .encode()
    .map_err(|e| PromoteError::Catalog(e.to_string()))?;
    let (payload_content_ref, _) = store_file(&payload_bytes)
        .map_err(|e| PromoteError::Catalog(format!("chunk NixBindingPayload: {e}")))?;
    let wal_meta = NixBindingWalMeta {
        payload_content_ref,
        nar_content_ref,
        metadata_digest: meta_digest_bytes,
    }
    .encode()
    .map_err(|e| PromoteError::Catalog(e.to_string()))?;

    let wal_entry = WalEntry {
        ns: NIX_NAMESPACE.to_vec(),
        key: store_path.hash.clone(),
        content_id: catalog_nar_id,
        metadata: wal_meta.clone(),
        attested_at: req.attested_at,
        kind: EntryKind::Live,
    };

    let labels = vec![
        ScopedLabel::new(
            TrustScope::Origin,
            b"domain".to_vec(),
            req.output_domain.as_bytes().to_vec(),
        ),
        ScopedLabel::new(
            TrustScope::Origin,
            b"tier".to_vec(),
            req.selector_tier.as_bytes().to_vec(),
        ),
    ];

    let variant_id = Digest::new(*blake3::hash(&nar_bytes).as_bytes());
    let variant = Variant {
        ns: NIX_NAMESPACE.to_vec(),
        key: store_path.hash.clone(),
        variant_id,
        content_id: catalog_nar_id,
        unsigned_payload_hash: meta_digest,
        writer_token_id: Digest::ZERO,
        raw_signature: Vec::new(),
        labels,
        attested_at: req.attested_at,
        metadata: wal_meta,
        kind: EntryKind::Live,
    };

    let nix_binding = NixBinding {
        store_path,
        nar_hash: catalog_nar_id,
        nar_size,
        refs: pinned_refs,
        narinfo,
        variant,
    };

    if !binding_valid(&NixCatalogConfig::default(), &nix_binding) {
        return Err(PromoteError::Catalog(
            "constructed NixBinding failed Terrane validation".to_string(),
        ));
    }

    Ok(PromotedOutput {
        store_path: req.store_path.to_string(),
        domain: req.output_domain.to_string(),
        tree,
        nar_bytes,
        nar_hash_sha256,
        content_digest,
        nar_size,
        references,
        nix_binding,
        wal_entry,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use tempfile::TempDir;

    use super::*;

    const OUT_PATH: &str = "/nix/store/11111111111111111111111111111111-demo-1.0";
    const ALLOWED_DEP: &str = "/nix/store/22222222222222222222222222222222-glibc-2.40";
    const UNALLOWED_DEP: &str = "/nix/store/33333333333333333333333333333333-secret-9.9";

    #[test]
    fn promotes_directory_with_canonical_nar_refs_and_valid_binding() {
        let tmp = TempDir::new().unwrap();
        let out_dir = tmp.path().join("output");
        fs::create_dir_all(out_dir.join("bin")).unwrap();
        fs::write(
            out_dir.join("bin/app"),
            format!("#!{ALLOWED_DEP}/bin/sh\necho {UNALLOWED_DEP}\n"),
        )
        .unwrap();
        fs::set_permissions(out_dir.join("bin/app"), fs::Permissions::from_mode(0o755)).unwrap();
        symlink("app", out_dir.join("bin/app-link")).unwrap();

        let mut allowed = BTreeSet::new();
        allowed.insert(ALLOWED_DEP.to_string());
        let ref_hashes = BTreeMap::new();

        let promoted = promote_output(PromoteRequest {
            output_dir: &out_dir,
            store_path: OUT_PATH,
            output_domain: "private/team-a",
            target_domain: "private/team-a",
            selector_tier: "ci-main",
            allowed_refs: &allowed,
            ref_nar_hashes: &ref_hashes,
            fod_hash: None,
            attested_at: 1_700_000_000,
            max_bytes: DEFAULT_MAX_PROMOTE_BYTES,
        })
        .unwrap();

        assert_eq!(promoted.references, vec![ALLOWED_DEP.to_string()]);
        assert_eq!(promoted.domain, "private/team-a");
        assert!(terrane_nar::parse(&promoted.nar_bytes).is_some());
        assert!(binding_valid(
            &NixCatalogConfig::default(),
            &promoted.nix_binding
        ));
        assert!(NixBindingWalMeta::decode(&promoted.wal_entry.metadata).is_some());
        assert_eq!(promoted.wal_entry.ns, b"nix");
    }

    #[test]
    fn refuses_private_to_public_promotion() {
        let tmp = TempDir::new().unwrap();
        let out_dir = tmp.path().join("output");
        fs::create_dir(&out_dir).unwrap();
        fs::write(out_dir.join("secret.txt"), b"top-secret").unwrap();

        let err = promote_output(PromoteRequest {
            output_dir: &out_dir,
            store_path: OUT_PATH,
            output_domain: "private/team-a",
            target_domain: "public",
            selector_tier: "ci-main",
            allowed_refs: &BTreeSet::new(),
            ref_nar_hashes: &BTreeMap::new(),
            fod_hash: None,
            attested_at: 1,
            max_bytes: DEFAULT_MAX_PROMOTE_BYTES,
        })
        .unwrap_err();

        assert!(matches!(err, PromoteError::DomainDowngradeForbidden { .. }));
    }

    #[test]
    fn rejects_symlink_escapes_and_fifos() {
        let tmp = TempDir::new().unwrap();
        let out_dir = tmp.path().join("output");
        fs::create_dir(&out_dir).unwrap();
        symlink("/etc/passwd", out_dir.join("escape")).unwrap();

        let err = scan_output_tree(
            &out_dir,
            &BTreeSet::new(),
            OUT_PATH,
            DEFAULT_MAX_PROMOTE_BYTES,
        )
        .unwrap_err();
        assert!(matches!(err, PromoteError::SymlinkEscape { .. }));

        // Relative `..` escape above root must also fail.
        fs::remove_file(out_dir.join("escape")).unwrap();
        symlink("../../etc/shadow", out_dir.join("rel-escape")).unwrap();
        let err = scan_output_tree(
            &out_dir,
            &BTreeSet::new(),
            OUT_PATH,
            DEFAULT_MAX_PROMOTE_BYTES,
        )
        .unwrap_err();
        assert!(matches!(err, PromoteError::SymlinkEscape { .. }));

        // FIFO must be rejected without blocking.
        fs::remove_file(out_dir.join("rel-escape")).unwrap();
        let fifo_path = out_dir.join("pipe");
        let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        // SAFETY: creating a test FIFO inside a temporary directory.
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0);

        let err = scan_output_tree(
            &out_dir,
            &BTreeSet::new(),
            OUT_PATH,
            DEFAULT_MAX_PROMOTE_BYTES,
        )
        .unwrap_err();
        assert!(matches!(err, PromoteError::UnsupportedFileType { .. }));
    }

    #[test]
    fn verifies_fod_sha256_and_blake3_hex_and_sri() {
        let payload = b"hello fixed-output derivation";
        let sha = Sha256::digest(payload);
        let sha_hex = hex::encode(sha);
        let sha_sri = format!("sha256-{}", BASE64_STANDARD.encode(sha));
        let b3 = blake3::hash(payload);
        let b3_hex = hex::encode(b3.as_bytes());
        let b3_sri = format!("blake3-{}", BASE64_STANDARD.encode(b3.as_bytes()));

        verify_fod_hash(payload, Some(payload), "sha256", &sha_hex).unwrap();
        verify_fod_hash(payload, Some(payload), "sha256", &sha_sri).unwrap();
        verify_fod_hash(payload, Some(payload), "blake3", &b3_hex).unwrap();
        verify_fod_hash(payload, Some(payload), "blake3", &b3_sri).unwrap();

        let bad = verify_fod_hash(payload, Some(payload), "sha256", &"0".repeat(64));
        assert!(matches!(bad, Err(PromoteError::FodHashMismatch { .. })));
    }

    #[test]
    fn rejects_output_root_symlink_and_promotes_single_file_fod() {
        let tmp = TempDir::new().unwrap();
        let target_dir = tmp.path().join("real");
        fs::create_dir(&target_dir).unwrap();
        let sym_root = tmp.path().join("output");
        symlink(&target_dir, &sym_root).unwrap();

        let err = scan_output_tree(
            &sym_root,
            &BTreeSet::new(),
            OUT_PATH,
            DEFAULT_MAX_PROMOTE_BYTES,
        )
        .unwrap_err();
        assert!(matches!(err, PromoteError::SymlinkEscape { .. }));

        let single_file = tmp.path().join("artifact.bin");
        let payload = b"single-file-fod-content";
        fs::write(&single_file, payload).unwrap();
        let expected_sha = hex::encode(Sha256::digest(payload));

        let promoted = promote_output(PromoteRequest {
            output_dir: &single_file,
            store_path: OUT_PATH,
            output_domain: "public",
            target_domain: "public",
            selector_tier: "dev",
            allowed_refs: &BTreeSet::new(),
            ref_nar_hashes: &BTreeMap::new(),
            fod_hash: Some(("sha256", &expected_sha)),
            attested_at: 42,
            max_bytes: DEFAULT_MAX_PROMOTE_BYTES,
        })
        .unwrap();
        assert_eq!(promoted.domain, "public");
        assert!(binding_valid(
            &NixCatalogConfig::default(),
            &promoted.nix_binding
        ));
    }

    #[test]
    fn root_anchored_scan_rejects_intermediate_symlink_escape() {
        let tmp = TempDir::new().unwrap();
        let anchor = tmp.path().join("sandbox-42");
        let work = anchor.join("work");
        let outside = tmp.path().join("host-secret-dir");
        fs::create_dir_all(&work).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("out"), b"secret-host-data").unwrap();

        // Guest replaces `/work/.aos-out` with a symlink pointing outside `/work`.
        symlink(&outside, work.join(".aos-out")).unwrap();

        let err = scan_output_tree_under_anchor(
            &anchor,
            &["work", ".aos-out", "out"],
            &BTreeSet::new(),
            OUT_PATH,
            DEFAULT_MAX_PROMOTE_BYTES,
        )
        .unwrap_err();
        assert!(matches!(err, PromoteError::SymlinkEscape { .. }));

        // Also reject traversal components (`..`, `/`).
        let err = scan_output_tree_under_anchor(
            &anchor,
            &["work", "..", "host-secret-dir", "out"],
            &BTreeSet::new(),
            OUT_PATH,
            DEFAULT_MAX_PROMOTE_BYTES,
        )
        .unwrap_err();
        assert!(matches!(err, PromoteError::SymlinkEscape { .. }));
    }

    #[test]
    fn flat_fod_hash_rejects_directory_output() {
        let tmp = TempDir::new().unwrap();
        let dir_out = tmp.path().join("dir-out");
        fs::create_dir(&dir_out).unwrap();
        fs::write(dir_out.join("file.txt"), b"hello").unwrap();

        let tree = scan_output_tree(
            &dir_out,
            &BTreeSet::new(),
            OUT_PATH,
            DEFAULT_MAX_PROMOTE_BYTES,
        )
        .unwrap();
        let nar = serialize_canonical_nar(&tree).unwrap();
        let nar_sha_hex = hex::encode(Sha256::digest(&nar));

        // Even if the expected flat hash happens to equal sha256(nar), flat FOD
        // MUST fail closed on a directory output (L4).
        let err = verify_fod_hash(&nar, None, "sha256", &nar_sha_hex).unwrap_err();
        assert!(matches!(err, PromoteError::FodHashMismatch { .. }));

        // Recursive `r:sha256` still succeeds on a directory output.
        verify_fod_hash(&nar, None, "r:sha256", &nar_sha_hex).unwrap();
    }

    #[test]
    fn promotion_accounts_for_entry_count_and_symlink_metadata_budget() {
        let tmp = TempDir::new().unwrap();
        let out_dir = tmp.path().join("output");
        fs::create_dir(&out_dir).unwrap();
        for i in 0..8 {
            symlink("target-name", out_dir.join(format!("link-{i}"))).unwrap();
        }

        // Entry cap enforced (H8).
        let err = scan_output_tree_under_anchor_with_limits(
            tmp.path(),
            &["output"],
            &BTreeSet::new(),
            OUT_PATH,
            DEFAULT_MAX_PROMOTE_BYTES,
            4,
        )
        .unwrap_err();
        assert!(matches!(err, PromoteError::LimitExceeded { .. }));

        // Metadata overhead + symlink target length enforced against byte budget (H8).
        let err = scan_output_tree_under_anchor_with_limits(
            tmp.path(),
            &["output"],
            &BTreeSet::new(),
            OUT_PATH,
            256,
            DEFAULT_MAX_PROMOTE_ENTRIES,
        )
        .unwrap_err();
        assert!(matches!(err, PromoteError::LimitExceeded { .. }));
    }

    #[test]
    fn tree_aware_symlink_validation_rejects_chained_relative_escape_and_cycles() {
        // 1. Chained relative symlink escape:
        //    `a/b/jump -> ../..` (lexically safe at depth 2)
        //    `a/b/escape -> jump/../../../etc/shadow` (lexically safe as depth 2+1-3=0,
        //    but actually resolves to `/../../../etc/shadow` outside output root!).
        let tmp = TempDir::new().unwrap();
        let out_dir = tmp.path().join("chained");
        fs::create_dir_all(out_dir.join("a/b")).unwrap();
        symlink("../..", out_dir.join("a/b/jump")).unwrap();
        symlink("jump/../../../etc/shadow", out_dir.join("a/b/escape")).unwrap();

        let err = scan_output_tree(
            &out_dir,
            &BTreeSet::new(),
            OUT_PATH,
            DEFAULT_MAX_PROMOTE_BYTES,
        )
        .unwrap_err();
        assert!(matches!(err, PromoteError::SymlinkEscape { .. }));

        // 2. Symlink cycle must be rejected once the 40-hop limit is exceeded.
        let cycle_dir = tmp.path().join("cycle");
        fs::create_dir_all(cycle_dir.join("a")).unwrap();
        symlink("loop2", cycle_dir.join("a/loop1")).unwrap();
        symlink("loop1", cycle_dir.join("a/loop2")).unwrap();

        let err = scan_output_tree(
            &cycle_dir,
            &BTreeSet::new(),
            OUT_PATH,
            DEFAULT_MAX_PROMOTE_BYTES,
        )
        .unwrap_err();
        assert!(matches!(err, PromoteError::SymlinkEscape { .. }));

        // 3. Chained symlink through allowed external store path followed by `..` escape.
        let dep = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-dep";
        let mut allowed = BTreeSet::new();
        allowed.insert(dep.to_string());
        let ext_dir = tmp.path().join("ext-escape");
        fs::create_dir_all(ext_dir.join("a/b")).unwrap();
        symlink(dep, ext_dir.join("a/b/dep_link")).unwrap();
        symlink("dep_link/../secret", ext_dir.join("a/b/escape")).unwrap();

        let err =
            scan_output_tree(&ext_dir, &allowed, OUT_PATH, DEFAULT_MAX_PROMOTE_BYTES).unwrap_err();
        assert!(matches!(err, PromoteError::SymlinkEscape { .. }));

        // 4. Valid chained relative symlink staying strictly inside the output tree succeeds.
        let ok_dir = tmp.path().join("valid-chain");
        fs::create_dir_all(ok_dir.join("a/b")).unwrap();
        fs::create_dir_all(ok_dir.join("a/c")).unwrap();
        fs::write(ok_dir.join("a/c/hello"), b"ok").unwrap();
        symlink("../c", ok_dir.join("a/b/jump")).unwrap();
        symlink("jump/hello", ok_dir.join("a/b/ok_link")).unwrap();

        assert!(
            scan_output_tree(
                &ok_dir,
                &BTreeSet::new(),
                OUT_PATH,
                DEFAULT_MAX_PROMOTE_BYTES,
            )
            .is_ok()
        );
    }
}
