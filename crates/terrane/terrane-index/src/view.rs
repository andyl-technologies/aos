//! Single-pass structural index validation and zero-copy metadata readers
//! (`Terrane.Format.Index.Check`, `Terrane.Format.Index.Read`).
//!
//! Validation runs in one linear scan plus one explicit-heap-stack DFS layout
//! check without allocating a tree or recursing on the call stack, using
//! checked arithmetic throughout.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use terrane_core::base::{ContentRef, Digest, valid_name};
use terrane_core::tree::Node;

use crate::attr::{FileKind, MountAttr};
use crate::error::{IndexError, Problem};
use crate::format::{
    FORM_CHUNKED, FORM_INLINE, HEADER_SIZE, KIND_DIR, KIND_FILE, KIND_SYMLINK, MAGIC,
    MAX_ARENA_BYTES, MAX_NON_ROOT_ENTRIES, Payload, ROW_SIZE, Row, pad8,
};

/// A validated, zero-copy view over a structural index byte buffer.
///
/// Every reader on [`IndexView`] reads directly from the underlying slice and
/// is total on any entry index (returning `None` when out of bounds or of the
/// wrong kind).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexView<'a> {
    bytes: &'a [u8],
    entry_count: usize,
    arena_offset: usize,
    arena_len: usize,
}

/// Decoded header metadata.
#[derive(Debug, Clone, Copy)]
struct RawHeader {
    entry_count: usize,
    arena_offset: usize,
    arena_len: usize,
}

/// Decoded fixed-width integer fields of one 104-byte row record.
#[derive(Debug, Clone, Copy)]
struct RawFields {
    kind: u8,
    executable: u8,
    form: u8,
    zero3: u8,
    parent: u32,
    size: u64,
    first: u32,
    count: u32,
    name_offset: u32,
    name_len: u32,
    target_offset: u32,
    links: u32,
}

fn read_u32_le(slice: &[u8], offset: usize) -> u32 {
    let mut buf = [0u8; 4];
    buf.copy_from_slice(&slice[offset..offset + 4]);
    u32::from_le_bytes(buf)
}

fn read_u64_le(slice: &[u8], offset: usize) -> u64 {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&slice[offset..offset + 8]);
    u64::from_le_bytes(buf)
}

fn read_raw_fields(record: &[u8]) -> RawFields {
    RawFields {
        kind: record[0],
        executable: record[1],
        form: record[2],
        zero3: record[3],
        parent: read_u32_le(record, 4),
        size: read_u64_le(record, 8),
        first: read_u32_le(record, 16),
        count: read_u32_le(record, 20),
        name_offset: read_u32_le(record, 24),
        name_len: read_u32_le(record, 28),
        target_offset: read_u32_le(record, 32),
        links: read_u32_le(record, 36),
    }
}

fn read_digest_slice(record: &[u8], offset: usize) -> Digest {
    let mut buf = [0u8; 32];
    buf.copy_from_slice(&record[offset..offset + 32]);
    Digest::new(buf)
}

fn is_all_zero(slice: &[u8]) -> bool {
    slice.iter().all(|&b| b == 0)
}

fn parse_header(bytes: &[u8]) -> Result<RawHeader, IndexError> {
    if bytes.len() < HEADER_SIZE {
        return Err(IndexError::Unreadable {
            detail: "buffer shorter than 40-byte header",
        });
    }
    if bytes[0..8] != MAGIC {
        return Err(IndexError::Unreadable {
            detail: "invalid magic bytes (expected TRNINDEX)",
        });
    }

    let count_u64 = read_u64_le(bytes, 8);
    let entries_off = read_u64_le(bytes, 16);
    let arena_off_u64 = read_u64_le(bytes, 24);
    let arena_len_u64 = read_u64_le(bytes, 32);

    let header_size_u64 = HEADER_SIZE as u64;
    let row_size_u64 = ROW_SIZE as u64;
    if entries_off != header_size_u64 {
        return Err(IndexError::Unreadable {
            detail: "entry table offset must be 40",
        });
    }

    let table_bytes = count_u64
        .checked_mul(row_size_u64)
        .ok_or(IndexError::Unreadable {
            detail: "entry table size overflow",
        })?;
    let expected_arena_off =
        header_size_u64
            .checked_add(table_bytes)
            .ok_or(IndexError::Unreadable {
                detail: "arena offset overflow",
            })?;
    if arena_off_u64 != expected_arena_off {
        return Err(IndexError::Unreadable {
            detail: "arena offset does not immediately follow entry table",
        });
    }

    let arena_end = arena_off_u64
        .checked_add(arena_len_u64)
        .ok_or(IndexError::Unreadable {
            detail: "arena end overflow",
        })?;
    if arena_end > bytes.len() as u64 {
        return Err(IndexError::Unreadable {
            detail: "arena extends past end of buffer",
        });
    }

    let entry_count = usize::try_from(count_u64).map_err(|_| IndexError::Unreadable {
        detail: "entry count exceeds platform usize",
    })?;
    let arena_offset = usize::try_from(arena_off_u64).map_err(|_| IndexError::Unreadable {
        detail: "arena offset exceeds platform usize",
    })?;
    let arena_len = usize::try_from(arena_len_u64).map_err(|_| IndexError::Unreadable {
        detail: "arena length exceeds platform usize",
    })?;

    Ok(RawHeader {
        entry_count,
        arena_offset,
        arena_len,
    })
}

impl<'a> IndexView<'a> {
    /// Reconstructs an [`IndexView`] in O(1) time from a byte buffer that was
    /// previously validated by [`Self::validate`] or [`Self::validate_mount`]
    /// along with its cached header dimensions.
    ///
    /// Performs O(1) bounds checks against `bytes.len()` and the index format
    /// limits so callers cannot trigger out-of-bounds panics even if mismatched
    /// dimensions are passed, without re-scanning the entry table or layout.
    ///
    /// # Errors
    ///
    /// Returns [`IndexError`] if `bytes` does not match the supplied header
    /// dimensions or violates the structural index size limits.
    pub fn from_validated_header(
        bytes: &'a [u8],
        entry_count: usize,
        arena_offset: usize,
        arena_len: usize,
    ) -> Result<Self, IndexError> {
        if entry_count == 0 {
            return Err(IndexError::NoTree {
                detail: "index contains zero entries",
            });
        }
        if (entry_count as u64) > MAX_NON_ROOT_ENTRIES + 1 {
            return Err(IndexError::NotExact {
                detail: "entry count exceeds MAX_NON_ROOT_ENTRIES + 1",
            });
        }
        if (arena_len as u64) > MAX_ARENA_BYTES {
            return Err(IndexError::NotExact {
                detail: "arena length exceeds MAX_ARENA_BYTES",
            });
        }
        let expected_arena_offset = entry_count
            .checked_mul(ROW_SIZE)
            .and_then(|table| HEADER_SIZE.checked_add(table))
            .ok_or(IndexError::Unreadable {
                detail: "entry table offset overflow",
            })?;
        if arena_offset != expected_arena_offset {
            return Err(IndexError::Unreadable {
                detail: "arena offset does not match entry count",
            });
        }
        let arena_end = arena_offset
            .checked_add(arena_len)
            .ok_or(IndexError::Unreadable {
                detail: "arena end overflow",
            })?;
        if arena_end > bytes.len() {
            return Err(IndexError::Unreadable {
                detail: "arena extends past end of buffer",
            });
        }
        Ok(Self {
            bytes,
            entry_count,
            arena_offset,
            arena_len,
        })
    }

    /// Validates `bytes` using the single-pass checks of
    /// `Terrane.Format.Index.Check.checks` without building a tree or using
    /// call-stack recursion.
    ///
    /// Accepts any canonical tree root (file, symlink, or directory). Mount
    /// consumers MUST call [`Self::validate_mount`] instead.
    ///
    /// # Errors
    ///
    /// Returns an [`IndexError`] describing the first failed invariant.
    pub fn validate(bytes: &'a [u8]) -> Result<Self, IndexError> {
        let header = parse_header(bytes)?;
        if header.entry_count == 0 {
            return Err(IndexError::NoTree {
                detail: "index contains zero entries",
            });
        }
        if (header.entry_count as u64) > MAX_NON_ROOT_ENTRIES + 1 {
            return Err(IndexError::NotExact {
                detail: "entry count exceeds MAX_NON_ROOT_ENTRIES + 1",
            });
        }
        if (header.arena_len as u64) > MAX_ARENA_BYTES {
            return Err(IndexError::NotExact {
                detail: "arena length exceeds MAX_ARENA_BYTES",
            });
        }

        // Single linear pass verifying checks 2, 3, 4, and 6:
        // record tags, arena bounds, canonical zeroed unused fields, contiguous
        // arena packing, padding, and sealed-file id consistency.
        let arena_len_u64 = header.arena_len as u64;
        let mut running_arena = 0u64;
        let mut sealed_by_content: BTreeMap<ContentRef, Digest> = BTreeMap::new();

        for idx in 0..header.entry_count {
            let rec_start = HEADER_SIZE
                .checked_add(idx.checked_mul(ROW_SIZE).ok_or(IndexError::Unreadable {
                    detail: "record offset overflow",
                })?)
                .ok_or(IndexError::Unreadable {
                    detail: "record offset overflow",
                })?;
            let rec = &bytes[rec_start..rec_start + ROW_SIZE];
            let f = read_raw_fields(rec);

            let name_end = (f.name_offset as u64)
                .checked_add(f.name_len as u64)
                .ok_or(IndexError::Unreadable {
                    detail: "name range overflow",
                })?;
            if name_end > arena_len_u64 {
                return Err(IndexError::Unreadable {
                    detail: "entry name lies outside arena",
                });
            }

            if f.zero3 != 0 {
                return Err(IndexError::NotExact {
                    detail: "reserved header byte 3 is nonzero",
                });
            }
            if u64::from(f.name_offset) != running_arena {
                return Err(IndexError::NotExact {
                    detail: "entry name offset is not packed in table order",
                });
            }

            match f.kind {
                KIND_FILE => {
                    if f.form != FORM_INLINE && f.form != FORM_CHUNKED {
                        return Err(IndexError::Unreadable {
                            detail: "unknown file content form tag",
                        });
                    }
                    if f.executable > 1
                        || f.first != 0
                        || f.count != 0
                        || f.target_offset != 0
                        || f.links != 1
                    {
                        return Err(IndexError::NotExact {
                            detail: "file entry carries non-canonical field values",
                        });
                    }

                    let content_digest = read_digest_slice(rec, 40);
                    let sealed_digest = read_digest_slice(rec, 72);
                    let content_ref = if f.form == FORM_INLINE {
                        ContentRef::Inline(content_digest)
                    } else {
                        ContentRef::Chunked(content_digest)
                    };

                    if let Some(&prev) = sealed_by_content.get(&content_ref) {
                        if prev != sealed_digest {
                            return Err(IndexError::NotExact {
                                detail: "conflicting sealed-file ids for identical content ref",
                            });
                        }
                    } else {
                        sealed_by_content.insert(content_ref, sealed_digest);
                    }

                    running_arena = name_end;
                }
                KIND_SYMLINK => {
                    let target_end = u64::from(f.target_offset).checked_add(f.size).ok_or(
                        IndexError::Unreadable {
                            detail: "symlink target range overflow",
                        },
                    )?;
                    if target_end > arena_len_u64 {
                        return Err(IndexError::Unreadable {
                            detail: "symlink target lies outside arena",
                        });
                    }
                    if f.executable != 0
                        || f.form != 0
                        || f.first != 0
                        || f.count != 0
                        || f.links != 1
                        || u64::from(f.target_offset) != name_end
                        || !is_all_zero(&rec[40..104])
                    {
                        return Err(IndexError::NotExact {
                            detail: "symlink entry carries non-canonical field values",
                        });
                    }

                    running_arena = target_end;
                }
                KIND_DIR => {
                    if f.executable != 0
                        || f.form != 0
                        || f.size != 0
                        || f.target_offset != 0
                        || !is_all_zero(&rec[40..104])
                    {
                        return Err(IndexError::NotExact {
                            detail: "directory entry carries non-canonical field values",
                        });
                    }

                    running_arena = name_end;
                }
                _ => {
                    return Err(IndexError::Unreadable {
                        detail: "unknown entry kind tag",
                    });
                }
            }
        }

        if running_arena != arena_len_u64 {
            return Err(IndexError::NotExact {
                detail: "arena contains trailing unused bytes",
            });
        }

        let unpadded = (header.arena_offset as u64)
            .checked_add(arena_len_u64)
            .ok_or(IndexError::Unreadable {
                detail: "buffer length overflow",
            })?;
        let expected_len = unpadded
            .checked_add(pad8(unpadded))
            .ok_or(IndexError::Unreadable {
                detail: "padded buffer length overflow",
            })?;
        if bytes.len() as u64 != expected_len {
            return Err(IndexError::NotExact {
                detail: "buffer length does not match 8-byte aligned canonical size",
            });
        }
        let unpadded_usize = usize::try_from(unpadded).map_err(|_| IndexError::Unreadable {
            detail: "unpadded length exceeds usize",
        })?;
        if !is_all_zero(&bytes[unpadded_usize..]) {
            return Err(IndexError::NotExact {
                detail: "trailing padding contains nonzero byte",
            });
        }

        let view = Self {
            bytes,
            entry_count: header.entry_count,
            arena_offset: header.arena_offset,
            arena_len: header.arena_len,
        };

        // Check 5 (`laidOut`): explicit heap DFS stack walk verifying parent
        // pointers, valid strictly ascending child names, exact depth-first
        // directory-run placement, and directory link counts.
        view.check_layout()?;

        Ok(view)
    }

    /// Validates `bytes` with [`Self::validate`] and enforces the mount
    /// consumer root guard (`Check.checksMount`: entry 0 must be a directory,
    /// `kind = 3`).
    ///
    /// # Errors
    ///
    /// Returns any validation error from [`Self::validate`], or
    /// [`IndexError::RootNotDirectory`] if entry 0 is a regular file or
    /// symbolic link.
    pub fn validate_mount(bytes: &'a [u8]) -> Result<Self, IndexError> {
        let view = Self::validate(bytes)?;
        if !view.is_dir_root() {
            return Err(IndexError::RootNotDirectory);
        }
        Ok(view)
    }

    /// Runs check 5 (`laidOut`) using an explicit heap stack so deeply nested
    /// valid or hostile indexes never overflow the call stack.
    fn check_layout(&self) -> Result<(), IndexError> {
        let root = self.raw_fields(0).ok_or(IndexError::NoTree {
            detail: "missing root entry",
        })?;
        if root.parent != 0 || root.name_len != 0 {
            return Err(IndexError::NotExact {
                detail: "root entry must have parent 0 and empty name",
            });
        }

        let entry_count_u64 = self.entry_count as u64;
        let mut next_free = 1u64;
        let mut stack: Vec<usize> = vec![0];

        while let Some(pos) = stack.pop() {
            let f = self.raw_fields(pos).ok_or(IndexError::NoTree {
                detail: "entry index out of bounds",
            })?;
            if f.kind != KIND_DIR {
                continue;
            }

            let first_u64 = u64::from(f.first);
            let count_u64 = u64::from(f.count);
            if first_u64 != next_free {
                return Err(IndexError::NotExact {
                    detail: "directory run is not placed in depth-first order",
                });
            }

            let run_end_u64 = first_u64.checked_add(count_u64).ok_or(IndexError::NoTree {
                detail: "directory run bounds overflow",
            })?;
            if run_end_u64 > entry_count_u64 {
                return Err(IndexError::NoTree {
                    detail: "directory run extends past entry table",
                });
            }

            let first = usize::try_from(first_u64).map_err(|_| IndexError::NoTree {
                detail: "directory run start exceeds usize",
            })?;
            let run_end = usize::try_from(run_end_u64).map_err(|_| IndexError::NoTree {
                detail: "directory run end exceeds usize",
            })?;
            let pos_u32 = u32::try_from(pos).map_err(|_| IndexError::NotExact {
                detail: "entry position exceeds u32",
            })?;

            let mut prev_name: Option<&[u8]> = None;
            let mut subdirs = 0u64;

            for child_idx in first..run_end {
                let child = self.raw_fields(child_idx).ok_or(IndexError::NoTree {
                    detail: "child entry index out of bounds",
                })?;
                if child.parent != pos_u32 {
                    return Err(IndexError::NotExact {
                        detail: "child entry parent does not match enclosing directory",
                    });
                }

                let child_name = self
                    .slice_arena(child.name_offset, u64::from(child.name_len))
                    .ok_or(IndexError::Unreadable {
                        detail: "child name lies outside arena",
                    })?;
                if !valid_name(child_name) {
                    return Err(IndexError::NotCanonical);
                }
                if let Some(prev) = prev_name
                    && prev >= child_name
                {
                    return Err(IndexError::NotCanonical);
                }
                prev_name = Some(child_name);

                if child.kind == KIND_DIR {
                    subdirs = subdirs.checked_add(1).ok_or(IndexError::NotExact {
                        detail: "subdirectory count overflow",
                    })?;
                }
            }

            let expected_links = subdirs.checked_add(2).ok_or(IndexError::NotExact {
                detail: "directory link count overflow",
            })?;
            if u64::from(f.links) != expected_links {
                return Err(IndexError::NotExact {
                    detail: "directory link count does not equal 2 + subdirectories",
                });
            }

            next_free = run_end_u64;

            // Push children in reverse so they are visited in ascending run
            // order, matching `walkRows (walkBelow ...)`.
            for child_idx in (first..run_end).rev() {
                stack.push(child_idx);
            }
        }

        if next_free != entry_count_u64 {
            return Err(IndexError::NotExact {
                detail: "entry table contains unreachable entries",
            });
        }

        Ok(())
    }

    fn record_slice(&self, entry: usize) -> Option<&'a [u8]> {
        if entry >= self.entry_count {
            return None;
        }
        let start = entry
            .checked_mul(ROW_SIZE)
            .and_then(|off| HEADER_SIZE.checked_add(off))?;
        let end = start.checked_add(ROW_SIZE)?;
        self.bytes.get(start..end)
    }

    fn raw_fields(&self, entry: usize) -> Option<RawFields> {
        self.record_slice(entry).map(read_raw_fields)
    }

    fn slice_arena(&self, offset: u32, len: u64) -> Option<&'a [u8]> {
        let rel_start = usize::try_from(offset).ok()?;
        let rel_len = usize::try_from(len).ok()?;
        let rel_end = rel_start.checked_add(rel_len)?;
        if rel_end > self.arena_len {
            return None;
        }
        let start = self.arena_offset.checked_add(rel_start)?;
        let end = start.checked_add(rel_len)?;
        self.bytes.get(start..end)
    }

    /// Returns the total number of entries in the index (at least 1).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.entry_count
    }

    /// Returns `true` if the index contains zero entries (always `false` for a
    /// validated index).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entry_count == 0
    }

    /// Returns the underlying validated byte buffer.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Returns the byte offset of the arena within the index buffer.
    #[must_use]
    pub const fn arena_offset(&self) -> usize {
        self.arena_offset
    }

    /// Returns the arena byte slice length.
    #[must_use]
    pub const fn arena_len(&self) -> usize {
        self.arena_len
    }

    /// Returns whether entry 0 is a directory (`Check.isDirRoot`).
    #[must_use]
    pub fn is_dir_root(&self) -> bool {
        self.raw_fields(0).is_some_and(|f| f.kind == KIND_DIR)
    }

    /// Decodes the entry at `entry` into an owned [`Row`], or `None` if out of
    /// bounds or malformed.
    #[must_use]
    pub fn row(&self, entry: usize) -> Option<Row> {
        let rec = self.record_slice(entry)?;
        let f = read_raw_fields(rec);
        let name = self
            .slice_arena(f.name_offset, u64::from(f.name_len))?
            .to_vec();
        let payload = match f.kind {
            KIND_FILE => {
                let content_digest = read_digest_slice(rec, 40);
                let content = match f.form {
                    FORM_INLINE => ContentRef::Inline(content_digest),
                    FORM_CHUNKED => ContentRef::Chunked(content_digest),
                    _ => return None,
                };
                Payload::File {
                    executable: f.executable != 0,
                    size: f.size,
                    content,
                    sealed: read_digest_slice(rec, 72),
                }
            }
            KIND_SYMLINK => Payload::Symlink {
                target: self.slice_arena(f.target_offset, f.size)?.to_vec(),
            },
            KIND_DIR => Payload::Dir {
                first: f.first,
                count: f.count,
                links: f.links,
            },
            _ => return None,
        };
        Some(Row {
            parent: f.parent,
            name,
            payload,
        })
    }

    /// Decodes all rows in table order.
    #[must_use]
    pub fn rows(&self) -> Vec<Row> {
        (0..self.entry_count).filter_map(|i| self.row(i)).collect()
    }

    /// Returns the deterministic [`MountAttr`] of `entry`, or `None` if out of
    /// bounds (`Terrane.Format.Index.attrOf`).
    #[must_use]
    pub fn attr_of(&self, entry: usize) -> Option<MountAttr> {
        let f = self.raw_fields(entry)?;
        match f.kind {
            KIND_FILE => Some(MountAttr::regular(f.executable != 0, f.size)),
            KIND_SYMLINK => Some(MountAttr::symlink(f.size)),
            KIND_DIR => Some(MountAttr::directory(f.links)),
            _ => None,
        }
    }

    /// Returns the zero-copy symlink target slice of `entry`, or `None` if
    /// `entry` is out of bounds or not a symbolic link
    /// (`Terrane.Format.Index.readlink`).
    #[must_use]
    pub fn readlink(&self, entry: usize) -> Option<&'a [u8]> {
        let f = self.raw_fields(entry)?;
        if f.kind == KIND_SYMLINK {
            self.slice_arena(f.target_offset, f.size)
        } else {
            None
        }
    }

    /// Returns the sealed-file identifier of `entry`, or `None` if `entry` is
    /// out of bounds or not a regular file (`Terrane.Format.Index.sealedOf`).
    #[must_use]
    pub fn sealed_of(&self, entry: usize) -> Option<Digest> {
        let rec = self.record_slice(entry)?;
        if rec[0] == KIND_FILE {
            Some(read_digest_slice(rec, 72))
        } else {
            None
        }
    }

    /// Returns the [`ContentRef`] (inline chunk or chunked manifest) of `entry`,
    /// or `None` if `entry` is out of bounds or not a regular file.
    #[must_use]
    pub fn content_of(&self, entry: usize) -> Option<ContentRef> {
        let rec = self.record_slice(entry)?;
        if rec[0] != KIND_FILE {
            return None;
        }
        let digest = read_digest_slice(rec, 40);
        match rec[2] {
            FORM_INLINE => Some(ContentRef::Inline(digest)),
            FORM_CHUNKED => Some(ContentRef::Chunked(digest)),
            _ => None,
        }
    }

    /// Returns the directory listing of `entry`: `.`, `..`, followed by every
    /// child's `(name, kind)` in ascending name order
    /// (`Terrane.Format.Index.readdir`).
    ///
    /// Returns `None` if `entry` is out of bounds, not a directory, or contains
    /// out-of-range child indices or arena offsets.
    #[must_use]
    pub fn readdir(&self, entry: usize) -> Option<Vec<(&'a [u8], FileKind)>> {
        let f = self.raw_fields(entry)?;
        if f.kind != KIND_DIR {
            return None;
        }

        let first = usize::try_from(f.first).ok()?;
        let count = usize::try_from(f.count).ok()?;
        let end = first.checked_add(count)?;
        if end > self.entry_count {
            return None;
        }

        let cap = count.checked_add(2)?;
        let mut out = Vec::with_capacity(cap);
        out.push((b".".as_slice(), FileKind::Directory));
        out.push((b"..".as_slice(), FileKind::Directory));

        for child_idx in first..end {
            let child = self.raw_fields(child_idx)?;
            let kind = match child.kind {
                KIND_FILE => FileKind::Regular,
                KIND_SYMLINK => FileKind::Symlink,
                KIND_DIR => FileKind::Directory,
                _ => return None,
            };
            let name = self.slice_arena(child.name_offset, u64::from(child.name_len))?;
            out.push((name, kind));
        }

        Some(out)
    }

    /// Returns the contiguous child entry index range `first..end` of directory
    /// `entry`, or `None` if `entry` is out of bounds, not a directory, or has
    /// out-of-range child metadata.
    #[must_use]
    pub fn dir_children(&self, entry: usize) -> Option<std::ops::Range<usize>> {
        let f = self.raw_fields(entry)?;
        if f.kind != KIND_DIR {
            return None;
        }
        let first = usize::try_from(f.first).ok()?;
        let count = usize::try_from(f.count).ok()?;
        let end = first.checked_add(count)?;
        if end > self.entry_count {
            return None;
        }
        Some(first..end)
    }

    /// Returns the zero-copy `(name, kind)` pair of `entry`, or `None` if
    /// `entry` is out of bounds or has an invalid kind or arena slice.
    #[must_use]
    pub fn entry_name_and_kind(&self, entry: usize) -> Option<(&'a [u8], FileKind)> {
        let f = self.raw_fields(entry)?;
        let kind = match f.kind {
            KIND_FILE => FileKind::Regular,
            KIND_SYMLINK => FileKind::Symlink,
            KIND_DIR => FileKind::Directory,
            _ => return None,
        };
        let name = self.slice_arena(f.name_offset, u64::from(f.name_len))?;
        Some((name, kind))
    }

    /// Finds the child entry named `name` inside directory `entry` via $O(\log k)$
    /// binary search (`Terrane.Format.Index.lookupChild`).
    ///
    /// Returns `None` if `entry` is out of bounds, not a directory, contains
    /// out-of-range child/arena metadata, or does not contain `name`.
    #[must_use]
    pub fn lookup_child(&self, entry: usize, name: &[u8]) -> Option<usize> {
        let f = self.raw_fields(entry)?;
        if f.kind != KIND_DIR {
            return None;
        }

        let first = usize::try_from(f.first).ok()?;
        let count = usize::try_from(f.count).ok()?;
        let end = first.checked_add(count)?;
        if end > self.entry_count {
            return None;
        }

        let mut low = 0usize;
        let mut high = count;

        while low < high {
            let mid = low + (high - low) / 2;
            let child_idx = first.checked_add(mid)?;
            let child = self.raw_fields(child_idx)?;
            let child_name = self.slice_arena(child.name_offset, u64::from(child.name_len))?;
            match name.cmp(child_name) {
                Ordering::Equal => return Some(child_idx),
                Ordering::Less => high = mid,
                Ordering::Greater => low = mid + 1,
            }
        }

        None
    }

    /// Walks `path` from the root entry `0` using [`Self::lookup_child`] at each
    /// component (`Terrane.Format.Index.locate`).
    #[must_use]
    pub fn locate<S: AsRef<[u8]>>(&self, path: &[S]) -> Option<usize> {
        if self.entry_count == 0 {
            return None;
        }
        let mut current = 0usize;
        for component in path {
            current = self.lookup_child(current, component.as_ref())?;
        }
        Some(current)
    }

    /// Attempts to rebuild the canonical [`Node`] tree described by this index
    /// iteratively (zero call-stack recursion), enforcing full bounds checks
    /// and a strict `self.entry_count` visit budget so corrupted or cyclic
    /// buffers constructed via [`Self::from_validated_header`] return `None`
    /// instead of panicking or looping.
    #[must_use]
    pub fn try_rebuild_tree(&self) -> Option<Node> {
        if self.entry_count == 0 {
            return None;
        }

        enum BuildFrame {
            Enter(usize),
            FinishDir { child_count: usize },
        }

        let mut remaining_budget = self.entry_count;
        let mut stack = vec![BuildFrame::Enter(0)];
        let mut built: Vec<(Vec<u8>, Node)> = Vec::new();

        while let Some(frame) = stack.pop() {
            match frame {
                BuildFrame::Enter(idx) => {
                    if remaining_budget == 0 {
                        return None;
                    }
                    remaining_budget -= 1;

                    let rec = self.record_slice(idx)?;
                    let f = read_raw_fields(rec);
                    let name = self
                        .slice_arena(f.name_offset, u64::from(f.name_len))?
                        .to_vec();

                    match f.kind {
                        KIND_FILE => {
                            let content_digest = read_digest_slice(rec, 40);
                            let content = match f.form {
                                FORM_INLINE => ContentRef::Inline(content_digest),
                                FORM_CHUNKED => ContentRef::Chunked(content_digest),
                                _ => return None,
                            };
                            built.push((
                                name,
                                Node::File {
                                    executable: f.executable != 0,
                                    size: f.size,
                                    content,
                                },
                            ));
                        }
                        KIND_SYMLINK => {
                            let target = self.slice_arena(f.target_offset, f.size)?.to_vec();
                            built.push((name, Node::Symlink(target)));
                        }
                        KIND_DIR => {
                            let first = usize::try_from(f.first).ok()?;
                            let count = usize::try_from(f.count).ok()?;
                            let end = first.checked_add(count)?;
                            if end > self.entry_count || count > remaining_budget {
                                return None;
                            }
                            // Push placeholder name so FinishDir keeps it cleanly.
                            built.push((name, Node::empty_dir()));
                            stack.push(BuildFrame::FinishDir { child_count: count });
                            for child_idx in (first..end).rev() {
                                stack.push(BuildFrame::Enter(child_idx));
                            }
                        }
                        _ => return None,
                    }
                }
                BuildFrame::FinishDir { child_count } => {
                    let split_at = built.len().checked_sub(child_count)?;
                    let children = built.split_off(split_at);
                    let (_, slot) = built.last_mut()?;
                    *slot = Node::Dir(children);
                }
            }
        }

        built.into_iter().next().map(|(_, node)| node)
    }

    /// Rebuilds the canonical [`Node`] tree described by this validated index
    /// iteratively (zero call-stack recursion).
    ///
    /// Returns an empty directory if the underlying bytes were not validated
    /// and fail bounds or visit-budget checks.
    #[must_use]
    pub fn rebuild_tree(&self) -> Node {
        self.try_rebuild_tree().unwrap_or_else(Node::empty_dir)
    }
}

/// Classifies the first reason `bytes` is refused, matching
/// `Terrane.Format.Index.diagnose`.
///
/// Returns `None` if and only if [`IndexView::validate`] accepts `bytes`.
#[must_use]
pub fn diagnose(bytes: &[u8]) -> Option<Problem> {
    // 1. Decode header and every row with bounds checks (`decode`).
    let Ok(header) = parse_header(bytes) else {
        return Some(Problem::Unreadable);
    };

    let arena = &bytes[header.arena_offset..header.arena_offset + header.arena_len];
    let mut table = Vec::with_capacity(header.entry_count);

    for idx in 0..header.entry_count {
        let rec_start = HEADER_SIZE + idx * ROW_SIZE;
        let rec = &bytes[rec_start..rec_start + ROW_SIZE];
        let f = read_raw_fields(rec);

        let Some(name_end) = u64::from(f.name_offset).checked_add(u64::from(f.name_len)) else {
            return Some(Problem::Unreadable);
        };
        if name_end > arena.len() as u64 {
            return Some(Problem::Unreadable);
        }
        let name = arena[(f.name_offset as usize)..(name_end as usize)].to_vec();

        let payload = match f.kind {
            KIND_FILE => {
                let content_digest = read_digest_slice(rec, 40);
                let content = match f.form {
                    FORM_INLINE => ContentRef::Inline(content_digest),
                    FORM_CHUNKED => ContentRef::Chunked(content_digest),
                    _ => return Some(Problem::Unreadable),
                };
                Payload::File {
                    executable: f.executable != 0,
                    size: f.size,
                    content,
                    sealed: read_digest_slice(rec, 72),
                }
            }
            KIND_SYMLINK => {
                let Some(target_end) = u64::from(f.target_offset).checked_add(f.size) else {
                    return Some(Problem::Unreadable);
                };
                if target_end > arena.len() as u64 {
                    return Some(Problem::Unreadable);
                }
                let target = arena[(f.target_offset as usize)..(target_end as usize)].to_vec();
                Payload::Symlink { target }
            }
            KIND_DIR => Payload::Dir {
                first: f.first,
                count: f.count,
                links: f.links,
            },
            _ => return Some(Problem::Unreadable),
        };

        table.push(Row {
            parent: f.parent,
            name,
            payload,
        });
    }

    // 2. Rebuild tree iteratively with fuel = table.len() (`rebuild`).
    let Some(tree) = rebuild_from_rows(&table) else {
        return Some(Problem::NoTree);
    };

    // 3. Check tree canonicality (`Tree.canonical`).
    if !tree.is_canonical() {
        return Some(Problem::NotCanonical);
    }

    // 4. Direct canonical byte + layout + sealed-id checks (`checks_iff`).
    match IndexView::validate(bytes) {
        Ok(_) => None,
        Err(_) => Some(Problem::NotExact),
    }
}

/// Rebuilds a [`Node`] from decoded rows using a strict total-nodes budget of
/// `table.len()`, bounding work to O(N) even on adversarial overlapping DAG
/// directory runs (preventing exponential blowup on diamond graphs).
fn rebuild_from_rows(table: &[Row]) -> Option<Node> {
    if table.is_empty() {
        return None;
    }

    enum Frame {
        Enter { entry: usize },
        FinishDir { child_count: usize },
    }

    let mut remaining_budget = table.len();
    let mut stack = vec![Frame::Enter { entry: 0 }];
    let mut built: Vec<(Vec<u8>, Node)> = Vec::new();

    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Enter { entry } => {
                if remaining_budget == 0 {
                    return None;
                }
                remaining_budget -= 1;

                let row = table.get(entry)?;
                match &row.payload {
                    Payload::File {
                        executable,
                        size,
                        content,
                        ..
                    } => {
                        built.push((
                            row.name.clone(),
                            Node::File {
                                executable: *executable,
                                size: *size,
                                content: *content,
                            },
                        ));
                    }
                    Payload::Symlink { target } => {
                        built.push((row.name.clone(), Node::Symlink(target.clone())));
                    }
                    Payload::Dir { first, count, .. } => {
                        let first_usize = usize::try_from(*first).ok()?;
                        let count_usize = usize::try_from(*count).ok()?;
                        let end = first_usize.checked_add(count_usize)?;
                        if end > table.len() || count_usize > remaining_budget {
                            return None;
                        }
                        built.push((row.name.clone(), Node::empty_dir()));
                        stack.push(Frame::FinishDir {
                            child_count: count_usize,
                        });
                        for child_idx in (first_usize..end).rev() {
                            stack.push(Frame::Enter { entry: child_idx });
                        }
                    }
                }
            }
            Frame::FinishDir { child_count } => {
                let split_at = built.len().checked_sub(child_count)?;
                let children = built.split_off(split_at);
                let (_, slot) = built.last_mut()?;
                *slot = Node::Dir(children);
            }
        }
    }

    built.into_iter().next().map(|(_, node)| node)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builder::IndexBuilder;
    use crate::format::file_id;

    fn sample_tree() -> Node {
        Node::Dir(vec![
            (
                b"README".to_vec(),
                Node::File {
                    executable: false,
                    size: 5,
                    content: ContentRef::Inline(Digest::new([0xAA; 32])),
                },
            ),
            (
                b"bin".to_vec(),
                Node::Dir(vec![
                    (b"sub".to_vec(), Node::empty_dir()),
                    (
                        b"tool".to_vec(),
                        Node::File {
                            executable: true,
                            size: 10,
                            content: ContentRef::Inline(Digest::new([0xBB; 32])),
                        },
                    ),
                ]),
            ),
            (b"link".to_vec(), Node::Symlink(b"bin/tool".to_vec())),
        ])
    }

    #[test]
    fn compile_validate_and_read_roundtrip() -> Result<(), IndexError> {
        let tree = sample_tree();
        let bytes = IndexBuilder::compile(&tree, |content| match content {
            ContentRef::Inline(d) | ContentRef::Chunked(d) => file_id(d.as_bytes()),
        })?;

        let view = IndexView::validate_mount(&bytes)?;
        assert_eq!(diagnose(&bytes), None);
        assert_eq!(view.rebuild_tree(), tree);
        assert_eq!(
            view.locate(&[b"bin".as_slice(), b"tool".as_slice()]),
            Some(5)
        );
        assert_eq!(view.readlink(3), Some(b"bin/tool".as_slice()));
        assert_eq!(
            view.attr_of(5).map(|a| (a.mode, a.blocks)),
            Some((0o555, 1))
        );
        Ok(())
    }

    #[test]
    fn validate_mount_rejects_file_root() -> Result<(), IndexError> {
        let file_root = Node::File {
            executable: false,
            size: 3,
            content: ContentRef::Inline(Digest::new([0x11; 32])),
        };
        let bytes = IndexBuilder::compile(&file_root, |_| file_id(b"abc"))?;
        assert!(IndexView::validate(&bytes).is_ok());
        assert_eq!(
            IndexView::validate_mount(&bytes),
            Err(IndexError::RootNotDirectory)
        );
        Ok(())
    }

    #[test]
    fn deeply_nested_tree_does_not_overflow_stack() -> Result<(), IndexError> {
        let mut node = Node::empty_dir();
        for _ in 0..2000 {
            node = Node::Dir(vec![(b"d".to_vec(), node)]);
        }
        let bytes = IndexBuilder::compile(&node, |_| Digest::ZERO)?;
        let view = IndexView::validate_mount(&bytes)?;
        assert_eq!(view.len(), 2001);
        assert_eq!(view.rebuild_tree(), node);

        // O(1) reconstruction from cached validated header metadata.
        let fast = IndexView::from_validated_header(
            &bytes,
            view.len(),
            view.arena_offset(),
            view.arena_len(),
        )?;
        assert_eq!(fast, view);
        Ok(())
    }

    #[test]
    fn diagnose_rejects_exponential_diamond_dag_in_linear_time() {
        // Build a 60-level diamond DAG where each level i has 2 directory entries
        // (2*i+1, 2*i+2) that both point to the next level's 2 entries, causing
        // 2^60 visits under per-path depth fuel but O(N) refusal under total budget.
        let levels: u32 = 60;
        let entry_count = (levels * 2 + 1) as usize;
        let mut rows = Vec::with_capacity(entry_count);

        rows.push(Row {
            parent: 0,
            name: Vec::new(),
            payload: Payload::Dir {
                first: 1,
                count: 2,
                links: 4,
            },
        });
        for level in 0..levels {
            let next_first = (level + 1) * 2 + 1;
            let is_leaf = level + 1 == levels;
            for branch in 0..2u32 {
                let name = if branch == 0 {
                    b"a".to_vec()
                } else {
                    b"b".to_vec()
                };
                rows.push(Row {
                    parent: 0,
                    name,
                    payload: if is_leaf {
                        Payload::Dir {
                            first: 0,
                            count: 0,
                            links: 2,
                        }
                    } else {
                        Payload::Dir {
                            first: next_first,
                            count: 2,
                            links: 4,
                        }
                    },
                });
            }
        }

        // Encode raw index bytes manually.
        let arena_offset = HEADER_SIZE + entry_count * ROW_SIZE;
        let mut arena = Vec::new();
        let mut buf = Vec::new();
        buf.extend_from_slice(&MAGIC);
        buf.extend_from_slice(&(entry_count as u64).to_le_bytes());
        buf.extend_from_slice(&(HEADER_SIZE as u64).to_le_bytes());
        buf.extend_from_slice(&(arena_offset as u64).to_le_bytes());
        let arena_len_pos = buf.len();
        buf.extend_from_slice(&0u64.to_le_bytes());

        for row in &rows {
            let name_off = arena.len() as u32;
            arena.extend_from_slice(&row.name);
            let mut rec = [0u8; ROW_SIZE];
            crate::format::encode_row_into(name_off, row, &mut rec);
            buf.extend_from_slice(&rec);
        }
        let arena_len = arena.len() as u64;
        buf[arena_len_pos..arena_len_pos + 8].copy_from_slice(&arena_len.to_le_bytes());
        buf.extend_from_slice(&arena);
        let pad = pad8(buf.len() as u64) as usize;
        buf.resize(buf.len() + pad, 0);

        assert_eq!(diagnose(&buf), Some(Problem::NoTree));
    }

    #[test]
    fn from_validated_header_with_garbage_body_never_panics() -> Result<(), IndexError> {
        let entry_count = 3usize;
        let arena_offset = HEADER_SIZE + entry_count * ROW_SIZE;
        let arena_len = 16usize;
        let total_len = arena_offset + arena_len;

        // Case 1: all-0xFF body bytes (max offsets, lengths, child ranges, unknown kinds).
        let mut garbage = vec![0xFFu8; total_len];
        let view =
            IndexView::from_validated_header(&garbage, entry_count, arena_offset, arena_len)?;
        assert!(!view.is_dir_root());
        for idx in 0..=entry_count {
            assert_eq!(view.row(idx), None);
            assert_eq!(view.attr_of(idx), None);
            assert_eq!(view.readlink(idx), None);
            assert_eq!(view.sealed_of(idx), None);
            assert_eq!(view.content_of(idx), None);
            assert_eq!(view.readdir(idx), None);
            assert_eq!(view.lookup_child(idx, b"a"), None);
        }
        assert!(view.rows().is_empty());
        assert_eq!(view.locate(&[b"a".as_slice()]), None);
        assert_eq!(view.try_rebuild_tree(), None);
        assert_eq!(view.rebuild_tree(), Node::empty_dir());

        // Case 2: crafted cyclic root dir (first=0, count=1), overflowing dir
        // (first=u32::MAX, count=2), and overflowing symlink (target_offset=u32::MAX, size=u64::MAX).
        garbage.fill(0);
        // Entry 0: DIR with self-cycle first=0, count=1.
        let r0 = HEADER_SIZE;
        garbage[r0] = KIND_DIR;
        garbage[r0 + 16..r0 + 20].copy_from_slice(&0u32.to_le_bytes()); // first = 0
        garbage[r0 + 20..r0 + 24].copy_from_slice(&1u32.to_le_bytes()); // count = 1
        // Entry 1: DIR with overflowing first + count.
        let r1 = HEADER_SIZE + ROW_SIZE;
        garbage[r1] = KIND_DIR;
        garbage[r1 + 16..r1 + 20].copy_from_slice(&u32::MAX.to_le_bytes());
        garbage[r1 + 20..r1 + 24].copy_from_slice(&2u32.to_le_bytes());
        // Entry 2: SYMLINK with out-of-range arena slice.
        let r2 = HEADER_SIZE + 2 * ROW_SIZE;
        garbage[r2] = KIND_SYMLINK;
        garbage[r2 + 8..r2 + 16].copy_from_slice(&u64::MAX.to_le_bytes());
        garbage[r2 + 32..r2 + 36].copy_from_slice(&u32::MAX.to_le_bytes());

        let view2 =
            IndexView::from_validated_header(&garbage, entry_count, arena_offset, arena_len)?;
        assert!(view2.is_dir_root());
        assert_eq!(view2.readdir(1), None);
        assert_eq!(view2.lookup_child(1, b"x"), None);
        assert_eq!(view2.readlink(2), None);
        assert_eq!(view2.row(2), None);
        assert_eq!(view2.locate(&[b"x".as_slice()]), None);
        assert_eq!(view2.try_rebuild_tree(), None);
        assert_eq!(view2.rebuild_tree(), Node::empty_dir());
        Ok(())
    }
}
