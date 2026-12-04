//! Structural index binary layout constants, entry representation, and
//! sealed-file identifiers (`Terrane.Format.Index`).
//!
//! Each entry record is 104 bytes, naturally aligned and little-endian:
//!
//! ```text
//!  0  u8   kind: 1 file, 2 symlink, 3 directory
//!  1  u8   executable: 0 or 1 (0 unless file)
//!  2  u8   content form: 1 inline chunk, 2 chunked manifest (0 unless file)
//!  3  u8   zero
//!  4  u32  parent index (0 for root)
//!  8  u64  size (file size, symlink target length, or 0 for directory)
//! 16  u32  first child index (0 unless directory)
//! 20  u32  child count (0 unless directory)
//! 24  u32  name offset in arena
//! 28  u32  name length (0 for root)
//! 32  u32  target offset in arena (0 unless symlink)
//! 36  u32  link count (1, or 2 + subdirectories for directory)
//! 40  32B  content reference digest (zeros unless file)
//! 72  32B  sealed-file id (zeros unless file)
//! ```

use terrane_core::base::{ContentRef, Digest};

use crate::attr::MountAttr;

/// 8-byte magic header prefix (`"TRNINDEX"`).
pub const MAGIC: [u8; 8] = *b"TRNINDEX";

/// Fixed byte length of the file header (magic + four `u64` fields).
pub const HEADER_SIZE: usize = 40;

/// Fixed byte length of one entry row record.
pub const ROW_SIZE: usize = 104;

/// Maximum number of non-root entries permitted by `Terrane.Format.Index.Limits.Bounded`
/// (`below + 2 < 2^32`, i.e., at most `2^32 - 3`).
pub const MAX_NON_ROOT_ENTRIES: u64 = (1u64 << 32) - 3;

/// Maximum total arena byte length permitted by `Terrane.Format.Index.Limits.Bounded`
/// (`textSize < 2^32`, i.e., at most `2^32 - 1`).
pub const MAX_ARENA_BYTES: u64 = (1u64 << 32) - 1;

/// Row kind tag for regular files.
pub(crate) const KIND_FILE: u8 = 1;

/// Row kind tag for symbolic links.
pub(crate) const KIND_SYMLINK: u8 = 2;

/// Row kind tag for directories.
pub(crate) const KIND_DIR: u8 = 3;

/// Content form tag for a single inline chunk.
pub(crate) const FORM_INLINE: u8 = 1;

/// Content form tag for a chunked manifest.
pub(crate) const FORM_CHUNKED: u8 = 2;

/// Computes the sealed-file identifier of `bytes` (`Terrane.Format.Index.fileId`).
#[must_use]
pub fn file_id(bytes: &[u8]) -> Digest {
    terrane_core::ident::file_id(bytes)
}

/// Computes the structural index's own sealed-file identifier
/// (`Terrane.Format.Index.indexId`).
#[must_use]
pub fn index_id(index_bytes: &[u8]) -> Digest {
    file_id(index_bytes)
}

/// Computes the 0..7 zero padding length needed to align `len` up to 8 bytes
/// (`Terrane.Nar.pad`).
#[must_use]
pub(crate) const fn pad8(len: u64) -> u64 {
    (8 - (len % 8)) % 8
}

/// Entry-specific payload matching `Terrane.Format.Index.Payload`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Payload {
    /// A regular file with its executable bit, size, content reference, and
    /// sealed-file id.
    File {
        /// Whether the executable bit is set.
        executable: bool,
        /// File byte size.
        size: u64,
        /// Inline chunk or chunked manifest content reference.
        content: ContentRef,
        /// Host sealed-file identifier (`file_id`).
        sealed: Digest,
    },
    /// A symbolic link and its uninterpreted target bytes.
    Symlink {
        /// Symlink target bytes.
        target: Vec<u8>,
    },
    /// A directory with its contiguous child run and link count.
    Dir {
        /// Index of the first child entry (or where the run would start when empty).
        first: u32,
        /// Number of direct children.
        count: u32,
        /// POSIX link count (`2 + subdirectories`).
        links: u32,
    },
}

impl Payload {
    /// Returns the deterministic [`MountAttr`] reported for this payload
    /// (`Terrane.Format.Index.Payload.attr`).
    #[must_use]
    pub fn attr(&self) -> MountAttr {
        match self {
            Self::File {
                executable, size, ..
            } => MountAttr::regular(*executable, *size),
            Self::Symlink { target } => MountAttr::symlink(target.len() as u64),
            Self::Dir { links, .. } => MountAttr::directory(*links),
        }
    }
}

/// One decoded table entry matching `Terrane.Format.Index.Row`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// Index of the parent entry (`0` for the root).
    pub parent: u32,
    /// Entry name bytes (empty for the root).
    pub name: Vec<u8>,
    /// Entry-specific payload.
    pub payload: Payload,
}

impl Row {
    /// Returns the total byte length contributed by this entry to the arena
    /// (`name.len() + target.len()` for symlinks, `name.len()` otherwise).
    #[must_use]
    pub(crate) fn text_len(&self) -> usize {
        match &self.payload {
            Payload::Symlink { target } => self.name.len().saturating_add(target.len()),
            Payload::File { .. } | Payload::Dir { .. } => self.name.len(),
        }
    }
}

/// Encodes one 104-byte entry row at arena offset `name_offset` into `out`.
pub(crate) fn encode_row_into(name_offset: u32, row: &Row, out: &mut [u8; ROW_SIZE]) {
    out.fill(0);
    let name_len = u32::try_from(row.name.len()).unwrap_or(u32::MAX);

    match &row.payload {
        Payload::File {
            executable,
            size,
            content,
            sealed,
        } => {
            let (form, content_digest) = match content {
                ContentRef::Inline(d) => (FORM_INLINE, d),
                ContentRef::Chunked(d) => (FORM_CHUNKED, d),
            };
            out[0] = KIND_FILE;
            out[1] = u8::from(*executable);
            out[2] = form;
            out[3] = 0;
            out[4..8].copy_from_slice(&row.parent.to_le_bytes());
            out[8..16].copy_from_slice(&size.to_le_bytes());
            out[24..28].copy_from_slice(&name_offset.to_le_bytes());
            out[28..32].copy_from_slice(&name_len.to_le_bytes());
            out[36..40].copy_from_slice(&1u32.to_le_bytes());
            out[40..72].copy_from_slice(content_digest.as_bytes());
            out[72..104].copy_from_slice(sealed.as_bytes());
        }
        Payload::Symlink { target } => {
            let target_len = target.len() as u64;
            let target_offset = name_offset.wrapping_add(name_len);
            out[0] = KIND_SYMLINK;
            out[4..8].copy_from_slice(&row.parent.to_le_bytes());
            out[8..16].copy_from_slice(&target_len.to_le_bytes());
            out[24..28].copy_from_slice(&name_offset.to_le_bytes());
            out[28..32].copy_from_slice(&name_len.to_le_bytes());
            out[32..36].copy_from_slice(&target_offset.to_le_bytes());
            out[36..40].copy_from_slice(&1u32.to_le_bytes());
        }
        Payload::Dir {
            first,
            count,
            links,
        } => {
            out[0] = KIND_DIR;
            out[4..8].copy_from_slice(&row.parent.to_le_bytes());
            out[16..20].copy_from_slice(&first.to_le_bytes());
            out[20..24].copy_from_slice(&count.to_le_bytes());
            out[24..28].copy_from_slice(&name_offset.to_le_bytes());
            out[28..32].copy_from_slice(&name_len.to_le_bytes());
            out[36..40].copy_from_slice(&links.to_le_bytes());
        }
    }
}
