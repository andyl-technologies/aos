//! Binary structural index compiler, single-pass validator, and zero-copy
//! metadata reader for Terrane mounts (`Terrane.Format.Index`).
//!
//! A structural index serializes one canonical Terrane tree as a flat,
//! naturally aligned little-endian binary table so `terrane-fuse` can answer
//! every metadata request (`lookup`, `getattr`, `readlink`, `readdir`) from a
//! validated byte buffer without touching the object store.
//!
//! # Wire layout
//!
//! ```text
//! header   40 bytes   magic "TRNINDEX", then four u64 LE:
//!                     entry_count, entries_offset (40), arena_offset, arena_len
//! entries  104 bytes  each, `entry_count` rows in depth-first directory-run order
//! arena    variable   names and symlink targets in entry order, tightly packed
//! padding  0..7 bytes zero bytes aligning total length to a multiple of 8
//! ```
//!
//! # Module map
//!
//! - [`error`]: [`IndexError`] and [`Problem`] diagnostic classifications.
//! - [`attr`]: [`FileKind`] and [`MountAttr`] attributes derived from nodes and
//!   index rows (`Terrane.Mount.Attr`).
//! - [`mod@format`]: binary layout constants, [`Payload`], [`Row`], and sealed-file
//!   identifiers (`Terrane.Format.Index`).
//! - [`builder`]: [`IndexBuilder`] compiling canonical trees within
//!   `Terrane.Format.Index.Limits.Bounded` using an explicit heap stack.
//! - [`view`]: [`IndexView`] single-pass validator (`Check.checks` and
//!   `Check.checksMount`), diagnostic classifier (`diagnose`), and zero-copy
//!   metadata readers (`Terrane.Format.Index.Read`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod attr;
pub mod builder;
pub mod error;
pub mod format;
pub mod view;

pub use attr::{FileKind, MountAttr, attr_of_node, subdirectories};
pub use builder::IndexBuilder;
pub use error::{IndexError, Problem};
pub use format::{
    HEADER_SIZE, MAGIC, MAX_ARENA_BYTES, MAX_NON_ROOT_ENTRIES, Payload, ROW_SIZE, Row, file_id,
    index_id,
};
pub use view::{IndexView, diagnose};
