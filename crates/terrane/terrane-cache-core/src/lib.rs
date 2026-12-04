//! Shared cache tree layout, `.terrane/used` retention side-file tracking,
//! ranked retention sweeps, rebase-safe parentless history-cut commits, and
//! optimistic CAS write coalescing for Terrane cache surfaces.
//!
//! All modules mirror `formal/terrane/Terrane/Cache/{Layout,Store,Retention}.lean`
//! and `Terrane/Cache/Retention/Side.lean`. No wall-clock or filesystem I/O is
//! performed; callers supply logical timestamps `now: u64` explicitly.
//!
//! # Module map
//!
//! - [`layout`]: [`CacheContents`], [`InMemoryContents`], [`StoredContents`],
//!   canonical directory/path mutation helpers, metadata-only file enumeration
//!   ([`layout::files_metadata`]), and hex/line codecs.
//! - [`side`]: fail-closed `.terrane/used` parser and encoder, use-mark
//!   recording, survivor squashing, and stamp/seen/expiry rules.
//! - [`retention`]: generic ranked [`retention::sweep`] / [`retention::retain`],
//!   storage reclaimability, rebase-safe parentless history-cut commit
//!   planning, and [`retention::CasWriteCoalescer`].

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod layout;
pub mod retention;
pub mod side;

pub use layout::{
    CacheContents, FileMetadata, InMemoryContents, StoredContents, blake3_hex, bytes_of, dir_at,
    drop_entry, erase_entry, file_at, files, files_metadata, find_entry, insert_entry, is_hex,
    lines, place, set_dir, set_entry, sha256_hex, unlines, unplace, valid_hash,
};
pub use retention::{
    CasRefBackend, CasWriteCoalescer, CoalescedFlush, ConcurrentWrite, Forgets,
    ParentlessRetentionPlan, RetentionError, RetentionOutcome, holds, is_reclaimable,
    plan_parentless_retention, rebase_parentless_retention, retain, run_rebase_safe_retention,
    sweep,
};
pub use side::{
    EntryPath, Row, SIDE_DIR, Side, USED_FILE, clean_path, decode_row, decode_side, encode_row,
    encode_side, expired, put as put_row, record as record_rows, record_use, seen, set_side,
    side_of, squash, squash_tree, stamp, time_of, used_at,
};
