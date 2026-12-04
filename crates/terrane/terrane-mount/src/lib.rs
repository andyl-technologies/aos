//! Mount configurations, view confinement, overlayfs upper-layer commits,
//! composefs dump generation, and Linux mount realization for Terrane.
//!
//! Pure specification modules (`surface`, `overlay`, `mount`, `composefs`,
//! `realize`) contain no `unsafe` code and mirror `formal/terrane/Terrane/`
//! directly. Narrow Linux mount-API syscall wrappers live inside [`linux`]
//! under `#![deny(unsafe_op_in_unsafe_fn)]`.
//!
//! # Module map
//!
//! - [`error`]: [`MountError`] for mount setup, upperdir scanning, and
//!   subprocess execution.
//! - [`surface`]: [`View`], confined path resolution, [`ReaderMode`],
//!   [`Reader`], [`WriterMode`], and [`Writer`] (`Terrane.Surface`).
//! - [`overlay`]: upper-directory representation including char `0:0`
//!   whiteouts and Linux 6.7+ `user.overlay.whiteout` xwhiteouts, merge, edit
//!   generation, and commit (`Terrane.Overlay`).
//! - [`mount`]: deterministic attributes, connection-local inode numbering,
//!   `fsopen`/`fsconfig` configurations, and legacy `mount(2)` escaping
//!   (`Terrane.Mount`).
//! - [`composefs`]: 11-field `mkcomposefs --from-file` deterministic dump
//!   generation and parser (`Terrane.Composefs`).
//! - [`realize`]: host-local `.image` vs `.fuse` realization choice,
//!   observational-equivalence projections, and atomic mount-stack replacement
//!   (`Terrane.Realize`).
//! - [`linux`]: Linux `fsopen`/`fsconfig`/`fsmount`/`move_mount`/`umount2`
//!   helpers, per-mountpoint `flock` serialization, `O_NOFOLLOW` upperdir
//!   commit walker, and `mkcomposefs` subprocess runner.

#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod composefs;
pub mod error;
pub mod linux;
pub mod mount;
pub mod overlay;
pub mod realize;
pub mod surface;

pub use error::MountError;
pub use mount::{FileKind, MountAttr, MountCall, MountConn, MountStat};
pub use realize::{How, MountStack, PortableAttr, RealizeHost, Seen};
pub use surface::{Reader, ReaderMode, ResolveError, View, Writer, WriterEvent, WriterMode};
