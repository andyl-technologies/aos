//! Linux fs-verity ioctl wrappers for AOS host applications.
//!
//! This crate owns the narrow raw-kernel boundary for enabling, measuring, and
//! inspecting Linux fs-verity on regular files. Callers interact exclusively
//! through safe types ([`FsVerityConfig`], [`FsVerityDigest`], and
//! [`FsVerityError`]) backed by verified Linux UAPI ioctl layouts.
//!
//! The crate is Apache-licensed host code. It neither links QEMU nor crosses
//! any emulator process protocol boundary.
//!
//! Unsafe boundary discipline:
//! - public callers use safe borrowed file descriptors and validated config
//!   values;
//! - every ioctl wrapper checks file-type invariants and uses exact Linux UAPI
//!   `#[repr(C)]` structures.
//!
//! Module map: the private `fsverity` module owns the Linux UAPI structures,
//! filesystem magic validation, ioctl invocations, and typed errno mapping.

#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

mod fsverity;

pub use fsverity::{
    FsVerityConfig, FsVerityDigest, FsVerityError, enable_verity, is_verity_enabled,
    measure_verity, validate_verity_filesystem,
};
