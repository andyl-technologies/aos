//! Portable primitives shared by AOS applications and data formats.
//!
//! This crate owns strict canonical [`json`], typed content [`digest`] values,
//! bounded document decoding in [`limits`], bounded local names and relative
//! paths in [`identity`], stable machine-readable [`diagnostic`] codes, pure
//! IP routability checks in [`net`], Nix base32 encoding in [`nix_base32`],
//! and ISO 8601 UTC timestamp utilities in [`time`]. It performs no
//! filesystem, network, process, credential, or terminal I/O and compiles
//! cleanly to both native and WebAssembly targets.

#![forbid(unsafe_code)]

pub mod diagnostic;
pub mod digest;
pub mod identity;
pub mod json;
pub mod limits;
pub mod net;
pub mod nix_base32;
pub mod time;

pub use diagnostic::DiagnosticCode;
pub use digest::{DigestError, Sha256Digest};
pub use identity::{IdentityError, LocalKey, RelativePath};
