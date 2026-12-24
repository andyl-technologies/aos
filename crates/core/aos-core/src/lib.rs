//! Portable primitives shared by AOS applications and data formats.
//!
//! This crate owns strict canonical [`json`], typed content [`digest`] values,
//! constant-time byte comparisons in [`crypto`], canonical base64/base64url
//! codecs in [`encoding`], bounded `std::io` stream adapters and SHA-256
//! hashing writers in [`io`], bounded document decoding in [`limits`], bounded
//! local names and relative paths in [`identity`], stable machine-readable
//! [`diagnostic`] codes, pure integer byte-size/duration formatting and
//! parsing in [`fmt`], text escaping and truncation in [`text`], pure IP
//! routability, cloud-metadata/link-local, loopback, URL string, and HTTP
//! header helpers in [`net`], Nix base32 encoding in [`nix_base32`], pure
//! integer exponential backoff schedules in [`retry`], small `serde`
//! predicates in [`serde_helpers`], canonical Nix store paths in
//! [`store_path`], and ISO 8601 / RFC 3339 UTC timestamp utilities in
//! [`time`]. It performs no filesystem, network, process, credential, or
//! terminal I/O and compiles cleanly to both native and WebAssembly targets.

#![forbid(unsafe_code)]

pub mod crypto;
pub mod diagnostic;
pub mod digest;
pub mod encoding;
pub mod fmt;
pub mod identity;
pub mod io;
pub mod json;
pub mod limits;
pub mod net;
pub mod nix_base32;
pub mod retry;
pub mod serde_helpers;
pub mod store_path;
pub mod text;
pub mod time;
pub mod version;

pub use diagnostic::DiagnosticCode;
pub use digest::{DigestError, NixHashError, Sha256Digest};
pub use encoding::EncodingError;
pub use identity::{IdentityError, LocalKey, RelativePath};
pub use store_path::{StoreHash, StorePathError, StorePathRef};
pub use version::{
    LegacyChannelFloor, LegacyFloorKind, OciReleaseTag, ReleaseId, ReleaseSourceTag,
    ReleaseVersion, VersionError,
};
