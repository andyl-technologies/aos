//! Canonical identities for paths in a Nix store.
//!
//! A store path begins with a 32-character hash encoded with Nix's base32
//! alphabet:
//!
//! ```text
//! /nix/store/0123456789abcdfghijklmnpqrsvwxyz-package-name
//! ```
//!
//! Re-exported from [`aos_core::store_path`].

pub use aos_core::store_path::{StoreHash, StorePathError as StoreHashError};
