//! Live-store verification and temporary garbage-collection protection.
//!
//! [`verification`] authenticates NAR identities and direct references through
//! a selected Nix store, using in-process SQLite registration checks and
//! streaming Rust NAR hashing ([`nar`]) for local stores. [`temp_roots`] keeps
//! a live store connection while immutable objects are prepared for durable
//! deployment roots.

pub(crate) mod local;
pub mod nar;
pub mod temp_roots;
pub mod verification;
