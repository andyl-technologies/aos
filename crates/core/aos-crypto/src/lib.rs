//! Portable, `wasm32`-clean cryptographic helpers shared across AOS crates.
//!
//! This crate consolidates four focused security-critical building blocks that
//! perform no filesystem, network, process, or clock I/O and compile cleanly on
//! both native and `wasm32-unknown-unknown` targets:
//!
//! - [`envelope`] — Constant-time HMAC-SHA256 primitives and compact
//!   `<base64url(payload)>.<base64url(mac)>` authenticated envelopes with strict
//!   canonical base64url framing.
//! - [`ed25519`] — Strict Ed25519 verifying-key and signature parsing (raw
//!   bytes, lowercase/ASCII hex, canonical base64, SPKI PEM, OpenSSH wire
//!   lines) paired with malleable-signature-resistant `verify_strict`.
//! - [`key_spec`] — Strict `KEY_ID=PATH` key-specification parsing and
//!   duplicate-ID rejection for release and signer tooling.
//! - [`nonce`] — Fallible OS/WebCrypto CSPRNG byte and lowercase-hex nonce
//!   generation without panicking RNG paths.

#![forbid(unsafe_code)]

pub mod ed25519;
pub mod envelope;
pub mod key_spec;
pub mod nonce;

pub use ed25519::Ed25519Error;
pub use envelope::{CompactEnvelopeParts, EnvelopeError, HMAC_SHA256_LEN};
pub use key_spec::{KeySpec, KeySpecError};
pub use nonce::NonceError;
