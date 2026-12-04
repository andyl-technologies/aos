//! Native acquisition and verified consumption of AOS package registries.
//!
//! Portable records are defined in `aos-registry-format`. This crate owns
//! configuration discovery, transport, trusted-key storage, and provenance
//! verification; installation and activation policy live in their own projects.

pub mod cleanup;
pub mod config;
pub mod consumer_ops;
pub mod dry_run;
#[cfg(any(test, feature = "test-support"))]
pub mod gitcmd;
pub mod hub_auth;
pub mod provenance;
pub mod registry;
pub mod security;
/// OpenSSH Ed25519 keypair generation and serialization.
pub mod sshkey;
pub mod sync;
#[cfg(any(test, feature = "test-support"))]
pub mod testutil;
pub mod types;

fn canonical_json_digest(value: &serde_json::Value) -> anyhow::Result<String> {
    let canonical = aos_core::json::canonical_json(value)?;
    Ok(aos_core::Sha256Digest::of_bytes(canonical).to_string())
}
