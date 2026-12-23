//! Browser upload engine for Hub binary caches and registries.
//!
//! The Hub renders its upload panels as ordinary HTML. This crate is the part
//! that needs a program: it signs in for one page, checksums files, sends them
//! to storage or through the Hub, and remembers unfinished work. A small
//! first-party script connects it to the panel and owns everything visible.
//!
//! # Map
//!
//! - `api` is the JavaScript interface.
//! - `transport` signs in and exchanges messages with the Hub.
//! - `direct` uploads parts straight to storage and resumes after a reload.
//! - `cache` places files in a binary cache.
//! - `publication` publishes a prepared registry folder.
//! - `progress` describes a running transfer.
//! - `hub_reply` checks text and addresses the Hub sends back.
//!
//! # Guarantees
//!
//! File bytes only go where an authenticated Hub reply says, and never fall
//! back to another route. Checksums are computed before the first byte leaves,
//! and again for each part. The short-lived bearer stays in WebAssembly memory
//! and is never sent to a storage provider.
//!
//! The protocol rules compile for every target, so ordinary tests cover them.
//! The parts that call browser interfaces exist only on `wasm32`.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

#[cfg(target_arch = "wasm32")]
mod api;
mod cache;
mod direct;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod hub_reply;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod progress;
mod publication;
#[cfg(target_arch = "wasm32")]
mod transport;
