//! WebAssembly-clean read-only edge worker runtime and AWS SigV4 presigner
//! for Terrane (`Terrane.Edge`).
//!
//! Designed to compile cleanly to both native targets and
//! `wasm32-unknown-unknown` (Cloudflare Workers) with zero native-only or
//! wall-clock dependencies.
//!
//! # Module map
//!
//! - [`error`]: [`EdgeError`] covering SigV4 config, bucket read, and codec failures.
//! - [`sigv4`]: pure-Rust AWS SigV4 presigned GET URL generator
//!   ([`SigV4Config`], [`presign_get_url`]) signing strictly `host` without
//!   `Range` so clients can send arbitrary `Range` headers on `307` and
//!   `/presign` bucket fetches.
//! - [`runtime`]: read-only async [`EdgeBucketReader`] trait and [`EdgeRuntime`]
//!   adapter serving the 6 read-only routes (`Store`, `PackGet`, `Index`,
//!   `Presign`, `CatalogManifest`, single-winner `CatalogGet` via zero-trust
//!   Hotcache), enforcing active caller token revocation, `421` on unserved
//!   routes or uncompacted WALs, `Cache-Control: private, no-store` on
//!   `private/*` domains, raw target preservation, and parity with
//!   [`terrane_wire::edge::handle`].
//! - `worker_entry` (`wasm32` only): Cloudflare Worker `#[worker::event(fetch)]`
//!   entrypoint adapting the R2 bucket binding (`TERRANE_BUCKET`) and Wrangler
//!   variables/secrets to [`EdgeRuntime`].

#![cfg_attr(not(target_arch = "wasm32"), forbid(unsafe_code))]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

#[forbid(unsafe_code)]
pub mod error;
#[forbid(unsafe_code)]
pub mod runtime;
#[forbid(unsafe_code)]
pub mod sigv4;

#[cfg(target_arch = "wasm32")]
mod worker_entry;

pub use error::EdgeError;
pub use runtime::{
    EdgeBucketReader, EdgeHttpRequest, EdgeHttpResponse, EdgeRuntime, EdgeRuntimeConfig,
    MAX_PRESIGN_RANGES, default_edge_selector,
};
pub use sigv4::{MAX_SIGV4_EXPIRES_SECS, SigV4Config, presign_get_url};
