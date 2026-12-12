//! Object store primitives, conditional-write startup probe, and storage
//! backends for Terrane (`Terrane.Store`).
//!
//! # Module map
//!
//! - [`error`]: [`StoreError`] covering key-class violations, read-only gates,
//!   I/O, S3, and HTTP gateway errors.
//! - [`clock`]: explicit [`Clock`] (`CLOCK_BOOTTIME` + `CLOCK_REALTIME`) and
//!   [`NonceSource`] abstractions with [`SystemClock`], [`ManualClock`],
//!   [`OsNonceSource`], and [`CounterNonceSource`].
//! - [`http_date`]: pure-Rust RFC 7231 IMF-fixdate parser/formatter for server
//!   `Date:` headers.
//! - [`model`]: [`OpenMode`], [`StoreOp`], [`key_class_permits`],
//!   [`GetResult`], [`HeadResult`], [`ListEntry`], [`CreateOutcome`], and
//!   [`SwapOutcome`].
//! - [`backend`]: async [`ObjectStore`] trait and key-class/mode-enforcing
//!   [`TypedStore`].
//! - [`probe`]: 11-step `readWrite`, 9-step `createSwap`, and 3-step `createOnly`
//!   conditional-write capability probes ([`probe_store`], [`probe_create_swap`],
//!   [`probe_create_only`]).
//! - [`scoped`]: longest-prefix routing ([`Route`], [`match_route`], [`ScopedStore`]).
//! - [`memory`]: deterministic [`MemoryBucket`] and faulty
//!   [`UnconditionalBucket`].
//! - [`fs`]: local POSIX [`FsStore`] with collision-free leaf suffix encoding,
//!   `linkat` create-if-absent, and per-key `flock` compare-and-swap.
//! - [`s3`]: `aws-sdk-s3` [`S3Store`] supporting S3, GCS (`gs://` via
//!   [`S3Config::for_gcs`]), R2, and MinIO, mapping both HTTP `412` and `409`
//!   to conditional-write conflicts and capturing HTTP `Date:` into `store_now`.
//! - [`http`]: authenticated [`HttpGatewayClient`] for `terraned`, re-signing
//!   every request and retry with a fresh `(timestamp, nonce)`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod backend;
pub mod clock;
pub mod error;
pub mod fs;
pub mod http;
pub mod http_date;
pub mod memory;
pub mod model;
pub mod probe;
pub mod s3;
pub mod scoped;

pub use backend::{ObjectStore, TypedStore};
pub use clock::{Clock, CounterNonceSource, ManualClock, NonceSource, OsNonceSource, SystemClock};
pub use ed25519_dalek;
pub use error::StoreError;
pub use fs::FsStore;
#[allow(deprecated)]
pub use http::{
    HttpGatewayClient, PackPutOutcome, RefGetResponse, RefPutOutcome, WalAppendOutcome,
    WalPackPutOutcome,
};
pub use http_date::{format_http_date, parse_http_date};
pub use memory::{MemoryBucket, UnconditionalBucket};
pub use model::{
    CreateOutcome, GetResult, HeadResult, ListEntry, OpenMode, StoreOp, SwapOutcome,
    key_class_permits,
};
pub use probe::{
    ABSENT_SWAP_PROBE_TAG, PROBE_PAYLOAD_A, PROBE_PAYLOAD_B, probe_create_only,
    probe_create_only_key, probe_create_only_with_payloads, probe_create_swap,
    probe_create_swap_key, probe_create_swap_with_payloads, probe_key_with_payloads, probe_store,
    probe_store_with_payloads,
};
pub use reqwest;
pub use s3::{
    GCS_DEFAULT_REGION, GCS_XML_ENDPOINT, S3Config, S3Credentials, S3Store,
    is_conditional_conflict_code, is_not_found_code, parse_gs_url,
};
pub use scoped::{
    Route, ScopedStore, hex_nonce_valid, match_route, prefix_probe_key, probe_prefix_valid,
    routes_well_formed,
};
pub use terrane_authz;
pub use terrane_format;
pub use terrane_pack;
pub use terrane_wire;
pub use url;
