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
//! - `memory` (feature `memory`): deterministic `MemoryBucket` and faulty
//!   `UnconditionalBucket`.
//! - `fs` (feature `fs`): local POSIX `FsStore` with collision-free leaf suffix
//!   encoding, `linkat` create-if-absent, and per-key `flock` compare-and-swap.
//! - `s3` (feature `s3`): `aws-sdk-s3` `S3Store` supporting S3, GCS (`gs://`
//!   via `S3Config::for_gcs`), R2, and MinIO, mapping both HTTP `412` and `409`
//!   to conditional-write conflicts and capturing HTTP `Date:` into `store_now`.
//! - `gcs` (feature `gcs`): native Google Cloud Storage JSON API `GcsJsonStore`
//!   with keyless OAuth2 / ADC / GCE Metadata / Workload Identity Federation
//!   (`GcsTokenSource`) and resumable streaming uploads.
//! - [`fenced_lease`]: generic monotonic `CLOCK_BOOTTIME` [`FencedLease`]
//!   guard shared by `terrane-compact` and `terrane-gc`.
//! - [`client`]: demand-driven [`CatalogClient`], bounded [`ByteBudgetLru`],
//!   and ranged verified [`DemandPackReader`].
//! - [`writer`]: streaming FastCDC [`StreamingPackWriter`] and CAS-retrying
//!   [`WalPublisher`].
//! - `http` (feature `gateway`): authenticated `HttpGatewayClient` for
//!   `terraned`, re-signing every request and retry with a fresh
//!   `(timestamp, nonce)`.
//! - `url_policy` (features `gateway`, `s3`, or `gcs`): shared endpoint URL
//!   HTTPS-unless-loopback validation (`validate_https_unless_loopback`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod backend;
pub mod client;
pub mod clock;
pub mod error;
pub mod fenced_lease;
#[cfg(feature = "fs")]
pub mod fs;
#[cfg(feature = "gcs")]
pub mod gcs;
#[cfg(feature = "gateway")]
pub mod http;
pub mod http_date;
#[cfg(feature = "memory")]
pub mod memory;
pub mod model;
pub mod probe;
#[cfg(feature = "s3")]
pub mod s3;
pub mod scoped;
#[cfg(any(feature = "gateway", feature = "s3", feature = "gcs"))]
pub mod url_policy;
pub mod writer;

pub use backend::{ByteStream, ObjectStore, TypedStore};
pub use client::{
    ByteBudgetLru, CatalogClient, CatalogClientConfig, DEFAULT_HOTCACHE_SHARD_CACHE_BYTES,
    DEFAULT_INDEX_CACHE_BYTES, DEFAULT_OBJECT_CACHE_BYTES, DEFAULT_PACK_DIR_SHARD_CACHE_BYTES,
    DEFAULT_PACK_RANGE_CACHE_BYTES, DemandPackReader, LocatedObject, ResolvedDomainCatalog,
};
pub use clock::{Clock, CounterNonceSource, ManualClock, NonceSource, OsNonceSource, SystemClock};
pub use ed25519_dalek;
pub use error::StoreError;
pub use fenced_lease::{FencedLease, FencedLeaseError, LeaseTiming, sample_boottime_before_rpc};
#[cfg(feature = "fs")]
pub use fs::FsStore;
#[cfg(feature = "gcs")]
pub use gcs::{
    AdcTokenSource, DEFAULT_GCS_RESUMABLE_CHUNK_BYTES, GCE_METADATA_ENDPOINT, GCS_DEFAULT_SCOPE,
    GCS_JSON_ENDPOINT, GCS_RESUMABLE_QUANTUM_BYTES, GOOGLE_OAUTH2_TOKEN_URL,
    GceMetadataTokenSource, GcsJsonConfig, GcsJsonStore, GcsTokenSource, StaticGcsTokenSource,
    default_gcs_token_source, parse_rfc3339_secs,
};
#[cfg(feature = "gateway")]
pub use http::{HttpGatewayClient, PackPutOutcome, WalAppendOutcome, WalPackPutOutcome};
pub use http_date::{format_http_date, parse_http_date};
#[cfg(feature = "memory")]
pub use memory::{MemoryBucket, UnconditionalBucket};
pub use model::{
    CreateOutcome, GetResult, HeadResult, ListEntry, ListPage, OpenMode, StoreOp, SwapOutcome,
    key_class_permits,
};
pub use probe::{
    ABSENT_SWAP_PROBE_TAG, PROBE_PAYLOAD_A, PROBE_PAYLOAD_B, probe_create_only,
    probe_create_only_key, probe_create_only_with_payloads, probe_create_swap,
    probe_create_swap_key, probe_create_swap_with_payloads, probe_key_with_payloads, probe_store,
    probe_store_with_payloads,
};
#[cfg(any(feature = "gateway", feature = "gcs"))]
pub use reqwest;
#[cfg(feature = "s3")]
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
#[cfg(feature = "gateway")]
pub use terrane_wire;
#[cfg(any(feature = "gateway", feature = "s3", feature = "gcs"))]
pub use url;
#[cfg(any(feature = "gateway", feature = "s3", feature = "gcs"))]
pub use url_policy::validate_https_unless_loopback;
pub use writer::{
    BoundedWriterPool, DEFAULT_WRITER_POOL_SIZE, MAX_WAL_PUBLISH_RETRIES, MAX_WRITER_POOL_SIZE,
    ObjectExistsCheck, PublishedWalSegment, StreamingPackWriter, UploadedDeltaPack, WalPublisher,
    WriterSlotLease,
};
