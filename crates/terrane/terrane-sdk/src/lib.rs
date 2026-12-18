//! Capability-safe, transport-unified Rust SDK for Terrane stores and gateways.
//!
//! `terrane-sdk` provides a clean public porcelain over Terrane's verified object
//! stores, authenticated HTTP gateways, streaming FastCDC pack I/O, and
//! provenance-routed catalogs while hiding all internal wire, format, HTTP, and
//! cloud-SDK types behind opaque wrappers.
//!
//! # Architecture & module map
//!
//! - [`error`]: Compact pointer-sized [`Error`], [`ErrorKind`],
//!   [`RetryAdvice`], and [`Result`] preserving underlying error chains via
//!   [`std::error::Error::source`].
//! - [`types`]: Validated domain, identifier, cryptographic, and provenance
//!   types ([`Domain`], [`RefName`], [`Namespace`], [`CacheNamespace`],
//!   [`EndpointUrl`], [`BlobId`], [`ObjectDigest`], [`PublicKey`],
//!   [`SigningKey`], [`TokenBundle`], [`Credentials`], [`TrustPolicy`],
//!   [`Selector`], [`AdminCapability`]).
//! - `io` (enabled by any transport feature): zero-copy `BlobChunk` and
//!   streaming `BlobReader` implementing `tokio::io::AsyncRead` with
//!   bounded `read_bytes(max_bytes)`.
//! - `client` (enabled by any transport feature): sealed `AccessMode`
//!   (`ReadOnly` / `ReadWrite`), `ClientBuilder` unifying Gateway,
//!   DirectStore (FS / S3 / GCS), and HybridZonal transports, `TerraneClient`,
//!   `DomainClient`, and streaming `WriteSession`.
//! - `test_support` (feature `test-support`): deterministic in-memory
//!   `TestStore` and `FaultInjector`.
//! - [`prelude`]: ergonomic glob import of common client, domain, ID, and error
//!   types.
//!
//! # Compile-time read-only enforcement
//!
//! Mutating methods exist exclusively on `TerraneClient<ReadWrite>` and
//! `DomainClient<ReadWrite>`. Attempting to call a write method on a
//! `ReadOnlyClient` fails at compile time:
//!
//! ```compile_fail
//! # #[cfg(any(feature = "gateway", feature = "direct-fs", feature = "direct-s3", feature = "direct-gcs", feature = "test-support"))]
//! fn cannot_write_with_read_only(client: &terrane_sdk::ReadOnlyClient) {
//!     let _ = client.begin_write(&terrane_sdk::Domain::public());
//! }
//! # #[cfg(not(any(feature = "gateway", feature = "direct-fs", feature = "direct-s3", feature = "direct-gcs", feature = "test-support")))]
//! compile_error!("requires runtime feature");
//! ```
//!
//! # Quick start (Gateway)
//!
//! ```no_run
//! # #[cfg(feature = "gateway")]
//! # async fn example() -> terrane_sdk::Result<()> {
//! use terrane_sdk::prelude::*;
//!
//! let endpoint = EndpointUrl::parse("https://terrane.example.com")?;
//! let credentials = Credentials::load_bundle_file("/run/secrets/terrane.bundle")?;
//! let client: ReadOnlyClient = ClientBuilder::gateway(endpoint, credentials)
//!     .connect_read_only()
//!     .await?;
//!
//! let public = client.public();
//! let info = public.store_info().await?;
//! let _catalog_id = info.catalog_id;
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
pub mod client;
pub mod error;
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
pub mod io;
pub mod prelude;
#[cfg(feature = "test-support")]
pub mod test_support;
pub mod types;

#[cfg(all(
    test,
    feature = "gateway",
    feature = "direct-fs",
    feature = "test-support",
))]
mod gateway_integration_tests;

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
pub use client::{
    AccessMode, BlobReceipt, CacheBudgets, CatalogEntry, CatalogScanPage, CatalogVariant,
    CatalogVariantKind, Client, ClientBuilder, DirectStoreSpec, DomainClient, ManifestSummary,
    ReadConsistency, ReadOnly, ReadOnlyClient, ReadOnlyDomainClient, ReadWrite,
    ReadWriteDomainClient, SealedDelta, StoreInfo, TerraneClient, Timeouts, UploadedPackRef,
    WalEntrySpec, WalPublishReceipt, WriteSession,
};
#[cfg(feature = "direct-gcs")]
pub use client::{GcsAuth, GcsBearerToken, GcsStoreConfig};
#[cfg(feature = "direct-s3")]
pub use client::{S3StaticCredentials, S3StoreConfig};
pub use error::{Error, ErrorKind, Result, RetryAdvice};
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
pub use io::{BlobChunk, BlobReader};
pub use types::{
    AdminCapability, Attenuation, BlobId, CacheNamespace, CatalogId, CommitId, Credentials, Domain,
    EndorsementTarget, EndpointUrl, EntryPath, FileId, FreshnessPolicy, GrantSpec, GrantVerb,
    Namespace, ObjectDigest, ObjectKind, PackId, PublicKey, QuorumPolicy, RecallRequest,
    RecallTarget, RefName, ScopedLabel, Selector, SelectorBuilder, SignedEndorsement, SigningKey,
    SnapshotTrust, Tier, TokenBundle, TreeId, TrustPolicy, TrustPolicyBuilder, TrustScope,
    WriterId,
};
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
pub use types::{SigningKeyFile, WriteCapability, WriterPool};
