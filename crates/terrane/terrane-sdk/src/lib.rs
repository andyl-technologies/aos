//! Capability-safe, transport-unified Rust SDK for Terrane stores, gateways,
//! host caches, structural indexes, trees, FUSE mounts, and protocol surfaces.
//!
//! `terrane-sdk` provides a clean public porcelain over Terrane's verified object
//! stores, authenticated HTTP gateways, streaming FastCDC pack I/O, local
//! `terrane-cached` Unix-socket IPC, structural `.trnindex` tables, high-level
//! tree/ref/history operations, FUSE mount supervision, `TRNSEED1` seed packs,
//! and provenance-routed catalog surfaces while hiding all internal wire,
//! format, HTTP, IPC, and cloud-SDK types behind opaque wrappers.
//!
//! # Architecture & module map
//!
//! - [`error`]: Compact pointer-sized [`Error`], [`ErrorKind`],
//!   [`RetryAdvice`], and [`Result`] preserving underlying error chains via
//!   [`std::error::Error::source`].
//! - [`types`]: Validated domain, identifier, tree, cryptographic, and
//!   provenance types ([`Domain`], [`RefName`], [`Namespace`],
//!   [`CacheNamespace`], [`BlobId`], [`ObjectDigest`], [`TreeNode`],
//!   [`TreeEntry`], plus `PublicKey`, `SigningKey`, `TokenBundle`,
//!   `Credentials`, `TrustPolicy`, `Selector`, `AdminCapability` under `auth`).
//! - `index` (feature `index`): validated binary `TRNINDEX` structural index
//!   compiler, zero-copy `IndexView`, `LoadedIndex`, `IndexStamp`, and atomic
//!   persistence with optional kernel fs-verity verification.
//! - `host_cache` (feature `host-cache`): network-less, Tokio-less 8-slot
//!   pooled `HostCacheClient`, `HostCacheOps` trait, RAII `LeaseGuard` (with
//!   optional background renewer) and `SealedHandle`, and collision-free
//!   per-domain socket routing.
//! - `io` (enabled by any transport feature): zero-copy `BlobChunk` and
//!   streaming `BlobReader` implementing `tokio::io::AsyncRead` with
//!   bounded `read_bytes(max_bytes)`.
//! - `client` (enabled by any transport feature): sealed `AccessMode`
//!   (`ReadOnly` / `ReadWrite`), `ClientBuilder` unifying Gateway,
//!   DirectStore (FS / S3 / GCS), and HybridZonal transports, `TerraneClient`,
//!   `DomainClient`, and streaming `WriteSession`.
//! - `trees` (feature `trees`): streaming ref resolution, commit/tree loading,
//!   lazy `ResolvedTree::compile_index`, streaming `ingest_directory` /
//!   `checkout_tree` / `promote` / `sync_to`, `diff` / `log` / `blame`, and
//!   synchronous `SyncTerraneClient`.
//! - `mount` (feature `mount`): detached `terrane-fuse` supervision
//!   (`spawn_fuse_detached`), `/proc/self/mountinfo` octal-unescaped mount
//!   detection (`is_mountpoint`), and advisory `MountLock`.
//! - `surfaces` (feature `surfaces`): `CustomCache` (`TRNCACHE1` v1) with
//!   eviction priority and `verify_refs_exist` protection refs, plus built-in
//!   `nix`, `reapi`, `oci`, and `actions` facades.
//! - `archive` (feature `archive`): streaming BLAKE3-verified `TRNSEED1`
//!   `SeedPack` archive writer and reader.
//! - `test_support` (feature `test-support`): deterministic in-memory
//!   `TestStore`, `FaultInjector`, and `TestHostCache` (with `host-cache`).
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

#[cfg(feature = "archive")]
pub mod archive;
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
pub mod client;
pub mod error;
#[cfg(feature = "host-cache")]
pub mod host_cache;
#[cfg(feature = "index")]
pub mod index;
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
pub mod io;
#[cfg(feature = "mount")]
pub mod mount;
pub mod prelude;
#[cfg(feature = "surfaces")]
pub mod surfaces;
#[cfg(all(feature = "test-support", feature = "host-cache"))]
mod test_host_cache;
#[cfg(feature = "test-support")]
pub mod test_support;
#[cfg(all(
    feature = "trees",
    any(
        feature = "gateway",
        feature = "direct-fs",
        feature = "direct-s3",
        feature = "direct-gcs",
        feature = "test-support",
    )
))]
pub mod trees;
pub mod types;

#[cfg(all(
    test,
    feature = "gateway",
    feature = "direct-fs",
    feature = "test-support",
))]
mod gateway_integration_tests;

#[cfg(feature = "archive")]
pub use archive::SeedPack;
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
#[cfg(feature = "host-cache")]
pub use host_cache::{
    HostCacheClient, HostCacheError, HostCacheErrorCode, HostCacheOps, LeaseAcquired, LeaseGuard,
    LeaseRenewal, LeaseRenewerConfig, OpenedSealed, SealedHandle,
};
#[cfg(feature = "index")]
pub use index::{
    FileKind, IndexBuilder, IndexEntry, IndexStamp, IndexView, LoadedIndex, MountAttr,
    compute_file_id, compute_index_id,
};
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
pub use io::{BlobChunk, BlobReader};
#[cfg(feature = "mount")]
pub use mount::{
    FuseMountSpec, MountLock, ReaderMode, SpawnedFuseMount, is_mountpoint, spawn_fuse_detached,
};
#[cfg(all(
    feature = "surfaces",
    any(
        feature = "gateway",
        feature = "direct-fs",
        feature = "direct-s3",
        feature = "direct-gcs",
        feature = "test-support",
    )
))]
pub use surfaces::{CacheEntry, CachePutReceipt, CacheScanPage, CustomCache};
#[cfg(feature = "surfaces")]
pub use surfaces::{CacheKeyRef, CachePutOptions};
#[cfg(all(
    feature = "trees",
    any(
        feature = "gateway",
        feature = "direct-fs",
        feature = "direct-s3",
        feature = "direct-gcs",
        feature = "test-support",
    )
))]
pub use trees::{
    BlameInfo, CheckoutOptions, CheckoutReceipt, CommitInfo, CommitMetadata, CommitReceipt,
    IngestedDirectory, MergePolicy, PromoteReceipt, ResolvedTree, Rev, SyncReceipt,
    SyncTerraneClient, TreeChange, TreeView, merge_trees,
};
#[cfg(feature = "auth")]
pub use types::{
    AdminCapability, Attenuation, Credentials, EndorsementTarget, EndpointUrl, FreshnessPolicy,
    GrantSpec, GrantVerb, PublicKey, QuorumPolicy, RecallRequest, RecallTarget, ScopedLabel,
    Selector, SelectorBuilder, SignedEndorsement, SigningKey, SnapshotTrust, Tier, TokenBundle,
    TrustPolicy, TrustPolicyBuilder, TrustScope,
};
pub use types::{
    BlobId, CacheNamespace, CatalogId, CommitId, Domain, EntryPath, FileId, Namespace,
    ObjectDigest, ObjectKind, PackId, RefName, TreeEntry, TreeId, TreeNode, WriterId,
};
#[cfg(all(
    feature = "auth",
    any(
        feature = "gateway",
        feature = "direct-fs",
        feature = "direct-s3",
        feature = "direct-gcs",
        feature = "test-support",
    )
))]
pub use types::{SigningKeyFile, WriteCapability, WriterPool};
