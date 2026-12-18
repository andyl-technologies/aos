//! Capability-generic client handles, unified transport builders, and
//! streaming write sessions.
//!
//! # Architecture
//!
//! - [`mode`]: sealed [`AccessMode`] markers ([`ReadOnly`] and [`ReadWrite`]).
//! - [`builder`]: [`ClientBuilder`] unifying Gateway, DirectStore (FS / S3 / GCS),
//!   and HybridZonal transport configurations.
//! - [`handle`]: [`TerraneClient<M>`] and [`DomainClient<M>`] handles with
//!   shared read operations and compile-time-gated `ReadWrite` mutations.
//! - [`writer`]: streaming [`WriteSession`] uploading deduplicated `TRNPACK`
//!   delta packs uniformly across Direct and Gateway transports.

pub mod builder;
pub mod handle;
pub mod mode;
pub(crate) mod transport;
pub mod writer;

pub use builder::{CacheBudgets, ClientBuilder, DirectStoreSpec, Timeouts};
#[cfg(feature = "direct-gcs")]
pub use builder::{GcsAuth, GcsBearerToken, GcsStoreConfig};
#[cfg(feature = "direct-s3")]
pub use builder::{S3StaticCredentials, S3StoreConfig};
pub use handle::{
    Client, DomainClient, ReadOnlyClient, ReadOnlyDomainClient, ReadWriteDomainClient,
    TerraneClient,
};
pub use mode::{AccessMode, ReadOnly, ReadWrite};
pub use transport::{
    BlobReceipt, CatalogEntry, CatalogScanPage, CatalogVariant, CatalogVariantKind,
    ManifestSummary, ReadConsistency, SealedDelta, StoreInfo, UploadedPackRef, WalEntrySpec,
    WalPublishReceipt,
};
pub use writer::WriteSession;
