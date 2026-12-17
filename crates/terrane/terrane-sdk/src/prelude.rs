//! Ergonomic prelude re-exporting the most commonly used `terrane-sdk` types.

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
pub use crate::client::{
    AccessMode, Client, ClientBuilder, DomainClient, ReadOnly, ReadOnlyClient,
    ReadOnlyDomainClient, ReadWrite, ReadWriteDomainClient, TerraneClient, WriteSession,
};
pub use crate::error::{Error, ErrorKind, Result, RetryAdvice};
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
pub use crate::io::{BlobChunk, BlobReader};
pub use crate::types::{
    AdminCapability, BlobId, CacheNamespace, CatalogId, CommitId, Credentials, Domain, EndpointUrl,
    EntryPath, FileId, Namespace, ObjectDigest, ObjectKind, PackId, PublicKey, RefName,
    ScopedLabel, Selector, SigningKey, Tier, TokenBundle, TreeId, TrustPolicy, TrustScope,
    WriterId,
};
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
pub use crate::types::{WriteCapability, WriterPool};
