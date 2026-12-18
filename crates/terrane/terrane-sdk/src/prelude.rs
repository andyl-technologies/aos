//! Ergonomic prelude re-exporting the most commonly used `terrane-sdk` types.

#[cfg(feature = "archive")]
pub use crate::archive::SeedPack;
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
#[cfg(feature = "host-cache")]
pub use crate::host_cache::{HostCacheClient, HostCacheError, HostCacheOps, LeaseGuard};
#[cfg(feature = "index")]
pub use crate::index::{IndexBuilder, IndexView, LoadedIndex};
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
pub use crate::io::{BlobChunk, BlobReader};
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
pub use crate::surfaces::{CacheEntry, CustomCache};
#[cfg(feature = "surfaces")]
pub use crate::surfaces::{CacheKeyRef, CachePutOptions};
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
pub use crate::trees::{
    CheckoutOptions, CommitInfo, CommitMetadata, MergePolicy, ResolvedTree, Rev, SyncTerraneClient,
    TreeChange, TreeView,
};
#[cfg(feature = "auth")]
pub use crate::types::{
    AdminCapability, Credentials, EndpointUrl, PublicKey, ScopedLabel, Selector, SigningKey, Tier,
    TokenBundle, TrustPolicy, TrustScope,
};
pub use crate::types::{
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
pub use crate::types::{WriteCapability, WriterPool};
