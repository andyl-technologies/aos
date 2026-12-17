//! Validated domain, identifier, tree, cryptographic, and provenance types.
//!
//! Every type in this module enforces its invariants on construction and hides
//! all internal and third-party representations behind opaque wrappers.
//!
//! # Submodules
//!
//! - [`ids`]: canonical BLAKE3 object identifiers, opaque [`BlobId`],
//!   [`CatalogId`], and [`ObjectKind`].
//! - [`naming`]: validated [`Domain`], [`RefName`], [`Namespace`],
//!   [`CacheNamespace`], [`WriterId`], [`EntryPath`], and `EndpointUrl`.
//! - [`tree`]: canonical [`TreeNode`] and [`TreeEntry`] directory tree model.
//! - `crypto` (feature `auth`): non-weak Ed25519 `PublicKey`, zeroized
//!   `SigningKey`, hardened secret-file loader/creator, `TokenBundle`, and
//!   `Credentials` with attenuation (never root issuance).
//! - `provenance` (feature `auth`): fail-closed `TrustPolicy`, `Selector`,
//!   `Tier`, `TrustScope`, `ScopedLabel`, endorsements, recalls,
//!   `AdminCapability`, and write capabilities.

#[cfg(feature = "auth")]
pub mod crypto;
pub mod ids;
pub mod naming;
#[cfg(feature = "auth")]
pub mod provenance;
pub mod tree;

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
pub use crypto::SigningKeyFile;
#[cfg(feature = "auth")]
pub use crypto::{
    Attenuation, Credentials, GrantSpec, GrantVerb, PublicKey, SigningKey, TokenBundle,
};
pub use ids::{BlobId, CatalogId, CommitId, FileId, ObjectDigest, ObjectKind, PackId, TreeId};
#[cfg(feature = "auth")]
pub use naming::EndpointUrl;
pub use naming::{CacheNamespace, Domain, EntryPath, Namespace, RefName, WriterId};
#[cfg(feature = "auth")]
pub use provenance::{
    AdminCapability, EndorsementTarget, FreshnessPolicy, QuorumPolicy, RecallRequest, RecallTarget,
    ScopedLabel, Selector, SelectorBuilder, SignedEndorsement, SnapshotTrust, Tier, TrustPolicy,
    TrustPolicyBuilder, TrustScope,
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
pub use provenance::{WriteCapability, WriterPool};
pub use tree::{TreeEntry, TreeNode};
