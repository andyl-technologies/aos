//! Validated domain, identifier, cryptographic, and provenance types.
//!
//! Every type in this module enforces its invariants on construction and hides
//! all internal and third-party representations behind opaque wrappers.
//!
//! # Submodules
//!
//! - [`ids`]: canonical BLAKE3 object identifiers, opaque [`BlobId`],
//!   [`CatalogId`], and [`ObjectKind`].
//! - [`naming`]: validated [`Domain`], [`RefName`], [`Namespace`],
//!   [`CacheNamespace`], [`WriterId`], [`EntryPath`], and [`EndpointUrl`].
//! - [`crypto`]: non-weak Ed25519 [`PublicKey`], zeroized [`SigningKey`],
//!   hardened secret-file loader/creator, [`TokenBundle`], and [`Credentials`]
//!   with attenuation (never root issuance).
//! - [`provenance`]: fail-closed [`TrustPolicy`], [`Selector`], [`Tier`],
//!   [`TrustScope`], [`ScopedLabel`], endorsements, recalls,
//!   [`AdminCapability`], and write capabilities.

pub mod crypto;
pub mod ids;
pub mod naming;
pub mod provenance;

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
pub use crypto::SigningKeyFile;
pub use crypto::{
    Attenuation, Credentials, GrantSpec, GrantVerb, PublicKey, SigningKey, TokenBundle,
};
pub use ids::{BlobId, CatalogId, CommitId, FileId, ObjectDigest, ObjectKind, PackId, TreeId};
pub use naming::{CacheNamespace, Domain, EndpointUrl, EntryPath, Namespace, RefName, WriterId};
pub use provenance::{
    AdminCapability, EndorsementTarget, FreshnessPolicy, QuorumPolicy, RecallRequest, RecallTarget,
    ScopedLabel, Selector, SelectorBuilder, SignedEndorsement, SnapshotTrust, Tier, TrustPolicy,
    TrustPolicyBuilder, TrustScope,
};
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
pub use provenance::{WriteCapability, WriterPool};
