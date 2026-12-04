//! TUF role metadata contracts, envelopes, and canonical constructors.

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::canonical;
use crate::digest::Sha256Digest;
use crate::plan::ReleaseClass;
use crate::signing::{SignatureResponse, SignerRole, SigningRequest, TrustedEd25519Key};

use super::timestamp::validate_timestamp_freshness;
use super::verify::{
    parse_utc, require_valid_expiry, validate_common, validate_delegated, validate_root,
    validate_targets,
};

/// TUF specification profile implemented by canonical AOS releases.
pub const TUF_SPEC_VERSION: &str = "1.0.31";
/// Schema for root metadata.
pub const TUF_ROOT_V1: &str = "aos.release.tuf-root/v1";
/// Schema for top-level targets and delegation metadata.
pub const TUF_TARGETS_V1: &str = "aos.release.tuf-targets/v1";
/// Schema for delegated release-class targets metadata.
pub const TUF_DELEGATED_TARGETS_V1: &str = "aos.release.tuf-delegated-targets/v1";
/// Schema for snapshot metadata.
pub const TUF_SNAPSHOT_V1: &str = "aos.release.tuf-snapshot/v1";
/// Schema for independently renewable timestamp metadata.
pub const TUF_TIMESTAMP_V1: &str = "aos.release.tuf-timestamp/v1";

/// Closed metadata roles with independent key policies.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TufRole {
    /// Root-of-trust and role roster.
    Root,
    /// Top-level targets and delegations.
    Targets,
    /// Stable release authorization, including overridden emergency releases.
    Stable,
    /// Release-candidate authorization.
    Candidate,
    /// Integration-edge authorization.
    Edge,
    /// Immutable metadata-set snapshot.
    Snapshot,
    /// Short-lived snapshot freshness pointer.
    Timestamp,
}

impl TufRole {
    /// Returns the signer authority required for this TUF role.
    #[must_use]
    pub const fn signer_role(self) -> SignerRole {
        match self {
            Self::Root => SignerRole::TufRoot,
            Self::Targets => SignerRole::TufTargets,
            Self::Stable => SignerRole::TufStable,
            Self::Candidate => SignerRole::TufCandidate,
            Self::Edge => SignerRole::TufEdge,
            Self::Snapshot => SignerRole::TufSnapshot,
            Self::Timestamp => SignerRole::TufTimestamp,
        }
    }

    /// Returns the canonical metadata role name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::Targets => "targets",
            Self::Stable => "stable",
            Self::Candidate => "candidate",
            Self::Edge => "edge",
            Self::Snapshot => "snapshot",
            Self::Timestamp => "timestamp",
        }
    }

    /// Returns the delegated metadata role that authorizes a release class.
    #[must_use]
    pub const fn for_release(class: ReleaseClass) -> Self {
        match class {
            ReleaseClass::Edge => Self::Edge,
            ReleaseClass::Candidate => Self::Candidate,
            ReleaseClass::Stable => Self::Stable,
        }
    }
}

/// Constructs canonical top-level targets metadata.
///
/// # Errors
///
/// Returns an error for a zero version or malformed/non-UTC expiry.
pub fn canonical_targets_metadata(
    registry: &str,
    version: u64,
    expires: String,
) -> Result<TargetsMetadataV1> {
    let metadata = TargetsMetadataV1 {
        schema_version: TUF_TARGETS_V1.to_owned(),
        spec_version: TUF_SPEC_VERSION.to_owned(),
        registry: registry.to_owned(),
        version,
        expires,
        delegations: [
            (TufRole::Stable, "releases/stable/"),
            (TufRole::Candidate, "releases/candidate/"),
            (TufRole::Edge, "releases/edge/"),
        ]
        .into_iter()
        .map(|(role, path_prefix)| TufDelegationV1 {
            role,
            path_prefix: path_prefix.to_owned(),
            terminating: true,
        })
        .collect(),
    };
    validate_targets(&metadata)?;
    require_valid_expiry(&metadata.expires)?;
    Ok(metadata)
}

/// Constructs one canonical delegated release authorization.
///
/// # Errors
///
/// Returns an error for malformed identity, class/path mismatch, a zero
/// version or length, or malformed/non-UTC expiry.
pub fn delegated_release_metadata(
    registry: &str,
    version: u64,
    expires: String,
    target: TufReleaseTargetV1,
) -> Result<DelegatedTargetsMetadataV1> {
    let role = TufRole::for_release(target.release_class);
    let metadata = DelegatedTargetsMetadataV1 {
        schema_version: TUF_DELEGATED_TARGETS_V1.to_owned(),
        spec_version: TUF_SPEC_VERSION.to_owned(),
        registry: registry.to_owned(),
        role,
        version,
        expires,
        targets: vec![target],
    };
    let target = &metadata.targets[0];
    validate_delegated(
        &metadata,
        &target.release_id,
        target.release_class,
        target.manifest_digest,
    )?;
    require_valid_expiry(&metadata.expires)?;
    Ok(metadata)
}

/// Constructs a snapshot over exact already-signed immutable envelopes.
///
/// # Errors
///
/// Returns an error for a zero version, malformed/non-UTC expiry, or an
/// envelope that cannot be canonically encoded.
pub fn immutable_snapshot_metadata(
    registry: &str,
    version: u64,
    expires: String,
    root: &TufEnvelopeV1<RootMetadataV1>,
    targets: &TufEnvelopeV1<TargetsMetadataV1>,
    delegated: &TufEnvelopeV1<DelegatedTargetsMetadataV1>,
) -> Result<SnapshotMetadataV1> {
    let metadata = SnapshotMetadataV1 {
        schema_version: TUF_SNAPSHOT_V1.to_owned(),
        spec_version: TUF_SPEC_VERSION.to_owned(),
        registry: registry.to_owned(),
        version,
        expires,
        metadata: vec![
            metadata_description(
                format!("{}.root.json", root.signed.version),
                root.signed.version,
                root,
            )?,
            metadata_description(
                format!("{}.targets.json", targets.signed.version),
                targets.signed.version,
                targets,
            )?,
            metadata_description(
                format!(
                    "{}.{}.json",
                    delegated.signed.version,
                    delegated.signed.role.as_str()
                ),
                delegated.signed.version,
                delegated,
            )?,
        ],
    };
    validate_common(&metadata, TUF_SNAPSHOT_V1)?;
    require_valid_expiry(&metadata.expires)?;
    Ok(metadata)
}

/// Constructs a short-lived timestamp over one exact signed snapshot.
///
/// # Errors
///
/// Returns an error when its version is zero, times are malformed, expiry is
/// not after issuance, its validity exceeds 48 hours, or canonical encoding
/// of the snapshot fails.
pub fn timestamp_metadata(
    registry: &str,
    version: u64,
    issued_at: String,
    expires: String,
    snapshot: &TufEnvelopeV1<SnapshotMetadataV1>,
) -> Result<TimestampMetadataV1> {
    let metadata = TimestampMetadataV1 {
        schema_version: TUF_TIMESTAMP_V1.to_owned(),
        spec_version: TUF_SPEC_VERSION.to_owned(),
        registry: registry.to_owned(),
        version,
        issued_at,
        expires,
        snapshot: metadata_description(
            format!("{}.snapshot.json", snapshot.signed.version),
            snapshot.signed.version,
            snapshot,
        )?,
    };
    validate_common(&metadata, TUF_TIMESTAMP_V1)?;
    let issued = parse_utc(&metadata.issued_at, "TUF timestamp issuance")?;
    validate_timestamp_freshness(&metadata, issued)?;
    Ok(metadata)
}

/// Validates a production-strength unsigned root policy before signing.
///
/// # Errors
///
/// Returns an error for malformed metadata, collapsed authorities, missing
/// roles, weak thresholds, invalid keys, or malformed/non-UTC expiry.
pub fn validate_root_metadata(root: &RootMetadataV1) -> Result<()> {
    validate_root(root)?;
    require_valid_expiry(&root.expires)
}

/// Computes the role-domain digest an external signer must authorize.
///
/// # Errors
///
/// Returns an error when `metadata` cannot be represented as canonical JSON.
pub fn metadata_signing_digest(role: TufRole, metadata: &impl Serialize) -> Result<Sha256Digest> {
    Sha256Digest::of_canonical(&format!("aos.release.tuf-{}/v1", role.as_str()), metadata)
}

/// Describes the exact canonical bytes of one signed metadata envelope.
///
/// # Errors
///
/// Returns an error for canonical encoding or length conversion failure.
pub fn metadata_description<T: Serialize>(
    path: String,
    version: u64,
    envelope: &TufEnvelopeV1<T>,
) -> Result<TufMetadataDescriptionV1> {
    let bytes = canonical::to_vec(envelope)?;
    Ok(TufMetadataDescriptionV1 {
        path,
        version,
        length: u64::try_from(bytes.len())?,
        sha256: Sha256Digest::of_bytes(bytes),
    })
}

/// One Ed25519 public key authorized by root metadata.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TufKeyV1 {
    /// Stable key id used by role policies.
    pub key_id: String,
    /// Exact raw 32-byte Ed25519 key in standard base64.
    pub public_key_base64: String,
    /// Independently auditable provider, device, or certificate identity.
    pub verification_identity: String,
}

/// Threshold policy for one independent TUF role.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TufRolePolicyV1 {
    /// Closed role governed by the policy.
    pub role: TufRole,
    /// Sorted unique eligible key ids.
    pub key_ids: Vec<String>,
    /// Required number of distinct valid signatures.
    pub threshold: u16,
}

/// Root metadata signed by both sides of every root rotation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RootMetadataV1 {
    /// Exact AOS schema.
    pub schema_version: String,
    /// TUF specification profile.
    pub spec_version: String,
    /// Canonical registry identity.
    pub registry: String,
    /// Strictly increasing root version.
    pub version: u64,
    /// RFC 3339 UTC expiry.
    pub expires: String,
    /// Whether version-prefixed immutable metadata is required.
    pub consistent_snapshot: bool,
    /// Sorted unique public keys.
    pub keys: Vec<TufKeyV1>,
    /// Exactly one independent policy for every role.
    pub roles: Vec<TufRolePolicyV1>,
}

/// One terminating release-class delegation from top-level targets.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TufDelegationV1 {
    /// Delegated release role.
    pub role: TufRole,
    /// Exact path prefix controlled by this delegation.
    pub path_prefix: String,
    /// Whether lookup stops after matching this delegation.
    pub terminating: bool,
}

/// Top-level targets metadata containing only delegation structure.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TargetsMetadataV1 {
    /// Exact AOS schema.
    pub schema_version: String,
    /// TUF specification profile.
    pub spec_version: String,
    /// Canonical registry identity.
    pub registry: String,
    /// Strictly increasing metadata version.
    pub version: u64,
    /// RFC 3339 UTC expiry.
    pub expires: String,
    /// Disjoint stable, candidate, and edge delegations.
    pub delegations: Vec<TufDelegationV1>,
}

/// One immutable release manifest authorized by a delegated role.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TufReleaseTargetV1 {
    /// Delegated path under `releases/<class>/`.
    pub path: String,
    /// Immutable release id.
    pub release_id: String,
    /// Release class constrained by the delegated role.
    pub release_class: ReleaseClass,
    /// Exact signed manifest-envelope digest; that manifest closes payloads.
    pub manifest_digest: Sha256Digest,
    /// Exact manifest-envelope byte length.
    pub length: u64,
    /// The public release record served beside the manifest, when published.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<TufTargetFileV1>,
}

/// One additional exact file authorized beside a release manifest.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TufTargetFileV1 {
    /// Delegated path under `releases/<class>/`.
    pub path: String,
    /// Exact file digest.
    pub digest: Sha256Digest,
    /// Exact file byte length.
    pub length: u64,
}

/// Release-class delegated targets metadata.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DelegatedTargetsMetadataV1 {
    /// Exact AOS schema.
    pub schema_version: String,
    /// TUF specification profile.
    pub spec_version: String,
    /// Canonical registry identity.
    pub registry: String,
    /// Stable, candidate, or edge delegated role.
    pub role: TufRole,
    /// Strictly increasing metadata version.
    pub version: u64,
    /// RFC 3339 UTC expiry.
    pub expires: String,
    /// Sorted unique release targets.
    pub targets: Vec<TufReleaseTargetV1>,
}

/// Hash, length, and version of one exact metadata envelope.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TufMetadataDescriptionV1 {
    /// Canonical version-prefixed metadata filename.
    pub path: String,
    /// Exact metadata version.
    pub version: u64,
    /// Exact envelope byte length.
    pub length: u64,
    /// SHA-256 of exact canonical envelope bytes.
    pub sha256: Sha256Digest,
}

/// Immutable snapshot over already authorized metadata.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotMetadataV1 {
    /// Exact AOS schema.
    pub schema_version: String,
    /// TUF specification profile.
    pub spec_version: String,
    /// Canonical registry identity.
    pub registry: String,
    /// Strictly increasing snapshot version.
    pub version: u64,
    /// RFC 3339 UTC expiry.
    pub expires: String,
    /// Sorted exact root, targets, and delegated-role envelopes.
    pub metadata: Vec<TufMetadataDescriptionV1>,
}

/// Independently renewable freshness pointer to one authorized snapshot.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TimestampMetadataV1 {
    /// Exact AOS schema.
    pub schema_version: String,
    /// TUF specification profile.
    pub spec_version: String,
    /// Canonical registry identity.
    pub registry: String,
    /// Strictly increasing timestamp version.
    pub version: u64,
    /// RFC 3339 UTC issuance time used to enforce the freshness window.
    pub issued_at: String,
    /// RFC 3339 UTC expiry no more than 48 hours after issuance policy permits.
    pub expires: String,
    /// Exact already-authorized snapshot envelope.
    pub snapshot: TufMetadataDescriptionV1,
}

/// One role-bound release signature embedded in TUF metadata.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TufSignatureV1 {
    /// Complete external-signer request.
    pub request: SigningRequest,
    /// Public external-signer response.
    pub response: SignatureResponse,
}

/// Signed TUF envelope with a canonical payload.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TufEnvelopeV1<T> {
    /// Role-specific signed metadata.
    pub signed: T,
    /// Threshold signature requests and responses.
    pub signatures: Vec<TufSignatureV1>,
}

/// Complete immutable metadata set stored in a release bundle.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ImmutableTufSetV1 {
    /// Root metadata.
    pub root: TufEnvelopeV1<RootMetadataV1>,
    /// Top-level targets and delegations.
    pub targets: TufEnvelopeV1<TargetsMetadataV1>,
    /// Release-class authorization.
    pub delegated: TufEnvelopeV1<DelegatedTargetsMetadataV1>,
    /// Snapshot binding the preceding envelopes.
    pub snapshot: TufEnvelopeV1<SnapshotMetadataV1>,
}

/// Trusted bootstrap policy supplied independently of root metadata.
pub struct TufRootTrust<'a> {
    /// Independently authenticated root public keys.
    pub keys: &'a [TrustedEd25519Key],
    /// Required distinct bootstrap signatures.
    pub threshold: u16,
}

/// Exact release identity that delegated targets must authorize.
pub struct TufReleaseExpectation<'a> {
    /// Registry trust domain authenticated by the release plan.
    pub registry: &'a str,
    /// Immutable release id.
    pub release_id: &'a str,
    /// Release class selecting the delegated role.
    pub release_class: ReleaseClass,
    /// Final signed manifest-envelope digest; that manifest closes payloads.
    pub manifest_digest: Sha256Digest,
}

