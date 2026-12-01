//! Asynchronous multi-party threshold signing requests and signature shares.
//!
//! Distributed threshold signers on independent machines or HSMs cannot all be
//! invoked synchronously from one coordinator process. This module defines the
//! canonical request and signature-share envelopes exchanged across machines:
//!
//! - [`SigningRequestV1`] (`aos.release.threshold-signing-request/v1`) binds
//!   the exact canonical payload bytes, domain-separated signing digest, role,
//!   threshold policy, release/plan/registry identity, and optional destination
//!   metadata. It is distinct from the per-key [`SigningRequest`]
//!   (`aos.release.signing-request/v1`) sent to a single external signer.
//! - [`SignatureShareV1`] (`aos.release.signature-share/v1`) binds one
//!   co-signer's verified per-key [`SigningRequest`] and [`SignatureResponse`]
//!   to the exact SHA-256 digest of the canonical [`SigningRequestV1`].
//!
//! # On-disk canonical JSON format
//!
//! ```text
//! {
//!   "approval_policy_digest": "sha256:...",
//!   "artifact_kind": "release-manifest",
//!   "canonical_payload_base64": "...",
//!   "canonical_payload_sha256": "sha256:...",
//!   "context": {"artifact_kind": "release-manifest", "kind": "payload"},
//!   "eligible_key_ids": ["release-1", "release-2", "release-3"],
//!   "manifest_digest": "sha256:...",
//!   "payload_digest": "sha256:...",
//!   "plan_digest": "sha256:...",
//!   "provider_revision": "provider-v1",
//!   "registry": "andyl/main",
//!   "release_id": "release-2026.9.0",
//!   "role": "release-evidence",
//!   "schema_version": "aos.release.threshold-signing-request/v1",
//!   "threshold": 2
//! }
//! ```
//!
//! Every verification helper fails closed on schema drift, non-canonical JSON,
//! request-digest mismatch, tampered payloads, unauthorized or duplicate keys,
//! mismatched verification identities, or insufficient share counts.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result, bail};
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::artifact::require_identifier;
use crate::canonical;
use crate::digest::Sha256Digest;
use crate::manifest::{MANIFEST_DOMAIN, ManifestSignature};
use crate::plan::{ReleasePlan, SurfaceRole};
use crate::registry::registry_policy;
use crate::signing::{
    SIGNING_REQUEST_DOMAIN, SignatureAlgorithm, SignatureResponse, SignerRequirement, SignerRole,
    SigningContext, SigningOperation, SigningRequest, TrustedEd25519Key,
    validate_trusted_ed25519_keys, verify_ed25519_response,
};
use crate::tuf::{TufRole, TufSignatureV1};

/// Schema identifier for a canonical multi-party threshold signing request.
pub const THRESHOLD_SIGNING_REQUEST_V1: &str = "aos.release.threshold-signing-request/v1";

/// Schema identifier for one co-signer's threshold signature share.
pub const SIGNATURE_SHARE_V1: &str = "aos.release.signature-share/v1";

/// Closed artifact classes supported by multi-party threshold signing.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ThresholdArtifactKind {
    /// Finalized closed release manifest payload (`aos.release.manifest/v1`).
    ReleaseManifest,
    /// Top-level TUF targets metadata (`aos.release.tuf-targets/v1`).
    TufTargets,
    /// Release-class delegated TUF targets metadata (`aos.release.tuf-<class>/v1`).
    TufDelegated,
    /// Immutable TUF snapshot metadata (`aos.release.tuf-snapshot/v1`).
    TufSnapshot,
    /// Short-lived TUF timestamp metadata (`aos.release.tuf-timestamp/v1`).
    TufTimestamp,
}

impl ThresholdArtifactKind {
    /// Returns the canonical kebab-case name of this artifact class.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReleaseManifest => "release-manifest",
            Self::TufTargets => "tuf-targets",
            Self::TufDelegated => "tuf-delegated",
            Self::TufSnapshot => "tuf-snapshot",
            Self::TufTimestamp => "tuf-timestamp",
        }
    }

    /// Returns the conventional request filename used inside a signing directory.
    #[must_use]
    pub const fn request_filename(self) -> &'static str {
        match self {
            Self::ReleaseManifest => "signing-request.json",
            Self::TufTargets => "targets-signing-request.json",
            Self::TufDelegated => "delegated-signing-request.json",
            Self::TufSnapshot => "snapshot-signing-request.json",
            Self::TufTimestamp => "timestamp-signing-request.json",
        }
    }

    /// Returns the conventional installed share filename for `key_id`.
    #[must_use]
    pub fn share_filename(self, key_id: &str) -> String {
        match self {
            Self::ReleaseManifest => format!("share-{key_id}.json"),
            Self::TufTargets => format!("targets-share-{key_id}.json"),
            Self::TufDelegated => format!("delegated-share-{key_id}.json"),
            Self::TufSnapshot => format!("snapshot-share-{key_id}.json"),
            Self::TufTimestamp => format!("timestamp-share-{key_id}.json"),
        }
    }

    /// Returns the filename prefix used to discover installed shares for this kind.
    #[must_use]
    pub const fn share_prefix(self) -> &'static str {
        match self {
            Self::ReleaseManifest => "share-",
            Self::TufTargets => "targets-share-",
            Self::TufDelegated => "delegated-share-",
            Self::TufSnapshot => "snapshot-share-",
            Self::TufTimestamp => "timestamp-share-",
        }
    }
}

impl std::fmt::Display for ThresholdArtifactKind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Deterministic canonical multi-party threshold signing request.
///
/// The request carries no wall-clock field so re-deriving it from the same
/// frozen plan, canonical payload, role policy, and destination yields the
/// exact same canonical bytes and [`Self::digest`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SigningRequestV1 {
    /// Exact schema identifier ([`THRESHOLD_SIGNING_REQUEST_V1`]).
    pub schema_version: String,
    /// Canonical registry trust domain.
    pub registry: String,
    /// Immutable release identity.
    pub release_id: String,
    /// Digest of the frozen canonical release plan.
    pub plan_digest: Sha256Digest,
    /// Domain-separated manifest payload digest when bound by the role.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_digest: Option<Sha256Digest>,
    /// Restricted operator policy digest frozen in the plan.
    pub approval_policy_digest: Sha256Digest,
    /// Closed artifact class being threshold-signed.
    pub artifact_kind: ThresholdArtifactKind,
    /// Independent signer role required by policy.
    pub role: SignerRole,
    /// Exact provider policy revision frozen in the plan.
    pub provider_revision: String,
    /// Operation-specific signing context bound into each per-key request.
    pub context: SigningContext,
    /// Domain-separated signing digest of the canonical payload.
    pub payload_digest: Sha256Digest,
    /// Exact SHA-256 of the raw canonical payload bytes.
    pub canonical_payload_sha256: Sha256Digest,
    /// Standard base64 encoding of the exact canonical JSON payload bytes.
    pub canonical_payload_base64: String,
    /// Minimum distinct eligible signatures required.
    pub threshold: u16,
    /// Sorted, unique eligible key ids authorized for this role.
    pub eligible_key_ids: Vec<String>,
    /// Planned destination name for destination-scoped metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    /// Planned surface role for destination-scoped metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surface: Option<SurfaceRole>,
}

impl SigningRequestV1 {
    /// Builds and validates a threshold signing request for release-manifest finalization.
    ///
    /// # Errors
    ///
    /// Returns an error when the payload is non-canonical, the signer policy
    /// is not a valid `ReleaseEvidence` policy, or any bound field fails
    /// validation.
    pub fn for_manifest(
        plan: &ReleasePlan,
        plan_digest: Sha256Digest,
        manifest_payload_bytes: &[u8],
        requirement: &SignerRequirement,
    ) -> Result<Self> {
        if requirement.role != SignerRole::ReleaseEvidence {
            bail!("manifest signing request requires the release-evidence role");
        }
        canonical::require_canonical(manifest_payload_bytes, "manifest payload")?;
        let payload_digest = Sha256Digest::separated(MANIFEST_DOMAIN, manifest_payload_bytes);
        let canonical_payload_sha256 = Sha256Digest::of_bytes(manifest_payload_bytes);
        let mut eligible_key_ids = requirement.key_ids.clone();
        eligible_key_ids.sort();

        let request = Self {
            schema_version: THRESHOLD_SIGNING_REQUEST_V1.to_owned(),
            registry: plan.registry.clone(),
            release_id: plan.release_id.clone(),
            plan_digest,
            manifest_digest: Some(payload_digest),
            approval_policy_digest: plan.restricted_operator_policy_digest,
            artifact_kind: ThresholdArtifactKind::ReleaseManifest,
            role: SignerRole::ReleaseEvidence,
            provider_revision: requirement.provider_revision.clone(),
            context: SigningContext::Payload {
                artifact_kind: "release-manifest".to_owned(),
            },
            payload_digest,
            canonical_payload_sha256,
            canonical_payload_base64: base64::engine::general_purpose::STANDARD
                .encode(manifest_payload_bytes),
            threshold: requirement.threshold,
            eligible_key_ids,
            destination: None,
            surface: None,
        };
        request.validate()?;
        Ok(request)
    }

    /// Builds and validates a threshold signing request for one TUF metadata role.
    ///
    /// # Errors
    ///
    /// Returns an error for an unsupported TUF role (such as `root`),
    /// non-canonical metadata bytes, a policy mismatch, or invalid fields.
    #[allow(clippy::too_many_arguments)]
    pub fn for_tuf(
        plan: &ReleasePlan,
        plan_digest: Sha256Digest,
        manifest_digest: Option<Sha256Digest>,
        role: TufRole,
        metadata_version: u64,
        metadata_payload_bytes: &[u8],
        requirement: &SignerRequirement,
        destination: Option<(String, SurfaceRole)>,
    ) -> Result<Self> {
        let artifact_kind = match role {
            TufRole::Targets => ThresholdArtifactKind::TufTargets,
            TufRole::Stable | TufRole::Candidate | TufRole::Edge => {
                ThresholdArtifactKind::TufDelegated
            }
            TufRole::Snapshot => ThresholdArtifactKind::TufSnapshot,
            TufRole::Timestamp => ThresholdArtifactKind::TufTimestamp,
            TufRole::Root => bail!("TUF root metadata is managed through offline root ceremonies"),
        };
        if requirement.role != role.signer_role() {
            bail!(
                "signer requirement role does not match TUF {} role",
                role.as_str()
            );
        }
        canonical::require_canonical(metadata_payload_bytes, "TUF metadata payload")?;
        let payload_digest = Sha256Digest::separated(
            &format!("aos.release.tuf-{}/v1", role.as_str()),
            metadata_payload_bytes,
        );
        let canonical_payload_sha256 = Sha256Digest::of_bytes(metadata_payload_bytes);
        let mut eligible_key_ids = requirement.key_ids.clone();
        eligible_key_ids.sort();
        let (destination, surface) = match destination {
            Some((destination, surface)) => (Some(destination), Some(surface)),
            None => (None, None),
        };

        let request = Self {
            schema_version: THRESHOLD_SIGNING_REQUEST_V1.to_owned(),
            registry: plan.registry.clone(),
            release_id: plan.release_id.clone(),
            plan_digest,
            manifest_digest,
            approval_policy_digest: plan.restricted_operator_policy_digest,
            artifact_kind,
            role: role.signer_role(),
            provider_revision: requirement.provider_revision.clone(),
            context: SigningContext::Tuf {
                metadata_role: role.as_str().to_owned(),
                metadata_version,
            },
            payload_digest,
            canonical_payload_sha256,
            canonical_payload_base64: base64::engine::general_purpose::STANDARD
                .encode(metadata_payload_bytes),
            threshold: requirement.threshold,
            eligible_key_ids,
            destination,
            surface,
        };
        request.validate()?;
        Ok(request)
    }

    /// Validates all structural, policy, and payload-digest invariants.
    ///
    /// # Errors
    ///
    /// Returns an error for an unsupported schema, invalid identifiers or
    /// registry, unattainable threshold, unsorted or duplicate eligible keys,
    /// role/context mismatch, or a payload that fails canonical or digest checks.
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != THRESHOLD_SIGNING_REQUEST_V1 {
            bail!(
                "unsupported threshold signing request schema: {}",
                self.schema_version
            );
        }
        registry_policy(&self.registry)?;
        require_identifier(&self.release_id, "release id")?;
        require_identifier(&self.provider_revision, "provider revision")?;

        if self.eligible_key_ids.is_empty()
            || self.threshold == 0
            || usize::from(self.threshold) > self.eligible_key_ids.len()
        {
            bail!("threshold signing request threshold must be nonzero and attainable");
        }
        for key_id in &self.eligible_key_ids {
            require_identifier(key_id, "eligible signer key id")?;
        }
        if self
            .eligible_key_ids
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        {
            bail!("eligible signer key ids must be sorted and unique");
        }

        if self.destination.is_some() != self.surface.is_some() {
            bail!("threshold signing request destination and surface must appear together");
        }
        if let Some(destination) = &self.destination
            && destination.trim().is_empty()
        {
            bail!("threshold signing request destination cannot be empty");
        }

        self.validate_role_and_context()?;
        let payload = self.decode_payload_unchecked()?;
        canonical::require_canonical(&payload, "threshold signing payload")?;
        if Sha256Digest::of_bytes(&payload) != self.canonical_payload_sha256 {
            bail!("threshold signing request payload bytes do not match canonical_payload_sha256");
        }
        let expected_digest = match &self.context {
            SigningContext::Payload { artifact_kind } if artifact_kind == "release-manifest" => {
                Sha256Digest::separated(MANIFEST_DOMAIN, &payload)
            }
            SigningContext::Tuf { metadata_role, .. } => {
                Sha256Digest::separated(&format!("aos.release.tuf-{metadata_role}/v1"), &payload)
            }
            _ => bail!("unsupported threshold signing context"),
        };
        if expected_digest != self.payload_digest {
            bail!("threshold signing request payload does not match payload_digest");
        }
        Ok(())
    }

    /// Validates and decodes the exact canonical payload bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if validation or base64 decoding fails.
    pub fn decode_payload(&self) -> Result<Vec<u8>> {
        self.validate()?;
        self.decode_payload_unchecked()
    }

    /// Computes the exact SHA-256 of the canonical JSON encoding of this request.
    ///
    /// # Errors
    ///
    /// Returns an error if validation or canonical encoding fails.
    pub fn digest(&self) -> Result<Sha256Digest> {
        self.validate()?;
        let bytes = canonical::to_vec(self)?;
        Ok(Sha256Digest::of_bytes(bytes))
    }

    /// Constructs the per-key external-signer [`SigningRequest`] for one eligible key.
    ///
    /// # Errors
    ///
    /// Returns an error when this request is invalid, `key_id` is not listed in
    /// `eligible_key_ids`, or the resulting per-key request fails validation.
    pub fn build_signer_request(
        &self,
        key_id: &str,
        request_id: String,
        nonce: String,
    ) -> Result<SigningRequest> {
        self.validate()?;
        if !self.eligible_key_ids.iter().any(|id| id == key_id) {
            bail!(
                "key {key_id} is not eligible for {} ({:?})",
                self.artifact_kind,
                self.role
            );
        }
        let signer_request = SigningRequest {
            schema_version: SIGNING_REQUEST_DOMAIN.to_owned(),
            request_id,
            nonce,
            registry: self.registry.clone(),
            release_id: self.release_id.clone(),
            plan_digest: self.plan_digest,
            manifest_digest: self.manifest_digest,
            role: self.role,
            key_id: key_id.to_owned(),
            provider_revision: self.provider_revision.clone(),
            algorithm: SignatureAlgorithm::Ed25519,
            operation: SigningOperation::SignPayload,
            context: self.context.clone(),
            payload_digest: self.payload_digest,
            approval_policy_digest: self.approval_policy_digest,
        };
        signer_request.validate()?;
        Ok(signer_request)
    }

    fn decode_payload_unchecked(&self) -> Result<Vec<u8>> {
        base64::engine::general_purpose::STANDARD
            .decode(&self.canonical_payload_base64)
            .context("decoding canonical_payload_base64")
    }

    fn validate_role_and_context(&self) -> Result<()> {
        match (self.artifact_kind, self.role, &self.context) {
            (
                ThresholdArtifactKind::ReleaseManifest,
                SignerRole::ReleaseEvidence,
                SigningContext::Payload { artifact_kind },
            ) if artifact_kind == "release-manifest" => {
                if self.manifest_digest != Some(self.payload_digest) {
                    bail!("manifest signing request must bind manifest_digest to payload_digest");
                }
                if self.destination.is_some() {
                    bail!("manifest signing request must not bind a single destination");
                }
            }
            (
                ThresholdArtifactKind::TufTargets,
                SignerRole::TufTargets,
                SigningContext::Tuf {
                    metadata_role,
                    metadata_version,
                },
            ) if metadata_role == "targets" && *metadata_version > 0 => {
                if self.manifest_digest.is_none() {
                    bail!("TUF targets signing request must bind manifest_digest");
                }
            }
            (
                ThresholdArtifactKind::TufDelegated,
                role @ (SignerRole::TufStable | SignerRole::TufCandidate | SignerRole::TufEdge),
                SigningContext::Tuf {
                    metadata_role,
                    metadata_version,
                },
            ) if *metadata_version > 0 && delegated_role_matches(role, metadata_role) => {
                if self.manifest_digest.is_none() {
                    bail!("TUF delegated signing request must bind manifest_digest");
                }
            }
            (
                ThresholdArtifactKind::TufSnapshot,
                SignerRole::TufSnapshot,
                SigningContext::Tuf {
                    metadata_role,
                    metadata_version,
                },
            ) if metadata_role == "snapshot" && *metadata_version > 0 => {
                if self.manifest_digest.is_none() {
                    bail!("TUF snapshot signing request must bind manifest_digest");
                }
            }
            (
                ThresholdArtifactKind::TufTimestamp,
                SignerRole::TufTimestamp,
                SigningContext::Tuf {
                    metadata_role,
                    metadata_version,
                },
            ) if metadata_role == "timestamp" && *metadata_version > 0 => {
                if self.manifest_digest.is_some() {
                    bail!("TUF timestamp signing request must not carry manifest_digest");
                }
            }
            _ => bail!(
                "threshold signing request role {:?} and context do not match artifact kind {}",
                self.role,
                self.artifact_kind
            ),
        }
        Ok(())
    }
}

/// One co-signer's verified threshold signature share bound to a [`SigningRequestV1`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureShareV1 {
    /// Exact schema identifier ([`SIGNATURE_SHARE_V1`]).
    pub schema_version: String,
    /// Exact SHA-256 of the canonical [`SigningRequestV1`] bytes.
    pub request_digest: Sha256Digest,
    /// Artifact class this share signs.
    pub artifact_kind: ThresholdArtifactKind,
    /// Independent signer role applied.
    pub role: SignerRole,
    /// Eligible key id of the co-signer that produced this share.
    pub key_id: String,
    /// Independently pinned provider, device, or certificate identity.
    pub verification_identity: String,
    /// Exact provider policy revision applied.
    pub provider_revision: String,
    /// Standard base64 Ed25519 signature over the per-key signer request digest.
    pub signature_base64: String,
    /// Exact per-key signer request authorized by the co-signer's provider.
    pub signer_request: SigningRequest,
    /// Exact public signer response returned by the co-signer's provider.
    pub signer_response: SignatureResponse,
    /// RFC 3339 UTC timestamp recorded when this share was created.
    pub signed_at: String,
}

impl SignatureShareV1 {
    /// Validates the share's own schema, timestamp, and internal field consistency.
    ///
    /// This does not verify cryptographic authenticity or binding to a specific
    /// [`SigningRequestV1`]; call [`verify_share`] for full verification.
    ///
    /// # Errors
    ///
    /// Returns an error for an unsupported schema, malformed RFC 3339 UTC
    /// timestamp, or disagreement between top-level summary fields and the
    /// embedded `signer_request` / `signer_response`.
    pub fn validate_structure(&self) -> Result<()> {
        if self.schema_version != SIGNATURE_SHARE_V1 {
            bail!(
                "unsupported signature share schema: {}",
                self.schema_version
            );
        }
        require_utc(&self.signed_at, "signature share signed_at")?;
        require_identifier(&self.key_id, "signature share key id")?;
        require_identifier(
            &self.verification_identity,
            "signature share verification identity",
        )?;
        require_identifier(&self.provider_revision, "signature share provider revision")?;
        self.signer_request.validate()?;

        if self.signer_request.role != self.role
            || self.signer_request.key_id != self.key_id
            || self.signer_request.provider_revision != self.provider_revision
            || self.signer_request.algorithm != SignatureAlgorithm::Ed25519
            || self.signer_request.operation != SigningOperation::SignPayload
        {
            bail!("signature share metadata disagrees with its embedded signer request");
        }
        if self.signer_response.role != self.role
            || self.signer_response.key_id != self.key_id
            || self.signer_response.provider_revision != self.provider_revision
            || self.signer_response.verification_identity != self.verification_identity
            || self.signer_response.signature_base64 != self.signature_base64
        {
            bail!("signature share metadata disagrees with its embedded signer response");
        }
        Ok(())
    }
}

/// Verifies one [`SignatureShareV1`] against its [`SigningRequestV1`] and pinned key.
///
/// # Errors
///
/// Returns an error if the request or share is malformed, `request_digest`
/// differs, `key_id` is ineligible or differs from `trusted_key`, any bound
/// release/plan/registry/payload/context field differs, `verification_identity`
/// or `verification_material_digest` does not match the pinned key, or the
/// Ed25519 signature fails verification.
pub fn verify_share(
    request: &SigningRequestV1,
    share: &SignatureShareV1,
    trusted_key: &TrustedEd25519Key,
    expected_verification_identity: &str,
) -> Result<()> {
    request.validate()?;
    share.validate_structure()?;

    let expected_request_digest = request.digest()?;
    if share.request_digest != expected_request_digest {
        bail!(
            "signature share from {} binds request digest {}, expected {}",
            share.key_id,
            share.request_digest,
            expected_request_digest
        );
    }
    if share.artifact_kind != request.artifact_kind
        || share.role != request.role
        || share.provider_revision != request.provider_revision
    {
        bail!(
            "signature share from {} does not match the request artifact kind, role, or provider revision",
            share.key_id
        );
    }
    if !request
        .eligible_key_ids
        .iter()
        .any(|id| id == &share.key_id)
    {
        bail!(
            "signature share key {} is not authorized for {}",
            share.key_id,
            request.artifact_kind
        );
    }
    if share.key_id != trusted_key.key_id {
        bail!("signature share key id differs from its trusted key");
    }

    let inner = &share.signer_request;
    if inner.registry != request.registry
        || inner.release_id != request.release_id
        || inner.plan_digest != request.plan_digest
        || inner.manifest_digest != request.manifest_digest
        || inner.context != request.context
        || inner.payload_digest != request.payload_digest
        || inner.approval_policy_digest != request.approval_policy_digest
    {
        bail!(
            "signature share from {} carries a foreign signer request binding",
            share.key_id
        );
    }

    if share.signer_response.verification_identity != expected_verification_identity {
        bail!(
            "signature share from {} returned verification identity {:?}, expected {:?}",
            share.key_id,
            share.signer_response.verification_identity,
            expected_verification_identity
        );
    }
    if share.signer_response.verification_material_digest
        != Sha256Digest::of_bytes(trusted_key.public_key)
    {
        bail!(
            "signature share from {} returned the wrong public verification material digest",
            share.key_id
        );
    }

    verify_ed25519_response(&share.signer_request, &share.signer_response, trusted_key)
        .with_context(|| format!("verifying signature share from {}", share.key_id))
}

/// Verifies and aggregates threshold shares into deterministic [`ManifestSignature`]s.
///
/// Signatures are sorted ascending by `key_id` so the resulting canonical
/// manifest envelope is independent of share collection order.
///
/// # Errors
///
/// Returns an error when `request` is not a release-manifest request, any key
/// input is invalid, any share fails verification or names an unknown or
/// duplicate `key_id`, or fewer than `request.threshold` valid shares are
/// provided.
pub fn aggregate_manifest_signatures(
    request: &SigningRequestV1,
    shares: &[SignatureShareV1],
    trusted_keys: &[TrustedEd25519Key],
    identities: &BTreeMap<String, String>,
) -> Result<Vec<ManifestSignature>> {
    if request.artifact_kind != ThresholdArtifactKind::ReleaseManifest {
        bail!("expected a release-manifest signing request for manifest aggregation");
    }
    let verified = aggregate_verified_shares(request, shares, trusted_keys, identities)?;
    Ok(verified
        .into_iter()
        .map(|share| ManifestSignature {
            request: share.signer_request,
            response: share.signer_response,
        })
        .collect())
}

/// Verifies and aggregates threshold shares into deterministic [`TufSignatureV1`]s.
///
/// Signatures are sorted ascending by `key_id` so the resulting canonical TUF
/// envelope bytes (and therefore any downstream snapshot digest) are completely
/// independent of the order in which co-signer shares were collected.
///
/// # Errors
///
/// Returns an error when `request` is not a TUF signing request, any key input
/// is invalid, any share fails verification or names an unknown or duplicate
/// `key_id`, or fewer than `request.threshold` valid shares are provided.
pub fn aggregate_tuf_signatures(
    request: &SigningRequestV1,
    shares: &[SignatureShareV1],
    trusted_keys: &[TrustedEd25519Key],
    identities: &BTreeMap<String, String>,
) -> Result<Vec<TufSignatureV1>> {
    if request.artifact_kind == ThresholdArtifactKind::ReleaseManifest {
        bail!("expected a TUF signing request for TUF signature aggregation");
    }
    let verified = aggregate_verified_shares(request, shares, trusted_keys, identities)?;
    Ok(verified
        .into_iter()
        .map(|share| TufSignatureV1 {
            request: share.signer_request,
            response: share.signer_response,
        })
        .collect())
}

fn aggregate_verified_shares(
    request: &SigningRequestV1,
    shares: &[SignatureShareV1],
    trusted_keys: &[TrustedEd25519Key],
    identities: &BTreeMap<String, String>,
) -> Result<Vec<SignatureShareV1>> {
    request.validate()?;
    validate_trusted_ed25519_keys(trusted_keys)?;

    let key_map: BTreeMap<&str, &TrustedEd25519Key> = trusted_keys
        .iter()
        .map(|key| (key.key_id.as_str(), key))
        .collect();

    let mut seen = BTreeSet::new();
    let mut verified = Vec::with_capacity(shares.len());
    for share in shares {
        if !seen.insert(share.key_id.as_str()) {
            bail!(
                "duplicate signature share for key {} on {}",
                share.key_id,
                request.artifact_kind
            );
        }
        let trusted_key = key_map.get(share.key_id.as_str()).ok_or_else(|| {
            anyhow::anyhow!(
                "signature share key {} is absent from trusted keys for {}",
                share.key_id,
                request.artifact_kind
            )
        })?;
        let identity = identities.get(&share.key_id).ok_or_else(|| {
            anyhow::anyhow!(
                "signature share key {} lacks a pinned verification identity",
                share.key_id
            )
        })?;
        verify_share(request, share, trusted_key, identity)?;
        verified.push(share.clone());
    }

    if verified.len() < usize::from(request.threshold) {
        bail!(
            "{} requires at least {} verified signature share(s), found {}",
            request.artifact_kind,
            request.threshold,
            verified.len()
        );
    }

    verified.sort_by(|left, right| left.key_id.cmp(&right.key_id));
    Ok(verified)
}

fn delegated_role_matches(role: SignerRole, metadata_role: &str) -> bool {
    matches!(
        (role, metadata_role),
        (SignerRole::TufStable, "stable")
            | (SignerRole::TufCandidate, "candidate")
            | (SignerRole::TufEdge, "edge")
    )
}

fn require_utc(value: &str, label: &str) -> Result<()> {
    if !value.ends_with('Z') {
        bail!("{label} must be RFC 3339 UTC");
    }
    humantime::parse_rfc3339(value).with_context(|| format!("parsing {label}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer as _, SigningKey};

    use super::*;
    use crate::tuf::canonical_targets_metadata;

    fn keypair(key_id: &str, seed: u8) -> (SigningKey, TrustedEd25519Key, String) {
        let signing = SigningKey::from_bytes(&[seed; 32]);
        let trusted = TrustedEd25519Key {
            key_id: key_id.to_owned(),
            public_key: signing.verifying_key().to_bytes(),
        };
        (signing, trusted, format!("slot-{key_id}"))
    }

    fn sample_manifest_request() -> SigningRequestV1 {
        let payload = br#"{"example":"manifest"}"#;
        let payload_digest = Sha256Digest::separated(MANIFEST_DOMAIN, payload);
        SigningRequestV1 {
            schema_version: THRESHOLD_SIGNING_REQUEST_V1.to_owned(),
            registry: crate::registry::MAIN_REGISTRY.to_owned(),
            release_id: "release-2026.09.03".to_owned(),
            plan_digest: Sha256Digest::of_bytes("plan"),
            manifest_digest: Some(payload_digest),
            approval_policy_digest: Sha256Digest::of_bytes("approval"),
            artifact_kind: ThresholdArtifactKind::ReleaseManifest,
            role: SignerRole::ReleaseEvidence,
            provider_revision: "provider-v1".to_owned(),
            context: SigningContext::Payload {
                artifact_kind: "release-manifest".to_owned(),
            },
            payload_digest,
            canonical_payload_sha256: Sha256Digest::of_bytes(payload),
            canonical_payload_base64: base64::engine::general_purpose::STANDARD.encode(payload),
            threshold: 2,
            eligible_key_ids: vec![
                "release-1".to_owned(),
                "release-2".to_owned(),
                "release-3".to_owned(),
            ],
            destination: None,
            surface: None,
        }
    }

    fn sign_share_with_key(
        request: &SigningRequestV1,
        signing: &SigningKey,
        key_id: &str,
        identity: &str,
        nonce_byte: u8,
    ) -> SignatureShareV1 {
        let nonce = format!("{nonce_byte:02x}").repeat(32);
        let signer_request = request
            .build_signer_request(key_id, format!("req-{key_id}-{nonce_byte}"), nonce)
            .expect("build signer request");
        let req_digest = signer_request.digest().expect("request digest");
        let signature_base64 = base64::engine::general_purpose::STANDARD
            .encode(signing.sign(req_digest.as_bytes()).to_bytes());
        let signer_response = SignatureResponse {
            schema_version: "aos.release.signature-response/v1".to_owned(),
            request_digest: req_digest,
            role: signer_request.role,
            key_id: key_id.to_owned(),
            provider_revision: signer_request.provider_revision.clone(),
            algorithm: SignatureAlgorithm::Ed25519,
            provider_operation_id: format!("op-{key_id}-{nonce_byte}"),
            verification_identity: identity.to_owned(),
            verification_material_digest: Sha256Digest::of_bytes(
                signing.verifying_key().to_bytes(),
            ),
            output_digest: None,
            signature_base64: signature_base64.clone(),
        };
        SignatureShareV1 {
            schema_version: SIGNATURE_SHARE_V1.to_owned(),
            request_digest: request.digest().expect("threshold request digest"),
            artifact_kind: request.artifact_kind,
            role: request.role,
            key_id: key_id.to_owned(),
            verification_identity: identity.to_owned(),
            provider_revision: request.provider_revision.clone(),
            signature_base64,
            signer_request,
            signer_response,
            signed_at: "2026-09-03T14:00:00Z".to_owned(),
        }
    }

    #[test]
    fn two_of_three_manifest_shares_aggregate_deterministically() {
        let request = sample_manifest_request();
        request.validate().expect("valid request");
        let (sk1, tk1, id1) = keypair("release-1", 1);
        let (_, tk2, id2) = keypair("release-2", 2);
        let (sk3, tk3, id3) = keypair("release-3", 3);

        let share_3 = sign_share_with_key(&request, &sk3, "release-3", &id3, 0x33);
        let share_1 = sign_share_with_key(&request, &sk1, "release-1", &id1, 0x11);
        let trusted = vec![tk1, tk2, tk3];
        let identities = BTreeMap::from([
            ("release-1".to_owned(), id1),
            ("release-2".to_owned(), id2),
            ("release-3".to_owned(), id3),
        ]);

        // Regardless of input order, output is sorted by key_id.
        let forward = aggregate_manifest_signatures(
            &request,
            &[share_1.clone(), share_3.clone()],
            &trusted,
            &identities,
        )
        .expect("aggregate forward");
        let reverse =
            aggregate_manifest_signatures(&request, &[share_3, share_1], &trusted, &identities)
                .expect("aggregate reverse");
        assert_eq!(forward, reverse);
        assert_eq!(forward.len(), 2);
        assert_eq!(forward[0].request.key_id, "release-1");
        assert_eq!(forward[1].request.key_id, "release-3");
    }

    #[test]
    fn rejects_below_threshold_duplicate_foreign_and_tampered_shares() {
        let request = sample_manifest_request();
        let (sk1, tk1, id1) = keypair("release-1", 1);
        let (sk2, tk2, id2) = keypair("release-2", 2);
        let (sk_rogue, tk_rogue, id_rogue) = keypair("rogue-9", 9);

        let share_1 = sign_share_with_key(&request, &sk1, "release-1", &id1, 0x11);
        let share_2 = sign_share_with_key(&request, &sk2, "release-2", &id2, 0x22);
        let trusted = vec![tk1.clone(), tk2.clone()];
        let identities = BTreeMap::from([
            ("release-1".to_owned(), id1.clone()),
            ("release-2".to_owned(), id2.clone()),
        ]);

        // Below threshold (1 of 2) fails closed.
        assert!(
            aggregate_manifest_signatures(&request, &[share_1.clone()], &trusted, &identities)
                .is_err()
        );

        // Duplicate key_id fails closed even when count == threshold.
        let share_1_dup = sign_share_with_key(&request, &sk1, "release-1", &id1, 0x12);
        assert!(
            aggregate_manifest_signatures(
                &request,
                &[share_1.clone(), share_1_dup],
                &trusted,
                &identities
            )
            .is_err()
        );

        // Foreign request_digest fails closed.
        let mut foreign_request = request.clone();
        foreign_request.release_id = "release-2026.09.99".to_owned();
        let foreign_share = sign_share_with_key(&foreign_request, &sk2, "release-2", &id2, 0x23);
        assert!(
            aggregate_manifest_signatures(
                &request,
                &[share_1.clone(), foreign_share],
                &trusted,
                &identities
            )
            .is_err()
        );

        // Tampered verification identity fails closed.
        let wrong_id_share = sign_share_with_key(&request, &sk2, "release-2", "wrong-slot", 0x24);
        assert!(
            aggregate_manifest_signatures(
                &request,
                &[share_1.clone(), wrong_id_share],
                &trusted,
                &identities
            )
            .is_err()
        );

        // Unauthorized key fails closed even if placed into trusted_keys.
        let mut rogue_request = request.clone();
        rogue_request.eligible_key_ids.push("rogue-9".to_owned());
        rogue_request.eligible_key_ids.sort();
        let rogue_share =
            sign_share_with_key(&rogue_request, &sk_rogue, "rogue-9", &id_rogue, 0x99);
        let mut trusted_with_rogue = trusted.clone();
        trusted_with_rogue.push(tk_rogue);
        let mut identities_with_rogue = identities.clone();
        identities_with_rogue.insert("rogue-9".to_owned(), id_rogue);
        assert!(
            aggregate_manifest_signatures(
                &request,
                &[share_1.clone(), rogue_share],
                &trusted_with_rogue,
                &identities_with_rogue
            )
            .is_err()
        );

        // Tampered request payload fails validation.
        let mut tampered = request.clone();
        tampered.canonical_payload_base64 =
            base64::engine::general_purpose::STANDARD.encode(br#"{"example":"tampered"}"#);
        assert!(tampered.validate().is_err());

        // Sanity check: unmodified pair still succeeds.
        assert!(
            aggregate_manifest_signatures(&request, &[share_1, share_2], &trusted, &identities)
                .is_ok()
        );
    }

    #[test]
    fn tuf_targets_request_and_shares_verify_and_aggregate() {
        let metadata = canonical_targets_metadata(
            crate::registry::MAIN_REGISTRY,
            7,
            "2027-09-03T00:00:00Z".to_owned(),
        )
        .expect("targets metadata");
        let payload = canonical::to_vec(&metadata).expect("canonical targets");
        let payload_digest = Sha256Digest::separated("aos.release.tuf-targets/v1", &payload);

        let request = SigningRequestV1 {
            schema_version: THRESHOLD_SIGNING_REQUEST_V1.to_owned(),
            registry: crate::registry::MAIN_REGISTRY.to_owned(),
            release_id: "release-2026.09.03".to_owned(),
            plan_digest: Sha256Digest::of_bytes("plan"),
            manifest_digest: Some(Sha256Digest::of_bytes("manifest")),
            approval_policy_digest: Sha256Digest::of_bytes("approval"),
            artifact_kind: ThresholdArtifactKind::TufTargets,
            role: SignerRole::TufTargets,
            provider_revision: "provider-v1".to_owned(),
            context: SigningContext::Tuf {
                metadata_role: "targets".to_owned(),
                metadata_version: 7,
            },
            payload_digest,
            canonical_payload_sha256: Sha256Digest::of_bytes(&payload),
            canonical_payload_base64: base64::engine::general_purpose::STANDARD.encode(&payload),
            threshold: 2,
            eligible_key_ids: vec![
                "targets-1".to_owned(),
                "targets-2".to_owned(),
                "targets-3".to_owned(),
            ],
            destination: Some("production/stable".to_owned()),
            surface: Some(SurfaceRole::Production),
        };
        request.validate().expect("valid tuf targets request");

        let (sk1, tk1, id1) = keypair("targets-1", 21);
        let (sk2, tk2, id2) = keypair("targets-2", 22);
        let s1 = sign_share_with_key(&request, &sk1, "targets-1", &id1, 0x41);
        let s2 = sign_share_with_key(&request, &sk2, "targets-2", &id2, 0x42);

        let aggregated = aggregate_tuf_signatures(
            &request,
            &[s2, s1],
            &[tk1, tk2],
            &BTreeMap::from([("targets-1".to_owned(), id1), ("targets-2".to_owned(), id2)]),
        )
        .expect("aggregate tuf targets");
        assert_eq!(aggregated.len(), 2);
        assert_eq!(aggregated[0].request.key_id, "targets-1");
        assert_eq!(aggregated[1].request.key_id, "targets-2");
    }
}
