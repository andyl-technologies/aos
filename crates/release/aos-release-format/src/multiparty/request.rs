//! Canonical threshold signing request construction, validation, and per-key request derivation.
//!
//! [`SigningRequestV1`] freezes the exact canonical JSON payload bytes, domain
//! digest, role, threshold policy, and optional destination binding without
//! wall-clock fields so independent co-signers derive identical request digests.

use anyhow::{Context as _, Result, bail};
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::artifact::require_identifier;
use crate::canonical;
use crate::digest::Sha256Digest;
use crate::manifest::MANIFEST_DOMAIN;
use crate::plan::{ReleasePlan, SurfaceRole};
use crate::registry::validate_registry_identity;
use crate::signing::{
    SIGNING_REQUEST_DOMAIN, SignatureAlgorithm, SignerRequirement, SignerRole, SigningContext,
    SigningOperation, SigningRequest,
};
use crate::tuf::TufRole;

use super::{THRESHOLD_SIGNING_REQUEST_V1, ThresholdArtifactKind};

/// Parameters for constructing a TUF threshold signing request via [`SigningRequestV1::for_tuf`].
#[derive(Clone, Copy, Debug)]
pub struct TufSigningRequestParams<'a> {
    /// Frozen release plan being signed.
    pub plan: &'a ReleasePlan,
    /// Canonical SHA-256 digest of `plan`.
    pub plan_digest: Sha256Digest,
    /// Domain-separated manifest payload digest when bound by the role.
    pub manifest_digest: Option<Sha256Digest>,
    /// TUF metadata role being signed.
    pub role: TufRole,
    /// Positive monotonic TUF metadata version number.
    pub metadata_version: u64,
    /// Exact canonical JSON payload bytes for the metadata role.
    pub metadata_payload_bytes: &'a [u8],
    /// Policy signer requirement for the role.
    pub requirement: &'a SignerRequirement,
    /// Optional planned destination name and surface role.
    pub destination: Option<(&'a str, SurfaceRole)>,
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
    pub fn for_tuf(params: &TufSigningRequestParams<'_>) -> Result<Self> {
        let artifact_kind = match params.role {
            TufRole::Targets => ThresholdArtifactKind::TufTargets,
            TufRole::Stable | TufRole::Candidate | TufRole::Edge => {
                ThresholdArtifactKind::TufDelegated
            }
            TufRole::Snapshot => ThresholdArtifactKind::TufSnapshot,
            TufRole::Timestamp => ThresholdArtifactKind::TufTimestamp,
            TufRole::Root => bail!("TUF root metadata is managed through offline root ceremonies"),
        };
        if params.requirement.role != params.role.signer_role() {
            bail!(
                "signer requirement role does not match TUF {} role",
                params.role.as_str()
            );
        }
        canonical::require_canonical(params.metadata_payload_bytes, "TUF metadata payload")?;
        let payload_digest = Sha256Digest::separated(
            &format!("aos.release.tuf-{}/v1", params.role.as_str()),
            params.metadata_payload_bytes,
        );
        let canonical_payload_sha256 = Sha256Digest::of_bytes(params.metadata_payload_bytes);
        let mut eligible_key_ids = params.requirement.key_ids.clone();
        eligible_key_ids.sort();
        let (destination, surface) = match params.destination {
            Some((destination, surface)) => (Some(destination.to_owned()), Some(surface)),
            None => (None, None),
        };

        let request = Self {
            schema_version: THRESHOLD_SIGNING_REQUEST_V1.to_owned(),
            registry: params.plan.registry.clone(),
            release_id: params.plan.release_id.clone(),
            plan_digest: params.plan_digest,
            manifest_digest: params.manifest_digest,
            approval_policy_digest: params.plan.restricted_operator_policy_digest,
            artifact_kind,
            role: params.role.signer_role(),
            provider_revision: params.requirement.provider_revision.clone(),
            context: SigningContext::Tuf {
                metadata_role: params.role.as_str().to_owned(),
                metadata_version: params.metadata_version,
            },
            payload_digest,
            canonical_payload_sha256,
            canonical_payload_base64: base64::engine::general_purpose::STANDARD
                .encode(params.metadata_payload_bytes),
            threshold: params.requirement.threshold,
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
        validate_registry_identity(&self.registry)?;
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

fn delegated_role_matches(role: SignerRole, metadata_role: &str) -> bool {
    matches!(
        (role, metadata_role),
        (SignerRole::TufStable, "stable")
            | (SignerRole::TufCandidate, "candidate")
            | (SignerRole::TufEdge, "edge")
    )
}
