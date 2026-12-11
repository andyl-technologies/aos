//! Individual co-signer threshold signature shares and fail-closed verification.
//!
//! [`SignatureShareV1`] binds one co-signer's external-signer request and
//! response to the canonical SHA-256 digest of its [`SigningRequestV1`].
//! [`verify_share`] verifies structural consistency, request binding, pinned
//! verification identity and key material, and the Ed25519 signature.

use anyhow::{Context as _, Result, bail};
use serde::{Deserialize, Serialize};

use crate::artifact::require_identifier;
use crate::digest::Sha256Digest;
use crate::signing::{
    SignatureAlgorithm, SignatureResponse, SignerRole, SigningOperation, SigningRequest,
    TrustedEd25519Key, verify_ed25519_response,
};

use super::{SIGNATURE_SHARE_V1, SigningRequestV1, ThresholdArtifactKind};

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
        crate::validation::require_utc_rfc3339(&self.signed_at, "signature share signed_at")?;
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
