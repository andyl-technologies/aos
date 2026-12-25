//! Role-bound signing requests, responses, exchange framing, and public-key verification.
//!
//! Providers receive a canonical request rather than an arbitrary pathname or
//! command line. The response repeats the request digest and signer role so it
//! cannot be replayed across releases, registries, roles, or operations.
//! [`exchange`] owns the shared binary framing constants and synchronous
//! length-prefixed helpers used by the release coordinator and signer adapters.

pub mod exchange;
mod validate;

use std::collections::BTreeSet;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::artifact::require_identifier;
use crate::crypto::{parse_ed25519_public_key, validate_ed25519_public_key};
use crate::digest::Sha256Digest;
use crate::platform::Platform;

pub use validate::{verify_ed25519_response, verify_response_binding};

/// Payload kinds the static-surface receipt authority may sign.
pub const SURFACE_RECEIPT_ARTIFACT_KINDS: [&str; 2] = ["publication-receipt", "channel-receipt"];

/// Payload kinds the release-evidence authority may sign as raw receipt digests.
///
/// Qualification reviews, completion approvals, fitness attestations, and
/// profile overrides are signed receipt envelopes whose signature covers the
/// domain-separated envelope digest, so the provider must sign those digest
/// bytes directly with [`SignatureAlgorithm::Ed25519Payload`].
pub const RELEASE_EVIDENCE_ARTIFACT_KINDS: [&str; 4] = [
    "qualification-review",
    "completion-receipt",
    "fitness-attestation",
    "profile-override",
];

/// Signature domain for canonical release signing requests.
pub const SIGNING_REQUEST_DOMAIN: &str = "aos.release.signing-request/v1";

/// Independent authorities used by release construction and publication.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignerRole {
    /// Registry commit and tag authority.
    Registry,
    /// Nix cache narinfo authority.
    Cache,
    /// Stable delegated release authority.
    TufStable,
    /// Candidate delegated release authority.
    TufCandidate,
    /// Edge delegated release authority.
    TufEdge,
    /// TUF root authority.
    TufRoot,
    /// TUF top-level targets authority.
    TufTargets,
    /// TUF snapshot authority.
    TufSnapshot,
    /// Restricted online TUF timestamp authority.
    TufTimestamp,
    /// Secure Boot db Authenticode authority.
    SecureBootDb,
    /// Kernel module-signing authority.
    KernelModule,
    /// Measured-boot PCR policy authority.
    PcrPolicy,
    /// Provenance DSSE authority.
    Provenance,
    /// OCI container release DSSE attestation authority.
    Container,
    /// Release manifest and journal evidence authority.
    ReleaseEvidence,
    /// Aggregate staging qualification authority.
    Qualification,
    /// Signed channel-operation authority.
    Channel,
    /// Static-surface publication and channel receipt authority.
    ///
    /// Hub surfaces sign receipts with the Hub's own receipt key and never use
    /// this role.
    SurfaceReceipt,
}

/// Supported signature mechanisms at the release-contract boundary.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignatureAlgorithm {
    /// Ed25519 over a domain-separated request digest.
    Ed25519,
    /// Raw Ed25519 over exact public payload bytes for legacy wire formats.
    Ed25519Payload,
    /// SHA-256 signature verified by independently pinned public-key material.
    PublicKeySha256,
    /// Authenticode signing performed by an external provider.
    Authenticode,
    /// Linux kernel module signature performed by an external provider.
    KernelModule,
    /// systemd measured-boot PCR policy signed by an external provider.
    PcrPolicy,
    /// OpenSSH SSHSIG Ed25519 signature.
    SshsigEd25519,
}

/// Operation authorized by one narrow signing request.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SigningOperation {
    /// Signs canonical release metadata or evidence.
    SignPayload,
    /// Signs one PE/COFF executable with Authenticode.
    SignPe,
    /// Signs one Linux kernel module.
    SignKernelModule,
    /// Signs a PCR policy digest.
    SignPcrPolicy,
    /// Signs one Git commit or tag with SSHSIG.
    SignGitObject,
}

/// Operation-specific policy context bound into one signing request.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum SigningContext {
    /// Target-independent canonical metadata or evidence.
    Payload {
        /// Closed metadata or evidence kind understood by provider policy.
        artifact_kind: String,
    },
    /// One PE/COFF input authorized for Authenticode finalization.
    Pe {
        /// Linux target whose firmware consumes the result.
        platform: Platform,
        /// System variant containing the PE input.
        system_variant: String,
        /// PE machine value encoded as lowercase hexadecimal.
        pe_machine: String,
        /// Monotonic SBAT generation carried by the final PE image.
        sbat_generation: u64,
        /// Closed PE purpose, such as `uki`, `recovery-uki`, or `bootloader`.
        artifact_kind: String,
    },
    /// One loadable kernel module input.
    KernelModule {
        /// Linux target whose kernel loads the module.
        platform: Platform,
        /// System variant containing the module.
        system_variant: String,
        /// Kernel release whose module ABI is authorized.
        kernel_release: String,
        /// Relative module identity from the unsigned assembly manifest.
        module_id: String,
    },
    /// One measured-boot PCR policy payload.
    PcrPolicy {
        /// Linux target whose TPM policy consumes the signature.
        platform: Platform,
        /// System variant containing the measured boot chain.
        system_variant: String,
        /// Sorted, unique PCR indices selected by policy.
        pcrs: Vec<u8>,
    },
    /// One independently versioned TUF metadata role.
    Tuf {
        /// Exact metadata role name.
        metadata_role: String,
        /// Monotonic metadata version.
        metadata_version: u64,
    },
    /// One registry catalog role authenticated by the committed registry root.
    ///
    /// This uses registry roster authority and SSHSIG, independently of the
    /// distribution-bundle TUF authorities and their payload digest domains.
    CatalogTuf {
        /// Local registry alias authenticated by the roster trust line.
        catalog_registry: String,
        /// Catalog role: root, targets, snapshot, or timestamp.
        metadata_role: String,
        /// Monotonic version encoded by the catalog metadata payload.
        metadata_version: u64,
    },
    /// One signed Git object in the canonical registry transaction.
    Git {
        /// Closed Git object kind: `commit` or `tag`.
        object_kind: String,
    },
    /// One compare-and-swap channel partition operation.
    Channel {
        /// Closed channel name.
        channel: String,
        /// Inclusive first rollout partition.
        first_partition: u16,
        /// Inclusive final rollout partition.
        last_partition: u16,
        /// Exact expected prior channel generation.
        prior_generation: u64,
    },
    /// One OCI container DSSE attestation payload bound to a canonical release.
    Container {
        /// Target OCI repository within the release registry.
        repository: String,
        /// Logical container image name.
        image: String,
        /// Canonical OCI release tag (`<ReleaseVersion>`).
        release_tag: String,
    },
}

/// Threshold and allowed-key policy for one signer role.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignerRequirement {
    /// Independent role governed by this requirement.
    pub role: SignerRole,
    /// Stable public key ids eligible for the role.
    pub key_ids: Vec<String>,
    /// Minimum distinct allowed keys required.
    pub threshold: u16,
    /// Exact provider policy revision frozen by the plan.
    pub provider_revision: String,
}

/// Canonical, policy-bound request sent to an external signing adapter.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SigningRequest {
    /// Exact request schema identifier.
    pub schema_version: String,
    /// Unique request id retained in the authenticated journal evidence.
    pub request_id: String,
    /// Unpredictable anti-replay nonce encoded as lowercase hexadecimal.
    pub nonce: String,
    /// Canonical registry identity.
    pub registry: String,
    /// Immutable release id.
    pub release_id: String,
    /// Frozen release-plan digest.
    pub plan_digest: Sha256Digest,
    /// Final release-manifest digest when known.
    pub manifest_digest: Option<Sha256Digest>,
    /// Independent requested signer role.
    pub role: SignerRole,
    /// Exact public key id requested.
    pub key_id: String,
    /// Exact provider policy revision.
    pub provider_revision: String,
    /// Required signature mechanism.
    pub algorithm: SignatureAlgorithm,
    /// Narrow requested operation.
    pub operation: SigningOperation,
    /// Closed operation-specific authorization context.
    pub context: SigningContext,
    /// Exact payload or unsigned-artifact digest.
    pub payload_digest: Sha256Digest,
    /// Digest of the approval and operator policy applied to this request.
    pub approval_policy_digest: Sha256Digest,
}

/// Public result returned by an external signing adapter.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureResponse {
    /// Exact response schema identifier.
    pub schema_version: String,
    /// Digest of the complete canonical signing request.
    pub request_digest: Sha256Digest,
    /// Role actually applied by the provider.
    pub role: SignerRole,
    /// Public key id actually applied by the provider.
    pub key_id: String,
    /// Provider policy revision actually applied.
    pub provider_revision: String,
    /// Signature mechanism actually applied.
    pub algorithm: SignatureAlgorithm,
    /// Provider operation id used for audit and reconciliation.
    pub provider_operation_id: String,
    /// Public key or certificate identity independently pinned by the caller.
    pub verification_identity: String,
    /// Digest of provider-supplied public verification material or certificate chain.
    pub verification_material_digest: Sha256Digest,
    /// Exact signed-artifact digest for transforming signing operations.
    pub output_digest: Option<Sha256Digest>,
    /// Base64 signature for detached-signature mechanisms.
    pub signature_base64: String,
}

/// One externally supplied trusted Ed25519 public key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustedEd25519Key {
    /// Stable key id used by signer policies.
    pub key_id: String,
    /// Exact 32-byte Ed25519 public key.
    pub public_key: [u8; 32],
}

impl TrustedEd25519Key {
    /// Parses raw, lowercase hexadecimal, base64, or PKCS#8 PEM public bytes.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid key id, unsupported encoding, wrong
    /// length, malformed DER, or a value that is not an Ed25519 public key.
    pub fn from_encoded(key_id: impl Into<String>, encoded: &[u8]) -> Result<Self> {
        let key_id = key_id.into();
        require_identifier(&key_id, "trusted key id")?;
        let public_key = parse_ed25519_public_key(encoded)?;
        Ok(Self { key_id, public_key })
    }
}

/// Validates that a trust roster contains independent Ed25519 keys.
pub(crate) fn validate_trusted_ed25519_keys(keys: &[TrustedEd25519Key]) -> Result<()> {
    let mut key_ids = BTreeSet::new();
    let mut public_keys = BTreeSet::new();

    for key in keys {
        require_identifier(&key.key_id, "trusted key id")?;
        validate_ed25519_public_key(&key.public_key, "trusted Ed25519 public key")?;
        if !key_ids.insert(key.key_id.as_str()) {
            bail!("trusted key input contains duplicate key ids");
        }
        if !public_keys.insert(key.public_key) {
            bail!("trusted key input contains duplicate public key material");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests;
