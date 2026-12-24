//! Policy-boundary validation and response verification for signing requests.

use anyhow::{Context as _, Result, bail};

use crate::artifact::{BundlePath, require_identifier};
use crate::crypto::verify_ed25519_base64;
use crate::digest::Sha256Digest;
use crate::platform::Platform;
use crate::registry::{channel_kind, registry_policy};
use crate::validation::require_schema;

use super::{
    RELEASE_EVIDENCE_ARTIFACT_KINDS, SIGNING_REQUEST_DOMAIN, SURFACE_RECEIPT_ARTIFACT_KINDS,
    SignatureAlgorithm, SignatureResponse, SignerRequirement, SignerRole, SigningContext,
    SigningOperation, SigningRequest, TrustedEd25519Key,
};

impl SignerRequirement {
    /// Validates the role's threshold and key roster.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty, duplicate, or invalid key id, an invalid
    /// provider revision, or a zero/unattainable threshold.
    pub fn validate(&self) -> Result<()> {
        if self.key_ids.is_empty()
            || usize::from(self.threshold) > self.key_ids.len()
            || self.threshold == 0
        {
            bail!("signer threshold must be nonzero and attainable");
        }
        for key_id in &self.key_ids {
            require_identifier(key_id, "signer key id")?;
        }
        let mut keys = self.key_ids.clone();
        keys.sort();
        if keys.windows(2).any(|pair| pair[0] == pair[1]) {
            bail!("signer requirement contains a duplicate key id");
        }
        require_identifier(&self.provider_revision, "provider revision")
    }
}

impl SigningRequest {
    /// Validates the complete signer-facing policy boundary.
    ///
    /// # Errors
    ///
    /// Returns an error for an unsupported schema, malformed identity or
    /// nonce, noncanonical registry, incompatible algorithm and operation, or
    /// missing/unexpected platform context.
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != SIGNING_REQUEST_DOMAIN {
            bail!("unsupported signing request schema");
        }
        require_identifier(&self.request_id, "signing request id")?;
        require_identifier(&self.release_id, "release id")?;
        require_identifier(&self.key_id, "signer key id")?;
        require_identifier(&self.provider_revision, "provider revision")?;
        registry_policy(&self.registry)?;
        if self.nonce.len() != 64
            || !self
                .nonce
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            bail!("signing request nonce must be 32 bytes of lowercase hexadecimal");
        }
        let operation_matches = matches!(
            (self.algorithm, self.operation),
            (SignatureAlgorithm::Ed25519, SigningOperation::SignPayload)
                | (
                    SignatureAlgorithm::Ed25519Payload,
                    SigningOperation::SignPayload
                )
                | (
                    SignatureAlgorithm::PublicKeySha256,
                    SigningOperation::SignPayload
                )
                | (SignatureAlgorithm::Ed25519, SigningOperation::SignPcrPolicy)
                | (SignatureAlgorithm::Authenticode, SigningOperation::SignPe)
                | (
                    SignatureAlgorithm::KernelModule,
                    SigningOperation::SignKernelModule
                )
                | (
                    SignatureAlgorithm::PcrPolicy,
                    SigningOperation::SignPcrPolicy
                )
                | (
                    SignatureAlgorithm::SshsigEd25519,
                    SigningOperation::SignGitObject
                )
                | (
                    SignatureAlgorithm::SshsigEd25519,
                    SigningOperation::SignPayload
                )
        );
        if !operation_matches {
            bail!("signature algorithm is incompatible with the requested operation");
        }
        if matches!(self.context, SigningContext::CatalogTuf { .. })
            && self.algorithm != SignatureAlgorithm::SshsigEd25519
        {
            bail!("registry catalog metadata requires SSHSIG Ed25519 signing");
        }
        if matches!(self.context, SigningContext::Container { .. })
            && self.algorithm != SignatureAlgorithm::SshsigEd25519
        {
            bail!("OCI container DSSE attestation requires SSHSIG Ed25519 signing");
        }

        if self.algorithm == SignatureAlgorithm::Ed25519Payload
            && !is_authorized_raw_ed25519_payload(self.role, &self.context)
        {
            bail!("raw Ed25519 payload signing is not authorized for this role and context");
        }
        self.context.validate(self.role, self.operation)
    }

    /// Computes the digest external signers authorize.
    ///
    /// # Errors
    ///
    /// Returns an error when the request is invalid or cannot be represented as
    /// canonical JSON.
    pub fn digest(&self) -> Result<Sha256Digest> {
        self.validate()?;
        Sha256Digest::of_canonical(SIGNING_REQUEST_DOMAIN, self)
    }

    /// Verifies that public payload bytes have the request's declared identity.
    ///
    /// Canonical release-manifest and TUF payloads use their protocol domain;
    /// other signer payloads bind their exact raw bytes. This lets a provider
    /// receive auditable source bytes without weakening domain separation.
    ///
    /// # Errors
    ///
    /// Returns an error when the bytes do not produce `payload_digest` under
    /// the operation's required digest domain.
    pub fn verify_payload_bytes(&self, payload: &[u8]) -> Result<()> {
        self.validate()?;
        let found = match &self.context {
            SigningContext::Tuf { metadata_role, .. } => {
                Sha256Digest::separated(&format!("aos.release.tuf-{metadata_role}/v1"), payload)
            }
            SigningContext::Payload { artifact_kind } if artifact_kind == "release-manifest" => {
                Sha256Digest::separated("aos.release.manifest/v1", payload)
            }
            _ => Sha256Digest::of_bytes(payload),
        };
        if found != self.payload_digest {
            bail!("signer payload does not match the request digest");
        }
        Ok(())
    }
}

fn is_authorized_raw_ed25519_payload(role: SignerRole, context: &SigningContext) -> bool {
    let SigningContext::Payload { artifact_kind } = context else {
        return false;
    };
    match role {
        SignerRole::Cache => artifact_kind == "narinfo-fingerprint",
        SignerRole::Qualification => artifact_kind == "qualification-receipt-digest",
        // Static surfaces sign the domain-separated receipt digest bytes
        // directly so the result is a verifiable signed receipt envelope.
        SignerRole::SurfaceReceipt => {
            SURFACE_RECEIPT_ARTIFACT_KINDS.contains(&artifact_kind.as_str())
        }
        // Release evidence (reviews, approvals, attestations, overrides) uses
        // the same signed receipt envelope, so it follows the same raw-digest
        // pattern for its closed set of evidence kinds.
        SignerRole::ReleaseEvidence => {
            RELEASE_EVIDENCE_ARTIFACT_KINDS.contains(&artifact_kind.as_str())
        }
        _ => false,
    }
}

impl SigningContext {
    pub(super) fn validate(&self, role: SignerRole, operation: SigningOperation) -> Result<()> {
        match (self, operation) {
            (Self::Payload { artifact_kind }, SigningOperation::SignPayload) => {
                require_identifier(artifact_kind, "signing artifact kind")?;
                if matches!(role, SignerRole::Provenance)
                    && !matches!(
                        artifact_kind.as_str(),
                        "package-provenance-dsse" | "container-provenance-dsse"
                    )
                {
                    bail!("provenance signing requires package or container DSSE payloads");
                }
                if matches!(role, SignerRole::Container)
                    && artifact_kind != "container-provenance-dsse"
                {
                    bail!("container signing requires container-provenance-dsse payloads");
                }
                if matches!(role, SignerRole::Cache) && artifact_kind != "narinfo-fingerprint" {
                    bail!("cache signing requires narinfo-fingerprint payloads");
                }
                if matches!(role, SignerRole::SurfaceReceipt)
                    && !SURFACE_RECEIPT_ARTIFACT_KINDS.contains(&artifact_kind.as_str())
                {
                    bail!(
                        "surface-receipt signing requires publication or channel receipt payloads"
                    );
                }
            }
            (
                Self::Pe {
                    platform,
                    system_variant,
                    pe_machine,
                    artifact_kind,
                    ..
                },
                SigningOperation::SignPe,
            ) => {
                require_linux_platform(*platform)?;
                require_identifier(system_variant, "signing system variant")?;
                require_identifier(artifact_kind, "signing artifact kind")?;
                if pe_machine.len() != 4
                    || !pe_machine
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                {
                    bail!("PE machine must be four lowercase hexadecimal characters");
                }
                if role != SignerRole::SecureBootDb {
                    bail!("PE signing requires the Secure Boot db role");
                }
            }
            (
                Self::KernelModule {
                    platform,
                    system_variant,
                    kernel_release,
                    module_id,
                },
                SigningOperation::SignKernelModule,
            ) => {
                require_linux_platform(*platform)?;
                require_identifier(system_variant, "signing system variant")?;
                require_identifier(kernel_release, "kernel release")?;
                BundlePath::parse(module_id).context("validating kernel module id")?;
                if role != SignerRole::KernelModule {
                    bail!("kernel-module signing requires the kernel-module role");
                }
            }
            (
                Self::PcrPolicy {
                    platform,
                    system_variant,
                    pcrs,
                },
                SigningOperation::SignPcrPolicy,
            ) => {
                require_linux_platform(*platform)?;
                require_identifier(system_variant, "signing system variant")?;
                if pcrs.is_empty() || pcrs.iter().any(|pcr| *pcr > 23) {
                    bail!("PCR policy must select indices within 0..=23");
                }
                if pcrs.windows(2).any(|pair| pair[0] >= pair[1]) {
                    bail!("PCR policy indices must be sorted and unique");
                }
                if role != SignerRole::PcrPolicy {
                    bail!("PCR policy signing requires the PCR policy role");
                }
            }
            (
                Self::Tuf {
                    metadata_role,
                    metadata_version,
                },
                SigningOperation::SignPayload,
            ) => {
                require_identifier(metadata_role, "TUF metadata role")?;
                if *metadata_version == 0 {
                    bail!("TUF metadata version must be nonzero");
                }
                let expected = match metadata_role.as_str() {
                    "root" => SignerRole::TufRoot,
                    "targets" => SignerRole::TufTargets,
                    "snapshot" => SignerRole::TufSnapshot,
                    "timestamp" => SignerRole::TufTimestamp,
                    "stable" => SignerRole::TufStable,
                    "candidate" => SignerRole::TufCandidate,
                    "edge" => SignerRole::TufEdge,
                    _ => bail!("unknown TUF metadata role"),
                };
                if role != expected {
                    bail!("TUF metadata role does not match signer authority");
                }
            }
            (
                Self::CatalogTuf {
                    catalog_registry,
                    metadata_role,
                    metadata_version,
                },
                SigningOperation::SignPayload,
            ) => {
                require_identifier(catalog_registry, "catalog registry alias")?;
                if role != SignerRole::Registry
                    || !matches!(
                        metadata_role.as_str(),
                        "root" | "targets" | "snapshot" | "timestamp"
                    )
                    || *metadata_version == 0
                {
                    bail!("catalog metadata requires a versioned registry-root role");
                }
            }
            (Self::Git { object_kind }, SigningOperation::SignGitObject) => {
                if !matches!(object_kind.as_str(), "commit" | "tag") {
                    bail!("Git signing object kind must be commit or tag");
                }
                if role != SignerRole::Registry {
                    bail!("Git object signing requires the registry role");
                }
            }
            (
                Self::Channel {
                    channel,
                    first_partition,
                    last_partition,
                    ..
                },
                SigningOperation::SignPayload,
            ) => {
                channel_kind(channel)?;
                if first_partition > last_partition || *last_partition > 255 {
                    bail!("channel partition range must be within 0..=255");
                }
                if role != SignerRole::Channel {
                    bail!("channel signing requires the channel role");
                }
            }
            (
                Self::Container {
                    repository,
                    image,
                    release_tag,
                },
                SigningOperation::SignPayload,
            ) => {
                aos_oci_types::RepositoryName::parse(repository)
                    .map_err(anyhow::Error::msg)
                    .context("validating container signing repository")?;
                require_identifier(image, "container image name")?;
                crate::version::OciReleaseTag::parse(release_tag)
                    .context("validating container signing release tag")?;
                if role != SignerRole::Container {
                    bail!("container DSSE signing requires the container role");
                }
            }
            _ => bail!("signing context is incompatible with the requested operation"),
        }
        Ok(())
    }
}

fn require_linux_platform(platform: Platform) -> Result<()> {
    if !platform.supports_images() {
        bail!("boot signing operations require a Linux platform");
    }
    Ok(())
}

/// Verifies an Ed25519 response against its complete request.
///
/// # Errors
///
/// Returns an error for any request-binding mismatch, wrong key, malformed
/// base64, malformed signature, or invalid signature.
pub fn verify_ed25519_response(
    request: &SigningRequest,
    response: &SignatureResponse,
    trusted_key: &TrustedEd25519Key,
) -> Result<()> {
    verify_response_binding(request, response)?;
    if response.key_id != trusted_key.key_id || response.algorithm != SignatureAlgorithm::Ed25519 {
        bail!("signature response does not match its trusted Ed25519 key");
    }
    if response.output_digest.is_some() {
        bail!("detached Ed25519 response cannot claim a transformed output");
    }

    verify_ed25519_base64(
        &trusted_key.public_key,
        response.request_digest.as_bytes(),
        &response.signature_base64,
        "Ed25519 signing response",
    )
}

/// Verifies the non-cryptographic request/response binding shared by adapters.
///
/// This check does not establish authenticity. Callers must additionally
/// verify the returned signature or transformed artifact against independently
/// pinned public material before accepting a response.
///
/// # Errors
///
/// Returns an error for a malformed request or response, a request-digest,
/// role, key, provider-revision, or algorithm mismatch, or missing public
/// verification identity.
pub fn verify_response_binding(
    request: &SigningRequest,
    response: &SignatureResponse,
) -> Result<()> {
    require_schema(
        &response.schema_version,
        "aos.release.signature-response/v1",
        "signature response",
    )?;
    if response.request_digest != request.digest()?
        || response.role != request.role
        || response.key_id != request.key_id
        || response.provider_revision != request.provider_revision
        || response.algorithm != request.algorithm
    {
        bail!("signature response does not match its request");
    }
    require_identifier(&response.provider_operation_id, "provider operation id")?;
    require_identifier(&response.verification_identity, "verification identity")?;

    let transforms_artifact = matches!(
        request.operation,
        SigningOperation::SignPe
            | SigningOperation::SignKernelModule
            | SigningOperation::SignPcrPolicy
    );
    if transforms_artifact != response.output_digest.is_some() {
        bail!("signature response has missing or unexpected transformed output digest");
    }
    Ok(())
}
