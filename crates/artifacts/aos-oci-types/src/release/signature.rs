//! Signed-release signature input and DSSE envelope contracts.
//!
//! [`ContainerSignatureInput`] represents the exact unsigned release payload
//! authorized by an external signer before a DSSE signature referrer is
//! attached. [`ContainerDsseEnvelope`] and [`ContainerDsseSignature`] define
//! the strict wire shape and DSSE v1 pre-authentication encoding (PAE) shared
//! across native and Worker verification paths.

use aos_core::encoding::{EncodingError, decode_base64_canonical};
use serde::{Deserialize, Serialize};

use crate::canonical::{parse_bounded, to_canonical_json};
use crate::error::{Error, Result};
use crate::limits::MAX_JSON_BYTES;

use super::evidence::ContainerSignatureInputEvidence;
use super::validate::validate_unique_signature_input_descriptors;
use super::{
    CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE, CONTAINER_SIGNATURE_INPUT_SCHEMA,
    ContainerNixProvenance, ContainerOciRelease, ContainerRelease, ContainerReleaseIdentity,
};

/// Strict unsigned input whose exact bytes are authorized by an external signer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerSignatureInput {
    /// Required exact schema identifier.
    pub schema: String,
    /// Release, package, and image identity to carry into the final sidecar.
    pub identity: ContainerReleaseIdentity,
    /// Exact OCI index and per-platform roots to carry into the final sidecar.
    pub oci: ContainerOciRelease,
    /// Exact Nix definition, output, and closure identity.
    pub nix: ContainerNixProvenance,
    /// Unsigned evidence roots emitted by the hermetic Nix build.
    pub evidence: ContainerSignatureInputEvidence,
}

impl ContainerSignatureInput {
    /// Parses and validates one strict signature input within the 4 MiB JSON cap.
    ///
    /// # Errors
    ///
    /// Returns an error when the document is oversized or malformed, contains
    /// an unknown field, or violates [`Self::validate`].
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let input: Self = parse_bounded(bytes, "AOS container signature input")?;
        input.validate()?;
        Ok(input)
    }

    /// Parses a signature input and requires canonical AOS JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns an error under the same conditions as [`Self::from_json`], or
    /// when insignificant whitespace or object-key ordering is non-canonical.
    pub fn from_canonical_json(bytes: &[u8]) -> Result<Self> {
        let input = Self::from_json(bytes)?;
        if to_canonical_json(&input)? != bytes {
            return Err(Error::invalid(
                "container signature input JSON",
                "document must use canonical JSON",
            ));
        }
        Ok(input)
    }

    /// Validates the versioned identity, roots, and evidence.
    ///
    /// # Errors
    ///
    /// Returns an error for an unsupported schema or invalid nested contracts.
    pub fn validate(&self) -> Result<()> {
        if self.schema != CONTAINER_SIGNATURE_INPUT_SCHEMA {
            return Err(Error::invalid(
                "container signature input schema",
                format!(
                    "expected {CONTAINER_SIGNATURE_INPUT_SCHEMA}, got {}",
                    self.schema
                ),
            ));
        }
        self.identity.validate()?;
        self.oci.validate()?;
        self.nix.validate()?;
        self.evidence.validate()?;
        validate_unique_signature_input_descriptors(self)?;
        to_canonical_json(self).map(|_| ())
    }

    /// Requires an exact final-sidecar binding.
    ///
    /// The final sidecar may add only the DSSE signature descriptor. Every
    /// unsigned identity, OCI, Nix, and evidence field must be byte-model
    /// equal to the externally authorized signature input.
    ///
    /// # Errors
    ///
    /// Returns an error when either contract is invalid or when any unsigned
    /// field differs.
    pub fn validate_final_release(&self, release: &ContainerRelease) -> Result<()> {
        self.validate()?;
        release.validate()?;
        if self.identity != release.identity {
            return Err(Error::invalid(
                "container signature input identity",
                "final sidecar identity differs from the unsigned input",
            ));
        }
        if self.oci != release.oci {
            return Err(Error::invalid(
                "container signature input OCI roots",
                "final sidecar OCI roots differ from the unsigned input",
            ));
        }
        if self.nix != release.nix {
            return Err(Error::invalid(
                "container signature input Nix provenance",
                "final sidecar Nix provenance differs from the unsigned input",
            ));
        }
        if !self.evidence.matches(&release.evidence) {
            return Err(Error::invalid(
                "container signature input evidence",
                "final sidecar unsigned evidence differs from the unsigned input",
            ));
        }
        Ok(())
    }
}

/// One strict DSSE envelope carrying exact canonical container signature input.
///
/// The payload and signature use canonical padded RFC 4648 base64. Cryptographic
/// verification belongs to the trust-aware Hub layer; this dependency-light
/// model owns the bounded wire shape and DSSE PAE construction shared with the
/// native and Worker paths.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerDsseEnvelope {
    /// Exact AOS container signature-input payload media type.
    pub payload_type: String,
    /// Canonical base64 of the exact canonical signature-input JSON bytes.
    pub payload: String,
    /// Exactly one signature made by the release-tag trust identity.
    pub signatures: Vec<ContainerDsseSignature>,
}

impl ContainerDsseEnvelope {
    /// Parses and structurally validates one bounded container DSSE envelope.
    ///
    /// # Errors
    ///
    /// Returns an error when the JSON is oversized, malformed, contains an
    /// unknown field, or violates [`Self::validate`].
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let envelope: Self = parse_bounded(bytes, "AOS container DSSE envelope")?;
        envelope.validate()?;
        Ok(envelope)
    }

    /// Validates the payload type, single signer identity, and base64 encodings.
    ///
    /// # Errors
    ///
    /// Returns an error for the wrong payload type, other than one signature,
    /// an invalid signer identity, or noncanonical/oversized base64 content.
    pub fn validate(&self) -> Result<()> {
        if self.payload_type != CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE {
            return Err(Error::invalid(
                "container DSSE payloadType",
                format!(
                    "expected {CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE}, got {}",
                    self.payload_type
                ),
            ));
        }
        if self.signatures.len() != 1 {
            return Err(Error::invalid(
                "container DSSE signatures",
                "exactly one trusted signature is required",
            ));
        }
        self.signatures[0].validate()?;
        let payload = decode_canonical_base64(&self.payload, "container DSSE payload")?;
        if payload.is_empty() || payload.len() > MAX_JSON_BYTES {
            return Err(Error::invalid(
                "container DSSE payload",
                format!("decoded payload must contain 1..={MAX_JSON_BYTES} bytes"),
            ));
        }
        Ok(())
    }

    /// Decodes and parses the exact canonical signature-input payload.
    ///
    /// # Errors
    ///
    /// Returns an error when the envelope or base64 is invalid, or when the
    /// decoded bytes are not a canonical [`ContainerSignatureInput`].
    pub fn signature_input(&self) -> Result<(Vec<u8>, ContainerSignatureInput)> {
        self.validate()?;
        let bytes = decode_canonical_base64(&self.payload, "container DSSE payload")?;
        let input = ContainerSignatureInput::from_canonical_json(&bytes)?;
        Ok((bytes, input))
    }

    /// Constructs DSSE v1 pre-authentication encoding for the exact payload.
    ///
    /// # Errors
    ///
    /// Returns an error under the same conditions as [`Self::signature_input`].
    pub fn pae(&self) -> Result<Vec<u8>> {
        let (payload, _) = self.signature_input()?;
        Ok(dsse_pae(&self.payload_type, &payload))
    }
}

/// Computes the DSSE v1 pre-authentication encoding (`PAE`) for `payload_type`
/// and `payload`.
///
/// Format per DSSE v1:
///
/// ```text
/// DSSEv1 <len(payload_type)> <payload_type> <len(payload)> <payload>
/// ```
#[must_use]
pub fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut pae = Vec::with_capacity(
        payload
            .len()
            .saturating_add(payload_type.len())
            .saturating_add(64),
    );
    pae.extend_from_slice(b"DSSEv1 ");
    pae.extend_from_slice(payload_type.len().to_string().as_bytes());
    pae.push(b' ');
    pae.extend_from_slice(payload_type.as_bytes());
    pae.push(b' ');
    pae.extend_from_slice(payload.len().to_string().as_bytes());
    pae.push(b' ');
    pae.extend_from_slice(payload);
    pae
}

/// One strict signature entry in an AOS container DSSE envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerDsseSignature {
    /// Canonical base64 SSH Ed25519 key blob of the intended release signer.
    pub keyid: String,
    /// Canonical base64 of one armored SSHSIG over the DSSE PAE bytes.
    pub sig: String,
}

impl ContainerDsseSignature {
    /// Decodes the bounded armored SSHSIG bytes.
    ///
    /// # Errors
    ///
    /// Returns an error when this entry is invalid, noncanonical base64, or is
    /// not UTF-8 SSHSIG armor.
    pub fn armored_signature(&self) -> Result<String> {
        self.validate()?;
        let bytes = decode_canonical_base64(&self.sig, "container DSSE signature")?;
        String::from_utf8(bytes).map_err(|error| {
            Error::invalid(
                "container DSSE signature",
                format!("armored SSHSIG is not UTF-8: {error}"),
            )
        })
    }

    fn validate(&self) -> Result<()> {
        let key = decode_canonical_base64(&self.keyid, "container DSSE keyid")?;
        if key.is_empty() || key.len() > 512 {
            return Err(Error::invalid(
                "container DSSE keyid",
                "decoded SSH key identity must contain 1..=512 bytes",
            ));
        }
        let signature = decode_canonical_base64(&self.sig, "container DSSE signature")?;
        if signature.is_empty() || signature.len() > 16 * 1024 {
            return Err(Error::invalid(
                "container DSSE signature",
                "decoded SSHSIG must contain 1..=16384 bytes",
            ));
        }
        Ok(())
    }
}

fn decode_canonical_base64(value: &str, field: &'static str) -> Result<Vec<u8>> {
    decode_base64_canonical(value).map_err(|error| match error {
        EncodingError::NonCanonicalBase64 => {
            Error::invalid(field, "base64 must use canonical padded encoding")
        }
        EncodingError::InvalidBase64 | EncodingError::InvalidLength { .. } => {
            Error::invalid(field, format!("invalid base64: {error}"))
        }
    })
}
