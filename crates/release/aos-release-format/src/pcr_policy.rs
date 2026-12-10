//! Measured-boot TPM PCR policy and `.pcrsig` wire contracts shared by the
//! image finalizer and release signing adapters.
//!
//! These structs mirror `systemd-measure`'s JSON policy-digest input and
//! `.pcrsig` signed output format so both the signer and the finalizer
//! validate identical closed schemas.

use serde::{Deserialize, Serialize};

/// Unsigned `systemd-measure policy-digest` document.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDocument {
    /// SHA-256 PCR policy entries to be signed.
    pub sha256: Vec<PolicyRecord>,
}

/// One SHA-256 PCR policy entry in a [`PolicyDocument`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRecord {
    /// TPM PCR indices covered by this policy digest.
    pub pcrs: Vec<u8>,
    /// Lowercase 64-character hexadecimal SHA-256 policy digest.
    pub pol: String,
}

/// Signed `.pcrsig` document consumed by `systemd` and the image finalizer.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPolicyDocument {
    /// Signed SHA-256 PCR policy entries.
    pub sha256: Vec<SignedPolicyRecord>,
}

/// One signed SHA-256 PCR policy entry in a [`SignedPolicyDocument`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPolicyRecord {
    /// TPM PCR indices covered by this policy digest.
    pub pcrs: Vec<u8>,
    /// Lowercase hexadecimal SHA-256 fingerprint of the DER public key.
    pub pkfp: String,
    /// Lowercase 64-character hexadecimal SHA-256 policy digest.
    pub pol: String,
    /// Canonical standard base64 signature over the raw 32-byte policy digest.
    pub sig: String,
}
