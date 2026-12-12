//! Native generation records bound to their input identities and measured image pins.
//!
//! A [`GenerationRecord`] describes an already committed native profile
//! generation and its immutable pre-evaluation descriptor. Each
//! [`InputIdentity`] names the signed release or [`ImageCatalogRef`] that
//! originally admitted a root; those references never become independent trust
//! anchors merely because their names appear in a quoted record.
//!
//! Submodules separate collection/publication from independent verification:
//! - [`collect`]: builds generation records and publishes durable TPM quotes.
//! - [`verify`]: replays native evaluation and verifies TPM, image, and source bindings.

mod collect;
mod verify;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::Result;
use aos_core::Sha256Digest;
use aos_deployment_format::input::EvaluationInput;
use aos_registry_client::registry::ReleaseTrustReceipt;
use serde::{Deserialize, Serialize};

/// Identifies the native generation evidence format.
pub use aos_package_attestation::GENERATION_SCHEMA;

pub use collect::{collect, persist};
pub use verify::{VerifiedRelease, VerifiedSourceAuthorization, VerifierPolicy, rederive, verify};

/// Locates the bootstrap image catalog document that listed a root and pins its bytes.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ImageCatalogRef {
    /// Locates the immutable catalog document.
    pub path: PathBuf,
    /// Binds its bytes to the original authenticated image authority.
    pub digest: Sha256Digest,
}

/// Records the exact NAR identity of one input root and the authority that admitted it.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InputIdentity {
    /// Identifies the canonical immutable store root.
    pub store_path: String,
    /// Identifies the complete uncompressed NAR bytes.
    pub nar_hash: Sha256Digest,
    /// Bounds the exact complete NAR byte count.
    pub nar_size: u64,
    /// Lists sorted direct reference component hashes.
    pub references: Vec<String>,
    /// Preserves the signed release that authenticated this root.
    pub release: Option<ReleaseTrustReceipt>,
    /// Preserves the image authority when this root came from bootstrap.
    pub image: Option<ImageCatalogRef>,
    /// Preserves a caller-authenticated domain proof for supplementary sources.
    #[serde(default)]
    pub source_authority: Option<crate::native_deployment::SourceAuthorization>,
}

/// Carries physical image expectations supplied by an authenticated boot contract.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MeasuredImageEvidence {
    /// Identifies the immutable selected sysroot image.
    pub toplevel: String,
    /// Identifies its authenticated boot artifact contract.
    pub boot_artifact_contract: String,
    /// Pins the published ready-phase PCR 11; an observed value is not a pin.
    pub expected_pcr11: Option<Sha256Digest>,
    /// Pins the published dm-verity root hash as lowercase hexadecimal.
    pub root_verity_roothash: Option<String>,
    /// Pins the verity superblock UUID when the boot contract supplies it.
    pub root_verity_uuid: Option<String>,
}

/// Records a committed native package generation, its authenticated inputs, and its quote.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GenerationRecord {
    /// Identifies the native generation attestation contract.
    pub schema: String,
    /// Names this quote transaction independently from earlier activations.
    pub activation_id: Sha256Digest,
    /// Names the committed profile generation.
    pub profile_generation: u32,
    /// Names its authoritative native journal sequence.
    pub sequence: u64,
    /// Names the exact checked desired deployment content.
    pub content: String,
    /// Locates the immutable pre-evaluation descriptor.
    pub evaluation_input: PathBuf,
    /// Commits to the exact descriptor bytes, including source ordering.
    pub evaluation_sha256: Sha256Digest,
    /// Records the native source roles and exact resolved package context.
    pub evaluation: EvaluationInput,
    /// Preserves the exact supplemental root set of the committed deployment.
    pub deployment_inputs: Vec<String>,
    /// Records the identity and original authority of every retained generation root.
    pub inputs: BTreeMap<String, InputIdentity>,
    /// Records the exact checked runtime results committed by this generation.
    pub outputs: BTreeMap<String, serde_json::Value>,
    /// Records independently authenticated physical image expectations.
    pub image: MeasuredImageEvidence,
    /// Distinguishes a TPM quote from explicitly unavailable evidence.
    pub quote_status: String,
    /// Encodes the embedded TPM quote evidence as hexadecimal.
    pub quote: String,
}

/// Canonicalizes native evidence without its quote and returns its measured digest.
///
/// # Errors
///
/// Returns an error for serialization or canonical JSON limits.
pub fn record_hash(record: &GenerationRecord) -> Result<Sha256Digest> {
    Ok(Sha256Digest::of_bytes(bare_record_bytes(record)?))
}

pub(super) fn bare_record_bytes(record: &GenerationRecord) -> Result<Vec<u8>> {
    let mut bare = record.clone();
    bare.quote.clear();
    aos_core::json::canonical_json(&serde_json::to_value(bare)?)
}
