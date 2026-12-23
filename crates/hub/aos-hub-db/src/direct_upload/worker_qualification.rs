//! Installed direct-upload clock policy, private-stage commitments, and hosted SDK receipts.
//!
//! Direct-upload deployment coordinates are configured declaratively through
//! `HUB_DIRECT_UPLOAD_PROFILE_FILE` on Native and environment bindings on the
//! Worker. This module retains the shared deterministic policy commitments,
//! emulated script identity helper, and hosted R2 receipt types shared across
//! `aos-hub-native` and `aos-hub-worker`.

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::*;

/// Derives the explicit emulator identity from the actual compiled source digest.
///
/// # Errors
/// Returns an error for malformed or noncanonical source identities.
pub fn direct_worker_emulated_script_id(source: &str) -> Result<String> {
    ensure!(
        valid_direct_digest(source),
        "emulated Worker source identity invalid"
    );
    Ok(format!("emulated-{source}"))
}

/// Installed mutation-clock policy whose commitment excludes observed reports.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DirectClockPolicy {
    /// Closed policy format, currently one.
    pub version: u32,
    /// Conservative absolute UTC comparison mode.
    pub mode: DirectClockPolicyMode,
    /// Fixed positive uncertainty below the thirty-second foreground window.
    pub uncertainty_seconds: WireInteger,
}

/// Closed clock comparison modes supported by the direct executor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectClockPolicyMode {
    /// Compares fresh UTC against the immutable cutoff with conservative uncertainty.
    BoundedUtc,
}

impl DirectClockPolicy {
    /// Returns the stable commitment installed before source/version measurement.
    ///
    /// # Errors
    /// Returns an error for unsupported versions or invalid uncertainty bounds.
    pub fn commitment(&self) -> Result<String> {
        ensure!(
            self.version == 1 && (1..30).contains(&self.uncertainty_seconds.get()),
            "direct installed clock policy invalid"
        );
        direct_qualification_digest(&("aos.direct-upload.clock-policy.v1", self))
    }
}

/// Commits to the installed private namespace and exclusive physical writer policy.
///
/// # Errors
/// Returns an error for invalid policy or namespace coordinates.
pub fn direct_private_stage_policy_commitment(policy_id: &str, namespace: &str) -> Result<String> {
    ensure!(
        valid_direct_identity(policy_id) && valid_direct_identity(namespace),
        "direct installed private namespace policy invalid"
    );
    direct_qualification_digest(&(
        "aos.direct-upload.private-stage-policy.v1",
        policy_id,
        namespace,
        "deny-public-and-unauthorized-reads",
        "exclusive-guarded-physical-writer",
    ))
}

/// Closed positive identity of an ordinary R2 acknowledged object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectHostedSdkObjectReceipt {
    /// Exact provider object version retained after positive Complete.
    pub version: String,
    /// Exact opaque provider ETag of the acknowledged object.
    pub etag: String,
    /// Acknowledged object size; retained wire spelling matches the SDK journal.
    pub byte_size: WireInteger,
}

/// Original actual hosted identity captured before the SDK probe's first effect.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DirectHostedSdkProbeOriginal {
    /// Exact fresh probe run identity.
    pub run_id: String,
    /// Actual R2 account hosting the protected selected bucket.
    pub account_id: String,
    /// Actual protected bucket name.
    pub bucket_name: String,
    /// Actual Cloudflare script version from the version metadata binding.
    pub script_version: String,
    /// Actual hosted Cloudflare edge location, never an emulator placeholder.
    pub colo: String,
}

/// Computes a canonical public commitment digest over a direct-upload control value.
///
/// # Errors
/// Returns an error if the closed encoding exceeds protocol bounds.
pub fn direct_qualification_digest(value: &impl Serialize) -> Result<String> {
    Ok(hex::encode(Sha256::digest(encode_direct_control(value)?)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_policy_commitment_checks_version_and_uncertainty_bounds() {
        let valid = DirectClockPolicy {
            version: 1,
            mode: DirectClockPolicyMode::BoundedUtc,
            uncertainty_seconds: WireInteger::new(2),
        };
        let digest = valid.commitment().unwrap();
        assert!(valid_direct_digest(&digest));

        for invalid in [
            DirectClockPolicy {
                version: 2,
                ..valid.clone()
            },
            DirectClockPolicy {
                uncertainty_seconds: WireInteger::new(0),
                ..valid.clone()
            },
            DirectClockPolicy {
                uncertainty_seconds: WireInteger::new(30),
                ..valid
            },
        ] {
            assert!(invalid.commitment().is_err());
        }
    }

    #[test]
    fn private_stage_policy_commitment_is_deterministic_and_rejects_bad_ids() {
        let first =
            direct_private_stage_policy_commitment("deployment-r2-private-stage", "ns-1").unwrap();
        let second =
            direct_private_stage_policy_commitment("deployment-r2-private-stage", "ns-1").unwrap();
        assert_eq!(first, second);
        assert!(valid_direct_digest(&first));
        assert!(direct_private_stage_policy_commitment("", "ns-1").is_err());
        assert!(direct_private_stage_policy_commitment("policy", "bad\nns").is_err());
    }

    #[test]
    fn emulated_script_id_requires_lowercase_sha256_digest() {
        let source = "ab".repeat(32);
        assert_eq!(
            direct_worker_emulated_script_id(&source).unwrap(),
            format!("emulated-{source}")
        );
        assert!(direct_worker_emulated_script_id(&"AB".repeat(32)).is_err());
        assert!(direct_worker_emulated_script_id("configured-script").is_err());
    }
}
