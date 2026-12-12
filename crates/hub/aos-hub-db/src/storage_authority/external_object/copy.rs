//! Minimal source-object identity and guarded closure types shared across
//! conditional S3 reads and protected storage-work inspection.

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

use crate::storage_authority::StorageGuardStamp;
use crate::storage_authority::lease::LeaseInteger;

/// Identifies the immutable provider object selected by a conditional source read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopySourceObject {
    /// Actual immutable provider version, present only for versioned objects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_version: Option<String>,
    /// Actual strong quoted provider entity tag, paired with the version.
    pub etag: String,
    /// Exact known length that bounds all conditional source ranges.
    pub bytes: LeaseInteger,
    /// Positive permanent physical-key incarnation for a versionless object.
    /// The guard must independently verify its actual closed receipt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard_stamp: Option<StorageGuardStamp>,
}

impl CopySourceObject {
    /// Checks exact provider identity and the existing storage-work size bound.
    ///
    /// # Errors
    /// Returns an error for missing or ambiguous incarnation, weak tag or an
    /// excessive length. A valid shape does not establish guard receipt custody.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (match (&self.provider_version, &self.guard_stamp) {
                (Some(version), None) =>
                    crate::storage_work::valid_provider_version(version) && version != "null",
                (None, Some(_)) => true,
                _ => false,
            }) && aos_hub_model::delivery_http::strong_if_match_etag(&self.etag)? == self.etag
                && self.bytes.get() as u64 <= crate::storage_work::MAX_VERIFY_SOURCE_BYTES,
            "external copy requires a bounded immutable source incarnation"
        );
        Ok(())
    }

    /// Borrows the immutable provider version without accepting a guard stamp.
    ///
    /// # Errors
    /// Returns an error for a protected versionless incarnation or invalid shape.
    pub fn require_provider_version(&self) -> Result<&str> {
        self.validate()?;
        self.provider_version
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("immutable provider version required"))
    }
}

/// Compact read-only facts from a still-visible permanent source closure.
pub mod source {
    use anyhow::{Result, ensure};
    use serde::{Deserialize, Serialize};

    use crate::storage_authority::StorageGuardStamp;
    use crate::storage_authority::lease::LeaseInteger;

    /// Projects one actual positive source receipt without granting provider access.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct CopySourceClosure {
        /// Permanent physical-key incarnation retained by the source guard.
        pub guard_stamp: StorageGuardStamp,
        /// Canonical immutable positive receipt commitment.
        pub receipt_digest: String,
        /// Whole-object SHA-256 retained by its original producer.
        pub sha256: String,
        /// Exact positive object length.
        pub bytes: LeaseInteger,
        /// Actual completion tag when the producer receipt retains it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub etag: Option<String>,
    }

    impl CopySourceClosure {
        /// Checks intrinsic closure shape without establishing receipt custody.
        ///
        /// # Errors
        /// Returns an error for malformed commitments, excessive size or a weak tag.
        pub fn validate(&self) -> Result<()> {
            ensure!(
                super::digest_string(&self.receipt_digest)
                    && super::digest_string(&self.sha256)
                    && self.bytes.get() as u64 <= crate::storage_work::MAX_VERIFY_SOURCE_BYTES,
                "invalid protected copy source closure"
            );
            if let Some(etag) = &self.etag {
                ensure!(
                    aos_hub_model::delivery_http::strong_if_match_etag(etag)? == *etag,
                    "protected copy source tag is not strong"
                );
            }
            Ok(())
        }
    }
}

fn digest_string(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
