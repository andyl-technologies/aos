//! Asynchronous multi-party threshold signing requests and signature shares.
//!
//! Distributed threshold signers on independent machines or HSMs cannot all be
//! invoked synchronously from one coordinator process. This module defines the
//! canonical request and signature-share envelopes exchanged across machines:
//!
//! - [`SigningRequestV1`] (`aos.release.threshold-signing-request/v1`) binds
//!   the exact canonical payload bytes, domain-separated signing digest, role,
//!   threshold policy, release/plan/registry identity, and optional destination
//!   metadata. It is distinct from the per-key [`crate::signing::SigningRequest`]
//!   (`aos.release.signing-request/v1`) sent to a single external signer.
//! - [`SignatureShareV1`] (`aos.release.signature-share/v1`) binds one
//!   co-signer's verified per-key [`crate::signing::SigningRequest`] and
//!   [`crate::signing::SignatureResponse`] to the exact SHA-256 digest of the
//!   canonical [`SigningRequestV1`].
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

mod aggregate;
mod request;
mod share;

#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};

pub use aggregate::{aggregate_manifest_signatures, aggregate_tuf_signatures};
pub use request::{SigningRequestV1, TufSigningRequestParams};
pub use share::{SignatureShareV1, verify_share};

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
