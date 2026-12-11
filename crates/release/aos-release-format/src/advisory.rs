//! Canonical release advisory-disposition contract shared by advisory tools and
//! release assembly.
//!
//! An [`AdvisoryDispositionV1`] binds one frozen release plan and its verified
//! SPDX SBOM to a dated security review across named advisory sources.

use serde::{Deserialize, Serialize};

use crate::digest::Sha256Digest;

/// Exact canonical schema identifier for release advisory dispositions.
pub const ADVISORY_DISPOSITION_V1: &str = "aos.release.advisory-disposition/v1";

/// Exact canonical advisory disposition consumed by release assembly.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisoryDispositionV1 {
    /// Exact schema identifier ([`ADVISORY_DISPOSITION_V1`]).
    pub schema_version: String,
    /// Content digest of the frozen release plan being reviewed.
    pub plan_digest: Sha256Digest,
    /// Content digest of the verified SPDX SBOM covering the release.
    pub sbom_digest: Sha256Digest,
    /// RFC 3339 UTC timestamp at which the review was completed.
    pub reviewed_at: String,
    /// Identifier of the reviewing security authority.
    pub authority_id: String,
    /// Named advisory source snapshots evaluated during the review.
    pub sources: Vec<AdvisorySource>,
    /// Advisory identifiers remaining unresolved at review time (must be empty
    /// for release assembly).
    pub unresolved_advisories: Vec<String>,
}

/// One named advisory source snapshot recorded in [`AdvisoryDispositionV1`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisorySource {
    /// Canonical advisory feed or inventory name (for example `aos-rustsec`).
    pub name: String,
    /// Snapshot digest or date pinning the exact advisory dataset consulted.
    pub snapshot: String,
}
