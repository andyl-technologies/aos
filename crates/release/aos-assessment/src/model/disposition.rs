//! Time-bounded security disposition decisions.
//!
//! Dispositions bind a reviewed decision (`not-affected`, `mitigated`, or
//! `accepted-risk`) with human justification and an exclusive expiry timestamp
//! to a specific `(subject_ref, advisory_id)` pair.

use serde::{Deserialize, Serialize};

use super::Timestamp;

/// Reviewed decision applied to a specific `(subject_ref, advisory_id)` finding.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DispositionDecision {
    /// Package build configuration or patch is not affected by the vulnerability.
    NotAffected,
    /// Vulnerability is mitigated by downstream controls or backported patch.
    Mitigated,
    /// Risk is temporarily accepted until `expires_at`.
    AcceptedRisk,
}

impl DispositionDecision {
    /// Returns the canonical wire name for this decision.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotAffected => "not-affected",
            Self::Mitigated => "mitigated",
            Self::AcceptedRisk => "accepted-risk",
        }
    }

    /// Parses a disposition decision from its wire name.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "not-affected" | "not_affected" => Some(Self::NotAffected),
            "mitigated" => Some(Self::Mitigated),
            "accepted-risk" | "accepted_risk" => Some(Self::AcceptedRisk),
            _ => None,
        }
    }
}

/// Time-bounded reviewed disposition bound to a subject and advisory ID.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SecurityDisposition {
    /// Stable disposition identifier.
    pub disposition_id: String,
    /// Subject reference the disposition applies to.
    pub subject_ref: String,
    /// Primary or alias advisory identifier matched by this disposition.
    pub advisory_id: String,
    /// Reviewed decision.
    pub decision: DispositionDecision,
    /// Required human justification.
    pub justification: String,
    /// Exclusive expiry timestamp; expired dispositions stop suppressing risk.
    pub expires_at: Timestamp,
}
