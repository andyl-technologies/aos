//! Diagnostic mismatch classification for base selection replay validation.

use crate::{ChoiceDomainId, ChoiceOpportunityId};

/// Identifies the first base selection replay predicate that failed.
///
/// Variant order follows the validation order used by [`super::Selection`]. It
/// is a diagnostic classification and does not participate in canonical
/// campaign bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectionReplayMismatchKind {
    /// The stored selection names a different runtime opportunity.
    OpportunityIdentity,
    /// The stored selection names a different effective domain.
    DomainIdentity,
    /// The replayed opportunity names a domain other than the selection.
    OpportunityDomain,
    /// The stored value is not legal in the replayed effective domain.
    ValueOutsideDomain,
}

impl SelectionReplayMismatchKind {
    /// Returns the stable diagnostic name for this failed predicate.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpportunityIdentity => "selection-opportunity-identity",
            Self::DomainIdentity => "selection-domain-identity",
            Self::OpportunityDomain => "opportunity-domain-identity",
            Self::ValueOutsideDomain => "value-membership",
        }
    }
}

impl std::fmt::Display for SelectionReplayMismatchKind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Describes exact expected and replayed identities for a base replay mismatch.
///
/// This value is operational diagnostic context. Constructing it never changes
/// a selection, opportunity, domain, or their canonical representation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelectionReplayMismatch {
    pub(super) kind: SelectionReplayMismatchKind,
    pub(super) expected_opportunity: ChoiceOpportunityId,
    pub(super) replayed_opportunity: ChoiceOpportunityId,
    pub(super) expected_domain: ChoiceDomainId,
    pub(super) replayed_domain: ChoiceDomainId,
    pub(super) replayed_opportunity_domain: ChoiceDomainId,
    pub(super) value_in_replayed_domain: bool,
}

impl SelectionReplayMismatch {
    /// Returns the first failed predicate in validation order.
    #[must_use]
    pub const fn kind(self) -> SelectionReplayMismatchKind {
        self.kind
    }

    /// Returns the runtime opportunity stored by the selection.
    #[must_use]
    pub const fn expected_opportunity(self) -> ChoiceOpportunityId {
        self.expected_opportunity
    }

    /// Returns the runtime opportunity reconstructed during replay.
    #[must_use]
    pub const fn replayed_opportunity(self) -> ChoiceOpportunityId {
        self.replayed_opportunity
    }

    /// Returns the effective domain stored by the selection.
    #[must_use]
    pub const fn expected_domain(self) -> ChoiceDomainId {
        self.expected_domain
    }

    /// Returns the effective domain reconstructed during replay.
    #[must_use]
    pub const fn replayed_domain(self) -> ChoiceDomainId {
        self.replayed_domain
    }

    /// Returns the effective domain named by the replayed opportunity.
    #[must_use]
    pub const fn replayed_opportunity_domain(self) -> ChoiceDomainId {
        self.replayed_opportunity_domain
    }

    /// Returns whether the stored value belongs to the replayed domain.
    #[must_use]
    pub const fn value_in_replayed_domain(self) -> bool {
        self.value_in_replayed_domain
    }
}
