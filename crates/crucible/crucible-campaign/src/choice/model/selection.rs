//! Canonical choice selections, provenance origins, and replay validation.

use crate::choice::domain::{ChoiceDomain, ChoiceValue};
use crate::codec::{self, Canonical, Decoder, Encoder};
use crate::{
    BranchEdgeId, BranchPointId, CampaignCodecError, CampaignHash, ChoiceDomainId,
    ChoiceDomainSemanticId, ChoiceOpportunityId, ChoiceRngStreamId, ProbabilityModelId,
    SelectionId,
};

use super::opportunity::ChoiceOpportunity;
use super::replay::{SelectionReplayMismatch, SelectionReplayMismatchKind};

const SELECTION_SCHEMA_VERSION: u32 = 1;

/// Exact model-sampling evidence stored in a selection origin.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ModelSampleEvidence {
    /// Modeled distribution identity.
    model: ProbabilityModelId,
    /// Stable keyed RNG stream.
    stream: ChoiceRngStreamId,
    /// Recorded exact draw.
    draw: u64,
}

impl ModelSampleEvidence {
    /// Builds exact evidence that must subsequently be checked by a model.
    #[must_use]
    pub const fn new(model: ProbabilityModelId, stream: ChoiceRngStreamId, draw: u64) -> Self {
        Self {
            model,
            stream,
            draw,
        }
    }

    /// Returns the modeled distribution identity.
    #[must_use]
    pub const fn model(self) -> ProbabilityModelId {
        self.model
    }

    /// Returns the stable modeled RNG stream.
    #[must_use]
    pub const fn stream(self) -> ChoiceRngStreamId {
        self.stream
    }

    /// Returns the exact recorded draw.
    #[must_use]
    pub const fn draw(self) -> u64 {
        self.draw
    }
}

/// Pure verifier for a probability model's exact draw-to-value mapping.
pub trait ModelSampleVerifier {
    /// Returns whether `evidence` deterministically produces `value`.
    fn verifies(&self, evidence: ModelSampleEvidence, value: &ChoiceValue) -> bool;
}

impl Canonical for ModelSampleEvidence {
    fn encode(&self, encoder: &mut Encoder) {
        self.model.encode(encoder);
        self.stream.encode(encoder);
        self.draw.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        Ok(Self {
            model: ProbabilityModelId::decode(decoder)?,
            stream: ChoiceRngStreamId::decode(decoder)?,
            draw: u64::decode(decoder)?,
        })
    }
}

/// Modeled delivery mechanism for one recorded choice value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SelectionOrigin {
    /// Scenario default without a sampled alternative.
    Default,
    /// Exact draw from a declared modeled distribution.
    ModelSample(ModelSampleEvidence),
    /// Campaign branch applying one semantic edge at its authenticated point.
    CampaignBranch {
        /// Parent-configuration/opportunity branch point.
        branch_point: BranchPointId,
        /// Semantic domain/value edge.
        edge: BranchEdgeId,
    },
    /// Selection accepted only after exact replay identity checks.
    LockedReplay,
}

impl Canonical for SelectionOrigin {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Default => encoder.u8(0),
            Self::ModelSample(evidence) => {
                encoder.u8(1);
                evidence.encode(encoder);
            }
            Self::CampaignBranch { branch_point, edge } => {
                encoder.u8(2);
                branch_point.encode(encoder);
                edge.encode(encoder);
            }
            Self::LockedReplay => encoder.u8(3),
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        match decoder.u8()? {
            0 => Ok(Self::Default),
            1 => ModelSampleEvidence::decode(decoder).map(Self::ModelSample),
            2 => Ok(Self::CampaignBranch {
                branch_point: BranchPointId::decode(decoder)?,
                edge: BranchEdgeId::decode(decoder)?,
            }),
            3 => Ok(Self::LockedReplay),
            tag => Err(CampaignCodecError::UnknownTag {
                kind: "selection-origin",
                tag,
            }),
        }
    }
}

/// Canonical modeled selection recorded in a scenario schedule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selection {
    schema_version: u32,
    opportunity: ChoiceOpportunityId,
    domain: ChoiceDomainId,
    value: ChoiceValue,
    origin: SelectionOrigin,
}

impl Selection {
    /// Derives the semantic edge for an exact branch point, domain semantics,
    /// and legal value.
    ///
    /// The derivation is pure and does not establish that the semantic domain
    /// belongs to a particular exact domain record. Owners must authenticate
    /// that exact-to-semantic binding before using the result.
    #[must_use]
    pub fn campaign_edge_id(
        branch_point: BranchPointId,
        domain: ChoiceDomainSemanticId,
        value: &ChoiceValue,
    ) -> BranchEdgeId {
        derive_branch_edge(branch_point, domain, value)
    }

    /// Builds a selection after validating its value against the supplied domain.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the supplied domain identity or value
    /// disagrees with the opportunity.
    pub fn new(
        opportunity: &ChoiceOpportunity,
        domain: &ChoiceDomain,
        value: ChoiceValue,
        origin: SelectionOrigin,
    ) -> Result<Self, CampaignCodecError> {
        if domain.id()? != opportunity.domain() || !domain.contains(&value) {
            return Err(CampaignCodecError::InvalidValue {
                reason: "selection value or domain disagrees with its opportunity",
            });
        }
        match origin {
            SelectionOrigin::Default if value != *opportunity.default() => {
                return Err(CampaignCodecError::InvalidValue {
                    reason: "default selection does not equal the opportunity default",
                });
            }
            SelectionOrigin::ModelSample(_) | SelectionOrigin::CampaignBranch { .. } => {
                return Err(CampaignCodecError::InvalidValue {
                    reason: "selection origin requires its evidence-validating constructor",
                });
            }
            _ => {}
        }
        Ok(Self {
            schema_version: SELECTION_SCHEMA_VERSION,
            opportunity: opportunity.id()?,
            domain: domain.id()?,
            value,
            origin,
        })
    }

    /// Builds a model-sampled selection after checking exact draw provenance.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the model identity, value/domain, or
    /// deterministic draw mapping is invalid.
    pub fn new_model_sample(
        opportunity: &ChoiceOpportunity,
        domain: &ChoiceDomain,
        value: ChoiceValue,
        evidence: ModelSampleEvidence,
        verifier: &dyn ModelSampleVerifier,
    ) -> Result<Self, CampaignCodecError> {
        if opportunity.model_prior() != Some(evidence.model())
            || !verifier.verifies(evidence, &value)
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "model-sample evidence does not reproduce the selected value",
            });
        }
        Self::new_with_validated_origin(
            opportunity,
            domain,
            value,
            SelectionOrigin::ModelSample(evidence),
        )
    }

    /// Builds a campaign-branch selection and derives its semantic edge.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the value/domain disagrees with the
    /// opportunity or the stored envelope exceeds a limit.
    pub fn new_campaign_branch(
        opportunity: &ChoiceOpportunity,
        domain: &ChoiceDomain,
        value: ChoiceValue,
        branch_point: BranchPointId,
    ) -> Result<Self, CampaignCodecError> {
        let edge = Self::campaign_edge_id(branch_point, domain.semantic_id(), &value);
        Self::new_with_validated_origin(
            opportunity,
            domain,
            value,
            SelectionOrigin::CampaignBranch { branch_point, edge },
        )
    }

    fn new_with_validated_origin(
        opportunity: &ChoiceOpportunity,
        domain: &ChoiceDomain,
        value: ChoiceValue,
        origin: SelectionOrigin,
    ) -> Result<Self, CampaignCodecError> {
        if domain.id()? != opportunity.domain() || !domain.contains(&value) {
            return Err(CampaignCodecError::InvalidValue {
                reason: "selection value or domain disagrees with its opportunity",
            });
        }
        Ok(Self {
            schema_version: SELECTION_SCHEMA_VERSION,
            opportunity: opportunity.id()?,
            domain: domain.id()?,
            value,
            origin,
        })
    }

    /// Returns the stable runtime opportunity identity.
    #[must_use]
    pub const fn opportunity(&self) -> ChoiceOpportunityId {
        self.opportunity
    }

    /// Returns the exact effective domain identity checked at replay.
    #[must_use]
    pub const fn domain(&self) -> ChoiceDomainId {
        self.domain
    }

    /// Returns the concrete legal value.
    #[must_use]
    pub fn value(&self) -> &ChoiceValue {
        &self.value
    }

    /// Returns the modeled delivery mechanism and its provenance.
    #[must_use]
    pub const fn origin(&self) -> SelectionOrigin {
        self.origin
    }

    /// Returns strict schedule-envelope bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes one strict canonical selection envelope.
    ///
    /// This is the language-neutral conversion boundary used by execution
    /// schedules. Callers must still resolve the named opportunity and domain
    /// and invoke the appropriate replay validator before applying the value.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, noncanonical, invalid, or oversized input.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        codec::decode(bytes)
    }

    /// Revalidates opportunity identity, domain digest, and value during replay.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when replay reconstructs another
    /// opportunity/domain or the value is no longer legal.
    pub fn validate_replay(
        &self,
        opportunity: &ChoiceOpportunity,
        domain: &ChoiceDomain,
    ) -> Result<(), CampaignCodecError> {
        validate_base_replay(self, opportunity, domain)?;
        match self.origin {
            SelectionOrigin::Default if self.value != *opportunity.default() => {
                return Err(CampaignCodecError::InvalidValue {
                    reason: "selection replay default provenance mismatch",
                });
            }
            SelectionOrigin::ModelSample(_) | SelectionOrigin::CampaignBranch { .. } => {
                return Err(CampaignCodecError::InvalidValue {
                    reason: "selection replay requires origin-specific evidence validation",
                });
            }
            _ => {}
        }
        Ok(())
    }

    /// Classifies a base replay identity or domain mismatch.
    ///
    /// The classifier evaluates the same four predicates and in the same order
    /// as [`Self::validate_replay`] and [`Self::validate_branch_replay`]. It
    /// deliberately excludes origin-specific provenance checks.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when either replayed object identity
    /// cannot be constructed.
    pub fn replay_mismatch(
        &self,
        opportunity: &ChoiceOpportunity,
        domain: &ChoiceDomain,
    ) -> Result<Option<SelectionReplayMismatch>, CampaignCodecError> {
        let Some(kind) = selection_replay_mismatch_kind(self, opportunity, domain)? else {
            return Ok(None);
        };
        let replayed_opportunity = opportunity.id()?;
        let replayed_domain = domain.id()?;
        let value_in_replayed_domain = domain.contains(&self.value);

        Ok(Some(SelectionReplayMismatch {
            kind,
            expected_opportunity: self.opportunity,
            replayed_opportunity,
            expected_domain: self.domain,
            replayed_domain,
            replayed_opportunity_domain: opportunity.domain(),
            value_in_replayed_domain,
        }))
    }

    /// Revalidates a model-sampled selection with the named pure model.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for base replay drift or invalid model
    /// identity/draw mapping.
    pub fn validate_model_replay(
        &self,
        opportunity: &ChoiceOpportunity,
        domain: &ChoiceDomain,
        verifier: &dyn ModelSampleVerifier,
    ) -> Result<(), CampaignCodecError> {
        validate_base_replay(self, opportunity, domain)?;
        let SelectionOrigin::ModelSample(evidence) = self.origin else {
            return Err(CampaignCodecError::InvalidValue {
                reason: "selection is not model-sampled",
            });
        };
        if opportunity.model_prior() != Some(evidence.model())
            || !verifier.verifies(evidence, &self.value)
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "selection replay model provenance mismatch",
            });
        }
        Ok(())
    }

    /// Revalidates a branch selection against its branch-point identity.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for base replay drift or an edge mismatch.
    pub fn validate_branch_replay(
        &self,
        opportunity: &ChoiceOpportunity,
        domain: &ChoiceDomain,
        branch_point: BranchPointId,
    ) -> Result<(), CampaignCodecError> {
        validate_base_replay(self, opportunity, domain)?;
        let SelectionOrigin::CampaignBranch {
            branch_point: stored_point,
            edge,
        } = self.origin
        else {
            return Err(CampaignCodecError::InvalidValue {
                reason: "selection is not a campaign branch",
            });
        };
        if stored_point != branch_point
            || edge != derive_branch_edge(branch_point, domain.semantic_id(), &self.value)
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "selection branch edge does not match its point/domain/value",
            });
        }
        Ok(())
    }

    /// Revalidates cross-object identity, legality, and self-contained origin data.
    ///
    /// Model samples additionally require [`Selection::validate_model_replay`]
    /// with the model implementation before execution.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for reference drift, an illegal value,
    /// incorrect default/model identity, or an invalid branch edge.
    pub fn validate_resolved_references(
        &self,
        opportunity: &ChoiceOpportunity,
        domain: &ChoiceDomain,
    ) -> Result<(), CampaignCodecError> {
        validate_base_replay(self, opportunity, domain)?;
        match self.origin {
            SelectionOrigin::Default if self.value != *opportunity.default() => {
                Err(CampaignCodecError::InvalidValue {
                    reason: "selection default provenance mismatch",
                })
            }
            SelectionOrigin::ModelSample(evidence)
                if opportunity.model_prior() != Some(evidence.model()) =>
            {
                Err(CampaignCodecError::InvalidValue {
                    reason: "selection model identity mismatch",
                })
            }
            SelectionOrigin::CampaignBranch { branch_point, edge }
                if edge != derive_branch_edge(branch_point, domain.semantic_id(), &self.value) =>
            {
                Err(CampaignCodecError::InvalidValue {
                    reason: "selection branch edge mismatch",
                })
            }
            _ => Ok(()),
        }
    }

    /// Returns the content-derived selection identity.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if canonical envelope construction fails.
    pub fn id(&self) -> Result<SelectionId, CampaignCodecError> {
        let envelope = crate::ObjectEnvelope::for_record(
            crate::CampaignRecordKind::Selection,
            crate::object::content_children(self.content_children())?,
            self.canonical_bytes(),
        )?;
        SelectionId::from_content_id(envelope.content_id())
    }

    pub(crate) fn content_children(
        &self,
    ) -> Vec<(&'static str, crucible_store::content_store::ContentId)> {
        vec![
            ("opportunity", self.opportunity.content_id()),
            ("domain", self.domain.content_id()),
        ]
    }
}

impl Canonical for Selection {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.opportunity.encode(encoder);
        self.domain.encode(encoder);
        self.value.encode(encoder);
        self.origin.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        if u32::decode(decoder)? != SELECTION_SCHEMA_VERSION {
            return Err(CampaignCodecError::InvalidValue {
                reason: "unsupported selection schema version",
            });
        }
        Ok(Self {
            schema_version: SELECTION_SCHEMA_VERSION,
            opportunity: ChoiceOpportunityId::decode(decoder)?,
            domain: ChoiceDomainId::decode(decoder)?,
            value: ChoiceValue::decode(decoder)?,
            origin: SelectionOrigin::decode(decoder)?,
        })
    }
}

fn validate_base_replay(
    selection: &Selection,
    opportunity: &ChoiceOpportunity,
    domain: &ChoiceDomain,
) -> Result<(), CampaignCodecError> {
    if selection_replay_mismatch_kind(selection, opportunity, domain)?.is_some() {
        return Err(CampaignCodecError::InvalidValue {
            reason: "selection replay identity or domain mismatch",
        });
    }
    Ok(())
}

fn selection_replay_mismatch_kind(
    selection: &Selection,
    opportunity: &ChoiceOpportunity,
    domain: &ChoiceDomain,
) -> Result<Option<SelectionReplayMismatchKind>, CampaignCodecError> {
    if selection.opportunity != opportunity.id()? {
        return Ok(Some(SelectionReplayMismatchKind::OpportunityIdentity));
    }
    if selection.domain != domain.id()? {
        return Ok(Some(SelectionReplayMismatchKind::DomainIdentity));
    }
    if selection.domain != opportunity.domain() {
        return Ok(Some(SelectionReplayMismatchKind::OpportunityDomain));
    }
    if !domain.contains(&selection.value) {
        return Ok(Some(SelectionReplayMismatchKind::ValueOutsideDomain));
    }
    Ok(None)
}

fn derive_branch_edge(
    branch_point: BranchPointId,
    domain: ChoiceDomainSemanticId,
    value: &ChoiceValue,
) -> BranchEdgeId {
    let mut encoder = Encoder::new();
    branch_point.encode(&mut encoder);
    Canonical::encode(&domain, &mut encoder);
    value.encode(&mut encoder);
    BranchEdgeId::from_hash(CampaignHash::derive(
        "crucible.branch-edge.v1",
        &encoder.finish(),
    ))
}
