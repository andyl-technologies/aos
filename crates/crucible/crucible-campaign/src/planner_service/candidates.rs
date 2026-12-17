//! Statistical draw bases, search candidates, and PUCT ranking payloads.

use super::*;

/// Owner-derived dynamic parent for the next policy-pinned statistical draw.
///
/// The policy fixes the opportunity, domain, distribution, and stop condition.
/// This basis supplies only the parent configuration that cannot be known
/// until an earlier declared draw has produced its canonical observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatisticalRequestBasis {
    coordinate: u64,
    parent: ConfigurationArtifactId,
    configuration: ConfigurationId,
}

impl StatisticalRequestBasis {
    /// Builds the authenticated dynamic basis for one draw coordinate.
    #[must_use]
    pub const fn new(
        coordinate: u64,
        parent: ConfigurationArtifactId,
        configuration: ConfigurationId,
    ) -> Self {
        Self {
            coordinate,
            parent,
            configuration,
        }
    }

    /// Returns the next policy-declared draw coordinate.
    #[must_use]
    pub const fn coordinate(self) -> u64 {
        self.coordinate
    }

    /// Returns the authenticated parent configuration artifact.
    #[must_use]
    pub const fn parent(self) -> ConfigurationArtifactId {
        self.parent
    }

    /// Returns the semantic parent configuration identity.
    #[must_use]
    pub const fn configuration(self) -> ConfigurationId {
        self.configuration
    }
}

impl Canonical for StatisticalRequestBasis {
    fn encode(&self, encoder: &mut Encoder) {
        self.coordinate.encode(encoder);
        self.parent.encode(encoder);
        self.configuration.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        Ok(Self::new(
            u64::decode(decoder)?,
            ConfigurationArtifactId::decode(decoder)?,
            ConfigurationId::decode(decoder)?,
        ))
    }
}

/// Owner-derived dynamic basis for one SMC particle transition.
///
/// The generation and particle are semantic derived state. The exact parent,
/// opportunity, and domain are retained by value so the pure planner can bind
/// its output without repository access. The repository recomputes all of this
/// state before a request is written and again before any returned request is
/// admitted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmcRequestBasis {
    generation: StatisticalGenerationId,
    particle: StatisticalParticleSlot,
    parent: ConfigurationArtifactId,
    configuration: ConfigurationId,
    opportunity: ChoiceOpportunity,
    domain: ChoiceDomain,
}

impl SmcRequestBasis {
    /// Builds one structurally bound SMC planning basis.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the particle is not a post-initial
    /// transition or the opportunity and domain identities disagree.
    pub fn new(
        generation: StatisticalGenerationId,
        particle: StatisticalParticleSlot,
        parent: ConfigurationArtifactId,
        configuration: ConfigurationId,
        opportunity: ChoiceOpportunity,
        domain: ChoiceDomain,
    ) -> Result<Self, CampaignCodecError> {
        if particle.generation() == 0 || opportunity.domain() != domain.id()? {
            return Err(CampaignCodecError::InvalidValue {
                reason: "SMC planner basis is structurally inconsistent",
            });
        }
        Ok(Self {
            generation,
            particle,
            parent,
            configuration,
            opportunity,
            domain,
        })
    }

    /// Returns the owner-recomputed input generation identity.
    #[must_use]
    pub const fn generation(&self) -> StatisticalGenerationId {
        self.generation
    }

    /// Returns the exact particle slot selected for this transition.
    #[must_use]
    pub const fn particle(&self) -> &StatisticalParticleSlot {
        &self.particle
    }

    /// Returns the authenticated parent configuration artifact.
    #[must_use]
    pub const fn parent(&self) -> ConfigurationArtifactId {
        self.parent
    }

    /// Returns the semantic parent configuration identity.
    #[must_use]
    pub const fn configuration(&self) -> ConfigurationId {
        self.configuration
    }

    /// Returns the runtime opportunity selected beneath the particle parent.
    #[must_use]
    pub const fn opportunity(&self) -> &ChoiceOpportunity {
        &self.opportunity
    }

    /// Returns the exact finite runtime domain.
    #[must_use]
    pub const fn domain(&self) -> &ChoiceDomain {
        &self.domain
    }
}

impl Canonical for SmcRequestBasis {
    fn encode(&self, encoder: &mut Encoder) {
        self.generation.encode(encoder);
        self.particle.encode(encoder);
        self.parent.encode(encoder);
        self.configuration.encode(encoder);
        self.opportunity.encode(encoder);
        self.domain.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        Self::new(
            StatisticalGenerationId::decode(decoder)?,
            StatisticalParticleSlot::decode(decoder)?,
            ConfigurationArtifactId::decode(decoder)?,
            ConfigurationId::decode(decoder)?,
            ChoiceOpportunity::decode(decoder)?,
            ChoiceDomain::decode(decoder)?,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PlannerCandidateInput {
    pub(crate) continuation: ContinuationProjection,
    pub(crate) offer: Option<Proposal>,
    pub(crate) branch_request: Option<BranchRequest>,
    pub(crate) guidance: Option<crate::PlannerCandidateGuidance>,
    pub(crate) budget: Option<crate::PlannerCandidateBudget>,
    pub(crate) beam: Option<crate::PlannerBeamCandidate>,
    pub(crate) search: Option<PlannerSearchCandidate>,
}

/// Owner-built order key for one Ready graph-search candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannerSearchCandidate {
    input_view: crate::CampaignViewId,
    policy: crate::CampaignPolicyId,
    position: PlanningScanPosition,
    pub(super) domain: crate::ChoiceDomainId,
    pub(super) domain_semantics: crate::ChoiceDomainSemanticId,
    pub(super) value: crate::ChoiceValue,
    ordinal: u64,
    edge: crate::BranchEdgeId,
    parent_path: crate::BranchPathId,
    path: crate::BranchPathId,
    depth: u64,
}

impl PlannerSearchCandidate {
    /// Builds one path-bound deterministic graph-search order key.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the ordinal or depth is zero or the
    /// edge does not derive from the exact point, domain semantics, and value.
    // crucible-lint: allow rust-allow -- the canonical order key keeps every authenticated identity and ordering field explicit for validation.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        input_view: crate::CampaignViewId,
        policy: crate::CampaignPolicyId,
        position: PlanningScanPosition,
        domain: crate::ChoiceDomainId,
        domain_semantics: crate::ChoiceDomainSemanticId,
        value: crate::ChoiceValue,
        ordinal: u64,
        edge: crate::BranchEdgeId,
        parent_path: crate::BranchPathId,
        path: crate::BranchPathId,
        depth: u64,
    ) -> Result<Self, CampaignCodecError> {
        if ordinal == 0
            || depth == 0
            || edge
                != crate::Selection::campaign_edge_id(
                    position.branch_point(),
                    domain_semantics,
                    &value,
                )
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "planner search candidate has inconsistent edge, depth, or ordinal",
            });
        }
        Ok(Self {
            input_view,
            policy,
            position,
            domain,
            domain_semantics,
            value,
            ordinal,
            edge,
            parent_path,
            path,
            depth,
        })
    }

    /// Returns the served frontier position.
    #[must_use]
    pub const fn position(&self) -> PlanningScanPosition {
        self.position
    }

    /// Returns the exact planning view interpreted by the coordinator.
    #[must_use]
    pub const fn input_view(&self) -> crate::CampaignViewId {
        self.input_view
    }

    /// Returns the active campaign policy interpreted by the coordinator.
    #[must_use]
    pub const fn policy(&self) -> crate::CampaignPolicyId {
        self.policy
    }

    /// Returns the exact retained domain object for the offered value.
    #[must_use]
    pub const fn domain(&self) -> crate::ChoiceDomainId {
        self.domain
    }

    /// Returns the presentation-independent semantics of the retained domain.
    #[must_use]
    pub const fn domain_semantics(&self) -> crate::ChoiceDomainSemanticId {
        self.domain_semantics
    }

    /// Returns the proposed value authenticated by the order key.
    #[must_use]
    pub const fn value(&self) -> &crate::ChoiceValue {
        &self.value
    }

    /// Returns the exact candidate proposal ordinal.
    #[must_use]
    pub const fn ordinal(&self) -> u64 {
        self.ordinal
    }

    /// Returns the prospective semantic edge.
    #[must_use]
    pub const fn edge(&self) -> crate::BranchEdgeId {
        self.edge
    }

    /// Returns the authenticated path of the offered proposal's parent.
    #[must_use]
    pub const fn parent_path(&self) -> crate::BranchPathId {
        self.parent_path
    }

    /// Returns the authenticated prospective root-to-child path.
    #[must_use]
    pub const fn path(&self) -> crate::BranchPathId {
        self.path
    }

    /// Returns the number of semantic edges in the prospective child path.
    #[must_use]
    pub const fn depth(&self) -> u64 {
        self.depth
    }

    pub(super) fn validate_for(
        &self,
        offer: &Proposal,
        request: &PlannerRequest,
    ) -> Result<(), CampaignCodecError> {
        if self.input_view != request.invocation().input_view()
            || self.policy != request.invocation().policy()
            || self.position != PlanningScanPosition::new(offer.branch_point(), offer.request())
            || self.domain != offer.domain()
            || &self.value != offer.value()
            || self.ordinal != offer.ordinal()
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "planner search candidate disagrees with its offered proposal",
            });
        }
        Ok(())
    }

    /// Returns strict canonical record bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes strict canonical record bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for malformed or inconsistent bytes.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        codec::decode(bytes)
    }

    /// Returns the exact content-derived projection identity.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if envelope construction fails.
    pub fn id(&self) -> Result<crate::PlannerSearchCandidateId, CampaignCodecError> {
        crate::PlannerSearchCandidateId::from_content_id(
            ObjectEnvelope::for_record(
                crate::CampaignRecordKind::PlannerSearchCandidate,
                crate::object::content_children(self.content_children())?,
                self.canonical_bytes(),
            )?
            .content_id(),
        )
    }

    pub(crate) fn content_children(&self) -> Vec<(&'static str, ContentId)> {
        vec![
            ("input-view", self.input_view.content_id()),
            ("policy", self.policy.content_id()),
            ("request", self.position.source().content_id()),
            ("domain", self.domain.content_id()),
            ("parent-path", self.parent_path.content_id()),
            ("path", self.path.content_id()),
        ]
    }
}

impl Canonical for PlannerSearchCandidate {
    fn encode(&self, encoder: &mut Encoder) {
        1_u32.encode(encoder);
        self.input_view.encode(encoder);
        self.policy.encode(encoder);
        self.position.encode(encoder);
        self.domain.encode(encoder);
        self.domain_semantics.encode(encoder);
        self.value.encode(encoder);
        self.ordinal.encode(encoder);
        self.edge.encode(encoder);
        self.parent_path.encode(encoder);
        self.path.encode(encoder);
        self.depth.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        if u32::decode(decoder)? != 1 {
            return Err(CampaignCodecError::InvalidValue {
                reason: "unsupported planner search candidate schema version",
            });
        }
        Self::new(
            crate::CampaignViewId::decode(decoder)?,
            crate::CampaignPolicyId::decode(decoder)?,
            PlanningScanPosition::decode(decoder)?,
            crate::ChoiceDomainId::decode(decoder)?,
            crate::ChoiceDomainSemanticId::decode(decoder)?,
            crate::ChoiceValue::decode(decoder)?,
            u64::decode(decoder)?,
            crate::BranchEdgeId::decode(decoder)?,
            crate::BranchPathId::decode(decoder)?,
            crate::BranchPathId::decode(decoder)?,
            u64::decode(decoder)?,
        )
    }
}

/// One validated PUCT candidate in deterministic best-first order.
///
/// The proposal and owner-built guidance remain available for detailed
/// explanation. `score` is recomputed from that guidance and the by-value
/// policy carried by the same [`PlannerRequest`]; it is not a planner-supplied
/// claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannerCandidateRanking {
    pub(super) proposal: Proposal,
    pub(super) guidance: crate::PlannerCandidateGuidance,
    pub(super) score: crate::PuctScore,
}

impl PlannerCandidateRanking {
    /// Returns the exact invocation-bound candidate offer.
    #[must_use]
    pub const fn proposal(&self) -> &Proposal {
        &self.proposal
    }

    /// Returns the owner-built statistics and semantic edge basis.
    #[must_use]
    pub const fn guidance(&self) -> &crate::PlannerCandidateGuidance {
        &self.guidance
    }

    /// Returns the recomputed decomposed fixed-point score.
    #[must_use]
    pub const fn score(&self) -> crate::PuctScore {
        self.score
    }

    /// Compares two candidates in deterministic best-first selection order.
    ///
    /// Passing this method directly to a slice sort places higher scores first,
    /// followed by the canonical smaller-edge and smaller-position tie breaks
    /// used by the packaged planner.
    #[must_use]
    pub fn best_first_cmp(&self, other: &Self) -> Ordering {
        other.selection_cmp(self)
    }

    /// Projects this validated PUCT candidate into a [`crate::GuidedBranchCandidate`]
    /// enriched with optional formal-oracle guidance and semantic coverage state.
    #[must_use]
    pub fn to_guided_candidate(
        &self,
        oracle_guidance: Option<&crate::OracleGuidance>,
        tracker: &crate::SemanticCoverageTracker,
        explicit_seed_id: Option<String>,
    ) -> crate::GuidedBranchCandidate {
        let (prior_abstract_visits, is_novel_semantic_transition) = match oracle_guidance {
            Some(guidance) => (
                tracker.state_visits(&guidance.abstract_state_key),
                tracker.is_novel_transition(guidance),
            ),
            None => (0, false),
        };
        let branch_label = guided_candidate_label(&self.guidance);
        let action_prior_micros = oracle_guidance.map_or(0, |guidance| {
            crate::match_suggested_choice_prior(
                &guidance.suggested_choices,
                self.guidance.value(),
                &branch_label,
            )
        });
        crate::GuidedBranchCandidate {
            configuration_id: ConfigurationId::from_hash(self.guidance.edge().as_hash()),
            branch_label,
            puct: self.score,
            guidance: oracle_guidance.cloned(),
            prior_abstract_visits,
            is_novel_semantic_transition,
            action_prior_micros,
            explicit_seed_id,
        }
    }

    pub(super) fn selection_cmp(&self, other: &Self) -> Ordering {
        compare_puct_selection_basis(
            self.score,
            self.guidance.edge(),
            self.guidance.position(),
            other.score,
            other.guidance.edge(),
            other.guidance.position(),
        )
    }
}

pub(super) fn guided_candidate_label(guidance: &crate::PlannerCandidateGuidance) -> String {
    format!(
        "{}:{}:{}",
        guidance.position().branch_point(),
        guidance.position().source(),
        guidance.ordinal(),
    )
}

pub(crate) fn compare_puct_selection_basis(
    score: crate::PuctScore,
    edge: crate::BranchEdgeId,
    position: PlanningScanPosition,
    other_score: crate::PuctScore,
    other_edge: crate::BranchEdgeId,
    other_position: PlanningScanPosition,
) -> Ordering {
    score
        .total_micros()
        .cmp(&other_score.total_micros())
        .then_with(|| other_edge.cmp(&edge))
        .then_with(|| other_position.cmp(&position))
}
