//! Canonical survivor-rule, ranking-disposition, explanation, and selection records.

use super::*;

/// Primary deterministic ranking method for one survivor barrier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RankingMethod {
    /// Retains the nondominated frontier, truncating it by scalar reward.
    ParetoTopK,
    /// Orders exact components lexicographically in policy name order.
    Lexicographic,
    /// Orders the exact weighted scalar reward.
    WeightedTopK,
}

impl Canonical for RankingMethod {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.u8(match self {
            Self::ParetoTopK => 0,
            Self::Lexicographic => 1,
            Self::WeightedTopK => 2,
        });
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        match decoder.u8()? {
            0 => Ok(Self::ParetoTopK),
            1 => Ok(Self::Lexicographic),
            2 => Ok(Self::WeightedTopK),
            tag => Err(CampaignCodecError::UnknownTag {
                kind: "ranking-method",
                tag,
            }),
        }
    }
}

/// Exact ranking and fairness capacity rule retained with one decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SurvivorRule {
    method: RankingMethod,
    pub(super) keep: u32,
    pub(super) novelty_reserve: u32,
    pub(super) breadth_first_reserve: u32,
}

impl SurvivorRule {
    /// Builds one nonempty bounded survivor rule.
    ///
    /// # Errors
    ///
    /// Returns an error when reserves exceed the retained survivor count.
    pub fn new(
        method: RankingMethod,
        keep: u32,
        novelty_reserve: u32,
        breadth_first_reserve: u32,
    ) -> Result<Self, CampaignCodecError> {
        if keep == 0
            || novelty_reserve
                .checked_add(breadth_first_reserve)
                .is_none_or(|reserved| reserved > keep)
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "survivor count and fairness reserves are inconsistent",
            });
        }
        Ok(Self {
            method,
            keep,
            novelty_reserve,
            breadth_first_reserve,
        })
    }

    /// Returns the primary ranking method.
    #[must_use]
    pub const fn method(self) -> RankingMethod {
        self.method
    }

    /// Returns the maximum selected configurations.
    #[must_use]
    pub const fn keep(self) -> u32 {
        self.keep
    }

    /// Returns slots reserved for highest novelty score.
    #[must_use]
    pub const fn novelty_reserve(self) -> u32 {
        self.novelty_reserve
    }

    /// Returns slots reserved for earliest breadth ordinal.
    #[must_use]
    pub const fn breadth_first_reserve(self) -> u32 {
        self.breadth_first_reserve
    }
}

impl Canonical for SurvivorRule {
    fn encode(&self, encoder: &mut Encoder) {
        self.method.encode(encoder);
        self.keep.encode(encoder);
        self.novelty_reserve.encode(encoder);
        self.breadth_first_reserve.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        Self::new(
            RankingMethod::decode(decoder)?,
            u32::decode(decoder)?,
            u32::decode(decoder)?,
            u32::decode(decoder)?,
        )
    }
}

/// One evaluated observation plus exact fairness inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RankingCandidate {
    pub(super) evaluation: ObjectiveEvaluation,
    pub(super) novelty_score: u64,
    pub(super) breadth_ordinal: u64,
}

impl RankingCandidate {
    /// Builds one ranking candidate from an exact evaluation and fairness basis.
    #[must_use]
    pub const fn new(
        evaluation: ObjectiveEvaluation,
        novelty_score: u64,
        breadth_ordinal: u64,
    ) -> Self {
        Self {
            evaluation,
            novelty_score,
            breadth_ordinal,
        }
    }

    /// Returns the objective evaluation.
    #[must_use]
    pub const fn evaluation(&self) -> &ObjectiveEvaluation {
        &self.evaluation
    }

    /// Returns the exact novelty score supplied by the canonical guidance projection.
    #[must_use]
    pub const fn novelty_score(&self) -> u64 {
        self.novelty_score
    }

    /// Returns the exact breadth-first ordinal.
    #[must_use]
    pub const fn breadth_ordinal(&self) -> u64 {
        self.breadth_ordinal
    }
}

/// Stable reason one candidate was selected or excluded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RankingDisposition {
    /// Selected by the primary objective order.
    SelectedObjective,
    /// Selected by the novelty reserve.
    SelectedNovelty,
    /// Selected by the breadth-first reserve.
    SelectedBreadthFirst,
    /// Excluded by objective admissibility filters.
    Filtered(BTreeSet<ObjectiveRejection>),
    /// Excluded from the Pareto frontier by one canonical dominator.
    ParetoDominated(ObjectiveEvaluationId),
    /// Eligible but beyond the retained rank or reserve capacity.
    RankPruned,
}

impl Canonical for RankingDisposition {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::SelectedObjective => encoder.u8(0),
            Self::SelectedNovelty => encoder.u8(1),
            Self::SelectedBreadthFirst => encoder.u8(2),
            Self::Filtered(rejections) => {
                encoder.u8(3);
                rejections.encode(encoder);
            }
            Self::ParetoDominated(evaluation) => {
                encoder.u8(4);
                evaluation.encode(encoder);
            }
            Self::RankPruned => encoder.u8(5),
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        match decoder.u8()? {
            0 => Ok(Self::SelectedObjective),
            1 => Ok(Self::SelectedNovelty),
            2 => Ok(Self::SelectedBreadthFirst),
            3 => Ok(Self::Filtered(decoder.set_bounded_by(
                crate::policy::MAX_POLICY_ENTRIES,
                "ranking-filter-rejection-count",
                ObjectiveRejection::decode,
            )?)),
            4 => Ok(Self::ParetoDominated(ObjectiveEvaluationId::decode(
                decoder,
            )?)),
            5 => Ok(Self::RankPruned),
            tag => Err(CampaignCodecError::UnknownTag {
                kind: "ranking-disposition",
                tag,
            }),
        }
    }
}

/// Deterministic explanation for one considered objective evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RankingExplanation {
    evaluation: ObjectiveEvaluationId,
    disposition: RankingDisposition,
    primary_rank: Option<u32>,
    novelty_score: u64,
    breadth_ordinal: u64,
}

impl RankingExplanation {
    pub(super) fn new(
        evaluation: ObjectiveEvaluationId,
        disposition: RankingDisposition,
        primary_rank: Option<u32>,
        novelty_score: u64,
        breadth_ordinal: u64,
    ) -> Result<Self, CampaignCodecError> {
        Self::from_validated_parts(
            evaluation,
            disposition,
            primary_rank,
            novelty_score,
            breadth_ordinal,
        )
    }

    fn from_validated_parts(
        evaluation: ObjectiveEvaluationId,
        disposition: RankingDisposition,
        primary_rank: Option<u32>,
        novelty_score: u64,
        breadth_ordinal: u64,
    ) -> Result<Self, CampaignCodecError> {
        let value = Self {
            evaluation,
            disposition,
            primary_rank,
            novelty_score,
            breadth_ordinal,
        };
        codec::ensure_encoded_size(
            &value,
            MAX_OBJECTIVE_RECORD_BYTES,
            "ranking-explanation-encoded-bytes",
        )?;
        Ok(value)
    }

    /// Returns the explained evaluation.
    #[must_use]
    pub const fn evaluation(&self) -> ObjectiveEvaluationId {
        self.evaluation
    }

    /// Returns the exact retained disposition.
    #[must_use]
    pub const fn disposition(&self) -> &RankingDisposition {
        &self.disposition
    }

    /// Returns the zero-based primary rank when the candidate entered that order.
    #[must_use]
    pub const fn primary_rank(&self) -> Option<u32> {
        self.primary_rank
    }

    /// Returns the retained novelty score.
    #[must_use]
    pub const fn novelty_score(&self) -> u64 {
        self.novelty_score
    }

    /// Returns the retained breadth-first ordinal.
    #[must_use]
    pub const fn breadth_ordinal(&self) -> u64 {
        self.breadth_ordinal
    }

    /// Returns strict canonical bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes strict canonical bytes.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, noncanonical, or oversized input.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        if bytes.len() > MAX_OBJECTIVE_RECORD_BYTES {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "ranking-explanation-encoded-bytes",
            });
        }
        codec::decode(bytes)
    }

    /// Returns the content-addressed explanation identity.
    ///
    /// # Errors
    ///
    /// Returns an error if envelope construction fails.
    pub fn id(&self) -> Result<RankingExplanationId, CampaignCodecError> {
        RankingExplanationId::from_content_id(
            crate::ObjectEnvelope::for_record_versioned(
                crate::CampaignRecordKind::RankingExplanation,
                OBJECTIVE_SCHEMA_VERSION,
                crate::object::content_children(self.content_children())?,
                self.canonical_bytes(),
            )?
            .content_id(),
        )
    }

    pub(crate) fn content_children(&self) -> Vec<(String, ContentId)> {
        let mut children = vec![("evaluation".to_owned(), self.evaluation.content_id())];
        if let RankingDisposition::ParetoDominated(dominator) = self.disposition {
            children.push(("dominator".to_owned(), dominator.content_id()));
        }
        children
    }

    pub(crate) const fn schema_version(&self) -> u32 {
        OBJECTIVE_SCHEMA_VERSION
    }
}

impl Canonical for RankingExplanation {
    fn encode(&self, encoder: &mut Encoder) {
        OBJECTIVE_SCHEMA_VERSION.encode(encoder);
        self.evaluation.encode(encoder);
        self.disposition.encode(encoder);
        self.primary_rank.encode(encoder);
        self.novelty_score.encode(encoder);
        self.breadth_ordinal.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        if u32::decode(decoder)? != OBJECTIVE_SCHEMA_VERSION {
            return Err(CampaignCodecError::InvalidValue {
                reason: "unsupported ranking-explanation schema version",
            });
        }
        Self::from_validated_parts(
            ObjectiveEvaluationId::decode(decoder)?,
            RankingDisposition::decode(decoder)?,
            Option::decode(decoder)?,
            u64::decode(decoder)?,
            u64::decode(decoder)?,
        )
    }
}

/// Canonical bounded survivor decision over one exact considered set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SurvivorSelection {
    schema_version: u32,
    policy: CampaignPolicyId,
    rule: SurvivorRule,
    considered: BTreeMap<ConfigurationId, ObjectiveEvaluationId>,
    selected: BTreeSet<ConfigurationId>,
    explanations: BTreeMap<ConfigurationId, RankingExplanationId>,
}

impl SurvivorSelection {
    pub(super) fn new(
        policy: CampaignPolicyId,
        rule: SurvivorRule,
        considered: BTreeMap<ConfigurationId, ObjectiveEvaluationId>,
        selected: BTreeSet<ConfigurationId>,
        explanations: BTreeMap<ConfigurationId, RankingExplanationId>,
    ) -> Result<Self, CampaignCodecError> {
        if considered.is_empty() || considered.len() > MAX_SURVIVOR_CANDIDATES {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "survivor-candidate-count",
            });
        }
        if selected.len() > rule.keep as usize
            || selected
                .iter()
                .any(|configuration| !considered.contains_key(configuration))
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "survivor selected set is inconsistent with considered evaluations",
            });
        }
        if explanations.keys().ne(considered.keys()) {
            return Err(CampaignCodecError::InvalidValue {
                reason: "survivor explanations do not cover the considered set exactly",
            });
        }
        let value = Self {
            schema_version: RECORD_SCHEMA_VERSION,
            policy,
            rule,
            considered,
            selected,
            explanations,
        };
        codec::ensure_encoded_size(
            &value,
            MAX_SURVIVOR_SELECTION_BYTES,
            "survivor-selection-encoded-bytes",
        )?;
        Ok(value)
    }

    /// Returns the exact policy revision.
    #[must_use]
    pub const fn policy(&self) -> CampaignPolicyId {
        self.policy
    }

    /// Returns the exact ranking and reserve rule.
    #[must_use]
    pub const fn rule(&self) -> SurvivorRule {
        self.rule
    }

    /// Returns all considered evaluations keyed by configuration identity.
    #[must_use]
    pub const fn considered(&self) -> &BTreeMap<ConfigurationId, ObjectiveEvaluationId> {
        &self.considered
    }

    /// Returns the selected configuration identities.
    #[must_use]
    pub const fn selected(&self) -> &BTreeSet<ConfigurationId> {
        &self.selected
    }

    /// Returns one explanation for every considered configuration.
    #[must_use]
    pub const fn explanations(&self) -> &BTreeMap<ConfigurationId, RankingExplanationId> {
        &self.explanations
    }

    /// Returns strict canonical bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes strict canonical bytes.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, noncanonical, inconsistent, or oversized input.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        if bytes.len() > MAX_SURVIVOR_SELECTION_BYTES {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "survivor-selection-encoded-bytes",
            });
        }
        codec::decode(bytes)
    }

    /// Returns the content-addressed survivor-decision identity.
    ///
    /// # Errors
    ///
    /// Returns an error if envelope construction fails.
    pub fn id(&self) -> Result<SurvivorSelectionId, CampaignCodecError> {
        SurvivorSelectionId::from_content_id(
            crate::ObjectEnvelope::for_record(
                crate::CampaignRecordKind::SurvivorSelection,
                crate::object::content_children(self.content_children())?,
                self.canonical_bytes(),
            )?
            .content_id(),
        )
    }

    pub(crate) fn content_children(&self) -> Vec<(String, ContentId)> {
        let mut children = vec![("policy".to_owned(), self.policy.content_id())];
        children.extend(
            self.considered
                .values()
                .enumerate()
                .map(|(index, evaluation)| {
                    (format!("evaluation.{index:04x}"), evaluation.content_id())
                }),
        );
        children.extend(
            self.explanations
                .values()
                .enumerate()
                .map(|(index, explanation)| {
                    (format!("explanation.{index:04x}"), explanation.content_id())
                }),
        );
        children
    }
}

impl Canonical for SurvivorSelection {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.policy.encode(encoder);
        self.rule.encode(encoder);
        self.considered.encode(encoder);
        self.selected.encode(encoder);
        self.explanations.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        require_schema(u32::decode(decoder)?)?;
        Self::new(
            CampaignPolicyId::decode(decoder)?,
            SurvivorRule::decode(decoder)?,
            decoder.map_bounded(MAX_SURVIVOR_CANDIDATES, "survivor-candidate-count")?,
            decoder.set_bounded(MAX_SURVIVOR_CANDIDATES, "survivor-selected-count")?,
            decoder.map_bounded(MAX_SURVIVOR_CANDIDATES, "survivor-explanation-count")?,
        )
    }
}

/// Complete immutable result of one survivor-ranking operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SurvivorSelectionBundle {
    pub(super) evaluations: BTreeMap<ConfigurationId, ObjectiveEvaluation>,
    pub(super) explanations: BTreeMap<ConfigurationId, RankingExplanation>,
    pub(super) selection: SurvivorSelection,
}

impl SurvivorSelectionBundle {
    /// Returns every considered evaluation.
    #[must_use]
    pub const fn evaluations(&self) -> &BTreeMap<ConfigurationId, ObjectiveEvaluation> {
        &self.evaluations
    }

    /// Returns every deterministic explanation.
    #[must_use]
    pub const fn explanations(&self) -> &BTreeMap<ConfigurationId, RankingExplanation> {
        &self.explanations
    }

    /// Returns the survivor selection binding all records.
    #[must_use]
    pub const fn selection(&self) -> &SurvivorSelection {
        &self.selection
    }
}
