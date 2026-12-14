//! Stable runtime choice coordinates and choice opportunities.

use crate::choice::domain::{ChoiceDomain, ChoiceValue};
use crate::codec::{self, Canonical, Decoder, Encoder};
use crate::policy::{MAX_IDENTIFIER_BYTES, validate_identifier};
use crate::{
    BranchPointId, CampaignCodecError, CampaignHash, ChoiceClassId, ChoiceDomainId,
    ChoiceDomainSemanticId, ChoiceOpportunityId, ChoiceOpportunitySemanticId, ConfigurationId,
    ProbabilityModelId, ScenarioDefId, SelectableId, SelectableSemanticId,
};

use super::declaration::{ChoiceSource, SelectableDeclaration};

const OPPORTUNITY_SCHEMA_VERSION: u32 = 1;

/// Stable modeled coordinate of one dynamic choice occurrence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChoiceCoordinate {
    /// Scenario scheduler or signal-fault coordinate identity.
    pub scheduler: CampaignHash,
    /// Producer-specific semantic operation or phase identity.
    pub producer: CampaignHash,
}

impl Canonical for ChoiceCoordinate {
    fn encode(&self, encoder: &mut Encoder) {
        self.scheduler.encode(encoder);
        self.producer.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        Ok(Self {
            scheduler: CampaignHash::decode(decoder)?,
            producer: CampaignHash::decode(decoder)?,
        })
    }
}

/// Stable runtime occurrence of one selectable declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChoiceOpportunity {
    schema_version: u32,
    scenario: ScenarioDefId,
    class: ChoiceClassId,
    source: ChoiceSource,
    declaration: SelectableId,
    declaration_semantics: SelectableSemanticId,
    domain: ChoiceDomainId,
    domain_semantics: ChoiceDomainSemanticId,
    coordinate: ChoiceCoordinate,
    instance: String,
    default: ChoiceValue,
    model_prior: Option<ProbabilityModelId>,
}

impl ChoiceOpportunity {
    /// Returns strict canonical runtime-opportunity bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes one canonical runtime opportunity body.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the bytes are noncanonical, exceed
    /// a field bound, or carry an unsupported schema version.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        codec::decode(bytes)
    }

    /// Builds a validated stable runtime opportunity and optional narrowed offer.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when declaration identity/source/default
    /// mismatches, the offer widens the declaration, or the instance key is
    /// invalid.
    pub fn new(
        scenario: ScenarioDefId,
        declaration: &SelectableDeclaration,
        offered_domain: &ChoiceDomain,
        coordinate: ChoiceCoordinate,
        instance: impl Into<String>,
        model_prior: Option<ProbabilityModelId>,
    ) -> Result<Self, CampaignCodecError> {
        let instance = instance.into();
        validate_identifier(&instance, "choice instance key is invalid")?;
        if !offered_domain.is_subset_of(declaration.domain()) {
            return Err(CampaignCodecError::InvalidValue {
                reason: "runtime choice offer widens or changes its declaration domain",
            });
        }
        if !offered_domain.contains(declaration.default()) {
            return Err(CampaignCodecError::InvalidValue {
                reason: "runtime choice offer excludes its declared default",
            });
        }
        Ok(Self {
            schema_version: OPPORTUNITY_SCHEMA_VERSION,
            scenario,
            class: declaration.class_id(),
            source: declaration.source().clone(),
            declaration: declaration.id()?,
            declaration_semantics: declaration.semantic_id(),
            domain: offered_domain.id()?,
            domain_semantics: offered_domain.semantic_id(),
            coordinate,
            instance,
            default: declaration.default().clone(),
            model_prior,
        })
    }

    /// Returns the scenario in which this occurrence exists.
    #[must_use]
    pub const fn scenario(&self) -> ScenarioDefId {
        self.scenario
    }

    /// Returns the equivalence class used for policy matching and statistics.
    #[must_use]
    pub const fn class(&self) -> ChoiceClassId {
        self.class
    }

    /// Returns the producer contract copied from the declaration.
    #[must_use]
    pub const fn source(&self) -> &ChoiceSource {
        &self.source
    }

    /// Returns the immutable selectable declaration identity.
    #[must_use]
    pub const fn declaration(&self) -> SelectableId {
        self.declaration
    }

    /// Returns the presentation-independent declaration identity.
    #[must_use]
    pub const fn declaration_semantics(&self) -> SelectableSemanticId {
        self.declaration_semantics
    }

    /// Returns the effective narrowed domain identity.
    #[must_use]
    pub const fn domain(&self) -> ChoiceDomainId {
        self.domain
    }

    /// Returns the presentation-independent effective-domain identity.
    #[must_use]
    pub const fn domain_semantics(&self) -> ChoiceDomainSemanticId {
        self.domain_semantics
    }

    /// Returns the stable scheduler and producer coordinate.
    #[must_use]
    pub const fn coordinate(&self) -> ChoiceCoordinate {
        self.coordinate
    }

    /// Returns the producer-defined stable instance key.
    #[must_use]
    pub fn instance(&self) -> &str {
        &self.instance
    }

    /// Returns the presentation-independent runtime-opportunity identity.
    #[must_use]
    pub fn semantic_id(&self) -> ChoiceOpportunitySemanticId {
        let mut encoder = Encoder::new();
        self.schema_version.encode(&mut encoder);
        self.scenario.encode(&mut encoder);
        self.class.encode(&mut encoder);
        self.source.encode(&mut encoder);
        self.declaration_semantics.encode(&mut encoder);
        self.domain_semantics.encode(&mut encoder);
        self.coordinate.encode(&mut encoder);
        self.instance.encode(&mut encoder);
        self.default.encode(&mut encoder);
        self.model_prior.encode(&mut encoder);
        ChoiceOpportunitySemanticId::from_hash(CampaignHash::derive(
            "crucible.choice-opportunity-semantics.v1",
            &encoder.finish(),
        ))
    }

    /// Derives the semantic branch point beneath `parent`.
    #[must_use]
    pub fn branch_point_id(&self, parent: ConfigurationId) -> BranchPointId {
        Self::branch_point_id_for_semantics(parent, self.semantic_id())
    }

    /// Derives the branch point when only pinned opportunity semantics are available.
    pub(crate) fn branch_point_id_for_semantics(
        parent: ConfigurationId,
        opportunity: ChoiceOpportunitySemanticId,
    ) -> BranchPointId {
        let mut encoder = Encoder::new();
        parent.encode(&mut encoder);
        opportunity.encode(&mut encoder);
        BranchPointId::from_hash(CampaignHash::derive(
            "crucible.branch-point.v1",
            &encoder.finish(),
        ))
    }

    /// Revalidates the exact and semantic declaration/domain references.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when either referenced object or any
    /// copied semantic field disagrees with this opportunity.
    pub fn validate_references(
        &self,
        declaration: &SelectableDeclaration,
        domain: &ChoiceDomain,
    ) -> Result<(), CampaignCodecError> {
        if self.declaration != declaration.id()?
            || self.declaration_semantics != declaration.semantic_id()
            || self.class != declaration.class_id()
            || &self.source != declaration.source()
            || &self.default != declaration.default()
            || self.domain != domain.id()?
            || self.domain_semantics != domain.semantic_id()
            || !domain.is_subset_of(declaration.domain())
            || !domain.contains(declaration.default())
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "choice opportunity disagrees with its referenced declaration or domain",
            });
        }
        Ok(())
    }

    /// Derives a compact digest of fields copied from referenced choice records.
    pub(crate) fn reference_contract_hash(&self) -> CampaignHash {
        let mut encoder = Encoder::new();
        self.declaration_semantics.encode(&mut encoder);
        self.class.encode(&mut encoder);
        self.source.encode(&mut encoder);
        self.default.encode(&mut encoder);
        self.domain_semantics.encode(&mut encoder);
        CampaignHash::derive(
            "crucible.choice-opportunity-reference-contract.v1",
            &encoder.finish(),
        )
    }

    /// Returns the stable opportunity identity.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if canonical envelope construction fails.
    pub fn id(&self) -> Result<ChoiceOpportunityId, CampaignCodecError> {
        let envelope = crate::ObjectEnvelope::for_record(
            crate::CampaignRecordKind::ChoiceOpportunity,
            crate::object::content_children(self.content_children())?,
            codec::encode(self),
        )?;
        ChoiceOpportunityId::from_content_id(envelope.content_id())
    }

    pub(crate) fn content_children(
        &self,
    ) -> Vec<(&'static str, crucible_store::content_store::ContentId)> {
        vec![
            ("declaration", self.declaration.content_id()),
            ("domain", self.domain.content_id()),
        ]
    }

    /// Returns the declared default value.
    #[must_use]
    pub fn default(&self) -> &ChoiceValue {
        &self.default
    }

    /// Returns the optional modeled distribution identity.
    #[must_use]
    pub const fn model_prior(&self) -> Option<ProbabilityModelId> {
        self.model_prior
    }
}

impl Canonical for ChoiceOpportunity {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.scenario.encode(encoder);
        self.class.encode(encoder);
        self.source.encode(encoder);
        self.declaration.encode(encoder);
        self.declaration_semantics.encode(encoder);
        self.domain.encode(encoder);
        self.domain_semantics.encode(encoder);
        self.coordinate.encode(encoder);
        self.instance.encode(encoder);
        self.default.encode(encoder);
        self.model_prior.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        if u32::decode(decoder)? != OPPORTUNITY_SCHEMA_VERSION {
            return Err(CampaignCodecError::InvalidValue {
                reason: "unsupported choice-opportunity schema version",
            });
        }
        let opportunity = Self {
            schema_version: OPPORTUNITY_SCHEMA_VERSION,
            scenario: ScenarioDefId::decode(decoder)?,
            class: ChoiceClassId::decode(decoder)?,
            source: ChoiceSource::decode(decoder)?,
            declaration: SelectableId::decode(decoder)?,
            declaration_semantics: SelectableSemanticId::decode(decoder)?,
            domain: ChoiceDomainId::decode(decoder)?,
            domain_semantics: ChoiceDomainSemanticId::decode(decoder)?,
            coordinate: ChoiceCoordinate::decode(decoder)?,
            instance: decoder.string_bounded(MAX_IDENTIFIER_BYTES, "choice-instance-key-bytes")?,
            default: ChoiceValue::decode(decoder)?,
            model_prior: Option::decode(decoder)?,
        };
        validate_identifier(&opportunity.instance, "choice instance key is invalid")?;
        Ok(opportunity)
    }
}
