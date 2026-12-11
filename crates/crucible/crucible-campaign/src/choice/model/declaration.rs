//! Reusable selectable declarations, producer sources, and choice-class contexts.

use std::collections::BTreeSet;

use crate::choice::domain::{ChoiceDomain, ChoiceValue};
use crate::codec::{self, Canonical, Decoder, Encoder};
use crate::policy::{MAX_IDENTIFIER_BYTES, validate_identifier};
use crate::{CampaignCodecError, CampaignHash, ChoiceClassId, SelectableId, SelectableSemanticId};

const SELECTABLE_SCHEMA_VERSION: u32 = 1;
const MAX_TAGS: usize = 256;

/// Typed producer and consumer class for a choice opportunity.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChoiceSource {
    /// Signal-fault environment adapter opportunity.
    Environment {
        /// Stable adapter implementation identity.
        adapter: String,
        /// Stable typed effect target identity.
        target: CampaignHash,
    },
    /// Reply-bearing guest application opportunity.
    Guest {
        /// Stable scenario node identifier.
        node: String,
        /// Guest choice protocol version.
        protocol_version: u32,
    },
    /// Explicitly explorable deterministic scheduler decision.
    Scheduler {
        /// Stable scheduler producer class.
        producer: String,
    },
    /// Scenario-declared workload input.
    Workload {
        /// Stable workload producer class.
        producer: String,
    },
}

impl ChoiceSource {
    fn validate(&self) -> Result<(), CampaignCodecError> {
        match self {
            Self::Environment { adapter, .. } => {
                validate_identifier(adapter, "environment choice adapter is invalid")
            }
            Self::Guest {
                node,
                protocol_version,
            } => {
                validate_identifier(node, "guest choice node is invalid")?;
                if *protocol_version == 0 {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "guest choice protocol version is zero",
                    });
                }
                Ok(())
            }
            Self::Scheduler { producer } => {
                validate_identifier(producer, "scheduler choice producer is invalid")
            }
            Self::Workload { producer } => {
                validate_identifier(producer, "workload choice producer is invalid")
            }
        }
    }
}

impl Canonical for ChoiceSource {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Environment { adapter, target } => {
                encoder.u8(0);
                adapter.encode(encoder);
                target.encode(encoder);
            }
            Self::Guest {
                node,
                protocol_version,
            } => {
                encoder.u8(1);
                node.encode(encoder);
                protocol_version.encode(encoder);
            }
            Self::Scheduler { producer } => {
                encoder.u8(2);
                producer.encode(encoder);
            }
            Self::Workload { producer } => {
                encoder.u8(3);
                producer.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        let source = match decoder.u8()? {
            0 => Self::Environment {
                adapter: decoder
                    .string_bounded(MAX_IDENTIFIER_BYTES, "environment-adapter-name-bytes")?,
                target: CampaignHash::decode(decoder)?,
            },
            1 => Self::Guest {
                node: decoder.string_bounded(MAX_IDENTIFIER_BYTES, "guest-node-name-bytes")?,
                protocol_version: u32::decode(decoder)?,
            },
            2 => Self::Scheduler {
                producer: decoder
                    .string_bounded(MAX_IDENTIFIER_BYTES, "scheduler-producer-name-bytes")?,
            },
            3 => Self::Workload {
                producer: decoder
                    .string_bounded(MAX_IDENTIFIER_BYTES, "workload-producer-name-bytes")?,
            },
            tag => {
                return Err(CampaignCodecError::UnknownTag {
                    kind: "choice-source",
                    tag,
                });
            }
        };
        source.validate()?;
        Ok(source)
    }
}

/// Stable semantic context shared by equivalent repeated opportunities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChoiceClassContext {
    tags: BTreeSet<String>,
}

impl ChoiceClassContext {
    /// Builds a bounded canonical context-tag set.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for too many or invalid tags.
    pub fn new(tags: BTreeSet<String>) -> Result<Self, CampaignCodecError> {
        if tags.len() > MAX_TAGS {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "choice-class-tag-count",
            });
        }
        for tag in &tags {
            validate_identifier(tag, "choice class tag is invalid")?;
        }
        Ok(Self { tags })
    }

    /// Derives a class identity from a declaration and stable context tags.
    #[must_use]
    pub fn id(&self, declaration_semantics: SelectableSemanticId) -> ChoiceClassId {
        let mut encoder = Encoder::new();
        declaration_semantics.encode(&mut encoder);
        self.encode(&mut encoder);
        ChoiceClassId::from_hash(CampaignHash::derive(
            "crucible.choice-class.v1",
            &encoder.finish(),
        ))
    }

    /// Returns semantic context tags in canonical order.
    #[must_use]
    pub const fn tags(&self) -> &BTreeSet<String> {
        &self.tags
    }
}

impl Canonical for ChoiceClassContext {
    fn encode(&self, encoder: &mut Encoder) {
        self.tags.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        Self::new(
            decoder.set_bounded_by(MAX_TAGS, "choice-class-tag-count", |decoder| {
                decoder.string_bounded(MAX_IDENTIFIER_BYTES, "choice-class-tag-bytes")
            })?,
        )
    }
}

/// Reusable typed selectable declared by a scenario producer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectableDeclaration {
    schema_version: u32,
    name: String,
    source: ChoiceSource,
    domain: ChoiceDomain,
    default: ChoiceValue,
    class_context: ChoiceClassContext,
    semantic_tags: BTreeSet<String>,
    required: bool,
}

impl SelectableDeclaration {
    /// Builds and validates a reusable selectable declaration.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for invalid names, tags, source, or
    /// default value.
    // crucible-lint: allow rust-allow -- this narrowly scoped exception preserves the surrounding typed boundary.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: impl Into<String>,
        source: ChoiceSource,
        domain: ChoiceDomain,
        default: ChoiceValue,
        class_context: ChoiceClassContext,
        semantic_tags: BTreeSet<String>,
        required: bool,
    ) -> Result<Self, CampaignCodecError> {
        let name = name.into();
        validate_identifier(&name, "selectable declaration name is invalid")?;
        source.validate()?;
        if semantic_tags.len() > MAX_TAGS {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "selectable-tag-count",
            });
        }
        for tag in &semantic_tags {
            validate_identifier(tag, "selectable semantic tag is invalid")?;
        }
        if !domain.contains(&default) {
            return Err(CampaignCodecError::InvalidValue {
                reason: "selectable default is outside its domain",
            });
        }
        Ok(Self {
            schema_version: SELECTABLE_SCHEMA_VERSION,
            name,
            source,
            domain,
            default,
            class_context,
            semantic_tags,
            required,
        })
    }

    /// Returns the stable declaration name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the environment or guest producer contract.
    #[must_use]
    pub const fn source(&self) -> &ChoiceSource {
        &self.source
    }

    /// Returns the declared complete legal domain.
    #[must_use]
    pub fn domain(&self) -> &ChoiceDomain {
        &self.domain
    }

    /// Returns the legal default value.
    #[must_use]
    pub fn default(&self) -> &ChoiceValue {
        &self.default
    }

    /// Returns semantic policy-selection tags in canonical order.
    #[must_use]
    pub const fn semantic_tags(&self) -> &BTreeSet<String> {
        &self.semantic_tags
    }

    /// Returns the semantic context used to derive the choice class.
    #[must_use]
    pub const fn class_context(&self) -> &ChoiceClassContext {
        &self.class_context
    }

    /// Returns whether absence of this selectable fails scenario admission.
    #[must_use]
    pub const fn required(&self) -> bool {
        self.required
    }

    /// Returns the domain-separated declaration identity.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if canonical envelope construction fails.
    pub fn id(&self) -> Result<SelectableId, CampaignCodecError> {
        let envelope = crate::ObjectEnvelope::for_record(
            crate::CampaignRecordKind::SelectableDeclaration,
            crate::object::content_children(self.domain.content_children()?)?,
            codec::encode(self),
        )?;
        SelectableId::from_content_id(envelope.content_id())
    }

    /// Returns the choice class shared by equivalent occurrences.
    #[must_use]
    pub fn class_id(&self) -> ChoiceClassId {
        self.class_context.id(self.semantic_id())
    }

    /// Returns the presentation-independent declaration identity.
    #[must_use]
    pub fn semantic_id(&self) -> SelectableSemanticId {
        let mut encoder = Encoder::new();
        self.schema_version.encode(&mut encoder);
        self.name.encode(&mut encoder);
        self.source.encode(&mut encoder);
        self.domain.semantic_id().encode(&mut encoder);
        self.default.encode(&mut encoder);
        self.class_context.encode(&mut encoder);
        self.semantic_tags.encode(&mut encoder);
        self.required.encode(&mut encoder);
        SelectableSemanticId::from_hash(CampaignHash::derive(
            "crucible.selectable-declaration-semantics.v1",
            &encoder.finish(),
        ))
    }

    /// Returns strict canonical declaration bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes strict canonical declaration bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for malformed, noncanonical, oversized,
    /// or invalid input.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        codec::decode(bytes)
    }
}

impl Canonical for SelectableDeclaration {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.name.encode(encoder);
        self.source.encode(encoder);
        self.domain.encode(encoder);
        self.default.encode(encoder);
        self.class_context.encode(encoder);
        self.semantic_tags.encode(encoder);
        self.required.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        if u32::decode(decoder)? != SELECTABLE_SCHEMA_VERSION {
            return Err(CampaignCodecError::InvalidValue {
                reason: "unsupported selectable-declaration schema version",
            });
        }
        Self::new(
            decoder.string_bounded(MAX_IDENTIFIER_BYTES, "selectable-name-bytes")?,
            ChoiceSource::decode(decoder)?,
            ChoiceDomain::decode(decoder)?,
            ChoiceValue::decode(decoder)?,
            ChoiceClassContext::decode(decoder)?,
            decoder.set_bounded_by(MAX_TAGS, "selectable-tag-count", |decoder| {
                decoder.string_bounded(MAX_IDENTIFIER_BYTES, "selectable-tag-bytes")
            })?,
            bool::decode(decoder)?,
        )
    }
}
