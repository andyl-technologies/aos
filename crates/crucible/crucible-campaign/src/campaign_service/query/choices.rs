//! Snapshot-bound campaign choice index and choice-dependency queries.

use super::*;

/// One choice opportunity admitted into the authenticated campaign graph.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CampaignChoiceEntry {
    opportunity: ChoiceOpportunityId,
}

impl CampaignChoiceEntry {
    /// Builds one choice-index entry.
    #[must_use]
    pub const fn new(opportunity: ChoiceOpportunityId) -> Self {
        Self { opportunity }
    }

    /// Returns the content-addressed choice opportunity.
    #[must_use]
    pub const fn opportunity(self) -> ChoiceOpportunityId {
        self.opportunity
    }

    /// Returns the nested choice-index key for this opportunity.
    #[must_use]
    pub fn index_key(self) -> CampaignHash {
        crate::repository::choice_index_order_key(self.opportunity)
    }

    /// Returns the graph key that anchors the nested choice-index root.
    #[must_use]
    pub fn index_anchor_key() -> CampaignHash {
        crate::repository::choice_index_anchor_key()
    }

    /// Returns the graph key used to fetch the exact opportunity body.
    #[must_use]
    pub fn graph_key(self) -> CampaignHash {
        crate::repository::authoritative_choice_key(self.opportunity)
    }
}

impl Canonical for CampaignChoiceEntry {
    fn encode(&self, encoder: &mut Encoder) {
        self.opportunity.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        Ok(Self::new(ChoiceOpportunityId::decode(decoder)?))
    }
}

/// Strict request for one current-snapshot page of discovered choices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryCampaignChoicesRequest {
    schema_version: u32,
    principal: CampaignPrincipal,
    campaign: CampaignName,
    snapshot: CampaignSnapshotId,
    after: Option<ChoiceOpportunityId>,
    limit: u32,
}

impl QueryCampaignChoicesRequest {
    /// Builds one bounded snapshot-bound choice query.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when `limit` is zero or exceeds
    /// [`MAX_CAMPAIGN_CHOICE_QUERY_PAGE_ITEMS`], or when the encoded request exceeds
    /// the service message bound.
    pub fn new(
        principal: CampaignPrincipal,
        campaign: CampaignName,
        snapshot: CampaignSnapshotId,
        after: Option<ChoiceOpportunityId>,
        limit: u32,
    ) -> Result<Self, CampaignCodecError> {
        if limit == 0 || limit > MAX_CAMPAIGN_CHOICE_QUERY_PAGE_ITEMS {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "campaign-choice-query-page-items",
            });
        }
        let request = Self {
            schema_version: CAMPAIGN_SERVICE_SCHEMA_VERSION,
            principal,
            campaign,
            snapshot,
            after,
            limit,
        };
        ensure_message_size(&request, "query-campaign-choices-request-encoded-bytes")?;
        Ok(request)
    }

    /// Returns the authenticated operational principal.
    #[must_use]
    pub const fn principal(&self) -> &CampaignPrincipal {
        &self.principal
    }

    /// Returns the canonical campaign name.
    #[must_use]
    pub const fn campaign(&self) -> &CampaignName {
        &self.campaign
    }

    /// Returns the exact current snapshot that anchors this query.
    #[must_use]
    pub const fn snapshot(&self) -> CampaignSnapshotId {
        self.snapshot
    }

    /// Returns the exclusive choice-opportunity cursor.
    #[must_use]
    pub const fn after(&self) -> Option<ChoiceOpportunityId> {
        self.after
    }

    /// Returns the maximum entries requested for this page.
    #[must_use]
    pub const fn limit(&self) -> u32 {
        self.limit
    }

    /// Returns the digest of every canonical request byte.
    #[must_use]
    pub fn request_digest(&self) -> CampaignHash {
        service_request_digest("query-campaign-choices", self)
    }

    /// Returns strict canonical component-message bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes one strict bounded choice query.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for malformed, noncanonical,
    /// unsupported, or oversized input.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        decode_message(bytes, "query-campaign-choices-request-encoded-bytes")
    }
}

impl Canonical for QueryCampaignChoicesRequest {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.principal.encode(encoder);
        self.campaign.encode(encoder);
        self.snapshot.encode(encoder);
        self.after.encode(encoder);
        self.limit.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        require_service_version(u32::decode(decoder)?)?;
        Self::new(
            CampaignPrincipal::decode(decoder)?,
            CampaignName::decode(decoder)?,
            CampaignSnapshotId::decode(decoder)?,
            Option::<ChoiceOpportunityId>::decode(decoder)?,
            u32::decode(decoder)?,
        )
    }
}

/// Request-bound page from the snapshot's authenticated choice index.
///
/// Authorization for this response grants visibility of every root ID, parent,
/// lineage, policy, and transition in the snapshot body. Choice and dependency
/// bodies remain separately authorized.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryCampaignChoicesResponse {
    schema_version: u32,
    request_digest: CampaignHash,
    snapshot_body: CampaignSnapshot,
    pub(super) entries: Vec<CampaignChoiceEntry>,
    pub(super) next_after: Option<ChoiceOpportunityId>,
}

impl QueryCampaignChoicesResponse {
    /// Builds one choice-index response.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the snapshot,
    /// page entries, cursor, limit, or encoded-size contract is invalid.
    pub fn new(
        request: &QueryCampaignChoicesRequest,
        snapshot_body: CampaignSnapshot,
        entries: Vec<CampaignChoiceEntry>,
        next_after: Option<ChoiceOpportunityId>,
    ) -> Result<Self, CampaignCodecError> {
        let response = Self {
            schema_version: CAMPAIGN_SERVICE_SCHEMA_VERSION,
            request_digest: request.request_digest(),
            snapshot_body,
            entries,
            next_after,
        };
        response.validate_body_for(request)?;
        ensure_message_size(&response, "query-campaign-choices-response-encoded-bytes")?;
        Ok(response)
    }

    /// Returns the authenticated snapshot body, including all snapshot root IDs.
    #[must_use]
    pub const fn snapshot_body(&self) -> &CampaignSnapshot {
        &self.snapshot_body
    }

    /// Returns discovered choice IDs in canonical content-ID order.
    #[must_use]
    pub fn entries(&self) -> &[CampaignChoiceEntry] {
        &self.entries
    }

    /// Returns the exclusive cursor for the next page, or `None` at EOF.
    #[must_use]
    pub const fn next_after(&self) -> Option<ChoiceOpportunityId> {
        self.next_after
    }

    /// Validates exact request, snapshot, nested index, page, and cursor binding.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the response belongs to another
    /// request or differs from either authenticated Merkle proof.
    pub fn validate_for(
        &self,
        request: &QueryCampaignChoicesRequest,
    ) -> Result<(), CampaignCodecError> {
        validate_request_digest(self.request_digest, request.request_digest())?;
        self.validate_body_for(request)
    }

    /// Returns strict canonical component-message bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes one strict bounded choice response.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for malformed, noncanonical,
    /// unsupported, or oversized input. Use [`Self::validate_for`] before use.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        decode_message(bytes, "query-campaign-choices-response-encoded-bytes")
    }

    fn validate_body_for(
        &self,
        request: &QueryCampaignChoicesRequest,
    ) -> Result<(), CampaignCodecError> {
        let limit =
            usize::try_from(request.limit()).map_err(|_| CampaignCodecError::LimitExceeded {
                limit: "campaign-choice-query-page-items",
            })?;
        if self.snapshot_body.id()? != request.snapshot() || self.entries.len() > limit {
            return Err(CampaignCodecError::InvalidValue {
                reason: "campaign choices response snapshot or page limit mismatch",
            });
        }
        let mut previous = request
            .after()
            .map(crate::repository::choice_index_order_key);
        for entry in &self.entries {
            let key = crate::repository::choice_index_order_key(entry.opportunity());
            if previous.is_some_and(|prior| key <= prior) {
                return Err(CampaignCodecError::InvalidValue {
                    reason: "campaign choices response entries are out of order",
                });
            }
            previous = Some(key);
        }
        if let Some(next_after) = self.next_after
            && (self.entries.len() != limit
                || self.entries.last().map(|entry| entry.opportunity()) != Some(next_after))
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "campaign choices response cursor is inconsistent",
            });
        }
        Ok(())
    }
}

impl Canonical for QueryCampaignChoicesResponse {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.request_digest.encode(encoder);
        self.snapshot_body.encode(encoder);
        self.entries.encode(encoder);
        self.next_after.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        require_service_version(u32::decode(decoder)?)?;
        let response = Self {
            schema_version: CAMPAIGN_SERVICE_SCHEMA_VERSION,
            request_digest: CampaignHash::decode(decoder)?,
            snapshot_body: CampaignSnapshot::decode(decoder)?,
            entries: decoder.sequence_bounded(
                usize::try_from(MAX_CAMPAIGN_CHOICE_QUERY_PAGE_ITEMS).map_err(|_| {
                    CampaignCodecError::LimitExceeded {
                        limit: "campaign-choice-query-page-items",
                    }
                })?,
                "campaign-query-choice-items",
                CampaignChoiceEntry::decode,
            )?,
            next_after: Option::<ChoiceOpportunityId>::decode(decoder)?,
        };
        ensure_message_size(&response, "query-campaign-choices-response-encoded-bytes")?;
        Ok(response)
    }
}

/// Choice-opportunity dependency selected for an authenticated body read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CampaignChoiceObjectKind {
    /// The reusable selectable declaration named by the opportunity.
    Declaration,
    /// The exact effective domain named by the opportunity.
    Domain,
}

impl Canonical for CampaignChoiceObjectKind {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.u8(match self {
            Self::Declaration => 0,
            Self::Domain => 1,
        });
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        match decoder.u8()? {
            0 => Ok(Self::Declaration),
            1 => Ok(Self::Domain),
            tag => Err(CampaignCodecError::UnknownTag {
                kind: "campaign-choice-object-kind",
                tag,
            }),
        }
    }
}

/// Typed immutable body named by an authenticated choice opportunity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CampaignChoiceObject {
    /// The opportunity's reusable selectable declaration.
    Declaration(SelectableDeclaration),
    /// The opportunity's exact effective domain.
    Domain(ChoiceDomain),
}

impl CampaignChoiceObject {
    /// Returns the closed dependency kind carried by this value.
    #[must_use]
    pub const fn kind(&self) -> CampaignChoiceObjectKind {
        match self {
            Self::Declaration(_) => CampaignChoiceObjectKind::Declaration,
            Self::Domain(_) => CampaignChoiceObjectKind::Domain,
        }
    }
}

impl Canonical for CampaignChoiceObject {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Declaration(value) => {
                CampaignChoiceObjectKind::Declaration.encode(encoder);
                value.encode(encoder);
            }
            Self::Domain(value) => {
                CampaignChoiceObjectKind::Domain.encode(encoder);
                value.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        match CampaignChoiceObjectKind::decode(decoder)? {
            CampaignChoiceObjectKind::Declaration => {
                SelectableDeclaration::decode(decoder).map(Self::Declaration)
            }
            CampaignChoiceObjectKind::Domain => ChoiceDomain::decode(decoder).map(Self::Domain),
        }
    }
}

/// Strict request for one dependency of an authenticated choice opportunity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetCampaignChoiceObjectRequest {
    schema_version: u32,
    principal: CampaignPrincipal,
    campaign: CampaignName,
    snapshot: CampaignSnapshotId,
    opportunity: ChoiceOpportunityId,
    kind: CampaignChoiceObjectKind,
}

impl GetCampaignChoiceObjectRequest {
    /// Builds one snapshot-bound choice-dependency request.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the encoded request exceeds the
    /// service message bound.
    pub fn new(
        principal: CampaignPrincipal,
        campaign: CampaignName,
        snapshot: CampaignSnapshotId,
        opportunity: ChoiceOpportunityId,
        kind: CampaignChoiceObjectKind,
    ) -> Result<Self, CampaignCodecError> {
        let request = Self {
            schema_version: CAMPAIGN_SERVICE_SCHEMA_VERSION,
            principal,
            campaign,
            snapshot,
            opportunity,
            kind,
        };
        ensure_message_size(&request, "get-campaign-choice-object-request-encoded-bytes")?;
        Ok(request)
    }

    /// Returns the authenticated operational principal.
    #[must_use]
    pub const fn principal(&self) -> &CampaignPrincipal {
        &self.principal
    }

    /// Returns the canonical campaign name.
    #[must_use]
    pub const fn campaign(&self) -> &CampaignName {
        &self.campaign
    }

    /// Returns the exact named-history snapshot that anchors the opportunity.
    #[must_use]
    pub const fn snapshot(&self) -> CampaignSnapshotId {
        self.snapshot
    }

    /// Returns the exact opportunity that names the requested body.
    #[must_use]
    pub const fn opportunity(&self) -> ChoiceOpportunityId {
        self.opportunity
    }

    /// Returns the requested closed dependency kind.
    #[must_use]
    pub const fn kind(&self) -> CampaignChoiceObjectKind {
        self.kind
    }

    /// Returns the digest of every canonical request byte.
    #[must_use]
    pub fn request_digest(&self) -> CampaignHash {
        service_request_digest("get-campaign-choice-object", self)
    }

    /// Returns strict canonical component-message bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes one strict bounded choice-dependency request.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for malformed, noncanonical,
    /// unsupported, or oversized input.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        decode_message(bytes, "get-campaign-choice-object-request-encoded-bytes")
    }
}

impl Canonical for GetCampaignChoiceObjectRequest {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.principal.encode(encoder);
        self.campaign.encode(encoder);
        self.snapshot.encode(encoder);
        self.opportunity.encode(encoder);
        self.kind.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        require_service_version(u32::decode(decoder)?)?;
        Self::new(
            CampaignPrincipal::decode(decoder)?,
            CampaignName::decode(decoder)?,
            CampaignSnapshotId::decode(decoder)?,
            ChoiceOpportunityId::decode(decoder)?,
            CampaignChoiceObjectKind::decode(decoder)?,
        )
    }
}

/// Request-bound choice dependency response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetCampaignChoiceObjectResponse {
    schema_version: u32,
    request_digest: CampaignHash,
    snapshot_body: CampaignSnapshot,
    opportunity: ChoiceOpportunity,
    pub(super) object: CampaignChoiceObject,
}

impl GetCampaignChoiceObjectResponse {
    /// Builds one choice-dependency response.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the snapshot, opportunity,
    /// dependency kind or identity, or encoded-size contract is invalid.
    pub fn new(
        request: &GetCampaignChoiceObjectRequest,
        snapshot_body: CampaignSnapshot,
        opportunity: ChoiceOpportunity,
        object: CampaignChoiceObject,
    ) -> Result<Self, CampaignCodecError> {
        let response = Self {
            schema_version: CAMPAIGN_SERVICE_SCHEMA_VERSION,
            request_digest: request.request_digest(),
            snapshot_body,
            opportunity,
            object,
        };
        response.validate_body_for(request)?;
        ensure_message_size(
            &response,
            "get-campaign-choice-object-response-encoded-bytes",
        )?;
        Ok(response)
    }

    /// Returns the authenticated snapshot body, including every root ID.
    #[must_use]
    pub const fn snapshot_body(&self) -> &CampaignSnapshot {
        &self.snapshot_body
    }

    /// Returns the exact opportunity that names the dependency.
    #[must_use]
    pub const fn opportunity(&self) -> &ChoiceOpportunity {
        &self.opportunity
    }

    /// Returns the exact typed dependency body.
    #[must_use]
    pub const fn object(&self) -> &CampaignChoiceObject {
        &self.object
    }

    /// Validates exact request, snapshot, opportunity, proof, and dependency binding.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the response belongs to another
    /// request or the dependency is not named by the authenticated opportunity.
    pub fn validate_for(
        &self,
        request: &GetCampaignChoiceObjectRequest,
    ) -> Result<(), CampaignCodecError> {
        validate_request_digest(self.request_digest, request.request_digest())?;
        self.validate_body_for(request)
    }

    /// Returns strict canonical component-message bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes one strict bounded choice-dependency response.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for malformed, noncanonical,
    /// unsupported, or oversized input. Use [`Self::validate_for`] before use.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        decode_message(bytes, "get-campaign-choice-object-response-encoded-bytes")
    }

    fn validate_body_for(
        &self,
        request: &GetCampaignChoiceObjectRequest,
    ) -> Result<(), CampaignCodecError> {
        if self.snapshot_body.id()? != request.snapshot()
            || self.opportunity.id()? != request.opportunity()
            || self.object.kind() != request.kind()
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "campaign choice object response basis mismatch",
            });
        }
        let matches_reference = match &self.object {
            CampaignChoiceObject::Declaration(value) => {
                self.opportunity.declaration() == value.id()?
            }
            CampaignChoiceObject::Domain(value) => self.opportunity.domain() == value.id()?,
        };
        if !matches_reference {
            return Err(CampaignCodecError::InvalidValue {
                reason: "campaign choice object is not named by the opportunity",
            });
        }
        Ok(())
    }
}

impl Canonical for GetCampaignChoiceObjectResponse {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.request_digest.encode(encoder);
        self.snapshot_body.encode(encoder);
        self.opportunity.encode(encoder);
        self.object.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        require_service_version(u32::decode(decoder)?)?;
        let response = Self {
            schema_version: CAMPAIGN_SERVICE_SCHEMA_VERSION,
            request_digest: CampaignHash::decode(decoder)?,
            snapshot_body: CampaignSnapshot::decode(decoder)?,
            opportunity: ChoiceOpportunity::decode(decoder)?,
            object: CampaignChoiceObject::decode(decoder)?,
        };
        ensure_message_size(
            &response,
            "get-campaign-choice-object-response-encoded-bytes",
        )?;
        Ok(response)
    }
}
