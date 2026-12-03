//! Snapshot-bound campaign continuation frontier and branch-request queries.

use super::*;

/// Strict request for one current-snapshot page of continuation projections.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryCampaignFrontierRequest {
    schema_version: u32,
    principal: CampaignPrincipal,
    campaign: CampaignName,
    snapshot: CampaignSnapshotId,
    after: Option<BranchRequestId>,
    limit: u32,
}

impl QueryCampaignFrontierRequest {
    /// Builds one bounded snapshot-bound frontier query.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when `limit` is zero or exceeds
    /// [`MAX_CAMPAIGN_FRONTIER_QUERY_PAGE_ITEMS`], or the encoded request exceeds
    /// the service message bound.
    pub fn new(
        principal: CampaignPrincipal,
        campaign: CampaignName,
        snapshot: CampaignSnapshotId,
        after: Option<BranchRequestId>,
        limit: u32,
    ) -> Result<Self, CampaignCodecError> {
        if limit == 0 || limit > MAX_CAMPAIGN_FRONTIER_QUERY_PAGE_ITEMS {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "campaign-frontier-query-page-items",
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
        ensure_message_size(&request, "query-campaign-frontier-request-encoded-bytes")?;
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

    /// Returns the exclusive branch-request cursor.
    #[must_use]
    pub const fn after(&self) -> Option<BranchRequestId> {
        self.after
    }

    /// Returns the maximum continuation count requested for this page.
    #[must_use]
    pub const fn limit(&self) -> u32 {
        self.limit
    }

    /// Returns the digest of every canonical request byte.
    #[must_use]
    pub fn request_digest(&self) -> CampaignHash {
        service_request_digest("query-campaign-frontier", self)
    }

    /// Returns strict canonical component-message bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes one strict bounded frontier query.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for malformed, noncanonical,
    /// unsupported, or oversized input.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        decode_message(bytes, "query-campaign-frontier-request-encoded-bytes")
    }
}

impl Canonical for QueryCampaignFrontierRequest {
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
            Option::<BranchRequestId>::decode(decoder)?,
            u32::decode(decoder)?,
        )
    }
}

/// Request-bound page from the snapshot's authenticated frontier index.
///
/// Authorization grants the complete snapshot metadata and the returned
/// continuation-projection bodies. Branch requests and other object bodies
/// remain separately authorized.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryCampaignFrontierResponse {
    schema_version: u32,
    request_digest: CampaignHash,
    snapshot_body: CampaignSnapshot,
    pub(super) entries: Vec<ContinuationProjection>,
    pub(super) next_after: Option<BranchRequestId>,
}

impl QueryCampaignFrontierResponse {
    /// Builds one frontier response.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the snapshot, page,
    /// typed projection bodies, cursor, limit, or encoded-size contract fails.
    pub fn new(
        request: &QueryCampaignFrontierRequest,
        snapshot_body: CampaignSnapshot,
        entries: Vec<ContinuationProjection>,
        next_after: Option<BranchRequestId>,
    ) -> Result<Self, CampaignCodecError> {
        let response = Self {
            schema_version: CAMPAIGN_SERVICE_SCHEMA_VERSION,
            request_digest: request.request_digest(),
            snapshot_body,
            entries,
            next_after,
        };
        response.validate_body_for(request)?;
        ensure_message_size(&response, "query-campaign-frontier-response-encoded-bytes")?;
        Ok(response)
    }

    /// Returns the authenticated snapshot body, including all root IDs.
    #[must_use]
    pub const fn snapshot_body(&self) -> &CampaignSnapshot {
        &self.snapshot_body
    }

    /// Returns continuation projections in canonical request-ID order.
    #[must_use]
    pub fn entries(&self) -> &[ContinuationProjection] {
        &self.entries
    }

    /// Returns the exclusive cursor for the next page, or `None` at EOF.
    #[must_use]
    pub const fn next_after(&self) -> Option<BranchRequestId> {
        self.next_after
    }

    /// Validates exact request, snapshot, nested index, bodies, and cursor binding.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the response belongs to another
    /// request or differs from either authenticated Merkle proof.
    pub fn validate_for(
        &self,
        request: &QueryCampaignFrontierRequest,
    ) -> Result<(), CampaignCodecError> {
        validate_request_digest(self.request_digest, request.request_digest())?;
        self.validate_body_for(request)
    }

    /// Returns strict canonical component-message bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes one strict bounded frontier response.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for malformed, noncanonical,
    /// unsupported, or oversized input. Use [`Self::validate_for`] before use.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        decode_message(bytes, "query-campaign-frontier-response-encoded-bytes")
    }

    fn validate_body_for(
        &self,
        request: &QueryCampaignFrontierRequest,
    ) -> Result<(), CampaignCodecError> {
        let limit =
            usize::try_from(request.limit()).map_err(|_| CampaignCodecError::LimitExceeded {
                limit: "campaign-frontier-query-page-items",
            })?;
        if self.snapshot_body.id()? != request.snapshot() || self.entries.len() > limit {
            return Err(CampaignCodecError::InvalidValue {
                reason: "campaign frontier response snapshot or page limit mismatch",
            });
        }
        let mut previous = request
            .after()
            .map(crate::repository::frontier_index_order_key);
        for projection in &self.entries {
            projection.id()?;
            let key = crate::repository::frontier_index_order_key(projection.request());
            if previous.is_some_and(|prior| key <= prior) {
                return Err(CampaignCodecError::InvalidValue {
                    reason: "campaign frontier response entries are out of order",
                });
            }
            previous = Some(key);
        }
        if let Some(next_after) = self.next_after
            && (self.entries.len() != limit
                || self.entries.last().map(|projection| projection.request()) != Some(next_after))
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "campaign frontier cursor is inconsistent",
            });
        }
        Ok(())
    }
}

impl Canonical for QueryCampaignFrontierResponse {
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
                usize::try_from(MAX_CAMPAIGN_FRONTIER_QUERY_PAGE_ITEMS).map_err(|_| {
                    CampaignCodecError::LimitExceeded {
                        limit: "campaign-frontier-query-page-items",
                    }
                })?,
                "campaign-query-frontier-items",
                ContinuationProjection::decode,
            )?,
            next_after: Option::<BranchRequestId>::decode(decoder)?,
        };
        ensure_message_size(&response, "query-campaign-frontier-response-encoded-bytes")?;
        Ok(response)
    }
}

/// Strict request for one branch-request body authenticated by the frontier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetCampaignFrontierObjectRequest {
    schema_version: u32,
    principal: CampaignPrincipal,
    campaign: CampaignName,
    snapshot: CampaignSnapshotId,
    request: BranchRequestId,
}

impl GetCampaignFrontierObjectRequest {
    /// Builds one snapshot-bound frontier-object request.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the encoded request exceeds the
    /// service message bound.
    pub fn new(
        principal: CampaignPrincipal,
        campaign: CampaignName,
        snapshot: CampaignSnapshotId,
        request: BranchRequestId,
    ) -> Result<Self, CampaignCodecError> {
        let value = Self {
            schema_version: CAMPAIGN_SERVICE_SCHEMA_VERSION,
            principal,
            campaign,
            snapshot,
            request,
        };
        ensure_message_size(&value, "get-campaign-frontier-object-request-encoded-bytes")?;
        Ok(value)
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

    /// Returns the exact current snapshot that anchors the request.
    #[must_use]
    pub const fn snapshot(&self) -> CampaignSnapshotId {
        self.snapshot
    }

    /// Returns the exact branch request whose body is requested.
    #[must_use]
    pub const fn request(&self) -> BranchRequestId {
        self.request
    }

    /// Returns the digest of every canonical request byte.
    #[must_use]
    pub fn request_digest(&self) -> CampaignHash {
        service_request_digest("get-campaign-frontier-object", self)
    }

    /// Returns strict canonical component-message bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes one strict bounded frontier-object request.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for malformed, noncanonical,
    /// unsupported, or oversized input.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        decode_message(bytes, "get-campaign-frontier-object-request-encoded-bytes")
    }
}

impl Canonical for GetCampaignFrontierObjectRequest {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.principal.encode(encoder);
        self.campaign.encode(encoder);
        self.snapshot.encode(encoder);
        self.request.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        require_service_version(u32::decode(decoder)?)?;
        Self::new(
            CampaignPrincipal::decode(decoder)?,
            CampaignName::decode(decoder)?,
            CampaignSnapshotId::decode(decoder)?,
            BranchRequestId::decode(decoder)?,
        )
    }
}

/// Request-bound branch-request body response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetCampaignFrontierObjectResponse {
    schema_version: u32,
    request_digest: CampaignHash,
    snapshot_body: CampaignSnapshot,
    pub(super) projection: ContinuationProjection,
    pub(super) object: BranchRequest,
}

impl GetCampaignFrontierObjectResponse {
    /// Builds one frontier-object response.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the snapshot, projection,
    /// request body, or encoded-size contract is invalid.
    pub fn new(
        request: &GetCampaignFrontierObjectRequest,
        snapshot_body: CampaignSnapshot,
        projection: ContinuationProjection,
        object: BranchRequest,
    ) -> Result<Self, CampaignCodecError> {
        let response = Self {
            schema_version: CAMPAIGN_SERVICE_SCHEMA_VERSION,
            request_digest: request.request_digest(),
            snapshot_body,
            projection,
            object,
        };
        response.validate_body_for(request)?;
        ensure_message_size(
            &response,
            "get-campaign-frontier-object-response-encoded-bytes",
        )?;
        Ok(response)
    }

    /// Returns the authenticated snapshot body, including every root ID.
    #[must_use]
    pub const fn snapshot_body(&self) -> &CampaignSnapshot {
        &self.snapshot_body
    }

    /// Returns the authenticated current projection for the request.
    #[must_use]
    pub const fn projection(&self) -> ContinuationProjection {
        self.projection
    }

    /// Returns the exact authenticated branch-request body.
    #[must_use]
    pub const fn object(&self) -> &BranchRequest {
        &self.object
    }

    /// Validates exact request, snapshot, nested membership, and body binding.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the response belongs to another
    /// request or either proof, typed identity, or branch point disagrees.
    pub fn validate_for(
        &self,
        request: &GetCampaignFrontierObjectRequest,
    ) -> Result<(), CampaignCodecError> {
        validate_request_digest(self.request_digest, request.request_digest())?;
        self.validate_body_for(request)
    }

    /// Returns strict canonical component-message bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes one strict bounded frontier-object response.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for malformed, noncanonical,
    /// unsupported, or oversized input. Use [`Self::validate_for`] before use.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        decode_message(bytes, "get-campaign-frontier-object-response-encoded-bytes")
    }

    fn validate_body_for(
        &self,
        request: &GetCampaignFrontierObjectRequest,
    ) -> Result<(), CampaignCodecError> {
        if self.snapshot_body.id()? != request.snapshot()
            || self.projection.request() != request.request()
            || self.object.id()? != request.request()
            || self.projection.branch_point() != self.object.branch_point()
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "campaign frontier object response basis mismatch",
            });
        }
        Ok(())
    }
}

impl Canonical for GetCampaignFrontierObjectResponse {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.request_digest.encode(encoder);
        self.snapshot_body.encode(encoder);
        self.projection.encode(encoder);
        self.object.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        require_service_version(u32::decode(decoder)?)?;
        let response = Self {
            schema_version: CAMPAIGN_SERVICE_SCHEMA_VERSION,
            request_digest: CampaignHash::decode(decoder)?,
            snapshot_body: CampaignSnapshot::decode(decoder)?,
            projection: ContinuationProjection::decode(decoder)?,
            object: BranchRequest::decode(decoder)?,
        };
        ensure_message_size(
            &response,
            "get-campaign-frontier-object-response-encoded-bytes",
        )?;
        Ok(response)
    }
}
