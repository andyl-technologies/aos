//! Snapshot-bound campaign finding index and finding-dependency queries.

use super::*;

/// Strict request for one current-snapshot page of canonical findings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryCampaignFindingsRequest {
    schema_version: u32,
    principal: CampaignPrincipal,
    campaign: CampaignName,
    snapshot: CampaignSnapshotId,
    after: Option<CampaignHash>,
    limit: u32,
}

impl QueryCampaignFindingsRequest {
    /// Builds one bounded snapshot-bound finding query.
    ///
    /// `after` is the exclusive signature-index key returned by the preceding
    /// page. The first page uses `None`.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when `limit` is zero or exceeds
    /// [`MAX_CAMPAIGN_FINDING_QUERY_PAGE_ITEMS`], or the encoded request exceeds
    /// the service message bound.
    pub fn new(
        principal: CampaignPrincipal,
        campaign: CampaignName,
        snapshot: CampaignSnapshotId,
        after: Option<CampaignHash>,
        limit: u32,
    ) -> Result<Self, CampaignCodecError> {
        if limit == 0 || limit > MAX_CAMPAIGN_FINDING_QUERY_PAGE_ITEMS {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "campaign-finding-query-page-items",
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
        ensure_message_size(&request, "query-campaign-findings-request-encoded-bytes")?;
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

    /// Returns the exclusive finding signature-index cursor.
    #[must_use]
    pub const fn after(&self) -> Option<CampaignHash> {
        self.after
    }

    /// Returns the maximum finding count requested for this page.
    #[must_use]
    pub const fn limit(&self) -> u32 {
        self.limit
    }

    /// Returns the digest of every canonical request byte.
    #[must_use]
    pub fn request_digest(&self) -> CampaignHash {
        service_request_digest("query-campaign-findings", self)
    }

    /// Returns strict canonical component-message bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes one strict bounded finding query.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for malformed, noncanonical,
    /// unsupported, or oversized input.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        decode_message(bytes, "query-campaign-findings-request-encoded-bytes")
    }
}

impl Canonical for QueryCampaignFindingsRequest {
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
            Option::<CampaignHash>::decode(decoder)?,
            u32::decode(decoder)?,
        )
    }
}

/// Request-bound page from the snapshot's authenticated finding index.
///
/// Authorization grants the complete snapshot metadata and returned canonical
/// finding bodies, including their evidence, reproduction, and exact-pin IDs.
/// The objects named by those IDs remain separately authorized.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryCampaignFindingsResponse {
    schema_version: u32,
    request_digest: CampaignHash,
    snapshot_body: CampaignSnapshot,
    pub(super) entries: Vec<Finding>,
    pub(super) next_after: Option<CampaignHash>,
}

impl QueryCampaignFindingsResponse {
    /// Builds one finding-index response.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the snapshot, finding
    /// identities, signature keys, cursor, limit, or encoded-size contract is
    /// invalid.
    pub fn new(
        request: &QueryCampaignFindingsRequest,
        snapshot_body: CampaignSnapshot,
        entries: Vec<Finding>,
        next_after: Option<CampaignHash>,
    ) -> Result<Self, CampaignCodecError> {
        let response = Self {
            schema_version: CAMPAIGN_SERVICE_SCHEMA_VERSION,
            request_digest: request.request_digest(),
            snapshot_body,
            entries,
            next_after,
        };
        response.validate_body_for(request)?;
        ensure_message_size(&response, "query-campaign-findings-response-encoded-bytes")?;
        Ok(response)
    }

    /// Returns the authenticated snapshot body, including all root IDs.
    #[must_use]
    pub const fn snapshot_body(&self) -> &CampaignSnapshot {
        &self.snapshot_body
    }

    /// Returns complete finding records in canonical signature-key order.
    #[must_use]
    pub fn entries(&self) -> &[Finding] {
        &self.entries
    }

    /// Returns the exclusive signature-index cursor for the next page.
    #[must_use]
    pub const fn next_after(&self) -> Option<CampaignHash> {
        self.next_after
    }

    /// Validates exact request, snapshot, finding bodies, proof, and cursor binding.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the response belongs to another
    /// request or differs from the authenticated findings Merkle proof.
    pub fn validate_for(
        &self,
        request: &QueryCampaignFindingsRequest,
    ) -> Result<(), CampaignCodecError> {
        validate_request_digest(self.request_digest, request.request_digest())?;
        self.validate_body_for(request)
    }

    /// Returns strict canonical component-message bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes one strict bounded finding response.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for malformed, noncanonical,
    /// unsupported, or oversized input. Use [`Self::validate_for`] before use.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        decode_message(bytes, "query-campaign-findings-response-encoded-bytes")
    }

    fn validate_body_for(
        &self,
        request: &QueryCampaignFindingsRequest,
    ) -> Result<(), CampaignCodecError> {
        let limit =
            usize::try_from(request.limit()).map_err(|_| CampaignCodecError::LimitExceeded {
                limit: "campaign-finding-query-page-items",
            })?;
        if self.snapshot_body.id()? != request.snapshot() || self.entries.len() > limit {
            return Err(CampaignCodecError::InvalidValue {
                reason: "campaign findings response snapshot or page limit mismatch",
            });
        }
        let mut previous = request.after();
        for finding in &self.entries {
            finding.id()?;
            let key = crate::repository::finding_signature_key(finding.signature().cluster_key());
            if previous.is_some_and(|prior| key <= prior) {
                return Err(CampaignCodecError::InvalidValue {
                    reason: "campaign findings response entries are out of order",
                });
            }
            previous = Some(key);
        }
        if let Some(next_after) = self.next_after {
            let last_key = self.entries.last().map(|finding| {
                crate::repository::finding_signature_key(finding.signature().cluster_key())
            });
            if self.entries.len() != limit || last_key != Some(next_after) {
                return Err(CampaignCodecError::InvalidValue {
                    reason: "campaign findings cursor is inconsistent",
                });
            }
        }
        Ok(())
    }
}

impl Canonical for QueryCampaignFindingsResponse {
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
                usize::try_from(MAX_CAMPAIGN_FINDING_QUERY_PAGE_ITEMS).map_err(|_| {
                    CampaignCodecError::LimitExceeded {
                        limit: "campaign-finding-query-page-items",
                    }
                })?,
                "campaign-query-finding-items",
                Finding::decode,
            )?,
            next_after: Option::<CampaignHash>::decode(decoder)?,
        };
        ensure_message_size(&response, "query-campaign-findings-response-encoded-bytes")?;
        Ok(response)
    }
}

/// Finding dependency selected for one authenticated body read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CampaignFindingObjectKind {
    /// The representative observation retained by the finding.
    Observation,
    /// The most recent observation in the authenticated occurrence set.
    LatestOccurrence,
    /// The original verified reproduction artifact.
    Reproduction,
    /// The optional verified minimized reproduction artifact.
    MinimizedReproduction,
}

impl Canonical for CampaignFindingObjectKind {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.u8(match self {
            Self::Observation => 0,
            Self::LatestOccurrence => 1,
            Self::Reproduction => 2,
            Self::MinimizedReproduction => 3,
        });
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        match decoder.u8()? {
            0 => Ok(Self::Observation),
            1 => Ok(Self::LatestOccurrence),
            2 => Ok(Self::Reproduction),
            3 => Ok(Self::MinimizedReproduction),
            tag => Err(CampaignCodecError::UnknownTag {
                kind: "campaign-finding-object-kind",
                tag,
            }),
        }
    }
}

/// Typed immutable body named by an authenticated finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CampaignFindingObject {
    /// The representative observation retained by the finding.
    Observation(Observation),
    /// The latest observation in the finding occurrence set.
    LatestOccurrence(Observation),
    /// The original verified reproduction artifact.
    Reproduction(ReproductionArtifact),
    /// The verified minimized reproduction artifact.
    MinimizedReproduction(ReproductionArtifact),
}

impl CampaignFindingObject {
    /// Returns the closed dependency kind carried by this value.
    #[must_use]
    pub const fn kind(&self) -> CampaignFindingObjectKind {
        match self {
            Self::Observation(_) => CampaignFindingObjectKind::Observation,
            Self::LatestOccurrence(_) => CampaignFindingObjectKind::LatestOccurrence,
            Self::Reproduction(_) => CampaignFindingObjectKind::Reproduction,
            Self::MinimizedReproduction(_) => CampaignFindingObjectKind::MinimizedReproduction,
        }
    }
}

impl Canonical for CampaignFindingObject {
    fn encode(&self, encoder: &mut Encoder) {
        self.kind().encode(encoder);
        match self {
            Self::Observation(value) | Self::LatestOccurrence(value) => value.encode(encoder),
            Self::Reproduction(value) | Self::MinimizedReproduction(value) => {
                value.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        match CampaignFindingObjectKind::decode(decoder)? {
            CampaignFindingObjectKind::Observation => {
                Observation::decode(decoder).map(Self::Observation)
            }
            CampaignFindingObjectKind::LatestOccurrence => {
                Observation::decode(decoder).map(Self::LatestOccurrence)
            }
            CampaignFindingObjectKind::Reproduction => {
                ReproductionArtifact::decode(decoder).map(Self::Reproduction)
            }
            CampaignFindingObjectKind::MinimizedReproduction => {
                ReproductionArtifact::decode(decoder).map(Self::MinimizedReproduction)
            }
        }
    }
}

/// Strict request for one dependency of an authenticated finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetCampaignFindingObjectRequest {
    schema_version: u32,
    principal: CampaignPrincipal,
    campaign: CampaignName,
    snapshot: CampaignSnapshotId,
    finding: FindingId,
    kind: CampaignFindingObjectKind,
}

impl GetCampaignFindingObjectRequest {
    /// Builds one snapshot-bound finding-dependency request.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the encoded request exceeds the
    /// service message bound.
    pub fn new(
        principal: CampaignPrincipal,
        campaign: CampaignName,
        snapshot: CampaignSnapshotId,
        finding: FindingId,
        kind: CampaignFindingObjectKind,
    ) -> Result<Self, CampaignCodecError> {
        let request = Self {
            schema_version: CAMPAIGN_SERVICE_SCHEMA_VERSION,
            principal,
            campaign,
            snapshot,
            finding,
            kind,
        };
        ensure_message_size(
            &request,
            "get-campaign-finding-object-request-encoded-bytes",
        )?;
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

    /// Returns the exact current snapshot that anchors the request.
    #[must_use]
    pub const fn snapshot(&self) -> CampaignSnapshotId {
        self.snapshot
    }

    /// Returns the exact finding whose dependency is requested.
    #[must_use]
    pub const fn finding(&self) -> FindingId {
        self.finding
    }

    /// Returns the closed requested dependency kind.
    #[must_use]
    pub const fn kind(&self) -> CampaignFindingObjectKind {
        self.kind
    }

    /// Returns the digest of every canonical request byte.
    #[must_use]
    pub fn request_digest(&self) -> CampaignHash {
        service_request_digest("get-campaign-finding-object", self)
    }

    /// Returns strict canonical component-message bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes one strict bounded finding-dependency request.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for malformed, noncanonical,
    /// unsupported, or oversized input.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        decode_message(bytes, "get-campaign-finding-object-request-encoded-bytes")
    }
}

impl Canonical for GetCampaignFindingObjectRequest {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.principal.encode(encoder);
        self.campaign.encode(encoder);
        self.snapshot.encode(encoder);
        self.finding.encode(encoder);
        self.kind.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        require_service_version(u32::decode(decoder)?)?;
        Self::new(
            CampaignPrincipal::decode(decoder)?,
            CampaignName::decode(decoder)?,
            CampaignSnapshotId::decode(decoder)?,
            FindingId::decode(decoder)?,
            CampaignFindingObjectKind::decode(decoder)?,
        )
    }
}

/// Request-bound finding dependency response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetCampaignFindingObjectResponse {
    schema_version: u32,
    request_digest: CampaignHash,
    snapshot_body: CampaignSnapshot,
    finding: Finding,
    pub(super) object: CampaignFindingObject,
}

impl GetCampaignFindingObjectResponse {
    /// Builds one finding-dependency response.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the snapshot,
    /// dependency identity, semantic basis, or encoded-size contract is invalid.
    pub fn new(
        request: &GetCampaignFindingObjectRequest,
        snapshot_body: CampaignSnapshot,
        finding: Finding,
        object: CampaignFindingObject,
    ) -> Result<Self, CampaignCodecError> {
        let response = Self {
            schema_version: CAMPAIGN_SERVICE_SCHEMA_VERSION,
            request_digest: request.request_digest(),
            snapshot_body,
            finding,
            object,
        };
        response.validate_body_for(request)?;
        ensure_message_size(
            &response,
            "get-campaign-finding-object-response-encoded-bytes",
        )?;
        Ok(response)
    }

    /// Returns the authenticated snapshot body, including every root ID.
    #[must_use]
    pub const fn snapshot_body(&self) -> &CampaignSnapshot {
        &self.snapshot_body
    }

    /// Returns the complete authenticated finding body.
    #[must_use]
    pub const fn finding(&self) -> &Finding {
        &self.finding
    }

    /// Returns the exact authenticated finding dependency.
    #[must_use]
    pub const fn object(&self) -> &CampaignFindingObject {
        &self.object
    }

    /// Validates exact request, snapshot, finding membership, and dependency binding.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the response belongs to another
    /// request or the proof, typed identity, or finding dependency disagrees.
    pub fn validate_for(
        &self,
        request: &GetCampaignFindingObjectRequest,
    ) -> Result<(), CampaignCodecError> {
        validate_request_digest(self.request_digest, request.request_digest())?;
        self.validate_body_for(request)
    }

    /// Returns strict canonical component-message bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes one strict bounded finding-dependency response.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for malformed, noncanonical,
    /// unsupported, or oversized input. Use [`Self::validate_for`] before use.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        decode_message(bytes, "get-campaign-finding-object-response-encoded-bytes")
    }

    fn validate_body_for(
        &self,
        request: &GetCampaignFindingObjectRequest,
    ) -> Result<(), CampaignCodecError> {
        if self.snapshot_body.id()? != request.snapshot()
            || self.finding.id()? != request.finding()
            || self.object.kind() != request.kind()
            || !finding_object_matches(&self.finding, &self.object)?
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "campaign finding object response basis mismatch",
            });
        }
        Ok(())
    }
}

impl Canonical for GetCampaignFindingObjectResponse {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.request_digest.encode(encoder);
        self.snapshot_body.encode(encoder);
        self.finding.encode(encoder);
        self.object.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        require_service_version(u32::decode(decoder)?)?;
        let response = Self {
            schema_version: CAMPAIGN_SERVICE_SCHEMA_VERSION,
            request_digest: CampaignHash::decode(decoder)?,
            snapshot_body: CampaignSnapshot::decode(decoder)?,
            finding: Finding::decode(decoder)?,
            object: CampaignFindingObject::decode(decoder)?,
        };
        ensure_message_size(
            &response,
            "get-campaign-finding-object-response-encoded-bytes",
        )?;
        Ok(response)
    }
}

fn finding_object_matches(
    finding: &Finding,
    object: &CampaignFindingObject,
) -> Result<bool, CampaignCodecError> {
    match object {
        CampaignFindingObject::Observation(value) => Ok(value.id()? == finding.observation()),
        CampaignFindingObject::LatestOccurrence(value) => {
            Ok(value.id()? == finding.latest_occurrence())
        }
        CampaignFindingObject::Reproduction(value) => Ok(value.id()? == finding.reproduction()
            && value.finding_fingerprint() == finding.signature().fingerprint()),
        CampaignFindingObject::MinimizedReproduction(value) => Ok(finding.minimized()
            == Some(value.id()?)
            && value.finding_fingerprint() == finding.signature().fingerprint()),
    }
}
