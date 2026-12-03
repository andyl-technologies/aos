//! Campaign service authorization and operational failure types.

use super::*;

/// Stable fail-closed authorization failure.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum CampaignAuthorizationError {
    /// The authenticated principal lacks the requested capability.
    #[error("campaign service principal is not authorized")]
    Unauthorized,
    /// The authorization backend could not make a definitive decision.
    #[error("campaign service authorization is unavailable")]
    Unavailable,
}

/// Stable language-neutral failure returned by a campaign service.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum CampaignServiceFailure {
    /// The authenticated principal lacks the requested capability.
    #[error("campaign service principal is not authorized")]
    Unauthorized,
    /// The authorization backend could not make a definitive decision.
    #[error("campaign service authorization is unavailable")]
    AuthorizationUnavailable,
    /// The named campaign does not exist.
    #[error("campaign was not found")]
    NotFound,
    /// The requested create operation names an existing campaign.
    #[error("campaign already exists")]
    AlreadyExists,
    /// The supplied semantic snapshot is not the current head.
    #[error("campaign request used stale snapshot {expected}; current snapshot is {current}")]
    Stale {
        /// Snapshot supplied by the caller.
        expected: CampaignSnapshotId,
        /// Current authoritative snapshot.
        current: CampaignSnapshotId,
    },
    /// An idempotency key was reused for different canonical input.
    #[error("campaign command id was reused with another request")]
    CommandReuse,
    /// A concurrent transaction changed the authoritative campaign ref.
    #[error("campaign changed during the request")]
    ConcurrentUpdate,
    /// The requested lifecycle action is illegal from the current state.
    #[error("campaign action is invalid from state {state:?}")]
    InvalidTransition {
        /// State that rejected the lifecycle action.
        state: CampaignState,
    },
    /// Canonical request bytes or semantic input were invalid.
    #[error("campaign request is invalid")]
    InvalidRequest,
    /// A required storage tier denied access.
    #[error("campaign storage access is unauthorized")]
    BackendUnauthorized,
    /// A configured storage or service resource ceiling was exhausted.
    #[error("campaign service resource capacity is exhausted")]
    ResourceExhausted,
    /// Required campaign data or an operational backend is temporarily unavailable.
    #[error("campaign service is temporarily unavailable")]
    Unavailable,
    /// Authenticated repository state violated an internal invariant.
    #[error("campaign repository integrity validation failed")]
    IntegrityFailure,
    /// A service peer violated the versioned framing or response contract.
    #[error("campaign service protocol or response validation failed")]
    ProtocolViolation,
}

/// Closed caller action derived from one stable campaign-service failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CampaignServiceRetryDisposition {
    /// Retry the same canonical request after bounded backoff or capacity recovery.
    RetryAfterBackoff,
    /// Refresh the authoritative campaign head before constructing a new request.
    RefreshCampaign,
    /// Refresh or correct caller/storage credentials before retrying.
    Reauthenticate,
    /// User or operator intent must resolve the reported state conflict.
    OperatorAction,
    /// Repeating the request cannot succeed without correcting data or software.
    DoNotRetry,
}

impl CampaignServiceFailure {
    /// Returns the language-neutral caller action for this failure.
    #[must_use]
    pub const fn retry_disposition(self) -> CampaignServiceRetryDisposition {
        match self {
            Self::AuthorizationUnavailable | Self::ResourceExhausted | Self::Unavailable => {
                CampaignServiceRetryDisposition::RetryAfterBackoff
            }
            Self::Stale { .. } | Self::ConcurrentUpdate => {
                CampaignServiceRetryDisposition::RefreshCampaign
            }
            Self::Unauthorized | Self::BackendUnauthorized => {
                CampaignServiceRetryDisposition::Reauthenticate
            }
            Self::NotFound | Self::AlreadyExists | Self::InvalidTransition { .. } => {
                CampaignServiceRetryDisposition::OperatorAction
            }
            Self::CommandReuse
            | Self::InvalidRequest
            | Self::IntegrityFailure
            | Self::ProtocolViolation => CampaignServiceRetryDisposition::DoNotRetry,
        }
    }

    /// Validates that this failure is meaningful for `CreateCampaign`.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for a read- or mutation-only failure.
    pub fn validate_for_create_campaign(self) -> Result<(), CampaignCodecError> {
        match self {
            Self::NotFound
            | Self::Stale { .. }
            | Self::CommandReuse
            | Self::ConcurrentUpdate
            | Self::InvalidTransition { .. } => Err(CampaignCodecError::InvalidValue {
                reason: "campaign service failure is invalid for create campaign",
            }),
            _ => Ok(()),
        }
    }

    /// Validates that this failure is meaningful for `DeriveCampaign`.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for an existing-campaign mutation-only
    /// failure that a name-creation operation cannot produce.
    pub fn validate_for_derive_campaign(self) -> Result<(), CampaignCodecError> {
        match self {
            Self::Stale { .. } | Self::CommandReuse | Self::InvalidTransition { .. } => {
                Err(CampaignCodecError::InvalidValue {
                    reason: "campaign service failure is invalid for derive campaign",
                })
            }
            _ => Ok(()),
        }
    }

    /// Validates that this failure is meaningful for `GetCampaign`.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for a create-only or mutation-only
    /// failure because a current-head read cannot produce that outcome.
    pub fn validate_for_get_campaign(self) -> Result<(), CampaignCodecError> {
        match self {
            Self::AlreadyExists
            | Self::Stale { .. }
            | Self::CommandReuse
            | Self::ConcurrentUpdate
            | Self::InvalidTransition { .. } => Err(CampaignCodecError::InvalidValue {
                reason: "campaign service failure is invalid for get campaign",
            }),
            _ => Ok(()),
        }
    }

    /// Validates a failure for one exact campaign status projection.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for a create- or mutation-only failure,
    /// or when a stale failure does not describe this request's exact snapshot.
    pub fn validate_for_get_campaign_status(
        self,
        expected_snapshot: CampaignSnapshotId,
    ) -> Result<(), CampaignCodecError> {
        self.validate_for_query_campaign_graph(expected_snapshot)
    }

    /// Validates that this failure is meaningful for `ListCampaigns`.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for a name- or mutation-specific failure
    /// because a catalog scan cannot produce that outcome.
    pub fn validate_for_list_campaigns(self) -> Result<(), CampaignCodecError> {
        match self {
            Self::NotFound
            | Self::AlreadyExists
            | Self::Stale { .. }
            | Self::CommandReuse
            | Self::ConcurrentUpdate
            | Self::InvalidTransition { .. } => Err(CampaignCodecError::InvalidValue {
                reason: "campaign service failure is invalid for list campaigns",
            }),
            _ => Ok(()),
        }
    }

    /// Validates that this failure is meaningful for `WatchCampaign`.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for a create-only or mutation-only
    /// failure that a coalesced current-head read cannot produce.
    pub fn validate_for_watch_campaign(self) -> Result<(), CampaignCodecError> {
        self.validate_for_get_campaign()
    }

    /// Validates a failure for one exact campaign graph query.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for a create- or mutation-only failure,
    /// or when a stale failure does not describe this query's exact snapshot.
    pub fn validate_for_query_campaign_graph(
        self,
        expected_snapshot: CampaignSnapshotId,
    ) -> Result<(), CampaignCodecError> {
        match self {
            Self::AlreadyExists
            | Self::CommandReuse
            | Self::ConcurrentUpdate
            | Self::InvalidTransition { .. } => Err(CampaignCodecError::InvalidValue {
                reason: "campaign service failure is invalid for graph query",
            }),
            Self::Stale { expected, current }
                if expected != expected_snapshot || current == expected =>
            {
                Err(CampaignCodecError::InvalidValue {
                    reason: "campaign graph query stale failure snapshot mismatch",
                })
            }
            _ => Ok(()),
        }
    }

    /// Validates a failure for one exact campaign graph-object lookup.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for a create- or mutation-only failure,
    /// or when a stale failure does not describe this lookup's exact snapshot.
    pub fn validate_for_get_campaign_graph_object(
        self,
        expected_snapshot: CampaignSnapshotId,
    ) -> Result<(), CampaignCodecError> {
        self.validate_for_query_campaign_graph(expected_snapshot)
    }

    /// Validates a failure for one exact planner-ranking lookup.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for a create- or mutation-only failure,
    /// or when a stale failure does not describe this lookup's exact snapshot.
    pub fn validate_for_get_campaign_planner_rankings(
        self,
        expected_snapshot: CampaignSnapshotId,
    ) -> Result<(), CampaignCodecError> {
        self.validate_for_query_campaign_graph(expected_snapshot)
    }

    /// Validates a failure for one exact campaign choice query.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for a create- or mutation-only failure,
    /// or when a stale failure does not describe this query's exact snapshot.
    pub fn validate_for_query_campaign_choices(
        self,
        expected_snapshot: CampaignSnapshotId,
    ) -> Result<(), CampaignCodecError> {
        self.validate_for_query_campaign_graph(expected_snapshot)
    }

    /// Validates a failure for one exact request-local attempt query.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for a mutation-only failure or a stale
    /// failure naming a different snapshot.
    pub fn validate_for_query_campaign_request_attempts(
        self,
        expected_snapshot: CampaignSnapshotId,
    ) -> Result<(), CampaignCodecError> {
        self.validate_for_query_campaign_graph(expected_snapshot)
    }

    /// Validates a failure for one exact campaign frontier query.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for a create- or mutation-only failure,
    /// or when a stale failure does not describe this query's exact snapshot.
    pub fn validate_for_query_campaign_frontier(
        self,
        expected_snapshot: CampaignSnapshotId,
    ) -> Result<(), CampaignCodecError> {
        self.validate_for_query_campaign_graph(expected_snapshot)
    }

    /// Validates a failure for one exact campaign report query.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for a create- or mutation-only failure,
    /// or when a stale failure does not describe this query's exact snapshot.
    pub fn validate_for_query_campaign_report(
        self,
        expected_snapshot: CampaignSnapshotId,
    ) -> Result<(), CampaignCodecError> {
        self.validate_for_query_campaign_graph(expected_snapshot)
    }

    /// Validates a failure for one exact campaign findings query.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for a create- or mutation-only failure,
    /// or when a stale failure does not describe this query's exact snapshot.
    pub fn validate_for_query_campaign_findings(
        self,
        expected_snapshot: CampaignSnapshotId,
    ) -> Result<(), CampaignCodecError> {
        self.validate_for_query_campaign_graph(expected_snapshot)
    }

    /// Validates a failure for one exact finding-occurrence query.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for a create- or mutation-only failure,
    /// or when a stale failure does not describe this query's exact snapshot.
    pub fn validate_for_query_campaign_finding_occurrences(
        self,
        expected_snapshot: CampaignSnapshotId,
    ) -> Result<(), CampaignCodecError> {
        self.validate_for_query_campaign_graph(expected_snapshot)
    }

    /// Validates a failure for one exact candidate-occurrence dependency read.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for a create- or mutation-only failure,
    /// or when a stale failure does not describe this request's exact snapshot.
    pub fn validate_for_get_campaign_finding_occurrence_object(
        self,
        expected_snapshot: CampaignSnapshotId,
    ) -> Result<(), CampaignCodecError> {
        self.validate_for_query_campaign_graph(expected_snapshot)
    }

    /// Validates a failure for one exact triage-replay storage-segment read.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for a create- or mutation-only failure,
    /// or when a stale failure does not describe this request's exact snapshot.
    pub fn validate_for_get_campaign_finding_triage_replay_segment(
        self,
        expected_snapshot: CampaignSnapshotId,
    ) -> Result<(), CampaignCodecError> {
        self.validate_for_query_campaign_graph(expected_snapshot)
    }

    /// Validates a failure for one exact campaign finding-dependency read.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for a create- or mutation-only failure,
    /// or when a stale failure does not describe this request's exact snapshot.
    pub fn validate_for_get_campaign_finding_object(
        self,
        expected_snapshot: CampaignSnapshotId,
    ) -> Result<(), CampaignCodecError> {
        self.validate_for_query_campaign_graph(expected_snapshot)
    }

    /// Validates a failure for one exact campaign attempt explanation.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for a create- or mutation-only failure,
    /// or when a stale failure does not describe this request's exact snapshot.
    pub fn validate_for_explain_campaign_attempt(
        self,
        expected_snapshot: CampaignSnapshotId,
    ) -> Result<(), CampaignCodecError> {
        self.validate_for_query_campaign_graph(expected_snapshot)
    }

    /// Validates a failure for one exact observation-linked trace read.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for a mutation-only failure or a stale
    /// failure naming a different snapshot.
    pub fn validate_for_get_campaign_trace_chunk(
        self,
        expected_snapshot: CampaignSnapshotId,
    ) -> Result<(), CampaignCodecError> {
        self.validate_for_query_campaign_graph(expected_snapshot)
    }

    /// Validates a failure for one exact campaign frontier-object read.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for a create- or mutation-only failure,
    /// or when a stale failure does not describe this read's exact snapshot.
    pub fn validate_for_get_campaign_frontier_object(
        self,
        expected_snapshot: CampaignSnapshotId,
    ) -> Result<(), CampaignCodecError> {
        self.validate_for_query_campaign_graph(expected_snapshot)
    }

    /// Validates a failure for one exact campaign choice-object read.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for a create- or mutation-only failure,
    /// or when a stale failure does not describe this read's exact snapshot.
    pub fn validate_for_get_campaign_choice_object(
        self,
        expected_snapshot: CampaignSnapshotId,
    ) -> Result<(), CampaignCodecError> {
        self.validate_for_query_campaign_graph(expected_snapshot)
    }

    /// Validates a failure for one exact campaign-command request.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for a create-only failure, or when a
    /// stale failure does not describe this request's exact precondition.
    pub fn validate_for_apply_campaign_command(
        self,
        expected_snapshot: CampaignSnapshotId,
    ) -> Result<(), CampaignCodecError> {
        match self {
            Self::AlreadyExists => Err(CampaignCodecError::InvalidValue {
                reason: "campaign service failure is invalid for apply campaign command",
            }),
            Self::Stale { expected, current }
                if expected != expected_snapshot || current == expected =>
            {
                Err(CampaignCodecError::InvalidValue {
                    reason: "campaign service stale failure snapshot mismatch",
                })
            }
            _ => Ok(()),
        }
    }

    /// Validates a failure for one exact semantic pin request.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for a create- or lifecycle-only failure,
    /// or when a stale failure does not describe this request's exact
    /// precondition.
    pub fn validate_for_pin_campaign(
        self,
        expected_snapshot: CampaignSnapshotId,
    ) -> Result<(), CampaignCodecError> {
        match self {
            Self::AlreadyExists | Self::InvalidTransition { .. } => {
                Err(CampaignCodecError::InvalidValue {
                    reason: "campaign service failure is invalid for pin campaign",
                })
            }
            Self::Stale { expected, current }
                if expected != expected_snapshot || current == expected =>
            {
                Err(CampaignCodecError::InvalidValue {
                    reason: "campaign service stale failure snapshot mismatch",
                })
            }
            _ => Ok(()),
        }
    }

    /// Validates a failure for one exact discovery-submission request.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for a creation-only failure or when a
    /// stale failure does not describe this request's exact precondition.
    pub fn validate_for_submit_discovery_request(
        self,
        expected_snapshot: CampaignSnapshotId,
    ) -> Result<(), CampaignCodecError> {
        match self {
            Self::AlreadyExists => Err(CampaignCodecError::InvalidValue {
                reason: "campaign service failure is invalid for discovery submission",
            }),
            Self::Stale { expected, current }
                if expected != expected_snapshot || current == expected =>
            {
                Err(CampaignCodecError::InvalidValue {
                    reason: "campaign service stale failure snapshot mismatch",
                })
            }
            _ => Ok(()),
        }
    }

    /// Validates a failure for one exact branch-submission request.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for a create- or lifecycle-only failure,
    /// or when a stale failure does not describe this request's exact
    /// precondition.
    pub fn validate_for_submit_branch_request(
        self,
        expected_snapshot: CampaignSnapshotId,
    ) -> Result<(), CampaignCodecError> {
        match self {
            Self::AlreadyExists | Self::InvalidTransition { .. } => {
                Err(CampaignCodecError::InvalidValue {
                    reason: "campaign service failure is invalid for submit branch request",
                })
            }
            Self::Stale { expected, current }
                if expected != expected_snapshot || current == expected =>
            {
                Err(CampaignCodecError::InvalidValue {
                    reason: "campaign service stale failure snapshot mismatch",
                })
            }
            _ => Ok(()),
        }
    }

    /// Validates a failure for one operational runtime attachment.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for a creation-, snapshot-, or
    /// lifecycle-only failure that runtime attachment cannot produce.
    pub fn validate_for_attach_campaign_runtime(self) -> Result<(), CampaignCodecError> {
        match self {
            Self::AlreadyExists
            | Self::Stale { .. }
            | Self::ConcurrentUpdate
            | Self::InvalidTransition { .. } => Err(CampaignCodecError::InvalidValue {
                reason: "campaign service failure is invalid for runtime attachment",
            }),
            _ => Ok(()),
        }
    }

    /// Validates a failure for one campaign debug-session allocation.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for failures that cannot arise after a
    /// snapshot-bound debug request has been authenticated.
    pub fn validate_for_debug_campaign(self) -> Result<(), CampaignCodecError> {
        match self {
            Self::InvalidTransition { .. } | Self::ConcurrentUpdate => {
                Err(CampaignCodecError::InvalidValue {
                    reason: "campaign service failure is invalid for debug allocation",
                })
            }
            _ => Ok(()),
        }
    }
}

impl Canonical for CampaignServiceFailure {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Unauthorized => encoder.u8(0),
            Self::AuthorizationUnavailable => encoder.u8(1),
            Self::NotFound => encoder.u8(2),
            Self::AlreadyExists => encoder.u8(3),
            Self::Stale { expected, current } => {
                encoder.u8(4);
                expected.encode(encoder);
                current.encode(encoder);
            }
            Self::CommandReuse => encoder.u8(5),
            Self::ConcurrentUpdate => encoder.u8(6),
            Self::InvalidTransition { state } => {
                encoder.u8(7);
                state.encode(encoder);
            }
            Self::InvalidRequest => encoder.u8(8),
            Self::BackendUnauthorized => encoder.u8(9),
            Self::ResourceExhausted => encoder.u8(10),
            Self::Unavailable => encoder.u8(11),
            Self::IntegrityFailure => encoder.u8(12),
            Self::ProtocolViolation => encoder.u8(13),
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        match decoder.u8()? {
            0 => Ok(Self::Unauthorized),
            1 => Ok(Self::AuthorizationUnavailable),
            2 => Ok(Self::NotFound),
            3 => Ok(Self::AlreadyExists),
            4 => Ok(Self::Stale {
                expected: CampaignSnapshotId::decode(decoder)?,
                current: CampaignSnapshotId::decode(decoder)?,
            }),
            5 => Ok(Self::CommandReuse),
            6 => Ok(Self::ConcurrentUpdate),
            7 => Ok(Self::InvalidTransition {
                state: CampaignState::decode(decoder)?,
            }),
            8 => Ok(Self::InvalidRequest),
            9 => Ok(Self::BackendUnauthorized),
            10 => Ok(Self::ResourceExhausted),
            11 => Ok(Self::Unavailable),
            12 => Ok(Self::IntegrityFailure),
            13 => Ok(Self::ProtocolViolation),
            tag => Err(CampaignCodecError::UnknownTag {
                kind: "campaign-service-failure",
                tag,
            }),
        }
    }
}

/// Maps implementation-specific failures into the stable service vocabulary.
pub trait CampaignServiceFailureSource {
    /// Returns the failure safe to expose across a campaign-service boundary.
    #[must_use]
    fn campaign_service_failure(&self) -> CampaignServiceFailure;
}

impl CampaignServiceFailureSource for CampaignServiceFailure {
    fn campaign_service_failure(&self) -> CampaignServiceFailure {
        *self
    }
}

impl CampaignServiceFailureSource for std::convert::Infallible {
    fn campaign_service_failure(&self) -> CampaignServiceFailure {
        match *self {}
    }
}

/// Request-bound stable failure response shared by every service operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CampaignServiceErrorResponse {
    schema_version: u32,
    request_digest: CampaignHash,
    failure: CampaignServiceFailure,
}

impl CampaignServiceErrorResponse {
    /// Builds a bounded error response for one exact canonical request digest.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if the encoded response exceeds the
    /// campaign-service message bound.
    pub fn new(
        request_digest: CampaignHash,
        failure: CampaignServiceFailure,
    ) -> Result<Self, CampaignCodecError> {
        let response = Self {
            schema_version: CAMPAIGN_SERVICE_SCHEMA_VERSION,
            request_digest,
            failure,
        };
        ensure_message_size(&response, "campaign-service-error-response-encoded-bytes")?;
        Ok(response)
    }

    /// Returns the stable semantic failure.
    #[must_use]
    pub const fn failure(self) -> CampaignServiceFailure {
        self.failure
    }

    /// Returns the digest of the exact canonical request that failed.
    #[must_use]
    pub const fn request_digest(self) -> CampaignHash {
        self.request_digest
    }

    /// Validates exact request-digest binding.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the response belongs to another
    /// canonical request.
    pub fn validate_for_digest(
        &self,
        request_digest: CampaignHash,
    ) -> Result<(), CampaignCodecError> {
        validate_request_digest(self.request_digest, request_digest)
    }

    /// Returns strict canonical component-message bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes one strict bounded error response.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for malformed, noncanonical, unsupported,
    /// or oversized input. Exact request validation remains required.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        decode_message(bytes, "campaign-service-error-response-encoded-bytes")
    }
}

impl Canonical for CampaignServiceErrorResponse {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.request_digest.encode(encoder);
        self.failure.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        require_service_version(u32::decode(decoder)?)?;
        let response = Self {
            schema_version: CAMPAIGN_SERVICE_SCHEMA_VERSION,
            request_digest: CampaignHash::decode(decoder)?,
            failure: CampaignServiceFailure::decode(decoder)?,
        };
        ensure_message_size(&response, "campaign-service-error-response-encoded-bytes")?;
        Ok(response)
    }
}
