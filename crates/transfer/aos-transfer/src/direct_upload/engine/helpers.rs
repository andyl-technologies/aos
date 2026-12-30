//! Closed response correlation and stable operation commitments.

use aos_hub_api::direct_upload::*;
use sha2::{Digest as _, Sha256};

use super::{DirectClientError, DirectUploadControl};

pub(super) fn operation(domain: &str, members: &[&str]) -> String {
    let mut hash = Sha256::new();
    hash.update(b"aos.direct.client-operation.v1\0");
    hash.update((domain.len() as u64).to_be_bytes());
    hash.update(domain.as_bytes());
    for member in members {
        hash.update((member.len() as u64).to_be_bytes());
        hash.update(member.as_bytes());
    }
    hex::encode(hash.finalize())
}

pub(super) fn request_operation(request: &DirectUploadRequest) -> &str {
    match request {
        DirectUploadRequest::BeginBatch(batch) => &batch.operation_id,
        DirectUploadRequest::StatusBatch(batch) => &batch.operation_id,
        DirectUploadRequest::GrantPartsBatch(batch) => &batch.operation_id,
        DirectUploadRequest::ReportPartsBatch(batch) => &batch.operation_id,
        DirectUploadRequest::CompleteBatch(batch) => &batch.operation_id,
        DirectUploadRequest::Abort(batch) => &batch.operation_id,
    }
}

/// First pause before replaying an unavailable control; later pauses double.
const CONTROL_RETRY_INITIAL_DELAY: std::time::Duration = std::time::Duration::from_millis(250);

/// Cap on one pause between replays of the same control.
const CONTROL_RETRY_MAXIMUM_DELAY: std::time::Duration = std::time::Duration::from_secs(2);

/// Returns the pause before replay `attempt`, counting the first replay as 1.
fn control_retry_delay(attempt: u32) -> std::time::Duration {
    aos_core::retry::ExponentialBackoff::new(
        CONTROL_RETRY_INITIAL_DELAY,
        CONTROL_RETRY_MAXIMUM_DELAY,
    )
    .delay_for_attempt(attempt.saturating_sub(1))
}

pub(super) async fn control<C: DirectUploadControl>(
    control: &C,
    request: &DirectUploadRequest,
) -> Result<DirectUploadResponse, DirectClientError> {
    let response = control_allowing_expired(control, request).await?;
    if !response.errors.is_empty() {
        return Err(DirectClientError::Blocked);
    }
    Ok(response)
}

/// Executes a bounded control request, retrying only transient `Unavailable`
/// responses and returning responses whose remaining item errors are solely
/// `DirectItemErrorCode::Expired` so per-object expiry recovery can inspect
/// them while preserving healthy sibling items.
pub(super) async fn control_allowing_expired<C: DirectUploadControl>(
    control: &C,
    request: &DirectUploadRequest,
) -> Result<DirectUploadResponse, DirectClientError> {
    request.validate().map_err(|_| DirectClientError::Invalid)?;
    // Lost control replies replay the same exact retained operations. A retry
    // cannot renew a capability or start a new provider-control effect.
    let mut retries = 0;
    loop {
        // An overloaded control path rarely recovers within milliseconds;
        // pause so the replay does not land in the same refused window.
        if retries > 0 {
            tokio::time::sleep(control_retry_delay(retries)).await;
        }
        let response = match control.execute(request).await {
            Err(DirectClientError::ControlUnavailable) if retries < 2 => {
                retries += 1;
                continue;
            }
            result => result?,
        };
        response
            .validate()
            .map_err(|_| DirectClientError::Invalid)?;
        if response.operation_id != request_operation(request) {
            return Err(DirectClientError::Invalid);
        }
        if !response.errors.is_empty() {
            // Fail closed immediately on any Denied, BlockedUnknown, or
            // malformed/conflicting refusal anywhere in the batch.
            if response
                .errors
                .iter()
                .any(|error| error.code == DirectItemErrorCode::Denied)
            {
                return Err(DirectClientError::Denied);
            }
            if response
                .errors
                .iter()
                .any(|error| error.code == DirectItemErrorCode::BlockedUnknown)
            {
                return Err(DirectClientError::Blocked);
            }
            if response.errors.iter().any(|error| {
                !matches!(
                    error.code,
                    DirectItemErrorCode::Unavailable | DirectItemErrorCode::Expired
                )
            }) {
                return Err(DirectClientError::Invalid);
            }
            // Retry only when every refusal is transient Unavailable.
            if response
                .errors
                .iter()
                .all(|error| error.code == DirectItemErrorCode::Unavailable)
            {
                if retries < 2 {
                    retries += 1;
                    continue;
                }
                return Err(DirectClientError::ControlUnavailable);
            }
            // Mix of Unavailable + Expired: do not retry dead Expired items as
            // transient Unavailable; if any Unavailable remains alongside
            // Expired, surface ControlUnavailable so the caller can retry
            // cleanly later.
            if response
                .errors
                .iter()
                .any(|error| error.code == DirectItemErrorCode::Unavailable)
            {
                return Err(DirectClientError::ControlUnavailable);
            }
            // All remaining errors are `Expired`.
            return Ok(response);
        }
        return Ok(response);
    }
}

pub(super) fn active_or_verified(state: DirectSessionState) -> Result<(), DirectClientError> {
    match state {
        DirectSessionState::Active
        | DirectSessionState::StagedVerified
        | DirectSessionState::Committed => Ok(()),
        DirectSessionState::Creating
        | DirectSessionState::Freezing
        | DirectSessionState::CompletingStaging
        | DirectSessionState::Promoting
        | DirectSessionState::BlockedUnknown
        | DirectSessionState::CleanupPending => Err(DirectClientError::Blocked),
        DirectSessionState::Aborting | DirectSessionState::Aborted => {
            Err(DirectClientError::Denied)
        }
    }
}

/// Applies independently authenticated discovery limits to every control hop.
pub(super) struct LimitedControl<'a, C> {
    pub(super) inner: &'a C,
    pub(super) bytes: usize,
    pub(super) items: usize,
    pub(super) parts: usize,
}

pub(super) fn request_bytes(request: &DirectUploadRequest) -> Result<usize, DirectClientError> {
    let bytes = match request {
        DirectUploadRequest::BeginBatch(value) => encode_direct_control(value),
        DirectUploadRequest::StatusBatch(value) => encode_direct_control(value),
        DirectUploadRequest::GrantPartsBatch(value) => encode_direct_control(value),
        DirectUploadRequest::ReportPartsBatch(value) => encode_direct_control(value),
        DirectUploadRequest::CompleteBatch(value) => encode_direct_control(value),
        DirectUploadRequest::Abort(value) => encode_direct_control(value),
    }
    .map_err(|_| DirectClientError::Invalid)?;
    Ok(bytes.len())
}

#[async_trait::async_trait]
impl<C: DirectUploadControl> DirectUploadControl for LimitedControl<'_, C> {
    async fn execute(
        &self,
        request: &DirectUploadRequest,
    ) -> Result<DirectUploadResponse, DirectClientError> {
        let count = match request {
            DirectUploadRequest::BeginBatch(value) => value.items.len(),
            DirectUploadRequest::StatusBatch(value) => value.items.len(),
            DirectUploadRequest::GrantPartsBatch(value) => value.items.len(),
            DirectUploadRequest::ReportPartsBatch(value) => value.items.len(),
            DirectUploadRequest::CompleteBatch(value) => value.items.len(),
            DirectUploadRequest::Abort(value) => value.items.len(),
        };
        let maximum = if matches!(
            request,
            DirectUploadRequest::GrantPartsBatch(_) | DirectUploadRequest::ReportPartsBatch(_)
        ) {
            self.parts
        } else {
            self.items
        };
        if count > maximum || request_bytes(request)? > self.bytes {
            return Err(DirectClientError::Invalid);
        }
        let response = self.inner.execute(request).await?;
        let bytes = encode_direct_control(&response).map_err(|_| DirectClientError::Invalid)?;
        // A snapshot and a refusal may describe the same file. Part refusals
        // use the part-wave limit, which can exceed the advertised file limit.
        if bytes.len() > self.bytes
            || response.sessions.len() > self.items
            || response.errors.len() > maximum
            || response.grants.len() > self.parts
            || response
                .sessions
                .iter()
                .map(|status| status.parts.len())
                .sum::<usize>()
                > self.parts
        {
            return Err(DirectClientError::Invalid);
        }
        Ok(response)
    }
}

pub(super) fn discovery_target(
    capabilities: &DirectUploadCapabilities,
) -> DirectCapabilitiesTarget {
    capabilities.requested_delivery_url.as_ref().map_or_else(
        || capabilities.target.clone(),
        |delivery_url| DirectCapabilitiesTarget::CacheDelivery {
            delivery_url: delivery_url.clone(),
        },
    )
}
