//! Renews ephemeral authentication without changing admitted operation authority.
//!
//! Only the original application authentication provider may supply a new Hub
//! client. Discovery may change its exclusive lifetime; every other actor,
//! owner, placement, profile and protocol limit remains exactly pinned.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aos_hub_api::direct_upload::*;
use aos_transfer::direct_upload::{DirectClientError, DirectUploadControl};
use async_trait::async_trait;

use super::{super::HubClient, DirectHubControl};

// Renew discovery with at least 10 seconds of dispatch headroom above the
// transfer engine's 10-second conservative clock allowance (`latest_now`), while
// still reusing legacy 25-second discovery snapshots before expiry.
const DISCOVERY_RENEWAL_MARGIN_SECONDS: u64 = 20;

/// Original credential authority for renewal on the already pinned Hub origin.
#[async_trait]
pub trait DirectHubAuthentication: Send + Sync + fmt::Debug {
    /// Resolves current credentials for the exact original canonical Hub.
    ///
    /// # Errors
    /// Returns a value-free failure if the original credential provider cannot
    /// renew access. Implementations must not consult a different active origin.
    async fn authenticate(&self, canonical_hub: &str) -> Result<HubClient, DirectClientError>;

    /// Evicts any locally cached credential rejected with an authentication
    /// denial so the next [`authenticate`](Self::authenticate) acquires a fresh
    /// grant.
    ///
    /// When `rejected_token` is `Some`, implementations should only clear their
    /// cache if it still holds that exact bearer, avoiding redundant exchanges
    /// after another caller has already refreshed the credential.
    async fn invalidate_token(&self, _canonical_hub: &str, _rejected_token: Option<&str>) {}
}

struct State {
    control: DirectHubControl,
    capabilities: DirectUploadCapabilities,
    checked: tokio::time::Instant,
    epoch: u64,
}

pub(super) struct RefreshingControl {
    base: String,
    pinned: DirectUploadCapabilities,
    initial_hub: HubClient,
    authentication: Option<Arc<dyn DirectHubAuthentication>>,
    state: tokio::sync::Mutex<State>,
    metrics: Arc<aos_transfer::direct_upload::DirectTransferMetrics>,
}

impl RefreshingControl {
    pub(super) fn new(
        hub: &HubClient,
        caps: DirectUploadCapabilities,
        authentication: Option<Arc<dyn DirectHubAuthentication>>,
        metrics: Arc<aos_transfer::direct_upload::DirectTransferMetrics>,
    ) -> Result<Self, DirectClientError> {
        Ok(Self {
            base: hub.base.clone(),
            pinned: caps.clone(),
            initial_hub: hub.clone(),
            authentication,
            metrics: metrics.clone(),
            state: tokio::sync::Mutex::new(State {
                control: DirectHubControl::new(hub)?
                    .with_metrics(metrics)
                    .with_control_limit(caps.maximum_control_bytes as usize)?,
                capabilities: caps,
                checked: tokio::time::Instant::now(),
                epoch: 0,
            }),
        })
    }

    pub(super) async fn snapshot(&self) -> Result<DirectUploadCapabilities, DirectClientError> {
        Ok(self.current(None).await?.1)
    }

    async fn current(
        &self,
        denied_epoch: Option<u64>,
    ) -> Result<(DirectHubControl, DirectUploadCapabilities, u64), DirectClientError> {
        let mut state = self.state.lock().await;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| DirectClientError::Invalid)?
            .as_secs();
        if denied_epoch == Some(state.epoch)
            || state.checked.elapsed() >= Duration::from_secs(60)
            || state.capabilities.valid_until.get().saturating_sub(now)
                <= DISCOVERY_RENEWAL_MARGIN_SECONDS
        {
            if denied_epoch == Some(state.epoch)
                && let Some(provider) = &self.authentication
            {
                provider
                    .invalidate_token(&self.base, state.control.token.as_deref())
                    .await;
            }
            let hub = match &self.authentication {
                Some(provider) => provider.authenticate(&self.base).await?,
                None => self.initial_hub.clone(),
            };
            if hub.base != self.base {
                return Err(DirectClientError::Invalid);
            }
            let control = DirectHubControl::new(&hub)?
                .with_metrics(self.metrics.clone())
                .with_control_limit(self.pinned.maximum_control_bytes as usize)?;
            let request = super::coordinator::discovery_target(&self.pinned);
            let renewed = control.capabilities(&request).await?;
            let latest_now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| DirectClientError::Invalid)?
                .as_secs();
            renewed
                .validate_at_for(&request, latest_now)
                .map_err(|_| DirectClientError::Invalid)?;
            validate_renewal(&self.pinned, &renewed)?;
            let epoch = state
                .epoch
                .checked_add(1)
                .ok_or(DirectClientError::Invalid)?;
            state.control = control;
            state.epoch = epoch;
            state.capabilities = renewed;
            state.checked = tokio::time::Instant::now();
        }
        Ok((
            state.control.clone(),
            state.capabilities.clone(),
            state.epoch,
        ))
    }
}

impl RefreshingControl {
    /// Publishes one inline batch under current, origin-pinned credentials.
    ///
    /// A denial is retried once after renewal with the same batch bytes,
    /// exactly like [`DirectUploadControl::execute`].
    pub(super) async fn publish_inline(
        &self,
        batch: &DirectInlineBatch,
    ) -> Result<DirectUploadResponse, DirectClientError> {
        let (control, _, epoch) = self.current(None).await?;
        let result = control.publish_inline(batch).await;
        if denied(&result) {
            let (renewed, _, _) = self.current(Some(epoch)).await?;
            return renewed.publish_inline(batch).await;
        }
        result
    }
}

/// Reports whether a control failed or refused any item on authorization.
fn denied(result: &Result<DirectUploadResponse, DirectClientError>) -> bool {
    match result {
        Err(DirectClientError::Denied) => true,
        Ok(reply) => reply
            .errors
            .iter()
            .any(|error| error.code == DirectItemErrorCode::Denied),
        _ => false,
    }
}

#[async_trait]
impl DirectUploadControl for RefreshingControl {
    async fn execute(
        &self,
        request: &DirectUploadRequest,
    ) -> Result<DirectUploadResponse, DirectClientError> {
        let (control, _, epoch) = self.current(None).await?;
        let result = control.execute(request).await;
        if denied(&result) {
            // A credential can expire between HTTP authentication and an item
            // authorization. Retry once, preserving the original request bytes.
            let (renewed, _, _) = self.current(Some(epoch)).await?;
            return renewed.execute(request).await;
        }
        result
    }
}

fn validate_renewal(
    original: &DirectUploadCapabilities,
    renewed: &DirectUploadCapabilities,
) -> Result<(), DirectClientError> {
    let mut expected = original.clone();
    expected.valid_until = renewed.valid_until;
    if &expected != renewed {
        return Err(DirectClientError::Invalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
