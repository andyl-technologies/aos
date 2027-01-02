//! Preserves accepted admissions while keeping discovery freshness at dispatch.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::*;

struct HeldBegin {
    inner: Control,
    cache_deadline: u64,
    change_binding: bool,
}

#[async_trait]
impl DirectUploadControl for HeldBegin {
    async fn execute(
        &self,
        request: &DirectUploadRequest,
    ) -> Result<DirectUploadResponse, DirectClientError> {
        let mut reply = self.inner.execute(request).await?;
        if matches!(request, DirectUploadRequest::BeginBatch(_)) {
            // Native has accepted the exact request. Wait for the original
            // discovery cache to expire before delivering that acknowledgement.
            while unix_now() < self.cache_deadline {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            if self.change_binding {
                reply.sessions[0].placements[0].binding_write_revision = WireInteger::new(2);
            }
        }
        Ok(reply)
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[tokio::test]
async fn accepted_begin_survives_discovery_expiry_without_replaying_begin() {
    let destinations = placements(1);
    let mut source = objects(1, b"acknowledged-source", &destinations, 0).await;
    let cache_deadline = unix_now() + 15;
    source[0].discovery.valid_until = WireInteger::new(cache_deadline);
    let original = source[0].discovery.clone();
    let control = HeldBegin {
        inner: Control::new(destinations),
        cache_deadline,
        change_binding: false,
    };
    let store = Store::default();
    let provider = Provider::default();

    let result = upload_direct_batch(&control, &store, &provider, source)
        .await
        .unwrap();

    assert!(original
        .validate_at_for(&original.target, unix_now())
        .is_err());
    assert_eq!(original.valid_until.get(), cache_deadline);
    assert_eq!(result[0].state, DirectSessionState::StagedVerified);
    assert_eq!(
        provider.bytes.load(Ordering::SeqCst),
        b"acknowledged-source".len()
    );
    let state = control.inner.state.lock().unwrap();
    assert_eq!(
        state
            .controls
            .iter()
            .filter(|request| matches!(request, DirectUploadRequest::BeginBatch(_)))
            .count(),
        1
    );
}

#[tokio::test]
async fn a_late_acknowledgement_cannot_change_the_admitted_writer() {
    let destinations = placements(1);
    let mut source = objects(1, b"unchanged-source", &destinations, 0).await;
    let cache_deadline = unix_now() + 15;
    source[0].discovery.valid_until = WireInteger::new(cache_deadline);
    let control = HeldBegin {
        inner: Control::new(destinations),
        cache_deadline,
        change_binding: true,
    };
    let store = Store::default();
    let provider = Provider::default();

    let result = upload_direct_batch(&control, &store, &provider, source).await;

    assert_eq!(result, Err(DirectClientError::Invalid));
    assert_eq!(control.inner.state.lock().unwrap().controls.len(), 1);
    assert_eq!(provider.attempts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn expired_discovery_never_dispatches_a_new_begin() {
    let destinations = placements(1);
    let mut source = objects(1, b"not-admitted", &destinations, 0).await;
    source[0].discovery.valid_until = WireInteger::new(1);
    let control = Control::new(destinations);
    let store = Store::default();
    let provider = Provider::default();

    let result = upload_direct_batch(&control, &store, &provider, source).await;

    assert_eq!(result, Err(DirectClientError::Invalid));
    assert!(control.state.lock().unwrap().controls.is_empty());
    assert!(store.0.lock().unwrap().intents.is_empty());
    assert_eq!(provider.attempts.load(Ordering::SeqCst), 0);
}

struct SlowAdmitStore {
    inner: Store,
    delay_until: u64,
}

#[async_trait]
impl DirectCheckpointStore for SlowAdmitStore {
    async fn admit_intent(&self, intent: &DirectUploadIntent) -> Result<(), DirectClientError> {
        self.inner.admit_intent(intent).await
    }

    async fn admit_intents(&self, intents: &[DirectUploadIntent]) -> Result<(), DirectClientError> {
        self.inner.admit_intents(intents).await?;
        while unix_now() + 10 < self.delay_until {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Ok(())
    }

    async fn admit_session(&self, status: &DirectSessionStatus) -> Result<(), DirectClientError> {
        self.inner.admit_session(status).await
    }

    async fn grant_attempt(
        &self,
        session: &DirectSessionRef,
        placement: &DirectPlacementRef,
        number: u32,
        refresh: bool,
    ) -> Result<u64, DirectClientError> {
        self.inner
            .grant_attempt(session, placement, number, refresh)
            .await
    }

    async fn receipt(
        &self,
        session: &DirectSessionRef,
        placement: &DirectPlacementRef,
        number: u32,
    ) -> Result<Option<DirectPartReceipt>, DirectClientError> {
        self.inner.receipt(session, placement, number).await
    }

    async fn record_receipt(&self, receipt: &DirectPartReceipt) -> Result<(), DirectClientError> {
        self.inner.record_receipt(receipt).await
    }

    async fn record_server_part(
        &self,
        session: &DirectSessionRef,
        placement: &DirectPlacementRef,
        observed: &DirectManifestPart,
    ) -> Result<(), DirectClientError> {
        self.inner
            .record_server_part(session, placement, observed)
            .await
    }

    async fn observed_part(
        &self,
        session: &DirectSessionRef,
        placement: &DirectPlacementRef,
        number: u32,
    ) -> Result<Option<DirectManifestPart>, DirectClientError> {
        self.inner.observed_part(session, placement, number).await
    }

    async fn admit_complete(
        &self,
        request: &DirectCompleteRequest,
    ) -> Result<DirectCompleteRequest, DirectClientError> {
        self.inner.admit_complete(request).await
    }

    async fn retained_complete(
        &self,
        session: &DirectSessionRef,
    ) -> Result<Option<DirectCompleteRequest>, DirectClientError> {
        self.inner.retained_complete(session).await
    }
}

#[tokio::test]
async fn discovery_aging_during_local_admit_intents_is_retryable_not_invalid() {
    let destinations = placements(1);
    let mut source = objects(1, b"queued-on-sqlite", &destinations, 0).await;
    // Valid at entry (`latest_now` = unix_now + 10 < cache_deadline), then
    // ages past `latest_now` while `admit_intents` waits on local SQLite.
    let cache_deadline = unix_now() + 12;
    source[0].discovery.valid_until = WireInteger::new(cache_deadline);
    let control = Control::new(destinations);
    let store = SlowAdmitStore {
        inner: Store::default(),
        delay_until: cache_deadline,
    };
    let provider = Provider::default();

    let result = upload_direct_batch(&control, &store, &provider, source).await;

    assert_eq!(result, Err(DirectClientError::ControlUnavailable));
    assert!(control.state.lock().unwrap().controls.is_empty());
    assert_eq!(store.inner.0.lock().unwrap().intents.len(), 1);
    assert_eq!(provider.attempts.load(Ordering::SeqCst), 0);
}
