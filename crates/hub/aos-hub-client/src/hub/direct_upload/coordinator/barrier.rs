//! Replays bounded completion pages while preserving original dependency phases.
//!
//! Independent single-part metadata pages overlap: a new page starts as soon as
//! any in-flight page replies, so one slow page never idles the others. Content
//! and multipart pages retain serial completion. After any error no further
//! page starts, and every dispatched neighbor drains before the error returns;
//! only validated Committed replies enter this barrier's local cache.

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use aos_transfer::direct_upload::DirectRetainedCompletion;
use futures_util::stream::{FuturesUnordered, StreamExt as _};

use super::*;

// One admitted descriptor wave also bounds retained completion work. Final
// promotion has its own server-owned dependency checks and shared provider pool.
const MAX_PARALLEL_COMPLETION_BATCHES: usize = 8;

struct Progress {
    confirmed: Vec<String>,
    pending: bool,
}

/// One dispatched completion page and the number of originals it carries.
type InFlightWave<'a> =
    Pin<Box<dyn Future<Output = (usize, Result<Progress, DirectClientError>)> + Send + 'a>>;

/// Completion pages currently dispatched by one barrier pass.
///
/// Results fold into the pass as each page replies. The first error stops new
/// dispatch; [`Self::drain`] still observes every neighbor before returning it.
struct InFlight<'a> {
    waves: FuturesUnordered<InFlightWave<'a>>,
    queued: usize,
    failure: Option<DirectClientError>,
}

impl<'a> InFlight<'a> {
    fn new() -> Self {
        Self {
            waves: FuturesUnordered::new(),
            queued: 0,
            failure: None,
        }
    }

    fn push(&mut self, items: usize, wave: InFlightWave<'a>) {
        self.queued += items;
        self.waves.push(wave);
    }

    /// Waits for one dispatched page and folds its result into the pass.
    async fn next(&mut self, confirmed: &mut BTreeSet<String>, pending: &mut bool) {
        let Some((items, result)) = self.waves.next().await else {
            return;
        };
        self.queued -= items;
        match result {
            Ok(progress) => {
                confirmed.extend(progress.confirmed);
                *pending |= progress.pending;
            }
            Err(error) => {
                self.failure.get_or_insert(error);
            }
        }
    }

    /// Makes room for another page of `items` within the item and page bounds.
    async fn reserve(
        &mut self,
        items: usize,
        confirmed: &mut BTreeSet<String>,
        pending: &mut bool,
    ) -> Result<(), DirectClientError> {
        while self.failure.is_none()
            && !self.waves.is_empty()
            && (self.waves.len() == MAX_PARALLEL_COMPLETION_BATCHES
                || self.queued + items > MAX_DIRECT_BATCH_ITEMS)
        {
            self.next(confirmed, pending).await;
        }
        if self.failure.is_some() {
            return self.drain(confirmed, pending).await;
        }

        Ok(())
    }

    /// Observes every dispatched page, then returns the first error, if any.
    async fn drain(
        &mut self,
        confirmed: &mut BTreeSet<String>,
        pending: &mut bool,
    ) -> Result<(), DirectClientError> {
        while !self.waves.is_empty() {
            self.next(confirmed, pending).await;
        }
        self.failure.take().map_or(Ok(()), Err)
    }
}

impl DirectUploadCoordinator {
    pub(super) async fn finish_phase(
        &self,
        timeout: Duration,
        phase: Option<DirectDependencyPhase>,
    ) -> Result<(), DirectClientError> {
        let _phase_clock = PhaseClock {
            started: std::time::Instant::now(),
            total: &self.barrier_millis,
        };
        if timeout.is_zero() || timeout > Duration::from_secs(60 * 60) {
            return Err(DirectClientError::Invalid);
        }
        let deadline = tokio::time::Instant::now()
            .checked_add(timeout)
            .ok_or(DirectClientError::Invalid)?;
        // Confirmation belongs to this barrier only. Reopening independently
        // rechecks every original, including already committed content.
        let mut confirmed = BTreeSet::new();
        loop {
            let mut after = None;
            let mut pending = false;
            let mut count = 0u64;
            let mut in_flight = InFlight::new();
            loop {
                let page = match before_deadline(
                    deadline,
                    self.store.completion_page(
                        after.as_deref(),
                        self.capabilities.maximum_batch_items as usize,
                    ),
                )
                .await
                {
                    Ok(page) => page,
                    Err(error) => {
                        in_flight.drain(&mut confirmed, &mut pending).await?;
                        return Err(error);
                    }
                };
                let mut items = Vec::new();
                for item in page.items {
                    if phase.is_some_and(|phase| item.intent.dependency_phase != phase) {
                        continue;
                    }
                    let checked = count.checked_add(1).zip(item.request.fingerprint().ok());
                    let Some((next_count, fingerprint)) = checked else {
                        in_flight.drain(&mut confirmed, &mut pending).await?;
                        return Err(DirectClientError::Invalid);
                    };
                    count = next_count;
                    if !confirmed.contains(&fingerprint) {
                        items.push(item);
                    }
                }
                if !items.is_empty() {
                    let metadata = items.iter().all(|item| {
                        item.intent.dependency_phase != DirectDependencyPhase::Content
                            && item.intent.byte_size.get() <= item.intent.part_size.get()
                    });
                    if metadata {
                        in_flight
                            .reserve(items.len(), &mut confirmed, &mut pending)
                            .await?;
                        in_flight.push(
                            items.len(),
                            Box::pin(async move {
                                let count = items.len();
                                (count, self.complete_wave(deadline, items).await)
                            }),
                        );
                    } else {
                        // Content and multipart pages run alone, after every
                        // earlier metadata page has replied.
                        in_flight.drain(&mut confirmed, &mut pending).await?;
                        let progress = self.complete_wave(deadline, items).await?;
                        confirmed.extend(progress.confirmed);
                        pending |= progress.pending;
                    }
                }
                let Some(next) = page.next_after else {
                    break;
                };
                after = Some(next);
                if tokio::time::Instant::now() >= deadline {
                    in_flight.drain(&mut confirmed, &mut pending).await?;
                    return Err(DirectClientError::ControlUnavailable);
                }
            }
            in_flight.drain(&mut confirmed, &mut pending).await?;
            if count == 0 {
                return Err(DirectClientError::Invalid);
            }
            if !pending {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(DirectClientError::ControlUnavailable);
            }
            let next = tokio::time::Instant::now()
                .checked_add(Duration::from_millis(250))
                .unwrap_or(deadline)
                .min(deadline);
            tokio::time::sleep_until(next).await;
        }
    }

    async fn complete_wave(
        &self,
        deadline: tokio::time::Instant,
        items: Vec<DirectRetainedCompletion>,
    ) -> Result<Progress, DirectClientError> {
        let mut confirmed = Vec::new();
        let mut pending = false;
        let discovery = before_deadline(deadline, self.control.snapshot()).await?;
        let mut requests = Vec::with_capacity(items.len());
        for item in &items {
            let placements: Vec<_> = item
                .request
                .manifests
                .iter()
                .map(|manifest| manifest.placement.clone())
                .collect();
            discovery
                .validate_placements_for(&discovery_target(&discovery), &placements, now()?)
                .map_err(|_| DirectClientError::Invalid)?;
            requests.push(item.request.clone());
        }
        let members: Vec<_> = requests
            .iter()
            .map(|request| request.operation_id.as_bytes())
            .collect();
        let batch = DirectBatch {
            operation_id: commitment("completion-barrier-wave", &members),
            items: requests,
        };
        if encode_direct_control(&batch)
            .map_err(|_| DirectClientError::Invalid)?
            .len()
            > self.capabilities.maximum_control_bytes as usize
        {
            return Err(DirectClientError::Invalid);
        }
        let request = DirectUploadRequest::CompleteBatch(batch);
        let response = before_deadline(deadline, execute_retry(&self.control, &request)).await?;
        if response.sessions.len() != items.len() || !response.grants.is_empty() {
            return Err(DirectClientError::Invalid);
        }
        let mut seen = std::collections::BTreeSet::new();
        for status in &response.sessions {
            if !seen.insert(&status.session.session_id) {
                return Err(DirectClientError::Invalid);
            }
            let item = items
                .iter()
                .find(|item| item.request.session == status.session)
                .ok_or(DirectClientError::Invalid)?;
            let placements: Vec<_> = item
                .request
                .manifests
                .iter()
                .map(|manifest| manifest.placement.clone())
                .collect();
            status
                .validate_for(&item.request.session, &item.intent, &placements)
                .map_err(|_| DirectClientError::Invalid)?;
            match status.state {
                DirectSessionState::Committed => {
                    confirmed.push(
                        item.request
                            .fingerprint()
                            .map_err(|_| DirectClientError::Invalid)?,
                    );
                }
                DirectSessionState::Freezing
                | DirectSessionState::CompletingStaging
                | DirectSessionState::StagedVerified => pending = true,
                _ => return Err(DirectClientError::Blocked),
            }
        }
        Ok(Progress { confirmed, pending })
    }
}
