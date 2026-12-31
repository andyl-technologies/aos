//! Replays bounded completion pages while preserving original dependency phases.
//!
//! Independent single-part pages (both `Content` and metadata/visibility)
//! overlap: a new page starts as soon as any in-flight page replies, so one
//! slow page never idles the others. Multipart originals are split from each
//! page and retain serial completion among themselves: at most one multipart
//! page is in flight, alongside the overlapping single-part pages. The server
//! owns the dependency checks between phases, so single-part `Content` pages
//! are mutually independent and never need to serialize behind one another or
//! wait for metadata. After any error no further page starts, and every
//! dispatched neighbor drains before the error returns; only validated
//! Committed replies enter the coordinator's committed set.
//!
//! The first pass reads every retained original from the journal and resends
//! each one this coordinator has not yet seen Committed, whether from staging,
//! background completion or an earlier barrier. Later passes resend only the
//! originals whose last reply was still pending, in journal order, instead of
//! rereading and revalidating every committed original. An unavailable control
//! or item reply leaves its originals pending for a later pass; passes without
//! a new commit back off up to a few seconds, always within the deadline.
//!
//! A `BlockedUnknown` refusal is scoped to its own original. That original is
//! never confirmed by the reply; it stays pending and is resent so the server
//! re-reads its authoritative state, while the page's other originals commit.
//! Only when every remaining original is blocked and none commits for a
//! bounded window does the barrier return `Blocked` for explicit
//! reconciliation. Denied and malformed replies still end the barrier.

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use aos_transfer::direct_upload::DirectRetainedCompletion;
use futures_util::stream::{FuturesUnordered, StreamExt as _};

use super::*;

// Bounded concurrent completion waves. Final promotion has its own
// server-owned dependency checks and shared provider pool; single-part pages
// hold no open source file descriptors and overlap up to these caps.
const MAX_PARALLEL_COMPLETION_BATCHES: usize = 8;
const MAX_IN_FLIGHT_COMPLETION_ITEMS: usize = MAX_PARALLEL_COMPLETION_BATCHES * 32;

/// Pause between passes that still made progress.
const PASS_INITIAL_DELAY: Duration = Duration::from_millis(250);

/// Cap on the pause after repeated passes without a new commit.
const PASS_MAXIMUM_DELAY: Duration = Duration::from_secs(4);

/// Returns the pause after `idle_passes` consecutive passes without a commit.
fn pass_delay(idle_passes: u32) -> Duration {
    PASS_INITIAL_DELAY
        .saturating_mul(1u32 << idle_passes.min(16))
        .min(PASS_MAXIMUM_DELAY)
}

/// How long only blocked originals may remain before the barrier gives up.
///
/// An unknown effect is often held by another invocation that is still
/// inside its own foreground window (at most 30 seconds) and settles it by
/// journaling its terminal. Resending past that window cannot help, so the
/// barrier then reports the originals for explicit reconciliation. Tests use
/// a short window so they need not wait for real foreground expiry.
pub(super) const BLOCKED_PATIENCE: Duration = if cfg!(test) {
    Duration::from_millis(1500)
} else {
    Duration::from_secs(60)
};

/// One original whose latest validated reply confirmed terminal `Committed`.
#[derive(Clone, Debug)]
pub(super) struct ConfirmedSession {
    /// Canonical fingerprint of the retained `DirectCompleteRequest`.
    pub(super) fingerprint: String,
    /// Server-confirmed settled session reference eligible for journal pruning.
    pub(super) session: DirectSessionRef,
    /// Dependency phase of the settled object.
    pub(super) phase: DirectDependencyPhase,
}

/// Validated outcome of one completion page.
pub(super) struct Progress {
    /// Originals whose validated reply was Committed.
    pub(super) confirmed: Vec<ConfirmedSession>,
    /// Originals whose validated reply was not yet Committed.
    pub(super) unconfirmed: Vec<Unconfirmed>,
}

/// One original whose latest validated reply did not confirm its commit.
pub(super) struct Unconfirmed {
    /// The exact retained original, resent unchanged.
    pub(super) item: DirectRetainedCompletion,
    /// The reply reported an unknown effect rather than pending server work.
    ///
    /// Such an original never commits by waiting alone; it is resent so the
    /// server can re-read its authoritative state, while its neighbors keep
    /// progressing independently.
    pub(super) blocked: bool,
}

/// One dispatched completion page, its originals and whether it is serial.
type InFlightWave<'a> =
    Pin<Box<dyn Future<Output = (usize, bool, Result<Progress, DirectClientError>)> + Send + 'a>>;

/// Completion pages currently dispatched by one barrier pass.
///
/// Results fold into the pass as each page replies. The first error stops new
/// dispatch; [`Self::drain`] still observes every neighbor before returning it.
struct InFlight<'a> {
    waves: FuturesUnordered<InFlightWave<'a>>,
    queued: usize,
    /// Multipart pages in flight; never more than one.
    serial: usize,
    failure: Option<DirectClientError>,
}

impl<'a> InFlight<'a> {
    fn new() -> Self {
        Self {
            waves: FuturesUnordered::new(),
            queued: 0,
            serial: 0,
            failure: None,
        }
    }

    fn push(&mut self, items: usize, serial: bool, wave: InFlightWave<'a>) {
        self.queued += items;
        self.serial += usize::from(serial);
        self.waves.push(wave);
    }

    /// Waits for one dispatched page and folds its result into the pass.
    async fn next(
        &mut self,
        confirmed: &mut BTreeSet<String>,
        settled: &mut Vec<ConfirmedSession>,
        pending: &mut Vec<Unconfirmed>,
    ) {
        let Some((items, serial, result)) = self.waves.next().await else {
            return;
        };
        self.queued -= items;
        self.serial -= usize::from(serial);
        match result {
            Ok(progress) => {
                for entry in progress.confirmed {
                    confirmed.insert(entry.fingerprint.clone());
                    settled.push(entry);
                }
                pending.extend(progress.unconfirmed);
            }
            Err(error) => {
                self.failure.get_or_insert(error);
            }
        }
    }

    /// Makes room for another page of `items` within the item and page bounds.
    ///
    /// A serial page also waits for the previous serial page to reply.
    async fn reserve(
        &mut self,
        items: usize,
        serial: bool,
        confirmed: &mut BTreeSet<String>,
        settled: &mut Vec<ConfirmedSession>,
        pending: &mut Vec<Unconfirmed>,
    ) -> Result<(), DirectClientError> {
        while self.failure.is_none()
            && !self.waves.is_empty()
            && (self.waves.len() == MAX_PARALLEL_COMPLETION_BATCHES
                || self.queued + items > MAX_IN_FLIGHT_COMPLETION_ITEMS
                || (serial && self.serial > 0))
        {
            self.next(confirmed, settled, pending).await;
        }
        if self.failure.is_some() {
            return self.drain(confirmed, settled, pending).await;
        }

        Ok(())
    }

    /// Observes every dispatched page, then returns the first error, if any.
    async fn drain(
        &mut self,
        confirmed: &mut BTreeSet<String>,
        settled: &mut Vec<ConfirmedSession>,
        pending: &mut Vec<Unconfirmed>,
    ) -> Result<(), DirectClientError> {
        while !self.waves.is_empty() {
            self.next(confirmed, settled, pending).await;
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

        // Confirmation is shared only within this coordinator: validated
        // Committed replies from staging, background pages and earlier
        // barriers. A reopened coordinator starts empty and independently
        // rechecks every original, including already committed content.
        let mut confirmed = self.background.committed();
        let result = self.replay_phase(deadline, phase, &mut confirmed).await;
        self.background.record_committed(confirmed);

        // Every Content original of this run has now committed, which is
        // when Native admits Visibility, so background pages may re-drive it.
        // Once the full barrier (`phase == None`) completes cleanly and zero
        // unresolved rows remain, rotate `run_id` so subsequent runs against
        // the default journal derive fresh operation identities.
        if result.is_ok() {
            self.background.open_visibility();
            if phase.is_none() {
                self.store.rotate_run_id_if_empty().await?;
            }
        }
        result
    }

    /// Replays every retained original of `phase` until each is Committed.
    async fn replay_phase(
        &self,
        deadline: tokio::time::Instant,
        phase: Option<DirectDependencyPhase>,
        confirmed: &mut BTreeSet<String>,
    ) -> Result<(), DirectClientError> {
        let mut retained: Option<Vec<DirectRetainedCompletion>> = None;
        let mut idle_passes = 0u32;
        // Set while every pending original is blocked and nothing commits.
        let mut blocked_since: Option<tokio::time::Instant> = None;
        loop {
            let committed_before = confirmed.len();
            let mut pending = Vec::new();
            let mut pass_settled = Vec::new();
            let mut in_flight = InFlight::new();
            let pass_result = match retained.take() {
                None => {
                    self.first_pass(
                        deadline,
                        phase,
                        &mut in_flight,
                        confirmed,
                        &mut pass_settled,
                        &mut pending,
                    )
                    .await
                }
                Some(originals) => {
                    let page = (self.capabilities.maximum_batch_items as usize).max(1);
                    let mut originals = originals.into_iter().peekable();
                    let mut dispatch_result = Ok(());
                    while originals.peek().is_some() {
                        let items: Vec<_> = originals.by_ref().take(page).collect();
                        if let Err(error) = self
                            .dispatch(
                                deadline,
                                &mut in_flight,
                                items,
                                confirmed,
                                &mut pass_settled,
                                &mut pending,
                            )
                            .await
                        {
                            dispatch_result = Err(error);
                            break;
                        }
                        if tokio::time::Instant::now() >= deadline {
                            let _ = in_flight
                                .drain(confirmed, &mut pass_settled, &mut pending)
                                .await;
                            dispatch_result = Err(DirectClientError::ControlUnavailable);
                            break;
                        }
                    }
                    dispatch_result
                }
            };
            let drain_result = in_flight
                .drain(confirmed, &mut pass_settled, &mut pending)
                .await;

            // Prune every session authoritatively confirmed `Committed` (or
            // already server-verified) in this pass once pagination has ended,
            // strictly preserving any still-pending or blocked originals.
            if !pass_settled.is_empty() {
                self.background.record_committed_sessions(&pass_settled);
                let sessions: Vec<_> = pass_settled
                    .iter()
                    .map(|entry| entry.session.clone())
                    .collect();
                let prune_result = self.store.prune_settled_sessions(&sessions).await;
                if pass_result.is_ok() && drain_result.is_ok() {
                    prune_result?;
                }
            }
            pass_result?;
            drain_result?;

            if pending.is_empty() {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(DirectClientError::ControlUnavailable);
            }
            let progressed = confirmed.len() > committed_before;

            // Blocked originals never stop their neighbors. Once only they
            // remain and stop committing, they get one bounded window to be
            // settled by the server before the barrier fails closed.
            if progressed || pending.iter().any(|original| !original.blocked) {
                blocked_since = None;
            } else if blocked_since
                .get_or_insert_with(tokio::time::Instant::now)
                .elapsed()
                >= BLOCKED_PATIENCE
            {
                return Err(DirectClientError::Blocked);
            }

            // Pages may reply in any order; resend in the journal's order.
            let mut originals: Vec<_> = pending.into_iter().map(|original| original.item).collect();
            originals.sort_by(|left, right| {
                left.request
                    .session
                    .session_id
                    .cmp(&right.request.session.session_id)
            });
            retained = Some(originals);

            // A pass that committed nothing backs off; any progress resets it.
            idle_passes = if progressed {
                0
            } else {
                idle_passes.saturating_add(1)
            };
            let next = tokio::time::Instant::now()
                .checked_add(pass_delay(idle_passes))
                .unwrap_or(deadline)
                .min(deadline);
            tokio::time::sleep_until(next).await;
        }
    }

    /// Reads every retained original of `phase` once and dispatches its pages.
    async fn first_pass<'a>(
        &'a self,
        deadline: tokio::time::Instant,
        phase: Option<DirectDependencyPhase>,
        in_flight: &mut InFlight<'a>,
        confirmed: &mut BTreeSet<String>,
        settled: &mut Vec<ConfirmedSession>,
        pending: &mut Vec<Unconfirmed>,
    ) -> Result<(), DirectClientError> {
        let mut after = None;
        let mut count = 0u64;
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
                    in_flight.drain(confirmed, settled, pending).await?;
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
                    in_flight.drain(confirmed, settled, pending).await?;
                    return Err(DirectClientError::Invalid);
                };
                count = next_count;
                if self.is_verified_intent(&item.intent) {
                    confirmed.insert(fingerprint.clone());
                    settled.push(ConfirmedSession {
                        fingerprint,
                        session: item.request.session,
                        phase: item.intent.dependency_phase,
                    });
                    continue;
                }
                if !confirmed.contains(&fingerprint) {
                    items.push(item);
                }
            }
            if !items.is_empty() {
                self.dispatch(deadline, in_flight, items, confirmed, settled, pending)
                    .await?;
            }
            let Some(next) = page.next_after else {
                break;
            };
            after = Some(next);
            if tokio::time::Instant::now() >= deadline {
                in_flight.drain(confirmed, settled, pending).await?;
                return Err(DirectClientError::ControlUnavailable);
            }
        }
        let previously_confirmed = match phase {
            Some(phase) => self.background.has_committed_phase(phase),
            None => self.background.has_any_committed(),
        };
        if count == 0 && !previously_confirmed {
            in_flight.drain(confirmed, settled, pending).await?;
            return Err(DirectClientError::Invalid);
        }

        Ok(())
    }

    /// Starts one page, split into overlapping single-part and serial multipart lanes.
    async fn dispatch<'a>(
        &'a self,
        deadline: tokio::time::Instant,
        in_flight: &mut InFlight<'a>,
        items: Vec<DirectRetainedCompletion>,
        confirmed: &mut BTreeSet<String>,
        settled: &mut Vec<ConfirmedSession>,
        pending: &mut Vec<Unconfirmed>,
    ) -> Result<(), DirectClientError> {
        let (parallel, serial): (Vec<_>, Vec<_>) = items
            .into_iter()
            .partition(|item| item.intent.byte_size.get() <= item.intent.part_size.get());
        for (items, serial) in [(serial, true), (parallel, false)] {
            if items.is_empty() {
                continue;
            }
            in_flight
                .reserve(items.len(), serial, confirmed, settled, pending)
                .await?;
            in_flight.push(
                items.len(),
                serial,
                Box::pin(async move {
                    let count = items.len();
                    (count, serial, self.complete_wave(deadline, items).await)
                }),
            );
        }

        Ok(())
    }

    /// Resends one page of retained originals and validates every reply.
    ///
    /// The barrier and the background pump share this exact request shape.
    pub(super) async fn complete_wave(
        &self,
        deadline: tokio::time::Instant,
        items: Vec<DirectRetainedCompletion>,
    ) -> Result<Progress, DirectClientError> {
        let mut confirmed = Vec::new();
        // Pending originals by session, flagged when blocked on an unknown effect.
        let mut waiting = std::collections::BTreeMap::new();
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
        let response = match before_deadline(deadline, execute_retry(&self.control, &request)).await
        {
            Ok(response) => response,
            // Unavailable means a control dependency is temporarily down,
            // not that an original failed. The originals stay pending so
            // the caller resends them after its backoff, within its own
            // deadline; blocked, denied and invalid replies stay fatal.
            Err(DirectClientError::ControlUnavailable)
                if tokio::time::Instant::now() < deadline =>
            {
                return Ok(Progress {
                    confirmed: Vec::new(),
                    unconfirmed: items
                        .into_iter()
                        .map(|item| Unconfirmed {
                            item,
                            blocked: false,
                        })
                        .collect(),
                });
            }
            Err(error) => return Err(error),
        };
        if !response.grants.is_empty() {
            return Err(DirectClientError::Invalid);
        }

        // Each refusal names one original of this page by its Complete
        // operation or session. A refused original is never confirmed by a
        // status in the same reply; the next resend reads it again.
        let mut refused = std::collections::BTreeMap::new();
        for error in &response.errors {
            let item = items
                .iter()
                .find(|item| {
                    error.item_id == item.request.operation_id
                        || error.item_id == item.request.session.session_id
                })
                .ok_or(DirectClientError::Invalid)?;
            let blocked = match error.code {
                DirectItemErrorCode::BlockedUnknown => true,
                DirectItemErrorCode::Unavailable => false,
                DirectItemErrorCode::Expired => return Err(DirectClientError::Blocked),
                _ => return Err(DirectClientError::Invalid),
            };
            *refused
                .entry(item.request.session.session_id.clone())
                .or_insert(false) |= blocked;
        }

        let mut seen = std::collections::BTreeSet::new();
        for status in &response.sessions {
            if !seen.insert(status.session.session_id.clone()) {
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
            if refused.contains_key(&status.session.session_id) {
                continue;
            }
            match status.state {
                DirectSessionState::Committed => {
                    confirmed.push(ConfirmedSession {
                        fingerprint: item
                            .request
                            .fingerprint()
                            .map_err(|_| DirectClientError::Invalid)?,
                        session: item.request.session.clone(),
                        phase: item.intent.dependency_phase,
                    });
                }
                DirectSessionState::Freezing
                | DirectSessionState::CompletingStaging
                | DirectSessionState::StagedVerified
                | DirectSessionState::Promoting => {
                    waiting.insert(status.session.session_id.clone(), false);
                }
                DirectSessionState::BlockedUnknown => {
                    waiting.insert(status.session.session_id.clone(), true);
                }
                _ => return Err(DirectClientError::Blocked),
            }
        }

        // Every original has a refusal, exactly one validated status, or both.
        if items.iter().any(|item| {
            let session = &item.request.session.session_id;
            !refused.contains_key(session) && !seen.contains(session)
        }) {
            return Err(DirectClientError::Invalid);
        }
        let unconfirmed = items
            .into_iter()
            .filter_map(|item| {
                let session = &item.request.session.session_id;
                let blocked = refused
                    .get(session)
                    .or_else(|| waiting.get(session))
                    .copied()?;
                Some(Unconfirmed { item, blocked })
            })
            .collect();
        Ok(Progress {
            confirmed,
            unconfirmed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_passes_back_off_up_to_the_cap_and_progress_resets() {
        let delays: Vec<_> = (0..6).map(pass_delay).collect();

        assert_eq!(
            delays,
            [250, 500, 1000, 2000, 4000, 4000].map(Duration::from_millis)
        );
        assert_eq!(pass_delay(u32::MAX), PASS_MAXIMUM_DELAY);
    }
}
