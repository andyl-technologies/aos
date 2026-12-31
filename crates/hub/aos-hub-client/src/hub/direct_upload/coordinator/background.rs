//! Re-drives retained completions in the background with bounded backpressure.
//!
//! A staging batch's Complete usually returns a pending state: the server
//! verifies staged bytes asynchronously and only a later resend of the same
//! original request promotes and commits it. Without help, every such resend
//! waits for the final barrier, after all staging, creating an O(N) gap
//! between early `BeginBatch` admissions and their `CompleteBatch` commits.
//! This module resends pending originals while later batches are still staging
//! and bounds uncommitted occupancy to a fixed window (`W`) via admission
//! backpressure, so commit latency, unpromoted storage footprint, and local
//! uncommitted state stay O(W) regardless of total publication size.
//!
//! The rules that keep this equivalent to the barrier:
//!
//! - Pages carry only retained originals and go through the barrier's own
//!   `complete_wave`, so each request is exactly what the barrier would send.
//! - Content originals are re-driven freely. Visibility originals are queued
//!   only after a Content barrier of this coordinator has passed, because the
//!   server admits them only once every immutable dependency is committed.
//! - Only validated Committed replies enter the coordinator's committed set.
//!   The barrier still reads every original from the journal and skips only
//!   those members; a reopened coordinator starts empty and rechecks all.
//! - Newly staged pending originals are never silently dropped. Instead, new
//!   staging batch admission waits asynchronously while uncommitted occupancy
//!   (`tracked + reserved`) is at or above the configured window bound, waking
//!   as background commits confirm or in-flight reservations release.
//! - Background work runs only inside a staging call. When staging ends, for
//!   success or failure, no new page starts and every dispatched page drains
//!   before the call returns. An unavailable control, item reply, or page
//!   timeout keeps its originals tracked and requeues them with backoff; a
//!   non-transient failure stops background work, records the terminal error,
//!   and wakes backpressured staging callers so they fail closed immediately
//!   rather than hanging.
//! - A `BlockedUnknown` refusal concerns only its own original. That original
//!   is left to the barrier, which reconciles or reports it; the page's other
//!   originals and every later page keep being re-driven.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use aos_transfer::direct_upload::DirectRetainedCompletion;
use futures_util::stream::{FuturesUnordered, StreamExt as _};
use tokio::time::Instant;

use super::barrier::{ConfirmedSession, Progress};
use super::*;

/// Completion pages the background pump keeps in flight at once.
///
/// Staging keeps up to eight batches in flight; running up to four concurrent
/// background completion pages keeps verification commits overlapping staging
/// on large publications without starving staging controls.
pub(super) const MAX_BACKGROUND_COMPLETION_PAGES: usize = 4;

/// Maximum uncommitted originals allowed before staging applies backpressure.
///
/// Eight parallel staging batches of up to 32 items occupy 256 slots while four
/// concurrent background completion pages drain 128 items per round trip. A
/// 512-item window gives 2x pipeline headroom so healthy uploads stay at full
/// concurrency while strictly bounding unpromoted staging footprint and
/// `BeginBatch`-to-`Committed` latency to O(W) instead of O(N).
pub(super) const MAX_UNCOMMITTED_ORIGINALS: usize = 512;

/// Upper bound on one background page, independent of the barrier timeout.
const BACKGROUND_PAGE_TIMEOUT: Duration = Duration::from_secs(120);

/// Maximum time a backpressured staging admission waits for window capacity.
///
/// Long enough for slow multi-GiB server-side verification or brief control
/// outages without false failures, while ensuring a permanently stalled control
/// plane fails closed instead of hanging indefinitely.
const DEFAULT_BACKPRESSURE_WAIT_TIMEOUT: Duration = Duration::from_secs(600);

/// Delay schedule for resending one pending original.
#[derive(Clone, Copy, Debug)]
pub(super) struct Backoff {
    /// Wait after staging before the first resend; verification takes time.
    pub(super) initial: Duration,
    /// Cap on the doubling delay between later resends.
    pub(super) maximum: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Self {
            initial: Duration::from_secs(1),
            maximum: Duration::from_secs(8),
        }
    }
}

impl Backoff {
    fn delay(self, attempts: u32) -> Duration {
        aos_core::retry::ExponentialBackoff::new(self.initial, self.maximum)
            .delay_for_attempt(attempts)
    }
}

/// One retained original waiting for its next background resend.
struct Entry {
    item: DirectRetainedCompletion,
    fingerprint: String,
    attempts: u32,
}

#[derive(Default)]
struct State {
    /// Validated Committed fingerprints observed by this coordinator.
    committed: BTreeSet<String>,
    /// Whether at least one `Content` session has been confirmed `Committed`
    /// in this coordinator (so barriers succeed cleanly after settled rows are
    /// pruned from SQLite).
    committed_content: bool,
    /// Whether at least one `LeafMetadata` session has been confirmed `Committed`
    /// in this coordinator.
    committed_leaf_metadata: bool,
    /// Whether at least one `Visibility` session has been confirmed `Committed`
    /// in this coordinator.
    committed_visibility: bool,
    /// Queued originals keyed by due time and an insertion tiebreak.
    queue: BTreeMap<(Instant, u64), Entry>,
    /// Fingerprints queued or in flight, to avoid duplicate tracking.
    tracked: BTreeSet<String>,
    /// Originals admitted into currently in-flight staging batches.
    reserved: usize,
    sequence: u64,
    /// Set once a Content barrier passes; Visibility may then be re-driven.
    visibility_open: bool,
    /// Set after a non-transient background failure.
    disabled: bool,
    /// First non-transient error that stopped the background pump.
    terminal_error: Option<DirectClientError>,
}

/// RAII reservation of uncommitted window slots for one admitted staging batch.
///
/// Holding a reservation while a staging batch prepares and uploads prevents
/// concurrent staging waves from overshooting the uncommitted window by more
/// than one admitted batch before their completions enter `tracked`. Dropping
/// the permit releases any remaining reservation and wakes waiting callers.
pub(super) struct WindowPermit<'a> {
    background: &'a BackgroundCompletion,
    reserved: usize,
}

impl<'a> WindowPermit<'a> {
    /// Splits `count` reserved slots into a child permit for one sub-batch.
    pub(super) fn split(&mut self, count: usize) -> Self {
        let taken = count.min(self.reserved);
        self.reserved -= taken;
        Self {
            background: self.background,
            reserved: taken,
        }
    }

    /// Consumes the permit, returning its reserved count without running
    /// `Drop`, so the caller can release it atomically under the state lock.
    fn take_reserved(mut self) -> usize {
        let count = self.reserved;
        self.reserved = 0;
        count
    }
}

impl Drop for WindowPermit<'_> {
    fn drop(&mut self) {
        if self.reserved == 0 {
            return;
        }
        let count = self.reserved;
        self.reserved = 0;
        self.background.release_reserved(count);
    }
}

/// Coordinator-owned background completion and backpressure state.
pub(super) struct BackgroundCompletion {
    state: Mutex<State>,
    /// Wakes the background pump when new or requeued items become available.
    wake: tokio::sync::Notify,
    /// Wakes backpressured staging admissions when slots free or the pump fails.
    capacity: tokio::sync::Notify,
    backoff: Backoff,
    max_uncommitted: usize,
    backpressure_timeout: Duration,
    /// Originals committed by background pages, for diagnostics.
    commits: AtomicU64,
}

impl Default for BackgroundCompletion {
    fn default() -> Self {
        Self::new(Backoff::default())
    }
}

impl BackgroundCompletion {
    pub(super) fn new(backoff: Backoff) -> Self {
        Self {
            state: Mutex::new(State::default()),
            wake: tokio::sync::Notify::new(),
            capacity: tokio::sync::Notify::new(),
            backoff,
            max_uncommitted: MAX_UNCOMMITTED_ORIGINALS,
            backpressure_timeout: DEFAULT_BACKPRESSURE_WAIT_TIMEOUT,
            commits: AtomicU64::new(0),
        }
    }

    /// Builds a background controller with explicit window and wait bounds for
    /// deterministic backpressure tests.
    #[cfg(test)]
    pub(super) fn with_limits(
        backoff: Backoff,
        max_uncommitted: usize,
        backpressure_timeout: Duration,
    ) -> Self {
        Self {
            state: Mutex::new(State::default()),
            wake: tokio::sync::Notify::new(),
            capacity: tokio::sync::Notify::new(),
            backoff,
            max_uncommitted: max_uncommitted.max(1),
            backpressure_timeout,
            commits: AtomicU64::new(0),
        }
    }

    /// Returns how many originals background pages have committed.
    pub(super) fn commits(&self) -> u64 {
        self.commits.load(Ordering::Relaxed)
    }

    /// Returns the total tracked and in-flight reserved uncommitted count.
    #[cfg(test)]
    pub(super) fn uncommitted_count(&self) -> usize {
        let state = self.lock();
        state.tracked.len().saturating_add(state.reserved)
    }

    /// Returns how many pending originals are currently tracked by the pump.
    #[cfg(test)]
    pub(super) fn tracked_count(&self) -> usize {
        self.lock().tracked.len()
    }

    /// Returns a copy of every validated Committed fingerprint so far.
    pub(super) fn committed(&self) -> BTreeSet<String> {
        self.lock().committed.clone()
    }

    /// Returns whether this coordinator has already confirmed at least one
    /// `Committed` session across any dependency phase.
    pub(super) fn has_any_committed(&self) -> bool {
        let state = self.lock();
        !state.committed.is_empty()
            || state.committed_content
            || state.committed_leaf_metadata
            || state.committed_visibility
    }

    /// Returns whether this coordinator has already confirmed at least one
    /// `Committed` session in `phase`.
    pub(super) fn has_committed_phase(&self, phase: DirectDependencyPhase) -> bool {
        let state = self.lock();
        match phase {
            DirectDependencyPhase::Content => state.committed_content,
            DirectDependencyPhase::LeafMetadata => state.committed_leaf_metadata,
            DirectDependencyPhase::Visibility => state.committed_visibility,
        }
    }

    /// Fails closed if a non-transient background error has stopped the pump.
    ///
    /// # Errors
    /// Returns the terminal [`DirectClientError`] observed by the pump.
    pub(super) fn check_terminal_error(&self) -> Result<(), DirectClientError> {
        let state = self.lock();
        if let Some(error) = state.terminal_error {
            return Err(error);
        }
        if state.disabled {
            return Err(DirectClientError::Blocked);
        }
        Ok(())
    }

    /// Waits until uncommitted occupancy falls below the window bound and
    /// reserves `count` slots for the newly admitted staging batch.
    ///
    /// The caller must run this while [`DirectUploadCoordinator::with_background_completion`]
    /// is pumping commits so tracked originals can drain. Registering the
    /// `Notify` future before releasing the mutex prevents missed wakeups.
    ///
    /// # Errors
    /// Returns the background pump's non-transient error if the pump disabled
    /// itself, or [`DirectClientError::ControlUnavailable`] if capacity does
    /// not open before `backpressure_timeout`.
    pub(super) async fn acquire_capacity(
        &self,
        count: usize,
    ) -> Result<WindowPermit<'_>, DirectClientError> {
        let deadline = Instant::now() + self.backpressure_timeout;
        loop {
            let notified = self.capacity.notified();
            tokio::pin!(notified);
            // Register this waiter before inspecting state under the lock so
            // any concurrent commit or terminal failure after unlock wakes it.
            notified.as_mut().enable();
            {
                let mut state = self.lock();
                if let Some(error) = state.terminal_error {
                    return Err(error);
                }
                if state.disabled {
                    return Err(DirectClientError::Blocked);
                }
                if state.tracked.len().saturating_add(state.reserved) < self.max_uncommitted {
                    state.reserved = state.reserved.saturating_add(count);
                    return Ok(WindowPermit {
                        background: self,
                        reserved: count,
                    });
                }
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return Err(DirectClientError::ControlUnavailable);
            }
        }
    }

    /// Records validated Committed fingerprints and phases from confirmed
    /// sessions and clears any matching tracked entries so window capacity
    /// opens promptly.
    pub(super) fn record_committed_sessions(&self, sessions: &[ConfirmedSession]) {
        let capacity_opened = {
            let mut state = self.lock();
            let mut removed = false;
            for entry in sessions {
                state.committed.insert(entry.fingerprint.clone());
                state.mark_committed_phase(entry.phase);
                if state.tracked.remove(&entry.fingerprint) {
                    removed = true;
                }
            }
            if removed {
                state.prune_committed_queue();
            }
            removed && state.tracked.len().saturating_add(state.reserved) < self.max_uncommitted
        };
        if capacity_opened {
            self.capacity.notify_waiters();
        }
    }

    /// Records validated Committed fingerprints from any completion path and
    /// clears any matching tracked entries so window capacity opens promptly.
    pub(super) fn record_committed(&self, fingerprints: impl IntoIterator<Item = String>) {
        let capacity_opened = {
            let mut state = self.lock();
            let mut removed = false;
            for fingerprint in fingerprints {
                state.committed.insert(fingerprint.clone());
                if state.tracked.remove(&fingerprint) {
                    removed = true;
                }
            }
            if removed {
                state.prune_committed_queue();
            }
            removed && state.tracked.len().saturating_add(state.reserved) < self.max_uncommitted
        };
        if capacity_opened {
            self.capacity.notify_waiters();
        }
    }

    /// Allows Visibility originals to be re-driven after a Content barrier.
    pub(super) fn open_visibility(&self) {
        self.lock().visibility_open = true;
    }

    /// Queues pending originals whose phase may already be re-driven.
    ///
    /// Committed, duplicate and phase-closed originals are skipped. Eligible
    /// pending originals are never silently dropped: admission backpressure
    /// keeps the uncommitted set bounded instead.
    pub(super) fn enqueue(&self, items: Vec<DirectRetainedCompletion>) {
        let queued = {
            let mut state = self.lock();
            self.enqueue_locked(&mut state, items)
        };
        if queued {
            self.wake.notify_one();
        }
    }

    /// Records one staged batch's committed and pending originals while
    /// atomically releasing its in-flight staging reservation.
    pub(super) fn record_staged(
        &self,
        committed: Vec<String>,
        committed_phases: Vec<DirectDependencyPhase>,
        pending: Vec<DirectRetainedCompletion>,
        permit: WindowPermit<'_>,
    ) {
        let reserved = permit.take_reserved();
        let (queued, capacity_opened) = {
            let mut state = self.lock();
            state.reserved = state.reserved.saturating_sub(reserved);
            for phase in committed_phases {
                state.mark_committed_phase(phase);
            }
            let mut removed_tracked = false;
            for fingerprint in committed {
                state.committed.insert(fingerprint.clone());
                if state.tracked.remove(&fingerprint) {
                    removed_tracked = true;
                }
            }
            if removed_tracked {
                state.prune_committed_queue();
            }
            let queued = self.enqueue_locked(&mut state, pending);
            let capacity_opened =
                state.tracked.len().saturating_add(state.reserved) < self.max_uncommitted;
            (queued, capacity_opened)
        };
        if queued {
            self.wake.notify_one();
        }
        if capacity_opened {
            self.capacity.notify_waiters();
        }
    }

    fn enqueue_locked(&self, state: &mut State, items: Vec<DirectRetainedCompletion>) -> bool {
        if state.disabled {
            return false;
        }
        let due = Instant::now() + self.backoff.delay(0);
        let mut queued = false;
        for item in items {
            if item.intent.dependency_phase != DirectDependencyPhase::Content
                && !state.visibility_open
            {
                continue;
            }
            let Ok(fingerprint) = item.request.fingerprint() else {
                continue;
            };
            if state.committed.contains(&fingerprint) || !state.tracked.insert(fingerprint.clone())
            {
                continue;
            }
            state.push(
                due,
                Entry {
                    item,
                    fingerprint,
                    attempts: 0,
                },
            );
            queued = true;
        }
        queued
    }

    fn release_reserved(&self, count: usize) {
        let notify = {
            let mut state = self.lock();
            state.reserved = state.reserved.saturating_sub(count);
            state.tracked.len().saturating_add(state.reserved) < self.max_uncommitted
        };
        if notify {
            self.capacity.notify_waiters();
        }
    }

    /// Removes up to `maximum` originals that are due, in due order.
    ///
    /// Multipart originals are returned in their own page, mirroring the
    /// barrier's serial lane, so a page is either all single-part or one kind.
    fn take_due(&self, now: Instant, maximum: usize, serial_open: bool) -> Option<Vec<Entry>> {
        let mut state = self.lock();
        if state.disabled {
            return None;
        }
        let due: Vec<_> = state
            .queue
            .range(..=(now, u64::MAX))
            .map(|(key, entry)| (*key, is_serial(&entry.item)))
            .collect();
        let mut page = Vec::new();
        let mut page_serial = None;
        for (key, serial) in due {
            if page.len() == maximum {
                break;
            }
            if serial && !serial_open {
                continue;
            }
            if page_serial.is_some_and(|page_serial| page_serial != serial) {
                continue;
            }
            page_serial = Some(serial);
            let Some(entry) = state.queue.remove(&key) else {
                continue;
            };
            if state.committed.contains(&entry.fingerprint) {
                // The barrier or a staging reply already confirmed it.
                state.tracked.remove(&entry.fingerprint);
                continue;
            }
            page.push(entry);
        }
        (!page.is_empty()).then_some(page)
    }

    /// Returns the earliest due time of an original that may be dispatched.
    ///
    /// While the serial lane is busy, multipart originals are ignored so a
    /// due but blocked original never turns the pump's sleep into a spin.
    fn next_due(&self, serial_open: bool) -> Option<Instant> {
        let state = self.lock();
        if state.disabled {
            return None;
        }
        state
            .queue
            .iter()
            .find(|(_, entry)| serial_open || !is_serial(&entry.item))
            .map(|((due, _), _)| *due)
    }

    /// Folds one finished page into the shared state and wakes waiting callers
    /// when capacity opens or a non-transient error disables the pump.
    fn finish_page(
        &self,
        sent: Vec<(DirectRetainedCompletion, String, u32)>,
        result: Result<Progress, DirectClientError>,
    ) {
        let (requeued, notify_capacity) = {
            let mut state = self.lock();
            match result {
                Ok(progress) => {
                    let mut freed = false;
                    let committed = progress.confirmed.len() as u64;
                    for entry in progress.confirmed {
                        freed |= state.tracked.remove(&entry.fingerprint);
                        state.committed.insert(entry.fingerprint);
                        state.mark_committed_phase(entry.phase);
                    }
                    self.commits.fetch_add(committed, Ordering::Relaxed);
                    let now = Instant::now();
                    let mut requeued = false;
                    for original in progress.unconfirmed {
                        let item = original.item;
                        let Ok(fingerprint) = item.request.fingerprint() else {
                            continue;
                        };
                        if state.committed.contains(&fingerprint) {
                            freed |= state.tracked.remove(&fingerprint);
                            continue;
                        }
                        // An unknown effect is the barrier's to reconcile. Its
                        // neighbors keep being re-driven here as usual.
                        if original.blocked || state.disabled {
                            freed |= state.tracked.remove(&fingerprint);
                            continue;
                        }
                        let attempts = sent
                            .iter()
                            .find(|(_, sent_fp, _)| *sent_fp == fingerprint)
                            .map_or(0, |(_, _, attempts)| attempts.saturating_add(1));
                        let due = now + self.backoff.delay(attempts);
                        state.tracked.insert(fingerprint.clone());
                        state.push(
                            due,
                            Entry {
                                item,
                                fingerprint,
                                attempts,
                            },
                        );
                        requeued = true;
                    }
                    let notify_capacity = freed
                        && state.tracked.len().saturating_add(state.reserved)
                            < self.max_uncommitted;
                    (requeued, notify_capacity)
                }
                Err(DirectClientError::ControlUnavailable) => {
                    // Keep timed-out originals tracked and requeue them with
                    // backoff so no staged completion is dropped and
                    // backpressure stays engaged while the control plane stalls.
                    let now = Instant::now();
                    let mut requeued = false;
                    for (item, fingerprint, attempts) in sent {
                        if state.disabled || state.committed.contains(&fingerprint) {
                            state.tracked.remove(&fingerprint);
                            continue;
                        }
                        let next_attempts = attempts.saturating_add(1);
                        let due = now + self.backoff.delay(next_attempts);
                        state.tracked.insert(fingerprint.clone());
                        state.push(
                            due,
                            Entry {
                                item,
                                fingerprint,
                                attempts: next_attempts,
                            },
                        );
                        requeued = true;
                    }
                    let notify_capacity =
                        state.tracked.len().saturating_add(state.reserved) < self.max_uncommitted;
                    (requeued, notify_capacity)
                }
                Err(error) => {
                    // Non-transient background failure: stop the pump, retain
                    // the terminal error, and wake every waiting admission so
                    // staging fails closed instead of deadlocking.
                    state.disabled = true;
                    state.terminal_error.get_or_insert(error);
                    state.queue.clear();
                    state.tracked.clear();
                    (false, true)
                }
            }
        };
        if requeued {
            self.wake.notify_one();
        }
        if notify_capacity {
            self.capacity.notify_waiters();
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        // The state holds plain collections whose every update completes
        // under the lock, so a poisoned guard still holds consistent data.
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl State {
    fn mark_committed_phase(&mut self, phase: DirectDependencyPhase) {
        match phase {
            DirectDependencyPhase::Content => self.committed_content = true,
            DirectDependencyPhase::LeafMetadata => self.committed_leaf_metadata = true,
            DirectDependencyPhase::Visibility => self.committed_visibility = true,
        }
    }

    fn push(&mut self, due: Instant, entry: Entry) {
        self.sequence = self.sequence.wrapping_add(1);
        self.queue.insert((due, self.sequence), entry);
    }

    fn prune_committed_queue(&mut self) {
        let committed = &self.committed;
        self.queue
            .retain(|_, entry| !committed.contains(&entry.fingerprint));
    }
}

/// Multipart originals use the serial completion lane, as in the barrier.
fn is_serial(item: &DirectRetainedCompletion) -> bool {
    item.intent.byte_size.get() > item.intent.part_size.get()
}

fn clone_completion(item: &DirectRetainedCompletion) -> DirectRetainedCompletion {
    DirectRetainedCompletion {
        request: item.request.clone(),
        intent: item.intent.clone(),
    }
}

/// One background page, the originals it carried, and its reply.
type PumpPage<'a> = Pin<
    Box<
        dyn Future<
                Output = (
                    bool,
                    Vec<(DirectRetainedCompletion, String, u32)>,
                    Result<Progress, DirectClientError>,
                ),
            > + Send
            + 'a,
    >,
>;

impl DirectUploadCoordinator {
    /// Records one staged batch's replies for background completion and
    /// releases its in-flight uncommitted window reservation.
    ///
    /// Committed replies enter the committed set; pending ones queue their
    /// retained originals. A journal read failure skips tracking while still
    /// releasing the permit on return, since the barrier rereads and reports
    /// the journal authoritatively.
    pub(super) async fn note_staged(
        &self,
        statuses: &[DirectSessionStatus],
        permit: background::WindowPermit<'_>,
    ) {
        if statuses.is_empty() {
            return;
        }
        let intents: Vec<_> = statuses
            .iter()
            .map(|status| status.intent.clone())
            .collect();
        let Ok(completions) = self.store.retained_completions(&intents).await else {
            return;
        };

        let mut committed = Vec::new();
        let mut committed_phases = Vec::new();
        let mut committed_sessions = Vec::new();
        let mut pending = Vec::new();
        for (status, completion) in statuses.iter().zip(completions) {
            if status.state == DirectSessionState::Committed {
                committed_phases.push(status.intent.dependency_phase);
                committed_sessions.push(status.session.clone());
                if let Some(completion) = completion
                    && completion.request.session == status.session
                    && let Ok(fingerprint) = completion.request.fingerprint()
                {
                    committed.push(fingerprint);
                }
                continue;
            }
            let Some(completion) = completion else {
                continue;
            };
            if completion.request.session != status.session {
                continue;
            }
            pending.push(completion);
        }
        if !committed_sessions.is_empty() {
            let _ = self.store.prune_settled_sessions(&committed_sessions).await;
        }
        self.background
            .record_staged(committed, committed_phases, pending, permit);
    }

    /// Runs `staging` while re-driving queued completions in the background.
    ///
    /// The pump stops dispatching as soon as `staging` returns, then drains
    /// every dispatched page before this returns the staging result unchanged.
    ///
    /// # Errors
    /// Returns the error of `staging`, including any non-transient background
    /// error surfaced to a backpressured staging admission.
    pub(super) async fn with_background_completion<T, E>(
        &self,
        staging: impl Future<Output = Result<T, E>>,
    ) -> Result<T, E> {
        let stopped = std::sync::atomic::AtomicBool::new(false);
        let stop = tokio::sync::Notify::new();
        let staging = async {
            let result = staging.await;
            stopped.store(true, Ordering::SeqCst);
            stop.notify_one();
            result
        };
        let (result, ()) = tokio::join!(staging, self.pump(&stopped, &stop));
        result
    }

    async fn pump(&self, stopped: &std::sync::atomic::AtomicBool, stop: &tokio::sync::Notify) {
        let page_items = (self.capabilities.maximum_batch_items as usize).max(1);
        let mut in_flight: FuturesUnordered<PumpPage<'_>> = FuturesUnordered::new();
        let mut serial_in_flight = false;
        loop {
            let stopping = stopped.load(Ordering::SeqCst);
            while !stopping && in_flight.len() < MAX_BACKGROUND_COMPLETION_PAGES {
                let Some(page) =
                    self.background
                        .take_due(Instant::now(), page_items, !serial_in_flight)
                else {
                    break;
                };
                let serial = page.first().is_some_and(|entry| is_serial(&entry.item));
                serial_in_flight |= serial;
                let sent: Vec<_> = page
                    .iter()
                    .map(|entry| {
                        (
                            clone_completion(&entry.item),
                            entry.fingerprint.clone(),
                            entry.attempts,
                        )
                    })
                    .collect();
                let items: Vec<_> = page.into_iter().map(|entry| entry.item).collect();
                in_flight.push(Box::pin(async move {
                    let deadline = Instant::now() + BACKGROUND_PAGE_TIMEOUT;
                    (serial, sent, self.complete_wave(deadline, items).await)
                }));
            }
            if stopping && in_flight.is_empty() {
                return;
            }

            // Sleep until the next resend is due, a page replies, staging
            // queues new originals or staging ends.
            let next_due = (!stopping && in_flight.len() < MAX_BACKGROUND_COMPLETION_PAGES)
                .then(|| self.background.next_due(!serial_in_flight))
                .flatten();
            let sleep = async {
                match next_due {
                    Some(due) => tokio::time::sleep_until(due).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                Some((serial, sent, result)) = in_flight.next(), if !in_flight.is_empty() => {
                    if serial {
                        serial_in_flight = false;
                    }
                    if let Ok(progress) = &result && !progress.confirmed.is_empty() {
                        let sessions: Vec<_> = progress
                            .confirmed
                            .iter()
                            .map(|entry| entry.session.clone())
                            .collect();
                        let _ = self.store.prune_settled_sessions(&sessions).await;
                    }
                    self.background.finish_page(sent, result);
                }
                () = stop.notified(), if !stopping => {}
                () = self.background.wake.notified(), if !stopping => {}
                () = sleep => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::barrier::Unconfirmed;
    use super::*;

    #[test]
    fn backoff_doubles_from_its_initial_delay_up_to_its_cap() {
        let backoff = Backoff::default();

        let delays: Vec<_> = (0..6).map(|attempts| backoff.delay(attempts)).collect();

        assert_eq!(
            delays,
            [1, 2, 4, 8, 8, 8].map(Duration::from_secs).to_vec(),
            "resends back off modestly and never wait longer than the cap"
        );
        assert_eq!(backoff.delay(u32::MAX), backoff.maximum);
    }

    fn original(session_id: &str) -> DirectRetainedCompletion {
        let version = WireInteger::new(1);
        let intent = DirectUploadIntent {
            version: 1,
            client_operation_id: "ab".repeat(32),
            target: DirectUploadTarget::PublicationObject {
                publication_id: "publication-1".into(),
                surface_object_id: version,
                path: format!("nar/{session_id}.nar"),
            },
            expected_sha256: "ba".repeat(32),
            byte_size: WireInteger::new(3),
            part_size: WireInteger::new(8 * 1024 * 1024),
            dependency_phase: DirectDependencyPhase::Content,
            transfer_mode: DirectTransferMode::DirectRequired,
        };
        let request = DirectCompleteRequest {
            session: DirectSessionRef {
                session_id: session_id.into(),
                logical_fingerprint: "cd".repeat(32),
            },
            operation_id: "ef".repeat(32),
            expected_resource_version: version,
            manifests: vec![DirectManifestCommitment {
                placement: DirectPlacementRef {
                    placement_id: version,
                    placement_fingerprint: "ab".repeat(32),
                    placement_resource_version: version,
                    write_spec_version: version,
                    binding_id: version,
                    binding_resource_version: version,
                    binding_write_revision: version,
                    profile_fingerprint: "bc".repeat(32),
                    private_policy_digest: "de".repeat(32),
                    checksum_algorithm: DirectChecksumAlgorithm::Sha256,
                },
                manifest_digest: "fa".repeat(32),
                part_count: 1,
            }],
        };
        DirectRetainedCompletion { request, intent }
    }

    fn take_sent(
        background: &BackgroundCompletion,
        maximum: usize,
    ) -> Vec<(DirectRetainedCompletion, String, u32)> {
        background
            .take_due(Instant::now() + Duration::from_secs(60), maximum, true)
            .unwrap()
            .into_iter()
            .map(|entry| (entry.item, entry.fingerprint, entry.attempts))
            .collect()
    }

    #[test]
    fn a_blocked_original_leaves_the_pump_running_for_its_neighbors() {
        let background = BackgroundCompletion::default();
        let blocked = original("blocked-session");
        let neighbor = original("neighbor-session");
        let blocked_fingerprint = blocked.request.fingerprint().unwrap();
        let neighbor_fingerprint = neighbor.request.fingerprint().unwrap();
        background.enqueue(vec![
            original("blocked-session"),
            original("neighbor-session"),
        ]);
        let sent = take_sent(&background, 8);
        assert_eq!(sent.len(), 2);

        background.finish_page(
            sent,
            Ok(Progress {
                confirmed: Vec::new(),
                unconfirmed: vec![
                    Unconfirmed {
                        item: blocked,
                        blocked: true,
                    },
                    Unconfirmed {
                        item: neighbor,
                        blocked: false,
                    },
                ],
            }),
        );

        let state = background.lock();
        assert!(!state.disabled, "one unknown effect never stops the pump");
        assert!(!state.tracked.contains(&blocked_fingerprint));
        assert!(state.tracked.contains(&neighbor_fingerprint));
        assert_eq!(
            state
                .queue
                .values()
                .map(|entry| entry.fingerprint.clone())
                .collect::<Vec<_>>(),
            vec![neighbor_fingerprint],
            "only the pending neighbor is re-driven; the barrier owns the blocked original"
        );
    }

    #[test]
    fn enqueue_never_silently_drops_originals_past_the_window_bound() {
        let background =
            BackgroundCompletion::with_limits(Backoff::default(), 4, Duration::from_secs(5));
        let items: Vec<_> = (0..12)
            .map(|index| original(&format!("session-{index}")))
            .collect();

        background.enqueue(items);

        let state = background.lock();
        assert_eq!(state.tracked.len(), 12);
        assert_eq!(state.queue.len(), 12);
    }

    #[tokio::test]
    async fn acquire_capacity_blocks_at_window_bound_and_wakes_on_commit() {
        let background = std::sync::Arc::new(BackgroundCompletion::with_limits(
            Backoff::default(),
            4,
            Duration::from_secs(5),
        ));
        background.enqueue((0..4).map(|i| original(&format!("s-{i}"))).collect());
        assert_eq!(background.uncommitted_count(), 4);

        let waiter_bg = std::sync::Arc::clone(&background);
        let mut waiter = tokio::spawn(async move {
            let permit = waiter_bg.acquire_capacity(1).await?;
            assert_eq!(waiter_bg.uncommitted_count(), 4);
            drop(permit);
            Ok::<_, DirectClientError>(())
        });

        tokio::select! {
            _ = &mut waiter => panic!("admission must wait while uncommitted count >= W"),
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }

        let sent = take_sent(&background, 1);
        let confirmed = vec![ConfirmedSession {
            fingerprint: sent[0].1.clone(),
            session: sent[0].0.request.session.clone(),
            phase: sent[0].0.intent.dependency_phase,
        }];
        background.finish_page(
            sent,
            Ok(Progress {
                confirmed,
                unconfirmed: Vec::new(),
            }),
        );

        tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("commit must wake backpressured admission immediately")
            .unwrap()
            .unwrap();
        assert_eq!(background.uncommitted_count(), 3);
    }

    #[tokio::test]
    async fn acquire_capacity_wakes_and_fails_closed_on_non_transient_error() {
        let background = std::sync::Arc::new(BackgroundCompletion::with_limits(
            Backoff::default(),
            2,
            Duration::from_secs(5),
        ));
        background.enqueue(vec![original("s-0"), original("s-1")]);

        let waiter_bg = std::sync::Arc::clone(&background);
        let mut waiter =
            tokio::spawn(async move { waiter_bg.acquire_capacity(1).await.map(|_| ()) });

        tokio::select! {
            _ = &mut waiter => panic!("admission must wait while window is full"),
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }

        let sent = take_sent(&background, 2);
        background.finish_page(sent, Err(DirectClientError::Denied));

        let result = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("non-transient error must wake backpressured admission")
            .unwrap();
        assert_eq!(result, Err(DirectClientError::Denied));
        assert_eq!(
            background.acquire_capacity(1).await.err(),
            Some(DirectClientError::Denied)
        );
    }

    #[tokio::test]
    async fn acquire_capacity_fails_closed_when_backpressure_timeout_elapses() {
        let background =
            BackgroundCompletion::with_limits(Backoff::default(), 2, Duration::from_millis(40));
        background.enqueue(vec![original("s-0"), original("s-1")]);

        let result = tokio::time::timeout(Duration::from_secs(2), background.acquire_capacity(1))
            .await
            .expect("backpressure wait must respect its bounded timeout");
        assert_eq!(result.err(), Some(DirectClientError::ControlUnavailable));
    }

    #[test]
    fn control_unavailable_page_timeout_requeues_originals_without_dropping_them() {
        let background =
            BackgroundCompletion::with_limits(Backoff::default(), 2, Duration::from_secs(5));
        background.enqueue(vec![original("s-0"), original("s-1")]);
        let sent = take_sent(&background, 2);

        background.finish_page(sent, Err(DirectClientError::ControlUnavailable));

        let state = background.lock();
        assert!(!state.disabled);
        assert_eq!(state.tracked.len(), 2);
        assert_eq!(state.queue.len(), 2);
        assert!(state.queue.values().all(|entry| entry.attempts == 1));
    }

    #[tokio::test]
    async fn record_committed_clears_tracked_entries_and_wakes_waiters() {
        let background = std::sync::Arc::new(BackgroundCompletion::with_limits(
            Backoff::default(),
            2,
            Duration::from_secs(5),
        ));
        let first = original("s-0");
        let first_fp = first.request.fingerprint().unwrap();
        background.enqueue(vec![first, original("s-1")]);

        let waiter_bg = std::sync::Arc::clone(&background);
        let mut waiter =
            tokio::spawn(async move { waiter_bg.acquire_capacity(1).await.map(|_| ()) });

        tokio::select! {
            _ = &mut waiter => panic!("admission must wait while window is full"),
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }

        background.record_committed([first_fp]);

        tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("record_committed must wake backpressured admission")
            .unwrap()
            .unwrap();
        assert_eq!(background.tracked_count(), 1);
    }
}
