//! Re-drives retained completions in the background while staging continues.
//!
//! A staging batch's Complete usually returns a pending state: the server
//! verifies staged bytes asynchronously and only a later resend of the same
//! original request promotes and commits it. Without help, every such resend
//! waits for the final barrier, after all staging. This module resends those
//! originals while later batches are still staging, so commits overlap upload.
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
//! - Background work runs only inside a staging call. When staging ends, for
//!   success or failure, no new page starts and every dispatched page drains
//!   before the call returns. Background failures never change the staging
//!   result: an unavailable control or item reply requeues its originals with
//!   the pump's backoff, a page timeout leaves them to the barrier, and any
//!   other failure stops background work for this coordinator so the barrier
//!   reports it authoritatively.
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

use super::barrier::Progress;
use super::*;

/// Completion pages the background pump keeps in flight at once.
///
/// Staging keeps up to eight batches in flight; running up to four concurrent
/// background completion pages keeps verification commits overlapping staging
/// on large publications without starving staging controls.
pub(super) const MAX_BACKGROUND_COMPLETION_PAGES: usize = 4;

/// Originals the pump tracks at once; later ones are left to the barrier.
///
/// Each entry retains one compact completion request, so 32,768 covers
/// multi-ten-thousand-object publications in memory without dropping earlier
/// staged originals onto the final barrier.
const MAX_BACKGROUND_ORIGINALS: usize = 32_768;

/// Upper bound on one background page, independent of the barrier timeout.
const BACKGROUND_PAGE_TIMEOUT: Duration = Duration::from_secs(120);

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
    /// Queued originals keyed by due time and an insertion tiebreak.
    queue: BTreeMap<(Instant, u64), Entry>,
    /// Fingerprints queued or in flight, to avoid duplicate tracking.
    tracked: BTreeSet<String>,
    sequence: u64,
    /// Set once a Content barrier passes; Visibility may then be re-driven.
    visibility_open: bool,
    /// Set after a non-transient background failure.
    disabled: bool,
}

/// Coordinator-owned background completion state.
pub(super) struct BackgroundCompletion {
    state: Mutex<State>,
    wake: tokio::sync::Notify,
    backoff: Backoff,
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
            backoff,
            commits: AtomicU64::new(0),
        }
    }

    /// Returns how many originals background pages have committed.
    pub(super) fn commits(&self) -> u64 {
        self.commits.load(Ordering::Relaxed)
    }

    /// Returns a copy of every validated Committed fingerprint so far.
    pub(super) fn committed(&self) -> BTreeSet<String> {
        self.lock().committed.clone()
    }

    /// Records validated Committed fingerprints from any completion path.
    pub(super) fn record_committed(&self, fingerprints: impl IntoIterator<Item = String>) {
        let mut state = self.lock();
        for fingerprint in fingerprints {
            state.committed.insert(fingerprint);
        }
    }

    /// Allows Visibility originals to be re-driven after a Content barrier.
    pub(super) fn open_visibility(&self) {
        self.lock().visibility_open = true;
    }

    /// Queues pending originals whose phase may already be re-driven.
    ///
    /// Committed, duplicate and phase-closed originals are skipped, as are
    /// originals beyond the tracking bound; the barrier finishes all of them.
    pub(super) fn enqueue(&self, items: Vec<DirectRetainedCompletion>) {
        let mut queued = false;
        {
            let mut state = self.lock();
            let due = Instant::now() + self.backoff.delay(0);
            for item in items {
                if state.disabled || state.tracked.len() >= MAX_BACKGROUND_ORIGINALS {
                    break;
                }
                if item.intent.dependency_phase != DirectDependencyPhase::Content
                    && !state.visibility_open
                {
                    continue;
                }
                let Ok(fingerprint) = item.request.fingerprint() else {
                    continue;
                };
                if state.committed.contains(&fingerprint)
                    || !state.tracked.insert(fingerprint.clone())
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
        }
        if queued {
            self.wake.notify_one();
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

    /// Folds one finished page into the shared state.
    fn finish_page(&self, sent: Vec<(String, u32)>, result: Result<Progress, DirectClientError>) {
        let mut state = self.lock();
        match result {
            Ok(progress) => {
                let committed = progress.confirmed.len() as u64;
                for fingerprint in progress.confirmed {
                    state.tracked.remove(&fingerprint);
                    state.committed.insert(fingerprint);
                }
                self.commits.fetch_add(committed, Ordering::Relaxed);
                let now = Instant::now();
                for original in progress.unconfirmed {
                    let item = original.item;
                    let Ok(fingerprint) = item.request.fingerprint() else {
                        continue;
                    };
                    // An unknown effect is the barrier's to reconcile. Its
                    // neighbors keep being re-driven here as usual.
                    if original.blocked {
                        state.tracked.remove(&fingerprint);
                        continue;
                    }
                    let attempts = sent
                        .iter()
                        .find(|(sent, _)| *sent == fingerprint)
                        .map_or(0, |(_, attempts)| attempts.saturating_add(1));
                    let due = now + self.backoff.delay(attempts);
                    state.push(
                        due,
                        Entry {
                            item,
                            fingerprint,
                            attempts,
                        },
                    );
                }
            }
            Err(error) => {
                // These originals stay in the journal for the barrier.
                for (fingerprint, _) in sent {
                    state.tracked.remove(&fingerprint);
                }
                if error != DirectClientError::ControlUnavailable {
                    state.disabled = true;
                    state.queue.clear();
                    state.tracked.clear();
                }
            }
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
    fn push(&mut self, due: Instant, entry: Entry) {
        self.sequence = self.sequence.wrapping_add(1);
        self.queue.insert((due, self.sequence), entry);
    }
}

/// Multipart originals use the serial completion lane, as in the barrier.
fn is_serial(item: &DirectRetainedCompletion) -> bool {
    item.intent.byte_size.get() > item.intent.part_size.get()
}

/// One background page, the fingerprints and attempts it carried, and its reply.
type PumpPage<'a> = Pin<
    Box<
        dyn Future<
                Output = (
                    bool,
                    Vec<(String, u32)>,
                    Result<Progress, DirectClientError>,
                ),
            > + Send
            + 'a,
    >,
>;

impl DirectUploadCoordinator {
    /// Records one staged batch's replies for background completion.
    ///
    /// Committed replies enter the committed set; pending ones queue their
    /// retained originals. A journal read failure only skips this tracking,
    /// since the barrier rereads and reports the journal authoritatively.
    pub(super) async fn note_staged(&self, statuses: &[DirectSessionStatus]) {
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
        let mut pending = Vec::new();
        for (status, completion) in statuses.iter().zip(completions) {
            let Some(completion) = completion else {
                continue;
            };
            if completion.request.session != status.session {
                continue;
            }
            if status.state == DirectSessionState::Committed {
                if let Ok(fingerprint) = completion.request.fingerprint() {
                    committed.push(fingerprint);
                }
            } else {
                pending.push(completion);
            }
        }
        self.background.record_committed(committed);
        self.background.enqueue(pending);
    }

    /// Runs `staging` while re-driving queued completions in the background.
    ///
    /// The pump stops dispatching as soon as `staging` returns, then drains
    /// every dispatched page before this returns the staging result unchanged.
    ///
    /// # Errors
    /// Returns exactly the error of `staging`; background failures are left
    /// for the final barrier to observe.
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
                    .map(|entry| (entry.fingerprint.clone(), entry.attempts))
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
        let sent: Vec<_> = background
            .take_due(Instant::now() + Duration::from_secs(60), 8, true)
            .unwrap()
            .into_iter()
            .map(|entry| (entry.fingerprint, entry.attempts))
            .collect();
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
}
