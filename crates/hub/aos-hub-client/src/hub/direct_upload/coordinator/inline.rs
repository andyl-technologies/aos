//! Publishes small Visibility pointers inline, outside the staged lifecycle.
//!
//! Discovery advertises an inline item count and per-object byte limit. A
//! caller sends each eligible pointer's exact bytes; the coordinator declares
//! its intent, packs bounded batches and settles every item as Committed or
//! `staged_required`. A `staged_required` pointer is returned to the caller,
//! which publishes it through [`DirectUploadCoordinator::stage_metadata_batches`]
//! under the ordinary staged operation identity.
//!
//! ```text
//! inline-object-operation(run, target)   per-pointer client operation
//! inline-batch(member operations)         batch operation
//! ```
//!
//! The two inline domains differ from the staged `object-operation` domain, so
//! a staged fallback never collides with the retained inline original. Both
//! identities are deterministic per run, so no journal record is needed: a
//! replay of an unresolved item names the same client operation, Native
//! returns its retained original and the guard replays its receipt.

use std::collections::{BTreeSet, VecDeque};
use std::time::Duration;

use aos_hub_api::direct_upload::*;
use aos_transfer::direct_upload::DirectClientError;
use futures_util::StreamExt as _;
use futures_util::stream::FuturesUnordered;

use super::{DirectUploadCoordinator, before_deadline, commitment, target_matches};

/// Maximum inline batches in flight at once.
const MAX_PARALLEL_INLINE_BATCHES: usize = 4;

/// Minimum batch item count reached under repeated `503` backpressure.
const MIN_ADAPTIVE_INLINE_BATCH_ITEMS: usize = 4;

/// Minimum inline batch concurrency under repeated `503` backpressure.
const MIN_ADAPTIVE_INLINE_CONCURRENCY: usize = 1;

/// Consecutive healthy inline replies required before stepping adaptive batch
/// size or concurrency back up toward the advertised maximum.
const ADAPTIVE_RECOVERY_SUCCESSES: usize = 4;

/// Request bytes reserved below the inline control bound.
///
/// Packing measures each item exactly; the headroom absorbs the envelope and
/// keeps a full batch clear of the hard bound shared with the reply.
const INLINE_CONTROL_HEADROOM: usize = 256 * 1024;

/// First pause before replaying unresolved items; later pauses double.
const INLINE_RETRY_INITIAL_DELAY: Duration = Duration::from_millis(250);

/// Cap on one pause between inline replays.
const INLINE_RETRY_MAXIMUM_DELAY: Duration = Duration::from_secs(4);

/// One Visibility pointer and the exact bytes to publish inline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectInlineFile {
    /// Publication, cache or OCI target owned by the authenticated discovery.
    pub target: DirectUploadTarget,
    /// Exact object bytes, at most the advertised inline object limit.
    pub bytes: Vec<u8>,
    /// Lowercase hexadecimal SHA-256 the caller declared for these bytes.
    pub sha256: String,
}

/// Terminal result of one inline pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectInlineOutcome {
    /// Native committed the pointer; it needs no staged publication.
    Committed,
    /// The inline path refused the pointer without effect; stage it instead.
    StagedRequired,
}

/// How one item of one inline reply settles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Disposition {
    /// The item reached a terminal outcome.
    Settled(DirectInlineOutcome),
    /// The item is unresolved and its same original is replayed.
    Retry,
}

/// One packed inline request member: caller position and declared object.
type Member = (usize, DirectInlineObject);

/// One queued member together with its replay attempt count.
struct PendingMember {
    member: Member,
    attempts: u32,
}

/// Adaptive inline batch-size and concurrency controller.
///
/// Reacts to `ControlUnavailable` (HTTP 503) or full-batch `Unavailable`
/// responses by halving batch size (down to [`MIN_ADAPTIVE_INLINE_BATCH_ITEMS`])
/// and lowering concurrency (down to [`MIN_ADAPTIVE_INLINE_CONCURRENCY`]) so
/// retries shed Worker/DB load instead of replaying full-size batches at full
/// parallelism. After [`ADAPTIVE_RECOVERY_SUCCESSES`] consecutive healthy
/// replies, limits step back up toward the advertised maximum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AdaptiveInlineController {
    max_items: usize,
    min_items: usize,
    current_items: usize,
    max_concurrency: usize,
    current_concurrency: usize,
    consecutive_successes: usize,
}

impl AdaptiveInlineController {
    fn new(maximum_items: usize) -> Self {
        let max_items = maximum_items.clamp(1, MAX_DIRECT_INLINE_ITEMS);
        let min_items = MIN_ADAPTIVE_INLINE_BATCH_ITEMS.min(max_items).max(1);
        Self {
            max_items,
            min_items,
            current_items: max_items,
            max_concurrency: MAX_PARALLEL_INLINE_BATCHES,
            current_concurrency: MAX_PARALLEL_INLINE_BATCHES,
            consecutive_successes: 0,
        }
    }

    fn on_unavailable(&mut self) {
        self.consecutive_successes = 0;
        self.current_items = (self.current_items / 2).max(self.min_items);
        self.current_concurrency =
            (self.current_concurrency / 2).max(MIN_ADAPTIVE_INLINE_CONCURRENCY);
    }

    fn on_success(&mut self) {
        self.consecutive_successes += 1;
        if self.consecutive_successes < ADAPTIVE_RECOVERY_SUCCESSES {
            return;
        }
        self.consecutive_successes = 0;
        if self.current_items < self.max_items {
            self.current_items = (self.current_items * 2).min(self.max_items);
        } else if self.current_concurrency < self.max_concurrency {
            self.current_concurrency = (self.current_concurrency + 1).min(self.max_concurrency);
        }
    }
}

impl DirectUploadCoordinator {
    /// Returns the advertised inline item count and per-object byte limit.
    ///
    /// `None` means the deployment does not accept inline pointers, and every
    /// object uses the staged lifecycle. Renewed discovery must keep these
    /// limits unchanged, so the opening discovery remains authoritative.
    pub fn inline_limits(&self) -> Option<(usize, u64)> {
        let items = self.capabilities.maximum_inline_items as usize;
        let bytes = self.capabilities.maximum_inline_object_bytes.get();
        (items > 0 && bytes > 0).then_some((
            items.min(MAX_DIRECT_INLINE_ITEMS),
            bytes.min(MAX_DIRECT_INLINE_OBJECT_BYTES),
        ))
    }

    /// Publishes Visibility pointers inline and returns each one's outcome.
    ///
    /// Outcomes are in input order. Pointers travel in batches bounded by the
    /// advertised item limit and an encoded-size budget below the inline
    /// control bound, with at most four batches in flight. Unavailable or
    /// unresolved items, and batches whose control was unavailable, replay the
    /// same originals with backoff until `timeout` elapses, adaptively halving
    /// batch size and reducing concurrency on `ControlUnavailable` (`503`).
    ///
    /// Call this only after every Content dependency has committed; Native
    /// refuses a pointer whose dependencies are not yet visible.
    ///
    /// # Errors
    /// Returns [`DirectClientError::Invalid`] when inline publication is not
    /// advertised, a file is not an admissible inline pointer for this owner,
    /// or an item is refused as invalid or conflicting;
    /// [`DirectClientError::Denied`] or [`DirectClientError::Blocked`] for an
    /// authorization refusal or an unknown provider effect; and
    /// [`DirectClientError::ControlUnavailable`] when items remain unresolved
    /// at the deadline.
    pub async fn publish_inline(
        &self,
        files: Vec<DirectInlineFile>,
        timeout: Duration,
    ) -> Result<Vec<DirectInlineOutcome>, DirectClientError> {
        if files.is_empty() {
            return Ok(Vec::new());
        }
        let (maximum_items, _) = self.inline_limits().ok_or(DirectClientError::Invalid)?;
        let deadline = tokio::time::Instant::now() + timeout;
        let max_bytes = MAX_DIRECT_INLINE_CONTROL_BYTES - INLINE_CONTROL_HEADROOM;

        let objects = self.inline_objects(files)?;
        let count = objects.len();
        let envelope = inline_envelope_bytes()?;
        let mut ready = VecDeque::with_capacity(count);
        for (position, object) in objects.into_iter().enumerate() {
            let item_bytes = encode_direct_inline_control(&object)
                .map_err(|_| DirectClientError::Invalid)?
                .len();
            if envelope + item_bytes > max_bytes {
                return Err(DirectClientError::Invalid);
            }
            ready.push_back(PendingMember {
                member: (position, object),
                attempts: 0,
            });
        }

        let mut controller = AdaptiveInlineController::new(maximum_items);
        let mut outcomes = vec![None; count];
        let mut delayed: Vec<(tokio::time::Instant, PendingMember)> = Vec::new();
        let mut cooldown_until: Option<tokio::time::Instant> = None;
        let mut in_flight = FuturesUnordered::new();

        while !ready.is_empty() || !delayed.is_empty() || !in_flight.is_empty() {
            let now = tokio::time::Instant::now();
            if !delayed.is_empty() {
                let mut due = Vec::new();
                let mut still_waiting = Vec::new();
                for (ready_at, pending) in delayed.drain(..) {
                    if ready_at <= now {
                        due.push(pending);
                    } else {
                        still_waiting.push((ready_at, pending));
                    }
                }
                delayed = still_waiting;
                due.sort_by_key(|pending| pending.member.0);
                // Re-queue due retries ahead of untouched work so stragglers
                // settle without starving behind fresh items.
                for pending in due.into_iter().rev() {
                    ready.push_front(pending);
                }
            }

            let cooling_down = cooldown_until.is_some_and(|until| until > now);
            while !cooling_down
                && !ready.is_empty()
                && in_flight.len() < controller.current_concurrency
            {
                let batch_members =
                    pop_inline_batch(&mut ready, controller.current_items, max_bytes, envelope)?;
                if batch_members.is_empty() {
                    break;
                }
                let raw_members: Vec<Member> = batch_members
                    .iter()
                    .map(|pending| pending.member.clone())
                    .collect();
                let batch = inline_batch(&raw_members);
                in_flight.push(async move {
                    let result =
                        before_deadline(deadline, self.control.publish_inline(&batch)).await;
                    let dispositions = match result {
                        Ok(reply) => classify_inline_reply(&batch, &reply),
                        Err(error) => Err(error),
                    };
                    (batch_members, dispositions)
                });
            }

            let next_wake = if in_flight.len() < controller.current_concurrency {
                let cooldown_wake =
                    cooldown_until.filter(|&until| until > now && !ready.is_empty());
                let delayed_wake = delayed.iter().map(|(ready_at, _)| *ready_at).min();
                match (cooldown_wake, delayed_wake) {
                    (Some(left), Some(right)) => Some(left.min(right)),
                    (Some(left), None) => Some(left),
                    (None, Some(right)) => Some(right),
                    (None, None) => None,
                }
            } else {
                None
            };

            let completed = if in_flight.is_empty() {
                let Some(wake) = next_wake else {
                    break;
                };
                if wake >= deadline {
                    return Err(DirectClientError::ControlUnavailable);
                }
                tokio::time::sleep_until(wake).await;
                continue;
            } else {
                match next_wake {
                    Some(wake) => {
                        tokio::select! {
                            completed = in_flight.next() => completed,
                            () = tokio::time::sleep_until(wake) => continue,
                        }
                    }
                    None => in_flight.next().await,
                }
            };

            let Some((sent, result)) = completed else {
                continue;
            };
            match result {
                Ok(dispositions) => {
                    let mut unresolved = Vec::new();
                    let mut committed = 0u64;
                    let mut settled_any = false;
                    for (pending, disposition) in sent.into_iter().zip(dispositions) {
                        match disposition {
                            Disposition::Settled(outcome) => {
                                settled_any = true;
                                if outcome == DirectInlineOutcome::Committed {
                                    self.record_verified_intent(&pending.member.1.intent);
                                    committed += 1;
                                }
                                let slot = outcomes
                                    .get_mut(pending.member.0)
                                    .ok_or(DirectClientError::Invalid)?;
                                *slot = Some(outcome);
                            }
                            Disposition::Retry => unresolved.push(pending),
                        }
                    }
                    if committed > 0 {
                        self.inline_committed
                            .fetch_add(committed, std::sync::atomic::Ordering::Relaxed);
                    }
                    if unresolved.is_empty() {
                        controller.on_success();
                        continue;
                    }
                    let now = tokio::time::Instant::now();
                    if settled_any {
                        controller.on_success();
                    } else {
                        // A full batch of `Unavailable` items signals server
                        // saturation just like an HTTP 503; shed load before
                        // replaying.
                        controller.on_unavailable();
                    }
                    for mut pending in unresolved {
                        pending.attempts = pending.attempts.saturating_add(1);
                        let pause = inline_retry_delay(pending.attempts);
                        let ready_at = now + pause;
                        if ready_at >= deadline {
                            return Err(DirectClientError::ControlUnavailable);
                        }
                        if !settled_any {
                            cooldown_until =
                                Some(cooldown_until.map_or(ready_at, |prev| prev.max(ready_at)));
                        }
                        delayed.push((ready_at, pending));
                    }
                }
                // The whole request may not have reached the Worker or hit its
                // foreground deadline; halve batch size and concurrency so the
                // next attempt splits this work into smaller, safer batches.
                Err(DirectClientError::ControlUnavailable) => {
                    controller.on_unavailable();
                    let now = tokio::time::Instant::now();
                    let next_attempt = sent
                        .iter()
                        .map(|pending| pending.attempts.saturating_add(1))
                        .max()
                        .unwrap_or(1);
                    let pause = inline_retry_delay(next_attempt);
                    let ready_at = now + pause;
                    if ready_at >= deadline {
                        return Err(DirectClientError::ControlUnavailable);
                    }
                    cooldown_until =
                        Some(cooldown_until.map_or(ready_at, |prev| prev.max(ready_at)));
                    for mut pending in sent {
                        pending.attempts = next_attempt;
                        delayed.push((ready_at, pending));
                    }
                }
                Err(error) => return Err(error),
            }
        }

        outcomes
            .into_iter()
            .map(|outcome| outcome.ok_or(DirectClientError::Invalid))
            .collect()
    }

    /// Declares one inline intent per file and checks it against discovery.
    fn inline_objects(
        &self,
        files: Vec<DirectInlineFile>,
    ) -> Result<Vec<DirectInlineObject>, DirectClientError> {
        let (_, maximum_bytes) = self.inline_limits().ok_or(DirectClientError::Invalid)?;
        let run_id = self.store.run_id();

        let mut identities = BTreeSet::new();
        let mut objects = Vec::with_capacity(files.len());
        for file in files {
            let byte_size = file.bytes.len() as u64;
            let admissible = target_matches(&file.target, &self.capabilities.target)
                && byte_size <= maximum_bytes
                && byte_size >= self.capabilities.minimum_object_bytes.get()
                && byte_size <= self.capabilities.maximum_object_bytes.get();
            if !admissible {
                return Err(DirectClientError::Invalid);
            }

            let target =
                encode_direct_control(&file.target).map_err(|_| DirectClientError::Invalid)?;
            let intent = DirectUploadIntent {
                version: 1,
                client_operation_id: commitment(
                    "inline-object-operation",
                    &[run_id.as_bytes(), &target],
                ),
                target: file.target,
                expected_sha256: file.sha256,
                byte_size: WireInteger::new(byte_size),
                part_size: WireInteger::new(self.part_size()),
                dependency_phase: DirectDependencyPhase::Visibility,
                transfer_mode: DirectTransferMode::DirectRequired,
            };
            if !identities.insert(intent.client_operation_id.clone()) {
                return Err(DirectClientError::Invalid);
            }

            // Construction rechecks the intent and the bytes' digest and length.
            let object = DirectInlineObject::new(intent, &file.bytes)
                .map_err(|_| DirectClientError::Invalid)?;
            objects.push(object);
        }
        Ok(objects)
    }
}

fn inline_envelope_bytes() -> Result<usize, DirectClientError> {
    Ok(encode_direct_inline_control(&DirectInlineBatch {
        operation_id: "0".repeat(64),
        items: Vec::new(),
    })
    .map_err(|_| DirectClientError::Invalid)?
    .len())
}

/// Pops one packed batch from `ready` within item and encoded-byte budgets.
fn pop_inline_batch(
    ready: &mut VecDeque<PendingMember>,
    maximum_items: usize,
    maximum_bytes: usize,
    envelope: usize,
) -> Result<Vec<PendingMember>, DirectClientError> {
    let maximum_items = maximum_items.min(MAX_DIRECT_INLINE_ITEMS);
    if maximum_items == 0 {
        return Err(DirectClientError::Invalid);
    }
    let mut batch = Vec::with_capacity(maximum_items.min(ready.len()));
    let mut current_bytes = envelope;
    while batch.len() < maximum_items {
        let Some(front) = ready.front() else {
            break;
        };
        let item_bytes = encode_direct_inline_control(&front.member.1)
            .map_err(|_| DirectClientError::Invalid)?
            .len();
        if envelope + item_bytes > maximum_bytes {
            return Err(DirectClientError::Invalid);
        }
        let separator = usize::from(!batch.is_empty());
        if !batch.is_empty() && current_bytes + separator + item_bytes > maximum_bytes {
            break;
        }
        current_bytes += separator + item_bytes;
        if let Some(pending) = ready.pop_front() {
            batch.push(pending);
        }
    }
    Ok(batch)
}

/// Packs members in order into batches within item and encoded-byte budgets.
///
/// Each batch's size is measured from the exact encoding of its members plus
/// the envelope, so a packed batch never exceeds `maximum_bytes`.
///
/// # Errors
/// Returns [`DirectClientError::Invalid`] for a zero item limit or a member
/// that alone exceeds the byte budget.
#[cfg(test)]
fn pack_inline(
    members: Vec<Member>,
    maximum_items: usize,
    maximum_bytes: usize,
) -> Result<Vec<Vec<Member>>, DirectClientError> {
    let maximum_items = maximum_items.min(MAX_DIRECT_INLINE_ITEMS);
    if maximum_items == 0 {
        return Err(DirectClientError::Invalid);
    }
    let envelope = inline_envelope_bytes()?;

    let mut batches = Vec::new();
    let mut current: Vec<Member> = Vec::new();
    let mut current_bytes = envelope;
    for member in members {
        let item_bytes = encode_direct_inline_control(&member.1)
            .map_err(|_| DirectClientError::Invalid)?
            .len();
        if envelope + item_bytes > maximum_bytes {
            return Err(DirectClientError::Invalid);
        }

        // Every member after the first adds one separating comma.
        let separator = usize::from(!current.is_empty());
        let full = current.len() >= maximum_items
            || current_bytes + separator + item_bytes > maximum_bytes;
        if full {
            batches.push(std::mem::take(&mut current));
            current_bytes = envelope;
        }

        current_bytes += usize::from(!current.is_empty()) + item_bytes;
        current.push(member);
    }
    if !current.is_empty() {
        batches.push(current);
    }
    Ok(batches)
}

/// Builds the request for members with an identity committed to their operations.
fn inline_batch(members: &[Member]) -> DirectInlineBatch {
    let operations: Vec<&[u8]> = members
        .iter()
        .map(|(_, object)| object.intent.client_operation_id.as_bytes())
        .collect();
    DirectInlineBatch {
        operation_id: commitment("inline-batch", &operations),
        items: members.iter().map(|(_, object)| object.clone()).collect(),
    }
}

/// Settles each batch item from a reply already validated for that batch.
///
/// An item's error is matched by its client operation or by the session the
/// reply returned for it; an error matching neither applies to no item. An
/// item with neither error nor Committed session is unresolved and replays.
///
/// # Errors
/// Returns the most severe terminal refusal: [`DirectClientError::Blocked`]
/// for an unknown effect, then [`DirectClientError::Denied`], then
/// [`DirectClientError::Invalid`] for invalid, conflicting or unsupported items.
fn classify_inline_reply(
    batch: &DirectInlineBatch,
    reply: &DirectUploadResponse,
) -> Result<Vec<Disposition>, DirectClientError> {
    let mut dispositions = Vec::with_capacity(batch.items.len());
    let mut refusal: Option<DirectClientError> = None;
    for item in &batch.items {
        let operation = item.intent.client_operation_id.as_str();
        let session = reply
            .sessions
            .iter()
            .find(|status| status.intent.client_operation_id == operation);
        let error = reply.errors.iter().find(|error| {
            error.item_id == operation
                || session.is_some_and(|status| status.session.session_id == error.item_id)
        });

        let disposition = match (error, session) {
            (Some(error), _) => match item_disposition(error.code) {
                Ok(disposition) => disposition,
                Err(terminal) => {
                    refusal = Some(more_severe(refusal, terminal));
                    Disposition::Retry
                }
            },
            (None, Some(_)) => Disposition::Settled(DirectInlineOutcome::Committed),
            (None, None) => Disposition::Retry,
        };
        dispositions.push(disposition);
    }

    match refusal {
        Some(error) => Err(error),
        None => Ok(dispositions),
    }
}

/// Maps one item refusal to its disposition or terminal client error.
fn item_disposition(code: DirectItemErrorCode) -> Result<Disposition, DirectClientError> {
    match code {
        DirectItemErrorCode::StagedRequired => {
            Ok(Disposition::Settled(DirectInlineOutcome::StagedRequired))
        }
        DirectItemErrorCode::Unavailable => Ok(Disposition::Retry),
        DirectItemErrorCode::BlockedUnknown | DirectItemErrorCode::Expired => {
            Err(DirectClientError::Blocked)
        }
        DirectItemErrorCode::Denied => Err(DirectClientError::Denied),
        DirectItemErrorCode::Invalid
        | DirectItemErrorCode::Conflict
        | DirectItemErrorCode::Unsupported => Err(DirectClientError::Invalid),
    }
}

/// Keeps the refusal that most constrains recovery.
fn more_severe(current: Option<DirectClientError>, next: DirectClientError) -> DirectClientError {
    let rank = |error: &DirectClientError| match error {
        DirectClientError::Blocked => 2,
        DirectClientError::Denied => 1,
        _ => 0,
    };
    match current {
        Some(current) if rank(&current) >= rank(&next) => current,
        _ => next,
    }
}

/// Returns the pause before inline replay `attempt`, counting the first as 1.
fn inline_retry_delay(attempt: u32) -> Duration {
    aos_core::retry::ExponentialBackoff::new(INLINE_RETRY_INITIAL_DELAY, INLINE_RETRY_MAXIMUM_DELAY)
        .delay_for_attempt(attempt.saturating_sub(1))
}

#[cfg(test)]
mod tests;
