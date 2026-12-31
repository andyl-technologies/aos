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

use std::collections::BTreeSet;
use std::time::Duration;

use aos_hub_api::direct_upload::*;
use aos_transfer::direct_upload::DirectClientError;
use futures_util::{StreamExt as _, TryStreamExt as _};

use super::{DirectUploadCoordinator, before_deadline, commitment, target_matches};

/// Maximum inline batches in flight at once.
const MAX_PARALLEL_INLINE_BATCHES: usize = 4;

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
    /// same originals with backoff until `timeout` elapses.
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

        let objects = self.inline_objects(files)?;
        let count = objects.len();
        let batches = pack_inline(
            objects.into_iter().enumerate().collect(),
            maximum_items,
            MAX_DIRECT_INLINE_CONTROL_BYTES - INLINE_CONTROL_HEADROOM,
        )?;

        let settled: Vec<Vec<(usize, DirectInlineOutcome)>> = futures_util::stream::iter(batches)
            .map(|members| self.settle_inline_batch(members, deadline))
            .buffer_unordered(MAX_PARALLEL_INLINE_BATCHES)
            .try_collect()
            .await?;

        let mut outcomes = vec![None; count];
        for (position, outcome) in settled.into_iter().flatten() {
            let slot = outcomes
                .get_mut(position)
                .ok_or(DirectClientError::Invalid)?;
            *slot = Some(outcome);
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

    /// Replays one packed batch's unresolved members until all settle.
    async fn settle_inline_batch(
        &self,
        mut members: Vec<Member>,
        deadline: tokio::time::Instant,
    ) -> Result<Vec<(usize, DirectInlineOutcome)>, DirectClientError> {
        let mut settled = Vec::with_capacity(members.len());
        let mut attempt = 0u32;
        loop {
            let batch = inline_batch(&members);
            let result = before_deadline(deadline, self.control.publish_inline(&batch)).await;

            let dispositions = match result {
                Ok(reply) => classify_inline_reply(&batch, &reply)?,
                // The whole request may not have reached the Worker; replaying
                // the same originals is safe because every effect is keyed by
                // its stable client operation.
                Err(DirectClientError::ControlUnavailable) => {
                    vec![Disposition::Retry; members.len()]
                }
                Err(error) => return Err(error),
            };

            let mut unresolved = Vec::new();
            for (member, disposition) in members.into_iter().zip(dispositions) {
                match disposition {
                    Disposition::Settled(outcome) => {
                        if outcome == DirectInlineOutcome::Committed {
                            self.record_verified_intent(&member.1.intent);
                        }
                        settled.push((member.0, outcome));
                    }
                    Disposition::Retry => unresolved.push(member),
                }
            }
            if unresolved.is_empty() {
                let committed = settled
                    .iter()
                    .filter(|(_, outcome)| *outcome == DirectInlineOutcome::Committed)
                    .count();
                self.inline_committed
                    .fetch_add(committed as u64, std::sync::atomic::Ordering::Relaxed);
                return Ok(settled);
            }

            attempt = attempt.saturating_add(1);
            let pause = inline_retry_delay(attempt);
            if tokio::time::Instant::now() + pause >= deadline {
                return Err(DirectClientError::ControlUnavailable);
            }
            tokio::time::sleep(pause).await;
            members = unresolved;
        }
    }
}

/// Packs members in order into batches within item and encoded-byte budgets.
///
/// Each batch's size is measured from the exact encoding of its members plus
/// the envelope, so a packed batch never exceeds `maximum_bytes`.
///
/// # Errors
/// Returns [`DirectClientError::Invalid`] for a zero item limit or a member
/// that alone exceeds the byte budget.
fn pack_inline(
    members: Vec<Member>,
    maximum_items: usize,
    maximum_bytes: usize,
) -> Result<Vec<Vec<Member>>, DirectClientError> {
    let maximum_items = maximum_items.min(MAX_DIRECT_INLINE_ITEMS);
    if maximum_items == 0 {
        return Err(DirectClientError::Invalid);
    }
    let envelope = encode_direct_inline_control(&DirectInlineBatch {
        operation_id: "0".repeat(64),
        items: Vec::new(),
    })
    .map_err(|_| DirectClientError::Invalid)?
    .len();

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
