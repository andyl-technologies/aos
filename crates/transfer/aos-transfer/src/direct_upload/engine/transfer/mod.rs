//! Bounded multi-object and multi-placement scheduling with retained retries.
//!
//! Splits batch execution into three sequential stages:
//! - [`admission`] validates objects, admits intents/sessions, and reconciles
//!   resumed state.
//! - [`waves`] schedules bounded part-transfer waves with grant refresh and
//!   durable receipt reporting.
//! - [`completion`] computes placement manifests and dispatches
//!   `CompleteBatch`.

mod admission;
mod completion;
mod waves;

use aos_hub_api::direct_upload::DirectSessionStatus;

use super::{
    DirectCheckpointStore, DirectClientError, DirectPartTransport, DirectUploadControl,
    DirectUploadObject,
};

struct Work {
    object: DirectUploadObject,
    status: DirectSessionStatus,
    placement_index: usize,
    next_part: u32,
}

/// Stages a bounded batch directly and returns actual retained completion states.
///
/// Each batch contains at most 64 independent objects. Provider work uses at
/// most 32 requests, eight active bulk files (at least four parts per file,
/// filling remaining wave slots round-robin when fewer files are active), or
/// 32 small metadata files. Caller orchestration streams subsequent batches and
/// keeps final publication behind the server's authoritative graph/visibility
/// barrier.
/// `Freezing` and `CompletingStaging` remain pending server work, while
/// `StagedVerified` is verified but still cannot commit release visibility.
///
/// Checkpoint intents and grant ordinals are durable before remote effects.
/// Content-bound UploadPart transport retry is separate from unknown provider
/// Create/Complete/Promote/Abort, which cannot be advanced by this engine.
///
/// # Errors
///
/// Refuses changed declarations or checkpoints, malformed/cross-scope replies,
/// changed sources, refused operations, blocked control outcomes or exhausted
/// bounded part retries. No failed direct request uses an application-body API.
pub async fn upload_direct_batch<
    C: DirectUploadControl,
    S: DirectCheckpointStore,
    P: DirectPartTransport,
>(
    control: &C,
    store: &S,
    provider: &P,
    objects: Vec<DirectUploadObject>,
) -> Result<Vec<DirectSessionStatus>, DirectClientError> {
    let limited = admission::validate_batch_and_limits(control, &objects)?;
    let control = &limited;

    let mut work = admission::begin_and_reconcile_batch(control, store, objects).await?;
    waves::run_part_transfer_waves(control, store, provider, &mut work, limited.parts).await?;
    completion::finish_batch(control, store, work).await
}

fn latest_now() -> Result<u64, DirectClientError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| DirectClientError::Invalid)?
        .as_secs()
        .checked_add(10)
        .ok_or(DirectClientError::Invalid)
}
