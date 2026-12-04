//! Provider-neutral journaling of one inline write to one placement.
//!
//! A [`Provider`] owns only its capacity, dispatch and checksum read; this
//! module owns the record and marker protocol shared by every provider:
//!
//! ```text
//! decide -> exclude staged -> reserve (slot) -> begin (record + marker)
//!        -> put -> applied | precondition failed | unknown
//! ```
//!
//! Only a positive acknowledgement or a definitive refusal of a first
//! dispatch settles a record. A refusal of a resolving repeat is accepted only
//! when the provider's retained checksum and length equal the original's;
//! every other outcome keeps the write unknown and the key fenced.

use anyhow::Result;
use aos_hub_db::direct_upload::*;
use worker::{Env, Storage};

use super::checks;
use super::journal::{self, Decision, InlineEffect, Observed, Written};
use super::order::{self, Refused, Step};
use super::runtime::{exclude_staged, read_fence};
use super::{InlineReply, InlineTurn};
use crate::direct_guard::runtime::{read, write};
use crate::direct_upload::config::QualifiedConfig;

/// Provider-specific steps of one conditional inline write.
pub(super) trait Provider {
    /// Capacity, and any authority, owned from before Begin through dispatch.
    type Slot;

    /// Prepares authority and reserves the provider slot.
    ///
    /// Nothing durable may be written here: a refusal leaves no record.
    async fn reserve(&self) -> Result<Self::Slot>;

    /// Dispatches the conditional write while owning `slot`.
    ///
    /// Returns an error only when the request never left the Worker; every
    /// failure after dispatch is [`Written::Unknown`].
    async fn put(&self, slot: Self::Slot) -> Result<Written>;

    /// Reads the destination identity and its retained provider checksum.
    async fn head(&self) -> Result<Option<Observed>>;

    /// Records an applied write in provider-specific guard state.
    ///
    /// It runs before the terminal record is retained, so a crash in between
    /// repeats it rather than leaving a terminal record whose provider state
    /// was never advanced.
    async fn record_applied(&self, applied: &InlineEffect) -> Result<()>;
}

/// Publishes one inline pointer to one placement through `provider`.
///
/// # Errors
/// Returns an error for a changed original, staged or legacy exclusion, a
/// refusal before dispatch, or the shared unknown-effect refusal when the
/// write's outcome remains unknown.
pub(super) async fn publish<P: Provider>(
    env: &Env,
    storage: &Storage,
    turn: &InlineTurn,
    expected: InlineEffect,
    deployment: &str,
    provider: &P,
) -> Result<InlineReply> {
    let key = journal::effect_key(&expected.operation_id);
    let retained: Option<InlineEffect> = read(storage, &key).await?;
    let fence = read_fence(storage).await?;

    // Terminal records answer without provider I/O, even if staged work now
    // holds the key: the retained outcome no longer depends on the destination.
    let fresh = match journal::decide(&expected, retained.as_ref(), &fence)? {
        Decision::Replay {
            final_etag,
            provider_version,
        } => return applied(env, turn, deployment, final_etag, provider_version),
        Decision::PreconditionFailed => return Ok(InlineReply::PreconditionFailed),
        Decision::Resolve => false,
        Decision::Dispatch => true,
    };

    exclude_staged(storage).await?;

    // The slot is owned before the pending record exists, so a capacity
    // refusal leaves no journal record behind.
    let begin = async {
        if fresh {
            write(storage, &key, &expected).await?;
        }
        // This overwrites a settled marker. Resolution re-asserts it: a crash
        // between the record and the marker leaves a pending record that no
        // dispatch has yet reached.
        write(storage, journal::PENDING_MARKER, &expected.operation_id).await
    };
    let outcome = order::run(provider.reserve(), begin, |slot| provider.put(slot)).await;

    match outcome {
        Err(Refused {
            step: Step::Capacity,
            error,
        }) if fresh => Err(error),
        Err(Refused { error, .. }) if fresh => {
            // Nothing reached the provider, so the attempt is withdrawn.
            storage.delete(journal::PENDING_MARKER).await?;
            storage.delete(&key).await?;
            Err(error)
        }
        Err(_) | Ok(Written::Unknown) => anyhow::bail!(journal::UNKNOWN),
        Ok(Written::Applied {
            final_etag,
            provider_version,
        }) => {
            let next = expected.applied(final_etag.clone(), provider_version.clone())?;
            provider.record_applied(&next).await?;
            settle(storage, &key, &next).await?;
            applied(env, turn, deployment, final_etag, provider_version)
        }
        Ok(Written::PreconditionFailed) if fresh => {
            settle(storage, &key, &expected.precondition_failed()?).await?;
            Ok(InlineReply::PreconditionFailed)
        }
        Ok(Written::PreconditionFailed) => {
            resolve(env, storage, turn, deployment, provider, &key, &expected).await
        }
    }
}

/// Settles a resolving repeat that the provider refused.
///
/// The refusal may have been caused by this effect's own earlier write, so
/// the destination is accepted only by its checksum and length.
async fn resolve<P: Provider>(
    env: &Env,
    storage: &Storage,
    turn: &InlineTurn,
    deployment: &str,
    provider: &P,
    key: &str,
    expected: &InlineEffect,
) -> Result<InlineReply> {
    let observed = provider
        .head()
        .await
        .map_err(|_| anyhow::anyhow!(journal::UNKNOWN))?;
    let Some(next) = journal::resolve_refused(expected, &turn.admission.intent, observed.as_ref())?
    else {
        anyhow::bail!(journal::UNKNOWN);
    };
    let journal::InlineState::Applied {
        final_etag,
        provider_version,
    } = next.state.clone()
    else {
        anyhow::bail!(journal::UNKNOWN);
    };

    provider.record_applied(&next).await?;
    settle(storage, key, &next).await?;
    applied(env, turn, deployment, final_etag, provider_version)
}

/// Retains the terminal record, then releases the key fence.
async fn settle(storage: &Storage, key: &str, terminal: &InlineEffect) -> Result<()> {
    write(storage, key, terminal).await?;
    storage.delete(journal::PENDING_MARKER).await?;
    Ok(())
}

fn applied(
    env: &Env,
    turn: &InlineTurn,
    deployment: &str,
    final_etag: String,
    provider_version: Option<String>,
) -> Result<InlineReply> {
    let guard_key = crate::direct_guard::transport::key(env)?;
    let receipt = checks::receipt(turn, deployment, &guard_key, final_etag, provider_version)?;
    Ok(InlineReply::Applied { receipt })
}

/// Rechecks the request window, admission and permission at dispatch time.
///
/// # Errors
/// Returns an error once the public request window, the admission or the
/// permission has expired.
pub(super) fn dispatch_time(
    qualified: &QualifiedConfig,
    turn: &InlineTurn,
    permission: &DirectInlinePermission,
) -> Result<()> {
    let now = qualified.latest_now()?;
    turn.context.validate(
        &turn.context.deployment_id,
        &turn.context.executor_public_origin,
        now,
    )?;
    anyhow::ensure!(
        now < turn.admission.expires_at.get() && now < permission.expires_at.get(),
        "direct inline dispatch authorization expired"
    );
    Ok(())
}
