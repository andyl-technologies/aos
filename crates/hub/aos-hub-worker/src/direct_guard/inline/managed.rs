//! Journaled conditional writes of inline pointers to the deployment R2 bucket.
//!
//! The foreground provider slot is owned first; the pending record and the
//! per-key marker are then durable before dispatch.
//! Only a positive acknowledgement or a definitive refusal of a first dispatch
//! settles a record; every other outcome keeps the write unknown.

use anyhow::Result;
use aos_hub_db::direct_upload::*;
use worker::{Env, Storage};

use super::checks::{self, Authorized};
use super::journal::{self, Decision, InlineEffect, Observed};
use super::order::{self, Refused, Step};
use super::runtime::{exclude_staged, read_fence};
use super::{InlineReply, InlineTurn};
use crate::direct_guard::runtime::{read, write};
use crate::direct_upload::config::QualifiedConfig;
use crate::direct_upload::managed::conditional::{self, ConditionalPut};

/// Publishes one inline pointer to one managed placement.
///
/// # Errors
/// Returns an error for a changed original, staged or legacy exclusion, a
/// refusal before dispatch, or the shared unknown-effect refusal when the
/// write's outcome remains unknown.
pub(super) async fn publish(
    env: &Env,
    storage: &Storage,
    turn: &InlineTurn,
    authorized: &Authorized<'_>,
    qualified: &QualifiedConfig,
    deployment: &str,
) -> Result<InlineReply> {
    let expected = InlineEffect::pending(&turn.admission, authorized.permission)?;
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

    let target = &authorized.placement.final_key;
    let current = || dispatch_time(qualified, turn, authorized.permission);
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
    let outcome = order::run(conditional::reserve(&current), begin, |capacity| {
        conditional::put(
            env,
            capacity,
            target,
            &authorized.bytes,
            &authorized.permission.condition,
            &turn.admission.intent.expected_sha256,
            &current,
        )
    })
    .await;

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
        Err(_) | Ok(ConditionalPut::Unknown) => anyhow::bail!(journal::UNKNOWN),
        Ok(ConditionalPut::Applied(object)) => {
            let next = expected.applied(object.etag.clone(), Some(object.version.clone()))?;
            settle(storage, &key, &next).await?;
            applied(env, turn, deployment, object.etag, Some(object.version))
        }
        Ok(ConditionalPut::PreconditionFailed) if fresh => {
            settle(storage, &key, &expected.precondition_failed()?).await?;
            Ok(InlineReply::PreconditionFailed)
        }
        Ok(ConditionalPut::PreconditionFailed) => {
            // The refused repeat may have been refused by our own first write.
            let head = conditional::head(env, target)
                .await
                .map_err(|_| anyhow::anyhow!(journal::UNKNOWN))?;
            let observed = head.map(|head| Observed {
                etag: head.object.etag,
                provider_version: Some(head.object.version),
                sha256: head.sha256,
                byte_size: head.object.byte_size.get(),
            });
            let Some(next) =
                journal::resolve_refused(&expected, &turn.admission.intent, observed.as_ref())?
            else {
                anyhow::bail!(journal::UNKNOWN);
            };
            settle(storage, &key, &next).await?;
            let journal::InlineState::Applied {
                final_etag,
                provider_version,
            } = next.state
            else {
                anyhow::bail!(journal::UNKNOWN);
            };
            applied(env, turn, deployment, final_etag, provider_version)
        }
    }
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
fn dispatch_time(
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
