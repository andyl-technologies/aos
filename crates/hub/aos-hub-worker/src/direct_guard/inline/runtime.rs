//! Durable Object entry point of inline guard turns and the inline key fence.
//!
//! The caller holds the physical guard's gate, so every read, journal write
//! and dispatch of one key is serialized with staged turns and legacy work.

use anyhow::{ensure, Result};
use aos_hub_db::direct_upload::*;
use aos_hub_db::storage_work::StorageWorkKey;
use worker::{Env, Method, Request, Response, State, Storage};

use super::journal::{self, Fence, InlineEffect};
use super::{checks, InlineReply, InlineTurn, INLINE_TURN_DOMAIN, INLINE_TURN_PATH};
use crate::direct_guard::runtime::read;
use crate::direct_guard::state::Reservation;
use crate::direct_guard::transport::{self, OWNER, TURN_HEADER};
use crate::direct_upload::config::QualifiedConfig;

/// Serves one authenticated inline turn while the physical guard gate is held.
///
/// Refusals carry only a fixed diagnostic label, never error text.
///
/// # Errors
/// Returns a Worker error when a bounded response cannot be constructed.
pub(crate) async fn physical_fetch(
    request: &mut Request,
    env: &Env,
    state: &State,
) -> worker::Result<Response> {
    match handle(request, env, state).await {
        Ok(reply) => {
            let body = encode_direct_control(&reply).map_err(unavailable)?;
            let headers = worker::Headers::new();
            headers.set("content-type", "application/json")?;
            headers.set("cache-control", "private, no-store")?;
            Ok(Response::ok(String::from_utf8(body).map_err(unavailable)?)?.with_headers(headers))
        }
        Err(error) => {
            let reason = crate::direct_guard::diagnostics::refusal_reason(&error);
            worker::console_error!("direct_inline_guard_refused reason={reason}");
            let headers = worker::Headers::new();
            headers.set(crate::direct_guard::diagnostics::REFUSAL_HEADER, reason)?;
            Ok(Response::error("direct physical guard refused", 409)?.with_headers(headers))
        }
    }
}

async fn handle(request: &mut Request, env: &Env, state: &State) -> Result<InlineReply> {
    let turn = authenticate(request, env).await?;
    let storage = state.storage();
    crate::mirror_import::runtime::deny_other_owner(&storage).await?;

    let qualified = QualifiedConfig::load(env).await?;
    let deployment = env.var("HUB_DEPLOYMENT_ID")?.to_string();
    turn.context.validate(
        &deployment,
        &env.var("HUB_DIRECT_UPLOAD_PUBLIC_ORIGIN")?.to_string(),
        qualified.latest_now()?,
    )?;
    ensure!(
        turn.context.public_path == DIRECT_INLINE_PUBLIC_PATH,
        "direct inline public path differs"
    );

    let placement_id = turn.permission.permission.placement_id;
    let (binding, address, _) = transport::physical_address(env, &turn.admission, placement_id)?;
    ensure!(
        env.durable_object(&binding)?
            .id_from_name(&address)?
            .to_string()
            == state.id().to_string(),
        "direct reservation physical owner differs"
    );

    let native_key = StorageWorkKey::new(env.secret("HUB_STORAGE_WORK_KEY")?.to_string())?;
    let authorized = checks::authorize(&turn, &native_key, &deployment, qualified.latest_now()?)?;
    qualified.protected(env, authorized.placement).await?;

    match &authorized.placement.physical {
        DirectPhysicalContext::DeploymentR2 { .. } => {
            super::managed::publish(env, &storage, &turn, &authorized, &qualified, &deployment)
                .await
        }
        // TODO(inline-external): dispatch the conditional PUT through the
        // external object authority. The journal, fence and receipt helpers
        // are provider-neutral; only the dispatch and checksum read differ.
        DirectPhysicalContext::External { .. } => {
            anyhow::bail!("direct inline external placement unsupported")
        }
    }
}

/// Authenticates the exact canonical turn bytes under the inline domain.
async fn authenticate(request: &mut Request, env: &Env) -> Result<InlineTurn> {
    ensure!(
        request.method() == Method::Post && request.url()?.path() == INLINE_TURN_PATH,
        "direct guard route differs"
    );
    let body = crate::hybrid::read_bounded_body(request, super::MAX_INLINE_TURN_BYTES)
        .await?
        .ok_or_else(|| anyhow::anyhow!("direct guard body exceeds bound"))?;
    let signature = request
        .headers()
        .get(TURN_HEADER)?
        .ok_or_else(|| anyhow::anyhow!("direct guard authentication missing"))?;
    transport::key(env)?.verify_body(&signature, &[INLINE_TURN_DOMAIN, &body].concat())?;

    let turn: InlineTurn = serde_json::from_slice(&body)?;
    ensure!(
        serde_json::to_vec(&turn)? == body,
        "direct guard request noncanonical"
    );
    Ok(turn)
}

/// Reads the per-key inline pending marker and the record it names.
///
/// # Errors
/// Returns an error for unreadable or malformed durable records.
pub(super) async fn read_fence(storage: &Storage) -> Result<Fence> {
    let marker: Option<String> = read(storage, journal::PENDING_MARKER).await?;
    let record = match &marker {
        Some(operation) => read::<InlineEffect>(storage, &journal::effect_key(operation)).await?,
        None => None,
    };
    Ok(journal::fence(marker.as_deref(), record.as_ref()))
}

/// Refuses staged reservations and legacy mutations while an inline write is unknown.
///
/// This is read-only; only an inline turn deletes a settled marker.
///
/// # Errors
/// Returns the shared unknown-effect refusal while the marker names a pending
/// record, or an error for unreadable durable records.
pub(crate) async fn ensure_settled(storage: &Storage) -> Result<()> {
    ensure!(
        !matches!(read_fence(storage).await?, Fence::Unknown { .. }),
        journal::UNKNOWN
    );
    Ok(())
}

/// Refuses an inline dispatch while staged or legacy work holds the key.
///
/// A held reservation owns the destination until Native commits it, and a
/// pending staged or legacy effect may still change it. Neither is this
/// item's unknown effect, so these refusals are not classified as unknown.
///
/// # Errors
/// Returns an error for a held reservation, an unresolved staged or legacy
/// effect, or unreadable durable records.
pub(super) async fn exclude_staged(storage: &Storage) -> Result<()> {
    let owner: Option<Reservation> = read(storage, OWNER).await?;
    ensure!(
        owner.is_none_or(|owner| owner.native_committed),
        "direct inline write excluded by a held reservation"
    );

    crate::direct_guard::effects::recover_known_pending(storage).await?;
    for key in [
        "direct-guard/pending/v1",
        "pending-mutation",
        "pending-delete",
    ] {
        ensure!(
            read::<serde_json::Value>(storage, key).await?.is_none(),
            "direct inline write excluded by a staged effect"
        );
    }
    Ok(())
}

fn unavailable(_: impl std::fmt::Display) -> worker::Error {
    worker::Error::RustError("direct physical guard unavailable".into())
}
