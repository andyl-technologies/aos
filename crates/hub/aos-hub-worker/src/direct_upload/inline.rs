//! `PublishInlineBatch`: Visibility pointers whose bytes travel in the control.
//!
//! One public request publishes up to 256 small pointers with two Native
//! controls and one physical guard turn per pointer and placement:
//!
//! ```text
//! hash every body against its declaration       (whole request refused if any differs)
//! Native InlineAuthorize { intents }            -> admissions + signed permissions
//! guard turn per admitted item and placement    -> conditional PUT -> signed receipt
//! Native InlineCommit { receipts }              -> committed statuses
//! ```
//!
//! Items settle independently: a refusal of one item never changes another.
//! A definitive precondition failure becomes `staged_required`, an unknown
//! guard effect `blocked_unknown`, and any other failure `unavailable`. The
//! reply uses the inline control bound because it may carry 256 statuses.

#[cfg(target_arch = "wasm32")]
use anyhow::{Result, ensure};
#[cfg(target_arch = "wasm32")]
use aos_hub_db::direct_upload::*;
#[cfg(target_arch = "wasm32")]
use aos_hub_db::storage_work::StorageWorkKey;
#[cfg(target_arch = "wasm32")]
use worker::{Env, Method, Request, Response};

mod control;
// The emulated qualification route stands in for Native's InlineAuthorize
// and then runs these same selection and guard-turn steps.
pub(super) mod plan;

#[cfg(test)]
mod tests;

#[cfg(target_arch = "wasm32")]
use super::{batches::bounded, broker, config::QualifiedConfig};
#[cfg(target_arch = "wasm32")]
use plan::{Committing, Outcome};

/// Serves one public inline batch.
///
/// Native authentication/authorization refusals propagate as `401`/`403`,
/// transient pre-effect failures return `503`, request validation refusals
/// return `409`, and per-item refusals are values inside a `200` reply.
///
/// # Errors
/// Returns a Worker error when a response cannot be constructed.
#[cfg(target_arch = "wasm32")]
pub(crate) async fn fetch(mut request: Request, env: &Env) -> worker::Result<Response> {
    match execute(&mut request, env).await {
        Ok(body) => {
            let headers = worker::Headers::new();
            headers.set("content-type", "application/json")?;
            headers.set("cache-control", "private, no-store")?;
            Ok(Response::from_bytes(body)?.with_headers(headers))
        }
        Err(error) => {
            let (status, message) = public_error_status(&error);
            match status {
                401 | 403 => worker::console_error!("direct_upload_inline_auth_refused"),
                503 => worker::console_error!("direct_upload_inline_authorize_unavailable"),
                _ => worker::console_error!("direct_upload_inline_request_refused"),
            }
            Response::error(message, status)
        }
    }
}

/// Maps a pre-response inline execution error to its public HTTP status.
///
/// Native `401`/`403` auth refusals take precedence over `AuthorizeUnavailable`
/// so clients with refreshing bearer tokens renew expired credentials
/// immediately. Other pre-effect failures return `503` (retryable); request
/// shape/hash validation failures remain `409`.
pub(super) fn public_error_status(error: &anyhow::Error) -> (u16, &'static str) {
    if let Some(auth) = error
        .downcast_ref::<control::NativeAuthRefusal>()
        .or_else(|| {
            error
                .chain()
                .find_map(|cause| cause.downcast_ref::<control::NativeAuthRefusal>())
        })
    {
        return match auth.0 {
            401 => (401, "unauthorized"),
            403 => (403, "forbidden"),
            status => (status, "direct upload authorization refused"),
        };
    }
    if error.is::<AuthorizeUnavailable>()
        || error
            .chain()
            .any(|cause| cause.is::<AuthorizeUnavailable>())
    {
        return (503, "direct upload control unavailable");
    }
    (409, "direct upload control unavailable")
}

/// Marks a transient pre-effect failure before any guard write has started.
///
/// No pointer has a provider effect yet, so the client may replay the whole
/// batch; the `503` keeps that failure retryable instead of a terminal refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct AuthorizeUnavailable;

impl std::fmt::Display for AuthorizeUnavailable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("direct inline authorization unavailable before effects")
    }
}

impl std::error::Error for AuthorizeUnavailable {}

#[cfg(target_arch = "wasm32")]
async fn execute(request: &mut Request, env: &Env) -> Result<Vec<u8>> {
    ensure!(
        request.method() == Method::Post,
        "direct public method invalid"
    );
    // The fixed entry budget precedes the first body read.
    let foreground = broker::foreground_budget()?;
    let bytes = crate::hybrid::read_bounded_body(request, MAX_DIRECT_INLINE_CONTROL_BYTES)
        .await?
        .ok_or_else(|| anyhow::anyhow!("direct inline control exceeds bound"))?;
    let batch: DirectInlineBatch = decode_direct_inline_control(&bytes)?;
    // Every body is hashed before any control; one invalid body refuses all.
    batch.validate()?;

    let qualified = QualifiedConfig::load(env)
        .await
        .map_err(|error| error.context(AuthorizeUnavailable))?;
    let context = broker::context(request, env, &bytes, foreground, &qualified)?;
    ensure!(
        context.public_path == DIRECT_INLINE_PUBLIC_PATH,
        "direct inline public path differs"
    );
    let key = StorageWorkKey::new(env.secret("HUB_STORAGE_WORK_KEY")?.to_string())?;
    let deployment = context.deployment_id.clone();
    let transport = control::InlineTransport { request, env };
    let latest_now = || qualified.latest_now();

    let intents = batch
        .items
        .iter()
        .map(|item| item.intent.clone())
        .collect::<Vec<_>>();
    let fresh = broker::fresh_context(&qualified, &context)
        .map_err(|error| error.context(AuthorizeUnavailable))?;
    let authorized = control::exchange(
        &transport,
        &key,
        &fresh,
        DirectInlineLogicalRequest::Authorize { intents },
        latest_now,
    )
    .await
    .map_err(|error| error.context(AuthorizeUnavailable))?;

    let mut response = plan::response(batch.operation_id.clone(), &authorized.errors);
    let declared = batch
        .items
        .iter()
        .map(|item| &item.intent)
        .collect::<Vec<_>>();
    let admitted = plan::admit(
        &declared,
        &authorized,
        &key,
        &deployment,
        qualified.latest_now()?,
        &mut response,
    );

    let receipts = publish(env, &qualified, &context, &batch, &admitted, &mut response).await;
    commit(
        &transport,
        &key,
        &qualified,
        &context,
        receipts,
        &mut response,
    )
    .await;
    Ok(plan::encode(&response)?)
}

/// Runs every admitted item's guard turns under the bounded parallelism.
///
/// Returns the receipts of items whose every placement was applied, with
/// their commit identities, in caller order.
#[cfg(target_arch = "wasm32")]
pub(super) async fn publish<'a>(
    env: &Env,
    qualified: &QualifiedConfig,
    context: &DirectRequestContext,
    batch: &'a DirectInlineBatch,
    admitted: &[plan::Admitted<'a>],
    response: &mut DirectUploadResponse,
) -> Vec<(Committing<'a>, Vec<DirectSignedInlineReceipt>)> {
    let turns = admitted.iter().flat_map(|item| {
        item.permissions.iter().map(move |permission| async move {
            let body = &batch.items[item.item].body;
            match crate::direct_guard::publish_inline(
                env,
                item.admission,
                permission,
                context,
                body,
            )
            .await
            {
                Ok(crate::direct_guard::inline::InlineReply::Applied { receipt }) => {
                    Outcome::Applied(receipt)
                }
                Ok(crate::direct_guard::inline::InlineReply::PreconditionFailed) => {
                    Outcome::PreconditionFailed
                }
                Err(error) => plan::refused_by(&error),
            }
        })
    });
    let mut outcomes = bounded(turns, broker::parallelism(qualified))
        .await
        .into_iter();

    let mut committing = Vec::new();
    for item in admitted {
        let placement_outcomes = outcomes.by_ref().take(item.permissions.len()).collect();
        let identity = item.admission.intent.client_operation_id.as_str();
        match plan::fold(placement_outcomes) {
            Ok(receipts) => committing.push((
                Committing {
                    client_operation_id: identity,
                    session_id: &item.admission.session_id,
                },
                receipts,
            )),
            Err(code) => plan::refuse(response, identity, code),
        }
    }
    committing
}

/// Commits every fully applied item in one Native control.
#[cfg(target_arch = "wasm32")]
async fn commit(
    transport: &control::InlineTransport<'_>,
    key: &StorageWorkKey,
    qualified: &QualifiedConfig,
    context: &DirectRequestContext,
    applied: Vec<(Committing<'_>, Vec<DirectSignedInlineReceipt>)>,
    response: &mut DirectUploadResponse,
) {
    if applied.is_empty() {
        return;
    }
    let (committing, receipts): (Vec<_>, Vec<_>) = applied.into_iter().unzip();
    let receipts = receipts.into_iter().flatten().collect();

    let reply = match broker::fresh_context(qualified, context) {
        Ok(fresh) => {
            control::exchange(
                transport,
                key,
                &fresh,
                DirectInlineLogicalRequest::Commit { receipts },
                || qualified.latest_now(),
            )
            .await
        }
        Err(error) => Err(error),
    };
    match reply {
        Ok(reply) => plan::settle(&committing, reply, response),
        Err(error) => {
            // Applied writes stay retained by their guards; a replay of the
            // same batch re-reads their receipts and commits again.
            let code = super::batches::item_error("inline", &error).code;
            for original in &committing {
                plan::refuse(response, original.client_operation_id, code);
            }
        }
    }
}
