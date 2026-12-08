//! Authenticated broker call to the physical guard of one inline placement.

use anyhow::{ensure, Result};
use aos_hub_db::direct_upload::*;
use futures_util::StreamExt as _;
use worker::{Env, Headers, Method, Request, RequestInit};

use super::{checks, InlineReply, InlineTurn, INLINE_TURN_DOMAIN, INLINE_TURN_PATH};
use crate::direct_guard::transport::{key, physical_address, TURN_HEADER};

/// Publishes one inline pointer to the placement its permission names.
///
/// The returned receipt has been checked against the guard key, admission
/// and permission before the caller forwards it to Native.
///
/// # Errors
/// Returns [`crate::direct_upload::UnknownEffectRefusal`] in the error chain
/// when the guard reports an unknown provider effect, and a plain error for
/// any other refusal, transport failure or malformed reply.
pub(crate) async fn publish(
    env: &Env,
    admission: &DirectUploadAdmission,
    permission: &DirectSignedInlinePermission,
    context: &DirectRequestContext,
    body: &str,
) -> Result<InlineReply> {
    let turn = InlineTurn {
        admission: admission.clone(),
        permission: permission.clone(),
        context: context.clone(),
        body: body.to_owned(),
    };
    let encoded = serde_json::to_vec(&turn)?;
    ensure!(
        encoded.len() <= super::MAX_INLINE_TURN_BYTES,
        "direct inline guard turn exceeds bound"
    );

    let guard_key = key(env)?;
    let (binding, address, full_key) =
        physical_address(env, admission, permission.permission.placement_id)?;
    let headers = Headers::new();
    headers.set(
        TURN_HEADER,
        &guard_key.sign_body(&[INLINE_TURN_DOMAIN, &encoded].concat())?,
    )?;
    headers.set("x-aos-hybrid-object-key", &full_key)?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(js_sys::Uint8Array::from(encoded.as_slice()).into()));
    let request =
        Request::new_with_init(&format!("https://physical-guard{INLINE_TURN_PATH}"), &init)?;

    let mut response = env
        .durable_object(&binding)?
        .id_from_name(&address)?
        .get_stub()?
        .fetch_with_request(request)
        .await?;
    if response.status_code() != 200 {
        let reason = response
            .headers()
            .get(crate::direct_guard::diagnostics::REFUSAL_HEADER)?
            .unwrap_or_default();
        if crate::direct_guard::diagnostics::blocks_unknown(&reason) {
            return Err(
                anyhow::Error::new(crate::direct_upload::UnknownEffectRefusal)
                    .context("direct inline guard refused"),
            );
        }
        anyhow::bail!("direct inline guard refused");
    }

    let mut stream = response.stream()?;
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        ensure!(
            bytes
                .len()
                .checked_add(chunk.len())
                .is_some_and(|size| size <= MAX_DIRECT_CONTROL_BYTES),
            "direct inline guard response exceeds bound"
        );
        bytes.extend_from_slice(&chunk);
    }
    let reply: InlineReply = decode_direct_control(&bytes)?;
    if let InlineReply::Applied { receipt } = &reply {
        checks::accept_receipt(
            receipt,
            &guard_key,
            admission,
            permission,
            &context.deployment_id,
        )?;
    }
    Ok(reply)
}
