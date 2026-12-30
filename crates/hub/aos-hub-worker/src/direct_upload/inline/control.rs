//! Signed InlineAuthorize and InlineCommit exchanges with Native.
//!
//! The exchange mirrors the logical control exchange: the request context is
//! fresh for every call, both envelopes use the storage-work key under the
//! inline domains, and the reply must echo the exact request context. Inline
//! envelopes have their own 4 MiB bound because they carry whole batches of
//! permissions and receipts.

use anyhow::Result;
use aos_hub_db::direct_upload::*;
use aos_hub_db::storage_work::StorageWorkKey;

use super::super::control::Transport;

/// Marks an HTTP 401 or 403 refusal from Native on an inline exchange.
///
/// Propagating `401` and `403` from `InlineAuthorize` lets clients with
/// refreshing bearer tokens renew expired credentials immediately instead of
/// seeing a retryable `503`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct NativeAuthRefusal(pub(super) u16);

impl std::fmt::Display for NativeAuthRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "direct Native inline authorization refused with HTTP {}",
            self.0
        )
    }
}

impl std::error::Error for NativeAuthRefusal {}

/// Classifies the origin HTTP status of one signed Native inline exchange.
///
/// # Errors
/// Returns [`NativeAuthRefusal`] for `401` and `403`, and a plain error for
/// any other non-200 status.
#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
pub(super) fn native_reply_status(status: u16) -> Result<()> {
    match status {
        200 => Ok(()),
        401 | 403 => Err(anyhow::Error::new(NativeAuthRefusal(status))),
        _ => anyhow::bail!("direct Native inline authorization refused"),
    }
}

/// Sends one signed inline request and authenticates Native's reply.
///
/// # Errors
/// Returns an error for an invalid or expired context before or after the
/// exchange, a signing or transport failure, or a reply that fails
/// authentication or correlation.
pub(crate) async fn exchange<T: Transport>(
    transport: &T,
    key: &StorageWorkKey,
    context: &DirectRequestContext,
    request: DirectInlineLogicalRequest,
    latest_now: impl Fn() -> Result<u64>,
) -> Result<DirectInlineLogicalReply> {
    context.validate(
        &context.deployment_id,
        &context.executor_public_origin,
        latest_now()?,
    )?;
    let phase = request.phase();
    let envelope = DirectInlineRequestEnvelope {
        context: context.clone(),
        request,
    };
    let signed = sign_direct_inline_request(key, &envelope)?;
    let reply = transport.post(phase, signed).await?;

    // The reply is fresh only while the request window remains open.
    let verified = verify_direct_inline_reply(key, &reply.signature, &reply.body, context)?;
    context.validate(
        &context.deployment_id,
        &context.executor_public_origin,
        latest_now()?,
    )?;
    Ok(verified.reply)
}

#[cfg(target_arch = "wasm32")]
pub(crate) use worker_transport::InlineTransport;

#[cfg(target_arch = "wasm32")]
mod worker_transport {
    use anyhow::Result;
    use aos_hub_db::direct_upload::*;
    use wasm_bindgen::JsValue;
    use worker::{Env, Method, Request, RequestInit};

    use super::Transport;

    /// Forwards signed inline controls to Native with the caller's credentials.
    pub(crate) struct InlineTransport<'a> {
        /// Public request whose authentication headers Native rechecks.
        pub(crate) request: &'a Request,
        /// Worker environment that routes to the Native origin.
        pub(crate) env: &'a Env,
    }

    #[async_trait::async_trait(?Send)]
    impl Transport for InlineTransport<'_> {
        async fn post(
            &self,
            phase: &str,
            signed: SignedDirectControl,
        ) -> Result<SignedDirectControl> {
            let headers = self.request.headers().clone();
            headers.set(DIRECT_LOGICAL_SIGNATURE_HEADER, &signed.signature)?;
            headers.set("content-type", "application/json")?;
            headers.delete("content-length")?;
            let mut init = RequestInit::new();
            init.with_method(Method::Post)
                .with_headers(headers)
                .with_body(Some(JsValue::from(js_sys::Uint8Array::from(
                    signed.body.as_slice(),
                ))));
            let internal = Request::new_with_init(self.request.url()?.as_str(), &init)?;

            let response = crate::hybrid::proxy_upload_phase(internal, self.env, phase).await?;
            super::native_reply_status(response.status_code())?;
            let signature = response
                .headers()
                .get(DIRECT_LOGICAL_SIGNATURE_HEADER)?
                .ok_or_else(|| anyhow::anyhow!("direct Native reply authentication absent"))?;
            let body =
                crate::hybrid::read_bounded_response(response, MAX_DIRECT_INLINE_CONTROL_BYTES)
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("direct Native inline reply exceeds bound"))?;
            Ok(SignedDirectControl { body, signature })
        }
    }
}
