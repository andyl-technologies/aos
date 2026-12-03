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
use sha2::Digest as _;

use super::super::control::Transport;
use super::super::observation::{self, Control, Direction, Event, Kind, Outcome};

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

    let mut observed = Event::new(Kind::ControlRequest, None, &context.request_nonce);
    observed.control = Some(Control::inline(context, &envelope.request, &signed.body));
    observed.direction = Some(Direction::WorkerToNative);
    observed.bytes = Some(WireInteger::new(signed.body.len() as u64));
    observation::emit(&observed);

    let result = transport.post(phase, signed).await;
    observed.kind = Kind::ControlReply;
    observed.direction = Some(Direction::NativeToWorker);
    observed.outcome = Outcome::Unknown;
    let reply = match result {
        Ok(reply) => reply,
        Err(error) => {
            observed.bytes = None;
            observation::emit(&observed);
            return Err(error);
        }
    };
    observed.bytes = Some(WireInteger::new(reply.body.len() as u64));
    if let Some(control) = &mut observed.control {
        control.reply_body_digest = Some(hex::encode(sha2::Sha256::digest(&reply.body)));
    }

    // The reply is fresh only while the request window remains open.
    let verified = verify_direct_inline_reply(key, &reply.signature, &reply.body, context)
        .and_then(|envelope| {
            context.validate(
                &context.deployment_id,
                &context.executor_public_origin,
                latest_now()?,
            )?;
            Ok(envelope)
        });
    observed.outcome = if verified.is_ok() {
        Outcome::Positive
    } else {
        Outcome::Refused
    };
    if let (Some(control), Ok(envelope)) = (&mut observed.control, &verified) {
        if control.sessions.is_empty() {
            let mut sessions = Vec::new();
            for admission in &envelope.reply.admissions {
                let session = observation::Session::new(
                    &admission.session_id,
                    &admission.logical_fingerprint,
                );
                if !sessions.contains(&session) {
                    sessions.push(session);
                }
            }
            for status in &envelope.reply.sessions {
                let session = observation::Session::new(
                    &status.session.session_id,
                    &status.session.logical_fingerprint,
                );
                if !sessions.contains(&session) {
                    sessions.push(session);
                }
            }
            control.sessions = sessions;
        }
    }
    observation::emit(&observed);
    Ok(verified?.reply)
}

#[cfg(target_arch = "wasm32")]
pub(crate) use worker_transport::InlineTransport;

#[cfg(target_arch = "wasm32")]
mod worker_transport {
    use anyhow::{ensure, Result};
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
            ensure!(
                response.status_code() == 200,
                "direct Native inline authorization refused"
            );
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
