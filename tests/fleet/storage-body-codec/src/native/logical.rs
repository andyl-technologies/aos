//! Canonical private logical envelopes and their immutable public correlation.

use super::Capture;
use anyhow::{ensure, Result};
use aos_hub_db::direct_upload::{
    decode_direct_control, decode_direct_inline_control, encode_direct_control,
    encode_direct_inline_control, valid_direct_digest, valid_direct_etag, valid_direct_identity,
    DirectInlineLogicalReply, DirectInlineLogicalRequest, DirectInlineReplyEnvelope,
    DirectInlineRequestEnvelope, DirectLogicalReplyEnvelope, DirectLogicalRequestEnvelope,
    MAX_DIRECT_CONTROL_BYTES, MAX_DIRECT_INLINE_CONTROL_BYTES, MAX_DIRECT_INLINE_ITEMS,
    MAX_DIRECT_INLINE_OBJECT_BYTES, MAX_DIRECT_PLACEMENTS,
};

pub(super) fn classify(capture: &Capture, request: &[u8], response: &[u8]) -> Result<String> {
    let phase = capture
        .phase
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("missing phase"))?;
    if matches!(phase, "inline-authorize" | "inline-commit") {
        return classify_inline(capture, phase, request, response);
    }

    ensure!(
        capture.method == "POST"
            && capture.status == 200
            && capture.response_content_type.as_deref() == Some("application/json")
            && request.len() <= MAX_DIRECT_CONTROL_BYTES
            && response.len() <= MAX_DIRECT_CONTROL_BYTES,
        "logical transport differs"
    );
    let original: DirectLogicalRequestEnvelope = decode_direct_control(request)?;
    let reply: DirectLogicalReplyEnvelope = decode_direct_control(response)?;
    ensure!(
        encode_direct_control(&original)? == request && encode_direct_control(&reply)? == response,
        "noncanonical logical envelope"
    );

    original.validate_transport(
        &capture.method,
        &capture.procedure,
        &original.context.public_authority,
        phase,
    )?;
    original.context.validate(
        &original.context.deployment_id,
        &original.context.executor_public_origin,
        original.context.issued_at.get(),
    )?;
    ensure!(
        reply.context == original.context,
        "logical original context changed"
    );
    reply.reply.validate(&original.context.deployment_id)?;
    // No MAC or current-time result is invented here. The actual independently
    // retained successful Worker verification supplies those stronger checks.
    Ok(original.context.request_body_sha256)
}

fn classify_inline(
    capture: &Capture,
    phase: &str,
    request: &[u8],
    response: &[u8],
) -> Result<String> {
    ensure!(
        capture.method == "POST"
            && capture.status == 200
            && capture.response_content_type.as_deref() == Some("application/json")
            && request.len() <= MAX_DIRECT_INLINE_CONTROL_BYTES
            && response.len() <= MAX_DIRECT_INLINE_CONTROL_BYTES,
        "inline logical transport differs"
    );
    let original: DirectInlineRequestEnvelope = decode_direct_inline_control(request)?;
    let reply: DirectInlineReplyEnvelope = decode_direct_inline_control(response)?;
    ensure!(
        encode_direct_inline_control(&original)? == request
            && encode_direct_inline_control(&reply)? == response,
        "noncanonical inline logical envelope"
    );

    original.validate_transport(
        &capture.method,
        &capture.procedure,
        &original.context.public_authority,
        phase,
    )?;
    original.context.validate(
        &original.context.deployment_id,
        &original.context.executor_public_origin,
        original.context.issued_at.get(),
    )?;
    ensure!(
        reply.context == original.context,
        "inline logical original context changed"
    );
    validate_inline_request(&original)?;
    validate_inline_reply(&original, &reply.reply)?;
    Ok(original.context.request_body_sha256)
}

fn validate_inline_request(original: &DirectInlineRequestEnvelope) -> Result<()> {
    match &original.request {
        DirectInlineLogicalRequest::Authorize { intents } => {
            for intent in intents {
                intent.validate()?;
                ensure!(
                    intent.byte_size.get() <= MAX_DIRECT_INLINE_OBJECT_BYTES,
                    "inline intent exceeds byte limit"
                );
            }
        }
        DirectInlineLogicalRequest::Commit { receipts } => {
            for signed in receipts {
                let receipt = &signed.receipt;
                receipt.session.validate()?;
                ensure!(
                    receipt.deployment_id == original.context.deployment_id
                        && valid_direct_digest(&receipt.admission_digest)
                        && receipt.placement_id.get() > 0
                        && valid_direct_digest(&receipt.operation_id)
                        && valid_direct_digest(&receipt.permission_digest)
                        && valid_direct_digest(&receipt.sha256)
                        && receipt.byte_size.get() <= MAX_DIRECT_INLINE_OBJECT_BYTES
                        && valid_direct_etag(&receipt.final_etag)
                        && receipt
                            .provider_version
                            .as_ref()
                            .is_none_or(|version| !version.is_empty() && version.len() <= 512)
                        && valid_direct_digest(&signed.signature),
                    "inline commit receipt differs from closed schema"
                );
            }
        }
    }
    Ok(())
}

fn validate_inline_reply(
    original: &DirectInlineRequestEnvelope,
    reply: &DirectInlineLogicalReply,
) -> Result<()> {
    let deployment = &original.context.deployment_id;
    let issued_at = original.context.issued_at.get();
    ensure!(
        reply.admissions.len() <= MAX_DIRECT_INLINE_ITEMS
            && reply.permissions.len() <= MAX_DIRECT_INLINE_ITEMS * MAX_DIRECT_PLACEMENTS
            && reply.sessions.len() <= MAX_DIRECT_INLINE_ITEMS
            && reply.errors.len() <= MAX_DIRECT_INLINE_ITEMS,
        "inline logical reply counts exceed limits"
    );
    if matches!(original.request, DirectInlineLogicalRequest::Commit { .. }) {
        ensure!(
            reply.admissions.is_empty() && reply.permissions.is_empty(),
            "inline commit reply contains authorization fields"
        );
    }
    for admission in &reply.admissions {
        admission.validate(deployment)?;
    }
    for signed in &reply.permissions {
        signed.permission.validate(deployment, issued_at)?;
        ensure!(
            valid_direct_digest(&signed.signature),
            "inline permission signature differs from closed digest"
        );
    }
    for status in &reply.sessions {
        status.validate()?;
    }
    for item in &reply.errors {
        ensure!(
            valid_direct_identity(&item.item_id),
            "inline reply error identity is invalid"
        );
    }
    Ok(())
}
