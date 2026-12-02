//! Domain separation, binding and replay identity of inline contracts.

use super::*;
use crate::direct_upload::tests::{admission, context};

fn keys() -> (StorageWorkKey, StorageWorkKey) {
    (
        StorageWorkKey::new("inline-storage-key-at-least-thirty-two-bytes").unwrap(),
        StorageWorkKey::new("inline-guard-key-at-least-thirty-two-bytes!!").unwrap(),
    )
}

fn permission(admission: &DirectUploadAdmission) -> DirectInlinePermission {
    DirectInlinePermission {
        deployment_id: "deployment".into(),
        session: DirectSessionRef {
            session_id: admission.session_id.clone(),
            logical_fingerprint: admission.logical_fingerprint.clone(),
        },
        client_operation_id: admission.intent.client_operation_id.clone(),
        admission_digest: direct_inline_admission_digest(admission).unwrap(),
        placement_id: admission.placements[0].placement_id,
        condition: DirectInlineCondition::Absent {},
        expires_at: WireInteger::new(130),
    }
}

fn receipt(admission: &DirectUploadAdmission, signed: &DirectSignedInlinePermission) -> DirectInlineReceipt {
    let session = signed.permission.session.clone();
    DirectInlineReceipt {
        deployment_id: "deployment".into(),
        operation_id: direct_inline_operation_id(&session, signed.permission.placement_id).unwrap(),
        session,
        admission_digest: signed.permission.admission_digest.clone(),
        placement_id: signed.permission.placement_id,
        permission_digest: signed.digest().unwrap(),
        sha256: admission.intent.expected_sha256.clone(),
        byte_size: admission.intent.byte_size,
        final_etag: "\"0123456789abcdef0123456789abcdef\"".into(),
        provider_version: Some("version-1".into()),
    }
}

#[test]
fn permission_is_bound_to_key_audience_expiry_and_admission() {
    let (storage, guard) = keys();
    let admission = admission();
    let signed = permission(&admission).sign(&storage).unwrap();

    assert!(signed.verify(&storage, "deployment", 129).is_ok());
    assert!(signed.verify(&storage, "deployment", 130).is_err());
    assert!(signed.verify(&storage, "other", 100).is_err());
    assert!(signed.verify(&guard, "deployment", 100).is_err());
    assert!(signed.permission.validate_for(&admission).is_ok());

    let mut changed = signed.clone();
    changed.permission.condition = DirectInlineCondition::Match {
        etag: "\"0123456789abcdef0123456789abcdef\"".into(),
    };
    assert!(changed.verify(&storage, "deployment", 100).is_err());

    let mut other = admission.clone();
    other.expires_at = WireInteger::new(999);
    assert!(signed.permission.validate_for(&other).is_err());
}

#[test]
fn receipt_domain_differs_from_permission_and_binds_the_original() {
    let (storage, guard) = keys();
    let admission = admission();
    let signed = permission(&admission).sign(&storage).unwrap();
    let receipt = receipt(&admission, &signed).sign(&guard).unwrap();

    assert!(receipt.verify(&guard).is_ok());
    assert!(receipt.verify(&storage).is_err());
    assert!(receipt.receipt.validate_for(&admission, "deployment").is_ok());

    // A permission signature never authenticates as a receipt of the same key.
    let forged = DirectSignedInlineReceipt {
        receipt: receipt.receipt.clone(),
        signature: permission(&admission).sign(&guard).unwrap().signature,
    };
    assert!(forged.verify(&guard).is_err());

    let mut changed = receipt.receipt.clone();
    changed.sha256 = "77".repeat(32);
    assert!(changed.validate_for(&admission, "deployment").is_err());
}

#[test]
fn operation_identity_is_stable_per_original_and_placement() {
    let session = DirectSessionRef {
        session_id: "original-session".into(),
        logical_fingerprint: "88".repeat(32),
    };
    let first = direct_inline_operation_id(&session, WireInteger::new(1)).unwrap();

    assert_eq!(first, direct_inline_operation_id(&session, WireInteger::new(1)).unwrap());
    assert_ne!(first, direct_inline_operation_id(&session, WireInteger::new(2)).unwrap());
}

#[test]
fn envelopes_are_signed_correlated_and_path_bound() {
    let (storage, guard) = keys();
    let mut context = context("PublishInlineBatch");
    context.public_path = DIRECT_INLINE_PUBLIC_PATH.into();
    let request = DirectInlineRequestEnvelope {
        context: context.clone(),
        request: DirectInlineLogicalRequest::Authorize {
            intents: vec![admission().intent],
        },
    };
    let signed = sign_direct_inline_request(&storage, &request).unwrap();

    let verified = verify_direct_inline_request(
        &storage,
        &signed.signature,
        &signed.body,
        "deployment",
        "https://executor.test",
        100,
    )
    .unwrap();
    assert_eq!(verified, request);
    assert!(verify_direct_inline_request(
        &guard,
        &signed.signature,
        &signed.body,
        "deployment",
        "https://executor.test",
        100,
    )
    .is_err());

    let reply = DirectInlineReplyEnvelope {
        context: context.clone(),
        reply: DirectInlineLogicalReply {
            admissions: Vec::new(),
            permissions: Vec::new(),
            sessions: Vec::new(),
            errors: Vec::new(),
        },
    };
    let signed_reply = sign_direct_inline_reply(&storage, &reply).unwrap();
    assert!(verify_direct_inline_reply(&storage, &signed_reply.signature, &signed_reply.body, &context).is_ok());

    // A reply cannot be accepted as a request, nor for another request context.
    assert!(verify_direct_inline_request(
        &storage,
        &signed_reply.signature,
        &signed_reply.body,
        "deployment",
        "https://executor.test",
        100,
    )
    .is_err());
    let mut other = context;
    other.request_nonce = "99".repeat(32);
    assert!(verify_direct_inline_reply(&storage, &signed_reply.signature, &signed_reply.body, &other).is_err());

    let mut staged = request;
    staged.context.public_path = "/aos.hub.v1.DirectUploadService/BeginBatch".into();
    assert!(sign_direct_inline_request(&storage, &staged).is_err());
}

#[test]
fn transport_binds_method_path_authority_phase_and_item_bounds() {
    let mut context = context("PublishInlineBatch");
    context.public_path = DIRECT_INLINE_PUBLIC_PATH.into();
    let authority = context.public_authority.clone();
    let mut envelope = DirectInlineRequestEnvelope {
        context,
        request: DirectInlineLogicalRequest::Authorize {
            intents: vec![admission().intent],
        },
    };
    let check = |envelope: &DirectInlineRequestEnvelope, path: &str, phase: &str| {
        envelope.validate_transport("POST", path, &authority, phase)
    };

    assert!(check(&envelope, DIRECT_INLINE_PUBLIC_PATH, "inline-authorize").is_ok());
    assert!(check(&envelope, DIRECT_INLINE_PUBLIC_PATH, "inline-commit").is_err());
    assert!(check(
        &envelope,
        "/aos.hub.v1.DirectUploadService/BeginBatch",
        "inline-authorize"
    )
    .is_err());
    assert!(envelope
        .validate_transport(
            "POST",
            DIRECT_INLINE_PUBLIC_PATH,
            "other.test",
            "inline-authorize"
        )
        .is_err());

    envelope.request = DirectInlineLogicalRequest::Authorize {
        intents: vec![admission().intent; MAX_DIRECT_INLINE_ITEMS + 1],
    };
    assert!(check(&envelope, DIRECT_INLINE_PUBLIC_PATH, "inline-authorize").is_err());
    envelope.request = DirectInlineLogicalRequest::Commit {
        receipts: Vec::new(),
    };
    assert!(check(&envelope, DIRECT_INLINE_PUBLIC_PATH, "inline-commit").is_err());
}
