//! Eligibility, receipt verification and permission rules of inline phases.

use super::*;
use aos_hub_db::db::DirectInlinePlacementCondition;
use aos_hub_db::db::fixtures::direct_upload::original;

const ETAG: &str = "\"0123456789abcdef0123456789abcdef\"";

fn keys() -> (StorageWorkKey, StorageWorkKey) {
    (
        StorageWorkKey::new("inline-storage-key-at-least-thirty-two-bytes").unwrap(),
        StorageWorkKey::new("inline-guard-key-at-least-thirty-two-bytes!!").unwrap(),
    )
}

/// Builds a two-placement inline pointer original from the SQL fixture.
async fn pointer() -> DirectInlineObjectRecord {
    let directory = tempfile::tempdir().unwrap();
    let db = Database::open(&directory.path().join("inline.sqlite"))
        .await
        .unwrap();
    let mut admission = original(&db).await.admission;
    admission.intent.target = DirectUploadTarget::PublicationObject {
        publication_id: "publication".into(),
        surface_object_id: WireInteger::new(7),
        path: "refs/heads/main".into(),
    };
    admission.intent.dependency_phase = DirectDependencyPhase::Visibility;
    let mut second = admission.placements[0].clone();
    second.placement_id = WireInteger::new(2);
    admission.placements.push(second);
    admission.logical_fingerprint = admission.fingerprint("deployment").unwrap();
    let conditions = vec![
        DirectInlinePlacementCondition {
            placement_id: WireInteger::new(1),
            condition: DirectInlineCondition::Match { etag: ETAG.into() },
        },
        DirectInlinePlacementCondition {
            placement_id: WireInteger::new(2),
            condition: DirectInlineCondition::Absent {},
        },
    ];
    DirectInlineObjectRecord::authorized(admission, "registry:scope".into(), conditions, 10)
        .unwrap()
}

fn receipt(record: &DirectInlineObjectRecord, placement: u64) -> DirectInlineReceipt {
    let admission = &record.admission;
    let session = DirectSessionRef {
        session_id: admission.session_id.clone(),
        logical_fingerprint: admission.logical_fingerprint.clone(),
    };
    let placement_id = WireInteger::new(placement);
    DirectInlineReceipt {
        deployment_id: "deployment".into(),
        operation_id: direct_inline_operation_id(&session, placement_id).unwrap(),
        session,
        admission_digest: direct_inline_admission_digest(admission).unwrap(),
        placement_id,
        permission_digest: "5".repeat(64),
        sha256: admission.intent.expected_sha256.clone(),
        byte_size: admission.intent.byte_size,
        final_etag: ETAG.into(),
        provider_version: None,
    }
}

fn code(error: &anyhow::Error) -> Option<DirectItemErrorCode> {
    error
        .downcast_ref::<DirectUploadRefusal>()
        .map(|refusal| refusal.code)
}

fn context() -> DirectRequestContext {
    DirectRequestContext {
        deployment_id: "deployment".into(),
        executor_public_origin: "https://executor.test".into(),
        public_authority: "hub.test".into(),
        foreground: DirectForegroundBudget {
            invocation_id: "0".repeat(64),
            issued_at: WireInteger::new(10),
            expires_at: WireInteger::new(30),
        },
        request_nonce: "1".repeat(64),
        request_body_sha256: "2".repeat(64),
        public_method: "POST".into(),
        public_path: DIRECT_INLINE_PUBLIC_PATH.into(),
        issued_at: WireInteger::new(10),
        expires_at: WireInteger::new(30),
    }
}

#[tokio::test]
async fn only_bounded_visibility_publication_objects_are_inline() {
    let record = pointer().await;
    assert!(inline_eligibility(&record.admission.intent).is_ok());

    let mut content = record.admission.intent.clone();
    content.dependency_phase = DirectDependencyPhase::Content;
    let error = inline_eligibility(&content).unwrap_err();
    assert_eq!(code(&error), Some(DirectItemErrorCode::StagedRequired));

    let mut large = record.admission.intent.clone();
    large.byte_size = WireInteger::new(MAX_DIRECT_INLINE_OBJECT_BYTES + 1);
    let error = inline_eligibility(&large).unwrap_err();
    assert_eq!(code(&error), Some(DirectItemErrorCode::StagedRequired));

    let mut malformed = record.admission.intent.clone();
    malformed.client_operation_id = "not-a-digest".into();
    let error = inline_eligibility(&malformed).unwrap_err();
    assert_eq!(code(&error), Some(DirectItemErrorCode::Invalid));
}

#[tokio::test]
async fn receipts_need_guard_provenance_and_one_per_placement() {
    let (storage, guard) = keys();
    let record = pointer().await;
    let first = receipt(&record, 1).sign(&guard).unwrap();
    let second = receipt(&record, 2).sign(&guard).unwrap();
    let verify = |signed: &[&DirectSignedInlineReceipt]| {
        verified_inline_receipts(&record.admission, signed, &guard, "deployment")
    };

    // Receipts are returned in placement order whatever their submitted order.
    let ordered = verify(&[&second, &first]).unwrap();
    assert_eq!(ordered, vec![first.receipt.clone(), second.receipt.clone()]);

    let invalid = |result: Result<Vec<DirectInlineReceipt>>| {
        code(&result.unwrap_err()) == Some(DirectItemErrorCode::Invalid)
    };
    assert!(invalid(verify(&[&first])));
    assert!(invalid(verify(&[&first, &first, &second])));
    let forged = receipt(&record, 2).sign(&storage).unwrap();
    assert!(invalid(verify(&[&first, &forged])));
    let mut other = receipt(&record, 2);
    other.byte_size = WireInteger::new(record.admission.intent.byte_size.get() + 1);
    let other = other.sign(&guard).unwrap();
    assert!(invalid(verify(&[&first, &other])));
}

#[tokio::test]
async fn receipts_group_by_original_in_first_appearance_order() {
    let (_, guard) = keys();
    let record = pointer().await;
    let mut foreign = receipt(&record, 1);
    foreign.session.session_id = "9".repeat(64);
    let receipts = vec![
        receipt(&record, 1).sign(&guard).unwrap(),
        foreign.sign(&guard).unwrap(),
        receipt(&record, 2).sign(&guard).unwrap(),
    ];
    let groups = group_inline_receipts(&receipts).unwrap();
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].0, record.admission.session_id);
    assert_eq!(groups[0].1.len(), 2);
    assert_eq!(groups[1].1.len(), 1);
}

#[tokio::test]
async fn permissions_carry_the_retained_condition_and_earliest_expiry() {
    let (storage, _) = keys();
    let record = pointer().await;
    let permissions = inline_permissions(&record, &context(), &storage, 12).unwrap();
    assert_eq!(permissions.len(), 2);
    for (signed, item) in permissions.iter().zip(&record.conditions) {
        let permission = signed.verify(&storage, "deployment", 12).unwrap();
        permission.validate_for(&record.admission).unwrap();
        assert_eq!(permission.condition, item.condition);
        assert_eq!(permission.placement_id, item.placement_id);
        // The fixture admission horizon (100) outlives the request (30).
        assert_eq!(permission.expires_at.get(), 30);
    }

    let mut short = record.clone();
    short.admission.expires_at = WireInteger::new(20);
    let permissions = inline_permissions(&short, &context(), &storage, 12).unwrap();
    assert!(
        permissions
            .iter()
            .all(|signed| signed.permission.expires_at.get() == 20)
    );
}

#[test]
fn push_inline_error_walks_error_chain_for_wrapped_refusals() {
    let mut reply = empty_reply();

    let expired = anyhow::Error::new(DirectUploadRefusal {
        code: DirectItemErrorCode::Expired,
    })
    .context("direct original admission expired");
    push_inline_error(&mut reply, "item-expired", &expired);

    let blocked = anyhow::Error::new(DirectUploadRefusal {
        code: DirectItemErrorCode::BlockedUnknown,
    })
    .context("direct original has unknown provider effect")
    .context("inline authorization refused");
    push_inline_error(&mut reply, "item-blocked", &blocked);

    let denied = anyhow::Error::new(DirectUploadRefusal {
        code: DirectItemErrorCode::Denied,
    })
    .context("principal revoked");
    push_inline_error(&mut reply, "item-denied", &denied);

    let unexpected = anyhow::anyhow!("transient backend fault");
    push_inline_error(&mut reply, "item-unexpected", &unexpected);

    assert_eq!(
        reply.errors,
        vec![
            DirectItemError {
                item_id: "item-expired".into(),
                code: DirectItemErrorCode::Expired,
            },
            DirectItemError {
                item_id: "item-blocked".into(),
                code: DirectItemErrorCode::BlockedUnknown,
            },
            DirectItemError {
                item_id: "item-denied".into(),
                code: DirectItemErrorCode::Denied,
            },
            DirectItemError {
                item_id: "item-unexpected".into(),
                code: DirectItemErrorCode::Unavailable,
            },
        ]
    );
}
