//! Inline guard authorization, receipts and journal transitions.

use aos_hub_db::direct_upload::*;
use aos_hub_db::storage_work::StorageWorkKey;
use base64::Engine as _;

use super::checks;
use super::journal::{self, Decision, Fence, InlineEffect, InlineState, Observed};
use super::{InlineReply, InlineTurn};

const DEPLOYMENT: &str = "fixture-deployment";
const NOW: u64 = 1_800_000_000;
const ETAG: &str = "\"0123456789abcdef0123456789abcdef\"";

fn native_key() -> StorageWorkKey {
    StorageWorkKey::new("inline-native-storage-work-key-for-tests").unwrap()
}

fn guard_key() -> StorageWorkKey {
    StorageWorkKey::new("inline-physical-guard-key-for-worker-tests").unwrap()
}

fn admission() -> DirectUploadAdmission {
    let mut admission =
        crate::direct_guard::fixture::reservation(DEPLOYMENT, "registry/refs/heads/main").admission;
    admission.intent.dependency_phase = DirectDependencyPhase::Visibility;
    admission.logical_fingerprint = admission.fingerprint(DEPLOYMENT).unwrap();
    admission
}

fn permission(
    admission: &DirectUploadAdmission,
    condition: DirectInlineCondition,
    expires_at: u64,
) -> DirectSignedInlinePermission {
    DirectInlinePermission {
        deployment_id: DEPLOYMENT.into(),
        session: DirectSessionRef {
            session_id: admission.session_id.clone(),
            logical_fingerprint: admission.logical_fingerprint.clone(),
        },
        client_operation_id: admission.intent.client_operation_id.clone(),
        admission_digest: direct_inline_admission_digest(admission).unwrap(),
        placement_id: admission.placements[0].placement_id,
        condition,
        expires_at: WireInteger::new(expires_at),
    }
    .sign(&native_key())
    .unwrap()
}

fn turn(body: &[u8]) -> InlineTurn {
    let admission = admission();
    InlineTurn {
        permission: permission(&admission, DirectInlineCondition::Absent {}, NOW + 30),
        admission,
        context: context(),
        body: base64::engine::general_purpose::STANDARD.encode(body),
    }
}

fn context() -> DirectRequestContext {
    DirectRequestContext {
        deployment_id: DEPLOYMENT.into(),
        executor_public_origin: "https://direct.example".into(),
        public_authority: "hub.example".into(),
        request_nonce: "aa".repeat(32),
        request_body_sha256: "bb".repeat(32),
        public_method: "POST".into(),
        public_path: DIRECT_INLINE_PUBLIC_PATH.into(),
        issued_at: WireInteger::new(NOW),
        expires_at: WireInteger::new(NOW + 30),
        foreground: DirectForegroundBudget {
            invocation_id: "cc".repeat(32),
            issued_at: WireInteger::new(NOW),
            expires_at: WireInteger::new(NOW + 30),
        },
    }
}

#[test]
fn authorizes_only_the_declared_bytes_under_a_current_native_permission() {
    let accepted = turn(b"x");
    let authorized = checks::authorize(&accepted, &native_key(), DEPLOYMENT, NOW).unwrap();
    assert_eq!(authorized.bytes, b"x");
    assert_eq!(authorized.placement.placement_id, WireInteger::new(1));
    assert_eq!(
        authorized.permission.condition,
        DirectInlineCondition::Absent {}
    );

    let changed = turn(b"y");
    assert!(checks::authorize(&changed, &native_key(), DEPLOYMENT, NOW).is_err());

    assert!(checks::authorize(&accepted, &guard_key(), DEPLOYMENT, NOW).is_err());
    assert!(checks::authorize(&accepted, &native_key(), "other-deployment", NOW).is_err());
    assert!(checks::authorize(&accepted, &native_key(), DEPLOYMENT, NOW + 30).is_err());

    let mut content = turn(b"x");
    content.admission.intent.dependency_phase = DirectDependencyPhase::Content;
    assert!(checks::authorize(&content, &native_key(), DEPLOYMENT, NOW).is_err());
}

#[test]
fn receipts_name_the_exact_permission_and_guard_key() {
    let accepted = turn(b"x");
    let receipt = checks::receipt(
        &accepted,
        DEPLOYMENT,
        &guard_key(),
        ETAG.into(),
        Some("v1".into()),
    )
    .unwrap();

    assert!(checks::accept_receipt(
        &receipt,
        &guard_key(),
        &accepted.admission,
        &accepted.permission,
        DEPLOYMENT
    )
    .is_ok());
    assert!(checks::accept_receipt(
        &receipt,
        &native_key(),
        &accepted.admission,
        &accepted.permission,
        DEPLOYMENT
    )
    .is_err());

    // Native re-signs the same condition on replay with a new deadline; the
    // receipt of the earlier permission does not authenticate the new one.
    let resigned = permission(
        &accepted.admission,
        DirectInlineCondition::Absent {},
        NOW + 60,
    );
    assert!(checks::accept_receipt(
        &receipt,
        &guard_key(),
        &accepted.admission,
        &resigned,
        DEPLOYMENT
    )
    .is_err());

    assert!(checks::receipt(&accepted, DEPLOYMENT, &guard_key(), "weak".into(), None).is_err());
}

#[test]
fn intent_digest_ignores_permission_renewal_but_binds_the_condition() {
    let admission = admission();
    let first = permission(&admission, DirectInlineCondition::Absent {}, NOW + 30);
    let renewed = permission(&admission, DirectInlineCondition::Absent {}, NOW + 90);
    let matched = permission(
        &admission,
        DirectInlineCondition::Match { etag: ETAG.into() },
        NOW + 30,
    );

    let original = InlineEffect::pending(&admission, &first.permission).unwrap();
    assert_eq!(
        original,
        InlineEffect::pending(&admission, &renewed.permission).unwrap()
    );
    let other = InlineEffect::pending(&admission, &matched.permission).unwrap();
    assert_eq!(other.operation_id, original.operation_id);
    assert_ne!(other.intent_digest, original.intent_digest);

    // A retained record of another condition never replays for this one.
    assert!(journal::decide(&original, Some(&other), &Fence::Clear).is_err());
}

#[test]
fn unqualified_provider_refuses_only_before_any_record() {
    let admission = admission();
    let signed = permission(&admission, DirectInlineCondition::Absent {}, NOW + 30);
    let pending = InlineEffect::pending(&admission, &signed.permission).unwrap();

    // Without a reviewed conditional-PUT contract, a fresh item is refused
    // before the journal is touched; the broker folds that precondition
    // failure into `staged_required`.
    assert!(journal::refuses_unqualified(None, false));
    assert!(!journal::refuses_unqualified(None, true));

    // A write begun earlier still settles, or stays unknown, through the journal.
    assert!(!journal::refuses_unqualified(Some(&pending), false));
    let refused = pending.precondition_failed().unwrap();
    assert!(!journal::refuses_unqualified(Some(&refused), false));
}

#[test]
fn journal_transitions_settle_only_pending_records() {
    let admission = admission();
    let signed = permission(&admission, DirectInlineCondition::Absent {}, NOW + 30);
    let pending = InlineEffect::pending(&admission, &signed.permission).unwrap();
    assert!(!pending.terminal());

    let applied = pending.applied(ETAG.into(), Some("v1".into())).unwrap();
    assert!(applied.terminal());
    assert!(applied.applied(ETAG.into(), None).is_err());
    assert!(applied.precondition_failed().is_err());
    assert!(pending.applied("unquoted".into(), None).is_err());

    let refused = pending.precondition_failed().unwrap();
    assert_eq!(refused.state, InlineState::PreconditionFailed {});
    assert!(refused.applied(ETAG.into(), None).is_err());

    let wire = serde_json::to_string(&applied).unwrap();
    assert_eq!(
        serde_json::from_str::<InlineEffect>(&wire).unwrap(),
        applied
    );
}

#[test]
fn replay_decisions_follow_the_retained_record_and_fence() {
    let admission = admission();
    let signed = permission(&admission, DirectInlineCondition::Absent {}, NOW + 30);
    let pending = InlineEffect::pending(&admission, &signed.permission).unwrap();
    let applied = pending.applied(ETAG.into(), Some("v1".into())).unwrap();
    let refused = pending.precondition_failed().unwrap();
    let ours = Fence::Unknown {
        operation_id: pending.operation_id.clone(),
    };
    let other = Fence::Unknown {
        operation_id: "dd".repeat(32),
    };

    assert_eq!(
        journal::decide(&pending, None, &Fence::Clear).unwrap(),
        Decision::Dispatch
    );
    assert_eq!(
        journal::decide(&pending, None, &Fence::Settled).unwrap(),
        Decision::Dispatch
    );
    let blocked = journal::decide(&pending, None, &other).unwrap_err();
    assert_eq!(blocked.to_string(), journal::UNKNOWN);

    for fence in [&Fence::Clear, &other] {
        assert_eq!(
            journal::decide(&pending, Some(&applied), fence).unwrap(),
            Decision::Replay {
                final_etag: ETAG.into(),
                provider_version: Some("v1".into()),
            }
        );
        assert_eq!(
            journal::decide(&pending, Some(&refused), fence).unwrap(),
            Decision::PreconditionFailed
        );
    }

    for fence in [&Fence::Clear, &Fence::Settled, &ours] {
        assert_eq!(
            journal::decide(&pending, Some(&pending), fence).unwrap(),
            Decision::Resolve
        );
    }
    assert!(journal::decide(&pending, Some(&pending), &other).is_err());
}

#[test]
fn fence_releases_only_terminal_records() {
    let admission = admission();
    let signed = permission(&admission, DirectInlineCondition::Absent {}, NOW + 30);
    let pending = InlineEffect::pending(&admission, &signed.permission).unwrap();
    let applied = pending.applied(ETAG.into(), None).unwrap();
    let operation = pending.operation_id.as_str();

    assert_eq!(journal::fence(None, None), Fence::Clear);
    assert_eq!(
        journal::fence(Some(operation), Some(&applied)),
        Fence::Settled
    );
    for record in [Some(&pending), None] {
        assert_eq!(
            journal::fence(Some(operation), record),
            Fence::Unknown {
                operation_id: operation.into(),
            }
        );
    }
    assert!(matches!(
        journal::fence(Some(&"ee".repeat(32)), Some(&applied)),
        Fence::Unknown { .. }
    ));
}

#[test]
fn refused_repeat_accepts_only_the_original_checksum_and_size() {
    let admission = admission();
    let signed = permission(&admission, DirectInlineCondition::Absent {}, NOW + 30);
    let pending = InlineEffect::pending(&admission, &signed.permission).unwrap();
    let intent = &admission.intent;
    let observed = |sha256: Option<String>, byte_size: u64| Observed {
        etag: ETAG.into(),
        provider_version: Some("v2".into()),
        sha256,
        byte_size,
    };

    let ours = observed(Some(intent.expected_sha256.clone()), 1);
    let settled = journal::resolve_refused(&pending, intent, Some(&ours))
        .unwrap()
        .unwrap();
    assert_eq!(
        settled.state,
        InlineState::Applied {
            final_etag: ETAG.into(),
            provider_version: Some("v2".into()),
        }
    );

    for unknown in [
        observed(None, 1),
        observed(Some("ff".repeat(32)), 1),
        observed(Some(intent.expected_sha256.clone()), 2),
    ] {
        assert!(journal::resolve_refused(&pending, intent, Some(&unknown))
            .unwrap()
            .is_none());
    }
    assert!(journal::resolve_refused(&pending, intent, None)
        .unwrap()
        .is_none());
}

#[test]
fn turn_and_reply_wire_forms_are_closed() {
    let accepted = turn(b"x");
    let wire = serde_json::to_vec(&accepted).unwrap();
    let decoded: InlineTurn = serde_json::from_slice(&wire).unwrap();
    assert_eq!(serde_json::to_vec(&decoded).unwrap(), wire);

    let reply = InlineReply::PreconditionFailed;
    let wire = serde_json::to_string(&reply).unwrap();
    assert_eq!(wire, r#"{"kind":"precondition_failed"}"#);
    assert_eq!(serde_json::from_str::<InlineReply>(&wire).unwrap(), reply);
    assert!(serde_json::from_str::<InlineReply>(r#"{"kind":"applied"}"#).is_err());
}
