//! Pure condition derivation and receipt replay rules of inline originals.

use super::*;

const ETAG: &str = "\"0123456789abcdef0123456789abcdef\"";

fn present(etag: Option<&str>) -> Option<DirectInlinePresence<'_>> {
    Some(DirectInlinePresence {
        state: "present",
        etag,
    })
}

fn receipt() -> DirectInlineReceipt {
    DirectInlineReceipt {
        deployment_id: "deployment".into(),
        session: DirectSessionRef {
            session_id: "1".repeat(64),
            logical_fingerprint: "2".repeat(64),
        },
        admission_digest: "3".repeat(64),
        placement_id: WireInteger::new(2),
        operation_id: "4".repeat(64),
        permission_digest: "5".repeat(64),
        sha256: "6".repeat(64),
        byte_size: WireInteger::new(41),
        final_etag: ETAG.into(),
        provider_version: Some("version-1".into()),
    }
}

#[test]
fn absent_copy_requires_creation() {
    assert_eq!(
        direct_inline_condition(None),
        Some(DirectInlineCondition::Absent {})
    );
}

#[test]
fn present_strong_copy_is_matched_exactly() {
    assert_eq!(
        direct_inline_condition(present(Some(ETAG))),
        Some(DirectInlineCondition::Match { etag: ETAG.into() })
    );
}

#[test]
fn unnameable_copies_take_the_staged_lifecycle() {
    // A present copy without a strong ETag cannot bind a conditional write.
    assert_eq!(direct_inline_condition(present(None)), None);
    assert_eq!(direct_inline_condition(present(Some("W/\"weak\""))), None);
    assert_eq!(direct_inline_condition(present(Some(""))), None);

    // Any other catalogue state leaves the destination unknown to Native.
    for state in ["missing", "deleting", "pending", "unverified"] {
        let presence = Some(DirectInlinePresence {
            state,
            etag: Some(ETAG),
        });
        assert_eq!(direct_inline_condition(presence), None, "{state}");
    }
}

#[test]
fn receipt_replay_ignores_only_the_permission_digest() {
    let retained = vec![receipt()];

    let mut resigned = receipt();
    resigned.permission_digest = "7".repeat(64);
    assert!(direct_inline_receipts_match(&retained, &[resigned]));

    let mut other_etag = receipt();
    other_etag.final_etag = "\"fedcba9876543210fedcba9876543210\"".into();
    assert!(!direct_inline_receipts_match(&retained, &[other_etag]));

    let mut other_version = receipt();
    other_version.provider_version = None;
    assert!(!direct_inline_receipts_match(&retained, &[other_version]));

    assert!(!direct_inline_receipts_match(&retained, &[]));
    assert!(!direct_inline_receipts_match(
        &retained,
        &[receipt(), receipt()]
    ));
}

#[test]
fn retained_states_round_trip() {
    for state in [DirectInlineState::Authorized, DirectInlineState::Committed] {
        assert_eq!(DirectInlineState::parse(state.as_str()).unwrap(), state);
    }
    assert!(DirectInlineState::parse("aborted").is_err());
}
