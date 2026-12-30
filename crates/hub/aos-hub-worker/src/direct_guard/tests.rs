//! Persistent SQLite restart, immutable originals and fresh lookup binding tests.

use aos_hub_db::backend::Backend;
use aos_hub_db::backend::SqlxBackend;
use aos_hub_db::direct_upload::*;
use aos_hub_db::storage_work::StorageWorkKey;
use aos_hub_db::value::Value;

use super::{
    fixture,
    state::{Reservation, authenticate_native_permission},
};
use crate::direct_upload::journal::Effect;

#[tokio::test]
async fn expired_stage_journal_requires_all_exact_positive_effects_after_restart() {
    use super::state::positive_effect_terminal;

    let path = std::env::temp_dir().join(format!("direct-stage-{}.sqlite", uuid::Uuid::new_v4()));
    let owner = fixture::reservation("fixture-deployment", "fixture/final");
    let originals = [
        Effect::new("a1".repeat(32), &(&owner.admission, &owner.source), false).unwrap(),
        Effect::new("a2".repeat(32), &(&owner.complete, &owner.source), false).unwrap(),
        Effect::new(
            "a3".repeat(32),
            &(&owner.admission, &owner.complete, &owner.source),
            true,
        )
        .unwrap(),
    ];
    let mut retained = Vec::new();
    for (index, original) in originals.iter().enumerate() {
        let (pending, _) = original.begin(original, &"bb".repeat(32)).unwrap();
        retained.push(if index == 2 {
            pending
        } else {
            pending
                .finish(
                    &"bb".repeat(32),
                    serde_json::json!({"original": original.intent_digest}),
                )
                .unwrap()
        });
    }
    let first = SqlxBackend::connect_sqlite(path.to_str().unwrap())
        .await
        .unwrap();
    first
        .execute_batch(
            "CREATE TABLE stage_fixture (position INTEGER PRIMARY KEY, effect TEXT NOT NULL)",
        )
        .await
        .unwrap();
    for (index, effect) in retained.iter().enumerate() {
        first
            .execute(
                "INSERT INTO stage_fixture VALUES (?1, ?2)",
                &[
                    Value::Int(index as i64),
                    Value::Text(serde_json::to_string(effect).unwrap()),
                ],
            )
            .await
            .unwrap();
    }
    drop(first);

    let restarted = SqlxBackend::connect_sqlite(path.to_str().unwrap())
        .await
        .unwrap();
    let rows = restarted
        .query("SELECT effect FROM stage_fixture ORDER BY position", &[])
        .await
        .unwrap();
    let effects = rows
        .iter()
        .map(|row| serde_json::from_str::<Effect>(&row.get::<String>(0).unwrap()).unwrap())
        .collect::<Vec<_>>();
    assert!(positive_effect_terminal(&effects[0], &originals[0]).is_ok());
    assert!(positive_effect_terminal(&effects[1], &originals[1]).is_ok());
    assert!(positive_effect_terminal(&effects[2], &originals[2]).is_err());
    let positive = effects[2]
        .finish(
            &"bb".repeat(32),
            serde_json::json!({"original": originals[2].intent_digest}),
        )
        .unwrap();
    restarted
        .execute(
            "UPDATE stage_fixture SET effect = ?1 WHERE position = 2",
            &[Value::Text(serde_json::to_string(&positive).unwrap())],
        )
        .await
        .unwrap();
    drop(restarted);

    let after_ack = SqlxBackend::connect_sqlite(path.to_str().unwrap())
        .await
        .unwrap();
    let rows = after_ack
        .query("SELECT effect FROM stage_fixture ORDER BY position", &[])
        .await
        .unwrap();
    for (index, row) in rows.iter().enumerate() {
        let actual: Effect = serde_json::from_str(&row.get::<String>(0).unwrap()).unwrap();
        positive_effect_terminal(&actual, &originals[index]).unwrap();
        let mut changed = originals[index].clone();
        changed.operation_id = "cc".repeat(32);
        assert!(positive_effect_terminal(&actual, &changed).is_err());
        changed = originals[index].clone();
        changed.intent_digest = "dd".repeat(32);
        assert!(positive_effect_terminal(&actual, &changed).is_err());
        changed = originals[index].clone();
        changed.immutable_read = !changed.immutable_read;
        assert!(positive_effect_terminal(&actual, &changed).is_err());
        let mut unknown = actual.clone();
        unknown.pending_attempt = Some("ee".repeat(32));
        assert!(positive_effect_terminal(&unknown, &originals[index]).is_err());
        let mut missing = actual;
        missing.terminal = None;
        assert!(positive_effect_terminal(&missing, &originals[index]).is_err());
    }
    let evidence = DirectVerifiedStageEvidence {
        session_id: owner.admission.session_id.clone(),
        logical_fingerprint: owner.admission.logical_fingerprint.clone(),
        operation_id: owner.complete.operation_id.clone(),
        part_count: owner.admission.intent.part_count().unwrap(),
        sha256: owner.source.sha256.clone(),
        byte_size: owner.source.byte_size,
        placements: owner
            .complete
            .manifests
            .iter()
            .map(|manifest| DirectStagePlacementEvidence {
                placement: manifest.placement.clone(),
                manifest: manifest.clone(),
                verification_operation_id: originals[2].operation_id.clone(),
                staging_incarnation: owner.source.incarnation.clone(),
            })
            .collect(),
        projection: None,
    };
    let challenge = DirectAuthorityLookup {
        deployment_id: owner.binding.deployment_id.clone(),
        request_nonce: "f1".repeat(32),
        issued_at: WireInteger::new(200),
        expires_at: WireInteger::new(230),
        operation: DirectAuthorityLookupOperation::Stage {
            admission: owner.admission.clone(),
            complete: owner.complete.clone(),
            evidence,
        },
    };
    let key = StorageWorkKey::new("independent-stage-guard-role-key").unwrap();
    let producer_key = StorageWorkKey::new("different-expired-producer-role-key").unwrap();
    let signed = sign_direct_authority_lookup(&key, &challenge).unwrap();
    verify_direct_authority_lookup(
        &key,
        &signed.signature,
        &signed.body,
        &challenge.deployment_id,
        201,
    )
    .unwrap();
    assert!(
        verify_direct_authority_lookup(
            &producer_key,
            &signed.signature,
            &signed.body,
            &challenge.deployment_id,
            201
        )
        .is_err()
    );
    let reply = sign_direct_authority_lookup_reply(
        &key,
        &DirectAuthorityLookupReply {
            request: challenge.clone(),
        },
    )
    .unwrap();
    verify_direct_authority_lookup_reply(&key, &reply.signature, &reply.body, &challenge, 201)
        .unwrap();
    let mut changed = challenge.clone();
    changed.request_nonce = "f2".repeat(32);
    assert!(
        verify_direct_authority_lookup_reply(&key, &reply.signature, &reply.body, &changed, 201)
            .is_err()
    );
    assert!(
        verify_direct_authority_lookup_reply(&key, &reply.signature, &reply.body, &challenge, 230)
            .is_err()
    );
    drop(after_ack);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn exact_fresh_native_commit_releases_positive() {
    use super::state::authenticate_native_commit;
    use sha2::{Digest as _, Sha256};

    let original = fixture::reservation("fixture-deployment", "fixture/final");
    let record = fixture::final_record(&original);
    let owner = original.acknowledge_publication(record.clone()).unwrap();
    let public_body = encode_direct_control(&DirectBatch {
        operation_id: "aa".repeat(32),
        items: vec![owner.complete.clone()],
    })
    .unwrap();
    let context = DirectRequestContext {
        deployment_id: owner.binding.deployment_id.clone(),
        executor_public_origin: "https://fixture.example".into(),
        public_authority: "fixture.example".into(),
        foreground: DirectForegroundBudget {
            invocation_id: "bb".repeat(32),
            issued_at: WireInteger::new(200),
            expires_at: WireInteger::new(230),
        },
        request_nonce: "cc".repeat(32),
        request_body_sha256: hex::encode(Sha256::digest(&public_body)),
        public_method: "POST".into(),
        public_path: "/aos.hub.v1.DirectUploadService/CompleteBatch".into(),
        issued_at: WireInteger::new(200),
        expires_at: WireInteger::new(230),
    };
    let key = StorageWorkKey::new("independent-native-commit-test-key").unwrap();
    let mut envelope = DirectLogicalReplyEnvelope {
        context: context.clone(),
        reply: DirectUploadLogicalReply {
            admissions: Vec::new(),
            session_summaries: Vec::new(),
            sessions: vec![DirectSessionStatus {
                session: owner.complete.session.clone(),
                resource_version: WireInteger::new(8),
                intent: owner.admission.intent.clone(),
                placements: owner
                    .complete
                    .manifests
                    .iter()
                    .map(|manifest| manifest.placement.clone())
                    .collect(),
                state: DirectSessionState::Committed,
                parts: Vec::new(),
                next_cursor: None,
                outstanding_grants: true,
            }],
            authorizations: Vec::new(),
            baseline_permissions: Vec::new(),
            errors: Vec::new(),
        },
    };
    let signed = sign_direct_logical_reply(&key, &envelope).unwrap();
    let committed = authenticate_native_commit(
        &key,
        &owner,
        &record,
        &context,
        &public_body,
        &signed.body,
        &signed.signature,
        201,
    )
    .unwrap();
    assert!(committed.native_committed);
    assert!(
        authenticate_native_commit(
            &key,
            &committed,
            &record,
            &context,
            &public_body,
            &signed.body,
            &signed.signature,
            201
        )
        .unwrap()
        .native_committed
    );
    let mut changed = context.clone();
    changed.request_nonce = "dd".repeat(32);
    assert!(
        authenticate_native_commit(
            &key,
            &owner,
            &record,
            &changed,
            &public_body,
            &signed.body,
            &signed.signature,
            201
        )
        .is_err()
    );
    let mut changed_record = record.clone();
    changed_record.final_etag = "\"replacement\"".into();
    assert!(
        authenticate_native_commit(
            &key,
            &owner,
            &changed_record,
            &context,
            &public_body,
            &signed.body,
            &signed.signature,
            201
        )
        .is_err()
    );
    envelope.reply.sessions[0].state = DirectSessionState::Creating;
    let uncommitted = sign_direct_logical_reply(&key, &envelope).unwrap();
    assert!(
        authenticate_native_commit(
            &key,
            &owner,
            &record,
            &context,
            &public_body,
            &uncommitted.body,
            &uncommitted.signature,
            201
        )
        .is_err()
    );
    assert!(
        authenticate_native_commit(
            &key,
            &owner,
            &record,
            &context,
            &public_body,
            &signed.body,
            &signed.signature,
            230
        )
        .is_err()
    );
}

#[tokio::test]
async fn sqlite_restart_keeps_original_source_unknown_fence_and_unacknowledged_publication() {
    let path = std::env::temp_dir().join(format!("direct-guard-{}.sqlite", uuid::Uuid::new_v4()));
    let path_string = path.to_str().unwrap();
    let first = SqlxBackend::connect_sqlite(path_string).await.unwrap();
    first
        .execute_batch("CREATE TABLE guard_fixture (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        .await
        .unwrap();
    let owner = fixture::reservation("fixture-deployment", "fixture/final");
    owner.validate().unwrap();
    let effect = Effect::new("aa".repeat(32), &(&owner.binding, &owner.source), false).unwrap();
    let (pending, _) = effect.begin(&effect, &"bb".repeat(32)).unwrap();
    first
        .execute(
            "INSERT INTO guard_fixture VALUES ('owner', ?1), ('effect', ?2)",
            &[
                Value::Text(serde_json::to_string(&owner).unwrap()),
                Value::Text(serde_json::to_string(&pending).unwrap()),
            ],
        )
        .await
        .unwrap();
    drop(first);

    let restarted = SqlxBackend::connect_sqlite(path_string).await.unwrap();
    let rows = restarted
        .query("SELECT key, value FROM guard_fixture ORDER BY key", &[])
        .await
        .unwrap();
    let persisted_effect: Effect =
        serde_json::from_str(&rows[0].get::<String>(1).unwrap()).unwrap();
    let persisted_owner: Reservation =
        serde_json::from_str(&rows[1].get::<String>(1).unwrap()).unwrap();
    persisted_owner.validate_original(&owner).unwrap();
    assert!(persisted_effect.begin(&effect, &"cc".repeat(32)).is_err());

    let mut changed_source = owner.clone();
    changed_source.source.incarnation = DirectObjectIncarnation::ProviderVersion {
        version: "replacement-source".into(),
    };
    assert!(persisted_owner.validate_original(&changed_source).is_err());
    let changed_complete = fixture::changed_complete(&owner);
    assert!(
        persisted_owner
            .validate_original(&changed_complete)
            .is_err()
    );

    let receipt = fixture::final_record(&owner);
    let published = persisted_owner
        .acknowledge_publication(receipt.clone())
        .unwrap();
    assert!(!published.native_committed);
    restarted
        .execute(
            "UPDATE guard_fixture SET value = ?1 WHERE key = 'owner'",
            &[Value::Text(serde_json::to_string(&published).unwrap())],
        )
        .await
        .unwrap();
    drop(restarted);

    let after_lost_ack = SqlxBackend::connect_sqlite(path_string).await.unwrap();
    let row = after_lost_ack
        .query_opt("SELECT value FROM guard_fixture WHERE key = 'owner'", &[])
        .await
        .unwrap()
        .unwrap();
    let held: Reservation = serde_json::from_str(&row.get::<String>(0).unwrap()).unwrap();
    assert!(!held.native_committed);
    assert_eq!(held.final_record, Some(receipt.clone()));
    let mut changed = receipt.clone();
    changed.final_incarnation = DirectObjectIncarnation::ProviderVersion {
        version: "replacement-final".into(),
    };
    assert!(held.acknowledge_publication(changed.clone()).is_err());
    assert!(held.acknowledge_native(&changed).is_err());
    assert!(held.acknowledge_native(&receipt).unwrap().native_committed);
    drop(after_lost_ack);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn fresh_independent_lookup_requires_original_body_nonce_and_incarnation() {
    let owner = fixture::reservation("fixture-deployment", "fixture/final");
    let record = fixture::final_record(&owner);
    let key = StorageWorkKey::new("independent-fixture-guard-key-0001").unwrap();
    let lookup = DirectFinalGuardLookup {
        admission: owner.admission.clone(),
        complete: owner.complete.clone(),
        expected: record.clone(),
        request_nonce: "aa".repeat(32),
        issued_at: WireInteger::new(100),
        expires_at: WireInteger::new(130),
    };
    let signed = sign_direct_final_guard_reply(
        &key,
        &DirectFinalGuardReply {
            request: lookup.clone(),
            record,
        },
    )
    .unwrap();
    verify_direct_final_guard_reply(&key, &signed.signature, &signed.body, &lookup, 110).unwrap();
    let mut changed = lookup.clone();
    changed.request_nonce = "bb".repeat(32);
    assert!(
        verify_direct_final_guard_reply(&key, &signed.signature, &signed.body, &changed, 110)
            .is_err()
    );
    let mut changed_body = signed.body.clone();
    changed_body.push(b' ');
    assert!(
        verify_direct_final_guard_reply(&key, &signed.signature, &changed_body, &lookup, 110)
            .is_err()
    );
    assert!(
        verify_direct_final_guard_reply(&key, &signed.signature, &signed.body, &lookup, 130)
            .is_err()
    );
    let broker_key = StorageWorkKey::new("different-fixture-broker-key-0002").unwrap();
    assert!(
        verify_direct_final_guard_reply(&broker_key, &signed.signature, &signed.body, &lookup, 110)
            .is_err()
    );
}

#[test]
fn provider_dispatch_requires_exact_native_signed_permission() {
    let owner = fixture::reservation("fixture-deployment", "fixture/final");
    let context = DirectRequestContext {
        deployment_id: owner.binding.deployment_id.clone(),
        executor_public_origin: "https://fixture.example".into(),
        public_authority: "fixture.example".into(),
        foreground: DirectForegroundBudget {
            invocation_id: "ab".repeat(32),
            issued_at: WireInteger::new(100),
            expires_at: WireInteger::new(130),
        },
        request_nonce: "bc".repeat(32),
        request_body_sha256: "cd".repeat(32),
        public_method: "POST".into(),
        public_path: "/aos.hub.v1.DirectUploadService/CompleteBatch".into(),
        issued_at: WireInteger::new(100),
        expires_at: WireInteger::new(130),
    };
    let permission = DirectDestinationBaselinePermission {
        binding: owner.binding,
        baseline_digest: "de".repeat(32),
        witness_digest: "ef".repeat(32),
        request_nonce: context.request_nonce.clone(),
        expires_at: WireInteger::new(130),
    };
    let reply = DirectUploadLogicalReply {
        admissions: Vec::new(),
        sessions: Vec::new(),
        session_summaries: Vec::new(),
        authorizations: vec![DirectSessionAuthorization {
            session: owner.complete.session.clone(),
            expected_resource_version: Some(owner.complete.expected_resource_version),
            operation_id: owner.complete.operation_id.clone(),
            complete_intent: Some(owner.complete.clone()),
        }],
        baseline_permissions: vec![permission.clone()],
        errors: Vec::new(),
    };
    let native_key = StorageWorkKey::new("fixture-independent-native-key-0003").unwrap();
    let signed = sign_direct_logical_reply(
        &native_key,
        &DirectLogicalReplyEnvelope {
            context: context.clone(),
            reply,
        },
    )
    .unwrap();
    authenticate_native_permission(
        &native_key,
        &permission,
        &context,
        &signed.body,
        &signed.signature,
        110,
    )
    .unwrap();

    let broker_key = StorageWorkKey::new("fixture-different-broker-key-0004").unwrap();
    assert!(
        authenticate_native_permission(
            &broker_key,
            &permission,
            &context,
            &signed.body,
            &signed.signature,
            110,
        )
        .is_err()
    );
    let mut changed = permission.clone();
    changed.witness_digest = "fa".repeat(32);
    assert!(
        authenticate_native_permission(
            &native_key,
            &changed,
            &context,
            &signed.body,
            &signed.signature,
            110,
        )
        .is_err()
    );
    let mut changed_context = context.clone();
    changed_context.request_nonce = "fb".repeat(32);
    assert!(
        authenticate_native_permission(
            &native_key,
            &permission,
            &changed_context,
            &signed.body,
            &signed.signature,
            110,
        )
        .is_err()
    );
    assert!(
        authenticate_native_permission(
            &native_key,
            &permission,
            &context,
            &signed.body,
            &signed.signature,
            130,
        )
        .is_err()
    );
}

#[test]
fn aborted_reservation_releases_final_key_for_later_sessions_and_legacy_while_barring_reuse() {
    use super::state::{ReserveDecision, allows_legacy, evaluate_reserve};

    let owner = fixture::reservation("fixture-deployment", "fixture/final");
    let session = owner.complete.session.clone();
    let mut later_admission = owner.admission.clone();
    later_admission.session_id = "later-session".into();

    // Active reservation blocks legacy writes and other sessions, but allows
    // exact same-session retry.
    assert!(!owner.is_released());
    assert!(!allows_legacy(Some(&owner)));
    assert_eq!(
        evaluate_reserve(Some(&owner), &owner.admission, false).unwrap(),
        ReserveDecision::ReuseActive
    );
    assert!(evaluate_reserve(Some(&owner), &later_admission, false).is_err());

    // Mismatched session cannot release another owner's reservation.
    let mut wrong_session = session.clone();
    wrong_session.session_id = "other-session".into();
    assert!(owner.release_aborted(&wrong_session).is_err());

    // A published reservation cannot be released via the abort transition.
    let published = owner
        .acknowledge_publication(fixture::final_record(&owner))
        .unwrap();
    assert!(published.release_aborted(&session).is_err());

    // Releasing an unpublished reservation on abort unblocks legacy writes and
    // subsequent sessions, while permanently barring the aborted session.
    let released = owner.release_aborted(&session).unwrap();
    released.validate().unwrap();
    assert!(released.aborted);
    assert!(!released.native_committed);
    assert!(released.is_released());
    assert!(allows_legacy(Some(&released)));

    // Idempotent replay of release_aborted for the same session succeeds.
    assert_eq!(released.release_aborted(&session).unwrap(), released);

    // Aborted reservation refuses baseline, publication, commit, and re-reserve.
    assert!(
        released
            .retain_baseline(owner.baseline.clone().unwrap())
            .is_err()
    );
    assert!(
        released
            .acknowledge_publication(fixture::final_record(&owner))
            .is_err()
    );
    assert!(evaluate_reserve(Some(&released), &owner.admission, false).is_err());
    assert!(evaluate_reserve(Some(&released), &owner.admission, true).is_err());

    // A later session can now acquire the key cleanly.
    assert_eq!(
        evaluate_reserve(Some(&released), &later_admission, false).unwrap(),
        ReserveDecision::AcquireNew
    );

    // Even after a later session replaces OWNER, the closed-session book keeps
    // the aborted session barred from re-reserving.
    let mut later_owner = fixture::reservation("fixture-deployment", "fixture/final");
    later_owner.admission.session_id = "later-session".into();
    assert!(evaluate_reserve(Some(&later_owner), &owner.admission, true).is_err());
    assert!(evaluate_reserve(None, &owner.admission, true).is_err());
}

#[test]
fn up21_guard_closure_records_gate_retirement_and_support_orphan_release() {
    use super::state::{
        GuardClosureOutcome, GuardClosureRecord, StoredClosureRecord, allows_legacy,
        check_closure_compatible, check_receipt_retirement_allowed,
    };

    let owner = fixture::reservation("fixture-deployment", "fixture/final");
    let published = owner
        .acknowledge_publication(fixture::final_record(&owner))
        .unwrap();

    // Receipt retirement requires BOTH a closure record AND terminal caller mark.
    assert!(check_receipt_retirement_allowed(None, true).is_err());
    let closure = GuardClosureRecord {
        session_id: owner.admission.session_id.clone(),
        logical_fingerprint: owner.admission.logical_fingerprint.clone(),
        outcome: GuardClosureOutcome::Committed,
        closed_at: 1_234,
        final_etag: Some("\"final\"".into()),
        final_sha256: Some(owner.source.sha256.clone()),
        guard_incarnation: Some(2),
    };
    assert!(check_receipt_retirement_allowed(Some(&closure), false).is_err());
    check_receipt_retirement_allowed(Some(&closure), true).unwrap();

    // StoredClosureRecord decodes both legacy booleans and structured records.
    let legacy: StoredClosureRecord = serde_json::from_str("true").unwrap();
    assert!(legacy.is_closed());
    assert!(legacy.as_record().is_none());
    let encoded = serde_json::to_string(&closure).unwrap();
    let structured: StoredClosureRecord = serde_json::from_str(&encoded).unwrap();
    assert!(structured.is_closed());
    assert_eq!(structured.as_record(), Some(&closure));

    // Compatible rewrites succeed; conflicting outcomes fail closed.
    check_closure_compatible(Some(&structured), &closure).unwrap();
    let conflicting = GuardClosureRecord {
        outcome: GuardClosureOutcome::Aborted,
        ..closure
    };
    assert!(check_closure_compatible(Some(&structured), &conflicting).is_err());

    // Orphan release frees a published reservation whose DB row disappeared on restore.
    let orphan_released = published.release_orphan(&owner.complete.session).unwrap();
    assert!(orphan_released.is_released());
    assert!(allows_legacy(Some(&orphan_released)));
}

#[test]
fn read_publication_returns_unsettled_for_other_sessions_and_rejects_same_session_drift() {
    use super::state::{ReadPublicationOwnerDecision, evaluate_read_publication_owner};

    let owner = fixture::reservation("fixture-deployment", "fixture/final");
    let committed = owner
        .acknowledge_publication(fixture::final_record(&owner))
        .unwrap()
        .acknowledge_native(&fixture::final_record(&owner))
        .unwrap();
    assert!(committed.is_released());

    // No OWNER yet -> Unsettled.
    assert_eq!(
        evaluate_read_publication_owner(None, &owner.admission, &owner.complete).unwrap(),
        ReadPublicationOwnerDecision::Unsettled
    );

    // Exact same session with matching originals -> RecoverSameSession.
    assert_eq!(
        evaluate_read_publication_owner(Some(&owner), &owner.admission, &owner.complete).unwrap(),
        ReadPublicationOwnerDecision::RecoverSameSession
    );

    // A new session re-uploading the same key sees Unsettled rather than
    // failing with originals-changed, whether the previous OWNER is released
    // (committed/aborted) or still held (reserve() enforces exclusion later).
    let mut later_admission = owner.admission.clone();
    later_admission.session_id = "later-session-reupload".into();
    let mut later_complete = owner.complete.clone();
    later_complete.session.session_id = "later-session-reupload".into();
    later_complete.operation_id = "99".repeat(32);

    assert_eq!(
        evaluate_read_publication_owner(Some(&committed), &later_admission, &later_complete)
            .unwrap(),
        ReadPublicationOwnerDecision::Unsettled
    );
    assert_eq!(
        evaluate_read_publication_owner(Some(&owner), &later_admission, &later_complete).unwrap(),
        ReadPublicationOwnerDecision::Unsettled
    );

    // Same session with altered Complete or Admission originals still fails closed.
    let changed = fixture::changed_complete(&owner);
    assert!(
        evaluate_read_publication_owner(Some(&owner), &owner.admission, &changed.complete).is_err()
    );
    let mut changed_admission = owner.admission.clone();
    changed_admission.expires_at = WireInteger::new(owner.admission.expires_at.get() + 1);
    assert!(
        evaluate_read_publication_owner(Some(&owner), &changed_admission, &owner.complete).is_err()
    );
}

#[test]
fn legacy_final_copy_pending_is_recoverable_while_create_and_close_stay_fenced() {
    use super::state::{clear_stale_pending_attempt, is_recoverable_legacy_copy_pending};
    use crate::direct_upload::journal;

    let owner = fixture::reservation("fixture-deployment", "fixture/final");
    assert!(owner.admission.intent.byte_size.get() > 0);
    assert_eq!(owner.admission.intent.part_count().unwrap(), 1);

    let step_op = |step: &str| {
        journal::digest(&(
            &owner.admission.session_id,
            &owner.admission.logical_fingerprint,
            owner.binding.placement.placement_id,
            &owner.complete.operation_id,
            step,
        ))
        .unwrap()
    };
    let make_pending = |op_id: String| {
        let base = Effect::new(op_id, &(&owner.binding, &owner.source), false).unwrap();
        let (pending, terminal) = base.begin(&base, &"bb".repeat(32)).unwrap();
        assert!(terminal.is_none());
        pending
    };

    // Uncommitted legacy `final-copy:1` for a non-empty reservation is safely recoverable.
    let pending_copy = make_pending(step_op("final-copy:1"));
    assert!(is_recoverable_legacy_copy_pending(&owner, &pending_copy).unwrap());

    // Clearing the stale pending attempt removes `pending_attempt` while preserving attempt history.
    let cleared = clear_stale_pending_attempt(&pending_copy);
    assert!(cleared.pending_attempt.is_none());
    assert!(cleared.dispatched_at.is_none());
    assert!(cleared.terminal.is_none());
    assert_eq!(cleared.attempt_count, 1);

    // `final-create` and `final-close` MUST remain strictly fenced.
    let pending_create = make_pending(step_op("final-create"));
    let pending_close = make_pending(step_op("final-close"));
    assert!(!is_recoverable_legacy_copy_pending(&owner, &pending_create).unwrap());
    assert!(!is_recoverable_legacy_copy_pending(&owner, &pending_close).unwrap());

    // Out-of-range part numbers (0 or > part_count) and foreign step IDs stay fenced.
    assert!(
        !is_recoverable_legacy_copy_pending(&owner, &make_pending(step_op("final-copy:0")))
            .unwrap()
    );
    assert!(
        !is_recoverable_legacy_copy_pending(&owner, &make_pending(step_op("final-copy:2")))
            .unwrap()
    );
    assert!(!is_recoverable_legacy_copy_pending(&owner, &make_pending("aa".repeat(32))).unwrap());

    // Already-published reservation never clears a pending marker via legacy copy recovery.
    let published = owner
        .acknowledge_publication(fixture::final_record(&owner))
        .unwrap();
    assert!(!is_recoverable_legacy_copy_pending(&published, &pending_copy).unwrap());

    // Zero-byte reservation (EmptyPut) never clears a pending marker.
    let mut empty_owner = owner.clone();
    empty_owner.admission.intent.byte_size = WireInteger::new(0);
    empty_owner.admission.intent.expected_sha256 =
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into();
    assert!(!is_recoverable_legacy_copy_pending(&empty_owner, &pending_copy).unwrap());
}

#[test]
fn expired_unpromoted_owner_allows_takeover_while_active_and_published_remain_fenced() {
    use super::state::{
        GuardClosureOutcome, GuardClosureRecord, ReserveDecision, StoredClosureRecord,
        check_closure_compatible, check_expired_takeover_allowed, evaluate_reserve_at,
        publishing_step_name,
    };

    let owner = fixture::reservation("fixture-deployment", "fixture/final");
    let expires_at = owner.admission.expires_at.get();
    let settlement_deadline = direct_upload_settlement_deadline(expires_at);
    let mut later_same_content = owner.admission.clone();
    later_same_content.session_id = "later-session".into();
    let mut later_different_content = later_same_content.clone();
    later_different_content.intent.expected_sha256 = "ab".repeat(32);

    assert!(owner.final_record.is_none());
    assert!(!owner.is_released());
    assert_eq!(publishing_step_name(&owner), "final-close");

    let mut zero_byte_owner = owner.clone();
    zero_byte_owner.source.byte_size = WireInteger::new(0);
    assert_eq!(publishing_step_name(&zero_byte_owner), "final-create");

    // Conservative lower bound `earliest_now = now.saturating_sub(uncertainty)`
    // keeps a reservation fenced across both the upload window and the bounded
    // post-freeze settlement grace window until `now - uncertainty >= settlement_deadline`.
    let uncertainty = 2u64;
    for wall_now in [
        expires_at - 1,
        expires_at,
        expires_at + 60,
        settlement_deadline - 1,
        settlement_deadline,
        settlement_deadline + uncertainty - 1,
    ] {
        let earliest_now = wall_now.saturating_sub(uncertainty);
        let err = evaluate_reserve_at(Some(&owner), &later_same_content, false, earliest_now)
            .unwrap_err();
        assert_eq!(super::diagnostics::refusal_reason(&err), "reservation_held");
        let err = check_expired_takeover_allowed(&owner, earliest_now, false, false).unwrap_err();
        assert_eq!(super::diagnostics::refusal_reason(&err), "reservation_held");
    }

    // Once `earliest_now >= settlement_deadline` with no final publication,
    // another session may close the expired prior session as aborted and acquire the key.
    let earliest_at_expiry = (settlement_deadline + uncertainty).saturating_sub(uncertainty);
    assert_eq!(earliest_at_expiry, settlement_deadline);
    assert_eq!(
        evaluate_reserve_at(Some(&owner), &later_same_content, false, earliest_at_expiry).unwrap(),
        ReserveDecision::CloseExpiredAndAcquireNew
    );
    assert_eq!(
        evaluate_reserve_at(
            Some(&owner),
            &later_same_content,
            false,
            settlement_deadline + 60,
        )
        .unwrap(),
        ReserveDecision::CloseExpiredAndAcquireNew
    );
    check_expired_takeover_allowed(&owner, earliest_at_expiry, false, false).unwrap();

    // Crash window between publishing (`final-close`/`final-create` or `final_key`)
    // and updating `OWNER.final_record` MUST remain strictly fenced even after expiry,
    // with distinct diagnostic labels for operators.
    let err =
        check_expired_takeover_allowed(&owner, settlement_deadline + 3_600, true, false)
            .unwrap_err();
    assert_eq!(
        super::diagnostics::refusal_reason(&err),
        "expired_final_key_present"
    );
    let err =
        check_expired_takeover_allowed(&owner, settlement_deadline + 3_600, false, true)
            .unwrap_err();
    assert_eq!(
        super::diagnostics::refusal_reason(&err),
        "expired_publish_effect_present"
    );
    let err =
        check_expired_takeover_allowed(&owner, settlement_deadline + 3_600, true, true)
            .unwrap_err();
    assert_eq!(
        super::diagnostics::refusal_reason(&err),
        "expired_final_key_present"
    );

    // Recording the permanent Aborted closure for the expired prior session
    // succeeds and permanently bars delayed requests from the prior session.
    let closure = GuardClosureRecord {
        session_id: owner.admission.session_id.clone(),
        logical_fingerprint: owner.admission.logical_fingerprint.clone(),
        outcome: GuardClosureOutcome::Aborted,
        closed_at: settlement_deadline,
        final_etag: None,
        final_sha256: None,
        guard_incarnation: Some(1),
    };
    check_closure_compatible(None, &closure).unwrap();
    let stored = StoredClosureRecord::Record(closure.clone());
    check_closure_compatible(Some(&stored), &closure).unwrap();
    let err = evaluate_reserve_at(
        Some(&owner),
        &owner.admission,
        stored.is_closed(),
        settlement_deadline + 60,
    )
    .unwrap_err();
    assert_eq!(
        super::diagnostics::refusal_reason(&err),
        "reservation_closed"
    );

    // An expired reservation that ALREADY published (`final_record.is_some()`)
    // MUST remain strictly fenced when incoming content differs or when tested
    // via the unpromoted-only `check_expired_takeover_allowed` path.
    let published = owner
        .acknowledge_publication(fixture::final_record(&owner))
        .unwrap();
    assert!(published.final_record.is_some());
    assert!(!published.is_released());
    let err = evaluate_reserve_at(
        Some(&published),
        &later_different_content,
        false,
        settlement_deadline,
    )
    .unwrap_err();
    assert_eq!(
        super::diagnostics::refusal_reason(&err),
        "expired_already_published"
    );
    let err = evaluate_reserve_at(
        Some(&published),
        &later_different_content,
        false,
        settlement_deadline + 3_600,
    )
    .unwrap_err();
    assert_eq!(
        super::diagnostics::refusal_reason(&err),
        "expired_already_published"
    );
    let err = check_expired_takeover_allowed(
        &published,
        settlement_deadline + 3_600,
        false,
        false,
    )
    .unwrap_err();
    assert_eq!(
        super::diagnostics::refusal_reason(&err),
        "expired_already_published"
    );
}

#[test]
fn expired_published_same_content_immutable_takeover_fences_mutable_and_mismatched() {
    use super::state::{
        GuardClosureOutcome, GuardClosureRecord, ReserveDecision, StoredClosureRecord,
        check_closure_compatible, check_expired_published_same_content_takeover_allowed,
        evaluate_reserve_at, verify_superseded_native_commit_replay,
    };

    let make_published = |target: DirectUploadTarget, phase: DirectDependencyPhase| {
        let mut owner = fixture::reservation("fixture-deployment", "fixture/final");
        owner.admission.intent.target = target;
        owner.admission.intent.dependency_phase = phase;
        let record = fixture::final_record(&owner);
        owner.final_record = Some(record);
        owner
    };

    let immutable_cases = [
        (
            DirectUploadTarget::CacheObject {
                cache_id: "cache-1".into(),
                path: "nar/abc123.nar.zst".into(),
            },
            DirectUploadTarget::CacheObject {
                cache_id: "cache-1".into(),
                path: "nar/abc123.nar.zst".into(),
            },
        ),
        (
            DirectUploadTarget::PublicationObject {
                publication_id: "pub-1".into(),
                surface_object_id: WireInteger::new(10),
                path: format!("images/sha256/{}/aos.img.zst", "aa".repeat(32)),
            },
            DirectUploadTarget::PublicationObject {
                publication_id: "pub-2".into(),
                surface_object_id: WireInteger::new(20),
                path: format!("images/sha256/{}/aos.img.zst", "aa".repeat(32)),
            },
        ),
        (
            DirectUploadTarget::OciBlob {
                upload_id: "oci-upload-1".into(),
            },
            DirectUploadTarget::OciBlob {
                upload_id: "oci-upload-2".into(),
            },
        ),
    ];

    for (prior_target, incoming_target) in immutable_cases {
        let published = make_published(prior_target, DirectDependencyPhase::Content);
        let settlement_deadline =
            direct_upload_settlement_deadline(published.admission.expires_at.get());
        let mut incoming = published.admission.clone();
        incoming.session_id = "later-same-content-session".into();
        incoming.intent.target = incoming_target;

        // Before settlement deadline (including inside settlement grace), even
        // identical immutable content MUST stay strictly fenced.
        let err = evaluate_reserve_at(
            Some(&published),
            &incoming,
            false,
            settlement_deadline - 1,
        )
        .unwrap_err();
        assert_eq!(super::diagnostics::refusal_reason(&err), "reservation_held");
        let err = check_expired_published_same_content_takeover_allowed(
            &published,
            &incoming,
            settlement_deadline - 1,
        )
        .unwrap_err();
        assert_eq!(super::diagnostics::refusal_reason(&err), "reservation_held");

        // At and after settlement deadline, byte-identical immutable content allows safe takeover.
        assert_eq!(
            evaluate_reserve_at(Some(&published), &incoming, false, settlement_deadline).unwrap(),
            ReserveDecision::CloseExpiredPublishedSameContentAndAcquireNew
        );
        assert_eq!(
            evaluate_reserve_at(
                Some(&published),
                &incoming,
                false,
                settlement_deadline + 600,
            )
            .unwrap(),
            ReserveDecision::CloseExpiredPublishedSameContentAndAcquireNew
        );
        check_expired_published_same_content_takeover_allowed(
            &published,
            &incoming,
            settlement_deadline,
        )
        .unwrap();
    }

    // Verify permanent Orphaned closure semantics after expired same-content takeover.
    let published = make_published(
        DirectUploadTarget::OciBlob {
            upload_id: "oci-upload-prior".into(),
        },
        DirectDependencyPhase::Content,
    );
    let settlement_deadline =
        direct_upload_settlement_deadline(published.admission.expires_at.get());
    let prior_record = published.final_record.clone().unwrap();
    let orphaned = GuardClosureRecord {
        session_id: published.admission.session_id.clone(),
        logical_fingerprint: published.admission.logical_fingerprint.clone(),
        outcome: GuardClosureOutcome::Orphaned,
        closed_at: settlement_deadline,
        final_etag: Some(prior_record.final_etag.clone()),
        final_sha256: Some(prior_record.sha256.clone()),
        guard_incarnation: Some(3),
    };
    let stored_orphaned = StoredClosureRecord::Record(orphaned.clone());
    check_closure_compatible(Some(&stored_orphaned), &orphaned).unwrap();

    // Delayed Reserve from the orphaned prior session fails closed.
    let err = evaluate_reserve_at(
        Some(&published),
        &published.admission,
        stored_orphaned.is_closed(),
        settlement_deadline + 10,
    )
    .unwrap_err();
    assert_eq!(
        super::diagnostics::refusal_reason(&err),
        "reservation_closed"
    );

    // Delayed NativeCommit replay for an Orphaned prior session fails closed
    // even though `final_key` remains preserved in storage.
    assert!(
        verify_superseded_native_commit_replay(
            Some(&stored_orphaned),
            Some(&prior_record),
            &published.admission,
            &prior_record,
        )
        .is_err()
    );

    // Refusal cases: differing sha256, differing byte_size, differing target kind,
    // tampered source/final_record, mutable pointers, and leaf metadata.
    let base_published = make_published(
        DirectUploadTarget::PublicationObject {
            publication_id: "pub-1".into(),
            surface_object_id: WireInteger::new(1),
            path: format!("images/sha256/{}/aos.img.zst", "cc".repeat(32)),
        },
        DirectDependencyPhase::Content,
    );
    let base_expires = direct_upload_settlement_deadline(base_published.admission.expires_at.get());
    let mut base_incoming = base_published.admission.clone();
    base_incoming.session_id = "later-session".into();

    let mut diff_sha = base_incoming.clone();
    diff_sha.intent.expected_sha256 = "dd".repeat(32);

    let mut diff_size = base_incoming.clone();
    diff_size.intent.byte_size = WireInteger::new(base_incoming.intent.byte_size.get() + 1);

    let mut diff_target_kind = base_incoming.clone();
    diff_target_kind.intent.target = DirectUploadTarget::OciBlob {
        upload_id: "oci-upload-other".into(),
    };

    for mismatched in [&diff_sha, &diff_size, &diff_target_kind] {
        let err = evaluate_reserve_at(Some(&base_published), mismatched, false, base_expires)
            .unwrap_err();
        assert_eq!(
            super::diagnostics::refusal_reason(&err),
            "expired_already_published"
        );
        let err = check_expired_published_same_content_takeover_allowed(
            &base_published,
            mismatched,
            base_expires,
        )
        .unwrap_err();
        assert_eq!(
            super::diagnostics::refusal_reason(&err),
            "expired_already_published"
        );
    }

    // Tampered retained `source` or `final_record` digest/size refuses takeover.
    let mut mismatched_source = base_published.clone();
    mismatched_source.source.sha256 = "ee".repeat(32);
    let err = evaluate_reserve_at(
        Some(&mismatched_source),
        &base_incoming,
        false,
        base_expires,
    )
    .unwrap_err();
    assert_eq!(
        super::diagnostics::refusal_reason(&err),
        "expired_already_published"
    );

    let mut mismatched_final = base_published.clone();
    mismatched_final.final_record.as_mut().unwrap().byte_size =
        WireInteger::new(base_incoming.intent.byte_size.get() + 1);
    let err = evaluate_reserve_at(Some(&mismatched_final), &base_incoming, false, base_expires)
        .unwrap_err();
    assert_eq!(
        super::diagnostics::refusal_reason(&err),
        "expired_already_published"
    );

    // Mutable pointer targets and leaf metadata MUST stay strictly fenced even
    // after expiry with identical SHA-256 and byte_size.
    let forbidden_cases = [
        (
            DirectUploadTarget::PublicationObject {
                publication_id: "pub-1".into(),
                surface_object_id: WireInteger::new(2),
                path: "info/refs".into(),
            },
            DirectDependencyPhase::Visibility,
        ),
        (
            DirectUploadTarget::PublicationObject {
                publication_id: "pub-1".into(),
                surface_object_id: WireInteger::new(3),
                path: "info/refs".into(),
            },
            DirectDependencyPhase::Content,
        ),
        (
            DirectUploadTarget::PublicationObject {
                publication_id: "pub-1".into(),
                surface_object_id: WireInteger::new(4),
                path: "tuf/timestamp.json".into(),
            },
            DirectDependencyPhase::Content,
        ),
        (
            DirectUploadTarget::CacheObject {
                cache_id: "cache-1".into(),
                path: "abcd1234.narinfo".into(),
            },
            DirectDependencyPhase::LeafMetadata,
        ),
        (
            DirectUploadTarget::CacheObject {
                cache_id: "cache-1".into(),
                path: "abcd1234.narinfo".into(),
            },
            DirectDependencyPhase::Content,
        ),
    ];

    for (target, phase) in forbidden_cases {
        let published = make_published(target, phase);
        let mut incoming = published.admission.clone();
        incoming.session_id = "later-forbidden-session".into();
        let err = evaluate_reserve_at(
            Some(&published),
            &incoming,
            false,
            direct_upload_settlement_deadline(published.admission.expires_at.get()) + 3_600,
        )
        .unwrap_err();
        assert_eq!(
            super::diagnostics::refusal_reason(&err),
            "expired_already_published"
        );
    }
}

#[test]
fn superseded_native_commit_replay_requires_matching_committed_closure_and_final_record() {
    use super::state::{
        GuardClosureOutcome, GuardClosureRecord, StoredClosureRecord,
        verify_superseded_native_commit_replay,
    };

    let owner = fixture::reservation("fixture-deployment", "fixture/final");
    let record = fixture::final_record(&owner);
    let committed_closure = StoredClosureRecord::Record(GuardClosureRecord {
        session_id: owner.admission.session_id.clone(),
        logical_fingerprint: owner.admission.logical_fingerprint.clone(),
        outcome: GuardClosureOutcome::Committed,
        closed_at: 200,
        final_etag: Some(record.final_etag.clone()),
        final_sha256: Some(record.sha256.clone()),
        guard_incarnation: Some(1),
    });

    // Exact committed closure + matching retained final record replays cleanly.
    verify_superseded_native_commit_replay(
        Some(&committed_closure),
        Some(&record),
        &owner.admission,
        &record,
    )
    .unwrap();

    // Missing closure, legacy bool closure, aborted closure, or missing/tampered
    // final record all fail closed.
    assert!(
        verify_superseded_native_commit_replay(None, Some(&record), &owner.admission, &record)
            .is_err()
    );
    assert!(
        verify_superseded_native_commit_replay(
            Some(&StoredClosureRecord::LegacyBool(true)),
            Some(&record),
            &owner.admission,
            &record,
        )
        .is_err()
    );
    let aborted_closure = StoredClosureRecord::Record(GuardClosureRecord {
        session_id: owner.admission.session_id.clone(),
        logical_fingerprint: owner.admission.logical_fingerprint.clone(),
        outcome: GuardClosureOutcome::Aborted,
        closed_at: 200,
        final_etag: None,
        final_sha256: None,
        guard_incarnation: Some(1),
    });
    assert!(
        verify_superseded_native_commit_replay(
            Some(&aborted_closure),
            Some(&record),
            &owner.admission,
            &record,
        )
        .is_err()
    );
    let orphaned_closure = StoredClosureRecord::Record(GuardClosureRecord {
        session_id: owner.admission.session_id.clone(),
        logical_fingerprint: owner.admission.logical_fingerprint.clone(),
        outcome: GuardClosureOutcome::Orphaned,
        closed_at: 200,
        final_etag: Some(record.final_etag.clone()),
        final_sha256: Some(record.sha256.clone()),
        guard_incarnation: Some(1),
    });
    assert!(
        verify_superseded_native_commit_replay(
            Some(&orphaned_closure),
            Some(&record),
            &owner.admission,
            &record,
        )
        .is_err()
    );
    assert!(
        verify_superseded_native_commit_replay(
            Some(&committed_closure),
            None,
            &owner.admission,
            &record,
        )
        .is_err()
    );
    let mut tampered = record.clone();
    tampered.final_etag = "\"tampered\"".into();
    assert!(
        verify_superseded_native_commit_replay(
            Some(&committed_closure),
            Some(&tampered),
            &owner.admission,
            &record,
        )
        .is_err()
    );

    // A record bound to a different session fails closed even if retained.
    let mut wrong_session_record = record.clone();
    wrong_session_record.reservation.session.session_id = "foreign-session".into();
    assert!(
        verify_superseded_native_commit_replay(
            Some(&committed_closure),
            Some(&wrong_session_record),
            &owner.admission,
            &wrong_session_record,
        )
        .is_err()
    );
}
