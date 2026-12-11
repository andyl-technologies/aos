//! Canonical retained originals and transactional direct lifecycle regressions.

use super::*;
use crate::db::fixtures::direct_upload::{complete, original, stage};

#[cfg(feature = "postgres")]
#[path = "../direct_target/concurrency_tests.rs"]
mod authority_lock_tests;

#[test]
fn retained_document_rejects_noncanonical_encoding() {
    let original = DirectSessionRef {
        session_id: "session".into(),
        logical_fingerprint: "a".repeat(64),
    };
    let canonical = canonical(&original).unwrap();
    assert_eq!(document::<DirectSessionRef>(&canonical).unwrap(), original);
    assert!(document::<DirectSessionRef>(&format!(" {canonical}")).is_err());
}

#[tokio::test]
async fn original_complete_survives_stage_progress_and_changed_intents_cannot_replace_it() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("direct.sqlite");
    let db = Database::open(&path).await.unwrap();
    let admitted = original(&db).await;
    let intent = complete(&admitted);
    let retained = db
        .retain_direct_complete("deployment", &admitted.admission.session_id, &intent, 11)
        .await
        .unwrap();
    let proof = stage(&retained, &intent);

    db.retain_direct_verified_stage(
        "deployment",
        &retained,
        &proof,
        DirectDependencyPhase::Content,
        12,
    )
    .await
    .unwrap();
    // Restart after the reply is lost; the original CAS and proof survive.
    drop(db);
    let db = Database::open(&path).await.unwrap();
    let replay = db
        .retain_direct_complete("deployment", &admitted.admission.session_id, &intent, 13)
        .await
        .unwrap();
    assert_eq!(retained.resource_version, WireInteger::new(2));
    assert_eq!(replay.resource_version, WireInteger::new(3));
    assert_eq!(replay.complete_intent, Some(intent.clone()));
    assert_eq!(replay.stage_evidence, Some(proof));

    let mut changed = intent;
    changed.expected_resource_version = replay.resource_version;
    assert!(
        db.retain_direct_complete("deployment", &admitted.admission.session_id, &changed, 14)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn abort_unknown_retains_original_cas_and_requires_positive_terminal_evidence() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("direct.sqlite");
    let db = Database::open(&path).await.unwrap();
    let admitted = original(&db).await;
    let intent = DirectAbortRequest {
        session: complete(&admitted).session,
        operation_id: "3".repeat(64),
        expected_resource_version: admitted.resource_version,
    };
    let pending = db
        .retain_direct_abort("deployment", &intent, 11)
        .await
        .unwrap();
    let mut outcome = DirectAbortEvidence {
        session: intent.session.clone(),
        operation_id: intent.operation_id.clone(),
        outcome: DirectAbortOutcome::Unknown,
        receipt_digest: None,
    };

    db.report_direct_abort("deployment", &pending, &outcome, 12)
        .await
        .unwrap();
    drop(db);
    let db = Database::open(&path).await.unwrap();
    let unknown = db
        .retain_direct_abort("deployment", &intent, 13)
        .await
        .unwrap();
    assert_eq!(unknown.state, DirectSessionState::BlockedUnknown);
    assert_eq!(unknown.abort_intent, Some(intent.clone()));
    assert_eq!(unknown.resource_version, WireInteger::new(3));

    outcome.outcome = DirectAbortOutcome::Pending;
    assert!(
        db.report_direct_abort("deployment", &unknown, &outcome, 14)
            .await
            .is_err()
    );
    outcome.outcome = DirectAbortOutcome::Aborted;
    assert!(
        db.report_direct_abort("deployment", &unknown, &outcome, 14)
            .await
            .is_err()
    );
    outcome.receipt_digest = Some("4".repeat(64));
    db.report_direct_abort("deployment", &unknown, &outcome, 101)
        .await
        .unwrap();
    let aborted = db
        .retain_direct_abort("deployment", &intent, 102)
        .await
        .unwrap();
    assert_eq!(aborted.state, DirectSessionState::Aborted);
    assert_eq!(aborted.abort_intent, Some(intent));
    assert!(
        db.backend
            .query_opt(
                "SELECT ticket_id FROM cache_write_tickets WHERE ticket_id = ?1
        AND active_cache_slot = 1",
                &vals!["cache-single-pre"]
            )
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn target_mutation_and_terminal_receipt_roll_back_together_on_failed_cas() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("direct.sqlite");
    let db = Database::open(&path).await.unwrap();
    let admitted = original(&db).await;
    let intent = complete(&admitted);
    let retained = db
        .retain_direct_complete("deployment", &admitted.admission.session_id, &intent, 11)
        .await
        .unwrap();
    let stage = stage(&retained, &intent);
    db.retain_direct_verified_stage(
        "deployment",
        &retained,
        &stage,
        DirectDependencyPhase::Content,
        12,
    )
    .await
    .unwrap();
    let record = db
        .direct_upload_session("deployment", &admitted.admission.session_id)
        .await
        .unwrap()
        .unwrap();
    let evidence = DirectCompletionEvidence {
        session_id: record.admission.session_id.clone(),
        logical_fingerprint: record.admission.logical_fingerprint.clone(),
        operation_id: intent.operation_id,
        part_count: 1,
        sha256: stage.sha256,
        byte_size: stage.byte_size,
        projection: None,
        placements: vec![DirectPlacementEvidence {
            placement_id: WireInteger::new(1),
            placement_resource_version: WireInteger::new(1),
            write_spec_version: WireInteger::new(1),
            binding_id: WireInteger::new(1),
            binding_resource_version: WireInteger::new(1),
            binding_write_revision: WireInteger::new(1),
            manifest: intent.manifests[0].clone(),
            promotion_operation_id: direct_destination_promotion_operation_id(
                &intent.session,
                WireInteger::new(1),
                &record.complete_intent.as_ref().unwrap().operation_id,
            )
            .unwrap(),
            staging_incarnation: stage.placements[0].staging_incarnation.clone(),
            final_incarnation: DirectObjectIncarnation::ProviderVersion {
                version: "final-version".into(),
            },
            final_etag: "\"etag\"".into(),
        }],
    };
    evidence
        .validate_against(&record.admission, "deployment")
        .unwrap();
    let placement = &record.admission.placements[0];
    let complete = record.complete_intent.as_ref().unwrap();
    let guard = DirectFinalGuardRecord {
        version: 1,
        reservation: DirectDestinationBaselineBinding {
            deployment_id: "deployment".into(),
            session: complete.session.clone(),
            admission_expires_at: record.admission.expires_at,
            complete_operation_id: complete.operation_id.clone(),
            complete_intent_digest: complete.fingerprint().unwrap(),
            placement: placement.public_ref("deployment").unwrap(),
            protected_profile_digest: placement.protected_profile_digest.clone(),
            final_key_digest: direct_destination_key_digest(&placement.final_key).unwrap(),
            scope: DirectDestinationReservationScope::Managed {
                bucket_namespace: "bucket".into(),
            },
            reservation_operation_id: evidence.placements[0].promotion_operation_id.clone(),
            reservation_nonce: "6".repeat(64),
            reservation_revision: WireInteger::new(1),
        },
        selected: DirectSelectedCompleteCommitment {
            version: 1,
            session: complete.session.clone(),
            operation_id: complete.operation_id.clone(),
            expected_resource_version: complete.expected_resource_version,
            complete_intent_digest: complete.fingerprint().unwrap(),
            manifest: complete.manifests[0].clone(),
            protected_profile_digest: placement.protected_profile_digest.clone(),
        },
        sha256: evidence.sha256.clone(),
        byte_size: evidence.byte_size,
        source_incarnation: evidence.placements[0].staging_incarnation.clone(),
        final_incarnation: evidence.placements[0].final_incarnation.clone(),
        final_etag: evidence.placements[0].final_etag.clone(),
    };
    guard
        .validate_for(&record.admission, complete, &evidence, "deployment")
        .unwrap();
    let baseline = DirectDestinationBaselineEvidence {
        binding: guard.reservation.clone(),
        observation_operation_id: "a".repeat(64),
        issued_at: WireInteger::new(12),
        expires_at: WireInteger::new(30),
        state: DirectDestinationBaselineState::Missing {},
    };
    let activation = Database::activate_cache_write_ticket_statements(
        "cache-single-pre",
        1,
        None,
        0,
        0,
        None,
        Some(&record.admission.intent.expected_sha256),
        12,
    )
    .unwrap();
    db.retain_direct_baselines(
        "deployment",
        &record,
        &[baseline],
        Vec::new(),
        activation,
        12,
    )
    .await
    .unwrap();
    let record = db
        .direct_upload_session("deployment", &record.admission.session_id)
        .await
        .unwrap()
        .unwrap();
    let mut stale = record.clone();
    stale.resource_version = WireInteger::new(1);

    let (refused_commit, refused_projection) =
        crate::application_body_observation::observe_with_sql_projection(async {
            let result = db
                .commit_direct_upload(
                    "deployment",
                    &stale,
                    &evidence,
                    &[guard.clone()],
                    vec![
                        Statement::new(
                            "UPDATE org_usage SET used_bytes = 99 WHERE org_id = 1",
                            vec![],
                        )
                        .expecting(1),
                    ],
                    13,
                )
                .await;
            crate::application_body_observation::confirm_sql_constructor(
                "direct_logical_validated",
            );
            result
        })
        .await;
    assert!(refused_commit.is_err());
    assert!(refused_projection.is_none());
    let usage = db
        .backend
        .query_opt("SELECT used_bytes FROM org_usage WHERE org_id = 1", &[])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(usage.get::<i64>(0).unwrap(), 0);
    let after = db
        .direct_upload_session("deployment", &record.admission.session_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.state, DirectSessionState::Promoting);
    assert!(after.completion_evidence.is_none());

    let guard_reference = DirectFinalGuardRef::from_record(&guard).unwrap();
    assert_eq!(
        guard_reference
            .expand(
                &record.admission,
                record.complete_intent.as_ref().unwrap(),
                &evidence,
                &record.baselines,
                "deployment",
            )
            .unwrap(),
        guard
    );
    let mut forged_reference = guard_reference.clone();
    forged_reference.record_digest = "f".repeat(64);
    assert!(
        forged_reference
            .expand(
                &record.admission,
                record.complete_intent.as_ref().unwrap(),
                &evidence,
                &record.baselines,
                "deployment",
            )
            .is_err()
    );
    assert!(
        guard_reference
            .expand(
                &record.admission,
                record.complete_intent.as_ref().unwrap(),
                &evidence,
                &[],
                "deployment",
            )
            .is_err()
    );
    let mut changed_destination = evidence.clone();
    changed_destination.placements[0].final_etag = "\"another-final-etag\"".into();
    assert!(
        guard_reference
            .expand(
                &record.admission,
                record.complete_intent.as_ref().unwrap(),
                &changed_destination,
                &record.baselines,
                "deployment",
            )
            .is_err()
    );

    let settlement =
        Database::complete_cache_write_ticket_statements("cache-single-pre", 2, 14).unwrap();
    let guards = [guard.clone()];
    let (committed_results, projection) =
        crate::application_body_observation::observe_with_sql_projection(async {
            // The stale original refuses the shared transaction. Its valid
            // neighbor then commits alone instead of being refused with it.
            let commits = [
                DirectCommit {
                    record: &stale,
                    evidence: &evidence,
                    final_guards: &guards,
                    target_statements: vec![
                        Statement::new(
                            "UPDATE org_usage SET used_bytes = 99 WHERE org_id = 1",
                            vec![],
                        )
                        .expecting(1),
                    ],
                },
                DirectCommit {
                    record: &record,
                    evidence: &evidence,
                    final_guards: &guards,
                    target_statements: settlement,
                },
            ];
            let results = db.commit_direct_uploads("deployment", &commits, 14).await;
            crate::application_body_observation::confirm_sql_constructor(
                "direct_logical_validated",
            );
            results
        })
        .await;
    let [stale_result, committed_result] = <[_; 2]>::try_from(committed_results).unwrap();
    assert!(stale_result.is_err());
    committed_result.unwrap();
    let projection = serde_json::to_value(projection.unwrap()).unwrap();
    let checkpoints = projection["checkpoints"].as_array().unwrap();
    assert_eq!(checkpoints.len(), 1);
    let observed = &checkpoints[0]["observation"];
    assert_eq!(observed["operation"], "direct_commit");
    assert_eq!(observed["retainedOriginal"], false);
    assert!(observed["checkedStatementCount"].as_u64().unwrap() > 0);
    assert_eq!(observed["expectedResourceVersion"], "4");
    assert_eq!(observed["resultingResourceVersion"], "5");
    assert_eq!(
        observed["completionEvidence"]["sha256"],
        crate::application_body_observation::image(&serde_json::to_vec(&evidence).unwrap()).sha256
    );
    // Simulate an acknowledged final transaction whose reply was lost.
    drop(db);
    let db = Database::open(&path).await.unwrap();
    let original_complete = record.complete_intent.as_ref().unwrap();
    let committed = db
        .retain_direct_complete(
            "deployment",
            &record.admission.session_id,
            original_complete,
            101,
        )
        .await
        .unwrap();
    assert_eq!(committed.state, DirectSessionState::Committed);
    assert_eq!(committed.resource_version, WireInteger::new(5));
    assert_eq!(committed.completion_evidence, Some(evidence.clone()));
    assert_eq!(committed.final_guards, vec![guard.clone()]);
    let (replayed, replay_projection) =
        crate::application_body_observation::observe_with_sql_projection(async {
            let result = db
                .commit_direct_upload(
                    "deployment",
                    &committed,
                    &evidence,
                    &[guard.clone()],
                    Vec::new(),
                    101,
                )
                .await;
            crate::application_body_observation::confirm_sql_constructor(
                "direct_logical_validated",
            );
            result
        })
        .await;
    replayed.unwrap();
    let replay_projection = serde_json::to_value(replay_projection.unwrap()).unwrap();
    let replay = &replay_projection["checkpoints"][0]["observation"];
    assert_eq!(replay["retainedOriginal"], true);
    assert_eq!(replay["checkedStatementCount"], 0);
    assert!(replay["checkedStatements"].is_null());
    assert!(replay["resultingResourceVersion"].is_null());

    assert_eq!(
        guard_reference
            .expand(
                &committed.admission,
                committed.complete_intent.as_ref().unwrap(),
                &evidence,
                &committed.baselines,
                "deployment",
            )
            .unwrap(),
        guard
    );
    let ticket = db
        .cache_write_ticket("cache-single-pre")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ticket.state, "completed");

    for column in [
        "resulting_resource_version",
        "committed_at",
        "final_guards_json",
    ] {
        let valid = db
            .backend
            .query_opt(
                &format!(
                    "SELECT {column} FROM direct_upload_completion_receipts WHERE session_id = ?1"
                ),
                &vals![committed.admission.session_id],
            )
            .await
            .unwrap()
            .unwrap()
            .value(0)
            .unwrap()
            .clone();
        let invalid = match &valid {
            crate::value::Value::Int(value) => crate::value::Value::Int(value + 1),
            crate::value::Value::Text(_) => crate::value::Value::Text("[]".into()),
            _ => panic!("unexpected fixture receipt value"),
        };
        let sql = format!(
            "UPDATE direct_upload_completion_receipts SET {column} = ?1 WHERE session_id = ?2"
        );
        db.backend
            .execute(&sql, &vals![invalid, committed.admission.session_id])
            .await
            .unwrap();
        assert!(
            db.direct_upload_session("deployment", &committed.admission.session_id)
                .await
                .is_err()
        );

        db.backend
            .execute(&sql, &vals![valid, committed.admission.session_id])
            .await
            .unwrap();
        assert_eq!(
            db.direct_upload_session("deployment", &committed.admission.session_id)
                .await
                .unwrap(),
            Some(committed.clone())
        );
    }
}

#[tokio::test]
async fn overdue_abort_and_target_release_are_atomic_without_renewing_admission() {
    let db = Database::open_in_memory().await.unwrap();
    let admitted = original(&db).await;
    assert!(
        db.retain_direct_complete(
            "deployment",
            &admitted.admission.session_id,
            &complete(&admitted),
            101
        )
        .await
        .is_err()
    );
    let activation = Database::activate_cache_write_ticket_statements(
        "cache-single-pre",
        1,
        None,
        0,
        0,
        None,
        Some(&admitted.admission.intent.expected_sha256),
        12,
    )
    .unwrap();
    db.backend.checked_batch(&activation).await.unwrap();
    let ticket = db
        .cache_write_ticket("cache-single-pre")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ticket.state, "active");
    assert!(
        !db.list_expired_cache_write_tickets(1, 101, i64::MIN, "", 256)
            .await
            .unwrap()
            .iter()
            .any(|item| item.ticket_id == ticket.ticket_id)
    );
    assert!(
        !db.list_expired_cache_write_tickets_global(101, i64::MIN, "", 256)
            .await
            .unwrap()
            .iter()
            .any(|item| item.ticket_id == ticket.ticket_id)
    );
    assert!(
        db.abort_cache_write_ticket(&ticket.ticket_id, ticket.resource_version, "aborted", 101)
            .await
            .is_err()
    );
    assert!(
        db.recover_expired_cache_write_ticket(&ticket.ticket_id, ticket.resource_version, 101)
            .await
            .is_err()
    );
    assert!(
        db.mark_cache_write_ticket_uncertain(&ticket.ticket_id, ticket.resource_version, 101)
            .await
            .is_err()
    );

    let intent = DirectAbortRequest {
        session: complete(&admitted).session,
        operation_id: "3".repeat(64),
        expected_resource_version: admitted.resource_version,
    };
    let pending = db
        .retain_direct_abort("deployment", &intent, 101)
        .await
        .unwrap();
    assert_eq!(pending.admission.expires_at, admitted.admission.expires_at);
    let evidence = DirectAbortEvidence {
        session: intent.session.clone(),
        operation_id: intent.operation_id.clone(),
        outcome: DirectAbortOutcome::Aborted,
        receipt_digest: Some("4".repeat(64)),
    };
    let ticket = db
        .cache_write_ticket("cache-single-pre")
        .await
        .unwrap()
        .unwrap();
    let release = Database::abort_cache_write_ticket_statements(
        &ticket.ticket_id,
        ticket.resource_version,
        "aborted",
        102,
    )
    .unwrap();
    let mut failed = release.clone();
    failed.push(
        Statement::new(
            "UPDATE users SET created_at = created_at WHERE id = -1",
            vec![],
        )
        .expecting(1),
    );
    assert!(
        db.report_direct_abort_checked("deployment", &pending, &evidence, failed, 102)
            .await
            .is_err()
    );
    assert_eq!(
        db.cache_write_ticket(&ticket.ticket_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        ticket.state
    );
    let unchanged = db
        .direct_upload_session("deployment", &intent.session.session_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(unchanged.state, DirectSessionState::Aborting);
    assert_eq!(unchanged.resource_version, pending.resource_version);

    db.report_direct_abort_checked("deployment", &pending, &evidence, release, 103)
        .await
        .unwrap();
    let replay = db
        .retain_direct_abort("deployment", &intent, 104)
        .await
        .unwrap();
    assert_eq!(replay.state, DirectSessionState::Aborted);
    assert_eq!(replay.admission.expires_at, admitted.admission.expires_at);
    assert_eq!(
        db.cache_write_ticket(&ticket.ticket_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        "aborted"
    );
    db.report_direct_abort_checked("deployment", &replay, &evidence, Vec::new(), 105)
        .await
        .unwrap();
    assert_eq!(
        db.cache_write_ticket(&ticket.ticket_id)
            .await
            .unwrap()
            .unwrap()
            .resource_version,
        ticket.resource_version + 1
    );
}

#[tokio::test]
async fn complete_and_baseline_retention_advance_version_and_latch_promotion_against_abort_and_reaper()
 {
    let db = Database::open_in_memory().await.unwrap();
    let admitted = original(&db).await;
    assert_eq!(admitted.resource_version, WireInteger::new(1));

    // UP-1: retaining Complete advances resource_version from 1 -> 2.
    let intent = complete(&admitted);
    let retained = db
        .retain_direct_complete("deployment", &admitted.admission.session_id, &intent, 11)
        .await
        .unwrap();
    assert_eq!(retained.resource_version, WireInteger::new(2));

    // Stale abort using pre-complete version 1 fails CAS.
    let stale_abort = DirectAbortRequest {
        session: intent.session.clone(),
        operation_id: "3".repeat(64),
        expected_resource_version: admitted.resource_version,
    };
    assert!(
        db.retain_direct_abort("deployment", &stale_abort, 11)
            .await
            .is_err()
    );

    // Stage verification advances resource_version 2 -> 3.
    let stage_proof = stage(&retained, &intent);
    db.retain_direct_verified_stage(
        "deployment",
        &retained,
        &stage_proof,
        DirectDependencyPhase::Content,
        12,
    )
    .await
    .unwrap();
    let staged = db
        .direct_upload_session("deployment", &admitted.admission.session_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(staged.resource_version, WireInteger::new(3));

    // Capture a pre-baseline reaper candidate snapshot to simulate a racing reaper.
    let stale_reaper_candidate = ExpiredDirectUploadSession {
        deployment_id: "deployment".into(),
        session_id: staged.admission.session_id.clone(),
        logical_fingerprint: staged.admission.logical_fingerprint.clone(),
        target_kind: "cache_object".into(),
        cache_id: Some(1),
        cache_ticket_id: Some("cache-single-pre".into()),
        oci_upload_id: None,
        state: "staged_verified".into(),
        expires_at: staged.admission.expires_at.get() as i64,
        resource_version: staged.resource_version.get() as i64,
        existing_abort_operation_id: None,
        reaper_owner: None,
        reaper_lease_expires_at: None,
    };

    // UP-1 & UP-2: retaining baselines advances resource_version 3 -> 4 and
    // latches the session into promotion.
    let placement = &staged.admission.placements[0];
    let baseline = DirectDestinationBaselineEvidence {
        binding: DirectDestinationBaselineBinding {
            deployment_id: "deployment".into(),
            session: intent.session.clone(),
            admission_expires_at: staged.admission.expires_at,
            complete_operation_id: intent.operation_id.clone(),
            complete_intent_digest: intent.fingerprint().unwrap(),
            placement: placement.public_ref("deployment").unwrap(),
            protected_profile_digest: placement.protected_profile_digest.clone(),
            final_key_digest: direct_destination_key_digest(&placement.final_key).unwrap(),
            scope: DirectDestinationReservationScope::Managed {
                bucket_namespace: "bucket".into(),
            },
            reservation_operation_id: direct_destination_promotion_operation_id(
                &intent.session,
                WireInteger::new(1),
                &intent.operation_id,
            )
            .unwrap(),
            reservation_nonce: "6".repeat(64),
            reservation_revision: WireInteger::new(1),
        },
        observation_operation_id: "a".repeat(64),
        issued_at: WireInteger::new(12),
        expires_at: WireInteger::new(30),
        state: DirectDestinationBaselineState::Missing {},
    };
    let activation = Database::activate_cache_write_ticket_statements(
        "cache-single-pre",
        1,
        None,
        0,
        0,
        None,
        Some(&staged.admission.intent.expected_sha256),
        12,
    )
    .unwrap();
    db.retain_direct_baselines(
        "deployment",
        &staged,
        &[baseline],
        Vec::new(),
        activation,
        12,
    )
    .await
    .unwrap();
    let latched = db
        .direct_upload_session("deployment", &admitted.admission.session_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(latched.resource_version, WireInteger::new(4));
    assert_eq!(latched.baselines.len(), 1);

    // Abort with the pre-baseline version fails CAS, and abort with the
    // current post-baseline version is ALSO refused by the promotion latch.
    let pre_baseline_abort = DirectAbortRequest {
        session: intent.session.clone(),
        operation_id: "4".repeat(64),
        expected_resource_version: staged.resource_version,
    };
    assert!(
        db.retain_direct_abort("deployment", &pre_baseline_abort, 13)
            .await
            .is_err()
    );
    let post_baseline_abort = DirectAbortRequest {
        session: intent.session.clone(),
        operation_id: "5".repeat(64),
        expected_resource_version: latched.resource_version,
    };
    assert!(
        db.retain_direct_abort("deployment", &post_baseline_abort, 13)
            .await
            .is_err()
    );

    // Even past expiry, the reaper excludes promotion-latched sessions from
    // listing, claiming, and reaping.
    let cutoff = latched.admission.expires_at.get() as i64;
    let listed = db
        .list_expired_direct_upload_sessions(cutoff, 0, "", 16)
        .await
        .unwrap();
    assert!(listed.is_empty());

    let current_candidate = ExpiredDirectUploadSession {
        resource_version: latched.resource_version.get() as i64,
        ..stale_reaper_candidate.clone()
    };
    assert!(
        db.claim_expired_direct_upload_session_for_abort(
            &stale_reaper_candidate,
            cutoff,
            cutoff + 10
        )
        .await
        .unwrap()
        .is_none()
    );
    assert!(
        db.claim_expired_direct_upload_session_for_abort(&current_candidate, cutoff, cutoff + 10)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        !db.reap_expired_direct_upload_session(&current_candidate, cutoff, cutoff + 10)
            .await
            .unwrap()
    );

    let still_latched = db
        .direct_upload_session("deployment", &admitted.admission.session_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(still_latched.state, DirectSessionState::Promoting);
    assert!(still_latched.promotion_deadline.is_some());
    assert_eq!(still_latched.resource_version, WireInteger::new(4));
    assert_eq!(
        db.cache_write_ticket("cache-single-pre")
            .await
            .unwrap()
            .unwrap()
            .state,
        "active"
    );
}

#[tokio::test]
async fn reaper_never_lists_claims_or_reaps_abort_unknown_sessions() {
    let db = Database::open_in_memory().await.unwrap();
    let admitted = original(&db).await;
    let abort_intent = DirectAbortRequest {
        session: complete(&admitted).session,
        operation_id: "7".repeat(64),
        expected_resource_version: admitted.resource_version,
    };
    let pending = db
        .retain_direct_abort("deployment", &abort_intent, 11)
        .await
        .unwrap();
    let unknown_outcome = DirectAbortEvidence {
        session: abort_intent.session.clone(),
        operation_id: abort_intent.operation_id.clone(),
        outcome: DirectAbortOutcome::Unknown,
        receipt_digest: None,
    };
    db.report_direct_abort("deployment", &pending, &unknown_outcome, 12)
        .await
        .unwrap();

    let unknown = db
        .direct_upload_session("deployment", &admitted.admission.session_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(unknown.state, DirectSessionState::BlockedUnknown);

    let cutoff = unknown.admission.expires_at.get() as i64;
    // Listing excludes `abort_unknown`.
    let listed = db
        .list_expired_direct_upload_sessions(cutoff, 0, "", 16)
        .await
        .unwrap();
    assert!(listed.is_empty());

    // Direct claim and reap both refuse `abort_unknown` — even if the caller
    // passes a stale `state = "abort_pending"` snapshot with the current version.
    let unknown_candidate = ExpiredDirectUploadSession {
        deployment_id: "deployment".into(),
        session_id: unknown.admission.session_id.clone(),
        logical_fingerprint: unknown.admission.logical_fingerprint.clone(),
        target_kind: "cache_object".into(),
        cache_id: Some(1),
        cache_ticket_id: Some("cache-single-pre".into()),
        oci_upload_id: None,
        state: "abort_unknown".into(),
        expires_at: cutoff,
        resource_version: unknown.resource_version.get() as i64,
        existing_abort_operation_id: Some(abort_intent.operation_id.clone()),
        reaper_owner: None,
        reaper_lease_expires_at: None,
    };
    assert!(
        db.claim_expired_direct_upload_session_for_abort(&unknown_candidate, cutoff, cutoff + 10)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        !db.reap_expired_direct_upload_session(&unknown_candidate, cutoff, cutoff + 10)
            .await
            .unwrap()
    );

    let stale_state_candidate = ExpiredDirectUploadSession {
        state: "abort_pending".into(),
        ..unknown_candidate
    };
    assert!(
        db.claim_expired_direct_upload_session_for_abort(
            &stale_state_candidate,
            cutoff,
            cutoff + 10
        )
        .await
        .unwrap()
        .is_none()
    );
    assert!(
        !db.reap_expired_direct_upload_session(&stale_state_candidate, cutoff, cutoff + 10)
            .await
            .unwrap()
    );

    // Session remains `abort_unknown` and its cache slot remains held.
    let reloaded = db
        .direct_upload_session("deployment", &admitted.admission.session_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reloaded.state, DirectSessionState::BlockedUnknown);
    assert_eq!(reloaded.resource_version, unknown.resource_version);
    assert!(
        db.backend
            .query_opt(
                "SELECT ticket_id FROM cache_write_tickets
             WHERE ticket_id = 'cache-single-pre' AND active_cache_slot = 1",
                &[],
            )
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn reaper_claim_lease_fences_sibling_owner_until_expiry_and_records_real_receipt() {
    let db = Database::open_in_memory().await.unwrap();
    let admitted = original(&db).await;
    let cutoff = admitted.admission.expires_at.get() as i64;
    let listed = db
        .list_expired_direct_upload_sessions(cutoff, 0, "", 16)
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    let candidate = &listed[0];

    // Owner A claims with a 60-second lease at t = cutoff + 10 (expires at cutoff + 70).
    let claimed_a = db
        .claim_expired_direct_upload_session_for_abort_leased(
            candidate,
            cutoff,
            cutoff + 10,
            "reaper-a",
            60,
        )
        .await
        .unwrap()
        .expect("owner A should win initial claim");
    assert_eq!(claimed_a.reaper_owner.as_deref(), Some("reaper-a"));
    assert_eq!(claimed_a.reaper_lease_expires_at, Some(cutoff + 70));

    // Owner B cannot steal the active lease at t = cutoff + 20, nor finalize it.
    assert!(
        db.claim_expired_direct_upload_session_for_abort_leased(
            &claimed_a,
            cutoff,
            cutoff + 20,
            "reaper-b",
            60,
        )
        .await
        .unwrap()
        .is_none()
    );
    assert!(
        !db.reap_expired_direct_upload_session_with_evidence(
            &claimed_a,
            cutoff,
            cutoff + 20,
            Some("reaper-b"),
            Some(&"e".repeat(64)),
        )
        .await
        .unwrap()
    );

    // Once the lease expires at t = cutoff + 70, Owner B can take over and
    // finalize with a verified receipt digest; Owner A's stale claim fails.
    let claimed_b = db
        .claim_expired_direct_upload_session_for_abort_leased(
            &claimed_a,
            cutoff,
            cutoff + 70,
            "reaper-b",
            60,
        )
        .await
        .unwrap()
        .expect("owner B should take over expired lease");
    assert_eq!(claimed_b.reaper_owner.as_deref(), Some("reaper-b"));

    assert!(
        !db.reap_expired_direct_upload_session_with_evidence(
            &claimed_a,
            cutoff,
            cutoff + 75,
            Some("reaper-a"),
            Some(&"a".repeat(64)),
        )
        .await
        .unwrap()
    );

    let real_receipt = "b".repeat(64);
    assert!(
        db.reap_expired_direct_upload_session_with_evidence(
            &claimed_b,
            cutoff,
            cutoff + 75,
            Some("reaper-b"),
            Some(&real_receipt),
        )
        .await
        .unwrap()
    );

    let stored_receipt: String = db
        .backend
        .query_opt(
            "SELECT terminal_receipt_digest FROM direct_upload_abort_intents
             WHERE deployment_id = ?1 AND session_id = ?2",
            &vals!["deployment", &admitted.admission.session_id],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(stored_receipt, real_receipt);

    // Terminal settlement clears lease columns.
    let lease_row = db
        .backend
        .query_opt(
            "SELECT reaper_owner, reaper_lease_expires_at FROM direct_upload_sessions
             WHERE deployment_id = ?1 AND session_id = ?2",
            &vals!["deployment", &admitted.admission.session_id],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(lease_row.get::<Option<String>>(0).unwrap(), None);
    assert_eq!(lease_row.get::<Option<i64>>(1).unwrap(), None);
}
