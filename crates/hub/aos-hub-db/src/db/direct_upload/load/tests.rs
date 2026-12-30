//! Joined originals preserve scalar/document corruption refusal.

use super::*;
use crate::db::fixtures::direct_upload::{complete, original, stage};

#[tokio::test]
async fn joined_documents_reject_changed_complete_and_stage_scalars() {
    let db = Database::open_in_memory().await.unwrap();
    let admitted = original(&db).await;
    let intent = complete(&admitted);
    let retained = db
        .retain_direct_complete("deployment", &admitted.admission.session_id, &intent, 11)
        .await
        .unwrap();
    let evidence = stage(&retained, &intent);
    db.retain_direct_verified_stage(
        "deployment",
        &retained,
        &evidence,
        DirectDependencyPhase::Content,
        12,
    )
    .await
    .unwrap();

    let expected = db
        .direct_upload_session("deployment", &admitted.admission.session_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(expected.complete_intent.as_ref(), Some(&intent));
    assert_eq!(expected.stage_evidence.as_ref(), Some(&evidence));

    for (table, column, valid, invalid) in [
        (
            "direct_upload_completion_intents",
            "intent_digest",
            crate::value::Value::Text(intent.fingerprint().unwrap()),
            crate::value::Value::Text("a".repeat(64)),
        ),
        (
            "direct_upload_completion_intents",
            "expected_resource_version",
            crate::value::Value::Int(1),
            crate::value::Value::Int(2),
        ),
        (
            "direct_upload_stage_receipts",
            "evidence_digest",
            crate::value::Value::Text(digest(&evidence).unwrap()),
            crate::value::Value::Text("b".repeat(64)),
        ),
    ] {
        let sql = format!("UPDATE {table} SET {column} = ?1 WHERE session_id = ?2");
        db.backend
            .execute(&sql, &vals![invalid, admitted.admission.session_id])
            .await
            .unwrap();
        assert!(
            db.direct_upload_session("deployment", &admitted.admission.session_id)
                .await
                .is_err()
        );

        db.backend
            .execute(&sql, &vals![valid, admitted.admission.session_id])
            .await
            .unwrap();
        assert_eq!(
            db.direct_upload_session("deployment", &admitted.admission.session_id)
                .await
                .unwrap(),
            Some(expected.clone())
        );
    }
}

#[tokio::test]
async fn batch_loader_matches_single_loader_across_chunks_and_refuses_corruption() {
    let db = Database::open_in_memory().await.unwrap();
    let template = original(&db).await;

    // Empty input succeeds with an empty map; invalid identities fail closed.
    assert!(
        db.direct_upload_sessions_batch("deployment", &[])
            .await
            .unwrap()
            .is_empty()
    );
    assert!(db.direct_upload_sessions_batch("", &[]).await.is_err());
    assert!(
        db.direct_upload_sessions_batch("deployment", &[""])
            .await
            .is_err()
    );

    // Create 70 distinct publication sessions so SQLite exercises multiple
    // 64-session chunks, including sessions with Complete + stage documents.
    db.create_registry_publication(&crate::db::NewRegistryPublication {
        publication_id: "batch-pub".into(),
        registry_id: 1,
        generation: "batch-gen".into(),
        manifest_digest: "a".repeat(64),
        refs_digest: "b".repeat(64),
        default_commit: None,
        parent_publication_id: None,
    })
    .await
    .unwrap();
    let mut ids = Vec::with_capacity(70);
    for index in 0..70_u64 {
        let object = db
            .create_surface_object(&crate::db::SetSurfaceObject {
                surface: crate::db::SurfaceTarget::Registry(1),
                object_key: format!("objects/{index:03}"),
                content_hash: Some("c".repeat(64)),
                size: Some(1),
                object_kind: "immutable".into(),
                mutable_publication_id: None,
            })
            .await
            .unwrap();
        db.set_registry_publication_object(&crate::db::SetRegistryPublicationObject {
            publication_id: "batch-pub".into(),
            surface_object_id: object.id,
            object_kind: "immutable".into(),
            expected_hash: "c".repeat(64),
            expected_size: 1,
        })
        .await
        .unwrap();
        let mut admission = template.admission.clone();
        admission.session_id = format!("batch-session-{index:03}");
        admission.intent.client_operation_id = format!("{:064x}", index + 1);
        admission.intent.target = DirectUploadTarget::PublicationObject {
            publication_id: "batch-pub".into(),
            surface_object_id: WireInteger::new(u64::try_from(object.id).unwrap()),
            path: format!("objects/{index:03}"),
        };
        admission.logical_fingerprint = admission.fingerprint("deployment").unwrap();
        let admitted = db
            .admit_direct_upload(
                "deployment",
                &admission,
                "registry:00000000000000000000000000000001",
                &DirectSqlOwner::Publication,
                10,
            )
            .await
            .unwrap();
        if index % 3 == 0 {
            let intent = complete(&admitted);
            let retained = db
                .retain_direct_complete("deployment", &admitted.admission.session_id, &intent, 11)
                .await
                .unwrap();
            let evidence = stage(&retained, &intent);
            db.retain_direct_verified_stage(
                "deployment",
                &retained,
                &evidence,
                DirectDependencyPhase::Content,
                12,
            )
            .await
            .unwrap();
        }
        ids.push(admission.session_id);
    }

    // Mix duplicates and an absent ID alongside all 70 present sessions.
    let mut requested: Vec<&str> = ids.iter().map(String::as_str).collect();
    requested.push(ids[0].as_str());
    requested.push("absent-session");

    let batched = db
        .direct_upload_sessions_batch("deployment", &requested)
        .await
        .unwrap();
    assert_eq!(batched.len(), ids.len());
    assert!(!batched.contains_key("absent-session"));
    for id in &ids {
        let single = db
            .direct_upload_session("deployment", id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(batched.get(id), Some(&single));
    }

    // Corrupting one placement scalar in the second chunk fails the batch closed.
    let corrupted_id = &ids[67];
    db.backend
        .execute(
            "UPDATE direct_upload_session_placements SET placement_resource_version = 999
             WHERE session_id = ?1",
            &vals![corrupted_id],
        )
        .await
        .unwrap();
    assert!(
        db.direct_upload_sessions_batch("deployment", &requested)
            .await
            .is_err()
    );
    assert!(
        db.direct_upload_session("deployment", corrupted_id)
            .await
            .is_err()
    );
}

#[test]
fn session_batch_sizes_respect_parameter_limits() {
    assert_eq!(POSTGRES_SESSION_BATCH_SIZE, 2048);
    assert!(1 + POSTGRES_SESSION_BATCH_SIZE <= 32_768);
    assert_eq!(PORTABLE_SESSION_BATCH_SIZE, 64);
    assert!(1 + PORTABLE_SESSION_BATCH_SIZE <= 96);
}
