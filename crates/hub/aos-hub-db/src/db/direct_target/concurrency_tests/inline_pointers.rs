//! Inline Visibility pointers authorized and committed in grouped transactions.
//!
//! Several inline originals of one publication share each transaction: the
//! pointer barrier and the immutable dependency locks appear once. A replay
//! keeps the condition first issued, a commit writes presence with the
//! receipt's ETag, a committed replay confirms identical receipts and refuses
//! different ones, and a missing immutable dependency refuses both phases.

use super::*;

const PUBLICATION: &str = "direct-concurrent-publication";
const REGISTRY_SCOPE: &str = "registry:00000000000000000000000000000001";
const OLD_ETAG: &str = "\"old-pointer-etag\"";
const MOVED_ETAG: &str = "\"moved-pointer-etag\"";

/// Pointer keys and the hash digit each declares.
const POINTERS: [(&str, &str); 4] = [
    ("HEAD", "e"),
    ("refs/heads/main", "7"),
    ("refs/heads/next", "8"),
    ("refs/heads/held", "9"),
];

#[tokio::test]
async fn direct_inline_pointers_share_one_barrier_on_sqlite() {
    inline_pointer_contract(None).await;
}

#[tokio::test]
async fn direct_inline_pointers_share_one_barrier_on_postgres() {
    let Ok(url) = std::env::var("AOS_HUB_DIRECT_INLINE_TEST_PG_URL") else {
        return;
    };
    inline_pointer_contract(Some(url)).await;
}

async fn object_id(db: &Database, path: &str) -> i64 {
    db.surface_object_named(SurfaceTarget::Registry(1), path)
        .await
        .unwrap()
        .unwrap()
        .id
}

/// Builds one inline Visibility admission per pointer.
async fn inline_admissions(
    db: &Database,
    cache: &DirectUploadSessionRecord,
) -> Vec<DirectUploadAdmission> {
    let mut admissions = Vec::new();
    for (index, (path, digit)) in POINTERS.iter().enumerate() {
        let session_id = format!("inline-session-{index}");
        let mut admission = publication_admission(
            cache,
            PublicationObject {
                object: object_id(db, path).await,
                path,
                sha256: digit.repeat(64),
                session_id: &session_id,
                operation_id: (index + 1).to_string().repeat(64),
            },
        );
        admission.intent.dependency_phase = DirectDependencyPhase::Visibility;
        admission.logical_fingerprint = admission.fingerprint("deployment").unwrap();
        admissions.push(admission);
    }
    admissions
}

/// Records a present copy of `object` on placement 2 with `etag`.
async fn record_copy(db: &Database, object: i64, digit: &str, etag: &str) {
    db.backend
        .checked_batch(
            &Database::registry_publication_object_presence_statements(
                PUBLICATION,
                object,
                2,
                &digit.repeat(64),
                1,
                Some(etag),
                13,
                Some((1, 1)),
            )
            .unwrap(),
        )
        .await
        .unwrap();
}

async fn authority(db: &Database, claims: &Claims) -> Vec<CheckedStatement> {
    db.direct_iam_statements(claims, REGISTRY_SCOPE, Permission::RegistryConfigure, 14)
        .await
        .unwrap()
}

async fn reload(db: &Database, record: &DirectInlineObjectRecord) -> DirectInlineObjectRecord {
    db.direct_inline_object("deployment", &record.admission.session_id)
        .await
        .unwrap()
        .unwrap()
}

/// Builds the guard receipt of one written placement.
fn receipt(record: &DirectInlineObjectRecord, etag: &str) -> DirectInlineReceipt {
    let admission = &record.admission;
    let session = DirectSessionRef {
        session_id: admission.session_id.clone(),
        logical_fingerprint: admission.logical_fingerprint.clone(),
    };
    let placement_id = admission.placements[0].placement_id;
    DirectInlineReceipt {
        deployment_id: "deployment".into(),
        operation_id: direct_inline_operation_id(&session, placement_id).unwrap(),
        session,
        admission_digest: direct_inline_admission_digest(admission).unwrap(),
        placement_id,
        permission_digest: "5".repeat(64),
        sha256: admission.intent.expected_sha256.clone(),
        byte_size: admission.intent.byte_size,
        final_etag: etag.into(),
        provider_version: Some(format!("version-{}", &admission.session_id)),
    }
}

fn occurrences(plan: &[CheckedStatement], sql: &str) -> usize {
    plan.iter()
        .filter(|statement| statement.statement.sql == sql)
        .count()
}

fn count_prefix(plan: &[CheckedStatement], prefix: &str) -> usize {
    plan.iter()
        .filter(|statement| statement.statement.sql.starts_with(prefix))
        .count()
}

/// Asserts that a group plan evaluates the barrier, shared owner/authority/
/// placement fences, and each dependency lock once, with sorted object locks
/// and shared PostgreSQL locks on immutable dependencies.
async fn assert_one_barrier(
    db: &Database,
    group: &[(DirectUploadSessionRecord, Vec<CheckedStatement>)],
    shared: bool,
) {
    let group: Vec<_> = group
        .iter()
        .map(|(session, statements)| (session, statements.clone()))
        .collect();
    let plan = db.direct_group_plan(&group, shared).await.unwrap();
    let barrier = Database::direct_publication_phase_fence(PUBLICATION, true).unwrap();
    assert_eq!(occurrences(&plan, &barrier.statement.sql), 1);
    let dependencies = db
        .direct_publication_dependency_locks(PUBLICATION)
        .await
        .unwrap();
    assert!(!dependencies.is_empty());
    for lock in &dependencies {
        assert_eq!(occurrences(&plan, &lock.statement.sql), 1);
    }

    // Owner, parent, IAM, and placement fences are deduplicated across the group.
    assert_eq!(
        occurrences(
            &plan,
            "UPDATE orgs SET updated_at = updated_at WHERE id = ?1"
        ),
        1
    );
    assert_eq!(
        occurrences(
            &plan,
            "UPDATE org_quotas SET max_bytes = max_bytes WHERE org_id = ?1"
        ),
        1
    );
    assert_eq!(
        occurrences(
            &plan,
            "UPDATE registries SET updated_at = updated_at WHERE id = ?1"
        ),
        1
    );
    assert_eq!(
        count_prefix(
            &plan,
            "UPDATE tokens SET last_used_at = last_used_at WHERE "
        ),
        1
    );
    assert_eq!(
        count_prefix(&plan, "UPDATE memberships SET role = role WHERE "),
        1
    );
    assert_eq!(
        count_prefix(
            &plan,
            "UPDATE surface_placements SET resource_version = resource_version WHERE "
        ),
        1
    );

    // Per-object `surface_objects` parent locks appear in ascending ID order
    // before the pointer barrier.
    let barrier_pos = plan
        .iter()
        .position(|statement| statement.statement.sql == barrier.statement.sql)
        .unwrap();
    let mut locked_object_ids = Vec::new();
    for (index, statement) in plan.iter().enumerate() {
        if statement.statement.sql
            == "UPDATE surface_objects SET updated_at = updated_at WHERE id = ?1 AND registry_id = ?2"
        {
            assert!(
                index < barrier_pos,
                "object parent lock must precede pointer barrier"
            );
            if let Some(crate::value::Value::Int(id)) = statement.statement.params.first() {
                locked_object_ids.push(*id);
            }
        }
    }
    assert_eq!(locked_object_ids.len(), group.len());
    assert!(
        locked_object_ids.windows(2).all(|pair| pair[0] < pair[1]),
        "object parent locks must be sorted: {locked_object_ids:?}"
    );

    // In exclusive pointer-commit mode, read-only authority, parent, and
    // immutable dependency locks stay FOR SHARE while actually mutated rows
    // (`org_usage` and target `surface_objects`) stay FOR UPDATE.
    if !shared {
        let orgs_lock = plan
            .iter()
            .find(|s| s.statement.sql == "UPDATE orgs SET updated_at = updated_at WHERE id = ?1")
            .unwrap();
        assert!(
            format!("{:?}", orgs_lock.postgres_lock_sql).contains("shared_read: true"),
            "orgs lock must use FOR SHARE in commit mode to avoid lock convoys"
        );
        let pub_lock = plan
            .iter()
            .find(|s| {
                s.statement.sql
                    == "UPDATE registry_publications SET mutation_version = mutation_version WHERE publication_id = ?1 AND registry_id = ?2"
            })
            .unwrap();
        assert!(
            format!("{:?}", pub_lock.postgres_lock_sql).contains("shared_read: true"),
            "registry_publications parent lock must use FOR SHARE in commit mode"
        );
        let usage_lock = plan
            .iter()
            .find(|s| {
                s.statement.sql == "UPDATE org_usage SET used_bytes = used_bytes WHERE org_id = ?1"
            })
            .unwrap();
        assert!(
            format!("{:?}", usage_lock.postgres_lock_sql).contains("shared_read: false"),
            "org_usage lock must stay exclusive in commit mode"
        );
        let target_object_lock = plan
            .iter()
            .find(|s| {
                s.statement.sql
                    == "UPDATE surface_objects SET updated_at = updated_at WHERE id = ?1 AND registry_id = ?2"
            })
            .unwrap();
        assert!(
            format!("{:?}", target_object_lock.postgres_lock_sql).contains("shared_read: false"),
            "mutated target surface_objects lock must stay exclusive in commit mode"
        );
        let imm_lock = plan
            .iter()
            .find(|s| {
                s.statement.sql.starts_with(
                    "UPDATE registry_publication_objects SET expected_size = expected_size WHERE ",
                )
            })
            .unwrap();
        assert!(
            format!("{:?}", imm_lock.postgres_lock_sql).contains("shared_read: true"),
            "immutable dependency locks must use FOR SHARE even in commit mode"
        );
    } else {
        assert_eq!(
            occurrences(
                &plan,
                "UPDATE org_usage SET used_bytes = used_bytes WHERE org_id = ?1"
            ),
            0,
            "shared session/authorize plans must not lock org_usage"
        );
    }
}

async fn inline_pointer_contract(postgres_url: Option<String>) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("inline.sqlite");
    let db = open_publication_database(&path, postgres_url.as_deref()).await;
    let cache = external_original(&db).await;
    let leaf = publication_with_pointers(&db, &POINTERS).await;
    let head = object_id(&db, "HEAD").await;
    record_copy(&db, head, "e", OLD_ETAG).await;
    let claims = claims(&db, &cache).await;
    let admissions = inline_admissions(&db, &cache).await;

    // Conditions name Native's recorded copy, or its absence.
    let mut records = Vec::new();
    for admission in &admissions {
        let conditions = db
            .direct_inline_conditions(admission)
            .await
            .unwrap()
            .unwrap();
        records.push(
            DirectInlineObjectRecord::authorized(
                admission.clone(),
                REGISTRY_SCOPE.into(),
                conditions,
                14,
            )
            .unwrap(),
        );
    }
    let placement = admissions[0].placements[0].placement_id;
    assert_eq!(
        records[0].condition(placement),
        Some(&DirectInlineCondition::Match {
            etag: OLD_ETAG.into()
        })
    );
    for record in &records[1..] {
        assert_eq!(
            record.condition(placement),
            Some(&DirectInlineCondition::Absent {})
        );
    }

    // N new originals share one transaction, its barrier and dependency locks.
    let statements = authority(&db, &claims).await;
    let authorizations: Vec<_> = records
        .iter()
        .map(|record| DirectInlineAuthorization {
            record,
            retained: false,
            authority_statements: statements.clone(),
        })
        .collect();
    let group: Vec<_> = authorizations
        .iter()
        .map(|item| {
            (
                item.record.session_record(),
                db.direct_inline_authorize_plan("deployment", item, 14)
                    .unwrap(),
            )
        })
        .collect();
    assert_one_barrier(&db, &group, true).await;
    let authorized = db
        .authorize_direct_inline_objects("deployment", &authorizations, 14)
        .await;
    assert!(authorized.iter().all(Result::is_ok), "{authorized:?}");
    for record in &records {
        assert_eq!(&reload(&db, record).await, record);
    }

    // The destination record moves; a replay keeps the first condition. A
    // new original whose stale condition no longer holds is refused alone.
    record_copy(&db, head, "e", MOVED_ETAG).await;
    let retained = reload(&db, &records[0]).await;
    let mut stale_admission = admissions[0].clone();
    stale_admission.session_id = "inline-session-stale".into();
    stale_admission.intent.client_operation_id = "a".repeat(64);
    stale_admission.logical_fingerprint = stale_admission.fingerprint("deployment").unwrap();
    let stale = DirectInlineObjectRecord::authorized(
        stale_admission,
        REGISTRY_SCOPE.into(),
        records[0].conditions.clone(),
        15,
    )
    .unwrap();
    let replays = [
        DirectInlineAuthorization {
            record: &retained,
            retained: true,
            authority_statements: statements.clone(),
        },
        DirectInlineAuthorization {
            record: &stale,
            retained: false,
            authority_statements: statements.clone(),
        },
    ];
    let replayed = db
        .authorize_direct_inline_objects("deployment", &replays, 15)
        .await;
    assert!(replayed[0].is_ok(), "{replayed:?}");
    assert!(replayed[1].is_err());
    assert_eq!(
        reload(&db, &records[0]).await.condition(placement),
        Some(&DirectInlineCondition::Match {
            etag: OLD_ETAG.into()
        })
    );
    assert!(
        db.direct_inline_object("deployment", &stale.admission.session_id)
            .await
            .unwrap()
            .is_none()
    );

    // Commit three originals in one exclusive transaction. A fourth commit
    // carries a receipt for another declaration and is refused alone.
    let committing = &records[..3];
    let receipts: Vec<_> = committing
        .iter()
        .enumerate()
        .map(|(index, record)| vec![receipt(record, &format!("\"inline-etag-{index}\""))])
        .collect();
    let mut mismatched = receipt(&records[3], "\"inline-etag-3\"");
    mismatched.sha256 = "0".repeat(64);
    let mismatched = vec![mismatched];
    let mut commits: Vec<_> = committing
        .iter()
        .zip(&receipts)
        .map(|(record, receipts)| DirectInlineCommit {
            record,
            receipts,
            authority_statements: statements.clone(),
        })
        .collect();
    let mut group = Vec::new();
    for commit in &commits {
        group.push((
            commit.record.session_record(),
            db.direct_inline_commit_plan("deployment", commit, 16)
                .await
                .unwrap()
                .unwrap(),
        ));
    }
    assert_one_barrier(&db, &group, false).await;
    commits.push(DirectInlineCommit {
        record: &records[3],
        receipts: &mismatched,
        authority_statements: statements.clone(),
    });
    let committed = db
        .commit_direct_inline_objects("deployment", &commits, 16)
        .await;
    for result in &committed[..3] {
        assert!(result.is_ok(), "{result:?}");
    }
    assert!(committed[3].is_err());

    for (index, record) in committing.iter().enumerate() {
        let reloaded = reload(&db, record).await;
        assert_eq!(reloaded.state, DirectInlineState::Committed);
        assert_eq!(reloaded.receipts, receipts[index]);
        let (publication, object) = match &record.admission.intent.target {
            DirectUploadTarget::PublicationObject {
                publication_id,
                surface_object_id,
                ..
            } => (publication_id.clone(), surface_object_id.get() as i64),
            _ => panic!("publication target expected"),
        };
        assert_eq!(publication, PUBLICATION);
        let row = db
            .backend
            .query_opt(
                "SELECT state, etag, observed_hash, observed_size, provider_version,
                        direct_upload_session_id
                 FROM object_placements WHERE surface_object_id = ?1 AND placement_id = 2",
                &vals![object],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.get::<String>(0).unwrap(), "present");
        assert_eq!(
            row.get::<String>(1).unwrap(),
            format!("\"inline-etag-{index}\"")
        );
        assert_eq!(
            row.get::<String>(2).unwrap(),
            record.admission.intent.expected_sha256
        );
        assert_eq!(row.get::<i64>(3).unwrap(), 1);
        assert_eq!(
            row.get::<Option<String>>(4).unwrap(),
            receipts[index][0].provider_version
        );
        assert_eq!(row.get::<Option<String>>(5).unwrap(), None);
    }
    assert_eq!(
        reload(&db, &records[3]).await.state,
        DirectInlineState::Authorized
    );

    // A committed replay confirms identical receipts, even when they name a
    // re-signed permission, and refuses different ones.
    let committed_head = reload(&db, &records[0]).await;
    let mut resigned = receipts[0].clone();
    resigned[0].permission_digest = "6".repeat(64);
    let mut changed = receipts[0].clone();
    changed[0].final_etag = "\"another-etag\"".into();
    let replays = [
        DirectInlineCommit {
            record: &committed_head,
            receipts: &resigned,
            authority_statements: statements.clone(),
        },
        DirectInlineCommit {
            record: &committed_head,
            receipts: &changed,
            authority_statements: statements.clone(),
        },
    ];
    let replayed = db
        .commit_direct_inline_objects("deployment", &replays, 17)
        .await;
    assert!(replayed[0].is_ok(), "{replayed:?}");
    let conflict = replayed[1].as_ref().unwrap_err();
    assert_eq!(
        conflict
            .downcast_ref::<DirectUploadRefusal>()
            .map(|refusal| refusal.code),
        Some(DirectItemErrorCode::Conflict)
    );

    // A missing immutable dependency refuses authorization and commit.
    db.backend
        .execute(
            "UPDATE object_placements SET etag = NULL WHERE surface_object_id = ?1",
            &vals![leaf],
        )
        .await
        .unwrap();
    let held = reload(&db, &records[3]).await;
    let held_receipts = vec![receipt(&held, "\"inline-etag-3\"")];
    let pending = [DirectInlineCommit {
        record: &held,
        receipts: &held_receipts,
        authority_statements: statements.clone(),
    }];
    assert!(
        db.commit_direct_inline_objects("deployment", &pending, 18)
            .await[0]
            .is_err()
    );
    let reauthorize = [DirectInlineAuthorization {
        record: &held,
        retained: true,
        authority_statements: statements.clone(),
    }];
    assert!(
        db.authorize_direct_inline_objects("deployment", &reauthorize, 18)
            .await[0]
            .is_err()
    );

    // Restoring the dependency still refuses when a required placement is not
    // ready/complete/active, proving the hoisted IMMUTABLE_BARRIER check fails
    // closed.
    db.backend
        .execute(
            "UPDATE object_placements SET etag = 'positive-etag' WHERE surface_object_id = ?1",
            &vals![leaf],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "UPDATE surface_placement_observations SET state = 'degraded' WHERE placement_id = 2",
            &[],
        )
        .await
        .unwrap();
    assert!(
        db.commit_direct_inline_objects("deployment", &pending, 19)
            .await[0]
            .is_err()
    );
    assert!(
        db.authorize_direct_inline_objects("deployment", &reauthorize, 19)
            .await[0]
            .is_err()
    );

    // Restoring placement readiness lets the held original commit.
    db.backend
        .execute(
            "UPDATE surface_placement_observations SET state = 'ready' WHERE placement_id = 2",
            &[],
        )
        .await
        .unwrap();
    let restored = db
        .commit_direct_inline_objects("deployment", &pending, 19)
        .await;
    assert!(restored[0].is_ok(), "{restored:?}");
    assert_eq!(reload(&db, &held).await.state, DirectInlineState::Committed);
}
