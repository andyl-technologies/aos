//! Grouped pointer baselines and commits under one publication pointer barrier.
//!
//! Several pointer originals of one publication share each transaction: the
//! barrier fence and the immutable dependency locks appear once, an
//! ineligible original falls back alone without refusing its neighbors, and
//! the barrier still refuses when an immutable dependency stops qualifying.

use super::*;

const PUBLICATION: &str = "direct-concurrent-publication";

/// Pointer keys and the hash digit each declares. The last original admits
/// a different hash than its declaration, so its target commit is ineligible.
const POINTERS: [(&str, &str); 4] = [
    ("HEAD", "e"),
    ("refs/heads/main", "7"),
    ("refs/heads/next", "8"),
    ("refs/heads/stale", "9"),
];

#[tokio::test]
async fn direct_pointer_groups_share_one_barrier_on_sqlite() {
    grouped_pointer_contract(None).await;
}

#[tokio::test]
async fn direct_pointer_groups_share_one_barrier_on_postgres() {
    let Ok(url) = std::env::var("AOS_HUB_DIRECT_POINTER_TEST_PG_URL") else {
        return;
    };
    grouped_pointer_contract(Some(url)).await;
}

/// Admits and stages one session per pointer of a writing-pointers publication.
async fn pointer_originals(db: &Database) -> (i64, Vec<StagedPublication>) {
    let cache = external_original(db).await;
    let leaf = publication_with_pointers(db, &POINTERS).await;
    let mut staged = Vec::new();
    for (index, (path, digit)) in POINTERS.iter().enumerate() {
        let object = db
            .surface_object_named(SurfaceTarget::Registry(1), path)
            .await
            .unwrap()
            .unwrap()
            .id;
        let session_id = format!("pointer-session-{index}");
        let sha256 = if index + 1 == POINTERS.len() {
            "f".repeat(64)
        } else {
            digit.repeat(64)
        };
        let record = admit_publication_object(
            db,
            &cache,
            PublicationObject {
                object,
                path,
                sha256,
                session_id: &session_id,
                operation_id: (index + 1).to_string().repeat(64),
            },
        )
        .await;
        staged.push(stage_publication_original(db, &record).await);
    }
    (leaf, staged)
}

/// Builds the authority statements Native supplies for a pointer original.
async fn pointer_authority(
    db: &Database,
    claims: &Claims,
    record: &DirectUploadSessionRecord,
) -> Vec<CheckedStatement> {
    let mut statements = db
        .direct_iam_statements(
            claims,
            &record.owner_scope_key,
            Permission::RegistryConfigure,
            14,
        )
        .await
        .unwrap();
    statements.push(Database::direct_publication_phase_fence(PUBLICATION, true).unwrap());
    statements
}

async fn reload(db: &Database, record: &DirectUploadSessionRecord) -> DirectUploadSessionRecord {
    db.direct_upload_session("deployment", &record.admission.session_id)
        .await
        .unwrap()
        .unwrap()
}

fn occurrences(plan: &[CheckedStatement], sql: &str) -> usize {
    plan.iter()
        .filter(|statement| statement.statement.sql == sql)
        .count()
}

async fn grouped_pointer_contract(postgres_url: Option<String>) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("pointers.sqlite");
    let db = open_publication_database(&path, postgres_url.as_deref()).await;
    let (leaf, staged) = pointer_originals(&db).await;
    let claims = claims(&db, &staged[0].record).await;
    let mut authority = Vec::new();
    for item in &staged {
        authority.push(pointer_authority(&db, &claims, &item.record).await);
    }

    // One shared plan carries the barrier and each dependency lock once.
    let group: Vec<_> = staged
        .iter()
        .zip(&authority)
        .map(|(item, statements)| (&item.record, statements.clone()))
        .collect();
    let plan = db.direct_group_plan(&group, true).await.unwrap();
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

    // The last original's baselines were retained concurrently by another
    // request, so its stale plan conflicts. The group falls back and only
    // that original is refused.
    let last = staged.len() - 1;
    db.retain_direct_baselines(
        "deployment",
        &staged[last].record,
        std::slice::from_ref(&staged[last].baseline),
        authority[last].clone(),
        Vec::new(),
        13,
    )
    .await
    .unwrap();
    let retentions: Vec<_> = staged
        .iter()
        .zip(&authority)
        .map(|(item, statements)| DirectBaselineRetention {
            record: &item.record,
            evidence: std::slice::from_ref(&item.baseline),
            authority_statements: statements.clone(),
            activation_statements: Vec::new(),
        })
        .collect();
    let results = db
        .retain_direct_baselines_grouped("deployment", &retentions, 14)
        .await;
    assert_eq!(results.len(), staged.len());
    for result in &results[..last] {
        assert!(result.is_ok(), "{result:?}");
    }
    assert!(results[last].is_err());
    let mut records = Vec::new();
    for item in &staged {
        let record = reload(&db, &item.record).await;
        assert_eq!(record.baselines, vec![item.baseline.clone()]);
        records.push(record);
    }

    // Exact replays of every retained original confirm together.
    let replays: Vec<_> = records
        .iter()
        .zip(&staged)
        .zip(&authority)
        .map(|((record, item), statements)| DirectBaselineRetention {
            record,
            evidence: std::slice::from_ref(&item.baseline),
            authority_statements: statements.clone(),
            activation_statements: Vec::new(),
        })
        .collect();
    let replayed = db
        .retain_direct_baselines_grouped("deployment", &replays, 14)
        .await;
    assert!(replayed.iter().all(Result::is_ok), "{replayed:?}");

    // Grouped target commits: the last original declares another hash, so
    // its presence write is ineligible; its neighbors still commit.
    let mut statements = Vec::new();
    for (record, item) in records.iter().zip(&staged) {
        let mut target = vec![
            Database::direct_placement_fence(&record.admission.placements[0]).unwrap(),
            Database::direct_publication_phase_fence(PUBLICATION, true).unwrap(),
        ];
        target.extend(
            db.direct_publication_presence_statements(record, &item.evidence, "deployment", 15)
                .await
                .unwrap(),
        );
        statements.push(target);
    }
    let guards: Vec<_> = staged.iter().map(|item| vec![item.guard.clone()]).collect();
    let commits: Vec<_> = records
        .iter()
        .zip(&staged)
        .zip(&guards)
        .zip(&statements)
        .map(|(((record, item), guards), statements)| DirectCommit {
            record,
            evidence: &item.evidence,
            final_guards: guards,
            target_statements: statements.clone(),
        })
        .collect();
    let committed = db.commit_direct_uploads("deployment", &commits, 15).await;
    for result in &committed[..last] {
        assert!(result.is_ok(), "{result:?}");
    }
    assert!(committed[last].is_err());
    for (index, record) in records.iter().enumerate() {
        let expected = if index == last {
            DirectSessionState::StagedVerified
        } else {
            DirectSessionState::Committed
        };
        assert_eq!(reload(&db, record).await.state, expected);
    }

    // The barrier still refuses once an immutable copy stops qualifying,
    // even though every dependency lock still finds its rows.
    db.backend
        .execute(
            "UPDATE object_placements SET etag = NULL WHERE surface_object_id = ?1",
            &vals![leaf],
        )
        .await
        .unwrap();
    let pending = [DirectBaselineRetention {
        record: &records[last],
        evidence: std::slice::from_ref(&staged[last].baseline),
        authority_statements: authority[last].clone(),
        activation_statements: Vec::new(),
    }];
    let refused = db
        .retain_direct_baselines_grouped("deployment", &pending, 16)
        .await;
    assert!(refused[0].is_err());
    db.backend
        .execute(
            "UPDATE object_placements SET etag = 'positive-etag' WHERE surface_object_id = ?1",
            &vals![leaf],
        )
        .await
        .unwrap();
    let restored = db
        .retain_direct_baselines_grouped("deployment", &pending, 16)
        .await;
    assert!(restored[0].is_ok(), "{restored:?}");
}
