//! Checks bounded plan reuse against actual SQL and current transaction fences.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use futures_util::future::join_all;

use super::*;
use crate::value::Value;

async fn database() -> Arc<Database> {
    let db = Database::open_in_memory().await.unwrap();
    db.backend
        .execute_batch(
            "CREATE TABLE plan_original (id INTEGER PRIMARY KEY, version INTEGER NOT NULL);
             INSERT INTO plan_original VALUES (1, 1);",
        )
        .await
        .unwrap();
    Arc::new(db)
}

async fn plan(db: &Arc<Database>, calls: &Arc<AtomicUsize>) -> Result<Arc<[CheckedStatement]>> {
    plan_for(db, "publication", calls).await
}

async fn plan_for(
    db: &Arc<Database>,
    publication: &str,
    calls: &Arc<AtomicUsize>,
) -> Result<Arc<[CheckedStatement]>> {
    let reader = db.detached_reader();
    let calls = Arc::clone(calls);
    publication_plan(db, publication, move || async move {
        calls.fetch_add(1, Ordering::SeqCst);
        tokio::task::yield_now().await;
        let version = reader
            .backend
            .query_opt("SELECT version FROM plan_original WHERE id = 1", &[])
            .await?
            .ok_or_else(|| anyhow::anyhow!("test original absent"))?
            .get::<i64>(0)?;
        Ok(vec![CheckedStatement::exact(
            "UPDATE plan_original SET version = version WHERE id = 1 AND version = ?1",
            vec![Value::Int(version)],
            1,
        )])
    })
    .await
}

fn backdate_ready_plan(db: &Database, age: std::time::Duration) {
    let selected = db.direct_dependency_plans.selected.lock().unwrap();
    let entry = selected.first().unwrap();
    let mut state = entry.statements.state.lock().unwrap();
    let statements = match &*state {
        PlanState::Ready(built) => Arc::clone(&built.statements),
        _ => panic!("expected ready plan"),
    };
    *state = PlanState::Ready(BuiltPlan {
        completed: tokio::time::Instant::now() - age,
        statements,
    });
}

#[tokio::test]
async fn concurrent_items_share_reads_but_each_transaction_rechecks_originals() {
    let db = database().await;
    let calls = Arc::new(AtomicUsize::new(0));

    Database::with_direct_dependency_plan_scope(async {
        let plans = join_all((0..14).map(|_| plan(&db, &calls))).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        for statements in &plans {
            db.backend
                .checked_batch(statements.as_ref().unwrap())
                .await
                .unwrap();
        }

        db.backend
            .execute("UPDATE plan_original SET version = 2 WHERE id = 1", &[])
            .await
            .unwrap();
        let retained = plan(&db, &calls).await.unwrap();
        assert!(db.backend.checked_batch(&retained).await.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    })
    .await;

    let retained = Database::with_direct_dependency_plan_scope(plan(&db, &calls))
        .await
        .unwrap();
    assert!(db.backend.checked_batch(&retained).await.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    db.invalidate_direct_dependency_plan();
    let rebuilt = Database::with_direct_dependency_plan_scope(plan(&db, &calls))
        .await
        .unwrap();
    db.backend.checked_batch(&rebuilt).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn concurrent_requests_share_one_build_and_expired_plans_rebuild() {
    let db = database().await;
    let calls = Arc::new(AtomicUsize::new(0));

    let plans =
        join_all((0..8).map(|_| Database::with_direct_dependency_plan_scope(plan(&db, &calls))))
            .await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    for statements in plans {
        db.backend
            .checked_batch(&statements.unwrap())
            .await
            .unwrap();
    }

    // Backdating past the former 30s window still reuses the 5-minute plan.
    backdate_ready_plan(&db, std::time::Duration::from_secs(60));
    Database::with_direct_dependency_plan_scope(plan(&db, &calls))
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Reaching the 300s completion TTL expires the cached plan and rebuilds it.
    backdate_ready_plan(&db, PLAN_TTL);
    Database::with_direct_dependency_plan_scope(plan(&db, &calls))
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn slow_plan_build_measures_ttl_from_completion_not_selection() {
    let db = database().await;
    let calls = Arc::new(AtomicUsize::new(0));
    let db_for_build = Arc::clone(&db);
    let calls_for_build = Arc::clone(&calls);

    Database::with_direct_dependency_plan_scope(publication_plan(
        &db,
        "publication",
        move || async move {
            calls_for_build.fetch_add(1, Ordering::SeqCst);
            // Simulate a build that started longer than PLAN_TTL ago before finishing.
            db_for_build
                .direct_dependency_plans
                .selected
                .lock()
                .unwrap()
                .first_mut()
                .unwrap()
                .started =
                tokio::time::Instant::now() - (PLAN_TTL + std::time::Duration::from_secs(5));
            Ok(vec![CheckedStatement::exact(
                "UPDATE plan_original SET version = version WHERE id = 1 AND version = 1",
                Vec::new(),
                1,
            )])
        },
    ))
    .await
    .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Because TTL is anchored to completion time rather than selection time,
    // the freshly completed plan is immediately reused instead of rebuilt.
    let reused = Database::with_direct_dependency_plan_scope(plan(&db, &calls))
        .await
        .unwrap();
    db.backend.checked_batch(&reused).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    db.invalidate_direct_dependency_plan();
    Database::with_direct_dependency_plan_scope(plan(&db, &calls))
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn interleaved_publications_share_independent_plans_and_evict_the_least_recent() {
    let db = database().await;
    let calls = Arc::new(AtomicUsize::new(0));
    for _ in 0..8 {
        let plans = join_all(["first", "second"].map(|publication| {
            Database::with_direct_dependency_plan_scope(plan_for(&db, publication, &calls))
        }))
        .await;
        for statements in plans {
            db.backend
                .checked_batch(&statements.unwrap())
                .await
                .unwrap();
        }
    }
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    Database::with_direct_dependency_plan_scope(plan_for(&db, "first", &calls))
        .await
        .unwrap();
    Database::with_direct_dependency_plan_scope(plan_for(&db, "third", &calls))
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    Database::with_direct_dependency_plan_scope(plan_for(&db, "first", &calls))
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    Database::with_direct_dependency_plan_scope(plan_for(&db, "second", &calls))
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn targeted_invalidation_only_evicts_named_publication() {
    let db = database().await;
    let calls = Arc::new(AtomicUsize::new(0));

    Database::with_direct_dependency_plan_scope(plan_for(&db, "first", &calls))
        .await
        .unwrap();
    Database::with_direct_dependency_plan_scope(plan_for(&db, "second", &calls))
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    db.invalidate_direct_dependency_plan_for("first");

    // "second" stays cached while "first" rebuilds cleanly.
    Database::with_direct_dependency_plan_scope(plan_for(&db, "second", &calls))
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    Database::with_direct_dependency_plan_scope(plan_for(&db, "first", &calls))
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn failed_builds_are_not_retained_as_successful_plans() {
    let db = database().await;
    let calls = Arc::new(AtomicUsize::new(0));
    let failed = Database::with_direct_dependency_plan_scope(publication_plan(
        &db,
        "publication",
        || async { anyhow::bail!("original unavailable") },
    ))
    .await;
    assert!(failed.is_err());

    Database::with_direct_dependency_plan_scope(plan(&db, &calls))
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn same_scope_retry_after_failed_build_stays_tracked_and_invalidatable() {
    let db = database().await;
    let calls = Arc::new(AtomicUsize::new(0));

    Database::with_direct_dependency_plan_scope(async {
        let failed = publication_plan(&db, "publication", || async {
            anyhow::bail!("transient failure")
        })
        .await;
        assert!(failed.is_err());

        // Retrying inside the same request scope must re-select a tracked cell
        // in `PublicationPlanCache` rather than spawning on the evicted cell.
        let built = plan(&db, &calls).await.unwrap();
        db.backend.checked_batch(&built).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Another request scope reuses that tracked cell.
        let shared = Database::with_direct_dependency_plan_scope(plan(&db, &calls))
            .await
            .unwrap();
        db.backend.checked_batch(&shared).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Invalidating the database plan cache cleanly invalidates the retried
        // cell so a subsequent call in the same scope rebuilds.
        db.invalidate_direct_dependency_plan();
        let rebuilt = plan(&db, &calls).await.unwrap();
        db.backend.checked_batch(&rebuilt).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    })
    .await;
}

#[tokio::test]
async fn invalidated_cell_triggers_fresh_reselection_without_orphaning() {
    let db = database().await;
    let calls = Arc::new(AtomicUsize::new(0));
    let stale = db.direct_dependency_plans.select("publication");
    stale.invalidate();

    let mut builder = Some(|| async { Ok(Vec::new()) });
    let outcome =
        acquire_plan_cell(&stale, &db.direct_dependency_plans.selected, &mut builder).unwrap();
    assert!(matches!(outcome, CellAcquisition::Invalidated));
    assert!(builder.is_some());

    // Subsequent scoped call re-selects a fresh tracked cell and builds cleanly.
    let built = Database::with_direct_dependency_plan_scope(plan(&db, &calls))
        .await
        .unwrap();
    db.backend.checked_batch(&built).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn cancelling_first_caller_mid_build_still_populates_cache_for_next_caller() {
    let db = database().await;
    let calls = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let finished = Arc::new(tokio::sync::Notify::new());

    let reader = db.detached_reader();
    let calls_first = Arc::clone(&calls);
    let started_first = Arc::clone(&started);
    let release_first = Arc::clone(&release);
    let finished_first = Arc::clone(&finished);

    let first_caller = tokio::spawn({
        let db = Arc::clone(&db);
        async move {
            Database::with_direct_dependency_plan_scope(publication_plan(
                &db,
                "publication",
                move || async move {
                    calls_first.fetch_add(1, Ordering::SeqCst);
                    started_first.notify_one();
                    release_first.notified().await;
                    let version = reader
                        .backend
                        .query_opt("SELECT version FROM plan_original WHERE id = 1", &[])
                        .await?
                        .ok_or_else(|| anyhow::anyhow!("test original absent"))?
                        .get::<i64>(0)?;
                    let statements = vec![CheckedStatement::exact(
                        "UPDATE plan_original SET version = version WHERE id = 1 AND version = ?1",
                        vec![Value::Int(version)],
                        1,
                    )];
                    finished_first.notify_one();
                    Ok(statements)
                },
            ))
            .await
        }
    });

    // Wait until the detached build is running, then drop/cancel the first
    // caller (mirroring `before_inline_deadline` dropping the request future).
    started.notified().await;
    first_caller.abort();
    assert!(first_caller.await.unwrap_err().is_cancelled());

    // A second caller arriving while the detached build is still running
    // coalesces on it rather than starting a second build.
    let second_caller = tokio::spawn({
        let db = Arc::clone(&db);
        let calls = Arc::clone(&calls);
        async move {
            Database::with_direct_dependency_plan_scope(plan(&db, &calls))
                .await
                .unwrap()
        }
    });
    tokio::task::yield_now().await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Releasing the detached build satisfies the coalesced second caller and
    // leaves the finished plan cached for a third caller.
    release.notify_one();
    finished.notified().await;
    let second_plan = second_caller.await.unwrap();
    db.backend.checked_batch(&second_plan).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let third_plan = Database::with_direct_dependency_plan_scope(plan(&db, &calls))
        .await
        .unwrap();
    db.backend.checked_batch(&third_plan).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn invalidation_aborts_in_flight_build_and_allows_fresh_rebuild() {
    let db = database().await;
    let calls = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());

    let calls_first = Arc::clone(&calls);
    let started_first = Arc::clone(&started);
    let release_first = Arc::clone(&release);

    let waiter = tokio::spawn({
        let db = Arc::clone(&db);
        async move {
            Database::with_direct_dependency_plan_scope(publication_plan(
                &db,
                "publication",
                move || async move {
                    calls_first.fetch_add(1, Ordering::SeqCst);
                    started_first.notify_one();
                    release_first.notified().await;
                    Ok(vec![CheckedStatement::exact(
                        "UPDATE plan_original SET version = version WHERE id = 1 AND version = 999",
                        Vec::new(),
                        1,
                    )])
                },
            ))
            .await
        }
    });

    started.notified().await;
    db.invalidate_direct_dependency_plan();
    assert!(waiter.await.unwrap().is_err());

    let fresh = Database::with_direct_dependency_plan_scope(plan(&db, &calls))
        .await
        .unwrap();
    db.backend.checked_batch(&fresh).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn different_database_handles_and_unscoped_calls_do_not_share_a_plan() {
    let first = database().await;
    let second = database().await;
    let calls = Arc::new(AtomicUsize::new(0));

    Database::with_direct_dependency_plan_scope(async {
        plan(&first, &calls).await.unwrap();
        plan(&first, &calls).await.unwrap();
        plan(&second, &calls).await.unwrap();
        plan(&second, &calls).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    })
    .await;

    plan(&first, &calls).await.unwrap();
    plan(&first, &calls).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 5);
}
