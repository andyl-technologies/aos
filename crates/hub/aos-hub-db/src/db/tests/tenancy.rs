//! Tenancy regression cases and contract checks.

use super::*;

#[tokio::test]
async fn planned_project_create_and_delete_emit_one_atomic_history_chain() {
    let db = Database::open_in_memory().await.unwrap();
    let org = db.create_org("acme", "Acme").await.unwrap();
    let create_id = uuid::Uuid::new_v4().to_string();
    let project_id = db
        .create_project_from_plan(
            org,
            "infra",
            "Infrastructure",
            &create_id,
            "user",
            Some(7),
            "owner@acme.test",
        )
        .await
        .unwrap();
    let project = db.project_by_path(org, "infra").await.unwrap().unwrap();
    assert_eq!(project.id, project_id);
    assert_eq!(project.resource_version, 1);
    assert_eq!(db.list_revisions(&create_id).await.unwrap().len(), 1);

    let stale_delete = uuid::Uuid::new_v4().to_string();
    assert!(
        !db.delete_project_at_version(
            org,
            project_id,
            2,
            &stale_delete,
            "user",
            Some(7),
            "owner@acme.test",
        )
        .await
        .unwrap()
    );
    assert!(db.changeset(&stale_delete).await.unwrap().is_none());

    let delete_id = uuid::Uuid::new_v4().to_string();
    assert!(
        db.delete_project_at_version(
            org,
            project_id,
            1,
            &delete_id,
            "user",
            Some(7),
            "owner@acme.test",
        )
        .await
        .unwrap()
    );
    assert!(db.project_by_path(org, "infra").await.unwrap().is_none());
    assert_eq!(db.list_revisions(&delete_id).await.unwrap().len(), 1);
    assert_eq!(db.materialize_topology_events().await.unwrap(), 2);
    assert_eq!(db.materialize_topology_events().await.unwrap(), 0);
    let audit = db.list_audit(&project.scope_key).await.unwrap();
    assert_eq!(audit.len(), 2);
    assert!(audit.iter().any(|entry| entry.action == "project.created"));
    assert!(audit.iter().any(|entry| entry.action == "project.deleted"));
}

#[tokio::test]
async fn concurrent_owner_revokes_preserve_one_owner() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("hub.db");
    let setup = Database::open(&path).await.unwrap();
    let org_id = setup.create_org("parallel", "Parallel").await.unwrap();
    let scope = setup.org_by_id(org_id).await.unwrap().unwrap().stable_id;
    let alice = setup
        .create_user("alice@parallel.test", None)
        .await
        .unwrap();
    let bob = setup.create_user("bob@parallel.test", None).await.unwrap();
    setup
        .grant_membership("user", alice, &scope, "owner")
        .await
        .unwrap();
    setup
        .grant_membership("user", bob, &scope, "owner")
        .await
        .unwrap();
    drop(setup);

    let left = Database::open(&path).await.unwrap();
    let right = Database::open(&path).await.unwrap();
    let (left_result, right_result) = tokio::join!(
        left.revoke_membership_owner_safe("user", alice, &scope),
        right.revoke_membership_owner_safe("user", bob, &scope),
    );
    assert_ne!(
        (left_result.is_ok(), right_result.is_ok()),
        (true, true),
        "both concurrent owner revokes succeeded"
    );
    let check = Database::open(&path).await.unwrap();
    assert_eq!(owner_count(&check, &scope).await, 1);
}

#[tokio::test]
async fn deleted_co_owner_cannot_mask_the_last_live_human_owner() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("live-owner", "Live Owner").await.unwrap();
    let scope = db.org_by_id(org_id).await.unwrap().unwrap().stable_id;
    let deleted = db.create_user("deleted@owner.test", None).await.unwrap();
    let remaining = db.create_user("remaining@owner.test", None).await.unwrap();
    db.grant_membership("user", deleted, &scope, "owner")
        .await
        .unwrap();
    db.grant_membership("user", remaining, &scope, "owner")
        .await
        .unwrap();
    db.backend
        .execute(
            "UPDATE users SET deleted_at = ?2 WHERE id = ?1",
            &vals![deleted, unix_now()],
        )
        .await
        .unwrap();

    assert!(db.delete_user(remaining).await.is_err());
    assert!(
        db.revoke_membership("user", remaining, &scope)
            .await
            .is_err()
    );
    assert_eq!(owner_count(&db, &scope).await, 1);
}

#[tokio::test]
async fn reserve_org_usage_is_atomic_and_charges_deltas() {
    let db = Database::open_in_memory().await.unwrap();
    let org = db.create_org("acme", "Acme").await.unwrap();
    db.set_org_quota(
        org,
        &OrgQuota {
            max_bytes: Some(100),
            max_objects: Some(2),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // First reservation of 60 bytes / 1 object fits and is recorded.
    assert!(db.reserve_org_usage(org, 60, 1).await.unwrap());
    assert_eq!(db.org_usage(org).await.unwrap().used_bytes, 60);
    assert_eq!(db.org_usage(org).await.unwrap().object_count, 1);

    // A second reservation that would push past the byte cap (60+50 > 100)
    // is rejected and leaves usage untouched — the check-and-reserve is one
    // step, so it cannot be raced through.
    assert!(!db.reserve_org_usage(org, 50, 1).await.unwrap());
    assert_eq!(db.org_usage(org).await.unwrap().used_bytes, 60);
    assert_eq!(db.org_usage(org).await.unwrap().object_count, 1);

    // A reservation that fits the byte cap but exceeds the object cap is
    // rejected too (object_count 1 + 2 > 2).
    assert!(!db.reserve_org_usage(org, 10, 2).await.unwrap());
    assert_eq!(db.org_usage(org).await.unwrap().object_count, 1);

    // 40 more bytes lands exactly at the cap and a 2nd object.
    assert!(db.reserve_org_usage(org, 40, 1).await.unwrap());
    assert_eq!(db.org_usage(org).await.unwrap().used_bytes, 100);
    assert_eq!(db.org_usage(org).await.unwrap().object_count, 2);

    // A shrinking overwrite charges a negative delta and frees room; usage
    // never goes below zero.
    assert!(db.reserve_org_usage(org, -30, 0).await.unwrap());
    assert_eq!(db.org_usage(org).await.unwrap().used_bytes, 70);
    assert!(db.reserve_org_usage(org, -1_000, -10).await.unwrap());
    assert_eq!(db.org_usage(org).await.unwrap().used_bytes, 0);
    assert_eq!(db.org_usage(org).await.unwrap().object_count, 0);
}

#[tokio::test]
async fn purge_is_no_op_for_org_restored_in_window() {
    let db = Database::open_in_memory().await.unwrap();
    let org = db.create_org("acme", "Acme").await.unwrap();
    db.register_owned(org, "acme/cdn").await;
    // Soft-delete with a zero grace window so the org is purgeable now.
    db.soft_delete_org(org, 0).await.unwrap();
    let purgeable = db.list_purgeable_orgs(unix_now()).await.unwrap();
    assert_eq!(purgeable.len(), 1);

    // The admin restores it before the purge job reaches the delete.
    assert!(db.restore_org(org).await.unwrap());

    // The purge delete is now a no-op: it returns `Ok(false)` and the
    // org — and everything it owns — survives.
    assert!(!db.hard_purge_org(org, unix_now()).await.unwrap());
    assert!(db.org_by_slug("acme").await.unwrap().is_some());
    assert!(db.org_is_active(org).await.unwrap());
    assert_eq!(db.list_registries().await.unwrap().len(), 1);
}

#[tokio::test]
async fn sole_owner_delete_blocked_then_transfer_succeeds() {
    use aos_hub_model::domain::Permission;
    use aos_hub_model::domain::Principal;
    use aos_hub_model::domain::Role;
    let db = Database::open_in_memory().await.unwrap();
    let org = db.create_org("acme", "Acme").await.unwrap();
    let org_scope = db.org_by_id(org).await.unwrap().unwrap().stable_id;
    let alice = db.create_user("alice@acme.com", None).await.unwrap();
    let bob = db.create_user("bob@acme.com", None).await.unwrap();
    db.grant_membership("user", alice, &org_scope, "owner")
        .await
        .unwrap();
    // Alice has a token + a session, to confirm they deaden on deletion.
    let (token_id, secret) = db
        .create_token(
            Principal::user(alice),
            &org_scope,
            &[Permission::Read],
            None,
            None,
        )
        .await
        .unwrap();
    let session = db.create_session(alice, 3600, 1).await.unwrap();

    // Alice is the sole owner: deletion is blocked.
    assert_eq!(
        db.sole_owned_orgs(alice).await.unwrap(),
        vec!["acme".to_string()]
    );
    assert!(db.delete_user(alice).await.is_err());
    // The token and session are untouched by the failed delete.
    assert!(db.validate_token(&secret).await.unwrap().is_some());
    assert!(db.validate_session(&session).await.unwrap().is_some());

    assert!(
        db.transfer_org_ownership(org, alice, i64::MAX)
            .await
            .is_err()
    );
    assert_eq!(db.sole_owned_orgs(alice).await.unwrap(), vec!["acme"]);

    // Transfer ownership to Bob, then Alice is deletable.
    db.transfer_org_ownership(org, alice, bob).await.unwrap();
    assert!(db.sole_owned_orgs(alice).await.unwrap().is_empty());
    assert!(db.delete_user(alice).await.unwrap());
    // Alice's credentials deaden immediately.
    assert!(db.validate_token(&secret).await.unwrap().is_none());
    assert!(db.validate_session(&session).await.unwrap().is_none());
    assert!(db.user_email(alice).await.unwrap().is_none());
    let _ = token_id;
    // Bob now owns acme.
    let grants = db.effective_scopes(Principal::user(bob)).await.unwrap();
    assert!(
        grants
            .iter()
            .any(|(s, r)| s.as_str() == org_scope && *r == Role::Owner)
    );
}

#[tokio::test]
async fn create_org_backstop_rejects_non_segment_slugs() {
    // CR-2 persistence backstop: even if a caller bypasses the RPC/console
    // validator, the db refuses to write an org slug that is not a single
    // path segment, so it can never normalize into an ancestor scope.
    let db = Database::open_in_memory().await.unwrap();
    for bad in ["/", "/victimorg", "foo/bar", "foo ", "Acme", ""] {
        assert!(
            db.create_org(bad, "Name").await.is_err(),
            "create_org should reject slug {bad:?}"
        );
        assert!(db.org_by_slug(bad).await.unwrap().is_none());
    }
    // A normal single-segment slug still succeeds.
    assert!(db.create_org("acme", "Acme").await.is_ok());
    assert_eq!(db.org_by_slug("acme").await.unwrap().unwrap().slug, "acme");
}

#[tokio::test]
async fn create_org_initializes_quota_usage() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("usage", "Usage").await.unwrap();

    let usage = db.org_usage(org_id).await.unwrap();
    assert_eq!(usage.used_bytes, 0);
    assert_eq!(usage.object_count, 0);
    assert!(
        db.reserve_org_usage(org_id, 1, 1).await.unwrap(),
        "the initialized row accepts an atomic reservation"
    );
}

#[tokio::test]
async fn create_org_from_plan_atomically_grants_founder_owner_and_rolls_back_if_deleted() {
    use aos_hub_model::domain::{Principal, Role};

    let db = Database::open_in_memory().await.unwrap();
    let founder = db.create_user("founder@acme.test", None).await.unwrap();

    let org_id = db
        .create_org_from_plan("atomic-org", "Atomic Org", "plan-atomic-1", Some(founder))
        .await
        .unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    let grants = db.effective_scopes(Principal::user(founder)).await.unwrap();
    assert!(
        grants
            .iter()
            .any(|(scope, role)| scope.as_str() == org.stable_id && *role == Role::Owner),
        "founder must receive owner membership atomically on org creation"
    );

    // If the founding user is deleted or absent, the entire batch rolls back
    // and no ownerless organization is persisted.
    let deleted_user = db.create_user("deleted@acme.test", None).await.unwrap();
    assert!(db.delete_user(deleted_user).await.unwrap());
    assert!(db
        .create_org_from_plan(
            "ghost-org",
            "Ghost Org",
            "plan-atomic-2",
            Some(deleted_user),
        )
        .await
        .is_err());
    assert!(
        db.org_by_slug_including_deleted("ghost-org")
            .await
            .unwrap()
            .is_none(),
        "failed founder grant must roll back org creation"
    );
}

#[tokio::test]
async fn soft_deleted_org_blocks_sole_owner_deletion_until_purged() {
    let db = Database::open_in_memory().await.unwrap();
    let alice = db.create_user("alice@softdel.test", None).await.unwrap();
    let org_id = db
        .create_org_from_plan("softdel-org", "Softdel Org", "plan-softdel", Some(alice))
        .await
        .unwrap();
    let scope = db.org_by_id(org_id).await.unwrap().unwrap().stable_id;

    // Soft-delete the org with zero grace so it is still restorable until purged.
    assert!(db.soft_delete_org(org_id, 0).await.unwrap());

    // Alice is still sole owner while the org remains restorable.
    assert_eq!(
        db.sole_owned_orgs(alice).await.unwrap(),
        vec!["softdel-org".to_string()]
    );
    assert!(
        db.delete_user(alice).await.is_err(),
        "deleting a soft-deleted org's sole owner must be refused"
    );

    // Restoring the org preserves Alice as its live human owner.
    assert!(db.restore_org(org_id).await.unwrap());
    assert_eq!(owner_count(&db, &scope).await, 1);

    // After soft-deleting and hard-purging the org, Alice can be deleted.
    assert!(db.soft_delete_org(org_id, 0).await.unwrap());
    assert!(db.hard_purge_org(org_id, unix_now()).await.unwrap());
    assert!(db.sole_owned_orgs(alice).await.unwrap().is_empty());
    assert!(db.delete_user(alice).await.unwrap());
}

#[tokio::test]
async fn owner_guard_version_bumps_on_upsert_soft_delete_and_restore() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("guard-bump", "Guard Bump").await.unwrap();
    let scope = db.org_by_id(org_id).await.unwrap().unwrap().stable_id;
    let alice = db.create_user("alice@guard.test", None).await.unwrap();

    async fn version_of(db: &Database, scope: &str) -> i64 {
        db.scope_guard_versions(scope)
            .await
            .unwrap()
            .into_iter()
            .find(|(key, _)| key == scope)
            .unwrap()
            .1
    }

    let v0 = version_of(&db, &scope).await;

    // Granting 'owner' routes through `upsert_live_membership_role`.
    db.grant_membership("user", alice, &scope, "owner")
        .await
        .unwrap();
    let v1 = version_of(&db, &scope).await;
    assert!(
        v1 > v0,
        "upsert_live_membership_role must bump owner_guard_version"
    );

    assert!(db.soft_delete_org(org_id, 3_600).await.unwrap());
    let v2 = version_of(&db, &scope).await;
    assert!(v2 > v1, "soft_delete_org must bump owner_guard_version");

    assert!(db.restore_org(org_id).await.unwrap());
    let v3 = version_of(&db, &scope).await;
    assert!(v3 > v2, "restore_org must bump owner_guard_version");

    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    assert!(db
        .soft_delete_org_at_version(org_id, 3_600, org.resource_version, "plan-soft-delete")
        .await
        .unwrap());
    let v4 = version_of(&db, &scope).await;
    assert!(
        v4 > v3,
        "soft_delete_org_at_version must bump owner_guard_version"
    );
}

#[tokio::test]
async fn create_org_from_plan_for_owner_enforces_owner_cap_atomically() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("org-cap-atomic.sqlite");
    let db = Database::open(&path).await.unwrap();
    let user_id = db.create_user("cap-user@example.test", None).await.unwrap();

    let (r1, r2, r3, r4) = tokio::join!(
        db.create_org_from_plan_for_owner("cap-org-1", "Org 1", "plan:1", Some(user_id), Some(2)),
        db.create_org_from_plan_for_owner("cap-org-2", "Org 2", "plan:2", Some(user_id), Some(2)),
        db.create_org_from_plan_for_owner("cap-org-3", "Org 3", "plan:3", Some(user_id), Some(2)),
        db.create_org_from_plan_for_owner("cap-org-4", "Org 4", "plan:4", Some(user_id), Some(2)),
    );
    let results = [r1, r2, r3, r4];
    let successes = results.iter().filter(|res| res.is_ok()).count();
    let cap_errors = results
        .iter()
        .filter(|res| {
            res.as_ref()
                .err()
                .and_then(|err| err.downcast_ref::<OrgOwnerLimitExceeded>())
                .is_some()
        })
        .count();
    assert_eq!(successes, 2);
    assert_eq!(cap_errors, 2);
    assert_eq!(db.count_user_owned_orgs(user_id).await.unwrap(), 2);
}

#[tokio::test]
async fn create_managed_registry_enforces_org_registry_quota_atomically() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("reg-cap-atomic.sqlite");
    let db = Database::open(&path).await.unwrap();
    let org_id = db.create_org("reg-cap-org", "Reg Cap Org").await.unwrap();
    db.set_org_quota(
        org_id,
        &OrgQuota {
            max_bytes: None,
            max_objects: None,
            max_registries: Some(2),
            max_tokens: None,
        },
    )
    .await
    .unwrap();

    let (r1, r2, r3, r4) = tokio::join!(
        db.create_managed_registry(org_id, "", "reg-1", "private", &[], false),
        db.create_managed_registry(org_id, "", "reg-2", "private", &[], false),
        db.create_managed_registry(org_id, "", "reg-3", "private", &[], false),
        db.create_managed_registry(org_id, "", "reg-4", "private", &[], false),
    );
    let results = [r1, r2, r3, r4];
    let successes = results.iter().filter(|res| res.is_ok()).count();
    let quota_errors = results
        .iter()
        .filter(|res| {
            res.as_ref()
                .err()
                .is_some_and(|err| format!("{err:#}").contains("org registry quota of 2 reached"))
        })
        .count();
    assert_eq!(successes, 2);
    assert_eq!(quota_errors, 2);
    assert_eq!(db.org_registry_count(org_id).await.unwrap(), 2);
}
