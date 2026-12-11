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
    let owner = db.create_user("owner@acme.com", None).await.unwrap();
    let org = db
        .create_org_with_owner("acme", "Acme", owner)
        .await
        .unwrap();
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
    assert!(
        db.create_org_from_plan(
            "ghost-org",
            "Ghost Org",
            "plan-atomic-2",
            Some(deleted_user),
        )
        .await
        .is_err()
    );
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
    assert!(
        db.soft_delete_org_at_version(org_id, 3_600, org.resource_version, "plan-soft-delete")
            .await
            .unwrap()
    );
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

#[tokio::test]
async fn restore_org_requires_live_human_owner() {
    let db = Database::open_in_memory().await.unwrap();
    let org = db.create_org("ownerless", "Ownerless").await.unwrap();
    let org_scope = db.org_by_id(org).await.unwrap().unwrap().stable_id;
    let sa = db.create_service_account(org, "bot").await.unwrap();
    db.grant_membership("service_account", sa, &org_scope, "owner")
        .await
        .unwrap();
    assert!(db.soft_delete_org(org, 3_600).await.unwrap());

    // Service-account-only ownership does not satisfy `IAM-6`: restore refuses.
    assert!(!db.restore_org(org).await.unwrap());
    assert!(!db.org_is_active(org).await.unwrap());

    // Adding a live human owner allows restore to succeed.
    let human = db.create_user("owner@ownerless.test", None).await.unwrap();
    db.backend
        .execute(
            "INSERT INTO memberships (principal_kind, principal_id, scope_key, role, created_at)
             VALUES ('user', ?1, ?2, 'owner', 1)",
            &vals![human, org_scope],
        )
        .await
        .unwrap();
    assert!(db.restore_org(org).await.unwrap());
    assert!(db.org_is_active(org).await.unwrap());
}

#[tokio::test]
async fn create_org_from_plan_for_owner_rejects_ownerless_creation() {
    let db = Database::open_in_memory().await.unwrap();
    let err = db
        .create_org_from_plan_for_owner("no-owner", "No Owner", "plan-no-owner", None, None)
        .await
        .expect_err("plan-based org creation must require a human owner");
    assert!(format!("{err:#}").contains("human owner"));
}

#[tokio::test]
async fn hard_purge_org_bumps_owner_guard_version_on_external_service_account_scopes() {
    let db = Database::open_in_memory().await.unwrap();
    let owner_a = db.create_user("a@purge.test", None).await.unwrap();
    let owner_b = db.create_user("b@purge.test", None).await.unwrap();
    let org_a = db
        .create_org_with_owner("purge-a", "Purge A", owner_a)
        .await
        .unwrap();
    let org_b = db
        .create_org_with_owner("purge-b", "Purge B", owner_b)
        .await
        .unwrap();
    let scope_b = db.org_by_id(org_b).await.unwrap().unwrap().stable_id;
    let sa_a = db.create_service_account(org_a, "cross-bot").await.unwrap();
    db.grant_membership("service_account", sa_a, &scope_b, "viewer")
        .await
        .unwrap();

    let version_before = db
        .scope_guard_versions(&scope_b)
        .await
        .unwrap()
        .into_iter()
        .find(|(k, _)| k == &scope_b)
        .unwrap()
        .1;

    assert!(db.soft_delete_org(org_a, 0).await.unwrap());
    assert!(db.hard_purge_org(org_a, unix_now()).await.unwrap());

    let version_after = db
        .scope_guard_versions(&scope_b)
        .await
        .unwrap()
        .into_iter()
        .find(|(k, _)| k == &scope_b)
        .unwrap()
        .1;
    assert!(
        version_after > version_before,
        "hard_purge_org must bump owner_guard_version on external scopes held by purged service accounts"
    );
    assert!(
        db.membership_snapshot("service_account", sa_a, &scope_b)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn non_creation_owner_grants_enforce_max_orgs_per_owner() {
    use aos_hub_model::domain::Principal;

    let db = Database::open_in_memory().await.unwrap();
    let alice = db.create_user("alice-cap@acme.test", None).await.unwrap();
    let bob = db.create_user("bob-cap@acme.test", None).await.unwrap();

    let mut first_alice_scope = String::new();
    for i in 0..MAX_ORGS_PER_OWNER {
        let id = db
            .create_org_with_owner(&format!("cap-a-{i}"), "Alice Org", alice)
            .await
            .unwrap();
        if i == 0 {
            first_alice_scope = db.org_by_id(id).await.unwrap().unwrap().stable_id;
        }
    }
    assert_eq!(
        db.count_user_owned_orgs(alice).await.unwrap(),
        MAX_ORGS_PER_OWNER
    );

    let bob_org = db
        .create_org_with_owner("cap-bob", "Bob Org", bob)
        .await
        .unwrap();
    let bob_scope = db.org_by_id(bob_org).await.unwrap().unwrap().stable_id;

    // 1. set_membership_role_owner_safe refuses 51st org ownership.
    let err = db
        .set_membership_role_owner_safe("user", alice, &bob_scope, "owner")
        .await
        .expect_err("set_membership_role_owner_safe must enforce MAX_ORGS_PER_OWNER");
    assert!(err.downcast_ref::<OrgOwnerLimitExceeded>().is_some());

    // 2. replace_membership_if_current refuses 51st org ownership.
    let err = db
        .replace_membership_if_current(
            Principal::user(alice),
            &bob_scope,
            None,
            Some("owner"),
            Principal::user(bob),
        )
        .await
        .expect_err("replace_membership_if_current must enforce MAX_ORGS_PER_OWNER");
    assert!(err.downcast_ref::<OrgOwnerLimitExceeded>().is_some());

    // 3. accept_invitation refuses 51st org ownership.
    let invite_hash = aos_hub_model::auth::token::sha256_hex("invite-cap-secret");
    db.create_invitation(
        bob_org,
        "alice-cap@acme.test",
        &bob_scope,
        "owner",
        &invite_hash,
        unix_now() + 3_600,
    )
    .await
    .unwrap();
    let err = db
        .accept_invitation(&invite_hash, bob_org, alice, "alice-cap@acme.test")
        .await
        .expect_err("accept_invitation must enforce MAX_ORGS_PER_OWNER");
    assert!(err.downcast_ref::<OrgOwnerLimitExceeded>().is_some());

    // 4. transfer_org_ownership refuses 51st org ownership.
    let err = db
        .transfer_org_ownership(bob_org, bob, alice)
        .await
        .expect_err("transfer_org_ownership must enforce MAX_ORGS_PER_OWNER");
    assert!(err.downcast_ref::<OrgOwnerLimitExceeded>().is_some());

    // Re-granting owner on an org Alice already owns remains allowed (count stays 50).
    db.set_membership_role_owner_safe("user", alice, &first_alice_scope, "owner")
        .await
        .unwrap();
    assert_eq!(
        db.count_user_owned_orgs(alice).await.unwrap(),
        MAX_ORGS_PER_OWNER
    );
}

#[tokio::test]
async fn lock_down_visibility_atomically_disables_broad_routes_for_registry_and_cache() {
    let db = Database::open_in_memory().await.unwrap();
    let owner = db.create_user("lockdown@acme.test", None).await.unwrap();
    let org = db
        .create_org_with_owner("lockdown", "Lockdown", owner)
        .await
        .unwrap();
    let reg_id = db
        .create_managed_registry(org, "", "pkgs", "public", &[], false)
        .await
        .unwrap();
    let reg = db.registry_by_id(reg_id).await.unwrap().unwrap();
    let cache_id = db
        .create_binary_cache(Some(org), "lockdown/nix", "nix", "public", 40, "zstd", true)
        .await
        .unwrap();
    let cache = db.binary_cache_by_id(cache_id).await.unwrap().unwrap();

    let org_record = db.org_by_id(org).await.unwrap().unwrap();
    let binding_id = db
        .create_topology_binding(
            Some(org),
            "binding:lockdown",
            &org_record.stable_id,
            "lockdown",
            "r2",
            None,
            Some("lockdown"),
            Some("routes"),
            Some("https"),
            Some("dns"),
            Some(b"storage.example.invalid"),
            Some(443),
            Some("auto"),
            Some("private"),
        )
        .await
        .unwrap();
    let reg_placement = db
        .create_surface_placement(&crate::db::NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(reg_id),
            name: "primary-reg".to_string(),
            binding_id,
            prefix: "ld-reg".to_string(),
            kind: "complete".to_string(),
            desired_state: "active".to_string(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();
    let cache_placement = db
        .create_surface_placement(&crate::db::NewSurfacePlacementSpec {
            surface: SurfaceTarget::BinaryCache(cache_id),
            name: "primary-cache".to_string(),
            binding_id,
            prefix: "ld-cache".to_string(),
            kind: "complete".to_string(),
            desired_state: "active".to_string(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();
    db.grant_consumer_scope(
        GrantResource::NetworkPolicy {
            id: "instance:public",
        },
        &org_record.stable_id,
        "explicit",
        "test",
        "req:ld-pub",
    )
    .await
    .unwrap();
    let domain = db
        .create_delivery_domain(
            &org_record.stable_id,
            Some(org),
            "ld.example.test",
            "plan:ld-dom",
        )
        .await
        .unwrap();
    let endpoint_spec = crate::db::EndpointRevisionSpec {
        boundary_revision: 1,
        ingress_kind: "hub".to_string(),
        listener_configuration: "listener:ld".to_string(),
        tls_configuration: "{\"provider\":\"external\",\"certificate_ref\":\"secret:test\",\"require_client_certificate\":false}".to_string(),
        probe_configuration: "{\"provider\":\"native_file\",\"signerSecretRef\":\"test-probe-key\",\"publicKey\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}".to_string(),
    };
    let endpoint = db
        .create_endpoint(
            "ep-ld",
            &org_record.stable_id,
            Some(org),
            "https",
            &crate::db::EndpointHostInput::Domain(domain.stable_id),
            443,
            "instance:public",
            &endpoint_spec,
            None,
            "test",
            "req:ld-ep",
        )
        .await
        .unwrap();

    // Seed URL reservations, routes across all access postures, and a public
    // instance OCI route pointing at the registry.
    let now = unix_now();
    let mut seed_stmts = Vec::new();
    for (idx, res_id) in [
        "res-pub",
        "res-extu",
        "res-extr",
        "res-auth",
        "res-oci",
        "res-cpub",
        "res-cauth",
    ]
    .iter()
    .enumerate()
    {
        let digest = vec![(idx as u8) + 1; 32];
        seed_stmts.push(Statement::new(
            "INSERT INTO route_url_reservations
             (id, digest_scheme, reservation_key_version, reservation_digest, created_at)
             VALUES (?1, 'hmac_sha256_v1', 1, ?2, ?3)",
            vals![*res_id, digest, now],
        ));
    }
    seed_stmts.push(Statement::new(
        "INSERT INTO routes
         (id, url_reservation_id, resource_version, endpoint_id, endpoint_generation,
          endpoint_ingress_kind, consumer_scope_key, base_path, registry_id, cache_id,
          mode, access_policy_kind, external_provider_kind, external_provider_resource_id,
          external_provider_revision, access_policy_json, access_policy_digest,
          placement_id, target_placement_kind, serves_git, serves_cache, serves_web,
          enabled, created_at, updated_at)
         VALUES
           ('rt-pub',  'res-pub',  1, ?4, 1, 'hub', ?5, '/r-pub',  ?1, NULL,
            'hub_proxy', 'public', NULL, NULL, NULL, '{}', 'p1', ?6, 'complete', 1, 0, 1, 1, ?3, ?3),
           ('rt-extu', 'res-extu', 1, ?4, 1, 'hub', ?5, '/r-extu', ?1, NULL,
            'hub_proxy', 'external_provider', 'cf', 'res1', 'rev1', '{\"restricted\":false}', 'p2', ?6, 'complete', 1, 0, 1, 1, ?3, ?3),
           ('rt-extr', 'res-extr', 1, ?4, 1, 'hub', ?5, '/r-extr', ?1, NULL,
            'hub_proxy', 'external_provider', 'cf', 'res2', 'rev1', '{\"restricted\":true}', 'p3', ?6, 'complete', 1, 0, 1, 1, ?3, ?3),
           ('rt-auth', 'res-auth', 1, ?4, 1, 'hub', ?5, '/r-auth', ?1, NULL,
            'hub_proxy', 'hub_auth', NULL, NULL, NULL, '{}', 'p4', ?6, 'complete', 1, 0, 1, 1, ?3, ?3),
           ('rt-cpub', 'res-cpub', 1, ?4, 1, 'hub', ?5, '/c-pub',  NULL, ?2,
            'hub_proxy', 'public', NULL, NULL, NULL, '{}', 'p5', ?7, 'complete', 0, 1, 0, 1, ?3, ?3),
           ('rt-cauth','res-cauth',1, ?4, 1, 'hub', ?5, '/c-auth', NULL, ?2,
            'hub_proxy', 'hub_auth', NULL, NULL, NULL, '{}', 'p6', ?7, 'complete', 0, 1, 0, 1, ?3, ?3)",
        vals![
            reg_id,
            cache_id,
            now,
            endpoint.id,
            org_record.stable_id,
            reg_placement.id,
            cache_placement.id
        ],
    ));
    seed_stmts.push(Statement::new(
        "INSERT INTO instance_oci_routes
         (id, url_reservation_id, resource_version, endpoint_id, endpoint_generation,
          endpoint_ingress_kind, canonical_rendered_url, access_policy_kind,
          access_policy_json, access_policy_digest, default_registry_id, enabled,
          created_at, updated_at)
         VALUES ('ioci-1', 'res-oci', 1, ?3, 1, 'hub', 'https://ld.example.test/v2',
                 'public', '{}', 'p7', ?1, 1, ?2, ?2)",
        vals![reg_id, now, endpoint.id],
    ));
    db.backend.batch(&seed_stmts).await.unwrap();

    // Stale expected_version returns Ok(false) and changes nothing.
    assert!(
        !db.lock_down_registry_visibility(reg_id, reg.resource_version + 99, "private")
            .await
            .unwrap()
    );

    // Atomic lockdown to `private` disables public + unrestricted external_provider +
    // public instance_oci_routes while preserving restricted external_provider and hub_auth.
    assert!(
        db.lock_down_registry_visibility(reg_id, reg.resource_version, "private")
            .await
            .unwrap()
    );
    let updated_reg = db.registry_by_id(reg_id).await.unwrap().unwrap();
    assert_eq!(updated_reg.visibility, "private");
    assert_eq!(updated_reg.resource_version, reg.resource_version + 1);

    let enabled_reg_routes: Vec<String> = db
        .backend
        .query(
            "SELECT id FROM routes WHERE registry_id = ?1 AND enabled = 1 ORDER BY id",
            &vals![reg_id],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.get(0).unwrap())
        .collect();
    assert_eq!(enabled_reg_routes, vec!["rt-auth", "rt-extr"]);

    let oci_enabled: i64 = db
        .backend
        .query_opt(
            "SELECT enabled FROM instance_oci_routes WHERE id = 'ioci-1'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(oci_enabled, 0);

    // Atomic cache lockdown to `internal` disables public route and keeps hub_auth.
    assert!(
        db.lock_down_cache_visibility(cache_id, cache.resource_version, "internal")
            .await
            .unwrap()
    );
    let updated_cache = db.binary_cache_by_id(cache_id).await.unwrap().unwrap();
    assert_eq!(updated_cache.visibility, "internal");
    assert_eq!(updated_cache.resource_version, cache.resource_version + 1);

    let enabled_cache_routes: Vec<String> = db
        .backend
        .query(
            "SELECT id FROM routes WHERE cache_id = ?1 AND enabled = 1 ORDER BY id",
            &vals![cache_id],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.get(0).unwrap())
        .collect();
    assert_eq!(enabled_cache_routes, vec!["rt-cauth"]);
}
