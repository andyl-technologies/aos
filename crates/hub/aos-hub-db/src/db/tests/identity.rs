//! Identity regression cases and contract checks.

use super::*;

#[tokio::test]
async fn oidc_pending_flow_limit_serializes_the_last_slot() {
    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let org_id = db.create_org("oidc-cap", "OIDC Cap").await.unwrap();
    let binding_hash = "0".repeat(64);

    for ordinal in 0..(MAX_PENDING_OIDC_FLOWS_PER_ORG - 1) {
        db.create_oidc_flow(
            &format!("seed-{ordinal}"),
            org_id,
            "verifier",
            "nonce",
            "code-verifier",
            &binding_hash,
            None,
            600,
        )
        .await
        .unwrap();
    }

    let create = |state: &'static str| {
        let db = Arc::clone(&db);
        let binding_hash = binding_hash.clone();
        async move {
            db.create_oidc_flow(
                state,
                org_id,
                "verifier",
                "nonce",
                "code-verifier",
                &binding_hash,
                None,
                600,
            )
            .await
        }
    };
    let (left, right) = tokio::join!(create("race-left"), create("race-right"));

    assert_ne!(
        left.is_ok(),
        right.is_ok(),
        "exactly one contender wins the last pending-flow slot"
    );
    let count: i64 = db
        .backend
        .query_opt(
            "SELECT COUNT(*) FROM oidc_flows WHERE org_id = ?1",
            &vals![org_id],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(count, MAX_PENDING_OIDC_FLOWS_PER_ORG);
}

#[tokio::test]
async fn oidc_flow_cleanup_is_bounded_and_preserves_live_single_use_flows() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db
        .create_org("oidc-retention", "OIDC Retention")
        .await
        .unwrap();
    let binding_hash = "0".repeat(64);

    for state in ["expired-a", "expired-b", "expired-c"] {
        db.create_oidc_flow(
            state,
            org_id,
            "verifier",
            "nonce",
            "code-verifier",
            &binding_hash,
            None,
            -1,
        )
        .await
        .unwrap();
    }
    db.create_oidc_flow(
        "live",
        org_id,
        "verifier",
        "nonce",
        "code-verifier",
        &binding_hash,
        Some("/settings"),
        600,
    )
    .await
    .unwrap();

    assert_eq!(db.prune_expired_oidc_flows(unix_now(), 2).await.unwrap(), 2);
    assert_eq!(db.prune_expired_oidc_flows(unix_now(), 2).await.unwrap(), 1);
    assert_eq!(db.prune_expired_oidc_flows(unix_now(), 2).await.unwrap(), 0);

    let live = db
        .take_oidc_flow("live", &binding_hash)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(live.redirect_after.as_deref(), Some("/settings"));
    assert!(
        db.take_oidc_flow("live", &binding_hash)
            .await
            .unwrap()
            .is_none()
    );
    assert!(db.prune_expired_oidc_flows(unix_now(), 0).await.is_err());
}

#[tokio::test]
async fn orgs_projects_and_principals_roundtrip() {
    let db = Database::open_in_memory().await.unwrap();
    let org = db.create_org("acme", "Acme, Inc.").await.unwrap();
    assert_eq!(db.org_by_slug("acme").await.unwrap().unwrap().id, org);
    assert!(db.org_by_slug("nope").await.unwrap().is_none());

    db.create_project(org, "", "Root").await.unwrap();
    db.create_project(org, "infra", "Infra").await.unwrap();
    db.create_project(org, "infra/prod", "Prod").await.unwrap();
    let projects = db.list_projects(org).await.unwrap();
    assert_eq!(projects.len(), 3);
    assert_eq!(projects[0].path, "");
    assert_eq!(projects[1].path, "infra");
    assert_eq!(projects[2].path, "infra/prod");

    let user = db.create_user("dev@acme.com", Some("Dev")).await.unwrap();
    assert_eq!(db.user_by_email("dev@acme.com").await.unwrap(), Some(user));
    assert!(db.user_by_email("ghost@acme.com").await.unwrap().is_none());

    let sa = db.create_service_account(org, "ci").await.unwrap();
    assert!(sa > 0);
}

#[tokio::test]
async fn memberships_grant_revoke_and_list() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("acme", "Acme").await.unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    db.create_project(org_id, "infra", "Infra").await.unwrap();
    let project = db
        .list_projects(org_id)
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    let user = db.create_user("dev@acme.com", None).await.unwrap();
    db.grant_membership("user", user, &org.stable_id, "admin")
        .await
        .unwrap();
    db.grant_membership("user", user, &project.scope_key, "maintainer")
        .await
        .unwrap();
    // Re-granting overwrites the role at the same scope.
    db.grant_membership("user", user, &org.stable_id, "owner")
        .await
        .unwrap();

    let grants = db.list_memberships_for("user", user).await.unwrap();
    assert_eq!(
        grants,
        vec![
            (org.stable_id.clone(), "owner".to_string()),
            (project.scope_key.clone(), "maintainer".to_string()),
        ]
    );

    // effective_scopes parses into domain types.
    let scopes = db
        .effective_scopes(aos_hub_model::domain::Principal::user(user))
        .await
        .unwrap();
    assert_eq!(scopes.len(), 2);
    let project_context = db
        .authorization_context(&project.scope_key)
        .await
        .unwrap()
        .unwrap();
    assert!(aos_hub_model::domain::iam::allow(
        &scopes,
        aos_hub_model::domain::Permission::IamAdmin,
        &project_context,
    ));

    // list_members_of_scope returns exact-scope grants only (the
    // org grant, not the inherited project one).
    let members = db.list_members_of_scope(&org.stable_id).await.unwrap();
    assert_eq!(
        members,
        vec![("user".to_string(), user, "owner".to_string())]
    );

    let successor = db
        .find_or_create_user("successor@example.com")
        .await
        .unwrap();
    db.grant_membership("user", successor, &org.stable_id, "owner")
        .await
        .unwrap();
    db.revoke_membership("user", user, &org.stable_id)
        .await
        .unwrap();
    let grants = db.list_memberships_for("user", user).await.unwrap();
    assert_eq!(grants, vec![(project.scope_key, "maintainer".to_string())]);
}

#[tokio::test]
async fn invitations_create_accept_and_expire() {
    let db = Database::open_in_memory().await.unwrap();
    let org = db.create_org("acme", "Acme").await.unwrap();
    let org_scope = db.org_by_id(org).await.unwrap().unwrap().stable_id;
    db.create_project(org, "infra", "Infra").await.unwrap();
    let project_scope = db.list_projects(org).await.unwrap()[0].scope_key.clone();
    let far_future = unix_now() + 86_400;

    db.create_invitation(
        org,
        "new@acme.com",
        &project_scope,
        "developer",
        "hash-a",
        far_future,
    )
    .await
    .unwrap();
    assert!(db.has_pending_invitation("new@acme.com").await.unwrap());
    assert!(
        db.create_invitation(
            org,
            "new@acme.com",
            &project_scope,
            "viewer",
            "hash-duplicate",
            far_future,
        )
        .await
        .is_err()
    );
    let invitee = db.create_user("new@acme.com", None).await.unwrap();
    let accepted = db
        .accept_invitation("hash-a", org, invitee, "new@acme.com")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(accepted.email, "new@acme.com");
    assert_eq!(accepted.scope, project_scope);
    assert_eq!(accepted.role, "developer");
    assert_eq!(
        db.list_memberships_for("user", invitee).await.unwrap(),
        vec![(project_scope.clone(), "developer".to_string())]
    );
    assert!(!db.has_pending_invitation("new@acme.com").await.unwrap());
    // A second accept of the same hash is rejected (already accepted).
    assert!(
        db.accept_invitation("hash-a", org, invitee, "new@acme.com")
            .await
            .unwrap()
            .is_none()
    );
    assert!(!db.has_pending_invitation("late@acme.com").await.unwrap());

    let cancelled_id = db
        .create_invitation(
            org,
            "cancelled@acme.com",
            &org_scope,
            "viewer",
            "hash-cancelled",
            far_future,
        )
        .await
        .unwrap();
    let created_at = db
        .invitation_record(org, cancelled_id)
        .await
        .unwrap()
        .unwrap()
        .created_at;
    assert!(
        db.cancel_invitation(cancelled_id, created_at)
            .await
            .unwrap()
    );
    assert!(
        !db.has_pending_invitation("cancelled@acme.com")
            .await
            .unwrap()
    );
    db.create_invitation(
        org,
        "cancelled@acme.com",
        &org_scope,
        "viewer",
        "hash-reinvited",
        far_future,
    )
    .await
    .unwrap();
    // Unknown hash is rejected.
    assert!(
        db.accept_invitation("hash-missing", org, invitee, "new@acme.com")
            .await
            .unwrap()
            .is_none()
    );

    // An already-expired invitation cannot be accepted.
    let past = unix_now() - 10;
    let expired_id = db
        .create_invitation(org, "late@acme.com", &org_scope, "viewer", "hash-b", past)
        .await
        .unwrap();
    db.backend
        .execute(
            "UPDATE invitations SET secret_enc = 'sealed-expired' WHERE id = ?1",
            &vals![expired_id],
        )
        .await
        .unwrap();
    db.prune_expired_invitation_secrets(unix_now(), 100)
        .await
        .unwrap();
    let expired_secret: Option<String> = db
        .backend
        .query_opt(
            "SELECT secret_enc FROM invitations WHERE id = ?1",
            &vals![expired_id],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert!(expired_secret.is_none());
    assert!(
        db.backend
            .query_opt(
                "SELECT invitation_id FROM live_invitations WHERE invitation_id = ?1",
                &vals![expired_id],
            )
            .await
            .unwrap()
            .is_none()
    );
    let late = db.create_user("late@acme.com", None).await.unwrap();
    assert!(
        db.accept_invitation("hash-b", org, late, "late@acme.com")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn tokens_create_validate_revoke_and_list() {
    use aos_hub_model::domain::Permission;
    use aos_hub_model::domain::Principal;
    let db = Database::open_in_memory().await.unwrap();
    let owner_id = db
        .create_user("token-owner@example.test", None)
        .await
        .unwrap();
    db.grant_membership("user", owner_id, "instance", "owner")
        .await
        .unwrap();
    let owner = Principal::user(owner_id);
    let (id, secret) = db
        .create_token(
            owner,
            "instance",
            &[Permission::Read, Permission::Publish],
            Some("ci"),
            None,
        )
        .await
        .unwrap();
    assert!(secret.starts_with("aos_"));

    let auth = db.validate_token(&secret).await.unwrap().unwrap();
    assert_eq!(auth.token_id, id);
    assert_eq!(auth.owner, owner);
    assert_eq!(auth.scope.as_str(), "instance");
    assert_eq!(
        auth.permissions,
        vec![Permission::Read, Permission::Publish]
    );

    // last_used_at is bumped on validation.
    let used: Option<i64> = db
        .backend
        .query_opt("SELECT last_used_at FROM tokens WHERE id = ?1", &vals![id])
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert!(used.is_some());

    let list = db.list_tokens_for(owner).await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].0, id);

    db.revoke_token(&id).await.unwrap();
    // Revoked-now is still inside grace, but a revoked token in the far
    // past would be invalid; here we just confirm the revoke ran.
    assert!(db.list_tokens_for(owner).await.unwrap().is_empty());

    // Unknown secret is rejected.
    assert!(db.validate_token("aos_deadbeef").await.unwrap().is_none());
}

#[tokio::test]
async fn tokens_expired_is_rejected() {
    use aos_hub_model::domain::Permission;
    use aos_hub_model::domain::Principal;
    let db = Database::open_in_memory().await.unwrap();
    let owner_id = db.create_user("expired@example.test", None).await.unwrap();
    db.grant_membership("user", owner_id, "instance", "owner")
        .await
        .unwrap();
    let past = unix_now() - 10;
    let (_, secret) = db
        .create_token(
            Principal::user(owner_id),
            "instance",
            &[Permission::Read],
            None,
            Some(past),
        )
        .await
        .unwrap();
    assert!(db.validate_token(&secret).await.unwrap().is_none());
}

#[tokio::test]
async fn tokens_rotation_honors_grace_window() {
    use aos_hub_model::domain::Permission;
    use aos_hub_model::domain::Principal;
    let db = Database::open_in_memory().await.unwrap();
    let owner_id = db.create_user("rotate@example.test", None).await.unwrap();
    db.grant_membership("user", owner_id, "instance", "owner")
        .await
        .unwrap();
    let owner = Principal::user(owner_id);
    let (old_id, old_secret) = db
        .create_token(owner, "instance", &[Permission::Read], Some("c"), None)
        .await
        .unwrap();

    let (new_id, new_secret) = db.rotate_token(&old_id).await.unwrap().unwrap();
    assert_ne!(old_id, new_id);
    assert_ne!(old_secret, new_secret);

    // New token validates and carries the same scope/perms.
    let new_auth = db.validate_token(&new_secret).await.unwrap().unwrap();
    assert_eq!(new_auth.scope.as_str(), "instance");
    assert_eq!(new_auth.permissions, vec![Permission::Read]);

    // The OLD secret still validates — it was rotated now, but within
    // the grace window.
    assert!(db.validate_token(&old_secret).await.unwrap().is_some());

    // Force the old token's rotated_at to be older than the grace
    // window: now it is invalid.
    db.backend
        .execute(
            "UPDATE tokens SET rotated_at = ?2 WHERE id = ?1",
            &vals![old_id, unix_now() - ROTATION_GRACE_SECS - 1],
        )
        .await
        .unwrap();
    assert!(db.validate_token(&old_secret).await.unwrap().is_none());

    // An already-rotated token cannot mint another replacement.
    assert!(db.rotate_token(&old_id).await.is_err());
}

#[tokio::test]
async fn revoked_token_is_denied_immediately_without_grace() {
    use aos_hub_model::domain::Permission;
    use aos_hub_model::domain::Principal;
    let db = Database::open_in_memory().await.unwrap();
    let owner_id = db.create_user("revoked@example.test", None).await.unwrap();
    db.grant_membership("user", owner_id, "instance", "owner")
        .await
        .unwrap();
    let (id, secret) = db
        .create_token(
            Principal::user(owner_id),
            "instance",
            &[Permission::Read],
            None,
            None,
        )
        .await
        .unwrap();
    assert!(db.validate_token(&secret).await.unwrap().is_some());
    db.revoke_token(&id).await.unwrap();
    // A hard revocation cuts off at once — no rotation grace.
    assert!(db.validate_token(&secret).await.unwrap().is_none());
}

#[tokio::test]
async fn sessions_create_validate_expire_and_revoke() {
    let db = Database::open_in_memory().await.unwrap();
    let user = db.create_user("dev@acme.com", None).await.unwrap();
    let secret = db.create_session(user, 3600, 0).await.unwrap();
    let session = db.validate_session(&secret).await.unwrap().unwrap();
    assert_eq!(session.user_id, user);
    assert_eq!(session.auth_level, 0);

    // Elevate sets sudo.
    db.elevate_session(&secret).await.unwrap();
    assert_eq!(
        db.validate_session(&secret)
            .await
            .unwrap()
            .unwrap()
            .auth_level,
        1
    );

    // Revoke one session.
    db.revoke_session(&secret).await.unwrap();
    assert!(db.validate_session(&secret).await.unwrap().is_none());

    // An expired session is rejected.
    let expired = db.create_session(user, -10, 0).await.unwrap();
    assert!(db.validate_session(&expired).await.unwrap().is_none());

    // revoke_all clears everything.
    let s1 = db.create_session(user, 3600, 0).await.unwrap();
    let s2 = db.create_session(user, 3600, 0).await.unwrap();
    db.revoke_all_user_sessions(user).await.unwrap();
    assert!(db.validate_session(&s1).await.unwrap().is_none());
    assert!(db.validate_session(&s2).await.unwrap().is_none());
}

#[tokio::test]
async fn sessions_retain_authentication_evidence() {
    let db = Database::open_in_memory().await.unwrap();
    let user = db.create_user("evidence@acme.com", None).await.unwrap();
    let secret = db
        .create_session_with_authentication(
            user,
            3_600,
            1,
            &SessionAuthentication::Oidc("https://idp.example".into()),
        )
        .await
        .unwrap();

    let session = db.validate_session(&secret).await.unwrap().unwrap();
    assert_eq!(
        session.authentication,
        SessionAuthentication::Oidc("https://idp.example".into())
    );
    assert_eq!(session.reauthentication_generation, 0);

    db.elevate_session_with_authentication(&secret, &SessionAuthentication::Password)
        .await
        .unwrap();
    let session = db.validate_session(&secret).await.unwrap().unwrap();
    assert_eq!(session.authentication, SessionAuthentication::Password);
    assert_eq!(session.reauthentication_generation, 1);
}

#[tokio::test]
async fn repeated_session_validation_preserves_liveness_without_identical_writes() {
    let db = Database::open_in_memory().await.unwrap();
    let user = db
        .create_user("session-reader@acme.com", None)
        .await
        .unwrap();
    let secret = db.create_session(user, 3600, 0).await.unwrap();
    let now = unix_now() + 1;

    assert!(
        db.validate_session_at(&secret, now)
            .await
            .unwrap()
            .is_some()
    );
    let changes_before: i64 = db
        .backend
        .query_opt("SELECT total_changes()", &[])
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();

    for _ in 0..100 {
        assert!(
            db.validate_session_at(&secret, now)
                .await
                .unwrap()
                .is_some()
        );
    }
    let changes_after: i64 = db
        .backend
        .query_opt("SELECT total_changes()", &[])
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(changes_after, changes_before);

    assert!(
        db.validate_session_at(&secret, now + 1)
            .await
            .unwrap()
            .is_some()
    );
    let advanced: i64 = db
        .backend
        .query_opt(
            "SELECT last_seen_at FROM sessions WHERE id_hash = ?1",
            &vals![aos_hub_model::auth::token::sha256_hex(&secret)],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(advanced, now + 1);

    db.revoke_session(&secret).await.unwrap();
    assert!(
        db.validate_session_at(&secret, now + 1)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn session_idle_and_absolute_timeouts_enforced() {
    use aos_hub_model::auth::session::ABSOLUTE_LIFETIME_SECS;
    use aos_hub_model::auth::session::IDLE_TIMEOUT_SECS;
    let db = Database::open_in_memory().await.unwrap();
    let user = db.create_user("dev@acme.com", None).await.unwrap();
    let now = unix_now();

    // A fresh session validates.
    let secret = db
        .create_session(user, ABSOLUTE_LIFETIME_SECS, 1)
        .await
        .unwrap();
    assert!(db.validate_session(&secret).await.unwrap().is_some());
    let hash = aos_hub_model::auth::token::sha256_hex(&secret);

    // Backdate last_seen_at past the idle timeout: the session is rejected
    // (and the dead row is deleted).
    db.backend
        .execute(
            "UPDATE sessions SET last_seen_at = ?2 WHERE id_hash = ?1",
            &vals![hash, now.saturating_sub(IDLE_TIMEOUT_SECS) - 1],
        )
        .await
        .unwrap();
    assert!(
        db.validate_session(&secret).await.unwrap().is_none(),
        "idle out"
    );

    // A fresh session whose created_at is older than the absolute cap is
    // rejected even though it was just "seen".
    let secret2 = db
        .create_session(user, ABSOLUTE_LIFETIME_SECS, 1)
        .await
        .unwrap();
    let hash2 = aos_hub_model::auth::token::sha256_hex(&secret2);
    db.backend
        .execute(
            "UPDATE sessions SET created_at = ?2, last_seen_at = ?3 WHERE id_hash = ?1",
            &vals![hash2, now - ABSOLUTE_LIFETIME_SECS - 1, now],
        )
        .await
        .unwrap();
    assert!(
        db.validate_session(&secret2).await.unwrap().is_none(),
        "absolute cap"
    );

    // Activity slides the idle window: a session seen just under the idle
    // limit validates, and validation bumps last_seen_at to now.
    let secret3 = db
        .create_session(user, ABSOLUTE_LIFETIME_SECS, 1)
        .await
        .unwrap();
    let hash3 = aos_hub_model::auth::token::sha256_hex(&secret3);
    db.backend
        .execute(
            "UPDATE sessions SET last_seen_at = ?2 WHERE id_hash = ?1",
            &vals![hash3, now.saturating_sub(IDLE_TIMEOUT_SECS) + 60],
        )
        .await
        .unwrap();
    assert!(db.validate_session(&secret3).await.unwrap().is_some());
    let seen: i64 = db
        .backend
        .query_opt(
            "SELECT last_seen_at FROM sessions WHERE id_hash = ?1",
            &vals![hash3],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert!(seen >= now, "last_seen_at slid forward to now");
}

#[tokio::test]
async fn session_is_sudo_window() {
    use aos_hub_model::auth::session::SUDO_WINDOW_SECS;
    let db = Database::open_in_memory().await.unwrap();
    let user = db.create_user("dev@acme.com", None).await.unwrap();

    // A fresh auth_level=1 session is sudo.
    let secret = db.create_session(user, 3600, 1).await.unwrap();
    let session = db.validate_session(&secret).await.unwrap().unwrap();
    let now = unix_now();
    assert!(session.is_sudo(now));
    // Past the window it is no longer sudo.
    assert!(!session.is_sudo(now + SUDO_WINDOW_SECS + 1));

    // An auth_level=0 session is never sudo.
    let weak = db.create_session(user, 3600, 0).await.unwrap();
    let weak = db.validate_session(&weak).await.unwrap().unwrap();
    assert!(!weak.is_sudo(now));
}

#[tokio::test]
async fn approve_device_is_idempotent_one_token_per_approval() {
    use aos_hub_model::domain::Permission;
    use aos_hub_model::domain::Principal;
    use aos_hub_model::domain::Role;
    use aos_hub_model::domain::Scope;
    let db = Database::open_in_memory().await.unwrap();
    let approver = db.create_user("admin@acme.com", None).await.unwrap();
    let principal = Principal::user(approver);
    let grants = vec![(Scope::root(), Role::Owner)];
    db.grant_membership("user", approver, "instance", "owner")
        .await
        .unwrap();
    let (device_code, user_code, _) = db
        .start_device_authorization("instance", &[Permission::Read])
        .await
        .unwrap();

    // First approval mints exactly one token.
    assert!(
        db.approve_device(&user_code, principal, &grants)
            .await
            .unwrap()
    );
    assert_eq!(db.list_tokens_for(principal).await.unwrap().len(), 1);
    let DevicePollResult::Approved(first_grant) = db.poll_device(&device_code).await.unwrap()
    else {
        panic!("expected Approved after first approval");
    };

    // A second approval of the same user_code is refused and mints nothing.
    assert!(
        !db.approve_device(&user_code, principal, &grants)
            .await
            .unwrap()
    );
    assert_eq!(
        db.list_tokens_for(principal).await.unwrap().len(),
        1,
        "no second token minted on re-approval"
    );
    assert!(!first_grant.refresh_token.is_empty());
    assert!(matches!(
        db.poll_device(&device_code).await.unwrap(),
        DevicePollResult::Expired
    ));
}

#[tokio::test]
async fn revoke_membership_owner_safe_keeps_one_owner() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("acme", "Acme").await.unwrap();
    let scope = db.org_by_id(org_id).await.unwrap().unwrap().stable_id;
    let alice = db.create_user("alice@acme.com", None).await.unwrap();
    let bob = db.create_user("bob@acme.com", None).await.unwrap();
    db.grant_membership("user", alice, &scope, "owner")
        .await
        .unwrap();
    db.grant_membership("user", bob, &scope, "owner")
        .await
        .unwrap();

    // Removing one of two owners succeeds.
    db.revoke_membership_owner_safe("user", bob, &scope)
        .await
        .unwrap();
    assert_eq!(owner_count(&db, &scope).await, 1);

    // Removing the now-sole owner is refused with a LastOwnerError and the
    // grant survives.
    let err = db
        .revoke_membership_owner_safe("user", alice, &scope)
        .await
        .unwrap_err();
    assert!(is_last_owner_error(&err), "got: {err:#}");
    assert_eq!(
        owner_count(&db, &scope).await,
        1,
        "the last owner is preserved"
    );
}

#[tokio::test]
async fn set_membership_role_owner_safe_blocks_last_owner_demotion() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("acme", "Acme").await.unwrap();
    let scope = db.org_by_id(org_id).await.unwrap().unwrap().stable_id;
    let alice = db.create_user("alice@acme.com", None).await.unwrap();
    let bob = db.create_user("bob@acme.com", None).await.unwrap();
    db.grant_membership("user", alice, &scope, "owner")
        .await
        .unwrap();
    db.grant_membership("user", bob, &scope, "owner")
        .await
        .unwrap();

    // Demoting one of two owners to admin succeeds.
    db.set_membership_role_owner_safe("user", bob, &scope, "admin")
        .await
        .unwrap();
    assert_eq!(owner_count(&db, &scope).await, 1);

    // Demoting the last owner is rejected; the org keeps an owner.
    let err = db
        .set_membership_role_owner_safe("user", alice, &scope, "admin")
        .await
        .unwrap_err();
    assert!(is_last_owner_error(&err), "got: {err:#}");
    assert_eq!(
        owner_count(&db, &scope).await,
        1,
        "the last owner is preserved"
    );
}

#[tokio::test]
async fn reviewed_membership_replacement_preserves_incarnation_and_revokes_exactly() {
    use aos_hub_model::domain::Principal;

    let db = Database::open_in_memory().await.unwrap();
    let org_id = db
        .create_org("reviewed-membership", "Reviewed membership")
        .await
        .unwrap();
    let scope = db.org_by_id(org_id).await.unwrap().unwrap().stable_id;
    let actor_id = db
        .create_user("owner@reviewed.example", None)
        .await
        .unwrap();
    let target_id = db
        .create_user("member@reviewed.example", None)
        .await
        .unwrap();
    db.grant_membership("user", actor_id, &scope, "owner")
        .await
        .unwrap();
    db.grant_membership("user", target_id, &scope, "viewer")
        .await
        .unwrap();

    let initial = db
        .membership_snapshot("user", target_id, &scope)
        .await
        .unwrap()
        .unwrap();
    assert!(initial.incarnation_id.is_some());
    db.replace_membership_if_current(
        Principal::user(target_id),
        &scope,
        Some(&initial),
        Some("admin"),
        Principal::user(actor_id),
    )
    .await
    .unwrap();

    let replaced = db
        .membership_snapshot("user", target_id, &scope)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(replaced.id, initial.id);
    assert_eq!(replaced.incarnation_id, initial.incarnation_id);
    assert_eq!(replaced.role, "admin");

    db.replace_membership_if_current(
        Principal::user(target_id),
        &scope,
        Some(&replaced),
        None,
        Principal::user(actor_id),
    )
    .await
    .unwrap();
    assert!(
        db.membership_snapshot("user", target_id, &scope)
            .await
            .unwrap()
            .is_none()
    );

    db.replace_membership_if_current(
        Principal::user(target_id),
        &scope,
        None,
        Some("viewer"),
        Principal::user(actor_id),
    )
    .await
    .unwrap();
    let recreated = db
        .membership_snapshot("user", target_id, &scope)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(recreated.role, "viewer");
    assert_ne!(recreated.incarnation_id, initial.incarnation_id);
}

#[tokio::test]
async fn reviewed_membership_rejects_role_change_and_recreated_incarnation() {
    use aos_hub_model::domain::Principal;

    let db = Database::open_in_memory().await.unwrap();
    let org_id = db
        .create_org("membership-baseline", "Membership baseline")
        .await
        .unwrap();
    let scope = db.org_by_id(org_id).await.unwrap().unwrap().stable_id;
    let actor_id = db
        .create_user("owner@baseline.example", None)
        .await
        .unwrap();
    let target_id = db
        .create_user("member@baseline.example", None)
        .await
        .unwrap();
    db.grant_membership("user", actor_id, &scope, "owner")
        .await
        .unwrap();
    db.grant_membership("user", target_id, &scope, "viewer")
        .await
        .unwrap();

    let viewer = db
        .membership_snapshot("user", target_id, &scope)
        .await
        .unwrap()
        .unwrap();
    db.set_membership_role_owner_safe("user", target_id, &scope, "owner")
        .await
        .unwrap();
    let error = db
        .replace_membership_if_current(
            Principal::user(target_id),
            &scope,
            Some(&viewer),
            None,
            Principal::user(actor_id),
        )
        .await
        .unwrap_err();
    assert!(is_membership_mutation_conflict(&error), "got: {error:#}");
    assert_eq!(
        db.membership_snapshot("user", target_id, &scope)
            .await
            .unwrap()
            .unwrap()
            .role,
        "owner"
    );

    let owner = db
        .membership_snapshot("user", target_id, &scope)
        .await
        .unwrap()
        .unwrap();
    db.revoke_membership_owner_safe("user", target_id, &scope)
        .await
        .unwrap();
    db.grant_membership("user", target_id, &scope, "owner")
        .await
        .unwrap();
    let recreated = db
        .membership_snapshot("user", target_id, &scope)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(recreated.incarnation_id, owner.incarnation_id);

    let error = db
        .replace_membership_if_current(
            Principal::user(target_id),
            &scope,
            Some(&owner),
            Some("admin"),
            Principal::user(actor_id),
        )
        .await
        .unwrap_err();
    assert!(is_membership_mutation_conflict(&error), "got: {error:#}");
    assert_eq!(
        db.membership_snapshot("user", target_id, &scope)
            .await
            .unwrap()
            .unwrap(),
        recreated
    );
}

#[tokio::test]
async fn reviewed_membership_rechecks_actor_authority_in_the_write() {
    use aos_hub_model::domain::Principal;

    let db = Database::open_in_memory().await.unwrap();
    let org_id = db
        .create_org("membership-actor", "Membership actor")
        .await
        .unwrap();
    let scope = db.org_by_id(org_id).await.unwrap().unwrap().stable_id;
    let owner_id = db.create_user("owner@actor.example", None).await.unwrap();
    let actor_id = db.create_user("admin@actor.example", None).await.unwrap();
    let target_id = db.create_user("member@actor.example", None).await.unwrap();
    db.grant_membership("user", owner_id, &scope, "owner")
        .await
        .unwrap();
    db.grant_membership("user", actor_id, &scope, "admin")
        .await
        .unwrap();
    db.grant_membership("user", target_id, &scope, "viewer")
        .await
        .unwrap();
    let baseline = db
        .membership_snapshot("user", target_id, &scope)
        .await
        .unwrap()
        .unwrap();

    db.set_membership_role_owner_safe("user", actor_id, &scope, "viewer")
        .await
        .unwrap();
    let error = db
        .replace_membership_if_current(
            Principal::user(target_id),
            &scope,
            Some(&baseline),
            Some("developer"),
            Principal::user(actor_id),
        )
        .await
        .unwrap_err();
    assert!(is_membership_mutation_conflict(&error), "got: {error:#}");
    assert_eq!(
        db.membership_snapshot("user", target_id, &scope)
            .await
            .unwrap()
            .unwrap(),
        baseline
    );
}

#[tokio::test]
async fn delete_user_re_checks_sole_ownership_in_tx() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("acme", "Acme").await.unwrap();
    let scope = db.org_by_id(org_id).await.unwrap().unwrap().stable_id;
    let alice = db.create_user("alice@acme.com", None).await.unwrap();
    db.grant_membership("user", alice, &scope, "owner")
        .await
        .unwrap();

    // Sole owner: deletion is blocked.
    assert!(db.delete_user(alice).await.is_err());
    assert!(db.user_by_email("alice@acme.com").await.unwrap().is_some());

    // With a co-owner, deletion proceeds and atomically revokes Alice's
    // memberships and credentials; Bob remains the live human owner.
    let bob = db.create_user("bob@acme.com", None).await.unwrap();
    db.grant_membership("user", bob, &scope, "owner")
        .await
        .unwrap();
    assert!(db.delete_user(alice).await.unwrap());
    assert!(
        db.list_members_of_scope(&scope)
            .await
            .unwrap()
            .iter()
            .any(|(k, id, r)| k == "user" && *id == bob && r == "owner"),
        "bob remains the org owner"
    );
}

#[tokio::test]
async fn deleted_principal_deadens_unrevoked_credentials_and_grants() {
    use aos_hub_model::domain::Permission;
    use aos_hub_model::domain::Principal;
    let db = Database::open_in_memory().await.unwrap();
    let user = db
        .create_user("deleted-token@example.test", None)
        .await
        .unwrap();
    db.grant_membership("user", user, "instance", "owner")
        .await
        .unwrap();
    let (_, token) = db
        .create_token(
            Principal::user(user),
            "instance",
            &[Permission::Read],
            None,
            None,
        )
        .await
        .unwrap();
    let session = db.create_session(user, 3600, 0).await.unwrap();
    db.backend
        .execute(
            "UPDATE users SET deleted_at = ?2 WHERE id = ?1",
            &vals![user, unix_now()],
        )
        .await
        .unwrap();

    assert!(db.validate_token(&token).await.unwrap().is_none());
    assert!(db.validate_session(&session).await.unwrap().is_none());
    assert!(
        db.effective_scopes(Principal::user(user))
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn magic_links_single_use_and_expiry() {
    let db = Database::open_in_memory().await.unwrap();
    let secret = db.create_magic_link("user@acme.com").await.unwrap();
    assert_eq!(
        db.consume_magic_link(&secret).await.unwrap().as_deref(),
        Some("user@acme.com")
    );
    // Second consume fails (already consumed).
    assert!(db.consume_magic_link(&secret).await.unwrap().is_none());
    // Unknown secret fails.
    assert!(db.consume_magic_link("nope").await.unwrap().is_none());

    // An expired link cannot be consumed.
    let expired = db.create_magic_link("late@acme.com").await.unwrap();
    db.backend
        .execute(
            "UPDATE magic_links SET expires_at = ?1 WHERE email = 'late@acme.com'",
            &vals![unix_now() - 1],
        )
        .await
        .unwrap();
    assert!(db.consume_magic_link(&expired).await.unwrap().is_none());
}

#[tokio::test]
async fn take_webauthn_challenge_is_scoped_by_kind() {
    let db = Database::open_in_memory().await.unwrap();
    let binding = WebauthnChallengeBinding::for_session("session-secret", 3);
    // A registration challenge is in flight for a victim.
    db.create_webauthn_challenge("chal-abc", Some(1), "registration", 300, Some(&binding))
        .await
        .unwrap();

    // Submitting that known challenge value through the *assertion* endpoint
    // (wrong kind) consumes nothing and leaves the row intact.
    assert!(
        db.take_webauthn_challenge("chal-abc", "assertion")
            .await
            .unwrap()
            .is_none()
    );

    // The registration challenge is still consumable via its own kind.
    let taken = db
        .take_webauthn_challenge("chal-abc", "registration")
        .await
        .unwrap()
        .expect("registration challenge survived the cross-kind attempt");
    assert_eq!(taken.kind, "registration");
    assert!(
        taken
            .registration_binding
            .unwrap()
            .matches_session("session-secret", 3)
    );

    // And it is single-use: a second take finds nothing.
    assert!(
        db.take_webauthn_challenge("chal-abc", "registration")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn registry_identity_creation_does_not_invent_storage() {
    let db = Database::open_in_memory().await.unwrap();
    let org = db.create_org("acme", "Acme").await.unwrap();
    db.create_project(org, "team", "Team").await.unwrap();
    let id = db
        .create_managed_registry(org, "team", "cdn", "public", &[], false)
        .await
        .unwrap();
    let reg = db.registry_by_slug("acme/team/cdn").await.unwrap().unwrap();
    assert_eq!(reg.id, id);
    assert!(
        db.list_surface_placements(SurfaceTarget::Registry(id))
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn signup_policy_defaults_invite_only_and_round_trips() {
    let db = Database::open_in_memory().await.unwrap();
    assert_eq!(db.signup_policy().await.unwrap(), SignupPolicy::InviteOnly);
    db.set_signup_policy(SignupPolicy::Open).await.unwrap();
    assert_eq!(db.signup_policy().await.unwrap(), SignupPolicy::Open);
    // An unknown stored value falls closed to invite-only.
    db.instance_config_set("signup_policy", "garbage")
        .await
        .unwrap();
    assert_eq!(db.signup_policy().await.unwrap(), SignupPolicy::InviteOnly);
}

#[tokio::test]
async fn sibling_surface_scopes_are_isolated_and_slug_reuse_gets_new_identity() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("acme", "Acme").await.unwrap();
    db.create_project(org_id, "infra", "Infra").await.unwrap();
    let first_id = db
        .create_managed_registry(org_id, "infra", "packages", "private", &[], true)
        .await
        .unwrap();
    let sibling_id = db
        .create_managed_registry(org_id, "infra", "images", "private", &[], true)
        .await
        .unwrap();
    let first = db.registry_by_id(first_id).await.unwrap().unwrap();
    let sibling = db.registry_by_id(sibling_id).await.unwrap().unwrap();
    assert_eq!(first.owner_scope_key, sibling.owner_scope_key);
    assert_ne!(first.scope_key, sibling.scope_key);

    let user = db.create_user("reader@example.test", None).await.unwrap();
    db.grant_membership("user", user, &first.scope_key, "viewer")
        .await
        .unwrap();
    let grants = db
        .effective_scopes(aos_hub_model::domain::Principal::user(user))
        .await
        .unwrap();
    let first_context = db
        .authorization_context(&first.scope_key)
        .await
        .unwrap()
        .unwrap();
    let sibling_context = db
        .authorization_context(&sibling.scope_key)
        .await
        .unwrap()
        .unwrap();
    assert!(aos_hub_model::domain::iam::allow(
        &grants,
        aos_hub_model::domain::Permission::Read,
        &first_context,
    ));
    assert!(!aos_hub_model::domain::iam::allow(
        &grants,
        aos_hub_model::domain::Permission::Read,
        &sibling_context,
    ));

    let old_scope = first.scope_key;
    assert!(db.seed_delete_registry_for_test(first_id).await.unwrap());
    let grants_after_delete = db
        .effective_scopes(aos_hub_model::domain::Principal::user(user))
        .await
        .unwrap();
    assert!(
        grants_after_delete
            .iter()
            .all(|(scope, _)| scope.as_str() != old_scope)
    );
    let replacement_id = db
        .create_managed_registry(org_id, "infra", "packages", "private", &[], true)
        .await
        .unwrap();
    let replacement = db.registry_by_id(replacement_id).await.unwrap().unwrap();
    assert_ne!(old_scope, replacement.scope_key);
    let replacement_context = db
        .authorization_context(&replacement.scope_key)
        .await
        .unwrap()
        .unwrap();
    assert!(!aos_hub_model::domain::iam::allow(
        &grants_after_delete,
        aos_hub_model::domain::Permission::Read,
        &replacement_context,
    ));
}

#[tokio::test]
async fn grant_membership_backstop_rejects_non_canonical_scopes() {
    // CR-2 persistence backstop: only closed, immutable scope identities
    // may reach the live grant table.
    use aos_hub_model::domain::Principal;
    use aos_hub_model::domain::Role;
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("acme", "Acme").await.unwrap();
    let org_scope = db.org_by_id(org_id).await.unwrap().unwrap().stable_id;
    db.create_project(org_id, "infra", "Infra").await.unwrap();
    let project_scope = db.list_projects(org_id).await.unwrap()[0].scope_key.clone();
    let user = db.create_user("u@example.com", None).await.unwrap();
    for bad in [
        "",
        "/victimorg",
        "acme",
        "org:0000000000000000000000000000000A",
        "org:00000000000000000000000000000001/registry",
    ] {
        assert!(
            db.grant_membership("user", user, bad, Role::Owner.as_str())
                .await
                .is_err(),
            "grant_membership should reject non-canonical scope {bad:?}"
        );
    }
    // The user gained no grant from any rejected call.
    assert!(
        db.effective_scopes(Principal::user(user))
            .await
            .unwrap()
            .is_empty()
    );

    for good in ["instance", org_scope.as_str(), project_scope.as_str()] {
        db.grant_membership("user", user, good, Role::Viewer.as_str())
            .await
            .unwrap_or_else(|e| panic!("scope {good:?} should be accepted: {e}"));
    }
    let scopes: Vec<String> = db
        .effective_scopes(Principal::user(user))
        .await
        .unwrap()
        .into_iter()
        .map(|(s, _)| s.as_str().to_string())
        .collect();
    assert!(scopes.iter().any(|s| s == "instance"));
    assert!(scopes.iter().any(|s| s == &org_scope));
    assert!(scopes.iter().any(|s| s == &project_scope));
}

#[tokio::test]
async fn registry_publication_multipart_state_retains_expired_backend_identity() {
    let db = Database::open_in_memory().await.unwrap();
    let registry_id = db
        .register_registry("multipart-state", &[], false)
        .await
        .unwrap();
    let publication_id = "multipartpublication0000000000000001";
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: publication_id.into(),
        registry_id,
        generation: "generation-1".into(),
        manifest_digest: "a".repeat(64),
        refs_digest: "b".repeat(64),
        default_commit: Some("c".repeat(40)),
        parent_publication_id: None,
    })
    .await
    .unwrap();
    let object = db
        .create_surface_object(&SetSurfaceObject {
            surface: SurfaceTarget::Registry(registry_id),
            object_key: "images/system.raw.zst".into(),
            content_hash: Some("d".repeat(64)),
            size: Some(128),
            object_kind: "immutable".into(),
            mutable_publication_id: None,
        })
        .await
        .unwrap();
    db.set_registry_publication_object(&SetRegistryPublicationObject {
        publication_id: publication_id.into(),
        surface_object_id: object.id,
        object_kind: "immutable".into(),
        expected_hash: "d".repeat(64),
        expected_size: 128,
    })
    .await
    .unwrap();

    let created = db
        .create_registry_publication_multipart_upload(
            "multipart-upload-1",
            publication_id,
            registry_id,
            object.id,
            2,
            1,
            &[],
        )
        .await
        .unwrap();
    assert_eq!(created.expires_at, 2);
    assert_eq!(created.hashed_size, 0);

    let part_hash = "e".repeat(64);
    db.claim_registry_publication_multipart_part(
        "multipart-upload-1",
        1,
        &part_hash,
        0,
        "claim-token-1",
        100,
    )
    .await
    .unwrap();
    assert!(
        db.claim_registry_publication_multipart_part(
            "multipart-upload-1",
            1,
            &part_hash,
            0,
            "claim-token-2",
            101,
        )
        .await
        .is_err()
    );
    assert!(
        db.claim_registry_publication_multipart_part(
            "multipart-upload-1",
            1,
            &"f".repeat(64),
            0,
            "claim-token-3",
            702,
        )
        .await
        .is_err()
    );
    let claimed = db
        .registry_publication_multipart_upload("multipart-upload-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(claimed.pending_part, Some(1));
    assert_eq!(claimed.pending_hash.as_deref(), Some(part_hash.as_str()));
    assert_eq!(claimed.pending_token.as_deref(), Some("claim-token-1"));
    assert_eq!(claimed.pending_since, Some(100));

    let active = db
        .active_registry_publication_multipart_upload(publication_id, object.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(active.upload_id, "multipart-upload-1");
    assert_eq!(
        db.active_registry_publication_multipart_uploads(publication_id)
            .await
            .unwrap()
            .len(),
        1
    );

    let first_completion = db
        .begin_registry_publication_multipart_completion(
            "multipart-upload-1",
            "completion-token-1",
            200,
            0,
        )
        .await
        .unwrap();
    assert_eq!(
        first_completion.completion_token.as_deref(),
        Some("completion-token-1")
    );
    let retry = db
        .begin_registry_publication_multipart_completion(
            "multipart-upload-1",
            "completion-token-1",
            201,
            0,
        )
        .await
        .unwrap();
    assert_eq!(retry.completion_since, Some(201));
    assert!(
        db.begin_registry_publication_multipart_completion(
            "multipart-upload-1",
            "completion-token-2",
            202,
            0,
        )
        .await
        .is_err()
    );
    let stolen = db
        .begin_registry_publication_multipart_completion(
            "multipart-upload-1",
            "completion-token-2",
            900,
            300,
        )
        .await
        .unwrap();
    assert_eq!(
        stolen.completion_token.as_deref(),
        Some("completion-token-2")
    );

    db.finish_registry_publication_multipart_upload("multipart-upload-1", "aborted", 3)
        .await
        .unwrap();
    assert!(
        db.active_registry_publication_multipart_upload(publication_id, object.id)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn session_last_seen_at_moves_monotonically_forward() {
    let db = Database::open_in_memory().await.unwrap();
    let user = db.create_user("clock-skew@acme.com", None).await.unwrap();
    let secret = db.create_session(user, 3600, 1).await.unwrap();
    let hash = aos_hub_model::auth::token::sha256_hex(&secret);
    let base = unix_now();

    let later = base + 120;
    assert!(
        db.validate_session_at(&secret, later)
            .await
            .unwrap()
            .is_some()
    );
    let seen_after_later: i64 = db
        .backend
        .query_opt(
            "SELECT last_seen_at FROM sessions WHERE id_hash = ?1",
            &vals![hash],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(seen_after_later, later);

    // A slower replica clock validating the same session must not regress
    // `last_seen_at` backwards.
    let slower_clock = base + 60;
    assert!(
        db.validate_session_at(&secret, slower_clock)
            .await
            .unwrap()
            .is_some()
    );
    let seen_after_slower: i64 = db
        .backend
        .query_opt(
            "SELECT last_seen_at FROM sessions WHERE id_hash = ?1",
            &vals![hash],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(seen_after_slower, later);
}

#[tokio::test]
async fn webauthn_sign_count_update_uses_monotonic_cas() {
    let db = Database::open_in_memory().await.unwrap();
    let user = db.create_user("passkey@acme.com", None).await.unwrap();
    let cred_id = db
        .add_webauthn_credential(user, "cred-cas-1", "cose-key", 0, None, Some("YubiKey"))
        .await
        .unwrap();

    // Authenticators without a signature counter stay at 0 -> 0.
    assert!(db.update_credential_sign_count(cred_id, 0).await.unwrap());
    assert_eq!(
        db.webauthn_credential_by_id("cred-cas-1")
            .await
            .unwrap()
            .unwrap()
            .sign_count,
        0
    );

    // Advancing strictly upward succeeds.
    assert!(db.update_credential_sign_count(cred_id, 5).await.unwrap());
    assert_eq!(
        db.webauthn_credential_by_id("cred-cas-1")
            .await
            .unwrap()
            .unwrap()
            .sign_count,
        5
    );

    // Equal or lower counters (e.g., concurrent login or cloned authenticator)
    // are refused atomically and leave the stored counter intact.
    assert!(!db.update_credential_sign_count(cred_id, 5).await.unwrap());
    assert!(!db.update_credential_sign_count(cred_id, 3).await.unwrap());
    assert!(!db.update_credential_sign_count(cred_id, 0).await.unwrap());
    assert!(db.update_credential_sign_count(cred_id, -1).await.is_err());
    assert_eq!(
        db.webauthn_credential_by_id("cred-cas-1")
            .await
            .unwrap()
            .unwrap()
            .sign_count,
        5
    );

    // Strictly higher counter succeeds.
    assert!(db.update_credential_sign_count(cred_id, 6).await.unwrap());
    assert_eq!(
        db.webauthn_credential_by_id("cred-cas-1")
            .await
            .unwrap()
            .unwrap()
            .sign_count,
        6
    );
}

#[tokio::test]
async fn replace_membership_if_current_blocks_admin_from_granting_or_revoking_maintainer_or_owner()
{
    use aos_hub_model::domain::Principal;

    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("ceiling-db", "Ceiling DB").await.unwrap();
    let org_scope = db.org_by_id(org_id).await.unwrap().unwrap().stable_id;
    db.create_project(org_id, "proj", "Project").await.unwrap();
    let project_scope = db.list_projects(org_id).await.unwrap()[0].scope_key.clone();

    let owner = db.create_user("owner@ceiling.test", None).await.unwrap();
    let admin = db.create_user("admin@ceiling.test", None).await.unwrap();
    let target = db.create_user("target@ceiling.test", None).await.unwrap();
    let maintainer = db
        .create_user("maintainer@ceiling.test", None)
        .await
        .unwrap();

    db.grant_membership("user", owner, &org_scope, "owner")
        .await
        .unwrap();
    db.grant_membership("user", admin, &org_scope, "admin")
        .await
        .unwrap();
    db.grant_membership("user", maintainer, &org_scope, "maintainer")
        .await
        .unwrap();

    // Admin cannot grant Maintainer to another user or to themselves.
    assert!(
        db.replace_membership_if_current(
            Principal::user(target),
            &org_scope,
            None,
            Some("maintainer"),
            Principal::user(admin),
        )
        .await
        .is_err()
    );
    let admin_snapshot = db
        .membership_snapshot("user", admin, &org_scope)
        .await
        .unwrap();
    assert!(
        db.replace_membership_if_current(
            Principal::user(admin),
            &org_scope,
            admin_snapshot.as_ref(),
            Some("maintainer"),
            Principal::user(admin),
        )
        .await
        .is_err()
    );

    // Admin cannot revoke an Owner, but CAN demote or revoke a Maintainer
    // (rank ceiling on current/revoked roles; permission containment only on desired).
    let owner_snapshot = db
        .membership_snapshot("user", owner, &org_scope)
        .await
        .unwrap();
    assert!(
        db.replace_membership_if_current(
            Principal::user(owner),
            &org_scope,
            owner_snapshot.as_ref(),
            None,
            Principal::user(admin),
        )
        .await
        .is_err()
    );
    let maint_snapshot = db
        .membership_snapshot("user", maintainer, &org_scope)
        .await
        .unwrap();
    db.replace_membership_if_current(
        Principal::user(maintainer),
        &org_scope,
        maint_snapshot.as_ref(),
        Some("viewer"),
        Principal::user(admin),
    )
    .await
    .unwrap();
    db.grant_membership("user", maintainer, &org_scope, "maintainer")
        .await
        .unwrap();
    let maint_snapshot2 = db
        .membership_snapshot("user", maintainer, &org_scope)
        .await
        .unwrap();
    db.replace_membership_if_current(
        Principal::user(maintainer),
        &org_scope,
        maint_snapshot2.as_ref(),
        None,
        Principal::user(admin),
    )
    .await
    .unwrap();

    // Admin can still grant and revoke Developer.
    db.replace_membership_if_current(
        Principal::user(target),
        &org_scope,
        None,
        Some("developer"),
        Principal::user(admin),
    )
    .await
    .unwrap();
    let dev_snapshot = db
        .membership_snapshot("user", target, &org_scope)
        .await
        .unwrap();
    db.replace_membership_if_current(
        Principal::user(target),
        &org_scope,
        dev_snapshot.as_ref(),
        None,
        Principal::user(admin),
    )
    .await
    .unwrap();

    // Owner can grant and revoke Maintainer.
    db.replace_membership_if_current(
        Principal::user(target),
        &org_scope,
        None,
        Some("maintainer"),
        Principal::user(owner),
    )
    .await
    .unwrap();
    let target_maint = db
        .membership_snapshot("user", target, &org_scope)
        .await
        .unwrap();
    db.replace_membership_if_current(
        Principal::user(target),
        &org_scope,
        target_maint.as_ref(),
        None,
        Principal::user(owner),
    )
    .await
    .unwrap();

    // An actor with Admin at org + Maintainer at project covers Maintainer at
    // the project scope and can grant it there, but not at the org scope.
    db.grant_membership("user", admin, &project_scope, "maintainer")
        .await
        .unwrap();
    db.replace_membership_if_current(
        Principal::user(target),
        &project_scope,
        None,
        Some("maintainer"),
        Principal::user(admin),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn revoke_token_cascades_to_refresh_token_families() {
    use aos_hub_model::domain::{Permission, Principal};

    let db = Database::open_in_memory().await.unwrap();
    let user = db.create_user("cascade@acme.test", None).await.unwrap();
    db.grant_membership("user", user, "instance", "owner")
        .await
        .unwrap();

    let (device_code, user_code, _) = db
        .start_device_authorization("instance", &[Permission::Read])
        .await
        .unwrap();
    assert!(
        db.approve_device(&user_code, Principal::user(user), &[])
            .await
            .unwrap()
    );
    let DevicePollResult::Approved(grant) = db.poll_device(&device_code).await.unwrap() else {
        panic!("expected approved device grant");
    };

    db.revoke_token(&grant.auth.token_id).await.unwrap();

    let family_revoked_at: Option<i64> = db
        .backend
        .query_opt(
            "SELECT revoked_at FROM refresh_token_families WHERE token_id = ?1",
            &vals![grant.auth.token_id],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert!(
        family_revoked_at.is_some(),
        "revoke_token must atomically revoke refresh_token_families"
    );
    assert!(matches!(
        db.rotate_refresh_token(&grant.refresh_token).await.unwrap(),
        RefreshTokenResult::Invalid
    ));
}

#[tokio::test]
async fn deliver_device_token_fenced_rejects_stale_guard_version() {
    use aos_hub_model::domain::{Permission, Principal};

    let db = Database::open_in_memory().await.unwrap();
    let owner = db.create_user("dev-fence@acme.test", None).await.unwrap();
    let helper = db.create_user("dev-helper@acme.test", None).await.unwrap();
    let org = db
        .create_org_with_owner("dev-fence", "Dev Fence", owner)
        .await
        .unwrap();
    let org_scope = db.org_by_id(org).await.unwrap().unwrap().stable_id;

    let (device_code, user_code, _) = db
        .start_device_authorization(&org_scope, &[Permission::Read])
        .await
        .unwrap();
    assert!(
        db.approve_device(&user_code, Principal::user(owner), &[])
            .await
            .unwrap()
    );

    let code_hash = aos_hub_model::auth::token::sha256_hex(&device_code);
    let token_id: String = db
        .backend
        .query_opt(
            "SELECT issued_token_id FROM device_codes WHERE device_code_hash = ?1",
            &vals![code_hash],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    let stale_versions = db.scope_guard_versions(&org_scope).await.unwrap();
    let auth = db
        .live_token_auth_by_id(&token_id, false)
        .await
        .unwrap()
        .unwrap();

    // Advance the org's owner_guard_version via a concurrent membership change.
    db.grant_membership("user", helper, &org_scope, "viewer")
        .await
        .unwrap();

    // Delivery using the stale guard snapshot MUST fail in SQL and leave the
    // device code undelivered.
    assert!(
        db.deliver_device_token_fenced(
            &code_hash,
            &token_id,
            &org_scope,
            &stale_versions,
            auth,
            unix_now(),
        )
        .await
        .is_err()
    );
    let delivered_at: Option<i64> = db
        .backend
        .query_opt(
            "SELECT delivered_at FROM device_codes WHERE device_code_hash = ?1",
            &vals![code_hash],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert!(delivered_at.is_none());

    // A fresh poll_device succeeds with current guard versions.
    assert!(matches!(
        db.poll_device(&device_code).await.unwrap(),
        DevicePollResult::Approved(_)
    ));
}

#[tokio::test]
async fn consume_magic_link_and_create_session_is_atomic_and_single_use() {
    let db = Database::open_in_memory().await.unwrap();
    let alice = db.create_user("alice-magic@acme.test", None).await.unwrap();
    let bob = db.create_user("bob-magic@acme.test", None).await.unwrap();
    let magic = db.create_magic_link("alice-magic@acme.test").await.unwrap();

    // Wrong user cannot consume Alice's link, and the link stays live.
    assert!(
        db.consume_magic_link_and_create_session(&magic, bob, 3_600, 1)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        db.peek_magic_link(&magic).await.unwrap().as_deref(),
        Some("alice-magic@acme.test")
    );

    // Matching user consumes the link and creates a valid MagicLink session atomically.
    let session_secret = db
        .consume_magic_link_and_create_session(&magic, alice, 3_600, 1)
        .await
        .unwrap()
        .expect("magic link should yield a session");
    let auth = db
        .validate_session(&session_secret)
        .await
        .unwrap()
        .expect("created session must be valid");
    assert_eq!(auth.user_id, alice);
    assert_eq!(auth.authentication, SessionAuthentication::MagicLink);

    // Replaying the spent link returns None.
    assert!(
        db.consume_magic_link_and_create_session(&magic, alice, 3_600, 1)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn delete_user_cascades_to_refresh_families_and_pending_device_codes() {
    use aos_hub_model::domain::{Permission, Principal};

    let db = Database::open_in_memory().await.unwrap();
    let user = db.create_user("departing@acme.test", None).await.unwrap();
    let keeper = db.create_user("keeper@acme.test", None).await.unwrap();
    db.grant_membership("user", keeper, "instance", "owner")
        .await
        .unwrap();
    db.grant_membership("user", user, "instance", "maintainer")
        .await
        .unwrap();

    // Grant 1: delivered device grant with an active refresh family.
    let (device_a, user_code_a, _) = db
        .start_device_authorization("instance", &[Permission::Read])
        .await
        .unwrap();
    assert!(
        db.approve_device(&user_code_a, Principal::user(user), &[])
            .await
            .unwrap()
    );
    let DevicePollResult::Approved(grant_a) = db.poll_device(&device_a).await.unwrap() else {
        panic!("expected approved device grant");
    };

    // Grant 2: approved by `user`, not yet polled/delivered.
    let (device_b, user_code_b, _) = db
        .start_device_authorization("instance", &[Permission::Read])
        .await
        .unwrap();
    assert!(
        db.approve_device(&user_code_b, Principal::user(user), &[])
            .await
            .unwrap()
    );

    assert!(db.delete_user(user).await.unwrap());

    let family_revoked_at: Option<i64> = db
        .backend
        .query_opt(
            "SELECT revoked_at FROM refresh_token_families WHERE token_id = ?1",
            &vals![grant_a.auth.token_id],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert!(
        family_revoked_at.is_some(),
        "delete_user must revoke active refresh_token_families"
    );
    assert!(matches!(
        db.rotate_refresh_token(&grant_a.refresh_token)
            .await
            .unwrap(),
        RefreshTokenResult::Invalid
    ));

    let denied_flag: i64 = db
        .backend
        .query_opt(
            "SELECT denied FROM device_codes WHERE user_code = ?1",
            &vals![user_code_b],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(
        denied_flag, 1,
        "delete_user must deny pending approved device_codes"
    );
    assert!(matches!(
        db.poll_device(&device_b).await.unwrap(),
        DevicePollResult::Denied
    ));
}

#[tokio::test]
async fn rotate_refresh_token_and_poll_device_enforce_live_token_in_batch() {
    use crate::backend::{Backend, CheckedStatement, SqlxBackend, Statement};
    use crate::dialect::Dialect;
    use crate::value::{Row, Value};
    use aos_hub_model::domain::{Permission, Principal};
    use std::sync::Mutex;

    struct BatchHookBackend {
        inner: SqlxBackend,
        hook: Arc<Mutex<Option<(String, String)>>>,
    }

    #[async_trait::async_trait]
    impl Backend for BatchHookBackend {
        fn dialect(&self) -> Dialect {
            self.inner.dialect()
        }

        async fn migrate_schema(&self) -> Result<()> {
            self.inner.migrate_schema().await
        }

        async fn execute(&self, sql: &str, params: &[Value]) -> Result<u64> {
            self.inner.execute(sql, params).await
        }

        async fn execute_insert(&self, sql: &str, params: &[Value]) -> Result<i64> {
            self.inner.execute_insert(sql, params).await
        }

        async fn query(&self, sql: &str, params: &[Value]) -> Result<Vec<Row>> {
            self.inner.query(sql, params).await
        }

        async fn execute_batch(&self, sql: &str) -> Result<()> {
            self.inner.execute_batch(sql).await
        }

        async fn batch(&self, statements: &[Statement]) -> Result<()> {
            self.inner.batch(statements).await
        }

        async fn checked_batch(&self, statements: &[CheckedStatement]) -> Result<()> {
            let pending = self.hook.lock().unwrap().clone();
            if let Some((prefix, inject_sql)) = pending {
                if statements
                    .iter()
                    .any(|stmt| stmt.statement.sql.trim_start().starts_with(&prefix))
                {
                    *self.hook.lock().unwrap() = None;
                    self.inner.execute(&inject_sql, &[]).await?;
                }
            }
            self.inner.checked_batch(statements).await
        }
    }

    let hook = Arc::new(Mutex::new(None::<(String, String)>));
    let inner = SqlxBackend::connect_sqlite(":memory:").await.unwrap();
    let db = Database::with_backend(Box::new(BatchHookBackend {
        inner,
        hook: Arc::clone(&hook),
    }))
    .await
    .unwrap();

    let user = db.create_user("race@acme.test", None).await.unwrap();
    db.grant_membership("user", user, "instance", "owner")
        .await
        .unwrap();

    // 1. Revoke the backing token right before `poll_device` commits its batch.
    let (device_a, user_code_a, _) = db
        .start_device_authorization("instance", &[Permission::Read])
        .await
        .unwrap();
    assert!(
        db.approve_device(&user_code_a, Principal::user(user), &[])
            .await
            .unwrap()
    );
    let token_a: String = db
        .backend
        .query_opt(
            "SELECT issued_token_id FROM device_codes WHERE user_code = ?1",
            &vals![user_code_a],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    *hook.lock().unwrap() = Some((
        "UPDATE device_codes SET delivered_at".to_string(),
        format!("UPDATE tokens SET revoked_at = 1 WHERE id = '{token_a}'"),
    ));
    assert!(matches!(
        db.poll_device(&device_a).await.unwrap(),
        DevicePollResult::Expired
    ));
    let delivered_at: Option<i64> = db
        .backend
        .query_opt(
            "SELECT delivered_at FROM device_codes WHERE user_code = ?1",
            &vals![user_code_a],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert!(
        delivered_at.is_none(),
        "poll_device must roll back delivery when token was revoked concurrently"
    );

    // 2. Revoke the backing token right before `rotate_refresh_token` commits.
    let (device_b, user_code_b, _) = db
        .start_device_authorization("instance", &[Permission::Read])
        .await
        .unwrap();
    assert!(
        db.approve_device(&user_code_b, Principal::user(user), &[])
            .await
            .unwrap()
    );
    let DevicePollResult::Approved(grant_b) = db.poll_device(&device_b).await.unwrap() else {
        panic!("expected approved device grant");
    };
    *hook.lock().unwrap() = Some((
        "UPDATE refresh_tokens SET consumed_at".to_string(),
        format!(
            "UPDATE tokens SET revoked_at = 1 WHERE id = '{}'",
            grant_b.auth.token_id
        ),
    ));
    assert!(matches!(
        db.rotate_refresh_token(&grant_b.refresh_token)
            .await
            .unwrap(),
        RefreshTokenResult::Invalid
    ));
    let refresh_count: i64 = db
        .backend
        .query_opt(
            "SELECT COUNT(*) FROM refresh_tokens WHERE family_id IN (
               SELECT id FROM refresh_token_families WHERE token_id = ?1)",
            &vals![grant_b.auth.token_id],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(
        refresh_count, 1,
        "rotate_refresh_token must roll back new refresh token on concurrent revocation"
    );
}

#[tokio::test]
async fn create_token_rotate_token_and_approve_device_fence_on_owner_guard_version() {
    use crate::backend::{Backend, CheckedStatement, SqlxBackend, Statement};
    use crate::dialect::Dialect;
    use crate::value::{Row, Value};
    use aos_hub_model::domain::{Permission, Principal};
    use std::sync::Mutex;

    struct GuardBumpBackend {
        inner: SqlxBackend,
        hook: Arc<Mutex<Option<(String, String)>>>,
    }

    #[async_trait::async_trait]
    impl Backend for GuardBumpBackend {
        fn dialect(&self) -> Dialect {
            self.inner.dialect()
        }

        async fn migrate_schema(&self) -> Result<()> {
            self.inner.migrate_schema().await
        }

        async fn execute(&self, sql: &str, params: &[Value]) -> Result<u64> {
            self.inner.execute(sql, params).await
        }

        async fn execute_insert(&self, sql: &str, params: &[Value]) -> Result<i64> {
            self.inner.execute_insert(sql, params).await
        }

        async fn query(&self, sql: &str, params: &[Value]) -> Result<Vec<Row>> {
            self.inner.query(sql, params).await
        }

        async fn execute_batch(&self, sql: &str) -> Result<()> {
            self.inner.execute_batch(sql).await
        }

        async fn batch(&self, statements: &[Statement]) -> Result<()> {
            self.inner.batch(statements).await
        }

        async fn checked_batch(&self, statements: &[CheckedStatement]) -> Result<()> {
            let pending = self.hook.lock().unwrap().clone();
            if let Some((needle, inject_sql)) = pending {
                if statements
                    .iter()
                    .any(|stmt| stmt.statement.sql.contains(&needle))
                {
                    *self.hook.lock().unwrap() = None;
                    self.inner.execute(&inject_sql, &[]).await?;
                }
            }
            self.inner.checked_batch(statements).await
        }
    }

    let hook = Arc::new(Mutex::new(None::<(String, String)>));
    let inner = SqlxBackend::connect_sqlite(":memory:").await.unwrap();
    let db = Database::with_backend(Box::new(GuardBumpBackend {
        inner,
        hook: Arc::clone(&hook),
    }))
    .await
    .unwrap();

    let org_id = db.create_org("fence-org", "Fence Org").await.unwrap();
    let org_scope = db.org_by_id(org_id).await.unwrap().unwrap().stable_id;
    db.create_project(org_id, "app", "App").await.unwrap();
    let project_scope = db.list_projects(org_id).await.unwrap()[0].scope_key.clone();
    let user = db.create_user("fenced@acme.test", None).await.unwrap();
    db.grant_membership("user", user, &org_scope, "owner")
        .await
        .unwrap();

    // 1. Explicit stale ancestor guard version fails `create_token_fenced`.
    let stale_versions = db.scope_guard_versions(&project_scope).await.unwrap();
    let co_owner = db.create_user("co@acme.test", None).await.unwrap();
    db.grant_membership("user", co_owner, &org_scope, "owner")
        .await
        .unwrap();
    assert!(
        db.create_token_fenced(
            Principal::user(user),
            &project_scope,
            &[Permission::Read],
            None,
            None,
            &stale_versions,
        )
        .await
        .is_err()
    );

    // 2. Concurrent `owner_guard_version` bump right before `create_token` commits.
    *hook.lock().unwrap() = Some((
        "INSERT INTO tokens".to_string(),
        format!(
            "UPDATE authorization_scopes SET owner_guard_version = owner_guard_version + 1 \
             WHERE scope_key = '{org_scope}'"
        ),
    ));
    assert!(
        db.create_token(
            Principal::user(user),
            &project_scope,
            &[Permission::Read],
            None,
            None,
        )
        .await
        .is_err()
    );

    // 3. Concurrent `owner_guard_version` bump right before `rotate_token` commits.
    let (token_id, _) = db
        .create_token(
            Principal::user(user),
            &project_scope,
            &[Permission::Read],
            None,
            None,
        )
        .await
        .unwrap();
    *hook.lock().unwrap() = Some((
        "UPDATE tokens SET rotated_at".to_string(),
        format!(
            "UPDATE authorization_scopes SET owner_guard_version = owner_guard_version + 1 \
             WHERE scope_key = '{org_scope}'"
        ),
    ));
    assert!(db.rotate_token(&token_id).await.is_err());
    assert_eq!(
        db.token_lifecycle_version(&token_id)
            .await
            .unwrap()
            .as_deref(),
        Some("active"),
        "failed rotate_token must roll back rotated_at"
    );

    // 4. Concurrent `owner_guard_version` bump right before `approve_device` commits.
    let (_, user_code, _) = db
        .start_device_authorization(&project_scope, &[Permission::Read])
        .await
        .unwrap();
    *hook.lock().unwrap() = Some((
        "UPDATE device_codes SET approved_by_user".to_string(),
        format!(
            "UPDATE authorization_scopes SET owner_guard_version = owner_guard_version + 1 \
             WHERE scope_key = '{org_scope}'"
        ),
    ));
    assert!(
        db.approve_device(&user_code, Principal::user(user), &[])
            .await
            .is_err()
    );
    assert!(
        db.pending_device_request(&user_code)
            .await
            .unwrap()
            .is_some(),
        "failed approve_device must roll back approved_by_user"
    );
}

#[tokio::test]
async fn session_elevation_fencing_idle_email_and_skew_safe_delete() {
    use aos_hub_model::auth::session::{ABSOLUTE_LIFETIME_SECS, IDLE_TIMEOUT_SECS};

    let db = Database::open_in_memory().await.unwrap();
    let user = db.create_user("sess-fence@acme.test", None).await.unwrap();
    let now = unix_now();

    // 1. `validate_session_at` returns None at exact idle death boundary, keeps
    //    the row within the 30s skew margin, and deletes it once past skew.
    let secret = db
        .create_session(user, ABSOLUTE_LIFETIME_SECS, 0)
        .await
        .unwrap();
    let hash = aos_hub_model::auth::token::sha256_hex(&secret);
    let created_at: i64 = db
        .backend
        .query_opt(
            "SELECT created_at FROM sessions WHERE id_hash = ?1",
            &vals![hash],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    let skew = crate::db::retention_prune::RETENTION_CLOCK_SKEW_GRACE_SECS;
    let idle_death = created_at + IDLE_TIMEOUT_SECS;
    assert!(
        db.validate_session_at(&secret, idle_death)
            .await
            .unwrap()
            .is_none()
    );
    let still_present_in_skew = db
        .backend
        .query_opt("SELECT 1 FROM sessions WHERE id_hash = ?1", &vals![hash])
        .await
        .unwrap()
        .is_some();
    assert!(
        still_present_in_skew,
        "dead session must not be deleted before skew grace expires"
    );
    assert!(
        db.validate_session_at(&secret, idle_death + skew)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        db.backend
            .query_opt("SELECT 1 FROM sessions WHERE id_hash = ?1", &vals![hash])
            .await
            .unwrap()
            .is_some(),
        "dead session at exact skew boundary must not yet be deleted"
    );
    assert!(
        db.validate_session_at(&secret, idle_death + skew + 1)
            .await
            .unwrap()
            .is_none()
    );
    let deleted_past_skew = db
        .backend
        .query_opt("SELECT 1 FROM sessions WHERE id_hash = ?1", &vals![hash])
        .await
        .unwrap()
        .is_none();
    assert!(
        deleted_past_skew,
        "session past death + skew must be pruned"
    );

    // 2. `session_email` and `elevate_session` reject idle-expired sessions,
    //    and `elevate_session` advances `last_seen_at` on live sessions.
    let live_secret = db
        .create_session(user, ABSOLUTE_LIFETIME_SECS, 0)
        .await
        .unwrap();
    let live_hash = aos_hub_model::auth::token::sha256_hex(&live_secret);
    db.backend
        .execute(
            "UPDATE sessions SET last_seen_at = ?2 WHERE id_hash = ?1",
            &vals![live_hash, now - 120],
        )
        .await
        .unwrap();
    assert_eq!(
        db.session_email(&live_secret).await.unwrap().as_deref(),
        Some("sess-fence@acme.test")
    );
    db.elevate_session(&live_secret).await.unwrap();
    let bumped_seen: i64 = db
        .backend
        .query_opt(
            "SELECT last_seen_at FROM sessions WHERE id_hash = ?1",
            &vals![live_hash],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert!(
        bumped_seen >= now,
        "elevate_session must advance last_seen_at"
    );

    // Backdate past idle timeout: both `session_email` and `elevate_session` must fail closed.
    db.backend
        .execute(
            "UPDATE sessions SET last_seen_at = ?2 WHERE id_hash = ?1",
            &vals![live_hash, now - IDLE_TIMEOUT_SECS],
        )
        .await
        .unwrap();
    assert!(db.session_email(&live_secret).await.unwrap().is_none());
    assert!(db.elevate_session(&live_secret).await.is_err());

    // Unknown and expired sessions also fail `elevate_session`.
    let expired = db.create_session(user, -10, 0).await.unwrap();
    assert!(db.elevate_session(&expired).await.is_err());
    assert!(db.elevate_session("unknown-session-secret").await.is_err());
}

#[tokio::test]
async fn delete_service_account_and_user_cascade_revocations_and_bump_guards() {
    use aos_hub_model::domain::{Permission, Principal};

    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("cascade-org", "Cascade Org").await.unwrap();
    let org_scope = db.org_by_id(org_id).await.unwrap().unwrap().stable_id;
    db.create_project(org_id, "sub", "Sub").await.unwrap();
    let project_scope = db.list_projects(org_id).await.unwrap()[0].scope_key.clone();

    let owner = db.create_user("owner@cascade.test", None).await.unwrap();
    db.grant_membership("user", owner, &org_scope, "owner")
        .await
        .unwrap();

    // IAM-33: Service account deletion revokes tokens, refresh families, pending
    // device codes, and bumps `owner_guard_version` on every membership scope.
    let sa_id = db.create_service_account(org_id, "ci-bot").await.unwrap();
    db.grant_membership("service_account", sa_id, &project_scope, "maintainer")
        .await
        .unwrap();
    let (sa_token_id, _sa_secret) = db
        .create_token(
            Principal::service_account(sa_id),
            &project_scope,
            &[Permission::Read],
            None,
            None,
        )
        .await
        .unwrap();
    let (_, sa_device_code, _) = db
        .start_device_authorization(&project_scope, &[Permission::Read])
        .await
        .unwrap();
    db.backend
        .execute(
            "UPDATE device_codes SET issued_token_id = ?2 WHERE user_code = ?1",
            &vals![sa_device_code, sa_token_id],
        )
        .await
        .unwrap();
    let sa_guard_before = db.scope_guard_versions(&project_scope).await.unwrap()[0].1;

    db.delete_service_account(sa_id, "ci-bot").await.unwrap();

    let sa_guard_after = db.scope_guard_versions(&project_scope).await.unwrap()[0].1;
    assert!(sa_guard_after > sa_guard_before);
    let sa_revoked_at: Option<i64> = db
        .backend
        .query_opt(
            "SELECT revoked_at FROM tokens WHERE id = ?1",
            &vals![sa_token_id],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert!(sa_revoked_at.is_some());
    let sa_device_denied: i64 = db
        .backend
        .query_opt(
            "SELECT denied FROM device_codes WHERE user_code = ?1",
            &vals![sa_device_code],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(sa_device_denied, 1);

    // IAM-8: `delete_user` bumps `owner_guard_version` on non-owner scopes and
    // invalidates magic_links, webauthn_challenges, and pending invitations.
    let member = db.create_user("member@cascade.test", None).await.unwrap();
    db.grant_membership("user", member, &project_scope, "developer")
        .await
        .unwrap();
    let link = db.create_magic_link("member@cascade.test").await.unwrap();
    db.backend
        .execute(
            "INSERT INTO webauthn_challenges (challenge, user_id, kind, created_at, expires_at)
             VALUES ('ch-del-user', ?1, 'assertion', ?2, ?3)",
            &vals![member, unix_now(), unix_now() + 300],
        )
        .await
        .unwrap();
    let inv_id = db
        .create_invitation(
            org_id,
            "member@cascade.test",
            &org_scope,
            "viewer",
            &aos_hub_model::auth::token::sha256_hex("inv-secret-del"),
            unix_now() + 3600,
        )
        .await
        .unwrap();
    let member_guard_before = db.scope_guard_versions(&project_scope).await.unwrap()[0].1;

    assert!(db.delete_user(member).await.unwrap());

    let member_guard_after = db.scope_guard_versions(&project_scope).await.unwrap()[0].1;
    assert!(member_guard_after > member_guard_before);
    assert!(db.consume_magic_link(&link).await.unwrap().is_none());
    assert!(
        db.take_webauthn_challenge("ch-del-user", "assertion")
            .await
            .unwrap()
            .is_none()
    );
    let inv = db.invitation_record(org_id, inv_id).await.unwrap().unwrap();
    assert!(inv.cancelled_at.is_some());

    // IAM-8: `revoke_token` also denies uncollected device codes referencing the token.
    let (dc_secret, dc_user_code, _) = db
        .start_device_authorization(&org_scope, &[Permission::Read])
        .await
        .unwrap();
    let owner_grants = db.effective_scopes(Principal::user(owner)).await.unwrap();
    assert!(
        db.approve_device(&dc_user_code, Principal::user(owner), &owner_grants)
            .await
            .unwrap()
    );
    let dc_token_id: String = db
        .backend
        .query_opt(
            "SELECT issued_token_id FROM device_codes WHERE user_code = ?1",
            &vals![dc_user_code],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    db.revoke_token(&dc_token_id).await.unwrap();
    assert!(matches!(
        db.poll_device(&dc_secret).await.unwrap(),
        DevicePollResult::Denied
    ));
}

#[tokio::test]
async fn create_token_fenced_with_minter_and_org_max_tokens_quota() {
    use aos_hub_model::domain::{Permission, Principal};

    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("quota-tok", "Quota Tok").await.unwrap();
    let org_scope = db.org_by_id(org_id).await.unwrap().unwrap().stable_id;
    let owner = db.create_user("owner@quota-tok.test", None).await.unwrap();
    let minter = db.create_user("minter@quota-tok.test", None).await.unwrap();
    let sa_id = db.create_service_account(org_id, "bot").await.unwrap();
    db.grant_membership("user", owner, &org_scope, "owner")
        .await
        .unwrap();
    db.grant_membership("user", minter, &org_scope, "admin")
        .await
        .unwrap();
    db.grant_membership("service_account", sa_id, &org_scope, "developer")
        .await
        .unwrap();

    // IAM-34: Stale/deleted minter incarnation is rejected by `create_token_fenced_with_minter`.
    let guards = db.scope_guard_versions(&org_scope).await.unwrap();
    assert!(
        db.create_token_fenced_with_minter(
            Principal::service_account(sa_id),
            &org_scope,
            &[Permission::Read],
            None,
            None,
            &guards,
            Some((
                Principal::user(minter),
                "00000000-0000-4000-8000-000000000000"
            )),
        )
        .await
        .is_err()
    );

    let minter_inc = db
        .ensure_principal_incarnation(Principal::user(minter))
        .await
        .unwrap();
    let (tok1_id, _) = db
        .create_token_fenced_with_minter(
            Principal::service_account(sa_id),
            &org_scope,
            &[Permission::Read],
            None,
            None,
            &guards,
            Some((Principal::user(minter), &minter_inc)),
        )
        .await
        .unwrap();

    // NEW-CTL-5: Enforce `org_quotas.max_tokens` atomically.
    db.set_org_quota(
        org_id,
        &OrgQuota {
            max_bytes: None,
            max_objects: None,
            max_registries: None,
            max_tokens: Some(2),
        },
    )
    .await
    .unwrap();
    let (_tok2_id, _) = db
        .create_token(
            Principal::user(owner),
            &org_scope,
            &[Permission::Read],
            None,
            None,
        )
        .await
        .unwrap();
    let err = db
        .create_token(
            Principal::user(owner),
            &org_scope,
            &[Permission::Read],
            None,
            None,
        )
        .await
        .expect_err("third active token must hit max_tokens=2");
    assert!(
        err.to_string().contains("org token quota"),
        "unexpected error: {err:#}"
    );

    // Revoking one token frees a slot.
    db.revoke_token(&tok1_id).await.unwrap();
    db.create_token(
        Principal::user(owner),
        &org_scope,
        &[Permission::Read],
        None,
        None,
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn descendant_grant_keeps_parent_scoped_token_and_refresh_family_alive() {
    use aos_hub_model::domain::{Permission, Principal};

    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("desc-survive", "Desc Survive").await.unwrap();
    let org_scope = db.org_by_id(org_id).await.unwrap().unwrap().stable_id;
    let reg_id = db
        .create_managed_registry(org_id, "", "os", "private", &[], false)
        .await
        .unwrap();
    let reg_scope = db.registry_authorization_scope(reg_id).await.unwrap();

    let user = db.create_user("desc@acme.test", None).await.unwrap();
    let owner = db.create_user("owner@acme.test", None).await.unwrap();
    db.grant_membership("user", owner, &org_scope, "owner")
        .await
        .unwrap();
    db.grant_membership("user", user, &org_scope, "maintainer")
        .await
        .unwrap();
    db.grant_membership("user", user, &reg_scope, "viewer")
        .await
        .unwrap();

    let (device_code, user_code, _) = db
        .start_device_authorization(&org_scope, &[Permission::Read, Permission::Publish])
        .await
        .unwrap();
    let grants = db.effective_scopes(Principal::user(user)).await.unwrap();
    assert!(
        db.approve_device(&user_code, Principal::user(user), &grants)
            .await
            .unwrap()
    );
    let DevicePollResult::Approved(grant) = db.poll_device(&device_code).await.unwrap() else {
        panic!("expected approved device grant");
    };

    // Revoke org-level Maintainer while retaining child registry Viewer.
    db.revoke_membership("user", user, &org_scope)
        .await
        .unwrap();

    // Refresh must survive with narrowed Read permission (Publish dropped) rather
    // than falsely revoking the refresh family.
    let RefreshTokenResult::Rotated(rotated) =
        db.rotate_refresh_token(&grant.refresh_token).await.unwrap()
    else {
        panic!("expected refresh rotation to survive with descendant grant");
    };
    assert!(rotated.auth.permissions.contains(&Permission::Read));
    assert!(!rotated.auth.permissions.contains(&Permission::Publish));

    // Once the remaining descendant grant is also revoked, refresh fails closed.
    db.revoke_membership("user", user, &reg_scope)
        .await
        .unwrap();
    assert!(matches!(
        db.rotate_refresh_token(&rotated.refresh_token)
            .await
            .unwrap(),
        RefreshTokenResult::Invalid
    ));
}

#[tokio::test]
async fn iam12_complete_oidc_flow_atomic_consumes_flow_and_mints_single_session() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("oidc-atomic", "OIDC Atomic").await.unwrap();

    let state = "state-atomic-1";
    let browser_binding = "2".repeat(64);
    let wrong_binding = "3".repeat(64);
    let verifier_id = "idp-verifier-1";
    db.create_oidc_flow(
        state,
        org_id,
        verifier_id,
        "nonce-123",
        "pkce-secret",
        &browser_binding,
        Some("/console"),
        600,
    )
    .await
    .unwrap();

    // Wrong browser binding cannot consume the flow or mint a session.
    assert!(matches!(
        db.complete_oidc_flow_atomic(
            state,
            &wrong_binding,
            org_id,
            verifier_id,
            "https://idp.example.test",
            "sub-atomic-1",
            Some("alice@oidc-atomic.test"),
            true,
            true,
            Some(OidcSessionSpec {
                ttl_secs: 3600,
                auth_level: 1,
            }),
        )
        .await
        .unwrap(),
        OidcFlowCompletion::FlowUnavailable
    ));
    assert!(
        db.peek_oidc_flow(state, &browser_binding)
            .await
            .unwrap()
            .is_some()
    );

    // Exact flow binding consumes the flow, JIT-provisions the user, and mints
    // one session in a single checked SQL batch.
    let OidcFlowCompletion::Completed {
        link,
        session_secret,
    } = db
        .complete_oidc_flow_atomic(
            state,
            &browser_binding,
            org_id,
            verifier_id,
            "https://idp.example.test",
            "sub-atomic-1",
            Some("alice@oidc-atomic.test"),
            true,
            true,
            Some(OidcSessionSpec {
                ttl_secs: 3600,
                auth_level: 1,
            }),
        )
        .await
        .unwrap()
    else {
        panic!("expected atomic OIDC completion to succeed");
    };
    let user_id = link.user_id();
    assert!(
        db.peek_oidc_flow(state, &browser_binding)
            .await
            .unwrap()
            .is_none()
    );
    let session_secret = session_secret
        .as_deref()
        .expect("session minted atomically");
    let validated = db
        .validate_session(session_secret)
        .await
        .unwrap()
        .expect("minted session must validate");
    assert_eq!(validated.user_id, user_id);

    // Replaying the consumed state fails closed and mints no second session.
    assert!(matches!(
        db.complete_oidc_flow_atomic(
            state,
            &browser_binding,
            org_id,
            verifier_id,
            "https://idp.example.test",
            "sub-atomic-1",
            Some("alice@oidc-atomic.test"),
            true,
            true,
            Some(OidcSessionSpec {
                ttl_secs: 3600,
                auth_level: 1,
            }),
        )
        .await
        .unwrap(),
        OidcFlowCompletion::FlowUnavailable
    ));
    let session_count: i64 = db
        .backend
        .query_opt(
            "SELECT COUNT(*) FROM sessions WHERE user_id = ?1",
            &vals![user_id],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(session_count, 1);
}

#[tokio::test]
async fn iam36_passkey_incarnation_deleted_counter_floor_and_atomic_session() {
    use aos_hub_model::domain::Principal;

    let db = Database::open_in_memory().await.unwrap();
    let user_id = db.create_user("passkey@acme.test", None).await.unwrap();
    let original_incarnation = db
        .ensure_principal_incarnation(Principal::user(user_id))
        .await
        .unwrap();

    // Register credential bound to the user's current incarnation.
    let reg_challenge = "reg-challenge-hash";
    db.create_webauthn_challenge(reg_challenge, Some(user_id), "registration", 300, None)
        .await
        .unwrap();
    let cred_id = "cred-incarnation-1";
    let pubkey = "cose-pubkey-base64url";
    assert!(
        db.complete_webauthn_registration(
            reg_challenge,
            "registration",
            user_id,
            cred_id,
            pubkey,
            3,
            None,
            Some("YubiKey"),
        )
        .await
        .unwrap()
    );
    let stored = db
        .webauthn_credential_by_id(cred_id)
        .await
        .unwrap()
        .expect("live credential visible");
    assert_eq!(stored.owner_incarnation, original_incarnation);
    assert_eq!(stored.sign_count, 3);

    // Atomic assertion consumes the challenge, advances sign_count, and mints a
    // session in one checked SQL batch.
    let assert_challenge = "assert-challenge-hash-1";
    db.create_webauthn_challenge(assert_challenge, None, "assertion", 300, None)
        .await
        .unwrap();
    let session_secret = db
        .complete_webauthn_assertion_and_create_session(
            assert_challenge,
            "assertion",
            stored.id,
            user_id,
            &original_incarnation,
            5,
            3600,
            1,
        )
        .await
        .unwrap()
        .expect("atomic passkey assertion must mint a session");
    let validated = db
        .validate_session(&session_secret)
        .await
        .unwrap()
        .expect("session minted by passkey assertion must validate");
    assert_eq!(validated.user_id, user_id);
    assert_eq!(
        db.webauthn_credential_by_id(cred_id)
            .await
            .unwrap()
            .unwrap()
            .sign_count,
        5
    );

    // Replaying the consumed challenge fails closed without minting another session.
    assert!(
        db.complete_webauthn_assertion_and_create_session(
            assert_challenge,
            "assertion",
            stored.id,
            user_id,
            &original_incarnation,
            6,
            3600,
            1,
        )
        .await
        .unwrap()
        .is_none()
    );

    // Rotating the user's incarnation invalidates lookups and assertions for
    // passkeys belonging to the prior incarnation.
    let rotated_incarnation = uuid::Uuid::new_v4().to_string();
    db.backend
        .execute(
            "UPDATE users SET principal_incarnation = ?2 WHERE id = ?1",
            &vals![user_id, rotated_incarnation],
        )
        .await
        .unwrap();
    assert!(
        db.webauthn_credential_by_id(cred_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(db.list_user_credentials(user_id).await.unwrap().is_empty());
    let stale_challenge = "assert-challenge-hash-stale";
    db.create_webauthn_challenge(stale_challenge, None, "assertion", 300, None)
        .await
        .unwrap();
    assert!(
        db.complete_webauthn_assertion_and_create_session(
            stale_challenge,
            "assertion",
            stored.id,
            user_id,
            &original_incarnation,
            7,
            3600,
            1,
        )
        .await
        .unwrap()
        .is_none()
    );

    // Restoring the incarnation and soft-deleting the passkey retains its
    // deleted row and sign_count floor so re-registering cannot reset the counter.
    db.backend
        .execute(
            "UPDATE users SET principal_incarnation = ?2 WHERE id = ?1",
            &vals![user_id, original_incarnation],
        )
        .await
        .unwrap();
    assert!(
        db.delete_webauthn_credential(user_id, stored.id)
            .await
            .unwrap()
    );
    assert!(
        db.webauthn_credential_by_id(cred_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(db.list_user_credentials(user_id).await.unwrap().is_empty());
    let retained_floor: i64 = db
        .backend
        .query_opt(
            "SELECT sign_count FROM webauthn_credentials WHERE credential_id = ?1 AND deleted_at IS NOT NULL",
            &vals![cred_id],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(retained_floor, 5);
    let rereg_challenge = "reg-challenge-reregister";
    db.create_webauthn_challenge(rereg_challenge, Some(user_id), "registration", 300, None)
        .await
        .unwrap();
    assert!(
        !db.complete_webauthn_registration(
            rereg_challenge,
            "registration",
            user_id,
            cred_id,
            pubkey,
            0,
            None,
            Some("Re-registered YubiKey"),
        )
        .await
        .unwrap_or(false),
        "re-registering a deleted credential ID cannot reset its counter floor"
    );
}

#[tokio::test]
async fn iam3_token_live_authority_filters_by_exact_target_scope() {
    use aos_hub_model::domain::{Permission, Principal};

    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("iam3-org", "IAM3 Org").await.unwrap();
    let org_scope = db.org_by_id(org_id).await.unwrap().unwrap().stable_id;
    let reg_a = db
        .create_managed_registry(org_id, "", "reg-a", "private", &[], false)
        .await
        .unwrap();
    let reg_b = db
        .create_managed_registry(org_id, "", "reg-b", "private", &[], false)
        .await
        .unwrap();
    let reg_a_scope = db.registry_authorization_scope(reg_a).await.unwrap();
    let reg_b_scope = db.registry_authorization_scope(reg_b).await.unwrap();

    let owner = db.create_user("owner@iam3.test", None).await.unwrap();
    let user = db.create_user("member@iam3.test", None).await.unwrap();
    db.grant_membership("user", owner, &org_scope, "owner")
        .await
        .unwrap();
    // Start as Maintainer on org so the org-scoped token can carry Read+Publish,
    // plus explicit Maintainer on reg_a; then demote org membership to Viewer.
    db.grant_membership("user", user, &org_scope, "maintainer")
        .await
        .unwrap();
    db.grant_membership("user", user, &reg_a_scope, "maintainer")
        .await
        .unwrap();

    let (token_id, raw_token) = db
        .create_token(
            Principal::user(user),
            &org_scope,
            &[Permission::Read, Permission::Publish],
            None,
            None,
        )
        .await
        .unwrap();

    // Demote org-level membership to Viewer while keeping Maintainer on reg_a.
    db.grant_membership("user", user, &org_scope, "viewer")
        .await
        .unwrap();

    // Target reg_a gets Read + Publish.
    let auth_a = db
        .validate_token_for_target(&raw_token, &reg_a_scope)
        .await
        .unwrap()
        .expect("token valid on reg_a");
    assert!(auth_a.permissions.contains(&Permission::Read));
    assert!(auth_a.permissions.contains(&Permission::Publish));

    // Sibling target reg_b gets ONLY Read (Publish from reg_a must not bleed).
    let auth_b = db
        .validate_token_for_target(&raw_token, &reg_b_scope)
        .await
        .unwrap()
        .expect("token valid on reg_b for read");
    assert!(auth_b.permissions.contains(&Permission::Read));
    assert!(!auth_b.permissions.contains(&Permission::Publish));

    // Revalidation and direct-identity helpers agree on exact target filtering.
    let reval_b = db
        .revalidate_token_for_target(&token_id, &reg_b_scope)
        .await
        .unwrap()
        .expect("revalidation on reg_b");
    assert_eq!(reval_b.permissions, vec![Permission::Read]);
    let direct_a = db
        .current_token_authority_for_target(&token_id, &reg_a_scope)
        .await
        .unwrap()
        .expect("direct authority on reg_a");
    assert!(direct_a.permissions.contains(&Permission::Publish));
    let direct_b = db
        .current_token_authority_for_target(&token_id, &reg_b_scope)
        .await
        .unwrap()
        .expect("direct authority on reg_b");
    assert!(!direct_b.permissions.contains(&Permission::Publish));

    // Once org Viewer is revoked, reg_a remains valid while reg_b fails closed.
    db.revoke_membership("user", user, &org_scope)
        .await
        .unwrap();
    assert!(
        db.validate_token_for_target(&raw_token, &reg_a_scope)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        db.validate_token_for_target(&raw_token, &reg_b_scope)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn iam33_principal_retirement_session_revocation_and_expiry_prune_cascades() {
    use aos_hub_model::domain::{Permission, Principal};

    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("iam33-org", "IAM33 Org").await.unwrap();
    let org_scope = db.org_by_id(org_id).await.unwrap().unwrap().stable_id;
    let owner = db.create_user("owner@iam33.test", None).await.unwrap();
    let user = db.create_user("member@iam33.test", None).await.unwrap();
    db.grant_membership("user", owner, &org_scope, "owner")
        .await
        .unwrap();
    db.grant_membership("user", user, &org_scope, "viewer")
        .await
        .unwrap();

    // 1. Session revocation clears session-bound WebAuthn challenges.
    let s1 = db.create_session(user, 3600, 1).await.unwrap();
    let s2 = db.create_session(user, 3600, 1).await.unwrap();
    let s1_id = db
        .validate_session(&s1)
        .await
        .unwrap()
        .unwrap()
        .session_id_hash;
    let s2_id = db
        .validate_session(&s2)
        .await
        .unwrap()
        .unwrap()
        .session_id_hash;
    let s1_binding = WebauthnChallengeBinding {
        session_id_hash: s1_id.clone(),
        reauthentication_generation: 0,
    };
    let s2_binding = WebauthnChallengeBinding {
        session_id_hash: s2_id.clone(),
        reauthentication_generation: 0,
    };
    db.create_webauthn_challenge("ch-s1", Some(user), "reauth", 300, Some(&s1_binding))
        .await
        .unwrap();
    db.create_webauthn_challenge("ch-s2", Some(user), "reauth", 300, Some(&s2_binding))
        .await
        .unwrap();
    db.revoke_session(&s1).await.unwrap();
    let ch1_left: i64 = db
        .backend
        .query_opt(
            "SELECT COUNT(*) FROM webauthn_challenges WHERE challenge = 'ch-s1'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    let ch2_left: i64 = db
        .backend
        .query_opt(
            "SELECT COUNT(*) FROM webauthn_challenges WHERE challenge = 'ch-s2'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(ch1_left, 0);
    assert_eq!(ch2_left, 1);

    // 2. User deletion soft-deletes passkeys (preserving sign_count floor) and
    // clears session-bound WebAuthn challenges.
    db.create_webauthn_challenge("ch-reg", Some(user), "registration", 300, None)
        .await
        .unwrap();
    assert!(
        db.complete_webauthn_registration(
            "ch-reg",
            "registration",
            user,
            "iam33-cred-1",
            "pubkey-bytes",
            9,
            None,
            Some("Key"),
        )
        .await
        .unwrap()
    );
    db.delete_user(user).await.unwrap();
    assert!(db.list_user_credentials(user).await.unwrap().is_empty());
    let deleted_floor: i64 = db
        .backend
        .query_opt(
            "SELECT sign_count FROM webauthn_credentials WHERE credential_id = 'iam33-cred-1' AND deleted_at IS NOT NULL",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(deleted_floor, 9);
    let ch2_after_delete: i64 = db
        .backend
        .query_opt(
            "SELECT COUNT(*) FROM webauthn_challenges WHERE session_id_hash = ?1",
            &vals![s2_id],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(ch2_after_delete, 0);

    // 3. Expired uncollected device code prune revokes its issued token, while
    // a collected device code's token is spared.
    let (_dc_uncollected, uc_uncollected, _) = db
        .start_device_authorization(&org_scope, &[Permission::Read])
        .await
        .unwrap();
    let (dc_collected, uc_collected, _) = db
        .start_device_authorization(&org_scope, &[Permission::Read])
        .await
        .unwrap();
    let owner_grants = db.effective_scopes(Principal::user(owner)).await.unwrap();
    assert!(
        db.approve_device(&uc_uncollected, Principal::user(owner), &owner_grants)
            .await
            .unwrap()
    );
    assert!(
        db.approve_device(&uc_collected, Principal::user(owner), &owner_grants)
            .await
            .unwrap()
    );
    let uncollected_tok_id: String = db
        .backend
        .query_opt(
            "SELECT issued_token_id FROM device_codes WHERE user_code = ?1",
            &vals![uc_uncollected],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    let DevicePollResult::Approved(collected_grant) = db.poll_device(&dc_collected).await.unwrap()
    else {
        panic!("expected collected grant");
    };
    let future = aos_hub_model::clock::now_unix_secs() + 10_000;
    db.prune_expired_device_codes(future, 100).await.unwrap();
    assert!(
        db.revalidate_token(&uncollected_tok_id)
            .await
            .unwrap()
            .is_none(),
        "uncollected expired device code token must be revoked"
    );
    assert!(
        db.revalidate_token(&collected_grant.auth.token_id)
            .await
            .unwrap()
            .is_some(),
        "collected device code token must remain valid"
    );

    // 4. Hard-purging an org cascades service-account tokens, refresh families,
    // device codes, OIDC flows, and invitations.
    let sa_id = db.create_service_account(org_id, "ci-bot").await.unwrap();
    db.grant_membership("service_account", sa_id, &org_scope, "viewer")
        .await
        .unwrap();
    let (sa_tok_id, _) = db
        .create_token(
            Principal::service_account(sa_id),
            &org_scope,
            &[Permission::Read],
            None,
            None,
        )
        .await
        .unwrap();
    db.create_oidc_flow(
        "iam33-oidc-state",
        org_id,
        "v1",
        "nonce",
        "pkce",
        &"4".repeat(64),
        None,
        600,
    )
    .await
    .unwrap();
    db.soft_delete_org(org_id, 0).await.unwrap();
    db.hard_purge_org(org_id, future).await.unwrap();
    let leftover_sa_tok: i64 = db
        .backend
        .query_opt(
            "SELECT COUNT(*) FROM tokens WHERE id = ?1",
            &vals![sa_tok_id],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    let leftover_oidc: i64 = db
        .backend
        .query_opt(
            "SELECT COUNT(*) FROM oidc_flows WHERE state = 'iam33-oidc-state'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(leftover_sa_tok, 0);
    assert_eq!(leftover_oidc, 0);
}
