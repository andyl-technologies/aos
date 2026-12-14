//! Deferred credential loading, bearer challenge scoping, redaction, and token refresh tests.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use aos_oci::{PullOptions, PushOptions, RegistryClient};
use axum::Router;
use axum::body::Body;
use axum::http::header::WWW_AUTHENTICATE;
use axum::http::{Response, StatusCode};
use axum::routing::any;

use crate::harness::{TestHarness, fixture_seed};
use crate::registry_mock::{SpawnedServer, TestRegistry};
use crate::support;

#[tokio::test]
async fn deferred_credentials_are_unused_for_public_and_anonymous_bearer_pulls() {
    for anonymous in [true, false] {
        let fixture = support::fixture();
        let registry = TestRegistry::spawn(Some(fixture_seed(&fixture))).await;
        registry.state.anonymous.store(anonymous, Ordering::SeqCst);
        let client = RegistryClient::with_credential_provider(
            &registry.reference,
            Some(&registry.origin),
            || async { anyhow::bail!("public requests must not load stored credentials") },
        )
        .expect("deferred client");
        let parent = tempfile::tempdir().expect("pull parent");
        client
            .pull(
                &registry.reference,
                &PullOptions::native(parent.path().join("layout")),
            )
            .await
            .expect("public pull");
        assert_eq!(registry.state.token_requests(), u64::from(!anonymous));
    }
}

#[tokio::test]
async fn deferred_credentials_authenticate_once_and_preserve_provider_errors() {
    for failure in [false, true] {
        let fixture = support::fixture();
        let registry = TestRegistry::spawn(Some(fixture_seed(&fixture))).await;
        registry.state.require_seed.store(true, Ordering::SeqCst);
        let calls = Arc::new(AtomicU64::new(0));
        let provider_calls = calls.clone();
        let client = RegistryClient::with_credential_provider(
            &registry.reference,
            Some(&registry.origin),
            move || {
                provider_calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    anyhow::ensure!(!failure, "refreshing matching profile failed");
                    Ok(Some("hub-seed-secret".to_string()))
                }
            },
        )
        .expect("deferred client");
        let parent = tempfile::tempdir().expect("pull parent");
        let result = client
            .pull(
                &registry.reference,
                &PullOptions::native(parent.path().join("layout")),
            )
            .await;
        if failure {
            assert!(
                format!("{:#}", result.expect_err("provider failure"))
                    .contains("refreshing matching profile failed")
            );
        } else {
            result.expect("private pull");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(registry.state.token_requests(), if failure { 1 } else { 2 });
    }
}

#[tokio::test]
async fn deferred_credentials_retry_an_anonymous_token_with_insufficient_scope() {
    let fixture = support::fixture();
    let registry = TestRegistry::spawn(Some(fixture_seed(&fixture))).await;
    registry
        .state
        .anonymous_token_denied
        .store(true, Ordering::SeqCst);
    let calls = Arc::new(AtomicU64::new(0));
    let provider_calls = calls.clone();
    let client = RegistryClient::with_credential_provider(
        &registry.reference,
        Some(&registry.origin),
        move || {
            provider_calls.fetch_add(1, Ordering::SeqCst);
            async { Ok(Some("hub-seed-secret".to_string())) }
        },
    )
    .expect("deferred client");
    let parent = tempfile::tempdir().expect("pull parent");
    client
        .pull(
            &registry.reference,
            &PullOptions::native(parent.path().join("layout")),
        )
        .await
        .expect("authenticated pull after reduced anonymous grant");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(registry.state.token_requests(), 2);
}

#[tokio::test]
async fn deferred_credentials_are_not_loaded_for_a_cross_origin_plaintext_realm() {
    let server = SpawnedServer::spawn(Router::new().fallback(any(|| async {
        Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(
                WWW_AUTHENTICATE,
                "Bearer realm=\"http://127.0.0.1:9/token\"",
            )
            .body(Body::empty())
            .expect("challenge")
    })))
    .await;
    let reference = server.reference("aos:latest");
    let client = RegistryClient::with_credential_provider(
        &reference,
        Some(&format!("http://{}", server.address)),
        || async { panic!("cross-origin realm must not load credentials") },
    )
    .expect("deferred client");
    let parent = tempfile::tempdir().expect("pull parent");
    let error = client
        .pull(
            &reference,
            &PullOptions::native(parent.path().join("layout")),
        )
        .await
        .expect_err("unsafe realm");
    assert!(format!("{error:#}").contains("plaintext Bearer realm must match"));
}

#[tokio::test]
async fn bearer_failures_never_render_seed_credentials() {
    let secret = "credential-that-must-not-appear";
    let harness = TestHarness::for_pull(Some(secret)).await;
    harness
        .registry
        .state
        .fail_token
        .store(true, Ordering::SeqCst);
    let error = harness
        .client
        .pull(&harness.registry.reference, &harness.pull_options("layout"))
        .await
        .expect_err("token service failure");
    assert!(!format!("{error:#}").contains(secret));
}

#[tokio::test]
async fn bearer_challenge_accepts_only_same_repository_action_subsets() {
    let harness = TestHarness::for_push(Some("hub-seed-secret")).await;
    harness
        .registry
        .state
        .set_challenge_scope("repository:aos:pull");
    let options = PushOptions::native(harness.fixture.root().to_path_buf(), harness.upload_state());

    harness
        .client
        .push(&harness.registry.reference, &options)
        .await
        .expect("same-repository pull challenge must narrow pull,push");
    assert_eq!(
        harness.registry.state.token_scopes(),
        vec![vec!["repository:aos:pull,push".to_string()]]
    );

    assert_push_challenge_rejected("repository:other:pull").await;
    assert_push_challenge_rejected("repository:aos:pull,delete").await;
}

async fn assert_push_challenge_rejected(challenge_scope: &str) {
    let harness = TestHarness::for_push(Some("hub-seed-secret")).await;
    harness.registry.state.set_challenge_scope(challenge_scope);
    let options = PushOptions::native(harness.fixture.root().to_path_buf(), harness.upload_state());

    let error = harness
        .client
        .push(&harness.registry.reference, &options)
        .await
        .expect_err("challenge must not expand the requested repository grant");
    assert!(
        error
            .to_string()
            .contains("different repository or additional action scope")
    );
    assert_eq!(harness.registry.state.token_requests(), 0);
}

#[tokio::test]
async fn an_expired_cached_registry_token_is_refreshed_once() {
    let harness = TestHarness::for_pull(Some("hub-seed-secret")).await;
    harness
        .client
        .pull(&harness.registry.reference, &harness.pull_options("first"))
        .await
        .expect("initial authenticated pull");
    harness
        .registry
        .state
        .reject_registry_token_once
        .store(true, Ordering::SeqCst);
    harness
        .client
        .pull(&harness.registry.reference, &harness.pull_options("second"))
        .await
        .expect("pull after token refresh");
    assert_eq!(harness.registry.state.token_requests(), 2);
}
