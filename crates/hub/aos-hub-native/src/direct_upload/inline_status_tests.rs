//! Verifies HTTP status mapping for Native inline control phases.
//!
//! Inline authority deadline expiry and transient backend failures must return
//! HTTP `503 Service Unavailable` so clients retry instead of aborting on
//! `401 Unauthorized`, while genuine authentication, envelope, and actor
//! refusals must continue to return `401 Unauthorized`.

use std::sync::{Arc, Mutex};

use anyhow::Result;
use aos_hub_db::backend::CheckedStatement;
use aos_hub_db::db::{Database, DirectUploadSessionRecord};
use aos_hub_db::direct_upload::*;
use aos_hub_db::hybrid_ingress::{HybridIngressAssertion, HybridOriginRequest};
use aos_hub_db::storage_work::StorageWorkKey;
use aos_hub_model::auth::jwt::{Claims, JwtKeys};
use aos_hub_model::domain::{Permission, Principal};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};

use super::DirectUploadTransport;
use aos_hub_service::direct_upload::DirectUploadService;

const DEPLOYMENT_ID: &str = "deployment-inline-status";
const EXECUTOR_ORIGIN: &str = "https://direct.example";
const PUBLIC_AUTHORITY: &str = "hub.example";

struct TestAuthority {
    time_override: Arc<Mutex<Option<i64>>>,
}

impl TestAuthority {
    fn new(time_override: Arc<Mutex<Option<i64>>>) -> Self {
        Self { time_override }
    }
}

#[async_trait::async_trait]
impl DirectUploadAuthority for TestAuthority {
    fn invocation(&self) -> Arc<dyn DirectUploadAuthority> {
        Arc::new(Self {
            time_override: Arc::clone(&self.time_override),
        })
    }

    fn current_time(&self) -> Result<i64> {
        if let Some(time) = *self.time_override.lock().unwrap() {
            return Ok(time);
        }
        Ok(aos_hub_model::clock::now_unix_secs())
    }

    async fn capabilities(
        &self,
        _claims: &Claims,
        _target: &DirectCapabilitiesTarget,
        _now: i64,
    ) -> Result<DirectUploadCapabilities> {
        anyhow::bail!("unused in inline transport status tests")
    }

    async fn resolve_admission(
        &self,
        _claims: &Claims,
        _context: &DirectRequestContext,
        _intent: &DirectUploadIntent,
        _now: i64,
    ) -> Result<ResolvedDirectAdmission> {
        anyhow::bail!("unused in inline transport status tests")
    }

    async fn authorize_session(
        &self,
        _claims: &Claims,
        _context: &DirectRequestContext,
        _record: &DirectUploadSessionRecord,
        _action: DirectLogicalAction,
        _metadata_phase: Option<DirectPositiveMetadataPhase>,
        _now: i64,
    ) -> Result<()> {
        anyhow::bail!("unused in inline transport status tests")
    }

    async fn verify_stage(
        &self,
        _context: &DirectRequestContext,
        _record: &DirectUploadSessionRecord,
        _evidence: &DirectVerifiedStageEvidence,
        _now: i64,
    ) -> Result<DirectDependencyPhase> {
        anyhow::bail!("unused in inline transport status tests")
    }

    async fn prepare_baselines(
        &self,
        _claims: &Claims,
        _context: &DirectRequestContext,
        _record: &DirectUploadSessionRecord,
        _evidence: &[DirectDestinationBaselineEvidence],
        _witnesses: &[DirectDestinationBaselineWitness],
        _settled: &[DirectSettledPlacement],
        _now: i64,
    ) -> Result<DirectBaselinePreparation> {
        anyhow::bail!("unused in inline transport status tests")
    }

    async fn retain_baselines(
        &self,
        _context: &DirectRequestContext,
        _items: &[(&DirectUploadSessionRecord, &DirectBaselinePreparation)],
    ) -> Vec<Result<()>> {
        Vec::new()
    }

    async fn verify_final(
        &self,
        _claims: &Claims,
        _context: &DirectRequestContext,
        _record: &DirectUploadSessionRecord,
        _evidence: &DirectCompletionEvidence,
        _guards: &[DirectFinalGuardRecord],
        _now: i64,
    ) -> Result<Vec<CheckedStatement>> {
        anyhow::bail!("unused in inline transport status tests")
    }

    async fn verify_abort(
        &self,
        _claims: &Claims,
        _context: &DirectRequestContext,
        _record: &DirectUploadSessionRecord,
        _evidence: &DirectAbortEvidence,
        _now: i64,
    ) -> Result<Vec<CheckedStatement>> {
        anyhow::bail!("unused in inline transport status tests")
    }
}

struct InlineHarness {
    db: Arc<Database>,
    user_id: i64,
    transport: DirectUploadTransport,
    logical_key: StorageWorkKey,
    jwt_keys: JwtKeys,
    bearer: String,
    token_id: String,
    time_override: Arc<Mutex<Option<i64>>>,
}

impl InlineHarness {
    async fn new() -> Self {
        let db = Arc::new(Database::open_in_memory().await.unwrap());
        let user_id = db
            .create_user("inline-status@example.test", Some("Inline Status"))
            .await
            .unwrap();
        db.grant_membership("user", user_id, "instance", "owner")
            .await
            .unwrap();
        let (token_id, token_secret) = db
            .create_token(
                Principal::user(user_id),
                "instance",
                &[Permission::Publish],
                None,
                None,
            )
            .await
            .unwrap();
        let jwt_keys = JwtKeys::random();
        let token_auth = db.validate_token(&token_secret).await.unwrap().unwrap();
        let bearer = jwt_keys.mint(&token_auth, 900).unwrap();

        let logical_key =
            StorageWorkKey::new("inline-transport-logical-key-at-least-32-bytes").unwrap();
        let guard_key =
            StorageWorkKey::new("inline-transport-guard-key-at-least-32-bytes!!").unwrap();
        let time_override = Arc::new(Mutex::new(None));
        let authority = Arc::new(TestAuthority::new(Arc::clone(&time_override)));
        let service = DirectUploadService::new(Arc::clone(&db), authority);
        let transport = DirectUploadTransport::new(
            service,
            jwt_keys.clone(),
            logical_key.clone(),
            DEPLOYMENT_ID.into(),
            EXECUTOR_ORIGIN.into(),
            1,
        )
        .unwrap()
        .with_inline_guard_key(guard_key)
        .unwrap();

        Self {
            db,
            user_id,
            transport,
            logical_key,
            jwt_keys,
            bearer,
            token_id,
            time_override,
        }
    }

    fn inline_context(now: u64, ttl_secs: u64) -> DirectRequestContext {
        DirectRequestContext {
            deployment_id: DEPLOYMENT_ID.into(),
            executor_public_origin: EXECUTOR_ORIGIN.into(),
            public_authority: PUBLIC_AUTHORITY.into(),
            request_nonce: "aa".repeat(32),
            request_body_sha256: "bb".repeat(32),
            public_method: "POST".into(),
            public_path: DIRECT_INLINE_PUBLIC_PATH.into(),
            issued_at: WireInteger::new(now),
            expires_at: WireInteger::new(now + ttl_secs),
            foreground: DirectForegroundBudget {
                invocation_id: "cc".repeat(32),
                issued_at: WireInteger::new(now),
                expires_at: WireInteger::new(now + ttl_secs),
            },
        }
    }

    fn signed_request(
        &self,
        bearer: &str,
        signing_key: &StorageWorkKey,
        envelope: &DirectInlineRequestEnvelope,
    ) -> Request<Body> {
        let signed = sign_direct_inline_request(signing_key, envelope).unwrap();
        let now = aos_hub_model::clock::now_unix_secs();
        let ingress = HybridIngressAssertion {
            version: 1,
            deployment_id: DEPLOYMENT_ID.into(),
            deployment_incarnation: None,
            issued_at: now,
            expires_at: now + 60,
            request_id: "req-inline-status".into(),
            scheme: "https".into(),
            authority: PUBLIC_AUTHORITY.into(),
            method: "POST".into(),
            path_and_query: DIRECT_INLINE_PUBLIC_PATH.into(),
            body_sha256: "dd".repeat(32),
            upload_phase: Some(envelope.request.phase().into()),
            client_ip: "127.0.0.1".into(),
        };
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(DIRECT_INLINE_PUBLIC_PATH)
            .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
            .header(DIRECT_LOGICAL_SIGNATURE_HEADER, signed.signature)
            .body(Body::from(signed.body))
            .unwrap();
        request.extensions_mut().insert(HybridOriginRequest);
        request.extensions_mut().insert(ingress);
        request
    }
}

fn pointer_intent(operation_digit: char) -> DirectUploadIntent {
    DirectUploadIntent {
        version: 1,
        client_operation_id: operation_digit.to_string().repeat(64),
        target: DirectUploadTarget::PublicationObject {
            publication_id: "pub-inline-status".into(),
            surface_object_id: WireInteger::new(1),
            path: "refs/heads/main".into(),
        },
        expected_sha256: "1".repeat(64),
        byte_size: WireInteger::new(64),
        part_size: WireInteger::new(MIN_DIRECT_PART_BYTES),
        dependency_phase: DirectDependencyPhase::Visibility,
        transfer_mode: DirectTransferMode::DirectRequired,
    }
}

#[tokio::test]
async fn inline_authority_deadline_expiry_returns_service_unavailable_not_unauthorized() {
    let harness = InlineHarness::new().await;
    let now = u64::try_from(aos_hub_model::clock::now_unix_secs()).unwrap();
    let context = InlineHarness::inline_context(now, 30);

    // Simulate the 30-second foreground request window expiring before the
    // phase finishes while the caller's 15-minute JWT is still valid.
    *harness.time_override.lock().unwrap() = Some(i64::try_from(now + 35).unwrap());

    let envelope = DirectInlineRequestEnvelope {
        context,
        request: DirectInlineLogicalRequest::Authorize {
            intents: vec![pointer_intent('a')],
        },
    };
    let request = harness.signed_request(&harness.bearer, &harness.logical_key, &envelope);
    let response = harness.transport.handle(request).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn genuine_inline_auth_envelope_and_actor_refusals_return_unauthorized() {
    let harness = InlineHarness::new().await;
    let now = u64::try_from(aos_hub_model::clock::now_unix_secs()).unwrap();

    // 1. Forged inline storage-work signature -> 401.
    let wrong_key = StorageWorkKey::new("inline-transport-wrong-key-at-least-32-bytes!").unwrap();
    let envelope = DirectInlineRequestEnvelope {
        context: InlineHarness::inline_context(now, 30),
        request: DirectInlineLogicalRequest::Authorize {
            intents: vec![pointer_intent('a')],
        },
    };
    let forged = harness.signed_request(&harness.bearer, &wrong_key, &envelope);
    assert_eq!(
        harness.transport.handle(forged).await.status(),
        StatusCode::UNAUTHORIZED
    );

    // 2. Duplicate client_operation_id in Authorize -> 401.
    let duplicate = DirectInlineRequestEnvelope {
        context: InlineHarness::inline_context(now, 30),
        request: DirectInlineLogicalRequest::Authorize {
            intents: vec![pointer_intent('b'), pointer_intent('b')],
        },
    };
    let dup_req = harness.signed_request(&harness.bearer, &harness.logical_key, &duplicate);
    assert_eq!(
        harness.transport.handle(dup_req).await.status(),
        StatusCode::UNAUTHORIZED
    );

    // 3. Bearer JWT that expires before the post-work clock check -> 401.
    let (_, short_secret) = harness
        .db
        .create_token(
            Principal::user(harness.user_id),
            "instance",
            &[Permission::Publish],
            None,
            None,
        )
        .await
        .unwrap();
    let short_auth = harness
        .db
        .validate_token(&short_secret)
        .await
        .unwrap()
        .unwrap();
    let short_bearer = harness.jwt_keys.mint(&short_auth, 10).unwrap();
    *harness.time_override.lock().unwrap() = Some(i64::try_from(now + 15).unwrap());
    let short_req = harness.signed_request(&short_bearer, &harness.logical_key, &envelope);
    assert_eq!(
        harness.transport.handle(short_req).await.status(),
        StatusCode::UNAUTHORIZED
    );
    *harness.time_override.lock().unwrap() = None;

    // 4. Revoked token (`current_authenticated_actor` returns Ok(None)) -> 401.
    harness.db.revoke_token(&harness.token_id).await.unwrap();
    let revoked = harness.signed_request(&harness.bearer, &harness.logical_key, &envelope);
    assert_eq!(
        harness.transport.handle(revoked).await.status(),
        StatusCode::UNAUTHORIZED
    );
}
