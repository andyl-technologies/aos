//! Eligibility, receipt verification and permission rules of inline phases.

use super::*;
use aos_hub_db::db::DirectInlinePlacementCondition;
use aos_hub_db::db::fixtures::direct_upload::original;

const ETAG: &str = "\"0123456789abcdef0123456789abcdef\"";

fn keys() -> (StorageWorkKey, StorageWorkKey) {
    (
        StorageWorkKey::new("inline-storage-key-at-least-thirty-two-bytes").unwrap(),
        StorageWorkKey::new("inline-guard-key-at-least-thirty-two-bytes!!").unwrap(),
    )
}

/// Builds a two-placement inline pointer original from the SQL fixture.
async fn pointer() -> DirectInlineObjectRecord {
    let directory = tempfile::tempdir().unwrap();
    let db = Database::open(&directory.path().join("inline.sqlite"))
        .await
        .unwrap();
    let mut admission = original(&db).await.admission;
    admission.intent.target = DirectUploadTarget::PublicationObject {
        publication_id: "publication".into(),
        surface_object_id: WireInteger::new(7),
        path: "refs/heads/main".into(),
    };
    admission.intent.dependency_phase = DirectDependencyPhase::Visibility;
    let mut second = admission.placements[0].clone();
    second.placement_id = WireInteger::new(2);
    admission.placements.push(second);
    admission.logical_fingerprint = admission.fingerprint("deployment").unwrap();
    let conditions = vec![
        DirectInlinePlacementCondition {
            placement_id: WireInteger::new(1),
            condition: DirectInlineCondition::Match { etag: ETAG.into() },
        },
        DirectInlinePlacementCondition {
            placement_id: WireInteger::new(2),
            condition: DirectInlineCondition::Absent {},
        },
    ];
    DirectInlineObjectRecord::authorized(admission, "registry:scope".into(), conditions, 10)
        .unwrap()
}

fn receipt(record: &DirectInlineObjectRecord, placement: u64) -> DirectInlineReceipt {
    let admission = &record.admission;
    let session = DirectSessionRef {
        session_id: admission.session_id.clone(),
        logical_fingerprint: admission.logical_fingerprint.clone(),
    };
    let placement_id = WireInteger::new(placement);
    DirectInlineReceipt {
        deployment_id: "deployment".into(),
        operation_id: direct_inline_operation_id(&session, placement_id).unwrap(),
        session,
        admission_digest: direct_inline_admission_digest(admission).unwrap(),
        placement_id,
        permission_digest: "5".repeat(64),
        sha256: admission.intent.expected_sha256.clone(),
        byte_size: admission.intent.byte_size,
        final_etag: ETAG.into(),
        provider_version: None,
    }
}

fn code(error: &anyhow::Error) -> Option<DirectItemErrorCode> {
    error
        .downcast_ref::<DirectUploadRefusal>()
        .map(|refusal| refusal.code)
}

fn context() -> DirectRequestContext {
    DirectRequestContext {
        deployment_id: "deployment".into(),
        executor_public_origin: "https://executor.test".into(),
        public_authority: "hub.test".into(),
        foreground: DirectForegroundBudget {
            invocation_id: "0".repeat(64),
            issued_at: WireInteger::new(10),
            expires_at: WireInteger::new(30),
        },
        request_nonce: "1".repeat(64),
        request_body_sha256: "2".repeat(64),
        public_method: "POST".into(),
        public_path: DIRECT_INLINE_PUBLIC_PATH.into(),
        issued_at: WireInteger::new(10),
        expires_at: WireInteger::new(30),
    }
}

#[tokio::test]
async fn only_bounded_visibility_publication_objects_are_inline() {
    let record = pointer().await;
    assert!(inline_eligibility(&record.admission.intent).is_ok());

    let mut content = record.admission.intent.clone();
    content.dependency_phase = DirectDependencyPhase::Content;
    let error = inline_eligibility(&content).unwrap_err();
    assert_eq!(code(&error), Some(DirectItemErrorCode::StagedRequired));

    let mut large = record.admission.intent.clone();
    large.byte_size = WireInteger::new(MAX_DIRECT_INLINE_OBJECT_BYTES + 1);
    let error = inline_eligibility(&large).unwrap_err();
    assert_eq!(code(&error), Some(DirectItemErrorCode::StagedRequired));

    let mut malformed = record.admission.intent.clone();
    malformed.client_operation_id = "not-a-digest".into();
    let error = inline_eligibility(&malformed).unwrap_err();
    assert_eq!(code(&error), Some(DirectItemErrorCode::Invalid));
}

#[tokio::test]
async fn receipts_need_guard_provenance_and_one_per_placement() {
    let (storage, guard) = keys();
    let record = pointer().await;
    let first = receipt(&record, 1).sign(&guard).unwrap();
    let second = receipt(&record, 2).sign(&guard).unwrap();
    let verify = |signed: &[&DirectSignedInlineReceipt]| {
        verified_inline_receipts(&record.admission, signed, &guard, "deployment")
    };

    // Receipts are returned in placement order whatever their submitted order.
    let ordered = verify(&[&second, &first]).unwrap();
    assert_eq!(ordered, vec![first.receipt.clone(), second.receipt.clone()]);

    let invalid = |result: Result<Vec<DirectInlineReceipt>>| {
        code(&result.unwrap_err()) == Some(DirectItemErrorCode::Invalid)
    };
    assert!(invalid(verify(&[&first])));
    assert!(invalid(verify(&[&first, &first, &second])));
    let forged = receipt(&record, 2).sign(&storage).unwrap();
    assert!(invalid(verify(&[&first, &forged])));
    let mut other = receipt(&record, 2);
    other.byte_size = WireInteger::new(record.admission.intent.byte_size.get() + 1);
    let other = other.sign(&guard).unwrap();
    assert!(invalid(verify(&[&first, &other])));
}

#[tokio::test]
async fn receipts_group_by_original_in_first_appearance_order() {
    let (_, guard) = keys();
    let record = pointer().await;
    let mut foreign = receipt(&record, 1);
    foreign.session.session_id = "9".repeat(64);
    let receipts = vec![
        receipt(&record, 1).sign(&guard).unwrap(),
        foreign.sign(&guard).unwrap(),
        receipt(&record, 2).sign(&guard).unwrap(),
    ];
    let groups = group_inline_receipts(&receipts).unwrap();
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].0, record.admission.session_id);
    assert_eq!(groups[0].1.len(), 2);
    assert_eq!(groups[1].1.len(), 1);
}

#[tokio::test]
async fn permissions_carry_the_retained_condition_and_earliest_expiry() {
    let (storage, _) = keys();
    let record = pointer().await;
    let permissions = inline_permissions(&record, &context(), &storage, 12).unwrap();
    assert_eq!(permissions.len(), 2);
    for (signed, item) in permissions.iter().zip(&record.conditions) {
        let permission = signed.verify(&storage, "deployment", 12).unwrap();
        permission.validate_for(&record.admission).unwrap();
        assert_eq!(permission.condition, item.condition);
        assert_eq!(permission.placement_id, item.placement_id);
        // The fixture admission horizon (100) outlives the request (30).
        assert_eq!(permission.expires_at.get(), 30);
    }

    let mut short = record.clone();
    short.admission.expires_at = WireInteger::new(20);
    let permissions = inline_permissions(&short, &context(), &storage, 12).unwrap();
    assert!(
        permissions
            .iter()
            .all(|signed| signed.permission.expires_at.get() == 20)
    );
}

#[test]
fn push_inline_error_walks_error_chain_for_wrapped_refusals() {
    let mut reply = empty_reply();

    let expired = anyhow::Error::new(DirectUploadRefusal {
        code: DirectItemErrorCode::Expired,
    })
    .context("direct original admission expired");
    push_inline_error(&mut reply, "item-expired", &expired);

    let blocked = anyhow::Error::new(DirectUploadRefusal {
        code: DirectItemErrorCode::BlockedUnknown,
    })
    .context("direct original has unknown provider effect")
    .context("inline authorization refused");
    push_inline_error(&mut reply, "item-blocked", &blocked);

    let denied = anyhow::Error::new(DirectUploadRefusal {
        code: DirectItemErrorCode::Denied,
    })
    .context("principal revoked");
    push_inline_error(&mut reply, "item-denied", &denied);

    let unexpected = anyhow::anyhow!("transient backend fault");
    push_inline_error(&mut reply, "item-unexpected", &unexpected);

    assert_eq!(
        reply.errors,
        vec![
            DirectItemError {
                item_id: "item-expired".into(),
                code: DirectItemErrorCode::Expired,
            },
            DirectItemError {
                item_id: "item-blocked".into(),
                code: DirectItemErrorCode::BlockedUnknown,
            },
            DirectItemError {
                item_id: "item-denied".into(),
                code: DirectItemErrorCode::Denied,
            },
            DirectItemError {
                item_id: "item-unexpected".into(),
                code: DirectItemErrorCode::Unavailable,
            },
        ]
    );
}

struct ClockAuthority {
    now: std::sync::Mutex<Result<i64, String>>,
}

impl ClockAuthority {
    fn at(now: i64) -> Arc<Self> {
        Arc::new(Self {
            now: std::sync::Mutex::new(Ok(now)),
        })
    }

    fn set(&self, next: Result<i64, &str>) {
        *self.now.lock().unwrap() = next.map_err(str::to_owned);
    }
}

#[async_trait::async_trait]
impl DirectUploadAuthority for ClockAuthority {
    fn invocation(&self) -> Arc<dyn DirectUploadAuthority> {
        Arc::new(Self {
            now: std::sync::Mutex::new(self.now.lock().unwrap().clone()),
        })
    }

    fn current_time(&self) -> Result<i64> {
        self.now
            .lock()
            .unwrap()
            .clone()
            .map_err(|message| anyhow::anyhow!(message))
    }

    async fn capabilities(
        &self,
        _claims: &Claims,
        _target: &DirectCapabilitiesTarget,
        _now: i64,
    ) -> Result<DirectUploadCapabilities> {
        anyhow::bail!("unused in inline clock tests")
    }

    async fn resolve_admission(
        &self,
        _claims: &Claims,
        _context: &DirectRequestContext,
        _intent: &DirectUploadIntent,
        _now: i64,
    ) -> Result<ResolvedDirectAdmission> {
        anyhow::bail!("unused in inline clock tests")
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
        anyhow::bail!("unused in inline clock tests")
    }

    async fn verify_stage(
        &self,
        _context: &DirectRequestContext,
        _record: &DirectUploadSessionRecord,
        _evidence: &DirectVerifiedStageEvidence,
        _now: i64,
    ) -> Result<DirectDependencyPhase> {
        anyhow::bail!("unused in inline clock tests")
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
        anyhow::bail!("unused in inline clock tests")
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
        anyhow::bail!("unused in inline clock tests")
    }

    async fn verify_abort(
        &self,
        _claims: &Claims,
        _context: &DirectRequestContext,
        _record: &DirectUploadSessionRecord,
        _evidence: &DirectAbortEvidence,
        _now: i64,
    ) -> Result<Vec<CheckedStatement>> {
        anyhow::bail!("unused in inline clock tests")
    }
}

fn test_claims(exp: i64) -> Claims {
    Claims {
        sub: "token-1".into(),
        scope: "instance".into(),
        perms: vec!["publish".into()],
        owner_kind: "user".into(),
        owner_id: 1,
        owner_incarnation: Some("inc-1".into()),
        iat: 10,
        exp,
        provenance: aos_hub_model::auth::jwt::BearerProvenance::AccessToken,
        browser_session_id_hash: None,
        authz_version: "1".into(),
    }
}

#[tokio::test]
async fn before_inline_deadline_returns_typed_deadline_exceeded() {
    let db = Arc::new(Database::open_in_memory().await.unwrap());
    tokio::time::pause();
    let authority = ClockAuthority::at(15);
    let service = DirectUploadService::new(db, authority.clone());
    let (storage, guard) = keys();
    let claims = test_claims(100);
    let ctx = context();
    let actor = DirectActorSlot {
        kind: DirectActorKind::User,
        numeric_id: WireInteger::new(1),
        incarnation: "inc-1".into(),
    };
    let request = InlineRequest {
        claims: &claims,
        context: &ctx,
        actor: &actor,
        principal: "principal-1",
        authority: authority.as_ref(),
        keys: DirectInlineKeys {
            storage: &storage,
            guard: &guard,
        },
        now: 15,
    };

    let error = service
        .before_inline_deadline(&request, std::future::pending::<Vec<Result<()>>>())
        .await
        .unwrap_err();
    assert_eq!(
        error
            .chain()
            .find_map(|cause| cause.downcast_ref::<DirectInlineUnavailable>()),
        Some(&DirectInlineUnavailable::DeadlineExceeded)
    );
}

#[tokio::test]
async fn refresh_inline_time_separates_context_deadline_from_jwt_expiry() {
    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let authority = ClockAuthority::at(31);
    let service = DirectUploadService::new(db, authority.clone());
    let (storage, guard) = keys();
    let ctx = context();
    let actor = DirectActorSlot {
        kind: DirectActorKind::User,
        numeric_id: WireInteger::new(1),
        incarnation: "inc-1".into(),
    };

    // Valid bearer token with elapsed 30s request context -> retryable 503.
    let valid_claims = test_claims(100);
    let request = InlineRequest {
        claims: &valid_claims,
        context: &ctx,
        actor: &actor,
        principal: "principal-1",
        authority: authority.as_ref(),
        keys: DirectInlineKeys {
            storage: &storage,
            guard: &guard,
        },
        now: 15,
    };
    let deadline_error = service.refresh_inline_time(&request).unwrap_err();
    assert_eq!(
        deadline_error
            .chain()
            .find_map(|cause| cause.downcast_ref::<DirectInlineUnavailable>()),
        Some(&DirectInlineUnavailable::DeadlineExceeded)
    );

    // Expired bearer token -> genuine auth refusal (NOT DirectInlineUnavailable).
    let expired_claims = test_claims(25);
    let expired_request = InlineRequest {
        claims: &expired_claims,
        ..request
    };
    let auth_error = service.refresh_inline_time(&expired_request).unwrap_err();
    assert!(
        auth_error
            .chain()
            .all(|cause| !cause.is::<DirectInlineUnavailable>())
    );
    assert_eq!(code(&auth_error), Some(DirectItemErrorCode::Denied));

    // Clock failure -> retryable 503 backend unavailable.
    authority.set(Err("clock unavailable"));
    let clock_error = service.refresh_inline_time(&request).unwrap_err();
    assert_eq!(
        clock_error
            .chain()
            .find_map(|cause| cause.downcast_ref::<DirectInlineUnavailable>()),
        Some(&DirectInlineUnavailable::BackendUnavailable)
    );
}
