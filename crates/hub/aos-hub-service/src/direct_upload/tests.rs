//! Logical stage advancement requires an independent configured authority.

use super::DirectUploadService;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use async_trait::async_trait;

use super::*;
use aos_hub_db::backend::CheckedStatement;
use aos_hub_db::db::fixtures::direct_upload::{complete, original, stage};
use aos_hub_model::auth::jwt::Claims;
use aos_hub_model::auth::jwt::JwtKeys;
use aos_hub_model::domain::Permission;
use aos_hub_model::domain::Principal;

struct RefusedStorageAuthority {
    latest_time: i64,
    deny_authorization: bool,
    stage_calls: Arc<AtomicUsize>,
    invocation_calls: Arc<AtomicUsize>,
    active_stage: Arc<AtomicUsize>,
    peak_stage: Arc<AtomicUsize>,
    stage_barrier: Option<Arc<tokio::sync::Barrier>>,
}

impl RefusedStorageAuthority {
    fn new(latest_time: i64) -> Self {
        Self {
            latest_time,
            deny_authorization: false,
            stage_calls: Arc::new(AtomicUsize::new(0)),
            invocation_calls: Arc::new(AtomicUsize::new(0)),
            active_stage: Arc::new(AtomicUsize::new(0)),
            peak_stage: Arc::new(AtomicUsize::new(0)),
            stage_barrier: None,
        }
    }
}

#[async_trait]
impl DirectUploadAuthority for RefusedStorageAuthority {
    fn invocation(&self) -> Arc<dyn DirectUploadAuthority> {
        self.invocation_calls.fetch_add(1, Ordering::SeqCst);
        Arc::new(Self {
            latest_time: self.latest_time,
            deny_authorization: self.deny_authorization,
            stage_calls: Arc::clone(&self.stage_calls),
            invocation_calls: Arc::clone(&self.invocation_calls),
            active_stage: Arc::clone(&self.active_stage),
            peak_stage: Arc::clone(&self.peak_stage),
            stage_barrier: self.stage_barrier.clone(),
        })
    }

    fn current_time(&self) -> Result<i64> {
        Ok(self.latest_time)
    }

    async fn capabilities(
        &self,
        _claims: &Claims,
        _target: &DirectCapabilitiesTarget,
        _now: i64,
    ) -> Result<DirectUploadCapabilities> {
        anyhow::bail!("qualified target profiles unavailable")
    }

    async fn resolve_admission(
        &self,
        _claims: &Claims,
        _context: &DirectRequestContext,
        _intent: &DirectUploadIntent,
        _now: i64,
    ) -> Result<ResolvedDirectAdmission> {
        anyhow::bail!("storage admission unavailable")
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
        anyhow::ensure!(
            !self.deny_authorization,
            DirectUploadRefusal {
                code: DirectItemErrorCode::Denied,
            }
        );
        Ok(())
    }

    async fn verify_stage(
        &self,
        _context: &DirectRequestContext,
        _record: &DirectUploadSessionRecord,
        _evidence: &DirectVerifiedStageEvidence,
        _now: i64,
    ) -> Result<DirectDependencyPhase> {
        self.stage_calls.fetch_add(1, Ordering::SeqCst);
        let active = self.active_stage.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_stage.fetch_max(active, Ordering::SeqCst);
        if let Some(barrier) = &self.stage_barrier {
            barrier.wait().await;
        }
        self.active_stage.fetch_sub(1, Ordering::SeqCst);
        anyhow::bail!("independent stage receipt unavailable")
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
        anyhow::bail!("independent baseline receipt unavailable")
    }

    async fn retain_baselines(
        &self,
        _context: &DirectRequestContext,
        items: &[(&DirectUploadSessionRecord, &DirectBaselinePreparation)],
    ) -> Vec<Result<()>> {
        items
            .iter()
            .map(|_| Err(anyhow::anyhow!("independent baseline receipt unavailable")))
            .collect()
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
        anyhow::bail!("independent final receipt unavailable")
    }

    async fn verify_abort(
        &self,
        _claims: &Claims,
        _context: &DirectRequestContext,
        _record: &DirectUploadSessionRecord,
        _evidence: &DirectAbortEvidence,
        _now: i64,
    ) -> Result<Vec<CheckedStatement>> {
        anyhow::bail!("independent abort receipt unavailable")
    }
}

#[tokio::test]
async fn part_refusals_preserve_each_part_operation_identity() {
    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let admitted = original(&db).await;
    let user = i64::try_from(admitted.admission.actor_slot.numeric_id.get()).unwrap();
    db.grant_membership("user", user, "instance", "owner")
        .await
        .unwrap();
    let (_, secret) = db
        .create_token(
            Principal::user(user),
            "instance",
            &[Permission::Publish],
            None,
            None,
        )
        .await
        .unwrap();
    let token = db.validate_token(&secret).await.unwrap().unwrap();
    let keys = JwtKeys::from_secret(b"per-part-refusal-regression");
    let mut claims = keys.verify(&keys.mint(&token, 300).unwrap()).unwrap();
    claims.iat = 10;
    let session = complete(&admitted).session;
    let operations = ["a".repeat(64), "b".repeat(64)];
    let context = DirectRequestContext {
        deployment_id: "deployment".into(),
        executor_public_origin: "https://executor.test".into(),
        public_authority: "hub.test".into(),
        foreground: DirectForegroundBudget {
            invocation_id: "7".repeat(64),
            issued_at: WireInteger::new(10),
            expires_at: WireInteger::new(30),
        },
        request_nonce: "8".repeat(64),
        request_body_sha256: "9".repeat(64),
        public_method: "POST".into(),
        public_path: "/aos.hub.v1.DirectUploadService/GrantPartsBatch".into(),
        issued_at: WireInteger::new(10),
        expires_at: WireInteger::new(30),
    };
    let mut authority = RefusedStorageAuthority::new(11);
    authority.deny_authorization = true;
    let service = DirectUploadService::new(Arc::clone(&db), Arc::new(authority));

    for action in [
        DirectLogicalAction::GrantParts,
        DirectLogicalAction::ReportParts,
    ] {
        let mut context = context.clone();
        context.public_path = format!(
            "/aos.hub.v1.DirectUploadService/{}",
            match action {
                DirectLogicalAction::GrantParts => "GrantPartsBatch",
                DirectLogicalAction::ReportParts => "ReportPartsBatch",
                _ => unreachable!(),
            }
        );
        let envelope = DirectLogicalRequestEnvelope {
            context: context.clone(),
            request: DirectUploadLogicalRequest::Authorize {
                action,
                complete_step: None,
                stage_evidence: Vec::new(),
                retained_stage_digests: Vec::new(),
                baseline_evidence: Vec::new(),
                baseline_witnesses: Vec::new(),
                baseline_witness_refs: Vec::new(),
                settled_placements: Vec::new(),
                sessions: operations
                    .iter()
                    .map(|operation| DirectSessionAuthorization {
                        session: session.clone(),
                        operation_id: operation.clone(),
                        expected_resource_version: None,
                        complete_intent: None,
                    })
                    .collect(),
            },
        };
        let key = aos_hub_db::storage_work::StorageWorkKey::new([7; 32]).unwrap();
        let signed = sign_direct_logical_request(&key, &envelope).unwrap();
        let verified = verify_direct_logical_request(
            &key,
            &signed.signature,
            &signed.body,
            "deployment",
            "https://executor.test",
            11,
        )
        .unwrap();

        let reply = service.dispatch(&claims, &verified, 11).await.unwrap();

        assert!(reply.authorizations.is_empty());
        assert_eq!(reply.errors.len(), 2);
        for (error, operation) in reply.errors.iter().zip(&operations) {
            assert_eq!(&error.item_id, operation);
            assert_eq!(error.code, DirectItemErrorCode::Denied);
        }
        DirectUploadResponse {
            operation_id: "c".repeat(64),
            sessions: Vec::new(),
            grants: Vec::new(),
            errors: reply.errors,
        }
        .validate()
        .unwrap();
    }
}

#[tokio::test]
async fn signed_structural_stage_proof_cannot_advance_without_independent_readback() {
    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let admitted = original(&db).await;
    let user = i64::try_from(admitted.admission.actor_slot.numeric_id.get()).unwrap();
    db.grant_membership("user", user, "instance", "owner")
        .await
        .unwrap();
    let (_, secret) = db
        .create_token(
            Principal::user(user),
            "instance",
            &[Permission::Publish],
            None,
            None,
        )
        .await
        .unwrap();
    let token = db.validate_token(&secret).await.unwrap().unwrap();
    let keys = JwtKeys::from_secret(b"logical-readback-regression-key");
    let mut claims = keys.verify(&keys.mint(&token, 300).unwrap()).unwrap();
    // The authority fixture uses an explicit protocol clock, independent of JWT mint time.
    claims.iat = 10;
    let complete = complete(&admitted);
    let proof = stage(&admitted, &complete);
    let request = DirectLogicalRequestEnvelope {
        context: DirectRequestContext {
            deployment_id: "deployment".into(),
            executor_public_origin: "https://executor.test".into(),
            public_authority: "hub.test".into(),
            foreground: DirectForegroundBudget {
                invocation_id: "7".repeat(64),
                issued_at: WireInteger::new(10),
                expires_at: WireInteger::new(30),
            },
            request_nonce: "8".repeat(64),
            request_body_sha256: "9".repeat(64),
            public_method: "POST".into(),
            public_path: "/aos.hub.v1.DirectUploadService/CompleteBatch".into(),
            issued_at: WireInteger::new(10),
            expires_at: WireInteger::new(30),
        },
        request: DirectUploadLogicalRequest::Authorize {
            action: DirectLogicalAction::Complete,
            complete_step: Some(DirectCompleteStep::Baseline),
            stage_evidence: vec![proof],
            retained_stage_digests: Vec::new(),
            baseline_evidence: Vec::new(),
            baseline_witnesses: Vec::new(),
            baseline_witness_refs: Vec::new(),
            settled_placements: Vec::new(),
            sessions: vec![DirectSessionAuthorization {
                session: complete.session.clone(),
                expected_resource_version: Some(complete.expected_resource_version),
                operation_id: complete.operation_id.clone(),
                complete_intent: Some(complete.clone()),
            }],
        },
    };
    let broker_key = aos_hub_db::storage_work::StorageWorkKey::new([7; 32]).unwrap();
    let signed = sign_direct_logical_request(&broker_key, &request).unwrap();
    let verified = verify_direct_logical_request(
        &broker_key,
        &signed.signature,
        &signed.body,
        "deployment",
        "https://executor.test",
        11,
    )
    .unwrap();
    let expired_authority = Arc::new(RefusedStorageAuthority::new(30));
    let expired = DirectUploadService::new(Arc::clone(&db), expired_authority.clone());
    let refused = expired.dispatch(&claims, &verified, 11).await.unwrap();
    assert_eq!(refused.errors.len(), 1);
    assert_eq!(expired_authority.stage_calls.load(Ordering::SeqCst), 0);
    assert!(
        db.direct_upload_session("deployment", &admitted.admission.session_id)
            .await
            .unwrap()
            .unwrap()
            .complete_intent
            .is_none()
    );

    let authority = Arc::new(RefusedStorageAuthority::new(11));
    let service = DirectUploadService::new(Arc::clone(&db), authority.clone());

    let reply = service.dispatch(&claims, &verified, 11).await.unwrap();
    assert_eq!(reply.errors.len(), 1);
    assert!(reply.sessions.is_empty());
    assert!(reply.authorizations.is_empty());
    assert_eq!(authority.stage_calls.load(Ordering::SeqCst), 1);
    let retained = db
        .direct_upload_session("deployment", &admitted.admission.session_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retained.complete_intent, Some(complete.clone()));
    assert_eq!(retained.state, DirectSessionState::Creating);
    assert_eq!(retained.resource_version, WireInteger::new(2));
    assert!(retained.stage_evidence.is_none());
    assert!(retained.completion_evidence.is_none());

    let mut freeze = verified.clone();
    if let DirectUploadLogicalRequest::Authorize {
        complete_step,
        stage_evidence,
        ..
    } = &mut freeze.request
    {
        *complete_step = Some(DirectCompleteStep::Freeze);
        stage_evidence.clear();
    }
    let signed = sign_direct_logical_request(&broker_key, &freeze).unwrap();
    let freeze = verify_direct_logical_request(
        &broker_key,
        &signed.signature,
        &signed.body,
        "deployment",
        "https://executor.test",
        11,
    )
    .unwrap();
    let frozen = service.dispatch(&claims, &freeze, 11).await.unwrap();
    frozen.validate("deployment").unwrap();

    assert!(frozen.errors.is_empty());
    assert!(frozen.sessions.is_empty());
    assert_eq!(frozen.session_summaries.len(), 1);
    assert_eq!(
        frozen.session_summaries[0]
            .status(&frozen.admissions[0], "deployment")
            .unwrap(),
        retained.status("deployment").unwrap()
    );
    let mut substituted = frozen.clone();
    substituted.session_summaries[0].session.logical_fingerprint = "f".repeat(64);
    assert!(substituted.validate("deployment").is_err());
}

#[tokio::test]
async fn full_logical_batch_uses_one_invocation_and_thirty_two_independent_reads_at_a_time() {
    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let original = original(&db).await;
    let user = i64::try_from(original.admission.actor_slot.numeric_id.get()).unwrap();
    db.grant_membership("user", user, "instance", "owner")
        .await
        .unwrap();
    let (_, secret) = db
        .create_token(
            Principal::user(user),
            "instance",
            &[Permission::Publish],
            None,
            None,
        )
        .await
        .unwrap();
    let token = db.validate_token(&secret).await.unwrap().unwrap();
    let keys = JwtKeys::from_secret(b"logical-batch-readback-key");
    let mut claims = keys.verify(&keys.mint(&token, 300).unwrap()).unwrap();
    // The authority fixture uses an explicit protocol clock, independent of JWT mint time.
    claims.iat = 10;

    let mut sessions = Vec::new();
    let mut proofs = Vec::new();
    for index in 0..64 {
        let mut admission = original.admission.clone();
        admission.session_id = format!("batch-session-{index}");
        admission.intent.client_operation_id = format!("{index:064x}");
        admission.logical_fingerprint = admission.fingerprint("deployment").unwrap();
        let record = db
            .admit_direct_upload(
                "deployment",
                &admission,
                &original.owner_scope_key,
                &original.owner,
                10,
            )
            .await
            .unwrap();
        let intent = complete(&record);
        proofs.push(stage(&record, &intent));
        sessions.push(DirectSessionAuthorization {
            session: intent.session.clone(),
            expected_resource_version: Some(intent.expected_resource_version),
            operation_id: intent.operation_id.clone(),
            complete_intent: Some(intent),
        });
    }
    let request = DirectLogicalRequestEnvelope {
        context: DirectRequestContext {
            deployment_id: "deployment".into(),
            executor_public_origin: "https://executor.test".into(),
            public_authority: "hub.test".into(),
            foreground: DirectForegroundBudget {
                invocation_id: "7".repeat(64),
                issued_at: WireInteger::new(10),
                expires_at: WireInteger::new(30),
            },
            request_nonce: "8".repeat(64),
            request_body_sha256: "9".repeat(64),
            public_method: "POST".into(),
            public_path: "/aos.hub.v1.DirectUploadService/CompleteBatch".into(),
            issued_at: WireInteger::new(10),
            expires_at: WireInteger::new(30),
        },
        request: DirectUploadLogicalRequest::Authorize {
            action: DirectLogicalAction::Complete,
            complete_step: Some(DirectCompleteStep::Baseline),
            stage_evidence: proofs,
            retained_stage_digests: Vec::new(),
            baseline_evidence: Vec::new(),
            baseline_witnesses: Vec::new(),
            baseline_witness_refs: Vec::new(),
            settled_placements: Vec::new(),
            sessions,
        },
    };
    let broker_key = aos_hub_db::storage_work::StorageWorkKey::new([23; 32]).unwrap();
    let signed = sign_direct_logical_request(&broker_key, &request).unwrap();
    let verified = verify_direct_logical_request(
        &broker_key,
        &signed.signature,
        &signed.body,
        "deployment",
        "https://executor.test",
        11,
    )
    .unwrap();
    let mut authority = RefusedStorageAuthority::new(11);
    authority.stage_barrier = Some(Arc::new(tokio::sync::Barrier::new(
        MAX_AUTHORITY_ITEM_CONCURRENCY,
    )));
    let authority = Arc::new(authority);
    let service = DirectUploadService::new(db, authority.clone());

    // A serial implementation cannot release the barrier; unbounded work exceeds
    // the observed peak. Independent refusals must remain per-item refusals.
    let reply = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        service.dispatch(&claims, &verified, 11),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(authority.invocation_calls.load(Ordering::SeqCst), 1);
    assert_eq!(authority.stage_calls.load(Ordering::SeqCst), 64);
    assert_eq!(
        authority.peak_stage.load(Ordering::SeqCst),
        MAX_AUTHORITY_ITEM_CONCURRENCY
    );
    assert_eq!(reply.errors.len(), 64);
    assert!(reply.sessions.is_empty());
}

struct RacingCommitAuthority {
    db: Arc<Database>,
    latest_time: i64,
    race_commit_once: Arc<std::sync::atomic::AtomicBool>,
}

#[async_trait]
impl DirectUploadAuthority for RacingCommitAuthority {
    fn invocation(&self) -> Arc<dyn DirectUploadAuthority> {
        Arc::new(Self {
            db: Arc::clone(&self.db),
            latest_time: self.latest_time,
            race_commit_once: Arc::clone(&self.race_commit_once),
        })
    }

    fn current_time(&self) -> Result<i64> {
        Ok(self.latest_time)
    }

    async fn capabilities(
        &self,
        _claims: &Claims,
        _target: &DirectCapabilitiesTarget,
        _now: i64,
    ) -> Result<DirectUploadCapabilities> {
        anyhow::bail!("unused")
    }

    async fn resolve_admission(
        &self,
        _claims: &Claims,
        _context: &DirectRequestContext,
        _intent: &DirectUploadIntent,
        _now: i64,
    ) -> Result<ResolvedDirectAdmission> {
        anyhow::bail!("unused")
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
        Ok(())
    }

    async fn verify_stage(
        &self,
        _context: &DirectRequestContext,
        _record: &DirectUploadSessionRecord,
        _evidence: &DirectVerifiedStageEvidence,
        _now: i64,
    ) -> Result<DirectDependencyPhase> {
        anyhow::bail!("unused")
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
        anyhow::bail!("unused")
    }

    async fn retain_baselines(
        &self,
        _context: &DirectRequestContext,
        items: &[(&DirectUploadSessionRecord, &DirectBaselinePreparation)],
    ) -> Vec<Result<()>> {
        items
            .iter()
            .map(|_| Err(anyhow::anyhow!("unused")))
            .collect()
    }

    async fn verify_final(
        &self,
        _claims: &Claims,
        context: &DirectRequestContext,
        record: &DirectUploadSessionRecord,
        evidence: &DirectCompletionEvidence,
        guards: &[DirectFinalGuardRecord],
        now: i64,
    ) -> Result<Vec<CheckedStatement>> {
        let target_stmt = CheckedStatement::exact(
            "UPDATE direct_upload_sessions SET updated_at = updated_at
             WHERE deployment_id = ?1 AND session_id = ?2",
            vec![
                aos_hub_db::value::Value::Text(context.deployment_id.clone()),
                aos_hub_db::value::Value::Text(record.admission.session_id.clone()),
            ],
            1,
        );
        if self.race_commit_once.swap(false, Ordering::SeqCst) {
            // Simulate a concurrent CompleteBatch winning SQL commit between
            // `load_owned_for_settlement` and `commit_direct_uploads`.
            self.db
                .commit_direct_upload(
                    &context.deployment_id,
                    record,
                    evidence,
                    guards,
                    vec![target_stmt.clone()],
                    now,
                )
                .await?;
        }
        Ok(vec![target_stmt])
    }

    async fn verify_abort(
        &self,
        _claims: &Claims,
        _context: &DirectRequestContext,
        _record: &DirectUploadSessionRecord,
        _evidence: &DirectAbortEvidence,
        _now: i64,
    ) -> Result<Vec<CheckedStatement>> {
        anyhow::bail!("unused")
    }
}

#[tokio::test]
async fn commit_replay_and_cas_race_return_exact_committed_receipt_while_rejecting_drift() {
    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let record = original(&db).await;
    let user = i64::try_from(record.admission.actor_slot.numeric_id.get()).unwrap();
    db.grant_membership("user", user, "instance", "owner")
        .await
        .unwrap();
    let (_, secret) = db
        .create_token(
            Principal::user(user),
            "instance",
            &[Permission::Publish],
            None,
            None,
        )
        .await
        .unwrap();
    let token = db.validate_token(&secret).await.unwrap().unwrap();
    let keys = JwtKeys::from_secret(b"commit-replay-cas-race-key");
    let mut claims = keys.verify(&keys.mint(&token, 300).unwrap()).unwrap();
    claims.iat = 10;

    let intent = complete(&record);
    let record = db
        .retain_direct_complete("deployment", &record.admission.session_id, &intent, 10)
        .await
        .unwrap();
    let verified_stage = stage(&record, &intent);
    db.retain_direct_verified_stage(
        "deployment",
        &record,
        &verified_stage,
        DirectDependencyPhase::Content,
        10,
    )
    .await
    .unwrap();
    let record = db
        .direct_upload_session("deployment", &record.admission.session_id)
        .await
        .unwrap()
        .unwrap();
    let placement = &record.admission.placements[0];
    let promotion = direct_destination_promotion_operation_id(
        &intent.session,
        placement.placement_id,
        &intent.operation_id,
    )
    .unwrap();
    let binding = DirectDestinationBaselineBinding {
        deployment_id: "deployment".into(),
        session: intent.session.clone(),
        admission_expires_at: record.admission.expires_at,
        complete_operation_id: intent.operation_id.clone(),
        complete_intent_digest: intent.fingerprint().unwrap(),
        placement: intent.manifests[0].placement.clone(),
        protected_profile_digest: placement.protected_profile_digest.clone(),
        final_key_digest: direct_destination_key_digest(&placement.final_key).unwrap(),
        scope: DirectDestinationReservationScope::Managed {
            bucket_namespace: "bucket".into(),
        },
        reservation_operation_id: promotion.clone(),
        reservation_nonce: "c".repeat(64),
        reservation_revision: WireInteger::new(1),
    };
    let baseline = DirectDestinationBaselineEvidence {
        binding: binding.clone(),
        observation_operation_id: "a".repeat(64),
        issued_at: WireInteger::new(10),
        expires_at: WireInteger::new(30),
        state: DirectDestinationBaselineState::Missing {},
    };
    let activation = CheckedStatement::exact(
        "UPDATE direct_upload_sessions SET updated_at = updated_at
         WHERE deployment_id = ?1 AND session_id = ?2",
        vec![
            aos_hub_db::value::Value::Text("deployment".into()),
            aos_hub_db::value::Value::Text(record.admission.session_id.clone()),
        ],
        1,
    );
    db.retain_direct_baselines(
        "deployment",
        &record,
        &[baseline],
        Vec::new(),
        vec![activation],
        10,
    )
    .await
    .unwrap();

    let evidence = DirectCompletionEvidence {
        session_id: record.admission.session_id.clone(),
        logical_fingerprint: record.admission.logical_fingerprint.clone(),
        operation_id: intent.operation_id.clone(),
        part_count: verified_stage.part_count,
        sha256: verified_stage.sha256.clone(),
        byte_size: verified_stage.byte_size,
        projection: None,
        placements: vec![DirectPlacementEvidence {
            placement_id: placement.placement_id,
            placement_resource_version: placement.placement_resource_version,
            write_spec_version: placement.write_spec_version,
            binding_id: placement.binding_id,
            binding_resource_version: placement.binding_resource_version,
            binding_write_revision: placement.binding_write_revision,
            manifest: intent.manifests[0].clone(),
            promotion_operation_id: promotion,
            staging_incarnation: verified_stage.placements[0].staging_incarnation.clone(),
            final_incarnation: DirectObjectIncarnation::ProviderVersion {
                version: "final-v1".into(),
            },
            final_etag: "\"final-etag\"".into(),
        }],
    };
    let guard = DirectFinalGuardRecord {
        version: 1,
        reservation: binding,
        selected: DirectSelectedCompleteCommitment {
            version: 1,
            session: intent.session.clone(),
            operation_id: intent.operation_id.clone(),
            expected_resource_version: intent.expected_resource_version,
            complete_intent_digest: intent.fingerprint().unwrap(),
            manifest: intent.manifests[0].clone(),
            protected_profile_digest: placement.protected_profile_digest.clone(),
        },
        sha256: evidence.sha256.clone(),
        byte_size: evidence.byte_size,
        source_incarnation: evidence.placements[0].staging_incarnation.clone(),
        final_incarnation: evidence.placements[0].final_incarnation.clone(),
        final_etag: evidence.placements[0].final_etag.clone(),
    };
    let guard_ref = DirectFinalGuardRef::from_record(&guard).unwrap();

    let authority = Arc::new(RacingCommitAuthority {
        db: Arc::clone(&db),
        latest_time: 11,
        race_commit_once: Arc::new(std::sync::atomic::AtomicBool::new(true)),
    });
    let service = DirectUploadService::new(Arc::clone(&db), authority);
    let make_envelope = |nonce: &str, ev: DirectCompletionEvidence, rf: DirectFinalGuardRef| {
        DirectLogicalRequestEnvelope {
            context: DirectRequestContext {
                deployment_id: "deployment".into(),
                executor_public_origin: "https://executor.test".into(),
                public_authority: "hub.test".into(),
                foreground: DirectForegroundBudget {
                    invocation_id: "7".repeat(64),
                    issued_at: WireInteger::new(10),
                    expires_at: WireInteger::new(30),
                },
                request_nonce: nonce.into(),
                request_body_sha256: "9".repeat(64),
                public_method: "POST".into(),
                public_path: "/aos.hub.v1.DirectUploadService/CompleteBatch".into(),
                issued_at: WireInteger::new(10),
                expires_at: WireInteger::new(30),
            },
            request: DirectUploadLogicalRequest::Commit {
                evidence: vec![ev],
                final_guards: Vec::new(),
                final_guard_refs: vec![rf],
            },
        }
    };

    // 1. Concurrent CAS race: SQL commit loses CAS to a concurrent winner, but
    //    `commit_verified` reloads the exact matching committed receipt.
    let race_reply = service
        .dispatch(
            &claims,
            &make_envelope(&"1".repeat(64), evidence.clone(), guard_ref.clone()),
            11,
        )
        .await
        .unwrap();
    assert!(race_reply.errors.is_empty());
    assert_eq!(race_reply.sessions.len(), 1);
    assert_eq!(race_reply.sessions[0].state, DirectSessionState::Committed);
    assert!(race_reply.sessions[0].resource_version.get() > intent.expected_resource_version.get());

    // 2. Pure idempotent replay on an already-committed session returns exact receipt.
    let replay = service
        .dispatch(
            &claims,
            &make_envelope(&"2".repeat(64), evidence.clone(), guard_ref),
            11,
        )
        .await
        .unwrap();
    assert!(replay.errors.is_empty());
    assert_eq!(replay.sessions, race_reply.sessions);

    // 3. Tampered final ETag on replay MUST still fail closed.
    let mut tampered_evidence = evidence;
    tampered_evidence.placements[0].final_etag = "\"tampered-etag\"".into();
    let mut tampered_guard = guard;
    tampered_guard.final_etag = "\"tampered-etag\"".into();
    let tampered_ref = DirectFinalGuardRef::from_record(&tampered_guard).unwrap();
    let refused = service
        .dispatch(
            &claims,
            &make_envelope(&"3".repeat(64), tampered_evidence, tampered_ref),
            11,
        )
        .await
        .unwrap();
    assert!(refused.sessions.is_empty());
    assert_eq!(refused.errors.len(), 1);
}

struct ReplayAdmissionAuthority {
    latest_time: i64,
    records_by_operation: std::collections::BTreeMap<
        String,
        (
            DirectUploadAdmission,
            String,
            aos_hub_db::db::DirectSqlOwner,
            Vec<CheckedStatement>,
        ),
    >,
}

#[async_trait]
impl DirectUploadAuthority for ReplayAdmissionAuthority {
    fn invocation(&self) -> Arc<dyn DirectUploadAuthority> {
        Arc::new(Self {
            latest_time: self.latest_time,
            records_by_operation: self.records_by_operation.clone(),
        })
    }

    fn current_time(&self) -> Result<i64> {
        Ok(self.latest_time)
    }

    async fn capabilities(
        &self,
        _claims: &Claims,
        _target: &DirectCapabilitiesTarget,
        _now: i64,
    ) -> Result<DirectUploadCapabilities> {
        anyhow::bail!("unused")
    }

    async fn resolve_admission(
        &self,
        _claims: &Claims,
        _context: &DirectRequestContext,
        intent: &DirectUploadIntent,
        _now: i64,
    ) -> Result<ResolvedDirectAdmission> {
        let (admission, owner_scope_key, owner, authority_statements) = self
            .records_by_operation
            .get(&intent.client_operation_id)
            .cloned()
            .context("fixture admission absent")?;
        Ok(ResolvedDirectAdmission {
            admission,
            owner_scope_key,
            owner,
            authority_statements,
        })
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
        Ok(())
    }

    async fn verify_stage(
        &self,
        _context: &DirectRequestContext,
        _record: &DirectUploadSessionRecord,
        _evidence: &DirectVerifiedStageEvidence,
        _now: i64,
    ) -> Result<DirectDependencyPhase> {
        anyhow::bail!("unused")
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
        anyhow::bail!("unused")
    }

    async fn retain_baselines(
        &self,
        _context: &DirectRequestContext,
        items: &[(&DirectUploadSessionRecord, &DirectBaselinePreparation)],
    ) -> Vec<Result<()>> {
        items
            .iter()
            .map(|_| Err(anyhow::anyhow!("unused")))
            .collect()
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
        anyhow::bail!("unused")
    }

    async fn verify_abort(
        &self,
        _claims: &Claims,
        _context: &DirectRequestContext,
        _record: &DirectUploadSessionRecord,
        _evidence: &DirectAbortEvidence,
        _now: i64,
    ) -> Result<Vec<CheckedStatement>> {
        anyhow::bail!("unused")
    }
}

#[tokio::test]
async fn begin_batch_replay_omits_admissions_for_committed_and_aborted_sessions() {
    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let committed_record = original(&db).await;
    let user = i64::try_from(committed_record.admission.actor_slot.numeric_id.get()).unwrap();
    db.grant_membership("user", user, "instance", "owner")
        .await
        .unwrap();
    let (_, secret) = db
        .create_token(
            Principal::user(user),
            "instance",
            &[Permission::Publish],
            None,
            None,
        )
        .await
        .unwrap();
    let token = db.validate_token(&secret).await.unwrap().unwrap();
    let keys = JwtKeys::from_secret(b"begin-batch-terminal-replay-key");
    let mut claims = keys.verify(&keys.mint(&token, 300).unwrap()).unwrap();
    claims.iat = 10;

    // 1. Transition the first session all the way to Committed.
    let intent = complete(&committed_record);
    let committed_record = db
        .retain_direct_complete(
            "deployment",
            &committed_record.admission.session_id,
            &intent,
            10,
        )
        .await
        .unwrap();
    let verified_stage = stage(&committed_record, &intent);
    db.retain_direct_verified_stage(
        "deployment",
        &committed_record,
        &verified_stage,
        DirectDependencyPhase::Content,
        10,
    )
    .await
    .unwrap();
    let committed_record = db
        .direct_upload_session("deployment", &committed_record.admission.session_id)
        .await
        .unwrap()
        .unwrap();
    let placement = &committed_record.admission.placements[0];
    let promotion = direct_destination_promotion_operation_id(
        &intent.session,
        placement.placement_id,
        &intent.operation_id,
    )
    .unwrap();
    let binding = DirectDestinationBaselineBinding {
        deployment_id: "deployment".into(),
        session: intent.session.clone(),
        admission_expires_at: committed_record.admission.expires_at,
        complete_operation_id: intent.operation_id.clone(),
        complete_intent_digest: intent.fingerprint().unwrap(),
        placement: intent.manifests[0].placement.clone(),
        protected_profile_digest: placement.protected_profile_digest.clone(),
        final_key_digest: direct_destination_key_digest(&placement.final_key).unwrap(),
        scope: DirectDestinationReservationScope::Managed {
            bucket_namespace: "bucket".into(),
        },
        reservation_operation_id: promotion.clone(),
        reservation_nonce: "c".repeat(64),
        reservation_revision: WireInteger::new(1),
    };
    let baseline = DirectDestinationBaselineEvidence {
        binding: binding.clone(),
        observation_operation_id: "a".repeat(64),
        issued_at: WireInteger::new(10),
        expires_at: WireInteger::new(30),
        state: DirectDestinationBaselineState::Missing {},
    };
    let noop_stmt = |session_id: &str| {
        CheckedStatement::exact(
            "UPDATE direct_upload_sessions SET updated_at = updated_at
             WHERE deployment_id = ?1 AND session_id = ?2",
            vec![
                aos_hub_db::value::Value::Text("deployment".into()),
                aos_hub_db::value::Value::Text(session_id.to_owned()),
            ],
            1,
        )
    };
    db.retain_direct_baselines(
        "deployment",
        &committed_record,
        &[baseline],
        Vec::new(),
        vec![noop_stmt(&committed_record.admission.session_id)],
        10,
    )
    .await
    .unwrap();
    let committed_record = db
        .direct_upload_session("deployment", &committed_record.admission.session_id)
        .await
        .unwrap()
        .unwrap();
    let placement = &committed_record.admission.placements[0];
    let evidence = DirectCompletionEvidence {
        session_id: committed_record.admission.session_id.clone(),
        logical_fingerprint: committed_record.admission.logical_fingerprint.clone(),
        operation_id: intent.operation_id.clone(),
        part_count: verified_stage.part_count,
        sha256: verified_stage.sha256.clone(),
        byte_size: verified_stage.byte_size,
        projection: None,
        placements: vec![DirectPlacementEvidence {
            placement_id: placement.placement_id,
            placement_resource_version: placement.placement_resource_version,
            write_spec_version: placement.write_spec_version,
            binding_id: placement.binding_id,
            binding_resource_version: placement.binding_resource_version,
            binding_write_revision: placement.binding_write_revision,
            manifest: intent.manifests[0].clone(),
            promotion_operation_id: promotion,
            staging_incarnation: verified_stage.placements[0].staging_incarnation.clone(),
            final_incarnation: DirectObjectIncarnation::ProviderVersion {
                version: "final-v1".into(),
            },
            final_etag: "\"final-etag\"".into(),
        }],
    };
    let guard = DirectFinalGuardRecord {
        version: 1,
        reservation: binding,
        selected: DirectSelectedCompleteCommitment {
            version: 1,
            session: intent.session.clone(),
            operation_id: intent.operation_id.clone(),
            expected_resource_version: intent.expected_resource_version,
            complete_intent_digest: intent.fingerprint().unwrap(),
            manifest: intent.manifests[0].clone(),
            protected_profile_digest: placement.protected_profile_digest.clone(),
        },
        sha256: evidence.sha256.clone(),
        byte_size: evidence.byte_size,
        source_incarnation: evidence.placements[0].staging_incarnation.clone(),
        final_incarnation: evidence.placements[0].final_incarnation.clone(),
        final_etag: evidence.placements[0].final_etag.clone(),
    };
    db.commit_direct_upload(
        "deployment",
        &committed_record,
        &evidence,
        &[guard],
        vec![noop_stmt(&committed_record.admission.session_id)],
        10,
    )
    .await
    .unwrap();

    // 2. Admit a second session and transition it to Aborted.
    let mut aborted_admission = committed_record.admission.clone();
    aborted_admission.session_id = "aborted-replay-session".into();
    aborted_admission.intent.client_operation_id = "2".repeat(64);
    aborted_admission.logical_fingerprint = aborted_admission.fingerprint("deployment").unwrap();
    let aborted_record = db
        .admit_direct_upload(
            "deployment",
            &aborted_admission,
            &committed_record.owner_scope_key,
            &committed_record.owner,
            10,
        )
        .await
        .unwrap();
    let abort_intent = DirectAbortRequest {
        session: DirectSessionRef {
            session_id: aborted_record.admission.session_id.clone(),
            logical_fingerprint: aborted_record.admission.logical_fingerprint.clone(),
        },
        operation_id: "3".repeat(64),
        expected_resource_version: aborted_record.resource_version,
    };
    let aborted_record = db
        .retain_direct_abort("deployment", &abort_intent, 10)
        .await
        .unwrap();
    let abort_evidence = DirectAbortEvidence {
        session: abort_intent.session.clone(),
        operation_id: abort_intent.operation_id.clone(),
        outcome: DirectAbortOutcome::Aborted,
        receipt_digest: Some("4".repeat(64)),
    };
    db.report_direct_abort_checked(
        "deployment",
        &aborted_record,
        &abort_evidence,
        vec![noop_stmt(&aborted_record.admission.session_id)],
        10,
    )
    .await
    .unwrap();

    // 3. Admit a third session that remains Creating (non-terminal).
    let mut creating_admission = committed_record.admission.clone();
    creating_admission.session_id = "creating-replay-session".into();
    creating_admission.intent.client_operation_id = "5".repeat(64);
    creating_admission.logical_fingerprint = creating_admission.fingerprint("deployment").unwrap();
    let creating_record = db
        .admit_direct_upload(
            "deployment",
            &creating_admission,
            &committed_record.owner_scope_key,
            &committed_record.owner,
            10,
        )
        .await
        .unwrap();

    let mut records_by_operation = std::collections::BTreeMap::new();
    for record in [&committed_record, &aborted_record, &creating_record] {
        records_by_operation.insert(
            record.admission.intent.client_operation_id.clone(),
            (
                record.admission.clone(),
                record.owner_scope_key.clone(),
                record.owner.clone(),
                vec![noop_stmt(&record.admission.session_id)],
            ),
        );
    }

    let authority = Arc::new(ReplayAdmissionAuthority {
        latest_time: 11,
        records_by_operation,
    });
    let service = DirectUploadService::new(Arc::clone(&db), authority);
    let envelope = DirectLogicalRequestEnvelope {
        context: DirectRequestContext {
            deployment_id: "deployment".into(),
            executor_public_origin: "https://executor.test".into(),
            public_authority: "hub.test".into(),
            foreground: DirectForegroundBudget {
                invocation_id: "7".repeat(64),
                issued_at: WireInteger::new(10),
                expires_at: WireInteger::new(30),
            },
            request_nonce: "8".repeat(64),
            request_body_sha256: "9".repeat(64),
            public_method: "POST".into(),
            public_path: "/aos.hub.v1.DirectUploadService/BeginBatch".into(),
            issued_at: WireInteger::new(10),
            expires_at: WireInteger::new(30),
        },
        request: DirectUploadLogicalRequest::Admission {
            intents: vec![
                committed_record.admission.intent.clone(),
                aborted_record.admission.intent.clone(),
                creating_record.admission.intent.clone(),
            ],
        },
    };

    let reply = service.dispatch(&claims, &envelope, 11).await.unwrap();
    reply.validate("deployment").unwrap();

    assert!(reply.errors.is_empty());
    assert_eq!(reply.sessions.len(), 3);
    assert_eq!(reply.sessions[0].state, DirectSessionState::Committed);
    assert_eq!(reply.sessions[1].state, DirectSessionState::Aborted);
    assert_eq!(reply.sessions[2].state, DirectSessionState::Creating);
    // Only the non-terminal Creating session enters reply.admissions for Worker staging.
    assert_eq!(reply.admissions.len(), 1);
    assert_eq!(
        reply.admissions[0].session_id,
        creating_record.admission.session_id
    );
}

#[tokio::test]
async fn complete_authorize_replay_on_committed_session_returns_committed_without_authorization() {
    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let record = original(&db).await;
    let user = i64::try_from(record.admission.actor_slot.numeric_id.get()).unwrap();
    db.grant_membership("user", user, "instance", "owner")
        .await
        .unwrap();
    let (_, secret) = db
        .create_token(
            Principal::user(user),
            "instance",
            &[Permission::Publish],
            None,
            None,
        )
        .await
        .unwrap();
    let token = db.validate_token(&secret).await.unwrap().unwrap();
    let keys = JwtKeys::from_secret(b"complete-committed-replay-key");
    let mut claims = keys.verify(&keys.mint(&token, 300).unwrap()).unwrap();
    claims.iat = 10;

    // Transition the session all the way to Committed.
    let intent = complete(&record);
    let record = db
        .retain_direct_complete("deployment", &record.admission.session_id, &intent, 10)
        .await
        .unwrap();
    let verified_stage = stage(&record, &intent);
    db.retain_direct_verified_stage(
        "deployment",
        &record,
        &verified_stage,
        DirectDependencyPhase::Content,
        10,
    )
    .await
    .unwrap();
    let record = db
        .direct_upload_session("deployment", &record.admission.session_id)
        .await
        .unwrap()
        .unwrap();
    let placement = &record.admission.placements[0];
    let promotion = direct_destination_promotion_operation_id(
        &intent.session,
        placement.placement_id,
        &intent.operation_id,
    )
    .unwrap();
    let binding = DirectDestinationBaselineBinding {
        deployment_id: "deployment".into(),
        session: intent.session.clone(),
        admission_expires_at: record.admission.expires_at,
        complete_operation_id: intent.operation_id.clone(),
        complete_intent_digest: intent.fingerprint().unwrap(),
        placement: intent.manifests[0].placement.clone(),
        protected_profile_digest: placement.protected_profile_digest.clone(),
        final_key_digest: direct_destination_key_digest(&placement.final_key).unwrap(),
        scope: DirectDestinationReservationScope::Managed {
            bucket_namespace: "bucket".into(),
        },
        reservation_operation_id: promotion.clone(),
        reservation_nonce: "c".repeat(64),
        reservation_revision: WireInteger::new(1),
    };
    let baseline = DirectDestinationBaselineEvidence {
        binding: binding.clone(),
        observation_operation_id: "a".repeat(64),
        issued_at: WireInteger::new(10),
        expires_at: WireInteger::new(30),
        state: DirectDestinationBaselineState::Missing {},
    };
    let witness = DirectDestinationBaselineWitness {
        binding: binding.clone(),
        baseline_digest: baseline.fingerprint().unwrap(),
        observation_operation_id: "b".repeat(64),
        issued_at: WireInteger::new(10),
        expires_at: WireInteger::new(30),
    };
    let baseline_witness_ref = DirectBaselineWitnessRef::from_witness(&witness).unwrap();
    let noop_stmt = CheckedStatement::exact(
        "UPDATE direct_upload_sessions SET updated_at = updated_at
         WHERE deployment_id = ?1 AND session_id = ?2",
        vec![
            aos_hub_db::value::Value::Text("deployment".into()),
            aos_hub_db::value::Value::Text(record.admission.session_id.clone()),
        ],
        1,
    );
    db.retain_direct_baselines(
        "deployment",
        &record,
        std::slice::from_ref(&baseline),
        Vec::new(),
        vec![noop_stmt.clone()],
        10,
    )
    .await
    .unwrap();
    let record = db
        .direct_upload_session("deployment", &record.admission.session_id)
        .await
        .unwrap()
        .unwrap();
    let placement = &record.admission.placements[0];
    let evidence = DirectCompletionEvidence {
        session_id: record.admission.session_id.clone(),
        logical_fingerprint: record.admission.logical_fingerprint.clone(),
        operation_id: intent.operation_id.clone(),
        part_count: verified_stage.part_count,
        sha256: verified_stage.sha256.clone(),
        byte_size: verified_stage.byte_size,
        projection: None,
        placements: vec![DirectPlacementEvidence {
            placement_id: placement.placement_id,
            placement_resource_version: placement.placement_resource_version,
            write_spec_version: placement.write_spec_version,
            binding_id: placement.binding_id,
            binding_resource_version: placement.binding_resource_version,
            binding_write_revision: placement.binding_write_revision,
            manifest: intent.manifests[0].clone(),
            promotion_operation_id: promotion,
            staging_incarnation: verified_stage.placements[0].staging_incarnation.clone(),
            final_incarnation: DirectObjectIncarnation::ProviderVersion {
                version: "final-v1".into(),
            },
            final_etag: "\"final-etag\"".into(),
        }],
    };
    let guard = DirectFinalGuardRecord {
        version: 1,
        reservation: binding,
        selected: DirectSelectedCompleteCommitment {
            version: 1,
            session: intent.session.clone(),
            operation_id: intent.operation_id.clone(),
            expected_resource_version: intent.expected_resource_version,
            complete_intent_digest: intent.fingerprint().unwrap(),
            manifest: intent.manifests[0].clone(),
            protected_profile_digest: placement.protected_profile_digest.clone(),
        },
        sha256: evidence.sha256.clone(),
        byte_size: evidence.byte_size,
        source_incarnation: evidence.placements[0].staging_incarnation.clone(),
        final_incarnation: evidence.placements[0].final_incarnation.clone(),
        final_etag: evidence.placements[0].final_etag.clone(),
    };
    db.commit_direct_upload(
        "deployment",
        &record,
        &evidence,
        &[guard],
        vec![noop_stmt],
        10,
    )
    .await
    .unwrap();

    let authority = Arc::new(RefusedStorageAuthority::new(11));
    let service = DirectUploadService::new(Arc::clone(&db), authority);
    let retained_stage_digest = DirectRetainedStageDigest::from_evidence(&verified_stage).unwrap();
    let make_complete_auth = |step: DirectCompleteStep, complete_intent: DirectCompleteRequest| {
        let stage_evidence = if step == DirectCompleteStep::Baseline {
            vec![verified_stage.clone()]
        } else {
            Vec::new()
        };
        let retained_stage_digests = if step == DirectCompleteStep::Promote {
            vec![retained_stage_digest.clone()]
        } else {
            Vec::new()
        };
        let baseline_evidence = if step == DirectCompleteStep::Promote {
            vec![baseline.clone()]
        } else {
            Vec::new()
        };
        let baseline_witness_refs = if step == DirectCompleteStep::Promote {
            vec![baseline_witness_ref.clone()]
        } else {
            Vec::new()
        };
        DirectLogicalRequestEnvelope {
            context: DirectRequestContext {
                deployment_id: "deployment".into(),
                executor_public_origin: "https://executor.test".into(),
                public_authority: "hub.test".into(),
                foreground: DirectForegroundBudget {
                    invocation_id: "7".repeat(64),
                    issued_at: WireInteger::new(10),
                    expires_at: WireInteger::new(30),
                },
                request_nonce: "8".repeat(64),
                request_body_sha256: "9".repeat(64),
                public_method: "POST".into(),
                public_path: "/aos.hub.v1.DirectUploadService/CompleteBatch".into(),
                issued_at: WireInteger::new(10),
                expires_at: WireInteger::new(30),
            },
            request: DirectUploadLogicalRequest::Authorize {
                action: DirectLogicalAction::Complete,
                complete_step: Some(step),
                stage_evidence,
                retained_stage_digests,
                baseline_evidence,
                baseline_witnesses: Vec::new(),
                baseline_witness_refs,
                settled_placements: Vec::new(),
                sessions: vec![DirectSessionAuthorization {
                    session: complete_intent.session.clone(),
                    expected_resource_version: Some(complete_intent.expected_resource_version),
                    operation_id: complete_intent.operation_id.clone(),
                    complete_intent: Some(complete_intent),
                }],
            },
        }
    };

    // 1. Freeze replay on Committed returns authoritative status in `sessions`
    //    plus `admissions` (for idempotent guard settlement if a prior Commit
    //    reply was lost), with zero authorizations, summaries, or errors.
    let freeze_reply = service
        .dispatch(
            &claims,
            &make_complete_auth(DirectCompleteStep::Freeze, intent.clone()),
            11,
        )
        .await
        .unwrap();
    freeze_reply.validate("deployment").unwrap();
    assert!(freeze_reply.errors.is_empty());
    assert!(freeze_reply.authorizations.is_empty());
    assert!(freeze_reply.session_summaries.is_empty());
    assert_eq!(freeze_reply.admissions.len(), 1);
    assert_eq!(freeze_reply.sessions.len(), 1);
    assert_eq!(
        freeze_reply.sessions[0].state,
        DirectSessionState::Committed
    );
    assert!(
        freeze_reply.sessions[0].resource_version.get() > intent.expected_resource_version.get()
    );

    // 2. Baseline and Promote replays on Committed also short-circuit with
    //    authoritative `Committed` in `sessions` and zero authorizations/errors.
    for step in [DirectCompleteStep::Baseline, DirectCompleteStep::Promote] {
        let reply = service
            .dispatch(&claims, &make_complete_auth(step, intent.clone()), 11)
            .await
            .unwrap();
        reply.validate("deployment").unwrap();
        assert!(reply.errors.is_empty());
        assert!(reply.authorizations.is_empty());
        assert!(reply.session_summaries.is_empty());
        assert!(reply.admissions.is_empty());
        assert_eq!(reply.sessions.len(), 1);
        assert_eq!(reply.sessions[0].state, DirectSessionState::Committed);
    }

    // 3. A tampered Complete intent against a Committed session still fails
    //    closed with Conflict and never returns Committed.
    let mut tampered = intent;
    tampered.expected_resource_version = WireInteger::new(99);
    let refused = service
        .dispatch(
            &claims,
            &make_complete_auth(DirectCompleteStep::Freeze, tampered),
            11,
        )
        .await
        .unwrap();
    refused.validate("deployment").unwrap();
    assert!(refused.sessions.is_empty());
    assert!(refused.authorizations.is_empty());
    assert_eq!(refused.errors.len(), 1);
    assert_eq!(refused.errors[0].code, DirectItemErrorCode::Conflict);
}
