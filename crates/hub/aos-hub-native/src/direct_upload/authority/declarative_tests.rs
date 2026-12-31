//! End-to-end declarative managed R2 direct-upload authority and fail-closed tests.

use std::sync::Mutex;

use axum::http::StatusCode;

use super::*;
use crate::cloudflare::HybridDirectUploadDeployConfig;

fn sample_profile_json(maximum_object_bytes: Option<u64>) -> String {
    let max_field = match maximum_object_bytes {
        Some(limit) => format!(",\n  \"maximum_object_bytes\": {limit}"),
        None => String::new(),
    };
    format!(
        r#"{{
  "deployment_id": "deployment-1",
  "bucket_namespace": "r2-ns-prod",
  "account_id": "0123456789abcdef0123456789abcdef",
  "bucket_name": "aos-hub-surfaces",
  "credential_id": "r2-direct-cred-1",
  "credential_generation": 1,
  "secret_version_ref": "r2-direct-v1",
  "checksum_algorithm": "sha256",
  "private_policy_id": "deployment-r2-private-stage",
  "clock_uncertainty_seconds": 2{max_field}
}}"#
    )
}

fn worker_managed_profile(
    profile: &HybridDirectUploadDeployConfig,
    access_key: &str,
    secret_key: &str,
    maximum_object_bytes: u64,
) -> DirectProtectedProfile {
    let clock_qualification = profile.clock_policy_commitment().unwrap();
    let policy = profile.private_stage_policy().unwrap();
    let mut managed = DirectManagedR2Profile {
        deployment_id: profile.deployment_id.clone(),
        bucket_namespace: profile.bucket_namespace.clone(),
        account_id: profile.account_id.clone(),
        bucket_name: profile.bucket_name.clone(),
        credential_id: profile.credential_id.clone(),
        credential_generation: WireInteger::new(profile.credential_generation),
        secret_version_ref: profile.secret_version_ref.clone(),
        credential_fingerprint: String::new(),
        checksum_algorithm: profile.checksum_algorithm_kind().unwrap(),
        clock_qualification,
        clock_uncertainty_seconds: WireInteger::new(profile.clock_uncertainty_seconds),
        s3_endpoint_origin: profile.s3_endpoint_origin.clone(),
    };
    managed.credential_fingerprint = managed
        .fingerprint_with_credentials(access_key, secret_key)
        .unwrap();

    let maximum_verification_seconds = 15;
    let settlement_reserve_seconds = 5;
    let maximum_parallel_objects = 4;
    let maximum_parallel_provider_requests = 8;
    let runtime = DirectRuntimeQualification {
        version: 1,
        qualification_digest: direct_runtime_qualification_digest(
            maximum_object_bytes,
            maximum_verification_seconds,
            settlement_reserve_seconds,
            maximum_parallel_objects,
            maximum_parallel_provider_requests,
        ),
        maximum_object_bytes: WireInteger::new(maximum_object_bytes),
        maximum_verification_seconds: WireInteger::new(maximum_verification_seconds),
        settlement_reserve_seconds: WireInteger::new(settlement_reserve_seconds),
        maximum_parallel_objects: WireInteger::new(maximum_parallel_objects),
        maximum_parallel_provider_requests: WireInteger::new(maximum_parallel_provider_requests),
        cache_destination_policy: DirectCacheDestinationPolicy::RetainedOriginalBaseline,
    };

    DirectProtectedProfile::managed(managed, policy, runtime).unwrap()
}

fn public_context(public_origin: &str, path: &str, nonce: u8) -> DirectRequestContext {
    let now = current_time().unwrap();
    DirectRequestContext {
        deployment_id: "deployment-1".into(),
        executor_public_origin: public_origin.into(),
        public_authority: url::Url::parse(public_origin)
            .unwrap()
            .host_str()
            .unwrap()
            .into(),
        foreground: DirectForegroundBudget {
            invocation_id: hex::encode([nonce; 32]),
            issued_at: WireInteger::new(now),
            expires_at: WireInteger::new(now + 30),
        },
        request_nonce: hex::encode([nonce; 32]),
        request_body_sha256: "f".repeat(64),
        public_method: "POST".into(),
        public_path: path.into(),
        issued_at: WireInteger::new(now),
        expires_at: WireInteger::new(now + 30),
    }
}

#[tokio::test]
async fn declarative_managed_r2_lifecycle_works_with_distinct_probe_and_public_origins() {
    let dir = tempfile::tempdir().unwrap();
    let profile_path = dir.path().join("direct-upload-profile.json");
    std::fs::write(&profile_path, sample_profile_json(None)).unwrap();
    let profile = HybridDirectUploadDeployConfig::from_file(&profile_path).unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let worker_origin = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    let public_origin = "https://hub.example.test".to_owned();

    let storage_key_bytes = [0x31; 32];
    let guard_key_bytes = [0x32; 32];
    let storage_key = StorageWorkKey::new(storage_key_bytes).unwrap();
    let guard_key = StorageWorkKey::new(guard_key_bytes).unwrap();

    // Only the mock Worker holds R2 S3 credentials; Native never sees them.
    let worker_max_object_bytes = 5 * 1024 * 1024 * 1024_u64;
    let initial_worker_profile = worker_managed_profile(
        &profile,
        "AKIA_WORKER_ONLY_ACCESS_KEY",
        "worker-only-r2-secret-access-key-v1",
        worker_max_object_bytes,
    );
    let expected_profile_digest = initial_worker_profile.digest().unwrap();
    let expected_fingerprint = match &initial_worker_profile {
        DirectProtectedProfile::Managed { profile, .. } => profile.credential_fingerprint.clone(),
        DirectProtectedProfile::External { .. } => unreachable!(),
    };
    let live_worker_profile = Arc::new(Mutex::new(initial_worker_profile));
    let capability_calls = Arc::new(AtomicUsize::new(0));
    let authority_lookup_calls = Arc::new(AtomicUsize::new(0));
    let final_guard_calls = Arc::new(AtomicUsize::new(0));

    let cap_key = storage_key.clone();
    let cap_worker_origin = worker_origin.clone();
    let cap_profile = Arc::clone(&live_worker_profile);
    let cap_calls = Arc::clone(&capability_calls);
    let auth_key = guard_key.clone();
    let auth_calls = Arc::clone(&authority_lookup_calls);
    let final_key = guard_key.clone();
    let final_calls = Arc::clone(&final_guard_calls);
    let uncertainty = profile.clock_uncertainty_seconds;

    let app = Router::new()
        .route(
            STORAGE_CAPABILITIES_PATH,
            post(move |headers: HeaderMap, body: Bytes| {
                let key = cap_key.clone();
                let worker_origin = cap_worker_origin.clone();
                let live_profile = Arc::clone(&cap_profile);
                let calls = Arc::clone(&cap_calls);
                async move {
                    let request = verify_direct_storage_capabilities_request(
                        &key,
                        headers
                            .get(STORAGE_WORK_SIGNATURE_HEADER)
                            .unwrap()
                            .to_str()
                            .unwrap(),
                        &body,
                        "deployment-1",
                        &worker_origin,
                        current_time().unwrap() + uncertainty,
                    )
                    .unwrap();
                    assert!(request.managed);
                    assert!(request.external_selectors.is_empty());
                    calls.fetch_add(1, Ordering::SeqCst);

                    let DirectProtectedProfile::Managed {
                        profile,
                        private_stage_policy,
                        runtime_qualification,
                    } = live_profile.lock().unwrap().clone()
                    else {
                        panic!("managed profile expected");
                    };
                    let signed = sign_direct_storage_capabilities_reply(
                        &key,
                        &DirectStorageCapabilitiesReply {
                            request,
                            capabilities: DirectStorageCapabilities {
                                version: 2,
                                capability: DIRECT_UPLOAD_CAPABILITY.into(),
                                profile: Some(profile),
                                private_stage_policy: Some(private_stage_policy),
                                runtime_qualification: Some(runtime_qualification),
                                external_profiles: Vec::new(),
                            },
                        },
                    )
                    .unwrap();
                    (
                        [(STORAGE_WORK_SIGNATURE_HEADER, signed.signature)],
                        signed.body,
                    )
                }
            }),
        )
        .route(
            DIRECT_AUTHORITY_LOOKUP_PATH,
            post(move |headers: HeaderMap, body: Bytes| {
                let key = auth_key.clone();
                let calls = Arc::clone(&auth_calls);
                async move {
                    let request = verify_direct_authority_lookup(
                        &key,
                        headers
                            .get(DIRECT_AUTHORITY_LOOKUP_SIGNATURE_HEADER)
                            .unwrap()
                            .to_str()
                            .unwrap(),
                        &body,
                        "deployment-1",
                        current_time().unwrap() + uncertainty,
                    )
                    .unwrap();
                    calls.fetch_add(1, Ordering::SeqCst);
                    let signed = sign_direct_authority_lookup_reply(
                        &key,
                        &DirectAuthorityLookupReply { request },
                    )
                    .unwrap();
                    (
                        StatusCode::OK,
                        [(DIRECT_AUTHORITY_LOOKUP_SIGNATURE_HEADER, signed.signature)],
                        signed.body,
                    )
                }
            }),
        )
        .route(
            DIRECT_FINAL_GUARD_PATH,
            post(move |headers: HeaderMap, body: Bytes| {
                let key = final_key.clone();
                let calls = Arc::clone(&final_calls);
                async move {
                    let request = verify_direct_final_guard_lookup(
                        &key,
                        headers
                            .get(DIRECT_FINAL_GUARD_SIGNATURE_HEADER)
                            .unwrap()
                            .to_str()
                            .unwrap(),
                        &body,
                        "deployment-1",
                        current_time().unwrap() + uncertainty,
                    )
                    .unwrap();
                    calls.fetch_add(1, Ordering::SeqCst);
                    let signed = sign_direct_final_guard_reply(
                        &key,
                        &DirectFinalGuardReply {
                            record: request.expected.clone(),
                            request,
                        },
                    )
                    .unwrap();
                    (
                        StatusCode::OK,
                        [(DIRECT_FINAL_GUARD_SIGNATURE_HEADER, signed.signature)],
                        signed.body,
                    )
                }
            }),
        );

    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../tests/fixtures");
    let tls = crate::native_tls::NativeTlsListener::new(
        listener,
        &fixture.join("hub-hybrid-fleet-server.crt"),
        &fixture.join("hub-hybrid-fleet-server.key"),
        "localhost".into(),
    )
    .unwrap();
    let server = tokio::spawn(async move { axum::serve(tls, app).await.unwrap() });
    let ca = reqwest::Certificate::from_pem(
        &std::fs::read(fixture.join("hub-hybrid-fleet-ca.crt")).unwrap(),
    )
    .unwrap();
    let http = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(ca)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Verify public factory construction, CSP upload origin, & deployment mismatch check.
    let runtime = NativeDirectUploadRuntime::from_managed_profile(
        &worker_origin,
        &public_origin,
        "deployment-1",
        &storage_key_bytes,
        &guard_key_bytes,
        profile.clone(),
    )
    .unwrap();
    assert_eq!(
        crate::direct_upload::DirectUploadTransportFactory::managed_upload_origin(&runtime)
            .as_deref(),
        Some("https://0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com")
    );

    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let binding = db
        .ensure_instance_default_binding("deployment_r2", None, Some("REGISTRY_BUCKET"))
        .await
        .unwrap();
    let user = db
        .create_user("declarative-direct@example.test", None)
        .await
        .unwrap();
    db.grant_membership("user", user, "instance", "owner")
        .await
        .unwrap();
    let (_, token) = db
        .create_token(
            Principal::user(user),
            "instance",
            &[Permission::RegistryConfigure, Permission::Publish],
            None,
            None,
        )
        .await
        .unwrap();
    let jwt = JwtKeys::random();
    let claims = jwt
        .verify(
            &jwt.mint(&db.validate_token(&token).await.unwrap().unwrap(), 900)
                .unwrap(),
        )
        .unwrap();
    let cache_id = db
        .create_binary_cache(
            None,
            "declarative",
            "Declarative",
            "private",
            0,
            "none",
            false,
        )
        .await
        .unwrap();
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::BinaryCache(cache_id),
            name: "primary".into(),
            binding_id: binding.id,
            prefix: "declarative".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();
    db.observe_surface_placement(placement.id, "ready", "complete", 1)
        .await
        .unwrap();
    db.bind_surface_placement_write_capability(placement.id, 1)
        .await
        .unwrap();
    db.create_surface_write_authority(
        SurfaceTarget::BinaryCache(cache_id),
        "declarative-writer",
        placement.id,
        placement.resource_version,
        placement.write_spec_version,
        1,
    )
    .await
    .unwrap();
    let cache = db.binary_cache_by_id(cache_id).await.unwrap().unwrap();

    let rpc_service = rpc(db.clone(), http.clone()).await;
    assert!(
        crate::direct_upload::DirectUploadTransportFactory::build(
            &runtime,
            db.clone(),
            rpc_service.clone(),
            jwt.clone(),
            "other-deployment",
        )
        .is_err()
    );
    let _built_transport = crate::direct_upload::DirectUploadTransportFactory::build(
        &runtime,
        db.clone(),
        rpc_service.clone(),
        jwt.clone(),
        "deployment-1",
    )
    .unwrap();

    // Build authority with the test CA HTTP client using the exact trust object
    // constructed by `NativeDirectUploadRuntime::from_managed_profile`.
    let authority = NativeDirectUploadAuthority {
        db: db.clone(),
        rpc: rpc_service,
        worker_origin: runtime.worker_origin.clone(),
        executor_origin: runtime.executor_origin.clone(),
        deployment: runtime.deployment.clone(),
        storage_key: runtime.storage_key.clone(),
        guard_key: runtime.guard_key.clone(),
        trust: runtime.trust.clone(),
        http,
        clock_uncertainty_seconds: runtime.clock_uncertainty_seconds,
        discovery: Arc::new(tokio::sync::OnceCell::new()),
        publication_preparations: None,
        lookup_slots: Arc::new(tokio::sync::Semaphore::new(8)),
    };
    let service = DirectUploadService::new(db.clone(), Arc::new(authority));

    // 1. GetCapabilities discovers Worker's secret-derived fingerprint over worker_origin.
    let now = current_time().unwrap();
    let caps = service
        .get_capabilities(
            &claims,
            &DirectCapabilitiesTarget::Cache {
                cache_id: cache.stable_id.clone(),
            },
            "deployment-1",
            now as i64,
        )
        .await
        .unwrap();
    assert_eq!(
        caps.transfer_mode,
        DirectAdvertisedTransferMode::DirectRequired
    );
    assert_eq!(caps.maximum_object_bytes.get(), worker_max_object_bytes);
    assert_eq!(caps.minimum_object_bytes.get(), 0);
    assert_eq!(caps.profiles.len(), 1);
    assert_eq!(
        caps.profiles[0].provider_origin,
        "https://0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com"
    );
    assert_eq!(caps.profiles[0].profile_fingerprint, expected_fingerprint);
    assert_eq!(
        caps.profiles[0].private_policy_digest,
        profile.private_stage_policy().unwrap().policy_digest
    );
    assert_eq!(capability_calls.load(Ordering::SeqCst), 1);

    // 2. BeginBatch using public_origin in DirectRequestContext (distinct from worker_origin).
    let intent = DirectUploadIntent {
        version: 1,
        client_operation_id: "11".repeat(32),
        target: DirectUploadTarget::CacheObject {
            cache_id: cache.stable_id.clone(),
            path: "nar/declarative.nar".into(),
        },
        expected_sha256: "22".repeat(32),
        byte_size: WireInteger::new(64),
        part_size: WireInteger::new(MIN_DIRECT_PART_BYTES),
        dependency_phase: DirectDependencyPhase::Content,
        transfer_mode: DirectTransferMode::DirectRequired,
    };
    let begin = service
        .dispatch(
            &claims,
            &DirectLogicalRequestEnvelope {
                context: public_context(
                    &public_origin,
                    "/aos.hub.v1.DirectUploadService/BeginBatch",
                    1,
                ),
                request: DirectUploadLogicalRequest::Admission {
                    intents: vec![intent.clone()],
                },
            },
            current_time().unwrap() as i64,
        )
        .await
        .unwrap();
    assert!(begin.errors.is_empty(), "{:?}", begin.errors);
    assert_eq!(begin.admissions.len(), 1);
    let admission = begin.admissions[0].clone();
    // Native's pinned protected_profile_digest matches Worker's secret-derived digest byte-for-byte.
    assert_eq!(
        admission.placements[0].protected_profile_digest,
        expected_profile_digest
    );
    assert_eq!(
        admission.placements[0]
            .presign_credential
            .credential_fingerprint,
        expected_fingerprint
    );

    // 3. CompleteBatch: Freeze -> Baseline -> Promote -> Commit.
    let session = DirectSessionRef {
        session_id: admission.session_id.clone(),
        logical_fingerprint: admission.logical_fingerprint.clone(),
    };
    let complete = DirectCompleteRequest {
        session: session.clone(),
        operation_id: "33".repeat(32),
        expected_resource_version: WireInteger::new(1),
        manifests: vec![DirectManifestCommitment {
            placement: admission.placements[0].public_ref("deployment-1").unwrap(),
            manifest_digest: "44".repeat(32),
            part_count: 1,
        }],
    };
    let make_auth = |step| DirectUploadLogicalRequest::Authorize {
        action: DirectLogicalAction::Complete,
        complete_step: Some(step),
        stage_evidence: Vec::new(),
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
    };

    let freeze = service
        .dispatch(
            &claims,
            &DirectLogicalRequestEnvelope {
                context: public_context(
                    &public_origin,
                    "/aos.hub.v1.DirectUploadService/CompleteBatch",
                    2,
                ),
                request: make_auth(DirectCompleteStep::Freeze),
            },
            current_time().unwrap() as i64,
        )
        .await
        .unwrap();
    assert!(freeze.errors.is_empty(), "{:?}", freeze.errors);

    let incarnation = |version: &str| DirectObjectIncarnation::ProviderVersion {
        version: version.into(),
    };
    let stage = DirectVerifiedStageEvidence {
        session_id: admission.session_id.clone(),
        logical_fingerprint: admission.logical_fingerprint.clone(),
        operation_id: complete.operation_id.clone(),
        part_count: 1,
        sha256: intent.expected_sha256.clone(),
        byte_size: intent.byte_size,
        projection: None,
        placements: vec![DirectStagePlacementEvidence {
            placement: complete.manifests[0].placement.clone(),
            manifest: complete.manifests[0].clone(),
            verification_operation_id: "55".repeat(32),
            staging_incarnation: incarnation("stage-v1"),
        }],
    };
    let mut baseline_req = make_auth(DirectCompleteStep::Baseline);
    if let DirectUploadLogicalRequest::Authorize { stage_evidence, .. } = &mut baseline_req {
        stage_evidence.push(stage.clone());
    }
    let baseline_reply = service
        .dispatch(
            &claims,
            &DirectLogicalRequestEnvelope {
                context: public_context(
                    &public_origin,
                    "/aos.hub.v1.DirectUploadService/CompleteBatch",
                    3,
                ),
                request: baseline_req,
            },
            current_time().unwrap() as i64,
        )
        .await
        .unwrap();
    assert!(
        baseline_reply.errors.is_empty(),
        "{:?}",
        baseline_reply.errors
    );

    let selected = &admission.placements[0];
    let promotion = direct_destination_promotion_operation_id(
        &session,
        selected.placement_id,
        &complete.operation_id,
    )
    .unwrap();
    let baseline_binding = DirectDestinationBaselineBinding {
        deployment_id: "deployment-1".into(),
        session: session.clone(),
        admission_expires_at: admission.expires_at,
        complete_operation_id: complete.operation_id.clone(),
        complete_intent_digest: complete.fingerprint().unwrap(),
        placement: complete.manifests[0].placement.clone(),
        protected_profile_digest: selected.protected_profile_digest.clone(),
        final_key_digest: direct_destination_key_digest(&selected.final_key).unwrap(),
        scope: DirectDestinationReservationScope::Managed {
            bucket_namespace: profile.bucket_namespace.clone(),
        },
        reservation_operation_id: promotion.clone(),
        reservation_nonce: "66".repeat(32),
        reservation_revision: WireInteger::new(1),
    };
    let promote_ctx = public_context(
        &public_origin,
        "/aos.hub.v1.DirectUploadService/CompleteBatch",
        4,
    );
    let baseline = DirectDestinationBaselineEvidence {
        binding: baseline_binding.clone(),
        observation_operation_id: "77".repeat(32),
        issued_at: promote_ctx.issued_at,
        expires_at: promote_ctx.expires_at,
        state: DirectDestinationBaselineState::Missing {},
    };
    let witness = DirectDestinationBaselineWitness {
        binding: baseline_binding.clone(),
        baseline_digest: baseline.fingerprint().unwrap(),
        observation_operation_id: "88".repeat(32),
        issued_at: promote_ctx.issued_at,
        expires_at: promote_ctx.expires_at,
    };
    let mut promote_req = make_auth(DirectCompleteStep::Promote);
    if let DirectUploadLogicalRequest::Authorize {
        retained_stage_digests,
        baseline_evidence,
        baseline_witness_refs,
        ..
    } = &mut promote_req
    {
        retained_stage_digests.push(DirectRetainedStageDigest::from_evidence(&stage).unwrap());
        baseline_evidence.push(baseline);
        baseline_witness_refs.push(DirectBaselineWitnessRef::from_witness(&witness).unwrap());
    }
    let promote_reply = service
        .dispatch(
            &claims,
            &DirectLogicalRequestEnvelope {
                context: promote_ctx,
                request: promote_req,
            },
            current_time().unwrap() as i64,
        )
        .await
        .unwrap();
    assert!(
        promote_reply.errors.is_empty(),
        "{:?}",
        promote_reply.errors
    );
    assert_eq!(promote_reply.baseline_permissions.len(), 1);

    let evidence = DirectCompletionEvidence {
        session_id: admission.session_id.clone(),
        logical_fingerprint: admission.logical_fingerprint.clone(),
        operation_id: complete.operation_id.clone(),
        part_count: 1,
        sha256: intent.expected_sha256.clone(),
        byte_size: intent.byte_size,
        projection: None,
        placements: vec![DirectPlacementEvidence {
            placement_id: selected.placement_id,
            placement_resource_version: selected.placement_resource_version,
            write_spec_version: selected.write_spec_version,
            binding_id: selected.binding_id,
            binding_resource_version: selected.binding_resource_version,
            binding_write_revision: selected.binding_write_revision,
            manifest: complete.manifests[0].clone(),
            promotion_operation_id: promotion,
            staging_incarnation: incarnation("stage-v1"),
            final_incarnation: incarnation("final-v1"),
            final_etag: "\"declarative-final\"".into(),
        }],
    };
    let guard_record = DirectFinalGuardRecord {
        version: 1,
        reservation: baseline_binding,
        selected: DirectSelectedCompleteCommitment {
            version: 1,
            session: session.clone(),
            operation_id: complete.operation_id.clone(),
            expected_resource_version: complete.expected_resource_version,
            complete_intent_digest: complete.fingerprint().unwrap(),
            manifest: complete.manifests[0].clone(),
            protected_profile_digest: selected.protected_profile_digest.clone(),
        },
        sha256: intent.expected_sha256.clone(),
        byte_size: intent.byte_size,
        source_incarnation: incarnation("stage-v1"),
        final_incarnation: incarnation("final-v1"),
        final_etag: "\"declarative-final\"".into(),
    };
    let commit_reply = service
        .dispatch(
            &claims,
            &DirectLogicalRequestEnvelope {
                context: public_context(
                    &public_origin,
                    "/aos.hub.v1.DirectUploadService/CompleteBatch",
                    5,
                ),
                request: DirectUploadLogicalRequest::Commit {
                    evidence: vec![evidence],
                    final_guards: Vec::new(),
                    final_guard_refs: vec![
                        DirectFinalGuardRef::from_record(&guard_record).unwrap(),
                    ],
                },
            },
            current_time().unwrap() as i64,
        )
        .await
        .unwrap();
    assert!(commit_reply.errors.is_empty(), "{:?}", commit_reply.errors);
    assert_eq!(commit_reply.sessions.len(), 1);
    assert_eq!(
        commit_reply.sessions[0].state,
        DirectSessionState::Committed
    );
    assert!(authority_lookup_calls.load(Ordering::SeqCst) >= 2);
    assert_eq!(final_guard_calls.load(Ordering::SeqCst), 1);

    // 4. Mid-session Worker R2 secret rotation fails closed on GrantParts.
    let mut second_intent = intent;
    second_intent.client_operation_id = "99".repeat(32);
    second_intent.target = DirectUploadTarget::CacheObject {
        cache_id: cache.stable_id,
        path: "nar/rotated.nar".into(),
    };
    let second_begin = service
        .dispatch(
            &claims,
            &DirectLogicalRequestEnvelope {
                context: public_context(
                    &public_origin,
                    "/aos.hub.v1.DirectUploadService/BeginBatch",
                    6,
                ),
                request: DirectUploadLogicalRequest::Admission {
                    intents: vec![second_intent],
                },
            },
            current_time().unwrap() as i64,
        )
        .await
        .unwrap();
    assert!(second_begin.errors.is_empty(), "{:?}", second_begin.errors);
    let second_admission = &second_begin.admissions[0];

    // Rotate Worker's R2 secret without changing the secret-free coordinates.
    *live_worker_profile.lock().unwrap() = worker_managed_profile(
        &profile,
        "AKIA_WORKER_ONLY_ACCESS_KEY",
        "worker-only-r2-secret-access-key-ROTATED",
        worker_max_object_bytes,
    );
    let grant_after_rotation = service
        .dispatch(
            &claims,
            &DirectLogicalRequestEnvelope {
                context: public_context(
                    &public_origin,
                    "/aos.hub.v1.DirectUploadService/GrantPartsBatch",
                    7,
                ),
                request: DirectUploadLogicalRequest::Authorize {
                    action: DirectLogicalAction::GrantParts,
                    complete_step: None,
                    stage_evidence: Vec::new(),
                    retained_stage_digests: Vec::new(),
                    baseline_evidence: Vec::new(),
                    baseline_witnesses: Vec::new(),
                    baseline_witness_refs: Vec::new(),
                    settled_placements: Vec::new(),
                    sessions: vec![DirectSessionAuthorization {
                        session: DirectSessionRef {
                            session_id: second_admission.session_id.clone(),
                            logical_fingerprint: second_admission.logical_fingerprint.clone(),
                        },
                        expected_resource_version: None,
                        operation_id: "aa".repeat(32),
                        complete_intent: None,
                    }],
                },
            },
            current_time().unwrap() as i64,
        )
        .await
        .unwrap();
    assert!(
        grant_after_rotation.authorizations.is_empty() && !grant_after_rotation.errors.is_empty(),
        "mid-session R2 secret rotation must fail closed: {grant_after_rotation:?}"
    );

    // 5. Foreign executor_public_origin is rejected before hitting the Worker.
    let wrong_origin = service
        .dispatch(
            &claims,
            &DirectLogicalRequestEnvelope {
                context: public_context(
                    "https://wrong-origin.example.test",
                    "/aos.hub.v1.DirectUploadService/BeginBatch",
                    8,
                ),
                request: DirectUploadLogicalRequest::Admission {
                    intents: Vec::new(),
                },
            },
            current_time().unwrap() as i64,
        )
        .await;
    assert!(wrong_origin.is_err());

    server.abort();
}

#[test]
fn declarative_managed_r2_rejects_invalid_configs_and_tampered_worker_capabilities() {
    let valid_profile: HybridDirectUploadDeployConfig =
        serde_json::from_str(&sample_profile_json(Some(1024 * 1024))).unwrap();

    // Constructor fail-closed checks.
    assert!(
        NativeDirectUploadRuntime::from_managed_profile(
            "https://probe.example.test",
            "https://hub.example.test",
            "deployment-1",
            &[1; 32],
            &[1; 32], // reused storage/guard key
            valid_profile.clone(),
        )
        .is_err()
    );
    assert!(
        NativeDirectUploadRuntime::from_managed_profile(
            "https://probe.example.test",
            "https://hub.example.test",
            "other-deployment", // mismatched deployment_id
            &[1; 32],
            &[2; 32],
            valid_profile.clone(),
        )
        .is_err()
    );
    assert!(
        NativeDirectUploadRuntime::from_managed_profile(
            "http://probe.example.test", // non-HTTPS
            "https://hub.example.test",
            "deployment-1",
            &[1; 32],
            &[2; 32],
            valid_profile.clone(),
        )
        .is_err()
    );
    assert!(
        NativeDirectUploadRuntime::from_managed_profile(
            "https://probe.example.test",
            "https://hub.example.test/path", // non-origin path
            "deployment-1",
            &[1; 32],
            &[2; 32],
            valid_profile.clone(),
        )
        .is_err()
    );

    let trust = DeclarativeManagedR2Trust::new(valid_profile.clone(), "deployment-1").unwrap();
    let baseline = worker_managed_profile(&valid_profile, "AKIA_TEST", "secret-test", 1024 * 1024);
    trust
        .verify_discovered(std::slice::from_ref(&baseline), "deployment-1")
        .unwrap();

    // Wrong count / wrong deployment.
    assert!(trust.verify_discovered(&[], "deployment-1").is_err());
    assert!(
        trust
            .verify_discovered(&[baseline.clone(), baseline.clone()], "deployment-1")
            .is_err()
    );
    assert!(
        trust
            .verify_discovered(std::slice::from_ref(&baseline), "deployment-2")
            .is_err()
    );

    // Every individual coordinate, policy, and runtime tamper must fail closed.
    for mutation in 0..16 {
        let mut tampered = baseline.clone();
        let DirectProtectedProfile::Managed {
            ref mut profile,
            ref mut private_stage_policy,
            ref mut runtime_qualification,
        } = tampered
        else {
            unreachable!();
        };
        match mutation {
            0 => profile.deployment_id = "other".into(),
            1 => profile.bucket_namespace = "other-ns".into(),
            2 => profile.account_id = "fedcba9876543210fedcba9876543210".into(),
            3 => profile.bucket_name = "other-bucket".into(),
            4 => profile.credential_id = "other-cred".into(),
            5 => profile.credential_generation = WireInteger::new(2),
            6 => profile.secret_version_ref = "r2-direct-v2".into(),
            7 => profile.clock_uncertainty_seconds = WireInteger::new(3),
            8 => profile.clock_qualification = "0".repeat(64),
            9 => profile.credential_fingerprint = "not-a-digest".into(),
            10 => private_stage_policy.policy_id = "other-policy".into(),
            11 => private_stage_policy.policy_digest = "0".repeat(64),
            12 => runtime_qualification.qualification_digest = "0".repeat(64),
            13 => {
                runtime_qualification.maximum_parallel_objects = WireInteger::new(1);
                runtime_qualification.qualification_digest = direct_runtime_qualification_digest(
                    runtime_qualification.maximum_object_bytes.get(),
                    runtime_qualification.maximum_verification_seconds.get(),
                    runtime_qualification.settlement_reserve_seconds.get(),
                    1,
                    runtime_qualification
                        .maximum_parallel_provider_requests
                        .get(),
                );
            }
            14 => {
                runtime_qualification.maximum_parallel_provider_requests = WireInteger::new(1);
                runtime_qualification.qualification_digest = direct_runtime_qualification_digest(
                    runtime_qualification.maximum_object_bytes.get(),
                    runtime_qualification.maximum_verification_seconds.get(),
                    runtime_qualification.settlement_reserve_seconds.get(),
                    runtime_qualification.maximum_parallel_objects.get(),
                    1,
                );
            }
            15 => {
                // Exceeds declarative profile's configured maximum_object_bytes (1 MiB).
                let too_large = 2 * 1024 * 1024;
                runtime_qualification.maximum_object_bytes = WireInteger::new(too_large);
                runtime_qualification.qualification_digest = direct_runtime_qualification_digest(
                    too_large,
                    runtime_qualification.maximum_verification_seconds.get(),
                    runtime_qualification.settlement_reserve_seconds.get(),
                    runtime_qualification.maximum_parallel_objects.get(),
                    runtime_qualification
                        .maximum_parallel_provider_requests
                        .get(),
                );
            }
            _ => unreachable!(),
        }
        assert!(
            trust
                .verify_discovered(&[tampered], "deployment-1")
                .is_err(),
            "mutation {mutation} should have failed closed"
        );
    }
}
