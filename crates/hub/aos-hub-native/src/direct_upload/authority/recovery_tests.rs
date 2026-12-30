//! Cold expired qualification recovery through actual Native SQL and signed TLS guards.
//!
//! The independent controlled guard oracle proves consumer behavior and cannot
//! qualify provider execution. Every production logical phase uses the real service.

use super::*;
use axum::http::StatusCode;
use std::sync::atomic::AtomicBool;

fn authorize(
    complete: &DirectCompleteRequest,
    step: DirectCompleteStep,
) -> DirectUploadLogicalRequest {
    DirectUploadLogicalRequest::Authorize {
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
    }
}

async fn dispatch(
    service: &DirectUploadService,
    claims: &Claims,
    origin: &str,
    mut request: DirectUploadLogicalRequest,
    nonce: u8,
) -> DirectUploadLogicalReply {
    let mut context = context(origin, nonce);
    if let DirectUploadLogicalRequest::Authorize {
        baseline_evidence,
        baseline_witness_refs,
        ..
    } = &mut request
    {
        // The controlled guard returns a fresh observation for this invocation;
        // only the first baseline/reservation is immutable across retries.
        for (baseline, witness) in baseline_evidence.iter().zip(baseline_witness_refs) {
            witness.issued_at = context.issued_at;
            witness.expires_at = WireInteger::new(context.expires_at.get().min(
                aos_hub_db::direct_upload::direct_upload_settlement_deadline(
                    baseline.binding.admission_expires_at.get(),
                ),
            ));
            witness.observation_operation_id = hex::encode([nonce; 32]);
        }
    }
    if !matches!(request, DirectUploadLogicalRequest::Admission { .. }) {
        context.public_path = "/aos.hub.v1.DirectUploadService/CompleteBatch".into();
    }
    service
        .dispatch(
            claims,
            &DirectLogicalRequestEnvelope { context, request },
            current_time().unwrap() as i64,
        )
        .await
        .unwrap()
}

async fn refuses_unknown_legacy_before_admission(
    db: &Database,
    authority: &NativeDirectUploadAuthority,
    service: &DirectUploadService,
    claims: &Claims,
    origin: &str,
    binding_id: i64,
    discovery_calls: &AtomicUsize,
) {
    use aos_hub_db::db::NewRegistryPublication;
    use aos_hub_db::db::RegistryPublicationManifestObject;
    use aos_hub_db::db::SetSurfaceObject;
    let registry = db
        .register_registry("legacy-direct", &[], false)
        .await
        .unwrap();
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry),
            name: "legacy-primary".into(),
            binding_id,
            prefix: "legacy-direct".into(),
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
        SurfaceTarget::Registry(registry),
        "legacy-direct-authority",
        placement.id,
        placement.resource_version,
        placement.write_spec_version,
        1,
    )
    .await
    .unwrap();
    let object = db
        .create_surface_object(&SetSurfaceObject {
            surface: SurfaceTarget::Registry(registry),
            object_key: "objects/legacy".into(),
            content_hash: Some("7".repeat(64)),
            size: Some(1),
            object_kind: "immutable".into(),
            mutable_publication_id: None,
        })
        .await
        .unwrap();
    let publication = "legacy-direct-publication";
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: publication.into(),
        registry_id: registry,
        generation: "legacy-generation".into(),
        manifest_digest: "8".repeat(64),
        refs_digest: "9".repeat(64),
        default_commit: None,
        parent_publication_id: None,
    })
    .await
    .unwrap();
    let now = current_time().unwrap() as i64;
    let session = db
        .begin_registry_publication_manifest_session(
            publication,
            registry,
            &"8".repeat(64),
            1,
            "legacy-lease",
            now,
        )
        .await
        .unwrap();
    db.append_registry_publication_manifest_chunk(
        publication,
        &session.lease_token,
        0,
        &"a".repeat(64),
        &[RegistryPublicationManifestObject {
            object_key: "objects/legacy".into(),
            expected_hash: "7".repeat(64),
            expected_size: 1,
            object_kind: "immutable".into(),
        }],
        now,
    )
    .await
    .unwrap();
    db.seal_registry_publication_manifest_session(
        publication,
        &session.lease_token,
        &[placement.id],
        now,
    )
    .await
    .unwrap();
    let intent = DirectUploadIntent {
        version: 1,
        client_operation_id: "6".repeat(64),
        target: DirectUploadTarget::PublicationObject {
            publication_id: publication.into(),
            surface_object_id: WireInteger::new(object.id as u64),
            path: "objects/legacy".into(),
        },
        expected_sha256: "7".repeat(64),
        byte_size: WireInteger::new(1),
        part_size: WireInteger::new(MIN_DIRECT_PART_BYTES),
        dependency_phase: DirectDependencyPhase::Content,
        transfer_mode: DirectTransferMode::DirectRequired,
    };
    let actor = authority.current_actor(claims).await.unwrap();
    // The public target, current owner/actor and complete writer are otherwise
    // eligible. A manifest conflict cannot synthesize a new accounting origin.
    authority
        .resolve_target(claims, &actor, &intent, false, now)
        .await
        .unwrap();
    let before = discovery_calls.load(Ordering::SeqCst);
    let original = deterministic_business_operation_id(
        "deployment-1",
        &actor.principal_id("deployment-1").unwrap(),
        &intent.client_operation_id,
    )
    .unwrap();
    let refused = dispatch(
        service,
        claims,
        origin,
        DirectUploadLogicalRequest::Admission {
            intents: vec![intent],
        },
        25,
    )
    .await;
    assert!(!refused.errors.is_empty());
    assert_eq!(discovery_calls.load(Ordering::SeqCst), before);
    assert!(
        db.direct_upload_session("deployment-1", &original)
            .await
            .unwrap()
            .is_none()
    );
    assert!(db.surface_object_usage(object.id).await.unwrap().is_none());
}

#[tokio::test]
async fn cold_expired_native_requires_fresh_positive_guards_and_refuses_new_effects() {
    recovery_contract(None).await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn cold_expired_native_postgres_blocks_past_deadline_without_ack_and_replays_exact_original()
{
    let Ok(url) = std::env::var("AOS_HUB_DIRECT_RECOVERY_TEST_PG_URL") else {
        return;
    };
    recovery_contract(Some(url)).await;
}

async fn open_recovery_database(
    path: &std::path::Path,
    postgres_url: Option<&str>,
) -> Arc<Database> {
    #[cfg(feature = "postgres")]
    if let Some(url) = postgres_url {
        return Arc::new(
            Database::with_backend(Box::new(
                aos_hub_db::backend::SqlxBackend::connect_postgres(url)
                    .await
                    .unwrap(),
            ))
            .await
            .unwrap(),
        );
    }
    let _ = postgres_url;
    Arc::new(Database::open(path).await.unwrap())
}

async fn recovery_contract(postgres_url: Option<String>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let origin = format!("https://localhost:{}", address.port());
    let now = current_time().unwrap();
    let (trust, profile) = acceptance::tests::managed_declarative_fixture();
    let DirectProtectedProfile::Managed {
        profile: managed,
        private_stage_policy,
        runtime_qualification,
    } = profile
    else {
        panic!("managed fixture required")
    };
    // The protected guard observes the same reviewed conservative clock as
    // Native. Raw UTC can precede the qualified challenge issuance by this bound.
    let guard_clock_uncertainty = managed.clock_uncertainty_seconds.get();
    let storage_key = StorageWorkKey::new(&[11; 32]).unwrap();
    let guard_key = StorageWorkKey::new(&[12; 32]).unwrap();
    let positive = Arc::new(AtomicBool::new(true));
    let capabilities_available = Arc::new(AtomicBool::new(true));
    let stage_calls = Arc::new(AtomicUsize::new(0));
    let final_calls = Arc::new(AtomicUsize::new(0));
    let discovery_calls = Arc::new(AtomicUsize::new(0));
    let discover_key = storage_key.clone();
    let discover_origin = origin.clone();
    let discover_calls = discovery_calls.clone();
    let discover_available = capabilities_available.clone();
    let stage_key = guard_key.clone();
    let stage_positive = positive.clone();
    let observed_stage = stage_calls.clone();
    let final_key = guard_key.clone();
    let final_positive = Arc::new(AtomicBool::new(true));
    let final_availability = final_positive.clone();
    let observed_final = final_calls.clone();
    let app = Router::new()
        .route(
            STORAGE_CAPABILITIES_PATH,
            post(move |headers: HeaderMap, body: Bytes| {
                let key = discover_key.clone();
                let origin = discover_origin.clone();
                let profile = managed.clone();
                let policy = private_stage_policy.clone();
                let runtime = runtime_qualification.clone();
                let calls = discover_calls.clone();
                let available = discover_available.clone();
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
                        &origin,
                        current_time().unwrap() + guard_clock_uncertainty,
                    )
                    .unwrap();
                    calls.fetch_add(1, Ordering::SeqCst);
                    if !available.load(Ordering::SeqCst) {
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            [(STORAGE_WORK_SIGNATURE_HEADER, String::new())],
                            Vec::new(),
                        );
                    }
                    let signed = sign_direct_storage_capabilities_reply(
                        &key,
                        &DirectStorageCapabilitiesReply {
                            request,
                            capabilities: DirectStorageCapabilities {
                                version: 2,
                                capability: DIRECT_UPLOAD_CAPABILITY.into(),
                                profile: Some(profile),
                                private_stage_policy: Some(policy),
                                runtime_qualification: Some(runtime),
                                external_profiles: Vec::new(),
                            },
                        },
                    )
                    .unwrap();
                    (
                        StatusCode::OK,
                        [(STORAGE_WORK_SIGNATURE_HEADER, signed.signature)],
                        signed.body,
                    )
                }
            }),
        )
        .route(
            DIRECT_AUTHORITY_LOOKUP_PATH,
            post(move |headers: HeaderMap, body: Bytes| {
                let key = stage_key.clone();
                let positive = stage_positive.clone();
                let calls = observed_stage.clone();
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
                        current_time().unwrap() + guard_clock_uncertainty,
                    )
                    .unwrap();
                    if matches!(
                        request.operation,
                        DirectAuthorityLookupOperation::Stage { .. }
                    ) {
                        calls.fetch_add(1, Ordering::SeqCst);
                    }
                    if !positive.load(Ordering::SeqCst) {
                        return (
                            StatusCode::CONFLICT,
                            [(DIRECT_AUTHORITY_LOOKUP_SIGNATURE_HEADER, String::new())],
                            Vec::new(),
                        );
                    }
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
                let positive = final_positive.clone();
                let calls = observed_final.clone();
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
                        current_time().unwrap() + guard_clock_uncertainty,
                    )
                    .unwrap();
                    calls.fetch_add(1, Ordering::SeqCst);
                    if !positive.load(Ordering::SeqCst) {
                        return (
                            StatusCode::CONFLICT,
                            [(DIRECT_FINAL_GUARD_SIGNATURE_HEADER, String::new())],
                            Vec::new(),
                        );
                    }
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
    let fixture = {
        let runfiles = std::path::PathBuf::from("tests/fixtures");
        if runfiles.join("hub-hybrid-fleet-server.crt").exists() {
            runfiles
        } else {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../tests/fixtures")
        }
    };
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
        .resolve("localhost", address)
        .add_root_certificate(ca)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("cold-recovery.sqlite");
    let db = open_recovery_database(&path, postgres_url.as_deref()).await;
    let binding = db
        .ensure_instance_default_binding("deployment_r2", None, Some("hub-private-objects"))
        .await
        .unwrap();
    let user = db
        .create_user("cold-recovery@example.test", None)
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
        .create_binary_cache(None, "cold-recovery", "Cold", "private", 0, "none", false)
        .await
        .unwrap();
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::BinaryCache(cache_id),
            name: "primary".into(),
            binding_id: binding.id,
            prefix: "cold-recovery".into(),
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
        "cold-recovery-authority",
        placement.id,
        placement.resource_version,
        placement.write_spec_version,
        1,
    )
    .await
    .unwrap();
    let cache = db.binary_cache_by_id(cache_id).await.unwrap().unwrap();
    let intent = DirectUploadIntent {
        version: 1,
        client_operation_id: "a".repeat(64),
        target: DirectUploadTarget::CacheObject {
            cache_id: cache.stable_id,
            path: "nar/source.nar".into(),
        },
        expected_sha256: "b".repeat(64),
        byte_size: WireInteger::new(1),
        part_size: WireInteger::new(MIN_DIRECT_PART_BYTES),
        dependency_phase: DirectDependencyPhase::Content,
        transfer_mode: DirectTransferMode::DirectRequired,
    };
    let authority = NativeDirectUploadAuthority {
        db: db.clone(),
        rpc: rpc(db.clone(), http.clone()).await,
        worker_origin: origin.clone(),
        executor_origin: origin.clone(),
        deployment: "deployment-1".into(),
        storage_key,
        guard_key,
        trust: Arc::new(trust.clone()),
        http: http.clone(),
        clock_uncertainty_seconds: guard_clock_uncertainty,
        discovery: Arc::new(tokio::sync::OnceCell::new()),
        publication_preparations: None,
        lookup_slots: Arc::new(tokio::sync::Semaphore::new(8)),
    };
    let actor = authority.current_actor(&claims).await.unwrap();
    let principal = actor.principal_id("deployment-1").unwrap();
    let short_session_id = deterministic_business_operation_id(
        "deployment-1",
        &principal,
        &intent.client_operation_id,
    )
    .unwrap();
    let short_expiry = current_time().unwrap() as i64 + 4;
    db.begin_cache_write_ticket(
        &short_session_id,
        cache_id,
        placement.id,
        placement.resource_version,
        1,
        1,
        "nar/source.nar",
        1,
        "single",
        None,
        0,
        0,
        short_expiry,
        current_time().unwrap() as i64,
        None,
        None,
        None,
        &[],
    )
    .await
    .unwrap();
    let service = DirectUploadService::new(db.clone(), Arc::new(authority.clone()));
    let begin = dispatch(
        &service,
        &claims,
        &origin,
        DirectUploadLogicalRequest::Admission {
            intents: vec![intent.clone()],
        },
        10,
    )
    .await;
    assert!(begin.errors.is_empty(), "{:?}", begin.errors);
    refuses_unknown_legacy_before_admission(
        &db,
        &authority,
        &service,
        &claims,
        &origin,
        binding.id,
        &discovery_calls,
    )
    .await;
    let admission = begin.admissions[0].clone();
    let session = DirectSessionRef {
        session_id: admission.session_id.clone(),
        logical_fingerprint: admission.logical_fingerprint.clone(),
    };
    let complete = DirectCompleteRequest {
        session: session.clone(),
        operation_id: "c".repeat(64),
        expected_resource_version: WireInteger::new(1),
        manifests: vec![DirectManifestCommitment {
            placement: admission.placements[0].public_ref("deployment-1").unwrap(),
            manifest_digest: "d".repeat(64),
            part_count: 1,
        }],
    };
    let freeze = dispatch(
        &service,
        &claims,
        &origin,
        authorize(&complete, DirectCompleteStep::Freeze),
        11,
    )
    .await;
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
            verification_operation_id: "e".repeat(64),
            staging_incarnation: incarnation("source-version"),
        }],
    };
    let mut baseline_request = authorize(&complete, DirectCompleteStep::Baseline);
    if let DirectUploadLogicalRequest::Authorize { stage_evidence, .. } = &mut baseline_request {
        stage_evidence.push(stage.clone());
    }
    let reply = dispatch(&service, &claims, &origin, baseline_request, 12).await;
    assert!(reply.errors.is_empty(), "{:?}", reply.errors);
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
            bucket_namespace: match &selected.physical {
                DirectPhysicalContext::DeploymentR2 {
                    bucket_namespace, ..
                } => bucket_namespace.clone(),
                _ => panic!("managed fixture required"),
            },
        },
        reservation_operation_id: promotion.clone(),
        reservation_nonce: "f".repeat(64),
        reservation_revision: WireInteger::new(1),
    };
    let baseline = DirectDestinationBaselineEvidence {
        binding: baseline_binding.clone(),
        observation_operation_id: "1".repeat(64),
        issued_at: WireInteger::new(now),
        expires_at: admission.expires_at,
        state: DirectDestinationBaselineState::Missing {},
    };
    let witness = DirectDestinationBaselineWitness {
        binding: baseline_binding.clone(),
        baseline_digest: baseline.fingerprint().unwrap(),
        observation_operation_id: "2".repeat(64),
        issued_at: WireInteger::new(now),
        expires_at: admission.expires_at,
    };
    let mut promote = authorize(&complete, DirectCompleteStep::Promote);
    if let DirectUploadLogicalRequest::Authorize {
        retained_stage_digests,
        baseline_evidence,
        baseline_witness_refs,
        ..
    } = &mut promote
    {
        retained_stage_digests.push(DirectRetainedStageDigest::from_evidence(&stage).unwrap());
        baseline_evidence.push(baseline);
        baseline_witness_refs.push(DirectBaselineWitnessRef::from_witness(&witness).unwrap());
    }
    let reply = dispatch(&service, &claims, &origin, promote.clone(), 13).await;
    assert!(reply.errors.is_empty(), "{:?}", reply.errors);
    drop(service);
    drop(authority);
    drop(db);

    // Wait past the original admission deadline before cold recovery so
    // held-positive recovery must perform fresh stage guard readback while
    // pre-permit promotion and new admissions fail closed.
    while current_time().unwrap() < admission.expires_at.get() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    capabilities_available.store(false, Ordering::SeqCst);

    let db = open_recovery_database(&path, postgres_url.as_deref()).await;
    let cold = NativeDirectUploadAuthority {
        db: db.clone(),
        rpc: rpc(db.clone(), http.clone()).await,
        worker_origin: origin.clone(),
        executor_origin: origin.clone(),
        deployment: "deployment-1".into(),
        storage_key: StorageWorkKey::new(&[11; 32]).unwrap(),
        guard_key: StorageWorkKey::new(&[12; 32]).unwrap(),
        trust: Arc::new(trust),
        http,
        clock_uncertainty_seconds: guard_clock_uncertainty,
        discovery: Arc::new(tokio::sync::OnceCell::new()),
        publication_preparations: None,
        lookup_slots: Arc::new(tokio::sync::Semaphore::new(8)),
    };
    let service = Arc::new(DirectUploadService::new(db.clone(), Arc::new(cold)));
    let mut expired_context = context(&origin, 23);
    expired_context.public_path = "/aos.hub.v1.DirectUploadService/CompleteBatch".into();
    expired_context.expires_at = expired_context.issued_at;
    expired_context.foreground.expires_at = expired_context.issued_at;
    let before_expired = db
        .direct_upload_session("deployment-1", &admission.session_id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        service
            .dispatch(
                &claims,
                &DirectLogicalRequestEnvelope {
                    context: expired_context,
                    request: authorize(&complete, DirectCompleteStep::Freeze),
                },
                current_time().unwrap() as i64
            )
            .await
            .is_err()
    );
    let after_expired = db
        .direct_upload_session("deployment-1", &admission.session_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        before_expired.resource_version,
        after_expired.resource_version
    );
    assert_eq!(before_expired.state, after_expired.state);
    let denied = dispatch(
        &service,
        &claims,
        &origin,
        DirectUploadLogicalRequest::Admission {
            intents: vec![intent],
        },
        14,
    )
    .await;
    assert!(!denied.errors.is_empty());
    let discovery_after_denied = discovery_calls.load(Ordering::SeqCst);
    let expired_promote = service
        .dispatch(
            &claims,
            &DirectLogicalRequestEnvelope {
                context: {
                    let mut ctx = context(&origin, 15);
                    ctx.public_path = "/aos.hub.v1.DirectUploadService/CompleteBatch".into();
                    ctx
                },
                request: promote.clone(),
            },
            current_time().unwrap() as i64,
        )
        .await;
    assert!(
        expired_promote.is_err() || expired_promote.is_ok_and(|reply| !reply.errors.is_empty())
    );
    positive.store(false, Ordering::SeqCst);
    assert!(
        !dispatch(
            &service,
            &claims,
            &origin,
            authorize(&complete, DirectCompleteStep::Freeze),
            16
        )
        .await
        .errors
        .is_empty()
    );
    positive.store(true, Ordering::SeqCst);
    assert!(
        dispatch(
            &service,
            &claims,
            &origin,
            authorize(&complete, DirectCompleteStep::Freeze),
            17
        )
        .await
        .errors
        .is_empty()
    );
    let evidence = DirectCompletionEvidence {
        session_id: admission.session_id.clone(),
        logical_fingerprint: admission.logical_fingerprint.clone(),
        operation_id: complete.operation_id.clone(),
        part_count: 1,
        sha256: admission.intent.expected_sha256.clone(),
        byte_size: admission.intent.byte_size,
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
            staging_incarnation: incarnation("source-version"),
            final_incarnation: incarnation("final-version"),
            final_etag: "\"final\"".into(),
        }],
    };
    let guard = DirectFinalGuardRecord {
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
        sha256: evidence.sha256.clone(),
        byte_size: evidence.byte_size,
        source_incarnation: incarnation("source-version"),
        final_incarnation: incarnation("final-version"),
        final_etag: "\"final\"".into(),
    };
    let commit = DirectUploadLogicalRequest::Commit {
        evidence: vec![evidence],
        final_guards: Vec::new(),
        final_guard_refs: vec![DirectFinalGuardRef::from_record(&guard).unwrap()],
    };
    final_availability.store(false, Ordering::SeqCst);
    assert!(
        !dispatch(&service, &claims, &origin, commit.clone(), 18)
            .await
            .errors
            .is_empty()
    );
    final_availability.store(true, Ordering::SeqCst);
    let other = db
        .create_user("recovery-other-owner@example.test", None)
        .await
        .unwrap();
    db.grant_membership("user", other, "instance", "owner")
        .await
        .unwrap();
    db.revoke_membership("user", user, "instance")
        .await
        .unwrap();
    let mut revoked_context = context(&origin, 21);
    revoked_context.public_path = "/aos.hub.v1.DirectUploadService/CompleteBatch".into();
    // Pre-permit operations still fail when IAM membership is revoked.
    let revoked_promote = service
        .dispatch(
            &claims,
            &DirectLogicalRequestEnvelope {
                context: revoked_context,
                request: promote.clone(),
            },
            current_time().unwrap() as i64,
        )
        .await;
    assert!(
        revoked_promote.is_err() || revoked_promote.is_ok_and(|reply| !reply.errors.is_empty())
    );
    db.grant_membership("user", user, "instance", "owner")
        .await
        .unwrap();
    #[cfg(feature = "postgres")]
    if let Some(url) = &postgres_url {
        let pool = sqlx::PgPool::connect(url).await.unwrap();
        let mut holder = pool.begin().await.unwrap();
        let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *holder)
            .await
            .unwrap();
        sqlx::query("UPDATE bindings SET updated_at = updated_at WHERE id = $1")
            .bind(binding.id)
            .execute(&mut *holder)
            .await
            .unwrap();
        let work = service.clone();
        // Mint and verify a genuine shorter JWT for the same current actor. The
        // original control request remains valid for thirty seconds, so only the
        // authenticated claims boundary cancels this blocked SQL transaction.
        let actor = jwt
            .verify(
                &jwt.mint(&db.validate_token(&token).await.unwrap().unwrap(), 2)
                    .unwrap(),
            )
            .unwrap();
        assert!(actor.exp < context(&origin, 22).expires_at.get() as i64);
        let destination = origin.clone();
        let original_commit = commit.clone();
        let pending = tokio::spawn(async move {
            dispatch(&work, &actor, &destination, original_commit, 22).await
        });
        let blocked_pid = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                let pid: Option<i32> = sqlx::query_scalar(
                    "SELECT pid FROM pg_stat_activity WHERE datname = current_database()
                       AND wait_event_type = 'Lock' AND $1 = ANY(pg_blocking_pids(pid)) LIMIT 1",
                )
                .bind(holder_pid)
                .fetch_optional(&pool)
                .await
                .unwrap();
                if let Some(pid) = pid {
                    break pid;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("actual Direct transaction never waited on held authority row");
        eprintln!(
            "Direct final deadline: holder PID {holder_pid}, blocked backend PID {blocked_pid}"
        );
        let refused = tokio::time::timeout(std::time::Duration::from_secs(4), pending)
            .await
            .unwrap()
            .unwrap();
        assert!(
            !refused.errors.is_empty(),
            "expired SQL authority must not acknowledge success"
        );
        holder.commit().await.unwrap();
        let observed = db
            .direct_upload_session("deployment-1", &admission.session_id)
            .await
            .unwrap()
            .unwrap();
        // Cancellation can race a SQL commit. Both retained states require the
        // same exact original retry; a timeout itself proves neither outcome.
        assert!(matches!(
            observed.state,
            DirectSessionState::StagedVerified
                | DirectSessionState::Promoting
                | DirectSessionState::Committed
        ));
    }
    // Post-permit Commit settles cleanly even if the actor's IAM membership
    // was revoked after promotion was already permitted and finalized (UP-3).
    db.revoke_membership("user", user, "instance")
        .await
        .unwrap();
    let completed = dispatch(&service, &claims, &origin, commit.clone(), 19).await;
    assert!(completed.errors.is_empty(), "{:?}", completed.errors);
    db.grant_membership("user", user, "instance", "owner")
        .await
        .unwrap();
    assert_eq!(
        db.direct_upload_session("deployment-1", &admission.session_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        DirectSessionState::Committed
    );
    let calls = (
        stage_calls.load(Ordering::SeqCst),
        final_calls.load(Ordering::SeqCst),
    );
    positive.store(false, Ordering::SeqCst);
    assert!(
        dispatch(&service, &claims, &origin, commit, 20)
            .await
            .errors
            .is_empty()
    );
    assert_eq!(
        (
            stage_calls.load(Ordering::SeqCst),
            final_calls.load(Ordering::SeqCst)
        ),
        calls
    );
    assert_eq!(
        discovery_calls.load(Ordering::SeqCst),
        discovery_after_denied
    );
    server.abort();
}

#[tokio::test]
async fn frozen_session_settles_past_upload_expiry_while_unclosed_returns_expired_and_aborted_returns_aborted()
 {
    use aos_hub_db::db::{NewSurfacePlacementSpec, SurfaceTarget};
    use aos_hub_model::domain::{Permission, Principal};
    use axum::{Router, routing::post};

    let storage_key = StorageWorkKey::new(&[11; 32]).unwrap();
    let guard_key = StorageWorkKey::new(&[12; 32]).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let origin = format!("https://localhost:{}", address.port());
    let (trust, profile) = acceptance::tests::managed_declarative_fixture();
    let DirectProtectedProfile::Managed {
        profile: managed,
        private_stage_policy,
        runtime_qualification,
    } = profile
    else {
        panic!("managed fixture required")
    };
    let guard_clock_uncertainty = managed.clock_uncertainty_seconds.get();
    let app = Router::new()
        .route(
            STORAGE_CAPABILITIES_PATH,
            post({
                let key = storage_key.clone();
                let origin = origin.clone();
                let profile = managed.clone();
                let policy = private_stage_policy.clone();
                let runtime = runtime_qualification.clone();
                move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                    let key = key.clone();
                    let origin = origin.clone();
                    let profile = profile.clone();
                    let policy = policy.clone();
                    let runtime = runtime.clone();
                    async move {
                        let sig = headers
                            .get(STORAGE_WORK_SIGNATURE_HEADER)
                            .unwrap()
                            .to_str()
                            .unwrap();
                        let request = verify_direct_storage_capabilities_request(
                            &key,
                            sig,
                            &body,
                            "deployment-1",
                            &origin,
                            current_time().unwrap() + guard_clock_uncertainty,
                        )
                        .unwrap();
                        let signed = sign_direct_storage_capabilities_reply(
                            &key,
                            &DirectStorageCapabilitiesReply {
                                request,
                                capabilities: DirectStorageCapabilities {
                                    version: 2,
                                    capability: DIRECT_UPLOAD_CAPABILITY.into(),
                                    profile: Some(profile),
                                    private_stage_policy: Some(policy),
                                    runtime_qualification: Some(runtime),
                                    external_profiles: Vec::new(),
                                },
                            },
                        )
                        .unwrap();
                        (
                            StatusCode::OK,
                            [(STORAGE_WORK_SIGNATURE_HEADER, signed.signature)],
                            signed.body,
                        )
                    }
                }
            }),
        )
        .route(
            DIRECT_AUTHORITY_LOOKUP_PATH,
            post({
                let key = guard_key.clone();
                move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                    let key = key.clone();
                    async move {
                        let sig = headers
                            .get(DIRECT_AUTHORITY_LOOKUP_SIGNATURE_HEADER)
                            .unwrap()
                            .to_str()
                            .unwrap();
                        let request = verify_direct_authority_lookup(
                            &key,
                            sig,
                            &body,
                            "deployment-1",
                            current_time().unwrap() + guard_clock_uncertainty,
                        )
                        .unwrap();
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
                }
            }),
        )
        .route(
            DIRECT_FINAL_GUARD_PATH,
            post({
                let key = guard_key.clone();
                move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                    let key = key.clone();
                    async move {
                        let sig = headers
                            .get(DIRECT_FINAL_GUARD_SIGNATURE_HEADER)
                            .unwrap()
                            .to_str()
                            .unwrap();
                        let request = verify_direct_final_guard_lookup(
                            &key,
                            sig,
                            &body,
                            "deployment-1",
                            current_time().unwrap() + guard_clock_uncertainty,
                        )
                        .unwrap();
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
                }
            }),
        );

    let fixture_dir = {
        let runfiles = std::path::PathBuf::from("tests/fixtures");
        if runfiles.join("hub-hybrid-fleet-server.crt").exists() {
            runfiles
        } else {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../tests/fixtures")
        }
    };
    let tls = crate::native_tls::NativeTlsListener::new(
        listener,
        &fixture_dir.join("hub-hybrid-fleet-server.crt"),
        &fixture_dir.join("hub-hybrid-fleet-server.key"),
        "localhost".into(),
    )
    .unwrap();
    let server = tokio::spawn(async move { axum::serve(tls, app).await.unwrap() });
    let ca = reqwest::Certificate::from_pem(
        &std::fs::read(fixture_dir.join("hub-hybrid-fleet-ca.crt")).unwrap(),
    )
    .unwrap();
    let http = reqwest::Client::builder()
        .no_proxy()
        .resolve("localhost", address)
        .add_root_certificate(ca)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let binding = db
        .ensure_instance_default_binding("deployment_r2", None, Some("hub-private-objects"))
        .await
        .unwrap();
    let user = db
        .create_user("settlement-grace@example.test", None)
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
            "settlement-grace",
            "Settlement",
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
            prefix: "settlement-grace".into(),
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
        "settlement-grace-authority",
        placement.id,
        placement.resource_version,
        placement.write_spec_version,
        1,
    )
    .await
    .unwrap();
    let cache = db.binary_cache_by_id(cache_id).await.unwrap().unwrap();
    let authority = NativeDirectUploadAuthority {
        db: db.clone(),
        rpc: rpc(db.clone(), http.clone()).await,
        worker_origin: origin.clone(),
        executor_origin: origin.clone(),
        deployment: "deployment-1".into(),
        storage_key,
        guard_key,
        trust: Arc::new(trust),
        http,
        clock_uncertainty_seconds: guard_clock_uncertainty,
        discovery: Arc::new(tokio::sync::OnceCell::new()),
        publication_preparations: None,
        lookup_slots: Arc::new(tokio::sync::Semaphore::new(8)),
    };
    let service = DirectUploadService::new(db.clone(), Arc::new(authority.clone()));
    let actor = authority.current_actor(&claims).await.unwrap();
    let principal = actor.principal_id("deployment-1").unwrap();

    let make_intent = |op_char: &str, path: &str| DirectUploadIntent {
        version: 1,
        client_operation_id: op_char.repeat(64),
        target: DirectUploadTarget::CacheObject {
            cache_id: cache.stable_id.clone(),
            path: path.into(),
        },
        expected_sha256: "b".repeat(64),
        byte_size: WireInteger::new(1),
        part_size: WireInteger::new(MIN_DIRECT_PART_BYTES),
        dependency_phase: DirectDependencyPhase::Content,
        transfer_mode: DirectTransferMode::DirectRequired,
    };

    let frozen_intent = make_intent("1", "nar/frozen-grace.nar");
    let unclosed_intent = make_intent("2", "nar/unclosed-expired.nar");
    let reaped_intent = make_intent("3", "nar/reaped-aborted.nar");
    let blocked_intent = make_intent("4", "nar/blocked-unknown.nar");

    // Pre-create short-TTL cache write tickets so all 4 admissions expire shortly.
    let now_for_admission = authority.current_time().unwrap();
    let short_expiry = now_for_admission + 2;
    for (intent, path) in [
        (&frozen_intent, "nar/frozen-grace.nar"),
        (&unclosed_intent, "nar/unclosed-expired.nar"),
        (&reaped_intent, "nar/reaped-aborted.nar"),
        (&blocked_intent, "nar/blocked-unknown.nar"),
    ] {
        let sid = deterministic_business_operation_id(
            "deployment-1",
            &principal,
            &intent.client_operation_id,
        )
        .unwrap();
        db.begin_cache_write_ticket(
            &sid,
            cache_id,
            placement.id,
            placement.resource_version,
            1,
            1,
            path,
            1,
            "single",
            None,
            0,
            0,
            short_expiry,
            now_for_admission,
            None,
            None,
            None,
            &[],
        )
        .await
        .unwrap();
    }

    let begin = dispatch(
        &service,
        &claims,
        &origin,
        DirectUploadLogicalRequest::Admission {
            intents: vec![
                frozen_intent.clone(),
                unclosed_intent.clone(),
                reaped_intent.clone(),
                blocked_intent.clone(),
            ],
        },
        30,
    )
    .await;
    assert!(begin.errors.is_empty(), "{:?}", begin.errors);
    assert_eq!(begin.admissions.len(), 4);
    let frozen_adm = begin.admissions[0].clone();
    let unclosed_adm = begin.admissions[1].clone();
    let reaped_adm = begin.admissions[2].clone();
    let blocked_adm = begin.admissions[3].clone();

    let make_complete = |adm: &DirectUploadAdmission, op_char: &str| DirectCompleteRequest {
        session: DirectSessionRef {
            session_id: adm.session_id.clone(),
            logical_fingerprint: adm.logical_fingerprint.clone(),
        },
        operation_id: op_char.repeat(64),
        expected_resource_version: WireInteger::new(1),
        manifests: vec![DirectManifestCommitment {
            placement: adm.placements[0].public_ref("deployment-1").unwrap(),
            manifest_digest: "d".repeat(64),
            part_count: 1,
        }],
    };
    let frozen_complete = make_complete(&frozen_adm, "a");
    let unclosed_complete = make_complete(&unclosed_adm, "b");
    let reaped_complete = make_complete(&reaped_adm, "c");
    let blocked_complete = make_complete(&blocked_adm, "d");

    // Freeze ONLY `frozen_adm` before `admission.expires_at`.
    let freeze_reply = dispatch(
        &service,
        &claims,
        &origin,
        authorize(&frozen_complete, DirectCompleteStep::Freeze),
        31,
    )
    .await;
    assert!(freeze_reply.errors.is_empty(), "{:?}", freeze_reply.errors);

    // Put `blocked_adm` into `BlockedUnknown` (`abort_unknown`) via abort report.
    let blocked_abort = DirectAbortRequest {
        session: blocked_complete.session.clone(),
        operation_id: "9".repeat(64),
        expected_resource_version: WireInteger::new(1),
    };
    let abort_now = authority.current_time().unwrap();
    let blocked_rec = db
        .retain_direct_abort("deployment-1", &blocked_abort, abort_now)
        .await
        .unwrap();
    db.report_direct_abort_checked(
        "deployment-1",
        &blocked_rec,
        &DirectAbortEvidence {
            session: blocked_abort.session.clone(),
            operation_id: blocked_abort.operation_id.clone(),
            outcome: DirectAbortOutcome::Unknown,
            receipt_digest: None,
        },
        Vec::new(),
        abort_now,
    )
    .await
    .unwrap();

    // Wait past `admission.expires_at`!
    while current_time().unwrap() <= frozen_adm.expires_at.get() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Reap `reaped_adm` to terminal `Aborted`.
    let reaped_candidate = db
        .list_expired_direct_upload_sessions(short_expiry, 0, "", 64)
        .await
        .unwrap()
        .into_iter()
        .find(|item| item.session_id == reaped_adm.session_id)
        .expect("unclosed expired session must be listed for reap");
    assert!(
        db.reap_expired_direct_upload_session(
            &reaped_candidate,
            short_expiry,
            authority.current_time().unwrap(),
        )
        .await
        .unwrap()
    );

    // 1. Frozen session completes Baseline -> Promote -> Commit AFTER upload expiry!
    let incarnation = |version: &str| DirectObjectIncarnation::ProviderVersion {
        version: version.into(),
    };
    let stage = DirectVerifiedStageEvidence {
        session_id: frozen_adm.session_id.clone(),
        logical_fingerprint: frozen_adm.logical_fingerprint.clone(),
        operation_id: frozen_complete.operation_id.clone(),
        part_count: 1,
        sha256: frozen_intent.expected_sha256.clone(),
        byte_size: frozen_intent.byte_size,
        projection: None,
        placements: vec![DirectStagePlacementEvidence {
            placement: frozen_complete.manifests[0].placement.clone(),
            manifest: frozen_complete.manifests[0].clone(),
            verification_operation_id: "e".repeat(64),
            staging_incarnation: incarnation("source-version"),
        }],
    };
    let mut baseline_req = authorize(&frozen_complete, DirectCompleteStep::Baseline);
    if let DirectUploadLogicalRequest::Authorize { stage_evidence, .. } = &mut baseline_req {
        stage_evidence.push(stage.clone());
    }
    let baseline_reply = dispatch(&service, &claims, &origin, baseline_req, 32).await;
    assert!(
        baseline_reply.errors.is_empty(),
        "frozen session Baseline failed past upload expiry: {:?}",
        baseline_reply.errors
    );

    let selected = &frozen_adm.placements[0];
    let promotion = direct_destination_promotion_operation_id(
        &frozen_complete.session,
        selected.placement_id,
        &frozen_complete.operation_id,
    )
    .unwrap();
    let baseline_binding = DirectDestinationBaselineBinding {
        deployment_id: "deployment-1".into(),
        session: frozen_complete.session.clone(),
        admission_expires_at: frozen_adm.expires_at,
        complete_operation_id: frozen_complete.operation_id.clone(),
        complete_intent_digest: frozen_complete.fingerprint().unwrap(),
        placement: frozen_complete.manifests[0].placement.clone(),
        protected_profile_digest: selected.protected_profile_digest.clone(),
        final_key_digest: direct_destination_key_digest(&selected.final_key).unwrap(),
        scope: DirectDestinationReservationScope::Managed {
            bucket_namespace: match &selected.physical {
                DirectPhysicalContext::DeploymentR2 {
                    bucket_namespace, ..
                } => bucket_namespace.clone(),
                _ => panic!("managed fixture required"),
            },
        },
        reservation_operation_id: promotion.clone(),
        reservation_nonce: "f".repeat(64),
        reservation_revision: WireInteger::new(1),
    };
    let promote_ctx = {
        let mut ctx = context(&origin, 33);
        ctx.public_path = "/aos.hub.v1.DirectUploadService/CompleteBatch".into();
        ctx
    };
    let baseline_ev = DirectDestinationBaselineEvidence {
        binding: baseline_binding.clone(),
        observation_operation_id: "1".repeat(64),
        issued_at: promote_ctx.issued_at,
        expires_at: promote_ctx.expires_at,
        state: DirectDestinationBaselineState::Missing {},
    };
    let witness = DirectDestinationBaselineWitness {
        binding: baseline_binding.clone(),
        baseline_digest: baseline_ev.fingerprint().unwrap(),
        observation_operation_id: "2".repeat(64),
        issued_at: promote_ctx.issued_at,
        expires_at: promote_ctx.expires_at,
    };
    let mut promote_req = authorize(&frozen_complete, DirectCompleteStep::Promote);
    if let DirectUploadLogicalRequest::Authorize {
        retained_stage_digests,
        baseline_evidence,
        baseline_witness_refs,
        ..
    } = &mut promote_req
    {
        retained_stage_digests.push(DirectRetainedStageDigest::from_evidence(&stage).unwrap());
        baseline_evidence.push(baseline_ev);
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
        "frozen session Promote failed past upload expiry: {:?}",
        promote_reply.errors
    );
    assert_eq!(promote_reply.baseline_permissions.len(), 1);

    let evidence = DirectCompletionEvidence {
        session_id: frozen_adm.session_id.clone(),
        logical_fingerprint: frozen_adm.logical_fingerprint.clone(),
        operation_id: frozen_complete.operation_id.clone(),
        part_count: 1,
        sha256: frozen_intent.expected_sha256.clone(),
        byte_size: frozen_intent.byte_size,
        projection: None,
        placements: vec![DirectPlacementEvidence {
            placement_id: selected.placement_id,
            placement_resource_version: selected.placement_resource_version,
            write_spec_version: selected.write_spec_version,
            binding_id: selected.binding_id,
            binding_resource_version: selected.binding_resource_version,
            binding_write_revision: selected.binding_write_revision,
            manifest: frozen_complete.manifests[0].clone(),
            promotion_operation_id: promotion,
            staging_incarnation: incarnation("source-version"),
            final_incarnation: incarnation("final-version"),
            final_etag: "\"final-grace\"".into(),
        }],
    };
    let guard = DirectFinalGuardRecord {
        version: 1,
        reservation: baseline_binding,
        selected: DirectSelectedCompleteCommitment {
            version: 1,
            session: frozen_complete.session.clone(),
            operation_id: frozen_complete.operation_id.clone(),
            expected_resource_version: frozen_complete.expected_resource_version,
            complete_intent_digest: frozen_complete.fingerprint().unwrap(),
            manifest: frozen_complete.manifests[0].clone(),
            protected_profile_digest: selected.protected_profile_digest.clone(),
        },
        sha256: evidence.sha256.clone(),
        byte_size: evidence.byte_size,
        source_incarnation: incarnation("source-version"),
        final_incarnation: incarnation("final-version"),
        final_etag: "\"final-grace\"".into(),
    };
    let commit_reply = dispatch(
        &service,
        &claims,
        &origin,
        DirectUploadLogicalRequest::Commit {
            evidence: vec![evidence],
            final_guards: Vec::new(),
            final_guard_refs: vec![DirectFinalGuardRef::from_record(&guard).unwrap()],
        },
        34,
    )
    .await;
    assert!(commit_reply.errors.is_empty(), "{:?}", commit_reply.errors);
    assert_eq!(
        commit_reply.sessions[0].state,
        DirectSessionState::Committed
    );

    // 2. Unclosed expired session returns `Expired` (NEVER `Unavailable`) on
    //    BeginBatch, GrantParts, ReportParts, and CompleteBatch(Freeze).
    let unclosed_begin = dispatch(
        &service,
        &claims,
        &origin,
        DirectUploadLogicalRequest::Admission {
            intents: vec![unclosed_intent.clone()],
        },
        35,
    )
    .await;
    assert_eq!(unclosed_begin.errors.len(), 1);
    assert_eq!(unclosed_begin.errors[0].code, DirectItemErrorCode::Expired);

    let unclosed_freeze = dispatch(
        &service,
        &claims,
        &origin,
        authorize(&unclosed_complete, DirectCompleteStep::Freeze),
        36,
    )
    .await;
    assert_eq!(unclosed_freeze.errors.len(), 1);
    assert_eq!(unclosed_freeze.errors[0].code, DirectItemErrorCode::Expired);

    for (action, path, nonce) in [
        (
            DirectLogicalAction::GrantParts,
            "/aos.hub.v1.DirectUploadService/GrantPartsBatch",
            37u8,
        ),
        (
            DirectLogicalAction::ReportParts,
            "/aos.hub.v1.DirectUploadService/ReportPartsBatch",
            38u8,
        ),
    ] {
        let mut ctx = context(&origin, nonce);
        ctx.public_path = path.into();
        let part_reply = service
            .dispatch(
                &claims,
                &DirectLogicalRequestEnvelope {
                    context: ctx,
                    request: DirectUploadLogicalRequest::Authorize {
                        action,
                        complete_step: None,
                        stage_evidence: Vec::new(),
                        retained_stage_digests: Vec::new(),
                        baseline_evidence: Vec::new(),
                        baseline_witnesses: Vec::new(),
                        baseline_witness_refs: Vec::new(),
                        settled_placements: Vec::new(),
                        sessions: vec![
                            DirectSessionAuthorization {
                                session: unclosed_complete.session.clone(),
                                expected_resource_version: None,
                                operation_id: "7".repeat(64),
                                complete_intent: None,
                            },
                            DirectSessionAuthorization {
                                session: reaped_complete.session.clone(),
                                expected_resource_version: None,
                                operation_id: "8".repeat(64),
                                complete_intent: None,
                            },
                            DirectSessionAuthorization {
                                session: blocked_complete.session.clone(),
                                expected_resource_version: None,
                                operation_id: "6".repeat(64),
                                complete_intent: None,
                            },
                        ],
                    },
                },
                current_time().unwrap() as i64,
            )
            .await
            .unwrap();
        assert_eq!(part_reply.errors.len(), 3);
        assert_eq!(part_reply.errors[0].code, DirectItemErrorCode::Expired);
        assert_eq!(part_reply.errors[1].code, DirectItemErrorCode::Expired);
        assert_eq!(
            part_reply.errors[2].code,
            DirectItemErrorCode::BlockedUnknown
        );
    }

    // 3. Reaped `Aborted` session returns terminal `DirectSessionState::Aborted`
    //    on BeginBatch and CompleteBatch(Freeze) with zero errors and zero
    //    Complete authorizations.
    let reaped_begin = dispatch(
        &service,
        &claims,
        &origin,
        DirectUploadLogicalRequest::Admission {
            intents: vec![reaped_intent],
        },
        39,
    )
    .await;
    assert!(reaped_begin.errors.is_empty(), "{:?}", reaped_begin.errors);
    assert_eq!(reaped_begin.sessions.len(), 1);
    assert_eq!(reaped_begin.sessions[0].state, DirectSessionState::Aborted);
    assert!(reaped_begin.admissions.is_empty());

    let reaped_freeze = dispatch(
        &service,
        &claims,
        &origin,
        authorize(&reaped_complete, DirectCompleteStep::Freeze),
        40,
    )
    .await;
    assert!(
        reaped_freeze.errors.is_empty(),
        "{:?}",
        reaped_freeze.errors
    );
    assert!(reaped_freeze.authorizations.is_empty());
    assert!(reaped_freeze.session_summaries.is_empty());
    assert_eq!(reaped_freeze.sessions.len(), 1);
    assert_eq!(reaped_freeze.sessions[0].state, DirectSessionState::Aborted);

    // 4. `BlockedUnknown` session fails closed with `BlockedUnknown` on Begin & Complete.
    let blocked_begin = dispatch(
        &service,
        &claims,
        &origin,
        DirectUploadLogicalRequest::Admission {
            intents: vec![blocked_intent],
        },
        41,
    )
    .await;
    assert_eq!(blocked_begin.errors.len(), 1);
    assert_eq!(
        blocked_begin.errors[0].code,
        DirectItemErrorCode::BlockedUnknown
    );

    let blocked_freeze = dispatch(
        &service,
        &claims,
        &origin,
        authorize(&blocked_complete, DirectCompleteStep::Freeze),
        42,
    )
    .await;
    assert_eq!(blocked_freeze.errors.len(), 1);
    assert_eq!(
        blocked_freeze.errors[0].code,
        DirectItemErrorCode::BlockedUnknown
    );

    server.abort();
}

#[tokio::test]
async fn standalone_native_upload_targets_cache_settlement_succeeds_in_grace_window() {
    use crate::direct_upload::native_targets::{
        NativePlacementPin, NativeTargetOwner, NativeUploadOriginal, NativeUploadTargets,
        NativeVerifiedPlacement,
    };

    let db = Arc::new(Database::open_in_memory().await.unwrap());
    db.install_write_failure_test_tickets().await.unwrap();
    let user = db
        .create_user("native-grace-settlement@example.test", None)
        .await
        .unwrap();
    let actor = DirectActorSlot {
        kind: DirectActorKind::User,
        numeric_id: WireInteger::new(u64::try_from(user).unwrap()),
        incarnation: db
            .principal_incarnation(Principal::user(user))
            .await
            .unwrap()
            .unwrap(),
    };
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let targets = NativeUploadTargets::new(
        db.clone(),
        rpc(db.clone(), http).await,
        "deployment-1".into(),
    );

    let session_id = "native-targets-grace-session";
    let sha = "e".repeat(64);
    let upload_expiry: i64 = 100;
    let in_grace: i64 = upload_expiry + 120;

    let ticket = db
        .begin_cache_write_ticket(
            session_id,
            1,
            1,
            1,
            1,
            1,
            "nar/native-targets-grace.nar",
            512,
            "single",
            Some(1),
            0,
            0,
            upload_expiry,
            10,
            None,
            None,
            None,
            &[],
        )
        .await
        .unwrap();
    let journal = aos_hub_db::db::NativeDirectUploadRecord {
        deployment_id: "deployment-1".into(),
        session_id: session_id.into(),
        principal_id: actor.principal_id("deployment-1").unwrap(),
        client_operation_id: "4".repeat(64),
        oci_upload_id: None,
        source_sha256: sha.clone(),
        declared_size: 512,
        state: "verified".into(),
        verified_sha256: Some(sha.clone()),
        verified_size: Some(512),
        materialization_placement_id: None,
        materialization_binding_id: None,
        state_json: format!(
            r#"{{"original":{{"expires_at":{upload_expiry},"owner":{{"Cache":{{"cache_id":1,"ticket_id":"{session_id}"}}}}}},"complete":{{"operation_id":"{}"}}}}"#,
            "5".repeat(64)
        ),
        resource_version: 1,
    };
    db.create_native_direct_upload(&journal).await.unwrap();

    // Activate inside the post-freeze grace window past `upload_expiry`.
    db.activate_direct_cache_write_ticket(
        session_id,
        ticket.resource_version,
        Some(1),
        512,
        1,
        None,
        Some(&sha),
        in_grace,
    )
    .await
    .unwrap();

    let original = NativeUploadOriginal {
        session_id: session_id.into(),
        actor,
        intent: DirectUploadIntent {
            version: 1,
            client_operation_id: "4".repeat(64),
            target: DirectUploadTarget::CacheObject {
                cache_id: "cache:00000000000000000000000000000001".into(),
                path: "nar/native-targets-grace.nar".into(),
            },
            expected_sha256: sha.clone(),
            byte_size: WireInteger::new(512),
            part_size: WireInteger::new(MIN_DIRECT_PART_BYTES),
            dependency_phase: DirectDependencyPhase::Content,
            transfer_mode: DirectTransferMode::DirectRequired,
        },
        scope: "cache:00000000000000000000000000000001".into(),
        path: "nar/native-targets-grace.nar".into(),
        expires_at: upload_expiry,
        owner: NativeTargetOwner::Cache {
            cache_id: 1,
            ticket_id: session_id.into(),
        },
        placements: vec![NativePlacementPin {
            placement_id: 1,
            placement_resource_version: 1,
            write_spec_version: 1,
            binding_id: 1,
            binding_resource_version: 1,
            binding_write_revision: 1,
            write_credential_generation: 1,
            read_credential_generation: 1,
            presign_credential_generation: 1,
        }],
    };
    let verified = vec![NativeVerifiedPlacement {
        placement_id: 1,
        etag: "\"native-grace-etag\"".into(),
        provider_version: Some("v-native-grace".into()),
    }];

    // Final settlement MUST succeed past `upload_expiry` (held-positive settlement)
    // and atomically transition the cache write ticket to `completed`.
    let statements = targets
        .final_statements(&original, &verified, None, in_grace + 10)
        .await
        .unwrap();
    let mut committed = journal;
    committed.state = "committed".into();
    committed.resource_version = 2;
    db.replace_native_direct_upload(&committed, 1, statements)
        .await
        .unwrap();

    assert_eq!(
        db.cache_write_ticket(session_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        "completed"
    );
}
